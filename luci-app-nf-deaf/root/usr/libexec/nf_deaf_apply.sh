#!/bin/sh
# NF-Deaf rule & debugfs application script for OpenWrt (nftables / fw4)
# Supports both dea_fork (0xDEA..., default) and deaf_v1 (0xdeaf..., compatibility)

. /lib/functions.sh

NFT_TABLE="nf_deaf_tbl"
DEBUGFS_DIR="/sys/kernel/debug/nf_deaf"
CT_MARK_DONE="0x00000001"
CT_MARK_MASK="0x00000001"

IPV4_PRIVATE_SET="{ 0.0.0.0/8, 10.0.0.0/8, 100.64.0.0/10, 127.0.0.0/8, 169.254.0.0/16, 172.16.0.0/12, 192.0.0.0/24, 192.0.2.0/24, 192.88.99.0/24, 192.168.0.0/16, 198.18.0.0/15, 198.51.100.0/24, 203.0.113.0/24, 224.0.0.0/4, 240.0.0.0/4 }"
IPV6_PRIVATE_SET="{ ::, ::1, ::ffff:0:0:0/96, 64:ff9b::/96, 100::/64, 2001::/32, 2001:20::/28, 2001:db8::/32, 2002::/16, fc00::/7, fe80::/10, ff00::/8 }"

log_msg() {
	logger -t "nf_deaf" "$1"
}

cleanup_nft() {
	nft delete table inet "$NFT_TABLE" 2>/dev/null || true
}

unload_module() {
	if grep -q "^nf_deaf " /proc/modules 2>/dev/null; then
		rmmod nf_deaf 2>/dev/null || true
	fi
}

load_module() {
	if ! grep -q "^nf_deaf " /proc/modules 2>/dev/null; then
		modprobe nf_deaf 2>/dev/null || insmod nf_deaf 2>/dev/null || {
			log_msg "Failed to load nf_deaf kernel module"
			return 1
		}
	fi
	if [ ! -d "$DEBUGFS_DIR" ] && [ -d /sys/kernel/debug ]; then
		mount -t debugfs none /sys/kernel/debug 2>/dev/null || true
	fi
	return 0
}

clamp_int() {
	val="$1"
	min="$2"
	max="$3"
	default_val="$4"
	case "$val" in
		''|*[!0-9]*)
			echo "$default_val"
			return
			;;
	esac
	if [ "$val" -lt "$min" ]; then
		echo "$min"
	elif [ "$val" -gt "$max" ]; then
		echo "$max"
	else
		echo "$val"
	fi
}

bool_to_01() {
	case "$1" in
		1|true|yes|on|enabled) echo "1" ;;
		*) echo "0" ;;
	esac
}

write_debugfs_buf() {
	payload_v="$1"

	[ -d "$DEBUGFS_DIR" ] || {
		log_msg "Debugfs directory $DEBUGFS_DIR not found"
		return 1
	}

	if [ -w "$DEBUGFS_DIR/buf" ]; then
		decoded_payload=$(printf "%b" "$payload_v" 2>/dev/null || printf "%s" "$payload_v")
		printf "%s" "$decoded_payload" | dd of="$DEBUGFS_DIR/buf" bs=2048 count=1 conv=notrunc >/dev/null 2>&1 || {
			log_msg "Failed writing payload to $DEBUGFS_DIR/buf"
			return 1
		}
	else
		log_msg "Debugfs buf $DEBUGFS_DIR/buf is not writable"
		return 1
	fi
	return 0
}

resolve_l3_devices() {
	ifaces_raw="$1"
	devs=""
	for iface in $(echo "$ifaces_raw" | tr ',' ' '); do
		[ -n "$iface" ] || continue
		dev=""
		if command -v ifstatus >/dev/null 2>&1; then
			dev=$(ifstatus "$iface" 2>/dev/null | jsonfilter -e '@.l3_device' 2>/dev/null)
			[ -z "$dev" ] && dev=$(ifstatus "$iface" 2>/dev/null | jsonfilter -e '@.device' 2>/dev/null)
		fi
		[ -z "$dev" ] && dev="$iface"
		case " $devs " in
			*" $dev "*) ;;
			*) devs="$devs $dev" ;;
		esac
	done
	echo "$devs" | sed 's/^ *//;s/ *$//'
}

build_exclude_port_expr() {
	ports_raw="$1"
	cleaned=""
	for p in $(echo "$ports_raw" | tr ',' ' '); do
		case "$p" in
			''|*[!0-9]*) continue ;;
		esac
		if [ "$p" -ge 1 ] && [ "$p" -le 65535 ]; then
			case ",$cleaned," in
				*",$p,"*) ;;
				*) cleaned="${cleaned:+$cleaned, }$p" ;;
			esac
		fi
	done
	if [ -n "$cleaned" ]; then
		echo "tcp dport != { $cleaned }"
	else
		echo ""
	fi
}

build_flag_expr() {
	case "$1" in
		syn)
			echo "tcp flags & (syn|ack|fin|rst) == syn"
			;;
		psh)
			echo "tcp flags & psh == psh"
			;;
		all|*)
			echo ""
			;;
	esac
}

calc_mark_hex() {
	mode="$1"
	repeat_v="$2"
	delay_v="$3"
	ttl_v="$4"
	wr_seq_v="$5"
	wr_ackseq_v="$6"
	wr_chksum_v="$7"

	if [ "$mode" = "deaf_v1" ]; then
		# 0xdeaf0000 | wr_ackseq(15) | wr_seq(14) | wr_chksum(13) | repeat(12..10) | delay(9..5) | ttl(4..0)
		val=$(( 0xdeaf0000 + (wr_ackseq_v << 15) + (wr_seq_v << 14) + (wr_chksum_v << 13) + (repeat_v << 10) + (delay_v << 5) + ttl_v ))
	else
		# 0xDEA00000 | wr_ackseq(18) | wr_seq(17) | wr_chksum(16) | repeat(15..13) | delay(12..8) | ttl(7..0)
		val=$(( 0xDEA00000 + (wr_ackseq_v << 18) + (wr_seq_v << 17) + (wr_chksum_v << 16) + (repeat_v << 13) + (delay_v << 8) + ttl_v ))
	fi
	printf "0x%x" "$val"
}

apply_rules() {
	config_load nf_deaf

	config_get enabled main enabled "0"
	enabled=$(bool_to_01 "$enabled")

	cleanup_nft

	if [ "$enabled" != "1" ]; then
		unload_module
		log_msg "NF-Deaf disabled; cleaned rules and unloaded module"
		return 0
	fi

	config_get bitfield_mode main bitfield_mode "dea_fork"
	[ "$bitfield_mode" = "deaf_v1" ] || bitfield_mode="dea_fork"

	config_get target_ifaces main target_ifaces ""
	config_get exclude_ports main exclude_ports "80, 443, 22"
	config_get skip_private_raw main skip_private "1"
	config_get min_len_raw main min_len "120"
	config_get once_per_conn_raw main once_per_conn "1"
	config_get tcp_flags main tcp_flags "all"
	config_get hook_chains main hook_chains "both"
	config_get payload main payload 'GET / HTTP/1.1\r\nHost: www.speedtest.cn\r\nUser-Agent: Mozilla/5.0\r\nConnection: close\r\n\r\n'
	config_get repeat_raw main repeat "0"
	config_get delay_raw main delay "0"
	config_get ttl_raw main ttl "0"
	config_get wr_seq_raw main wr_seq "0"
	config_get wr_ackseq_raw main wr_ackseq "0"
	config_get wr_chksum_raw main wr_chksum "0"

	l3_devs=$(resolve_l3_devices "$target_ifaces")
	if [ -z "$l3_devs" ]; then
		unload_module
		log_msg "No target interface configured; skipping rule creation"
		return 0
	fi

	load_module || return 1

	skip_private_v=$(bool_to_01 "$skip_private_raw")
	min_len_v=$(clamp_int "$min_len_raw" 0 65535 120)
	once_per_conn_v=$(bool_to_01 "$once_per_conn_raw")
	repeat_v=$(clamp_int "$repeat_raw" 0 7 0)
	delay_v=$(clamp_int "$delay_raw" 0 31 0)
	if [ "$bitfield_mode" = "deaf_v1" ]; then
		ttl_v=$(clamp_int "$ttl_raw" 0 31 0)
	else
		ttl_v=$(clamp_int "$ttl_raw" 0 255 0)
	fi
	wr_seq_v=$(bool_to_01 "$wr_seq_raw")
	wr_ackseq_v=$(bool_to_01 "$wr_ackseq_raw")
	wr_chksum_v=$(bool_to_01 "$wr_chksum_raw")

	write_debugfs_buf "$payload" || true

	dev_list=""
	for d in $l3_devs; do
		case ",$dev_list," in
			*",$d,"*) ;;
			*) dev_list="${dev_list:+$dev_list, }\"$d\"" ;;
		esac
	done

	exclude_port_expr=$(build_exclude_port_expr "$exclude_ports")
	flag_expr=$(build_flag_expr "$tcp_flags")

	priv_prefix=""
	if [ "$skip_private_v" = "1" ]; then
		priv_prefix="ip daddr $IPV4_PRIVATE_SET return; ip6 daddr $IPV6_PRIVATE_SET return; "
	fi

	len_expr=""
	if [ "$min_len_v" -gt 0 ]; then
		len_expr="meta length gt $min_len_v"
	fi

	match_cond="oifname { $dev_list } meta l4proto tcp"
	[ -n "$exclude_port_expr" ] && match_cond="$match_cond $exclude_port_expr"
	[ -n "$len_expr" ] && match_cond="$match_cond $len_expr"
	[ -n "$flag_expr" ] && match_cond="$match_cond $flag_expr"

	pkt_mark=$(calc_mark_hex "$bitfield_mode" "$repeat_v" "$delay_v" "$ttl_v" "$wr_seq_v" "$wr_ackseq_v" "$wr_chksum_v")

	if [ "$once_per_conn_v" = "1" ]; then
		rule_body="${priv_prefix}ct mark & $CT_MARK_MASK == $CT_MARK_DONE return; $match_cond ct mark set ct mark | $CT_MARK_DONE meta mark set $pkt_mark counter;"
	else
		rule_body="${priv_prefix}$match_cond meta mark set $pkt_mark counter;"
	fi

	chain_defs=""
	case "$hook_chains" in
		output)
			chain_defs="chain output { type filter hook output priority filter + 10; policy accept; $rule_body }"
			;;
		forward)
			chain_defs="chain forward { type filter hook forward priority filter + 10; policy accept; $rule_body }"
			;;
		both|*)
			chain_defs=$(printf '%s\n\t%s' \
				"chain output { type filter hook output priority filter + 10; policy accept; $rule_body }" \
				"chain forward { type filter hook forward priority filter + 10; policy accept; $rule_body }")
			;;
	esac

	nft -f - <<EOF
table inet $NFT_TABLE {
	$chain_defs
}
EOF

	if [ $? -eq 0 ]; then
		log_msg "Applied NF-Deaf rules mode=[$bitfield_mode] mark=[$pkt_mark] ct_mark=[$CT_MARK_DONE] devs=[$l3_devs] exclude_ports=[${exclude_ports:-NONE}] skip_private=[$skip_private_v] min_len=[$min_len_v] flags=[$tcp_flags] once=[$once_per_conn_v]"
	else
		log_msg "Failed applying nftables rules for $NFT_TABLE"
		return 1
	fi
}

case "$1" in
	start|reload|restart)
		apply_rules
		;;
	stop)
		cleanup_nft
		unload_module
		log_msg "Stopped NF-Deaf"
		;;
	*)
		apply_rules
		;;
esac
