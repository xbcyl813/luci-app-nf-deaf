include $(TOPDIR)/rules.mk

PKG_NAME:=luci-app-nf-deaf
PKG_VERSION:=1.0.0
PKG_RELEASE:=1
PKG_ARCH:=all

LUCI_TITLE:=LuCI support for NF-Deaf TCP Experiment Probe
LUCI_DEPENDS:=+luci-base +kmod-nf-deaf +nftables +kmod-nft-nat
LUCI_PKGARCH:=all

define Package/$(PKG_NAME)/conffiles
/etc/config/nf_deaf
/etc/nf_deaf/payloads.list
endef

define Package/$(PKG_NAME)/install
	$(INSTALL_DIR) $(1)/etc/config
	$(INSTALL_CONF) ./root/etc/config/nf_deaf $(1)/etc/config/nf_deaf
	$(INSTALL_DIR) $(1)/etc/init.d
	$(INSTALL_BIN) ./root/etc/init.d/nf-deaf $(1)/etc/init.d/nf-deaf
	$(INSTALL_DIR) $(1)/etc/nf_deaf
	$(INSTALL_CONF) ./root/etc/nf_deaf/payloads.list $(1)/etc/nf_deaf/payloads.list
	$(INSTALL_DIR) $(1)/usr/libexec
	$(INSTALL_BIN) ./root/usr/libexec/nf_deaf_apply.sh $(1)/usr/libexec/nf_deaf_apply.sh
	$(INSTALL_DIR) $(1)/www/luci-static/resources/view/nf-deaf
	$(INSTALL_DATA) ./htdocs/luci-static/resources/view/nf-deaf/overview.js $(1)/www/luci-static/resources/view/nf-deaf/overview.js
	$(INSTALL_DIR) $(1)/usr/share/luci/menu.d
	$(INSTALL_DATA) ./root/usr/share/luci/menu.d/luci-app-nf-deaf.json $(1)/usr/share/luci/menu.d/luci-app-nf-deaf.json
	$(INSTALL_DIR) $(1)/usr/share/rpcd/acl.d
	$(INSTALL_DATA) ./root/usr/share/rpcd/acl.d/luci-app-nf-deaf.json $(1)/usr/share/rpcd/acl.d/luci-app-nf-deaf.json
endef

include $(TOPDIR)/feeds/luci/luci.mk

# call BuildPackage - OpenWrt buildroot signature
```[cite: 6]

#### 2. `luci-app-nf-deaf/root/etc/config/nf_deaf`
```text
config nf_deaf 'main'
	option enabled '0'
	option bitfield_mode 'deaf_v1'
	option target_ifaces ''
	option target_ports ''
	option min_len '120'
	option once_per_conn '1'
	option tcp_flags 'syn'
	option hook_chains 'both'
	option payload_preset 'item_0'
	option payload 'GET / HTTP/1.1\r\nHost: www.speedtest.cn\r\nUser-Agent: Mozilla/5.0\r\nConnection: close\r\n\r\n'
	option repeat '0'
	option delay '0'
	option ttl '0'
	option wr_seq '0'
	option wr_ackseq '0'
	option wr_chksum '0'
```[cite: 9]

#### 3. `luci-app-nf-deaf/root/etc/nf_deaf/payloads.list`
```text
# Format: Label|Payload_String (lines starting with # and blank lines are ignored)
HTTP speedtest header snippet [Priority Preset]|GET / HTTP/1.1\r\nHost: www.speedtest.cn\r\nUser-Agent: Mozilla/5.0\r\nConnection: close\r\n\r\n
Default FTP probe (USER ftpuser\r\n)|USER ftpuser\r\n
Empty payload (Header-only baseline)|
Short ASCII string (PING\r\n)|PING\r\n
HTTP/1.1 GET snippet|GET / HTTP/1.1\r\nHost: example.com\r\n\r\n
HTTP/1.1 HEAD snippet|HEAD / HTTP/1.1\r\nConnection: close\r\n\r\n
SSH banner snippet|SSH-2.0-OpenSSH_8.9\r\n
SMTP EHLO snippet|EHLO localhost\r\n
Short binary stub|\x16\x03\x01\x00\x05hello
32-char alphanumeric sample|a8K3mP9xQ2vL7nR4tY6wZ1cB5jH8gF0d
```[cite: 11]

#### 4. `luci-app-nf-deaf/root/etc/init.d/nf-deaf`
```sh
#!/bin/sh /etc/rc.common

START=95
STOP=10
USE_PROCD=1

APPLY_SCRIPT="/usr/libexec/nf_deaf_apply.sh"

start_service() {
	[ -x "$APPLY_SCRIPT" ] && "$APPLY_SCRIPT" start
}

stop_service() {
	[ -x "$APPLY_SCRIPT" ] && "$APPLY_SCRIPT" stop
}

reload_service() {
	[ -x "$APPLY_SCRIPT" ] && "$APPLY_SCRIPT" restart
}

service_triggers() {
	procd_add_reload_trigger "nf_deaf"
	procd_add_reload_trigger "network"
}
```[cite: 6, 10, 15]

#### 5. `luci-app-nf-deaf/root/usr/libexec/nf_deaf_apply.sh`
```sh
#!/bin/sh
# NF-Deaf rule & debugfs application script for OpenWrt (nftables / fw4)
# Supports switching between original 0xdeaf bitfield and 0xDEA fork bitfield

NFT_TABLE="nf_deaf_tbl"
DEBUGFS_DIR="/sys/kernel/debug/nf_deaf"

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

write_debugfs_params() {
	repeat_v="$1"
	delay_v="$2"
	ttl_v="$3"
	wr_seq_v="$4"
	wr_ackseq_v="$5"
	wr_chksum_v="$6"
	payload_v="$7"

	[ -d "$DEBUGFS_DIR" ] || {
		log_msg "Debugfs directory $DEBUGFS_DIR not found"
		return 1
	}

	[ -w "$DEBUGFS_DIR/repeat" ] && printf "%s\n" "$repeat_v" > "$DEBUGFS_DIR/repeat" 2>/dev/null || true
	[ -w "$DEBUGFS_DIR/delay" ] && printf "%s\n" "$delay_v" > "$DEBUGFS_DIR/delay" 2>/dev/null || true
	[ -w "$DEBUGFS_DIR/ttl" ] && printf "%s\n" "$ttl_v" > "$DEBUGFS_DIR/ttl" 2>/dev/null || true
	[ -w "$DEBUGFS_DIR/wr_seq" ] && printf "%s\n" "$wr_seq_v" > "$DEBUGFS_DIR/wr_seq" 2>/dev/null || true
	[ -w "$DEBUGFS_DIR/wr_ackseq" ] && printf "%s\n" "$wr_ackseq_v" > "$DEBUGFS_DIR/wr_ackseq" 2>/dev/null || true
	[ -w "$DEBUGFS_DIR/wr_chksum" ] && printf "%s\n" "$wr_chksum_v" > "$DEBUGFS_DIR/wr_chksum" 2>/dev/null || true

	if [ -w "$DEBUGFS_DIR/buf" ]; then
		decoded_payload=$(printf "%b" "$payload_v" 2>/dev/null || printf "%s" "$payload_v")
		printf "%s" "$decoded_payload" > "$DEBUGFS_DIR/buf" 2>/dev/null || log_msg "Failed writing payload to $DEBUGFS_DIR/buf"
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

build_port_expr() {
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
		echo "tcp dport { $cleaned }"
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

	if [ "$mode" = "dea_fork" ]; then
		# 0xDEA00000 | wr_ackseq(18) | wr_seq(17) | wr_chksum(16) | repeat(15..13) | delay(12..8) | ttl(7..0)
		val=$(( 0xDEA00000 + (wr_ackseq_v << 18) + (wr_seq_v << 17) + (wr_chksum_v << 16) + (repeat_v << 13) + (delay_v << 8) + ttl_v ))
	else
		# 0xdeaf0000 | wr_ackseq(15) | wr_seq(14) | wr_chksum(13) | repeat(12..10) | delay(9..5) | ttl(4..0)
		val=$(( 0xdeaf0000 + (wr_ackseq_v << 15) + (wr_seq_v << 14) + (wr_chksum_v << 13) + (repeat_v << 10) + (delay_v << 5) + ttl_v ))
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

	config_get bitfield_mode main bitfield_mode "deaf_v1"
	[ "$bitfield_mode" = "dea_fork" ] || bitfield_mode="deaf_v1"

	config_get target_ifaces main target_ifaces ""
	config_get target_ports main target_ports ""
	config_get min_len_raw main min_len "120"
	config_get once_per_conn_raw main once_per_conn "1"
	config_get tcp_flags main tcp_flags "syn"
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
		log_msg "No target WAN interface configured; skipping rule creation"
		return 0
	fi

	load_module || return 1

	min_len_v=$(clamp_int "$min_len_raw" 0 65535 120)
	once_per_conn_v=$(bool_to_01 "$once_per_conn_raw")
	repeat_v=$(clamp_int "$repeat_raw" 0 7 0)
	delay_v=$(clamp_int "$delay_raw" 0 31 0)
	if [ "$bitfield_mode" = "dea_fork" ]; then
		ttl_v=$(clamp_int "$ttl_raw" 0 255 0)
	else
		ttl_v=$(clamp_int "$ttl_raw" 0 31 0)
	fi
	wr_seq_v=$(bool_to_01 "$wr_seq_raw")
	wr_ackseq_v=$(bool_to_01 "$wr_ackseq_raw")
	wr_chksum_v=$(bool_to_01 "$wr_chksum_raw")

	write_debugfs_params "$repeat_v" "$delay_v" "$ttl_v" "$wr_seq_v" "$wr_ackseq_v" "$wr_chksum_v" "$payload"

	dev_list=""
	for d in $l3_devs; do
		case ",$dev_list," in
			*",$d,"*) ;;
			*) dev_list="${dev_list:+$dev_list, }\"$d\"" ;;
		esac
	done

	port_expr=$(build_port_expr "$target_ports")
	flag_expr=$(build_flag_expr "$tcp_flags")

	len_expr=""
	if [ "$min_len_v" -gt 0 ]; then
		len_expr="meta length gt $min_len_v"
	fi

	match_cond="oifname { $dev_list } meta l4proto tcp"
	[ -n "$port_expr" ] && match_cond="$match_cond $port_expr"
	[ -n "$len_expr" ] && match_cond="$match_cond $len_expr"
	[ -n "$flag_expr" ] && match_cond="$match_cond $flag_expr"

	pkt_mark=$(calc_mark_hex "$bitfield_mode" "$repeat_v" "$delay_v" "$ttl_v" "$wr_seq_v" "$wr_ackseq_v" "$wr_chksum_v")
	if [ "$bitfield_mode" = "dea_fork" ]; then
		ct_mark_val="0xDEA00001"
	else
		ct_mark_val="0xdeaf0001"
	fi

	if [ "$once_per_conn_v" = "1" ]; then
		rule_body="ct mark $ct_mark_val return
		$match_cond ct mark set $ct_mark_val meta mark set $pkt_mark counter"
	else
		rule_body="$match_cond meta mark set $pkt_mark counter"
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
			chain_defs="chain output { type filter hook output priority filter + 10; policy accept; $rule_body }
		chain forward { type filter hook forward priority filter + 10; policy accept; $rule_body }"
			;;
	esac

	nft -f - <<EOF
table inet $NFT_TABLE {
	$chain_defs
}
EOF

	if [ $? -eq 0 ]; then
		log_msg "Applied NF-Deaf rules mode=[$bitfield_mode] mark=[$pkt_mark] devs=[$l3_devs] ports=[${target_ports:-ALL}] min_len=[$min_len_v] once=[$once_per_conn_v]"
	else
		log_msg "Failed applying nftables rules for $NFT_TABLE"
		return 1
	fi
}

. /lib/functions.sh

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
```[cite: 12]

#### 6. `luci-app-nf-deaf/root/usr/share/luci/menu.d/luci-app-nf-deaf.json`
```json
{
	"admin/network/nf_deaf": {
		"title": "NF-Deaf Probe",
		"order": 90,
		"action": {
			"type": "view",
			"path": "nf-deaf/overview"
		},
		"depends": {
			"acl": [ "luci-app-nf-deaf" ],
			"uci": { "nf_deaf": true }
		}
	}
}
```[cite: 13, 15]

#### 7. `luci-app-nf-deaf/root/usr/share/rpcd/acl.d/luci-app-nf-deaf.json`
```json
{
	"luci-app-nf-deaf": {
		"description": "Grant UCI and runtime status access for luci-app-nf-deaf",
		"read": {
			"uci": [ "nf_deaf" ],
			"file": {
				"/proc/modules": [ "read" ],
				"/bin/grep": [ "exec" ],
				"/usr/sbin/nft": [ "exec" ],
				"/etc/nf_deaf/payloads.list": [ "read" ]
			}
		},
		"write": {
			"uci": [ "nf_deaf" ]
		}
	}
}
```[cite: 14]

#### 8. `luci-app-nf-deaf/htdocs/luci-static/resources/view/nf-deaf/overview.js`
```javascript
'use strict';
'require view';
'require form';
'require uci';
'require network';
'require fs';
'require ui';

const PAYLOAD_LIST_PATH = '/etc/nf_deaf/payloads.list';

const FALLBACK_PRESETS = [
	{
		id: 'item_0',
		label: _('HTTP speedtest header snippet [Priority Preset]'),
		value: 'GET / HTTP/1.1\\r\\nHost: www.speedtest.cn\\r\\nUser-Agent: Mozilla/5.0\\r\\nConnection: close\\r\\n\\r\\n'
	},
	{
		id: 'item_1',
		label: _('Default FTP probe (USER ftpuser\\r\\n)'),
		value: 'USER ftpuser\\r\\n'
	},
	{
		id: 'item_2',
		label: _('Empty payload (Header-only baseline)'),
		value: ''
	},
	{
		id: 'item_3',
		label: _('Short ASCII string (PING\\r\\n)'),
		value: 'PING\\r\\n'
	},
	{
		id: 'item_4',
		label: _('HTTP/1.1 GET snippet'),
		value: 'GET / HTTP/1.1\\r\\nHost: example.com\\r\\n\\r\\n'
	},
	{
		id: 'item_5',
		label: _('HTTP/1.1 HEAD snippet'),
		value: 'HEAD / HTTP/1.1\\r\\nConnection: close\\r\\n\\r\n'
	},
	{
		id: 'item_6',
		label: _('SSH banner snippet'),
		value: 'SSH-2.0-OpenSSH_8.9\\r\\n'
	},
	{
		id: 'item_7',
		label: _('SMTP EHLO snippet'),
		value: 'EHLO localhost\\r\\n'
	},
	{
		id: 'item_8',
		label: _('Short binary stub'),
		value: '\\x16\\x03\\x01\\x00\\x05hello'
	},
	{
		id: 'item_9',
		label: _('32-char alphanumeric sample'),
		value: 'a8K3mP9xQ2vL7nR4tY6wZ1cB5jH8gF0d'
	}
];

function parsePayloadList(rawText) {
	if (typeof rawText !== 'string' || !rawText.trim()) {
		return null;
	}

	const lines = rawText.replace(/\r\n/g, '\n').split('\n');
	const parsed = [];

	lines.forEach(function (line, idx) {
		const trimmed = line.trim();
		if (!trimmed || trimmed.startsWith('#')) {
			return;
		}

		const sepIdx = line.indexOf('|');
		let name, val;
		if (sepIdx >= 0) {
			name = line.slice(0, sepIdx).trim();
			val = line.slice(sepIdx + 1);
		} else {
			name = _('Preset #%d').format(parsed.length + 1);
			val = line;
		}

		parsed.push({
			id: 'item_' + idx,
			label: name || (_('Preset #%d').format(parsed.length + 1)),
			value: val
		});
	});

	return parsed.length > 0 ? parsed : null;
}

return view.extend({
	load: function () {
		return Promise.all([
			uci.load('nf_deaf'),
			network.getNetworks(),
			fs.exec('/bin/grep', ['-q', '^nf_deaf ', '/proc/modules']).then(
				function () { return { stdout: 'loaded' }; },
				function () { return { stdout: 'unloaded' }; }
			),
			fs.exec('/usr/sbin/nft', ['list', 'table', 'inet', 'nf_deaf_tbl']).then(
				function (res) { return { stdout: (res && res.stdout) || 'no_table' }; },
				function () { return { stdout: 'no_table' }; }
			),
			fs.read(PAYLOAD_LIST_PATH).catch(function () {
				return '';
			})
		]);
	},

	render: function (data) {
		const networks = data[1] || [];
		const modStatus = ((data[2] && data[2].stdout) || '').trim();
		const nftOut = ((data[3] && data[3].stdout) || '').trim();
		const rawPayloads = data[4] || '';

		const dynamicPresets = parsePayloadList(rawPayloads);
		const activePresets = (dynamicPresets || FALLBACK_PRESETS).concat([
			{
				id: 'custom',
				label: _('Custom payload'),
				value: null
			}
		]);

		let m, s, o;

		m = new form.Map(
			'nf_deaf',
			_('NF-Deaf TCP Experiment Probe'),
			_('Experimental TCP packet injection/delay/header probe on selected WAN interface outbound TCP traffic. Leave WAN interface empty to do nothing; leave TCP ports empty to match all outbound TCP ports on the selected WAN interface.')
		);

		s = m.section(form.TypedSection, 'nf_deaf', _('Runtime Status'));
		s.anonymous = true;
		s.addremove = false;

		o = s.option(form.DummyValue, '_status', _('Module & Firewall State'));
		o.rawhtml = true;
		o.cfgvalue = function () {
			const modBadge = modStatus === 'loaded'
				? '<span style="color:#1e8e3e;font-weight:600;">' + _('Loaded') + '</span>'
				: '<span style="color:#5f6368;font-weight:600;">' + _('Unloaded') + '</span>';
			const tblBadge = nftOut !== 'no_table' && nftOut !== ''
				? '<span style="color:#1a73e8;font-weight:600;">' + _('Active (inet nf_deaf_tbl)') + '</span>'
				: '<span style="color:#5f6368;font-weight:600;">' + _('Inactive') + '</span>';

			return E('div', { style: 'line-height:1.7;' }, [
				E('div', {}, [ _('Kernel Module: '), modBadge ]),
				E('div', {}, [ _('nftables Table: '), tblBadge ]),
				E('pre', {
					style: 'margin-top:8px;max-height:180px;overflow:auto;background:#f5f5f5;padding:8px;border-radius:4px;font-size:12px;'
				}, nftOut === 'no_table' ? _('No active nf_deaf_tbl rules.') : nftOut)
			]);
		};

		s = m.section(form.TypedSection, 'nf_deaf', _('Matching & Packet Parameters'));
		s.anonymous = true;
		s.addremove = false;

		o = s.option(form.Button, '_reset_baseline', _('Reset Parameters to Baseline'));
		o.inputtitle = _('Apply Safe Baseline Defaults');
		o.inputstyle = 'reset';
		o.onclick = function () {
			uci.set('nf_deaf', 'main', 'bitfield_mode', 'deaf_v1');
			uci.set('nf_deaf', 'main', 'min_len', '120');
			uci.set('nf_deaf', 'main', 'once_per_conn', '1');
			uci.set('nf_deaf', 'main', 'payload_preset', activePresets[0].id);
			uci.set('nf_deaf', 'main', 'payload', activePresets[0].value !== null ? activePresets[0].value : '');
			uci.set('nf_deaf', 'main', 'repeat', '0');
			uci.set('nf_deaf', 'main', 'delay', '0');
			uci.set('nf_deaf', 'main', 'ttl', '0');
			uci.set('nf_deaf', 'main', 'wr_seq', '0');
			uci.set('nf_deaf', 'main', 'wr_ackseq', '0');
			uci.set('nf_deaf', 'main', 'wr_chksum', '0');
			ui.addNotification(null, E('p', {}, _('Baseline defaults filled. Click Save & Apply to write changes.')), 'info');
			return m.render().then(function (rendered) {
				const container = document.querySelector('#maincontent');
				if (container) {
					container.innerHTML = '';
					container.appendChild(rendered);
				}
			});
		};

		o = s.option(form.Flag, 'enabled', _('Enable Plugin'),
			_('Suggested / Default: Unchecked (0). Only enables rules when checked.'));
		o.default = '0';
		o.rmempty = false;

		o = s.option(form.ListValue, 'bitfield_mode', _('Bitfield Working Mode'),
			_('Suggested / Default: Original 0xdeaf mode (deaf_v1). Switch to 0xDEA fork mode only if using a 0xDEA kernel module.'));
		o.value('deaf_v1', _('Original 0xdeaf mode (deaf_v1, TTL 0-31) [Default]'));
		o.value('dea_fork', _('Fork 0xDEA mode (dea_fork, TTL 0-255)'));
		o.default = 'deaf_v1';

		o = s.option(form.MultiValue, 'target_ifaces', _('Target WAN Interfaces'),
			_('Suggested / Default: Empty (Do not process). Select one or more WAN interfaces carrying outbound upstream TCP traffic.'));
		o.rmempty = true;
		networks.forEach(function (net) {
			const name = net.getName();
			if (name && name !== 'loopback') {
				o.value(name, name);
			}
		});

		o = s.option(form.Value, 'target_ports', _('Target TCP Ports'),
			_('Suggested / Default: Empty (All TCP ports on selected WAN). Comma-separated ports, e.g. 443, 8443.'));
		o.placeholder = _('Leave empty for all TCP ports');
		o.rmempty = true;

		o = s.option(form.Value, 'min_len', _('Minimum Packet Length (min_len)'),
			_('Suggested / Default: 120 (0 or empty disables length filter). Skips small/handshake packets.'));
		o.datatype = 'range(0,65535)';
		o.default = '120';
		o.rmempty = true;

		o = s.option(form.Flag, 'once_per_conn', _('Trigger Once Per Connection (once_per_conn / ct mark)'),
			_('Suggested / Default: Checked (1). Uses ct mark so each matching connection triggers once, reducing overhead.'));
		o.default = '1';
		o.rmempty = false;

		o = s.option(form.ListValue, 'tcp_flags', _('TCP Flags Filter'),
			_('Suggested / Default: SYN handshake only (syn).'));
		o.value('syn', _('SYN handshake only (syn) [Default]'));
		o.value('psh', _('PSH payload packets (psh)'));
		o.value('all', _('All TCP packets (all)'));
		o.default = 'syn';

		o = s.option(form.ListValue, 'hook_chains', _('Hook Chains'),
			_('Suggested / Default: Both output and forward (both).'));
		o.value('both', _('Both output & forward (both) [Default]'));
		o.value('output', _('Local output only (output)'));
		o.value('forward', _('Forwarded traffic only (forward)'));
		o.default = 'both';

		o = s.option(form.ListValue, 'payload_preset', _('Payload Dictionary'),
			_('Suggested / Default: First entry from /etc/nf_deaf/payloads.list. Editable directly in /etc/nf_deaf/payloads.list.'));
		activePresets.forEach(function (item) {
			o.value(item.id, item.label);
		});
		o.default = activePresets[0].id;
		o.onchange = function (ev, section_id, value) {
			const found = activePresets.find(function (p) { return p.id === value; });
			if (found && found.value !== null) {
				const payloadOpt = s.getOption('payload');
				if (payloadOpt) {
					payloadOpt.getUIElement(section_id).setValue(found.value);
				}
			}
		};

		o = s.option(form.Value, 'payload', _('Payload Buffer (/sys/kernel/debug/nf_deaf/buf)'),
			_('Suggested / Default: First entry in /etc/nf_deaf/payloads.list. Keep within kernel module buffer limit.'));
		o.default = activePresets[0].value !== null ? activePresets[0].value : '';
		o.rmempty = true;
		o.onchange = function (ev, section_id, value) {
			const matched = activePresets.find(function (p) { return p.value !== null && p.value === value; });
			const presetOpt = s.getOption('payload_preset');
			if (presetOpt) {
				presetOpt.getUIElement(section_id).setValue(matched ? matched.id : 'custom');
			}
		};

		o = s.option(form.Value, 'repeat', _('Repeat Count (0-7)'),
			_('Suggested / Default: 0 (Start probe at 0 or 1; avoid high values to limit jitter/retransmits).'));
		o.datatype = 'range(0,7)';
		o.default = '0';
		o.rmempty = false;

		o = s.option(form.Value, 'delay', _('Original Packet Delay Ticks (0-31)'),
			_('Suggested / Default: 0 (Start at 0; small steps like 1-5 only if testing timing).'));
		o.datatype = 'range(0,31)';
		o.default = '0';
		o.rmempty = false;

		o = s.option(form.Value, 'ttl', _('Injected Packet TTL (0-31 in deaf_v1, 0-255 in dea_fork)'),
			_('Suggested / Default: 0 (Inherit original TTL).'));
		o.datatype = 'range(0,255)';
		o.default = '0';
		o.rmempty = false;

		o = s.option(form.Flag, 'wr_seq', _('Flip SEQ High Bit (wr_seq)'),
			_('Suggested / Default: Unchecked (0). Test as a single variable only.'));
		o.default = '0';
		o.rmempty = false;

		o = s.option(form.Flag, 'wr_ackseq', _('Flip ACK_SEQ High Bit (wr_ackseq)'),
			_('Suggested / Default: Unchecked (0). Test as a single variable only.'));
		o.default = '0';
		o.rmempty = false;

		o = s.option(form.Flag, 'wr_chksum', _('Corrupt TCP Checksum (wr_chksum)'),
			_('Suggested / Default: Unchecked (0). Test as a single variable only.'));
		o.default = '0';
		o.rmempty = false;

		return m.render();
	}
});
```[cite: 7, 15]

#### 9. `luci-app-nf-deaf/po/zh_Hans/nf_deaf.po`
```po
msgid ""
msgstr ""
"Content-Type: text/plain; charset=UTF-8\n"

msgid "NF-Deaf TCP Experiment Probe"
msgstr "NF-Deaf TCP 实验探针"

msgid "Experimental TCP packet injection/delay/header probe on selected WAN interface outbound TCP traffic. Leave WAN interface empty to do nothing; leave TCP ports empty to match all outbound TCP ports on the selected WAN interface."
msgstr "针对选定 WAN 接口出站 TCP 流量的实验性发包注入/延迟/包头扰动探针。目标 WAN 接口留空时不处理；目标 TCP 端口留空时匹配所选 WAN 接口的全部出站 TCP 端口。"

msgid "Runtime Status"
msgstr "运行状态"

msgid "Module & Firewall State"
msgstr "内核模块与防火墙状态"

msgid "Loaded"
msgstr "已加载"

msgid "Unloaded"
msgstr "未加载"

msgid "Active (inet nf_deaf_tbl)"
msgstr "已生效（inet nf_deaf_tbl）"

msgid "Inactive"
msgstr "未生效"

msgid "Kernel Module: "
msgstr "内核模块："

msgid "nftables Table: "
msgstr "nftables 表："

msgid "No active nf_deaf_tbl rules."
msgstr "当前没有生效的 nf_deaf_tbl 规则。"

msgid "Matching & Packet Parameters"
msgstr "匹配条件与发包参数"

msgid "Reset Parameters to Baseline"
msgstr "恢复安全基线参数"

msgid "Apply Safe Baseline Defaults"
msgstr "回填安全基线默认值"

msgid "Baseline defaults filled. Click Save & Apply to write changes."
msgstr "已回填安全基线默认值，请点击“保存并应用”生效。"

msgid "Enable Plugin"
msgstr "启用插件"

msgid "Suggested / Default: Unchecked (0). Only enables rules when checked."
msgstr "建议起步 / 默认值：不勾选（0）。仅在勾选时下发规则。"

msgid "Bitfield Working Mode"
msgstr "位域工作模式"

msgid "Suggested / Default: Original 0xdeaf mode (deaf_v1). Switch to 0xDEA fork mode only if using a 0xDEA kernel module."
msgstr "建议起步 / 默认值：原版 0xdeaf 模式（deaf_v1）。仅在加载 0xDEA 改版内核模块时切换到 dea_fork 模式。"

msgid "Original 0xdeaf mode (deaf_v1, TTL 0-31) [Default]"
msgstr "原版 0xdeaf 模式（deaf_v1，TTL 0-31）[默认]"

msgid "Fork 0xDEA mode (dea_fork, TTL 0-255)"
msgstr "Fork 0xDEA 模式（dea_fork，TTL 0-255）"

msgid "Target WAN Interfaces"
msgstr "目标 WAN 接口"

msgid "Suggested / Default: Empty (Do not process). Select one or more WAN interfaces carrying outbound upstream TCP traffic."
msgstr "建议起步 / 默认值：留空（不处理）。请选择实际承载公网上行 TCP 流量的 WAN 接口。"

msgid "Target TCP Ports"
msgstr "目标 TCP 端口"

msgid "Suggested / Default: Empty (All TCP ports on selected WAN). Comma-separated ports, e.g. 443, 8443."
msgstr "建议起步 / 默认值：留空（所选 WAN 接口全部 TCP 端口）。多个端口用逗号分隔，如 443, 8443。"

msgid "Leave empty for all TCP ports"
msgstr "留空则匹配所选 WAN 接口全部 TCP 端口"

msgid "Minimum Packet Length (min_len)"
msgstr "最小包长阈值（min_len）"

msgid "Suggested / Default: 120 (0 or empty disables length filter). Skips small/handshake packets."
msgstr "建议起步 / 默认值：120（填 0 或留空表示不过滤包长）。用于跳过小包或握手阶段。"

msgid "Trigger Once Per Connection (once_per_conn / ct mark)"
msgstr "每连接仅触发一次（once_per_conn / ct mark）"

msgid "Suggested / Default: Checked (1). Uses ct mark so each matching connection triggers once, reducing overhead."
msgstr "建议起步 / 默认值：勾选（1）。通过 ct mark 让每条匹配连接仅触发一次，降低发包开销。"

msgid "TCP Flags Filter"
msgstr "TCP 标志位过滤"

msgid "Suggested / Default: SYN handshake only (syn)."
msgstr "建议起步 / 默认值：仅 SYN 握手包（syn）。"

msgid "SYN handshake only (syn) [Default]"
msgstr "仅 SYN 握手包（syn）[默认]"

msgid "PSH payload packets (psh)"
msgstr "PSH 载荷报文（psh）"

msgid "All TCP packets (all)"
msgstr "全部 TCP 报文（all）"

msgid "Hook Chains"
msgstr "作用链"

msgid "Suggested / Default: Both output and forward (both)."
msgstr "建议起步 / 默认值：同时包含 output 与 forward（both）。"

msgid "Both output & forward (both) [Default]"
msgstr "本机输出与转发均包含（both）[默认]"

msgid "Local output only (output)"
msgstr "仅本机输出（output）"

msgid "Forwarded traffic only (forward)"
msgstr "仅转发流量（forward）"

msgid "Payload Dictionary"
msgstr "载荷预设字典"

msgid "Suggested / Default: First entry from /etc/nf_deaf/payloads.list. Editable directly in /etc/nf_deaf/payloads.list."
msgstr "建议起步 / 默认值：/etc/nf_deaf/payloads.list 第一条。可直接编辑 /etc/nf_deaf/payloads.list 维护字典。"

msgid "HTTP speedtest header snippet [Priority Preset]"
msgstr "HTTP 测速头片段 [优先预设]"

msgid "Default FTP probe (USER ftpuser\\r\\n)"
msgstr "默认 FTP 探测串（USER ftpuser\\r\\n）"

msgid "Empty payload (Header-only baseline)"
msgstr "空载荷（仅包头基线）"

msgid "Short ASCII string (PING\\r\\n)"
msgstr "简短 ASCII 字符串（PING\\r\\n）"

msgid "HTTP/1.1 GET snippet"
msgstr "HTTP/1.1 GET 请求片段"

msgid "HTTP/1.1 HEAD snippet"
msgstr "HTTP/1.1 HEAD 请求片段"

msgid "SSH banner snippet"
msgstr "SSH Banner 片段"

msgid "SMTP EHLO snippet"
msgstr "SMTP EHLO 片段"

msgid "Short binary stub"
msgstr "简短二进制占位串"

msgid "32-char alphanumeric sample"
msgstr "32 位字母数字对照串"

msgid "Custom payload"
msgstr "自定义载荷"

msgid "Preset #%d"
msgstr "预设 #%d"

msgid "Payload Buffer (/sys/kernel/debug/nf_deaf/buf)"
msgstr "载荷缓冲区（/sys/kernel/debug/nf_deaf/buf）"

msgid "Suggested / Default: First entry in /etc/nf_deaf/payloads.list. Keep within kernel module buffer limit."
msgstr "建议起步 / 默认值：/etc/nf_deaf/payloads.list 第一条。注意不要超过内核模块缓冲区上限。"

msgid "Repeat Count (0-7)"
msgstr "额外发包次数（0-7）"

msgid "Suggested / Default: 0 (Start probe at 0 or 1; avoid high values to limit jitter/retransmits)."
msgstr "建议起步 / 默认值：0（试探建议从 0 或 1 开始，避免过大引发抖动或重传）。"

msgid "Original Packet Delay Ticks (0-31)"
msgstr "原包延迟 Tick 数（0-31）"

msgid "Suggested / Default: 0 (Start at 0; small steps like 1-5 only if testing timing)."
msgstr "建议起步 / 默认值：0（默认不延迟；测时序可从 1-5 小步尝试）。"

msgid "Injected Packet TTL (0-31 in deaf_v1, 0-255 in dea_fork)"
msgstr "注入包 TTL（deaf_v1 为 0-31，dea_fork 为 0-255）"

msgid "Suggested / Default: 0 (Inherit original TTL)."
msgstr "建议起步 / 默认值：0（继承原包 TTL）。"

msgid "Flip SEQ High Bit (wr_seq)"
msgstr "翻转 SEQ 最高位（wr_seq）"

msgid "Suggested / Default: Unchecked (0). Test as a single variable only."
msgstr "建议起步 / 默认值：不勾选（0）。建议作为单一变量单独测试。"

msgid "Flip ACK_SEQ High Bit (wr_ackseq)"
msgstr "翻转 ACK_SEQ 最高位（wr_ackseq）"

msgid "Suggested / Default: Unchecked (0). Test as a single variable only."
msgstr "建议起步 / 默认值：不勾选（0）。建议作为单一变量单独测试。"

msgid "Corrupt TCP Checksum (wr_chksum)"
msgstr "破坏 TCP 校验和（wr_chksum）"

msgid "Suggested / Default: Unchecked (0). Test as a single variable only."
msgstr "建议起步 / 默认值：不勾选（0）。建议作为单一变量单独测试。"
```[cite: 7, 8, 9, 11]

---

### 二、 落盘与编译验证步骤

<Steps>
  <Step subtitle="替换文件并赋权" title="将上述文件写入 luci-app-nf-deaf 并设置脚本可执行权限">
    按路径替换对应文件（确认视图目录为 `htdocs/luci-static/resources/view/nf-deaf/overview.js`），随后执行 `chmod 0755 root/etc/init.d/nf-deaf root/usr/libexec/nf_deaf_apply.sh`[cite: 6, 7, 10, 12, 15]。
    *Verification:* `ls -l root/etc/init.d/nf-deaf root/usr/libexec/nf_deaf_apply.sh` 显示二者均有 `-rwxr-xr-x` 权限[cite: 6, 10, 12, 15]。
  </Step>
  <Step subtitle="清理重编打包" title="清理 luci-app-nf-deaf 旧包与构建缓存后重新编译">
    在 `/home/ryu/lede` 目录执行 `make package/luci-app-nf-deaf/clean && make package/luci-app-nf-deaf/compile`（或运行完整 `make -j$(nproc)`）[cite: 6]。
    *Verification:* 编译过程无路径缺失或 po 语法错误，成功生成 `luci-app-nf-deaf` 与对应中文语言包[cite: 6, 8]。
  </Step>
  <Step subtitle="实机安装检查" title="安装新包并测试界面与 nftables 规则">
    在路由器上安装新生成的安装包，打开 LuCI `NF-Deaf Probe` 页面，修改参数后保存应用并检查 `/etc/init.d/nf-deaf status` 与 `nft list table inet nf_deaf_tbl`[cite: 7, 10, 12, 13]。
    *Verification:* 页面正常加载且中文显示完整，启停无 `Permission denied`，`ct mark` 跳过规则与打标规则按预期生成[cite: 7, 8, 10, 12]。
  </Step>
</Steps>
