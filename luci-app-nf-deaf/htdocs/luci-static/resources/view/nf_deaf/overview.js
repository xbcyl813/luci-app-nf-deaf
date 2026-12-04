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
		label: _('Speedtest CN HTTP header snippet [Default for dea_fork]'),
		value: 'GET / HTTP/1.1\\r\\nHost: www.speedtest.cn\\r\\nUser-Agent: Mozilla/5.0\\r\\nConnection: close\\r\\n\\r\\n'
	},
	{
		id: 'item_1',
		label: _('Speedtest Cloudflare HTTP header snippet'),
		value: 'GET /__down?bytes=100000 HTTP/1.1\\r\\nHost: speed.cloudflare.com\\r\\nUser-Agent: Mozilla/5.0\\r\\nConnection: close\\r\\n\\r\\n'
	},
	{
		id: 'item_2',
		label: _('Speedtest HTTP GET probe snippet'),
		value: 'GET /speedtest/upload.php HTTP/1.1\\r\\nHost: speedtest.net\\r\\nUser-Agent: Mozilla/5.0\\r\\nConnection: close\\r\\n\\r\\n'
	},
	{
		id: 'item_3',
		label: _('FTP probe (USER ftpuser\\r\\n) [Default for deaf_v1]'),
		value: 'USER ftpuser\\r\\n'
	},
	{
		id: 'item_4',
		label: _('Empty payload (Header-only baseline)'),
		value: ''
	},
	{
		id: 'item_5',
		label: _('Short ASCII string (PING\\r\\n)'),
		value: 'PING\\r\\n'
	},
	{
		id: 'item_6',
		label: _('HTTP/1.1 GET snippet'),
		value: 'GET / HTTP/1.1\\r\\nHost: example.com\\r\\n\\r\\n'
	},
	{
		id: 'item_7',
		label: _('HTTP/1.1 HEAD snippet'),
		value: 'HEAD / HTTP/1.1\\r\\nConnection: close\\r\\n\\r\\n'
	},
	{
		id: 'item_8',
		label: _('SSH banner snippet'),
		value: 'SSH-2.0-OpenSSH_8.9\\r\\n'
	},
	{
		id: 'item_9',
		label: _('SMTP EHLO snippet'),
		value: 'EHLO localhost\\r\\n'
	},
	{
		id: 'item_10',
		label: _('Short binary stub'),
		value: '\\x16\\x03\\x01\\x00\\x05hello'
	},
	{
		id: 'item_11',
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

function getFormFlagValue(section, optionName, sectionId, fallbackUciVal) {
	const opt = section.getOption(optionName);
	if (opt) {
		const uiEl = opt.getUIElement(sectionId);
		if (uiEl && typeof uiEl.getValue === 'function') {
			const v = uiEl.getValue();
			if (typeof v === 'boolean') {
				return v ? '1' : '0';
			}
			if (v !== undefined && v !== null && String(v) !== '') {
				return String(v) === '1' || String(v).toLowerCase() === 'true' ? '1' : '0';
			}
		}
	}
	return fallbackUciVal === '1' ? '1' : '0';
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

		let m, s, o, paramSection;

		m = new form.Map(
			'nf_deaf',
			_('NF-Deaf TCP Experiment Probe'),
			_('Experimental TCP packet injection/delay/header probe on selected interface outbound TCP traffic. Leave target interface empty to do nothing; leave excluded ports empty to exclude no ports.')
		);

		s = m.section(form.TypedSection, 'nf_deaf', _('Runtime Status'));
		s.anonymous = true;
		s.addremove = false;

		o = s.option(form.DummyValue, '_status', _('Module & Firewall State'));
		o.rawhtml = true;
		o.cfgvalue = function () {
			const modBadge = E('span', {
				style: modStatus === 'loaded'
					? 'color:#1e8e3e;font-weight:600;'
					: 'color:#5f6368;font-weight:600;'
			}, modStatus === 'loaded' ? _('Loaded') : _('Unloaded'));

			const tblBadge = E('span', {
				style: nftOut !== 'no_table' && nftOut !== ''
					? 'color:#1a73e8;font-weight:600;'
					: 'color:#5f6368;font-weight:600;'
			}, nftOut !== 'no_table' && nftOut !== '' ? _('Active (inet nf_deaf_tbl)') : _('Inactive'));

			return E('div', { style: 'line-height:1.7;' }, [
				E('div', {}, [ _('Kernel Module: '), modBadge ]),
				E('div', {}, [ _('nftables Table: '), tblBadge ]),
				E('pre', {
					style: 'margin-top:8px;max-height:180px;overflow:auto;background:#f5f5f5;padding:8px;border-radius:4px;font-size:12px;'
				}, nftOut === 'no_table' ? _('No active nf_deaf_tbl rules.') : nftOut)
			]);
		};

		s = m.section(form.TypedSection, 'nf_deaf', _('Matching & Packet Parameters'));
		paramSection = s;
		s.anonymous = true;
		s.addremove = false;

		o = s.option(form.Button, '_reset_baseline', _('Reset Parameters to Baseline'));
		o.inputtitle = _('Apply Safe Baseline Defaults');
		o.inputstyle = 'reset';
		o.onclick = function () {
			const defVal = activePresets[0] && activePresets[0].value !== null ? activePresets[0].value : '';
			const defId = activePresets[0] ? activePresets[0].id : 'custom';
			uci.set('nf_deaf', 'main', 'bitfield_mode', 'dea_fork');
			uci.set('nf_deaf', 'main', 'exclude_ports', '80, 443, 22');
			uci.set('nf_deaf', 'main', 'skip_private', '1');
			uci.set('nf_deaf', 'main', 'min_len', '120');
			uci.set('nf_deaf', 'main', 'once_per_conn', '1');
			uci.set('nf_deaf', 'main', 'tcp_flags', 'all');
			uci.set('nf_deaf', 'main', 'payload_preset', defId);
			uci.set('nf_deaf', 'main', 'payload', defVal);
			uci.set('nf_deaf', 'main', 'repeat', '0');
			uci.set('nf_deaf', 'main', 'delay', '0');
			uci.set('nf_deaf', 'main', 'ttl', '0');
			uci.set('nf_deaf', 'main', 'wr_seq', '0');
			uci.set('nf_deaf', 'main', 'wr_ackseq', '0');
			uci.set('nf_deaf', 'main', 'wr_chksum', '0');
			ui.addNotification(null, E('p', {}, _('Baseline defaults set in UCI. Click Save & Apply to apply.')), 'info');
		};

		o = s.option(form.Flag, 'enabled', _('Enable Plugin'),
			_('Suggested / Default: Unchecked (0). Only enables rules when checked. When enabled, at least one of Flip SEQ High Bit, Flip ACK_SEQ High Bit, or Corrupt TCP Checksum must be checked.'));
		o.default = '0';
		o.rmempty = false;

		o = s.option(form.ListValue, 'bitfield_mode', _('Bitfield Working Mode'),
			_('Suggested / Default: Fork 0xDEA mode (dea_fork, TTL 0-255). Switch to deaf_v1 only for legacy 0xdeaf compatibility.'));
		o.value('dea_fork', _('Fork 0xDEA mode (dea_fork, TTL 0-255) [Default]'));
		o.value('deaf_v1', _('Original 0xdeaf mode (deaf_v1, TTL 0-31)'));
		o.default = 'dea_fork';

		o = s.option(form.MultiValue, 'target_ifaces', _('Target Interfaces'),
			_('Suggested / Default: Empty (Do not process). Select target interfaces carrying outbound TCP traffic.'));
		o.rmempty = true;
		networks.forEach(function (net) {
			const name = net.getName();
			if (name && name !== 'loopback') {
				o.value(name, name);
			}
		});

		o = s.option(form.Value, 'exclude_ports', _('Excluded TCP Ports'),
			_('Suggested / Default: 80, 443, 22 (Leave empty to exclude no ports). Comma-separated TCP destination ports to skip, protecting management services.'));
		o.placeholder = _('e.g. 80, 443, 22');
		o.default = '80, 443, 22';
		o.rmempty = true;

		o = s.option(form.Flag, 'skip_private', _('Skip Private / LAN Addresses'),
			_('Suggested / Default: Checked (1). Skips RFC1918/CGNAT/link-local/multicast and IPv6 private/ULA/link-local destinations to avoid disrupting LAN/local traffic.'));
		o.default = '1';
		o.rmempty = false;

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
			_('Suggested / Default: All TCP packets (all), paired with min_len to skip handshake packets. Use syn only for SYN-specific experiments.'));
		o.value('all', _('All TCP packets (all) [Default]'));
		o.value('psh', _('PSH payload packets (psh)'));
		o.value('syn', _('SYN handshake only (syn)'));
		o.default = 'all';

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

		o = s.option(form.Value, 'ttl', _('Injected Packet TTL (0-255 in dea_fork, 0-31 in deaf_v1)'),
			_('Suggested / Default: 0 (Inherit original TTL).'));
		o.datatype = 'range(0,255)';
		o.default = '0';
		o.rmempty = false;

		o = s.option(form.Flag, 'wr_seq', _('Flip SEQ High Bit (wr_seq)'),
			_('Flips the high bit of the injected TCP sequence number so out-of-window packets are discarded by the peer stack rather than corrupting normal upload streams. At least one of SEQ flip, ACK_SEQ flip, or checksum corruption is required when enabled.'));
		o.default = '0';
		o.rmempty = false;

		o = s.option(form.Flag, 'wr_ackseq', _('Flip ACK_SEQ High Bit (wr_ackseq)'),
			_('Flips the high bit of the injected TCP acknowledgment number so injected packets do not advance normal connection state or disrupt active uploads. At least one of SEQ flip, ACK_SEQ flip, or checksum corruption is required when enabled.'));
		o.default = '0';
		o.rmempty = false;

		o = s.option(form.Flag, 'wr_chksum', _('Corrupt TCP Checksum (wr_chksum)'),
			_('Intentionally corrupts the TCP checksum on injected packets so path middleboxes or the peer stack drop invalid packets and protect normal upload traffic. At least one of SEQ flip, ACK_SEQ flip, or checksum corruption is required when enabled.'));
		o.default = '0';
		o.rmempty = false;

		const origSave = m.save.bind(m);
		m.save = function () {
			const sid = 'main';
			const enabledVal = getFormFlagValue(paramSection, 'enabled', sid, uci.get('nf_deaf', sid, 'enabled'));
			const wrSeqVal = getFormFlagValue(paramSection, 'wr_seq', sid, uci.get('nf_deaf', sid, 'wr_seq'));
			const wrAckSeqVal = getFormFlagValue(paramSection, 'wr_ackseq', sid, uci.get('nf_deaf', sid, 'wr_ackseq'));
			const wrChksumVal = getFormFlagValue(paramSection, 'wr_chksum', sid, uci.get('nf_deaf', sid, 'wr_chksum'));

			if (enabledVal === '1' && wrSeqVal !== '1' && wrAckSeqVal !== '1' && wrChksumVal !== '1') {
				ui.addNotification(
					null,
					E('p', {}, _('Cannot enable or apply settings: when Enable Plugin is checked, at least one of Flip SEQ High Bit (wr_seq), Flip ACK_SEQ High Bit (wr_ackseq), or Corrupt TCP Checksum (wr_chksum) must be enabled.')),
					'warning'
				);
				return Promise.reject(new Error('At least one of wr_seq, wr_ackseq, or wr_chksum must be enabled'));
			}

			return origSave();
		};

		return m.render();
	}
});
