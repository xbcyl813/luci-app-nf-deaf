'use strict';
'require view';
'require form';
'require uci';
'require network';
'require fs';
'require ui';

const PAYLOAD_PRESETS = [
	{
		id: 'default_ftp',
		label: _('Default FTP probe (USER ftpuser\\r\\n) [Recommended Start]'),
		value: 'USER ftpuser\\r\\n'
	},
	{
		id: 'empty_payload',
		label: _('Empty payload (Header-only baseline)'),
		value: ''
	},
	{
		id: 'short_ping',
		label: _('Short ASCII string (PING\\r\\n)'),
		value: 'PING\\r\\n'
	},
	{
		id: 'http_get_root',
		label: _('HTTP/1.1 GET snippet'),
		value: 'GET / HTTP/1.1\\r\\nHost: example.com\\r\\n\\r\\n'
	},
	{
		id: 'http_head_probe',
		label: _('HTTP/1.1 HEAD snippet'),
		value: 'HEAD / HTTP/1.1\\r\\nConnection: close\\r\\n\\r\\n'
	},
	{
		id: 'ssh_banner',
		label: _('SSH banner snippet'),
		value: 'SSH-2.0-OpenSSH_8.9\\r\\n'
	},
	{
		id: 'smtp_ehlo',
		label: _('SMTP EHLO snippet'),
		value: 'EHLO localhost\\r\\n'
	},
	{
		id: 'tls_hello_stub',
		label: _('Short binary stub'),
		value: '\\x16\\x03\\x01\\x00\\x05hello'
	},
	{
		id: 'rand_ascii_32',
		label: _('32-char alphanumeric sample'),
		value: 'a8K3mP9xQ2vL7nR4tY6wZ1cB5jH8gF0d'
	},
	{
		id: 'custom',
		label: _('Custom payload'),
		value: null
	}
];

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
			)
		]);
	},

	render: function (data) {
		const networks = data[1] || [];
		const modStatus = ((data[2] && data[2].stdout) || '').trim();
		const nftOut = ((data[3] && data[3].stdout) || '').trim();

		let m, s, o;

		m = new form.Map(
			'nf_deaf',
			_('NF-Deaf TCP Experiment Probe'),
			_('Experimental TCP packet injection/delay/header probe on selected WAN interface outbound TCP traffic. Leave WAN interface empty to do nothing; leave TCP ports empty to match all outbound TCP ports on the selected WAN interface.')
		);

		// Live status card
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

		// Main matching & injection section
		s = m.section(form.TypedSection, 'nf_deaf', _('Matching & Packet Parameters'));
		s.anonymous = true;
		s.addremove = false;

		// Quick reset to conservative baseline button
		o = s.option(form.Button, '_reset_baseline', _('Reset Parameters to Baseline'));
		o.inputtitle = _('Apply Safe Baseline Defaults');
		o.inputstyle = 'reset';
		o.onclick = function () {
			uci.set('nf_deaf', 'main', 'payload_preset', 'default_ftp');
			uci.set('nf_deaf', 'main', 'payload', 'USER ftpuser\\r\\n');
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

		// 1. Enable toggle
		o = s.option(form.Flag, 'enabled', _('Enable Plugin'),
			_('Suggested / Default: Unchecked (0). Only enables rules when checked.'));
		o.default = '0';
		o.rmempty = false;

		// 2. Target WAN interfaces (leave empty = do nothing)
		o = s.option(form.MultiValue, 'target_ifaces', _('Target WAN Interfaces'),
			_('Suggested / Default: Empty (Do not process). Select one or more WAN interfaces carrying outbound upstream TCP traffic.'));
		o.rmempty = true;
		networks.forEach(function (net) {
			const name = net.getName();
			if (name && name !== 'loopback') {
				o.value(name, name);
			}
		});

		// 3. Target TCP ports (empty = all outbound TCP ports on selected WAN)
		o = s.option(form.Value, 'target_ports', _('Target TCP Ports'),
			_('Suggested / Default: Empty (All TCP ports on selected WAN). Comma-separated ports, e.g. 443, 8443.'));
		o.placeholder = _('Leave empty for all TCP ports');
		o.rmempty = true;

		// 4. TCP flags
		o = s.option(form.ListValue, 'tcp_flags', _('TCP Flags Filter'),
			_('Suggested / Default: SYN handshake only (syn).'));
		o.value('syn', _('SYN handshake only (syn) [Default]'));
		o.value('psh', _('PSH payload packets (psh)'));
		o.value('all', _('All TCP packets (all)'));
		o.default = 'syn';

		// 5. Hook chains
		o = s.option(form.ListValue, 'hook_chains', _('Hook Chains'),
			_('Suggested / Default: Both output and forward (both).'));
		o.value('both', _('Both output & forward (both) [Default]'));
		o.value('output', _('Local output only (output)'));
		o.value('forward', _('Forwarded traffic only (forward)'));
		o.default = 'both';

		// 6. Payload dictionary preset selector
		o = s.option(form.ListValue, 'payload_preset', _('Payload Dictionary'),
			_('Suggested / Default: Default FTP probe (USER ftpuser\\r\\n). Selecting a preset updates Payload unless set to Custom.'));
		PAYLOAD_PRESETS.forEach(function (item) {
			o.value(item.id, item.label);
		});
		o.default = 'default_ftp';
		o.onchange = function (ev, section_id, value) {
			const found = PAYLOAD_PRESETS.find(function (p) { return p.id === value; });
			if (found && found.value !== null) {
				const payloadOpt = s.getOption('payload');
				if (payloadOpt) {
					payloadOpt.getUIElement(section_id).setValue(found.value);
				}
			}
		};

		// 7. Payload buffer content
		o = s.option(form.Value, 'payload', _('Payload Buffer (/sys/kernel/debug/nf_deaf/buf)'),
			_('Suggested / Default: USER ftpuser\\r\\n. Keep within kernel module buffer limit.'));
		o.default = 'USER ftpuser\\r\\n';
		o.rmempty = true;
		o.onchange = function (ev, section_id, value) {
			const matched = PAYLOAD_PRESETS.find(function (p) { return p.value !== null && p.value === value; });
			const presetOpt = s.getOption('payload_preset');
			if (presetOpt) {
				presetOpt.getUIElement(section_id).setValue(matched ? matched.id : 'custom');
			}
		};

		// 8. Repeat count (0..7)
		o = s.option(form.Value, 'repeat', _('Repeat Count (0-7)'),
			_('Suggested / Default: 0 (Start probe at 0 or 1; avoid high values to limit jitter/retransmits).'));
		o.datatype = 'range(0,7)';
		o.default = '0';
		o.rmempty = false;

		// 9. Delay ticks (0..31)
		o = s.option(form.Value, 'delay', _('Original Packet Delay Ticks (0-31)'),
			_('Suggested / Default: 0 (Start at 0; small steps like 1-5 only if testing timing).'));
		o.datatype = 'range(0,31)';
		o.default = '0';
		o.rmempty = false;

		// 10. TTL (0..31)
		o = s.option(form.Value, 'ttl', _('Injected Packet TTL (0-31)'),
			_('Suggested / Default: 0 (Inherit original TTL).'));
		o.datatype = 'range(0,31)';
		o.default = '0';
		o.rmempty = false;

		// 11. wr_seq
		o = s.option(form.Flag, 'wr_seq', _('Flip SEQ High Bit (wr_seq)'),
			_('Suggested / Default: Unchecked (0). Test as a single variable only.'));
		o.default = '0';
		o.rmempty = false;

		// 12. wr_ackseq
		o = s.option(form.Flag, 'wr_ackseq', _('Flip ACK_SEQ High Bit (wr_ackseq)'),
			_('Suggested / Default: Unchecked (0). Test as a single variable only.'));
		o.default = '0';
		o.rmempty = false;

		// 13. wr_chksum
		o = s.option(form.Flag, 'wr_chksum', _('Corrupt TCP Checksum (wr_chksum)'),
			_('Suggested / Default: Unchecked (0). Test as a single variable only.'));
		o.default = '0';
		o.rmempty = false;

		return m.render();
	}
});
