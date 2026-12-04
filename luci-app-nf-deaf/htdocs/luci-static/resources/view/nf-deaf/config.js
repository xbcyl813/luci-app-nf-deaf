'use strict';
'require view';
'require form';
'require uci';
'require fs';
'require poll';
'require rpc';

var callServiceList = rpc.declare({
	object: 'service',
	method: 'list',
	params: [ 'name' ],
	expect: { '': {} }
});

function checkModuleStatus() {
	return fs.stat('/sys/module/nf_deaf').then(function() {
		return true;
	}).catch(function() {
		return false;
	});
}

return view.extend({
	load: function() {
		return Promise.all([
			checkModuleStatus()
		]);
	},

	render: function(data) {
		var isLoaded = data[0];
		var m, s, o;

		m = new form.Map('nf-deaf', _('NF-Deaf 网络包处理设置'),
			_('通过 Netfilter POSTROUTING 钩子对匹配规则的出站 TCP 流量执行伪造报文注入与原报文延迟发送。'));

		// 状态提示栏
		s = m.section(form.NamedSection, 'global', 'main', _('运行状态'));
		s.anonymous = true;
		o = s.option(form.DummyValue, '_status', _('内核模块状态'));
		o.rawhtml = true;
		o.cfgvalue = function() {
			return isLoaded
				? '<span style="color:green;font-weight:bold;">' + _('已加载 (nf_deaf)') + '</span>'
				: '<span style="color:red;font-weight:bold;">' + _('未加载') + '</span>';
		};

		// 核心配置区
		s = m.section(form.NamedSection, 'global', 'main', _('基本与高级参数'));
		s.anonymous = true;

		o = s.option(form.Flag, 'enabled', _('启用插件'));
		o.rmempty = false;

		o = s.option(form.Value, 'target_ports', _('目标 TCP 端口'),
			_('触发处理的出站目标端口，多个端口用英文逗号分隔，例如：80,443'));
		o.default = '80,443';
		o.rmempty = false;

		o = s.option(form.ListValue, 'tcp_flags', _('匹配的 TCP 标志位'),
			_('选择触发注入的 TCP 数据包类型，避免对所有数据包无差别触发。'));
		o.value('syn', _('仅 SYN 握手包 (推荐)'));
		o.value('psh', _('仅 PSH 数据包'));
		o.value('all', _('所有匹配端口的 TCP 包'));
		o.default = 'syn';

		o = s.option(form.Value, 'payload', _('伪造报文载荷 (Payload)'),
			_('写入 /sys/kernel/debug/nf_deaf/buf 的内容（最大 2048 字节），支持 \r\n 转义。'));
		o.default = 'USER ftpuser\r\n';

		o = s.option(form.Value, 'repeat', _('额外重复发包次数 (Repeat)'),
			_('范围 0 - 7（对应 MARK_REPEAT 3位），每次匹配额外克隆发送的伪造包数量。'));
		o.datatype = 'range(0,7)';
		o.default = '0';

		o = s.option(form.Value, 'delay', _('原数据包延迟 (Delay Ticks)'),
			_('范围 0 - 31（对应 MARK_DELAY 5位）。为 0 时不延迟直接放行。'));
		o.datatype = 'range(0,31)';
		o.default = '0';

		o = s.option(form.Value, 'ttl', _('伪造报文 TTL / Hop Limit'),
			_('范围 0 - 31（对应 MARK_TTL 5位）。设为 0 表示继承原数据包 TTL。'));
		o.datatype = 'range(0,31)';
		o.default = '0';

		o = s.option(form.Flag, 'wr_seq', _('翻转 SEQ 最高位 (MARK_WR_SEQ)'));
		o = s.option(form.Flag, 'wr_ackseq', _('翻转 ACK_SEQ 最高位 (MARK_WR_ACKSEQ)'));
		o = s.option(form.Flag, 'wr_chksum', _('破坏 TCP 校验和 (MARK_WR_CHKSUM)'));

		return m.render();
	}
});
