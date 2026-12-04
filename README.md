概览

面向 OpenWrt 的 NF-Deaf TCP 探针，支持针对所选 WAN 接口出站 TCP 流量进行数据包注入、原包延迟、TTL/跳数限制控制以及 TCP 包头标志位扰动实验。

1.核心特性

•	内核层抓包与发包注入：在 NF_INET_POST_ROUTING 钩子上匹配 0xdeaf 标记的 IPv4/IPv6 TCP 报文，支持按标记位域控制重复发包次数（0–7）、原包延迟 Tick 数（0–31）、TTL/跳数限制、翻转 SEQ / ACK_SEQ 最高位以及破坏 TCP 校验和，并通过 debugfs（/sys/kernel/debug/nf_deaf/buf）配置载荷缓冲区。 

•	nftables / fw4 规则动态下发：支持 deaf_v1（0xdeaf）与 dea_fork（0xDEA）两种位域模式，支持按目标 WAN 接口、目标 TCP 端口、最小包长（min_len）、TCP 标志位（syn / psh / all）、作用链（output / forward / both）及每连接仅触发一次（ct mark）生成并清理 inet nf_deaf_tbl 防火墙规则。

•	LuCI Web 界面与预设载荷字典（luci-app-nf-deaf）：提供实时显示内核模块与 nftables 表状态的监控面板、安全基线参数一键回填按钮、中文本地化翻译（zh_Hans），以及可通过 /etc/nf_deaf/payloads.list 扩展的预设载荷字典。 

2.使用说明与注意事项

•	实验性功能提示：本工具用于网络协议与链路行为实验测试；建议从低发包次数与较短延迟起步，逐项调整变量进行观察。 

•	默认安全基线：插件默认处于未启用状态，且目标 WAN 接口留空时不执行规则下发，避免在未明确指定接口时误影响正常流量。 

****************************************************************************************
Overview

An NF-Deaf TCP probe for OpenWrt supporting experimental packet injection, original packet delay, TTL/hop-limit control, and TCP header flag perturbation on outbound TCP traffic across selected WAN interfaces.

1.Key Features

•	Kernel Packet Capture & Injection: Matches IPv4/IPv6 TCP packets marked with 0xdeaf on the NF_INET_POST_ROUTING hook, supporting bitfield-controlled repeat count (0–7), original packet delay ticks (0–31), TTL/hop-limit overrides, high-bit flips on SEQ / ACK_SEQ, and TCP checksum corruption, with payload buffer configuration via debugfs (/sys/kernel/debug/nf_deaf/buf). 

•	Dynamic nftables / fw4 Rule Management: Supports deaf_v1 (0xdeaf) and dea_fork (0xDEA) bitfield modes, generating and cleaning inet nf_deaf_tbl firewall rules by target WAN interface, target TCP port, minimum packet length (min_len), TCP flags (syn / psh / all), hook chain (output / forward / both), and once-per-connection tracking (ct mark).

•	LuCI Web Interface & Payload Presets (luci-app-nf-deaf): Provides a live status panel for the kernel module and nftables table, a one-click safe baseline reset button, Simplified Chinese localization (zh_Hans), and customizable payload presets via /etc/nf_deaf/payloads.list. 

2.Notes & Usage Guidance

•	Experimental Feature Notice: Intended for network protocol and link behavior experimentation; start with low repeat counts and short delays, adjusting variables one by one while observing behavior. 

•	Safe Defaults: Disabled by default and skips rule generation when target WAN interfaces are left empty so normal traffic is not affected until interfaces are explicitly selected. 
