# T13 LAN 客户端策略路由与 NAT 实机验收

> 公开版本对现场地址、MAC 和路径作了匿名化。原始检查点、日志和恢复包由现场所有者单独保存。

**2026-12-20 实机验证通过，提交项目所有者验收。** T12 已由所有者验收。本轮使用真实 LAN 客户端 `192.168.2.20` 经 NX1-T 转发。Modem 保持路由私网，T09 WAN2 独立防火墙及 `FFESKIP=1` 保持。临时测试规则已逐条撤除并完成复查。全程同一 boot，最终验证于 `23:08:27 UTC` 完成。

## 流量与四段证据

笔记本在 WLAN 上从 `192.168.2.20` 发起实际 TCP、UDP DNS 查询。每条流核对 `br0` 入站原始请求、预期 WAN 出站 SNAT、同一 WAN 的回包和 `br0` 上反向转换后的回包，依据为五元组、DNS 事务 ID 和接口 MAC。每轮同时在 `br0`、`nbif1` 和 `br_wan2` 抓包，选定流量只在其预期 WAN 出现。

| 路径 | 测试目标 | 实际出接口及 NX1-T SNAT | 回程 | 应用应答 |
| --- | --- | --- | --- | --- |
| WAN1 | `1.1.1.1:53` | `nbif1`，`192.168.2.20` 转为 `10.0.0.59`。实际源端口 TCP 26872、UDP 25660。 | 回包经 `nbif1` 到 `10.0.0.59`，反向 NAT 后经 `br0` 交付 `192.168.2.20`。 | TCP 3/3，UDP 3/3 |
| WAN2 | `1.0.0.1:53` | `br_wan2`，`192.168.2.20` 转为 `10.0.0.12`。实际源端口 TCP 27372、UDP 28788。 | 回包经 `br_wan2` 到 `10.0.0.12`，通过既有 WAN2 ESTABLISHED 转发路径并反向 NAT，经 `br0` 交付 `192.168.2.20`。 | TCP 3/3，UDP 3/3 |

两个 WAN 的网关仍为 `10.0.0.1`。这轮验证 NX1-T 上的源 NAT 与既有连接回程，Modem 外侧的公网映射、主动公网入站及断线防泄漏不在本轮范围。[公共 DNS 测试地址](https://developers.cloudflare.com/1.1.1.1/ip-addresses/)

## 策略、首轮异常和恢复检查

- WAN1 只在指定 LAN 源、DNS 目标和试验 TCP/UDP 源端口上设置 `0xb`，选用原厂 table 11 及 `wansrcnat` 的 `MASQUERADE`。为可观察性，仅对两条 WAN1 测试流增加临时 FFESKIP，原厂规则和 WAN2 的两处 FFESKIP 挂载保留。
- 首轮 WAN2 采用 `0x200/0x200` 与 `iif br0` 的带标记策略。模拟路由查询指向 `br_wan2`，实际 LAN 报文和 NAT 后的包均在 `nbif1` 捕获，SNAT 地址为 `10.0.0.59`，WAN2 测试 MASQUERADE 计数为 0。首轮按失败归档并撤除规则。该组合为何在实流中未选中，尚未独立确证。
- 复测改用直接的源／目的策略。19014 只匹配 `192.168.2.20/32 → 1.0.0.1/32` 并查 table 102，19015 为同范围的 `prohibit` 护栏；只对两条选定测试流设置 `-o br_wan2` 的 MASQUERADE。TCP 和 UDP 的 WAN2 NAT 规则各命中 1 个新流。同一窗口内既有 WAN2 ESTABLISHED 转发和 FFESKIP 目标计数分别增加 10 和 21。
- 测试前后三个接口的 forwarding 都为 1，`net.ipv4.ip_forward` 为 0，本轮未写这些 sysctl。逐条移除临时标记、NAT、FFESKIP 和 19014/19015 后，mangle、NAT、filter 与 RPDB 对照基线一致。WAN2 的 DHCP、table 102 和 19012/19013 保留，WAN1 原厂 FDB 不变。两 WAN 并行源绑定 Ping 各 3/3，LAN 管理 HTTP 200。[Linux 4.1 入接口转发检查](https://github.com/torvalds/linux/blob/v4.1/net/ipv4/route.c#L1628-L1643) · [IP 规则选择器](https://man7.org/linux/man-pages/man8/ip-rule.8.html)

## 实际绝对路径

| 用途 | 路径 |
| --- | --- |
| 本报告 | `workspace\reports\T13-LAN-NAT-LIVE-RESULT.md` |
| 首轮偏离 WAN2 的原始结果 | `workspace\logs\20261220T230357.609606Z-cf0ad449.t13-result.json` |
| 复测主日志 | `workspace\logs\20261220T230705.937414Z-61c351d0.jsonl` |
| 复测结构化结果和六份 PCAP 索引 | `workspace\logs\20261220T230705.937414Z-61c351d0.t13-result.json` |
| 临时规则及逐条删除命令 | `workspace\logs\20261220T230705.937414Z-61c351d0.t13-plan.json` |
| 写前检查点 | `workspace\checkpoints\20261220T230714.365665Z-49b4429244.json` |
| 撤除前检查点 | `workspace\checkpoints\20261220T230757.585268Z-95133900d3.json` |
| 撤除后最终检查点 | `workspace\checkpoints\20261220T230812.517476Z-7f8c5a3d4b.json` |
| 执行代码 | `workspace\tools\t13_lan_nat.py` |

复测执行 `python tools/routerctl.py t13-lan-nat --mode modem-routed-private --reference 20261220T225456.420261Z-f0b62491cb --direct-policy --apply`，退出 0。后续阶段未启动。
