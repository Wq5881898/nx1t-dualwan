# T09 WAN2 独立防火墙实机验收

> 公开版本对现场地址、MAC 和路径作了匿名化。原始检查点、日志和恢复包由现场所有者单独保存。

**Modem 路由私网下的部署与真实上游 IPv4 入站验证通过。** `WAN2_FFESKIP=1`。T06-R2 已由项目所有者验收，本轮获得 T09 部署授权。T10 未启动。

## 实机对照

| 项目 | 结果 |
| --- | --- |
| 环境 | NX1-T boot ID `example-boot-id`。WAN1 `nbif1 10.0.0.59/24`，WAN2 `br_wan2 10.0.0.12/32`，同经 Modem `10.0.0.1`。笔记本继续使用 WLAN `192.168.2.20` 管理 `192.168.2.1`。 |
| 真实上游 | 通过既有 SSH 别名连接 VM `nx1t-upstream-test`。VM 内 `ip route get 10.0.0.12` 指向 `ens3`，源 `10.0.0.218`，目标直接位于 Modem LAN。抓包接口为 `br_wan2`，以实际五元组和目标 MAC `00:d0:d0:00:00:06` 核对入站路径。 |
| TCP 23、80、443、3517 | 部署前四个握手成功。部署后四个新连接各有一个 SYN 抵达 WAN2，均在 1 秒期限内无响应。低端口 TCP DROP 增加 3，管理端口 TCP DROP 增加 1。 |
| UDP 53 | 部署前有效 DNS 查询收到端口不可达。部署后新源端口的 DNS 查询抵达 WAN2，1 秒内无响应，低端口 UDP DROP 增加 1。 |
| FFESKIP | `mangle` 的 PREROUTING 首位按 `-i br_wan2` 跳转，POSTROUTING 首位按 `-o br_wan2` 跳转，私有链执行 `--set-ffeskip 1`。探测窗口入向增加 10，出向增加 3，目标链增加 13。该窗口包括上游入站探测和 WAN2 出站 Ping。全局 `ffe_enable` 与 `hff_enable` 均为 1。 |
| 拓扑与路由 | WAN1 DHCP 为 BOUND。原厂 MAC `02:00:00:01:00:02` 的本地 FDB 指向 `nbif1`。`nbif2` 仍为 WAN2 网桥唯一成员和 Bridge port。旧 DHCP PID 3934 和 `/tmp/wan2-dhcp.sh` 回调保留。`20014 → table 12` 及网关主机路由仍在，table 102 为空。 |
| 管理与双 WAN | LAN Telnet、HTTP、HTTPS 建连检查通过。由 `192.168.2.20` 实际读取路由器首页得到 HTTP 200。从 `10.0.0.59` 和 `10.0.0.12` 经各自出口并行 Ping `1.1.1.1`，分别 3/3。 |
| 规则与文件 | 原厂 IPv4、IPv6 及 ebtables 规则和默认策略前后相同。WAN2 IPv4 INPUT/FORWARD 和 IPv6 INPUT/OUTPUT/FORWARD 跳转、链体和位置完成只读验证。临时 HOLD 无挂载。四个候选与 `reviewed-scripts/SHA256SUMS` 一致，旧运行文件哈希一致。 |

## 执行与复核

1. 在本机执行 `python tools/routerctl.py t09-firewall --mode modem-routed-private --apply`。先核对 `iptables` 与 `ip6tables` 1.4.13、原厂 flock、state、multiport、FFESKIP 帮助和 `bridge-nf-call-*`。记录真实上游部署前对照。取得设备写锁后保存新检查点。
2. `22:14:28.593 UTC` 落盘写入意图。HTTP 仅绑定管理源地址，四个候选放入权限为 0700 的 `/tmp/wan2-reviewed`，逐文件核对字节数、SHA256、LF 和原厂 `/bin/sh -n`。唯一一次防火墙 `apply` 于 `22:14:32.316 UTC` 返回 0。每次写入前后验证同一 boot 和 WAN1 FDB。项目其他候选未启动。
3. `22:15:04.404 UTC` 验证后关闭写事务。写入意图至验证闭环约 35.8 秒。后续执行 `t09-firewall --mode modem-routed-private --status`，同一 boot 下复查哈希、管理路径、WAN1/WAN2 和规则位置通过。`resume` 未发现未知命令，`block_write=false`。
4. 最初一次部署入口未通过 Windows WLAN 检查，按保护条件在写前停止。独立核实 WLAN 网卡与控制源后重走入口，第一次实际写入由随后成功的事务完成。四份临时只读探针日志没有标准 CLI 结束行，`resume` 将其列作未结束日志，已核实其中均无设备写命令。后续只读快照的三张 WAN2 相关规则表与部署后的快照一致。

## 验证边界

验收覆盖当前私网拓扑中新建的真实上游 IPv4 流。IPv6 已核对软件规则和挂载位置，独立 IPv6 上游流量、纯二层旁路和部署前已卸载的流未实测。本轮做了后续只读复查，未观察到原厂防火墙重建事件，重建后规则保留情况待有实际事件时核对。当前防火墙是临时运行状态，重启后需复查。`nx1t-routed-baseline-v1` 继续提供原版双 WAN 私网恢复，恢复后需另行核查 T09 防护。公网切换、持久化和 T10 不在本轮验收范围。

## 原始证据与绝对路径

| 用途 | 路径 |
| --- | --- |
| 本报告 | `workspace\reports\T09-LIVE-RESULT.md` |
| 部署日志 | `workspace\logs\20261220T221344.454983Z-271b1dae.jsonl` |
| 结构化验收 | `workspace\logs\20261220T221344.454983Z-271b1dae.t09-result.json` |
| 部署前抓包 | `workspace\logs\20261220T221344.454983Z-271b1dae.before-firewall.pcap` |
| 部署后抓包 | `workspace\logs\20261220T221344.454983Z-271b1dae.after-firewall.pcap` |
| 写前检查点 | `workspace\checkpoints\20261220T221416.572227Z-f4038fec2f.json` |
| 写后检查点 | `workspace\checkpoints\20261220T221432.886329Z-a6aa4253eb.json` |
| 后续只读复查 | `workspace\logs\20261220T221553.021504Z-aebd76c2.jsonl` |
| 后续复查检查点 | `workspace\checkpoints\20261220T221554.025381Z-0e126aabe2.json` |
| 部署代码 | `workspace\tools\t09_firewall.py` |
| 上游探测与抓包代码 | `workspace\tools\t09_upstream.py` |

原始 DHCP 日志随各检查点落盘至 `checkpoints/artifacts/`，两个上游探测详情在同一日志前缀的 `.upstream.json` 文件。[候选文件指纹](../reviewed-scripts/SHA256SUMS)
