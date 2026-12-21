# 原计划第 10 步 · 双公网 IP 切换预检与回退

> 公开版本对现场地址、MAC 和路径作了匿名化。原始检查点、日志和恢复包由现场所有者单独保存。

预检于 2026-12-21 02:54 UTC 完成，证据使用实验编号 `T15`。所有者已验收 T14。Modem 仍处于路由私网模式。本次只进行了读取、连通性探测和抓包，尚未变更网络配置或开始公网验收。

后续 WAN1 TCP 23 加固及新的只读安全复核见[维护窗口报告](STEP10-PUBLIC-BRIDGE-LIVE-RESULT.md#桥接前管理面复核)。以下表格保留最初预检当时的状态。

## 切换前实测与证据

| 项目 | 结果 |
| --- | --- |
| 管理路径 | 笔记本经 WLAN `192.168.2.20/24` 接入 `192.168.2.1`，有线网卡断开。NX1-T 管理 HTTP 200，Telnet 已登录且验证 root。Modem `10.0.0.1` 的 TCP 80/443 可达。 |
| WAN、DHCP 和 FDB | boot ID `example-boot-id`。WAN1 `nbif1 10.0.0.59/24`，WAN2 `br_wan2 10.0.0.12/32`，两路下一跳 `10.0.0.1`，并行源地址 Ping 各 3/3。WAN1 原厂 MAC `02:00:00:01:00:02` 的 FDB 指向 `nbif1`。`br_wan2` MAC 为 `00:d0:d0:00:00:06`，成员为 `nbif2`，端口为 Bridge port。 |
| WAN2 路由与防火墙 | 新版 DHCP、`19012 → table 102`、`19013 prohibit`、独立防火墙及 `FFESKIP=1` 均读回。Modem LAN 主机 `10.0.0.218` 的 TCP 23、80、443、3517 和 UDP 53 均到达 `br_wan2`。客户端各超时，低端口 TCP、维护端口组、低端口 UDP 的 DROP 计数各增 3、1、1。 |
| WAN1 管理端口 | 从 Modem LAN 主机可对 `10.0.0.59:23` 建立 TCP 连接。TCP 80、443、3517 在同轮探测超时。TCP 23 暴露是公网切换前的阻塞项。 |
| 受影响的在用服务 | 从当前笔记本网络访问 STT 首页和上传 `/health` 均为 HTTPS 200，OpenVPN TCP 29065 握手可达。尚待独立外网验收真实上传、续传与 VPN 登录。旧 LAN 上的 NAS 和 VM、Modem Wi-Fi 及现有端口映射都需纳入窗口影响范围。 |
| 写入日志 | `resume` 返回 `unknown_commands=[]`、`block_write=false`。当前路由模式检查点已导出原厂及新版 DHCP 日志。 |

- 切换前检查点 · 采集日志 · DHCP 附件
- WAN1/WAN2 Modem LAN TCP 探测 · WAN2 五项关联结果 · WAN2 PCAP · 探测日志
- 业务基线 · 上传健康检查 · 现有转发规则 · 业务割接清单

## 维护窗口放行条件

1. 所有者确认日期、开始和结束时间及当地时区，确认允许 NX1-T 和 Modem 下游设备短时断网，并明确授权本次桥接及必要的回退。桥接会关闭运营商网关的路由和内置 Wi-Fi，部分其他服务也可能受影响。按现场设备确认在用服务与停机范围。[Rogers Xfinity 网关桥接操作](https://www.rogers.com/support/internet/turn-bridge-mode-on-or-off-for-your-rogers-xfinity-gateway)
2. 同一窗口内先获准针对 WAN1 加入最小范围的入站保护。重新读取 IPv4/IPv6 监听及入站路径，按 `nbif1` 约束需要保护的本机管理服务，至少解决已实测暴露的 TCP 23。确认 WAN2 既有 INPUT 挂接和 FFESKIP 原样保留。保存规则和计数，复测 Modem LAN 源无法建立 WAN1 管理连接、可信 LAN 的 HTTP 与 Telnet 正常、WAN1 出站及已建立回流正常。通过后才允许接入公网。若存在公网可达的全局 IPv6 或未覆盖的管理监听，先确认防护范围再推进。
3. 现场确认 Modem 型号、管理登录、桥接菜单、当前 Modem 配置和网线端口。准备有线备用管理路径与带独立联网能力的设备。凭据留在本机安全存储。运营商资料给出 `10.0.0.1` 管理入口，桥接下实际端口及管理路径须按当前设备核对。当前 WLAN 到 `10.0.0.1` 的连接只能证明路由模式下 TCP 可达。[Rogers Xfinity 网关桥接操作](https://www.rogers.com/support/internet/turn-bridge-mode-on-or-off-for-your-rogers-xfinity-gateway) · [Rogers Shaw 设备桥接说明](https://www.rogers.com/support/internet/shaw-setup-install/how-to-set-your-wireless-modem-to-bridge-mode)
4. 确认独立于该 Modem 的公网探测端及受控 TCP/UDP 接收端。可用蜂窝数据上的电脑或已授权的外部服务器，先核对该端实际公网出口与日志时间。当前 `nx1t-upstream-test` 位于 Modem 私网，仅作切换前对照。
5. 写入前再次刷取短龄检查点，核对 boot ID、配置指纹、写锁、未知命令、LAN 管理、WAN1 FDB、WAN2 状态、现有防火墙与 FFESKIP。涉及网关操作时，由现场操作者在已授权窗口使用原厂管理页。运营商是否向本账户发放两个公网 IPv4 以桥接后实际 DHCP 租约和外部观测判定。

## 窗口内验证顺序

1. 记录授权、起止时间和回退截止点。先保护并验证 WAN1，再按原厂页面切换 Modem。保持 NX1-T 原 WAN 连接拓扑，记录控制台恢复时间、WAN1 DHCP、LAN/WLAN、管理服务和 WAN1 原厂 FDB。若中断后状态未知，先读回，避免重复切换。
2. WAN1 正常后检查 WAN2 新版 DHCP 实际租约、`br_wan2`、`nbif2` Bridge port、FFESKIP 和独立防火墙。若旧租约超时且证据支持，在已授权窗口内仅按已验收的新版流程触发所需续租或受控恢复。用当前租约核对 WAN1 路由、`table 102`、规则 19012 与 19013。现有 `t09-firewall --status`、`t12-transport` 以私网模式为前提。公网检查应据实读取配置和实施探测。
3. 从两路源地址分别执行 Ping 和受控 TCP/UDP，再双路并发。WAN1 和 WAN2 均须持有彼此不同的全球可路由 IPv4。排除私网、CGNAT、链路本地和保留地址。将 `nbif1`、`br_wan2` 上的请求和响应与外端所见源公网 IPv4 关联，验证两路确有不同公网出口及各自回程。
4. 从独立外部端直连两个 WAN 的公网地址，各验证 TCP 23、80、443、3517 与 UDP 53、3517。将发包时间、五元组、目标 WAN 抓包、外部连接结果和相关 DROP 计数对齐。探测包未到达时记为未验证。确认 LAN 管理继续可用。以 IPv4 为本窗口范围，从租约等待开始就检查 WAN 和 LAN 是否出现全局 IPv6 地址或可用 IPv6 默认路由，发现任一项即停止并回退。
5. 保存切换后检查点、两侧抓包、外部探测日志、哈希和回退时线。窗口开始前与所有者约定验收后保留桥接还是恢复路由模式，默认按本次验证窗口结束前恢复路由模式。生产 DNS、NAS/VM 改址及端口映射另有计划。

## 停止条件与回退

触发条件为管理中断、WAN1 或原厂 FDB 异常、任何已验证的入站泄漏、WAN2 防火墙或 FFESKIP 丢失、无法取得两个合格公网 IPv4、外部证据不足，或到达窗口约定的回退截止点。建议预留至少 10 分钟做回退和业务复查，并在开始前按现场条件确定截止时间。

1. 停止后续写入，保存日志、已知状态和未知命令。由现场操作者进 `10.0.0.1`，在原厂管理页确认当前模式，通过 Bridge Mode Disable 恢复路由模式。若管理路径失效，使用事先准备且经现场确认的有线直连。当设备的管理路径要求独占一个活动 LAN 口时，记录原布线并临时拔下 NX1-T 的 Modem 侧线缆，完成后原样接回。备用电脑可用确认未占用的 `10.0.0.0/24` 静态地址，不设默认网关，并在退出后恢复原网络设置。禁止恢复出厂设置或自动重启。[Rogers Xfinity 网关桥接操作](https://www.rogers.com/support/internet/turn-bridge-mode-on-or-off-for-your-rogers-xfinity-gateway)
2. 验证 Modem 私网、Wi-Fi、原有 DHCP 与转发规则。确认 NX1-T 的 LAN 管理、WAN1 地址和原厂 FDB、源地址绑定出站恢复后，再验证 WAN2。WAN2 若需恢复，按新版 Table 102 手册和现场租约执行，保留独立防火墙及 FFESKIP。`latest_stable` 对应的 Table 12 自动回退只适用于旧版私网实验。诊断快照保留作比较。[新版 Table 102 恢复手册](TABLE102-RECOVERY-RUNBOOK.md)
3. 复查 WAN1/WAN2 私网租约、两路实际出站、LAN 拒绝回落规则、已知 Modem 转发、STT 健康检查和 VPN TCP 29065。如果本窗口增加 WAN1 防护，根据已授权的规则去留处理。已确认为 Modem 路由私网、确须撤除时，只撤本窗口的精确规则，保留原有规则。记录生产业务是否恢复及仍待服务拥有者验证的项目。
