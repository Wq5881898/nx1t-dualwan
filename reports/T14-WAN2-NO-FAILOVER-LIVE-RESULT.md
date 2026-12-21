# T14 WAN2 断线防回落及恢复实机验收

> 公开版本对现场地址、MAC 和路径作了匿名化。原始检查点、日志和恢复包由现场所有者单独保存。

**实机验证通过，提交项目所有者验收。** T13 已验收。本轮保持 Modem 路由私网、WAN2 原有防火墙和 `FFESKIP=1`。以候选脚本撤下 WAN2 DHCP、地址和 table 102 路由，模拟三层断线，保留 `br_wan2` 和成员 `nbif2`。指定 LAN 流量在断线期间被拒绝，独立的 WAN1 流量仍通过。WAN2 已恢复，临时测试规则已逐条撤除。

## 真实报文与恢复结果

| 阶段 | 实机证据 |
| --- | --- |
| 断线前 | 笔记本 `192.168.2.20` 到 `1.0.0.1:53` 的试验 TCP、UDP 流在 `br_wan2` 出站，实际 SNAT 到 `10.0.0.12`，回包从同一 WAN 进入并反向 NAT 到笔记本。TCP 3/3、UDP 3/3。 |
| WAN2 断线 | 旧 DHCP 退出，WAN2 地址、租约、19012/19013 和 table 102 路由清空。保留临时 19014 查表和 19015 `prohibit`，指定源／目的的路由查询返回 `RTNETLINK answers: Permission denied`，退出码 2。 |
| 防泄漏抓包 | `br0` 抓到指定试验的 4 个 TCP SYN 和 3 个独立 UDP 查询。`nbif1` 和 `br_wan2` 各捕获 0 个匹配报文。客户端 TCP 建连及 UDP 接收均超时。使用的是新建测试流。 |
| WAN1 同窗口对照 | 在 WAN2 仍停止期间，另一组流量从同一笔记本经 `nbif1`、原厂 NAT `10.0.0.59` 到 `1.1.1.1:53`，TCP 3/3、UDP 3/3，抓包确认回程对称。WAN1 DHCP 与原厂 FDB 核对通过。 |
| WAN2 恢复 | 新 DHCP PID `14641` 从 `10.0.0.1` 取得 `10.0.0.12/32`，生成新代次。table 102 的两条 `proto 242` 路由、19012 `lookup 102` 和 19013 `prohibit` 恢复。笔记本到 `1.0.0.1:53` 的新 TCP、UDP 流实际经 `br_wan2`、SNAT `10.0.0.12` 且同路回程，TCP 3/3、UDP 3/3。 |
| 撤除后 | mangle、NAT、filter、RPDB 和转发开关与基线对照一致。WAN2 候选 `status` 通过，最终双 WAN 并行源绑定 Ping 各 3/3，管理页 HTTP 200。`resume` 为 `block_write=false`，无未知命令。 |

验证范围是本轮源／目的策略指定的新建 IPv4 TCP、UDP 流和 WAN2 三层路由撤销。物理链路中断与既有卸载连接属其他情形。本轮止于 T14。

## 续跑与证据

1. 首次 `stop` 已令旧 DHCP PID `2166` 退出，回调随后因 T14 的临时 19014 额外引用 table 102 而拒绝清理。通过单独只读检查点核实旧租约、路由和归属未变，且没有未完成的租约事务。逐项对照后完成已知的剩余清理，未再次向旧 PID 发信号。
2. DHCP 清理和启动期间暂时撤下外部查表规则 19014，始终保留 19015。断线实验开始前重挂 19014，形成空表查找失败后由 19015 拒绝的实际路径。`01:44:08 UTC` 确认内核拒绝该路由。单次 `start` 在 `01:44:50 UTC` 返回成功并记录新租约。
3. 恢复后重挂 19014 以完成 LAN 实流抓包，候选脚本 `status` 再次拒绝额外引用。分别用重挂前后的封存快照核对新进程及 table 102，经复核继续抓包和清除临时规则。没有再次启动 DHCP。撤除后候选 `status` 正常。

| 用途 | 绝对路径 |
| --- | --- |
| 本报告 | `workspace\reports\T14-WAN2-NO-FAILOVER-LIVE-RESULT.md` |
| 初次执行日志 | `workspace\logs\20261221T003920.932451Z-cd939095.jsonl` |
| 清理租约、断线验证及恢复日志 | `workspace\logs\20261221T014321.275916Z-cf24ed0d.jsonl` |
| 恢复后实流与最终清理日志 | `workspace\logs\20261221T014731.529248Z-9a11bad2.jsonl` |
| 完整结构化结果及抓包索引 | `workspace\logs\20261221T014731.529248Z-9a11bad2.t14-result.json` |
| 临时规则及精确删除命令 | `workspace\logs\20261221T014321.275916Z-cf24ed0d.t14-plan.json` |
| 断线三接口抓包索引及客户端结果 | `workspace\logs\20261221T014321.275916Z-cf24ed0d.t14-wan2-stopped.json` |
| 断线时检查点 | `workspace\checkpoints\20261221T014357.967085Z-2d6906a9a4.json` |
| 最终检查点 | `workspace\checkpoints\20261221T014810.103969Z-16afa5e83d.json` |
| 首次部分停止的复核回执 | `workspace\checkpoints\reconciliations\de069b02c6515210866c2454.json` |
| 恢复状态检查的复核回执 | `workspace\checkpoints\reconciliations\c57cfcccbbfc68ff33f9a492.json` |
| 执行工具 | `workspace\tools\t14_no_failover.py` |
