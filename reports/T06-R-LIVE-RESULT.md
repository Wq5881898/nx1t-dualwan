# T06-R2 自动化恢复实机验收

> 公开版本对现场地址、MAC 和路径作了匿名化。原始检查点、日志和恢复包由现场所有者单独保存。

**T06-R2 双 WAN 实机恢复与后置验收通过，提交项目管理者验收。** 实际重启后，以 `nx1t-routed-baseline-v1` 恢复 Modem 路由私网下的 WAN2，核实 table 12、priority 20014 和两个独立源地址的并行通信。首次自动验收遇到采样过渡，原执行返回码为 125，随后通过独立只读复核闭环。本轮涉及人工将笔记本切回管理 WLAN，Telnet 原厂 CGI 自动化未在实机验证。验收范围为 T06-R2。

## 重启前证据

| 检查项 | 实测 |
| --- | --- |
| 笔记本与管理路径 | Intel Wi‑Fi WLAN，Windows 接口索引 15，管理源 `192.168.2.20`，使用直连路由 `192.168.2.0/24` 到 `192.168.2.1`。管理 ICMP、TCP 23/80/443 探测通过。 |
| Modem 路由私网 | WAN1 为 `nbif1 10.0.0.59/24`，WAN2 为 `br_wan2 10.0.0.12/32`，共享 Modem 网关 `10.0.0.1`。WAN1 邻居项对应既有上游 MAC `02:00:00:01:00:01`。两条源路由各走对应接口。 |
| LAN、FDB 与 DHCP | LAN `br0 192.168.2.1/24`。原厂 MAC 本地 FDB 项归 `nbif1`，其内置 DHCP 实例为 `BOUND`，服务器 `10.0.0.1`，租期 172800 秒。WAN2 专用 MAC `00:d0:d0:00:00:06`，唯一成员 `nbif2`，驱动报告 Bridge port。旧 DHCP PID 2924，实际回调 `/tmp/wan2-dhcp.sh`，租约与表 12、规则 20014 一致。 |
| 业务探测 | 两个源地址分别及同时 Ping `1.1.1.1` 均为 3/3。另用原厂 `ping` 在不依赖临时 BusyBox 的路径上验证 WAN1，亦为 3/3。 |
| 稳定版本 | `nx1t-routed-baseline-v1` 三个归档文件的大小和 SHA256 与固定清单、重启前设备指纹一致。原厂 `reboot`、`wget`、`wc` 和本机独立 SHA256 均已核实。 |
| 运行日志 | 项目临时日志 `/tmp/wan2-dhcp.log` 已逐字节下载，共 218 字节，SHA256 为 `eda5ccd41fee9891ce5ed58d30af0bbce861e042516f7ab1362244565e83fc40`。完整库存和 DHCP 状态在检查点与基线日志中。 |
| boot 与未决写入 | 当前 boot ID 为 `example-boot-id`。`resume` 检查无未决写命令，稳定参考有效。 |

准备阶段确认 BusyBox 1.35 根据可执行文件 basename 选择 applet。恢复工具现在以原文件名暂存 BusyBox，使冷启动后第一次原子发布可以调用 `ln -T`。发布后再次读取长度和 SHA256。桥创建、设置 MAC、绑定端口和启用两个接口时分别检查 WAN1 FDB。归档和候选文件均沿用原始字节。[BusyBox 1.35 源码](https://github.com/mirror/busybox/blob/1_35_stable/libbb/appletlib.c)

单次提交、EOF、监测、原厂 DHCP 状态核验、BusyBox 暂存和复核的 28 项本地回归均通过。

## 授权后的计划

1. 验证 live boot 与上述参考一致并重新保存授权前检查点。记录唯一 reboot 事务和传输提交，仅发送一次正常 `reboot`。本机记录 Telnet EOF、WLAN、管理 IP 和 TCP 23/80/443 各状态。
2. 重新登录后保存原厂冷启动检查点。核实新 boot、WAN1 DHCP 与源地址连通、LAN/WLAN、主 FDB、空的旧项目 table 12/20014，以及项目网桥、临时文件和 DHCP 进程消失。Telnet 未开启时由所有者沿用人工 CGI 路径或单独授权。
3. 使用实测新 boot 进入只读 `recover --plan`。只有计划达到 `ready` 才申请同一 boot 和摘要的一次恢复授权。
4. 经授权安装缺失的三个稳定文件并校验。重建项目网桥，确认 `nbif2` 为 Bridge port 后才启用，验证真实 DHCP 租约与旧策略。保存最终检查点、并行双源 Ping、健康计划和 `resume` 证据。

## 重启与工作站网络

| 事件 | 埃德蒙顿时间与结果 |
| --- | --- |
| 重启确认 | 16:18:10.442 发起确认，16:24:13.787 记录所有者授权，等待 363.345 秒。 |
| 传输提交 | 16:24:54.029。唯一写入命令在核对旧 boot ID 后执行普通 `reboot`，记录退出码 0。 |
| 原 Telnet EOF | 16:24:54.099。距传输提交 0.070 秒。 |
| 管理端口不可达 | 16:25:07.283 的样本中，管理 IP 未回复，TCP 23/80/443 均超时。 |
| 工作站切换网络 | 16:25:17.833 首次观测到源地址 `10.0.0.190`，丢失 `192.168.2.0/24` 管理路径。Windows `ipconfig` 确认 WLAN 主网关为 `10.0.0.1`，已通知所有者切回 NX1-T。 |
| 监测窗口结束 | 16:27:59.426，距提交约 185.4 秒。工作站仍在 `10.0.0.190`，记录 `management_recovery_unverified`。此次未观测到目标 WLAN、管理 IP、Web 或 Telnet 恢复。 |
| 所有者切回 WLAN | 16:29:33.181 完成确认，距提交约 279.2 秒，包含工作站切网和人工切回。WLAN 恢复为 `192.168.2.20`，管理地址 `192.168.2.1` 响应 ICMP，TCP 80/443 开放。路由器开始响应的精确时刻未能在其他 WLAN 上测得。 |
| 原厂 Telnet | 同批快查超时，随后 16:29:53.006 经同一源地址和较长 TCP 探测明确返回 WinError 10061。已请所有者按历史流程开启原厂 Telnet。 |
| 后续端口复查 | 笔记本从 `192.168.2.20` 成功连接 `192.168.2.1:23`。所有者确认 CGI 成功提示为 `Open telnet successfully!`。该步骤和三个口令的用途已写入恢复流程。 |

单次重启记录的退出码为 0。原厂冷启动检查点已验证重启后置条件，以单独回执关闭重启的待复核事务。

| 重启证据 | 实际绝对路径 |
| --- | --- |
| 所有者授权回执 | `workspace\recovery\T06-R2-reboot-approval.json` |
| 授权后新鲜检查点 | `workspace\checkpoints\20261124T232442.481789Z-dec9faeeaf.json` |
| 重启命令及网络监测 | `workspace\logs\20261124T232437.746587Z-0897a6b7.jsonl` |
| 单次提交记录 | `workspace\recovery\T06-R2-reboot.json` |
| WLAN 人工介入通知记录 | `workspace\recovery\T06-R2-wlan-handoff.json` |
| 原 WLAN、管理 IP 和 Web 复联证据 | `workspace\recovery\T06-R2-wlan-return-232933181.json` |
| Telnet 端口确认 | `workspace\recovery\T06-R2-telnet-listener-232953006.json` |
| 等待手动启用的监测结果 | `workspace\recovery\T06-R2-telnet-watch-233126580.json` |

## 原厂冷启动与恢复计划

| 验收项 | 实测 |
| --- | --- |
| 新 boot | `example-boot-id`。通过 `/proc/uptime` 与本机采样时间估算，内核约在 16:25:04.2 启动，距提交约 10.2 秒。 |
| 管理与 Telnet | 16:39:44.484 有时间戳的复查确认原 WLAN、管理 IP、TCP 23/80/443 均可用。16:39:45.994 自动登录并验证 UID 0。TCP 23 确切开放时刻未观测到。 |
| 原厂 WAN1 | `nbif1 10.0.0.59/24`，原厂 DHCP 为 `BOUND`，DHCP 服务器和网关均为 `10.0.0.1`，租期 172800 秒。FDB 中原厂 MAC `02:00:00:01:00:02` 的本地项归 `nbif1`。由 `10.0.0.59` 经 `nbif1` 的互联网 Ping 为 3/3，完成采样于 16:39:54.587。 |
| 旧项目清空 | `br_wan2` 消失，`nbif2` 为 DOWN、Route port。三个稳定文件与旧 PID、租约、日志均消失，WAN2 DHCP 客户端不存在。table 12 为空，项目 priority 20014 消失，原厂 20015/20016 保留。 |
| 只读恢复计划 | 16:40:31.576 得到 `ready`、`new_boot` 和模式 `modem-routed-private`。自动化计划生成耗时 10.147 秒。计划依次安装归档中的三个文件，重建旧版 WAN2，再核验双 WAN。 |
| 计划绑定 | 参考 `20261124T232442.481789Z-dec9faeeaf`，现场观察 `20261124T234022.614047Z-2cd6faccf3`。摘要 `294756f7aca9b579fe96c479f38aa3ceae31bf63faab8839a5c5de5b8cd8862d`。 |

原厂 WAN1 和 Telnet 的首次有时间戳验证包含工作站切回及等待过程。实际服务最早恢复时刻在监测盲区内。

| 冷启动证据 | 实际绝对路径 |
| --- | --- |
| 管理复查 | `workspace\recovery\T06-R2-management-check-233944484.json` |
| 原厂检查点 | `workspace\checkpoints\20261124T233946.080308Z-23d6136ab4.json` |
| 原厂原始日志 | `workspace\logs\20261124T233945.129168Z-cb4ca947.jsonl` |
| 重启后置条件回执 | `workspace\checkpoints\reconciliations\e2ed9bea480c90cbf4e8192cf3eb.json` |
| 只读计划检查点 | `workspace\checkpoints\20261124T234022.614047Z-2cd6faccf3.json` |
| 只读计划原始日志 | `workspace\logs\20261124T234021.428837Z-c8794769.jsonl` |
| 计划与确认时间 | `workspace\recovery\T06-R2-recover-plan.json` |

## WAN2 恢复与后置验收

16:43:40.781 记录所有者对上述 boot 和摘要的恢复授权。工具取得设备锁并保存新鲜检查点，然后依次安装并校验三个稳定文件。一次 WAN2 启动操作创建网桥、设置 MAC、绑定 `nbif2`、核实 Bridge port、启用端口和网桥，逐步检查 WAN1 FDB。四个操作均返回，10 条远程写命令各有一次发送和退出码 0。优先级 20014 由原版 DHCP 回调根据实际租约建立。

| 验收项 | 实测 |
| --- | --- |
| WAN1 | 原厂 DHCP 仍为 `BOUND`，`nbif1 10.0.0.59/24`，经 `10.0.0.1`。查询 `1.1.1.1` 的源路由选 `nbif1`，独立和并行 Ping 各为 3/3。 |
| LAN、WLAN 和管理 | `br0 192.168.2.1/24` 和成员列表与冷启动基线一致。Windows 的 WLAN 索引 15 为 Native 802.11、Connected、Up，使用 `192.168.2.20/24` 及同网段直连路由。管理地址响应 ICMP，TCP 23/80/443 全部开放，Telnet 验证 UID 0。 |
| WAN2 网桥与 DHCP | `br_wan2` 为 UP，MAC `00:d0:d0:00:00:06`，唯一成员 `nbif2` 且为 Bridge port。DHCP 实例 PID 3934，已核实实际回调与进程身份。DHCP 日志记录从 `10.0.0.1` 取得 `10.0.0.12`，租期 172800 秒，租约状态为 `10.0.0.12 10.0.0.1`。 |
| WAN2 策略 | `20014: from 10.0.0.12 lookup 12`。表 12 有 `default via 10.0.0.1 dev br_wan2 onlink` 和 `10.0.0.1 dev br_wan2 scope link src 10.0.0.12`。查询 `1.1.1.1` 的源路由选 `br_wan2`，独立和并行 Ping 各为 3/3。表 102 为空，规则中无 19012/19013。 |
| 同时通信 | 两个独立 Telnet 会话的探测分别在 18:14:54.241 和 18:14:54.244 开始，执行窗口重叠 2.090 秒，两路均收到 3/3。 |
| 版本完整性 | 三个远端文件的大小和 SHA256 与归档一致。归档和本地候选 SHA256 均通过检查。 |
| 原厂规则及 FDB | IPv4/IPv6 filter、NAT、mangle 与冷启动快照一致，ebtables 的规则正文一致。表 11、main、252 一致。策略规则的唯一新增项为项目 20014，原厂 20015/20016 等保留。主 MAC 本地条目继续指向 `nbif1`，项目 MAC 指向 `nbif2`。 |
| 检查点和恢复决策 | 最终检查点为 `20261125T011608.694209Z-29dd0e7642`，`complete=true` 且 `stable_reference=true`。实机 `recover --plan` 返回 `healthy`、`same_boot`、`actions=[]`。 |
| 任务进度 | `resume` 找到最终稳定检查点与重启、恢复两笔事务的复核回执。无待复核事务、未知命令或损坏检查点，`block_write=false`。 |

| 安装文件 | 字节数 | 实机读回 SHA256 |
| --- | ---: | --- |
| `/tmp/busybox-arm-softfloat` | 1853924 | `98fb02116495550c10073f3b793ca84cdbafb65b1bba0ae3f76f3105f4f85572` |
| `/tmp/wan2-dhcp.sh` | 1419 | `1e026aacad3aa7ae70ef3a36391cd12ee41e5d59327ed27748a0fdd435e5eac2` |
| `/tmp/wan2-start.sh` | 3213 | `04d034abc7557a7b4b31807ce5c5a40353fedafdcc621a3585615bbaa5f30d8e` |

## 异常、处置和人工介入

- 首次 `recover --apply` 的恢复动作和文件校验都成功。后置检查点的起末采样跨过 `br_wan2` 从 operstate DOWN 到 UP，工具按一致性规则以 125 退出。随后独立只读采样确认接口已稳定，并以实测租约、规则、流量和全部写命令结果生成复核回执。继续执行的实机命令均为只读。
- 首次同终端并行 Ping 的两份原始统计均为 3/3，输出交错导致解析失败。改为两个独立 root Telnet 会话，分别记录实际出口和返回，实机复测通过。
- 后置联合探测的 Windows WLAN 查询单次超时，ICMP 及三个 TCP 端口当时均可用。独立的 `Get-NetAdapter`、`ipconfig` 和路由表确认 WLAN 索引 15 已连接及管理 IPv4 直达。
- 本地修正启动后的验收逻辑。只在同一 boot、WAN1/FDB 通过且变化限于预期 WAN2 过渡时，追加有上限的只读采样。30 项回归测试通过，包含真实过渡检查点形态。修正后的完整写入流程未再次发起实机。
- 本次由所有者完成工作站切回，重启和执行恢复均分别授权。Telnet 23 在重启后曾关闭，后续观察到开放。CGI 及成功提示已录入恢复流程，首次开放的确切时间与本轮 CGI 请求未由工具捕获。

## 恢复耗时

以下时刻为 2026-11-24 埃德蒙顿时间（UTC−07:00）。首次可核实的时刻包含观察间隔，控制通道不可达期间无法测出各服务实际最早恢复时刻。

| 阶段 | 耗时与区间 |
| --- | --- |
| 重启与网络 | `reboot` 到旧 Telnet EOF 为 0.070 秒。内核 boot 估算距提交约 10.2 秒。人工切回后首次确认 WLAN、管理地址和 Web 可达距提交 4 分 39.152 秒。 |
| 原厂 WAN1 恢复 | 从重启提交到首次确认原厂 DHCP、主 FDB、源路由和 WAN1 Ping 通过为 15 分 0.558 秒，含工作站切回及 Telnet 等待。 |
| Telnet 恢复 | 从重启提交到记录 TCP 23 开放为 14 分 50.455 秒，验证 UID 0 为 14 分 51.965 秒。 |
| 只读恢复计划 | 10.147 秒，含登录和完整现场采集。 |
| 文件上传与核验 | BusyBox 1.237 秒，DHCP 回调 0.428 秒，启动脚本 0.434 秒。三项操作合计 2.099 秒，含逐项重新采集检查点的区间为 20.278 秒。 |
| WAN2 DHCP 和路由 | 启动操作 0.425 秒。从准备启动到首次取到真实租约 1.235 秒，读到完整表 12 为 2.353 秒。 |
| 双 WAN 业务 | 初次分别确认两路源绑定 3/3 为 16:44:37.940，距重启提交 19 分 43.911 秒。独立并行复测耗时 2.110 秒。 |
| 首次恢复命令耗时 | `recover --apply` 自启动至退出 51.559 秒，含多轮检查点，最后退出码 125。 |
| 授权等待 | 重启确认 363.345 秒，恢复写入确认 152.684 秒。两项合计 8 分 36.029 秒。 |
| 总验收墙钟 | 从重启提交到最终健康计划完成为 1 小时 51 分 26.384 秒，包含人工复联、恢复授权，以及首次工具退出到恢复后完整检查点开始之间的约 1 小时 27 分 22 秒。本机在 16:44:37.940 已首次记录双 WAN 业务恢复。 |

## 恢复阶段证据绝对路径

| 证据 | 实际绝对路径 |
| --- | --- |
| 所有者恢复授权 | `workspace\recovery\T06-R2-recover-approval.json` |
| 完整执行日志 | `workspace\logs\20261124T234346.879076Z-d6fa2dcf.jsonl` |
| 安装前检查点 | `workspace\checkpoints\20261124T234347.975250Z-d6b5cecd46.json` |
| 安装 BusyBox 后检查点 | `workspace\checkpoints\20261124T234358.278343Z-2aa84e74d3.json` |
| 安装回调后检查点 | `workspace\checkpoints\20261124T234407.832852Z-f71ea49134.json` |
| 启动前检查点 | `workspace\checkpoints\20261124T234417.318414Z-86b48fd355.json` |
| 跨状态变化的首份检查点 | `workspace\checkpoints\20261124T234426.671343Z-3c541cf052.json` |
| 独立验证检查点 | `workspace\checkpoints\20261125T011200.076565Z-43b63a2bb8.json` |
| 独立验证日志 | `workspace\logs\20261125T011159.059485Z-acc3f9ce.jsonl` |
| 首次交错的并行探测日志 | `workspace\logs\20261125T011239.982788Z-80f40e72.jsonl` |
| 双会话并行探测原文 | `workspace\logs\20261125T011452.372914Z-af36e2b0.jsonl` |
| 恢复复核回执 | `workspace\checkpoints\reconciliations\42b9a668b10d957dc919202e8237.json` |
| 恢复验证与并行区间 | `workspace\recovery\T06-R2-restore-verification.json` |
| 最终健康计划原文 | `workspace\logs\20261125T011607.527047Z-5e4408f2.jsonl` |
| 最终稳定检查点 | `workspace\checkpoints\20261125T011608.694209Z-29dd0e7642.json` |
| 恢复后 DHCP 原始日志 | `workspace\checkpoints\artifacts\20261125T011608.694209Z-29dd0e7642\tmp__wan2-dhcp.log` |
| 最终 resume 输出 | `workspace\recovery\T06-R2-final-resume.json` |
| 管理 ICMP 和 TCP 探测 | `workspace\recovery\T06-R2-final-management-9b4c6990.json` |
| Windows WLAN 独立对照 | `workspace\recovery\T06-R2-final-wlan-adapter.json`、`workspace\logs\T06-R2-final-ipconfig.txt`、`workspace\logs\T06-R2-final-management-route.txt` |
| 本地修正的 30 项回归 | `workspace\logs\T06-R2-readback-regression.txt` |

## 准备阶段证据绝对路径

| 项目 | 文件 |
| --- | --- |
| 全量重启前检查点 | `workspace\checkpoints\20261124T231003.808004Z-d5d681b6a2.json` |
| 检查点原始 Telnet 日志 | `workspace\logs\20261124T231002.868471Z-8b4ef485.jsonl` |
| DHCP 原始日志 | `workspace\checkpoints\artifacts\20261124T231003.808004Z-d5d681b6a2\tmp__wan2-dhcp.log` |
| 管理和冷启动依赖 | `workspace\logs\20261124T231450.868220Z-eb93197c.jsonl` |
| WAN1 原厂 DHCP | `workspace\logs\20261124T231946.501151Z-acb72ab7.jsonl` |
| 双源并行探测 | `workspace\logs\20261124T231701.534445Z-8d2d3ea3.jsonl` |
| 本地回归日志 | `workspace\logs\T06-R2-local-tests.txt` |
| 验收工具 | `workspace\tools\live_acceptance.py` |
| 验收回归 | `workspace\tests\test_live_acceptance.py` |
| 重启确认申请时间与绑定 | `workspace\recovery\T06-R2-reboot-approval-request.json` |
| 稳定版目录 | `workspace\recovery\releases\nx1t-routed-baseline-v1` |
