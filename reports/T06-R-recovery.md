# T06-R 检查点与故障恢复

> 公开版本对现场地址、MAC 和路径作了匿名化。原始检查点、日志和恢复包由现场所有者单独保存。

**本地实现、模拟验收和实机只读对照完成。实机恢复验收待授权。** 本轮四次实机采集均通过现有 Telnet、`su` 和 UID 0 验证。最终只读恢复计划输出 `healthy`、`same_boot`、空动作列表。重启、恢复写入和开机后的 Telnet CGI 属于后续实机验收。最终只读恢复日志 · 最终观察检查点

## 使用方式

在 `workspace` 运行以下入口。工具由隐藏提示或当前进程环境取得凭据。

```powershell
.\.venv\Scripts\python.exe tools/routerctl.py baseline
.\.venv\Scripts\python.exe tools/routerctl.py checkpoint --experiment T09 --stage pre-change --plan "记录本次已授权动作" --rollback "记录停止条件和核查步骤"
.\.venv\Scripts\python.exe tools/routerctl.py recover --plan
.\.venv\Scripts\python.exe tools/routerctl.py resume
```

`checkpoint --artifact` 可重复指定已完成的取证文件。支持 `/tmp`、`/tmp/wan2-reviewed` 或 `/var/log` 中的普通文件，每文件上限 16 MiB。阶段快照会及时下载符合项目命名的 DHCP、诊断、抓包文件并核对前后指纹。持续写入的 DHCP 日志先保存已得到的脱敏文本，待文件稳定后补取原始字节。保存 pcap 前请使用针对实验的采集过滤条件，避开管理凭据流量。工具拒绝保存匹配当前明文或常见 URL 编码口令的下载内容。

经设备所有者确认新 boot 的当前 Modem 路由模式后，可用 `recover --plan --mode modem-routed-private --reference <稳定检查点ID>` 判断是否进入 `ready`。授权必须针对本次 boot 和计划摘要。获得授权后，才可在同一模式和参考点执行 `recover --apply --reference <ID> --mode modem-routed-private --confirm-boot <boot_id> --confirm-plan <digest>`，工具会在锁内重新采集。

若进程中断，`resume` 离线展示最近检查点、稳定参考、损坏的文件、未完成任务、命令与计划。检查原始输出并采集新快照后，所有者可用 `resume --reconcile <操作ID> --observation <新检查点ID> --confirm-reviewed` 记录对已观察实际效果的确认。原始命令继续保留未知结果。关闭这类阻断不会使旧命令进入执行队列。

## 数据格式

| 位置 | 内容与校验 |
| --- | --- |
| `checkpoints/<ID>.json` | 封装 `schema: nx1t-checkpoint/1`、`sha256`、`data`。指纹覆盖排序、紧凑化的 UTF-8 JSON 数据。先写同卷暂存文件并刷新，再以硬链接原子发布。命名含 UTC 与随机值，旧快照保留。 |
| `data` 元数据 | 实验、阶段、UTC 起止、设备/管理源、日志路径、计划、回退方法、稳定版标识、`complete`、`stable_reference`。命令或会话异常时保留部分证据。首尾复核 boot、接口、IPv4、网桥、RPDB 与主 FDB。 |
| `data.queries` | 实际命令或固定观测键映射到 `{rc, output, utc}`。含 uptime、boot ID、MAC/桥成员、全部 IPv4/IPv6 路由、策略、防火墙、DHCP 文件/进程/租约、原版及候选 SHA256、监听和两路业务探测。 |
| `data.artifacts` | 路由器源路径、本地路径、传输模式、字节数及 SHA256。DHCP 文本、二进制归档各自有证据。 |
| `logs/*.jsonl` | 每条命令落盘准备事件，发送后保存确定结果或 `outcome=unknown`。每条事件 `flush + fsync`。写入附检查点 ID 和操作 ID。密码不进入日志或检查点。 |
| `checkpoints/reconciliations/` | 所有者复核回执，绑定旧日志 SHA256 及更晚的完整检查点。旧日志仍可对照。 |
| `recovery/releases/<版本>` | 本地固定版本、`SHA256SUMS`、适用模式和实机验收来源。诊断输出和回退说明保留为数据。可执行动作只来自代码内已识别的项目恢复适配器。 |

当项目实机验收通过并有完整检查点、报告及与设备一致的每个候选文件 SHA256 时，`routerctl archive-release` 可显式归档该版本。新版本恢复适配器需要与实际模式一起验收。唯一当前稳定版为 `nx1t-routed-baseline-v1`，适用于 Modem 路由私网。

## 恢复判断

| 观测 | 决策 |
| --- | --- |
| 工作站缺少管理路由 | 记录 WLAN 或管理网断开，先恢复本地路径。 |
| 管理路径在，TCP/23 拒绝或超时 | 对照 TCP/80 可达状态。HTTP 端口可达时检查 Telnet 是否启用，单凭端口关闭无法判定新 boot。 |
| 原 Telnet EOF，新独立 root 成功 | 记录普通会话丢失。获取新 boot、接口、FDB 和实际业务证据。 |
| TCP/23 连通但缺少结束标记或 root 校验 | 区分已证实迟到、命令未完成、Shell 或会话限制未知。保留未知结果且停手。 |
| boot ID 变化 | 确认新 boot。只有 uptime 回落时给出疑似重启，恢复写入继续阻断。 |
| root 正常但 WAN1 FDB、源路由或绑定源地址业务探测失败 | WAN1 未恢复，阻断所有恢复写入。LAN Ping 只说明 IP 层可达。 |
| 同一 boot 且双 WAN、原版哈希和 DHCP 归属健康 | 返回 `healthy`，动作为空。 |
| 同一 boot 且 DHCP 消失、运行文件异常或状态含歧义 | 返回 `blocked`，保留现场并核查。 |
| 确证新 boot、原厂 WAN1/LAN 正常、模式匹配、原版冷启动条件完整 | 生成 `ready` 固定计划。适用时分步安装缺失文件，以 SHA256 和大小验证，原子无覆盖发布。 |
| 授权执行中任何条件退化、网络掉线或日志写入失败 | 停手，留下已尝试动作、未知状态和暂存路径。不重发。 |
| DHCP 真正绑定，双 WAN 源路由、业务、FDB、文件和租约验证通过 | 写入恢复后检查点。重新评估中断任务的继续位置。 |

在新 boot 上只允许重建此项目的 WAN2。程序核对原厂 table 12 的引用和内容、旧优先级 20014、临时文件哈希和权限、PID 文件、所有疑似 DHCP 客户端及 `nbif2` 原厂属性。保留已有状态有歧义时阻断。冷启动按既有 L2 顺序创建/设置项目桥、加入当时为 DOWN 的 `nbif2`、确认驱动已报告 Bridge port，随后逐项升起并检查主 FDB。脚本使用固定的原版回调，观察实际租约后再认可恢复。校验网关和网段、设备 MAC、boot、稳定版本及恢复脚本摘要会参与授权绑定。全量防火墙或路由快照只用于对照。

## 本地验收与实机边界

- 本地覆盖管理路径掉线、普通 Telnet EOF、Shell 无响应、受控命令超时、未知写入禁止重放、boot ID 变化、所有临时文件消失、DHCP 消失、进程 `os._exit`、检查点损坏、脚本指纹不一致、网络模式不符和原厂 WAN1 未恢复。
- 23 项路由器工具和恢复回归全部通过。真实本地磁盘覆盖暂存发布、指纹重读、写锁与中止日志。恢复生成的 Shell 用 WSL Linux sh 与隔离命令桩验证。在 `nbif2 up` 后模拟主 FDB 消失，后续升桥与 DHCP 启动均被阻断。
- 实机已验证检查点、日志和回读、精准 PID、版本指纹、boot 与 WAN1/WAN2 取证、无写入恢复计划。未执行实际重启、恢复写入、异常内核触发和 Telnet 重新开启。本地测试原始输出

## 原厂 Telnet 开启流程

设备重启后先检查管理 WLAN、管理地址和 TCP/23。Telnet 尚未开启时，经所有者授权从管理网向固定地址 `http://192.168.2.1/cgi-bin/telnet` 发送一次 GET。

| 查询参数 | 值 |
| --- | --- |
| `enable` | `true` |
| `user` | `useradmin` |
| `pwd` | 从本机凭据文件读取 `NX1T_CGI_PASSWORD` |

原厂成功提示为 `Open telnet successfully!`。随后检查 TCP/23，使用独立的 `NX1T_LOGIN_PASSWORD` 登录，使用 `NX1T_SU_PASSWORD` 提权并用 `id` 验证 UID 0。CGI 只使用直连管理网络和上述固定地址，禁用代理与重定向。记录 HTTP 状态、是否出现成功提示和 Telnet 核验结果。完整查询串包含口令，设备访问日志仍须核实。

三个口令统一保存在 `workspace\.secrets\nx1t.dpapi`。工具以当前 Windows 用户解密。恢复记录使用字段名引用三个口令。[Microsoft DPAPI 文档](https://learn.microsoft.com/en-us/windows/win32/api/dpapi/nf-dpapi-cryptprotectdata)

`routerctl.py check --enable-telnet` 已实现上述流程，并在本地模拟验证。它在确认直连 LAN 和 TCP 23 明确拒绝连接后才提交一次 CGI。写入前记录管理面检查点，根权限验证通过后才关闭写入事务。该路径尚未实机验收。桥接现场按 Google 文档 §14.9 先隔离 WAN，再经授权执行。

## 待授权实机恢复测试计划

1. 约定窗口和现场控制，确认 Modem 路由私网和 WAN1/LAN 的正常业务。保存稳定检查点、设备 boot ID、原 FDB、当前脚本哈希、恢复证据及项目日志。
2. 先授权单独的实机重启或利用一次计划内重启。保留断开、管理路由与端口证据。重启后如需开启原厂 Telnet，由项目所有者授权操作。创建完整新检查点并对照 boot ID。
3. 验证 WAN1、LAN、网桥状态、临时文件与 DHCP 缺失。确认模式与原稳定设置吻合。生成只读计划并对照固定动作、仅 WAN2、boot 身份、SHA256 和授权摘要。
4. 独立授权后单次执行恢复。逐步保存文件校验、L2 检查点与 DHCP 结果。检测到 WAN1/FDB/Web 或 Telnet 异常立即停止并保存证据。
5. 独立检查两个实际源地址的路由和 Ping 及现场 WAN1 业务。检查 WAN2 旧回调身份、租约、table 12 精确对象与原厂标记规则。记录恢复耗时、结果和状态变化，再决定旧实验是否能安全继续。

目前风险包括 CGI 查询串的设备端日志、旧版回调在路由私网运行所依赖的独占表 12 和 DHCP 服务、旧版无公网保护、固件进程与脚本的最后时刻竞争、现有硬件 FFE 状态和 OEM applet 的冷启动可用性。完整实机恢复结果须在 T09 开始前提交并验收。

## 文件位置

| 文件或目录 | 实际绝对路径 |
| --- | --- |
| 工具入口 | `workspace\tools\routerctl.py` |
| 检查点与恢复 | `workspace\tools\checkpoint.py`、`workspace\tools\recovery.py` |
| 证据采集、稳定归档 | `workspace\tools\observations.py`、`workspace\tools\releases.py` |
| 密封检查点目录 | `workspace\checkpoints` |
| 稳定版目录 | `workspace\recovery\releases\nx1t-routed-baseline-v1` |
| 模拟验收 | `workspace\tests\test_recovery.py` |
| 本报告 | `workspace\reports\T06-R-recovery.md` |
