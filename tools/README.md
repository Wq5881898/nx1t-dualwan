# NX1-T Telnet 管理工具

从 `workspace` 运行。此版面向 Windows、Python 3.13 和 NX1-T。设备地址固定为 `192.168.2.1:23`。每次会话使用独立日志，并通过 `id` 验证 root。

## 运行

本机已在 `.venv` 安装锁定版本的协议库。下例激活虚拟环境。也可直接将各命令的 `python` 替换为 `.\.venv\Scripts\python.exe`。

```powershell
Set-Location nx1t-dualwan
.\.venv\Scripts\Activate.ps1
python tools/routerctl.py check
python tools/routerctl.py exec "id"
python tools/routerctl.py exec "uptime"
python tools/routerctl.py diagnose
python tools/routerctl.py verify
```

新建环境时执行 `python -m venv .venv`，再用其解释器执行 `-m pip install -r tools/requirements.txt`。本机的协议协商使用 telnetlib3 的异步字节流接口。[telnetlib3 文档](https://telnetlib3.readthedocs.io/en/latest/intro.html)

登录名固定为 `useradmin`。初始化凭据时运行 `python tools/credential_store.py`，依次在隐藏提示输入原厂 Web CGI、Telnet 和 `su` 各自的口令。工具默认读取 `.secrets/nx1t.dpapi`，由当前 Windows 用户通过 DPAPI 解密。当前进程环境中的 `NX1T_CGI_PASSWORD`、`NX1T_LOGIN_PASSWORD` 和 `NX1T_SU_PASSWORD` 优先。缺少登录或 `su` 口令时回退到隐藏提示。项目收尾时清除曾手工保存的凭据副本。

## 接口

| 命令 | 行为 |
| --- | --- |
| `check` | 协商 Telnet，识别登录、口令和 Shell 提示，执行 `su` 后读取 `id` 并检查 UID 0。显示实际源 IP。 |
| `check --enable-telnet` | 使用当前 Windows 用户保存的三个 DPAPI 凭据。核对直连管理 LAN，TCP 23 已开时直接登录，明确拒绝连接时才尝试一次原厂 CGI，然后自动登录并验证 UID 0。 |
| `exec "命令"` | 执行下列清单中的查询，输出命令结果并返回远端退出码。支持用 `&&` 连接清单内查询。 |
| `diagnose` | 在一个 root 会话中顺序采集八项查询。第一条失败时停止，已取得的结果保留在日志里。 |
| `upload LOCAL_FILE [REMOTE_FILE]` | 默认名称为 `/tmp/<本地文件名>`。显式目的地须是 `/tmp` 直属的新文件。已存在的路径、符号链接和运行脚本保留名会被拒绝。 |
| `download REMOTE_FILE LOCAL_FILE` | 从 `/tmp`、`/tmp/wan2-reviewed` 或 `/var/log` 直属的普通文件读取，写入 `codexwork` 内的新文件。核对传输前后远端指纹、本地字节数和 SHA256。 |
| `verify` | 跑完整第一阶段验收，自动生成、回读并清理本次专属的二进制测试文件。 |
| `t09-firewall --mode modem-routed-private` | 只读核验当前双 WAN、原厂工具及 Modem LAN 的独立探测路径，保存部署前抓包。加 `--apply` 须获得所有者授权，随后暂存固定候选、应用 WAN2 防火墙和 FFESKIP，再验证上游阻断。加 `--status` 可在部署后只读复查，不再应用规则。上游探测使用既有 SSH 别名 `nx1t-upstream-test` 的 `ens3`。 |
| `t10-migrate --mode modem-routed-private` | 从旧版 WAN2 做只读迁移预检。获得 T10 授权后用 `--apply`，在同一设备锁下先确认旧 DHCP 与回调退出，再清理旧租约、启动已通过 T09 校验的候选、核验 table 102 及真实上游阻断。迁移完成后用 `t09-firewall --mode modem-routed-private --status` 只读查验防护。 |
| `t11-lifecycle --mode modem-routed-private --reference CHECKPOINT` | 使用已验收的 T10 写后检查点执行只读预检。获得 T11 授权后加 `--apply`，在运行和停止两种状态下验证 `start`，并依次检查 `stop`、`restart` 和 `renew` 的预期结果。每个写步骤都保存前后检查点，续租以新收到的 DHCP 确认及回调为准。`--resume-from` 接受先前 T11 日志文件名，从已验证且关闭的连续步骤后继续。 |
| `t12-transport --mode modem-routed-private --reference CHECKPOINT --probe ARM_BINARY` | 使用已验收的 T11 写后检查点。校验并临时上传通过 Go 交叉编译的 TCP/UDP 探针，分别验证 WAN1、WAN2，再验证四条流并发。保存双接口 PCAP 和结构化结果，成功后清理路由器 `/tmp` 探针。 |
| `t13-lan-nat --mode modem-routed-private --reference CHECKPOINT` | 用已验收的 T12 最终检查点做只读预检。经所有者授权加 `--apply`，从运行工具的实际 LAN 客户端验证 WAN1 原厂 NAT 和 WAN2 临时源／目的策略及 NAT。核对 LAN 与两个 WAN 的抓包并撤除临时规则。默认使用实机通过的直接策略。 |
| `t14-no-failover --mode modem-routed-private --reference CHECKPOINT` | 用已验收的 T13 最终检查点做只读预检。经所有者授权加 `--apply`，测试 WAN2 在路由表清空后拒绝指定 LAN 流量，同时验证 WAN1。恢复后复测 DHCP、table 102 和实际 LAN 出口，再撤除测试规则。 |
| `baseline` | 完整的 T08 只读观察，含源 IPv4 绑定探测。 |
| `checkpoint` | 按实验、阶段、计划和回退说明保存笔记本快照与取证文件。 |
| `recover --plan` | 只读对照 boot、主 WAN、DHCP、稳定配置和模式，输出计划或停手原因。 |
| `recover --apply` | 实际恢复入口，需独立授权并给出稳定参考、模式、boot ID 与该计划摘要。 |
| `resume` | 离线读取已验状态、不完整操作和保留的未知结果。 |
| `recovery-preflight` | 离线核对最新桥接恢复 ZIP、逐文件 SHA256、三条转发恢复卡及本机未决写入，并列出断电恢复顺序。可用 `--backup PATH` 指定 ZIP。 |
| `archive-release` | 根据完整实机验收快照、报告及设备文件指纹显式归档本地版本。 |

断电后可从 `codexwork` 运行 `.\.venv\Scripts\python.exe tools/routerctl.py recovery-preflight`。本机预检通过后，按项目 Google 文档的 §14.9 从 LAN 核对现场状态。Telnet 可达后，`check` 自动登录、执行 `su` 并确认 UID 0。预检无需连接路由器。端口转发写后检查点目前在本机 `checkpoints/`，备份 ZIP 内有三条转发恢复卡和精确规则记录。

原厂 CGI 自动化已通过本地回环模拟，尚未进行实机验收。按 §14.9 隔离 NX1-T 的 WAN，保留管理 LAN，并获准实际开启后，可运行 `.\.venv\Scripts\python.exe tools/routerctl.py check --enable-telnet`。工具对固定管理地址直连，使用已验证的 LAN 源地址，先保存管理面检查点与写入意图。请求、响应正文和口令均不入本机日志。若请求结果不明确，先用 `resume` 和只读实机观察核对，避免重发。原厂 CGI 使用 HTTP，设备侧是否记录 URL 查询参数仍待实机核实。

```text
id
uname -a
uptime
ip link show
ip -4 addr show
brctl show
ip rule show
cat /proc/net/wan_bridge/wb_fdb
```

以上是 T06 的八项命令。T08 增加了路由、过滤规则、已核准的 proc/sysctl 等只读查询。可用 `ip link show dev IFACE` 或 `ip -4 addr show dev IFACE` 查询单个接口。Shell 接收重新生成的清单命令。命令行和公开的 Python `Session.command()` 接口采用相同护栏。

以下示例假定当前目录已有 `sample.txt`，两个目标文件名均可用。

```powershell
python tools/routerctl.py upload sample.txt /tmp/routerctl-sample.txt
python tools/routerctl.py download /tmp/routerctl-sample.txt logs/sample-returned.txt
python tools/routerctl.py --timeout 60 exec "ip link show && ip rule show"
```

## 完整输出、退出码与超时

每条命令用一对随机起止标记包住。标记分两段交给 Shell 的 `printf`，只在命令真正执行时拼合。解析器匹配完整标记行并读取退出码，保留同一终端中的标准输出和标准错误。多条查询按物理行发送，可跨 Telnet 分片接收长输出。

默认命令时限为 12 秒，`--timeout` 放在子命令之前。命令超时时 CLI 返回 124，控制通道、本地保护或传输错误返回 125。正常的远端非零退出码原样返回，日志事件可区分来源。

| 超时后的证据 | 日志结论 |
| --- | --- |
| 在原会话多等 2 秒后收到原命令的结束标记 | 命令超过时限；记录迟到的真实退出码。 |
| 仍无结束标记，独立连接也无法建立管理传输 | 管理传输不可用，记录连接层错误。 |
| 新连接已建立，但登录、提示符或 root 检查无响应 | 记录停在哪一层。设备的会话数限制也可能产生该现象。 |
| 独立会话验证了 UID 0，原会话未出现开始标记 | 原会话未确认启动命令。 |
| 独立会话正常，原命令已开始但始终无结束标记 | 原命令仍在运行或阻塞，最终退出码未知。 |

超时后原会话失去执行资格，工具不会向它发送中断或重放命令。重新连接执行完整登录和 UID 检查。`verify` 只给只读 `id` 设置一次极短时限。仅当原命令随后完整返回时才继续验收。

## 文件传输

上传从 Telnet 套接字取得笔记本的实际 IPv4，确认位于管理子网，再开启临时 HTTP 端口。服务仅向路由器的源地址和本次随机 URL 提供一个文件。路由器用原厂 `wget` 下载到随机私有目录。临时 HTTP 服务在 `wget` 结束或报错时关闭。

程序核对临时文件的字节数和 SHA256，再用硬链接 `ln -T` 原子发布，最后复核目标文件并清理暂存目录。已有目标不会被替换。辅助 BusyBox 存在时先用原厂工具验证其基线 SHA256。下载使用 Base64，经核验后从同目录的临时文件原子发布。第一阶段单文件最大 16 MiB。较大文件可增加命令时限。路由器日志在读取期间发生变化会导致校验失败。

写锁位于 `logs/192.168.2.1.write.lock`，由 Windows 内核按进程持有。锁文件可长期留在磁盘，占用状态随进程退出而释放。此锁覆盖这份工作区的工具实例，其他 Agent 手工运行的旧脚本仍需要交接。通讯中断时保留已知临时路径供人工核查。

## 日志与复验

`logs/*.jsonl` 采用 UTC 时间。每条命令含会话号、命令编号、实际命令、时限、输出、耗时及退出码。时间不确定或执行未结束时退出码为 `null`。文件数据流只记录指纹与长度，日志省略 Base64 载荷和认证对话。终端 CRLF 在文本输出中统一为 LF。

```powershell
python -m unittest discover -s tests -p test_routerctl.py -v
```

写操作前在锁内生成持久检查点并记录写入意图。每条日志刷新并同步到磁盘。操作方法、快照格式与实机权限见 [恢复报告](../reports/T06-R-recovery.md) · [AGENTS.md](../AGENTS.md)。


公开仓库的自有测试机配置和冻结恢复包说明见 [恢复手册](../docs/RECOVERY.md)。
