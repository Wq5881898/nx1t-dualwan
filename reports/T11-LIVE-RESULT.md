# T11 WAN2 生命周期实机验收

> 公开版本对现场地址、MAC 和路径作了匿名化。原始检查点、日志和恢复包由现场所有者单独保存。

**2026-12-20 实机通过，提交项目所有者验收。** 在同一 boot、Modem 路由私网、既有 T09 WAN2 防火墙和 `FFESKIP=1` 下，执行两种状态的 `start` 及 `stop`、`restart`、`renew`。保持原厂 WAN1、LAN 和现有网桥。后续阶段未启动。

## 各步骤结果

| 步骤 | 核对完成 UTC | WAN2 DHCP 与租约 | table 102 与 WAN1 |
| --- | --- | --- | --- |
| 运行时 `start` | `22:39:51` | 返回已验证，PID `26988`、启动时间、代次和租约均相同，DHCP 日志没有新增任务。 | 两条项目路由和 19012/19013 保持，WAN1 Ping 3/3。 |
| `stop` | `22:42:37` | PID `26988` 退出，客户端、租约文件、代次、待提交租约和 WAN2 IPv4 地址均清理。网桥及其唯一成员保留。 | table 102 为空，19012/19013 消失，原厂 20015/20016 保留。WAN1 Ping 3/3。 |
| 停止后 `start` | `22:43:09` | 新 PID `342` 启动，DHCP 日志记录从 `10.0.0.1` 新取得 `10.0.0.12/32`。 | table 102 两条 `proto 242` 路由及 19012/19013 恢复，WAN1 Ping 3/3。 |
| `restart` | `22:43:44` | PID `342` 退出，新 PID `2166`、新的启动时间和代次均核实。新进程实际重新取得 `10.0.0.12/32`。 | table 102 和 19012/19013 恢复，WAN1 Ping 3/3。 |
| `renew` | `22:44:16` | 实际发出 renew 并收到 `10.0.0.1` 的确认，租期 `172800` 秒。回调记录 `WAN2 DHCP: lease unchanged 10.0.0.12 via 10.0.0.1`。PID `2166`、启动时间、代次和地址均保持。 | table 102 和 19012/19013 保持，WAN1 Ping 3/3。 |

运行状态下，19012 按 `10.0.0.12` 查 table 102，19013 保留该源地址的 `prohibit`。table 102 包含经 `10.0.0.1` 的 `onlink` 默认路由及该网关的链路路由，两条均属 `proto 242`。每一步前后保留检查点，确认 WAN1 `nbif1 10.0.0.59/24` 和原厂 FDB 归属。WAN2 仍使用 `br_wan2` 与唯一成员 `nbif2`，原版 legacy table 12 持续为空。

## 最终业务与防护复核

- WAN1 和 WAN2 分别绑定实际源地址经各自接口并行 Ping `1.1.1.1`，各 3/3。LAN 管理首页实际返回 HTTP 200。最终 `resume` 为 `block_write=false`，未知命令为空。
- 从 Modem LAN 的 `nx1t-upstream-test` 以 `10.0.0.218` 经 `ens3` 探测 WAN2，TCP 23/80/443/3517 与 UDP 53 均在 `br_wan2` 捕获并超时。软件 DROP 计数增加 5，FFESKIP 入向增加 20、出向增加 3。该计数窗口同时包含最终出站 Ping。
- 各步骤的原厂规则、WAN2 挂载位置和全局 FFE 状态经检查保持。候选四文件的实机 SHA256 继续匹配 T09/T10 指纹。22:44:32 UTC 完成验收，续跑入口退出 0。

## 过程异常

第一次入口完成运行时 `start` 后，`stop` 的写前规则比对遇到 Telnet 输出的一个前导空行并停手。确认旧日志中没有为该事务准备或发送写命令，新只读检查点证实规则与运行状态相同。修正比较忽略空行和行尾空白，保留对规则内容及顺序的比较。从已封存的成功前缀续跑，实际 `stop` 发送一次。`stop` 执行期间亦有一条旧 `/proc/26988/stat` 消失的提示，随后退出码为 0，独立检查确认旧进程和对应租约已清理。

## 证据与路径

| 用途 | 绝对路径 |
| --- | --- |
| 验收报告 | `workspace\reports\T11-LIVE-RESULT.md` |
| 首次入口及已运行 `start` | `workspace\logs\20261220T223859.734337Z-a656ada4.jsonl` |
| 未发送事务的复核回执 | `workspace\checkpoints\reconciliations\58737deb6cb3b28feb287c7d.json` |
| 续跑主日志 | `workspace\logs\20261220T224150.446098Z-6db39b04.jsonl` |
| 五步结构化结果与检查点索引 | `workspace\logs\20261220T224150.446098Z-6db39b04.t11-result.json` |
| 最终检查点 | `workspace\checkpoints\20261220T224359.009336Z-dad95b8566.json` |
| 最终 DHCP 日志 | `workspace\checkpoints\artifacts\20261220T224359.009336Z-dad95b8566\tmp__wan2-reviewed__dhcp.log` |
| 最终上游抓包 | `workspace\logs\20261220T224150.446098Z-6db39b04.t11-final-upstream.pcap` |
| T11 执行代码 | `workspace\tools\t11_lifecycle.py` |

两个入口均通过 `tools/routerctl.py t11-lifecycle --mode modem-routed-private --reference 20261220T223053.266778Z-d4ebb84682 --apply` 执行，第二次附原始日志名 `--resume-from 20261220T223859.734337Z-a656ada4.jsonl`。现有恢复及实机验收工具本地回归共 20 项通过。未执行 DHCP 异常注入、LAN 策略路由与 NAT、持久化或公网模式切换。
