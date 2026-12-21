# NX1-T T07、T08 验收总结

> 公开版本对现场地址、MAC 和路径作了匿名化。原始检查点、日志和恢复包由现场所有者单独保存。

**T07 新版代码审查和 T08 实机基线采集已完成。T06-R 的本地与只读实机验证已通过，实际恢复仍待单独授权和实机验收。T09 在该验收通过后再进入。**

## 实机证据

| 验收项 | 结论 |
| --- | --- |
| WAN1 / LAN | `nbif1 10.0.0.59/24`、`br0 192.168.2.1/24`。原厂 MAC 的本地 FDB 仍在 `nbif1`，源路由指向 WAN1，绑定源地址 Ping 为 3/3。 |
| WAN2 | `br_wan2 10.0.0.12/32`，唯一成员 `nbif2`，驱动报告 Bridge port。源路由指向 WAN2，绑定源地址 Ping 为 3/3。 |
| 迁移资源 | 表 102 空，当前规则无 19012、19013 或其他引用表 102 的规则。旧项目源规则 20014 用表 12，两条路由可按原租约核准归属。20015/20016 为原厂。 |
| 原版 DHCP | PID 2924，starttime 84021，实际回调为 `/tmp/wan2-dhcp.sh`。三个实机原版文件指纹符合原版清单。 |
| 防火墙与监听 | 原厂 IPv4/IPv6 filter 默认 ACCEPT。IPv4 的 `fwports` 无条件提前 ACCEPT TCP/23，Telnet 和 Web 存在 wildcard 监听。11 条套接字由 inode 关联到实际进程。软件和硬件的上游隔离需后续验证。 |
| 实机范围 | 四轮记录中所有远端命令均标记为 `read`。前后 boot、管理地址、接口、网桥、RPDB 与本地 FDB 对照一致。最终恢复观察为 `healthy`、`same_boot`、空动作。 |

完整查询、退出码、监听归属、DHCP 原始日志和核验文件均可对照。[T08 基线与原始索引](T08-live-baseline.md) · 最终只读恢复证据

## 审查处置和本地验收

- 六项 P0 涉及回调冲突、原厂对象所有权、保护空窗、管理端口和 IPv6、PID 与并发、异常时的 L2 操作。均有本地候选处置和后续核验条件。三项 P1 涉及 DHCP 失败、路由泄漏及 FFESKIP，另有一项诊断兼容性 P2。[逐条发现与原始行号](T07-code-review.md)
- 四个候选通过逐文件 POSIX `sh -n`、LF 和可执行语句禁用扫描。17 项独立候选 Mock 全过，包含 M10 七条原始异常输入。原始驱动的完整 18 项依赖原设计，使用隔离回归验证新语义。静态输出 · 候选 Mock 输出
- T06-R 和路由器工具 23 项回归全部通过，覆盖写前 fsync、普通 EOF、未知命令、进程崩溃、检查点损坏、SHA256、复核回执、不匹配模式、WAN1 未恢复和新 boot 文件/进程清空后的固定恢复。本地脚本故障注入验证主 FDB 消失后不继续升桥或启动 DHCP。[T06-R 验收](T06-R-recovery.md) · 回归原始输出
- 唯一已验收的恢复版本为 `nx1t-routed-baseline-v1`，作用域为 Modem 路由私网。四个审查版保持候选身份。专用路由字段、厂商规则序列化、真实上游入口和既有硬件流仍需实机验证。Option 121 含非默认路由时，本版保守拒绝该租约。

## 下一阶段授权

项目所有者先验收 T07/T08，并为 T06-R 指定重启与恢复窗口。需单独批准的动作包括重启、必要时重新开启原厂 Telnet、一次 boot 绑定的实际恢复。恢复实机验收通过后再授权 T09 的候选暂存和防火墙变更，随后单独授权 T10 的旧 DHCP 终止、属主确认的三层清理、新版迁移。当前 Modem LAN 侧验证需一台真正位于上游的测试端。公网入站验证需切换模式的单独授权和独立外部连接。[部署、暂停与回退步骤](T09-T10-deployment-plan.md)

## 候选文件与 SHA256

候选内容以 `reviewed-scripts/SHA256SUMS` 为准，旧版与固件 Agent 原交付保持字节一致。[候选指纹](../reviewed-scripts/SHA256SUMS) · 统一差异

| 候选绝对路径 | SHA256 |
| --- | --- |
| `workspace\reviewed-scripts\wan2-dhcp.sh` | `d3f2f283c749565697c14d118ca7041c9facab00208c96969cfed13a32c214ae` |
| `workspace\reviewed-scripts\wan2-diagnostics.sh` | `002ba65e68bc01217a821da999c2b9b47749c0be3eb7d9be7d7458e53154be1e` |
| `workspace\reviewed-scripts\wan2-firewall.sh` | `84385484733e37c7d5a4f2b456e4af2f75dd88bd4bd229685da8d2e1c498671b` |
| `workspace\reviewed-scripts\wan2.sh` | `88579e6df8b70955eae15da49e0fc5a90cbda8c94dbc8be435ea05618a5acd52` |

## 本轮交付物的实际绝对路径

### 工具、测试与记录

- `workspace\AGENTS.md`
- `workspace\CHANGELOG.md`
- `workspace\CURRENT-STATUS.md`
- `workspace\tools\README.md`
- `workspace\tools\routerctl.py`
- `workspace\tools\router_session.py`
- `workspace\tools\router_transfer.py`
- `workspace\tools\observations.py`
- `workspace\tools\checkpoint.py`
- `workspace\tools\recovery.py`
- `workspace\tools\releases.py`
- `workspace\tests\test_routerctl.py`
- `workspace\tests\test_recovery.py`
- `workspace\tests\test_candidate_lifecycle.py`
- `workspace\tests\test_candidate_firewall.py`
- `workspace\reviewed-scripts\SHA256SUMS`
- `workspace\reviewed-scripts\T07-original-vs-reviewed.diff`
- `workspace\logs\T06-R-local-tests.txt`
- `workspace\logs\T07-candidate-tests.txt`
- `workspace\logs\T07-static-checks.txt`

### 报告

- `workspace\reports\T06-R-recovery.md`
- `workspace\reports\T07-code-review.md`
- `workspace\reports\T07-T08-SUMMARY.md`
- `workspace\reports\T08-live-baseline.md`
- `workspace\reports\T09-T10-deployment-plan.md`

### 稳定恢复版本

- `workspace\recovery\releases\nx1t-routed-baseline-v1\busybox-arm-softfloat`
- `workspace\recovery\releases\nx1t-routed-baseline-v1\release.json`
- `workspace\recovery\releases\nx1t-routed-baseline-v1\SHA256SUMS`
- `workspace\recovery\releases\nx1t-routed-baseline-v1\wan2-dhcp.sh`
- `workspace\recovery\releases\nx1t-routed-baseline-v1\wan2-start.sh`

### 检查点与取证

- `workspace\checkpoints\20261124T220735.114840Z-b451d61646.json`
- `workspace\checkpoints\20261124T221104.023082Z-5e82ca1f56.json`
- `workspace\checkpoints\20261124T222756.692384Z-ae5e8f7c59.json`
- `workspace\checkpoints\20261124T224147.173837Z-cf486cf460.json`
- `workspace\checkpoints\artifacts\20261124T220735.114840Z-b451d61646\wan2-dhcp.console.txt`
- `workspace\checkpoints\artifacts\20261124T221104.023082Z-5e82ca1f56\tmp__wan2-dhcp.log`
- `workspace\checkpoints\artifacts\20261124T221104.023082Z-5e82ca1f56\wan2-dhcp.console.txt`
- `workspace\checkpoints\artifacts\20261124T222756.692384Z-ae5e8f7c59\tmp__wan2-dhcp.log`
- `workspace\checkpoints\artifacts\20261124T222756.692384Z-ae5e8f7c59\wan2-dhcp.console.txt`
- `workspace\checkpoints\artifacts\20261124T224147.173837Z-cf486cf460\tmp__wan2-dhcp.log`
- `workspace\checkpoints\artifacts\20261124T224147.173837Z-cf486cf460\wan2-dhcp.console.txt`

### 实机日志

- `workspace\logs\20261124T220734.136695Z-f1a9cc25.jsonl`
- `workspace\logs\20261124T221103.048860Z-808b857d.jsonl`
- `workspace\logs\20261124T222755.363190Z-e97f829b.jsonl`
- `workspace\logs\20261124T224146.167980Z-543e9cbb.jsonl`

