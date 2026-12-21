# 工作区变更记录

## 公开冻结版修订 r1

- 用本地模拟制品覆盖恢复安装和归档校验，以便从干净克隆运行回归。实机工具仍验证原验收 BusyBox 的 SHA256。

## 2026-12-21 · 阶段收尾与技术冻结

- 归档 Rogers 对当前账户单公网的答复、已验收的私网双 WAN 和运行中的 WAN1 服务。补录冻结恢复包、端口转发检查点和解冻条件。没有更改设备、脚本版本或现网。[冻结交接](reports/NX1T-TECHNICAL-FREEZE.md)

## 2026-12-21 · LAN Telnet 自动复联

- 新增 `check --enable-telnet`。使用当前 Windows 用户的加密凭据，在直连 LAN 上按条件提交一次原厂 CGI，复用已有 Telnet 登录和 root 验证。写意图落盘，开启结果不明时禁止重发。仅进行了本地模拟。测试记录

## 2026-12-21 · 桥接断电恢复预检

- 新增 `routerctl.py recovery-preflight`，离线核验 ZIP、逐文件哈希、三条转发恢复资料及本机未决写入，定位 WAN1 防护和新版 Table 102 参考检查点。实机恢复仍按项目手册执行。预检结果

## 2026-12-21 · 必要公网端口转发

- 根据现场设备确认实际目标，仅在 WAN1 建立三个 TCP 映射。STT 的 HTTPS 与 HTTP 跳转、上传健康检查和 OpenVPN TCP 握手经独立公网端验证。原厂转发策略、WAN2 保护和 IPv4 全局开关保持。允许写前检查以独立 TCP 对端验证 WAN1 路径，不改变其他阶段的默认 Ping 检查。外网实测与实际映射

- 从独立公网端复测 STT 的 TCP 80/443，保留 OpenVPN TCP 29065 并列为专项验收。此次只更新本地记录。复测输出

## 2026-12-21 · 本机恢复备份

- 只读保存当前桥接现场，封存新版候选、原版私网稳定版本、恢复工具及项目证据。确认重开压缩包后逐文件 SHA256 匹配，并从解压副本通过离线 `resume`。设备未重启，配置与 Flash 未变更。备份文件

## 2026-12-21 · 原计划第 10 步双公网切换预检

- 记录所有者验收 T14，保存路由模式切换前检查点及两份 DHCP 日志，补录 WAN2 私网上游五项丢弃证据。
- 从 Modem LAN 实测 WAN1 TCP 23 可达，将 WAN1 管理保护列为桥接前放行条件。补齐窗口、回退和公网实流取证方案。设备配置未变更。[预检与回退](reports/STEP10-PUBLIC-BRIDGE-PRECHECK.md)
- 维护窗口获授权后，加入 WAN1 专用 TCP 23 入站 DROP 并以已有 Modem LAN 测试源验证命中。保持原有 WAN2 挂接顺序及 FFESKIP。独立公网服务器已核实从当前现网直连的 TCP/UDP 回包。加固日志 · 外网端基线
- 增加公网验证入口，沿用经验证的 ARM TCP/UDP 探针和双接口抓包，按实际租约核对外端源地址。观察期内两路仍持有私网租约，窗口结束后复查路由模式与业务基线，清理临时探针。公网验收暂停。[窗口实录](reports/STEP10-PUBLIC-BRIDGE-LIVE-RESULT.md)
- 补齐 WAN1 管理端口和两路 UDP 3517 的私网上游抓包。更新公网验证工具为两路各六项，并在租约等待时检查 IPv6 全局地址和可用默认路由。此次未修改设备配置。[管理面复核](reports/STEP10-PUBLIC-BRIDGE-LIVE-RESULT.md#桥接前管理面复核)
- 经所有者授权在 `nbif1` 本机 INPUT 追加两条临时管理端口 DROP。六项真实私网上游均到达且被阻断，LAN 管理、WAN1 DHCP 和出站回程通过。仍为 Modem 路由模式。[加固验收](reports/STEP10-PUBLIC-BRIDGE-LIVE-RESULT.md#wan1-临时加固实机验收)
- 首次实际桥接只取得一条公网租约。保存 WAN2 私网旧租约、WAN1 所见外部出口及 WAN2 挂接位移的证据，停止本轮公网验收并通知现场回退。[桥接观察](reports/STEP10-PUBLIC-BRIDGE-LIVE-RESULT.md#首次实际桥接观察)

## T14 WAN2 断线防回落及恢复

- 增加 `t14-no-failover`，对 WAN2 断线前、断线时、WAN1 同窗口和恢复后的真实 LAN 流量分别采集抓包。
- 核对新版 DHCP 对外部 table 102 引用的所有权限制。停启期间保留拒绝回落规则，先撤下临时查表规则。以封存记录复核已知的中间状态，完成单次 DHCP 恢复、实际出口复测及精确清理。[T14 实机验收](reports/T14-WAN2-NO-FAILOVER-LIVE-RESULT.md)

## 2026-12-20 · T13 LAN 客户端策略路由与 NAT

- 增加 `t13-lan-nat`，同时在 LAN 与两个 WAN 抓包，匹配从客户端请求、出站 SNAT 到回程反向 NAT 的四段报文。
- 首轮实际转发不符合 WAN2 带标记路由查询，已留证并清理。复测采用单一客户地址和单一目的地址的 WAN2 策略，两路真实 TCP、UDP 出口与回程验证通过。临时规则已撤除。[T13 实机验收](reports/T13-LAN-NAT-LIVE-RESULT.md)

## 2026-12-20 · T12 双 WAN TCP/UDP

- 新增源地址绑定 DNS 探针和 `t12-transport`，同时记录两个 WAN 逻辑接口的 PCAP，以 DNS 事务、TCP 握手和 MAC 核对请求与回包的实际接口。
- 两路单测及四流并发实机共 24/24 有效应答，四流窗口重叠约 608 毫秒。Modem 路由模式、既有防火墙和 FFESKIP 保持，测试后清理路由器临时探针。[T12 实机验收](reports/T12-TCP-UDP-LIVE-RESULT.md)

## 2026-12-20 · T11 WAN2 生命周期

- 增加 `t11-lifecycle`，以单设备锁逐项验证 `start`、`stop`、`restart` 和 `renew`，保存写前与写后检查点。实际续租以新增 DHCP 确认及回调为准。
- 修正规则比较对 Telnet 空行的处理。首次 `stop` 在写前停止。核实未发送写命令后，从已验证的 `start` 证据继续。全部实机步骤和最终上游阻断通过。[T11 实机验收](reports/T11-LIVE-RESULT.md)

## 2026-12-20 · T10 新版 WAN2 迁移

- 增加 `t10-migrate` 入口，验证旧 PID、starttime、可执行文件和完整 argv。明确旧 DHCP 与回调退出后，才清理旧租约并单次启动 T09 暂存的候选。检查点识别原厂 `/var/tmp` 规范路径下的新版进程。
- 实机验收 table 102、19012/19013、并行双 WAN 通信和真实上游阻断。T09 防火墙的只读状态入口支持已迁移的 WAN2。新版保持候选身份。[T10 实机验收](reports/T10-LIVE-RESULT.md)

## 2026-12-20 · T09 独立防火墙

- 新增 `t09-firewall` 入口，结合设备锁、写前检查点、固定候选指纹、真实上游探测、抓包与规则计数。增加部署后的只读状态复查。
- 将四个候选暂存至 `/tmp/wan2-reviewed`，仅应用独立 WAN2 防火墙并启用 FFESKIP。Modem 路由私网上游五项 IPv4 入站阻断通过，旧 DHCP、表 12 和优先级 20014 继续运行。T10 未启动。[T09 验收](reports/T09-LIVE-RESULT.md)

## 单公网业务准备

- 复核源和目标服务，形成只保留必要转发的清单。[端口转发](docs/PORT-FORWARDS.md)

## 2026-11-24 · T06-R2 实机恢复

- 保存实机稳定检查点、临时 DHCP 日志和 WLAN 管理路径。验证双源同时 Ping、原厂 WAN1 源绑定 Ping 和归档文件 SHA256。
- 增加单次实机重启的写前记录、Windows 断线取证与冷启动 boot 身份复核。修正第一次安装 BusyBox 的暂存名并加入远端发布后复核。重启与恢复写入分别等待明确授权。
- 获授权后在 16:24:54 埃德蒙顿时间发送一次正常重启。旧 Telnet 断开后，笔记本切到 `10.0.0.190`。监测结束时原管理路径仍不可达，已请所有者切回。[重启实机记录](reports/T06-R-LIVE-RESULT.md)
- 记录原厂 Telnet CGI 参数和成功提示，接入 Windows DPAPI 加密凭据文件。CGI、Telnet 和 `su` 分别使用各自口令。[恢复记录](reports/T06-R-recovery.md)
- 重新登录核实新 boot 和原厂 WAN1，确认 WAN2 项目临时配置随重启清空。生成包含实际 boot、检查点和摘要的只读恢复计划，状态 `ready`。[实机验收](reports/T06-R-LIVE-RESULT.md)
- 获授权恢复归档稳定版。对三个远端文件读回校验并创建 WAN2 网桥，确认真实租约和 table 12/20014。双 WAN 的两会话并行探测各 3/3，最终恢复计划健康，重启和恢复事务均已复核。[实机验收](reports/T06-R-LIVE-RESULT.md)
- 修正恢复后采样跨越 WAN2 启动过渡时提前退出，以及同一终端并行探测输出交错。补充只读复采和独立 Telnet 会话回归，共 30 项通过。回归输出

## 2026-11-24 · T06-R、T07、T08

- 在现有 Telnet 分帧上增加命令效果日志、落盘检查点、已验收版本归档、故障判断和授权恢复状态机。恢复本地测试和实机只读对照已通过，实际恢复验收待独立授权。
- 完成四个新版脚本的静态审查。独立候选加入 DHCP 版本隔离、严格路由归属、防漏流策略、PID 和锁校验、WAN2 专用防火墙与双向 FFESKIP。
- 实机采集 T08 完整规则、监听归属、路由、DHCP、FDB 和存储。使用 `netstat -lntu` 和套接字 inode 完成进程归属，双 WAN 源绑定探测通过。
- 提交 [验收总结](reports/T07-T08-SUMMARY.md)、[T06-R 补充验收](reports/T06-R-recovery.md) 和 [T09–T10 部署计划](reports/T09-T10-deployment-plan.md)。

## 2026-11-24 · 第一阶段

- 新增 `tools/routerctl.py` 及 Telnet 会话、受限文件传输模块。提供 `check`、`exec`、`upload`、`download`、`diagnose` 和完整验收入口 `verify`。
- 增加随机标记分帧、退出码读取、超时分层记录、重新认证、单设备写锁、禁止覆盖及字节数与 SHA256 校验。
- 在 `AGENTS.md` 记录内核缺陷、禁止操作、分阶段权限和故障停手条件。命令行及公开的 Python 命令接口采用同一只读清单。
- 核实原版三项及新版四项交付物指纹，完成独立登录和两轮实机传输验收。最终九项本地回归通过。[验收记录](tests/test-results.md)
