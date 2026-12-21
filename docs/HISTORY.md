# 改造与验证过程

首次配置请先看 [NX1-T 双 WAN 从零部署](DEPLOYMENT.md)。这里保存各阶段的改造结果和实机证据。

## 实机阶段

| 阶段 | 改造及验证 | 证据摘要 |
| --- | --- | --- |
| T06 | 建立 Telnet 自动化，识别协商和登录提示，以 `su` 和 `id` 核对 root。实现随机帧、退出码、超时、只读诊断、文件校验和续接。 | 本机工具与测试源码。 |
| T06-R / R2 | 增加本机检查点、写入意图、设备锁和未决结果对账。在 Modem 路由私网验证断电后旧版 Table 12 重建。 | [旧版真实重启](../reports/T06-R-LIVE-RESULT.md) |
| T07 / T08 | 审查候选脚本，采集原厂配置、LAN/WAN、接口 FDB、监听、防火墙、路由和存储基线。处理租约归属、异常退出和 BusyBox 兼容性。 | [代码与实机基线](../reports/T07-T08-SUMMARY.md) |
| T09 | 在 WAN2 上部署独立 `INPUT`/`FORWARD` 保护，配合 WAN2 范围内的 FFESKIP，从真实私网上游核对丢弃证据。 | [WAN2 防护验收](../reports/T09-LIVE-RESULT.md) |
| T10 | 核对旧 DHCP 和回调已退出后才迁移。移除已确认归属的旧表和规则，从当次 DHCP 租约建立 Table 102。 | [安全迁移](../reports/T10-LIVE-RESULT.md) |
| T11 | 验证 `start`、`stop`、`restart`、`renew`，各步确认 WAN1、DHCP 和 Table 102，保留网桥。 | [生命周期](../reports/T11-LIVE-RESULT.md) |
| T12 | 两路分别绑定源地址独立测试，随后验证 TCP/UDP 并发、接口和回包。 | [TCP/UDP 实机](../reports/T12-TCP-UDP-LIVE-RESULT.md) |
| T13 | 验证指定 LAN 流量按策略走 WAN1 或 WAN2，核对 NAT 和两条链路各自的回程。撤除测试策略。 | [LAN 策略与 NAT](../reports/T13-LAN-NAT-LIVE-RESULT.md) |
| T14 | WAN2 失去租约时抓包确认指定流量未回落 WAN1，WAN1 继续通信。WAN2 恢复后复测 DHCP、Table 102 与实际出口。 | [断线与恢复](../reports/T14-WAN2-NO-FAILOVER-LIVE-RESULT.md) |
| 原计划第 10 步 | 加固 WAN1 本机管理面，保持 WAN2 保护。实桥接只获得 WAN1 公网租约，暂停双公网验收。独立外网验证三条 WAN1 TCP 转发的相应业务范围。 | [桥接现场](../reports/STEP10-PUBLIC-BRIDGE-LIVE-RESULT.md) |
| 冻结 | 完成归档、断电清单和 LAN Telnet 恢复模拟。当前服务商账户无法取得第二条动态公网 IPv4。 | [当前状态](STATUS.md) |

## 改造边界

WAN1 仍由原厂控制面建立 `nbif1`、WAN1 DHCP、原厂路由及防火墙。WAN2 依赖独立网桥与相异 MAC，必须确认 `nbif2` 已为 Bridge port 再启用。新版仅处理自己的 DHCP、Table 102 和策略规则。停止或恢复时按归属逐项核验，保留原厂规则、LAN 管理和新增网桥。

目标结构的 Linux 网桥和路由表属于运行状态。原厂启动顺序、硬件转发路径和 IPv6 的条件不同，不能根据项目的私网验证推定双公网或设备重启后已经通过。独立公网测试必须使用所有者授权的测试端，配合真实入口、回包和规则计数。

运行时端口转发涉及 `PREROUTING` DNAT 与范围受限的 `FORWARD`。路由器本机管理防护位于 `INPUT`，需单独验证其在 WAN 取得公网前已就绪。详细恢复顺序见 [恢复手册](RECOVERY.md)。
