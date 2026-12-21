# 新版 WAN2 Table 102 恢复手册

> 公开版本对现场地址、MAC 和路径作了匿名化。原始检查点、日志和恢复包由现场所有者单独保存。

适用 NX1-T CTCRV1.0.1、Modem 路由私网及 `reviewed-scripts/SHA256SUMS` 锁定的新版本。已验证同一 boot 下保留网桥的停启和真实 LAN 出口恢复。整机冷启动重建仍待专项实机验收。`recover --apply` 当前只有旧版 Table 12 适配器。[T10 迁移](T10-LIVE-RESULT.md) · [T11 生命周期](T11-LIVE-RESULT.md) · [T14 恢复实测](T14-WAN2-NO-FAILOVER-LIVE-RESULT.md)

当前首选两台实体路由器各自取得一个公网 IPv4。只有选择单台 NX1-T 作为双公网备用方案时，才继续 Table 102 公网恢复及冷启动验证。[双公网接入与断电防护方案](NX1T-PERSISTENCE-PLAN.md)

## 1. 复联和确认状态

- 使用已验证的管理 WLAN 连接 `192.168.2.1`，按 [恢复入口](../docs/RECOVERY.md#wan1-防护先于公网接入)恢复 Telnet 与 root。先在本机读 `resume`，再保存新 `checkpoint`，比对 boot ID、uplink、WAN1 原厂 DHCP 和 FDB、LAN Web 与 Telnet。WAN1 异常、管理阻塞或写入结果未知时，先只读取证和核对日志。
- 只读执行 `python tools/routerctl.py t09-firewall --mode modem-routed-private --status`。身份核对以本次 `client.owner`、`udhcpc.pid`、执行文件、启动时间、完整 argv 和回调路径为准。查看 `/tmp/wan2-reviewed/dhcp.log`、`lease.state`、`lease.pending`、RPDB、table 102 和 `wb_fdb`。若运行、租约、路由及防护均健康，结束恢复。

## 2. 同一 boot 下已停止或部分停止

- 干净停止时应没有 WAN2 DHCP 客户端、项目租约、临时事务文件及 WAN2 IPv4 地址。table 102 空，19012/19013 已撤，原厂 20015/20016 保留。若同一 boot 部分停止，例如旧 PID 已退出而旧租约和路由仍在，保留原始记录，分别确认每个对象的属主及 `lease.pending` 不存在。核实旧客户端确已退出后，才可按审核后的写计划完成正式 `stop` 的剩余清理。若属主或结果不明，暂缓启动。
- 新版 DHCP 把 table 102 视为独占。若 T14 类临时 19014 或其他测试查表项尚在，只在确认属主及完整匹配后纳入撤除计划。恢复过程中保持对应禁止回落的规则生效。原厂路由、防火墙和全局 FFE 保持原有配置。[T14 实机及复核回执](T14-WAN2-NO-FAILOVER-LIVE-RESULT.md)

## 3. 整机重启后 `/tmp` 已清空

- 用新 boot ID 和冷启动检查点确认原厂 WAN1、LAN 已恢复，br_wan2 不存在，nbif2 为 DOWN、原厂 Route port，table 102 与 19012/19013 无项目残留，且无旧 DHCP、候选 DHCP 或不明运行状态。若出现部分对象，转入第 2 节的归属核对。按本次状态和单独授权制定写入计划，先持有设备写锁并落盘检查点与意图。
- 使用项目已验证的管理口临时 HTTP 与 `wget` 传输机制，把[官方包或本机备份](../docs/DEPLOYMENT.md#2-准备本机文件)中校验匹配的 BusyBox 放到 `/tmp/busybox-arm-softfloat`，只从 `reviewed-scripts/` 暂存四个匹配的新版脚本到新的私有目录 `/tmp/wan2-reviewed`。分别核对两份本地清单、远端大小、SHA256、四脚本 LF 与 `/bin/sh -n`，核对文件为普通文件并赋所需执行权限。先核实 `/tmp` 实际映射到 `/var/tmp`，使 `WAN2_BB` 与 `/proc/PID/exe` 一致。旧版 Table 12 的恢复操作只适用于另行授权的 Table 12 回退。

## 4. 启动和恢复验收

在经过上述核验、处于已知可启动状态、取得本次写授权及检查点后，通过已有受控 root 会话执行一次下面的 `start`。脚本先应用和验证 WAN2 防火墙，再处理网桥，查到 `nbif2` 为 Bridge port 后才启用端口。超时或退出异常时读回实际状态，保持写事务原始记录。

```sh
WAN2_BB=/var/tmp/busybox-arm-softfloat WAN2_FFESKIP=1 WAN2_ALLOW_ICMP_PING=0 /bin/sh /tmp/wan2-reviewed/wan2.sh start
WAN2_BB=/var/tmp/busybox-arm-softfloat WAN2_FFESKIP=1 WAN2_ALLOW_ICMP_PING=0 /bin/sh /tmp/wan2-reviewed/wan2.sh status
```

保存最终检查点。用实际 DHCP ACK 验证租约和网关，核对 `br_wan2` MAC 与唯一成员、带 `proto 242` 的网关及默认路由、`19012 lookup 102` 和 `19013 prohibit`。验证 WAN1 原厂 FDB、管理页、WAN2 入站规则和双向 FFESKIP。用两源实际路由与并行 Ping 取证，若恢复包含 LAN 流量，另做已授权的实际出接口和对称回程测试。最后核对 `resume` 无未决写入。恢复时使用本次租约值，历史 IP 和 PID 仅作对照。
