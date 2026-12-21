# T10 新版 WAN2 安全迁移实机验收

> 公开版本对现场地址、MAC 和路径作了匿名化。原始检查点、日志和恢复包由现场所有者单独保存。

**2026-12-20 实机迁移及本阶段验证通过，提交项目所有者验收。** Modem 维持路由私网，T09 独立防火墙及 `FFESKIP=1` 继续生效。四个候选与 T09 所验 SHA256 一致。其他阶段未启动。

## 实际切换时间

| UTC 时间 | 埃德蒙顿时间 | 实机结果 |
| --- | --- | --- |
| 22:30:45.915 | 15:30:45.915 | 核对 PID 3934、starttime 116246、可执行文件 inode、完整 argv 和旧租约后，向旧 WAN2 DHCP 发送一次 TERM。 |
| 22:30:47.645 | 15:30:47.645 | 确认旧 PID 和全量扫描中的旧 DHCP 与回调已经退出。 |
| 22:30:48.997 | 15:30:48.997 | 旧对象仍与检查点一致，使用指纹匹配的旧回调执行 `deconfig`。旧地址、表 12 两条路由和 20014 均消失。20015/20016 两条原厂规则保留。 |
| 22:30:53.265 | 15:30:53.265 | 独立目录的新版 `start` 执行一次，退出 0，确认新 PID 26988 和已提交租约。自 TERM 发送约 7.35 秒。 |
| 22:31:24.634 | 15:31:24.634 | 读回规则、双 WAN 通信、真实上游阻断全部通过并关闭写事务。自 TERM 发送约 38.72 秒。 |

首次只读预检发现，系统把 `/tmp` 解析为 `/var/tmp`，旧进程的 `/proc/PID/exe` 返回规范路径。核对两个路径指向同一 inode 和既有 BusyBox 指纹后，使用 `WAN2_BB=/var/tmp/busybox-arm-softfloat` 启动新版，使脚本的严格身份检查匹配实机。首次预检期间没有设备写入。原版运行文件、候选文件和本地稳定归档均保留原字节。

## 实测结果

| 验证 | 实机证据 |
| --- | --- |
| 实际 DHCP 租约 | 新 DHCP 的日志记录 DISCOVER、SELECT 和取得 `10.0.0.12`，服务器 `10.0.0.1`，租期 `172800` 秒。`lease.state` 为 `v3 10.0.0.12 10.0.0.1 102 19012`，地址标签为 `br_wan2:nx`。新进程的 PID、starttime、完整 argv 与所有权文件一致。无待提交租约。 |
| RPDB 和路由 | `19012: from 10.0.0.12 lookup 102`，`19013: from 10.0.0.12 prohibit`。table 102 有 `default via 10.0.0.1 dev br_wan2 proto 242 onlink` 及网关主机路由，table 12 为空。WAN1 所用 table 11 和原厂规则保持原值。 |
| WAN1 与 LAN | `nbif1 10.0.0.59/24`，原厂 WAN1 DHCP BOUND。主 MAC `02:00:00:01:00:02` 的本地 FDB 仍指向 `nbif1`。管理 WLAN 源 `192.168.2.20`，LAN Telnet、HTTP 和 HTTPS 建连成功，实际 HTTP 首页读回 200。 |
| 双 WAN 通信 | WAN1 `10.0.0.59` 经 `nbif1`，WAN2 `10.0.0.12` 经 `br_wan2`，并行源绑定 Ping `1.1.1.1` 分别 3/3，均经 `10.0.0.1`。 |
| 真实上游阻断 | VM `nx1t-upstream-test` 在 Modem LAN，经 `ens3` 从 `10.0.0.218` 直达 WAN2。迁移前后均用新源端口探测 TCP 23/80/443/3517 和 UDP 53。迁移后五组探测在 `br_wan2` 抓到并核对 WAN2 目标 MAC，全部超时。低端口 TCP、管理端口 TCP、低端口 UDP 的 DROP 分别增加 3、1、1。 |
| T09 规则及 FFE | IPv4、IPv6 和 ebtables 规则前后相同。FFESKIP 入向增加 13，出向增加 3，目标链增加 16，统计窗口含上游探测和出站 Ping。全局 FFE/HFF 设置维持。没有重建或解绑网桥。 |
| 事务记录 | `resume` 为 `block_write=false`，未知命令为空。实机 boot ID 为 `example-boot-id`，前后一致。 |

## 原始证据与绝对路径

| 用途 | 路径 |
| --- | --- |
| 本报告 | `workspace\reports\T10-LIVE-RESULT.md` |
| 主事务日志 | `workspace\logs\20261220T223016.615730Z-b98d96dd.jsonl` |
| 结构化结果 | `workspace\logs\20261220T223016.615730Z-b98d96dd.t10-result.json` |
| 写前检查点 | `workspace\checkpoints\20261220T223017.996021Z-ffe19016e7.json` |
| 写后检查点 | `workspace\checkpoints\20261220T223053.266778Z-d4ebb84682.json` |
| 迁移前抓包 | `workspace\logs\20261220T223016.615730Z-b98d96dd.t10-before.pcap` |
| 迁移后抓包 | `workspace\logs\20261220T223016.615730Z-b98d96dd.t10-after.pcap` |
| 新版 DHCP 原始日志 | `workspace\checkpoints\artifacts\20261220T223053.266778Z-d4ebb84682\tmp__wan2-reviewed__dhcp.log` |
| 规则只读复查 | `workspace\logs\20261220T223153.578950Z-8ee8b64f.jsonl` |
| 只读复查检查点 | `workspace\checkpoints\20261220T223154.627712Z-19eb812577.json` |
| T10 工具 | `workspace\tools\t10_migration.py` |

本阶段只执行一次新版启动。后续启停与续租测试、双 WAN TCP/UDP 业务、LAN 转发和 NAT、断线及公网验证、持久化均待后续授权。当前新版和防火墙是临时运行配置。`resume` 的 `latest_stable` 仍指向原版私网恢复检查点，T10 的写后快照已单独封存，未提升到稳定恢复版本。

后续只读复查确认三张 WAN2 防火墙相关规则表和 table 102 与写后检查点一致。恢复工具的五项本地回归全部通过。
