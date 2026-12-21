# T12 双 WAN TCP/UDP 实机验收

> 公开版本对现场地址、MAC 和路径作了匿名化。原始检查点、日志和恢复包由现场所有者单独保存。

**2026-12-20 实机验证通过，提交项目所有者验收。** T11 已由所有者验收。本轮在 Modem 路由私网运行，WAN2 防火墙和 `FFESKIP=1` 保持生效。两个 WAN 先各自通过 TCP、UDP 验证，再同时运行四条流。本轮在 `22:55:09 UTC` 完成，后续阶段未启动。

## 实机结果

测试从 NX1-T 发起，分别绑定两个 WAN IPv4，以 TCP 和 UDP 向 `1.1.1.1:53` 发出 `example.com` 的 A 记录查询。每个流完成三次真实查询。探测核对 TCP 建连和应用层响应，对每个 DNS 响应检查事务 ID、问题、返回状态和应答数。[Cloudflare 标准解析器地址](https://developers.cloudflare.com/1.1.1.1/ip-addresses/)

| 轮次 | 源地址和抓到的实际接口 | TCP 有效应答 | UDP 有效应答 |
| --- | --- | --- | --- |
| 仅 WAN1 | `10.0.0.59` → `nbif1` | 3/3 | 3/3 |
| 仅 WAN2 | `10.0.0.12` → `br_wan2` | 3/3 | 3/3 |
| 并发 WAN1 | `10.0.0.59` → `nbif1` | 3/3 | 3/3 |
| 并发 WAN2 | `10.0.0.12` → `br_wan2` | 3/3 | 3/3 |

共得到 24/24 个有效响应。两路源地址路由均选中现用 Modem `10.0.0.1`。单路和并发轮次均同时在 `nbif1`、`br_wan2` 抓包。核对源/目标 IP 与端口、TCP 双向握手、DNS 请求/响应事务 ID、出向源 MAC 和回包目标 MAC。选定测试流只出现在各自的预期接口。`br_wan2` 的唯一成员仍为 `nbif2`。

并发轮的四条流在抓包时钟下共享 **608.415 毫秒**活动窗口，计算方式为四条流最早结束的最后响应时间减去最晚开始的首个请求时间。并发 WAN1 TCP/UDP 源端口为 27364/26300，WAN2 为 29952/24224。

## 配置及保护复核

- 写前和清理前检查点中的原厂防火墙与 WAN2 专用规则一致。WAN2 DHCP 仍为 T11 的进程与租约，`table 102` 和 `19012/19013` 保持。WAN1 DHCP、FDB 和路由核对通过，LAN 管理首页返回 HTTP 200。
- 检查时段内 WAN2 的 FFESKIP 入向跳转计数增加 41、出向增加 26，目标链增加 67。WAN2 INPUT 的 TCP `ESTABLISHED` 返回计数增加 16，UDP 增加 6。计数为整段窗口的变化，各测试流的归属由抓包证明。
- 探针由本机交叉编译为静态 `linux/arm` 软浮点程序，仅在路由器的私有 `/tmp` 目录临时运行，上传以文件大小和 SHA256 校验。测试结束后删除远端探针和目录并复查路径消失。`resume` 显示 `block_write=false`，未知命令为空。本地工具回归 15 项通过。[Go ARM 支持](https://go.dev/wiki/GoArm)

本次验收覆盖路由器主动发起的 IPv4 TCP/UDP DNS 业务和两路逻辑出口并发。公网双地址、LAN 客户端转发与 NAT、WAN2 断线及持续吞吐留在各自后续阶段。

## 命令和证据

```powershell
python tools/routerctl.py t12-transport --mode modem-routed-private --reference 20261220T224359.009336Z-dad95b8566 --probe .\.t12-build\dns-transport-probe-arm
```

| 用途 | 绝对路径 |
| --- | --- |
| 本报告 | `workspace\reports\T12-TCP-UDP-LIVE-RESULT.md` |
| 完整日志 | `workspace\logs\20261220T225351.544125Z-402486db.jsonl` |
| 三轮结构化结果、接口和抓包索引 | `workspace\logs\20261220T225351.544125Z-402486db.t12-result.json` |
| 双路并发的 WAN1 抓包 | `workspace\logs\20261220T225351.544125Z-402486db.parallel.nbif1.pcap` |
| 双路并发的 WAN2 抓包 | `workspace\logs\20261220T225351.544125Z-402486db.parallel.br_wan2.pcap` |
| 测试前检查点 | `workspace\checkpoints\20261220T225353.125302Z-be13f176a7.json` |
| 测试后检查点 | `workspace\checkpoints\20261220T225456.420261Z-f0b62491cb.json` |
| 抓包与校验执行代码 | `workspace\tools\t12_transport.py` |
| 探针源代码 | `workspace\tools\dns_transport_probe.go` |
| 本机探针副本 | `workspace\.t12-build\dns-transport-probe-arm` |

探针 SHA256 为 `bb9ae34fdb887e94c3cb8d3a44d8c8a197c648c19c27ff657201de228be2cb17`。Go 1.24.12 工具链按发布页 SHA256 校验后使用，便携构建目录仅保存在项目内。[Go 发布包及指纹](https://go.dev/dl/)
