# 磊科 NX1-T 单物理上行改造双 WAN

## IPv6 与 Tailscale 联调

- [模块一 · NX1-T 前缀委派与定向 RA](modules/nx1t-ipv6/README.md)
- [模块二 · rzagent Windows 端点修复及操作单](modules/rzagent-ipv6/README.md)

两台 Windows 客户端已实测同时通过公网 IPv6 直连。自动续租、重新编号和冷启动仍待验收。

这份指南面向有一台磊科 Netcore NX1-T、希望复用同一根上行网线建立两条逻辑 WAN 的操作者。保留原厂 WAN1 DHCP、LAN 和 Wi-Fi。用第二个 MAC 通过 `nbif2` 和 `br_wan2` 独立申请 DHCP，再用 Table 102 为 WAN2 分流。部署在原厂固件的运行环境中。

## 先确认设备和上游

| 项目 | 适用条件 |
| --- | --- |
| 路由器 | Netcore NX1-T，原厂 `CTCRV1.0.1`，ZTE ZX279128R ARMv7，Linux `4.1.25`。其他硬件版本和固件须重新核验。 |
| 管理 | Windows 笔记本直连 NX1-T 的 LAN 或 Wi-Fi。可在受信 LAN 登录 Telnet，并用 `su` 取得 root。示例管理地址为 `192.168.2.1`。 |
| 私网试验 | 上游 Modem 保持路由模式，给两枚不同 MAC 同时分配不同 IPv4 DHCP 租约。上游网段与 NX1-T LAN 不重叠。 |
| 双公网目标 | 运营商需允许两枚 MAC 同时取得各自的公网 IPv4，且上游交付支持两枚 MAC。两条逻辑 WAN 共用物理上行，拔线会同时影响两路。 |
| 现场条件 | 维护窗口、可保留的 LAN 管理路径、能独立接入上游的自有测试机及本机检查点。 |

**实机通过**　Modem 路由模式下的两条私网 DHCP、Table 102、WAN2 独立防火墙与 FFESKIP、启停续租、两路 TCP/UDP、指定 LAN 客户端 NAT 和 WAN2 断线防回落。两条私网租约可以共用同一个公网出口。

**待验收**　两条公网租约同时在线、双公网安全、原厂开机时 WAN1 防护先于公网接入、新版从整机冷启动重建、无人值守持久化。本项目的桥接现场只得到一条公网租约。 [完整验收状态](docs/STATUS.md)

## 从准备到验收

1. **核对原厂基线**。验证 WAN1 有真实 DHCP 和互联网回程，LAN 管理可用，驱动有 `nbif1`、`nbif2` 和 `wan_bridge`，保存写前检查点。发现接口或策略归属异常时先停止。
2. **拉取固定版本并校验**。获取四个已审查脚本、Windows 管理工具，以及从 Debian 官方包提取的匹配 ARM BusyBox。签入版本固定了脚本校验值。
3. **先在私网启动 WAN2**。暂存到独立目录。已有旧版时先完成防火墙和 DHCP 交接。空白设备依据首次部署流程，确认防火墙、FFESKIP 和 Bridge port 后才启用 `nbif2`。等待真实 DHCP ACK 和 Table 102。
4. **验证实际流量**。核对 WAN1 原厂 FDB、LAN 管理、WAN2 的 DHCP 与规则，两源分别测试 TCP/UDP 再并发。从真实上游验证 WAN2 入站过滤。使用 LAN 策略时另验 NAT、回程和断线防回落。
5. **留存恢复资料**。保存现场检查点、文件 SHA256、当前上游模式和停止步骤。脚本和相关运行状态位于临时环境。断电后先恢复 WAN1 防护，再按当时的上游方式恢复 WAN2。

**[打开从零部署指南](docs/DEPLOYMENT.md)** · [断电与恢复](docs/RECOVERY.md) · [改造与验证过程](docs/HISTORY.md) · [可选端口映射](docs/PORT-FORWARDS.md)

## 拉取与离线检查

在 Windows PowerShell 使用 Git for Windows 与 Python 3.13。固定标签用于复现已审查的脚本，部署指南使用当前文档。

```powershell
git clone https://github.com/Wq5881898/nx1t-dualwan.git
Set-Location nx1t-dualwan
git diff --exit-code technical-freeze-2026-12-21-r1 -- reviewed-scripts tools
py -3.13 -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r tools/requirements.txt
.\.venv\Scripts\python.exe -m unittest discover -s tests
```

`git diff` 无输出且退出码为 0 时，部署脚本和工具与冻结标签一致。若有差异，请先核对版本再连接设备。Shell 模拟使用 Git for Windows 的 `sh`。需要 POSIX 语义而在 Windows 跳过的测试可以在 WSL 运行。以上步骤只在本机执行。后续文件校验、取依赖和路由器操作见[部署指南](docs/DEPLOYMENT.md#2-准备本机文件)。

| 文件 | 用途 |
| --- | --- |
| [新版四个脚本和 SHA256SUMS](reviewed-scripts/) | `wan2.sh` 管理生命周期，`wan2-dhcp.sh` 管理租约和 Table 102，`wan2-firewall.sh` 加载 WAN2 防护，`wan2-diagnostics.sh` 只读采集。 |
| [Windows 工具](tools/) | Telnet、完整性校验、检查点、只读诊断和分阶段实机验证。 |
| [旧版 Table 12](recovery/releases/nx1t-routed-baseline-v1/) | 私网历史恢复对照。旧版缺少独立 WAN2 公网防护。 |
| [历史候选脚本](archive/phase2-candidate/) | 审查和差异对照。 |
| [测试与验收报告](tests/test-results.md) | 区分离线模拟、私网实机和仍待验证的公网及启动场景。 |

公开仓库加上 [Debian 官方依赖](https://packages.debian.org/bookworm/armel/busybox-static/download)可准备部署文件。每个现场自行创建凭据、检查点和恢复记录。恢复既有设备时，另备该设备的本机恢复包。
