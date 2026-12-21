# NX1-T 双 MAC 双 WAN

适用于磊科 Netcore NX1-T、CTCRV1.0.1、ZX279128R ARMv7、Linux 4.1.25。项目保留原厂 WAN1，在单条物理上行上用第二个 MAC 建立独立 WAN2。提供 Windows Telnet 管理工具、两代 WAN2 实现、实机改造过程、离线测试和恢复手册。

**阶段状态为技术冻结。** Modem 路由模式下的私网双 WAN 已实机验收。桥接后只验证了 WAN1 单公网和指定服务转发。第二条公网租约、双公网入站防护、新版整机冷启动和无人值守启动仍待实机验收。[阶段状态](docs/STATUS.md) · [改造过程](docs/HISTORY.md) · [端口转发](docs/PORT-FORWARDS.md)

## 快速拉取

在 Windows 上需要 Git、Python 3.13。运行 Shell 模拟测试还需要 Git for Windows 自带的 `sh`。部分 POSIX 测试需要 WSL。以下命令均在本机运行，最后一条是离线测试，使用本机模拟制品。

```powershell
git clone https://github.com/Wq5881898/nx1t-dualwan.git
Set-Location nx1t-dualwan
py -3.13 -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r tools/requirements.txt
.\.venv\Scripts\python.exe -m unittest discover -s tests
```

首次连接自己的 NX1-T 前，先用 `ipconfig` 确认笔记本在 `192.168.2.0/24` 管理网，从本机控制台执行 `tools/credential_store.py` 保存自己的凭据。登录、`su` 和原厂 CGI 使用各自的口令。正常 `check` 只登录已开启的 Telnet、执行 `su` 和验证 `UID=0`。

```powershell
.\.venv\Scripts\python.exe tools/credential_store.py
.\.venv\Scripts\python.exe tools/routerctl.py check
.\.venv\Scripts\python.exe tools/routerctl.py exec "id && uptime"
```

`check --enable-telnet` 是单独的管理写入入口，只在隔离的管理 LAN 和明确授权下使用。它经过本地模拟验收。命令、超时与日志说明见 [工具手册](tools/README.md)。

## 文件与版本

| 路径 | 内容 |
| --- | --- |
| [`tools/`](tools/) | Telnet、文件读写核对、检查点、恢复计划、实机验收与离线预检源码。 |
| [`reviewed-scripts/`](reviewed-scripts/) | SHA256 锁定的新版 Table 102 四脚本，已验收范围为 Modem 路由私网。 |
| [`recovery/releases/nx1t-routed-baseline-v1/`](recovery/releases/nx1t-routed-baseline-v1/) | 已验旧版 Table 12 的脚本及完整制品指纹。匹配的 ARM BusyBox 由所有者从本机恢复包取用。 |
| [`archive/phase2-candidate/`](archive/phase2-candidate/) | 第二阶段原始候选源码，仅作审查对照。部署使用与现场状态匹配的已验版本。 |
| [`docs/`](docs/) 和 [`reports/`](reports/) | 改造过程、验收记录、适配限制、断电及双公网手册。 |
| [`tests/`](tests/) | 本地模拟和回归。 |

## 断电快速恢复

源码仓库提供可拉取的工具和操作说明。**恢复自己这台设备时，还要使用本机冻结恢复包及自己的凭据。** 凭据文件、现场检查点、原始流量日志、设备标识、固件镜像和 BusyBox 二进制均只在现场侧管理。

1. 从独立目录核对冻结恢复 ZIP 及 SHA256，运行 `recovery-preflight --backup <ZIP>`，再按恢复清单核对启动状态。空克隆没有已验设备检查点。
2. 先隔离公网 WAN，从受信 LAN 恢复 WAN1 本机防护。确认规则和 LAN 管理后再接公网，验证 DHCP、出站回程和入站阻断。
3. 按实际 WAN 租约和 LAN 目标恢复经过验证的三条转发。第二条公网租约可用且 WAN2 防护通过复核后，再另行执行新版 Table 102 验收。

[恢复入口及回退](docs/RECOVERY.md) · [实机安全边界](AGENTS.md)
