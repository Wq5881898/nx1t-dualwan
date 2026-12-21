# NX1-T 双 WAN 从零部署

这份指南使用新版 Table 102。首次部署先使用 Modem 路由私网，保留原厂 WAN1。已完成的实机验证覆盖旧版迁移、新版同一 boot 的启停续租与断线恢复。新版从全原厂状态首次启动的整套流程仍需在现场逐项验收。[适用条件与已验收范围](../README.md)

## 1. 接线与基线

```text
上游 Modem（路由模式，DHCP 接受两个 MAC）
 ├─ NX1-T WAN 实体网口
 │    ├─ WAN1 · nbif1 · 原厂 DHCP
 │    └─ WAN2 · nbif2 → br_wan2 · 独立 MAC/DHCP · Table 102
 └─ 独立上游测试机（接 Modem LAN）

NX1-T LAN/Wi-Fi ── Windows 管理机和测试客户端
```

- 核对机型、固件、`nbif1`、`nbif2`、`wb_config` 和 `wb_fdb`。WAN1 须有真实的 DHCP 租约、可用出站回程和指向 `nbif1` 的原厂本地 MAC FDB。Modem LAN 与 NX1-T LAN 使用不重叠的网段。确认上游允许第二个 MAC，且脚本预置的 WAN2 MAC 与驱动、同一上游网段的设备均无冲突。
- 首次部署须确认 `nbif2` 为原厂 Route port 且 DOWN、未被占用。Table 102 与规则优先级 19012、19013 须无冲突。没有未核实的 WAN2 DHCP、租约、防火墙或网桥时才按新装处理。停止时保留新增网桥及其成员。[实机安全边界](../AGENTS.md)

## 2. 准备本机文件

先按 [首页拉取并安装](../README.md#拉取与离线检查)。部署使用 `reviewed-scripts/` 的四个文件及其校验清单。用 Windows PowerShell 从 Debian Bookworm 的 ARM EABI soft-float 包提取经实机验证的同一份 BusyBox，再生成只含部署文件的临时传输目录。

```powershell
$deps = Join-Path (Get-Location) '.venv\nx1t-deps'
New-Item -Path $deps -ItemType Directory -Force | Out-Null
$package = Join-Path $deps 'busybox-static_armel.deb'
$url = 'https://deb.debian.org/debian/pool/main/b/busybox/busybox-static_1.35.0-4+deb12u1+b1_armel.deb'
curl.exe --fail --silent --show-error --location $url --output $package
if ($LASTEXITCODE) { throw 'Debian 包下载失败' }
if ((Get-FileHash -LiteralPath $package).Hash -ne '061813bf602fdec8f81f07afd196a0e1b8ab0223fbbe9d7b4e003ee44130a60f') {
    throw 'Debian 包 SHA256 不匹配'
}
tar.exe -xf $package -C $deps data.tar.xz
if ($LASTEXITCODE) { throw 'Debian 包解包失败' }
tar.exe -xf (Join-Path $deps 'data.tar.xz') -C $deps ./bin/busybox
if ($LASTEXITCODE) { throw 'BusyBox 提取失败' }
$bb = Join-Path $deps 'bin\busybox'
$bbSha = '98fb02116495550c10073f3b793ca84cdbafb65b1bba0ae3f76f3105f4f85572'
if ((Get-FileHash -LiteralPath $bb).Hash -ne $bbSha) { throw 'BusyBox SHA256 不匹配' }

$payload = Join-Path $deps ('payload-' + [guid]::NewGuid().ToString('N'))
New-Item -Path $payload -ItemType Directory | Out-Null
Copy-Item -LiteralPath $bb -Destination (Join-Path $payload 'busybox-arm-softfloat')
$manifest = Get-Content -LiteralPath 'reviewed-scripts/SHA256SUMS'
foreach ($line in $manifest) {
    $hash, $name = $line -split '\s+', 2
    $source = Join-Path 'reviewed-scripts' $name
    if ((Get-FileHash -LiteralPath $source).Hash -ne $hash) { throw "脚本校验失败 $name" }
    Copy-Item -LiteralPath $source -Destination (Join-Path $payload $name)
}
$manifest += "$bbSha  busybox-arm-softfloat"
$checksums = Join-Path $payload 'SHA256SUMS'
[IO.File]::WriteAllText($checksums, ($manifest -join "`n") + "`n", [Text.Encoding]::ASCII)
(Get-FileHash -LiteralPath $checksums).Hash.ToLowerInvariant()
```

记录最后打印的传输清单 SHA256。下载源变化时可从 Debian 归档取相同版本，或从自己的恢复包取哈希一致的二进制。[Debian 官方包与校验信息](https://packages.debian.org/bookworm/armel/busybox-static/download)

## 3. 保存检查点与选择部署路径

Telnet 限受信管理 LAN。首次使用时在 Windows 本机保存自己的凭据。`check` 只连接已经开启的 Telnet，并用 `su` 核对 root。`check --enable-telnet` 需单独授权，该选项此前只做了本地模拟。[工具手册](../tools/README.md)

```powershell
ipconfig
$py = '.\.venv\Scripts\python.exe'
& $py tools/credential_store.py
& $py tools/routerctl.py check
& $py tools/routerctl.py diagnose
& $py tools/routerctl.py resume
& $py tools/routerctl.py checkpoint --experiment WAN2-setup --stage pre-write --plan 'Verify uplink, FDB, WAN2 ownership and manifests before Table 102' --rollback 'Stop owned WAN2 DHCP and routes, retain bridge and firewall, verify WAN1 and LAN'
```

凭据已初始化可跳过对应命令。逐项执行，失败则停。保存本次 boot ID、检查点 ID、传输清单摘要和现场回退步骤。若 `resume` 提示未知写入，先读回现场核实。

- **旧版 Table 12 正在运行**。按 [T09–T10 实机流程](../reports/T09-T10-deployment-plan.md)设置[独立上游测试端](RECOVERY.md#外部验证配置)。先用 `t09-firewall --mode modem-routed-private` 预检，按该阶段授权部署并验证防护。然后用 `t10-migrate --mode modem-routed-private` 预检并另行授权迁移。核对旧 DHCP 与回调已退出再启动新版。迁移完成进入第 5 节。
- **新版已经部署**。按 [Table 102 恢复手册](../reports/TABLE102-RECOVERY-RUNBOOK.md)核对 DHCP 所有权、挂接规则、残留路由与本次 boot。健康时直接进入第 5 节。
- **只有原厂 WAN1**。按下一节在维护窗口内手动暂存并启动新版。`t10-migrate` 需要活跃的旧版，`recover --apply` 仅支持有已验参考检查点的旧版私网恢复。

## 4. 首次启动新版

完成写前检查点和本次授权，保留唯一写操作会话。`routerctl.py exec` 是只读入口。下面的设备写入在受信 LAN 的已授权 root Shell 执行。首装期间保持 Modem 路由私网。

在管理机使用第 2 节的同一 PowerShell 会话。临时服务仅绑定 `check` 显示的管理 LAN IPv4，只提供校验过的部署文件。传输结束用 Ctrl+C 停止。需要放行 Windows 防火墙时，仅允许 NX1-T 管理地址访问此临时端口。

```powershell
$lan = Read-Host '输入 check 显示的笔记本管理 LAN IPv4'
& $py -m http.server 8765 --bind $lan --directory $payload
```

设备上确认 `/tmp` 有空间、目标路径没有现存文件或链接。将示例 IP 换成刚才的管理机地址。在新的私有目录下载，各步失败即停。

```sh
(
    set -eu
    umask 077
    laptop='192.168.2.99'
    [ ! -e /tmp/busybox-arm-softfloat ] && [ ! -L /tmp/busybox-arm-softfloat ] || exit 1
    mkdir -m 700 /tmp/wan2-reviewed
    cd /tmp/wan2-reviewed
    for name in SHA256SUMS busybox-arm-softfloat wan2.sh wan2-dhcp.sh wan2-firewall.sh wan2-diagnostics.sh; do
        wget -O "$name" "http://$laptop:8765/$name"
    done
)
```

先用原厂 `sha256sum`、`/bin/busybox sha256sum` 或现有 `openssl dgst -sha256` 核对 `SHA256SUMS` 与本机打印值，然后用同一可信工具逐个核对五个文件。任一文件不匹配就停止。再次核对 WAN1 FDB、LAN 管理和写前状态，再执行下面的落地和单次启动。临时文件必须来自本次刚核验的目录。

```sh
(
    set -eu
    cd /tmp/wan2-reviewed
    for script in wan2.sh wan2-dhcp.sh wan2-firewall.sh wan2-diagnostics.sh; do
        /bin/sh -n "$script"
    done
    chmod 700 busybox-arm-softfloat wan2.sh wan2-dhcp.sh wan2-firewall.sh wan2-diagnostics.sh
    ./busybox-arm-softfloat ln -T busybox-arm-softfloat /tmp/busybox-arm-softfloat
    BB="$(cd -P /tmp && pwd)/busybox-arm-softfloat"
    WAN2_BB="$BB" WAN2_FFESKIP=1 WAN2_ALLOW_ICMP_PING=0 /bin/sh ./wan2.sh start
)
```

启动脚本先应用 WAN2 防火墙与 FFESKIP，再建网桥，确认驱动报告 `nbif2` 为 Bridge port 后才启用它，并核对 WAN1 FDB。启动异常、命令超时或管理断开时保存结果，再只读核对。回退时保留网桥、WAN1 原厂规则和全局 FFE。

## 5. 验收、停止和恢复

| 验收项 | 通过条件 |
| --- | --- |
| WAN1 与 LAN | WAN1 原厂 DHCP、源路由、出站回程正常，主 MAC 的本地 FDB 仍指向 `nbif1`，LAN 管理 Web、Wi-Fi 和 Telnet 可用。 |
| WAN2 | `br_wan2` MAC 正确，唯一成员是 `nbif2`，驱动显示 Bridge port。DHCP 日志有本次 ACK，租约和网关匹配。`ip -4 route show table 102` 与 `ip -4 rule show` 显示与当前 WAN2 地址相匹配的路由，以及 `19012 lookup 102` 和 `19013 prohibit`。 |
| 两路通信与防护 | 对两路真实租约分别绑定源地址，核对实际出接口和 TCP/UDP 回包，再做并发。从独立上游验证管理口阻断，核对入接口抓包、DROP 与 FFESKIP 计数。 |
| LAN 策略与故障 | 仅为需要分流的客户端配置策略和 NAT。验实际出口与对称回程。断 WAN2 时指定流量禁止回落 WAN1，并复查 WAN1 正常。 |
| 保存结果 | 保存写后检查点、本次 boot ID、DHCP 日志、两路验证与文件校验清单。停用时使用已验的 `wan2.sh stop` 清理项目所属 DHCP 和路由并保留网桥及防护。 |

在受信 root 会话运行 `WAN2_BB="$(cd -P /tmp && pwd)/busybox-arm-softfloat" /bin/sh /tmp/wan2-reviewed/wan2.sh status` 查验运行状态。经过现场授权并核对项目归属后，用相同命令将 `status` 换成 `stop`，再核对 WAN1、Table 102 和规则。只需验证路由器自身双路时，到第 5 节的双路通信验证即可。LAN 分流按实际使用需求另行配置。 [双路 TCP/UDP](../reports/T12-TCP-UDP-LIVE-RESULT.md) · [指定客户 NAT](../reports/T13-LAN-NAT-LIVE-RESULT.md) · [断线与恢复](../reports/T14-WAN2-NO-FAILOVER-LIVE-RESULT.md)

## 6. 双公网和可选业务

双公网另开维护窗口。确认运营商能同时交付两条租约，先核验 WAN1 管理面防护与回退路径，保留 WAN2 防火墙与 FFESKIP。使用两份真实 DHCP ACK、实际出口和独立外网入站结果判断。私有 IPv4 和运营商共享地址另行识别。只收到一条公网租约时暂停双路验收。[双公网预检](../reports/STEP10-PUBLIC-BRIDGE-PRECHECK.md) · [私有 IPv4](https://www.rfc-editor.org/rfc/rfc1918) · [运营商共享地址](https://www.rfc-editor.org/rfc/rfc6598)

业务转发是部署后的可选步骤，按自己的目标主机和服务选择端口。[端口映射说明](PORT-FORWARDS.md) · [断电恢复](RECOVERY.md)
