# 断电恢复与重新验收

## 本机资料和离线检查

首次部署从 [NX1-T 双 WAN 从零部署](DEPLOYMENT.md) 开始。每个现场另存自己的检查点、已核验脚本和 BusyBox、上游模式以及回退记录。已封存现场可用冻结恢复 ZIP 和相邻的 `.zip.sha256` 核对原始证据及可选的端口映射恢复资料。恢复到新笔记本时，在受信 Windows 用户下通过隐藏输入初始化自己的凭据。Windows 用户绑定的 DPAPI 凭据不直接迁移。

```powershell
.\.venv\Scripts\python.exe tools/routerctl.py recovery-preflight --backup 'C:\Recovery\NX1T-RECOVERY-YYYYMMDDTHHMMSSZ.zip'
.\.venv\Scripts\python.exe tools/routerctl.py resume
```

如果要用冻结时的工具和日志续接，把本人备份解压到独立目录，在该目录安装 `tools/requirements.txt`，再运行其中的 `resume`。重建当前设备前先采集新的现场检查点。历史记录用于比对，避免盲目回放。`resume` 报告未知写入时，优先复核实际设备效果，不自动重发修改命令。

## WAN1 防护先于公网接入

1. 设备已经上电而入站防护无法确认时，隔离上游 WAN。保留 LAN 管理路径。对照本次 boot ID，确认原厂 LAN、管理页和设备身份。
2. LAN TCP 23 已开时运行 `routerctl.py check`。确认为关闭时，获准后可使用手动原厂入口或经本地模拟验收的 `routerctl.py check --enable-telnet`。该选项使用本机保存的三个凭据，经直连 LAN 最多提交一次 CGI，然后登录并执行 `su` 与 `id`。请求结果不明时停止重发。
3. 保存设备写前检查点。恢复仅针对 WAN1 本机 `INPUT` 的 TCP 23/80/443/3517 及 UDP 53/3517 防护，确认排序、LAN 管理、DHCP、必要回程和 IPv6 范围。防护不明确时保持 WAN 隔离。
4. 保护通过后接回上游，核对原厂 DHCP、主 MAC FDB、真实 WAN1 出口和回程。确认 DHCP 阶段没有改变规则作用顺序，先验证本机管理端口的真实上游阻断，再恢复转发。

## 可选业务转发与内网 NAT 回环

先确认该现场是否使用端口映射。只恢复现场清单中明确需要的业务，并以本次 WAN 租约及目标 LAN 主机的地址为准。若原厂虚拟服务器已经有对应条目，先核对归属和范围，避免重复。通用过程和验收边界见 [端口映射说明](PORT-FORWARDS.md)。

若现场需要内网设备通过公网域名/公网 IP 访问已映射服务（Hairpin NAT），在 WAN1 防护和原厂 `portmapp` 就绪后，按**显式授权白名单**执行幂等内存态恢复（采用 `_NEW` 暂存链与 `_OLD` 备份链分段切换，核验双向跳转后再清理旧链，任一步失败自动还原两侧旧链与旧跳转；默认拒绝无白名单全量镜像；不写 Flash，断电后自动清空需重新执行；详见 [NAT 回环恢复手册](NAT-LOOPBACK-RUNBOOK.md)）：

```powershell
# 示例：仅镜像现场授权的 80/443 端口（或用 --allow tcp:443->192.0.2.5:443 / NX1T_LOOPBACK_ALLOW）
.\.venv\Scripts\python.exe tools/nx1t_nat_loopback.py recover --allow-ports 80,443
```

## WAN1 常驻内存态 IPv6（DHCPv6-PD + 定向 RA + 入站防护）

若现场需要为指定 LAN 主机持续提供公网 IPv6 出站与直连（不启用原厂 IPv6、不写 Flash、断电后需重新恢复），在 WAN1 就绪且本机已备好 ARM 依赖包后，按现场客户端链路本地清单执行幂等恢复命令启动路由器侧 24/7 内存态守护进程（详见 [IPv6 常驻守护与恢复手册](IPV6-DAEMON-RUNBOOK.md)）：

```powershell
# 示例：通过 --client / --clients-file 或环境变量 NX1T_IPV6_CLIENTS 指定本现场客户端 fe80:: 地址
.\.venv\Scripts\python.exe tools/nx1t_ipv6_daemon.py recover --clients-file C:\path\to\site-ipv6-clients.txt
```

> **入口区分与验收边界**：
> - `tools/nx1t_ipv6_daemon.py`（本公开仓库自带）为 **24/7 常驻内存态守护进程**入口；
> - 短窗口单次/看门狗验收工具（`wan1_ipv6_renumber.py`）仅保留在本机私有现场包中，见 [IPv6 换前缀操作说明](../modules/nx1t-ipv6/RENUMBER-RUNBOOK.md)。

## 选择 WAN2 恢复版本

- **旧版 Table 12。** `recover --apply` 仅用于经验收的 `nx1t-routed-baseline-v1` 路由私网，且需要当前 boot、完整现场对照、实际计划摘要和单次授权。从[官方包或本机备份](DEPLOYMENT.md#2-准备本机文件)取 `busybox-arm-softfloat` 并核对 [SHA256SUMS](../recovery/releases/nx1t-routed-baseline-v1/SHA256SUMS)。旧版没有公网 WAN2 独立防火墙支持。
- **新版 Table 102。** 使用 [受控恢复手册](../reports/TABLE102-RECOVERY-RUNBOOK.md)和 [新版校验清单](../reviewed-scripts/SHA256SUMS)。确认旧 DHCP 客户端与回调已退出，防火墙和 FFESKIP 先于 `nbif2` 启用，确认 Bridge port 再启动。使用当前真实 DHCP ACK，不重放历史地址。在单公网模式先恢复 WAN1 和业务转发，WAN2 公网恢复等第二条租约可以领取后再继续。

## 外部验证配置

实机探测仅使用由操作者控制并授权的上游设备。`NX1T_UPSTREAM_TEST_SSH` 指定私网上游 SSH 别名，`NX1T_UPSTREAM_TEST_INTERFACE` 指定测试接口，默认 `ens3`。公开双公网验证另外使用 `NX1T_PUBLIC_TEST_SSH` 与 `NX1T_PUBLIC_TEST_IPV4`，后者为该测试机的公网 IPv4。SSH 主机密钥须按正常流程验证。验证臂需与现有探针哈希相符，使用本人恢复记录中的已验制品。
