# 断电恢复与重新验收

## 本机资料和离线检查

每个现场独立保存冻结恢复 ZIP、相邻的 `.zip.sha256` 和 Windows 本机凭据。恢复包含 `RECOVERY-START-HERE.md`、`MANIFEST.json`、已验证检查点、DHCP 原始证据、WAN1 三条转发恢复卡和对应制品。公开仓库给出通用流程。恢复到新笔记本时，在受信 Windows 用户下通过隐藏输入重新初始化凭据，原 Windows 用户绑定的 DPAPI 凭据不直接迁移。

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

## WAN1 三条业务转发

以本人冻结 ZIP 内的 `recovery/port-forwards/RESTORE-WAN1-TCP-THREE.md` 和 `WAN1-TCP-THREE.json` 为对照。示例的服务清单为 TCP 80 到 STT HTTP、TCP 443 到 STT HTTPS、TCP 29065 到 NAS OpenVPN。使用本次 WAN 租约及确认过的 LAN 地址，只恢复这三条 DNAT 和相匹配的窄范围 FORWARD。原厂虚拟服务器若已经有相同条目，先核对规则归属及范围，避免重复。复测 HTTP 跳转、HTTPS 上传和业务回程。OpenVPN 登录与隧道另行测试。

## 选择 WAN2 恢复版本

- **旧版 Table 12。** `recover --apply` 仅用于经验收的 `nx1t-routed-baseline-v1` 路由私网，且需要当前 boot、完整现场对照、实际计划摘要和单次授权。从本人备份取 `busybox-arm-softfloat` 并核对 [SHA256SUMS](../recovery/releases/nx1t-routed-baseline-v1/SHA256SUMS)。旧版没有公网 WAN2 独立防火墙支持。
- **新版 Table 102。** 使用 [受控恢复手册](../reports/TABLE102-RECOVERY-RUNBOOK.md)和 [新版校验清单](../reviewed-scripts/SHA256SUMS)。确认旧 DHCP 客户端与回调已退出，防火墙和 FFESKIP 先于 `nbif2` 启用，确认 Bridge port 再启动。使用当前真实 DHCP ACK，不重放历史地址。在单公网模式先恢复 WAN1 和业务转发，WAN2 公网恢复等第二条租约可以领取后再继续。

## 外部验证配置

实机探测仅使用由操作者控制并授权的上游设备。`NX1T_UPSTREAM_TEST_SSH` 指定私网上游 SSH 别名，`NX1T_UPSTREAM_TEST_INTERFACE` 指定测试接口，默认 `ens3`。公开双公网验证另外使用 `NX1T_PUBLIC_TEST_SSH` 与 `NX1T_PUBLIC_TEST_IPV4`，后者为该测试机的公网 IPv4。SSH 主机密钥须按正常流程验证。验证臂需与现有探针哈希相符，使用本人恢复记录中的已验制品。
