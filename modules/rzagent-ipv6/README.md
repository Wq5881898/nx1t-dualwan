# 模块二 · rzagent 的 Windows IPv6 源地址

实机观察到 Windows 选用新生成的临时公网 IPv6，Tailscale 通告里仍有旧地址。对端向已通告的候选发 UDP，收到的报文来自另一个地址，路由器的状态规则无法把它归到已有流。临时排除那一条随机地址后，Windows 选用两台客户端都已收到的端点，两台同时直连。

## 管理员操作单

在约定维护窗口内，从 rzagent 本机或独立管理通道打开**管理员 PowerShell**。第 2 步修改整台 rzagent 的 IPv6 临时地址生成策略，先确认这台主机可接受。保留现有防火墙、IPv4、Tailscale 登录状态和入站端口设置。

1. **保存原策略并盘点当前地址。** 保存文件仅供本机回退。

   ```powershell
   $backup = Join-Path $env:USERPROFILE 'rzagent-ipv6-privacy-before.json'
   if (Test-Path -LiteralPath $backup) { throw 'Backup already exists. Review it first.' }
   [pscustomobject]@{
       UseTemporaryAddresses = (Get-NetIPv6Protocol).UseTemporaryAddresses.ToString()
   } | ConvertTo-Json | Set-Content -LiteralPath $backup -Encoding UTF8
   Get-NetIPAddress -AddressFamily IPv6 |
       Where-Object { $_.IPAddress -match '^[23]' } |
       Select-Object IPAddress, InterfaceAlias, AddressState, SuffixOrigin, SkipAsSource
   ```

2. **停止生成新的临时 IPv6。** 读回策略并核对仍存在的 IPv6 地址。若现有临时地址仍被选用，保存读回结果。等待它弃用，或与协调方确认后只对已经确认的单条当前随机源应用临时源地址排除。无需删地址、重启或关闭网卡。

   ```powershell
   Set-NetIPv6Protocol -UseTemporaryAddresses Disabled -ErrorAction Stop
   Get-NetIPv6Protocol | Select-Object UseTemporaryAddresses
   ```

3. **把结果交给协调方。** 等 NX1-T 为测试机重新发放 IPv6，代入协调方提供的任一客户端当前公网地址，比较 Windows 为该地址选用的 IPv6 和 Tailscale 本机端点。只分享核对所需的字段，通过私下渠道交接。

   ```powershell
   $destination = Read-Host '粘贴协调方提供的测试客户端公网 IPv6'
   Find-NetRoute -RemoteIPAddress $destination |
       Where-Object { $_.IPAddress } |
       Select-Object IPAddress, InterfaceAlias, SkipAsSource
   $map = tailscale debug netmap | Out-String | ConvertFrom-Json
   $map.SelfNode.Endpoints | Where-Object { $_ -match '^\[[23]' }
   ```

   通过条件是实际选中的地址也出现在通告端点里，而且两台客户端都收到该端点并同时直连。持久效果待后续地址更新或计划重启后复测。

## 回退

读取第 1 步的原值并恢复。若单独改过某条地址的 `SkipAsSource`，用原现场记录恢复该地址的旧值。只改了本模块所示的主机策略时，执行以下命令即可恢复它。

```powershell
$backup = Join-Path $env:USERPROFILE 'rzagent-ipv6-privacy-before.json'
$saved = Get-Content -LiteralPath $backup -Raw | ConvertFrom-Json
Set-NetIPv6Protocol -UseTemporaryAddresses $saved.UseTemporaryAddresses -ErrorAction Stop
Get-NetIPv6Protocol | Select-Object UseTemporaryAddresses
```

[Microsoft IPv6 配置](https://learn.microsoft.com/en-us/powershell/module/nettcpip/set-netipv6protocol) · [Tailscale IPv6](https://tailscale.com/docs/concepts/ipv6) · [NX1-T 协同验收](../nx1t-ipv6/README.md)
