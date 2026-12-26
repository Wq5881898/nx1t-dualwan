# NX1-T IPv6 换前缀适配器与控制器操作说明（脱敏版）

本文档说明如何将 DHCPv6-PD 回调事件接入 NX1-T 实机适配器，在保持 WAN1 入站防护、原厂 IPv6 关闭及 WAN2/IPv4 不变的前提下，完成双客户端定向 RA 更新、旧前缀弃用及异常安全回退。

## 前置检查

1. 离线核对本机状态无未决写入：
   ```powershell
   python tools/routerctl.py resume
   ```
2. 采集新鲜只读检查点并确认与基线一致（无残留 IPv6 路由、策略规则或临时链）：
   ```powershell
   python tools/routerctl.py checkpoint --experiment "ipv6-renumber" --stage "pre" --plan "Read-only baseline" --rollback "No writes"
   ```
3. 核实两台目标客户端各自具有唯一且互异的 WLAN 链路本地地址（`fe80::...`），以及独立外网探测节点具备公网 IPv6。

## 本地联调与回归测试

运行策略、控制器及实机适配器（有状态模拟路由器）全部单元测试：

```powershell
python -m unittest discover -s tests -p "test_*ipv6*.py" -v
```

离线核验 RAM 运行包构建与 SHA256 校验：

```powershell
python tools/wan1_ipv6_renumber.py
```

## 换前缀执行顺序与安全边界

1. **防护先于路由**：为新 `/64` 创建独立 `ip6tables` 链（放行 `ESTABLISHED,RELATED`，其余 `DROP`），在 `INPUT` 与 `FORWARD` 挂载针对该 `/64` 的拦截规则并复核 `ip6tables -C`。
2. **路由与策略安装**：仅在防护确认就绪后安装 `br0` 路由（`metric 528`）、策略路由表 `606` 默认下一跳及独立策略规则槽（`19061`/`19062`）。
3. **核验先于通告**：校验 WAN1 接口身份、OEM `nbif0` 关闭状态、`all/forwarding=1`、全部防护规则及 `ip -6 route get ... iif br0` 查表结果。任一校验失败则中止通告，保留旧前缀不变，由 `tick()` 按「先删候选路由、再删候选防护」安全回退。
4. **仅双机定向 RA**：写入 `ra.next`（权限 `600`），通过 `radvd -c -C` 语法校验后原子替换 `ra.conf`；换前缀时同时通告新 `/64`（短生命周期）与旧 `/64`（首选/有效寿命 `0/0`），仅面向已核对的两台 WLAN 链路本地地址。
5. **旧前缀退场**：等待客户端接收弃用 RA 后，先删除旧 `/64` 策略规则与路由并核实清空，**仅在旧路由确认清空后**记录规则计数并删除旧 `/64` 防护链。若删路由失败则保留旧防护，等待后续 `tick()` 重试。
6. **看门狗与清理**：运行期间路由器侧 RAM 看门狗监控心跳；正常退出或心跳超时时自动发零寿命 RA、停 `radvd`、删路由并按序撤除防护，最终释放 DHCPv6 租约、清理 `/tmp/nxpd-*`、采集写后检查点并复核 WAN1 IPv4 连通性。

## 实机验收入口

- 单窗口实机验收（验证当前委派 `/56`、入站防护、双机公网 IPv6 出站/回程与并发直连，随后自动撤回）：
  ```powershell
  python tools/wan1_ipv6_renumber.py --live-once
  ```
- 修订版看门狗失联实机验收（停止心跳触发路由器侧看门狗按 `owned.ledger` 精确撤回 RA/路由/防护，并核验双机退场）：
  ```powershell
  python tools/wan1_ipv6_renumber.py --live-watchdog-test
  ```
- 单窗口实机续租与换前缀核验（验证初始直连后向 `odhcp6c` 发送 `SIGUSR1` 触发真实 `RENEW -> REPLY`，自动处理同前缀续租或 A→B 换前缀并复验双机直连）：
  ```powershell
  python tools/wan1_ipv6_renumber.py --live-renew-check
  ```
- 长窗口实机验收（等待自然续租或上游在租约内推送新 `/56` 并自动完成 A→B 切换验证）：
  ```powershell
  python tools/wan1_ipv6_renumber.py --live-hold
  ```
- 若上游在单次租约窗口内始终分配同一 `/56`，记录为「真实换前缀待验证」，严禁通过重启、写 Flash 或变更 Modem 模式强行触发。
