# NX1-T IPv6 换前缀适配器与控制器操作说明（脱敏版）

本文档说明如何将 DHCPv6-PD 回调事件接入 NX1-T 实机适配器，在保持 WAN1 入站防护、原厂 IPv6 关闭及 WAN2/IPv4 不变的前提下，完成双客户端定向 RA 更新、旧前缀弃用及异常安全回退。

> **入口与仓库边界说明**：
> - **24/7 常驻内存态守护进程**：使用本公开仓库自带的 `tools/nx1t_ipv6_daemon.py`、`tools/ipv6_pd_daemon_hook.sh` 和 `tools/ipv6_pd_daemon_stop.sh`，操作与断电恢复流程见 [IPv6 常驻守护与恢复手册](../../docs/IPV6-DAEMON-RUNBOOK.md)。
> - **短窗口单次/看门狗验收器**：下文提到的 `wan1_ipv6_renumber.py` 仅保留在现场本机私有工作区（含本机客户端列表、凭据和 ARM 二进制缓存），不随公开仓库分发；干净克隆执行离线演练请直接运行公开仓库中的 `tests/test_nx1t_ipv6_daemon.py` 与 `tools/nx1t_ipv6_daemon.py`。

## 前置检查

1. 离线核对本机状态无未决写入：
   ```powershell
   python tools/routerctl.py resume
   ```
2. 采集新鲜只读检查点并确认与基线一致（无残留 IPv6 路由、策略规则或临时链）：
   ```powershell
   python tools/routerctl.py checkpoint --experiment "ipv6-renumber" --stage "pre" --plan "Read-only baseline" --rollback "No writes"
   ```
3. 核实目标客户端各自具有唯一且互异的链路本地地址（`fe80::...`），以及独立外网探测节点具备公网 IPv6。

## 本地联调与回归测试

在公开仓库干净克隆中运行常驻守护进程与 NAT 回环的单元测试及故障注入测试：

```powershell
python -m unittest -v tests/test_nx1t_ipv6_daemon.py tests/test_nx1t_nat_loopback.py
```

在本机完整工作区中运行全部 IPv6 策略、控制器、看门狗、实机适配器与守护进程测试：

```powershell
python -m unittest discover -s tests -p "test_*ipv6*.py" -v
```

## 换前缀执行顺序与安全边界

1. **防护先于路由**：为新 `/64` 创建独立 `ip6tables` 链（放行 `ESTABLISHED,RELATED`，其余 `DROP`），在 `INPUT`（第 1 条）与 `FORWARD`（位于原厂链之前）挂载针对该 `/64` 的拦截规则并复核 `ip6tables -C`。
2. **路由与策略安装**：仅在防护确认就绪后安装 `br0` 路由（`metric 528`）、策略路由表 `606` 默认下一跳及独立策略规则槽（`19061`/`19062`），所有对象写入前先记录到 `owned.ledger`。
3. **核验先于通告**：校验 WAN1 接口身份、OEM `nbif0` 关闭状态、`all/forwarding=1`、全部防护规则及查表结果。任一校验失败则中止通告，保留旧前缀不变。
4. **仅定向 RA 且生命周期跟随真实租期**：写入 `ra.conf`（权限 `600`），RA 的 `AdvValidLifetime` / `AdvPreferredLifetime` / `AdvDefaultLifetime` 严格受真实 DHCPv6-PD 与上游 RA 剩余寿命约束；换前缀时同时通告新 `/64` 与旧 `/64`（`0/0` 弃用），仅面向已核对的目标客户端链路本地地址。
5. **旧前缀退场与三态回读**：等待弃用窗口后，仅按 `owned.ledger` 逐条删除旧 `/64` 策略规则与路由（绝不整表 flush `table 606`）。任何删除失败、`ip ... show` 回读失败或 `radvd` `SIGHUP` 失败，都保留旧防护与现场证据并报错退出。
6. **停机与断电边界**：全部状态位于内存态 `/tmp`，不写 Flash、不重启。断电后清空，需按 [RECOVERY.md](../../docs/RECOVERY.md) 恢复。

## 实机验收结论分类

- **跨租约取得新 `/56` 与多机公网 IPv6 直连**：实机已通过。
- **同 `/56` 下 A→B `/64` 切换与精确台账清理（含看门狗/停机脚本）**：实机与本地故障注入均已通过。
- **单次运行窗口内运营商在线跨 `/56` 换前缀**：**待上游运营商触发实测**（观察窗口内上游未变更 `/56`，严禁通过重启、写 Flash 或变更 Modem 模式强行触发）。
- **上传性能与首包追踪**：作为独立事项跟踪，不混入本阶段验收结论。
