# 模块一 · NX1-T 前缀委派与定向 RA

适用设备为 Netcore NX1-T，CTCRV1.0.1，ARMv7 Linux 4.1.25。使用 WAN1 和上游桥接连接。要求 ISP 支持 DHCPv6-PD、LAN 管理路径可用，以及一个有公网 IPv6 的独立探测端。两个 Windows 客户端共享同一 /64，各自通过 SLAAC 获得地址。

## 实机过程

1. 原厂 WAN/LAN 自动 IPv6 保持关闭。核对 WAN1 的接口身份、boot ID、FDB、防火墙和 IPv4 基线。
2. 用位于 RAM 的 ARM odhcp6c 从 nbif1 发起 IA_PD，不请求 IA_NA。现场显式 /56 提示获委派。使用实际租约和上游 RA 下一跳。
3. 在 WAN1 用外部节点验证路由器本机和转发目标，抓包与拒绝计数对应。随后为试验 /64 预装 IPv6 入站拒绝，仅放行已建立或相关的转发回程。
4. 安装仅对试验 /64 生效的路由策略，再通过 radvd 向两台已核实的 WLAN 链路本地地址发单播 RA。保持 WAN2、IPv4 和原厂网桥成员的配置。
5. 两台同时执行 Tailscale Ping。修正远端实际源地址与通告不一致后，两台均实测 4/4 直连。日常验证还应覆盖地址轮换、续租和新前缀。
6. 结束时向相同客户端发送零寿命通告，停 RA，释放租约，仅清理试验拥有的路由、规则与 RAM 文件。复核两台默认路由及 WAN1 IPv4。

## 续租与重新编号

客户端留在前台或受监管进程中，由客户端执行 Renew 和 Rebind。同一 /56 续租时刷新 RA 有效期。前缀变化时先保护和路由新 /64，通过核验后发布新通告并弃用旧前缀，旧路由撤回后再清理旧过滤规则。没有有效租约、下一跳失效或接口身份漂移时停止通告。

仓库提供本地策略模块和三组测试，可离线运行。自动应用路由及 RA 的控制器、续租和换址后的直连、断电恢复仍待实机验收。此目录暂为试验文档和策略代码。

```powershell
python modules/nx1t-ipv6/tests/test_ipv6_pd_lifecycle.py -v
```

[DHCPv6 RFC 9915](https://datatracker.ietf.org/doc/html/rfc9915) · [odhcp6c](https://git.openwrt.org/project/odhcp6c/tree/README.md) · [radvd 配置](https://manpages.debian.org/bookworm/radvd/radvd.conf.5.en.html) · [rzagent 操作单](../rzagent-ipv6/README.md)
