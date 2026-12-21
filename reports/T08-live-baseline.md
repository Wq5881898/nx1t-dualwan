# T08 实机基线

> 公开版本对现场地址、MAC 和路径作了匿名化。原始检查点、日志和恢复包由现场所有者单独保存。

**采集完成。** 2026-11-24 埃德蒙顿时间 15:11，第 2 轮通过 Windows WLAN `192.168.2.20` 登录 `192.168.2.1:23`，使用 `su` 后确认 `uid=0`。内核为 Linux 4.1.25 armv7l。设备在本轮前后保持同一 boot ID，接口、地址、网桥成员、策略规则和本地 FDB 对照一致。实机记录中的命令全部标记为 `read`。

- 第 1 轮 15:07 保存完整基线和 `netstat -lntup` 的失败原文，退出码 1，固定 BusyBox 1.35.0 缺少 `-p`。原始 Telnet 日志 · 检查点
- 第 2 轮 15:11 使用 `netstat -lntu`，并将 `/proc/net/{tcp,tcp6,udp,udp6}` 的 inode 与进程文件描述符和 `comm` 对照，得到 11 条监听或未连接 UDP 套接字。完整查询结果、退出码和时刻见检查点。终端采集包含 111 条已配对的实际命令，含鉴权身份、辅助命令和传输核验。原始 Telnet 日志 · 检查点
- 15:27 至 15:28 的恢复观察再次通过双 WAN 探测，返回 `same_boot`、`healthy`、`actions=[]`。恢复观察日志 · 恢复观察检查点
- 15:41 至 15:42 用最后版本的 PID 精确匹配和候选运行路径清单复查，仍为 `same_boot`、`healthy`、`actions=[]`。最终只读日志 · 最终观察检查点

## 接口、路由与 DHCP

| 项目 | 实测 |
| --- | --- |
| LAN | `br0 192.168.2.1/24`，UP。此次通过该地址管理。 |
| WAN1 | `nbif1 10.0.0.59/24`，源规则 20007 → 表 11。网关 `10.0.0.1`。原厂 WAN FDB 的 MAC `02:00:00:01:00:02` 本地项在 `nbif1`。 |
| WAN2 | `br_wan2 10.0.0.12/32`，MAC `00:d0:d0:00:00:06`，唯一成员 `nbif2`。原厂 `wb_config` 将 `nbif2` 标为 `Bridge port`，FDB 另见实验 MAC 指向 `nbif2`。 |
| 表 12 | `default via 10.0.0.1 dev br_wan2 onlink` 和 `10.0.0.1 dev br_wan2 scope link src 10.0.0.12`。规则 `20014 from 10.0.0.12 lookup 12` 对应旧项目租约。保留固件的 `20015/20016` 位标记规则。 |
| 表 102 与优先级 | 表 102 查询返回 0，输出为空。全量规则没有引用表 102，未见 19012 或候选漏流护栏 19013。部署前重新核对四项。 |
| 其他表 | `main` 有 LAN 和 WAN1 的直连路由。表 10 指向 `br0`，11 指向 `nbif1`，252 有经 `nbif1` 的默认项。IPv6 单独保存全量规则/路由，WAN 接口未观察到全局 IPv6 地址。 |
| DHCP | PID `2924`，内核启动时间 `84021`，`/proc/2924/cmdline` 证实是原版 BusyBox 的 `udhcpc -i br_wan2 -f -v -p /tmp/wan2-udhcpc.pid -s /tmp/wan2-dhcp.sh`。状态 `10.0.0.12 10.0.0.1`，日志租期 172800 秒。三个原版脚本/二进制指纹与基线一致。 |
| WAN1 对照 | `ip route get 1.1.1.1 from 10.0.0.59` 选 `nbif1`，同源地址 Ping 3/3。 |
| WAN2 对照 | `ip route get 1.1.1.1 from 10.0.0.12` 选 `br_wan2`，同源地址 Ping 3/3。 |

下载的 218 字节 DHCP 日志 SHA256 为 `eda5ccd41fee9891ce5ed58d30af0bbce861e042516f7ab1362244565e83fc40`。原始 DHCP 日志

## 防火墙与服务暴露

- IPv4 `INPUT`、`FORWARD`、`OUTPUT` 的原厂默认策略都是 ACCEPT。INPUT 先放行 UDP/68，再经 WLAN、服务控制、LAN 和 `fwports` 等链。当前 `fwports` 无接口条件提前 ACCEPT TCP/23，晚到的 `srvdrop`、`fwinput` 管理口 DROP 依赖 `-m devwl --dev-type 1`。原厂也有 `physdev` 的 WLAN 专用规则。无法从这些规则证明 `br_wan2` 被原厂标记为 WAN 或受独立入站保护。
- IPv4 FORWARD 经过 `drop_no_nat`、服务链和 `firewall`，其中既有组播提前 ACCEPT，又有按 `devwl` 条件处理的 ESTABLISHED/RELATED 与 DROP。NAT 的 MASQUERADE 精确绑定 `-o nbif1`，mangle 有固件策略链和 TCPMSS。采集时 IPv4 转发为 `0`。本机双源 Ping 证明两条当前路由的出站 ICMP，LAN 转发/NAT 另验。
- IPv6 filter 也默认 ACCEPT，原厂防护依赖 `devwl`。IPv6 nat、mangle、路由和规则已采集。桥 filter 的内置策略 ACCEPT，LAN 过滤子链当前无有效条目。桥 netfilter 的 IPv4 和 IPv6 开关都为 `1`。候选在内置链首精确匹配 WAN2，并限制为 WAN2 网桥唯一成员，最终按实际 ingress 路径和计数器验收。
- TCP wildcard IPv4 有 `telnetd:23`、`uhttpd:80/443`、`wapp:3517`。HTTP 和 HTTPS 另有 IPv6 wildcard。UDP wildcard IPv4 有 `cspd:67`、`wapp:3517`。DNS 绑定 `192.168.2.1:53` 及 LAN IPv6 链路本地地址，`elinkclt:17998` 绑定 LAN IPv4。监听信息用于制定保护规则，端到端阻断由真实上游验证。

## Sysctl、FFE、内核与存储

| 项目 | 实测 |
| --- | --- |
| `rp_filter`、`arp_filter`、`arp_announce` | 对 `all`、`default`、`nbif1`、`nbif2`、`br_wan2` 各读取，均为 0。 |
| `arp_ignore` | `all=1`，其余四组为 0。 |
| 转发和桥过滤 | `ip_forward=0`，`bridge-nf-call-iptables=1`，`bridge-nf-call-ip6tables=1`，`br_wan2.disable_ipv6=0`。全部节点可读。 |
| FFE | `ffe_enable=1`、`l2_enable=1`、`l3_enable=1`、`local_enable=0`、`hff_enable=1`。此次 L2 计数 0，L3 为读时快照，完整数字见原始输出。 |
| 内核日志 | 指定 dmesg 过滤输出为空。此次未观察到网桥创建告警，保留既有缺陷证据。 |
| 存储 | `/var` 是 RAM tmpfs，根为只读 JFFS2，`/userconfig` 为可写 JFFS2，`/ctcap` 为 UBIFS。overlay 的一部分上层目录位于 `/ctcap`。完整分区和挂载原文已保留。 |

除首次 `netstat -lntup` 外，补采的七个非零退出均为不存在的新版运行路径，返回 44。运行脚本、网络配置和存储写入的实测命令数为零。

## 原始证据绝对路径

| 内容 | 文件 |
| --- | --- |
| 第一轮 | `workspace\logs\20261124T220734.136695Z-f1a9cc25.jsonl` |
| 监听补采 | `workspace\logs\20261124T221103.048860Z-808b857d.jsonl` |
| 完整诊断快照 | `workspace\checkpoints\20261124T221104.023082Z-5e82ca1f56.json` |
| DHCP 原始日志 | `workspace\checkpoints\artifacts\20261124T221104.023082Z-5e82ca1f56\tmp__wan2-dhcp.log` |

## 查询结果索引

下表按采集顺序列出检查点的原始查询键、退出码与输出字符数。带 `after:` 的键为末尾复查。内部模板和辅助传输的实际命令见 JSONL。完整输出保留于对应检查点。

| 查询或观测键 | 退出码 | 输出字符数 |
| --- | ---: | ---: |
| `cat /proc/sys/kernel/random/boot_id` | 0 | 37 |
| `cat /proc/uptime` | 0 | 18 |
| `id` | 0 | 97 |
| `uname -a` | 0 | 84 |
| `uptime` | 0 | 62 |
| `ip link show` | 0 | 5774 |
| `ip -4 addr show` | 0 | 755 |
| `brctl show` | 0 | 561 |
| `ip rule show` | 0 | 548 |
| `cat /proc/net/wan_bridge/wb_config` | 0 | 700 |
| `cat /proc/net/wan_bridge/wb_fdb` | 0 | 191 |
| `cat /tmp/wan2-lease.state` | 0 | 19 |
| `cat /tmp/wan2-udhcpc.pid` | 0 | 5 |
| `cat /tmp/wan2-dhcp.log` | 0 | 218 |
| `artifact.inventory` | 0 | 19 |
| `ip -6 addr show` | 0 | 1064 |
| `ip route show table main` | 0 | 131 |
| `ip route show table 10` | 0 | 69 |
| `ip route show table 11` | 0 | 67 |
| `ip route show table 12` | 0 | 90 |
| `ip route show table 102` | 0 | 0 |
| `ip route show table 252` | 0 | 134 |
| `ip route show table all` | 0 | 3823 |
| `ip -6 rule show` | 0 | 212 |
| `ip -6 route show table all` | 0 | 2273 |
| `cat /proc/net/wan_bridge/wb_status` | 0 | 404 |
| `cat /sys/class/net/br0/address` | 0 | 18 |
| `cat /sys/class/net/nbif1/address` | 0 | 18 |
| `cat /sys/class/net/nbif2/address` | 0 | 18 |
| `cat /sys/class/net/br_wan2/address` | 0 | 18 |
| `iptables -t filter -S` | 0 | 6063 |
| `iptables -t nat -S` | 0 | 429 |
| `iptables -t mangle -S` | 0 | 301 |
| `iptables -t filter -L -n -v` | 0 | 17352 |
| `ip6tables -t filter -S` | 0 | 847 |
| `ebtables -L --Lc` | 0 | 547 |
| `cat /proc/net/ip6_tables_names` | 0 | 18 |
| `cat /proc/sys/net/ipv4/conf/all/rp_filter` | 0 | 2 |
| `cat /proc/sys/net/ipv4/conf/all/arp_filter` | 0 | 2 |
| `cat /proc/sys/net/ipv4/conf/all/arp_ignore` | 0 | 2 |
| `cat /proc/sys/net/ipv4/conf/all/arp_announce` | 0 | 2 |
| `cat /proc/sys/net/ipv4/conf/default/rp_filter` | 0 | 2 |
| `cat /proc/sys/net/ipv4/conf/default/arp_filter` | 0 | 2 |
| `cat /proc/sys/net/ipv4/conf/default/arp_ignore` | 0 | 2 |
| `cat /proc/sys/net/ipv4/conf/default/arp_announce` | 0 | 2 |
| `cat /proc/sys/net/ipv4/conf/nbif1/rp_filter` | 0 | 2 |
| `cat /proc/sys/net/ipv4/conf/nbif1/arp_filter` | 0 | 2 |
| `cat /proc/sys/net/ipv4/conf/nbif1/arp_ignore` | 0 | 2 |
| `cat /proc/sys/net/ipv4/conf/nbif1/arp_announce` | 0 | 2 |
| `cat /proc/sys/net/ipv4/conf/nbif2/rp_filter` | 0 | 2 |
| `cat /proc/sys/net/ipv4/conf/nbif2/arp_filter` | 0 | 2 |
| `cat /proc/sys/net/ipv4/conf/nbif2/arp_ignore` | 0 | 2 |
| `cat /proc/sys/net/ipv4/conf/nbif2/arp_announce` | 0 | 2 |
| `cat /proc/sys/net/ipv4/conf/br_wan2/rp_filter` | 0 | 2 |
| `cat /proc/sys/net/ipv4/conf/br_wan2/arp_filter` | 0 | 2 |
| `cat /proc/sys/net/ipv4/conf/br_wan2/arp_ignore` | 0 | 2 |
| `cat /proc/sys/net/ipv4/conf/br_wan2/arp_announce` | 0 | 2 |
| `cat /proc/sys/net/ipv4/ip_forward` | 0 | 2 |
| `cat /proc/sys/net/bridge/bridge-nf-call-iptables` | 0 | 2 |
| `cat /proc/sys/net/bridge/bridge-nf-call-ip6tables` | 0 | 2 |
| `cat /proc/sys/net/ipv6/conf/br_wan2/disable_ipv6` | 0 | 2 |
| `cat /proc/ffe/ffe_enable` | 0 | 2 |
| `cat /proc/ffe/l2_enable` | 0 | 2 |
| `cat /proc/ffe/l3_enable` | 0 | 2 |
| `cat /proc/ffe/local_enable` | 0 | 2 |
| `cat /proc/ffe/hff_enable` | 0 | 2 |
| `cat /proc/ffe/l2_entry_cnt` | 0 | 2 |
| `cat /proc/ffe/l3_entry_cnt` | 0 | 7 |
| `dmesg \| grep -E 'br_dev_setup\|br_wan2\|wan_bridge' \| tail -n 30` | 0 | 0 |
| `cat /proc/mtd` | 0 | 484 |
| `df -h` | 0 | 1144 |
| `mount` | 0 | 2103 |
| `ls -ld /ctcap /userconfig /etc/rcS.d` | 0 | 234 |
| `ip6tables -t nat -S` | 0 | 76 |
| `ip6tables -t mangle -S` | 0 | 259 |
| `hash:/tmp/busybox-arm-softfloat` | 0 | 68 |
| `hash:/tmp/wan2-dhcp.sh` | 0 | 68 |
| `hash:/tmp/wan2-start.sh` | 0 | 68 |
| `hash:/tmp/wan2.sh` | 44 | 7 |
| `hash:/tmp/wan2-firewall.sh` | 44 | 7 |
| `hash:/tmp/wan2-diagnostics.sh` | 44 | 7 |
| `hash:/tmp/wan2-reviewed/wan2.sh` | 44 | 7 |
| `hash:/tmp/wan2-reviewed/wan2-dhcp.sh` | 44 | 7 |
| `hash:/tmp/wan2-reviewed/wan2-firewall.sh` | 44 | 7 |
| `hash:/tmp/wan2-reviewed/wan2-diagnostics.sh` | 44 | 7 |
| `/tmp/busybox-arm-softfloat netstat -lntu` | 0 | 1019 |
| `cat /proc/net/tcp` | 0 | 1200 |
| `cat /proc/net/tcp6` | 0 | 481 |
| `cat /proc/net/udp` | 0 | 512 |
| `cat /proc/net/udp6` | 0 | 321 |
| `socket.owners` | 0 | 3510 |
| `recovery.files` | 0 | 321 |
| `recovery.clients` | 0 | 32 |
| `dhcp.pid.2924.identity` | 0 | 617 |
| `ip route get 1.1.1.1 from 10.0.0.59` | 0 | 58 |
| `/tmp/busybox-arm-softfloat ping -I 10.0.0.59 -c 3 -W 3 1.1.1.1` | 0 | 349 |
| `ip route get 1.1.1.1 from 10.0.0.12` | 0 | 60 |
| `/tmp/busybox-arm-softfloat ping -I 10.0.0.12 -c 3 -W 3 1.1.1.1` | 0 | 349 |
| `after:cat /proc/sys/kernel/random/boot_id` | 0 | 37 |
| `after:cat /proc/uptime` | 0 | 18 |
| `after:ip link show` | 0 | 5774 |
| `after:ip -4 addr show` | 0 | 755 |
| `after:brctl show` | 0 | 561 |
| `after:ip rule show` | 0 | 548 |
| `after:cat /proc/net/wan_bridge/wb_config` | 0 | 700 |
| `after:cat /proc/net/wan_bridge/wb_fdb` | 0 | 191 |
