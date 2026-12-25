# NX1-T 24/7 RAM-Only IPv6 Daemon & Power-Outage Recovery Runbook

## Overview

Deploys an autonomous router-side IPv6 daemon in `/tmp/nx1t-ipv6-daemon/` on NX1-T (RAM-only, no Flash write, OEM IPv6 kept disabled):

- **`odhcp6c` on `nbif1`**: Continuously requests and renews the ISP `/56` prefix delegation (survives laptop sleep/disconnect).
- **`pd-hook.sh` (autonomous on-router hook)**:
  1. Installs WAN1 `ip6tables` ingress protection (`NXV6_GUARD` on `INPUT`/`FORWARD` dropping unsolicited inbound from `nbif1`, allowing `ESTABLISHED,RELATED`) **before** installing any route or advertising RA.
  2. Installs `br0` `/64` route, table `606` default route via upstream RA link-local gateway, and policy rule `19061`.
  3. Starts/reloads targeted `radvd` for the configured LAN client link-local addresses (and automatically deprecates the old `/64` with `0/0` lifetime if the upstream `/56` changes).

## Client Prerequisites

- **Windows LAN clients**: Accept SLAAC RAs by default on WLAN/Ethernet.
- **Linux LAN hosts with static IPv4** (e.g., Ubuntu Netplan/systemd-networkd): Enable `net.ipv6.conf.<LAN_IF>.accept_ra = 2` persistently (`/etc/sysctl.d/99-ipv6-ra.conf`) so the host accepts SLAAC RAs from `radvd`.

## Usage & Power-Outage Recovery

```powershell
# Inspect daemon processes, active /64, table 606, and NXV6_GUARD counters
.\.venv\Scripts\python.exe tools\nx1t_ipv6_daemon.py status

# Idempotent power-outage / reboot recovery (recommended):
# - Exits with state="already_healthy" (zero writes) if daemon, radvd, guard, and routes are already healthy
# - Otherwise acquires shared write lock, takes pre/post checkpoints, verifies WAN1 TCP+UDP 6/6, and launches daemon
.\.venv\Scripts\python.exe tools\nx1t_ipv6_daemon.py recover

# Cleanly stop daemon and withdraw routes, rules, and guard chains
.\.venv\Scripts\python.exe tools\nx1t_ipv6_daemon.py stop
```

## Notes

- **No Flash write / no reboot**: Cleared on router reboot; re-run `tools/nx1t_ipv6_daemon.py recover` alongside `tools/nx1t_nat_loopback.py recover` after any power outage (see [RECOVERY.md](RECOVERY.md)).
- **Verification**: Verified live across three LAN hosts (two Windows + one Ubuntu Linux host), all receiving global `/64` IPv6 addresses, passing IPv6 HTTPS outbound, and establishing direct public IPv6 Tailscale connections while `NXV6_GUARD` protects WAN1 ingress.
