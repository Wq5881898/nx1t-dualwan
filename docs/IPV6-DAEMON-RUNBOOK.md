# NX1-T 24/7 RAM-Only IPv6 Daemon & Power-Outage Recovery Runbook

## Overview & Entrypoint Scope

This runbook documents the **24/7 RAM-only IPv6 daemon** (`tools/nx1t_ipv6_daemon.py`, `tools/ipv6_pd_daemon_hook.sh`, `tools/ipv6_pd_daemon_stop.sh`), which is included in this public repository.

- **Separate from short-window acceptance runner**: Local short-window renumbering / watchdog tests (`wan1_ipv6_renumber.py`) live in the private site package alongside site credentials and client lists; see [modules/nx1t-ipv6/RENUMBER-RUNBOOK.md](../modules/nx1t-ipv6/RENUMBER-RUNBOOK.md).
- **RAM-only boundary**: All files and rules live in `/tmp/nx1t-ipv6-daemon/` and kernel RAM. No Flash is written, OEM IPv6 remains disabled, WAN2/IPv4 are untouched, and a power outage or router reboot clears all IPv6 daemon state (re-run `recover` after restoring WAN1 ingress protection).

## Router-Side Components & Fail-Closed Guarantees

1. **`odhcp6c` on `nbif1`**: Continuously requests and renews the ISP `/56` prefix delegation independently of the operator laptop.
2. **`pd-hook.sh` (`tools/ipv6_pd_daemon_hook.sh`)**:
   - Maintains a write-ahead ownership ledger (`owned.ledger`) before every route, policy rule, and firewall write.
   - Installs and verifies WAN1 `ip6tables` ingress protection (`NXV6_GUARD` on `INPUT` index 1 and `FORWARD` before OEM chains, permitting `RELATED,ESTABLISHED` and dropping unsolicited WAN1 ingress) **before** installing `br0` routes, table `606` default route, rule `19061`, or RA.
   - Binds RA `AdvValidLifetime`, `AdvPreferredLifetime`, `AdvDefaultLifetime`, and `AdvRDNSSLifetime` strictly to the real DHCPv6-PD and upstream RA remaining lifetimes.
   - Handles `bound`, `rebound`, `ra-updated`, `informed`, `unbound`, and `stopped`: explicitly withdraws on missing/expired prefix or zero-lifetime gateway instead of reusing stale values.
   - On prefix change (A→B), advertises the new `/64` alongside deprecated `0/0` RA for old `/64` (`NXV6_DEPRECATE_WAIT`, default 30s), verifies `radvd` `SIGHUP` (aborts with exit `93` preserving old guards on failure), and uses tri-state readback (`0`=present, `1`=confirmed absent, `2`=error) before retiring old guards (exit `91`/`92` preserves guards on any uncertain cleanup).
3. **`stop.sh` (`tools/ipv6_pd_daemon_stop.sh`)**:
   - Verifies process identity via `/proc/<pid>/cmdline` and aborts (`exit 90`) before touching routes/guards if `radvd` or `odhcp6c` fails to exit.
   - Deletes **only** exact entries recorded in `owned.ledger` (never flushes entire `table 606`).
   - Preserves all `ip6tables` guards and `/tmp/nx1t-ipv6-daemon/` evidence on any route or readback error (`exit 91`/`92`), printing `DAEMON_STOP_DONE` only when every owned object is verified absent.

## Prerequisites

- **Site client list (required, fail-closed)**: No link-local addresses are hardcoded. Supply target LAN client `fe80::` addresses via `--client` (repeatable), `--clients-file`, or `NX1T_IPV6_CLIENTS`.
- **ARM runtime binaries (local site staging)**: `start`/`recover` bundles ARMv5/ARMv7 `odhcp6c`, `radvd`, `busybox`, and dynamic loader/libc from the operator's local `.ipv6-lab/` staging directory (see `tools/nx1t_ipv6_daemon.py` `build_daemon_bundle`). Read-only `status`, `stop`, and all offline fault-injection tests run directly from a clean clone without ARM binaries.
- **LAN client settings**: Windows clients accept SLAAC RAs by default. Linux hosts with static IPv4 must set `net.ipv6.conf.<LAN_IF>.accept_ra = 2` persistently (e.g., `/etc/sysctl.d/99-ipv6-ra.conf`).

## Usage & Power-Outage Recovery

```powershell
# Inspect daemon PIDs (with /proc/cmdline identity), active /64, br0 route, table 606, rule 19061, and strict NXV6_GUARD order
.\.venv\Scripts\python.exe tools\nx1t_ipv6_daemon.py status

# Idempotent power-outage / reboot recovery (recommended):
# - Exits with state="already_healthy" (zero writes) if daemon, radvd, guard order, and routes are all verified healthy
# - Refuses to mutate if router readback returns an error (state="readback_error")
# - Otherwise acquires shared write lock, takes pre/post checkpoints, verifies WAN1 TCP+UDP 6/6, and starts daemon
.\.venv\Scripts\python.exe tools\nx1t_ipv6_daemon.py recover --clients-file C:\path\to\site-ipv6-clients.txt

# Cleanly stop daemon via strict ledger-based stop.sh
.\.venv\Scripts\python.exe tools\nx1t_ipv6_daemon.py stop
```

## Offline Fault-Injection Tests

```powershell
# Runs Python status/guard tests + real POSIX sh fault-injection tests (via WSL on Windows or /bin/sh on Linux)
.\.venv\Scripts\python.exe -m unittest -v tests/test_nx1t_ipv6_daemon.py
```

## Verification Status (Evidence Categories)

| Scenario | Status | Notes |
| --- | --- | --- |
| Cross-lease new `/56` delegation + multi-host direct IPv6 | **PASS (live)** | Verified across Windows + Linux LAN hosts (global `/64`, HTTPS outbound, direct IPv6 Tailscale, `NXV6_GUARD` active). |
| Same-`/56` A→B `/64` cutover & exact ledger cleanup | **PASS (live + fault-injected)** | Guard-before-route-before-RA, old prefix deprecation, and fail-closed guard preservation verified. |
| Single-window online mid-lease ISP cross-`/56` rotation | **Pending upstream ISP trigger** | Upstream ISP did not rotate `/56` inside a single continuous lease window; do not force via reboot, Flash write, or Modem mode change. |
| Upload throughput investigation | **Tracked separately** | Tracked outside NX1-T IPv6 daemon acceptance. |
