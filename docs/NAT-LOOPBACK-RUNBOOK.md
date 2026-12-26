# NX1-T RAM-Only NAT Loopback (Hairpin NAT) Runbook

## Background

On stock NX1-T firmware, Web UI port-forwarding rules are emitted into `iptables -t nat` chain `portmapp` bound strictly to the WAN1 interface (`-i nbif1`), while `wansrcnat` masquerades only outbound `-o nbif1` traffic:

```text
-A portmapp -d <WAN1_IPV4>/32 -i nbif1 -p tcp --dport <PORT> -j DNAT --to-destination <SERVER_LAN_IP>:<PORT>
-A wansrcnat ! -s <WAN1_IPV4>/32 -o nbif1 -j MASQUERADE
```

Because `portmapp` does not match `-i br0` and `wansrcnat` does not masquerade `br0 -> br0` hairpin traffic, LAN clients accessing `<WAN1_IPV4>:<PORT>` (or a public domain resolving to `<WAN1_IPV4>`) time out even though external clients succeed.

## Solution (RAM-Only, Allowlisted, Staged Swap with Backup-Chain Rollback)

`tools/nx1t_nat_loopback.py` dynamically inspects the router's live `br0` LAN CIDR (`<LAN_CIDR>`) and active OEM `portmapp` DNAT rules on `nbif1`, filters them against an **explicit site allowlist**, and installs two isolated chains in the `nat` table without writing Flash, rebooting, or modifying WAN2/IPv6:

- **Fail-closed allowlist**: `apply` and `recover` refuse to mirror all OEM `portmapp` rules silently. Operators must supply `--allow` (`proto:dport->dst_ip:dst_port`, `proto:dport`, or `dport`), `--allow-ports`, `NX1T_LOOPBACK_ALLOW`, or explicitly opt in with `--all-oem`.
- **Staged swap with backup-chain rollback**: Rules are built into `NAT_LOOPBACK_PRE_NEW` / `NAT_LOOPBACK_POST_NEW` first, and existing live chains are preserved by renaming them to `NAT_LOOPBACK_PRE_OLD` / `NAT_LOOPBACK_POST_OLD` rather than deleting them upfront. After both `_NEW` chains are renamed to `NAT_LOOPBACK_PRE` / `NAT_LOOPBACK_POST` and both live jumps are verified via `iptables -t nat -C`, the `_OLD` backup chains are removed. Because `iptables` executes `PREROUTING` and `POSTROUTING` chain commands sequentially (not as a single kernel transaction), the script uses a shell `EXIT` trap so any build or commit-phase failure (including either `-E` rename failing) removes `_NEW`/half-committed chains and renames `_OLD` back to restore both original chains and jumps.
- **Strict jump diagnostics**: Verifies that `PREROUTING` has **exactly one** jump to `NAT_LOOPBACK_PRE` at position 1, `POSTROUTING` has **exactly one** jump to `NAT_LOOPBACK_POST` at position 1, chain bodies match the live `nbif1` IP, and zero `_NEW`/`_OLD` chains remain.
- Every write uses the repository's shared write lock (`device_write_lock`), append-only journal, and durable pre/post checkpoints.

## Usage & Power-Outage Recovery

```powershell
# Inspect current OEM portmapp rules and loopback chain diagnostics (read-only)
.\.venv\Scripts\python.exe tools\nx1t_nat_loopback.py status --allow-ports 80,443

# Idempotent power-outage / DHCP-renew recovery (recommended after reboot or WAN1 IP change):
# - Checks routerctl resume state first (refuses to write if block_write=True)
# - Exits with state="already_healthy" (zero writes) if chains already match live nbif1/portmapp
# - Automatically rebuilds NAT_LOOPBACK_PRE/POST via staged _NEW/_OLD swap with pre/post checkpoints if missing or stale
.\.venv\Scripts\python.exe tools\nx1t_nat_loopback.py recover --allow-ports 80,443

# Exact rule allowlist example (proto:dport->dst_ip:dst_port)
.\.venv\Scripts\python.exe tools\nx1t_nat_loopback.py apply --allow tcp:443->192.0.2.5:443 --allow tcp:80->192.0.2.5:80

# Cleanly remove both chains (and any staging chains) and verify removal
.\.venv\Scripts\python.exe tools\nx1t_nat_loopback.py rollback
```

## Offline Tests

```powershell
.\.venv\Scripts\python.exe -m unittest -v tests/test_nx1t_nat_loopback.py
```

## Notes & Scope Boundaries

- **RAM-only**: Rules are cleared on router reboot; re-run `recover --allow-ports ...` after a reboot or if WAN1 DHCPv4 assigns a new public IP (see [RECOVERY.md](RECOVERY.md)).
- **No Flash write / no reboot**: OEM configuration and Flash partitions remain untouched.
- **Verified scope**: Verified live on NX1-T with multiple LAN clients (Windows + Linux host) reaching the port-forwarded HTTP→HTTPS web reverse proxy (Caddy / STT service) via its public domain with HTTP 200 responses, while `routerctl.py resume` remained clean (`block_write: False`, `damaged: []`). Standalone external relay/VPS services are outside NX1-T router acceptance.
