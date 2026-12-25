# NX1-T RAM-Only NAT Loopback (Hairpin NAT) Runbook

## Background

On stock NX1-T firmware, Web UI port-forwarding rules are emitted into `iptables -t nat` chain `portmapp` bound strictly to the WAN1 interface (`-i nbif1`), while `wansrcnat` masquerades only outbound `-o nbif1` traffic:

```text
-A portmapp -d <WAN1_IPV4>/32 -i nbif1 -p tcp --dport <PORT> -j DNAT --to-destination <SERVER_LAN_IP>:<PORT>
-A wansrcnat ! -s <WAN1_IPV4>/32 -o nbif1 -j MASQUERADE
```

Because `portmapp` does not match `-i br0` and `wansrcnat` does not masquerade `br0 -> br0` hairpin traffic, LAN clients accessing `<WAN1_IPV4>:<PORT>` (or a public domain resolving to `<WAN1_IPV4>`) time out even though external clients succeed.

## Solution (RAM-Only, Dynamic, Reversible)

`tools/nx1t_nat_loopback.py` dynamically inspects the router's live `br0` LAN CIDR (`<LAN_CIDR>`) and active OEM `portmapp` DNAT rules on `nbif1`, then installs two isolated chains in the `nat` table without writing Flash, rebooting, or modifying WAN2/IPv6:

- `NAT_LOOPBACK_PRE` (inserted at top of `nat PREROUTING`):
  - `-A NAT_LOOPBACK_PRE -i br0 -d <WAN1_IPV4>/32 -p <PROTO> --dport <PORT> -j DNAT --to-destination <SERVER_LAN_IP>:<DST_PORT>`
- `NAT_LOOPBACK_POST` (inserted at top of `nat POSTROUTING`):
  - `-A NAT_LOOPBACK_POST -s <LAN_CIDR> -d <SERVER_LAN_IP>/32 -o br0 -p <PROTO> --dport <DST_PORT> -j MASQUERADE`

Every write uses the repository's shared write lock (`device_write_lock`), append-only journal, and durable pre/post checkpoints.

## Usage & Power-Outage Recovery

```powershell
# Inspect current OEM portmapp rules and loopback chain state (read-only)
.venv\Scripts\python.exe tools\nx1t_nat_loopback.py status

# Idempotent power-outage / DHCP-renew recovery (recommended after reboot or WAN1 IP change):
# - Checks routerctl resume state first (refuses to write if block_write=True)
# - Exits with state="already_healthy" (zero writes) if chains already match live nbif1/portmapp
# - Automatically rebuilds NAT_LOOPBACK_PRE/POST with pre/post checkpoints if missing or stale
.venv\Scripts\python.exe tools\nx1t_nat_loopback.py recover

# Force re-apply RAM-only NAT loopback mirroring all active OEM portmapp rules
.venv\Scripts\python.exe tools\nx1t_nat_loopback.py apply

# Cleanly remove both chains and verify removal
.venv\Scripts\python.exe tools\nx1t_nat_loopback.py rollback
```

## Power-Outage Recovery Order

Follow [RECOVERY.md](RECOVERY.md):
1. Restore WAN1 ingress protection and confirm WAN1 DHCPv4 + OEM `portmapp` rules are active.
2. Run `.venv\Scripts\python.exe tools\nx1t_nat_loopback.py recover` to restore `NAT_LOOPBACK_PRE` / `NAT_LOOPBACK_POST` from the **current** `nbif1` lease (never replaying a stale historical WAN IP).
3. Verify HTTPS/HTTP access to the port-forwarded service from a LAN client via its public domain.

## Notes & Operational Boundaries

- **RAM-only**: Rules are cleared on router reboot; re-run `apply` after a reboot or if WAN1 DHCPv4 assigns a new public IP.
- **No Flash write / no reboot**: OEM configuration and Flash partitions remain untouched.
- **Verification**: Verified live on NX1-T with multiple LAN clients (Windows + Linux host) reaching the port-forwarded HTTPS service via its public domain with HTTP 200 responses, while `routerctl.py resume` remained clean (`block_write: False`, `damaged: []`).
