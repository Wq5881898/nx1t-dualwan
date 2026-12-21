#!/bin/sh
# Read-only collector for staged candidates. Each command reports its exit code.
set -u
BB=${WAN2_BB:-/tmp/busybox-arm-softfloat}
DIR=${WAN2_DIR:-$(dirname "$0")}
PROC=${WAN2_PROC:-/proc}
SYS=${WAN2_SYS_NET:-/sys/class/net}
IPT=${WAN2_IPTABLES:-iptables}
IP6T=${WAN2_IP6TABLES:-ip6tables}
TMP=${WAN2_TMP:-/tmp}
failures=0

sec() { printf '\n=== %s ===\n' "$1"; }
run() {
    printf '$'; printf ' %s' "$@"; printf '\n'
    "$@"
    rc=$?
    printf '[rc=%d]\n' "$rc"
    [ "$rc" -eq 0 ] || failures=$((failures+1))
}
optional() {
    if [ -f "$1" ] && [ ! -L "$1" ] && [ -r "$1" ]; then run cat "$1"
    else printf '[unavailable] %s\n' "$1"; fi
}
dhcp() {
    pfile=$1
    if [ ! -f "$pfile" ] || [ -L "$pfile" ]; then printf '[missing or symbolic PID file] %s\n' "$pfile"; return; fi
    p=$(cat "$pfile") || { failures=$((failures+1)); return; }
    case "$p" in ''|0*|1|*[!0-9]*) printf '[invalid PID] %s\n' "$pfile"; failures=$((failures+1)); return ;; esac
    printf 'PID file %s = %s\n' "$pfile" "$p"
    if [ ! -r "$PROC/$p/cmdline" ]; then printf '[no current process] %s\n' "$p"; return; fi
    # Expose only the expected DHCP fields. A recycled PID may run an unrelated program.
    argv=$("$BB" tr '\000' '\n' < "$PROC/$p/cmdline") || { failures=$((failures+1)); return; }
    printf '%s\n' "$argv" | "$BB" awk '
        NR==1 {n=split($0,a,"/"); app=a[n]; ud=(app=="udhcpc")}
        NR==2 && app ~ /^busybox/ && $0=="udhcpc" {ud=1}
        want=="iface" {iface=$0;want="";next}
        want=="hook"  {hook=$0;want="";next}
        $0=="-i" {want="iface";next}
        $0=="-s" {want="hook";next}
        END {if(ud && iface=="br_wan2" && hook ~ /^\/tmp\/[a-zA-Z0-9_./-]+$/)
                 print "udhcpc interface=" iface " callback=" hook
             else {print "[PID identity differs]";exit 1}}' || failures=$((failures+1))
}
sec '1. System, boot and memory'
run uname -a
run uptime
optional "$PROC/sys/kernel/random/boot_id"
run head -n 8 "$PROC/meminfo"

sec '2. Interface state and addresses'
run ip link show
run ip -4 addr show
run ip -6 addr show

sec '3. Linux bridges'
run brctl show
if [ -d "$SYS/br_wan2/brif" ]; then run ls "$SYS/br_wan2/brif"; fi

sec '4. Vendor WAN bridge'
for f in wb_config wb_fdb wb_status; do optional "$PROC/net/wan_bridge/$f"; done

sec '5. Routing and rules'
run ip rule show
run ip -6 rule show
for t in main 10 11 12 102 252 all; do run ip route show table "$t"; done
run ip -6 route show table all

sec '6. Kernel network parameters'
for iface in all default nbif1 nbif2 br_wan2; do
    for key in rp_filter arp_filter arp_ignore arp_announce; do optional "$PROC/sys/net/ipv4/conf/$iface/$key"; done
done
optional "$PROC/sys/net/ipv4/ip_forward"
for key in bridge-nf-call-iptables bridge-nf-call-ip6tables; do optional "$PROC/sys/net/bridge/$key"; done
for iface in br_wan2 nbif2; do optional "$PROC/sys/net/ipv6/conf/$iface/disable_ipv6"; done

sec '7. DHCP identity and state (legacy and candidate)'
dhcp "$TMP/wan2-udhcpc.pid"
optional "$TMP/wan2-lease.state"
dhcp "$DIR/udhcpc.pid"
optional "$DIR/lease.state"

sec '8. DHCP logs'
for log in "$TMP/wan2-dhcp.log" "$DIR/dhcp.log"; do
    if [ -f "$log" ] && [ ! -L "$log" ]; then run tail -n 40 "$log"; else printf '[unavailable] %s\n' "$log"; fi
done

sec '9. Packet filters and listening sockets'
for t in filter nat mangle; do run "$IPT" -t "$t" -S; done
run "$IPT" -t filter -L -n -v
run "$IP6T" -t filter -S
run ebtables -L --Lc
# This appliance's pinned soft-float BusyBox supports -lntu. routerctl's
# laptop-side baseline separately relates socket inodes to process descriptors.
run "$BB" netstat -lntu

sec '10. FFE counters'
for f in ffe_enable l2_enable l3_enable local_enable hff_enable l2_entry_cnt l3_entry_cnt; do
    optional "$PROC/ffe/$f"
done

sec '11. Kernel messages'
if messages=$(dmesg); then
    printf '%s\n' "$messages" | "$BB" awk '/br_dev_setup|br_wan2|wan_bridge/{print}' | tail -n 30
    printf '[dmesg rc=0]\n'
else
    rc=$?
    printf '[dmesg rc=%d]\n' "$rc"
    failures=$((failures+1))
fi
printf 'Failed required queries: %d\n' "$failures"
[ "$failures" -eq 0 ]
