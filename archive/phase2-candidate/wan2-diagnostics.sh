#!/bin/sh
# NX1-T: Read-Only Dual-WAN Diagnostics Collector
# Deployed path: /tmp/wan2-diagnostics.sh
# Strictly READ-ONLY:
#   - NEVER clears dmesg (no 'dmesg -c')
# Preserve the project bridge and avoid device-specific unsafe diagnostics.
#   - NEVER writes to /proc/ffe/ffe_entry_remove or mutates network/firewall state.

set -u

BB="${WAN2_BB:-/tmp/busybox-arm-softfloat}"
FW_SCRIPT="${WAN2_FW_SCRIPT:-/tmp/wan2-firewall.sh}"
PID="${WAN2_PID:-/tmp/wan2-udhcpc.pid}"
LOG="${WAN2_LOG:-/tmp/wan2-dhcp.log}"
STATE="${WAN2_STATE:-/tmp/wan2-lease.state}"
BR="${WAN2_BR:-br_wan2}"
PORT="${WAN2_PORT:-nbif2}"
TABLE="${WAN2_TABLE:-102}"
PROC_DIR="${WAN2_PROC:-/proc}"
SYS_NET="${WAN2_SYS_NET:-/sys/class/net}"

IPT="${WAN2_IPTABLES:-iptables}"
IP6T="${WAN2_IP6TABLES:-ip6tables}"

sec() {
    printf '\n==================== %s ====================\n' "$1"
}

sec "1. SYSTEM (uname / uptime / memory)"
uname -a 2>/dev/null || :
uptime 2>/dev/null || :
[ -r "$PROC_DIR/meminfo" ] && head -n 5 "$PROC_DIR/meminfo" || :

sec "2. NETWORK INTERFACES & ADDRESSES"
ip link show 2>/dev/null || :
printf -- '--- IPv4 ---\n'
ip -4 addr show 2>/dev/null || :
printf -- '--- IPv6 ---\n'
ip -6 addr show 2>/dev/null || :

sec "3. LINUX BRIDGES & MEMBERS"
brctl show 2>/dev/null || :
if [ -d "$SYS_NET/$BR/brif" ]; then
    printf '%s members: ' "$BR"
    ls "$SYS_NET/$BR/brif" 2>/dev/null || :
fi

sec "4. VENDOR WAN_BRIDGE (wb_config / wb_fdb / wb_status)"
for f in wb_config wb_fdb wb_status; do
    p="$PROC_DIR/net/wan_bridge/$f"
    printf -- '--- %s ---\n' "$p"
    [ -r "$p" ] && cat "$p" || printf '(unavailable)\n'
done

sec "5. ROUTING TABLES & POLICY RULES"
printf -- '--- ip rule show ---\n'
ip rule show 2>/dev/null || :
for t in main 10 11 12 "$TABLE" 252; do
    printf -- '--- table %s ---\n' "$t"
    ip route show table "$t" 2>/dev/null || :
done

sec "6. KERNEL SYSCTLS (rp_filter / arp / bridge-nf / ipv6)"
for p in \
    "$PROC_DIR/sys/net/ipv4/conf/all/rp_filter" \
    "$PROC_DIR/sys/net/ipv4/conf/default/rp_filter" \
    "$PROC_DIR/sys/net/ipv4/conf/nbif1/rp_filter" \
    "$PROC_DIR/sys/net/ipv4/conf/$BR/rp_filter" \
    "$PROC_DIR/sys/net/ipv4/conf/all/arp_filter" \
    "$PROC_DIR/sys/net/ipv4/conf/all/arp_ignore" \
    "$PROC_DIR/sys/net/ipv4/conf/all/arp_announce" \
    "$PROC_DIR/sys/net/bridge/bridge-nf-call-iptables" \
    "$PROC_DIR/sys/net/bridge/bridge-nf-call-ip6tables" \
    "$PROC_DIR/sys/net/bridge/bridge-nf-call-arptables" \
    "$PROC_DIR/sys/net/ipv6/conf/$BR/disable_ipv6" \
    "$PROC_DIR/sys/net/ipv6/conf/$PORT/disable_ipv6"
do
    if [ -r "$p" ]; then
        printf '%-58s = %s\n' "$p" "$(cat "$p" 2>/dev/null)"
    fi
done

sec "7. WAN2 DHCP PROCESS & STATE"
printf 'State file (%s): ' "$STATE"
[ -r "$STATE" ] && cat "$STATE" || printf '(missing)\n'
printf 'PID file   (%s): ' "$PID"
if [ -r "$PID" ]; then
    p=$(cat "$PID" 2>/dev/null || :)
    printf '%s\n' "$p"
    if [ -n "$p" ] && [ -r "$PROC_DIR/$p/cmdline" ]; then
        if [ -x "$BB" ]; then
            printf 'cmdline: %s\n' "$("$BB" tr '\000' ' ' < "$PROC_DIR/$p/cmdline" 2>/dev/null || :)"
        else
            printf 'cmdline: (BusyBox %s missing for tr)\n' "$BB"
        fi
    else
        printf 'cmdline: (process not running)\n'
    fi
else
    printf '(missing)\n'
fi

sec "8. WAN2 DHCP LOG (tail -n 40)"
[ -r "$LOG" ] && tail -n 40 "$LOG" || printf '(no log)\n'

sec "9. FIREWALL RULES & LISTENING SERVICES"
if [ -x "$FW_SCRIPT" ]; then
    WAN2_BR="$BR" WAN2_PORT="$PORT" WAN2_BB="$BB" WAN2_PID="$PID" \
        WAN2_SYS_NET="$SYS_NET" WAN2_PROC="$PROC_DIR" "$FW_SCRIPT" status 2>/dev/null || :
fi
printf -- '--- iptables -t filter -S ---\n'
"$IPT" -t filter -S 2>/dev/null || :
printf -- '--- iptables -t nat -S ---\n'
"$IPT" -t nat -S 2>/dev/null || :
printf -- '--- iptables -t mangle -S ---\n'
"$IPT" -t mangle -S 2>/dev/null || :
printf -- '--- ip6tables -t filter -S ---\n'
"$IP6T" -t filter -S 2>/dev/null || :
printf -- '--- Listening Sockets (netstat -lntup) ---\n'
if [ -x "$BB" ]; then
    "$BB" netstat -lntup 2>/dev/null || :
else
    netstat -lntup 2>/dev/null || :
fi

sec "10. SAFE FFE COUNTERS (read-only)"
for f in ffe_enable l2_enable l3_enable local_enable hff_enable ffe_age_time l2_entry_cnt l3_entry_cnt; do
    p="$PROC_DIR/ffe/$f"
    if [ -r "$p" ]; then
        printf '%-28s = %s\n' "$p" "$(cat "$p" 2>/dev/null)"
    fi
done
if [ -r "$PROC_DIR/ffe/l3_entry_list" ]; then
    printf -- '--- /proc/ffe/l3_entry_list (first 40 lines) ---\n'
    head -n 40 "$PROC_DIR/ffe/l3_entry_list" 2>/dev/null || :
fi

sec "11. KERNEL LOGS (read-only dmesg)"
printf -- '--- Filtered (br_dev_setup / br_wan2 / nbif2 / wan_bridge / ffe) ---\n'
dmesg 2>/dev/null | grep -E 'br_dev_setup|br_wan2|nbif2|wan_bridge|ffe|soft lockup' | tail -n 40 || :
printf -- '--- Recent dmesg (last 50 lines) ---\n'
dmesg 2>/dev/null | tail -n 50 || :
