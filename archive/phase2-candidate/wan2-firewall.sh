#!/bin/sh
# NX1-T WAN2 Firewall Protection Script (IPv4 + IPv6 + Bridge Safety)
# Deployed path: /tmp/wan2-firewall.sh
# Strictly uses kernel-verified vmlinux 4.1.25 netfilter modules ONLY:
#   - filter table (IPv4/IPv6), -m state, -p udp/icmp/ipv6-icmp, -j DROP/ACCEPT/RETURN
#   - optional -j FFESKIP --set-ffeskip 1 (verified in vmlinux xt_FFESKIP @ 0xc0329334)
# Does NOT use uncompiled modules (-m conntrack, -m comment, -j CONNMARK, -j LOG, -t raw)
# Does NOT use iptables -w (stock iptables v1.4.13 lacks --wait)
# Does NOT flush global iptables or touch stock chains/default policies.

set -eu

BR="${WAN2_BR:-br_wan2}"
PORT="${WAN2_PORT:-nbif2}"
BB="${WAN2_BB:-/tmp/busybox-arm-softfloat}"
PID_FILE="${WAN2_PID:-/tmp/wan2-udhcpc.pid}"
LOCKDIR="${WAN2_FW_LOCK:-/tmp/wan2-fw.lock}"
SYS_NET="${WAN2_SYS_NET:-/sys/class/net}"
PROC_DIR="${WAN2_PROC:-/proc}"

# Optional controls (safe defaults for public WAN2)
ALLOW_ICMP_PING="${WAN2_ALLOW_ICMP_PING:-0}"
ENABLE_FFESKIP="${WAN2_FFESKIP:-0}"

CHAIN_IN="WAN2_INPUT"
CHAIN_FWD="WAN2_FORWARD"
CHAIN_IN6="WAN2_INPUT6"
CHAIN_FWD6="WAN2_FORWARD6"

IPT="${WAN2_IPTABLES:-iptables}"
IP6T="${WAN2_IP6TABLES:-ip6tables}"

log()  { printf 'WAN2-FW: %s\n' "$*"; }
warn() { printf 'WAN2-FW WARNING: %s\n' "$*" >&2; }
fail() { printf 'WAN2-FW ERROR: %s\n' "$*" >&2; exit 1; }

LOCK_HELD=0
cleanup_lock() {
    if [ "$LOCK_HELD" -eq 1 ]; then
        rm -f "$LOCKDIR/pid" 2>/dev/null || :
        rmdir "$LOCKDIR" 2>/dev/null || :
        LOCK_HELD=0
    fi
}

acquire_lock() {
    i=0
    while ! mkdir "$LOCKDIR" 2>/dev/null; do
        if [ -r "$LOCKDIR/pid" ]; then
            lp=$(cat "$LOCKDIR/pid" 2>/dev/null || :)
            case "$lp" in
                ''|*[!0-9]*)
                    rm -rf "$LOCKDIR" 2>/dev/null || :
                    continue
                    ;;
                *)
                    if [ "$lp" -le 1 ] || ! kill -0 "$lp" 2>/dev/null; then
                        rm -rf "$LOCKDIR" 2>/dev/null || :
                        continue
                    fi
                    ;;
            esac
        fi
        i=$((i + 1))
        [ "$i" -lt 25 ] || fail "Lock timeout waiting for $LOCKDIR"
        sleep 1
    done
    printf '%s\n' "$$" > "$LOCKDIR/pid"
    LOCK_HELD=1
    trap cleanup_lock EXIT INT TERM HUP
}

require_cmd() {
    command -v "$1" >/dev/null 2>&1 || fail "Required command not found: $1"
}

run_awk() {
    if [ -x "$BB" ]; then
        "$BB" awk "$@"
    else
        awk "$@"
    fi
}

# Remove all jump rules from parent chain to target chain (for idempotency/dedup)
remove_all_jumps() {
    tool="$1"
    parent="$2"
    target="$3"
    while "$tool" -t filter -C "$parent" -i "$BR" -j "$target" 2>/dev/null; do
        "$tool" -t filter -D "$parent" -i "$BR" -j "$target" || break
    done
}

# Ensure exactly one jump rule exists at top of parent chain (position 1)
ensure_top_jump() {
    tool="$1"
    parent="$2"
    target="$3"
    # Check if already present at exact position 1 and unique
    cnt=$("$tool" -t filter -S "$parent" 2>/dev/null | grep -c -- "^-A $parent -i $BR -j $target\$" || :)
    first=$("$tool" -t filter -S "$parent" 2>/dev/null | grep -- "^-A $parent " | head -n 1 || :)
    if [ "$cnt" -eq 1 ] && [ "$first" = "-A $parent -i $BR -j $target" ]; then
        return 0
    fi
    # Insert at top first so protection never has a gap, then remove duplicates below pos 1
    "$tool" -t filter -I "$parent" 1 -i "$BR" -j "$target"
    # Clean any older duplicate jump rules further down
    while :; do
        c=$("$tool" -t filter -S "$parent" 2>/dev/null | grep -c -- "^-A $parent -i $BR -j $target\$" || :)
        [ "$c" -gt 1 ] || break
        # Delete the last matching occurrence via line number
        ln=$("$tool" -t filter -L "$parent" --line-numbers -n 2>/dev/null | run_awk -v t="$target" '$2==t {n=$1} END{print n}')
        [ -n "$ln" ] && [ "$ln" -gt 1 ] || break
        "$tool" -t filter -D "$parent" "$ln"
    done
}

apply_ipv4() {
    require_cmd "$IPT"

    # Install a temporary top DROP guard only if chain already exists and we are rebuilding it
    guard_in=0
    guard_fwd=0
    if "$IPT" -t filter -S "$CHAIN_IN" >/dev/null 2>&1; then
        "$IPT" -t filter -I INPUT 1 -i "$BR" -j DROP
        guard_in=1
        "$IPT" -t filter -F "$CHAIN_IN"
    else
        "$IPT" -t filter -N "$CHAIN_IN"
    fi

    # Build WAN2_INPUT rules (default-deny public inbound to router)
    if [ "$ENABLE_FFESKIP" = "1" ]; then
        "$IPT" -t filter -A "$CHAIN_IN" -i "$BR" -j FFESKIP --set-ffeskip 1
    fi
    "$IPT" -t filter -A "$CHAIN_IN" -i "$BR" -m state --state ESTABLISHED,RELATED -j ACCEPT
    "$IPT" -t filter -A "$CHAIN_IN" -i "$BR" -m state --state INVALID -j DROP
    # Allow DHCPv4 server replies (sport 67 -> dport 68) only
    "$IPT" -t filter -A "$CHAIN_IN" -i "$BR" -p udp --sport 67 --dport 68 -j ACCEPT
    if [ "$ALLOW_ICMP_PING" = "1" ]; then
        "$IPT" -t filter -A "$CHAIN_IN" -i "$BR" -p icmp --icmp-type 8 -m limit --limit 5/sec --limit-burst 10 -j ACCEPT
    fi
    # Block all other unsolicited public inbound to router (Telnet/Web/DNS/UPnP/TR-069/etc.)
    "$IPT" -t filter -A "$CHAIN_IN" -i "$BR" -j DROP

    ensure_top_jump "$IPT" INPUT "$CHAIN_IN"
    if [ "$guard_in" -eq 1 ]; then
        "$IPT" -t filter -D INPUT -i "$BR" -j DROP 2>/dev/null || :
    fi

    # Build WAN2_FORWARD rules (default-deny unauthorized forwarding from WAN2)
    if "$IPT" -t filter -S "$CHAIN_FWD" >/dev/null 2>&1; then
        "$IPT" -t filter -I FORWARD 1 -i "$BR" -j DROP
        guard_fwd=1
        "$IPT" -t filter -F "$CHAIN_FWD"
    else
        "$IPT" -t filter -N "$CHAIN_FWD"
    fi

    if [ "$ENABLE_FFESKIP" = "1" ]; then
        "$IPT" -t filter -A "$CHAIN_FWD" -i "$BR" -j FFESKIP --set-ffeskip 1
    fi
    "$IPT" -t filter -A "$CHAIN_FWD" -i "$BR" -m state --state ESTABLISHED,RELATED -j ACCEPT
    "$IPT" -t filter -A "$CHAIN_FWD" -i "$BR" -m state --state INVALID -j DROP
    "$IPT" -t filter -A "$CHAIN_FWD" -i "$BR" -j DROP

    ensure_top_jump "$IPT" FORWARD "$CHAIN_FWD"
    if [ "$guard_fwd" -eq 1 ]; then
        "$IPT" -t filter -D FORWARD -i "$BR" -j DROP 2>/dev/null || :
    fi

    # Optional: if FFESKIP is enabled, also mark WAN2 egress in FORWARD/OUTPUT so HFF won't offload WAN2
    if [ "$ENABLE_FFESKIP" = "1" ]; then
        if ! "$IPT" -t mangle -C POSTROUTING -o "$BR" -j FFESKIP --set-ffeskip 1 2>/dev/null; then
            "$IPT" -t mangle -I POSTROUTING 1 -o "$BR" -j FFESKIP --set-ffeskip 1
        fi
    else
        while "$IPT" -t mangle -C POSTROUTING -o "$BR" -j FFESKIP --set-ffeskip 1 2>/dev/null; do
            "$IPT" -t mangle -D POSTROUTING -o "$BR" -j FFESKIP --set-ffeskip 1 || break
        done
    fi
}

apply_ipv6() {
    # Disable IPv6 on br_wan2 and nbif2 if sysctl nodes exist (WAN2 is IPv4-only; never touches nbif0/nbif1/br0)
    if [ -w "$PROC_DIR/sys/net/ipv6/conf/$BR/disable_ipv6" ]; then
        echo 1 > "$PROC_DIR/sys/net/ipv6/conf/$BR/disable_ipv6" || warn "Failed to set disable_ipv6 on $BR"
    fi
    if [ -w "$PROC_DIR/sys/net/ipv6/conf/$PORT/disable_ipv6" ]; then
        echo 1 > "$PROC_DIR/sys/net/ipv6/conf/$PORT/disable_ipv6" || warn "Failed to set disable_ipv6 on $PORT"
    fi

    # Install defense-in-depth ip6tables chains even when IPv6 is disabled
    require_cmd "$IP6T"

    guard_in6=0
    guard_fwd6=0
    if "$IP6T" -t filter -S "$CHAIN_IN6" >/dev/null 2>&1; then
        "$IP6T" -t filter -I INPUT 1 -i "$BR" -j DROP
        guard_in6=1
        "$IP6T" -t filter -F "$CHAIN_IN6"
    else
        "$IP6T" -t filter -N "$CHAIN_IN6"
    fi

    "$IP6T" -t filter -A "$CHAIN_IN6" -i "$BR" -m state --state ESTABLISHED,RELATED -j ACCEPT
    "$IP6T" -t filter -A "$CHAIN_IN6" -i "$BR" -j DROP

    ensure_top_jump "$IP6T" INPUT "$CHAIN_IN6"
    if [ "$guard_in6" -eq 1 ]; then
        "$IP6T" -t filter -D INPUT -i "$BR" -j DROP 2>/dev/null || :
    fi

    if "$IP6T" -t filter -S "$CHAIN_FWD6" >/dev/null 2>&1; then
        "$IP6T" -t filter -I FORWARD 1 -i "$BR" -j DROP
        guard_fwd6=1
        "$IP6T" -t filter -F "$CHAIN_FWD6"
    else
        "$IP6T" -t filter -N "$CHAIN_FWD6"
    fi

    "$IP6T" -t filter -A "$CHAIN_FWD6" -i "$BR" -m state --state ESTABLISHED,RELATED -j ACCEPT
    "$IP6T" -t filter -A "$CHAIN_FWD6" -i "$BR" -j DROP

    ensure_top_jump "$IP6T" FORWARD "$CHAIN_FWD6"
    if [ "$guard_fwd6" -eq 1 ]; then
        "$IP6T" -t filter -D FORWARD -i "$BR" -j DROP 2>/dev/null || :
    fi
}

check_chain_healthy() {
    tool="$1"
    parent="$2"
    chain="$3"
    "$tool" -t filter -C "$parent" -i "$BR" -j "$chain" 2>/dev/null || return 1
    last=$("$tool" -t filter -S "$chain" 2>/dev/null | tail -n 1 || :)
    [ "$last" = "-A $chain -i $BR -j DROP" ] || return 1
    return 0
}

do_status() {
    ok=0
    printf '=== WAN2 Firewall Status (%s) ===\n' "$BR"

    if check_chain_healthy "$IPT" INPUT "$CHAIN_IN"; then
        printf 'IPv4 INPUT   : PROTECTED (%s -> DROP)\n' "$CHAIN_IN"
    else
        printf 'IPv4 INPUT   : UNPROTECTED!\n'
        ok=1
    fi

    if check_chain_healthy "$IPT" FORWARD "$CHAIN_FWD"; then
        printf 'IPv4 FORWARD : PROTECTED (%s -> DROP)\n' "$CHAIN_FWD"
    else
        printf 'IPv4 FORWARD : UNPROTECTED!\n'
        ok=1
    fi

    if check_chain_healthy "$IP6T" INPUT "$CHAIN_IN6"; then
        printf 'IPv6 INPUT   : PROTECTED (%s -> DROP)\n' "$CHAIN_IN6"
    else
        printf 'IPv6 INPUT   : UNPROTECTED!\n'
        ok=1
    fi

    if check_chain_healthy "$IP6T" FORWARD "$CHAIN_FWD6"; then
        printf 'IPv6 FORWARD : PROTECTED (%s -> DROP)\n' "$CHAIN_FWD6"
    else
        printf 'IPv6 FORWARD : UNPROTECTED!\n'
        ok=1
    fi

    # Check if any rule sits above our WAN2 jump in IPv4 INPUT
    above=$("$IPT" -t filter -S INPUT 2>/dev/null | run_awk -v c="$CHAIN_IN" -v b="$BR" '
        /^-A INPUT / {
            if ($0 == "-A INPUT -i " b " -j " c) exit
            print "  [PRECEDING INPUT RULE] " $0
        }
    ')
    if [ -n "$above" ]; then
        printf '%s\n' "$above"
    fi

    if [ -r "$PROC_DIR/sys/net/ipv6/conf/$BR/disable_ipv6" ]; then
        printf 'IPv6 sysctl (%s/disable_ipv6): %s\n' "$BR" "$(cat "$PROC_DIR/sys/net/ipv6/conf/$BR/disable_ipv6")"
    fi

    printf -- '--- IPv4 %s ---\n' "$CHAIN_IN"
    "$IPT" -t filter -S "$CHAIN_IN" 2>/dev/null || printf '  (missing)\n'
    printf -- '--- IPv4 %s ---\n' "$CHAIN_FWD"
    "$IPT" -t filter -S "$CHAIN_FWD" 2>/dev/null || printf '  (missing)\n'
    printf -- '--- IPv6 %s ---\n' "$CHAIN_IN6"
    "$IP6T" -t filter -S "$CHAIN_IN6" 2>/dev/null || printf '  (missing)\n'
    printf -- '--- IPv6 %s ---\n' "$CHAIN_FWD6"
    "$IP6T" -t filter -S "$CHAIN_FWD6" 2>/dev/null || printf '  (missing)\n'

    return "$ok"
}

is_wan2_online() {
    # 1. Check if WAN2 DHCP client is running
    if [ -r "$PID_FILE" ]; then
        p=$(cat "$PID_FILE" 2>/dev/null || :)
        case "$p" in
            ''|*[!0-9]*) ;;
            *)
                if [ "$p" -gt 1 ] && kill -0 "$p" 2>/dev/null; then
                    return 0
                fi
                ;;
        esac
    fi
    # 2. Check if br_wan2 has any IPv4 address assigned
    if ip -4 addr show dev "$BR" 2>/dev/null | grep -q 'inet '; then
        return 0
    fi
    # 3. Check if br_wan2 link flags indicate UP (bit 0x1)
    if [ -r "$SYS_NET/$BR/flags" ]; then
        fl=$(cat "$SYS_NET/$BR/flags" 2>/dev/null || echo 0x0)
        case "$fl" in
            0x[0-9a-fA-F]*|[0-9]*) ;;
            *) fl=0 ;;
        esac
        # POSIX arithmetic on hex/decimal flags
        if [ $((fl & 1)) -ne 0 ]; then
            return 0
        fi
    fi
    return 1
}

do_remove() {
    if is_wan2_online; then
        fail "Refusing to remove firewall while $BR is UP, has an IPv4 address, or DHCP client is running. Run '/tmp/wan2.sh disable --confirm-experimental' first."
    fi
    require_cmd "$IPT"
    require_cmd "$IP6T"

    remove_all_jumps "$IPT" INPUT "$CHAIN_IN"
    remove_all_jumps "$IPT" FORWARD "$CHAIN_FWD"
    "$IPT" -t filter -F "$CHAIN_IN" 2>/dev/null || :
    "$IPT" -t filter -X "$CHAIN_IN" 2>/dev/null || :
    "$IPT" -t filter -F "$CHAIN_FWD" 2>/dev/null || :
    "$IPT" -t filter -X "$CHAIN_FWD" 2>/dev/null || :

    while "$IPT" -t mangle -C POSTROUTING -o "$BR" -j FFESKIP --set-ffeskip 1 2>/dev/null; do
        "$IPT" -t mangle -D POSTROUTING -o "$BR" -j FFESKIP --set-ffeskip 1 || break
    done

    remove_all_jumps "$IP6T" INPUT "$CHAIN_IN6"
    remove_all_jumps "$IP6T" FORWARD "$CHAIN_FWD6"
    "$IP6T" -t filter -F "$CHAIN_IN6" 2>/dev/null || :
    "$IP6T" -t filter -X "$CHAIN_IN6" 2>/dev/null || :
    "$IP6T" -t filter -F "$CHAIN_FWD6" 2>/dev/null || :
    "$IP6T" -t filter -X "$CHAIN_FWD6" 2>/dev/null || :

    log "Removed WAN2 custom firewall chains (WAN2 verified offline)."
}

cmd="${1:-}"
case "$cmd" in
    apply)
        acquire_lock
        apply_ipv4
        apply_ipv6
        # Post-verify before declaring success
        check_chain_healthy "$IPT" INPUT "$CHAIN_IN" || fail "Post-check failed: $CHAIN_IN"
        check_chain_healthy "$IPT" FORWARD "$CHAIN_FWD" || fail "Post-check failed: $CHAIN_FWD"
        check_chain_healthy "$IP6T" INPUT "$CHAIN_IN6" || fail "Post-check failed: $CHAIN_IN6"
        check_chain_healthy "$IP6T" FORWARD "$CHAIN_FWD6" || fail "Post-check failed: $CHAIN_FWD6"
        log "Applied WAN2 IPv4+IPv6 protection on $BR (FFESKIP=$ENABLE_FFESKIP, ICMP_PING=$ALLOW_ICMP_PING)."
        ;;
    status)
        do_status
        ;;
    remove)
        acquire_lock
        do_remove
        ;;
    *)
        printf 'Usage: %s {apply|status|remove}\n' "$0" >&2
        exit 2
        ;;
esac
