#!/bin/sh
# Strict fail-closed stop & cleanup script for NX1-T 24/7 RAM-only IPv6 daemon.
# Mirrors ipv6_pd_watchdog.sh safety guarantees:
#  - Verifies process identity before signaling; aborts (exit 90) BEFORE touching
#    routes/guards if radvd or odhcp6c fails to exit.
#  - Removes ONLY exact entries recorded in owned.ledger (NEVER flushes table 606).
#  - Uses tri-state readback (0=present, 1=confirmed absent, 2=readback error).
#  - Preserves ALL ip6tables guards and $DIR evidence on any route error (exit 91).
#  - Preserves $DIR evidence on any ip6tables error (exit 92).
#  - Prints DAEMON_STOP_DONE only when every owned object is verified absent.
set -eu

DIR="${NXV6_DIR:-/tmp/nx1t-ipv6-daemon}"
CHAIN="${NXV6_CHAIN:-NXV6_GUARD}"
RA_SRC="${NXV6_RA_SRC:-}"
if [ -z "$RA_SRC" ] && [ -f "$DIR/ra_src.txt" ]; then
    RA_SRC=$(cat "$DIR/ra_src.txt" 2>/dev/null || true)
fi
LEDGER="$DIR/owned.ledger"

TR_BIN="tr"
if [ -x "$DIR/bb" ]; then
    TR_BIN="$DIR/bb tr"
fi
KILL_BIN="${NXV6_KILL_BIN:-kill}"
STOP_SLEEP="${NXV6_STOP_SLEEP:-1}"

proc_matches() {
    pid="$1"
    needle="$2"
    [ -n "$pid" ] || return 1
    kill -0 "$pid" 2>/dev/null || return 1
    [ -r "/proc/$pid/cmdline" ] || return 1
    cmd=$($TR_BIN '\0' ' ' < "/proc/$pid/cmdline" 2>/dev/null || true)
    case "$cmd" in
        *"$DIR"*"$needle"*|*"$needle"*"$DIR"*) return 0 ;;
        *) return 1 ;;
    esac
}

stop_proc() {
    pidfile="$1"
    needle="$2"
    [ -f "$pidfile" ] || return 0
    pid=$(cat "$pidfile" 2>/dev/null || true)
    if ! proc_matches "$pid" "$needle"; then
        return 0
    fi
    "$KILL_BIN" -TERM "$pid" 2>/dev/null || true
    for _ in 1 2 3 4 5; do
        if ! proc_matches "$pid" "$needle"; then
            return 0
        fi
        sleep "$STOP_SLEEP"
    done
    "$KILL_BIN" -KILL "$pid" 2>/dev/null || true
    sleep "$STOP_SLEEP"
    if proc_matches "$pid" "$needle"; then
        return 1
    fi
    return 0
}

lan_route_state() {
    pfx="$1"
    out=$(ip -6 route show exact "$pfx" 2>&1) || return 2
    case "$out" in
        *"dev br0"*) return 0 ;;
        *) return 1 ;;
    esac
}

default_route_state() {
    tbl="$1"
    gw="$2"
    out=$(ip -6 route show table "$tbl" 2>&1) || return 2
    case "$out" in
        *"default via $gw dev nbif1"*) return 0 ;;
        *) return 1 ;;
    esac
}

rule_state() {
    prio="$1"
    pfx="$2"
    tbl="$3"
    out=$(ip -6 rule show 2>&1) || return 2
    if printf '%s\n' "$out" | grep -q "^${prio}:.*from ${pfx} lookup ${tbl}"; then
        return 0
    fi
    return 1
}

ip6t_rule_state() {
    err=$(ip6tables -C "$@" 2>&1) && return 0
    case "$err" in
        *"Bad rule"*|*"No chain/target/match"*|*"does a matching rule exist"*) return 1 ;;
        *) return 2 ;;
    esac
}

ip6t_chain_state() {
    err=$(ip6tables -L "$1" 2>&1) && return 0
    case "$err" in
        *"No chain/target/match"*) return 1 ;;
        *) return 2 ;;
    esac
}

if [ ! -d "$DIR" ]; then
    echo "DAEMON_STOP_DONE"
    exit 0
fi

# 1. Stop radvd and odhcp6c FIRST. If either refuses to exit, abort BEFORE touching routes/guards.
if ! stop_proc "$DIR/ra.pid" "radvd"; then
    echo "DAEMON_STOP_ABORT radvd_alive" >&2
    exit 90
fi
if ! stop_proc "$DIR/odhcp6c.pid" "odhcp6c"; then
    echo "DAEMON_STOP_ABORT odhcp6c_alive" >&2
    exit 90
fi

# 2. Remove ONLY exact routes and policy rules recorded in owned.ledger.
#    Any delete failure or readback error preserves ALL ip6tables guards and $DIR.
route_failed=0
if [ -f "$LEDGER" ]; then
    while IFS= read -r entry; do
        [ -n "$entry" ] || continue
        set -- $entry
        kind="$1"
        case "$kind" in
            RULE)
                prio="$2"; pfx="$3"; tbl="$4"
                ip -6 rule del pref "$prio" from "$pfx" table "$tbl" 2>/dev/null || true
                rc=0; rule_state "$prio" "$pfx" "$tbl" || rc=$?
                if [ "$rc" -ne 1 ]; then
                    echo "DAEMON_STOP_ROUTE_FAIL RULE $prio $pfx $tbl rc=$rc" >&2
                    route_failed=1
                fi
                ;;
            LAN_ROUTE)
                pfx="$2"; dev="$3"; metric="$4"
                ip -6 route del "$pfx" dev "$dev" metric "$metric" 2>/dev/null || true
                rc=0; lan_route_state "$pfx" || rc=$?
                if [ "$rc" -ne 1 ]; then
                    echo "DAEMON_STOP_ROUTE_FAIL LAN_ROUTE $pfx $dev $metric rc=$rc" >&2
                    route_failed=1
                fi
                ;;
            DEFAULT_ROUTE)
                tbl="$2"; gw="$3"; dev="$4"
                ip -6 route del table "$tbl" default via "$gw" dev "$dev" 2>/dev/null || true
                rc=0; default_route_state "$tbl" "$gw" || rc=$?
                if [ "$rc" -ne 1 ]; then
                    echo "DAEMON_STOP_ROUTE_FAIL DEFAULT_ROUTE $tbl $gw $dev rc=$rc" >&2
                    route_failed=1
                fi
                ;;
        esac
    done < "$LEDGER"
fi

if [ "$route_failed" -ne 0 ]; then
    echo "DAEMON_STOP_PRESERVED_GUARDS" >&2
    exit 91
fi

# 3. All owned routes/rules are confirmed absent. Now remove exact owned ip6tables guards.
guard_failed=0
chains_to_delete=""
if [ -f "$LEDGER" ]; then
    while IFS= read -r entry; do
        [ -n "$entry" ] || continue
        set -- $entry
        if [ "$1" = "GUARD" ]; then
            pfx="$2"; ch="$3"
            ip6tables -D INPUT -i nbif1 -d "$pfx" -j DROP 2>/dev/null || true
            rc=0; ip6t_rule_state INPUT -i nbif1 -d "$pfx" -j DROP || rc=$?
            [ "$rc" -eq 1 ] || guard_failed=1

            ip6tables -D FORWARD -i nbif1 -o br0 -d "$pfx" -j "$ch" 2>/dev/null || true
            rc=0; ip6t_rule_state FORWARD -i nbif1 -o br0 -d "$pfx" -j "$ch" || rc=$?
            [ "$rc" -eq 1 ] || guard_failed=1

            ip6tables -D FORWARD -i br0 -o nbif1 -s "$pfx" -j ACCEPT 2>/dev/null || true
            rc=0; ip6t_rule_state FORWARD -i br0 -o nbif1 -s "$pfx" -j ACCEPT || rc=$?
            [ "$rc" -eq 1 ] || guard_failed=1

            case " $chains_to_delete " in
                *" $ch "*) ;;
                *) chains_to_delete="$chains_to_delete $ch" ;;
            esac
        fi
    done < "$LEDGER"
fi

for ch in $chains_to_delete; do
    ip6tables -F "$ch" 2>/dev/null || true
    ip6tables -X "$ch" 2>/dev/null || true
    rc=0; ip6t_chain_state "$ch" || rc=$?
    [ "$rc" -eq 1 ] || guard_failed=1
done

if [ "$guard_failed" -ne 0 ]; then
    echo "DAEMON_STOP_GUARD_FAIL" >&2
    exit 92
fi

# 4. Remove temporary nbif1 link-local address (if recorded) and clean staging dir
if [ -n "$RA_SRC" ]; then
    ip -6 addr del "$RA_SRC/64" dev nbif1 2>/dev/null || true
fi
rm -rf "$DIR"
echo "DAEMON_STOP_DONE"
exit 0
