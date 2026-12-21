#!/bin/sh
# Reviewed NX1-T WAN2 candidate. Stage the complete release in a private /tmp directory.
set -eu
umask 077
D=$(CDPATH= cd -P "$(dirname "$0")" && pwd)
BR=br_wan2
PORT=nbif2
MAIN=nbif1
MAC=00:d0:d0:00:00:06
BB=${WAN2_BB:-/tmp/busybox-arm-softfloat}
OEM=${WAN2_OEM_BB:-/bin/busybox}
SYS=${WAN2_SYS_NET:-/sys/class/net}
PROC=${WAN2_PROC:-/proc}
CFG=$PROC/net/wan_bridge/wb_config
FDB=$PROC/net/wan_bridge/wb_fdb
HOOK=$D/wan2-dhcp.sh
FW=$D/wan2-firewall.sh
PID=$D/udhcpc.pid
OWNER=$D/client.owner
LOG=$D/dhcp.log
die() { printf 'WAN2: %s\n' "$*" >&2; exit 1; }
[ "$D" != /tmp ] || die "install in a private release directory away from the legacy DHCP hook"
[ "${WAN2_BR:-$BR}" = "$BR" ] && [ "${WAN2_PORT:-$PORT}" = "$PORT" ] &&
    [ "${WAN2_TABLE:-102}" = 102 ] && [ "${WAN2_PREF:-19012}" = 19012 ] &&
    [ "${WAN2_REQUIRE_FW:-1}" = 1 ] && [ "${WAN2_FFESKIP:-1}" = 1 ] ||
    die "unsupported interface, routing or firewall setting"
for f in "$PID" "$OWNER" "$LOG" "$D/lifecycle.lock" "$D/generation"; do
    [ ! -L "$f" ] && { [ ! -e "$f" ] || [ -f "$f" ]; } || die "untrusted runtime path $f"
done

firewall() { WAN2_PID="$PID" WAN2_FFESKIP=1 "$FW" "$@"; }
hook() { interface="$BR" "$HOOK" "$@"; }
ticks() {
    # Field 22 in Linux /proc/PID/stat. Field 2 (comm) can contain spaces/parentheses.
    "$BB" awk '{sub(/^.*\) /,""); if ($20 ~ /^[0-9]+$/) print $20; else exit 1}' "$PROC/$1/stat"
}
number() { case "$1" in ''|*[!0-9]*) return 1;; *) [ "$1" -gt 1 ];; esac; }
argv() { "$BB" tr '\000' '\n' < "$PROC/$1/cmdline"; }
client_argv() { printf '%s\n' "$BB" udhcpc -i "$BR" -f -v -O 121 -O 249 -p "$PID" -s "$HOOK"; }
same_process() {
    [ -r "$PROC/$1/stat" ] && [ "$(ticks "$1")" = "$2" ] &&
        [ "$(readlink "$PROC/$1/exe")" = "$BB" ] && [ "$(argv "$1")" = "$(client_argv)" ]
}
# Check all WAN2 clients, even an old one that lost its PID file or used a different callback.
# Do not signal a matching-looking orphan or adopt a pidfile as ownership.
clients() {
    client=; birth=
    if [ -e "$OWNER" ]; then
        IFS=' ' read -r client birth extra < "$OWNER" || die "incomplete client.owner"
        number "$client" && number "$birth" && [ -z "$extra" ] || die "invalid client.owner"
        if [ -d "$PROC/$client" ]; then
            same_process "$client" "$birth" || die "client PID reused or executable/argv changed"
            [ -f "$PID" ] && [ "$(cat "$PID")" = "$client" ] || die "PID file and process owner differ"
        else
            client=; birth=
        fi
    fi
    if [ -f "$PID" ]; then
        named=$(cat "$PID")
        number "$named" || die "invalid DHCP PID"
        [ ! -d "$PROC/$named" ] || [ "$named" = "$client" ] || die "live PID without owned identity"
    fi
    for e in "$PROC"/[0-9]*; do
        [ -r "$e/comm" ] || continue
        IFS= read -r comm < "$e/comm" || continue
        case "$comm" in busybox*|*udhcpc*) ;; *) continue;; esac
        p=${e##*/}
        if ! lines=$(argv "$p" 2>/dev/null); then
            [ ! -d "$e" ] && continue
            die "cannot inspect client candidate $p"
        fi
        if printf '%s\n' "$lines" | "$BB" awk -v br="$BR" '
            NR==1 {n=$0;sub(/^.*\//,"",n);client=(n=="udhcpc")}
            NR==2 && $0=="udhcpc" {client=1}
            $0==br || $0=="-i"br || $0=="--interface="br {wan=1}
            END {exit !(client && wan)}'; then
            [ "$p" = "$client" ] || die "unowned WAN2 DHCP client $p; complete old callback handover first"
        fi
    done
}
primary() {
    mac=$(cat "$SYS/$MAIN/address") || return 1
    "$BB" awk -v m="$mac" -v w="$MAIN" '
        tolower($1)==tolower(m) && $3==w && $4==1 {ok=1} END{exit !ok}' "$FDB"
}
bridge_port() {
    "$BB" awk -v p="$PORT" '/IF Name:/{n=$NF}
        /IF Attr:/ && n==p {count++; ok=($(NF-1)=="Bridge" && $NF=="port")}
        END {exit !(count==1 && ok)}' "$CFG"
}
topology() {
    [ -d "$SYS/$MAIN" ] && [ -d "$SYS/$PORT" ] && primary || die "WAN1/FDB unavailable"
    if [ -d "$SYS/$BR" ]; then
        [ -d "$SYS/$BR/bridge" ] && [ "$(cat "$SYS/$BR/address")" = "$MAC" ] || die "bridge type or MAC mismatch"
        for member in "$SYS/$BR/brif"/*; do
            [ ! -e "$member" ] || [ "${member##*/}" = "$PORT" ] || die "foreign bridge member"
        done
    fi
    if [ -e "$SYS/$PORT/master" ]; then
        [ -d "$SYS/$BR/brif/$PORT" ] || die "secondary port has another master"
    fi
}
safe_ipv6() {
    for dev in "$BR" "$PORT"; do
        v=$PROC/sys/net/ipv6/conf/$dev/disable_ipv6
        [ -f "$v" ] || die "missing IPv6 control for $dev"
        if [ "$(cat "$v")" != 1 ]; then printf '1\n' > "$v" || die "IPv6 disable failed on $dev"; fi
        [ "$(cat "$v")" = 1 ] || die "IPv6 disable readback failed on $dev"
    done
}
healthy() {
    [ -n "$client" ] && same_process "$client" "$birth" && [ -d "$SYS/$BR/brif/$PORT" ] &&
        bridge_port && primary && hook verify && firewall status
}
signal_client() {
    same_process "$client" "$birth" || die "identity changed immediately before signal"
    kill "-$1" "$client" || die "signal $1 not delivered"
}
wait_exit() {
    i=0
    while [ -d "$PROC/$client" ] && [ "$(ticks "$client")" = "$birth" ]; do
        i=$((i+1)); [ "$i" -le 6 ] || die "client did not exit; generation paused; inspect before proceeding"
        sleep 1
    done
}
stop() {
    clients
    hook pause
    if [ -n "$client" ]; then signal_client TERM; wait_exit; fi
    clients
    [ -z "$client" ] || die "client still active"
    hook cleanup
    rm -f "$OWNER" "$PID"
    printf 'WAN2 client stopped; bridge and firewall retained\n'
}
start() {
    [ -x "$BB" ] && [ -x "$FW" ] && [ -x "$HOOK" ] || die "missing private release dependency"
    /bin/sh -n "$FW" && /bin/sh -n "$HOOK" || die "invalid script"
    clients
    topology
    if [ -n "$client" ]; then
        healthy || die "existing client is degraded; inspect before changing anything"
        printf 'WAN2 already verified, PID %s\n' "$client"; return
    fi
    [ ! -e "$D/generation" ] || die "previous generation is unresolved; inspect then stop"
    hook preflight
    firewall apply && firewall status || die "firewall/FFESKIP verification failed"
    if [ ! -d "$SYS/$BR" ]; then
        ip link set dev "$PORT" down
        brctl addbr "$BR"
        ip link set dev "$BR" address "$MAC"
    fi
    safe_ipv6
    if [ ! -d "$SYS/$BR/brif/$PORT" ]; then
        ip link set dev "$PORT" down
        brctl addif "$BR" "$PORT"
    fi
    topology
    [ -d "$SYS/$BR/brif/$PORT" ] && bridge_port || die "vendor Bridge port not established"
    firewall status || die "filter changed during setup"
    ip link set dev "$PORT" up
    primary || die "primary FDB changed following port activation; stop all further changes"
    ip link set dev "$BR" up
    primary || die "primary FDB changed following bridge activation; stop all further changes"
    rm -f "$OWNER" "$PID"
    WAN2_GENERATION=$(cat "$PROC/sys/kernel/random/uuid") || die "cannot generate callback identity"
    [ -n "$WAN2_GENERATION" ] || die "empty callback identity"
    export WAN2_GENERATION
    hook activate
    # The launcher records its own PID/start time before exec and does not inherit our lock.
    (trap '' HUP; exec "$D/wan2.sh" _launch) 8>&- </dev/null >>"$LOG" 2>&1 &
    child=$!
    i=0
    while [ "$i" -lt 15 ]; do
        if [ -s "$OWNER" ] && [ -s "$PID" ] && [ -f "$D/lease.state" ]; then
            clients
            [ "$client" = "$child" ] && healthy && { printf 'WAN2 verified PID %s\n' "$client"; return; }
        fi
        kill -0 "$child" 2>/dev/null || break
        i=$((i+1)); sleep 1
    done
    # Fence callbacks before stopping a known child. A partial/unknown transaction
    # stays on disk until reconciled. Never signal a PID on a stale file alone.
    hook pause
    if [ -s "$OWNER" ]; then
        IFS=' ' read -r client birth extra < "$OWNER" || die "launch outcome unknown"
        if [ "$client" = "$child" ] && same_process "$client" "$birth"; then signal_client TERM; wait_exit; fi
    fi
    [ ! -d "$PROC/$child" ] || die "failed launch with unresolved process; inspect owner and log"
    hook cleanup
    rm -f "$OWNER" "$PID"
    die "lease not verified before launch deadline"
}
cmd=${1:-}
if [ "$cmd" = _launch ]; then
    [ -n "${WAN2_GENERATION:-}" ] && [ "$(cat "$D/generation")" = "$WAN2_GENERATION" ] ||
        die "launcher has no matching generation"
    birth=$(ticks "$$") && number "$birth" || die "cannot record process start time"
    (set -C; printf '%s %s\n' "$$" "$birth" > "$OWNER") || die "client.owner exists"
    exec "$BB" udhcpc -i "$BR" -f -v -O 121 -O 249 -p "$PID" -s "$HOOK"
fi
if [ "$cmd" = status ]; then
    clients; topology
    healthy || die "no fully verified WAN2 lease/process/firewall"
    printf 'WAN2 ready PID %s\n' "$client"; cat "$D/lease.state"; exit
fi
case "$cmd" in
    start|stop|restart|renew) ;;
    disable) [ "${2:-}" = --confirm-experimental ] || die "explicit experimental L2 confirmation required" ;;
    *) die "usage: $0 start|stop|restart|status|renew|disable --confirm-experimental" ;;
esac
exec 8>>"$D/lifecycle.lock"
"$OEM" flock -n 8 || die "another lifecycle operation holds the device lock"
trap 'exit 129' HUP
trap 'exit 130' INT
trap 'exit 143' TERM
case "$cmd" in
    start) start ;;
    stop) stop ;;
    restart) stop; start ;;
    renew)
        clients; topology; healthy || die "renew needs an independently verified active lease"
        signal_client USR1
        printf 'Renew requested; check the subsequent DHCP result\n'
        ;;
    disable)
        topology; bridge_port || die "cannot verify port ownership"
        stop
        topology; [ -d "$SYS/$BR/brif/$PORT" ] && bridge_port || die "unexpected topology"
        ip link set dev "$BR" down
        primary || die "WAN1 FDB changed; stop and inspect"
        ip link set dev "$PORT" down
        primary || die "WAN1 FDB changed; stop and inspect"
        ;;
esac
