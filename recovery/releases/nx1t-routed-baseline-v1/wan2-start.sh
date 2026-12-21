#!/bin/sh
# NX1-T: volatile WAN2 startup. Do not install as a boot hook yet.
set -e
BB=/tmp/busybox-arm-softfloat
HOOK=/tmp/wan2-dhcp.sh
PID=/tmp/wan2-udhcpc.pid
LOG=/tmp/wan2-dhcp.log
BR=br_wan2
PORT=nbif2
MAC=00:d0:d0:00:00:06
CFG=/proc/net/wan_bridge/wb_config
FDB=/proc/net/wan_bridge/wb_fdb
fail() { echo "WAN2: $*" >&2; exit 1; }
[ -x "$BB" ] && [ -x "$HOOK" ] || fail 'Missing BusyBox or DHCP script in /tmp'
/bin/sh -n "$HOOK" || fail 'Invalid DHCP script'
[ -d /sys/class/net/nbif1 ] && [ -d /sys/class/net/$PORT ] || fail 'WAN interfaces missing'
[ -r "$CFG" ] && [ -r "$FDB" ] || fail 'WAN bridge diagnostics unavailable'
main_mac=$(cat /sys/class/net/nbif1/address)
check_main() {
    "$BB" awk -v m="$main_mac" 'tolower($1)==tolower(m) && $3=="nbif1" && $4==1 {ok=1} END {exit !ok}' "$FDB"
}
check_port() {
    "$BB" awk -v p="$PORT" '/IF Name:/ {n=$NF} /IF Attr:/ && n==p && $(NF-1)=="Bridge" && $NF=="port" {ok=1} END {exit !ok}' "$CFG"
}
check_main || fail 'Original WAN FDB entry missing; no changes made'
if [ -f "$PID" ]; then
    read p < "$PID" || fail 'Cannot read PID file'
    case "$p" in ''|*[!0-9]*) fail 'Invalid PID file';; esac
    if [ "$p" -gt 1 ] && kill -0 "$p" 2>/dev/null; then
        cmd=$("$BB" tr '\000' ' ' < "/proc/$p/cmdline")
        case "$cmd" in
            *udhcpc*' -i br_wan2 '*' -s /tmp/wan2-dhcp.sh'*)
                [ -d /sys/class/net/$BR/brif/$PORT ] && check_port || fail 'Existing client but unexpected bridge state'
                echo "WAN2 already running (PID $p); no changes made"; exit 0;;
            *) fail 'PID belongs to an unexpected process';;
        esac
    fi
    rm -f "$PID"
fi
# Avoid attaching a port that belongs to another bridge.
if [ -e /sys/class/net/$PORT/master ] && [ ! -d /sys/class/net/$BR/brif/$PORT ]; then
    fail 'nbif2 already belongs to another master'
fi
if [ -d /sys/class/net/$BR ]; then
    [ -d /sys/class/net/$BR/bridge ] || fail 'br_wan2 is not a Linux bridge'
    [ "$(cat /sys/class/net/$BR/address)" = "$MAC" ] || fail 'Existing bridge MAC differs'
    for member in /sys/class/net/$BR/brif/*; do
        [ ! -e "$member" ] || [ "${member##*/}" = "$PORT" ] || fail 'Unexpected bridge member'
    done
else
    # Never bring nbif2 UP until vendor driver reports Bridge port.
    ip link set dev "$PORT" down
    brctl addbr "$BR"
    ip link set dev "$BR" address "$MAC"
fi
if [ ! -d /sys/class/net/$BR/brif/$PORT ]; then
    ip link set dev "$PORT" down
    brctl addif "$BR" "$PORT"
fi
check_port || fail 'Vendor driver did not report Bridge port; not enabling nbif2'
[ "$(cat /sys/class/net/$BR/address)" = "$MAC" ] || fail 'Bridge MAC changed; not enabling nbif2'
ip link set dev "$PORT" up
if ! check_main; then
    ip link set dev "$PORT" down
    fail 'Original WAN FDB changed; disabled nbif2'
fi
ip link set dev "$BR" up
if ! check_main; then
    ip link set dev "$PORT" down
    ip link set dev "$BR" down
    fail 'Original WAN FDB changed; disabled WAN2'
fi
# Keep the DHCP client in foreground mode but detached from terminal input.
( trap '' HUP; exec "$BB" udhcpc -i "$BR" -f -v -p "$PID" -s "$HOOK" ) </dev/null >>"$LOG" 2>&1 &
echo "WAN2 DHCP started (PID $!); check $LOG for lease result"
