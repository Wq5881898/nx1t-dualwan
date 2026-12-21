#!/bin/sh
# NX1-T: DHCP callback for WAN2 only. No persistent changes.
DEV=br_wan2
TABLE=12
PREF=20014
STATE=/tmp/wan2-lease.state
[ "$interface" = "$DEV" ] || exit 1

oldip=
oldgw=
if [ -r "$STATE" ]; then
    read oldip oldgw < "$STATE"
fi

clear_old() {
    if [ -n "$oldip" ]; then
        ip rule del pref "$PREF" from "$oldip/32" lookup "$TABLE" 2>/dev/null || :
        ip addr del "$oldip/32" dev "$DEV" 2>/dev/null || :
    fi
    if [ -n "$oldgw" ]; then
        ip route del default via "$oldgw" dev "$DEV" table "$TABLE" 2>/dev/null || :
        ip route del "$oldgw/32" dev "$DEV" table "$TABLE" 2>/dev/null || :
    fi
}

case "$1" in
    deconfig)
        clear_old
        rm -f "$STATE"
        ;;
    bound|renew)
        gw=${router%% *}
        [ -n "$ip" ] && [ -n "$gw" ] || exit 1
        if [ "$oldip" != "$ip" ] || [ "$oldgw" != "$gw" ]; then
            clear_old
        fi
        printf '%s %s\n' "$ip" "$gw" > "$STATE" || exit 1
        ip addr replace "$ip/32" dev "$DEV" || exit 1
        ip route replace "$gw/32" dev "$DEV" scope link src "$ip" table "$TABLE" || exit 1
        ip route replace default via "$gw" dev "$DEV" onlink table "$TABLE" || exit 1
        ip rule del pref "$PREF" from "$ip/32" lookup "$TABLE" 2>/dev/null || :
        ip rule add pref "$PREF" from "$ip/32" lookup "$TABLE" || exit 1
        echo "WAN2 $1: $ip via $gw"
        ;;
    *) exit 0 ;;
esac
exit 0
