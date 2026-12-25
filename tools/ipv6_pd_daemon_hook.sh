#!/bin/sh
# Autonomous router-side odhcp6c hook for 24/7 RAM-only IPv6 on NX1-T.
# Runs inside /tmp/nx1t-ipv6-daemon; installs ip6tables WAN1 ingress guard
# BEFORE routes and targeted radvd, and handles prefix renumbering A->B.
set -eu
umask 077

DIR="/tmp/nx1t-ipv6-daemon"
cd "$DIR"

EVENT="${2:-}"
PREFIXES="${PREFIXES:-}"
RA_ROUTES="${RA_ROUTES:-}"

read -r UP _ < /proc/uptime || UP=0
printf '%s\t%s\t%s\t%s\t%s\n' "${1:-nbif1}" "$EVENT" "$PREFIXES" "$RA_ROUTES" "$UP" >> "$DIR/events.log"

case "$EVENT" in
    bound|rebound|ra-updated) ;;
    *) exit 0 ;;
esac

# Parse first /56 prefix (format: 2604:3d09:5674:5300::/56,3600,7200)
RAW_PFX=""
for item in $PREFIXES; do
    case "$item" in
        *::/56,*) RAW_PFX="${item%%,*}"; break ;;
        *::/56)   RAW_PFX="$item"; break ;;
    esac
done

# Parse first default RA gateway (format: ::/0,fe80::...,1800,512)
GW=""
for item in $RA_ROUTES; do
    case "$item" in
        ::/0,fe80::*)
            rest="${item#::/0,}"
            GW="${rest%%,*}"
            break
            ;;
    esac
done

# Keep previous values if an event only updates one of PREFIXES or RA_ROUTES
OLD_LAN64=""
OLD_GW=""
if [ -f "$DIR/state.env" ]; then
    . "$DIR/state.env" || true
    OLD_LAN64="${LAN64:-}"
    OLD_GW="${GW_ADDR:-}"
fi

if [ -z "$RAW_PFX" ] && [ -n "$OLD_LAN64" ]; then
    LAN64="$OLD_LAN64"
elif [ -n "$RAW_PFX" ]; then
    # Convert xxxx:xxxx:xxxx:xx00::/56 -> xxxx:xxxx:xxxx:xxfc::/64
    base="${RAW_PFX%00::/56}"
    if [ "$base" = "$RAW_PFX" ]; then
        # Fallback if 4th hextet is omitted (e.g. xxxx:xxxx:xxxx::/56)
        base="${RAW_PFX%::/56}:"
    fi
    LAN64="${base}fc::/64"
else
    exit 0
fi

if [ -z "$GW" ]; then
    GW="$OLD_GW"
fi
[ -n "$GW" ] || exit 0

CHAIN="NXV6_GUARD"

# 1. Install WAN1 ingress protection FIRST (before any route or RA)
ip6tables -L "$CHAIN" >/dev/null 2>&1 || ip6tables -N "$CHAIN"
ip6tables -C "$CHAIN" -m state --state ESTABLISHED,RELATED -j ACCEPT 2>/dev/null || \
    ip6tables -A "$CHAIN" -m state --state ESTABLISHED,RELATED -j ACCEPT
ip6tables -C "$CHAIN" -j DROP 2>/dev/null || ip6tables -A "$CHAIN" -j DROP

ip6tables -C INPUT -i nbif1 -d "$LAN64" -j DROP 2>/dev/null || \
    ip6tables -I INPUT 1 -i nbif1 -d "$LAN64" -j DROP
ip6tables -C FORWARD -i nbif1 -o br0 -d "$LAN64" -j "$CHAIN" 2>/dev/null || \
    ip6tables -I FORWARD 1 -i nbif1 -o br0 -d "$LAN64" -j "$CHAIN"
ip6tables -C FORWARD -i br0 -o nbif1 -s "$LAN64" -j ACCEPT 2>/dev/null || \
    ip6tables -I FORWARD 1 -i br0 -o nbif1 -s "$LAN64" -j ACCEPT

# Verify guard is in place before installing routes
ip6tables -C FORWARD -i nbif1 -o br0 -d "$LAN64" -j "$CHAIN"
ip6tables -C "$CHAIN" -j DROP

# 2. Enable IPv6 forwarding and install routes + policy rule (table 606)
echo 1 > /proc/sys/net/ipv6/conf/all/forwarding
ip -6 route replace "$LAN64" dev br0 metric 528
ip -6 route replace table 606 default via "$GW" dev nbif1
if ! ip -6 rule show | grep -q "^19061:.*from $LAN64 lookup 606"; then
    ip -6 rule add pref 19061 from "$LAN64" table 606
fi

# 3. Generate radvd.conf for configured clients (deprecate old prefix if changed)
CLIENTS_BLOCK=""
while IFS= read -r c; do
    [ -n "$c" ] || continue
    CLIENTS_BLOCK="${CLIENTS_BLOCK}        ${c};
"
done < "$DIR/clients.list"

write_ra_conf() {
    active_pfx="$1"
    dep_pfx="$2"
    cat > "$DIR/ra.conf.tmp" <<EOF
interface br0 {
    AdvSendAdvert on;
    MinRtrAdvInterval 15;
    MaxRtrAdvInterval 45;
    AdvDefaultLifetime 900;
    AdvManagedFlag off;
    AdvOtherConfigFlag off;
    clients {
${CLIENTS_BLOCK}    };
    prefix ${active_pfx} {
        AdvOnLink on;
        AdvAutonomous on;
        AdvValidLifetime 3600;
        AdvPreferredLifetime 1800;
    };
EOF
    if [ -n "$dep_pfx" ] && [ "$dep_pfx" != "$active_pfx" ]; then
        cat >> "$DIR/ra.conf.tmp" <<EOF
    prefix ${dep_pfx} {
        AdvOnLink on;
        AdvAutonomous on;
        AdvValidLifetime 0;
        AdvPreferredLifetime 0;
    };
EOF
    fi
    cat >> "$DIR/ra.conf.tmp" <<EOF
    RDNSS 2606:4700:4700::1111 2001:4860:4860::8888 {
        AdvRDNSSLifetime 900;
    };
};
EOF
    chmod 600 "$DIR/ra.conf.tmp"
    mv "$DIR/ra.conf.tmp" "$DIR/ra.conf"
}

DEP_PFX=""
if [ -n "$OLD_LAN64" ] && [ "$OLD_LAN64" != "$LAN64" ]; then
    DEP_PFX="$OLD_LAN64"
fi
write_ra_conf "$LAN64" "$DEP_PFX"

# Start or reload radvd
RADVD_ALIVE=0
if [ -f "$DIR/ra.pid" ]; then
    RPID=$(cat "$DIR/ra.pid" 2>/dev/null || true)
    if [ -n "$RPID" ] && kill -0 "$RPID" 2>/dev/null; then
        RADVD_ALIVE=1
    fi
fi

if [ "$RADVD_ALIVE" = 1 ]; then
    kill -HUP "$RPID" 2>/dev/null || true
else
    "$DIR/ra-loader" --library-path "$DIR" "$DIR/radvd" -n -C "$DIR/ra.conf" >"$DIR/ra.log" 2>&1 </dev/null &
    echo $! > "$DIR/ra.pid"
fi

# 4. If prefix changed, briefly keep old prefix deprecated then retire old route/rule/guard
if [ -n "$DEP_PFX" ]; then
    sleep 5
    write_ra_conf "$LAN64" ""
    RPID=$(cat "$DIR/ra.pid" 2>/dev/null || true)
    [ -n "$RPID" ] && kill -HUP "$RPID" 2>/dev/null || true
    ip -6 rule del pref 19061 from "$DEP_PFX" table 606 2>/dev/null || true
    ip -6 route del "$DEP_PFX" dev br0 metric 528 2>/dev/null || true
    ip6tables -D INPUT -i nbif1 -d "$DEP_PFX" -j DROP 2>/dev/null || true
    ip6tables -D FORWARD -i nbif1 -o br0 -d "$DEP_PFX" -j "$CHAIN" 2>/dev/null || true
    ip6tables -D FORWARD -i br0 -o nbif1 -s "$DEP_PFX" -j ACCEPT 2>/dev/null || true
fi

cat > "$DIR/state.env" <<EOF
PREFIX='${RAW_PFX:-}'
LAN64='${LAN64}'
GW_ADDR='${GW}'
UPDATED_UPTIME='${UP}'
EOF
