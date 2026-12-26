#!/bin/sh
# Autonomous router-side odhcp6c hook for 24/7 RAM-only IPv6 on NX1-T.
# Enforces:
#  1. Write-ahead ownership ledger (owned.ledger) before every route/guard write.
#  2. WAN1 ip6tables guard installed & verified BEFORE routes and RA.
#  3. RA lifetimes strictly bounded by real DHCPv6-PD / upstream RA lifetimes.
#  4. Full event coverage (bound, rebound, ra-updated, informed, unbound, stopped).
#  5. Tri-state readback on retirement: preserves guards & evidence on any error
#     or failed HUP (exit 91/92/93). Never flushes entire table 606.
set -eu
umask 077

DIR="${NXV6_DIR:-/tmp/nx1t-ipv6-daemon}"
DEPRECATE_WAIT="${NXV6_DEPRECATE_WAIT:-30}"
CHAIN="${NXV6_CHAIN:-NXV6_GUARD}"
LEDGER="$DIR/owned.ledger"
cd "$DIR"

EVENT="${2:-}"
PREFIXES="${PREFIXES:-}"
RA_ROUTES="${RA_ROUTES:-}"

TR_BIN="tr"
if [ -x "$DIR/bb" ]; then
    TR_BIN="$DIR/bb tr"
fi

read -r UP_RAW _ < /proc/uptime 2>/dev/null || UP_RAW="0"
UP_INT="${UP_RAW%%.*}"
case "$UP_INT" in *[!0-9]*|'') UP_INT=0 ;; esac

printf '%s\t%s\t%s\t%s\t%s\n' "${1:-nbif1}" "$EVENT" "$PREFIXES" "$RA_ROUTES" "$UP_RAW" >> "$DIR/events.log"

is_uint() {
    case "${1:-}" in ''|*[!0-9]*) return 1 ;; *) return 0 ;; esac
}

min_uint() {
    if [ "$1" -le "$2" ]; then echo "$1"; else echo "$2"; fi
}

ledger_add() {
    line="$1"
    touch "$LEDGER"
    grep -Fqx "$line" "$LEDGER" 2>/dev/null || printf '%s\n' "$line" >> "$LEDGER"
}

ledger_remove() {
    line="$1"
    [ -f "$LEDGER" ] || return 0
    grep -Fvx "$line" "$LEDGER" > "$LEDGER.tmp" 2>/dev/null || true
    mv "$LEDGER.tmp" "$LEDGER"
}

# Tri-state process identity check: 0=alive & matches, 1=dead/mismatch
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

# Tri-state route/rule/ip6tables checks: 0=present, 1=confirmed absent, 2=readback error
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

write_ra_conf() {
    active_pfx="$1"
    dep_pfx="$2"
    ra_def="$3"
    ra_valid="$4"
    ra_pref="$5"
    clients_block=""
    if [ -f "$DIR/clients.list" ]; then
        while IFS= read -r c; do
            [ -n "$c" ] || continue
            clients_block="${clients_block}        ${c};
"
        done < "$DIR/clients.list"
    fi
    cat > "$DIR/ra.conf.tmp" <<EOF
interface br0 {
    AdvSendAdvert on;
    MinRtrAdvInterval 15;
    MaxRtrAdvInterval 45;
    AdvDefaultLifetime ${ra_def};
    AdvManagedFlag off;
    AdvOtherConfigFlag off;
    clients {
${clients_block}    };
EOF
    if [ -n "$active_pfx" ]; then
        cat >> "$DIR/ra.conf.tmp" <<EOF
    prefix ${active_pfx} {
        AdvOnLink on;
        AdvAutonomous on;
        AdvValidLifetime ${ra_valid};
        AdvPreferredLifetime ${ra_pref};
    };
EOF
    fi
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
    if [ "$ra_def" -gt 0 ]; then
        cat >> "$DIR/ra.conf.tmp" <<EOF
    RDNSS 2606:4700:4700::1111 2001:4860:4860::8888 {
        AdvRDNSSLifetime ${ra_def};
    };
EOF
    fi
    cat >> "$DIR/ra.conf.tmp" <<EOF
};
EOF
    chmod 600 "$DIR/ra.conf.tmp"
    mv "$DIR/ra.conf.tmp" "$DIR/ra.conf"
}

reload_or_start_radvd() {
    rpid=""
    if [ -f "$DIR/ra.pid" ]; then
        rpid=$(cat "$DIR/ra.pid" 2>/dev/null || true)
    fi
    if proc_matches "$rpid" "radvd"; then
        kill -HUP "$rpid" 2>/dev/null || return 93
        sleep 1
        proc_matches "$rpid" "radvd" || return 93
        return 0
    fi
    "$DIR/ra-loader" --library-path "$DIR" "$DIR/radvd" -n -C "$DIR/ra.conf" >"$DIR/ra.log" 2>&1 </dev/null &
    rpid=$!
    echo "$rpid" > "$DIR/ra.pid"
    sleep 1
    proc_matches "$rpid" "radvd" || return 93
    return 0
}

# Strictly retire one old prefix: routes & rules MUST be confirmed absent
# before removing its ip6tables guards. Returns 91 on route error, 92 on guard error.
retire_prefix_strict() {
    pfx="$1"
    retire_gw="${2:-}"

    # 1. Remove exact policy rule and verify absent
    ip -6 rule del pref 19061 from "$pfx" table 606 2>/dev/null || true
    rc=0; rule_state 19061 "$pfx" 606 || rc=$?
    if [ "$rc" -ne 1 ]; then
        printf 'RETIRE_FAIL rule %s rc=%s (guards preserved)\n' "$pfx" "$rc" >> "$DIR/events.log"
        return 91
    fi
    ledger_remove "RULE 19061 $pfx 606"

    # 2. Remove exact LAN route and verify absent
    ip -6 route del "$pfx" dev br0 metric 528 2>/dev/null || true
    rc=0; lan_route_state "$pfx" 528 || rc=$?
    if [ "$rc" -ne 1 ]; then
        printf 'RETIRE_FAIL lan_route %s rc=%s (guards preserved)\n' "$pfx" "$rc" >> "$DIR/events.log"
        return 91
    fi
    ledger_remove "LAN_ROUTE $pfx br0 528"

    # 3. Optionally remove exact default route if requested (e.g. unbound/gw-lost)
    if [ -n "$retire_gw" ]; then
        ip -6 route del table 606 default via "$retire_gw" dev nbif1 2>/dev/null || true
        rc=0; default_route_state 606 "$retire_gw" || rc=$?
        if [ "$rc" -ne 1 ]; then
            printf 'RETIRE_FAIL default_route %s rc=%s (guards preserved)\n' "$retire_gw" "$rc" >> "$DIR/events.log"
            return 91
        fi
        ledger_remove "DEFAULT_ROUTE 606 $retire_gw nbif1"
    fi

    # 4. Only now remove exact ip6tables rules for this prefix and verify absent
    ip6tables -D INPUT -i nbif1 -d "$pfx" -j DROP 2>/dev/null || true
    rc=0; ip6t_rule_state INPUT -i nbif1 -d "$pfx" -j DROP || rc=$?
    [ "$rc" -eq 1 ] || return 92

    ip6tables -D FORWARD -i nbif1 -o br0 -d "$pfx" -j "$CHAIN" 2>/dev/null || true
    rc=0; ip6t_rule_state FORWARD -i nbif1 -o br0 -d "$pfx" -j "$CHAIN" || rc=$?
    [ "$rc" -eq 1 ] || return 92

    ip6tables -D FORWARD -i br0 -o nbif1 -s "$pfx" -j ACCEPT 2>/dev/null || true
    rc=0; ip6t_rule_state FORWARD -i br0 -o nbif1 -s "$pfx" -j ACCEPT || rc=$?
    [ "$rc" -eq 1 ] || return 92

    ledger_remove "GUARD $pfx $CHAIN"
    return 0
}

# Load previous state if present
OLD_LAN64=""
OLD_GW=""
OLD_VALID_UNTIL=0
OLD_PREF_LFT=0
OLD_VALID_LFT=0
OLD_RA_LFT=0
if [ -f "$DIR/state.env" ]; then
    . "$DIR/state.env" || true
    OLD_LAN64="${LAN64:-}"
    OLD_GW="${GW_ADDR:-}"
    OLD_VALID_UNTIL="${VALID_UNTIL_UPTIME:-0}"
    OLD_PREF_LFT="${PREF_LFT:-0}"
    OLD_VALID_LFT="${VALID_LFT:-0}"
    OLD_RA_LFT="${RA_LFT:-0}"
fi

# Handle explicit withdrawal / loss events
withdraw_active() {
    reason="$1"
    printf 'WITHDRAW_BEGIN reason=%s old_lan=%s old_gw=%s\n' "$reason" "$OLD_LAN64" "$OLD_GW" >> "$DIR/events.log"
    if [ -n "$OLD_LAN64" ]; then
        write_ra_conf "" "$OLD_LAN64" 0 0 0
        rpid=""
        [ -f "$DIR/ra.pid" ] && rpid=$(cat "$DIR/ra.pid" 2>/dev/null || true)
        if proc_matches "$rpid" "radvd"; then
            kill -HUP "$rpid" 2>/dev/null || exit 93
            sleep 1
            proc_matches "$rpid" "radvd" || exit 93
            [ "$DEPRECATE_WAIT" -gt 0 ] && sleep "$DEPRECATE_WAIT"
            kill -TERM "$rpid" 2>/dev/null || true
            gone=0
            for _ in 1 2 3 4 5; do
                if ! proc_matches "$rpid" "radvd"; then gone=1; break; fi
                sleep 1
            done
            if [ "$gone" -ne 1 ]; then
                printf 'WITHDRAW_FAIL radvd_still_alive pid=%s (guards preserved)\n' "$rpid" >> "$DIR/events.log"
                exit 90
            fi
            rm -f "$DIR/ra.pid"
        fi
        retire_prefix_strict "$OLD_LAN64" "$OLD_GW" || exit $?
    fi
    rm -f "$DIR/state.env"
    printf 'WITHDRAW_DONE reason=%s\n' "$reason" >> "$DIR/events.log"
    exit 0
}

case "$EVENT" in
    unbound|stopped)
        withdraw_active "$EVENT"
        ;;
    bound|rebound|ra-updated|informed)
        ;;
    *)
        exit 0
        ;;
esac

# Parse first /56 prefix and its real preferred/valid lifetimes
# odhcp6c format: 2001:db8:aaaa:100::/56,3600,7200
RAW_PFX=""
PD_PREF=""
PD_VALID=""
for item in $PREFIXES; do
    case "$item" in
        *::/56,*)
            RAW_PFX="${item%%,*}"
            rest="${item#*,}"
            PD_PREF="${rest%%,*}"
            rest2="${rest#*,}"
            PD_VALID="${rest2%%,*}"
            break
            ;;
        *::/56)
            RAW_PFX="$item"
            PD_PREF="0"
            PD_VALID="0"
            break
            ;;
    esac
done

# Parse first default RA gateway and its real router lifetime
# odhcp6c format: ::/0,fe80::...,1800,512
GW=""
RA_LFT=""
for item in $RA_ROUTES; do
    case "$item" in
        ::/0,fe80::*)
            rest="${item#::/0,}"
            GW="${rest%%,*}"
            rest2="${rest#*,}"
            RA_LFT="${rest2%%,*}"
            break
            ;;
    esac
done

# Strict handling of missing/expired prefix or gateway
if [ -n "$RAW_PFX" ]; then
    is_uint "$PD_VALID" || PD_VALID=0
    is_uint "$PD_PREF" || PD_PREF=0
    if [ "$PD_VALID" -le 0 ]; then
        withdraw_active "prefix_expired"
    fi
    base="${RAW_PFX%00::/56}"
    if [ "$base" = "$RAW_PFX" ]; then
        base="${RAW_PFX%::/56}:"
    fi
    LAN64="${base}fc::/64"
    VALID_UNTIL=$((UP_INT + PD_VALID))
elif [ "$EVENT" = "ra-updated" ] && [ -n "$OLD_LAN64" ] && [ "$OLD_VALID_UNTIL" -gt "$UP_INT" ]; then
    # Pure RA update while existing PD lease is still valid: compute remaining lifetime
    LAN64="$OLD_LAN64"
    PD_VALID=$((OLD_VALID_UNTIL - UP_INT))
    PD_PREF=$(min_uint "$OLD_PREF_LFT" "$PD_VALID")
    VALID_UNTIL="$OLD_VALID_UNTIL"
else
    # bound/rebound/informed with no prefix, or existing lease expired -> withdraw!
    if [ -n "$OLD_LAN64" ]; then
        withdraw_active "prefix_missing_${EVENT}"
    fi
    exit 0
fi

# Strict handling of missing/zero-lifetime default gateway
if [ -n "$GW" ]; then
    is_uint "$RA_LFT" || RA_LFT=0
    if [ "$RA_LFT" -le 0 ]; then
        withdraw_active "gateway_lifetime_zero"
    fi
elif [ "$EVENT" = "bound" ] || [ "$EVENT" = "rebound" ]; then
    # bound/rebound without RA_ROUTES may keep a valid existing GW only if we already have one
    if [ -n "$OLD_GW" ] && [ "$OLD_RA_LFT" -gt 0 ]; then
        GW="$OLD_GW"
        RA_LFT="$OLD_RA_LFT"
    else
        exit 0
    fi
else
    # ra-updated with no default route -> gateway withdrawn!
    if [ -n "$OLD_LAN64" ]; then
        withdraw_active "gateway_missing_${EVENT}"
    fi
    exit 0
fi

# Clamp RA lifetimes strictly to real PD & RA remaining lifetimes
RA_VALID=$(min_uint "$PD_VALID" 3600)
RA_PREF=$(min_uint "$PD_PREF" "$RA_VALID")
RA_PREF=$(min_uint "$RA_PREF" 1800)
RA_DEFAULT=$(min_uint "$RA_LFT" "$RA_VALID")
RA_DEFAULT=$(min_uint "$RA_DEFAULT" 900)

# 1. Write-ahead ledger & install WAN1 ingress protection FIRST
ledger_add "GUARD $LAN64 $CHAIN"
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

# Verify guard is active before installing any route or RA
ip6tables -C FORWARD -i nbif1 -o br0 -d "$LAN64" -j "$CHAIN"
ip6tables -C "$CHAIN" -j DROP

# 2. Write-ahead ledger & install routes + policy rule (table 606)
ledger_add "LAN_ROUTE $LAN64 br0 528"
ledger_add "DEFAULT_ROUTE 606 $GW nbif1"
ledger_add "RULE 19061 $LAN64 606"

echo 1 > /proc/sys/net/ipv6/conf/all/forwarding
ip -6 route replace "$LAN64" dev br0 metric 528
ip -6 route replace table 606 default via "$GW" dev nbif1
if ! ip -6 rule show | grep -q "^19061:.*from $LAN64 lookup 606"; then
    ip -6 rule add pref 19061 from "$LAN64" table 606
fi

# 3. Advertise new prefix (and deprecate old prefix with 0/0 if prefix changed)
DEP_PFX=""
if [ -n "$OLD_LAN64" ] && [ "$OLD_LAN64" != "$LAN64" ]; then
    DEP_PFX="$OLD_LAN64"
fi
write_ra_conf "$LAN64" "$DEP_PFX" "$RA_DEFAULT" "$RA_VALID" "$RA_PREF"
reload_or_start_radvd || exit 93

# 4. If prefix changed, hold deprecation RA for DEPRECATE_WAIT, reload without old prefix,
#    and strictly retire old prefix (preserving old guard if HUP or route delete fails!)
if [ -n "$DEP_PFX" ]; then
    [ "$DEPRECATE_WAIT" -gt 0 ] && sleep "$DEPRECATE_WAIT"
    write_ra_conf "$LAN64" "" "$RA_DEFAULT" "$RA_VALID" "$RA_PREF"
    reload_or_start_radvd || exit 93
    retire_prefix_strict "$DEP_PFX" "" || exit $?
fi

cat > "$DIR/state.env.tmp" <<EOF
PREFIX='${RAW_PFX:-}'
LAN64='${LAN64}'
GW_ADDR='${GW}'
PREF_LFT='${PD_PREF}'
VALID_LFT='${PD_VALID}'
RA_LFT='${RA_LFT}'
RA_DEFAULT_LFT='${RA_DEFAULT}'
RA_VALID_LFT='${RA_VALID}'
RA_PREF_LFT='${RA_PREF}'
VALID_UNTIL_UPTIME='${VALID_UNTIL}'
UPDATED_UPTIME='${UP_RAW}'
EOF
chmod 600 "$DIR/state.env.tmp"
mv "$DIR/state.env.tmp" "$DIR/state.env"
