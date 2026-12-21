#!/bin/sh
# NX1-T: Hardened DHCP callback for WAN2 only. No persistent Flash changes.
# Deployed path: /tmp/wan2-dhcp.sh
# - Uses dedicated routing table (default 102) and rule priority (default 19012)
#   to avoid colliding with stock cspd WCD3 (table 12, pref 20015/20016).
# - Validates IPv4 addresses, state file integrity, and rolls back on partial failure.
# - Avoids unnecessary route churn on unchanged DHCP renew.
# - Never modifies /etc/resolv.conf, main default route, or stock tables 10/11/252.

set -eu
# Disable pathname expansion globally (prevents globbing on corrupted state files or DHCP env vars)
set -f

DEV="${WAN2_BR:-br_wan2}"
TABLE="${WAN2_TABLE:-102}"
PREF="${WAN2_PREF:-19012}"
STATE="${WAN2_STATE:-/tmp/wan2-lease.state}"
LOCKDIR="${WAN2_DHCP_LOCK:-/tmp/wan2-dhcp.lock}"
NAT_HOOK="${WAN2_NAT_HOOK:-}"
BB="${WAN2_BB:-/tmp/busybox-arm-softfloat}"

run_awk() {
    if [ -x "$BB" ]; then
        "$BB" awk "$@"
    else
        awk "$@"
    fi
}

log()  { printf 'WAN2-DHCP: %s\n' "$*"; }
err()  { printf 'WAN2-DHCP ERROR: %s\n' "$*" >&2; }

[ "${interface:-}" = "$DEV" ] || {
    err "Unexpected interface '${interface:-<empty>}' (expected $DEV)"
    exit 1
}

is_uint() {
    case "$1" in
        ''|*[!0-9]*) return 1 ;;
        *) return 0 ;;
    esac
}

is_valid_ipv4() {
    ip_chk="$1"
    old_ifs=$IFS
    IFS=.
    set -- $ip_chk
    IFS=$old_ifs
    [ $# -eq 4 ] || return 1
    for oct in "$1" "$2" "$3" "$4"; do
        is_uint "$oct" || return 1
        # Reject leading zeros like 010
        case "$oct" in
            0?*) return 1 ;;
        esac
        [ "$oct" -ge 0 ] && [ "$oct" -le 255 ] || return 1
    done
    [ "$ip_chk" != "0.0.0.0" ] && [ "$ip_chk" != "255.255.255.255" ] || return 1
    return 0
}

is_uint "$TABLE" && [ "$TABLE" -ge 1 ] && [ "$TABLE" -le 252 ] || { err "Invalid TABLE=$TABLE"; exit 1; }
is_uint "$PREF"  && [ "$PREF"  -ge 10 ] && [ "$PREF"  -le 32760 ] || { err "Invalid PREF=$PREF"; exit 1; }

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
            if ! is_uint "$lp" || [ "$lp" -le 1 ] || ! kill -0 "$lp" 2>/dev/null; then
                rm -rf "$LOCKDIR" 2>/dev/null || :
                continue
            fi
        fi
        i=$((i + 1))
        [ "$i" -lt 25 ] || { err "Lock timeout on $LOCKDIR"; exit 1; }
        sleep 1
    done
    printf '%s\n' "$$" > "$LOCKDIR/pid"
    LOCK_HELD=1
    trap cleanup_lock EXIT INT TERM HUP
}

# Parse and strictly validate state file.
# Supports both v2 format ("ip gw table pref") and v1 baseline format ("ip gw").
oldip=""
oldgw=""
oldtable="$TABLE"
oldpref="$PREF"

load_state() {
    [ -e "$STATE" ] || return 0
    [ -f "$STATE" ] && [ -r "$STATE" ] || {
        err "State path $STATE is not a readable regular file"
        return 1
    }
    line=""
    extra_line=""
    # Read first line and verify no trailing garbage lines
    {
        IFS= read -r line || :
        IFS= read -r extra_line || :
    } < "$STATE"
    [ -n "$line" ] && [ -z "$extra_line" ] || {
        err "Corrupted state file $STATE (empty or multi-line)"
        return 1
    }
    # Split whitespace fields cleanly
    set -- $line
    if [ $# -eq 2 ]; then
        oldip="$1"
        oldgw="$2"
        oldtable="12"
        oldpref="20014"
    elif [ $# -eq 4 ]; then
        oldip="$1"
        oldgw="$2"
        oldtable="$3"
        oldpref="$4"
    else
        err "Corrupted state file $STATE (expected 2 or 4 fields, got $#)"
        return 1
    fi
    is_valid_ipv4 "$oldip" || { err "Corrupted state file $STATE: invalid IP '$oldip'"; return 1; }
    is_valid_ipv4 "$oldgw" || { err "Corrupted state file $STATE: invalid GW '$oldgw'"; return 1; }
    is_uint "$oldtable" && [ "$oldtable" -ge 1 ] && [ "$oldtable" -le 252 ] || {
        err "Corrupted state file $STATE: invalid table '$oldtable'"
        return 1
    }
    is_uint "$oldpref" && [ "$oldpref" -ge 10 ] && [ "$oldpref" -le 32760 ] || {
        err "Corrupted state file $STATE: invalid pref '$oldpref'"
        return 1
    }
    return 0
}

write_state_atomic() {
    wip="$1"
    wgw="$2"
    wtbl="$3"
    wpref="$4"
    tmp="${STATE}.tmp.$$"
    printf '%s %s %s %s\n' "$wip" "$wgw" "$wtbl" "$wpref" > "$tmp" || {
        rm -f "$tmp" 2>/dev/null || :
        return 1
    }
    mv -f "$tmp" "$STATE" || {
        rm -f "$tmp" 2>/dev/null || :
        return 1
    }
}

# Remove all duplicate ip rules matching exact pref/ip/table
del_rules_for() {
    rip="$1"
    rtbl="$2"
    rpref="$3"
    n=0
    while ip rule del pref "$rpref" from "$rip/32" lookup "$rtbl" 2>/dev/null; do
        n=$((n + 1))
        [ "$n" -lt 16 ] || break
    done
}

clear_lease_tuple() {
    cip="$1"
    cgw="$2"
    ctbl="$3"
    cpref="$4"
    if [ -n "$cip" ]; then
        del_rules_for "$cip" "$ctbl" "$cpref"
        ip addr del "$cip/32" dev "$DEV" 2>/dev/null || :
    fi
    if [ -n "$cgw" ]; then
        ip route del default via "$cgw" dev "$DEV" table "$ctbl" 2>/dev/null || :
        ip route del "$cgw/32" dev "$DEV" table "$ctbl" 2>/dev/null || :
    fi
}

# Extract gateway from $router or RFC3442 $staticroutes / $msstaticroutes ("0.0.0.0/0 <gw>")
resolve_gateway() {
    if [ -n "${router:-}" ]; then
        for cand in $router; do
            if is_valid_ipv4 "$cand"; then
                printf '%s\n' "$cand"
                return 0
            fi
        done
    fi
    # Fallback: RFC3442 classless static routes (BusyBox udhcpc exports pairs: "<dest/prefix> <gw>")
    for sr_list in "${staticroutes:-}" "${msstaticroutes:-}"; do
        [ -n "$sr_list" ] || continue
        set -- $sr_list
        while [ $# -ge 2 ]; do
            dest="$1"
            via="$2"
            shift 2
            if [ "$dest" = "0.0.0.0/0" ] && is_valid_ipv4 "$via"; then
                printf '%s\n' "$via"
                return 0
            fi
        done
    done
    return 1
}

# Verify whether current kernel state already matches (ip, gw, TABLE, PREF)
kernel_state_intact() {
    kip="$1"
    kgw="$2"
    ip -4 addr show dev "$DEV" 2>/dev/null | run_awk -v ip="${kip}/32" '
        $1=="inet" && $2==ip { ok=1 }
        END { exit !ok }
    ' || return 1
    ip route show table "$TABLE" 2>/dev/null | run_awk -v gw="$kgw" -v dev="$DEV" '
        ($1==gw || $1==gw"/32") && $2=="dev" && $3==dev { host_ok=1 }
        $1=="default" && $2=="via" && $3==gw && $4=="dev" && $5==dev { def_ok=1 }
        END { exit !(host_ok && def_ok) }
    ' || return 1
    ip rule show 2>/dev/null | run_awk -v p="${PREF}:" -v ip="$kip" -v t="$TABLE" '
        $1==p && $2=="from" && ($3==ip || $3==ip"/32") && $4=="lookup" && $5==t { ok=1 }
        END { exit !ok }
    ' || return 1
    return 0
}

apply_lease_with_rollback() {
    nip="$1"
    ngw="$2"
    if ! ip addr replace "$nip/32" dev "$DEV"; then
        err "Failed to add $nip/32 on $DEV"
        return 1
    fi
    if ! ip route replace "$ngw/32" dev "$DEV" scope link src "$nip" table "$TABLE"; then
        err "Failed to add gateway host route $ngw/32 in table $TABLE"
        clear_lease_tuple "$nip" "$ngw" "$TABLE" "$PREF"
        return 1
    fi
    if ! ip route replace default via "$ngw" dev "$DEV" onlink table "$TABLE"; then
        err "Failed to add default route via $ngw in table $TABLE"
        clear_lease_tuple "$nip" "$ngw" "$TABLE" "$PREF"
        return 1
    fi
    del_rules_for "$nip" "$TABLE" "$PREF"
    if ! ip rule add pref "$PREF" from "$nip/32" lookup "$TABLE"; then
        err "Failed to add ip rule pref $PREF from $nip/32 lookup $TABLE"
        clear_lease_tuple "$nip" "$ngw" "$TABLE" "$PREF"
        return 1
    fi
    return 0
}

acquire_lock

action="${1:-}"
case "$action" in
    deconfig)
        if ! load_state; then
            err "Aborting deconfig due to corrupted state file; inspect $STATE manually"
            exit 1
        fi
        clear_lease_tuple "$oldip" "$oldgw" "$oldtable" "$oldpref"
        rm -f "$STATE"
        if [ -n "$NAT_HOOK" ] && [ -x "$NAT_HOOK" ]; then
            "$NAT_HOOK" deconfig "$DEV" "$oldip" "$oldgw" "$oldtable" || :
        fi
        log "deconfig completed on $DEV (cleared ${oldip:-none})"
        ;;

    bound|renew)
        if ! load_state; then
            err "Aborting $action due to corrupted state file $STATE"
            exit 1
        fi
        nip="${ip:-}"
        is_valid_ipv4 "$nip" || {
            err "$action: missing or invalid IPv4 address '${nip:-<empty>}'"
            exit 1
        }
        ngw=$(resolve_gateway) || {
            err "$action: missing or invalid gateway (router='${router:-}')"
            exit 1
        }

        # On renew with identical parameters, avoid churning routes if kernel state is intact
        if [ "$action" = "renew" ] && \
           [ "$oldip" = "$nip" ] && [ "$oldgw" = "$ngw" ] && \
           [ "$oldtable" = "$TABLE" ] && [ "$oldpref" = "$PREF" ] && \
           kernel_state_intact "$nip" "$ngw"; then
            log "renew unchanged: $nip via $ngw (table $TABLE pref $PREF)"
            exit 0
        fi

        # Clear old configuration if any tuple field changed
        if [ -n "$oldip" ] || [ -n "$oldgw" ]; then
            if [ "$oldip" != "$nip" ] || [ "$oldgw" != "$ngw" ] || \
               [ "$oldtable" != "$TABLE" ] || [ "$oldpref" != "$PREF" ]; then
                clear_lease_tuple "$oldip" "$oldgw" "$oldtable" "$oldpref"
            fi
        fi

        # Apply kernel configuration FIRST; write state file ONLY after success
        if ! apply_lease_with_rollback "$nip" "$ngw"; then
            # Ensure no stale state remains pointing to removed config
            if [ "$oldip" != "$nip" ] || [ "$oldgw" != "$ngw" ]; then
                rm -f "$STATE"
            fi
            exit 1
        fi

        if ! write_state_atomic "$nip" "$ngw" "$TABLE" "$PREF"; then
            err "Failed to persist state file $STATE; rolling back kernel config"
            clear_lease_tuple "$nip" "$ngw" "$TABLE" "$PREF"
            exit 1
        fi

        if [ -n "$NAT_HOOK" ] && [ -x "$NAT_HOOK" ]; then
            "$NAT_HOOK" "$action" "$DEV" "$nip" "$ngw" "$TABLE" || \
                err "Optional NAT hook $NAT_HOOK returned non-zero"
        fi

        log "$action: $nip via $ngw (dev=$DEV table=$TABLE pref=$PREF lease=${lease:-?})"
        ;;

    leasefail|nak)
        err "$action on $DEV (message='${message:-none}'); WAN1 untouched"
        exit 0
        ;;

    *)
        exit 0
        ;;
esac

exit 0
