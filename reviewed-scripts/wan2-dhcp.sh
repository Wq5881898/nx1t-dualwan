#!/bin/sh
# NX1-T reviewed callback. Install with its manager in a private directory in /tmp.
set -eu
set -f
umask 077
D=$(CDPATH= cd -P "$(dirname "$0")" && pwd)
BR=br_wan2
TABLE=102
PREF=19012
GUARD=19013
PROTO=242
LABEL=br_wan2:nx
BB=${WAN2_BB:-/tmp/busybox-arm-softfloat}
OEM=${WAN2_OEM_BB:-/bin/busybox}
STATE=$D/lease.state
PENDING=$D/lease.pending
action=${1:-}
die() { printf 'WAN2 DHCP: %s\n' "$*" >&2; exit 1; }
[ "${interface:-}" = "$BR" ] || die "unexpected interface"
[ "${WAN2_BR:-$BR}" = "$BR" ] && [ "${WAN2_TABLE:-$TABLE}" = "$TABLE" ] &&
    [ "${WAN2_PREF:-$PREF}" = "$PREF" ] || die "foreign interface, table or priority"
[ "$D" != /tmp ] || die "use the dedicated release directory"
[ -z "${WAN2_NAT_HOOK:-}" ] || die "NAT requires a separately reviewed stage"
for f in "$STATE" "$PENDING" "$D/generation" "$D/dhcp.lock"; do
    [ ! -L "$f" ] && { [ ! -e "$f" ] || [ -f "$f" ]; } || die "untrusted runtime path $f"
done
case "$action" in
    preflight|verify|activate|pause|cleanup|bound|renew|deconfig|leasefail|nak) ;;
    *) exit 0 ;;
esac
# read-only inspectors do not create a lock file on a pristine installation.
if [ "$action" = verify ] && [ ! -f "$D/dhcp.lock" ]; then die "client has no lock file"; fi
exec 9>>"$D/dhcp.lock"
tries=0
until "$OEM" flock -n 9; do
    tries=$((tries + 1)); [ "$tries" -lt 8 ] || die "DHCP lock busy"
    sleep 1
done
trap 'exit 129' HUP
trap 'exit 130' INT
trap 'exit 143' TERM

ipv4() {
    printf '%s\n' "$1" | "$BB" awk -F. '
        NR!=1 || NF!=4 || $1==0 || $1==127 || $1>=224 { exit 1 }
        { for (i=1;i<=4;i++) if ($i !~ /^[0-9]+$/ || $i>255 || $i ~ /^0[0-9]/) exit 1 }'
}

load_state() {
    oldip=; oldgw=
    [ ! -e "$PENDING" ] || die "unresolved lease.pending; compare journal and kernel"
    [ -e "$STATE" ] || return 0
    "$BB" awk 'NF!=5 || NR!=1 || $1!="v3" || $4!="102" || $5!="19012" {bad=1}
        END {exit (bad || NR!=1)}' "$STATE" || die "unowned or malformed lease.state"
    IFS=' ' read -r tag oldip oldgw table priority < "$STATE" || die "incomplete lease.state"
    ipv4 "$oldip" && ipv4 "$oldgw" && [ "$oldip" != "$oldgw" ] || die "invalid stored addresses"
}

# Inspect all objects before deleting any. Missing owned objects are allowed for cleanup,
# foreign or duplicate objects are not. Retain return codes of each system query.
inspect() {
    observed_ip=$1; observed_gw=$2
    addr_dump=$(ip -4 addr show) || die "cannot read IPv4 addresses"
    rules=$(ip rule show) || die "cannot read IPv4 rules"
    routes=$(ip route show table "$TABLE") || die "cannot read table $TABLE"
    addr_flags=$(printf '%s\n' "$addr_dump" | "$BB" awk -v a="$1" -v br="$BR" -v label="$LABEL" '
        /^[0-9]+:/ {d=$2; sub(/:$/, "", d); sub(/@.*/, "", d)}
        $1=="inet" {
            split($2,parts,"/")
            if (d==br) {
                if (!a || $2!=a"/32" || $NF!=label || count++) exit 1
                printf "addr "
            } else if (parts[1]==a) exit 1
        }') || die "foreign or duplicated IPv4 address on WAN2 or the lease is used by another interface"
    rule_flags=$(printf '%s\n' "$rules" | "$BB" awk -v a="$1" -v t="$TABLE" -v p="$PREF:" -v g="$GUARD:" '
        NF {
            if ($1==p && a!="" && NF==5 && $2=="from" && ($3==a || $3==a"/32") &&
                $4=="lookup" && $5==t && !lookup++) {printf "lookup "; next}
            if ($1==g && a!="" && NF==4 && $2=="from" && ($3==a || $3==a"/32") &&
                $4=="prohibit" && !guard++) {printf "guard "; next}
            if ($1==p || $1==g || (a!="" && $2=="from" && ($3==a || $3==a"/32"))) exit 1
            for (i=1;i<NF;i++) if (($i=="lookup" || $i=="table") && $(i+1)==t) exit 1
        }') || die "foreign or duplicate RPDB rule, source, or table reference"
    route_flags=$(printf '%s\n' "$routes" | "$BB" awk -v a="$1" -v gw="$2" -v br="$BR" -v proto="$PROTO" '
        NF {
            if (a=="") exit 1
            if (($1==gw || $1==gw"/32") && NF==9 && $2=="dev" && $3==br &&
                $4=="proto" && $5==proto && $6=="scope" && $7=="link" &&
                $8=="src" && $9==a && !host++) {printf "host "; next}
            if ($1=="default" && $2=="via" && $3==gw && $4=="dev" && $5==br &&
                NF==8 && $6=="proto" && $7==proto && $8=="onlink" && !def++) {printf "default "; next}
            exit 1
        }') || die "table $TABLE contains foreign, duplicate or unexpected routes"
    owned=" $addr_flags $rule_flags $route_flags "
}
owns() { case "$owned" in *" $1 "*) return 0;; *) return 1;; esac; }
complete() {
    for piece in addr lookup guard host default; do owns "$piece" || return 1; done
}
usable() {
    complete || return 1
    selected=$(ip route get 1.1.1.1 from "$1") || return 1
    printf '%s\n' "$selected" | "$BB" awk -v br="$BR" '
        NR==1 {for (i=1; i<NF; i++) if ($i=="dev" && $(i+1)==br) ok=1} END {exit !ok}'
}
write_intent() {
    # Atomic no-clobber creation in the private runtime directory. Any crash,
    # including a short write, leaves a marker that vetoes automatic replay.
    (set -C; printf 'v3 %s %s %s %s\n' "$1" "$2" "$TABLE" "$PREF" > "$PENDING") ||
        die "cannot publish lease intent"
}
remove_parts() {
    a=$1; gw=$2; parts=" $3 "
    # First remove routes with a prefsrc while it is still local. The source
    # guard remains active until all forwarding routes and the address are gone.
    case "$parts" in *' default '*) ip route del default via "$gw" dev "$BR" proto "$PROTO" table "$TABLE" || return 1;; esac
    case "$parts" in *' host '*) ip route del "$gw/32" dev "$BR" proto "$PROTO" scope link src "$a" table "$TABLE" || return 1;; esac
    case "$parts" in *' addr '*) ip addr del "$a/32" dev "$BR" || return 1;; esac
    case "$parts" in *' lookup '*) ip rule del pref "$PREF" from "$a/32" lookup "$TABLE" || return 1;; esac
    case "$parts" in *' guard '*) ip rule del pref "$GUARD" from "$a/32" prohibit || return 1;; esac
    return 0
}
withdraw() {
    inspect "$oldip" "$oldgw"
    [ -n "$oldip" ] || return 0
    write_intent "$oldip" "$oldgw"
    if owns addr && ! owns guard; then
        ip rule add pref "$GUARD" from "$oldip/32" prohibit || die "cannot protect lease during cleanup"
        owned="$owned guard "
    fi
    remove_parts "$oldip" "$oldgw" "$owned" || die "incomplete cleanup; retain lease intent"
    inspect "" ""
    rm -f "$STATE" && rm "$PENDING" || die "could not finalize cleanup"
}
gateway() {
    if [ "${staticroutes+x}" = x ] || [ "${msstaticroutes+x}" = x ]; then
        if [ "${staticroutes+x}" = x ]; then set -- $staticroutes; else set -- $msstaticroutes; fi
        # This initial candidate supports exactly one default. Refuse the whole
        # lease for other routes rather than silently violating their selection.
        [ "$#" = 2 ] && [ "$1" = 0.0.0.0/0 ] && ipv4 "$2" || return 1
        printf '%s\n' "$2"
    else
        set -- ${router:-}
        [ "$#" -gt 0 ] && ipv4 "$1" || return 1
        printf '%s\n' "$1"
    fi
}
add_piece() {
    piece=$1; shift
    "$@" || return 1
    added="$added $piece"
}
install() {
    nip=$1; ngw=$2
    inspect "$nip" "$ngw"
    for piece in addr lookup guard host default; do ! owns "$piece" || die "unowned pre-existing $piece"; done
    write_intent "$nip" "$ngw"
    added=
    if add_piece guard ip rule add pref "$GUARD" from "$nip/32" prohibit &&
       add_piece lookup ip rule add pref "$PREF" from "$nip/32" lookup "$TABLE" &&
       add_piece addr ip addr add "$nip/32" dev "$BR" label "$LABEL" &&
       add_piece host ip route add "$ngw/32" dev "$BR" proto "$PROTO" scope link src "$nip" table "$TABLE" &&
       add_piece default ip route add default via "$ngw" dev "$BR" proto "$PROTO" onlink table "$TABLE"; then
        inspect "$nip" "$ngw"
        if usable "$nip" && mv "$PENDING" "$STATE"; then return 0; fi
    fi
    # Never remove an object for which this call did not obtain success.
    inspect "$nip" "$ngw"
    remove_parts "$nip" "$ngw" "$added" || die "rollback incomplete; retain lease.pending"
    inspect "" ""
    rm "$PENDING" || die "rollback completed; intent needs inspection"
    die "lease installation failed and was rolled back"
}

case "$action" in
    pause) rm -f "$D/generation"; exit ;;
    bound|renew|deconfig|leasefail|nak)
        [ -f "$D/generation" ] && [ -n "${WAN2_GENERATION:-}" ] &&
            [ "$(cat "$D/generation")" = "$WAN2_GENERATION" ] || die "stale or stopped callback"
        ;;
esac
load_state
case "$action" in
    preflight) inspect "$oldip" "$oldgw"; [ -z "$oldip" ] || die "existing lease requires verified handover" ;;
    verify) [ -n "$oldip" ] || die "no committed lease"; inspect "$oldip" "$oldgw"; usable "$oldip" || die "incomplete WAN2 route";;
    activate)
        inspect "" ""
        [ -z "$oldip" ] && [ ! -e "$D/generation" ] || die "existing lease or generation"
        (set -C; printf '%s\n' "${WAN2_GENERATION:?}" > "$D/generation") || die "could not publish generation"
        ;;
    cleanup|deconfig|nak|leasefail) withdraw ;;
    bound|renew)
        if ! ipv4 "${ip:-}" || ! newgw=$(gateway) || [ "$ip" = "$newgw" ]; then
            withdraw
            die "invalid lease or unsupported classless routes; previous verified lease withdrawn"
        fi
        inspect "$oldip" "$oldgw"
        if [ "$oldip" = "$ip" ] && [ "$oldgw" = "$newgw" ] && usable "$ip"; then
            printf 'WAN2 DHCP: lease unchanged %s via %s\n' "$ip" "$newgw"
            exit 0
        fi
        [ -z "$oldip" ] || withdraw
        install "$ip" "$newgw"
        printf 'WAN2 DHCP: %s %s via %s table %s\n' "$action" "$ip" "$newgw" "$TABLE"
        ;;
esac
