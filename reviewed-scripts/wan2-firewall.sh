#!/bin/sh
# NX1-T reviewed IPv4-only WAN2 policy. All network writes are for a later,
# separately authorized deployment. status is read-only.
set -eu
umask 077
BR=${WAN2_BR:-br_wan2}
PORT=${WAN2_PORT:-nbif2}
DIR=${WAN2_DIR:-$(CDPATH= cd -P "$(dirname "$0")" && pwd)}
OWN=$DIR/fw-owned-v1
SYS=${WAN2_SYS_NET:-/sys/class/net}
PROC=${WAN2_PROC:-/proc}
BB=${WAN2_BB:-/tmp/busybox-arm-softfloat}
OEM=${WAN2_OEM_BB:-/bin/busybox}
IPT=${WAN2_IPTABLES:-iptables}
IP6T=${WAN2_IP6TABLES:-ip6tables}
SKIP=${WAN2_FFESKIP:-1}
PING=${WAN2_ALLOW_ICMP_PING:-0}
HOLD=NXW2_HOLD_1
IN=NXW2_IN4_1
[ "$PING" = 0 ] || IN=NXW2_PING4_1

die() { printf 'WAN2-FW: %s\n' "$*" >&2; exit 1; }
[ "$BR/$PORT" = br_wan2/nbif2 ] || die 'unexpected interface pair'
[ "$DIR" != /tmp ] || die 'stage this release in a separate private directory'
case "$SKIP/$PING" in 0/0|0/1|1/0|1/1) ;; *) die 'invalid policy option' ;; esac

family() {
    case "$1" in 4) xt=$IPT ;; 6) xt=$IP6T ;; *) die 'unknown family' ;; esac
}

body() {
    case "$1" in
        NXW2_HOLD_1|NXW2_V6_1) printf '%s\n' '-j DROP' ;;
        NXW2_SKIP_1) printf '%s\n' '-j FFESKIP --set-ffeskip 1' ;;
        NXW2_IN4_1|NXW2_PING4_1)
            # Established connections predating deployment can include management
            # sessions. Block management destinations even in tracked traffic.
            printf '%s\n' '-m state --state INVALID -j DROP' \
                '-p udp --sport 67 --dport 68 -j ACCEPT' \
                '-p tcp --dport 1:1023 -j DROP' '-p udp --dport 1:1023 -j DROP' \
                '-p tcp -m multiport --dports 3517,7547,8080,17998,52869 -j DROP' \
                '-p udp -m multiport --dports 1900,3517,5353 -j DROP' \
                '-p tcp -m state --state ESTABLISHED -j RETURN' \
                '-p udp -m state --state ESTABLISHED -j RETURN' \
                '-p icmp --icmp-type 0 -m state --state ESTABLISHED -j RETURN' \
                '-p icmp -m state --state RELATED -j RETURN'
            if [ "$1" = NXW2_PING4_1 ]; then
                printf '%s\n' '-p icmp --icmp-type 8 -m limit --limit 5/sec --limit-burst 10 -j ACCEPT'
            fi
            printf '%s\n' '-j DROP' ;;
        NXW2_FWD4_1)
            printf '%s\n' '-o br0 -m state --state ESTABLISHED -j RETURN' \
                '-o br0 -p icmp -m state --state RELATED -j RETURN' '-j DROP' ;;
        *) die 'unknown private chain' ;;
    esac
}

# Only discard xtables' redundant protocol match printer and normalize the two
# known synonymous values. Additional rules, matches, targets or order changes
# must fail. Unknown vendor serialization is an actionable failed verification.
chain_body() {
    raw=$("$xt" -t "$1" -S "$2") || return 1
    printf '%s\n' "$raw" | "$BB" awk -v c="$2" '
        $1=="-A" && $2==c {
            line=""
            for(i=3;i<=NF;i++) {
                if($i=="-m" && ($(i+1)=="tcp" || $(i+1)=="udp" || $(i+1)=="icmp")) { i++; continue }
                v=$i
                if($(i-1)=="--set-ffeskip" && v ~ /^0x0*1$/) v="1"
                if($(i-1)=="--icmp-type" && v=="echo-request") v="8"
                if($(i-1)=="--icmp-type" && v=="echo-reply") v="0"
                line=line (line==""?"":" ") v
            }
            print line
        }'
}

# Chain bodies are immutable once attached. A known, unreferenced, partially
# created prefix can be completed. A collision or unexpected body is preserved.
ensure_chain() {
    tab=$2 name=$3
    family "$1"
    marker=$OWN/$1-$tab-$name
    listing=$("$xt" -t "$tab" -S) || die "cannot read $1/$tab"
    if printf '%s\n' "$listing" | grep -Fqx -- "-N $name"; then
        [ -f "$marker" ] && [ ! -L "$marker" ] || die "unowned chain $name"
    else
        "$xt" -t "$tab" -N "$name" || die "cannot reserve $name"
        : > "$marker" || die "cannot record ownership of $name"
    fi
    expected=$(body "$name")
    seen=$(chain_body "$tab" "$name") || die "cannot inspect $name"
    [ "$seen" != "$expected" ] || return 0
    if printf '%s\n' "$listing" | "$BB" awk -v name="$name" '
        {for(i=1;i<NF;i++) if(($i=="-j" || $i=="-g") && $(i+1)==name) used=1}
        END{exit !used}'; then die "referenced chain $name differs from approved policy"; fi
    accumulated=''
    append=0
    [ -n "$seen" ] || append=1
    while IFS= read -r rule; do
        if [ "$append" = 1 ]; then
            # Each word comes from body() above; no external text is evaluated.
            "$xt" -t "$tab" -A "$name" $rule || die "append failed: $name"
        else
            accumulated=${accumulated:+$accumulated'
'}$rule
            [ "$accumulated" != "$seen" ] || append=1
        fi
    done <<EOF
$expected
EOF
    [ "$append" = 1 ] && [ "$(chain_body "$tab" "$name")" = "$expected" ] ||
        die "unrecognized policy or serialization in $name"
}

topology() {
    [ -d "$SYS/br0" ] && [ -d "$SYS/nbif1" ] && [ -d "$SYS/$PORT" ] ||
        { printf 'WAN2-FW: cannot establish device identity\n' >&2; return 1; }
    if [ -e "$SYS/$BR" ]; then
        [ -d "$SYS/$BR/brif" ] || return 1
        for item in "$SYS/$BR"/brif/*; do
            [ -e "$item" ] || continue
            [ "${item##*/}" = "$PORT" ] || return 1
        done
        flags=$(cat "$SYS/$BR/flags") || return 1
        valid_flags "$flags" || return 1
        if [ $((flags & 1)) -ne 0 ]; then [ -e "$SYS/$BR/brif/$PORT" ] || return 1; fi
    fi
    for node in bridge-nf-call-iptables bridge-nf-call-ip6tables; do
        value=$(cat "$PROC/sys/net/bridge/$node") || return 1
        [ "$value" = 1 ] || return 1
    done
    return 0
}
valid_flags() {
    case "$1" in
        0x*) hex=${1#0x}; case "$hex" in ''|*[!0-9a-fA-F]*) return 1 ;; esac ;;
        ''|*[!0-9]*) return 1 ;;
    esac
}

# Rows are in insertion order, second-ranked hook before first-ranked hook.
# A second WAN2 bridge port could carry pure L2 traffic and fails topology().
filters() {
    printf '%s\n' "4 filter INPUT -i $IN 1" "4 filter FORWARD -i NXW2_FWD4_1 1" \
        '6 filter INPUT -i NXW2_V6_1 1' '6 filter OUTPUT -o NXW2_V6_1 1' \
        '6 filter FORWARD -o NXW2_V6_1 2' '6 filter FORWARD -i NXW2_V6_1 1'
}
marks() {
    printf '%s\n' '4 mangle PREROUTING -i NXW2_SKIP_1 1' '4 mangle POSTROUTING -o NXW2_SKIP_1 1'
}
holds() {
    for f in 4 6; do
        printf '%s\n' "$f filter INPUT -i $HOLD 1" "$f filter OUTPUT -o $HOLD 1" \
            "$f filter FORWARD -o $HOLD 2" "$f filter FORWARD -i $HOLD 1"
    done
}
all_filters() {
    filters
    inactive_ping
}
inactive_ping() {
    if [ "$IN" = NXW2_IN4_1 ]; then other=NXW2_PING4_1; else other=NXW2_IN4_1; fi
    printf '4 filter INPUT -i %s 1\n' "$other"
}

references_ok() {
    definitions="$(all_filters)
$(marks)
$(holds)"
    for ft in '4 filter' '6 filter' '4 mangle'; do
        set -- $ft
        family "$1"
        rules=$("$xt" -t "$2" -S) || return 1
        printf '%s\n' "$rules" | "$BB" awk -v defs="$definitions" -v f="$1" -v t="$2" -v b="$BR" '
            BEGIN {
                n=split(defs, rows, "\n")
                for(i=1;i<=n;i++) {
                    split(rows[i],a," ")
                    if(a[1]==f && a[2]==t) {
                        targets[a[5]]=1
                        allowed["-A " a[3] " " a[4] " " b " -j " a[5]]=1
                    }
                }
            }
            $1=="-A" {
                for(i=3;i<NF;i++)
                    if(($i=="-j" || $i=="-g") && ($(i+1) in targets) && !($0 in allowed)) exit 1
            }' || return 1
    done
}

# See current exact hook count and position. Any xtables read error propagates.
hook_stats() {
    lines=$("$xt" -t "$1" -S "$2") || return 1
    printf '%s\n' "$lines" | "$BB" awk -v p="$2" -v want="-A $2 $3 $BR -j $4" '
        $1=="-A" && $2==p {n++; if($0==want){count++;if(!first)first=n}}
        END{print count+0,first+0}'
}

hooks() {
    operation=$1 rows=$2
    while read -r f tab parent direction target rank; do
        family "$f"
        stats=$(hook_stats "$tab" "$parent" "$direction" "$target") || return 1
        count=${stats% *} first=${stats#* }
        case "$operation" in
            verify) [ "$stats" = "1 $rank" ] || return 1 ;;
            held) [ "$first" = "$rank" ] || return 1 ;;
            absent) [ "$count" = 0 ] || return 1 ;;
            insert) "$xt" -t "$tab" -I "$parent" 1 "$direction" "$BR" -j "$target" || return 1 ;;
            delete)
                [ "$count" = 0 ] && continue
                [ -f "$OWN/$f-$tab-$target" ] || return 1
                # Delete by the entire rule, never by a stale line number.
                while [ "$count" -gt 0 ]; do
                    "$xt" -t "$tab" -D "$parent" "$direction" "$BR" -j "$target" || return 1
                    count=$((count-1))
                done ;;
        esac
    done <<EOF
$rows
EOF
}

policy_chains() {
    printf '%s\n' "4 filter $IN" '4 filter NXW2_FWD4_1' '6 filter NXW2_V6_1'
    if [ "$SKIP" = 1 ]; then printf '%s\n' '4 mangle NXW2_SKIP_1'; fi
}
healthy() {
    topology || return 1
    [ -d "$OWN" ] && [ ! -L "$OWN" ] && references_ok || return 1
    while read -r f table name; do
        family "$f"
        [ -f "$OWN/$f-$table-$name" ] && [ ! -L "$OWN/$f-$table-$name" ] || return 1
        seen=$(chain_body "$table" "$name") || return 1
        [ "$seen" = "$(body "$name")" ] || return 1
    done <<EOF
$(policy_chains)
EOF
    hooks verify "$(filters)" && hooks absent "$(holds)" && hooks absent "$(inactive_ping)" || return 1
    if [ "$SKIP" = 1 ]; then hooks verify "$(marks)"; else hooks absent "$(marks)"; fi
}
locks() {
    [ -d "$DIR" ] && [ ! -L "$DIR" ] || die 'invalid candidate directory'
    if [ "$1" = remove ]; then
        exec 8>>"$DIR/lifecycle.lock"
        "$OEM" flock -n 8 || die 'lifecycle lock busy or unavailable'
    fi
    exec 9>>"$DIR/firewall.lock"
    "$OEM" flock -n 9 || die 'firewall lock busy or unavailable'
    trap 'exit 129' HUP
    trap 'exit 130' INT
    trap 'exit 143' TERM
}
apply() {
    topology || die 'unexpected WAN2 topology'
    if healthy; then printf '%s\n' 'WAN2 firewall already verified'; return 0; fi
    references_ok || die 'foreign private-chain reference or unreadable table'
    [ ! -L "$OWN" ] || die 'ownership registry is a symlink'
    [ -d "$OWN" ] || mkdir "$OWN" || die 'cannot create private ownership registry'
    # Bootstrap is multiple per-family updates: first install with upstream isolated
    # or Modem routed. No multi-family kernel transaction exists. No global edits.
    for f in 4 6; do
        ensure_chain "$f" filter "$HOLD"
        group=$(holds | "$BB" awk -v f="$f" '$1==f')
        hooks insert "$group" && hooks held "$group" || die "could not quarantine IPv$f WAN2"
    done
    while read -r f table name; do ensure_chain "$f" "$table" "$name"; done <<EOF
$(policy_chains)
EOF
    hooks held "$(holds)" || die 'quarantine displaced before activation'
    hooks delete "$(marks)" || die 'failed to detach old skip hooks'
    if [ "$SKIP" = 1 ]; then
        hooks insert "$(marks)" && hooks verify "$(marks)" || die 'FFESKIP verification failed'
    fi
    hooks delete "$(all_filters)" || die 'failed to detach old filter hooks'
    hooks insert "$(filters)" && hooks verify "$(filters)" || die 'filter activation failed'
    hooks delete "$(holds)" || die 'quarantine cleanup incomplete'
    healthy || die 'post-verification failed; pause deployment'
    printf 'WAN2 filter and FFESKIP=%s verified\n' "$SKIP"
}
offline() {
    topology || return 1
    for iface in "$BR" "$PORT"; do
        [ -d "$SYS/$iface" ] || continue
        flags=$(cat "$SYS/$iface/flags") || return 1
        valid_flags "$flags" || return 1
        [ $((flags & 1)) -eq 0 ] || return 1
        for af in -4 -6; do
            addresses=$(ip "$af" addr show dev "$iface") || return 1
            if printf '%s\n' "$addresses" | grep -Eq '^[[:space:]]+inet6? '; then return 1; fi
        done
    done
    [ -r "$PROC/1/stat" ] || return 1
    for task in "$PROC"/[0-9]*; do
        [ -d "$task" ] || continue
        IFS= read -r comm < "$task/comm" || { [ ! -d "$task" ] && continue; return 1; }
        case "$comm" in udhcpc|busybox*) ;; *) continue ;; esac
        args=$("$BB" tr '\000' '\n' < "$task/cmdline") || return 1
        if printf '%s\n' "$args" | grep -Eq '^(br_wan2|-ibr_wan2|--interface=br_wan2)$'; then return 1; fi
    done
    return 0
}
case "${1:-}" in
    status)
        healthy || die 'policy, ownership, hook position or bridge topology differs'
        printf 'WAN2 IPv4/IPv6 software policy verified; FFESKIP=%s\n' "$SKIP" ;;
    apply) locks apply; apply ;;
    remove)
        locks remove
        offline || die 'WAN2 is online or its offline state is unproven'
        references_ok || die 'foreign private-chain reference or unreadable table'
        for rows in "$(all_filters)" "$(marks)" "$(holds)"; do
            hooks delete "$rows" && hooks absent "$rows" || die 'detachment failed'
        done
        printf '%s\n' 'WAN2 hooks detached; immutable private chains retained for reuse' ;;
    *) printf 'Usage: %s {status|apply|remove}\n' "$0" >&2; exit 2 ;;
esac
