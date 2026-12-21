#!/bin/sh
# NX1-T: Unified WAN2 Lifecycle Manager
# Deployed path: /tmp/wan2.sh
# Usage: /tmp/wan2.sh {start|stop|disable|restart|status|renew}
#
# Safety restrictions for this archived candidate:
# Preserve the project bridge and its membership.
# Confirm Bridge port before enabling nbif2.
# Apply WAN2 firewall rules before enabling the WAN2 interfaces or starting DHCP.
# Preserve global firewall rules, FFE and stock WAN1 network settings.

set -eu

BB="${WAN2_BB:-/tmp/busybox-arm-softfloat}"
HOOK="${WAN2_HOOK:-/tmp/wan2-dhcp.sh}"
FW_SCRIPT="${WAN2_FW_SCRIPT:-/tmp/wan2-firewall.sh}"
PID="${WAN2_PID:-/tmp/wan2-udhcpc.pid}"
LOG="${WAN2_LOG:-/tmp/wan2-dhcp.log}"
STATE="${WAN2_STATE:-/tmp/wan2-lease.state}"
LOCKDIR="${WAN2_LOCK:-/tmp/wan2.lock}"

BR="${WAN2_BR:-br_wan2}"
PORT="${WAN2_PORT:-nbif2}"
MAIN_WAN="${WAN2_MAIN_WAN:-nbif1}"
MAC="${WAN2_MAC:-00:d0:d0:00:00:06}"
TABLE="${WAN2_TABLE:-102}"
PREF="${WAN2_PREF:-19012}"

SYS_NET="${WAN2_SYS_NET:-/sys/class/net}"
PROC_DIR="${WAN2_PROC:-/proc}"
CFG="${WAN2_CFG:-/proc/net/wan_bridge/wb_config}"
FDB="${WAN2_FDB:-/proc/net/wan_bridge/wb_fdb}"
SH_BIN="${WAN2_SH:-/bin/sh}"

# Optional: set WAN2_REQUIRE_FW=0 ONLY for isolated private lab tests (default 1 = enforce firewall)
REQUIRE_FW="${WAN2_REQUIRE_FW:-1}"

log()  { printf 'WAN2: %s\n' "$*"; }
warn() { printf 'WAN2 WARNING: %s\n' "$*" >&2; }
fail() { printf 'WAN2 ERROR: %s\n' "$*" >&2; exit 1; }

is_uint() {
    case "$1" in
        ''|*[!0-9]*) return 1 ;;
        *) return 0 ;;
    esac
}

to_lower() {
    printf '%s' "$1" | "$BB" tr 'A-Z' 'a-z'
}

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
        [ "$i" -lt 30 ] || fail "Timeout waiting for concurrent operation lock ($LOCKDIR)"
        sleep 1
    done
    printf '%s\n' "$$" > "$LOCKDIR/pid"
    LOCK_HELD=1
    trap cleanup_lock EXIT INT TERM HUP
}

check_prereqs() {
    [ -x "$BB" ] || fail "Missing executable BusyBox at $BB"
    [ -x "$HOOK" ] || fail "Missing executable DHCP hook at $HOOK"
    "$SH_BIN" -n "$HOOK" || fail "Syntax error in DHCP hook $HOOK"
    if [ "$REQUIRE_FW" = "1" ]; then
        [ -x "$FW_SCRIPT" ] || fail "Missing executable firewall script at $FW_SCRIPT"
        "$SH_BIN" -n "$FW_SCRIPT" || fail "Syntax error in firewall script $FW_SCRIPT"
    fi
    [ -d "$SYS_NET/$MAIN_WAN" ] || fail "Primary WAN interface $MAIN_WAN missing"
    [ -d "$SYS_NET/$PORT" ] || fail "Secondary WAN underlying port $PORT missing"
    [ -r "$CFG" ] && [ -r "$FDB" ] || fail "wan_bridge procfs unavailable ($CFG / $FDB)"
}

get_main_mac() {
    cat "$SYS_NET/$MAIN_WAN/address"
}

check_main_fdb() {
    main_mac=$(get_main_mac)
    "$BB" awk -v m="$main_mac" -v w="$MAIN_WAN" '
        tolower($1)==tolower(m) && $3==w && $4==1 { ok=1 }
        END { exit !ok }
    ' "$FDB"
}

check_port_is_bridge() {
    "$BB" awk -v p="$PORT" '
        /IF Name:/ { n=$NF }
        /IF Attr:/ && n==p && $(NF-1)=="Bridge" && $NF=="port" { ok=1 }
        END { exit !ok }
    ' "$CFG"
}

# Verify a PID belongs specifically to our WAN2 udhcpc instance via /proc/PID/cmdline.
is_wan2_udhcpc_pid() {
    p="$1"
    is_uint "$p" && [ "$p" -gt 1 ] || return 1
    kill -0 "$p" 2>/dev/null || return 1
    [ -r "$PROC_DIR/$p/cmdline" ] || return 1
    cmd=$("$BB" tr '\000' ' ' < "$PROC_DIR/$p/cmdline" 2>/dev/null || :)
    cmd=" $cmd "
    case "$cmd" in
        *udhcpc*" -i $BR "*" -s $HOOK "*) return 0 ;;
        *) return 1 ;;
    esac
}

# Scan /proc for any matching WAN2 udhcpc process (catches orphans if PID file disappeared)
find_orphan_udhcpc_pids() {
    found=""
    for entry in "$PROC_DIR"/[0-9]*; do
        [ -r "$entry/cmdline" ] || continue
        ep="${entry##*/}"
        [ "$ep" = "$$" ] && continue
        if is_wan2_udhcpc_pid "$ep"; then
            found="$found $ep"
        fi
    done
    printf '%s\n' "${found# }"
}

# Return states for inspect_pid_file:
#   echoes PID and returns 0 -> verified live WAN2 udhcpc
#   echoes "" and returns 1  -> no PID file or stale (dead) PID
#   returns 2                -> invalid PID file or PID belongs to unrelated process (FATAL)
inspect_pid_file() {
    [ -e "$PID" ] || return 1
    [ -f "$PID" ] && [ -r "$PID" ] || {
        warn "PID path $PID is not a readable regular file"
        return 2
    }
    p=""
    IFS= read -r p < "$PID" || :
    if ! is_uint "$p" || [ "$p" -le 1 ]; then
        warn "Invalid PID value '$p' in $PID"
        return 2
    fi
    if ! kill -0 "$p" 2>/dev/null; then
        # Process is dead -> stale PID file
        return 1
    fi
    if is_wan2_udhcpc_pid "$p"; then
        printf '%s\n' "$p"
        return 0
    fi
    warn "PID $p in $PID belongs to an unrelated process (PID reuse); refusing to touch it"
    return 2
}

is_valid_ipv4() {
    ip_chk="$1"
    set -f
    old_ifs=$IFS
    IFS=.
    set -- $ip_chk
    IFS=$old_ifs
    set +f
    [ $# -eq 4 ] || return 1
    for oct in "$1" "$2" "$3" "$4"; do
        is_uint "$oct" || return 1
        case "$oct" in
            0?*) return 1 ;;
        esac
        [ "$oct" -ge 0 ] && [ "$oct" -le 255 ] || return 1
    done
    [ "$ip_chk" != "0.0.0.0" ] && [ "$ip_chk" != "255.255.255.255" ] || return 1
    return 0
}

validate_state_file_if_present() {
    [ -e "$STATE" ] || return 0
    [ -f "$STATE" ] && [ -r "$STATE" ] || fail "State file $STATE is unreadable"
    line=""
    extra=""
    {
        IFS= read -r line || :
        IFS= read -r extra || :
    } < "$STATE"
    [ -n "$line" ] && [ -z "$extra" ] || fail "Corrupted state file $STATE (empty or multi-line)"
    set -f
    set -- $line
    set +f
    if [ $# -ne 2 ] && [ $# -ne 4 ]; then
        fail "Corrupted state file $STATE (unexpected field count $#)"
    fi
    st_ip="$1"
    st_gw="$2"
    st_tbl="${3:-}"
    st_pref="${4:-}"
    is_valid_ipv4 "$st_ip" || fail "Corrupted state file $STATE: invalid IP '$st_ip'"
    is_valid_ipv4 "$st_gw" || fail "Corrupted state file $STATE: invalid GW '$st_gw'"
    if [ $# -eq 4 ]; then
        is_uint "$st_tbl" && [ "$st_tbl" -ge 1 ] && [ "$st_tbl" -le 252 ] || \
            fail "Corrupted state file $STATE: invalid table '$st_tbl'"
        is_uint "$st_pref" && [ "$st_pref" -ge 10 ] && [ "$st_pref" -le 32760 ] || \
            fail "Corrupted state file $STATE: invalid pref '$st_pref'"
    fi
    return 0
}

run_fw() {
    WAN2_BR="$BR" WAN2_PORT="$PORT" WAN2_BB="$BB" WAN2_PID="$PID" \
        WAN2_SYS_NET="$SYS_NET" WAN2_PROC="$PROC_DIR" "$FW_SCRIPT" "$@"
}

verify_bridge_integrity() {
    [ -d "$SYS_NET/$BR" ] || return 1
    [ -d "$SYS_NET/$BR/bridge" ] || fail "$BR exists but is NOT a Linux bridge"
    cur_mac=$(to_lower "$(cat "$SYS_NET/$BR/address")")
    exp_mac=$(to_lower "$MAC")
    [ "$cur_mac" = "$exp_mac" ] || fail "Existing $BR MAC '$cur_mac' differs from expected '$exp_mac'"
    for member in "$SYS_NET/$BR/brif"/*; do
        [ -e "$member" ] || continue
        mname="${member##*/}"
        [ "$mname" = "$PORT" ] || fail "Unexpected member '$mname' attached to $BR (refusing to continue)"
    done
    return 0
}

wait_pid_exit() {
    wpid="$1"
    max_sec="${2:-5}"
    cnt=0
    while kill -0 "$wpid" 2>/dev/null; do
        cnt=$((cnt + 1))
        if [ "$cnt" -gt "$max_sec" ]; then
            return 1
        fi
        sleep 1
    done
    return 0
}

do_stop() {
    [ -x "$BB" ] || fail "Missing executable BusyBox at $BB"
    [ -x "$HOOK" ] || fail "Missing executable DHCP hook at $HOOK"
    validate_state_file_if_present

    stopped_any=0
    rc=0
    live_pid=$(inspect_pid_file) || rc=$?
    if [ "$rc" -eq 2 ]; then
        fail "Refusing to stop due to invalid or foreign PID in $PID; inspect manually"
    elif [ "$rc" -eq 0 ] && [ -n "$live_pid" ]; then
        log "Stopping WAN2 udhcpc (PID $live_pid)..."
        kill -TERM "$live_pid" 2>/dev/null || :
        if ! wait_pid_exit "$live_pid" 5; then
            # Re-verify identity before SIGKILL
            if is_wan2_udhcpc_pid "$live_pid"; then
                warn "PID $live_pid did not exit on SIGTERM; sending SIGKILL"
                kill -KILL "$live_pid" 2>/dev/null || :
                wait_pid_exit "$live_pid" 3 || fail "Failed to terminate PID $live_pid"
            fi
        fi
        stopped_any=1
    fi
    rm -f "$PID"

    # Also stop any orphan WAN2 udhcpc process not recorded in PID file
    orphans=$(find_orphan_udhcpc_pids)
    for op in $orphans; do
        log "Stopping orphan WAN2 udhcpc (PID $op)..."
        kill -TERM "$op" 2>/dev/null || :
        if ! wait_pid_exit "$op" 5; then
            if is_wan2_udhcpc_pid "$op"; then
                kill -KILL "$op" 2>/dev/null || :
                wait_pid_exit "$op" 3 || fail "Failed to terminate orphan PID $op"
            fi
        fi
        stopped_any=1
    done

    # Now that udhcpc is guaranteed exited (no callback race), clean L3 IP/routes/rule.
    # Bridge br_wan2 and port nbif2 are intentionally preserved (never delbr/delif).
    WAN2_BR="$BR" WAN2_TABLE="$TABLE" WAN2_PREF="$PREF" WAN2_STATE="$STATE" WAN2_BB="$BB" \
        interface="$BR" "$HOOK" deconfig

    if [ "$stopped_any" -eq 1 ]; then
        log "WAN2 stopped (DHCP terminated, L3 cleared; bridge $BR retained)."
    else
        log "WAN2 was not running (L3 cleanup ensured; bridge $BR retained)."
    fi
}

do_start() {
    check_prereqs
    validate_state_file_if_present
    check_main_fdb || fail "Original WAN ($MAIN_WAN) FDB entry missing; aborting with no changes"

    # Check existing PID file and orphan udhcpc instances
    rc=0
    live_pid=$(inspect_pid_file) || rc=$?
    if [ "$rc" -eq 2 ]; then
        fail "Refusing to start due to invalid or foreign PID in $PID"
    elif [ "$rc" -eq 0 ] && [ -n "$live_pid" ]; then
        verify_bridge_integrity || fail "Existing udhcpc (PID $live_pid) but $BR is missing/invalid"
        [ -d "$SYS_NET/$BR/brif/$PORT" ] && check_port_is_bridge || \
            fail "Existing udhcpc (PID $live_pid) but $PORT is not reported as Bridge port"
        if [ "$REQUIRE_FW" = "1" ]; then
            run_fw apply || fail "Firewall verification failed on already-running WAN2"
        fi
        log "WAN2 already running (PID $live_pid); firewall verified, no duplicate started."
        return 0
    fi
    # Clean stale PID file
    rm -f "$PID"

    orphans=$(find_orphan_udhcpc_pids)
    if [ -n "$orphans" ]; then
        fail "Found running orphan WAN2 udhcpc PID(s): $orphans (missing $PID). Run '$0 stop' first."
    fi

    # Ensure port does not belong to another bridge (e.g. br0)
    if [ -e "$SYS_NET/$PORT/master" ] && [ ! -d "$SYS_NET/$BR/brif/$PORT" ]; then
        fail "$PORT already belongs to another master bridge"
    fi

    # Step 1: Apply firewall rules BEFORE bringing interfaces UP or starting DHCP!
    if [ "$REQUIRE_FW" = "1" ]; then
        run_fw apply || \
            fail "Firewall apply failed; refusing to enable WAN2"
    else
        warn "WAN2_REQUIRE_FW=0 set; skipping firewall enforcement (lab mode only!)"
    fi

    # Step 2: Create or reuse br_wan2 (created once per boot, never deleted)
    if [ -d "$SYS_NET/$BR" ]; then
        verify_bridge_integrity
    else
        # Keep nbif2 DOWN until attached to bridge and confirmed Bridge port
        ip link set dev "$PORT" down
        brctl addbr "$BR"
        ip link set dev "$BR" address "$MAC"
    fi

    # Disable IPv6 on br_wan2/nbif2 while still DOWN (defense in depth)
    if [ -w "$PROC_DIR/sys/net/ipv6/conf/$BR/disable_ipv6" ]; then
        echo 1 > "$PROC_DIR/sys/net/ipv6/conf/$BR/disable_ipv6" 2>/dev/null || :
    fi
    if [ -w "$PROC_DIR/sys/net/ipv6/conf/$PORT/disable_ipv6" ]; then
        echo 1 > "$PROC_DIR/sys/net/ipv6/conf/$PORT/disable_ipv6" 2>/dev/null || :
    fi

    # Step 3: Attach nbif2 if not yet attached
    if [ ! -d "$SYS_NET/$BR/brif/$PORT" ]; then
        ip link set dev "$PORT" down
        brctl addif "$BR" "$PORT"
    fi

    # Step 4: Mandatory vendor Bridge-port & MAC checks BEFORE bringing nbif2 UP
    check_port_is_bridge || fail "Vendor wan_bridge did not report $PORT as Bridge port; NOT bringing $PORT UP"
    cur_mac=$(to_lower "$(cat "$SYS_NET/$BR/address")")
    exp_mac=$(to_lower "$MAC")
    [ "$cur_mac" = "$exp_mac" ] || fail "$BR MAC changed unexpectedly ($cur_mac != $exp_mac); NOT enabling $PORT"

    # Step 5: Bring nbif2 UP, then br_wan2 UP; verify WAN1 FDB intact at every step.
# Preserve the project bridge and avoid device-specific unsafe diagnostics.
    ip link set dev "$PORT" up
    if ! check_main_fdb; then
        # Safe rollback: stop bringing br_wan2 up; only down port without delif/delbr
        ip link set dev "$PORT" down 2>/dev/null || :
        fail "Primary WAN ($MAIN_WAN) FDB changed after enabling $PORT; aborted safely without deleting bridge"
    fi

    ip link set dev "$BR" up
    if ! check_main_fdb; then
        # Top-down order: br_wan2 down first, then nbif2 down; NEVER delif/delbr
        ip link set dev "$BR" down 2>/dev/null || :
        ip link set dev "$PORT" down 2>/dev/null || :
        fail "Primary WAN ($MAIN_WAN) FDB changed after enabling $BR; disabled WAN2 without deleting bridge"
    fi

    # Step 6: Launch detached BusyBox udhcpc with WAN2 table/pref exported
    (
        trap '' HUP
        export WAN2_BR="$BR" WAN2_TABLE="$TABLE" WAN2_PREF="$PREF" WAN2_STATE="$STATE" WAN2_BB="$BB"
        exec "$BB" udhcpc -i "$BR" -f -v -p "$PID" -s "$HOOK"
    ) </dev/null >>"$LOG" 2>&1 &
    child_pid=$!

    # Brief confirmation that udhcpc stayed alive and wrote PID
    sleep 1
    if ! kill -0 "$child_pid" 2>/dev/null; then
        fail "udhcpc exited immediately after launch; check $LOG"
    fi
    if [ ! -s "$PID" ]; then
        sleep 1
        if ! kill -0 "$child_pid" 2>/dev/null; then
            fail "udhcpc exited immediately after launch; check $LOG"
        fi
    fi
    log "WAN2 started (DHCP PID $child_pid, table $TABLE, pref $PREF); check $LOG for lease"
}

do_disable() {
    # Marked experimental until step-by-step on-device validation of br_wan2 down -> nbif2 down completes.
    if [ "${1:-}" != "--confirm-experimental" ] && [ "${WAN2_ALLOW_DISABLE:-0}" != "1" ]; then
        warn "'disable' (br_wan2 down -> nbif2 down) is EXPERIMENTAL until single-step on-device verification completes."
        warn "Run '$0 stop' for zero-risk L3 stop, or '$0 disable --confirm-experimental' to bring L2 interfaces DOWN."
        warn "NOTE: Bridge object and port binding are always preserved safely."
        exit 2
    fi

    do_stop

    # Top-down L2 shutdown: br_wan2 down first, then nbif2 down.
    # NEVER delif, NEVER delbr, NEVER flush global FFE!
    if [ -d "$SYS_NET/$BR" ]; then
        log "[EXPERIMENTAL] Bringing $BR DOWN (keeping bridge object to avoid kernel bridge-delete bug)..."
        ip link set dev "$BR" down
    fi
    if [ -d "$SYS_NET/$PORT" ]; then
        log "[EXPERIMENTAL] Bringing $PORT DOWN (keeping Bridge port binding)..."
        ip link set dev "$PORT" down
    fi
    log "WAN2 disabled (L2 DOWN, bridge $BR retained safely)."
}

do_renew() {
    [ -x "$BB" ] || fail "Missing executable BusyBox at $BB"
    rc=0
    live_pid=$(inspect_pid_file) || rc=$?
    if [ "$rc" -ne 0 ] || [ -z "$live_pid" ]; then
        fail "No verified running WAN2 udhcpc found (rc=$rc)"
    fi
    kill -USR1 "$live_pid" || fail "Failed to send SIGUSR1 to PID $live_pid"
    log "Sent SIGUSR1 renew request to verified WAN2 udhcpc (PID $live_pid)."
}

do_status() {
    printf '=== NX1-T WAN2 Status ===\n'
    printf 'Interfaces (%s, %s, %s):\n' "$MAIN_WAN" "$PORT" "$BR"
    for dev in "$MAIN_WAN" "$PORT" "$BR"; do
        if [ -d "$SYS_NET/$dev" ]; then
            mac=$(cat "$SYS_NET/$dev/address" 2>/dev/null || echo "?")
            oper=$(cat "$SYS_NET/$dev/operstate" 2>/dev/null || echo "?")
            flags=$(cat "$SYS_NET/$dev/flags" 2>/dev/null || echo "?")
            printf '  %-8s mac=%s oper=%s flags=%s\n' "$dev" "$mac" "$oper" "$flags"
        else
            printf '  %-8s (not present)\n' "$dev"
        fi
    done

    printf 'Addresses (%s):\n' "$BR"
    if [ -d "$SYS_NET/$BR" ]; then
        ip -4 addr show dev "$BR" 2>/dev/null || :
        ip -6 addr show dev "$BR" 2>/dev/null || :
    else
        printf '  (bridge not created)\n'
    fi

    printf 'Lease State (%s):\n' "$STATE"
    if [ -r "$STATE" ]; then
        cat "$STATE"
    else
        printf '  (none)\n'
    fi

    printf 'DHCP Client (%s):\n' "$PID"
    rc=0
    live_pid=$(inspect_pid_file) || rc=$?
    if [ "$rc" -eq 0 ] && [ -n "$live_pid" ]; then
        cmd=$("$BB" tr '\000' ' ' < "$PROC_DIR/$live_pid/cmdline" 2>/dev/null || :)
        printf '  RUNNING PID=%s cmd=%s\n' "$live_pid" "$cmd"
    elif [ "$rc" -eq 2 ]; then
        printf '  WARNING: Invalid or foreign PID file!\n'
    else
        printf '  STOPPED\n'
    fi

    printf 'Policy Rules (WAN2 / stock):\n'
    ip rule show 2>/dev/null || :

    printf 'Route Table %s:\n' "$TABLE"
    ip route show table "$TABLE" 2>/dev/null || :

    printf 'wan_bridge Port Attr (%s):\n' "$PORT"
    if [ -r "$CFG" ] && [ -x "$BB" ]; then
        if check_port_is_bridge; then
            printf '  %s = Bridge port\n' "$PORT"
        else
            printf '  %s = NOT Bridge port (Route port or unknown)\n' "$PORT"
        fi
    fi

    printf 'wan_bridge FDB (%s):\n' "$FDB"
    [ -r "$FDB" ] && cat "$FDB" || printf '  (unavailable)\n'

    printf 'Firewall:\n'
    if [ -x "$FW_SCRIPT" ]; then
        run_fw status || true
    else
        printf '  (script %s not installed)\n' "$FW_SCRIPT"
    fi

    printf 'Recent DHCP Log (%s):\n' "$LOG"
    if [ -r "$LOG" ]; then
        tail -n 15 "$LOG"
    else
        printf '  (no log)\n'
    fi
}

cmd="${1:-}"
shift || :
case "$cmd" in
    start)
        acquire_lock
        do_start
        ;;
    stop)
        acquire_lock
        do_stop
        ;;
    disable)
        acquire_lock
        do_disable "${1:-}"
        ;;
    restart)
        acquire_lock
        do_stop
        do_start
        ;;
    status)
        do_status
        ;;
    renew)
        acquire_lock
        do_renew
        ;;
    *)
        printf 'Usage: %s {start|stop|disable|restart|status|renew}\n' "$0" >&2
        exit 2
        ;;
esac
