"""NX1-T routed-modem baseline recovery. Evidence is data, never shell input."""

import asyncio
import hashlib
from ipaddress import IPv4Address, IPv4Interface, IPv4Network
import json
import re
import secrets
from shlex import quote
from uuid import UUID

from router_session import ControlError, HOST, ROOT
from router_transfer import device_write_lock, serve_file


RELEASE = "nx1t-routed-baseline-v1"
STABLE = {
    "busybox-arm-softfloat": "98fb02116495550c10073f3b793ca84cdbafb65b1bba0ae3f76f3105f4f85572",
    "wan2-dhcp.sh": "1e026aacad3aa7ae70ef3a36391cd12ee41e5d59327ed27748a0fdd435e5eac2",
    "wan2-start.sh": "04d034abc7557a7b4b31807ce5c5a40353fedafdcc621a3585615bbaa5f30d8e",
}
RUNTIME = ("wan2-lease.state", "wan2-udhcpc.pid", "wan2-dhcp.log")
WAN2_MAC = "00:d0:d0:00:00:06"
TARGET = "1.1.1.1"
BOOT = "cat /proc/sys/kernel/random/boot_id"
UPTIME = "cat /proc/uptime"
FDB = "cat /proc/net/wan_bridge/wb_fdb"
CFG = "cat /proc/net/wan_bridge/wb_config"
RFC1918 = tuple(map(IPv4Network, ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")))

# Never execute the temporary BusyBox to establish its own identity.
OEM_HASH = """factory_hash() {
    if command -v sha256sum >/dev/null 2>&1; then sha256sum < "$1"
    elif /bin/busybox sha256sum < "$1" 2>/dev/null; then :
    elif command -v openssl >/dev/null 2>&1; then openssl dgst -sha256 < "$1"
    else return 1
    fi
}"""

FILES = OEM_HASH + """
for name in busybox-arm-softfloat wan2-dhcp.sh wan2-start.sh wan2-lease.state wan2-udhcpc.pid wan2-dhcp.log; do
    p=/tmp/$name
    if [ -L "$p" ]; then kind=unsafe
    elif [ ! -e "$p" ]; then kind=absent
    elif [ ! -f "$p" ]; then kind=unsafe
    else
        case "$name" in
            wan2-lease.state|wan2-udhcpc.pid|wan2-dhcp.log) kind=regular ;;
            *) raw=$(factory_hash "$p") || exit 2
               set -- $raw
               case "$1" in *'=' ) shift;; esac
               kind=$1
               if [ -x "$p" ]; then kind=$kind:x; else kind=$kind:-; fi ;;
        esac
    fi
    printf '%s %s\\n' "$name" "$kind"
done"""

# Resolve argv boundaries with xargs -0. Proc bytes are positional arguments to
# an invariant shell program. Never log/execute arbitrary process arguments.
CLIENTS = r"""for p in /proc/[0-9]*; do
    [ -r "$p/comm" ] || continue
    IFS= read -r comm < "$p/comm" || continue
    case "$comm" in *udhcpc*|busybox*) ;; *) continue;; esac
    before=$(cat "$p/stat" 2>/dev/null) || continue
    rest=${before##*) }; set -- $rest; shift 19; started=$1
    kind=$(/bin/busybox xargs -0 /bin/sh -c '
        case "$1" in
            */busybox*|busybox*) [ "$2" = udhcpc ] || exit 0 ;;
            */udhcpc|udhcpc) ;;
            *) printf "unknown"; exit 0 ;;
        esac
        if [ "$#" = 10 ] && [ "$1" = /tmp/busybox-arm-softfloat ] &&
           [ "$2" = udhcpc ] && [ "$3" = -i ] && [ "$4" = br_wan2 ] &&
           [ "$5" = -f ] && [ "$6" = -v ] && [ "$7" = -p ] &&
           [ "$8" = /tmp/wan2-udhcpc.pid ] && [ "$9" = -s ] &&
           [ "${10}" = /tmp/wan2-dhcp.sh ]; then printf "stable"; exit 0; fi
        seen=
        for arg in "$@"; do
            case "$arg" in *br_wan2*) printf "conflict"; exit 0;; esac
            case "$seen:$arg" in iface:*) seen=other;; *:-i) seen=iface;; esac
        done
        [ "$seen" = other ] || printf "unknown"
    ' recovery-argv < "$p/cmdline" 2>/dev/null) || { [ ! -d "$p" ] && continue; exit 2; }
    [ -n "$kind" ] || continue
    after=$(cat "$p/stat" 2>/dev/null) || continue
    rest=${after##*) }; set -- $rest; shift 19
    [ "$1" = "$started" ] || exit 3
    printf '%s %s %s\n' "${p##*/}" "$started" "$kind"
done
printf 'scan-complete\n'"""


def guard_queries():
    return (("recovery.files", FILES), ("recovery.clients", CLIENTS))


def _read(snapshot, query):
    row = snapshot.get("queries", {}).get(query, {})
    if row.get("rc") != 0 or not isinstance(row.get("output"), str):
        raise ControlError(f"Missing successful observation: {query}")
    return row["output"].strip()


def _boot(snapshot):
    try:
        value = _read(snapshot, BOOT)
        uid = UUID(value)
        return str(uid) if uid.int else None
    except (ValueError, ControlError):
        return None


def _uptime(snapshot):
    try:
        value = float(_read(snapshot, UPTIME).split()[0])
        return value if 0 <= value < float("inf") else None
    except (ValueError, IndexError, ControlError):
        return None


def boot_relation(previous, current):
    old, new = _boot(previous), _boot(current)
    t0, t1 = _uptime(previous), _uptime(current)
    decreased = t0 is not None and t1 is not None and t1 + 1 < t0
    if old and new:
        if old != new:
            return "new_boot"
        return "inconsistent" if decreased else "same_boot"
    if decreased:
        return "uptime_reset_without_boot_id"
    return "undetermined"


def classify_management(*, management_path=None, tcp23=None, shell=None, command=None, wan1_ok=None):
    """Classify independent observations. None denotes absence of evidence."""
    if management_path is False:
        return "wlan_or_management_path_down"
    if command == "completed_after_deadline":
        return "command_completed_after_deadline"
    if command == "shell_unresponsive" or (tcp23 is True and shell is False):
        return "telnet_open_shell_unresponsive_or_session_limit"
    if command == "timeout":
        return "command_timeout_outcome_unknown"
    if shell is True and wan1_ok is False:
        return "wan1_business_probe_failed"
    if command == "eof" and tcp23 is True and shell is True:
        return "telnet_session_lost_new_shell_healthy"
    if management_path is True and tcp23 is False:
        return "telnet_unavailable_check_listener_and_restart_evidence"
    if shell is True and wan1_ok is True:
        return "root_and_wan1_healthy"
    return "inconclusive"


def _blocks(text):
    found = {}
    for block in re.split(r"(?m)(?=^\d+: )", text):
        m = re.match(r"\d+: ([^:@\s]+)(?:@[^:]+)?: <([^>]*)>", block)
        if m:
            found[m[1]] = (set(m[2].split(",")), block)
    return found


def _one(values, description):
    if len(values) != 1:
        raise ControlError("Missing or ambiguous " + description)
    return values[0]


def _ip(snapshot, iface):
    flags, block = _blocks(_read(snapshot, "ip -4 addr show")).get(iface, (set(), ""))
    if "UP" not in flags:
        raise ControlError(f"Interface {iface} is down or missing.")
    addr = _one(re.findall(r"(?m)^\s*inet (\d[\d./]+)\b", block), iface + " IPv4")
    return IPv4Interface(addr)


def _mac(links, iface):
    block = links.get(iface, (set(), ""))[1]
    return _one(re.findall(r"\blink/ether ([0-9a-f:]{17})\b", block, re.I), iface + " MAC").lower()


def _private(addr):
    return any(addr in network for network in RFC1918)


def _bound_path(snapshot, iface, addr):
    query = f"ip route get {TARGET} from {addr}"
    gateway = _bound_gateway(_read(snapshot, query), iface, addr)
    tail = f"ping -I {addr} -c 3 -W 3 {TARGET}"
    for command in ("/tmp/busybox-arm-softfloat " + tail, tail):
        if command in snapshot.get("queries", {}):
            evidence = _read(snapshot, command)
            match = re.search(r"\b(\d+) packets? transmitted,\s*(\d+) (?:packets? )?received", evidence)
            if match and int(match[1]) == 3 and 0 < int(match[2]) <= 3:
                return gateway
            raise ControlError(f"Bound {iface} Internet probe did not return replies.")
    raise ControlError(f"Missing source-bound {iface} Internet probe.")


def _bound_gateway(output, iface, addr):
    lines = output.splitlines()
    path = lines[0] if lines else ""
    if not re.match(rf"^{re.escape(TARGET)}\s+from\s+{re.escape(str(addr))}(?:\s|$)", path):
        raise ControlError(f"No matching source route for {iface}")
    gw = re.search(rf"\bvia (\d[\d.]+) dev {re.escape(iface)}(?:\s|$)", path)
    if not gw:
        raise ControlError(f"Source route does not use {iface}")
    return IPv4Address(gw[1])


def _topology(snapshot):
    if snapshot.get("complete") is not True:
        raise ControlError("The diagnostic checkpoint is incomplete.")
    return _primary_topology(snapshot)


def _primary_topology(snapshot):
    if not re.search(r"(?m)^uid=0\b", _read(snapshot, "id")):
        raise ControlError("No verified root identity.")
    links = _blocks(_read(snapshot, "ip link show"))
    lan, wan = _ip(snapshot, "br0"), _ip(snapshot, "nbif1")
    if str(lan) != HOST + "/24" or not _private(wan.ip):
        raise ControlError("Management or routed private WAN1 addressing does not match this release.")
    mac = _mac(links, "nbif1")
    entries = re.findall(rf"(?im)^{re.escape(mac)}\s+\d+\s+(\S+)\s+1\s*$", _read(snapshot, FDB))
    if entries != ["nbif1"]:
        raise ControlError("Primary MAC has no unique local FDB ownership on nbif1.")
    gateway = _bound_path(snapshot, "nbif1", wan.ip)
    if not _private(gateway) or gateway not in wan.network:
        raise ControlError("WAN1 gateway is outside the verified routed modem network.")
    for iface, (_, block) in _blocks(_read(snapshot, "ip -6 addr show")).items():
        if iface in ("nbif1", "nbif2", "br_wan2") and re.search(r"\binet6 \S+ scope global", block):
            raise ControlError("A WAN has global-scope IPv6. The legacy profile has no WAN2 firewall.")
    return links, {"wan_mac": mac, "lan_mac": _mac(links, "br0"),
                   "modem_gateway": str(gateway), "upstream_subnet": str(wan.network)}


def _files(snapshot):
    found = {}
    for line in _read(snapshot, "recovery.files").splitlines():
        parts = line.split()
        if len(parts) != 2 or parts[0] in found:
            raise ControlError("Malformed recovery file inventory.")
        found[parts[0]] = parts[1]
    if set(found) != set(STABLE) | set(RUNTIME):
        raise ControlError("Incomplete recovery file inventory.")
    for name, sha in STABLE.items():
        if found[name] not in ("absent", sha + ":x"):
            raise ControlError(f"Unexpected type, executable bit or SHA256: /tmp/{name}")
    if any(found[name] not in ("absent", "regular") for name in RUNTIME):
        raise ControlError("Unsafe type or symlink in DHCP runtime paths.")
    return found


def _clients(snapshot):
    lines = _read(snapshot, "recovery.clients").splitlines()
    if not lines or lines.pop() != "scan-complete":
        raise ControlError("DHCP process scan was incomplete.")
    clients = []
    for line in lines:
        match = re.fullmatch(r"([1-9]\d*) ([1-9]\d*) (stable|conflict|unknown)", line)
        if not match or int(match[1]) <= 1 or match[3] != "stable":
            raise ControlError("Unidentified DHCP process or different callback is present.")
        clients.append((match[1], match[2]))
    if len(clients) > 1:
        raise ControlError("Multiple WAN2 DHCP clients.")
    return clients


def _port_mode(snapshot):
    cfg = _read(snapshot, CFG)
    names = re.split(r"(?m)\bIF Name:\s*", cfg)
    parts = [p for p in names[1:] if p.split() and p.split()[0] == "nbif2"]
    part = _one(parts, "nbif2 vendor interface")
    return _one(re.findall(r"\bIF Attr:\s*(Route|Bridge) port\b", part), "nbif2 port mode")


def _legacy_rules(snapshot):
    rules = [" ".join(line.split()) for line in _read(snapshot, "ip rule show").splitlines()]
    stock = {"20015: from all fwmark 0xc lookup 12", "20016: from all fwmark 0xc lookup 12 prohibit"}
    owned = []
    for rule in rules:
        if rule.startswith("20014:"):
            owned.append(rule)
        elif re.search(r"\b(?:lookup|table) 12\b", rule) and rule not in stock:
            raise ControlError("Another policy rule references the legacy table 12.")
    return owned


def _stable_wan2(snapshot, links, files, clients):
    if any(files[name] != sha + ":x" for name, sha in STABLE.items()):
        raise ControlError("Stable runtime files are missing.")
    if not clients:
        raise ControlError("WAN2 DHCP client is absent.")
    if any(files[n] != "regular" for n in RUNTIME):
        raise ControlError("WAN2 runtime evidence is missing.")
    if _read(snapshot, "cat /tmp/wan2-udhcpc.pid") != clients[0][0]:
        raise ControlError("WAN2 DHCP pidfile does not match the inspected process.")
    if (_port_mode(snapshot) != "Bridge" or _mac(links, "br_wan2") != WAN2_MAC
            or not re.search(r"\bmaster br_wan2\b", links.get("nbif2", (set(), ""))[1])):
        raise ControlError("WAN2 bridge MAC, member or vendor port mode differs.")
    members = [name for name, (_, b) in links.items() if re.search(r"\bmaster br_wan2\b", b)]
    if members != ["nbif2"] or not re.search(r"(?m)^br_wan2\s+\S+\s+\S+\s+nbif2\s*$", _read(snapshot, "brctl show")):
        raise ControlError("WAN2 bridge membership is ambiguous.")
    lease = _read(snapshot, "cat /tmp/wan2-lease.state").split()
    if len(lease) != 2:
        raise ControlError("Expected a two-field baseline DHCP lease.")
    addr, gateway = map(IPv4Address, lease)
    wan1 = _ip(snapshot, "nbif1")
    if (_ip(snapshot, "br_wan2") != IPv4Interface(str(addr) + "/32")
            or not _private(addr) or not _private(gateway) or addr not in wan1.network
            or gateway not in wan1.network or addr in (wan1.ip, gateway)):
        raise ControlError("Legacy lease is outside the expected private upstream.")
    if _bound_path(snapshot, "br_wan2", addr) != gateway:
        raise ControlError("WAN2 lease gateway and actual selected gateway differ.")
    owned = _legacy_rules(snapshot)
    if owned != [f"20014: from {addr} lookup 12"] and owned != [f"20014: from {addr}/32 lookup 12"]:
        raise ControlError("Legacy source rule ownership differs.")
    routes = [" ".join(x.split()) for x in _read(snapshot, "ip route show table 12").splitlines() if x.strip()]
    if (len(routes) != 2 or not any(re.fullmatch(rf"default via {re.escape(str(gateway))} dev br_wan2(?: onlink)?", r) for r in routes)
            or not any(re.fullmatch(rf"{re.escape(str(gateway))}(?:/32)? dev br_wan2 scope link src {re.escape(str(addr))}", r) for r in routes)):
        raise ControlError("Table 12 has unexpected routes or lacks the leased gateway routes.")


def _cold_wan2(snapshot, links, files, clients):
    port = links.get("nbif2")
    if not port or "UP" in port[0] or re.search(r"\bmaster\s+", port[1]):
        raise ControlError("Cold nbif2 must be present, down and detached.")
    if "br_wan2" in links or re.search(r"\b(?:br_wan2|nbif2)\b", _read(snapshot, "brctl show")):
        raise ControlError("Existing WAN2 bridge state requires ownership reconciliation.")
    if _port_mode(snapshot) != "Route":
        raise ControlError("Unexpected vendor cold-start nbif2 mode.")
    if clients or any(files[n] != "absent" for n in RUNTIME):
        raise ControlError("DHCP PID, lease, log or client survives. Reconcile ownership first.")
    if _legacy_rules(snapshot) or _read(snapshot, "ip route show table 12"):
        raise ControlError("Legacy table 12 or priority 20014 is occupied.")


def _wan2_settling(snapshot):
    """Recognize a read crossing only the expected WAN2 startup transition."""
    if (snapshot.get("configuration_equal") is not False or snapshot.get("same_boot_during_capture") is not True
            or snapshot.get("local_fdb_equal") is not True or snapshot.get("missing_required") != []):
        return False
    for name in ("ip link show", "ip -4 addr show"):
        before = _blocks(_read(snapshot, name))
        after = _blocks(_read(snapshot, "after:" + name))
        before.pop("br_wan2", None)
        after.pop("br_wan2", None)
        if before != after:
            return False
    for name in ("brctl show", CFG):
        if _read(snapshot, name) != _read(snapshot, "after:" + name):
            return False
    before = _read(snapshot, "ip rule show").splitlines()
    after = _read(snapshot, "after:ip rule show").splitlines()
    if before != after:
        lease = _read(snapshot, "cat /tmp/wan2-lease.state").split()
        if len(lease) != 2:
            return False
        address = IPv4Address(lease[0])
        added = [line for line in after if line.startswith("20014:")]
        if len(added) != 1 or not re.fullmatch(rf"20014:\s+from {re.escape(str(address))}(?:/32)? lookup 12\s*", added[0]):
            return False
        if [line for line in after if line != added[0]] != before:
            return False
    links = _blocks(_read(snapshot, "after:ip link show"))
    return (_boot(snapshot) is not None and _read(snapshot, "after:" + BOOT) == _boot(snapshot)
            and _mac(links, "br_wan2") == WAN2_MAC
            and re.search(r"\bmaster br_wan2\b", links.get("nbif2", (set(), ""))[1]) is not None)


def build_plan(previous, current, *, mode_confirmed=False, unknown_writes=False):
    """Select a fixed baseline plan. No commands or paths are loaded from snapshots."""
    plan = {"state": "blocked", "boot_relation": "undetermined", "boot_id": None,
            "actions": [], "reasons": [], "digest": None, "release": RELEASE}
    try:
        if not isinstance(previous, dict) or not isinstance(current, dict):
            raise ControlError("Both a verified stable checkpoint and current observations are required.")
        plan.update(boot_relation=boot_relation(previous, current), boot_id=_boot(current))
        if (previous.get("stable_profile") != RELEASE or previous.get("stable_reference") is not True
                or not previous.get("id")):
            raise ControlError("No eligible verified stable profile in the reference checkpoint.")
        if unknown_writes:
            raise ControlError("An earlier write has an unknown/partial outcome; reconcile it first.")
        old_links, old_identity = _topology(previous)
        _stable_wan2(previous, old_links, _files(previous), _clients(previous))
        links, identity = _topology(current)
        if identity != old_identity:
            raise ControlError("Device MAC or routed upstream fingerprint differs from verified baseline.")
        files, clients = _files(current), _clients(current)
        try:
            _stable_wan2(current, links, files, clients)
        except ControlError as wan2_error:
            if plan["boot_relation"] != "new_boot":
                raise ControlError(f"{wan2_error} No independently identified new boot; reconcile without restarting.") from wan2_error
        else:
            if plan["boot_relation"] == "inconsistent":
                raise ControlError("Boot ID and uptime observations conflict.")
            plan["state"] = "healthy"
            return plan
        _cold_wan2(current, links, files, clients)
        if mode_confirmed is not True:
            raise ControlError("An operator must independently verify current modem routed mode for this boot.")
        actions = ["install:" + name for name in STABLE if files[name] == "absent"]
        actions += ["start:baseline", "verify:both-wans"]
        adapter_sha = hashlib.sha256(_start_script(plan["boot_id"]).encode("ascii")).hexdigest()
        binding = [RELEASE, STABLE, adapter_sha, previous["id"], plan["boot_id"], identity, actions]
        plan.update(state="ready", actions=actions,
                    digest=hashlib.sha256(json.dumps(binding, sort_keys=True, separators=(",", ":")).encode()).hexdigest())
    except (ControlError, ValueError, TypeError, AttributeError, KeyError, IndexError) as exc:
        plan["reasons"].append(str(exc))
    return plan


def _release_files(directory=None):
    release = directory or ROOT / "recovery" / "releases" / RELEASE
    if release.is_symlink() or any((release / name).is_symlink() for name in (*STABLE, "SHA256SUMS")):
        raise ControlError("Stable release archive contains a link.")
    try:
        manifest = (release / "SHA256SUMS").read_text(encoding="ascii").splitlines()
        if sorted(manifest) != sorted(f"{sha}  {name}" for name, sha in STABLE.items()):
            raise ControlError("The stable release manifest differs from accepted digests.")
        data = {name: (release / name).read_bytes() for name in STABLE}
    except OSError as exc:
        raise ControlError("The accepted release archive is incomplete or unreadable.") from exc
    if any(hashlib.sha256(body).hexdigest() != STABLE[name] for name, body in data.items()):
        raise ControlError("Stable release payload failed SHA256 verification.")
    return data


def _same_device(boot):
    # Refuse a stale/forged boot binding before generating any shell code.
    if str(UUID(boot)) != boot:
        raise ControlError("Invalid boot identity.")
    return f'[ "$(cat /proc/sys/kernel/random/boot_id)" = {boot} ] || exit 42'


async def _install(session, name, data, boot):
    if name not in STABLE or hashlib.sha256(data).hexdigest() != STABLE[name]:
        raise ControlError("Only pinned stable release artifacts can be installed.")
    remote = "/tmp/" + name
    stage = "/tmp/.nx1t-restore-" + secrets.token_hex(14)
    # The first upload runs the staged binary as a multicall BusyBox. Its
    # basename must start with "busybox" for argv[1] to select the ln applet.
    part = stage + "/" + name
    session.journal.event("recovery_staging", remote=remote, temporary=stage, sha256=STABLE[name])
    guard = _same_device(boot)
    absent = f"[ ! -L {remote} ] && [ ! -e {remote} ] || exit 43"
    (await session._operation(f"{guard}\n{absent}\numask 077\nmkdir {stage}", effect="write")).require()
    # An interrupted transfer retains its private staging path for reconciliation.
    with serve_file(session.local_ip, data, session.journal) as url:
        (await session._operation(f"{guard}\numask 077\nwget -O {part} {url}", effect="write")).require()
    check = (f"[ -f {part} ] && [ ! -L {part} ] || exit 43\n"
             f'[ "$(wc -c < {part})" -eq {len(data)} ] || exit 44\n'
             f'raw=$(factory_hash {part}) || exit 44\nset -- $raw\n'
             f'case "$1" in *"=") shift;; esac\n[ "$1" = {STABLE[name]} ] || exit 44')
    # The first restore bootstraps ln -T using the staged, OEM-verified helper.
    binary = part if name == "busybox-arm-softfloat" else "/tmp/busybox-arm-softfloat"
    helper_guard = "" if binary == part else (
        f'[ -f {binary} ] && [ ! -L {binary} ] || exit 44\n'
        f'raw=$(factory_hash {binary}) || exit 44\nset -- $raw\n'
        f'case "$1" in *"=") shift;; esac\n[ "$1" = {STABLE["busybox-arm-softfloat"]} ] || exit 44\n')
    publish = (f"{guard}\n{absent}\n{OEM_HASH}\n{check}\n{helper_guard}chmod 700 {part} &&\n"
               f"{binary} ln -T {part} {remote} &&\nrm {part} && rmdir {stage}")
    (await session._operation(publish, effect="write")).require()
    verify = (f"{guard}\n{OEM_HASH}\n[ -f {remote} ] && [ ! -L {remote} ] && [ -x {remote} ] || exit 44\n"
              + check.replace(part, remote))
    (await session._operation(verify, effect="read")).require()
    session.journal.event("recovery_file_verified", remote=remote, size=len(data), sha256=STABLE[name])


def _start_script(boot):
    files = "\n".join([*(f"{name} {sha}:x" for name, sha in STABLE.items()),
                       *(name + " absent" for name in RUNTIME)])
    return (_same_device(boot) + "\n"
            + 'files=$(\n' + FILES + '\n) || exit 43\n'
            + f'[ "$files" = {quote(files)} ] || exit 43\n'
            + 'owners=$(\n' + CLIENTS + '\n) || exit 43\n[ "$owners" = scan-complete ] || exit 43\n'
            + '[ ! -e /sys/class/net/br_wan2 ] && [ ! -e /sys/class/net/nbif2/master ] || exit 43\n'
            + 'routes=$(ip route show table 12) || exit 43\n[ -z "$routes" ] || exit 43\n'
            + 'rules=$(ip rule show) || exit 43\n'
            + """printf '%s\\n' "$rules" | /tmp/busybox-arm-softfloat awk '
                $1=="20014:" {bad=1}
                / (lookup|table) 12([[:space:]]|$)/ {
                    p=(($1=="20015:" && NF==7) || ($1=="20016:" && NF==8 && $8=="prohibit"))
                    if (!p || $2!="from" || $3!="all" || $4!="fwmark" || $5!="0xc" || $6!="lookup" || $7!="12") bad=1
                }
                END {exit bad+0}' || exit 43
"""
            + r"""BB=/tmp/busybox-arm-softfloat
bridge_port() {
    "$BB" awk -v p=nbif2 -v mode="$1" '/IF Name:/{n=$NF}
        /IF Attr:/ && n==p {count++; ok=($(NF-1)==mode && $NF=="port")}
        END{exit !(count==1 && ok)}' /proc/net/wan_bridge/wb_config
}
wan1_fdb() {
    IFS= read -r mac < /sys/class/net/nbif1/address || return 1
    "$BB" awk -v m="$mac" '
        tolower($1)==tolower(m) && $4==1 {n++; if ($3=="nbif1") ok=1}
        END{exit !(n==1 && ok)}' /proc/net/wan_bridge/wb_fdb
}
IFS= read -r flags < /sys/class/net/nbif2/flags || exit 43
[ "$((flags & 1))" -eq 0 ] && bridge_port Route && wan1_fdb || exit 43
/bin/sh -n /tmp/wan2-start.sh && /bin/sh -n /tmp/wan2-dhcp.sh || exit 43
# Recreate the pinned startup's L2 sequence. Stop if the primary WAN changes.
brctl addbr br_wan2 && wan1_fdb || exit 45
printf 'project bridge created; WAN1 FDB verified\n'
ip link set dev br_wan2 address 00:d0:d0:00:00:06 && wan1_fdb || exit 45
printf 'project bridge MAC set; WAN1 FDB verified\n'
brctl addif br_wan2 nbif2 || exit 45
bridge_port Bridge && wan1_fdb || exit 45
[ "$(cat /sys/class/net/br_wan2/address)" = 00:d0:d0:00:00:06 ] || exit 45
printf 'nbif2 confirmed Bridge port; WAN1 FDB verified\n'
ip link set dev nbif2 up && wan1_fdb || exit 45
printf 'nbif2 UP; WAN1 FDB verified\n'
ip link set dev br_wan2 up && wan1_fdb || exit 45
printf 'br_wan2 UP; WAN1 FDB verified\n'
umask 077
(trap '' HUP; exec "$BB" udhcpc -i br_wan2 -f -v -p /tmp/wan2-udhcpc.pid -s /tmp/wan2-dhcp.sh) </dev/null >>/tmp/wan2-dhcp.log 2>&1 &
printf 'WAN2 DHCP launched pid=%s\n' "$!"
""")


async def _run_action(session, action, artifacts, boot):
    if action == "start:baseline":
        (await session._operation(_start_script(boot), effect="write")).require()
    elif action.startswith("install:") and action[8:] in STABLE:
        await _install(session, action[8:], artifacts[action[8:]], boot)
    else:
        raise ControlError("Unsupported recovery action.")


async def apply_plan(previous, observe, *, checkpoint_id, approved_boot, approved_digest,
                     mode_confirmed, unknown_writes, session):
    """Run once, with independent authorization bound to a freshly revalidated plan.

    observe() must save and return a full checkpoint. Never execute plan text
    from a checkpoint, supply a retry, escalate an expired approval, or assume a
    shell exit code proves a DHCP lease. All changing commands use Session.
    """
    from checkpoint import read, resume_state

    if not approved_boot or not approved_digest or not mode_confirmed or not session.verified:
        raise ControlError("Verified root, active modem mode confirmation and a boot-bound approval are required.")
    if previous.get("id") != checkpoint_id or read(checkpoint_id) != previous:
        raise ControlError("The stable reference differs from its sealed checkpoint.")
    if session.write_checkpoint is not None:
        raise ControlError("An active change already owns this session.")
    artifacts = _release_files()
    journal = session.journal

    async def fresh():
        doc = await observe()
        if not doc.get("id") or read(doc["id"]) != doc:
            raise ControlError("Fresh observations are not durably recorded.")
        if _boot(doc) != approved_boot:
            raise ControlError("The observed boot identity differs from this approval.")
        return doc

    with device_write_lock(journal.path.parent):
        if (unknown_writes() if callable(unknown_writes) else unknown_writes) or resume_state()["block_write"]:
            raise ControlError("Unresolved operations or damaged local evidence; examine resume.")
        before = await fresh()
        plan = build_plan(previous, before, mode_confirmed=mode_confirmed)
        if plan["state"] != "ready" or not secrets.compare_digest(plan["digest"], approved_digest):
            raise ControlError("This recovery plan is blocked or differs from the approved digest.")
        operation = secrets.token_hex(14)
        journal.event("change_intent", operation_id=operation, checkpoint_id=before["id"], boot_id=approved_boot,
                      plan=" ".join(plan["actions"]), plan_sha256=approved_digest)
        try:
            actions = plan["actions"][:-1]
            for index, action in enumerate(actions):
                if index:
                    before = await fresh()
                updated = build_plan(previous, before, mode_confirmed=mode_confirmed)
                if updated["state"] != "ready" or updated["actions"] != plan["actions"][index:]:
                    raise ControlError("Recovery preconditions or remaining actions changed; reconcile.")
                session.write_checkpoint = before["id"]
                session.operation_id = operation
                journal.event("recovery_action_prepared", operation_id=operation, action=action,
                              checkpoint_id=before["id"])
                await _run_action(session, action, artifacts, approved_boot)
                journal.event("recovery_action_returned", operation_id=operation, action=action)
                session.write_checkpoint = None
                session.operation_id = None
            # The launcher returns before a lease. Only poll the observed client,
            # only on the same boot, and only while factory WAN1/LAN still pass.
            for attempt in range(4):
                after = await fresh()
                verified = build_plan(previous, after, mode_confirmed=mode_confirmed)
                if verified["state"] == "healthy":
                    journal.event("change_verified", operation_id=operation, checkpoint_id=after["id"],
                                  conclusion="WAN1 and WAN2 verified; reassess interrupted experiment")
                    return {"state": "restored", "checkpoint_id": after["id"],
                            "actions": plan["actions"], "resume": "reassess_prior_experiment"}
                settling = after.get("complete") is False and _wan2_settling(after)
                links, fingerprint = _primary_topology(after) if settling else _topology(after)
                if fingerprint != _topology(previous)[1] or _port_mode(after) != "Bridge" or _mac(links, "br_wan2") != WAN2_MAC:
                    break
                if not _clients(after) or any(_files(after)[n] != sha + ":x" for n, sha in STABLE.items()):
                    break
                if attempt != 3:
                    journal.event("recovery_readback_recheck", operation_id=operation, checkpoint_id=after["id"],
                                  reason="wan2_startup_transition" if settling else "wan2_lease_pending")
                    await asyncio.sleep(1)
            raise ControlError("Restore command returned; full WAN1/WAN2 postconditions did not verify.")
        except BaseException as exc:
            journal.event("recovery_reconciliation_required", operation_id=operation,
                          reason=type(exc).__name__, replayed=False)
            raise
        finally:
            session.write_checkpoint = None
            session.operation_id = None
