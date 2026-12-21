"""Reviewed read-only queries for this NX1-T. The CLI never evaluates arbitrary input."""

import ipaddress
import re
import socket

BOOT = "cat /proc/sys/kernel/random/boot_id"
UP = "cat /proc/uptime"
BB = "/tmp/busybox-arm-softfloat"
BB_SHA = "98fb02116495550c10073f3b793ca84cdbafb65b1bba0ae3f76f3105f4f85572"
FILES = ("busybox-arm-softfloat", "wan2-dhcp.sh", "wan2-start.sh", "wan2.sh",
         "wan2-firewall.sh", "wan2-diagnostics.sh")
DHCP = ("cat /tmp/wan2-lease.state", "cat /tmp/wan2-udhcpc.pid", "cat /tmp/wan2-dhcp.log")
# Previously verified read-only snapshot of the firmware's internal DHCP client.
OEM_DHCP = "sidbg 1 dhcp4c all"
CANDIDATE_DIR = "/tmp/wan2-reviewed"
CANDIDATE_DHCP = tuple("cat " + CANDIDATE_DIR + "/" + name
                       for name in ("lease.state", "lease.pending", "udhcpc.pid", "client.owner", "generation", "dhcp.log"))
TOPOLOGY = ("ip link show", "ip -4 addr show", "brctl show", "ip rule show",
            "cat /proc/net/wan_bridge/wb_config", "cat /proc/net/wan_bridge/wb_fdb")
ROUTES = tuple("ip route show table " + t for t in ("main", "10", "11", "12", "102", "252", "all"))
FIREWALL = ("iptables -t filter -S", "iptables -t nat -S", "iptables -t mangle -S",
            "iptables -t filter -L -n -v", "ip6tables -t filter -S", "ebtables -L --Lc")
SYSCTL = tuple(f"cat /proc/sys/net/ipv4/conf/{dev}/{param}"
               for dev in ("all", "default", "nbif1", "nbif2", "br_wan2")
               for param in ("rp_filter", "arp_filter", "arp_ignore", "arp_announce")) + (
    "cat /proc/sys/net/ipv4/ip_forward", "cat /proc/sys/net/bridge/bridge-nf-call-iptables",
    "cat /proc/sys/net/bridge/bridge-nf-call-ip6tables", "cat /proc/sys/net/ipv6/conf/br_wan2/disable_ipv6")
FFE = tuple("cat /proc/ffe/" + name for name in
            ("ffe_enable", "l2_enable", "l3_enable", "local_enable", "hff_enable", "l2_entry_cnt", "l3_entry_cnt"))
KERNEL = "dmesg | grep -E 'br_dev_setup|br_wan2|wan_bridge' | tail -n 30"
STORAGE = ("cat /proc/mtd", "df -h", "mount", "ls -ld /ctcap /userconfig /etc/rcS.d")
MACS = tuple("cat /sys/class/net/" + dev + "/address" for dev in ("br0", "nbif1", "nbif2", "br_wan2"))
BASELINE = (BOOT, UP, "id", "uname -a", "uptime", *TOPOLOGY, OEM_DHCP, *DHCP, *CANDIDATE_DHCP, "ip -6 addr show",
            *ROUTES, "ip -6 rule show", "ip -6 route show table all", "cat /proc/net/wan_bridge/wb_status",
            *MACS, *FIREWALL, "cat /proc/net/ip6_tables_names", *SYSCTL, *FFE, KERNEL, *STORAGE)
KNOWN = frozenset(BASELINE) | {"ip6tables -t mangle -S", "ip6tables -t nat -S"}


def regular(path):
    """Only used with vetted direct children of /tmp, including fresh recovery inventories."""
    return (f"if [ -L {path} ]; then printf 'unsafe link\\n'; exit 65; fi\n"
            f"if [ ! -e {path} ]; then printf 'absent\\n'; exit 44; fi\n"
            f"if [ ! -f {path} ]; then printf 'not regular\\n'; exit 65; fi")


def compile_query(text):
    # Match literals before considering any parameter. Only fixed vetted pipes are accepted.
    if text in (*DHCP, *CANDIDATE_DHCP):
        path = text.split()[-1]
        parent_guard = f"[ ! -L {CANDIDATE_DIR} ] || exit 65\n" if text in CANDIDATE_DHCP else ""
        return parent_guard + regular(path) + "\n" + text
    if text in KNOWN:
        return text
    if re.fullmatch(r"ip (?:link|-4 addr) show dev [A-Za-z0-9_][A-Za-z0-9_.-]{0,14}", text):
        return text
    return None


def interface_ips(output):
    found = {}
    for block in re.split(r"(?m)(?=^\d+: )", output):
        header = re.match(r"\d+: ([\w.-]+)(?:@[^:]+)?:", block)
        addr = re.search(r"\binet ([0-9.]+)/\d+\b", block)
        if header and addr:
            found[header[1]] = str(ipaddress.IPv4Address(addr[1]))
    return found


def hash_query(name):
    if name not in FILES:
        raise ValueError("Unknown runtime file")
    path = "/tmp/" + name
    return (regular(path) + "\nif command -v sha256sum >/dev/null 2>&1; then sha256sum < " + path +
            "\nelse /bin/busybox sha256sum < " + path + "\nfi")


def reviewed_hash(name):
    if name not in ("wan2.sh", "wan2-dhcp.sh", "wan2-firewall.sh", "wan2-diagnostics.sh"):
        raise ValueError("Unknown candidate filename")
    path = "/tmp/wan2-reviewed/" + name
    return ("[ ! -L /tmp/wan2-reviewed ] || exit 65\n" + regular(path) +
            "\nif command -v sha256sum >/dev/null 2>&1; then sha256sum < " + path +
            "\nelse /bin/busybox sha256sum < " + path + "\nfi")


def source_probes(address_text, bb_ok):
    ip = str(ipaddress.IPv4Address(address_text))
    return (f"ip route get 1.1.1.1 from {ip}",
            f"{BB + ' ' if bb_ok else ''}ping -I {ip} -c 3 -W 3 1.1.1.1")


def pid_query(pid, *, candidate=False, canonical=False):
    if not re.fullmatch(r"[1-9][0-9]{0,7}", str(pid)):
        raise ValueError("Invalid DHCP pid")
    path = "/proc/" + str(pid)
    arguments = [BB, "udhcpc", "-i", "br_wan2", "-f", "-v"]
    if candidate:
        directory = CANDIDATE_DIR
        if canonical:
            directory = "/var" + directory
            arguments[0] = "/var" + BB
        arguments += ["-O", "121", "-O", "249", "-p", directory + "/udhcpc.pid", "-s", directory + "/wan2-dhcp.sh"]
    else:
        arguments += ["-p", "/tmp/wan2-udhcpc.pid", "-s", "/tmp/wan2-dhcp.sh"]
    # Validate full NUL-delimited argv inside the router before returning it.
    conditions = "\n".join(f'[ "${{{i}}}" = "{arg}" ] || exit 65' for i, arg in enumerate(arguments, 1))
    expected = f'[ "$#" = {len(arguments)} ] || exit 65\n{conditions}\nprintf "%s\\n" "$@"'
    return (f"cat {path}/stat || exit 44\n"
            f"/bin/busybox xargs -0 /bin/sh -c '{expected}' nx1t-argv < {path}/cmdline || exit 65\n"
            f"cat {path}/stat")


def socket_owners(tool):
    # ls emits one directory header per PID. Keep only socket symlinks at source.
    return (tool + r"""ls -ln /proc/[0-9]*/fd 2>/dev/null | """ + tool + r"""awk '
        /^\/proc\/[0-9]+\/fd:$/ { split($1,a,"/"); pid=a[3]; next }
        $NF ~ /^socket:\[[0-9]+\]$/ && pid ~ /^[0-9]+$/ {print pid,$NF}'
for p in /proc/[0-9]*; do
    [ -r "$p/comm" ] || continue
    IFS= read -r name < "$p/comm" 2>/dev/null || continue
    printf 'comm %s %s\n' "${p##*/}" "$name"
done
exit 0""")


def listeners(queries):
    names, owners = {}, {}
    for line in queries["socket.owners"]["output"].splitlines():
        comm = re.fullmatch(r"comm (\d+) (.+)", line)
        sock = re.fullmatch(r"(\d+) socket:\[(\d+)\]", line)
        if comm:
            names[comm[1]] = comm[2]
        if sock:
            owners.setdefault(sock[2], set()).add(sock[1])
    result = []
    for proto in ("tcp", "tcp6", "udp", "udp6"):
        for line in queries["cat /proc/net/" + proto]["output"].splitlines():
            fields = line.split()
            if len(fields) < 10 or not fields[0].rstrip(":").isdigit():
                continue
            if (proto.startswith("tcp") and fields[3] != "0A") or (proto.startswith("udp") and int(fields[2].split(":")[1], 16)):
                continue
            addr, port = fields[1].split(":")
            packed = b"".join(bytes.fromhex(addr[i:i+8])[::-1] for i in range(0, len(addr), 8))
            ip = socket.inet_ntop(socket.AF_INET6 if proto.endswith("6") else socket.AF_INET, packed)
            inode = fields[9]
            result.append({"proto": proto, "ip": ip, "port": int(port, 16), "inode": inode,
                           "owners": [p + "/" + names.get(p, "?") for p in sorted(owners.get(inode, ()))]})
    return result
