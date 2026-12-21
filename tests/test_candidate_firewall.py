"""Execute reviewed shell code against local xtables and proc/sys fixtures only."""
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[1]
FW = ROOT / "reviewed-scripts/wan2-firewall.sh"
DIAG = ROOT / "reviewed-scripts/wan2-diagnostics.sh"
BASH = Path("C:/Program Files/Git/usr/bin/bash.exe") if os.name == "nt" else Path(shutil.which("bash"))

# Shell functions intercept all network utilities, including in command substitutions.
# Files preserve the kernel-like state across subshells. The mock refuses writes
# outside the allowed tables, scoped built-in hooks and private project chains.
MOCK = r"""
mockbb() {
    local app=$1
    shift
    case "$app" in
        awk|tr) command "$app" "$@" ;;
        netstat) [ "$*" = -lntu ] && printf 'mock listeners\n' ;;
        *) return 92 ;;
    esac
}
mockflock() { [[ "$*" == 'flock -n 9' || "$*" == 'flock -n 8' ]] && [[ "$*" != "${BUSY_FD:-none}" ]]; }
ip() { case "$*" in *show*) printf 'mock ip show\n' ;; *) return 93 ;; esac; }
ebtables() { [[ "$*" == '-L --Lc' ]]; }
brctl() { [[ "$*" == show ]]; }
dmesg() { [[ $# == 0 ]] && printf 'old\nbr_dev_setup not br0, dev is br_wan2\n'; }
uname() { printf 'mock Linux\n'; }
uptime() { printf 'mock uptime\n'; }
xt4() { xtmock 4 "$@"; }
xt6() { xtmock 6 "$@"; }
xtmock() {
    local f=$1 tab=$3 op=$4 chain=${5:-} args file d rule path x found parent
    [[ "$2" == -t ]] || return 93
    shift 4
    [[ $# == 0 ]] || shift
    d="$TABLES/$f-$tab"
    [[ -d "$d" ]] || return 92
    if [[ "$op $chain $*" == '-L -n -v' ]]; then
        printf 'mock filter counters\n'
        return 0
    fi
    if [[ "$op" == -S ]]; then
        if [[ -n "$chain" ]]; then files=("$d/$chain"); else files=("$d"/*); fi
        for file in "${files[@]}"; do
            [[ -f "$file" ]] || return 1
            x=${file##*/}
            case "$x" in INPUT|OUTPUT|FORWARD|PREROUTING|POSTROUTING) printf -- '-P %s ACCEPT\n' "$x" ;; *) printf -- '-N %s\n' "$x" ;; esac
            while IFS= read -r rule; do
                # Kernel printer may materialize protocol match modules.
                rule=${rule/-p udp --/-p udp -m udp --}
                rule=${rule/-p tcp --/-p tcp -m tcp --}
                rule=${rule/-p icmp --/-p icmp -m icmp --}
                printf -- '-A %s %s\n' "$x" "$rule"
            done < "$file"
        done
        return 0
    fi
    if [[ "$op" == -I ]]; then [[ "$1" == 1 ]] || return 94; shift; fi
    args="$*"
    if [[ -n "${FAIL_OP:-}" && "$f $tab $op $chain $args" == "$FAIL_OP" ]]; then return 4; fi
    if [[ "$chain" != NXW2_* ]]; then
        [[ "$op" == -I || "$op" == -D ]] || return 95
        [[ "$args" == '-i br_wan2 -j NXW2_'* || "$args" == '-o br_wan2 -j NXW2_'* ]] || return 96
    fi
    printf '%s %s %s %s %s\n' "$f" "$tab" "$op" "$chain" "$args" >> "$TABLES/events"
    path="$d/$chain"
    case "$op" in
        -N) [[ ! -e "$path" ]] || return 1; : > "$path" ;;
        -A) [[ -f "$path" ]] || return 1; printf '%s\n' "$args" >> "$path" ;;
        -I|-D)
            [[ -f "$path" ]] || return 1
            local -a before=()
            mapfile -t before < "$path"
            found=0
            {
                if [[ "$op" == -I ]]; then printf '%s\n' "$args"; fi
                for rule in "${before[@]}"; do
                    if [[ "$op" == -D && "$found" == 0 && "$rule" == "$args" ]]; then found=1
                    else printf '%s\n' "$rule"; fi
                done
            } > "$path"
            [[ "$op" == -I || "$found" == 1 ]] || return 1 ;;
        *) return 97 ;;
    esac
}
source "$CANDIDATE"
"""


class FirewallCandidate(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="fw-mock-", dir=ROOT / "tests")
        self.addCleanup(self.tmp.cleanup)
        self.base = Path(self.tmp.name)
        self.sys = self.base / "sys"
        self.proc = self.base / "proc"
        self.tables = self.base / "tables"
        self.stage = self.base / "wan2-reviewed"
        self.stage.mkdir()
        for iface, flags in (("br0", "0x1003"), ("nbif1", "0x1003"), ("br_wan2", "0x1003"), ("nbif2", "0x1003")):
            self.write(self.sys / iface / "flags", flags)
        (self.sys / "br_wan2/brif/nbif2").mkdir(parents=True)
        self.write(self.proc / "1/stat", "1")
        self.write(self.proc / "1/comm", "init")
        self.write(self.proc / "meminfo", "MemFree: 200")
        for prop in ("bridge-nf-call-iptables", "bridge-nf-call-ip6tables"):
            self.write(self.proc / "sys/net/bridge" / prop, "1")
        for family in ("4-filter", "6-filter", "4-mangle", "4-nat"):
            parents = ("INPUT", "FORWARD", "OUTPUT") if family.endswith("filter") else ("PREROUTING", "POSTROUTING")
            for parent in parents:
                self.write(self.tables / family / parent, "-p udp -m udp --dport 68 -j ACCEPT")
        self.env = dict(os.environ, WAN2_SYS_NET=self.sys.as_posix(), WAN2_PROC=self.proc.as_posix(),
                        WAN2_DIR=self.stage.as_posix(), WAN2_TMP=self.base.as_posix(), TABLES=self.tables.as_posix(),
                        WAN2_IPTABLES="xt4", WAN2_IP6TABLES="xt6", WAN2_OEM_BB="mockflock", WAN2_BB="mockbb",
                        PATH="/usr/bin:/bin")

    @staticmethod
    def write(path, content):
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes((content + "\n").encode())

    def invoke(self, *args, script=FW, ok=True, **env):
        result = subprocess.run([str(BASH), "--noprofile", "--norc", "-c", MOCK, "test", *args],
                                env=dict(self.env, CANDIDATE=script.as_posix(), **env),
                                cwd=self.base, capture_output=True, text=True, timeout=180)
        self.assertEqual(result.returncode == 0, ok, (result.returncode, result.stdout[-800:], result.stderr[-800:]))
        return result

    def test_apply_status_idempotence_and_vendor_refresh(self):
        self.invoke("apply")
        events = self.tables / "events"
        first = events.read_bytes()
        self.invoke("status")
        self.invoke("apply")
        self.assertEqual(events.read_bytes(), first)
        for parent, direction in (("PREROUTING", "-i"), ("POSTROUTING", "-o")):
            self.assertEqual((self.tables / "4-mangle" / parent).read_text().splitlines()[0],
                             f"{direction} br_wan2 -j NXW2_SKIP_1")
        fwd6 = (self.tables / "6-filter/FORWARD").read_text().splitlines()
        self.assertEqual(fwd6[:2], ["-i br_wan2 -j NXW2_V6_1", "-o br_wan2 -j NXW2_V6_1"])
        target = self.tables / "4-filter/INPUT"
        original = target.read_text()
        target.write_bytes(b"-p tcp --dport 23 -j ACCEPT\n" + original.encode())
        self.invoke("status", ok=False)
        self.invoke("apply")
        self.assertEqual(target.read_text().splitlines()[:2],
                         ["-i br_wan2 -j NXW2_IN4_1", "-p tcp --dport 23 -j ACCEPT"])
        self.invoke("remove", ok=False)
        self.invoke("remove", ok=False, BUSY_FD="flock -n 8")

    def test_interrupted_build_retains_quarantine_and_resumes_prefix(self):
        self.invoke("apply", ok=False, FAIL_OP="4 filter -A NXW2_IN4_1 -p tcp --dport 1:1023 -j DROP")
        for fam in (4, 6):
            for chain in ("INPUT", "OUTPUT", "FORWARD"):
                self.assertIn("NXW2_HOLD_1", (self.tables / f"{fam}-filter" / chain).read_text().splitlines()[0])
        self.invoke("status", ok=False)
        self.invoke("apply")
        self.invoke("status")
        in4 = self.tables / "4-filter/NXW2_IN4_1"
        old = in4.read_bytes()
        in4.write_bytes(b"-j ACCEPT\n" + old)
        self.invoke("status", ok=False)
        self.invoke("apply", ok=False)
        self.assertEqual(in4.read_bytes(), b"-j ACCEPT\n" + old)
        self.assertIn("NXW2_HOLD_1", (self.tables / "4-filter/INPUT").read_text().splitlines()[0])

    def test_collision_foreign_reference_and_topology(self):
        self.write(self.tables / "4-filter/NXW2_HOLD_1", "-j DROP")
        self.invoke("apply", ok=False)
        self.assertFalse((self.tables / "events").exists())
        (self.tables / "4-filter/NXW2_HOLD_1").unlink()
        self.write(self.tables / "4-filter/INPUT", "-i br0 -j NXW2_IN4_1")
        self.invoke("apply", ok=False)
        self.assertFalse((self.tables / "events").exists())
        self.write(self.tables / "4-filter/INPUT", "-p tcp --dport 23 -j ACCEPT")
        (self.sys / "br_wan2/brif/eth1").mkdir()
        self.invoke("apply", ok=False)
        self.invoke("apply", ok=False, WAN2_BR="br0")
        self.assertFalse((self.tables / "events").exists())

    def test_failed_skip_and_explicit_option_transition_offline(self):
        self.invoke("apply", ok=False, FAIL_OP="4 mangle -A NXW2_SKIP_1 -j FFESKIP --set-ffeskip 1")
        self.assertIn("NXW2_HOLD_1", (self.tables / "6-filter/INPUT").read_text().splitlines()[0])
        self.invoke("apply", WAN2_FFESKIP="0", WAN2_ALLOW_ICMP_PING="1")
        self.invoke("status", WAN2_FFESKIP="0", WAN2_ALLOW_ICMP_PING="1")
        self.invoke("status", ok=False)
        for iface in ("br_wan2", "nbif2"):
            self.write(self.sys / iface / "flags", "0x1002")
        self.invoke("remove")
        for family in ("4-filter", "6-filter", "4-mangle"):
            for path in (self.tables / family).iterdir():
                if not path.name.startswith("NXW2_"):
                    self.assertEqual(path.read_text().strip(), "-p udp -m udp --dport 68 -j ACCEPT")

    def test_diagnostic_pid_and_required_failure(self):
        self.write(self.base / "wan2-udhcpc.pid", "../1")
        result = self.invoke(script=DIAG, ok=False)
        self.assertIn("[invalid PID]", result.stdout)
        self.assertIn("mock listeners", result.stdout)
        self.assertNotIn("netstat -lntup", result.stdout)
        self.assertFalse((self.tables / "events").exists())
        self.write(self.base / "wan2-udhcpc.pid", "42")
        cmdline = self.proc / "42/cmdline"
        cmdline.parent.mkdir()
        cmdline.write_bytes(b"/tmp/busybox-arm-softfloat\0udhcpc\0-i\0br_wan2\0-s\0/tmp/wan2-dhcp.sh\0")
        result = self.invoke(script=DIAG)
        self.assertIn("udhcpc interface=br_wan2 callback=/tmp/wan2-dhcp.sh", result.stdout)
        cmdline.write_bytes(b"/bin/other\0--secret\0SENSITIVE_MARKER\0")
        result = self.invoke(script=DIAG, ok=False)
        self.assertNotIn("SENSITIVE_MARKER", result.stdout + result.stderr)


if __name__ == "__main__":
    unittest.main()
