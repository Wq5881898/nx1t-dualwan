"""Local-only lifecycle/lease regression. All routing and bridge commands are fixtures."""
import ast
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import time
import unittest

ROOT = Path(__file__).resolve().parents[1]
SH = Path("C:/Program Files/Git/usr/bin/sh.exe") if os.name == "nt" else Path("/bin/sh")
ORIGINAL = ROOT / "tests" / "private-fixtures" / "run_all_checks.py"
A, G = "198.51.100.25", "198.51.100.1"


def posix(path):
    p = Path(path).resolve().as_posix()
    return "/" + p[0].lower() + p[2:] if os.name == "nt" else p


IP = r"""#!/bin/sh
set -eu
cd "$MODEL"
printf '%s\n' "$*" >> requests
[ ! -f fail ] || [ "$(cat fail)" != "$*" ] || exit 2
remove() { awk -v needle="$2" '$0!=needle' "$1" > "$1.new"; mv "$1.new" "$1"; }
case "$*" in
    '-4 addr show')
        cat other-addr
        echo '10: br_wan2: <UP> mtu 1500'
        cat addr ;;
    'rule show') cat rules ;;
    'route show table 102') cat routes ;;
    'route get '*)
        if grep -q '^default' routes; then echo '1.1.1.1 dev br_wan2'; else exit 2; fi ;;
    'rule add '*|'rule del '*)
        pref=$4; src=${6%/32}; shift 6
        spec="$pref: from $src $*"
        case "$(tail -n 1 requests)" in
            'rule add '*) printf '%s\n' "$spec" >> rules ;;
            *) grep -Fxq "$spec" rules || exit 2; remove rules "$spec" ;;
        esac ;;
    'addr add '*)
        printf '    inet %s scope global %s\n' "$3" "$7" >> addr ;;
    'addr del '*)
        spec=$(grep -F "inet $3 " addr) || exit 2
        remove addr "$spec" ;;
    'route add '*|'route del '*)
        verb=$2; dest=${3%/32}; shift 3
        spec="$dest $*"; spec=${spec% table 102}
        if [ "$verb" = add ]; then
            grep -q "^$dest " routes && exit 2
            printf '%s\n' "$spec" >> routes
        else
            [ "$dest" != default ] || spec="$spec onlink"
            grep -Fxq "$spec" routes || exit 2
            remove routes "$spec"
        fi ;;
    'link set dev nbif2 down'|'link set dev nbif2 up'|'link set dev br_wan2 up'|'link set dev br_wan2 down') ;;
    *) echo "unexpected fake ip $*" >&2; exit 99 ;;
esac
"""

SOFTBOX = r"""#!/bin/sh
set -eu
app=$1; shift
case "$app" in
 tr) exec tr "$@" ;;
 awk)
    # The manager records its own start time before the mock applet runs.
    # Supply that fixture's stat file here; all PID reads stay within MODEL.
    for arg do
      case "$arg" in "$MODEL"/proc/*/stat)
        if [ ! -f "$arg" ] && [ -f "$MODEL/launch-enabled" ]; then
            dir=${arg%/stat}; p=${dir##*/}; mkdir -p "$dir"
            printf '%s (owned mock) S 1 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 78421\n' "$p" > "$arg"
        fi ;;
      esac
    done
    exec awk "$@" ;;
 udhcpc)
    [ -f "$MODEL/launch-enabled" ] || exit 99
    p=$$; pdir="$MODEL/proc/$p"; mkdir -p "$pdir"
    echo busybox-mock > "$pdir/comm"
    printf '%s\000' "$0" udhcpc "$@" > "$pdir/cmdline"
    printf '%s\n' "$0" > "$pdir/exe"
    while [ "$#" -gt 0 ]; do
        case "$1" in -p) pidfile=$2; shift 2;; -s) hook=$2; shift 2;; *) shift;; esac
    done
    printf '%s\n' "$p" > "$pidfile"
    finish() { rm -f "$pdir/comm" "$pdir/cmdline" "$pdir/exe" "$pdir/stat"; rmdir "$pdir"; exit 0; }
    trap finish TERM INT
    trap 'interface=br_wan2 ip=198.51.100.25 router=198.51.100.1 "$hook" renew' USR1
    interface=br_wan2 ip=198.51.100.25 router=198.51.100.1 "$hook" bound || :
    while :; do sleep 0.1 & wait $! || :; done ;;
 *) exit 99 ;;
esac
"""

OEM = r"""#!/bin/sh
[ "$1" = flock ] || exit 99
shift
[ ! -f "$MODEL/lock-busy" ] || exit 1
if [ -x /usr/bin/flock ]; then exec /usr/bin/flock "$@"; fi
# Git for Windows has no flock applet. Its busy branch is tested by injection.
exit 0
"""


class LifecycleTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="wan2-mock-", dir=ROOT / "tests")
        self.addCleanup(self.temp.cleanup)
        self.d = Path(self.temp.name)
        self.rel = self.d / "release"
        self.rel.mkdir()
        self.bin = self.d / "bin"
        self.bin.mkdir()
        for name in ("wan2.sh", "wan2-dhcp.sh"):
            shutil.copy2(ROOT / "reviewed-scripts" / name, self.rel / name)
            (self.rel / name).chmod(0o700)
        self.write("bin/ip", IP)
        self.write("bin/brctl", "#!/bin/sh\nprintf 'brctl %s\\n' \"$*\" >> \"$MODEL/requests\"\nexit 99\n")
        self.write("bin/box", SOFTBOX)
        self.write("bin/oem", OEM)
        self.write("bin/readlink", '#!/bin/sh\ncase "$1" in "$MODEL"/proc/*/exe) cat "$1";; *) /usr/bin/readlink "$@";; esac\n')
        self.write("release/wan2-firewall.sh", '#!/bin/sh\necho "firewall $*" >> "$MODEL/requests"\n[ ! -f "$MODEL/fw-fail" ]\n')
        for name in ("addr", "routes", "rules", "requests"):
            self.write(name, "")
        self.write("other-addr", "1: nbif1: <UP>\n    inet 10.0.0.59/24 scope global nbif1\n")
        self.write("proc/net/wan_bridge/wb_fdb", "02:11:22:33:44:55 0 nbif1 1\n")
        self.write("proc/net/wan_bridge/wb_config", "IF Name: nbif2\nIF Attr: Bridge port\n")
        self.write("proc/sys/kernel/random/uuid", "9d3bb040-7cb2-4514-931a-e64337580401\n")
        self.write("sys/nbif1/address", "02:11:22:33:44:55\n")
        self.write("sys/br_wan2/address", "00:d0:d0:00:00:06\n")
        for n in ("sys/nbif2", "sys/br_wan2/bridge", "sys/br_wan2/brif/nbif2"):
            (self.d / n).mkdir(parents=True)
        for dev in ("br_wan2", "nbif2"):
            self.write("proc/sys/net/ipv6/conf/" + dev + "/disable_ipv6", "0\n")
        self.env = dict(os.environ, MODEL=posix(self.d), WAN2_BB=posix(self.bin / "box"),
                        WAN2_OEM_BB=posix(self.bin / "oem"), WAN2_PROC=posix(self.d / "proc"),
                        WAN2_SYS_NET=posix(self.d / "sys"), PATH=posix(self.bin) + ":/usr/bin:/bin",
                        WAN2_GENERATION="test-generation", interface="br_wan2", ip=A, router=G)
        self.write("release/generation", "test-generation\n")

    def write(self, name, content):
        p = self.d / name
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(content, encoding="utf-8", newline="\n")
        if name.startswith("bin/") or name.endswith(".sh"):
            p.chmod(0o700)

    def call(self, name, verb, good=True, **env):
        result = subprocess.run([str(SH), posix(self.rel / name), verb], env={**self.env, **env},
                                capture_output=True, text=True, timeout=35)
        self.assertEqual(result.returncode == 0, good, (verb, result.returncode, result.stdout, result.stderr))
        return result

    def cb(self, action, good=True, **env):
        return self.call("wan2-dhcp.sh", action, good, **env)

    def mgr(self, action, good=True, **env):
        return self.call("wan2.sh", action, good, **env)

    def trace(self):
        return (self.d / "requests").read_text().splitlines()

    def writes(self):
        return [s for s in self.trace() if len(s.split()) > 1 and s.split()[1] in ("add", "del", "replace", "set")]

    def test_bound_renew_option_precedence_and_change(self):
        opts = {"staticroutes": "0.0.0.0/0 198.51.100.254", "msstaticroutes": "0.0.0.0/0 198.51.100.9"}
        self.cb("bound", **opts)
        self.assertEqual((self.rel / "lease.state").read_text(), f"v3 {A} 198.51.100.254 102 19012\n")
        before = self.writes()
        self.assertIn("19013", before[0]); self.assertIn("prohibit", before[0])
        self.cb("renew", **opts)
        self.assertEqual(self.writes(), before)
        self.cb("renew", ip="203.0.113.55", router="203.0.113.1")
        self.cb("verify")
        for name in ("routes", "rules", "addr"):
            self.assertNotIn("198.51.100.", (self.d / name).read_text())

    def test_nak_leasefail_and_unsupported_classless(self):
        for action in ("nak", "leasefail", "deconfig", "invalid121"):
            self.cb("bound")
            if action == "invalid121":
                self.cb("renew", False, staticroutes="10.1.0.0/16 198.51.100.2 0.0.0.0/0 198.51.100.254")
            else:
                self.cb(action)
            self.assertFalse((self.rel / "lease.state").exists())
            self.assertTrue(all((self.d / n).read_text() == "" for n in ("routes", "rules", "addr")))
            self.assertEqual(self.writes()[-1], f"rule del pref 19013 from {A}/32 prohibit")

    def test_conflict_and_read_failure_are_not_vacancy(self):
        for name, text in (("routes", "default via 10.0.0.1 dev nbif1\n"), ("rules", "19012: from all lookup 11\n"),
                          ("rules", "19013: from all prohibit\n"), ("rules", "155: from all lookup 102\n"),
                          ("fail", "rule show"), ("fail", "route show table 102")):
            self.write(name, text)
            self.cb("preflight", False)
            self.assertFalse(self.writes())
            self.write(name, "")

    def test_duplicate_or_foreign_objects_are_never_deleted(self):
        self.cb("bound")
        before = self.writes()
        rules = (self.d / "rules").read_text()
        self.write("rules", rules + rules.splitlines()[0] + "\n")
        self.cb("deconfig", False)
        self.assertEqual(self.writes(), before)
        self.write("rules", rules)
        self.write("addr", f"    inet {A}/32 scope global br_wan2\n")
        self.cb("deconfig", False)
        self.assertEqual(self.writes(), before)

    def test_m10_corrupt_cases_and_table12_handover(self):
        values = [("", ""), ("legacy", f"{A} {G}\n"), ("wrong-table", f"v3 {A} {G} 11 20007\n"),
                  ("hidden-third-line", f"v3 {A} {G} 102 19012\n\nextra\n"),
                  ("noncanonical", f"v3 010.0.1.1 {G} 102 19012\n")]
        # Import the original seven M10 input vectors as DATA without running its
        # normalizer, cleanup procedures, or any external project's Python code.
        if ORIGINAL.is_file():
            tree = ast.parse(ORIGINAL.read_text(encoding="utf-8-sig"))
            cases = next(n.value for n in ast.walk(tree) if isinstance(n, ast.Assign) and
                         any(isinstance(t, ast.Name) and t.id == "bad_cases" for t in n.targets))
            values.extend(ast.literal_eval(cases))
        for label, val in values:
            with self.subTest(label=label):
                self.write("release/lease.state", val)
                self.write("release/generation", "test-generation\n")
                self.cb("deconfig", False)
                self.mgr("stop", False)
                self.assertFalse(self.writes())

    def test_partial_failure_and_failed_final_commit(self):
        self.write("fail", f"route add default via {G} dev br_wan2 proto 242 onlink table 102")
        self.cb("bound", False)
        self.assertFalse((self.rel / "lease.pending").exists())
        self.assertFalse((self.rel / "lease.state").exists())
        self.assertTrue(all((self.d / n).read_text() == "" for n in ("routes", "rules", "addr")))
        self.write("fail", "")
        self.write("bin/mv", '#!/bin/sh\ncase "$1" in */lease.pending) exit 2;; esac\nexec /usr/bin/mv "$@"\n')
        self.cb("bound", False)
        self.assertFalse((self.rel / "lease.state").exists())
        self.assertTrue(all((self.d / n).read_text() == "" for n in ("routes", "rules", "addr")))

    def test_pending_stop_fence_and_source_collision(self):
        self.write("release/lease.pending", "partially written\n")
        self.cb("renew", False); self.assertFalse(self.writes())
        (self.rel / "lease.pending").unlink()
        self.cb("pause"); self.cb("bound", False); self.assertFalse(self.writes())
        self.cb("activate")
        self.cb("bound", False, WAN2_GENERATION="stale-token")
        self.cb("bound", False, ip="10.0.0.59")
        self.assertFalse(self.writes())

    def test_drift_falls_to_guard_and_stop_reconciles(self):
        self.cb("bound")
        self.write("routes", (self.d / "routes").read_text().splitlines()[0] + "\n")
        self.cb("verify", False)
        self.assertIn("prohibit", (self.d / "rules").read_text())
        self.cb("cleanup")
        self.assertFalse((self.rel / "lease.state").exists())

    def test_failed_undo_retains_intent_for_inspection(self):
        self.cb("bound")
        self.write("fail", f"route del default via {G} dev br_wan2 proto 242 table 102")
        self.cb("deconfig", False)
        self.assertTrue((self.rel / "lease.pending").exists())
        before = self.writes()
        self.cb("deconfig", False)
        self.assertEqual(self.writes(), before)

    def test_foreign_pid_legacy_orphan_and_scope(self):
        self.write("proc/2000000123/comm", "busybox-arm-sof\n")
        (self.d / "proc/2000000123/cmdline").write_bytes(b"/tmp/busybox-arm-softfloat\0udhcpc\0-i\0br_wan2\0-s\0/tmp/wan2-dhcp.sh\0")
        self.mgr("start", False); self.mgr("stop", False)
        self.assertFalse(self.writes()); self.assertNotIn("firewall apply", self.trace())
        self.write("release/client.owner", "2000000123 78421\n")
        self.write("proc/2000000123/stat", "2000000123 (foreign) S " + "0 " * 18 + "78422\n")
        self.mgr("renew", False)
        self.cb("bound", False, WAN2_BR="br0")
        self.cb("bound", False, WAN2_TABLE="11")
        self.mgr("start", False, WAN2_REQUIRE_FW="0")
        self.assertFalse(self.writes())

    def test_port_fdb_firewall_and_lifecycle_lock(self):
        (self.rel / "generation").unlink()
        self.write("lock-busy", "")
        self.mgr("start", False)
        (self.d / "lock-busy").unlink()
        self.write("fw-fail", "")
        self.mgr("start", False)
        self.assertNotIn("link set dev nbif2 up", self.trace())
        (self.d / "fw-fail").unlink()
        self.write("proc/net/wan_bridge/wb_config", "IF Name: nbif2\nIF Attr: Route port\n")
        self.mgr("start", False)
        self.assertNotIn("link set dev nbif2 up", self.trace())
        self.write("proc/net/wan_bridge/wb_fdb", "")
        self.write("requests", "")
        self.mgr("start", False)
        self.assertNotIn("firewall apply", self.trace())

    @unittest.skipIf(os.name == "nt", "Run in WSL Linux for reliable child POSIX signals and flock.")
    def test_process_lifecycle_in_isolated_fixture(self):
        (self.rel / "generation").unlink()
        self.write("launch-enabled", "")
        try:
            self.mgr("start")
            first = (self.rel / "client.owner").read_text()
            self.mgr("status"); self.mgr("start")
            self.assertEqual(first, (self.rel / "client.owner").read_text())
            self.mgr("renew")
            self.mgr("restart")
            self.assertNotEqual(first, (self.rel / "client.owner").read_text())
            self.assertLess(self.trace().index("firewall apply"), self.trace().index("link set dev nbif2 up"))
        finally:
            self.mgr("stop")
        self.assertTrue(all((self.d / n).read_text() == "" for n in ("routes", "rules", "addr")))
        self.assertTrue((self.d / "sys/br_wan2/brif/nbif2").is_dir())


if __name__ == "__main__":
    unittest.main()
