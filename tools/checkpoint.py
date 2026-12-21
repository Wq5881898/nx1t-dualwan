"""Laptop-owned evidence, crash-safe checkpoints and read-only task reconciliation."""

from datetime import datetime, timezone
from contextlib import asynccontextmanager
import hashlib
from ipaddress import IPv4Address, IPv4Network
import json
import math
import os
from pathlib import Path
import re
import secrets
import socket
import tempfile

import observations as obs
from router_session import ControlError, HOST, ROOT, utc
from router_transfer import device_write_lock, download, stable_state

CKDIR = ROOT / "checkpoints"
ID = re.compile(r"[0-9]{8}T[0-9]{6}\.[0-9]{6}Z-[0-9a-f]{10}")
RELEASE = "nx1t-routed-baseline-v1"
DISCOVER = r"""for f in /tmp/wan2*.pcap /tmp/routerctl*.pcap /tmp/wan2*.pcapng /tmp/wan2-*.log /tmp/wan2-diag*.txt /tmp/diag-*.txt; do
    [ -f "$f" ] && [ ! -L "$f" ] && printf '%s\n' "$f"
done
if [ -d /tmp/wan2-reviewed ] && [ ! -L /tmp/wan2-reviewed ]; then
    for f in /tmp/wan2-reviewed/dhcp.log /tmp/wan2-reviewed/*.pcap /tmp/wan2-reviewed/diag-*.txt; do
        [ -f "$f" ] && [ ! -L "$f" ] && printf '%s\n' "$f"
    done
fi
exit 0"""


def canonical(data):
    return json.dumps(data, ensure_ascii=False, sort_keys=True, separators=(",", ":"), allow_nan=False).encode("utf-8")


def publish(path, content):
    """Publish a fully flushed, immutable file on the same NTFS volume."""
    path.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile(dir=path.parent, prefix=".pending-", delete=False) as file:
        temp = Path(file.name)
        try:
            file.write(content)
            file.flush()
            os.fsync(file.fileno())
            file.close()
            os.link(temp, path)
        finally:
            file.close()
            temp.unlink(missing_ok=True)


def save(doc, directory=None):
    if not ID.fullmatch(doc["id"]):
        raise ControlError("Invalid checkpoint id.")
    envelope = {"schema": "nx1t-checkpoint/1", "sha256": hashlib.sha256(canonical(doc)).hexdigest(), "data": doc}
    path = (directory or CKDIR) / (doc["id"] + ".json")
    publish(path, json.dumps(envelope, ensure_ascii=False, indent=2).encode("utf-8"))
    return path


def read(identifier, directory=None):
    if not ID.fullmatch(identifier):
        raise ControlError("Invalid checkpoint identifier.")
    path = (directory or CKDIR) / (identifier + ".json")
    try:
        envelope = json.loads(path.read_bytes())
        doc = envelope["data"]
        if (envelope["schema"] != "nx1t-checkpoint/1" or doc["id"] != identifier or
                not isinstance(doc["queries"], dict) or not isinstance(doc["complete"], bool) or
                envelope["sha256"] != hashlib.sha256(canonical(doc)).hexdigest()):
            raise ValueError("format, identity or SHA256 mismatch")
    except (ValueError, KeyError, TypeError, OSError) as exc:
        raise ControlError(f"Unreadable checkpoint {path}: {exc}") from exc
    return doc


def host_route():
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.connect((HOST, 23))
            source = sock.getsockname()[0]
        return {"source": source, "management_route": IPv4Address(source) in IPv4Network("192.168.2.0/24")}
    except OSError as exc:
        return {"management_route": False, "error": str(exc)}


def management_failure(stage):
    info = host_route()
    if not info["management_route"]:
        return {**info, "classification": "wlan_or_management_route_unavailable", "stage": stage}
    for port in (23, 80):
        try:
            with socket.create_connection((HOST, port), timeout=1.5):
                info[str(port)] = "tcp_open"
        except OSError as exc:
            info[str(port)] = type(exc).__name__
    if info["23"] == "tcp_open":
        kind = "telnet_transport_available_check_auth_or_shell"
    elif info["80"] == "tcp_open":
        kind = "management_http_reachable_telnet_unavailable_check_enablement"
    else:
        kind = "management_endpoint_unreachable_reboot_unconfirmed"
    return {**info, "classification": kind, "stage": stage}


def resume_state(directory=None, logs=None):
    directory, logs = directory or CKDIR, logs or ROOT / "logs"
    valid, corrupt, pending, unknown, open_operations, reconciled = [], [], [], [], [], []
    for path in sorted(directory.glob("*.json"), reverse=True):
        try:
            doc = read(path.stem, directory)
            valid.append((doc["id"], doc["complete"], doc.get("stable_reference") is True))
        except ControlError as exc:
            corrupt.append(str(exc))
    receipts = {}
    for path in sorted((directory / "reconciliations").glob("*.json")):
        try:
            note = json.loads(path.read_bytes())
            journal = note["journal"]
            if Path(journal).name != journal or not journal.endswith(".jsonl"):
                raise ValueError("invalid journal name")
            if note["journal_sha256"] != hashlib.sha256((logs / journal).read_bytes()).hexdigest():
                raise ValueError("journal changed after reconciliation")
            if not read(note["observation"], directory)["complete"]:
                raise ValueError("observation incomplete")
            receipts[(journal, note["operation_id"])] = note
            reconciled.append(note)
        except (OSError, ControlError, TypeError, ValueError, KeyError) as exc:
            corrupt.append(f"{path}: {exc}")
    for path in sorted(logs.glob("*.jsonl")):
        intents, completed = {}, set()
        finished, action = False, None
        try:
            with path.open(encoding="utf-8") as lines:
                for line in lines:
                    row = json.loads(line)
                    typ = row["event"]
                    if typ == "run_start":
                        action = row.get("action")
                    elif typ == "run_end":
                        finished = True
                    elif typ == "command_start":
                        intents[row["command_id"]] = row
                    elif typ == "command_result" and isinstance(row.get("rc"), int):
                        completed.add(row["command_id"])
                    elif typ == "change_intent":
                        open_operations.append({"journal": str(path), "operation_id": row["operation_id"],
                                                "checkpoint_id": row.get("checkpoint_id"), "prepared_utc": row.get("utc"),
                                                "plan": row.get("plan")})
                    elif typ == "change_verified":
                        open_operations[:] = [v for v in open_operations
                                              if (v["journal"], v["operation_id"]) != (str(path), row["operation_id"])]
        except (ValueError, TypeError, KeyError, OSError) as exc:
            corrupt.append(f"{path}: {exc}")
        if not finished:
            pending.append({"journal": str(path), "action": action})
        for ident in intents.keys() - completed:
            row = intents[ident]
            unknown.append({"journal": str(path), "command_id": ident, "effect": row.get("effect", "unknown"),
                            "checkpoint_id": row.get("checkpoint_id"), "operation_id": row.get("operation_id"),
                            "command": row.get("command"), "outcome": "unknown"})
    for observed in (open_operations, unknown):
        for row in observed:
            receipt = receipts.get((Path(row["journal"]).name, row["operation_id"]))
            if receipt:
                row["reconciled_by"] = receipt["observation"]
    blocked = bool(corrupt or any("reconciled_by" not in x for x in open_operations) or
                   any(x["effect"] != "read" and "reconciled_by" not in x for x in unknown))
    if corrupt:
        advice = "Preserve the damaged evidence. Compare its digest with the independent journal before authorizing changes."
    elif blocked:
        advice = "Read a new checkpoint; inspect the listed commands and operation postconditions. Owner reconciliation required before writes."
    elif pending:
        advice = "The interrupted work has no unresolved write. Capture fresh observations, then restart the read-only stage."
    elif any(complete and stable for _, complete, stable in valid):
        advice = "A stable reference exists. Run recover --plan to compare a fresh boot, DHCP, WAN1 and WAN2 against it."
    else:
        advice = "Capture and verify a stable checkpoint before planning restoration."
    return {"latest": valid[0][0] if valid else None,
            "latest_stable": next((i for i, complete, stable in valid if complete and stable), None),
            "damaged": corrupt, "unfinished_runs": pending, "unknown_commands": unknown,
            "unverified_changes": open_operations, "owner_reconciliations": reconciled,
            "block_write": blocked, "next": advice}


def reconcile(operation, observation, confirmed, *, directory=None, logs=None,
              disposition="operator_verified_current_state_historical_outcome_unchanged"):
    """Record reconciliation without rewriting a prior outcome."""
    if not confirmed or not re.fullmatch(r"[a-f0-9]{24,28}", operation):
        raise ControlError("The exact operation ID and explicit review confirmation are required.")
    directory, logs = directory or CKDIR, logs or ROOT / "logs"
    with device_write_lock(logs):
        pending = [x for x in resume_state(directory, logs)["unverified_changes"]
                   if x["operation_id"] == operation and "reconciled_by" not in x]
        if len(pending) != 1:
            raise ControlError("Expected one unresolved operation with this ID.")
        item = pending[0]
        current = read(observation, directory)
        if not current["complete"] or not item["prepared_utc"] or current["utc"] <= item["prepared_utc"]:
            raise ControlError("A complete observation captured after the unresolved operation is required.")
        journal = Path(item["journal"])
        if disposition == "verified_no_write_prepared_or_sent":
            events = [json.loads(line) for line in journal.read_text(encoding="utf-8").splitlines()]
            if (not events or events[-1].get("event") != "run_end" or any(
                    row.get("operation_id") == operation and row.get("effect") == "write" for row in events)):
                raise ControlError("The completed journal does not prove this operation stopped before any write.")
        note = {"operation_id": operation, "observation": observation, "journal": journal.name, "utc": utc(),
                "journal_sha256": hashlib.sha256(journal.read_bytes()).hexdigest(),
                "disposition": disposition}
        path = directory / "reconciliations" / (operation + ".json")
        publish(path, json.dumps(note, indent=2).encode("utf-8"))
    return path


def duration(value):
    try:
        number = float(value.split()[0])
        return number if math.isfinite(number) and number >= 0 else None
    except (ValueError, IndexError):
        return None


async def capture(session, experiment, stage, plan, rollback, *, artifacts=(), directory=None):
    from recovery import build_plan, guard_queries, STABLE
    key = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S.%fZ-") + secrets.token_hex(5)
    directory = directory or CKDIR
    dest = directory / "artifacts" / key
    redact = session.credentials.redact
    journal = session.journal
    queries = {}
    doc = {"id": key, "experiment": redact(experiment), "stage": redact(stage), "utc": utc(),
           "device": HOST, "source": session.local_ip, "journal": str(journal.path),
           "operation_plan": redact(plan), "rollback": redact(rollback), "stable_profile": RELEASE,
           "queries": queries, "artifacts": [], "artifact_errors": [], "complete": False, "stable_reference": False}
    journal.event("checkpoint_begin", checkpoint_id=key, experiment=doc["experiment"], stage=doc["stage"])

    async def take(label, script=None):
        result = await session._operation(script, effect="read") if script else await session.command(label)
        data = {"rc": result.rc, "output": redact(result.output), "utc": utc()}
        queries[label] = data
        return data

    def out(key):
        row = queries.get(key, {})
        return row.get("output", "") if row.get("rc") == 0 else ""

    try:
        for command in obs.BASELINE:
            data = await take(command)
            if command == "cat /tmp/wan2-dhcp.log" and data["rc"] == 0:
                path = dest / "wan2-dhcp.console.txt"
                body = data["output"].encode("utf-8")
                publish(path, body)
                doc["artifacts"].append({"remote": "/tmp/wan2-dhcp.log", "path": str(path),
                                         "mode": "redacted-terminal-text", "sha256": hashlib.sha256(body).hexdigest()})
            if command == obs.CANDIDATE_DHCP[-1]:
                listed = await take("artifact.inventory", DISCOVER)
                files = set(artifacts) | set(listed["output"].splitlines() if listed["rc"] == 0 else ())
                for remote in sorted(files):
                    if len(files) > 64:
                        raise ControlError("Artifact inventory exceeds 64 files; preserve a bounded capture.")
                    from router_transfer import remote_path
                    remote_path(remote, upload=False)
                    path = dest / (remote.strip("/").replace("/", "__"))
                    try:
                        size, sha = await download(session, remote, path)
                    except ControlError as exc:
                        if not session.verified:
                            raise
                        doc["artifact_errors"].append({"remote": remote, "error": redact(str(exc))})
                        if remote in artifacts:
                            raise
                        continue
                    doc["artifacts"].append({"remote": remote, "mode": "byte-exact", "path": str(path),
                                             "size": size, "sha256": sha})
        for table in ("nat", "mangle"):
            if table in out("cat /proc/net/ip6_tables_names").split():
                await take(f"ip6tables -t {table} -S")
        for name in obs.FILES:
            await take("hash:/tmp/" + name, obs.hash_query(name))
        for name in ("wan2.sh", "wan2-dhcp.sh", "wan2-firewall.sh", "wan2-diagnostics.sh"):
            await take("hash:/tmp/wan2-reviewed/" + name, obs.reviewed_hash(name))
        bb_ok = out("hash:" + obs.BB).split()[:1] == [obs.BB_SHA]
        tool = obs.BB + " " if bb_ok else "/bin/busybox "
        command = tool + "netstat -lntu"
        await take(command, command)
        for proto in ("tcp", "tcp6", "udp", "udp6"):
            command = "cat /proc/net/" + proto
            await take(command, command)
        await take("socket.owners", obs.socket_owners(tool))
        doc["listeners"] = obs.listeners(queries)
        for label, script in guard_queries():
            await take(label, script)
        pid = out("cat /tmp/wan2-udhcpc.pid").strip()
        if pid.isdigit() and re.search(rf"(?m)^{re.escape(pid)} [0-9]+ stable$", out("recovery.clients")):
            await take(f"dhcp.pid.{pid}.identity", obs.pid_query(pid))
        candidate = out(f"cat {obs.CANDIDATE_DIR}/udhcpc.pid").strip()
        if re.fullmatch(r"[1-9][0-9]{0,7}", candidate):
            query = obs.pid_query(candidate, candidate=True, canonical=True)
            legacy_spelling = obs.pid_query(candidate, candidate=True)
            await take(f"dhcp.candidate.pid.{candidate}.identity",
                       f'if [ "$(readlink -f {obs.CANDIDATE_DIR})" = /var{obs.CANDIDATE_DIR} ]; then\n'
                       + query + "\nelse\n" + legacy_spelling + "\nfi")
        ips = obs.interface_ips(out("ip -4 addr show"))
        for dev in ("nbif1", "br_wan2"):
            if dev in ips:
                for command in obs.source_probes(ips[dev], bb_ok):
                    await take(command, command)
        for command in (obs.BOOT, obs.UP, *obs.TOPOLOGY):
            await take("after:" + command, command)
        before = {k: out(k) for k in obs.TOPOLOGY}
        after = {k: out("after:" + k) for k in obs.TOPOLOGY}
        u1, u2 = duration(out(obs.UP)), duration(out("after:" + obs.UP))
        same_boot = (out(obs.BOOT) == out("after:" + obs.BOOT) and u1 is not None and u2 is not None and u2 >= u1)
        doc["configuration_equal"] = stable_state(before) == stable_state(after) and before[obs.TOPOLOGY[4]] == after[obs.TOPOLOGY[4]]
        # Learning/aging can change non-local FDB entries between two queries.
        local_fdb = lambda s: sorted(line.split() for line in s.splitlines() if re.search(r"\s1\s*$", line))
        doc["local_fdb_equal"] = local_fdb(before[obs.TOPOLOGY[5]]) == local_fdb(after[obs.TOPOLOGY[5]])
        doc["same_boot_during_capture"] = same_boot
        mandatory = (*obs.TOPOLOGY, "ip -6 addr show", "ip -6 rule show", "ip -6 route show table all",
                     "ip route show table all", "ip route show table 12", *obs.FIREWALL,
                     "recovery.files", "recovery.clients", "id")
        doc["missing_required"] = [k for k in mandatory if queries[k]["rc"] != 0]
        doc["complete"] = bool(same_boot and doc["configuration_equal"] and doc["local_fdb_equal"]
                               and not doc["missing_required"])
        stable_files = all(out("hash:/tmp/" + name).split()[:1] == [sha] for name, sha in STABLE.items())
        probes_ok = all(dev in ips and all(queries[cmd]["rc"] == 0 for cmd in obs.source_probes(ips[dev], bb_ok))
                        and ("dev " + dev + " ") in (out(obs.source_probes(ips[dev], bb_ok)[0]).strip() + " ")
                        for dev in ("nbif1", "br_wan2"))
        private = all(dev in ips and any(IPv4Address(ips[dev]) in IPv4Network(net) for net in
                      ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")) for dev in ("nbif1", "br_wan2"))
        doc["stable_reference"] = bool(doc["complete"] and stable_files and probes_ok and private and
                  out(obs.BOOT).strip() and re.fullmatch(r"[1-9]\d*", pid) and
                  out(f"dhcp.pid.{pid}.identity") and re.search(rf"(?m)^{pid} \d+ stable$", out("recovery.clients")))
        if doc["stable_reference"]:
            doc["stable_reference"] = build_plan(doc, doc)["state"] == "healthy"
    except BaseException as exc:
        doc["failure"] = redact(str(exc)) or type(exc).__name__
        raise
    finally:
        doc["finished_utc"] = utc()
        path = save(doc, directory)
        journal.event("checkpoint_saved", checkpoint_id=key, path=str(path), complete=doc["complete"],
                      stable_reference=doc["stable_reference"])
    return doc


@asynccontextmanager
async def prechange(session, experiment, plan, rollback, *, validate=None, verify_wan1=None):
    """Caller holds the process-wide device lock throughout this context."""
    if resume_state()["block_write"]:
        raise ControlError("Unresolved change or damaged local evidence. Inspect resume before writing.")
    doc = await capture(session, experiment, "pre-change", plan, rollback)
    if not doc["complete"]:
        raise ControlError("A complete, consistent pre-change checkpoint is required.")
    from router_transfer import check_management
    q = doc["queries"]
    check_management({k: q[k]["output"] for k in obs.TOPOLOGY})
    ip = obs.interface_ips(q["ip -4 addr show"]["output"])["nbif1"]
    route, ping = obs.source_probes(ip, q["hash:" + obs.BB]["output"].split()[:1] == [obs.BB_SHA])
    if q[route]["rc"] or "dev nbif1 " not in (q[route]["output"].strip() + " "):
        raise ControlError("The primary WAN source route failed.")
    if verify_wan1 is None:
        if q[ping]["rc"]:
            raise ControlError("The primary WAN business probe failed.")
    else:
        # A phase can prove the chosen WAN path with an independent application peer.
        await verify_wan1(session, doc)
    if validate is not None:
        validate(doc)
    operation = secrets.token_hex(12)
    session.journal.event("change_intent", checkpoint_id=doc["id"], operation_id=operation, plan=plan)
    session.write_checkpoint = doc["id"]
    session.operation_id = operation
    try:
        yield doc
        session.journal.event("change_verified", checkpoint_id=doc["id"], operation_id=operation)
    finally:
        session.write_checkpoint = None
        session.operation_id = None
