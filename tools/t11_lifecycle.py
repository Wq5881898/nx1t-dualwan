"""T11 checks the reviewed WAN2 lifecycle on the same boot and routed modem."""

from contextlib import suppress
import json
import re
from uuid import UUID

from checkpoint import capture, prechange, publish, read
from live_acceptance import require_full_ping, require_oem_wan1_lease, source_bound_pings
import observations as obs
import recovery
from router_session import ControlError
from router_transfer import device_write_lock
from t09_firewall import (
    CANDIDATES, LAUNCH, STAGE, fdb_guard, pinned_candidates, read_counters, require_local_management,
    validate_routed_business, verify_counters,
)
from t09_upstream import observe_upstream, require_arrival
from t10_migration import (
    CANDIDATE, ROUTE12, ROUTE102, RULES, SCAN_HOOK, compare_unchanged, exact, normalized,
    read_check, shell_checks, validate_candidate, write_check,
)


PLAN = "T11: check idempotent start, stop, cold start, restart and fresh DHCP renew on the reviewed WAN2 release."
ROLLBACK = "On unexpected state, preserve the current bridge and firewall and stop. Do not replay commands or switch modes."
STEPS = (("start-active", "start"), ("stop", "stop"), ("start-stopped", "start"),
         ("restart", "restart"), ("renew", "renew"))
CLIENT_FILES = ("lease.state", "lease.pending", "udhcpc.pid", "client.owner", "generation")
DHCP_LOG = f"cat {STAGE}/dhcp.log"


def missing(doc, name):
    entry = doc["queries"].get(f"cat {STAGE}/{name}", {})
    return entry.get("rc") == 44 and entry.get("output", "").strip() == "absent"


def wan1_checks(doc, reference, wan1, gateway):
    links, topology = recovery._topology(doc)
    require_oem_wan1_lease(doc)
    if (recovery._boot(doc) != recovery._boot(reference) or recovery._ip(doc, "nbif1") != wan1 or
            topology["modem_gateway"] != str(gateway)):
        raise ControlError("WAN1, gateway or boot changed during lifecycle testing.")
    _, ping = obs.source_probes(wan1.ip, True)
    require_full_ping(recovery._read(doc, ping))
    if (recovery._mac(links, "br_wan2") != recovery.WAN2_MAC or recovery._port_mode(doc) != "Bridge" or
            not re.search(r"\bmaster br_wan2\b", links.get("nbif2", (set(), ""))[1])):
        raise ControlError("WAN2 bridge MAC, member or vendor port mode changed.")
    if recovery._read(doc, obs.TOPOLOGY[-1]) != recovery._read(reference, obs.TOPOLOGY[-1]):
        raise ControlError("Original WAN bridge FDB comparison failed.")
    for name, sha in CANDIDATES.items():
        if recovery._read(doc, "hash:" + STAGE + "/" + name).split()[:1] != [sha]:
            raise ControlError(f"Staged release fingerprint changed: {name}.")


def active(doc, reference, wan1, gateway):
    wan1_checks(doc, reference, wan1, gateway)
    address, pid = validate_candidate(reference, doc, wan1, gateway)
    _, birth = recovery._read(doc, f"cat {STAGE}/client.owner").split()
    generation = recovery._read(doc, f"cat {STAGE}/generation")
    if str(UUID(generation)) != generation or not re.fullmatch(r"[1-9]\d{0,9}", birth):
        raise ControlError("Candidate DHCP generation or starttime is invalid.")
    # The recovery scanner deliberately classifies the reviewed callback as foreign to the legacy release.
    if recovery._read(doc, "recovery.clients") != f"{pid} {birth} conflict\nscan-complete":
        raise ControlError("Expected exactly one reviewed WAN2 DHCP client.")
    _, ping = obs.source_probes(address.ip, True)
    require_full_ping(recovery._read(doc, ping))
    return {"pid": pid, "birth": birth, "generation": generation, "address": str(address.ip),
            "gateway": str(gateway), "lease": recovery._read(doc, f"cat {STAGE}/lease.state")}


def stopped(doc, reference, wan1, gateway):
    wan1_checks(doc, reference, wan1, gateway)
    compare_unchanged(reference, doc)
    old_rules = [line for line in normalized(recovery._read(reference, RULES)).splitlines()
                 if not line.startswith(("19012:", "19013:"))]
    if ("br_wan2" in obs.interface_ips(recovery._read(doc, "ip -4 addr show")) or
            recovery._read(doc, ROUTE102) or recovery._read(doc, ROUTE12) or
            normalized(recovery._read(doc, RULES)).splitlines() != old_rules or
            recovery._read(doc, "recovery.clients") != "scan-complete" or
            not all(missing(doc, name) for name in CLIENT_FILES)):
        raise ControlError("Stopped WAN2 still has a DHCP owner, lease, address or a project rule/route.")


async def wait_renewal(session, guard, line_count, lease):
    ack = f"lease of {lease['address']} obtained from {lease['gateway']}, lease time"
    callback = f"WAN2 DHCP: lease unchanged {lease['address']} via {lease['gateway']}"
    file = f"{STAGE}/dhcp.log"
    command = f'''[ -f {file} ] && [ ! -L {file} ] || exit 46
for n in 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15; do
    appended=$({obs.BB} tail -n +{line_count + 1} {file}) || exit 46
    if printf '%s\\n' "$appended" | grep -Fq -- '{ack}' &&
       printf '%s\\n' "$appended" | grep -Fxq -- '{callback}'; then
        printf '%s\\n' "$appended"
        exit 0
    fi
    sleep 1
done
printf '%s\\n' "$appended"
exit 46'''
    return (await read_check(session, guard, command, timeout=25)).strip()


def verified_prefix(directory, name, boot):
    if not re.fullmatch(r"\d{8}T\d{6}\.\d{6}Z-[a-f0-9]{8}\.jsonl", name):
        raise ControlError("Supply the exact T11 journal basename.")
    journal = directory / name
    events = [json.loads(line) for line in journal.read_text(encoding="utf-8").splitlines()]
    if (not events or events[0].get("action") != "t11-lifecycle" or events[-1].get("event") != "run_end"):
        raise ControlError("This is not a closed T11 journal.")
    archived = [json.loads(row["evidence"]) for row in events if row.get("event") == "t11_step_verified"]
    closed = {row.get("checkpoint_id") for row in events if row.get("event") == "change_verified"}
    if not archived or [step["name"] for step in archived] != [label for label, _ in STEPS[:len(archived)]]:
        raise ControlError("The journal lacks a verified prefix of the T11 sequence.")
    for step in archived:
        doc = read(step["after"])
        if step["before"] not in closed or not doc["complete"] or recovery._boot(doc) != boot:
            raise ControlError("A prior lifecycle step lacks a closed operation on this boot.")
    return archived


async def lifecycle(session, reference_id, *, apply, resume_from=None):
    reference = read(reference_id)
    if (reference.get("experiment"), reference.get("stage")) != ("T10", "post-handover"):
        raise ControlError("Use the hardware-accepted T10 post-handover checkpoint.")
    boot, wan1, _, gateway = validate_routed_business(reference)
    guard = fdb_guard(reference, boot)
    data = pinned_candidates()
    checks = shell_checks(data) + exact(SCAN_HOOK, "") + f"{LAUNCH} status || exit 46\n"
    journal = session.journal
    prefix = verified_prefix(journal.path.parent, resume_from, boot) if resume_from else []

    async def take(label):
        return await capture(session, "T11", label, PLAN, ROLLBACK)

    baseline = await take("preflight")
    if prefix and prefix[-1]["new_dhcp"] is None:
        stopped(baseline, reference, wan1, gateway)
        current = None
    else:
        current = active(baseline, reference, wan1, gateway)
    if prefix and current != prefix[-1]["new_dhcp"]:
        raise ControlError("The live WAN2 lease or owner differs from the last verified lifecycle step.")
    await read_check(session, guard, checks + (f"{CANDIDATE} status" if current else "printf 'WAN2 is stopped\\n'"))
    await require_local_management(session)
    result = {"state": "ready", "boot": boot, "baseline": baseline["id"], "initial": current,
              "wan1": str(wan1), "gateway": str(gateway), "steps": prefix.copy(), "journal": str(journal.path)}
    if resume_from:
        result["resumed_from"] = resume_from
        result["initial"] = prefix[0]["old_dhcp"]
    if not apply:
        return result

    def validate_prechange(doc):
        if current is None:
            stopped(doc, reference, wan1, gateway)
        elif active(doc, reference, wan1, gateway) != current:
            raise ControlError("Candidate identity or lease changed between lifecycle steps.")

    after = baseline
    with device_write_lock(journal.path.parent):
        for label, command in STEPS[len(prefix):]:
            async with prechange(session, "T11", f"{PLAN} Step: {label}.", ROLLBACK, validate=validate_prechange) as before:
                if current is None:
                    state_guard = exact(recovery.CLIENTS, "scan-complete")
                else:
                    state_guard = f"{CANDIDATE} status || exit 46\n"
                    state_guard += exact(f"cat {STAGE}/client.owner", f"{current['pid']} {current['birth']}")
                    state_guard += exact(f"cat {STAGE}/generation", current["generation"])
                prior_log = recovery._read(before, DHCP_LOG)
                print(f"T11 live: {label}", flush=True)
                try:
                    output = await write_check(session, guard, checks + state_guard + f"{CANDIDATE} {command}", timeout=48)
                    renewal = (await wait_renewal(session, guard, len(prior_log.splitlines()), current)
                               if label == "renew" else None)
                    after = await take(f"post-{label}")
                    if label == "stop":
                        stopped(after, reference, wan1, gateway)
                        new = None
                        await read_check(session, guard, checks + f"[ ! -d /proc/{current['pid']} ] || exit 46")
                    else:
                        new = active(after, reference, wan1, gateway)
                        await read_check(session, guard, checks + f"{CANDIDATE} status")
                        refreshed_log = recovery._read(after, DHCP_LOG)
                        if label in ("start-active", "renew") and new != current:
                            raise ControlError(f"{label} unexpectedly changed the DHCP owner or lease.")
                        if label == "start-active" and refreshed_log != prior_log:
                            raise ControlError("Idempotent start produced new DHCP activity.")
                        if label in ("start-stopped", "restart"):
                            added = refreshed_log.removeprefix(prior_log)
                            if not refreshed_log.startswith(prior_log) or not all(token in added for token in
                                    ("udhcpc: started", f"lease of {new['address']} obtained", "WAN2 DHCP: bound")):
                                raise ControlError(f"{label} did not show a new DHCP acquisition.")
                        if label == "restart":
                            if new["generation"] == current["generation"] or new["pid"] == current["pid"]:
                                raise ControlError("Restart did not replace the previous DHCP process and generation.")
                            await read_check(session, guard, f"[ ! -d /proc/{current['pid']} ] || exit 46")
                        if label == "renew" and (not refreshed_log.startswith(prior_log) or
                                                 renewal not in refreshed_log.removeprefix(prior_log)):
                            raise ControlError("Renew response is missing from the sealed post-renew log.")
                    await require_local_management(session)
                except ControlError:
                    if session.verified:
                        with suppress(ControlError):
                            await take(f"stopped-after-{label}-error")
                    raise
                step = {"name": label, "before": before["id"], "after": after["id"], "old_dhcp": current,
                        "new_dhcp": new, "output": output.strip(), "renew_log": renewal,
                        "table102": recovery._read(after, ROUTE102), "wan1_probe": "3/3"}
                result["steps"].append(step)
                journal.event("t11_step_verified", step=label, evidence=json.dumps(step))
                current = new

        # Confirm T09 is still effective on traffic after completing the lifecycle checks.
        start = await read_counters(session, guard, "t11-before-active-verification")
        evidence = await observe_upstream(session, guard, current["address"], gateway, "t11-final-upstream")
        require_arrival(evidence, recovery.WAN2_MAC)
        if len(evidence["results"]) != len(evidence["flows"]) or any(row["outcome"] != "timeout" for row in evidence["results"]):
            raise ControlError("Real upstream blocking did not verify after lifecycle testing.")
        pings = await source_bound_pings(session, after)
        deltas = verify_counters(start, await read_counters(session, guard, "t11-after-active-verification"), evidence)
        result.update(state="verified", final=after["id"], upstream=evidence["source"], pcap=evidence["pcap"],
                      upstream_outcomes=evidence["results"], dual_wan=pings, counter_deltas=deltas)
        path = journal.path.with_suffix(".t11-result.json")
        publish(path, json.dumps(result, indent=2).encode())
        journal.event("t11_verified", evidence=str(path))
    return result
