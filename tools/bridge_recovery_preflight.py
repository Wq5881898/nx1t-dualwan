"""Validate the laptop's bridge-mode recovery material without using the network."""

import hashlib
import json
from pathlib import Path
import zipfile

from checkpoint import CKDIR, read, resume_state
from router_session import ControlError, ROOT


WAN2_FILES = (
    "wan2.sh", "wan2-dhcp.sh", "wan2-firewall.sh", "wan2-diagnostics.sh", "SHA256SUMS",
)
FORWARD_PORTS = {80, 443, 29065}


def verify_backup(backup):
    checksum = backup.with_suffix(".zip.sha256").read_text(encoding="ascii").split()
    with backup.open("rb") as source:
        digest = hashlib.file_digest(source, "sha256").hexdigest()
        if len(checksum) != 2 or checksum[0].lower() != digest or checksum[1] != backup.name:
            raise ControlError(f"Backup SHA256 or checksum filename mismatch: {backup}")
        with zipfile.ZipFile(source) as archive:
            manifest = json.loads(archive.read("MANIFEST.json"))
            if (manifest["schema"] != "nx1t-local-recovery-backup/1"
                    or manifest["mode_observed"] != "public-bridge-single-wan"):
                raise ControlError("Backup is not a supported single-WAN public-bridge snapshot.")
            files = manifest["files"]
            entries = archive.namelist()
            if len(entries) != len(files) + 1 or set(entries) != (set(files) | {"MANIFEST.json"}):
                raise ControlError("ZIP entries differ from MANIFEST.json or contain duplicates.")
            for name, expected in files.items():
                with archive.open(name) as entry:
                    actual = hashlib.file_digest(entry, "sha256").hexdigest()
                if archive.getinfo(name).file_size != expected["bytes"] or actual != expected["sha256"]:
                    raise ControlError(f"Archived file differs from manifest: {name}")

            addendum = manifest["port_forward_addendum"]
            hardening = f"checkpoints/{manifest['wan1_runtime_hardening_reference']}.json"
            table102 = f"checkpoints/{manifest['table102_routed_reference']}.json"
            forwards_snapshot = f"checkpoints/{addendum['snapshot']}.json"
            release = f"recovery/releases/{manifest['legacy_routed_release']}"
            required = {
                "RECOVERY-START-HERE.md", hardening, table102,
                addendum["guide"], addendum["data"], "reports/TABLE102-RECOVERY-RUNBOOK.md",
                f"{release}/busybox-arm-softfloat", f"{release}/SHA256SUMS",
            }
            required.update(f"reviewed-scripts/{name}" for name in WAN2_FILES)
            if missing := required.difference(files):
                raise ControlError(f"Backup is missing recovery material: {', '.join(sorted(missing))}")
            rules = json.loads(archive.read(addendum["data"]))
            forwards = rules["forwards"]
            if (rules["schema"] != "nx1t-port-forward-backup/1"
                    or rules["mode"] != manifest["mode_observed"]
                    or rules["source_checkpoint"] != addendum["snapshot"]
                    or rules["runtime_only"] is not True or addendum["runtime_only"] is not True
                    or set(addendum["ports"]) != FORWARD_PORTS or len(forwards) != len(FORWARD_PORTS)
                    or {item["public_port"] for item in forwards} != FORWARD_PORTS
                    or any(item["protocol"] != "tcp" or item["ingress"] != "nbif1"
                           or item["inside"]["interface"] != "br0" for item in forwards)):
                raise ControlError("WAN1 port-forward addendum does not match the expected scope.")
    if forwards_snapshot in files:
        snapshot_source = "archive"
    elif (ROOT / forwards_snapshot).is_file():
        if not read(addendum["snapshot"], CKDIR)["complete"]:
            raise ControlError("The local WAN1 port-forward checkpoint is incomplete.")
        snapshot_source = "local_workspace"
    else:
        snapshot_source = "unavailable"
    return {
        "path": str(backup), "sha256": digest, "verified_members": len(files),
        "wan1_hardening_reference": hardening, "table102_private_reference": table102,
        "wan1_forward_reference": forwards_snapshot, "wan1_forward_guide": addendum["guide"],
        "wan1_forward_reference_source": snapshot_source,
        "wan1_forward_ports": sorted(FORWARD_PORTS),
    }


def prepare(backup_path=None):
    backup = (Path(backup_path).resolve() if backup_path else
              max((ROOT / "recovery" / "backups").glob("NX1T-RECOVERY-????????T??????Z.zip"), default=None))
    if backup is None:
        raise ControlError("No local NX1-T recovery backup found.")
    try:
        verified = verify_backup(backup)
    except (OSError, ValueError, KeyError, TypeError, AttributeError, zipfile.BadZipFile) as error:
        raise ControlError(f"Cannot validate recovery backup {backup}: {error}") from error

    state = resume_state()
    return {
        "status": "local_write_blocked" if state["block_write"] else "offline_preflight_passed",
        "backup": verified,
        "local_journal": {
            "latest_checkpoint": state["latest"], "block_write": state["block_write"],
            "unfinished_runs": len(state["unfinished_runs"]), "damaged_records": len(state["damaged"]),
            "next": state["next"],
        },
        "live_state_checked": False,
        "sequence": [
            "Isolate WAN while keeping XB6 bridged. Use the trusted LAN to check boot and Telnet.",
            "On the isolated LAN, authorized routerctl check --enable-telnet can open a refused TCP 23 and verify UID 0. Live acceptance is pending.",
            "Read back live state, save a checkpoint, and verify WAN1 INPUT protection before reconnecting WAN.",
            "Verify WAN1 DHCP and return traffic, then restore and retest only TCP 80, 443 and 29065.",
            "Keep VPN authentication for separate testing. Restore Table 102 only with approval, verified WAN2 protection and a fresh second public lease.",
        ],
    }
