"""Archive accepted artifacts on the laptop. Archive entries cannot execute code."""

import hashlib
import json
from pathlib import Path
import re
import tempfile

from checkpoint import RELEASE, read
from router_session import ControlError, ROOT, utc

RELEASES = ROOT / "recovery" / "releases"
SCRIPTS = ("wan2.sh", "wan2-dhcp.sh", "wan2-firewall.sh", "wan2-diagnostics.sh")


def latest_release(mode):
    entries = []
    for path in RELEASES.glob("*/release.json"):
        if path.parent.name.startswith("."):
            continue
        try:
            info = json.loads(path.read_bytes())
            if info["id"] != path.parent.name:
                raise ValueError("release identity mismatch")
            if info["mode"] == mode:
                entries.append((info["archived_utc"], info["id"]))
        except (ValueError, KeyError, OSError) as exc:
            raise ControlError(f"Damaged release metadata: {path}") from exc
    return max(entries)[1] if entries else None


def archive(name, files, metadata, *, original_manifest=None):
    if not re.fullmatch(r"[a-z0-9][a-z0-9_-]{2,79}", name):
        raise ControlError("Invalid release identifier.")
    RELEASES.mkdir(parents=True, exist_ok=True)
    target = RELEASES / name
    if target.exists():
        raise ControlError("Release already exists. Accepted versions are immutable.")
    with tempfile.TemporaryDirectory(dir=RELEASES, prefix=".staging-") as tmp:
        stage = Path(tmp) / "version"
        stage.mkdir()
        hashes = {}
        for filename, body in files.items():
            hashes[filename] = hashlib.sha256(body).hexdigest()
            (stage / filename).write_bytes(body)
        manifest_bytes = original_manifest if original_manifest is not None else "".join(
            f"{s}  {f}\n" for f,s in hashes.items()).encode("ascii")
        (stage / "SHA256SUMS").write_bytes(manifest_bytes)
        manifest = {"schema": 1, "id": name, "archived_utc": utc(), "files": hashes, **metadata}
        (stage / "release.json").write_text(json.dumps(manifest, ensure_ascii=False, indent=2), encoding="utf-8")
        # Flush file bytes before publishing the directory; Windows rename refuses an existing directory.
        import os
        for p in stage.iterdir():
            with p.open("r+b") as file:
                os.fsync(file.fileno())
        stage.rename(target)
    return target


def freeze_baseline():
    from recovery import STABLE
    source = ROOT.parent / "baseline"
    sums = dict((file, sha) for sha, file in (line.split() for line in (source/"SHA256SUMS").read_text().splitlines()))
    files = {name:(source/name).read_bytes() for name in STABLE}
    if sums != STABLE or any(hashlib.sha256(data).hexdigest() != STABLE[n] for n,data in files.items()):
        raise ControlError("Supplied baseline differs from its accepted fingerprints.")
    return archive(RELEASE, files, {"mode": "modem-routed-private", "source": str(source),
        "acceptance": "Owner-designated hardware-tested baseline; T06 accepted; T08 rechecked runtime digests.",
        "adapter": "stable-routed-wan2", "snapshot_replay": False}, original_manifest=(source/"SHA256SUMS").read_bytes())


def archive_candidate(name, mode, checkpoint_id, report, confirmed):
    if not confirmed or name == RELEASE:
        raise ControlError("A distinct version and explicit hardware acceptance are required.")
    ck = read(checkpoint_id)
    report = Path(report).resolve()
    if not ck["complete"] or not report.is_relative_to(ROOT) or not report.is_file():
        raise ControlError("A complete hardware checkpoint and local acceptance report are required.")
    if mode not in ("modem-routed-private", "public-bridge"):
        raise ControlError("Unknown network mode.")
    files = {}
    for name_in_release in SCRIPTS:
        q = ck["queries"].get("hash:/tmp/wan2-reviewed/" + name_in_release, {})
        body = (ROOT/"reviewed-scripts"/name_in_release).read_bytes()
        if q.get("rc") != 0 or q.get("output", "").split()[:1] != [hashlib.sha256(body).hexdigest()]:
            raise ControlError("Accepted device fingerprint missing or different: " + name_in_release)
        files[name_in_release] = body
    return archive(name, files, {"mode": mode, "acceptance": str(report),
             "acceptance_sha256": hashlib.sha256(report.read_bytes()).hexdigest(),
             "checkpoint": checkpoint_id, "adapter": None, "snapshot_replay": False})
