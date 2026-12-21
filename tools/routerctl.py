"""NX1-T management, read-only baseline, durable checkpoints and recovery."""

import argparse
import asyncio
import math
import json
import sys

from router_session import ControlError, Credentials, Deadline, DIAGNOSTICS, HOST, Journal, Session, read_script


def positive_seconds(text):
    value = float(text)
    if not math.isfinite(value) or value <= 0:
        raise argparse.ArgumentTypeError("timeout must be finite and greater than zero")
    return value


def parser():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--timeout", type=positive_seconds, default=12.0, metavar="SECONDS")
    sub = p.add_subparsers(dest="action", required=True)
    check = sub.add_parser("check", help="log in, su, and verify UID 0")
    check.add_argument("--enable-telnet", action="store_true",
                       help="on the isolated management LAN, explicitly allow one OEM CGI enablement")
    sub.add_parser("diagnose", help="capture the eight approved read-only checks")
    sub.add_parser("verify", help="run phase-one checks, transfer, deadline, and reconnect tests")
    sub.add_parser("baseline", help="capture the read-only T08 hardware baseline")
    t09 = sub.add_parser("t09-firewall", help="check or perform the fixed T09 WAN2 firewall deployment")
    t09_action = t09.add_mutually_exclusive_group()
    t09_action.add_argument("--apply", action="store_true", help="requires the owner's T09 authorization")
    t09_action.add_argument("--status", action="store_true", help="read back the deployed policy, WANs and LAN management")
    t09.add_argument("--mode", choices=("modem-routed-private",), required=True)
    t10 = sub.add_parser("t10-migrate", help="validate or perform the fixed legacy-to-candidate WAN2 handover")
    t10.add_argument("--mode", choices=("modem-routed-private",), required=True)
    t10.add_argument("--apply", action="store_true", help="requires the owner's T10 authorization")
    t11 = sub.add_parser("t11-lifecycle", help="verify the staged WAN2 lifecycle on the active routed modem")
    t11.add_argument("--mode", choices=("modem-routed-private",), required=True)
    t11.add_argument("--reference", required=True, help="hardware-accepted T10 post-handover checkpoint")
    t11.add_argument("--apply", action="store_true", help="requires the owner's T11 authorization")
    t11.add_argument("--resume-from", help="journal basename containing verified prior T11 steps")
    t12 = sub.add_parser("t12-transport", help="verify source-bound live TCP/UDP egress and parallel paths")
    t12.add_argument("--mode", choices=("modem-routed-private",), required=True)
    t12.add_argument("--reference", required=True, help="accepted T11 post-renew checkpoint")
    t12.add_argument("--probe", required=True, help="locally built NX1-T ARM probe binary under codexwork")
    t13 = sub.add_parser("t13-lan-nat", help="verify LAN client policy routing, source NAT and return traffic")
    t13.add_argument("--mode", choices=("modem-routed-private",), required=True)
    t13.add_argument("--reference", required=True, help="accepted T12 post-test checkpoint")
    t13.add_argument("--apply", action="store_true", help="requires the owner's LAN NAT test authorization")
    t13_policy = t13.add_mutually_exclusive_group()
    t13_policy.add_argument("--direct-policy", dest="direct_policy", action="store_true",
                            help="use the verified source/destination policy for WAN2 (default)")
    t13_policy.add_argument("--marked-policy", dest="direct_policy", action="store_false",
                            help="diagnose the initial WAN2 fwmark policy")
    t13.set_defaults(direct_policy=True)
    t14 = sub.add_parser("t14-no-failover", help="verify WAN2 loss, WAN1 continuity and WAN2 recovery")
    t14.add_argument("--mode", choices=("modem-routed-private",), required=True)
    t14.add_argument("--reference", required=True, help="accepted T13 post-cleanup checkpoint")
    t14.add_argument("--apply", action="store_true", help="requires the owner's T14 outage test authorization")
    t14_resume = t14.add_mutually_exclusive_group()
    t14_resume.add_argument("--resume-from", nargs=2, metavar=("JOURNAL", "OBSERVATION"),
                            help="reconcile the known stopped client with its lease still present")
    t14_resume.add_argument("--finish-from", nargs=3, metavar=("INITIAL", "RESUMED", "OBSERVATION"),
                            help="finish capture and rule cleanup after a verified restart")
    ck = sub.add_parser("checkpoint", help="capture evidence and the planned change on the laptop")
    ck.add_argument("--experiment", required=True)
    ck.add_argument("--stage", required=True)
    ck.add_argument("--plan", required=True)
    ck.add_argument("--rollback", required=True)
    ck.add_argument("--artifact", action="append", default=[])
    res = sub.add_parser("resume", help="inspect durable local state and unresolved outcomes offline")
    res.add_argument("--reconcile", metavar="OPERATION")
    res.add_argument("--observation", metavar="CHECKPOINT")
    res.add_argument("--confirm-reviewed", action="store_true")
    prep = sub.add_parser("recovery-preflight", help="verify the bridge recovery backup and local journal offline")
    prep.add_argument("--backup", help="recovery ZIP path; defaults to the newest backup in this workspace")
    rec = sub.add_parser("recover", help="compare with a stable checkpoint; defaults to a read-only plan")
    choice = rec.add_mutually_exclusive_group()
    choice.add_argument("--plan", action="store_true")
    choice.add_argument("--apply", action="store_true", help="only following separate owner authorization")
    rec.add_argument("--reference", help="sealed stable checkpoint id")
    rec.add_argument("--mode", choices=("unknown", "modem-routed-private", "public-bridge"), default="unknown",
                     help="independently verified current modem mode for this boot")
    rec.add_argument("--confirm-boot")
    rec.add_argument("--confirm-plan")
    for name in ("reboot-preflight", "reboot-once", "verify-live"):
        live = sub.add_parser(name, help="T06-R2 hardware acceptance")
        live.add_argument("--reference", required=True)
        if name == "reboot-once":
            live.add_argument("--confirm-boot", required=True)
    reconc = sub.add_parser("reboot-reconcile", help="verify the one approved reboot from a sealed cold-boot snapshot")
    reconc.add_argument("--observation", required=True)
    archive = sub.add_parser("archive-release", help="archive an explicitly hardware-accepted candidate on this laptop")
    archive.add_argument("version")
    archive.add_argument("--mode", choices=("modem-routed-private", "public-bridge"), required=True)
    archive.add_argument("--checkpoint", required=True)
    archive.add_argument("--acceptance-report", required=True)
    archive.add_argument("--confirm-hardware-accepted", action="store_true")
    run = sub.add_parser("exec", help="execute approved read-only shell queries")
    run.add_argument("command")
    up = sub.add_parser("upload", help="publish one verified new file in /tmp")
    up.add_argument("local")
    up.add_argument("remote", nargs="?")
    down = sub.add_parser("download", help="copy one regular temporary/log file into codexwork")
    down.add_argument("remote")
    down.add_argument("local")
    return p


async def diagnose(session, display=True):
    report = {}
    for command in DIAGNOSTICS:
        result = await session.command(command)
        if display:
            print(f"$ {command}\n{session.credentials.redact(result.output)}", flush=True)
        result.require()
        report[command] = result.output
    return report


async def dispatch(args, session):
    if args.action == "check" and args.enable_telnet:
        from lan_telnet import connect_with_enablement
        identity = await connect_with_enablement(session)
    else:
        try:
            identity = await session.connect()
        except ControlError as exc:
            from checkpoint import management_failure
            diagnosis = management_failure(str(exc))
            session.journal.event("management_diagnosis", detail=json.dumps(diagnosis))
            print(json.dumps(diagnosis, ensure_ascii=False), file=sys.stderr)
            raise
    if args.action == "check":
        print(f"{session.local_ip} -> {HOST}:23\n{session.credentials.redact(identity.output.strip())}")
    elif args.action == "exec":
        result = await session.command(args.command)
        print(session.credentials.redact(result.output), end="", flush=True)
        return result.rc
    elif args.action == "diagnose":
        await diagnose(session)
    elif args.action == "t09-firewall":
        from t09_firewall import run_t09, status_t09
        result = await status_t09(session) if args.status else await run_t09(session, apply=args.apply)
        print(json.dumps(result, ensure_ascii=False, indent=2), flush=True)
    elif args.action == "t10-migrate":
        from t10_migration import migrate
        print(json.dumps(await migrate(session, apply=args.apply), ensure_ascii=False, indent=2), flush=True)
    elif args.action == "t11-lifecycle":
        from t11_lifecycle import lifecycle
        result = await lifecycle(session, args.reference, apply=args.apply, resume_from=args.resume_from)
        print(json.dumps(result, ensure_ascii=False, indent=2), flush=True)
    elif args.action == "t12-transport":
        from t12_transport import verify_transport
        result = await verify_transport(session, args.reference, args.probe)
        print(json.dumps(result, ensure_ascii=False, indent=2), flush=True)
    elif args.action == "t13-lan-nat":
        from t13_lan_nat import verify_lan_nat
        result = await verify_lan_nat(session, args.reference, apply=args.apply, direct=args.direct_policy)
        print(json.dumps(result, ensure_ascii=False, indent=2), flush=True)
    elif args.action == "t14-no-failover":
        from t14_no_failover import finish_restored, verify_no_failover
        if args.finish_from:
            if not args.apply:
                raise ControlError("Finishing the restored T14 phase requires --apply.")
            result = await finish_restored(session, args.reference, args.finish_from)
        else:
            result = await verify_no_failover(session, args.reference, apply=args.apply, resume_from=args.resume_from)
        print(json.dumps(result, ensure_ascii=False, indent=2), flush=True)
    elif args.action in ("reboot-preflight", "reboot-once", "verify-live"):
        from live_acceptance import preflight, reboot_once, simultaneous_pings
        if args.action == "verify-live":
            print(await simultaneous_pings(session, args.reference), flush=True)
        else:
            data = (await preflight(session, args.reference) if args.action == "reboot-preflight"
                    else await reboot_once(session, args.reference, args.confirm_boot))
            print(session.credentials.redact(json.dumps(data, ensure_ascii=False, indent=2)), flush=True)
            if data.get("monitor") in ("check_manual_telnet_enablement", "management_recovery_unverified"):
                return 2
    elif args.action == "recover":
        from checkpoint import capture, read, resume_state
        from recovery import build_plan, apply_plan, RELEASE
        from releases import latest_release
        state = resume_state()
        ref = args.reference or state["latest_stable"]
        if not ref:
            raise ControlError("No verified stable checkpoint. Review resume and the local archive.")
        previous = read(ref)
        if not previous.get("stable_reference"):
            raise ControlError("The chosen reference is not a verified stable state.")

        async def observe():
            return await capture(session, "T06-R", "recovery-observation",
                                 "Evaluate fixed, release-owned WAN2 restore steps after independent authorization.",
                                 "Stop, preserve state, and reconcile any observed effects before a new plan.")
        routed = args.mode == "modem-routed-private"
        release = latest_release(args.mode)
        if args.apply:
            if release != RELEASE:
                raise ControlError("No accepted executable adapter for the selected network mode/release.")
            result = await apply_plan(previous, observe, checkpoint_id=ref, approved_boot=args.confirm_boot,
                                      approved_digest=args.confirm_plan, mode_confirmed=routed,
                                      unknown_writes=lambda: resume_state()["block_write"], session=session)
        else:
            current = await observe()
            result = build_plan(previous, current, mode_confirmed=routed, unknown_writes=state["block_write"])
            if args.mode == "public-bridge" or (args.mode != "unknown" and release != RELEASE):
                result.update(state="blocked", actions=[], digest=None,
                              reasons=["No accepted public or newer release-specific recovery adapter."])
            result.update(reference=ref, observation=current["id"], mode=args.mode)
        session.journal.event("recovery_decision", decision=json.dumps(result, ensure_ascii=False), apply=args.apply)
        print(json.dumps(result, ensure_ascii=False, indent=2))
        return 2 if result["state"] == "blocked" else 0
    elif args.action in ("baseline", "checkpoint"):
        from checkpoint import capture, CKDIR
        if args.action == "baseline":
            ck = await capture(session, "T08", "live-baseline", "Read approved observations", "No network writes")
        else:
            ck = await capture(session, args.experiment, args.stage, args.plan, args.rollback, artifacts=args.artifact)
        print(f"checkpoint: {CKDIR / (ck['id'] + '.json')}\ncomplete={ck['complete']} stable_reference={ck['stable_reference']}")
        if not ck["complete"]:
            raise ControlError("Partial checkpoint. Review missing_required and topology/boot comparisons.")
    elif args.action == "verify":
        from router_transfer import verify
        await verify(session, diagnose)
    else:
        from router_transfer import download, upload
        if args.action == "upload":
            await upload(session, args.local, args.remote)
        else:
            await download(session, args.remote, args.local)
    return 0


async def main(args, credentials):
    journal = Journal(credentials)
    print(f"log: {journal.path}", file=sys.stderr, flush=True)
    journal.event("run_start", action=args.action)
    session = Session(credentials, journal, args.timeout)
    try:
        rc = await dispatch(args, session)
        journal.event("run_end", rc=rc, conclusion="pass" if not rc else "remote_nonzero")
        return rc
    except (ControlError, OSError, ValueError) as exc:
        rc = 124 if isinstance(exc, Deadline) else 125
        journal.event("run_end", rc=rc, conclusion="stopped", reason=str(exc))
        print(credentials.redact(str(exc)), file=sys.stderr)
        return rc
    finally:
        await session.close()
        journal.close()


if __name__ == "__main__":
    try:
        options = parser().parse_args()
        if options.action == "resume":
            from checkpoint import reconcile, resume_state
            if options.reconcile:
                if not options.observation:
                    raise ControlError("Reconciliation requires a newer complete --observation.")
                print(reconcile(options.reconcile, options.observation, options.confirm_reviewed))
            print(json.dumps(resume_state(), ensure_ascii=False, indent=2))
            sys.exit(0)
        if options.action == "recovery-preflight":
            from bridge_recovery_preflight import prepare
            report = prepare(options.backup)
            print(json.dumps(report, ensure_ascii=False, indent=2))
            sys.exit(2 if report["local_journal"]["block_write"] else 0)
        if options.action == "exec":
            read_script(options.command)
        if options.action == "reboot-reconcile":
            from live_acceptance import reconcile_reboot
            print(json.dumps(reconcile_reboot(options.observation), ensure_ascii=False, indent=2))
            sys.exit(0)
        if options.action == "archive-release":
            from releases import archive_candidate
            print(archive_candidate(options.version, options.mode, options.checkpoint,
                                    options.acceptance_report, options.confirm_hardware_accepted))
            sys.exit(0)
        if options.action == "recover" and options.apply and not (
                options.reference and options.confirm_boot and options.confirm_plan and options.mode == "modem-routed-private"):
            raise ControlError("Apply requires a stable --reference, current --mode, --confirm-boot and --confirm-plan.")
        saved_only = options.action == "check" and options.enable_telnet
        sys.exit(asyncio.run(main(options, Credentials.load(saved_only=saved_only))))
    except (ControlError, KeyboardInterrupt) as error:
        print(str(error) or "Interrupted.", file=sys.stderr)
        sys.exit(125)
