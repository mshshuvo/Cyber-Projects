"""Command line: snapshot, approve, report, verify."""
from __future__ import annotations

import argparse
import socket
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

from . import report as rpt
from .collector import Collector
from .engine import analyse_host, diff, load_changes, register_findings, summary
from .rules import WEAKER, judge
from .store import Record, Store, parse_time, verify


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="drift_monitor", description="Hardening baseline drift monitor. Read-only on the "
        "host, no network access. Use only on systems you are authorised to assess.")
    sub = p.add_subparsers(dest="cmd", required=True)

    def add(name: str, text: str) -> argparse.ArgumentParser:
        s = sub.add_parser(name, help=text, description=text)
        s.add_argument("--store", type=Path, required=True, help="folder holding the history")
        return s

    s = add("snapshot", "Record the current security configuration of this host")
    s.add_argument("--root", type=Path, default=Path("/"), help="mounted image instead of /")
    s.add_argument("--host", help="name to record (default: this machine's hostname)")

    a = add("approve", "Promote a host's latest snapshot to its approved baseline")
    a.add_argument("--host", required=True)
    a.add_argument("--by", required=True, help="who approved it")
    a.add_argument("--change", required=True, help="change ticket reference")
    a.add_argument("--reason", required=True)
    a.add_argument("--accept", action="append", default=[], metavar="KEY=REASON",
                   help="accept one weakening change into the baseline (repeatable)")
    a.add_argument("--key-file", type=Path, help="HMAC key to seal the baseline with")

    r = add("report", "Report drift over time for every host")
    r.add_argument("--changes", type=Path, help="change register CSV")
    r.add_argument("--as-of", type=parse_time, help="report time, ISO 8601 (default: now)")
    r.add_argument("--max-gap-hours", type=float, default=26, help="longest acceptable interval "
                   "between snapshots (default 26; PCI DSS 11.5.2 allows up to 168)")
    r.add_argument("--key-file", type=Path, help="HMAC key to check baseline seals with")
    r.add_argument("--out", type=Path, help="write report.md, report.json and episodes.csv here")
    r.add_argument("--fail-on-high", action="store_true",
                   help="exit 2 if High drift is open, or a history file fails verification")

    v = add("verify", "Check the hash chains, and baseline seals if a key is given")
    v.add_argument("--key-file", type=Path)
    return p


def _key(path: Path | None) -> bytes | None:
    if path is None:
        return None
    key = path.read_bytes().strip()
    if len(key) < 32:
        raise ValueError("key file must hold at least 32 bytes")
    return key


def cmd_snapshot(args: argparse.Namespace) -> int:
    if args.root.resolve() != Path("/") and not args.host:
        raise ValueError("--host is required with --root")
    if not args.root.is_dir():
        raise ValueError(f"{args.root} is not a folder")
    settings, coverage = Collector(args.root).collect()
    rec = Store(args.store).append("snapshots", Record(
        args.host or socket.gethostname(), datetime.now(timezone.utc), settings, coverage))
    print(f"{rec.host}: {len(settings)} settings recorded, digest {rec.digest[:16]}")
    for section, status in coverage.items():
        if status in ("unreadable", "not_collected"):
            print(f"  blind spot: {section} ({status})"
                  + (", run as root for full coverage" if status == "unreadable" else ""))
    return 0


def cmd_approve(args: argparse.Namespace) -> int:
    store, key = Store(args.store), _key(args.key_file)
    snaps, baselines = store.load("snapshots", args.host), store.load("baselines", args.host)
    if not snaps:
        raise ValueError(f"no snapshots for {args.host}")
    if verify(snaps) or verify(baselines, key):
        raise ValueError("history fails verification, refusing to approve (run 'verify')")
    snap = snaps[-1]
    # A baseline taken without full sight of the host would hide later drift for good.
    unseen = [s for s, status in sorted(snap.coverage.items()) if status == "unreadable" or
              (status == "not_collected" and baselines and not baselines[-1].blind(s))]
    if unseen:
        raise ValueError(f"latest snapshot could not see {', '.join(unseen)}; re-run as root")
    accepted = {}
    for item in args.accept:  # split on the last '=' because keys may contain one
        k, _, why = item.rpartition("=")
        if not k or not why.strip():
            raise ValueError(f"--accept needs KEY=REASON, got {item!r}")
        accepted[k] = why.strip()
    if baselines:
        weaker = [k for k, (old, new) in sorted(diff(baselines[-1], snap).items())
                  if judge(k, old, new, baselines[-1].settings).direction == WEAKER]
        missing = [k for k in weaker if k not in accepted]
        if missing:
            print(f"Refused: the new baseline would be weaker in {len(missing)} place(s). Fix "
                  "them, or accept each one with a reason:", file=sys.stderr)
            for k in missing:
                print(f"  --accept '{k}=REASON'", file=sys.stderr)
            return 1
        unknown = set(accepted) - set(weaker)
        if unknown:
            raise ValueError(f"--accept given for settings that are not weaker: {sorted(unknown)}")
    rec = store.append("baselines", Record(
        args.host, datetime.now(timezone.utc), snap.settings, snap.coverage,
        {"approved_by": args.by, "change": args.change, "reason": args.reason,
         "accepted": accepted, "snapshot": snap.digest}), key)
    print(f"{args.host}: baseline v{len(baselines) + 1} approved by {args.by} ({args.change}), "
          f"digest {rec.digest[:16]}{', sealed' if key else ''}")
    return 0


def cmd_report(args: argparse.Namespace) -> int:
    store, key = Store(args.store), _key(args.key_file)
    as_of = args.as_of or datetime.now(timezone.utc)
    changes = load_changes(args.changes) if args.changes else []
    hosts = store.hosts()
    if not hosts:
        raise ValueError(f"no history found in {args.store}")
    results = [analyse_host(h, store.load("snapshots", h), store.load("baselines", h), changes,
                            as_of, timedelta(hours=args.max_gap_hours), key) for h in hosts]
    register = register_findings(changes, results, as_of)
    print(rpt.console(results, register, as_of))
    if args.out:
        args.out.mkdir(parents=True, exist_ok=True)
        for name, text in (("report.md", rpt.markdown(results, register, as_of)),
                           ("report.json", rpt.to_json(results, register, as_of)),
                           ("episodes.csv", rpt.to_csv(results, as_of))):
            (args.out / name).write_text(text, encoding="utf-8")
        print(f"\nReports written to {args.out}/")
    bad = summary(results, as_of)["open_high"] or any(r.integrity for r in results)
    return 2 if args.fail_on_high and bad else 0


def cmd_verify(args: argparse.Namespace) -> int:
    store, key, failed = Store(args.store), _key(args.key_file), False
    for host in store.hosts():
        for kind, k in (("snapshots", None), ("baselines", key)):
            records = store.load(kind, host)
            problems = verify(records, k)
            failed |= bool(problems)
            print(f"{host:<14} {kind:<10} {len(records):>4} records  "
                  f"{'FAILED' if problems else 'OK'}")
            for p in problems:
                print(f"    {p}")
    return 2 if failed else 0


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        return {"snapshot": cmd_snapshot, "approve": cmd_approve, "report": cmd_report,
                "verify": cmd_verify}[args.cmd](args)
    except (ValueError, OSError) as e:
        print(f"error: {e}", file=sys.stderr)
        return 1
