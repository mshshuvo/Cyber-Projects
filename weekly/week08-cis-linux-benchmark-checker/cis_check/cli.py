"""Command line: python -m cis_check {scan,collect,catalog}"""
from __future__ import annotations

import argparse
import sys
from datetime import date
from pathlib import Path

from .catalog import FAIL, WEIGHT
from .collect import collect
from .engine import InputError, load_exceptions, run_scan, select_checks
from .hostview import open_target
from .report import catalog_table, console, markdown, to_csv, to_json

NOTICE = ("cis_check is read-only: it reads configuration files and never changes the target. "
          "Assess only systems you own or are authorized to assess.")


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="cis_check",
                                description="Read-only CIS Benchmark checks for Linux hosts and snapshots.")
    sub = p.add_subparsers(dest="cmd", required=True)

    s = sub.add_parser("scan", help="assess the live host or one or more snapshot folders")
    s.add_argument("--target", action="append", default=[], metavar="PATH",
                   help="snapshot folder, or a filesystem root (default: / , the live host). Repeatable.")
    s.add_argument("--snapshots", type=Path, metavar="DIR",
                   help="assess every snapshot folder inside DIR")
    s.add_argument("--exceptions", type=Path, help="exception register CSV")
    s.add_argument("--level", type=int, choices=(1, 2), default=2,
                   help="highest CIS profile level to include (default 2: all checks)")
    s.add_argument("--only", action="append", metavar="GLOB", help="only check ids matching, e.g. 'SSH-*'")
    s.add_argument("--skip", action="append", metavar="GLOB", help="skip check ids matching")
    s.add_argument("--as-of", type=date.fromisoformat, default=date.today(), help="YYYY-MM-DD (default today)")
    s.add_argument("--org", default="Organization", help="name for the report title")
    s.add_argument("--out", type=Path, help="write report.md, report.json and results.csv here")
    s.add_argument("--limit", type=int, default=8, help="failures shown per host on the console")
    s.add_argument("--fail-on", choices=("high", "medium", "low"),
                   help="exit 2 if any FAIL at or above this severity (for CI or scheduled jobs)")
    s.add_argument("--quiet", action="store_true", help="no console report")

    c = sub.add_parser("collect", help="snapshot this host's relevant config for offline assessment")
    c.add_argument("--root", default="/", help="filesystem root to read (default /)")
    c.add_argument("--out", type=Path, required=True, help="new, empty folder for the snapshot")

    k = sub.add_parser("catalog", help="list the checks")
    k.add_argument("--level", type=int, choices=(1, 2), default=2)
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)

    if args.cmd == "catalog":
        print(catalog_table(select_checks(args.level)))
        return 0

    print(NOTICE, file=sys.stderr)

    if args.cmd == "collect":
        try:
            m = collect(args.root, args.out)
        except FileExistsError as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 1
        print(f"Snapshot of {m['hostname']} written to {args.out} ({len(m['stat'])} files with ownership/mode)")
        if m["skipped_unreadable"]:
            print("Not readable (run as root for a complete snapshot): " + ", ".join(m["skipped_unreadable"]))
        return 0

    targets = list(args.target)
    if args.snapshots:
        targets += sorted(str(p) for p in args.snapshots.iterdir() if (p / "_snapshot.json").is_file())
    if not targets:
        targets = ["/"]
    try:
        hosts = [open_target(t) for t in targets]
        exceptions = load_exceptions(args.exceptions) if args.exceptions else None
    except (InputError, FileNotFoundError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1

    checks = select_checks(args.level, args.only, args.skip)
    scan = run_scan(hosts, checks, exceptions, args.as_of)
    if not args.quiet:
        print(console(scan, args.limit))
    if args.out:
        args.out.mkdir(parents=True, exist_ok=True)
        (args.out / "report.md").write_text(markdown(scan, args.org), encoding="utf-8")
        (args.out / "report.json").write_text(to_json(scan, args.org), encoding="utf-8")
        (args.out / "results.csv").write_text(to_csv(scan), encoding="utf-8")
        if not args.quiet:
            print(f"\nReports written to {args.out}/ (report.md, report.json, results.csv)")

    if args.fail_on:
        floor = WEIGHT[args.fail_on.capitalize()]
        if any(r.status == FAIL and WEIGHT[r.check.severity] >= floor
               for h in scan.hosts for r in h.results):
            return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
