"""Command-line interface.

    python -m pii_scan scan   PATH [--register FILE] [--as-of YYYY-MM-DD] [--out DIR] [--fail-on high]
    python -m pii_scan redact [FILE]        # mask personal information in a text stream (stdin -> stdout)

Exit codes: 0 = ran; 1 = usage or input error; 2 = --fail-on gate tripped.

Authorised use only: scan data you own or are authorised to assess. The tool reads local paths
only and never connects to a network.
"""
from __future__ import annotations

import argparse
import json
import os
import sys
from datetime import date
from pathlib import Path

from .detectors import redact
from .extract import DEFAULT_EXCLUDES, Limits
from .register import load_register
from .report import console_report, findings_csv, inventory_csv, json_report, markdown_report
from .scanner import SEV_RANK, scan

NOTICE = ("Authorised use only: scan only data you own or are authorised to assess. Reports contain masked "
          "values only, but they map where personal information lives; protect them accordingly.")


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="pii_scan", description="Personal information discovery for PIPEDA / GDPR: "
                                "find, classify and mask personal data, and build a data inventory with retention flags.")
    sub = p.add_subparsers(dest="command", required=True)
    s = sub.add_parser("scan", help="Scan a folder or file and build the inventory")
    s.add_argument("path", type=Path)
    s.add_argument("--register", type=Path, help="JSON data register (purpose, owner, allowed categories, retention)")
    s.add_argument("--as-of", type=date.fromisoformat, default=date.today(), help="Date for retention and ages")
    s.add_argument("--out", type=Path, help="Write report.md, report.json, inventory.csv, findings.csv, console.txt")
    s.add_argument("--exclude", action="append", default=[], metavar="GLOB", help="Skip paths matching GLOB")
    s.add_argument("--max-mb", type=int, default=50, help="Larger files become coverage gaps (default 50)")
    s.add_argument("--limit", type=int, default=15, help="Rows per console section (default 15)")
    s.add_argument("--fail-on", choices=["critical", "high", "medium"], help="Exit 2 if any finding is at or above this")
    s.add_argument("--quiet", action="store_true", help="Suppress the authorised-use notice")
    r = sub.add_parser("redact", help="Mask personal information in text (a log-pipeline filter)")
    r.add_argument("file", nargs="?", type=Path, help="Input file (default stdin)")
    r.add_argument("--as-of", type=date.fromisoformat, default=date.today())
    return p


def _write_private(path: Path, text: str) -> None:
    """The inventory says where personal information lives: owner-readable only."""
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as fh:
        fh.write(text)


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    if args.command == "redact":
        stream = args.file.open(encoding="utf-8", errors="replace") if args.file else sys.stdin
        try:
            for line in stream:
                sys.stdout.write(redact(line.rstrip("\n"), args.as_of) + "\n")
        except BrokenPipeError:          # e.g. piped into head
            sys.stderr.close()
        finally:
            if args.file:
                stream.close()
        return 0

    if not args.path.exists():
        print(f"error: {args.path} not found", file=sys.stderr)
        return 1
    try:
        rules = load_register(args.register)
    except (OSError, json.JSONDecodeError) as exc:
        print(f"error: cannot read register: {exc}", file=sys.stderr)
        return 1
    if not args.quiet:
        print(NOTICE, file=sys.stderr)

    excludes = DEFAULT_EXCLUDES + tuple(args.exclude)
    if args.out and args.path.is_dir():
        out_abs, root_abs = args.out.resolve(), args.path.resolve()
        if root_abs == out_abs or root_abs in out_abs.parents:
            excludes += (out_abs.relative_to(root_abs).as_posix() + "/*",)
    result = scan(args.path, args.as_of, rules, Limits(max_file_bytes=args.max_mb * 2**20), excludes)
    text = console_report(result, args.limit)
    print(text)
    if args.out:
        args.out.mkdir(parents=True, exist_ok=True)
        _write_private(args.out / "report.md", markdown_report(result))
        _write_private(args.out / "report.json", json_report(result) + "\n")
        _write_private(args.out / "inventory.csv", inventory_csv(result))
        _write_private(args.out / "findings.csv", findings_csv(result))
        _write_private(args.out / "console.txt", text + "\n")
        print(f"\nReports written to {args.out}/ (report.md, report.json, inventory.csv, findings.csv, console.txt; "
              "mode 0600)")
    if args.fail_on:
        threshold = SEV_RANK[args.fail_on.capitalize()]
        if any(SEV_RANK[f.severity] <= threshold for f in result.findings):
            print(f"\nGATE: findings at or above {args.fail_on.capitalize()} present", file=sys.stderr)
            return 2
    return 0
