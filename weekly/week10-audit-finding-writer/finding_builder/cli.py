"""Command line: build (notes -> rated findings and report), rubric (print the rating method)."""
from __future__ import annotations

import argparse
import sys
from datetime import date
from pathlib import Path

from . import report as rpt
from .parser import parse_paths
from .portfolio import build, load_prior
from .rating import load_rubric, rubric_text


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="finding_builder",
        description="Turn raw audit notes into structured, consistently rated findings. "
                    "Works offline on local files only.")
    sub = p.add_subparsers(dest="cmd", required=True)

    b = sub.add_parser("build", help="Parse notes, rate findings, review drafting, write reports")
    b.add_argument("notes", nargs="+", type=Path, help="notes .md files or folders of them")
    b.add_argument("--prior", type=Path, help="last cycle's finding register CSV (for repeats)")
    b.add_argument("--rubric", type=Path, help="JSON file overriding rubric settings")
    b.add_argument("--as-of", type=date.fromisoformat, help="report date YYYY-MM-DD "
                   "(default: the notes' as_of field, else today)")
    b.add_argument("--out", type=Path, help="write report.md, findings.json and register.csv here")
    b.add_argument("--strict", action="store_true", help="exit 2 if any finding is incomplete "
                   "or has a held rating override (for a review gate in CI)")

    r = sub.add_parser("rubric", help="Print the rating rubric")
    r.add_argument("--rubric", type=Path, help="JSON file overriding rubric settings")
    return p


def cmd_build(args: argparse.Namespace) -> int:
    rubric = load_rubric(args.rubric)
    eng = parse_paths(args.notes)
    if not eng.findings:
        raise ValueError("no findings found; each finding starts with a '## F-01 Title' heading")
    as_of = args.as_of or (date.fromisoformat(eng.fields["as_of"]) if eng.fields.get("as_of")
                           else date.today())
    prior = load_prior(args.prior) if args.prior else []
    pf = build(eng, rubric, as_of, prior)
    print(rpt.console(pf))
    if args.out:
        args.out.mkdir(parents=True, exist_ok=True)
        for name, text in (("report.md", rpt.markdown(pf)), ("findings.json", rpt.to_json(pf)),
                           ("register.csv", rpt.to_csv(pf))):
            (args.out / name).write_text(text, encoding="utf-8")
        print(f"\nReports written to {args.out}/")
    blocked = any(f.status == "INCOMPLETE" or f.rating.override in ("UNJUSTIFIED", "NEEDS_APPROVAL")
                  for f in pf.findings)
    return 2 if args.strict and blocked else 0


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        if args.cmd == "rubric":
            print(rubric_text(load_rubric(args.rubric)))
            return 0
        return cmd_build(args)
    except (ValueError, OSError, KeyError) as e:
        print(f"error: {e}", file=sys.stderr)
        return 1
