"""Command-line interface.

    python -m osfi_assess assess --responses R.csv --register TP.csv [--incidents I.csv] [--as-of YYYY-MM-DD]
                                 [--target 3] [--out DIR] [--fail-on high]
    python -m osfi_assess template [--out responses_template.csv]
    python -m osfi_assess catalog

Exit codes: 0 = ran; 1 = usage or input error; 2 = --fail-on gate tripped.

The tool reads local files only and never connects to a network.
"""
from __future__ import annotations

import argparse
import sys
from datetime import date
from pathlib import Path

from .catalog import MATURITY, QUESTIONS
from .engine import assess
from .models import SEV_RANK, InputError, load_incidents, load_register, load_responses
from .report import action_plan_csv, console_report, json_report, markdown_report, questionnaire_template

NOTICE = ("Self-assessment support only: not legal advice and not an OSFI determination. Reports describe "
          "control weaknesses and third-party dependencies; handle them as confidential.")


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="osfi_assess", description="OSFI B-10 (third-party risk) and B-13 "
                                "(technology and cyber risk) self-assessment: scoring, validation, gaps and action plan.")
    sub = p.add_subparsers(dest="command", required=True)
    a = sub.add_parser("assess", help="Score the questionnaire, analyse the register and incidents, build the plan")
    a.add_argument("--responses", type=Path, required=True, help="Self-assessment responses CSV")
    a.add_argument("--register", type=Path, required=True, help="Third-party register CSV")
    a.add_argument("--incidents", type=Path, help="Technology and cyber incidents CSV (optional)")
    a.add_argument("--as-of", type=date.fromisoformat, default=date.today())
    a.add_argument("--target", type=int, choices=range(1, 5), default=3, help="Target maturity 1-4 (default 3)")
    a.add_argument("--institution", default="", help="Name shown on the report")
    a.add_argument("--concentration", type=int, default=3,
                   help="Critical/High arrangements on one provider that count as concentration (default 3)")
    a.add_argument("--home-country", default="CA", help="ISO country code treated as domestic (default CA)")
    a.add_argument("--out", type=Path, help="Write report.md, report.json, action_plan.csv, console.txt")
    a.add_argument("--limit", type=int, default=12, help="Rows per console section")
    a.add_argument("--fail-on", choices=["critical", "high", "medium"], help="Exit 2 if any finding is at or above")
    a.add_argument("--quiet", action="store_true", help="Suppress the notice")
    t = sub.add_parser("template", help="Write a blank responses CSV with question text")
    t.add_argument("--out", type=Path, help="Output file (default stdout)")
    sub.add_parser("catalog", help="List the assessment questions")
    return p


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.command == "template":
        text = questionnaire_template()
        if args.out:
            args.out.write_text(text, encoding="utf-8")
            print(f"Wrote {args.out} ({len(QUESTIONS)} questions)")
        else:
            sys.stdout.write(text)
        return 0

    if args.command == "catalog":
        print("Maturity scale: " + "; ".join(f"{k} {v}" for k, v in MATURITY.items()))
        for q in QUESTIONS:
            flags = f"w{q.weight}" + (" tested" if q.requires_testing else "")
            print(f"{q.id}  {q.ref:<28} {flags:<10} {q.text}")
        return 0

    try:
        responses = load_responses(args.responses)
        register = load_register(args.register)
        incidents = load_incidents(args.incidents) if args.incidents else []
    except InputError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1

    result = assess(responses, register, incidents, args.as_of, args.target, args.institution,
                    args.concentration, args.home_country.upper())
    text = console_report(result, args.limit)
    if not args.quiet:
        print(NOTICE + "\n")
    print(text)

    if args.out:
        args.out.mkdir(parents=True, exist_ok=True)
        for name, body in (("report.md", markdown_report(result)), ("report.json", json_report(result)),
                           ("action_plan.csv", action_plan_csv(result)), ("console.txt", text + "\n")):
            (args.out / name).write_text(body, encoding="utf-8", newline="\n")
        print(f"\nWrote report.md, report.json, action_plan.csv, console.txt to {args.out}")

    if args.fail_on:
        gate = SEV_RANK[args.fail_on.capitalize()]
        if any(f.rank <= gate for f in result.findings):
            return 2
    return 0
