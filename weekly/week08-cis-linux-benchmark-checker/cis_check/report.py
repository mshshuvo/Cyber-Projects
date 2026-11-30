"""Console, Markdown, JSON and CSV output."""
from __future__ import annotations

import csv
import io
import json

from .catalog import EXCEPTION, FAIL, MANUAL, NA, PASS, ERROR, SECTIONS, Check
from .engine import HostResult, ScanResult

CELL = {PASS: "pass", FAIL: "FAIL", EXCEPTION: "exc", MANUAL: "manual", NA: "n/a", ERROR: "ERROR"}


def _pct(v: float | None) -> str:
    return "  n/a" if v is None else f"{v:5.1f}%"


def _cut(s: str, n: int) -> str:
    return s if len(s) <= n else s[: n - 1] + "…"


def _checks_used(scan: ScanResult) -> list[Check]:
    return [r.check for r in scan.hosts[0].results] if scan.hosts else []


def console(scan: ScanResult, limit: int = 8) -> str:
    checks = _checks_used(scan)
    l2 = sum(1 for c in checks if c.level == 2)
    out = [f"CIS Linux Benchmark checker (read-only)  as of {scan.as_of}",
           f"Checks: {len(checks)} (Level 1: {len(checks) - l2}, Level 2: {l2})   Hosts: {len(scan.hosts)}",
           "=" * 100,
           f"{'Host':<12}{'OS':<26}{'Score':>7}{'w/ exc':>8}  PASS FAIL  EXC  MAN   NA  ERR  High fails"]
    for h in scan.hosts:
        high = sum(1 for r in h.results if r.status == FAIL and r.check.severity == "High")
        out.append(f"{_cut(h.hostname, 11):<12}{_cut(h.os_name, 25):<26}{_pct(h.score):>7}"
                   f"{_pct(h.score_with_exceptions):>8}  {h.count(PASS):>4} {h.count(FAIL):>4} "
                   f"{h.count(EXCEPTION):>4} {h.count(MANUAL):>4} {h.count(NA):>4} {h.count(ERROR):>4}  {high:>10}")
    out.append("Score = severity-weighted pass rate (High 3, Medium 2, Low 1). 'w/ exc' credits approved exceptions.")

    systemic = scan.systemic()
    if systemic:
        out += ["", "Systemic failures: fail on every host where they apply (fix the build image, not each host)"]
        for c, hosts in systemic[:limit]:
            out.append(f"  [{c.severity:<6}] {c.id:<20} {_cut(c.title, 70)}")
        if len(systemic) > limit:
            out.append(f"  ... {len(systemic) - limit} more in report.md")

    for h in scan.hosts:
        fails = h.failures()
        out += ["", f"{h.hostname}: {len(fails)} failure(s)" + (", top:" if fails else "")]
        for r in fails[:limit]:
            out.append(f"  [{r.check.severity:<6}] {r.check.id:<20} {_cut(r.evidence, 70)}")
        if len(fails) > limit:
            out.append(f"  ... {len(fails) - limit} more in report.md")
        errs = [r for r in h.results if r.status == ERROR]
        for r in errs[:3]:
            out.append(f"  [ERROR ] {r.check.id:<20} {_cut(r.evidence, 70)}")

    if scan.register_issues:
        out += ["", "Exception register issues"]
        for i in scan.register_issues:
            out.append(f"  {i.exception_id:<8} {i.code:<14} {_cut(i.detail, 74)}")
    return "\n".join(out)


def markdown(scan: ScanResult, org: str) -> str:
    checks = _checks_used(scan)
    md = [f"# CIS Linux Benchmark assessment: {org}", "",
          f"As of **{scan.as_of}**. {len(checks)} read-only checks across {len(scan.hosts)} host(s). "
          "Scores are severity-weighted pass rates (High 3, Medium 2, Low 1) over checks that "
          "returned PASS, FAIL or EXCEPTION.", "",
          "## Summary", "",
          "| Host | OS | Source | Score | With exceptions | Pass | Fail | Exception | Manual | N/A | Error |",
          "|---|---|---|---|---|---|---|---|---|---|---|"]
    for h in scan.hosts:
        src = f"snapshot {h.collected_at}" if h.kind == "snapshot" else "live"
        md.append(f"| {h.hostname} | {h.os_name} | {src} | {_pct(h.score).strip()} | "
                  f"{_pct(h.score_with_exceptions).strip()} | {h.count(PASS)} | {h.count(FAIL)} | "
                  f"{h.count(EXCEPTION)} | {h.count(MANUAL)} | {h.count(NA)} | {h.count(ERROR)} |")

    systemic = scan.systemic()
    if systemic:
        md += ["", "## Systemic failures", "",
               "These fail on every host where they apply. Fix them once in the build image or "
               "configuration management, not host by host.", "",
               "| Check | Severity | Title |", "|---|---|---|"]
        md += [f"| {c.id} | {c.severity} | {c.title} |" for c, _ in systemic]

    md += ["", "## Fleet matrix", "", "Checks that did not pass everywhere.", "",
           "| Check | Sev | " + " | ".join(h.hostname for h in scan.hosts) + " |",
           "|---|---|" + "---|" * len(scan.hosts)]
    for i, c in enumerate(checks):
        cells = [h.results[i].status for h in scan.hosts]
        if all(s in (PASS, NA) for s in cells):
            continue
        md.append(f"| {c.id} | {c.severity[0]} | " + " | ".join(CELL[s] for s in cells) + " |")

    for h in scan.hosts:
        md += ["", f"## {h.hostname}", ""]
        rows = [r for r in h.results if r.status not in (PASS, NA)]
        if not rows:
            md.append("All applicable checks pass.")
            continue
        sev = {"High": 0, "Medium": 1, "Low": 2}
        status_rank = {FAIL: 0, ERROR: 1, EXCEPTION: 2, MANUAL: 3}
        rows.sort(key=lambda r: (status_rank[r.status], sev[r.check.severity], r.check.id))
        for r in rows:
            c = r.check
            refs = c.refs
            md += [f"### {r.status}: {c.id} ({c.severity}) {c.title}", "",
                   f"- **Evidence:** {r.evidence}",
                   f"- **Why it matters:** {c.rationale}",
                   f"- **Remediation:** `{c.remediation}`" if r.status in (FAIL, EXCEPTION) else
                   "- **Next step:** verify manually or rerun with the access noted above",
                   f"- **CIS section:** {c.section_name} (Level {c.level})  |  CIS Controls v8.1 {refs['cis_v8']}  |  "
                   f"NIST CSF 2.0 {refs['nist_csf']}  |  ISO/IEC 27001:2022 {refs['iso27001']}  |  "
                   f"PCI DSS v4.0.1 {refs['pci_dss']}", ""]

    if scan.register_issues:
        md += ["## Exception register issues", "", "| Exception | Issue | Detail |", "|---|---|---|"]
        md += [f"| {i.exception_id} | {i.code} | {i.detail} |" for i in scan.register_issues]

    md += ["", "## Results by CIS section", "", "| Section | " +
           " | ".join(h.hostname for h in scan.hosts) + " |", "|---|" + "---|" * len(scan.hosts)]
    for num, name in SECTIONS.items():
        cells = []
        for h in scan.hosts:
            rs = [r for r in h.results if r.check.section == num and r.status in (PASS, FAIL, EXCEPTION)]
            cells.append(f"{sum(r.status == PASS for r in rs)}/{len(rs)}" if rs else "-")
        md.append(f"| {num} {name} | " + " | ".join(cells) + " |")
    md += ["", "> Generated by cis_check. Read-only assessment; the remediation commands are guidance "
           "to apply through change management, never automatically."]
    return "\n".join(md) + "\n"


def to_json(scan: ScanResult, org: str) -> str:
    return json.dumps({
        "organization": org,
        "as_of": scan.as_of.isoformat(),
        "hosts": [{
            "hostname": h.hostname, "os": h.os_name, "source": h.kind, "collected_at": h.collected_at,
            "score": None if h.score is None else round(h.score, 1),
            "score_with_exceptions": None if h.score_with_exceptions is None else round(h.score_with_exceptions, 1),
            "counts": {s: h.count(s) for s in CELL},
            "results": [{"id": r.check.id, "title": r.check.title, "section": r.check.section_name,
                         "level": r.check.level, "severity": r.check.severity, "status": r.status,
                         "evidence": r.evidence, "exception_id": r.exception_id or None,
                         "references": r.check.refs} for r in h.results],
        } for h in scan.hosts],
        "systemic_failures": [{"id": c.id, "hosts": hosts} for c, hosts in scan.systemic()],
        "exception_register_issues": [vars(i) for i in scan.register_issues],
    }, indent=2)


def to_csv(scan: ScanResult) -> str:
    buf = io.StringIO()
    w = csv.writer(buf, lineterminator="\n")
    w.writerow(["host", "check_id", "section", "level", "severity", "status", "evidence",
                "exception_id", "cis_v8", "nist_csf", "iso27001", "pci_dss", "remediation"])
    for h in scan.hosts:
        for r in h.results:
            refs = r.check.refs
            w.writerow([h.hostname, r.check.id, r.check.section_name, r.check.level, r.check.severity,
                        r.status, r.evidence, r.exception_id, refs["cis_v8"], refs["nist_csf"],
                        refs["iso27001"], refs["pci_dss"], r.check.remediation])
    return buf.getvalue()


def catalog_table(checks: list[Check]) -> str:
    lines = [f"{'ID':<20} {'Lvl':<4}{'Sev':<7}{'Section':<24} Title"]
    for c in checks:
        lines.append(f"{c.id:<20} L{c.level:<3}{c.severity:<7}{_cut(c.section_name, 23):<24} {c.title}")
    return "\n".join(lines)


__all__ = ["console", "markdown", "to_json", "to_csv", "catalog_table", "HostResult"]
