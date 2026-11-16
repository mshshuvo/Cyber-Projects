"""Console, Markdown, JSON and CSV outputs. Every value shown is already masked."""
from __future__ import annotations

import csv
import io
import json
from collections import Counter

from .detectors import KINDS, LABELS, SENSITIVITY
from .scanner import REFS, SEVERITIES, TYPE_LABEL, Location, ScanResult

SHORT = {"SIN": "SIN", "HEALTH_ID": "Health", "PASSPORT": "Passport", "DOB": "DOB", "NAME": "Name",
         "EMAIL": "Email", "PHONE": "Phone", "POSTAL_CODE": "Postal", "IP_ADDRESS": "IP"}


def _trim(text: str, width: int) -> str:
    return text if len(text) <= width else text[: width - 1] + "…"


def _cats(loc: Location) -> str:
    return ", ".join(f"{loc.counts[k]} {SHORT[k]}" for k in loc.kinds)


def headline(r: ScanResult) -> list[str]:
    sev = r.by_severity()
    pii_locs = [l for l in r.locations if l.kinds]
    high = sum(1 for l in pii_locs if l.sensitivity == "High")
    unmapped = sum(1 for l in pii_locs if l.rule is None)
    uniq = ", ".join(f"{r.unique_subjects[k]} {SHORT[k]}" for k in KINDS if r.unique_subjects.get(k))
    out = [
        f"Files: {r.files_seen} on disk, {r.documents} documents read (archive members included), "
        f"{r.records:,} records",
        f"Personal information in {len(pii_locs)} locations ({high} high-sensitivity, {unmapped} with no register entry)",
        f"Values found: {r.total_values}   Unique values: {uniq}",
        f"Findings: {len(r.findings)}  (" + ", ".join(f"{s} {sev.get(s, 0)}" for s in SEVERITIES) + ")"
        f"  |  coverage gaps {len(r.gaps)}",
    ]
    if r.test_values:
        out.append(f"Test/fictional-range values: {r.test_values} of {r.total_values} "
                   "(SIN prefix 0/8, NANP 555-01xx, reserved email domains, RFC 5737 IPs)")
    return out


def console_report(r: ScanResult, limit: int = 15) -> str:
    out = [f"Personal information discovery: {r.root}  (as of {r.as_of})", "=" * 100]
    out += headline(r)
    out += ["", "Data inventory, worst first"]
    out.append(f"  {'Worst':<9}{'Sens':<7}{'Location':<46}{'Register':<9}{'Categories':<34}Retention")
    for loc in [l for l in r.locations if l.kinds][:limit]:
        out.append(f"  {loc.worst:<9}{loc.sensitivity:<7}{_trim(loc.path, 44):<46}{(loc.rule.id if loc.rule else '-'):<9}"
                   f"{_trim(_cats(loc), 32):<34}{_trim(loc.retention, 40)}")
    clean = [l for l in r.locations if not l.kinds]
    if clean:
        out.append(f"  ({len(clean)} location(s) with no personal information: "
                   f"{_trim(', '.join(l.path for l in clean), 60)})")
    out += ["", "Findings (values masked)"]
    for f in r.findings[:limit]:
        out.append(f"  [{f.severity:<8}] {f.id} {f.type:<22} {_trim(f.path, 40):<41} {_trim(f.detail, 84)}")
    if len(r.findings) > limit:
        out.append(f"  ... {len(r.findings) - limit} more in report.md / findings.csv")
    return "\n".join(out)


def markdown_report(r: ScanResult) -> str:
    md = [f"# Personal information discovery report", "",
          f"Scan root: `{r.root}`  ", f"As of: {r.as_of}", ""]
    md += [f"- {line}" for line in headline(r)]
    md += ["", "> Values are masked. The report still describes where personal information lives: "
               "protect it like the data itself.", ""]

    md += ["## Findings by type", "", "| Type | Count | Worst | References |", "|---|---|---|---|"]
    by_type: dict[str, list] = {}
    for f in r.findings:
        by_type.setdefault(f.type, []).append(f)
    for t, fs in by_type.items():
        md.append(f"| {TYPE_LABEL[t]} | {len(fs)} | {fs[0].severity} | {'; '.join(REFS[t])} |")

    md += ["", "## Data inventory", "",
           "| Location | Class | Register / purpose | Owner | Categories | PII records | Unique (keyed) | "
           "Sensitivity | Data date | Retention |", "|---|---|---|---|---|---|---|---|---|---|"]
    for loc in [l for l in r.locations if l.kinds]:
        rule = f"{loc.rule.id}: {loc.rule.purpose}" if loc.rule else "**none**"
        owner = (loc.rule.owner or "**none**") if loc.rule else "-"
        uniq = ", ".join(f"{len(v)} {SHORT[k]}" for k, v in loc.unique.items() if k in ("SIN", "EMAIL", "PHONE",
                                                                                         "HEALTH_ID", "PASSPORT") and v)
        md.append(f"| `{loc.path}` | {loc.klass} | {rule} | {owner} | {_cats(loc)} | {loc.pii_records}/{loc.records} | "
                  f"{uniq or '-'} | {loc.sensitivity} | {loc.data_date or '?'} ({loc.date_source}) | {loc.retention} |")

    md += ["", "## Findings", ""]
    for f in r.findings:
        md += [f"### {f.id} [{f.severity}] {TYPE_LABEL[f.type]}", "",
               f"- **Location:** `{f.path}`" + (f" (register {f.rule_id})" if f.rule_id else ""),
               f"- **Detail:** {f.detail}"]
        if f.examples:
            md.append(f"- **Examples (masked):** {', '.join(f'`{e}`' for e in f.examples)}")
        if f.action:
            md.append(f"- **Action:** {f.action}")
        md += [f"- **References:** {'; '.join(f.refs)}", ""]

    notes = Counter()
    for loc in r.locations:
        notes.update(loc.notes)
    roles = sum(l.roles_skipped for l in r.locations)
    md += ["## Detection notes", ""]
    for n, c in sorted(notes.items()):
        md.append(f"- {n}: {c}")
    md.append(f"- Role mailboxes (info@, support@, ...) not counted as personal information: {roles}")
    md += ["", "## Categories and sensitivity", "", "| Category | Sensitivity | Values found |", "|---|---|---|"]
    totals = r.category_totals()
    for k in KINDS:
        md.append(f"| {LABELS[k]} | {SENSITIVITY[k]} | {totals.get(k, 0)} |")
    md += ["", "---", "*Generated by pii_scan. Unique counts use an HMAC with a per-run random key and are not "
               "comparable between runs.*", ""]
    return "\n".join(md)


def json_report(r: ScanResult) -> str:
    return json.dumps({
        "root": r.root, "as_of": r.as_of.isoformat(),
        "summary": {"files": r.files_seen, "documents": r.documents, "records": r.records,
                    "values": r.total_values, "test_values": r.test_values,
                    "unique_values": r.unique_subjects, "findings": dict(r.by_severity()),
                    "coverage_gaps": len(r.gaps)},
        "inventory": [inventory_row(l) for l in r.locations if l.kinds],
        "findings": [{"id": f.id, "severity": f.severity, "type": f.type, "path": f.path, "register": f.rule_id,
                      "categories": f.kinds, "count": f.count, "detail": f.detail, "examples": f.examples,
                      "action": f.action, "references": f.refs} for f in r.findings],
        "gaps": [{"path": g.path, "reason": g.reason} for g in r.gaps],
    }, indent=2)


def inventory_row(loc: Location) -> dict:
    return {
        "location": loc.path, "class": loc.klass, "format": loc.fmt,
        "register_id": loc.rule.id if loc.rule else "", "purpose": loc.rule.purpose if loc.rule else "",
        "owner": loc.rule.owner if loc.rule else "", "legal_basis": loc.rule.legal_basis if loc.rule else "",
        "categories": ";".join(loc.kinds), "sensitivity": loc.sensitivity,
        "records": loc.records, "records_with_pii": loc.pii_records,
        **{f"n_{k.lower()}": loc.counts.get(k, 0) for k in KINDS},
        "unique_sin": len(loc.unique.get("SIN", ())), "unique_email": len(loc.unique.get("EMAIL", ())),
        "identity_kit_records": len(loc.kit_records), "minors": len(loc.minors),
        "data_date": loc.data_date.isoformat() if loc.data_date else "", "date_source": loc.date_source,
        "retention_rule": loc.rule.retain_text if loc.rule else "", "retention_status": loc.retention,
        "rows_past_retention": loc.rows_expired, "rows_under_statutory_min": loc.rows_held,
        "worst_finding": loc.worst,
    }


def _csv(rows: list[dict]) -> str:
    buf = io.StringIO()
    if rows:
        w = csv.DictWriter(buf, fieldnames=list(rows[0]), lineterminator="\n")
        w.writeheader()
        w.writerows(rows)
    return buf.getvalue()


def inventory_csv(r: ScanResult) -> str:
    return _csv([inventory_row(l) for l in r.locations if l.kinds])


def findings_csv(r: ScanResult) -> str:
    return _csv([{"id": f.id, "severity": f.severity, "type": f.type, "path": f.path, "register": f.rule_id,
                  "categories": ";".join(f.kinds), "count": f.count, "detail": f.detail,
                  "examples": " | ".join(f.examples), "action": f.action, "references": "; ".join(f.refs)}
                 for f in r.findings])
