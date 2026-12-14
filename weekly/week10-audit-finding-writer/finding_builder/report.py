"""Outputs: console summary, Markdown report, JSON, and a CSV finding register.

The CSV register uses the same columns load_prior() reads, so this cycle's register is next
cycle's repeat-finding baseline.
"""
from __future__ import annotations

import csv
import io
import json
from dataclasses import asdict

from .models import ATTRIBUTES, SEVERITY_ORDER, Finding
from .portfolio import Portfolio, summary
from .rating import BANDS, rubric_text

ISO_LABEL = {"MAJOR_NC": "Major NC", "MINOR_NC": "Minor NC", "OFI": "OFI", "": "-"}
RANK = {b: i for i, b in enumerate(reversed(BANDS))}   # Critical first


def ordered(pf: Portfolio) -> list[Finding]:
    return sorted(pf.findings, key=lambda f: (RANK[f.rating.final], -f.rating.score, f.id))


def _short(text: str, n: int) -> str:
    return text if len(text) <= n else text[: n - 1] + "…"


def _override(f: Finding) -> str:
    r = f.rating
    if not r.proposed or r.proposed == r.computed:
        return ""
    arrow = "downgrade" if BANDS.index(r.proposed) < BANDS.index(r.computed) else "upgrade"
    return {"ACCEPTED": f"{arrow} to {r.proposed} accepted",
            "UNJUSTIFIED": f"{arrow} to {r.proposed} REJECTED: no rationale",
            "NEEDS_APPROVAL": f"{arrow} to {r.proposed} HELD: needs approver"}[r.override]


def console(pf: Portfolio) -> str:
    s = summary(pf)
    eng = pf.engagement
    out = [f"Audit findings: {eng.name}  (as of {pf.as_of})", "=" * 76]
    br = s["by_rating"]
    out.append(f"{s['findings']} findings: " + ", ".join(f"{v} {k}" for k, v in br.items() if v)
               + f"   ISO 27001: {s['iso']['MAJOR_NC']} major, {s['iso']['MINOR_NC']} minor, "
               f"{s['iso']['OFI']} OFI")
    st = s["by_status"]
    out.append(f"Drafting: {st['READY']} ready, {st['NEEDS_WORK']} need work, "
               f"{st['INCOMPLETE']} incomplete   Repeats: {s['repeats']}   "
               f"Overrides: {s['overrides_accepted']} accepted, {s['overrides_unjustified']} held")
    out.append(f"Overall opinion: {pf.opinion}")
    if pf.opinion_as_proposed != pf.opinion:
        out.append(f"  Proposed ratings alone would give: {pf.opinion_as_proposed}")
    out += ["", f"{'ID':<6} {'Rating':<9} {'IxL':<6} {'ISO':<9} {'Status':<11} Title"]
    for f in ordered(pf):
        r = f.rating
        out.append(f"{f.id:<6} {r.final:<9} {r.impact}x{r.likelihood:<4} "
                   f"{ISO_LABEL[r.iso_class]:<9} {f.status:<11} {_short(f.title, 40)}")
        notes = [n for n in (_override(f), f.repeat_status and
                             f"repeat of {f.repeat_of} ({f.repeat_status.lower().replace('_', ' ')})")
                 if n]
        if notes:
            out.append(f"{'':<6} └ {'; '.join(notes)}")

    if pf.themes:
        out += ["", "Shared root causes:"]
        for t, ids in pf.themes.items():
            out.append(f"  {t:<32} {', '.join(ids)}")
    if pf.systemic:
        out += ["", "Systemic nonconformity:"]
        for sy in pf.systemic:
            out.append(f"  {sy['control']:<20} {', '.join(sy['findings'])}  -> consider one major NC")
    if pf.inconsistent:
        out += ["", "Inconsistent ratings (same impact and likelihood, different rating):"]
        for g in pf.inconsistent:
            out.append(f"  {g['impact']}x{g['likelihood']}: " +
                       ", ".join(f"{k}={v}" for k, v in g["findings"].items()))

    issues = [(f, i) for f in ordered(pf) for i in f.issues if i.severity != "info"]
    if issues:
        out += ["", f"Fix before issuing ({len(issues)}):"]
        for f, i in sorted(issues, key=lambda x: (SEVERITY_ORDER[x[1].severity], x[0].id))[:14]:
            out.append(f"  {f.id:<6} {i.severity.upper():<5} {i.code:<24} {_short(i.message, 60)}")
        if len(issues) > 14:
            out.append(f"  ... {len(issues) - 14} more in report.md")
    return "\n".join(out)


def markdown(pf: Portfolio) -> str:
    s = summary(pf)
    eng = pf.engagement
    md = [f"# Audit report: {eng.name}", ""]
    for k in ("period", "scope", "auditor", "entity"):
        if eng.fields.get(k):
            md.append(f"- **{k.title()}:** {eng.fields[k]}")
    md += [f"- **Report date:** {pf.as_of}", "", "## Summary", "",
           f"**Overall opinion: {pf.opinion}.**"]
    if pf.opinion_as_proposed != pf.opinion:
        md.append(f"The ratings proposed in fieldwork would have given *{pf.opinion_as_proposed}*; "
                  "held overrides are rated by the rubric until justified.")
    md += ["", "| Rating | Findings |", "|---|---|"]
    md += [f"| {k} | {v} |" for k, v in s["by_rating"].items()]
    md += ["", f"ISO/IEC 27001 grading: {s['iso']['MAJOR_NC']} major nonconformities, "
           f"{s['iso']['MINOR_NC']} minor, {s['iso']['OFI']} "
           f"opportunit{'y' if s['iso']['OFI'] == 1 else 'ies'} for improvement. "
           f"Repeat findings: {s['repeats']}.", ""]
    if pf.themes:
        md += ["### Shared root causes", "", "| Theme | Findings |", "|---|---|"]
        md += [f"| {t} | {', '.join(ids)} |" for t, ids in pf.themes.items()] + [""]
    if pf.systemic:
        md += ["### Systemic nonconformities", ""]
        md += [f"- **{sy['control']}**: {sy['note']} ({', '.join(sy['findings'])})."
               for sy in pf.systemic] + [""]
    if pf.inconsistent:
        md += ["### Rating consistency", ""]
        md += [f"- Impact {g['impact']} x likelihood {g['likelihood']} rated differently: " +
               ", ".join(f"{k} {v}" for k, v in g["findings"].items()) for g in pf.inconsistent]
        md.append("")

    md += ["## Findings register", "", "| ID | Title | Rating | ISO | Owner | Due | Draft status |",
           "|---|---|---|---|---|---|---|"]
    for f in ordered(pf):
        md.append(f"| {f.id} | {f.title} | {f.rating.final} | {ISO_LABEL[f.rating.iso_class]} | "
                  f"{f.get('owner') or '—'} | {f.get('due') or '—'} | {f.status} |")
    md.append("")

    for f in ordered(pf):
        r = f.rating
        md += [f"## {f.id} {f.title}", "",
               f"**Rating: {r.final}** (impact {r.impact} x likelihood {r.likelihood} = {r.score})"
               f" · ISO 27001: {ISO_LABEL[r.iso_class]} · Controls: {', '.join(f.controls) or '—'}"
               f" · Evidence: {f.get('evidence') or '—'}", ""]
        for a in ATTRIBUTES:
            md += [f"**{a.title()}.** {f.attrs.get(a) or '*Not stated.*'}", ""]
        if f.get("response"):
            md += [f"**Management response.** {f.get('response')}", ""]
        md += [f"**Action owner:** {f.get('owner') or '—'} · **Due:** {f.get('due') or '—'}", ""]
        md.append("<details><summary>Rating basis and drafting review</summary>\n")
        md += [f"- {x}" for x in r.factors]
        if _override(f):
            md.append(f"- Proposed {r.proposed}: {_override(f)}"
                      + (f". Rationale: {f.get('rating_rationale')}" if f.get('rating_rationale') else ""))
        if f.repeat_of:
            md.append(f"- Repeat of {f.repeat_of} ({f.repeat_status.replace('_', ' ').lower()})")
        if f.issues:
            md.append("")
            md += [f"- `{i.code}` **{i.severity}**: {i.message}" for i in
                   sorted(f.issues, key=lambda i: SEVERITY_ORDER[i.severity])]
        md += ["", "Sentence placement from notes:", ""]
        md += [f"- *{s_.attribute}* ({s_.source}): {s_.text}" for s_ in f.sentences]
        md += ["", "</details>", ""]

    md += ["## Rating method", "", "```", rubric_text(pf.rubric), "```", "",
           "*Generated by finding_builder. Ratings follow the published rubric; any override is "
           "shown with its rationale.*", ""]
    return "\n".join(md)


def to_json(pf: Portfolio) -> str:
    data = {"engagement": pf.engagement.name, "fields": pf.engagement.fields,
            "as_of": str(pf.as_of), "summary": summary(pf), "themes": pf.themes,
            "systemic": pf.systemic, "inconsistent": pf.inconsistent, "findings": []}
    for f in ordered(pf):
        data["findings"].append({
            "id": f.id, "title": f.title, "status": f.status, "controls": f.controls,
            "fields": f.fields, "attributes": f.attrs, "rating": asdict(f.rating),
            "repeat_of": f.repeat_of, "repeat_status": f.repeat_status, "themes": f.themes,
            "issues": [asdict(i) for i in f.issues],
            "sentences": [asdict(s) for s in f.sentences]})
    return json.dumps(data, indent=2, default=str)


REGISTER_COLUMNS = ["finding_id", "engagement", "title", "control", "rating", "iso_class",
                    "owner", "due", "status", "closed", "cause", "repeat_of", "draft_status"]


def to_csv(pf: Portfolio) -> str:
    buf = io.StringIO()
    w = csv.DictWriter(buf, fieldnames=REGISTER_COLUMNS, lineterminator="\n")
    w.writeheader()
    for f in ordered(pf):
        w.writerow({"finding_id": f.id, "engagement": pf.engagement.name, "title": f.title,
                    "control": "; ".join(f.controls), "rating": f.rating.final,
                    "iso_class": f.rating.iso_class, "owner": f.get("owner"), "due": f.get("due"),
                    "status": "open", "closed": "", "cause": f.attrs.get("cause", ""),
                    "repeat_of": f.repeat_of, "draft_status": f.status})
    return buf.getvalue()
