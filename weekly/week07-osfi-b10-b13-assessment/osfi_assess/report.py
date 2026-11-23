"""Console, Markdown, JSON and CSV outputs, plus a blank questionnaire template."""
from __future__ import annotations

import csv
import io
import json
from collections import Counter

from .catalog import MATURITY, QUESTIONS
from .engine import Assessment
from .models import SEVERITIES


def _trim(text: str, width: int) -> str:
    return text if len(text) <= width else text[: width - 1] + "…"


def _p(pct: float | None) -> str:
    return "  n/a " if pct is None else f"{pct:5.1f}%"


def _bar(pct: float | None, width: int = 20) -> str:
    if pct is None:
        return ""
    n = round(pct / 100 * width)
    return "#" * n + "." * (width - n)


def _guideline(r) -> str:
    return r.q.guideline


def _area(r) -> str:
    return f"{r.q.guideline} {r.q.area}"


def headline(a: Assessment) -> list[str]:
    sev = a.by_severity()
    tiers = a.tiers()
    overstated = sum(1 for r in a.results if r.self_rating is not None and r.validated < r.self_rating)
    na = sum(1 for r in a.results if r.self_rating is None)
    return [
        f"Questions: {len(a.results)} ({na} N/A)   Target maturity: {a.target} ({MATURITY[a.target].split(' (')[0]})",
        f"Ratings lowered on validation: {overstated} (no evidence, untested, or contradicted by the register/incidents)",
        f"Third-party arrangements: {len(a.arrangements)}  ("
        + ", ".join(f"{t} {tiers.get(t, 0)}" for t in SEVERITIES) + f")   Incidents reviewed: {a.incidents}",
        f"Findings: {len(a.findings)}  (" + ", ".join(f"{s} {sev.get(s, 0)}" for s in SEVERITIES) + ")"
        f"   Actions: {len(a.actions)}  ("
        + ", ".join(f"{p} {n}" for p, n in sorted(Counter(x.priority for x in a.actions).items())) + ")",
    ]


def console_report(a: Assessment, limit: int = 12) -> str:
    title = f"OSFI B-10 / B-13 self-assessment{': ' + a.institution if a.institution else ''}  (as of {a.as_of})"
    out = [title, "=" * 104]
    out += headline(a)
    out += ["", "Maturity scores (weighted; self-assessed vs evidence-validated)"]
    for g, s in sorted(a.scores(_guideline).items()):
        out.append(f"  {g:<52} self {_p(s.self_pct)}  validated {_p(s.validated_pct)}  {_bar(s.validated_pct)}")
    for k, s in sorted(a.scores(_area).items()):
        out.append(f"    {_trim(k, 50):<50} self {_p(s.self_pct)}  validated {_p(s.validated_pct)}  "
                   f"{_bar(s.validated_pct)}")

    out += ["", "Third-party arrangements by tier (B-10 s.2.1)"]
    out.append(f"  {'ID':<7}{'Tier':<10}{'Pts':<5}{'Provider':<30}{'Service':<32}Findings")
    for arr in a.arrangements[:limit]:
        worst = Counter(f.severity for f in arr.findings)
        fs = ", ".join(f"{worst[s]} {s[0]}" for s in SEVERITIES if worst.get(s)) or "-"
        out.append(f"  {arr.tp.id:<7}{arr.tier:<10}{arr.points:<5}{_trim(arr.tp.name, 28):<30}"
                   f"{_trim(arr.tp.service, 30):<32}{fs}")
    if len(a.arrangements) > limit:
        out.append(f"  ... {len(a.arrangements) - limit} more in report.md")

    out += ["", "Top findings"]
    for f in a.findings[:limit]:
        out.append(f"  [{f.severity:<8}] {f.code:<26} {f.subject:<14} {_trim(f.detail, 92)}")
    if len(a.findings) > limit:
        out.append(f"  ... {len(a.findings) - limit} more in report.md / action_plan.csv")
    for w in a.warnings:
        out.append(f"  warning: {w}")
    return "\n".join(out)


def _md(text: str) -> str:
    return text.replace("|", "\\|")


def markdown_report(a: Assessment) -> str:
    md = [f"# OSFI B-10 / B-13 self-assessment{': ' + a.institution if a.institution else ''}", "",
          f"As of: {a.as_of}  ", f"Target maturity: {a.target} ({MATURITY[a.target]})", ""]
    md += [f"- {line}" for line in headline(a)]
    md += ["", "> Self-assessment support only. Question wording paraphrases OSFI expectations; read "
               "Guidelines B-10 and B-13 and the Incident Reporting Advisory for the authoritative text.", ""]

    md += ["## Maturity scores", "", "| Scope | Self-assessed | Validated | Answered | N/A |", "|---|---|---|---|---|"]
    for k, s in sorted(a.scores(_guideline).items()) + sorted(a.scores(_area).items()):
        md.append(f"| {k} | {_p(s.self_pct).strip()} | **{_p(s.validated_pct).strip()}** | {s.answered} | {s.na} |")

    lowered = [r for r in a.results if r.self_rating is not None and r.validated < r.self_rating]
    if lowered:
        md += ["", "## Ratings lowered on validation", "",
               "| Question | Reference | Self | Validated | Why |", "|---|---|---|---|---|"]
        for r in lowered:
            md.append(f"| {r.q.id} | {r.q.ref} | {r.self_rating} | {r.validated} | {_md('; '.join(r.reasons))} |")

    md += ["", "## Third-party arrangements (B-10 s.2.1 tiering)", "",
           "| ID | Provider | Service | Tier | Basis | Owner | Findings |", "|---|---|---|---|---|---|---|"]
    for arr in a.arrangements:
        codes = ", ".join(sorted({f.code for f in arr.findings})) or "-"
        md.append(f"| {arr.tp.id} | {_md(arr.tp.name)} | {_md(arr.tp.service)} | {arr.tier} | {_md(arr.basis)} | "
                  f"{_md(arr.tp.owner or '(none)')} | {codes} |")

    md += ["", "## Findings", "", "| Severity | Code | Subject | Detail | Reference |", "|---|---|---|---|---|"]
    for f in a.findings:
        md.append(f"| {f.severity} | {f.code} | {f.subject} | {_md(f.detail)} | {_md(f.reference)} |")

    md += ["", "## Workload by owner", "", "| Owner | P1 | P2 | P3 | P4 | Total |", "|---|---|---|---|---|---|"]
    load: dict[str, Counter] = {}
    for act in a.actions:
        load.setdefault(act.owner, Counter())[act.priority] += 1
    for owner, c in sorted(load.items(), key=lambda kv: (-kv[1]["P1"], -kv[1]["P2"], -sum(kv[1].values()), kv[0])):
        md.append(f"| {_md(owner)} | {c['P1']} | {c['P2']} | {c['P3']} | {c['P4']} | {sum(c.values())} |")

    md += ["", "## Action plan", "", "| ID | Priority | Due | Owner | Subject | Action |", "|---|---|---|---|---|---|"]
    for act in a.actions:
        md.append(f"| {act.id} | {act.priority} | {act.due} | {_md(act.owner)} | {act.subject} | {_md(act.action)} |")
    if a.warnings:
        md += ["", "## Warnings", ""] + [f"- {w}" for w in a.warnings]
    return "\n".join(md) + "\n"


def json_report(a: Assessment) -> str:
    def score(s):
        return {"self_pct": s.self_pct, "validated_pct": s.validated_pct, "answered": s.answered, "na": s.na}
    data = {
        "institution": a.institution, "as_of": a.as_of.isoformat(), "target": a.target,
        "summary": {"findings": dict(a.by_severity()), "tiers": dict(a.tiers()), "actions": len(a.actions),
                    "incidents": a.incidents},
        "scores": {"guideline": {k: score(s) for k, s in a.scores(_guideline).items()},
                   "area": {k: score(s) for k, s in a.scores(_area).items()}},
        "questions": [{"id": r.q.id, "reference": r.q.ref, "weight": r.q.weight, "self": r.self_rating,
                       "validated": r.validated, "reasons": r.reasons} for r in a.results],
        "arrangements": [{"id": x.tp.id, "name": x.tp.name, "tier": x.tier, "computed_tier": x.computed_tier,
                          "points": x.points, "basis": x.basis, "findings": [f.code for f in x.findings]}
                         for x in a.arrangements],
        "findings": [vars(f) for f in a.findings],
        "actions": [{**vars(x), "due": x.due.isoformat()} for x in a.actions],
        "warnings": a.warnings,
    }
    return json.dumps(data, indent=2) + "\n"


def action_plan_csv(a: Assessment) -> str:
    buf = io.StringIO()
    w = csv.writer(buf, lineterminator="\n")
    w.writerow(["id", "priority", "due", "severity", "owner", "subject", "action", "finding", "reference", "status"])
    for x in a.actions:
        w.writerow([x.id, x.priority, x.due.isoformat(), x.severity, x.owner, x.subject, x.action, x.finding,
                    x.reference, "Open"])
    return buf.getvalue()


def questionnaire_template() -> str:
    """Blank responses.csv with the question text alongside, ready to fill in."""
    buf = io.StringIO()
    w = csv.writer(buf, lineterminator="\n")
    w.writerow(["question_id", "rating", "evidence", "owner", "last_tested", "comment",
                "reference", "weight", "requires_testing", "question", "expected_evidence"])
    for q in QUESTIONS:
        w.writerow([q.id, "", "", "", "", "", q.ref, q.weight, "yes" if q.requires_testing else "no", q.text,
                    q.evidence])
    return buf.getvalue()
