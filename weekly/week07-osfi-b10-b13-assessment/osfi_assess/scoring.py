"""Questionnaire scoring with evidence validation.

Self-assessments drift upward. This module keeps two numbers per question:
  self      the rating the control owner gave
  validated the rating after three auditor-style caps
     - "Established" (3) or better with no evidence reference          -> capped at 2
     - a control that must be tested, with no test in the last 12 months -> capped at 2
     - the register or incident log contradicts the claim (a linked finding
       on a Critical/High arrangement or an incident)                   -> capped at 2
The gap to target is measured on the validated rating.
"""
from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass, field
from datetime import date

from .catalog import QUESTIONS, TESTING_MONTHS, Question
from .models import SEV_RANK, Finding, Response, months_between

CAP = 2


@dataclass
class QResult:
    q: Question
    response: Response | None
    self_rating: int | None      # None = N/A (excluded from scores)
    validated: int | None
    reasons: list[str] = field(default_factory=list)
    contradicted_by: list[str] = field(default_factory=list)

    @property
    def owner(self) -> str:
        if self.response and self.response.owner:
            return self.response.owner
        return "CISO" if self.q.guideline == "B-13" else "Head of Third-Party Risk"


@dataclass
class Score:
    self_pct: float | None        # None when every question in scope is N/A
    validated_pct: float | None
    answered: int
    na: int


def _pct(pairs: list[tuple[int, int]]) -> float | None:
    total = sum(w for w, _ in pairs)
    return round(100 * sum(w * r for w, r in pairs) / (4 * total), 1) if total else None


def roll_up(results: list[QResult], key) -> dict[str, Score]:
    groups: dict[str, list[QResult]] = defaultdict(list)
    for r in results:
        groups[key(r)].append(r)
    out = {}
    for k, rs in groups.items():
        scored = [r for r in rs if r.self_rating is not None]
        out[k] = Score(_pct([(r.q.weight, r.self_rating) for r in scored]),
                       _pct([(r.q.weight, r.validated) for r in scored]),
                       len(scored), len(rs) - len(scored))
    return out


def gap_severity(q: Question, validated: int, target: int) -> str | None:
    gap = target - validated
    if gap <= 0:
        return None
    if validated == 0 and q.weight == 3:
        return "Critical"
    if (q.weight == 3 and gap >= 2) or (q.weight == 2 and gap >= 3):
        return "High"
    if q.weight == 3 or (q.weight == 2 and gap >= 2) or (q.weight == 1 and gap >= 3):
        return "Medium"
    return "Low"


def score_questionnaire(responses: dict[str, Response], evidence_findings: list[Finding], as_of: date,
                        target: int = 3) -> tuple[list[QResult], list[Finding]]:
    """Validate each response against evidence and the other inputs, then emit gap findings."""
    # Which finding codes are currently live, and for which subjects. Register findings count only
    # if they sit on a material arrangement (the caller filters); incident findings always count.
    live: dict[str, list[str]] = defaultdict(list)
    for f in evidence_findings:
        live[f.code].append(f.subject)

    results: list[QResult] = []
    findings: list[Finding] = []
    for q in QUESTIONS:
        resp = responses.get(q.id)
        if resp is None:
            r = QResult(q, None, 0, 0, ["no response recorded (scored 0)"])
        elif resp.rating is None:
            r = QResult(q, resp, None, None)
            if q.weight >= 2:
                why = f"justification: {resp.comment}" if resp.comment else "no justification recorded"
                findings.append(Finding("NA_CORE_EXPECTATION", "Low" if resp.comment else "Medium", q.id,
                                        "Expectation marked not applicable",
                                        f"{q.text} Marked N/A ({why}). B-10 and B-13 apply to all FRFIs, "
                                        "scaled to size and complexity.", q.ref, r.owner, "questionnaire"))
            results.append(r)
            continue
        else:
            r = QResult(q, resp, resp.rating, resp.rating)
            if resp.rating >= 3 and not resp.evidence:
                r.reasons.append("no evidence referenced")
            if resp.rating >= 3 and q.requires_testing:
                if resp.last_tested is None:
                    r.reasons.append("never tested")
                elif months_between(resp.last_tested, as_of) > TESTING_MONTHS:
                    r.reasons.append(f"last tested {resp.last_tested.isoformat()} (over {TESTING_MONTHS} months)")
            if resp.rating >= 3:
                for code in q.linked:
                    r.contradicted_by += [f"{code} {s}" for s in live.get(code, [])]
                if r.contradicted_by:
                    r.reasons.append("contradicted by " + ", ".join(sorted(set(r.contradicted_by))))
            if r.reasons:
                r.validated = min(r.validated, CAP)
        results.append(r)

        sev = gap_severity(q, r.validated, target)
        if sev and r.contradicted_by:
            # An overstated rating that the data contradicts is itself a governance issue.
            floor = {3: "High", 2: "Medium"}.get(q.weight)
            if floor and SEV_RANK[sev] > SEV_RANK[floor]:
                sev = floor
        if sev:
            detail = f"{q.text} Self {r.self_rating}, validated {r.validated}, target {target}"
            if r.reasons:
                detail += f" ({'; '.join(r.reasons)})"
            code = "CONTRADICTED_RATING" if r.contradicted_by else \
                   "UNSUPPORTED_RATING" if r.validated < (r.self_rating or 0) else \
                   "NOT_ASSESSED" if resp is None else "MATURITY_GAP"
            findings.append(Finding(code, sev, q.id, f"{q.guideline} {q.section}: below target maturity",
                                    detail + ".", q.ref, r.owner, "questionnaire"))
    return results, findings
