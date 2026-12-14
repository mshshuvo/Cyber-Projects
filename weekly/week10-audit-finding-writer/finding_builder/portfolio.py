"""Engagement-level analysis: repeats, shared root causes, systemic control failure, opinion.

A list of individually reasonable findings can still tell the wrong story. This module looks
across them: is this the same issue as last year's "closed" finding, do four findings share
one root cause, do three minor nonconformities against one control add up to a major, and
did rating overrides soften the overall opinion?
"""
from __future__ import annotations

import csv
import re
from collections import defaultdict
from dataclasses import dataclass, field
from datetime import date
from pathlib import Path

from .models import Engagement, Finding, Issue, PriorFinding, WARN
from .quality import check_attributes, check_governance, tokens
from .rating import BANDS, rate

# Root-cause themes, matched against the cause statement. A theme shared by several findings
# is usually the real finding: fix the theme and several symptoms go away.
THEMES: dict[str, str] = {
    "Ownership and accountability": r"\b(no (owner|backup|deputy)|not assigned|unclear "
                                    r"(owner|responsibilit)|left the (company|bank|role)|"
                                    r"nobody|no one)\b",
    "Manual hand-offs": r"\b(manual(ly)?|spreadsheet|by email|emailed|paper)\b",
    "Monitoring and reconciliation": r"\b(no reconciliation|not reconciled|not reviewed|"
                                     r"no (monitoring|review|alert)|not monitored)\b",
    "Policy and standards gaps": r"\b(no (policy|standard|procedure)|not defined|does not "
                                 r"(define|specify|cover)|silent on|outdated|retired)\b",
    "Tooling and automation": r"\b(not integrated|no integration|tool (does|cannot)|"
                              r"not automated|no automation|legacy|does not support)\b",
    "Third-party management": r"\b(vendor|supplier|third[- ]party|outsourc\w+|provider)\b",
    "Awareness and capacity": r"\b(training|not aware|unaware|resourc\w+|workload|"
                              r"staff turnover|vacan\w+)\b",
}

# Overall opinion scale (best to worst) and the rule that sets it.
OPINIONS = ("Effective", "Some improvement needed", "Major improvement needed", "Unsatisfactory")


@dataclass
class Portfolio:
    engagement: Engagement
    as_of: date
    themes: dict[str, list[str]] = field(default_factory=dict)
    systemic: list[dict] = field(default_factory=list)
    inconsistent: list[dict] = field(default_factory=list)
    opinion: str = ""
    opinion_as_proposed: str = ""
    rubric: dict = field(default_factory=dict)

    @property
    def findings(self) -> list[Finding]:
        return self.engagement.findings


def load_prior(path: Path) -> list[PriorFinding]:
    """Read last cycle's register (the register.csv this tool writes works as input)."""
    with path.open(newline="", encoding="utf-8") as fh:
        rows = list(csv.DictReader(fh))
    need = {"finding_id", "title", "control", "status"}
    if rows and not need <= set(rows[0]):
        raise ValueError(f"{path} needs columns {sorted(need)}")
    return [PriorFinding(r["finding_id"], r.get("engagement", ""), r["title"], r["control"],
                         r.get("cause", ""), r.get("rating", ""), r["status"],
                         r.get("closed", "")) for r in rows]


def _controls(text: str) -> set[str]:
    return {c.strip().upper() for c in re.split(r"[;,]", text) if c.strip()}


def stems(text: str) -> set[str]:
    """Content words cut to five letters, so 'terminated' and 'termination' match."""
    return {w[:5] for w in tokens(text)}


def similarity(a: str, b: str) -> float:
    """Jaccard overlap of stemmed content words (0..1)."""
    sa, sb = stems(a), stems(b)
    return len(sa & sb) / len(sa | sb) if sa and sb else 0.0


def repeat_score(f: Finding, p: PriorFinding) -> float:
    """How strongly a current finding matches a prior one; 0 means no match.

    Titles and causes are compared separately, since a repeat is often reworded in one but
    not the other. A match needs the same control and a similar issue, or a very similar
    issue under any control (controls get renumbered between framework versions).
    """
    s = max(similarity(f.title, p.title), similarity(f.attrs.get("cause", ""), p.cause))
    shared = bool({c.upper() for c in f.controls} & _controls(p.control))
    if shared and s >= 0.25:
        return s + 0.5
    return s if s >= 0.5 else 0.0


def match_repeats(findings: list[Finding], prior: list[PriorFinding]) -> dict[str, PriorFinding]:
    """Pair findings with prior findings, best matches first, each used at most once."""
    pairs = sorted(((repeat_score(f, p), f.id, p) for f in findings for p in prior),
                   key=lambda x: -x[0])
    used_f: set[str] = set()
    used_p: set[str] = set()
    out: dict[str, PriorFinding] = {}
    for score, fid, p in pairs:
        if score > 0 and fid not in used_f and p.id not in used_p:
            out[fid] = p
            used_f.add(fid)
            used_p.add(p.id)
    return out


def assign_themes(f: Finding) -> list[str]:
    cause = f.attrs.get("cause", "")
    return [name for name, pat in THEMES.items() if re.search(pat, cause, re.I)]


def opinion_for(ratings: list[str]) -> str:
    """Any Critical: Unsatisfactory. Two or more High: Major improvement needed.
    One High or three or more Medium: Some improvement needed. Otherwise Effective."""
    n = {b: ratings.count(b) for b in BANDS}
    if n["Critical"]:
        return OPINIONS[3]
    if n["High"] >= 2:
        return OPINIONS[2]
    if n["High"] or n["Medium"] >= 3:
        return OPINIONS[1]
    return OPINIONS[0]


def build(eng: Engagement, rubric: dict, as_of: date,
          prior: list[PriorFinding] | None = None) -> Portfolio:
    """Run the whole pipeline: repeats -> rating -> quality checks -> portfolio view."""
    prior = prior or []
    pf = Portfolio(eng, as_of, rubric=rubric)
    repeats = match_repeats(eng.findings, prior)
    for f in eng.findings:
        p = repeats.get(f.id)
        if p:
            f.repeat_of = p.id
            closed = p.status.lower() in ("closed", "remediated", "validated")
            f.repeat_status = "RECURRED_AFTER_CLOSURE" if closed else "STILL_OPEN"
        f.rating = rate(f, rubric)
        f.themes = assign_themes(f)
        f.issues = check_attributes(f) + check_governance(f, rubric["sla_days"], as_of)
        if f.rating.override == "UNJUSTIFIED":
            f.issues.append(Issue("R01_UNJUSTIFIED_OVERRIDE", WARN, f"Proposed {f.rating.proposed} "
                                  f"but the rubric gives {f.rating.computed}; add a rating_rationale "
                                  "or use the rubric rating"))
        elif f.rating.override == "NEEDS_APPROVAL":
            f.issues.append(Issue("R02_OVERRIDE_APPROVAL", WARN, f"Override from "
                                  f"{f.rating.computed} to {f.rating.proposed} spans two or more "
                                  "bands; record override_approved_by"))
        if f.repeat_status == "RECURRED_AFTER_CLOSURE":
            f.issues.append(Issue("R03_RECURRED", WARN, f"Repeats {p.id}, which was closed"
                                  f"{' on ' + p.closed if p.closed else ''}: the earlier fix "
                                  "did not hold; recommend validating closure evidence"))

    # Root-cause themes shared by two or more findings.
    by_theme: dict[str, list[str]] = defaultdict(list)
    for f in eng.findings:
        for t in f.themes:
            by_theme[t].append(f.id)
    pf.themes = {t: ids for t, ids in sorted(by_theme.items(), key=lambda kv: -len(kv[1]))
                 if len(ids) >= 2}

    # Several nonconformities against one control can show the control has broken down,
    # which a certification auditor grades as a major nonconformity.
    by_control: dict[str, list[Finding]] = defaultdict(list)
    for f in eng.findings:
        if f.rating and f.rating.iso_class in ("MINOR_NC", "MAJOR_NC"):
            for c in f.controls:
                by_control[c.upper()].append(f)
    for ctl, fs in sorted(by_control.items()):
        minors = [f.id for f in fs if f.rating.iso_class == "MINOR_NC"]
        if len(fs) >= 3:
            pf.systemic.append({"control": ctl, "findings": [f.id for f in fs],
                                "minors": minors,
                                "note": f"{len(fs)} nonconformities against {ctl}; consider "
                                        "grading as one major (systemic) nonconformity"})

    # Same impact and likelihood, different final rating: the scale is not being applied
    # consistently, usually because of an override.
    groups: dict[tuple[int, int], list[Finding]] = defaultdict(list)
    for f in eng.findings:
        if f.rating and f.get("type").lower() != "observation":
            groups[(f.rating.impact, f.rating.likelihood)].append(f)
    for (i, lk), fs in sorted(groups.items()):
        finals = {f.rating.final for f in fs}
        if len(finals) > 1:
            pf.inconsistent.append({"impact": i, "likelihood": lk,
                                    "findings": {f.id: f.rating.final for f in fs}})

    finals = [f.rating.final for f in eng.findings if f.rating]
    proposed = [(f.rating.proposed or f.rating.final) for f in eng.findings if f.rating]
    pf.opinion = opinion_for(finals)
    pf.opinion_as_proposed = opinion_for(proposed)
    return pf


def summary(pf: Portfolio) -> dict:
    fs = pf.findings
    return {
        "findings": len(fs),
        "by_rating": {b: sum(1 for f in fs if f.rating.final == b) for b in reversed(BANDS)},
        "by_status": {s: sum(1 for f in fs if f.status == s)
                      for s in ("READY", "NEEDS_WORK", "INCOMPLETE")},
        "overrides_unjustified": sum(1 for f in fs if f.rating.override in
                                     ("UNJUSTIFIED", "NEEDS_APPROVAL")),
        "overrides_accepted": sum(1 for f in fs if f.rating.override == "ACCEPTED"),
        "downgrades_proposed": sum(1 for f in fs if f.rating.proposed and
                                   BANDS.index(f.rating.proposed) < BANDS.index(f.rating.computed)),
        "repeats": sum(1 for f in fs if f.repeat_of),
        "iso": {k: sum(1 for f in fs if f.rating.iso_class == k)
                for k in ("MAJOR_NC", "MINOR_NC", "OFI")},
        "opinion": pf.opinion,
        "opinion_as_proposed": pf.opinion_as_proposed,
    }
