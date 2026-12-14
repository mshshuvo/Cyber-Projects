"""Consistent risk rating: impact x likelihood from facts in the notes, not from instinct.

The same facts should always produce the same rating, whoever drafts the finding. The
auditor may still propose a different rating, but a downgrade or upgrade without a written
rationale is reported, and a move of two bands or more needs a named approver.
"""
from __future__ import annotations

import copy
import json
import re
from pathlib import Path

from .models import Finding, Rating

BANDS = ("Low", "Medium", "High", "Critical")

DEFAULT_RUBRIC: dict = {
    # Impact starts from the most sensitive data or asset the control protects.
    "data_impact": {"public": 1, "internal": 2, "confidential": 3, "personal": 3,
                    "restricted": 4, "cardholder": 4, "customer funds": 4, "safety": 5},
    "default_impact": 2,
    # Likelihood for operating-effectiveness failures comes from the sample exception rate.
    # Any exception in a key control means it did not operate as designed.
    "rate_likelihood": [[0.25, 4], [0.10, 3], [0.0001, 2]],
    "unquantified_likelihood": 3,
    "design_likelihood": 4,          # the control does not exist or cannot work as designed
    "observation_likelihood": 1,
    # Score thresholds (impact x likelihood, 1..25), highest first.
    "bands": [[20, "Critical"], [12, "High"], [6, "Medium"], [1, "Low"]],
    # Calendar days from report date to agreed remediation, per final rating.
    "sla_days": {"Critical": 30, "High": 60, "Medium": 120, "Low": 180},
    "min_rationale_words": 12,
}

RATE = re.compile(r"\b(\d+)\s+(?:of|out of)\s+(\d+)\b")
PCT = re.compile(r"\b(\d+(?:\.\d+)?)\s?%")


def load_rubric(path: Path | None) -> dict:
    """Default rubric, with any keys from a JSON file replacing the defaults."""
    rubric = copy.deepcopy(DEFAULT_RUBRIC)
    if path:
        custom = json.loads(path.read_text(encoding="utf-8"))
        unknown = set(custom) - set(rubric)
        if unknown:
            raise ValueError(f"unknown rubric keys: {sorted(unknown)}")
        rubric.update(custom)
    return rubric


def band_for(score: int, rubric: dict) -> str:
    for threshold, band in rubric["bands"]:
        if score >= threshold:
            return band
    return rubric["bands"][-1][1]


def normalise_band(text: str) -> str:
    t = text.strip().lower()
    for b in BANDS:
        if t.startswith(b.lower()):
            return b
    return ""


def exception_rate(condition: str) -> float | None:
    """First 'x of y' in the condition, else the first percentage. None if neither."""
    m = RATE.search(condition)
    if m and int(m.group(2)) > 0 and int(m.group(1)) <= int(m.group(2)):
        return int(m.group(1)) / int(m.group(2))
    m = PCT.search(condition)
    if m:
        return min(float(m.group(1)) / 100, 1.0)
    return None


def clamp(v: int) -> int:
    return max(1, min(5, v))


def rate(f: Finding, rubric: dict) -> Rating:
    """Score one finding and record every factor so the rating can be explained and challenged."""
    factors: list[str] = []
    kind = f.get("type", "operating").lower() or "operating"

    # ---- impact
    data = f.get("data").lower()
    if f.get("impact").isdigit():
        impact = clamp(int(f.get("impact")))
        factors.append(f"impact set to {impact} by auditor")
    elif data in rubric["data_impact"]:
        impact = rubric["data_impact"][data]
        factors.append(f"{data} data: impact {impact}")
    else:
        impact = rubric["default_impact"]
        factors.append(f"data class {'not given' if not data else repr(data) + ' unknown'}: "
                       f"impact {impact}")
    if f.get("regulatory"):
        impact += 1
        factors.append(f"regulatory requirement ({f.get('regulatory')}): impact +1")
    if f.flag("key_control"):
        impact += 1
        factors.append("key control: impact +1")
    impact = clamp(impact)

    # ---- likelihood
    rate_ = exception_rate(f.attrs.get("condition", ""))
    if f.get("likelihood").isdigit():
        likelihood = clamp(int(f.get("likelihood")))
        factors.append(f"likelihood set to {likelihood} by auditor")
    elif kind == "observation":
        likelihood = rubric["observation_likelihood"]
        factors.append(f"observation, no requirement breached: likelihood {likelihood}")
    elif kind == "design":
        likelihood = rubric["design_likelihood"]
        factors.append(f"design gap, control absent or ineffective by design: likelihood {likelihood}")
    elif rate_ is None:
        likelihood = rubric["unquantified_likelihood"]
        factors.append(f"exception rate not stated, assumed likelihood {likelihood}")
    else:
        likelihood = 1
        for threshold, lk in rubric["rate_likelihood"]:
            if rate_ >= threshold:
                likelihood = lk
                break
        factors.append(f"exception rate {rate_:.0%}: likelihood {likelihood}")
    if kind != "observation":
        exposure = f.get("exposure").lower()
        if exposure in ("internet", "external", "public"):
            likelihood += 1
            factors.append("internet-exposed: likelihood +1")
        if f.repeat_of:
            likelihood += 1
            factors.append(f"repeat of {f.repeat_of}: likelihood +1")
        if f.get("compensating"):
            likelihood -= 1
            factors.append(f"compensating control ({f.get('compensating')}): likelihood -1")
    likelihood = clamp(likelihood)

    score = impact * likelihood
    computed = band_for(score, rubric)
    r = Rating(impact, likelihood, score, computed, computed, factors=factors, exception_rate=rate_)
    if kind == "observation":
        r.computed = r.final = "Low"

    # ---- auditor's proposed rating and override governance
    proposed = normalise_band(f.get("proposed_rating"))
    r.proposed = proposed
    if proposed and proposed != r.computed:
        gap = BANDS.index(proposed) - BANDS.index(r.computed)
        rationale = f.get("rating_rationale")
        if len(rationale.split()) < rubric["min_rationale_words"]:
            r.override = "UNJUSTIFIED"         # the rubric stands until someone explains
        elif abs(gap) >= 2 and not f.get("override_approved_by"):
            r.override = "NEEDS_APPROVAL"      # rubric stands until a named approver agrees
        else:
            r.override = "ACCEPTED"
            r.final = proposed
    r.iso_class = iso_classification(f, r)
    return r


def iso_classification(f: Finding, r: Rating) -> str:
    """ISO/IEC 27001 certification-style grading of a single finding.

    Major: a requirement or control is absent or has broken down (design gap, or a quarter
    or more of the sample failed, or a Critical rating). Minor: an isolated or partial lapse.
    OFI: no requirement is breached. Several minors against one control are escalated at
    portfolio level, because together they can show the control has broken down.
    """
    kind = f.get("type", "operating").lower()
    if kind == "observation":
        return "OFI"
    if kind == "design" or (r.exception_rate or 0) >= 0.25 or r.final == "Critical":
        return "MAJOR_NC"
    return "MINOR_NC"


def rubric_text(rubric: dict) -> str:
    """Human-readable rubric, so the rating method can be published with the report."""
    lines = ["Impact (1-5): data class " + ", ".join(f"{k}={v}" for k, v in
                                                       rubric["data_impact"].items()),
             f"  default {rubric['default_impact']}; +1 regulatory requirement; +1 key control",
             "Likelihood (1-5): exception rate " + ", ".join(
                 (f">={t:.0%}->{lk}" if t >= 0.01 else f"any->{lk}")
                 for t, lk in rubric["rate_likelihood"]) + ", zero->1",
             f"  not quantified {rubric['unquantified_likelihood']}; design gap "
             f"{rubric['design_likelihood']}; observation {rubric['observation_likelihood']}",
             "  +1 internet-exposed; +1 repeat finding; -1 compensating control",
             "Score = impact x likelihood: " + ", ".join(f"{b}>={t}" for t, b in rubric["bands"]),
             "Remediation SLA (days): " + ", ".join(f"{b} {d}" for b, d in rubric["sla_days"].items()),
             f"Override: needs a rationale of {rubric['min_rationale_words']}+ words; "
             "two or more bands needs override_approved_by"]
    return "\n".join(lines)
