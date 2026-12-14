"""Quality checks a reviewer would apply to a draft finding before it goes to management.

Each check returns an Issue with a stable code, so teams can track which weaknesses recur
in their own drafting. Errors block issue; warnings should be fixed or consciously accepted.
"""
from __future__ import annotations

import re
from datetime import date

from .models import ATTRIBUTES, ERROR, INFO, WARN, Finding, Issue

STOPWORDS = set("""a an the and or of to in on for with by at from is are was were be been not no
this that these those it its as than then there their they we our has have had which who all any
each per into within after before over under between""".split())

VAGUE = re.compile(r"\b(some|several|a (few|number of)|many|various|numerous|certain|a lot of|"
                   r"most|majority of|occasionally|sometimes)\b", re.I)
HEDGED = re.compile(r"\b(appears?( to)?|seems?( to)?|it is possible|may (not )?have|"
                    r"might have|possibly|we believe|it is likely)\b", re.I)
QUANTIFIED = re.compile(r"\b\d+\s+(of|out of)\s+\d+\b|\d+(\.\d+)?\s?%|\b\d+\b")
# A criterion is citable when it names a document, clause, section or regulation.
CITATION = re.compile(r"\b[A-Z]{2,}[-‑]\d+|\b(section|clause|s\.|para(graph)?|article|req(uirement)?\.?)"
                      r"\s?\d|\bA\.\d+\.\d+|\b(ISO|PCI DSS|NIST|OSFI|FINTRAC|PIPEDA|GDPR|SOC 2|CIS|"
                      r"COBIT|IEC)\b|\b(policy|standard|procedure|guideline)\b", re.I)
BEST_PRACTICE = re.compile(r"\b(best|good|industry|leading) practices?\b", re.I)
# Causes that name a symptom or a person rather than the breakdown that let it happen.
WEAK_CAUSE = re.compile(r"^\W*(human error|oversight|staff (error|oversight)|"
                        r"(it|this|the control) was not (performed|done|followed|completed)|"
                        r"lack of (awareness|attention)|not (performed|done|followed))\W*$", re.I)
GENERIC_EFFECT = re.compile(r"\b(non-?compliance( with (the )?(policy|standard|procedure))?|"
                            r"increased risk|risk to the (bank|organi[sz]ation|company)|"
                            r"reputational (damage|risk)|control weakness)\b", re.I)
SOFT_REC = re.compile(r"^\W*(management should )?(ensure|consider|continue to|remind|be reminded|"
                      r"endeavou?r|look into|explore|try to|strengthen)\b", re.I)
# Findings describe processes, not people. Titles plus a name, or a person plus blame verbs.
BLAME = re.compile(r"\b(Mr|Ms|Mrs|Dr)\.?\s+[A-Z][a-z]+|\b[A-Z]\.\s?[A-Z][a-z]+\s+(forgot|failed|"
                   r"neglected|ignored|did not)\b|\b(negligen\w*|careless\w*|incompeten\w*|lazy|sloppy)\b")
DATE = re.compile(r"^\d{4}-\d{2}-\d{2}$")


def tokens(text: str) -> set[str]:
    words = re.findall(r"[a-z][a-z0-9-]+", text.lower())
    return {w for w in words if w not in STOPWORDS and len(w) > 2}


def overlap(a: str, b: str) -> float:
    """Share of the smaller text's content words that also appear in the other (0..1)."""
    ta, tb = tokens(a), tokens(b)
    if not ta or not tb:
        return 0.0
    return len(ta & tb) / min(len(ta), len(tb))


def check_attributes(f: Finding) -> list[Issue]:
    """Completeness and drafting quality of the five attributes."""
    out: list[Issue] = []
    a = f.attrs
    observation = f.get("type").lower() == "observation"
    for attr in ATTRIBUTES:
        if not a.get(attr):
            # An observation (opportunity for improvement) breaches no requirement, so it
            # may legitimately have no criteria; everything else needs all five.
            sev = WARN if observation and attr in ("criteria", "cause") else ERROR
            out.append(Issue("Q01_MISSING", sev, f"No {attr} statement", attr))

    cond = a.get("condition", "")
    if cond:
        if not QUANTIFIED.search(cond):
            out.append(Issue("Q02_UNQUANTIFIED", WARN, "Condition gives no count, rate or "
                             "population (write '4 of 25 sampled', not 'some')", "condition"))
        m = VAGUE.search(cond)
        if m:
            out.append(Issue("Q02_VAGUE", WARN, f"Vague quantity '{m.group(0)}' in condition; "
                             "state the number tested and the number of exceptions", "condition"))
        m = HEDGED.search(cond)
        if m:
            out.append(Issue("Q03_HEDGED", WARN, f"Hedged wording '{m.group(0)}': a condition is a "
                             "verified fact, or it is not ready to report", "condition"))

    crit = a.get("criteria", "")
    if crit:
        if BEST_PRACTICE.search(crit) and not CITATION.search(BEST_PRACTICE.sub("", crit)):
            out.append(Issue("Q04_BEST_PRACTICE", WARN, "Criteria rely on 'best practice'; cite the "
                             "policy, standard, contract or regulation management agreed to", "criteria"))
        elif not CITATION.search(crit):
            out.append(Issue("Q04_UNCITED", WARN, "Criteria cite no policy, clause or regulation",
                             "criteria"))

    cause = a.get("cause", "")
    if cause:
        if WEAK_CAUSE.search(cause):
            out.append(Issue("Q05_SYMPTOM", WARN, "Cause names a symptom or human error, not the "
                             "process gap that allowed it; ask 'why' again", "cause"))
        elif cond and overlap(cause, cond) >= 0.6 and len(tokens(cause)) <= 10:
            out.append(Issue("Q05_RESTATES", WARN, "Cause mostly restates the condition", "cause"))

    eff = a.get("effect", "")
    if eff:
        rest = GENERIC_EFFECT.sub("", eff)
        if GENERIC_EFFECT.search(eff) and len(tokens(rest)) < 4:
            out.append(Issue("Q06_GENERIC_EFFECT", WARN, "Effect is generic ('non-compliance', "
                             "'increased risk'); say what could happen, to whom, and how bad",
                             "effect"))

    rec = a.get("recommendation", "")
    if rec:
        m = SOFT_REC.search(rec)
        if m:
            out.append(Issue("Q07_SOFT_REC", WARN, f"Recommendation starts with '{m.group(2)}'; "
                             "name a specific, verifiable action", "recommendation"))
        if cause and overlap(rec, cause) < 0.15:
            out.append(Issue("Q07_MISSES_CAUSE", INFO, "Recommendation shares no key terms with the "
                             "cause; check it fixes the cause, not only the symptom",
                             "recommendation"))

    # Check every sentence, not only the five attributes: a name in an unplaced sentence
    # still ends up in the draft someone reads.
    texts = [(attr, a.get(attr, "")) for attr in ATTRIBUTES]
    texts += [(s.attribute, s.text) for s in f.sentences]
    for attr, text in texts:
        m = BLAME.search(text)
        if m:
            out.append(Issue("Q08_PERSONAL", WARN, f"Names or blames an individual ('{m.group(0)}'); "
                             "describe the role and the process instead", attr))
            break

    unclassified = [s.text for s in f.sentences if s.attribute == "unclassified"]
    for s in unclassified:
        out.append(Issue("Q09_UNPLACED", INFO, f"Sentence not assigned to any attribute: "
                         f"'{s[:70]}{'...' if len(s) > 70 else ''}'"))
    return out


def check_governance(f: Finding, sla_days: dict[str, int], as_of: date) -> list[Issue]:
    """Evidence, ownership and timing: what makes a finding trackable after it is issued."""
    out: list[Issue] = []
    if not f.get("evidence"):
        out.append(Issue("G01_NO_EVIDENCE", ERROR, "No workpaper or evidence reference; the "
                         "finding cannot be re-performed or defended"))
    if not f.controls:
        out.append(Issue("G02_NO_CONTROL", WARN, "No control reference, so the finding cannot be "
                         "mapped or tracked for repeats"))
    if not f.get("owner"):
        out.append(Issue("G03_NO_OWNER", ERROR, "No accountable action owner (a role, not a team)"))
    due = f.get("due")
    if not due:
        out.append(Issue("G04_NO_DUE", ERROR, "No agreed remediation date"))
    elif not DATE.match(due):
        out.append(Issue("G04_BAD_DATE", ERROR, f"Due date '{due}' is not YYYY-MM-DD"))
    else:
        d = date.fromisoformat(due)
        f.due = d
        if d < as_of:
            out.append(Issue("G05_DUE_PAST", ERROR, f"Due date {due} is already past"))
        elif f.rating is not None:
            limit = sla_days.get(f.rating.final)
            if limit is not None and (d - as_of).days > limit:
                out.append(Issue("G06_BEYOND_SLA", WARN, f"Due {due} is {(d - as_of).days} days out; "
                                 f"{f.rating.final} findings should close within {limit} days "
                                 "or carry a risk acceptance"))
    resp = f.get("response").lower()
    if resp.startswith(("disagree", "not agreed", "rejected")):
        out.append(Issue("G07_DISAGREED", WARN, "Management does not agree; record its view and "
                         "escalate, or a risk acceptance, before issuing"))
    return out
