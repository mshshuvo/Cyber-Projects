"""Third-party register analysis under B-10: criticality tiering, proportional arrangement checks
and concentration risk (provider, fourth-party and geographic).

Rigor scales with the tier, as B-10 s.2.1 asks: a Low-tier stationery supplier is not held to the
exit-plan and BCP-testing expectations of a core banking provider.
"""
from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass, field
from datetime import date

from .catalog import (ANNEX2, ASSURANCE_MONTHS, BCP_TEST_MONTHS, DUE_DILIGENCE_MONTHS, EXIT_PLAN_REVIEW_MONTHS,
                      OSFI_REPORT_HOURS, REQUIRED_PROVISIONS, RISK_ASSESSMENT_MONTHS)
from .models import SEV_RANK, TIERS, Finding, ThirdParty, months_between

SENSITIVE = {"confidential", "restricted"}


@dataclass
class Arrangement:
    tp: ThirdParty
    points: int
    computed_tier: str
    tier: str
    basis: str
    findings: list[Finding] = field(default_factory=list)

    @property
    def material(self) -> bool:
        """Critical or High: where B-10 s.2 applies in full."""
        return self.tier in ("Critical", "High")


def criticality(tp: ThirdParty) -> tuple[int, str, str]:
    """Score the four B-10 s.2.1.1 criticality factors and return (points, tier, basis).

    points = severity + substitutability + exit impact (3-15). Support for a critical operation
    lowers the Critical threshold. Restricted data lifts a Low arrangement to at least Medium,
    because data sensitivity drives the level of risk (s.2.1.2) even when criticality is low.
    """
    pts = tp.severity + tp.substitutability + tp.exit_impact
    crit_op = tp.supports_critical_operation
    if (crit_op and pts >= 11) or pts >= 13:
        tier = "Critical"
    elif pts >= 9 or crit_op:
        tier = "High"
    elif pts >= 6:
        tier = "Medium"
    else:
        tier = "Low"
    basis = f"sev {tp.severity} + subst {tp.substitutability} + exit {tp.exit_impact} = {pts}" + \
            (", supports critical operation" if crit_op else "")
    if tier == "Low" and tp.data_sensitivity == "restricted":
        tier, basis = "Medium", basis + ", restricted data"
    return pts, tier, basis


def _f(a: Arrangement, code: str, sev: str, title: str, detail: str, ref: str) -> None:
    a.findings.append(Finding(code, sev, a.tp.id, title, f"{a.tp.name}: {detail}", ref, a.tp.owner, "register"))


def _stale(last: date | None, months: int | None, as_of: date) -> str | None:
    """Return a reason string when a dated activity is missing or older than `months`."""
    if months is None:
        return None
    if last is None:
        return "never performed"
    age = months_between(last, as_of)
    return f"last {last.isoformat()} ({age} months; cycle {months})" if age > months else None


def check_arrangement(a: Arrangement, as_of: date) -> None:
    tp, tier, mat = a.tp, a.tier, a.material

    # Tiering discipline: a downward override needs a recorded rationale.
    if tp.tier_override and SEV_RANK[tp.tier_override] > SEV_RANK[a.computed_tier] and not tp.override_rationale:
        _f(a, "TIER_OVERRIDE_UNJUSTIFIED", "High", "Tier lowered without rationale",
           f"scored {a.computed_tier} ({a.basis}) but recorded as {tp.tier_override} with no rationale",
           "B-10 s.2.1")

    if not tp.owner:
        _f(a, "REGISTER_INCOMPLETE", "Medium", "No accountable relationship owner",
           "register entry has no owner", "B-10 s.1.1, s.1.2.2")
    if tp.cloud and (not tp.hosting_provider or not tp.country):
        _f(a, "REGISTER_INCOMPLETE", "Low", "Cloud arrangement missing hosting provider or location",
           "concentration and data-residency analysis cannot include it", "B-10 s.1.2.2, s.2.2.3")

    # Written agreement and Annex 2 provisions (P6).
    if not tp.written_agreement:
        sev = {"Critical": "Critical", "High": "Critical", "Medium": "High"}.get(tier, "Low")
        _f(a, "NO_WRITTEN_AGREEMENT", sev, "No written agreement",
           f"{tier}-tier arrangement operating without a written contract", "B-10 s.2.3.1 (P6), s.3.2")
    else:
        missing = sorted(REQUIRED_PROVISIONS[tier] - tp.provisions)
        if missing:
            sev = {"Critical": "High", "High": "Medium"}.get(tier, "Low")
            labels = ", ".join(f"{n} {ANNEX2[n]}" for n in missing)
            _f(a, "PROVISIONS_MISSING", sev, f"{len(missing)} Annex 2 provision(s) missing",
               f"missing for a {tier}-tier agreement: {labels}", "B-10 s.2.3.1 (P6), Annex 2")
        if tp.contract_end and tp.contract_end < as_of:
            _f(a, "CONTRACT_EXPIRED", "High" if mat else "Medium", "Service continuing on an expired contract",
               f"contract ended {tp.contract_end.isoformat()}", "B-10 s.2.3.1 (P6)")
        if not tp.audit_rights and tier != "Low":
            _f(a, "NO_AUDIT_RIGHTS", "High" if mat else "Medium", "No right to audit or access information",
               "agreement gives the FRFI (and OSFI) no audit or information rights", "B-10 s.2.3.3 (P8)")

    # Incident notification: the FRFI's own OSFI clock is 24 hours from determination, so a slower
    # vendor notice obligation makes timely reporting impossible for incidents that start there.
    sensitive = tp.data_sensitivity in SENSITIVE
    hrs = tp.incident_notice_hours
    if mat and (hrs is None or hrs > OSFI_REPORT_HOURS):
        what = "no incident notification obligation" if hrs is None else f"vendor has {hrs:g}h to notify"
        _f(a, "VENDOR_SLA_OVER_24H", "High", "Vendor incident notice slower than the OSFI reporting clock",
           f"{what}; the FRFI must report to OSFI within {OSFI_REPORT_HOURS}h", "B-10 s.2.4.2 (P11), Annex 2 #8")
    elif tier == "Medium" and sensitive and (hrs is None or hrs > 72):
        _f(a, "VENDOR_SLA_OVER_24H", "Medium", "Weak incident notification for a provider holding sensitive data",
           "no notification obligation" if hrs is None else f"{hrs:g}h notice", "B-10 s.2.4.2 (P11), Annex 2 #8")

    # Periodic risk assessment (P3) and due diligence (P4).
    why = _stale(tp.last_risk_assessment, RISK_ASSESSMENT_MONTHS[tier], as_of)
    if why:
        _f(a, "RISK_ASSESSMENT_STALE", "High" if tier == "Critical" else "Medium", "Risk assessment overdue",
           why, "B-10 s.2.2.1 (P3)")
    why = _stale(tp.last_due_diligence, DUE_DILIGENCE_MONTHS[tier], as_of)
    if why:
        _f(a, "DUE_DILIGENCE_STALE", "High" if tier == "Critical" else "Medium", "Due diligence overdue",
           why, "B-10 s.2.2.2 (P4), Annex 1")
    if mat and tp.financial_health == "weak":
        _f(a, "FINANCIAL_HEALTH_WEAK", "High", "Weak financial health at a material provider",
           "step-in and failure risk; confirm contingency and exit readiness", "B-10 s.2.1.2, Annex 1")

    if mat and (sensitive or tp.cloud):
        why = _stale(tp.last_assurance_report, ASSURANCE_MONTHS, as_of)
        if why:
            _f(a, "ASSURANCE_STALE", "Medium", "Independent assurance report missing or out of date",
               f"SOC 2 / equivalent {why}", "B-10 s.2.3.3 (P8), s.2.4.1 (P10)")

    # Business continuity (P9) and exit (s.2.3.5).
    if tier in BCP_TEST_MONTHS:
        why = _stale(tp.bcp_tested, BCP_TEST_MONTHS[tier], as_of)
        if why:
            _f(a, "BCP_NOT_TESTED", "High" if tier == "Critical" else "Medium", "Provider BCP/DR not tested",
               why, "B-10 s.2.3.4 (P9); B-13 s.2.9.3 (P13)")
    if mat and tp.exit_plan == "none":
        _f(a, "EXIT_PLAN_MISSING", "High" if tier == "Critical" else "Medium", "No exit plan",
           f"{tier}-tier arrangement (substitutability {tp.substitutability}/5) has no exit plan", "B-10 s.2.3.5")
    elif tier == "Critical":
        why = _stale(tp.exit_plan_reviewed, EXIT_PLAN_REVIEW_MONTHS, as_of)
        if tp.exit_plan != "tested" or why:
            detail = "exit plan documented but never tested or walked through" if tp.exit_plan != "tested" \
                else f"exit plan review {why}"
            _f(a, "EXIT_PLAN_UNTESTED", "Medium", "Exit plan not tested or reviewed", detail, "B-10 s.2.3.5")

    # Subcontracting (P5).
    unassessed = [s.name for s in tp.subcontractors if not s.assessed]
    if mat and unassessed:
        _f(a, "SUBCONTRACTOR_UNASSESSED", "High" if tp.data_sensitivity == "restricted" else "Medium",
           "Subcontractor(s) not assessed", f"no assessment of {', '.join(unassessed)}", "B-10 s.2.2.4 (P5)")

    # Data security (P7) and cloud (s.4.3, s.4.4).
    if sensitive and not tp.encryption_at_rest:
        _f(a, "DATA_SECURITY_GAP", "High" if tp.data_sensitivity == "restricted" else "Medium",
           "Sensitive data not encrypted at rest", f"{tp.data_sensitivity} data without encryption at rest",
           "B-10 s.2.3.2 (P7); B-13 s.3.2 (P15)")
    if tp.cloud and mat and tp.data_sensitivity == "restricted" and tp.key_management == "provider":
        _f(a, "CLOUD_KEYS_PROVIDER", "Medium", "Provider holds the keys to restricted data",
           "consider customer-managed or external keys", "B-10 s.4.3; B-13 s.3.2 (P15)")
    if tp.cloud and tier == "Critical" and not tp.portability_assessed:
        _f(a, "CLOUD_PORTABILITY", "Medium", "Cloud portability not assessed",
           "no assessment of how workloads and data would move", "B-10 s.4.4, s.2.3.5")


def concentration(arrs: list[Arrangement], threshold: int = 3, home: str = "CA") -> list[Finding]:
    """Provider, fourth-party and geographic concentration across Critical and High arrangements."""
    direct: dict[str, list[str]] = defaultdict(list)
    fourth: dict[str, list[str]] = defaultdict(list)
    display: dict[str, str] = {}
    for a in arrs:
        if not a.material:
            continue
        deps = {}
        if a.tp.hosting_provider:
            deps[a.tp.hosting_provider.lower()] = (a.tp.hosting_provider, True)
        for s in a.tp.subcontractors:
            deps.setdefault(s.name.lower(), (s.name, False))
        for key, (name, is_direct) in deps.items():
            display.setdefault(key, name)
            (direct if is_direct else fourth)[key].append(a.tp.id)

    out: list[Finding] = []
    for key in sorted(set(direct) | set(fourth)):
        d, f = direct.get(key, []), fourth.get(key, [])
        total = len(d) + len(f)
        if total < threshold:
            continue
        name = display[key]
        ids = ", ".join(sorted(d + f))
        if len(d) >= threshold:
            out.append(Finding("CONCENTRATION_PROVIDER", "High", name, "Provider concentration",
                               f"{name} underpins {total} Critical/High arrangements ({len(d)} direct hosting, "
                               f"{len(f)} via subcontracting): {ids}", "B-10 s.2.2.3, Annex 1 #10; B-13 s.2.9.2",
                               "", "register"))
        else:
            out.append(Finding("CONCENTRATION_FOURTH_PARTY", "High", name, "Hidden fourth-party concentration",
                               f"{name} sits behind {total} Critical/High arrangements but hosts only {len(d)} "
                               f"directly; {len(f)} reach it through subcontractors: {ids}",
                               "B-10 s.2.2.3, s.2.2.4 (P5)", "", "register"))

    geo: dict[str, list[str]] = defaultdict(list)
    for a in arrs:
        if a.material and a.tp.country and a.tp.country != home:
            geo[a.tp.country].append(a.tp.id)
    for country, ids in sorted(geo.items()):
        if len(ids) >= 2:
            out.append(Finding("CONCENTRATION_GEOGRAPHY", "Medium", country, "Geographic concentration",
                               f"{len(ids)} Critical/High arrangements operate from {country}: {', '.join(ids)}",
                               "B-10 s.2.2.3, Annex 1 #11", "", "register"))
    return out


def analyse_register(tps: list[ThirdParty], as_of: date, threshold: int = 3,
                     home: str = "CA") -> tuple[list[Arrangement], list[Finding]]:
    arrs: list[Arrangement] = []
    for tp in tps:
        pts, computed, basis = criticality(tp)
        tier = computed
        if tp.tier_override:
            # An upward override always applies; a downward one only with a rationale.
            if SEV_RANK[tp.tier_override] < SEV_RANK[computed] or tp.override_rationale:
                tier = tp.tier_override
                basis += f"; override to {tier}" + (f" ({tp.override_rationale})" if tp.override_rationale else "")
        a = Arrangement(tp, pts, computed, tier, basis)
        check_arrangement(a, as_of)
        arrs.append(a)
    arrs.sort(key=lambda a: (TIERS.index(a.tier), -a.points, a.tp.id))
    return arrs, concentration(arrs, threshold, home)
