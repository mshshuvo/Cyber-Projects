"""Orchestration: register + incidents -> evidence findings -> validated questionnaire -> action plan."""
from __future__ import annotations

from collections import Counter
from dataclasses import dataclass, field
from datetime import date, timedelta

from .catalog import BY_ID
from .incidents import check_incidents
from .models import SEVERITIES, Finding, Incident, Response, ThirdParty
from .scoring import QResult, Score, roll_up, score_questionnaire
from .thirdparty import Arrangement, analyse_register

PRIORITY = {"Critical": ("P1", 30), "High": ("P2", 90), "Medium": ("P3", 180), "Low": ("P4", 365)}

REMEDIATION = {
    "MATURITY_GAP": "Close the maturity gap: document, apply consistently and retain evidence",
    "UNSUPPORTED_RATING": "Attach evidence (or test the control) to support the rating, or lower the rating",
    "CONTRADICTED_RATING": "Correct the self-assessment and remediate the register exceptions that contradict it",
    "NOT_ASSESSED": "Assign an owner and complete the assessment",
    "NA_CORE_EXPECTATION": "Document a proportionality rationale approved by 2LoD, or assess the expectation",
    "TIER_OVERRIDE_UNJUSTIFIED": "Record an approved rationale for the override or restore the scored tier",
    "REGISTER_INCOMPLETE": "Complete the register entry (owner, hosting provider, location)",
    "NO_WRITTEN_AGREEMENT": "Put a written agreement in place or document compensating controls (B-10 s.3.2)",
    "PROVISIONS_MISSING": "Negotiate the missing Annex 2 provisions at amendment or renewal",
    "CONTRACT_EXPIRED": "Renew or formally extend the agreement; confirm terms that survive expiry",
    "NO_AUDIT_RIGHTS": "Add audit and information-access rights for the FRFI and OSFI",
    "VENDOR_SLA_OVER_24H": "Amend the notification clause to a few hours for suspected incidents, well inside 24h",
    "RISK_ASSESSMENT_STALE": "Refresh the third-party risk assessment",
    "DUE_DILIGENCE_STALE": "Refresh due diligence against the Annex 1 factors",
    "FINANCIAL_HEALTH_WEAK": "Escalate to the CRO; confirm contingency and exit readiness; increase monitoring",
    "ASSURANCE_STALE": "Obtain a current SOC 2 Type II or equivalent and review exceptions and CUECs",
    "BCP_NOT_TESTED": "Obtain provider BCP/DR test results or run a joint test",
    "EXIT_PLAN_MISSING": "Develop stressed and non-stressed exit plans with triggers and playbooks",
    "EXIT_PLAN_UNTESTED": "Walk through or test the exit plan and record the results",
    "SUBCONTRACTOR_UNASSESSED": "Assess the material subcontractor(s) or obtain the provider's assessment",
    "DATA_SECURITY_GAP": "Require encryption at rest and verify it through assurance or testing",
    "CLOUD_KEYS_PROVIDER": "Evaluate customer-managed or external key management for restricted data",
    "CLOUD_PORTABILITY": "Assess portability of workloads and data; reflect in the exit plan",
    "CONCENTRATION_PROVIDER": "Report the concentration to senior management; assess substitutes and multi-region or multi-provider options",
    "CONCENTRATION_FOURTH_PARTY": "Map fourth-party dependencies for critical services and add to concentration reporting",
    "CONCENTRATION_GEOGRAPHY": "Assess legal, political and data-residency risk for the jurisdiction",
    "UNREGISTERED_THIRD_PARTY": "Add the provider to the register, tier it and complete onboarding controls",
    "VENDOR_NOTICE_LATE": "Raise the breach with the provider; record notification times on every incident",
    "OSFI_NOT_REPORTED": "Report to OSFI now and review why the reporting procedure failed",
    "OSFI_REPORT_LATE": "Review the reporting workflow; record determination and report timestamps",
    "SLOW_DETERMINATION": "Set a time limit for reportability determination in the incident procedure",
}

DEFAULT_OWNER = {"register": "Head of Third-Party Risk", "incidents": "Head of Incident Response",
                 "questionnaire": "CISO"}


@dataclass
class Action:
    id: str
    priority: str
    due: date
    severity: str
    owner: str
    subject: str
    action: str
    finding: str
    reference: str


@dataclass
class Assessment:
    as_of: date
    target: int
    institution: str
    results: list[QResult]
    arrangements: list[Arrangement]
    findings: list[Finding]
    actions: list[Action]
    incidents: int
    warnings: list[str] = field(default_factory=list)

    def scores(self, key) -> dict[str, Score]:
        return roll_up(self.results, key)

    def by_severity(self) -> Counter:
        return Counter(f.severity for f in self.findings)

    def tiers(self) -> Counter:
        return Counter(a.tier for a in self.arrangements)


def build_plan(findings: list[Finding], as_of: date) -> list[Action]:
    actions = []
    for i, f in enumerate(sorted(findings, key=lambda f: (f.rank, f.source != "incidents", f.code, f.subject)), 1):
        pri, days = PRIORITY[f.severity]
        actions.append(Action(f"A-{i:03d}", pri, as_of + timedelta(days=days), f.severity,
                              f.owner or ("Chief Risk Officer" if f.code.startswith("CONCENTRATION")
                                          else DEFAULT_OWNER[f.source]),
                              f.subject, REMEDIATION[f.code], f"{f.code}: {f.detail}", f.reference))
    return actions


def assess(responses: dict[str, Response], register: list[ThirdParty], incidents: list[Incident],
           as_of: date, target: int = 3, institution: str = "", concentration_threshold: int = 3,
           home_country: str = "CA") -> Assessment:
    warnings = [f"response for unknown question id {qid!r} ignored" for qid in responses if qid not in BY_ID]
    arrs, conc = analyse_register(register, as_of, concentration_threshold, home_country)
    reg_findings = [f for a in arrs for f in a.findings] + conc
    inc_findings = check_incidents(incidents, register)

    # Only exceptions on material arrangements (and all incident/concentration findings) can contradict
    # a questionnaire rating; a Low-tier gap does not disprove an "Established" programme.
    material = {a.tp.id for a in arrs if a.material}
    evidence = [f for f in reg_findings if f.subject in material or f.code.startswith("CONCENTRATION")] + inc_findings
    results, q_findings = score_questionnaire(responses, evidence, as_of, target)

    findings = sorted(q_findings + reg_findings + inc_findings,
                      key=lambda f: (f.rank, {"incidents": 0, "register": 1, "questionnaire": 2}[f.source], f.code,
                                     f.subject))
    return Assessment(as_of, target, institution, results, arrs, findings, build_plan(findings, as_of),
                      len(incidents), warnings)


__all__ = ["Action", "Assessment", "assess", "build_plan", "PRIORITY", "REMEDIATION", "SEVERITIES"]
