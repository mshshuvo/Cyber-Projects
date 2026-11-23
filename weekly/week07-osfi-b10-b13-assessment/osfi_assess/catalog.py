"""Assessment catalogue: questions mapped to OSFI Guideline B-10 (Third-Party Risk Management, 2023)
and Guideline B-13 (Technology and Cyber Risk Management, 2022).

Each question is written as an assessable expectation with the evidence an examiner or internal
auditor would ask for. Section and principle references follow the published guidelines; question
wording is this toolkit's own paraphrase, not OSFI text. Always read the guideline itself.

`linked` names the register/incident finding codes that, when present for a Critical or High
arrangement, contradict a self-assessed rating of "Established" or better on that question.
"""
from __future__ import annotations

from dataclasses import dataclass, field

MATURITY = {
    0: "Not in place",
    1: "Initial (ad hoc, undocumented)",
    2: "Developing (documented, partly applied)",
    3: "Established (applied consistently, evidenced)",
    4: "Optimized (measured, tested, improved)",
}


@dataclass(frozen=True)
class Question:
    id: str
    guideline: str          # "B-10" or "B-13"
    section: str            # e.g. "2.3.5"
    area: str               # section title used for roll-ups
    principle: str          # e.g. "P9" or "" where the section has no numbered principle
    text: str
    evidence: str
    weight: int = 2         # 1 = supporting, 2 = important, 3 = core expectation
    requires_testing: bool = False
    linked: tuple[str, ...] = field(default_factory=tuple)

    @property
    def ref(self) -> str:
        p = f", {self.principle}" if self.principle else ""
        return f"OSFI {self.guideline} s.{self.section}{p}"


Q = Question
QUESTIONS: tuple[Question, ...] = (
    # ---------------------------------------------------------------- B-13 Domain 1: governance
    Q("B13-01", "B-13", "1.1", "1 Governance and risk management", "P1",
      "Senior officers are assigned accountability for technology and cyber risk, with clear roles across the three lines.",
      "Board/committee-approved mandate, RACI, org chart", 3),
    Q("B13-02", "B-13", "1.1", "1 Governance and risk management", "P1",
      "Second-line oversight of technology and cyber risk is independent and has adequate skills and resources.",
      "2LoD charter, staffing and skills assessment", 2),
    Q("B13-03", "B-13", "1.2", "1 Governance and risk management", "P2",
      "A technology and cyber strategy is aligned to the business strategy and reviewed periodically.",
      "Approved strategy, review minutes", 2),
    Q("B13-04", "B-13", "1.3", "1 Governance and risk management", "P3",
      "A technology and cyber risk management framework defines risk appetite with measurable indicators and thresholds.",
      "RMF document, risk appetite statement, KRI definitions", 3),
    Q("B13-05", "B-13", "1.3", "1 Governance and risk management", "P3",
      "Technology and cyber risk posture is reported to senior management and the board against appetite.",
      "Last four quarterly risk reports", 2),
    # ---------------------------------------------------------------- B-13 Domain 2: operations and resilience
    Q("B13-06", "B-13", "2.1", "2 Technology operations and resilience", "P4",
      "An architecture framework sets principles for scalability, resilience and security of the technology estate.",
      "Architecture standards, design review records", 1),
    Q("B13-07", "B-13", "2.2", "2 Technology operations and resilience", "P5",
      "The technology asset inventory is complete, includes third-party assets, and classifies criticality.",
      "CMDB extract, reconciliation results", 3),
    Q("B13-08", "B-13", "2.2", "2 Technology operations and resilience", "P5",
      "End-of-life and legacy technology is tracked with risk assessments and remediation or retirement plans.",
      "EOL register, risk acceptances", 2),
    Q("B13-09", "B-13", "2.3", "2 Technology operations and resilience", "P6",
      "Technology projects apply governance with risk assessment at defined gates.",
      "Project methodology, gate approvals", 1),
    Q("B13-10", "B-13", "2.4", "2 Technology operations and resilience", "P7",
      "The SDLC embeds security requirements and testing; acquired systems are risk assessed before use.",
      "SDLC standard, SAST/DAST results, vendor software assessments", 2),
    Q("B13-11", "B-13", "2.5", "2 Technology operations and resilience", "P8",
      "Change and release management enforces approval, segregation of duties, testing and rollback.",
      "Change policy, sample of approved changes", 2),
    Q("B13-12", "B-13", "2.6", "2 Technology operations and resilience", "P9",
      "Patches are applied within risk-based timelines and compliance is tracked and reported.",
      "Patch standard, SLA compliance report", 3),
    Q("B13-13", "B-13", "2.7", "2 Technology operations and resilience", "P10",
      "Incident and problem management covers triage, severity, escalation and root-cause analysis.",
      "Incident procedure, sample of major incidents and RCAs", 3),
    Q("B13-14", "B-13", "2.7.2", "2 Technology operations and resilience", "P10",
      "Notification triggers are defined and incident processes are tested periodically with third parties.",
      "Joint exercise reports with key providers", 2, True, ("VENDOR_NOTICE_LATE",)),
    Q("B13-15", "B-13", "2.8", "2 Technology operations and resilience", "P11",
      "Service levels and capacity are defined, monitored and reported for critical services.",
      "SLA dashboards, capacity plans", 1),
    Q("B13-16", "B-13", "2.9.1", "2 Technology operations and resilience", "P12",
      "An enterprise disaster recovery programme sets recovery objectives aligned with business continuity tolerances.",
      "EDRP, BIA-derived RTO/RPO", 3),
    Q("B13-17", "B-13", "2.9.3", "2 Technology operations and resilience", "P13",
      "DR is tested against severe but plausible scenarios, including critical third-party technologies.",
      "DR test reports, issues log", 3, True, ("BCP_NOT_TESTED",)),
    Q("B13-18", "B-13", "2.9.1", "2 Technology operations and resilience", "P12",
      "Backups follow a standard with protected copies and periodic restore testing.",
      "Backup standard, restore test evidence", 3, True),
    # ---------------------------------------------------------------- B-13 Domain 3: cyber security
    Q("B13-19", "B-13", "3.1", "3 Cyber security", "P14",
      "Vulnerability assessments and penetration or scenario-based testing are performed and scaled to risk.",
      "Test plans, reports, remediation tracking", 2, True),
    Q("B13-20", "B-13", "3.1", "3 Cyber security", "P14",
      "Threat intelligence informs threat assessments and control priorities.",
      "Threat profile, intel feed usage", 1),
    Q("B13-21", "B-13", "3.2", "3 Cyber security", "P15",
      "Identity and access management enforces least privilege and MFA, including privileged, remote and third-party access.",
      "IAM standard, access reviews, MFA coverage report", 3),
    Q("B13-22", "B-13", "3.2", "3 Cyber security", "P15",
      "Secure configuration baselines are defined and monitored, including for third-party managed systems.",
      "Baselines, compliance scans", 2),
    Q("B13-23", "B-13", "3.2", "3 Cyber security", "P15",
      "Data is protected by classification, encryption and key management proportionate to sensitivity.",
      "Data classification standard, key management procedure", 2, False, ("CLOUD_KEYS_PROVIDER",)),
    Q("B13-24", "B-13", "3.2", "3 Cyber security", "P15",
      "Networks are segmented with layered preventive controls.",
      "Network diagrams, firewall rule reviews", 2),
    Q("B13-25", "B-13", "3.3", "3 Cyber security", "P16",
      "Security events are logged and monitored continuously, with alert triage and escalation.",
      "SIEM coverage, use-case library, SOC metrics", 3),
    Q("B13-26", "B-13", "3.4", "3 Cyber security", "P17",
      "Cyber incident response playbooks and a cyber incident taxonomy exist and are exercised.",
      "Playbooks, tabletop reports", 3, True),
    Q("B13-27", "B-13", "3.4 / A.4", "3 Cyber security", "P17",
      "Reportable incidents, including those at third parties, are reported to OSFI per the Technology and Cyber "
      "Security Incident Reporting Advisory (within 24 hours of determination).",
      "Reporting procedure, log of OSFI reports with timestamps", 3, False,
      ("OSFI_REPORT_LATE", "OSFI_NOT_REPORTED", "VENDOR_SLA_OVER_24H")),
    Q("B13-28", "B-13", "3.4", "3 Cyber security", "P17",
      "Post-incident reviews capture lessons learned and drive control improvements.",
      "PIR reports, action tracking", 1),
    # ---------------------------------------------------------------- B-10 Section 1: governance
    Q("B10-01", "B-10", "1.1", "1 Governance", "P1",
      "The board and senior management accept that the FRFI remains accountable for risks of all third-party arrangements.",
      "TPRM policy statement, board minutes", 3),
    Q("B10-02", "B-10", "1.2", "1 Governance", "P2",
      "A third-party risk management framework is approved, with policies, roles and risk appetite.",
      "TPRMF, approval record", 3),
    Q("B10-03", "B-10", "1.2.2", "1 Governance", "P2",
      "An inventory of third-party arrangements is maintained, delineated by risk and criticality.",
      "Third-party register extract", 3, False, ("REGISTER_INCOMPLETE", "UNREGISTERED_THIRD_PARTY")),
    # ---------------------------------------------------------------- B-10 Section 2: risk management
    Q("B10-04", "B-10", "2.1", "2 Management of third-party risk", "",
      "A documented risk-based approach tiers arrangements using criticality factors (severity, substitutability, "
      "support for critical operations, exit impact).",
      "Tiering methodology, completed tiering records", 3, False, ("TIER_OVERRIDE_UNJUSTIFIED",)),
    Q("B10-05", "B-10", "2.2.1", "2 Management of third-party risk", "P3",
      "Risk assessments are performed before entering an arrangement and periodically thereafter.",
      "Risk assessments for a sample of arrangements", 2, False, ("RISK_ASSESSMENT_STALE",)),
    Q("B10-06", "B-10", "2.2.2", "2 Management of third-party risk", "P4",
      "Due diligence is performed before contracting and refreshed on a risk-based cycle (Annex 1 factors).",
      "Due diligence files, refresh schedule", 2, False, ("DUE_DILIGENCE_STALE", "FINANCIAL_HEALTH_WEAK")),
    Q("B10-07", "B-10", "2.2.3", "2 Management of third-party risk", "",
      "Concentration risk is assessed at supplier, subcontractor and geographic level.",
      "Concentration analysis", 2, False, ("CONCENTRATION_PROVIDER", "CONCENTRATION_FOURTH_PARTY",
                                         "CONCENTRATION_GEOGRAPHY")),
    Q("B10-08", "B-10", "2.2.4", "2 Management of third-party risk", "P5",
      "Subcontracting is identified before entry and subcontractors of critical services are assessed.",
      "Subcontractor lists, assessments, notification clauses", 2, False, ("SUBCONTRACTOR_UNASSESSED",)),
    Q("B10-09", "B-10", "2.3.1", "2 Management of third-party risk", "P6",
      "Written agreements cover the Annex 2 provisions proportionate to risk and criticality.",
      "Contract clause review", 3, False, ("NO_WRITTEN_AGREEMENT", "PROVISIONS_MISSING", "CONTRACT_EXPIRED")),
    Q("B10-10", "B-10", "2.3.2", "2 Management of third-party risk", "P7",
      "Arrangements set data security requirements protecting confidentiality, integrity and availability.",
      "Security schedules, assurance reports", 3, False, ("DATA_SECURITY_GAP",)),
    Q("B10-11", "B-10", "2.3.3", "2 Management of third-party risk", "P8",
      "Agreements give timely access to information and audit rights for the FRFI and OSFI.",
      "Audit clauses, SOC reports received", 2, False, ("NO_AUDIT_RIGHTS", "ASSURANCE_STALE")),
    Q("B10-12", "B-10", "2.3.4", "2 Management of third-party risk", "P9",
      "Third parties maintain tested BCP/DR, and the FRFI reviews or participates in the tests.",
      "Provider BCP test results", 2, True, ("BCP_NOT_TESTED",)),
    Q("B10-13", "B-10", "2.3.5", "2 Management of third-party risk", "",
      "Exit plans exist for critical arrangements, covering stressed and non-stressed exits, and are reviewed.",
      "Exit plans and test or walkthrough records", 3, True, ("EXIT_PLAN_MISSING", "EXIT_PLAN_UNTESTED")),
    Q("B10-14", "B-10", "2.4.1", "2 Management of third-party risk", "P10",
      "Third-party performance and risk are monitored against metrics and reported.",
      "Monitoring reports, KPI/KRI packs", 2),
    Q("B10-15", "B-10", "2.4.2", "2 Management of third-party risk", "P11",
      "Incident processes with third parties ensure prompt notification to the FRFI.",
      "Notification clauses, incident records", 3, False, ("VENDOR_SLA_OVER_24H", "VENDOR_NOTICE_LATE")),
    # ---------------------------------------------------------------- B-10 Section 3 / 4
    Q("B10-16", "B-10", "3", "3 Special arrangements", "",
      "Special arrangements (standardized contracts, no written contract, external auditor) are risk assessed "
      "with compensating controls.",
      "Risk acceptances, compensating control records", 1),
    Q("B10-17", "B-10", "4.1", "4 Technology and cyber risk in third-party arrangements", "",
      "Technology and cyber roles and responsibilities are defined with each provider (shared responsibility).",
      "Shared responsibility matrices", 2),
    Q("B10-18", "B-10", "4.3", "4 Technology and cyber risk in third-party arrangements", "",
      "Cloud arrangements meet cloud-specific requirements such as data protection and key management.",
      "Cloud security assessments, key management design", 2, False, ("CLOUD_KEYS_PROVIDER",)),
    Q("B10-19", "B-10", "4.4", "4 Technology and cyber risk in third-party arrangements", "",
      "Cloud portability is assessed for critical cloud arrangements.",
      "Portability assessment, multi-cloud or exit analysis", 1, False, ("CLOUD_PORTABILITY",)),
)

BY_ID: dict[str, Question] = {q.id: q for q in QUESTIONS}

# Annex 2 of B-10: provisions to consider in third-party agreements (short labels).
ANNEX2 = {
    1: "Nature and scope", 2: "Roles and responsibilities", 3: "Use of subcontractors", 4: "Pricing",
    5: "Performance measures", 6: "Ownership and access", 7: "Security of records and data",
    8: "Notifications to the FRFI", 9: "Dispute resolution", 10: "Regulatory compliance",
    11: "Business continuity and recovery", 12: "Default and termination", 13: "Insurance",
    14: "Prudent risk management",
}

# Provisions this toolkit expects by tier. B-10 asks for agreements proportionate to risk and
# criticality; this is a defensible default, not an OSFI-published mapping. Tune to your TPRMF.
REQUIRED_PROVISIONS: dict[str, frozenset[int]] = {
    "Critical": frozenset(ANNEX2),
    "High": frozenset({1, 2, 3, 5, 6, 7, 8, 10, 11, 12}),
    "Medium": frozenset({1, 2, 6, 7, 8, 12}),
    "Low": frozenset({1, 2, 12}),
}

# Refresh cycles in months by tier (None = at onboarding only).
DUE_DILIGENCE_MONTHS = {"Critical": 12, "High": 24, "Medium": 36, "Low": None}
RISK_ASSESSMENT_MONTHS = {"Critical": 12, "High": 12, "Medium": 24, "Low": 36}
BCP_TEST_MONTHS = {"Critical": 12, "High": 12}
EXIT_PLAN_REVIEW_MONTHS = 24
ASSURANCE_MONTHS = 15           # a SOC 2 Type II or equivalent covering roughly the last year
TESTING_MONTHS = 12             # questions marked requires_testing: last test within this window
OSFI_REPORT_HOURS = 24          # Technology and Cyber Security Incident Reporting Advisory
