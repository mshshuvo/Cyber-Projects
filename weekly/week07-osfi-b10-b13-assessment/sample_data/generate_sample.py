"""Generate the synthetic sample inputs for a fictional FRFI, Ridgeview Trust Company.

Every organisation, provider and incident here is invented. Provider names are fictional and any
resemblance to a real company is coincidental. Run: python sample_data/generate_sample.py
"""
from __future__ import annotations

import csv
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))

from osfi_assess.catalog import QUESTIONS  # noqa: E402

ALL = "1;2;3;4;5;6;7;8;9;10;11;12;13;14"
HIGH_SET = "1;2;3;5;6;7;8;10;11;12"

REGISTER_COLS = ["id", "name", "service", "owner", "supports_critical_operation", "severity", "substitutability",
                 "exit_impact", "data_sensitivity", "hosting_provider", "country", "cloud", "key_management",
                 "portability_assessed", "subcontractors", "written_agreement", "provisions", "audit_rights",
                 "incident_notice_hours", "contract_end", "last_risk_assessment", "last_due_diligence",
                 "last_assurance_report", "bcp_tested", "exit_plan", "exit_plan_reviewed", "financial_health",
                 "encryption_at_rest", "tier_override", "override_rationale"]

# id, name, service, owner, crit_op, sev, subst, exit, data, hosting, country, cloud, keys, portability,
# subcontractors, written, provisions, audit, notice_h, contract_end, risk, dd, assurance, bcp, exit_plan,
# exit_reviewed, financial, encryption, tier_override, rationale
REGISTER = [
    ("TP-01", "LedgerCore Banking Systems", "Core banking platform (SaaS)", "VP Deposit Operations", "Y", 5, 5, 5,
     "restricted", "Nimbus Cloud", "CA", "Y", "provider", "N", "Nimbus Cloud:Y;Kestrel Support Desk:N", "Y",
     "1;2;3;4;5;6;7;8;9;10;11;12", "Y", 72, "2029-03-31", "2026-02-10", "2025-09-15", "2026-06-30", "2026-05-20",
     "documented", "2024-01-15", "strong", "Y", "", ""),
    ("TP-02", "Quillstone Card Processing", "Card issuing and authorization", "Head of Cards", "Y", 5, 4, 4,
     "restricted", "Quillstone DC", "US", "N", "n/a", "N", "PayRelay Networks:Y", "Y", ALL, "Y", 24,
     "2028-12-31", "2026-04-08", "2026-03-12", "2026-08-31", "2026-07-15", "tested", "2026-01-20", "strong", "Y",
     "", ""),
    ("TP-03", "PayRelay Networks", "EFT and debit payment switching", "Head of Payments", "Y", 4, 4, 3,
     "restricted", "Nimbus Cloud", "CA", "Y", "customer", "Y", "", "Y", "1;2;3;4;5;6;7;8;9;10;11;12;14", "Y", 4,
     "2027-11-30", "2026-08-14", "2026-01-22", "2025-05-31", "2025-06-10", "none", "", "adequate", "Y", "", ""),
    ("TP-04", "Cobalt Managed SOC", "24x7 managed detection and response", "CISO", "Y", 4, 3, 3,
     "confidential", "Nimbus Cloud", "US", "Y", "provider", "N", "Orbitel Analytics:N", "Y", HIGH_SET, "Y", 48,
     "2027-06-30", "2026-03-03", "2025-12-01", "2026-04-30", "2025-08-12", "none", "", "adequate", "Y", "", ""),
    ("TP-05", "Aurora KYC Data", "Identity verification for client onboarding", "Chief AML Officer", "Y", 3, 3, 2,
     "restricted", "Stratus Edge Cloud", "CA", "Y", "provider", "N", "Tessellate Hosting:N", "Y",
     "1;2;3;5;6;7;8;10;12", "N", 24, "2027-02-28", "2025-07-30", "2025-07-30", "", "2026-02-18", "documented", "",
     "adequate", "Y", "Medium", ""),
    ("TP-06", "Fernhill Print & Mail", "Client statement printing and mailing", "Head of Client Operations", "N",
     2, 2, 2, "confidential", "", "CA", "N", "n/a", "N", "", "Y", "1;2;6;7;12", "Y", "", "2027-08-31",
     "2024-06-11", "2023-10-02", "", "", "none", "", "adequate", "N", "", ""),
    ("TP-07", "Brightline HR Cloud", "HRIS and payroll", "VP People", "N", 3, 2, 2, "restricted",
     "Tessellate Hosting", "CA", "Y", "provider", "N", "", "Y", "1;2;6;7;8;12", "Y", 24, "2028-01-31",
     "2026-04-01", "2025-05-15", "2026-05-31", "", "none", "", "strong", "Y", "", ""),
    ("TP-08", "Meridian Contact Centre", "Outsourced client contact centre", "Head of Client Experience", "Y",
     3, 2, 3, "confidential", "Tessellate Hosting", "IN", "N", "n/a", "N", "Sparrow Telecom:Y", "Y", HIGH_SET,
     "Y", 24, "2027-12-31", "2026-05-19", "2025-02-27", "2026-03-31", "2026-09-09", "documented", "", "weak",
     "Y", "", ""),
    ("TP-09", "Orchid Conversational AI", "Client-facing virtual assistant", "Head of Digital", "N", 3, 3, 3,
     "confidential", "Nimbus Cloud", "US", "Y", "provider", "N", "Tessellate Hosting:N;Lumen Model Labs:N", "Y",
     "1;2;5;6;7;8;10;12", "N", 72, "2027-05-31", "2026-06-15", "2026-06-15", "", "", "none", "", "adequate", "Y",
     "", ""),
    ("TP-10", "Sablewood Legal LLP", "External legal counsel", "General Counsel", "N", 2, 1, 1, "confidential",
     "", "CA", "N", "n/a", "N", "", "Y", "1;2;12", "N", "", "", "2026-01-10", "2024-01-10", "", "", "none", "",
     "strong", "Y", "", ""),
    ("TP-11", "Tidewater Data Centres", "Colocation for the secondary (DR) data centre", "Head of IT Operations",
     "Y", 4, 3, 4, "internal", "Tidewater Data Centres", "CA", "N", "n/a", "N", "", "Y", ALL, "Y", 12,
     "2026-09-30", "2026-01-28", "2025-12-04", "2026-07-31", "2026-04-25", "tested", "2025-06-30", "strong", "Y",
     "", ""),
    ("TP-12", "Pinecrest Office Supplies", "Stationery and office supplies", "Facilities Manager", "N", 1, 1, 1,
     "none", "", "CA", "N", "n/a", "N", "", "N", "", "N", "", "", "2025-03-01", "2025-03-01", "", "", "none", "",
     "adequate", "N", "", ""),
    ("TP-13", "Vantage Workspace", "Email, collaboration and file sharing (SaaS)", "", "N", 4, 3, 3,
     "confidential", "Vantage Cloud", "US", "Y", "provider", "Y", "", "Y", HIGH_SET, "Y", 24, "2028-06-30",
     "2026-07-07", "2026-07-07", "2026-09-30", "2026-03-15", "documented", "2026-03-15", "strong", "Y", "", ""),
]

INCIDENT_COLS = ["id", "title", "third_party_id", "occurred_at", "vendor_notified_at", "reportable",
                 "determined_at", "reported_to_osfi_at"]
INCIDENTS = [
    ("INC-2026-031", "Core banking end-of-day batch outage", "TP-01", "2026-03-14T02:10", "2026-03-14T09:40", "Y",
     "2026-03-14T11:00", "2026-03-14T20:30"),
    ("INC-2026-047", "Ransomware at managed SOC analytics subcontractor", "TP-04", "2026-06-02T22:00",
     "2026-06-05T16:00", "Y", "2026-06-06T10:00", "2026-06-07T15:30"),
    ("INC-2026-058", "Credential stuffing against online banking", "", "2026-08-19T13:00", "", "Y",
     "2026-08-19T18:00", "2026-08-20T09:00"),
    ("INC-2026-066", "Misdirected client statement batch", "TP-06", "2026-09-08T08:00", "2026-09-10T12:00", "N",
     "", ""),
    ("INC-2026-071", "Document exposure at e-signature provider", "TP-15", "2026-10-03T09:00", "2026-10-04T10:00",
     "Y", "2026-10-08T16:00", ""),
]

RESPONSE_COLS = ["question_id", "rating", "evidence", "owner", "last_tested", "comment"]
# question_id: (rating, evidence, owner, last_tested, comment). Questions not listed get a default row;
# B13-09 is deliberately left out to show an unassessed question.
RESPONSES = {
    "B13-01": ("4", "TCR mandate approved by Risk Committee 2026-02", "CRO", "", ""),
    "B13-02": ("3", "2LoD tech risk charter; skills matrix 2026", "CRO", "", ""),
    "B13-03": ("3", "Technology strategy 2026-2028 (Board 2025-12)", "CIO", "", ""),
    "B13-04": ("3", "RAS v4 with 9 tech/cyber KRIs", "CRO", "", ""),
    "B13-05": ("3", "Quarterly TCR report Q1-Q3 2026", "CRO", "", ""),
    "B13-06": ("2", "Draft architecture principles", "CIO", "", "Design review board starts 2027"),
    "B13-07": ("3", "", "Head of IT Operations", "", "CMDB covers servers; SaaS still in spreadsheets"),
    "B13-08": ("N/A", "", "CIO", "", ""),
    "B13-10": ("2", "SDLC standard v1.2", "CIO", "", "SAST on 2 of 7 in-house apps"),
    "B13-11": ("3", "Change policy; CAB minutes", "Head of IT Operations", "", ""),
    "B13-12": ("3", "Patch SLA report Oct 2026: 91% within SLA", "Head of IT Operations", "", ""),
    "B13-13": ("3", "Incident management procedure; RCA log", "Head of IT Operations", "", ""),
    "B13-14": ("3", "Joint exercise with core banking provider", "Head of Incident Response", "2026-04-22", ""),
    "B13-15": ("2", "SLA dashboard for 4 of 11 critical services", "Head of IT Operations", "", ""),
    "B13-16": ("3", "EDRP 2026; BIA refresh 2025", "Head of IT Operations", "", ""),
    "B13-17": ("3", "DR test report 2026-04", "Head of IT Operations", "2026-04-25", ""),
    "B13-18": ("3", "Backup standard v3", "Head of IT Operations", "2025-04-11", ""),
    "B13-19": ("3", "Annual pentest 2026-05; ASV scans", "CISO", "2026-05-30", ""),
    "B13-20": ("2", "Two commercial feeds; no threat profile", "CISO", "", ""),
    "B13-21": ("2", "MFA 100% remote, 70% privileged; no vendor access reviews", "CISO", "", ""),
    "B13-22": ("2", "CIS baselines for Windows only", "CISO", "", ""),
    "B13-23": ("3", "Data classification standard; KMS procedure", "CISO", "", ""),
    "B13-24": ("3", "Network segmentation review 2026-03", "CISO", "", ""),
    "B13-25": ("3", "MDR contract; SIEM coverage 84%", "CISO", "", ""),
    "B13-26": ("3", "IR playbooks; tabletop 2026-05", "Head of Incident Response", "2026-05-14", ""),
    "B13-27": ("4", "OSFI reporting procedure v2", "Head of Incident Response", "", ""),
    "B13-28": ("2", "PIRs for Sev1 only", "Head of Incident Response", "", ""),
    "B10-01": ("4", "TPRM policy s.2; Board minutes 2025-11", "Head of Third-Party Risk", "", ""),
    "B10-02": ("3", "TPRMF v2 approved 2025-11", "Head of Third-Party Risk", "", ""),
    "B10-03": ("4", "Third-party register (GRC tool)", "Head of Third-Party Risk", "", ""),
    "B10-04": ("3", "Tiering methodology v2", "Head of Third-Party Risk", "", ""),
    "B10-05": ("3", "Risk assessments in GRC tool", "Head of Third-Party Risk", "", ""),
    "B10-06": ("3", "Due diligence checklist (Annex 1)", "Procurement", "", ""),
    "B10-07": ("3", "Annual concentration memo 2026", "Head of Third-Party Risk", "", ""),
    "B10-08": ("2", "Subcontractor questions in DD checklist", "Head of Third-Party Risk", "", ""),
    "B10-09": ("3", "Contract clause library", "General Counsel", "", ""),
    "B10-10": ("3", "Security schedule template", "CISO", "", ""),
    "B10-11": ("3", "Audit clause in standard MSA", "General Counsel", "", ""),
    "B10-12": ("2", "Provider BCP attestations", "Head of Third-Party Risk", "", ""),
    "B10-13": ("3", "Exit plan template; plans for 3 providers", "Head of Third-Party Risk", "2026-01-20", ""),
    "B10-14": ("3", "Quarterly vendor scorecards", "Head of Third-Party Risk", "", ""),
    "B10-15": ("3", "Notification clause in MSA", "Head of Third-Party Risk", "", ""),
    "B10-16": ("N/A", "", "Head of Third-Party Risk", "", "No special arrangements identified"),
    "B10-17": ("2", "Shared responsibility matrix for 2 cloud providers", "CISO", "", ""),
    "B10-18": ("3", "Cloud security standard", "CISO", "", ""),
    "B10-19": ("1", "", "CIO", "", "Not yet assessed"),
}


def write(path: Path, cols: list[str], rows) -> None:
    with path.open("w", encoding="utf-8", newline="") as fh:
        w = csv.writer(fh, lineterminator="\n")
        w.writerow(cols)
        w.writerows(rows)


def main() -> None:
    write(HERE / "third_parties.csv", REGISTER_COLS, REGISTER)
    write(HERE / "incidents.csv", INCIDENT_COLS, INCIDENTS)
    rows = [(q.id, *RESPONSES[q.id]) for q in QUESTIONS if q.id in RESPONSES]
    write(HERE / "responses.csv", RESPONSE_COLS, rows)
    print(f"Wrote {len(REGISTER)} arrangements, {len(INCIDENTS)} incidents, {len(rows)} responses to {HERE}")


if __name__ == "__main__":
    main()
