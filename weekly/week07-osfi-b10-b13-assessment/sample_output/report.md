# OSFI B-10 / B-13 self-assessment: Ridgeview Trust Company (fictional)

As of: 2026-11-22  
Target maturity: 3 (Established (applied consistently, evidenced))

- Questions: 47 (2 N/A)   Target maturity: 3 (Established)
- Ratings lowered on validation: 16 (no evidence, untested, or contradicted by the register/incidents)
- Third-party arrangements: 13  (Critical 4, High 5, Medium 2, Low 2)   Incidents reviewed: 5
- Findings: 77  (Critical 1, High 27, Medium 36, Low 13)   Actions: 77  (P1 1, P2 27, P3 36, P4 13)

> Self-assessment support only. Question wording paraphrases OSFI expectations; read Guidelines B-10 and B-13 and the Incident Reporting Advisory for the authoritative text.

## Maturity scores

| Scope | Self-assessed | Validated | Answered | N/A |
|---|---|---|---|---|
| B-10 | 73.8% | **57.6%** | 18 | 1 |
| B-13 | 71.7% | **63.9%** | 27 | 1 |
| B-10 1 Governance | 91.7% | **75.0%** | 3 | 0 |
| B-10 2 Management of third-party risk | 71.6% | **54.3%** | 12 | 0 |
| B-10 3 Special arrangements | n/a | **n/a** | 0 | 1 |
| B-10 4 Technology and cyber risk in third-party arrangements | 55.0% | **45.0%** | 3 | 0 |
| B-13 1 Governance and risk management | 81.2% | **81.2%** | 5 | 0 |
| B-13 2 Technology operations and resilience | 68.5% | **58.3%** | 12 | 1 |
| B-13 3 Cyber security | 70.5% | **61.4%** | 10 | 0 |

## Ratings lowered on validation

| Question | Reference | Self | Validated | Why |
|---|---|---|---|---|
| B13-07 | OSFI B-13 s.2.2, P5 | 3 | 2 | no evidence referenced |
| B13-14 | OSFI B-13 s.2.7.2, P10 | 3 | 2 | contradicted by VENDOR_NOTICE_LATE INC-2026-047, VENDOR_NOTICE_LATE INC-2026-066, VENDOR_NOTICE_LATE INC-2026-071 |
| B13-17 | OSFI B-13 s.2.9.3, P13 | 3 | 2 | contradicted by BCP_NOT_TESTED TP-03, BCP_NOT_TESTED TP-04, BCP_NOT_TESTED TP-09 |
| B13-18 | OSFI B-13 s.2.9.1, P12 | 3 | 2 | last tested 2025-04-11 (over 12 months) |
| B13-23 | OSFI B-13 s.3.2, P15 | 3 | 2 | contradicted by CLOUD_KEYS_PROVIDER TP-01, CLOUD_KEYS_PROVIDER TP-05 |
| B13-27 | OSFI B-13 s.3.4 / A.4, P17 | 4 | 2 | contradicted by OSFI_NOT_REPORTED INC-2026-071, OSFI_REPORT_LATE INC-2026-047, VENDOR_SLA_OVER_24H TP-01, VENDOR_SLA_OVER_24H TP-04, VENDOR_SLA_OVER_24H TP-09 |
| B10-03 | OSFI B-10 s.1.2.2, P2 | 4 | 2 | contradicted by REGISTER_INCOMPLETE TP-13, UNREGISTERED_THIRD_PARTY INC-2026-071 |
| B10-04 | OSFI B-10 s.2.1 | 3 | 2 | contradicted by TIER_OVERRIDE_UNJUSTIFIED TP-05 |
| B10-05 | OSFI B-10 s.2.2.1, P3 | 3 | 2 | contradicted by RISK_ASSESSMENT_STALE TP-05 |
| B10-06 | OSFI B-10 s.2.2.2, P4 | 3 | 2 | contradicted by DUE_DILIGENCE_STALE TP-01, FINANCIAL_HEALTH_WEAK TP-08 |
| B10-07 | OSFI B-10 s.2.2.3 | 3 | 2 | contradicted by CONCENTRATION_FOURTH_PARTY Tessellate Hosting, CONCENTRATION_GEOGRAPHY US, CONCENTRATION_PROVIDER Nimbus Cloud |
| B10-09 | OSFI B-10 s.2.3.1, P6 | 3 | 2 | contradicted by CONTRACT_EXPIRED TP-11, PROVISIONS_MISSING TP-01, PROVISIONS_MISSING TP-03, PROVISIONS_MISSING TP-05, PROVISIONS_MISSING TP-09 |
| B10-11 | OSFI B-10 s.2.3.3, P8 | 3 | 2 | contradicted by ASSURANCE_STALE TP-03, ASSURANCE_STALE TP-05, ASSURANCE_STALE TP-09, NO_AUDIT_RIGHTS TP-05, NO_AUDIT_RIGHTS TP-09 |
| B10-13 | OSFI B-10 s.2.3.5 | 3 | 2 | contradicted by EXIT_PLAN_MISSING TP-03, EXIT_PLAN_MISSING TP-04, EXIT_PLAN_MISSING TP-09, EXIT_PLAN_UNTESTED TP-01 |
| B10-15 | OSFI B-10 s.2.4.2, P11 | 3 | 2 | contradicted by VENDOR_NOTICE_LATE INC-2026-047, VENDOR_NOTICE_LATE INC-2026-066, VENDOR_NOTICE_LATE INC-2026-071, VENDOR_SLA_OVER_24H TP-01, VENDOR_SLA_OVER_24H TP-04, VENDOR_SLA_OVER_24H TP-09 |
| B10-18 | OSFI B-10 s.4.3 | 3 | 2 | contradicted by CLOUD_KEYS_PROVIDER TP-01, CLOUD_KEYS_PROVIDER TP-05 |

## Third-party arrangements (B-10 s.2.1 tiering)

| ID | Provider | Service | Tier | Basis | Owner | Findings |
|---|---|---|---|---|---|---|
| TP-01 | LedgerCore Banking Systems | Core banking platform (SaaS) | Critical | sev 5 + subst 5 + exit 5 = 15, supports critical operation | VP Deposit Operations | CLOUD_KEYS_PROVIDER, CLOUD_PORTABILITY, DUE_DILIGENCE_STALE, EXIT_PLAN_UNTESTED, PROVISIONS_MISSING, SUBCONTRACTOR_UNASSESSED, VENDOR_SLA_OVER_24H |
| TP-02 | Quillstone Card Processing | Card issuing and authorization | Critical | sev 5 + subst 4 + exit 4 = 13, supports critical operation | Head of Cards | - |
| TP-03 | PayRelay Networks | EFT and debit payment switching | Critical | sev 4 + subst 4 + exit 3 = 11, supports critical operation | Head of Payments | ASSURANCE_STALE, BCP_NOT_TESTED, EXIT_PLAN_MISSING, PROVISIONS_MISSING |
| TP-11 | Tidewater Data Centres | Colocation for the secondary (DR) data centre | Critical | sev 4 + subst 3 + exit 4 = 11, supports critical operation | Head of IT Operations | CONTRACT_EXPIRED |
| TP-04 | Cobalt Managed SOC | 24x7 managed detection and response | High | sev 4 + subst 3 + exit 3 = 10, supports critical operation | CISO | BCP_NOT_TESTED, EXIT_PLAN_MISSING, SUBCONTRACTOR_UNASSESSED, VENDOR_SLA_OVER_24H |
| TP-13 | Vantage Workspace | Email, collaboration and file sharing (SaaS) | High | sev 4 + subst 3 + exit 3 = 10 | (none) | REGISTER_INCOMPLETE |
| TP-09 | Orchid Conversational AI | Client-facing virtual assistant | High | sev 3 + subst 3 + exit 3 = 9 | Head of Digital | ASSURANCE_STALE, BCP_NOT_TESTED, EXIT_PLAN_MISSING, NO_AUDIT_RIGHTS, PROVISIONS_MISSING, SUBCONTRACTOR_UNASSESSED, VENDOR_SLA_OVER_24H |
| TP-05 | Aurora KYC Data | Identity verification for client onboarding | High | sev 3 + subst 3 + exit 2 = 8, supports critical operation | Chief AML Officer | ASSURANCE_STALE, CLOUD_KEYS_PROVIDER, NO_AUDIT_RIGHTS, PROVISIONS_MISSING, RISK_ASSESSMENT_STALE, SUBCONTRACTOR_UNASSESSED, TIER_OVERRIDE_UNJUSTIFIED |
| TP-08 | Meridian Contact Centre | Outsourced client contact centre | High | sev 3 + subst 2 + exit 3 = 8, supports critical operation | Head of Client Experience | FINANCIAL_HEALTH_WEAK |
| TP-07 | Brightline HR Cloud | HRIS and payroll | Medium | sev 3 + subst 2 + exit 2 = 7 | VP People | - |
| TP-06 | Fernhill Print & Mail | Client statement printing and mailing | Medium | sev 2 + subst 2 + exit 2 = 6 | Head of Client Operations | DATA_SECURITY_GAP, DUE_DILIGENCE_STALE, PROVISIONS_MISSING, RISK_ASSESSMENT_STALE, VENDOR_SLA_OVER_24H |
| TP-10 | Sablewood Legal LLP | External legal counsel | Low | sev 2 + subst 1 + exit 1 = 4 | General Counsel | - |
| TP-12 | Pinecrest Office Supplies | Stationery and office supplies | Low | sev 1 + subst 1 + exit 1 = 3 | Facilities Manager | NO_WRITTEN_AGREEMENT |

## Findings

| Severity | Code | Subject | Detail | Reference |
|---|---|---|---|---|
| Critical | OSFI_NOT_REPORTED | INC-2026-071 | Document exposure at e-signature provider: marked reportable with no OSFI report recorded | OSFI Incident Reporting Advisory; B-13 s.3.4 (P17) |
| High | OSFI_REPORT_LATE | INC-2026-047 | Ransomware at managed SOC analytics subcontractor: reported 29.5h after determination | OSFI Incident Reporting Advisory; B-13 s.3.4 (P17) |
| High | UNREGISTERED_THIRD_PARTY | INC-2026-071 | Document exposure at e-signature provider: third party 'TP-15' is not in the third-party register | B-10 s.1.2.2, s.2.4.2 |
| High | VENDOR_NOTICE_LATE | INC-2026-047 | Ransomware at managed SOC analytics subcontractor: notified after 66.0h against a 48h contractual obligation | B-10 s.2.4.2 (P11), Annex 2 #8 |
| High | BCP_NOT_TESTED | TP-03 | PayRelay Networks: last 2025-06-10 (17 months; cycle 12) | B-10 s.2.3.4 (P9); B-13 s.2.9.3 (P13) |
| High | CONCENTRATION_FOURTH_PARTY | Tessellate Hosting | Tessellate Hosting sits behind 3 Critical/High arrangements but hosts only 1 directly; 2 reach it through subcontractors: TP-05, TP-08, TP-09 | B-10 s.2.2.3, s.2.2.4 (P5) |
| High | CONCENTRATION_PROVIDER | Nimbus Cloud | Nimbus Cloud underpins 4 Critical/High arrangements (4 direct hosting, 0 via subcontracting): TP-01, TP-03, TP-04, TP-09 | B-10 s.2.2.3, Annex 1 #10; B-13 s.2.9.2 |
| High | CONTRACT_EXPIRED | TP-11 | Tidewater Data Centres: contract ended 2026-09-30 | B-10 s.2.3.1 (P6) |
| High | DUE_DILIGENCE_STALE | TP-01 | LedgerCore Banking Systems: last 2025-09-15 (14 months; cycle 12) | B-10 s.2.2.2 (P4), Annex 1 |
| High | EXIT_PLAN_MISSING | TP-03 | PayRelay Networks: Critical-tier arrangement (substitutability 4/5) has no exit plan | B-10 s.2.3.5 |
| High | FINANCIAL_HEALTH_WEAK | TP-08 | Meridian Contact Centre: step-in and failure risk; confirm contingency and exit readiness | B-10 s.2.1.2, Annex 1 |
| High | NO_AUDIT_RIGHTS | TP-05 | Aurora KYC Data: agreement gives the FRFI (and OSFI) no audit or information rights | B-10 s.2.3.3 (P8) |
| High | NO_AUDIT_RIGHTS | TP-09 | Orchid Conversational AI: agreement gives the FRFI (and OSFI) no audit or information rights | B-10 s.2.3.3 (P8) |
| High | PROVISIONS_MISSING | TP-01 | LedgerCore Banking Systems: missing for a Critical-tier agreement: 13 Insurance, 14 Prudent risk management | B-10 s.2.3.1 (P6), Annex 2 |
| High | PROVISIONS_MISSING | TP-03 | PayRelay Networks: missing for a Critical-tier agreement: 13 Insurance | B-10 s.2.3.1 (P6), Annex 2 |
| High | SUBCONTRACTOR_UNASSESSED | TP-01 | LedgerCore Banking Systems: no assessment of Kestrel Support Desk | B-10 s.2.2.4 (P5) |
| High | SUBCONTRACTOR_UNASSESSED | TP-05 | Aurora KYC Data: no assessment of Tessellate Hosting | B-10 s.2.2.4 (P5) |
| High | TIER_OVERRIDE_UNJUSTIFIED | TP-05 | Aurora KYC Data: scored High (sev 3 + subst 3 + exit 2 = 8, supports critical operation) but recorded as Medium with no rationale | B-10 s.2.1 |
| High | VENDOR_SLA_OVER_24H | TP-01 | LedgerCore Banking Systems: vendor has 72h to notify; the FRFI must report to OSFI within 24h | B-10 s.2.4.2 (P11), Annex 2 #8 |
| High | VENDOR_SLA_OVER_24H | TP-04 | Cobalt Managed SOC: vendor has 48h to notify; the FRFI must report to OSFI within 24h | B-10 s.2.4.2 (P11), Annex 2 #8 |
| High | VENDOR_SLA_OVER_24H | TP-09 | Orchid Conversational AI: vendor has 72h to notify; the FRFI must report to OSFI within 24h | B-10 s.2.4.2 (P11), Annex 2 #8 |
| High | CONTRADICTED_RATING | B10-03 | An inventory of third-party arrangements is maintained, delineated by risk and criticality. Self 4, validated 2, target 3 (contradicted by REGISTER_INCOMPLETE TP-13, UNREGISTERED_THIRD_PARTY INC-2026-071). | OSFI B-10 s.1.2.2, P2 |
| High | CONTRADICTED_RATING | B10-04 | A documented risk-based approach tiers arrangements using criticality factors (severity, substitutability, support for critical operations, exit impact). Self 3, validated 2, target 3 (contradicted by TIER_OVERRIDE_UNJUSTIFIED TP-05). | OSFI B-10 s.2.1 |
| High | CONTRADICTED_RATING | B10-09 | Written agreements cover the Annex 2 provisions proportionate to risk and criticality. Self 3, validated 2, target 3 (contradicted by CONTRACT_EXPIRED TP-11, PROVISIONS_MISSING TP-01, PROVISIONS_MISSING TP-03, PROVISIONS_MISSING TP-05, PROVISIONS_MISSING TP-09). | OSFI B-10 s.2.3.1, P6 |
| High | CONTRADICTED_RATING | B10-13 | Exit plans exist for critical arrangements, covering stressed and non-stressed exits, and are reviewed. Self 3, validated 2, target 3 (contradicted by EXIT_PLAN_MISSING TP-03, EXIT_PLAN_MISSING TP-04, EXIT_PLAN_MISSING TP-09, EXIT_PLAN_UNTESTED TP-01). | OSFI B-10 s.2.3.5 |
| High | CONTRADICTED_RATING | B10-15 | Incident processes with third parties ensure prompt notification to the FRFI. Self 3, validated 2, target 3 (contradicted by VENDOR_NOTICE_LATE INC-2026-047, VENDOR_NOTICE_LATE INC-2026-066, VENDOR_NOTICE_LATE INC-2026-071, VENDOR_SLA_OVER_24H TP-01, VENDOR_SLA_OVER_24H TP-04, VENDOR_SLA_OVER_24H TP-09). | OSFI B-10 s.2.4.2, P11 |
| High | CONTRADICTED_RATING | B13-17 | DR is tested against severe but plausible scenarios, including critical third-party technologies. Self 3, validated 2, target 3 (contradicted by BCP_NOT_TESTED TP-03, BCP_NOT_TESTED TP-04, BCP_NOT_TESTED TP-09). | OSFI B-13 s.2.9.3, P13 |
| High | CONTRADICTED_RATING | B13-27 | Reportable incidents, including those at third parties, are reported to OSFI per the Technology and Cyber Security Incident Reporting Advisory (within 24 hours of determination). Self 4, validated 2, target 3 (contradicted by OSFI_NOT_REPORTED INC-2026-071, OSFI_REPORT_LATE INC-2026-047, VENDOR_SLA_OVER_24H TP-01, VENDOR_SLA_OVER_24H TP-04, VENDOR_SLA_OVER_24H TP-09). | OSFI B-13 s.3.4 / A.4, P17 |
| Medium | VENDOR_NOTICE_LATE | INC-2026-066 | Misdirected client statement batch: notified after 52.0h with no contractual obligation to measure against | B-10 s.2.4.2 (P11), Annex 2 #8 |
| Medium | VENDOR_NOTICE_LATE | INC-2026-071 | Document exposure at e-signature provider: notified after 25.0h with no contractual obligation to measure against | B-10 s.2.4.2 (P11), Annex 2 #8 |
| Medium | ASSURANCE_STALE | TP-03 | PayRelay Networks: SOC 2 / equivalent last 2025-05-31 (17 months; cycle 15) | B-10 s.2.3.3 (P8), s.2.4.1 (P10) |
| Medium | ASSURANCE_STALE | TP-05 | Aurora KYC Data: SOC 2 / equivalent never performed | B-10 s.2.3.3 (P8), s.2.4.1 (P10) |
| Medium | ASSURANCE_STALE | TP-09 | Orchid Conversational AI: SOC 2 / equivalent never performed | B-10 s.2.3.3 (P8), s.2.4.1 (P10) |
| Medium | BCP_NOT_TESTED | TP-04 | Cobalt Managed SOC: last 2025-08-12 (15 months; cycle 12) | B-10 s.2.3.4 (P9); B-13 s.2.9.3 (P13) |
| Medium | BCP_NOT_TESTED | TP-09 | Orchid Conversational AI: never performed | B-10 s.2.3.4 (P9); B-13 s.2.9.3 (P13) |
| Medium | CLOUD_KEYS_PROVIDER | TP-01 | LedgerCore Banking Systems: consider customer-managed or external keys | B-10 s.4.3; B-13 s.3.2 (P15) |
| Medium | CLOUD_KEYS_PROVIDER | TP-05 | Aurora KYC Data: consider customer-managed or external keys | B-10 s.4.3; B-13 s.3.2 (P15) |
| Medium | CLOUD_PORTABILITY | TP-01 | LedgerCore Banking Systems: no assessment of how workloads and data would move | B-10 s.4.4, s.2.3.5 |
| Medium | CONCENTRATION_GEOGRAPHY | US | 4 Critical/High arrangements operate from US: TP-02, TP-04, TP-13, TP-09 | B-10 s.2.2.3, Annex 1 #11 |
| Medium | DATA_SECURITY_GAP | TP-06 | Fernhill Print & Mail: confidential data without encryption at rest | B-10 s.2.3.2 (P7); B-13 s.3.2 (P15) |
| Medium | DUE_DILIGENCE_STALE | TP-06 | Fernhill Print & Mail: last 2023-10-02 (37 months; cycle 36) | B-10 s.2.2.2 (P4), Annex 1 |
| Medium | EXIT_PLAN_MISSING | TP-04 | Cobalt Managed SOC: High-tier arrangement (substitutability 3/5) has no exit plan | B-10 s.2.3.5 |
| Medium | EXIT_PLAN_MISSING | TP-09 | Orchid Conversational AI: High-tier arrangement (substitutability 3/5) has no exit plan | B-10 s.2.3.5 |
| Medium | EXIT_PLAN_UNTESTED | TP-01 | LedgerCore Banking Systems: exit plan documented but never tested or walked through | B-10 s.2.3.5 |
| Medium | PROVISIONS_MISSING | TP-05 | Aurora KYC Data: missing for a High-tier agreement: 11 Business continuity and recovery | B-10 s.2.3.1 (P6), Annex 2 |
| Medium | PROVISIONS_MISSING | TP-09 | Orchid Conversational AI: missing for a High-tier agreement: 3 Use of subcontractors, 11 Business continuity and recovery | B-10 s.2.3.1 (P6), Annex 2 |
| Medium | REGISTER_INCOMPLETE | TP-13 | Vantage Workspace: register entry has no owner | B-10 s.1.1, s.1.2.2 |
| Medium | RISK_ASSESSMENT_STALE | TP-05 | Aurora KYC Data: last 2025-07-30 (15 months; cycle 12) | B-10 s.2.2.1 (P3) |
| Medium | RISK_ASSESSMENT_STALE | TP-06 | Fernhill Print & Mail: last 2024-06-11 (29 months; cycle 24) | B-10 s.2.2.1 (P3) |
| Medium | SUBCONTRACTOR_UNASSESSED | TP-04 | Cobalt Managed SOC: no assessment of Orbitel Analytics | B-10 s.2.2.4 (P5) |
| Medium | SUBCONTRACTOR_UNASSESSED | TP-09 | Orchid Conversational AI: no assessment of Tessellate Hosting, Lumen Model Labs | B-10 s.2.2.4 (P5) |
| Medium | VENDOR_SLA_OVER_24H | TP-06 | Fernhill Print & Mail: no notification obligation | B-10 s.2.4.2 (P11), Annex 2 #8 |
| Medium | CONTRADICTED_RATING | B10-05 | Risk assessments are performed before entering an arrangement and periodically thereafter. Self 3, validated 2, target 3 (contradicted by RISK_ASSESSMENT_STALE TP-05). | OSFI B-10 s.2.2.1, P3 |
| Medium | CONTRADICTED_RATING | B10-06 | Due diligence is performed before contracting and refreshed on a risk-based cycle (Annex 1 factors). Self 3, validated 2, target 3 (contradicted by DUE_DILIGENCE_STALE TP-01, FINANCIAL_HEALTH_WEAK TP-08). | OSFI B-10 s.2.2.2, P4 |
| Medium | CONTRADICTED_RATING | B10-07 | Concentration risk is assessed at supplier, subcontractor and geographic level. Self 3, validated 2, target 3 (contradicted by CONCENTRATION_FOURTH_PARTY Tessellate Hosting, CONCENTRATION_GEOGRAPHY US, CONCENTRATION_PROVIDER Nimbus Cloud). | OSFI B-10 s.2.2.3 |
| Medium | CONTRADICTED_RATING | B10-11 | Agreements give timely access to information and audit rights for the FRFI and OSFI. Self 3, validated 2, target 3 (contradicted by ASSURANCE_STALE TP-03, ASSURANCE_STALE TP-05, ASSURANCE_STALE TP-09, NO_AUDIT_RIGHTS TP-05, NO_AUDIT_RIGHTS TP-09). | OSFI B-10 s.2.3.3, P8 |
| Medium | CONTRADICTED_RATING | B10-18 | Cloud arrangements meet cloud-specific requirements such as data protection and key management. Self 3, validated 2, target 3 (contradicted by CLOUD_KEYS_PROVIDER TP-01, CLOUD_KEYS_PROVIDER TP-05). | OSFI B-10 s.4.3 |
| Medium | CONTRADICTED_RATING | B13-14 | Notification triggers are defined and incident processes are tested periodically with third parties. Self 3, validated 2, target 3 (contradicted by VENDOR_NOTICE_LATE INC-2026-047, VENDOR_NOTICE_LATE INC-2026-066, VENDOR_NOTICE_LATE INC-2026-071). | OSFI B-13 s.2.7.2, P10 |
| Medium | CONTRADICTED_RATING | B13-23 | Data is protected by classification, encryption and key management proportionate to sensitivity. Self 3, validated 2, target 3 (contradicted by CLOUD_KEYS_PROVIDER TP-01, CLOUD_KEYS_PROVIDER TP-05). | OSFI B-13 s.3.2, P15 |
| Medium | MATURITY_GAP | B13-21 | Identity and access management enforces least privilege and MFA, including privileged, remote and third-party access. Self 2, validated 2, target 3. | OSFI B-13 s.3.2, P15 |
| Medium | NA_CORE_EXPECTATION | B13-08 | End-of-life and legacy technology is tracked with risk assessments and remediation or retirement plans. Marked N/A (no justification recorded). B-10 and B-13 apply to all FRFIs, scaled to size and complexity. | OSFI B-13 s.2.2, P5 |
| Medium | NOT_ASSESSED | B13-09 | Technology projects apply governance with risk assessment at defined gates. Self 0, validated 0, target 3 (no response recorded (scored 0)). | OSFI B-13 s.2.3, P6 |
| Medium | UNSUPPORTED_RATING | B13-07 | The technology asset inventory is complete, includes third-party assets, and classifies criticality. Self 3, validated 2, target 3 (no evidence referenced). | OSFI B-13 s.2.2, P5 |
| Medium | UNSUPPORTED_RATING | B13-18 | Backups follow a standard with protected copies and periodic restore testing. Self 3, validated 2, target 3 (last tested 2025-04-11 (over 12 months)). | OSFI B-13 s.2.9.1, P12 |
| Low | SLOW_DETERMINATION | INC-2026-071 | Document exposure at e-signature provider: 102.0h from awareness to determination; a slow determination quietly delays the OSFI clock | OSFI Incident Reporting Advisory; B-13 s.3.4 |
| Low | NO_WRITTEN_AGREEMENT | TP-12 | Pinecrest Office Supplies: Low-tier arrangement operating without a written contract | B-10 s.2.3.1 (P6), s.3.2 |
| Low | PROVISIONS_MISSING | TP-06 | Fernhill Print & Mail: missing for a Medium-tier agreement: 8 Notifications to the FRFI | B-10 s.2.3.1 (P6), Annex 2 |
| Low | MATURITY_GAP | B10-08 | Subcontracting is identified before entry and subcontractors of critical services are assessed. Self 2, validated 2, target 3. | OSFI B-10 s.2.2.4, P5 |
| Low | MATURITY_GAP | B10-12 | Third parties maintain tested BCP/DR, and the FRFI reviews or participates in the tests. Self 2, validated 2, target 3. | OSFI B-10 s.2.3.4, P9 |
| Low | MATURITY_GAP | B10-17 | Technology and cyber roles and responsibilities are defined with each provider (shared responsibility). Self 2, validated 2, target 3. | OSFI B-10 s.4.1 |
| Low | MATURITY_GAP | B10-19 | Cloud portability is assessed for critical cloud arrangements. Self 1, validated 1, target 3. | OSFI B-10 s.4.4 |
| Low | MATURITY_GAP | B13-06 | An architecture framework sets principles for scalability, resilience and security of the technology estate. Self 2, validated 2, target 3. | OSFI B-13 s.2.1, P4 |
| Low | MATURITY_GAP | B13-10 | The SDLC embeds security requirements and testing; acquired systems are risk assessed before use. Self 2, validated 2, target 3. | OSFI B-13 s.2.4, P7 |
| Low | MATURITY_GAP | B13-15 | Service levels and capacity are defined, monitored and reported for critical services. Self 2, validated 2, target 3. | OSFI B-13 s.2.8, P11 |
| Low | MATURITY_GAP | B13-20 | Threat intelligence informs threat assessments and control priorities. Self 2, validated 2, target 3. | OSFI B-13 s.3.1, P14 |
| Low | MATURITY_GAP | B13-22 | Secure configuration baselines are defined and monitored, including for third-party managed systems. Self 2, validated 2, target 3. | OSFI B-13 s.3.2, P15 |
| Low | MATURITY_GAP | B13-28 | Post-incident reviews capture lessons learned and drive control improvements. Self 2, validated 2, target 3. | OSFI B-13 s.3.4, P17 |

## Workload by owner

| Owner | P1 | P2 | P3 | P4 | Total |
|---|---|---|---|---|---|
| Head of Incident Response | 1 | 3 | 2 | 2 | 8 |
| Head of Third-Party Risk | 0 | 4 | 3 | 2 | 9 |
| VP Deposit Operations | 0 | 4 | 3 | 0 | 7 |
| Chief AML Officer | 0 | 3 | 4 | 0 | 7 |
| Head of Payments | 0 | 3 | 1 | 0 | 4 |
| CISO | 0 | 2 | 7 | 3 | 12 |
| Head of Digital | 0 | 2 | 5 | 0 | 7 |
| Head of IT Operations | 0 | 2 | 2 | 1 | 5 |
| Chief Risk Officer | 0 | 2 | 1 | 0 | 3 |
| General Counsel | 0 | 1 | 1 | 0 | 2 |
| Head of Client Experience | 0 | 1 | 0 | 0 | 1 |
| Head of Client Operations | 0 | 0 | 5 | 1 | 6 |
| CIO | 0 | 0 | 1 | 3 | 4 |
| Facilities Manager | 0 | 0 | 0 | 1 | 1 |
| Procurement | 0 | 0 | 1 | 0 | 1 |

## Action plan

| ID | Priority | Due | Owner | Subject | Action |
|---|---|---|---|---|---|
| A-001 | P1 | 2026-12-22 | Head of Incident Response | INC-2026-071 | Report to OSFI now and review why the reporting procedure failed |
| A-002 | P2 | 2027-02-20 | Head of Incident Response | INC-2026-047 | Review the reporting workflow; record determination and report timestamps |
| A-003 | P2 | 2027-02-20 | Head of Incident Response | INC-2026-071 | Add the provider to the register, tier it and complete onboarding controls |
| A-004 | P2 | 2027-02-20 | CISO | INC-2026-047 | Raise the breach with the provider; record notification times on every incident |
| A-005 | P2 | 2027-02-20 | Head of Payments | TP-03 | Obtain provider BCP/DR test results or run a joint test |
| A-006 | P2 | 2027-02-20 | Chief Risk Officer | Tessellate Hosting | Map fourth-party dependencies for critical services and add to concentration reporting |
| A-007 | P2 | 2027-02-20 | Chief Risk Officer | Nimbus Cloud | Report the concentration to senior management; assess substitutes and multi-region or multi-provider options |
| A-008 | P2 | 2027-02-20 | Head of IT Operations | TP-11 | Renew or formally extend the agreement; confirm terms that survive expiry |
| A-009 | P2 | 2027-02-20 | Head of Third-Party Risk | B10-03 | Correct the self-assessment and remediate the register exceptions that contradict it |
| A-010 | P2 | 2027-02-20 | Head of Third-Party Risk | B10-04 | Correct the self-assessment and remediate the register exceptions that contradict it |
| A-011 | P2 | 2027-02-20 | General Counsel | B10-09 | Correct the self-assessment and remediate the register exceptions that contradict it |
| A-012 | P2 | 2027-02-20 | Head of Third-Party Risk | B10-13 | Correct the self-assessment and remediate the register exceptions that contradict it |
| A-013 | P2 | 2027-02-20 | Head of Third-Party Risk | B10-15 | Correct the self-assessment and remediate the register exceptions that contradict it |
| A-014 | P2 | 2027-02-20 | Head of IT Operations | B13-17 | Correct the self-assessment and remediate the register exceptions that contradict it |
| A-015 | P2 | 2027-02-20 | Head of Incident Response | B13-27 | Correct the self-assessment and remediate the register exceptions that contradict it |
| A-016 | P2 | 2027-02-20 | VP Deposit Operations | TP-01 | Refresh due diligence against the Annex 1 factors |
| A-017 | P2 | 2027-02-20 | Head of Payments | TP-03 | Develop stressed and non-stressed exit plans with triggers and playbooks |
| A-018 | P2 | 2027-02-20 | Head of Client Experience | TP-08 | Escalate to the CRO; confirm contingency and exit readiness; increase monitoring |
| A-019 | P2 | 2027-02-20 | Chief AML Officer | TP-05 | Add audit and information-access rights for the FRFI and OSFI |
| A-020 | P2 | 2027-02-20 | Head of Digital | TP-09 | Add audit and information-access rights for the FRFI and OSFI |
| A-021 | P2 | 2027-02-20 | VP Deposit Operations | TP-01 | Negotiate the missing Annex 2 provisions at amendment or renewal |
| A-022 | P2 | 2027-02-20 | Head of Payments | TP-03 | Negotiate the missing Annex 2 provisions at amendment or renewal |
| A-023 | P2 | 2027-02-20 | VP Deposit Operations | TP-01 | Assess the material subcontractor(s) or obtain the provider's assessment |
| A-024 | P2 | 2027-02-20 | Chief AML Officer | TP-05 | Assess the material subcontractor(s) or obtain the provider's assessment |
| A-025 | P2 | 2027-02-20 | Chief AML Officer | TP-05 | Record an approved rationale for the override or restore the scored tier |
| A-026 | P2 | 2027-02-20 | VP Deposit Operations | TP-01 | Amend the notification clause to a few hours for suspected incidents, well inside 24h |
| A-027 | P2 | 2027-02-20 | CISO | TP-04 | Amend the notification clause to a few hours for suspected incidents, well inside 24h |
| A-028 | P2 | 2027-02-20 | Head of Digital | TP-09 | Amend the notification clause to a few hours for suspected incidents, well inside 24h |
| A-029 | P3 | 2027-05-21 | Head of Client Operations | INC-2026-066 | Raise the breach with the provider; record notification times on every incident |
| A-030 | P3 | 2027-05-21 | Head of Incident Response | INC-2026-071 | Raise the breach with the provider; record notification times on every incident |
| A-031 | P3 | 2027-05-21 | Head of Payments | TP-03 | Obtain a current SOC 2 Type II or equivalent and review exceptions and CUECs |
| A-032 | P3 | 2027-05-21 | Chief AML Officer | TP-05 | Obtain a current SOC 2 Type II or equivalent and review exceptions and CUECs |
| A-033 | P3 | 2027-05-21 | Head of Digital | TP-09 | Obtain a current SOC 2 Type II or equivalent and review exceptions and CUECs |
| A-034 | P3 | 2027-05-21 | CISO | TP-04 | Obtain provider BCP/DR test results or run a joint test |
| A-035 | P3 | 2027-05-21 | Head of Digital | TP-09 | Obtain provider BCP/DR test results or run a joint test |
| A-036 | P3 | 2027-05-21 | VP Deposit Operations | TP-01 | Evaluate customer-managed or external key management for restricted data |
| A-037 | P3 | 2027-05-21 | Chief AML Officer | TP-05 | Evaluate customer-managed or external key management for restricted data |
| A-038 | P3 | 2027-05-21 | VP Deposit Operations | TP-01 | Assess portability of workloads and data; reflect in the exit plan |
| A-039 | P3 | 2027-05-21 | Chief Risk Officer | US | Assess legal, political and data-residency risk for the jurisdiction |
| A-040 | P3 | 2027-05-21 | Head of Third-Party Risk | B10-05 | Correct the self-assessment and remediate the register exceptions that contradict it |
| A-041 | P3 | 2027-05-21 | Procurement | B10-06 | Correct the self-assessment and remediate the register exceptions that contradict it |
| A-042 | P3 | 2027-05-21 | Head of Third-Party Risk | B10-07 | Correct the self-assessment and remediate the register exceptions that contradict it |
| A-043 | P3 | 2027-05-21 | General Counsel | B10-11 | Correct the self-assessment and remediate the register exceptions that contradict it |
| A-044 | P3 | 2027-05-21 | CISO | B10-18 | Correct the self-assessment and remediate the register exceptions that contradict it |
| A-045 | P3 | 2027-05-21 | Head of Incident Response | B13-14 | Correct the self-assessment and remediate the register exceptions that contradict it |
| A-046 | P3 | 2027-05-21 | CISO | B13-23 | Correct the self-assessment and remediate the register exceptions that contradict it |
| A-047 | P3 | 2027-05-21 | Head of Client Operations | TP-06 | Require encryption at rest and verify it through assurance or testing |
| A-048 | P3 | 2027-05-21 | Head of Client Operations | TP-06 | Refresh due diligence against the Annex 1 factors |
| A-049 | P3 | 2027-05-21 | CISO | TP-04 | Develop stressed and non-stressed exit plans with triggers and playbooks |
| A-050 | P3 | 2027-05-21 | Head of Digital | TP-09 | Develop stressed and non-stressed exit plans with triggers and playbooks |
| A-051 | P3 | 2027-05-21 | VP Deposit Operations | TP-01 | Walk through or test the exit plan and record the results |
| A-052 | P3 | 2027-05-21 | CISO | B13-21 | Close the maturity gap: document, apply consistently and retain evidence |
| A-053 | P3 | 2027-05-21 | CIO | B13-08 | Document a proportionality rationale approved by 2LoD, or assess the expectation |
| A-054 | P3 | 2027-05-21 | CISO | B13-09 | Assign an owner and complete the assessment |
| A-055 | P3 | 2027-05-21 | Chief AML Officer | TP-05 | Negotiate the missing Annex 2 provisions at amendment or renewal |
| A-056 | P3 | 2027-05-21 | Head of Digital | TP-09 | Negotiate the missing Annex 2 provisions at amendment or renewal |
| A-057 | P3 | 2027-05-21 | Head of Third-Party Risk | TP-13 | Complete the register entry (owner, hosting provider, location) |
| A-058 | P3 | 2027-05-21 | Chief AML Officer | TP-05 | Refresh the third-party risk assessment |
| A-059 | P3 | 2027-05-21 | Head of Client Operations | TP-06 | Refresh the third-party risk assessment |
| A-060 | P3 | 2027-05-21 | CISO | TP-04 | Assess the material subcontractor(s) or obtain the provider's assessment |
| A-061 | P3 | 2027-05-21 | Head of Digital | TP-09 | Assess the material subcontractor(s) or obtain the provider's assessment |
| A-062 | P3 | 2027-05-21 | Head of IT Operations | B13-07 | Attach evidence (or test the control) to support the rating, or lower the rating |
| A-063 | P3 | 2027-05-21 | Head of IT Operations | B13-18 | Attach evidence (or test the control) to support the rating, or lower the rating |
| A-064 | P3 | 2027-05-21 | Head of Client Operations | TP-06 | Amend the notification clause to a few hours for suspected incidents, well inside 24h |
| A-065 | P4 | 2027-11-22 | Head of Incident Response | INC-2026-071 | Set a time limit for reportability determination in the incident procedure |
| A-066 | P4 | 2027-11-22 | Head of Third-Party Risk | B10-08 | Close the maturity gap: document, apply consistently and retain evidence |
| A-067 | P4 | 2027-11-22 | Head of Third-Party Risk | B10-12 | Close the maturity gap: document, apply consistently and retain evidence |
| A-068 | P4 | 2027-11-22 | CISO | B10-17 | Close the maturity gap: document, apply consistently and retain evidence |
| A-069 | P4 | 2027-11-22 | CIO | B10-19 | Close the maturity gap: document, apply consistently and retain evidence |
| A-070 | P4 | 2027-11-22 | CIO | B13-06 | Close the maturity gap: document, apply consistently and retain evidence |
| A-071 | P4 | 2027-11-22 | CIO | B13-10 | Close the maturity gap: document, apply consistently and retain evidence |
| A-072 | P4 | 2027-11-22 | Head of IT Operations | B13-15 | Close the maturity gap: document, apply consistently and retain evidence |
| A-073 | P4 | 2027-11-22 | CISO | B13-20 | Close the maturity gap: document, apply consistently and retain evidence |
| A-074 | P4 | 2027-11-22 | CISO | B13-22 | Close the maturity gap: document, apply consistently and retain evidence |
| A-075 | P4 | 2027-11-22 | Head of Incident Response | B13-28 | Close the maturity gap: document, apply consistently and retain evidence |
| A-076 | P4 | 2027-11-22 | Facilities Manager | TP-12 | Put a written agreement in place or document compensating controls (B-10 s.3.2) |
| A-077 | P4 | 2027-11-22 | Head of Client Operations | TP-06 | Negotiate the missing Annex 2 provisions at amendment or renewal |
