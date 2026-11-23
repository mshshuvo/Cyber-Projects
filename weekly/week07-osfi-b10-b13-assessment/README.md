# Week 07: OSFI B-10 / B-13 Self-Assessment Toolkit

A self-assessment toolkit for Canadian federally regulated financial institutions (FRFIs) covering **OSFI Guideline B-10 (Third-Party Risk Management)** and **Guideline B-13 (Technology and Cyber Risk Management)**.

It does three things a questionnaire on its own can't:

1. **Scores maturity** on 47 assessable expectations mapped to B-10 and B-13 sections and principles, weighted by importance and rolled up by guideline and section.
2. **Checks the self-assessment against the data.** It reads the third-party register and the incident log, then lowers any "Established" rating that has no evidence, no recent test, or that the register or incidents contradict. You get two scores: **self-assessed** and **validated**.
3. **Builds an action plan**: every gap and exception becomes an action with a priority, a due date and a named owner.

Along the way it tiers every third-party arrangement using B-10's criticality factors, applies checks in proportion to the tier, finds provider, **fourth-party** and geographic concentration, and tests incident timelines against OSFI's 24-hour reporting expectation.

Standard library only. Local files only: it never connects to a network.

## Why this matters

B-13 took effect on January 1, 2024 and the revised B-10 on May 1, 2024. Most FRFIs answered both with a self-assessment spreadsheet, and those spreadsheets fail in predictable ways:

- **Ratings drift upward.** "Established" gets ticked with no evidence reference, or for a control nobody has tested since the last exam.
- **The questionnaire and the register disagree.** Someone rates exit planning "Established" while the payment switch, a Critical arrangement, has no exit plan. Someone rates the third-party inventory 4 out of 4, and then an incident turns up at a provider that isn't in it.
- **Vendor clocks don't fit inside the OSFI clock.** OSFI expects a reportable technology or cyber incident to be reported within 24 hours of determining that it's reportable. A core-banking contract that gives the provider 72 hours to tell you means you can't meet that for any incident that starts on the provider's side.
- **Concentration hides behind subcontractors.** One hosting company directly hosts only one of your providers. Two more depend on it as a subcontractor, so it actually sits behind three material services. Unless you map fourth parties, you won't see it.
- **Proportionality goes both ways.** B-10 asks for rigour in proportion to risk and criticality. Holding the stationery supplier to core-banking standards wastes effort. Exempting the KYC data provider by quietly overriding its tier hides risk.

The gap between the self-assessed and validated scores is the number an internal auditor, or OSFI, will find. It's better to find it yourself.

## Framework and regulatory mapping

| Area | Reference | How the toolkit supports it |
|---|---|---|
| **OSFI B-10** (2023) | s.1.1 P1 accountability; s.1.2 P2 TPRM framework; s.1.2.2 inventory by risk and criticality | Governance questions; register completeness; incidents at unregistered providers |
| | s.2.1 risk-based approach, criticality factors (severity, substitutability, critical operations, exit impact) | Scored tiering; unjustified downward overrides flagged |
| | s.2.2.1 P3 risk assessment; s.2.2.2 P4 due diligence (Annex 1); s.2.2.3 concentration; s.2.2.4 P5 subcontracting | Refresh cycles by tier; provider, fourth-party and geographic concentration; unassessed subcontractors |
| | s.2.3.1 P6 agreements (Annex 2); s.2.3.2 P7 data security; s.2.3.3 P8 audit and information rights; s.2.3.4 P9 BCP; s.2.3.5 exit | Annex 2 provisions by tier; expired contracts; audit rights; assurance currency; BCP tests; exit plans (missing, untested) |
| | s.2.4.1 P10 monitoring; s.2.4.2 P11 incident management | Vendor notice obligations vs the OSFI clock; actual vendor notice times vs contract |
| | s.3 special arrangements; s.4.1-4.4 technology and cyber in third-party arrangements, cloud, portability | Questions; key management for restricted data in cloud; portability of Critical cloud services |
| **OSFI B-13** (2022) | Domain 1 (P1-P3) governance, strategy, risk management framework | Governance questions |
| | Domain 2 (P4-P13) architecture, assets, SDLC, change, patching, incidents, DR (s.2.9.3 scenario testing incl. critical third parties) | Questions; DR claims checked against provider BCP test dates |
| | Domain 3 (P14-P17) identify, defend, detect, respond, recover and learn | Questions; data protection claims checked against cloud key management |
| **OSFI Technology and Cyber Security Incident Reporting Advisory** | Report within 24 hours of determining an incident is reportable | Determination-to-report time; unreported incidents; slow determination |
| ISO/IEC 27001:2022 | A.5.19-A.5.23 supplier relationships and cloud services; A.5.24-A.5.26 incident management; A.5.30 ICT readiness | Same checks; findings usable as ISMS supplier-management evidence |
| NIST CSF 2.0 | GV.SC (supply chain risk management), GV.OV, RS.CO | Tiering, contract and monitoring checks; incident communication timing |
| OSFI E-21 (Operational Risk and Resilience) | Critical operations and tolerances for disruption | `supports_critical_operation` drives tiering |

> Question wording is this toolkit's paraphrase. Section and principle numbers follow the published guidelines. Read the guidelines and the Advisory for the authoritative text, and scale your expectations to your institution's size and complexity.

## How it works

```
 responses.csv ─────────────────────────────────────────┐
                                                        ▼
 third_parties.csv ─► thirdparty.py ─► register     scoring.py ──────────► engine.py ─► report.py
                      tier (4 factors)  findings ─►  self rating           action plan    console
                      proportional checks       ┐    caps: no evidence,    P1 30d         report.md
                      concentration             │    untested, or          P2 90d         report.json
 incidents.csv ─────► incidents.py ─► incident ─┘    contradicted          P3 180d        action_plan.csv
                      vendor notice,  findings       → validated rating    P4 365d
                      OSFI 24h clock                 → gap to target
```

### 1. Tiering (B-10 s.2.1)

Each arrangement scores the B-10 criticality factors on 1-5: **severity** if the provider fails, **substitutability** (5 = no practical substitute) and **exit impact**, plus whether it **supports a critical operation**.

| Tier | Rule |
|---|---|
| Critical | 13 or more points, or 11 or more and supports a critical operation |
| High | 9 or more points, or supports a critical operation |
| Medium | 6 or more points (Low arrangements holding restricted data are lifted to Medium) |
| Low | everything else |

A `tier_override` upward always applies. A downward override applies only with an `override_rationale`. Without one, the computed tier stands and the override is a finding.

### 2. Proportional checks

| Check | Critical | High | Medium | Low |
|---|---|---|---|---|
| Annex 2 provisions required | all 14 | 10 core | 6 | 3 |
| Risk assessment refresh | 12 mo | 12 mo | 24 mo | 36 mo |
| Due diligence refresh | 12 mo | 24 mo | 36 mo | onboarding |
| Provider BCP/DR test | 12 mo | 12 mo | - | - |
| Exit plan | tested, reviewed in 24 mo | documented | - | - |
| Vendor incident notice | 24h or less | 24h or less | 72h if sensitive data | - |
| Audit rights, assurance (SOC 2) currency, subcontractor assessment, weak financial health | yes | yes | audit rights | - |

These are defensible defaults, not OSFI-published thresholds. They live in `catalog.py`, so you can align them with your own TPRM framework.

**Concentration** looks at Critical and High arrangements only. Each one's dependencies are its hosting provider plus its subcontractors. If one dependency sits behind three or more of them (`--concentration`), that's a finding. When subcontracting is what pushes it over the threshold, it's reported as **hidden fourth-party concentration**. Two or more material arrangements in the same foreign jurisdiction is a geographic finding.

### 3. Validation of ratings

Ratings use a 0-4 scale (Not in place, Initial, Developing, Established, Optimized), and the default target is 3. A rating of 3 or higher is **capped at 2** when:

- no evidence is referenced;
- the question needs operating-effectiveness testing (DR, backups, IR exercises, exit plans and so on) and the last test is missing or over 12 months old;
- a **linked finding** contradicts it: each question lists the register or incident finding codes that disprove it. For example, `B10-13` exit planning is linked to `EXIT_PLAN_MISSING` and `EXIT_PLAN_UNTESTED`, and `B13-27` OSFI reporting to `OSFI_NOT_REPORTED`, `OSFI_REPORT_LATE` and `VENDOR_SLA_OVER_24H`. Only exceptions on Critical or High arrangements count.

A contradicted rating is raised to at least High (weight 3) or Medium (weight 2), because overstating a self-assessment is a governance issue in itself. N/A on an important question is a finding: B-10 and B-13 apply to every FRFI, scaled to its size.

## Run it

Python 3.10 or later, no dependencies.

```bash
cd weekly/week07-osfi-b10-b13-assessment

# Full assessment of the synthetic institution
python -m osfi_assess assess --responses sample_data/responses.csv \
    --register sample_data/third_parties.csv --incidents sample_data/incidents.csv \
    --as-of 2026-11-22 --institution "Ridgeview Trust Company (fictional)" --out sample_output

# Start your own: blank questionnaire with question text, references and expected evidence
python -m osfi_assess template --out my_responses.csv

# List the catalogue
python -m osfi_assess catalog

# Gate in a scheduled job: exit 2 if anything High or Critical is open
python -m osfi_assess assess --responses r.csv --register tp.csv --fail-on high

# Regenerate the synthetic sample data
python sample_data/generate_sample.py
```

Options: `--target 1-4` (default 3), `--concentration N` (default 3), `--home-country` (default CA), `--limit N` console rows, `--quiet`.

**Input formats** (see `sample_data/` for complete examples):

- `responses.csv`: `question_id, rating (0-4 or N/A), evidence, owner, last_tested, comment`
- `third_parties.csv`: required columns are `id, name, service, owner, supports_critical_operation, severity, substitutability, exit_impact, data_sensitivity`. Optional: `hosting_provider, country, cloud, key_management, portability_assessed, subcontractors` (`Name:Y;Other:N`, where Y means assessed), `written_agreement, provisions` (Annex 2 numbers `1;2;7`), `audit_rights, incident_notice_hours, contract_end, last_risk_assessment, last_due_diligence, last_assurance_report, bcp_tested, exit_plan` (none/documented/tested), `exit_plan_reviewed, financial_health, encryption_at_rest, tier_override, override_rationale`
- `incidents.csv`: `id, title, third_party_id, occurred_at, vendor_notified_at, reportable, determined_at, reported_to_osfi_at` (ISO timestamps)

Malformed input is rejected with the file, row and field named (exit code 1).

Run the tests (37 tests):

```bash
python -m unittest -v
```

## Sample output

The sample institution is **Ridgeview Trust Company**, a fictional federally regulated trust company with 13 third-party arrangements, 5 incidents in 2026 and a completed self-assessment that looks healthy on paper. Every organisation, provider and incident is invented.

```
OSFI B-10 / B-13 self-assessment: Ridgeview Trust Company (fictional)  (as of 2026-11-22)
========================================================================================================
Questions: 47 (2 N/A)   Target maturity: 3 (Established)
Ratings lowered on validation: 16 (no evidence, untested, or contradicted by the register/incidents)
Third-party arrangements: 13  (Critical 4, High 5, Medium 2, Low 2)   Incidents reviewed: 5
Findings: 77  (Critical 1, High 27, Medium 36, Low 13)   Actions: 77  (P1 1, P2 27, P3 36, P4 13)

Maturity scores (weighted; self-assessed vs evidence-validated)
  B-10                                                 self  73.8%  validated  57.6%  ############........
  B-13                                                 self  71.7%  validated  63.9%  #############.......
    B-10 1 Governance                                  self  91.7%  validated  75.0%  ###############.....
    B-10 2 Management of third-party risk              self  71.6%  validated  54.3%  ###########.........
    B-10 3 Special arrangements                        self   n/a   validated   n/a
    B-10 4 Technology and cyber risk in third-party a… self  55.0%  validated  45.0%  #########...........
    B-13 1 Governance and risk management              self  81.2%  validated  81.2%  ################....
    B-13 2 Technology operations and resilience        self  68.5%  validated  58.3%  ############........
    B-13 3 Cyber security                              self  70.5%  validated  61.4%  ############........

Third-party arrangements by tier (B-10 s.2.1)
  ID     Tier      Pts  Provider                      Service                         Findings
  TP-01  Critical  15   LedgerCore Banking Systems    Core banking platform (SaaS)    4 H, 3 M
  TP-02  Critical  13   Quillstone Card Processing    Card issuing and authorization  -
  TP-03  Critical  11   PayRelay Networks             EFT and debit payment switchi…  3 H, 1 M
  TP-11  Critical  11   Tidewater Data Centres        Colocation for the secondary …  1 H
  TP-04  High      10   Cobalt Managed SOC            24x7 managed detection and re…  1 H, 3 M
  TP-13  High      10   Vantage Workspace             Email, collaboration and file…  1 M
  TP-09  High      9    Orchid Conversational AI      Client-facing virtual assista…  2 H, 5 M
  TP-05  High      8    Aurora KYC Data               Identity verification for cli…  3 H, 4 M
  TP-08  High      8    Meridian Contact Centre       Outsourced client contact cen…  1 H
  TP-07  Medium    7    Brightline HR Cloud           HRIS and payroll                -
  TP-06  Medium    6    Fernhill Print & Mail         Client statement printing and…  4 M, 1 L
  ...

Top findings
  [Critical] OSFI_NOT_REPORTED          INC-2026-071   Document exposure at e-signature provider: marked reportable with no OSFI report recorded
  [High    ] OSFI_REPORT_LATE           INC-2026-047   Ransomware at managed SOC analytics subcontractor: reported 29.5h after determination
  [High    ] UNREGISTERED_THIRD_PARTY   INC-2026-071   Document exposure at e-signature provider: third party 'TP-15' is not in the third-party re…
  [High    ] VENDOR_NOTICE_LATE         INC-2026-047   Ransomware at managed SOC analytics subcontractor: notified after 66.0h against a 48h contr…
  [High    ] BCP_NOT_TESTED             TP-03          PayRelay Networks: last 2025-06-10 (17 months; cycle 12)
  [High    ] CONCENTRATION_FOURTH_PARTY Tessellate Hosting Tessellate Hosting sits behind 3 Critical/High arrangements but hosts only 1 directly; 2 re…
  [High    ] CONCENTRATION_PROVIDER     Nimbus Cloud   Nimbus Cloud underpins 4 Critical/High arrangements (4 direct hosting, 0 via subcontracting…
  [High    ] CONTRACT_EXPIRED           TP-11          Tidewater Data Centres: contract ended 2026-09-30
  [High    ] DUE_DILIGENCE_STALE        TP-01          LedgerCore Banking Systems: last 2025-09-15 (14 months; cycle 12)
  ...
```

From `report.md`, "Ratings lowered on validation" (excerpt):

| Question | Reference | Self | Validated | Why |
|---|---|---|---|---|
| B13-07 | OSFI B-13 s.2.2, P5 | 3 | 2 | no evidence referenced |
| B13-18 | OSFI B-13 s.2.9.1, P12 | 3 | 2 | last tested 2025-04-11 (over 12 months) |
| B13-27 | OSFI B-13 s.3.4 / A.4, P17 | 4 | 2 | contradicted by OSFI_NOT_REPORTED INC-2026-071, OSFI_REPORT_LATE INC-2026-047, VENDOR_SLA_OVER_24H TP-01, VENDOR_SLA_OVER_24H TP-04, VENDOR_SLA_OVER_24H TP-09 |
| B10-03 | OSFI B-10 s.1.2.2, P2 | 4 | 2 | contradicted by REGISTER_INCOMPLETE TP-13, UNREGISTERED_THIRD_PARTY INC-2026-071 |
| B10-13 | OSFI B-10 s.2.3.5 | 3 | 2 | contradicted by EXIT_PLAN_MISSING TP-03, EXIT_PLAN_MISSING TP-04, EXIT_PLAN_MISSING TP-09, EXIT_PLAN_UNTESTED TP-01 |

What the sample shows:

- **B-10 drops 16 points on validation** (73.8% to 57.6%). Governance looks strong, but section 2 is where the register contradicts the answers.
- **The core banking contract allows 72 hours for incident notice**, and the managed SOC contract allows 48. The SOC's ransomware incident took 66 hours to reach the FRFI, and the OSFI report went in 29.5 hours after determination.
- **An e-signature provider that isn't in the register** had a reportable incident that was never reported to OSFI. That single incident disproves both the "4 out of 4" inventory rating and the OSFI reporting rating.
- **Nimbus Cloud directly hosts four material services.** Tessellate Hosting is less visible: it directly hosts only the contact centre, but it also sits behind the KYC provider and the virtual assistant as a subcontractor.
- **The KYC provider was quietly overridden from High to Medium** with no rationale. The override is ignored and flagged, so the arrangement still gets High-tier checks: no audit rights, an unassessed subcontractor, and no SOC report.
- **Card processing (TP-02) is clean**, which shows what "Established" looks like in the data.

The full outputs are in [`sample_output/`](sample_output/): `report.md`, `report.json`, `action_plan.csv` (ready to load into a tracker), `console.txt` and a blank `responses_template.csv`.

## Limitations

- **It's not an OSFI determination or legal advice.** Questions paraphrase the guidelines. Thresholds such as refresh cycles, provisions by tier and the concentration count are configurable defaults, not regulatory text.
- **Garbage in, garbage out.** Validation only catches contradictions the register and incident log can show. A register that's wrong in the same way as the questionnaire will agree with it.
- **Tiering is a simple additive model.** Real methodologies often add inherent-risk factors (data volume, client impact, offshore processing) and qualitative judgement. Use overrides with rationales for those cases.
- **Concentration is name-based.** "Nimbus Cloud" and "Nimbus Cloud Canada" count as different providers. Normalise names in the register.
- **No document parsing.** Contract provisions and evidence references are recorded by the assessor, not extracted from contracts.
- **The 24-hour clock** is measured from the recorded determination time. The tool flags slow determination, but it can't judge whether the determination itself was correct.

## Ideas to extend

- Read contract metadata straight from a CLM export and SOC 2 report dates from an assurance tracker.
- Add a trend mode: compare two assessment runs and show maturity movement and closed actions.
- Add an E-21 overlay: map critical operations to their third parties and check tolerances for disruption against provider RTOs.
- Generate a one-page HTML summary for the board risk committee (see week 14 in the [roadmap](../ROADMAP.md)).
- Feed `action_plan.csv` into the week 10 audit finding builder to turn exceptions into fully written findings.

## Project layout

```
osfi_assess/
  catalog.py     47 questions mapped to B-10/B-13, Annex 2 provisions, proportionality thresholds
  models.py      input records, CSV loaders with row-level validation, Finding
  thirdparty.py  criticality tiering, proportional arrangement checks, concentration
  incidents.py   vendor notice and OSFI 24-hour reporting checks
  scoring.py     ratings, validation caps, roll-ups, gap severity
  engine.py      orchestration and action plan
  report.py      console, Markdown, JSON, CSV, questionnaire template
  cli.py         assess / template / catalog
sample_data/     synthetic responses, register and incidents, plus their generator
sample_output/   real output from the command above
tests/           37 unit tests
```

> All data is synthetic. Ridgeview Trust Company and every provider named here are fictional, and any resemblance to a real organisation is coincidental.
