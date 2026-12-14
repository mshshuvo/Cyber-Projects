# Week 10: Audit Finding Builder & Rater

Turns raw fieldwork notes into structured audit findings (**condition, criteria, cause, effect, recommendation**), rates each one with a **published, repeatable rubric**, and reviews the draft the way a quality reviewer or Chief Audit Executive would before it reaches management.

Python 3.10 or later, standard library only. Works offline on local files.

## Why this matters

Fieldwork is rarely where an audit goes wrong. The write-up is. The same weaknesses show up in almost every review cycle:

- **Ratings drift.** Two auditors rate the same facts differently, or a High becomes a Medium after a difficult closing meeting, with no record of why.
- **Findings are not defensible.** "Some exceptions appear to have not been re-approved" has no count, no criterion and no evidence reference. It is a lead, not a finding.
- **The cause is a symptom.** "Human error" and "the control was not performed" restate the problem, so the recommendation ("ensure the control is performed") fixes nothing.
- **Repeat findings hide.** Last year's finding was closed, it came back reworded, and nobody linked the two.
- **The pattern is missed.** Four findings against one control, or three findings with the same root cause, are reported as separate minor issues when together they show the control has broken down.

This tool makes each of those visible before the report is issued. In the sample, the ratings proposed during fieldwork would have produced an overall opinion of *Major improvement needed*. Applied consistently, the rubric gives *Unsatisfactory*.

## What it does

| Stage | What happens |
|---|---|
| **Parse** | Reads Markdown notes. `key: value` lines become metadata; `Cause:`, `Root cause:`, `So what:`, `Criteria:` and similar labels fill an attribute; unlabelled prose is split into sentences and each is assigned to an attribute by keyword cues. Every sentence keeps its provenance (*labelled* or *inferred*) so the auditor can check it. Interview notes ("Discussed with...") are kept as context, not finding text |
| **Rate** | Impact from the data class, a regulatory requirement and key-control status. Likelihood from the **sample exception rate** in the condition (4 of 25 = 16%), adjusted for internet exposure, repeat findings and compensating controls. Design gaps and observations have their own rules. Every factor is printed |
| **Govern overrides** | The auditor may propose a different rating. Without a written rationale the override is **held** and the rubric rating stands. A move of two bands or more also needs `override_approved_by` |
| **Review the draft** | 24 checks with stable codes: missing attributes, unquantified or vague conditions, hedged wording, "best practice" as a criterion, uncited criteria, symptom causes, generic effects, "Ensure..." recommendations, named or blamed individuals, missing evidence, owner or date, dates beyond the SLA for the rating, management disagreement |
| **Look across findings** | Repeat findings against last cycle's register (closed and recurred, or still open), shared root-cause themes, several nonconformities against one control (a possible major), findings with the same impact and likelihood but different ratings, and the overall opinion with and without the proposed ratings |
| **Grade for ISO 27001** | Each finding is also graded as a major nonconformity, minor nonconformity or opportunity for improvement |
| **Report** | Console summary, a Markdown report ready to edit, JSON, and a CSV register that becomes next cycle's repeat-finding baseline |

## Framework and regulatory mapping

| Framework | Where it applies |
|---|---|
| **IIA Global Internal Audit Standards (2024)** | 14.2 analyses and potential findings (criteria, condition, cause, effect), 14.3 evaluation of findings (prioritising significance), 14.4 recommendations and action plans, 15.2 confirming implementation (repeat findings) |
| **ISO 19011:2018** | 6.4.8 generating audit findings, 6.4.9 determining audit conclusions |
| **ISO/IEC 27001:2022** | 9.2 internal audit, 10.2 nonconformity and corrective action (a recurrence after closure means the corrective action did not work) |
| **ISO/IEC 17021-1:2015** | Major and minor nonconformity grading used by certification bodies, including several minors that together show a breakdown |
| **NIST CSF 2.0** | GV.OV-03 risk management performance is evaluated and reviewed, ID.RA-05 risks prioritised using likelihood and impact, ID.IM-01 improvements identified from evaluations |
| **COSO Internal Control (2013)** | Principle 17: evaluate and communicate deficiencies in a timely manner |
| **OSFI Corporate Governance Guideline / B-13** | Internal audit's independent assessment and reporting of technology and cyber control weaknesses to the board |
| **FINTRAC (PCMLTFR s. 156)** | The two-year compliance program effectiveness review: findings must be reported to a senior officer within 30 days, so they need to be clear, rated and owned |

The sample notes test identity and access controls (ISO 27001 A.5.15 to A.5.18, A.8.2, A.8.5; PCI DSS v4.0.1 7.2.4 and 8.2.2). The mappings are pointers to the relevant requirement, not a statement of compliance.

## How it works

```
 notes/*.md ─► parser.py ──► rating.py ─────► quality.py ─► portfolio.py ─► report.py
 (raw notes)   5 attributes   impact x         24 drafting   repeats, themes,   console
               + metadata     likelihood,      and          systemic NCs,      report.md
               provenance     overrides, ISO   governance   consistency,       findings.json
 prior_register.csv ───────────────────────────────────────► opinion           register.csv ─┐
       ▲                                                                                     │
       └───────────────────────── next cycle's prior register ◄──────────────────────────────┘
```

Notes format (one or more files per engagement):

```markdown
# Engagement: Identity and Access Management Review 2026
as_of: 2026-12-11

## F-01 Leavers keep VPN access after termination
control: ISO27001:A.5.18; NIST-CSF:PR.AA-05
type: operating            # operating | design | observation
data: confidential         # public | internal | confidential | personal | restricted | cardholder ...
exposure: internet
evidence: WP-IAM-04, WP-IAM-05
proposed_rating: Medium
rating_rationale:          # needed if proposed_rating differs from the rubric
owner: Director, IT Service Management
due: 2027-03-31

We sampled 25 leavers. 4 of 25 (16%) VPN accounts were still active 12 to 47 days later.
The Access Management Standard ACS-04 s. 3.2 requires revocation within 1 business day.
HR emails the termination report weekly and there is no reconciliation with the VPN group.
A former employee could reach internal systems from the internet after leaving.
Management should remove VPN access automatically from the Workday termination event.
```

Other fields: `key_control: yes`, `regulatory: PCI DSS v4.0.1 Req. 7.2.4`, `compensating: ...`, `override_approved_by`, `response`, and `impact` or `likelihood` (1 to 5) to set a factor directly, which is shown in the rating basis.

### Rating rubric (default)

```
Impact (1-5): data class public=1, internal=2, confidential=3, personal=3, restricted=4, cardholder=4, customer funds=4, safety=5
  default 2; +1 regulatory requirement; +1 key control
Likelihood (1-5): exception rate >=25%->4, >=10%->3, any->2, zero->1
  not quantified 3; design gap 4; observation 1
  +1 internet-exposed; +1 repeat finding; -1 compensating control
Score = impact x likelihood: Critical>=20, High>=12, Medium>=6, Low>=1
Remediation SLA (days): Critical 30, High 60, Medium 120, Low 180
Override: needs a rationale of 12+ words; two or more bands needs override_approved_by
```

Every audit function has its own matrix. Pass `--rubric my_rubric.json` with any of the keys in `DEFAULT_RUBRIC` (see `finding_builder/rating.py`) to replace them, and the report's *Rating method* section prints whatever was used.

## Run it

```bash
cd weekly/week10-audit-finding-writer
python -m finding_builder build sample_data/notes \
  --prior sample_data/prior_register.csv --out sample_output
python -m finding_builder rubric          # print the rating method
```

- `--as-of YYYY-MM-DD` sets the report date (default: the notes' `as_of`, else today). SLA and past-due checks use it.
- `--strict` exits 2 if any finding is incomplete or has a held override, so a review gate can block an unfinished report.
- `--prior` takes last cycle's register. The `register.csv` this tool writes has the same columns, so update its `status` and `closed` columns during follow-up and feed it into next year's run.

Run the 33 tests with `python -m unittest`.

## Sample output

Eight findings from a fictional identity and access management review at a payments company, written in two notes files in different styles (prose and labelled), with last year's register:

```
Audit findings: Harbourline Payments - Identity and Access Management Review 2026  (as of 2026-12-11)
============================================================================
8 findings: 1 Critical, 2 High, 3 Medium, 2 Low   ISO 27001: 2 major, 5 minor, 1 OFI
Drafting: 4 ready, 3 need work, 1 incomplete   Repeats: 1   Overrides: 1 accepted, 3 held
Overall opinion: Unsatisfactory
  Proposed ratings alone would give: Major improvement needed

ID     Rating    IxL    ISO       Status      Title
F-03   Critical  5x4    Major NC  NEEDS_WORK  Shared administrator account on CDE fir…
       └ downgrade to High REJECTED: no rationale
F-02   High      5x4    Major NC  READY       Quarterly privileged access reviews not…
       └ downgrade to High accepted
F-01   High      3x5    Minor NC  NEEDS_WORK  Leavers keep VPN access after terminati…
       └ downgrade to Medium REJECTED: no rationale; repeat of IAM-2025-03 (recurred after closure)
F-07   Medium    3x3    Minor NC  NEEDS_WORK  Movers keep access from their previous …
F-04   Medium    2x4    Minor NC  INCOMPLETE  MFA exceptions not re-approved
       └ downgrade to Low REJECTED: no rationale
F-05   Medium    3x2    Minor NC  READY       Service account passwords not rotated
F-06   Low       2x2    Minor NC  READY       Access provisioned before manager appro…
F-08   Low       2x1    OFI       READY       Password standard cites withdrawn guida…

Shared root causes:
  Ownership and accountability     F-02, F-05, F-07
  Monitoring and reconciliation    F-01, F-07
  Manual hand-offs                 F-05, F-08

Systemic nonconformity:
  ISO27001:A.5.18      F-01, F-02, F-06, F-07  -> consider one major NC

Inconsistent ratings (same impact and likelihood, different rating):
  5x4: F-02=High, F-03=Critical

Fix before issuing (16):
  F-04   ERROR Q01_MISSING              No criteria statement
  F-04   ERROR G01_NO_EVIDENCE          No workpaper or evidence reference; the finding cannot be r…
  F-04   ERROR G04_NO_DUE               No agreed remediation date
  F-01   WARN  G06_BEYOND_SLA           Due 2027-03-31 is 110 days out; High findings should close …
  F-01   WARN  R01_UNJUSTIFIED_OVERRIDE Proposed Medium but the rubric gives High; add a rating_rat…
  F-01   WARN  R03_RECURRED             Repeats IAM-2025-03, which was closed on 2025-11-28: the ea…
  F-03   WARN  R01_UNJUSTIFIED_OVERRIDE Proposed High but the rubric gives Critical; add a rating_r…
  F-04   WARN  Q02_UNQUANTIFIED         Condition gives no count, rate or population (write '4 of 2…
  F-04   WARN  Q02_VAGUE                Vague quantity 'Some' in condition; state the number tested…
  F-04   WARN  Q03_HEDGED               Hedged wording 'appear to': a condition is a verified fact,…
  F-04   WARN  Q05_SYMPTOM              Cause names a symptom or human error, not the process gap t…
  F-04   WARN  Q06_GENERIC_EFFECT       Effect is generic ('non-compliance', 'increased risk'); say…
  F-04   WARN  Q07_SOFT_REC             Recommendation starts with 'Ensure'; name a specific, verif…
  F-04   WARN  Q08_PERSONAL             Names or blames an individual ('Mr. Novak'); describe the r…
  ... 2 more in report.md
```

What to take from it:

- **F-01** was proposed as Medium. The facts give High: 16% of leavers kept internet-facing access, and the same issue was marked closed in November 2025. The repeat adds likelihood and flags that last year's fix did not hold.
- **F-02's** downgrade was accepted because it came with a specific, evidenced rationale. That's how overrides should work. It also means F-02 and F-03 now have the same impact and likelihood but different ratings, which a reviewer should consciously accept or reverse.
- **A.5.18** has four nonconformities. Individually most are minor; together they describe an access lifecycle that does not work, which is how a certification auditor would likely grade it.
- **F-04** is how many first drafts look. Every sentence in it fails a check.

Each finding in [report.md](sample_output/report.md) is fully written out, followed by a collapsible *rating basis and drafting review* that lists the rating factors, every issue and where each sentence of the notes was placed:

```
- confidential data: impact 3
- exception rate 16%: likelihood 3
- internet-exposed: likelihood +1
- repeat of IAM-2025-03: likelihood +1
- Proposed Medium: downgrade to Medium REJECTED: no rationale
```

Full results: [console.txt](sample_output/console.txt), [report.md](sample_output/report.md), [findings.json](sample_output/findings.json) and [register.csv](sample_output/register.csv).

## Limitations

- **The sentence classifier is keyword-based.** It handles typical audit prose well but will misplace unusual phrasing. Provenance is shown for every sentence; label anything ambiguous (`Cause: ...`). It does not rewrite or invent text, by design.
- **The rubric is a starting point, not a standard.** Impact from data class alone undervalues availability and integrity issues; set `impact` directly or extend the rubric for those.
- **The exception rate is the first "x of y" or percentage in the condition.** Put the main test result first.
- **Repeat matching** compares control references, titles and causes. A repeat filed under a new control with completely new wording will be missed; a review of last year's open items is still needed.
- **ISO grading is indicative.** Major versus minor is a professional judgment about the management system's ability to achieve its intended results; the tool shows the evidence for that judgment, it does not make it.
- **Quality checks find common drafting faults**, not every fault. A finding can pass every check and still be wrong.

## Ideas to extend

- Read and write findings from a GRC tool (ServiceNow IRM, Archer, AuditBoard) through their export formats.
- Add a `followup` command that tests closure evidence against the original recommendation before a finding is closed.
- Track drafting-issue codes per auditor over time to target coaching.
- Feed the register into the board report generator planned for week 14.

---
*All data is synthetic. The company, people, systems, documents and tickets are fictional.*
