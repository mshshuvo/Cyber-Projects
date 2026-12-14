# Audit report: Harbourline Payments - Identity and Access Management Review 2026

- **Period:** 2026-07-01 to 2026-09-30
- **Scope:** Joiner, mover and leaver process; privileged access; remote access; MFA exceptions
- **Auditor:** Internal Audit, Technology Risk
- **Entity:** Harbourline Payments Inc. (fictional)
- **Report date:** 2026-12-11

## Summary

**Overall opinion: Unsatisfactory.**
The ratings proposed in fieldwork would have given *Major improvement needed*; held overrides are rated by the rubric until justified.

| Rating | Findings |
|---|---|
| Critical | 1 |
| High | 2 |
| Medium | 3 |
| Low | 2 |

ISO/IEC 27001 grading: 2 major nonconformities, 5 minor, 1 opportunity for improvement. Repeat findings: 1.

### Shared root causes

| Theme | Findings |
|---|---|
| Ownership and accountability | F-02, F-05, F-07 |
| Monitoring and reconciliation | F-01, F-07 |
| Manual hand-offs | F-05, F-08 |

### Systemic nonconformities

- **ISO27001:A.5.18**: 4 nonconformities against ISO27001:A.5.18; consider grading as one major (systemic) nonconformity (F-01, F-02, F-06, F-07).

### Rating consistency

- Impact 5 x likelihood 4 rated differently: F-02 High, F-03 Critical

## Findings register

| ID | Title | Rating | ISO | Owner | Due | Draft status |
|---|---|---|---|---|---|---|
| F-03 | Shared administrator account on CDE firewalls | Critical | Major NC | Head of Network Security | 2027-01-08 | NEEDS_WORK |
| F-02 | Quarterly privileged access reviews not performed | High | Major NC | Head of Infrastructure | 2027-02-05 | READY |
| F-01 | Leavers keep VPN access after termination | High | Minor NC | Director, IT Service Management | 2027-03-31 | NEEDS_WORK |
| F-07 | Movers keep access from their previous role | Medium | Minor NC | Director, IT Service Management | 2027-04-09 | NEEDS_WORK |
| F-04 | MFA exceptions not re-approved | Medium | Minor NC | IT Security | — | INCOMPLETE |
| F-05 | Service account passwords not rotated | Medium | Minor NC | Manager, Identity and Access Management | 2027-04-09 | READY |
| F-06 | Access provisioned before manager approval | Low | Minor NC | Director, IT Service Management | 2027-05-28 | READY |
| F-08 | Password standard cites withdrawn guidance | Low | OFI | Manager, Information Security Governance | 2027-06-04 | READY |

## F-03 Shared administrator account on CDE firewalls

**Rating: Critical** (impact 5 x likelihood 4 = 20) · ISO 27001: Major NC · Controls: ISO27001:A.5.16, ISO27001:A.8.2, PCI:8.2.2 · Evidence: WP-IAM-12 (firewall local user export), WP-IAM-13 (walkthrough notes)

**Condition.** The four firewalls that segment the cardholder data environment are administered through one local account, "fwadmin". Its password is known to 6 network engineers and to the managed service provider. Firewall logs record every change as "fwadmin".

**Criteria.** PCI DSS v4.0.1 Req. 8.2.2 permits shared accounts only on an exception basis with individual accountability confirmed, and ACS-04 s. 2.1 requires unique IDs for privileged access.

**Cause.** The firewalls were never integrated with TACACS+ because the vendor contract does not cover it, and the shared account was set up during the 2023 migration as a temporary measure.

**Effect.** A change that opens the cardholder data environment could not be traced to a person, which weakens both prevention and investigation, and would be reported as a PCI DSS compliance failure at the next assessment.

**Recommendation.** Integrate the firewalls with TACACS+ and named accounts, vault the local account for break-glass use only, and amend the managed service contract to require named provider accounts.

**Action owner:** Head of Network Security · **Due:** 2027-01-08

<details><summary>Rating basis and drafting review</summary>

- cardholder data: impact 4
- key control: impact +1
- design gap, control absent or ineffective by design: likelihood 4
- Proposed High: downgrade to High REJECTED: no rationale

- `R01_UNJUSTIFIED_OVERRIDE` **warn**: Proposed High but the rubric gives Critical; add a rating_rationale or use the rubric rating

Sentence placement from notes:

- *condition* (labelled): The four firewalls that segment the cardholder data environment are administered through one local account, "fwadmin".
- *condition* (labelled): Its password is known to 6 network engineers and to the managed service provider.
- *condition* (labelled): Firewall logs record every change as "fwadmin".
- *criteria* (labelled): PCI DSS v4.0.1 Req.
- *criteria* (labelled): 8.2.2 permits shared accounts only on an exception basis with individual accountability confirmed, and ACS-04 s. 2.1 requires unique IDs for privileged access.
- *cause* (labelled): The firewalls were never integrated with TACACS+ because the vendor contract does not cover it, and the shared account was set up during the 2023 migration as a temporary measure.
- *effect* (labelled): A change that opens the cardholder data environment could not be traced to a person, which weakens both prevention and investigation, and would be reported as a PCI DSS compliance failure at the next assessment.
- *recommendation* (labelled): Integrate the firewalls with TACACS+ and named accounts, vault the local account for break-glass use only, and amend the managed service contract to require named provider accounts.

</details>

## F-02 Quarterly privileged access reviews not performed

**Rating: High** (impact 5 x likelihood 4 = 20) · ISO 27001: Major NC · Controls: ISO27001:A.5.18, ISO27001:A.8.2 · Evidence: WP-IAM-09

**Condition.** Audit tested the 4 quarterly privileged access reviews due in the 12 months to September 2026. 2 of 4 reviews (Q2 and Q3 2026) were not performed for the cardholder data environment admin groups.

**Criteria.** The Privileged Access Procedure PAM-01 section 5 requires a documented quarterly review and PCI DSS 7.2.4 requires all user accounts and access privileges to be reviewed at least once every six months.

**Cause.** The review owner left the company in March 2026 and no backup reviewer was assigned.

**Effect.** Excessive or orphaned admin rights could go undetected for half a year, which would breach PCI DSS and could lead to unauthorised changes in the cardholder data environment.

**Recommendation.** Management should assign a named primary and backup reviewer, track review completion in the GRC calendar, and perform the missed review now.

**Management response.** Agreed. Reviews reassigned and Q4 review scheduled for January.

**Action owner:** Head of Infrastructure · **Due:** 2027-02-05

<details><summary>Rating basis and drafting review</summary>

- cardholder data: impact 4
- regulatory requirement (PCI DSS v4.0.1 Req. 7.2.4): impact +1
- key control: impact +1
- exception rate 50%: likelihood 4
- Proposed High: downgrade to High accepted. Rationale: Admin group membership in the CDE was unchanged across both missed quarters (verified against WP-IAM-10 change logs), so no unreviewed access was actually granted during the gap.

Sentence placement from notes:

- *condition* (inferred): Audit tested the 4 quarterly privileged access reviews due in the 12 months to September 2026.
- *condition* (inferred): 2 of 4 reviews (Q2 and Q3 2026) were not performed for the cardholder data environment admin groups.
- *criteria* (inferred): The Privileged Access Procedure PAM-01 section 5 requires a documented quarterly review and PCI DSS 7.2.4 requires all user accounts and access privileges to be reviewed at least once every six months.
- *cause* (inferred): The review owner left the company in March 2026 and no backup reviewer was assigned.
- *effect* (inferred): Excessive or orphaned admin rights could go undetected for half a year, which would breach PCI DSS and could lead to unauthorised changes in the cardholder data environment.
- *recommendation* (inferred): Management should assign a named primary and backup reviewer, track review completion in the GRC calendar, and perform the missed review now.

</details>

## F-01 Leavers keep VPN access after termination

**Rating: High** (impact 3 x likelihood 5 = 15) · ISO 27001: Minor NC · Controls: ISO27001:A.5.18, NIST-CSF:PR.AA-05 · Evidence: WP-IAM-04 (leaver sample), WP-IAM-05 (VPN group export 2026-10-03)

**Condition.** We sampled 25 leavers from the Workday termination report for Q3 2026. 4 of 25 (16%) VPN accounts were still active 12 to 47 days after the termination date, and one of them logged in 9 days after the person left.

**Criteria.** The Access Management Standard ACS-04 s. 3.2 requires remote access to be revoked within 1 business day of termination.

**Cause.** HR emails the termination report to the service desk weekly and there is no reconciliation between the HR list and the VPN directory group.

**Effect.** A former employee could reach internal systems and customer data from the internet after leaving, without anyone noticing.

**Recommendation.** Management should remove VPN access automatically from the Workday termination event and run a weekly reconciliation of the VPN group against active HR records until the automation is live.

**Management response.** Agreed. VPN removal will be added to the automated Workday leaver workflow.

**Action owner:** Director, IT Service Management · **Due:** 2027-03-31

<details><summary>Rating basis and drafting review</summary>

- confidential data: impact 3
- exception rate 16%: likelihood 3
- internet-exposed: likelihood +1
- repeat of IAM-2025-03: likelihood +1
- Proposed Medium: downgrade to Medium REJECTED: no rationale
- Repeat of IAM-2025-03 (recurred after closure)

- `G06_BEYOND_SLA` **warn**: Due 2027-03-31 is 110 days out; High findings should close within 60 days or carry a risk acceptance
- `R01_UNJUSTIFIED_OVERRIDE` **warn**: Proposed Medium but the rubric gives High; add a rating_rationale or use the rubric rating
- `R03_RECURRED` **warn**: Repeats IAM-2025-03, which was closed on 2025-11-28: the earlier fix did not hold; recommend validating closure evidence

Sentence placement from notes:

- *condition* (inferred): We sampled 25 leavers from the Workday termination report for Q3 2026.
- *condition* (inferred): 4 of 25 (16%) VPN accounts were still active 12 to 47 days after the termination date, and one of them logged in 9 days after the person left.
- *criteria* (inferred): The Access Management Standard ACS-04 s. 3.2 requires remote access to be revoked within 1 business day of termination.
- *cause* (inferred): HR emails the termination report to the service desk weekly and there is no reconciliation between the HR list and the VPN directory group.
- *effect* (inferred): A former employee could reach internal systems and customer data from the internet after leaving, without anyone noticing.
- *recommendation* (inferred): Management should remove VPN access automatically from the Workday termination event and run a weekly reconciliation of the VPN group against active HR records until the automation is live.

</details>

## F-07 Movers keep access from their previous role

**Rating: Medium** (impact 3 x likelihood 3 = 9) · ISO 27001: Minor NC · Controls: ISO27001:A.5.18 · Evidence: WP-IAM-06

**Condition.** We tested 20 internal transfers between July and September 2026. 3 of 20 (15%) movers kept access to their previous department's shared drives and finance applications 38 to 74 days after the transfer date, well beyond the 30-day handover period.

**Criteria.** ACS-04 s. 3.3 requires access from a previous role to be removed within 30 days of a transfer.

**Cause.** HR emails transfer notices to the service desk and there is no reconciliation of entitlements after a move, and no owner is assigned for the mover process.

**Effect.** Staff who change roles could accumulate access that breaks segregation of duties, for example raising and approving the same payment.

**Recommendation.** Management should assign an owner for the mover process, trigger an access review from the HR transfer event, and remove previous-role access automatically after 30 days unless the new manager re-approves it.

**Management response.** Disagree in part. Movers keep previous access for a 30-day handover by design.

**Action owner:** Director, IT Service Management · **Due:** 2027-04-09

<details><summary>Rating basis and drafting review</summary>

- confidential data: impact 3
- exception rate 15%: likelihood 3

- `G07_DISAGREED` **warn**: Management does not agree; record its view and escalate, or a risk acceptance, before issuing

Sentence placement from notes:

- *condition* (inferred): We tested 20 internal transfers between July and September 2026.
- *condition* (inferred): 3 of 20 (15%) movers kept access to their previous department's shared drives and finance applications 38 to 74 days after the transfer date, well beyond the 30-day handover period.
- *criteria* (inferred): ACS-04 s. 3.3 requires access from a previous role to be removed within 30 days of a transfer.
- *cause* (inferred): HR emails transfer notices to the service desk and there is no reconciliation of entitlements after a move, and no owner is assigned for the mover process.
- *effect* (inferred): Staff who change roles could accumulate access that breaks segregation of duties, for example raising and approving the same payment.
- *recommendation* (inferred): Management should assign an owner for the mover process, trigger an access review from the HR transfer event, and remove previous-role access automatically after 30 days unless the new manager re-approves it.

</details>

## F-04 MFA exceptions not re-approved

**Rating: Medium** (impact 2 x likelihood 4 = 8) · ISO 27001: Minor NC · Controls: ISO27001:A.8.5 · Evidence: —

**Condition.** Some MFA exceptions appear to have not been re-approved during the year. Mr. Novak did not follow up on the exception list.

**Criteria.** *Not stated.*

**Cause.** Human error.

**Effect.** Non-compliance with policy.

**Recommendation.** Ensure MFA exceptions are reviewed.

**Action owner:** IT Security · **Due:** —

<details><summary>Rating basis and drafting review</summary>

- internal data: impact 2
- exception rate not stated, assumed likelihood 3
- internet-exposed: likelihood +1
- Proposed Low: downgrade to Low REJECTED: no rationale

- `Q01_MISSING` **error**: No criteria statement
- `G01_NO_EVIDENCE` **error**: No workpaper or evidence reference; the finding cannot be re-performed or defended
- `G04_NO_DUE` **error**: No agreed remediation date
- `Q02_UNQUANTIFIED` **warn**: Condition gives no count, rate or population (write '4 of 25 sampled', not 'some')
- `Q02_VAGUE` **warn**: Vague quantity 'Some' in condition; state the number tested and the number of exceptions
- `Q03_HEDGED` **warn**: Hedged wording 'appear to': a condition is a verified fact, or it is not ready to report
- `Q05_SYMPTOM` **warn**: Cause names a symptom or human error, not the process gap that allowed it; ask 'why' again
- `Q06_GENERIC_EFFECT` **warn**: Effect is generic ('non-compliance', 'increased risk'); say what could happen, to whom, and how bad
- `Q07_SOFT_REC` **warn**: Recommendation starts with 'Ensure'; name a specific, verifiable action
- `Q08_PERSONAL` **warn**: Names or blames an individual ('Mr. Novak'); describe the role and the process instead
- `R01_UNJUSTIFIED_OVERRIDE` **warn**: Proposed Low but the rubric gives Medium; add a rating_rationale or use the rubric rating
- `Q07_MISSES_CAUSE` **info**: Recommendation shares no key terms with the cause; check it fixes the cause, not only the symptom

Sentence placement from notes:

- *condition* (labelled): Some MFA exceptions appear to have not been re-approved during the year.
- *condition* (inferred): Mr. Novak did not follow up on the exception list.
- *cause* (labelled): Human error.
- *effect* (labelled): Non-compliance with policy.
- *recommendation* (labelled): Ensure MFA exceptions are reviewed.

</details>

## F-05 Service account passwords not rotated

**Rating: Medium** (impact 3 x likelihood 2 = 6) · ISO 27001: Minor NC · Controls: ISO27001:A.5.17, NIST-CSF:PR.AA-01 · Evidence: WP-IAM-17

**Condition.** We sampled 40 service accounts that allow interactive logon. 7 of 40 (17.5%) had passwords older than 365 days, the oldest set in 2021.

**Criteria.** The Password Standard PWD-02 s. 4.1 requires service account passwords to be rotated at least every 365 days or managed by the vault.

**Cause.** Rotation relies on application owners raising a manual ticket, and no owner is assigned for 5 legacy applications.

**Effect.** A password exposed in an old script or by a former administrator would stay valid for years and could be used to move between servers.

**Recommendation.** Management should onboard all interactive service accounts to the password vault with automatic rotation, and assign an owner for each legacy application account.

**Management response.** Agreed. Legacy accounts will be onboarded to the password vault by Q1 2027.

**Action owner:** Manager, Identity and Access Management · **Due:** 2027-04-09

<details><summary>Rating basis and drafting review</summary>

- confidential data: impact 3
- exception rate 18%: likelihood 3
- compensating control (interactive logon restricted to jump hosts with session recording (WP-IAM-18)): likelihood -1

Sentence placement from notes:

- *condition* (inferred): We sampled 40 service accounts that allow interactive logon.
- *condition* (inferred): 7 of 40 (17.5%) had passwords older than 365 days, the oldest set in 2021.
- *criteria* (inferred): The Password Standard PWD-02 s. 4.1 requires service account passwords to be rotated at least every 365 days or managed by the vault.
- *cause* (inferred): Rotation relies on application owners raising a manual ticket, and no owner is assigned for 5 legacy applications.
- *effect* (inferred): A password exposed in an old script or by a former administrator would stay valid for years and could be used to move between servers.
- *recommendation* (inferred): Management should onboard all interactive service accounts to the password vault with automatic rotation, and assign an owner for each legacy application account.

</details>

## F-06 Access provisioned before manager approval

**Rating: Low** (impact 2 x likelihood 2 = 4) · ISO 27001: Minor NC · Controls: ISO27001:A.5.15, ISO27001:A.5.18 · Evidence: WP-IAM-02

**Condition.** We sampled 30 new access requests raised in ServiceNow between July and September 2026. 2 of 30 (6.7%) were provisioned before the line manager approved the request, by 1 and 3 days.

**Criteria.** The Access Management Standard ACS-04 s. 3.1 requires manager approval before access is granted.

**Cause.** The ServiceNow catalogue item allows fulfilment tasks to start before the approval stage closes because the workflow was not updated when the form changed in June.

**Effect.** Users could receive access their manager would not have approved, and approval evidence for audits would be unreliable.

**Recommendation.** Management should change the ServiceNow workflow so fulfilment tasks are created only after approval, and review the 2 sampled grants with the managers.

**Management response.** Agreed.

**Action owner:** Director, IT Service Management · **Due:** 2027-05-28

<details><summary>Rating basis and drafting review</summary>

- internal data: impact 2
- exception rate 7%: likelihood 2

Sentence placement from notes:

- *condition* (inferred): We sampled 30 new access requests raised in ServiceNow between July and September 2026.
- *condition* (inferred): 2 of 30 (6.7%) were provisioned before the line manager approved the request, by 1 and 3 days.
- *criteria* (inferred): The Access Management Standard ACS-04 s. 3.1 requires manager approval before access is granted.
- *cause* (inferred): The ServiceNow catalogue item allows fulfilment tasks to start before the approval stage closes because the workflow was not updated when the form changed in June.
- *effect* (inferred): Users could receive access their manager would not have approved, and approval evidence for audits would be unreliable.
- *recommendation* (inferred): Management should change the ServiceNow workflow so fulfilment tasks are created only after approval, and review the 2 sampled grants with the managers.
- *context* (inferred): Discussed with the IAM lead on 14 November 2026.

</details>

## F-08 Password standard cites withdrawn guidance

**Rating: Low** (impact 2 x likelihood 1 = 2) · ISO 27001: OFI · Controls: ISO27001:A.5.1 · Evidence: WP-IAM-01

**Condition.** We found that the Password Standard PWD-02 (version 2.3, approved 2021) still references NIST SP 800-63B from 2017 and asks for forced 90-day password changes for workforce users.

**Criteria.** NIST SP 800-63B-4, published in 2025, recommends against arbitrary periodic changes.

**Cause.** The standard has not been updated because the policy review cycle is tracked manually in a spreadsheet.

**Effect.** Users could be pushed toward predictable passwords, and the standard could conflict with the MFA programme.

**Recommendation.** Management should update PWD-02 to current guidance at its next review.

**Action owner:** Manager, Information Security Governance · **Due:** 2027-06-04

<details><summary>Rating basis and drafting review</summary>

- internal data: impact 2
- observation, no requirement breached: likelihood 1

- `Q07_MISSES_CAUSE` **info**: Recommendation shares no key terms with the cause; check it fixes the cause, not only the symptom

Sentence placement from notes:

- *condition* (inferred): We found that the Password Standard PWD-02 (version 2.3, approved 2021) still references NIST SP 800-63B from 2017 and asks for forced 90-day password changes for workforce users.
- *criteria* (inferred): NIST SP 800-63B-4, published in 2025, recommends against arbitrary periodic changes.
- *cause* (inferred): The standard has not been updated because the policy review cycle is tracked manually in a spreadsheet.
- *effect* (inferred): Users could be pushed toward predictable passwords, and the standard could conflict with the MFA programme.
- *recommendation* (inferred): Management should update PWD-02 to current guidance at its next review.

</details>

## Rating method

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

*Generated by finding_builder. Ratings follow the published rubric; any override is shown with its rationale.*
