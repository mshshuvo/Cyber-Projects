<!-- Second fieldwork file for the same engagement. Synthetic: names and systems are fictional. -->

## F-04 MFA exceptions not re-approved
control: ISO27001:A.8.5
process: Remote access
data: internal
exposure: internet
owner: IT Security
proposed_rating: Low

Condition: Some MFA exceptions appear to have not been re-approved during the year.
Mr. Novak did not follow up on the exception list.
Cause: Human error.
Effect: Non-compliance with policy.
Recommendation: Ensure MFA exceptions are reviewed.

## F-05 Service account passwords not rotated
control: ISO27001:A.5.17; NIST-CSF:PR.AA-01
process: Service accounts
type: operating
data: confidential
compensating: interactive logon restricted to jump hosts with session recording (WP-IAM-18)
evidence: WP-IAM-17
proposed_rating: Medium
owner: Manager, Identity and Access Management
due: 2027-04-09
response: Agreed. Legacy accounts will be onboarded to the password vault by Q1 2027.

We sampled 40 service accounts that allow interactive logon. 7 of 40 (17.5%) had passwords
older than 365 days, the oldest set in 2021. The Password Standard PWD-02 s. 4.1 requires
service account passwords to be rotated at least every 365 days or managed by the vault.
Rotation relies on application owners raising a manual ticket, and no owner is assigned for 5
legacy applications. A password exposed in an old script or by a former administrator would
stay valid for years and could be used to move between servers. Management should onboard all
interactive service accounts to the password vault with automatic rotation, and assign an owner
for each legacy application account.

## F-06 Access provisioned before manager approval
control: ISO27001:A.5.15; ISO27001:A.5.18
process: Joiner
type: operating
data: internal
evidence: WP-IAM-02
proposed_rating: Low
owner: Director, IT Service Management
due: 2027-05-28
response: Agreed.

We sampled 30 new access requests raised in ServiceNow between July and September 2026.
2 of 30 (6.7%) were provisioned before the line manager approved the request, by 1 and 3 days.
The Access Management Standard ACS-04 s. 3.1 requires manager approval before access is granted.
The ServiceNow catalogue item allows fulfilment tasks to start before the approval stage closes
because the workflow was not updated when the form changed in June. Users could receive access
their manager would not have approved, and approval evidence for audits would be unreliable.
Management should change the ServiceNow workflow so fulfilment tasks are created only after
approval, and review the 2 sampled grants with the managers. Discussed with the IAM lead on 14
November 2026.

## F-07 Movers keep access from their previous role
control: ISO27001:A.5.18
process: Mover
type: operating
data: confidential
evidence: WP-IAM-06
proposed_rating: Medium
owner: Director, IT Service Management
due: 2027-04-09
response: Disagree in part. Movers keep previous access for a 30-day handover by design.

We tested 20 internal transfers between July and September 2026. 3 of 20 (15%) movers kept
access to their previous department's shared drives and finance applications 38 to 74 days after
the transfer date, well beyond the 30-day handover period. ACS-04 s. 3.3 requires access from a
previous role to be removed within 30 days of a transfer. HR emails transfer notices to the
service desk and there is no reconciliation of entitlements after a move, and no owner is
assigned for the mover process. Staff who change roles could accumulate access that breaks
segregation of duties, for example raising and approving the same payment. Management should
assign an owner for the mover process, trigger an access review from the HR transfer event, and
remove previous-role access automatically after 30 days unless the new manager re-approves it.

## F-08 Password standard cites withdrawn guidance
control: ISO27001:A.5.1
process: Policy
type: observation
data: internal
evidence: WP-IAM-01
owner: Manager, Information Security Governance
due: 2027-06-04

We found that the Password Standard PWD-02 (version 2.3, approved 2021) still references NIST SP 800-63B
from 2017 and asks for forced 90-day password changes for workforce users. NIST SP 800-63B-4,
published in 2025, recommends against arbitrary periodic changes. The standard has not been
updated because the policy review cycle is tracked manually in a spreadsheet. Users could be
pushed toward predictable passwords, and the standard could conflict with the MFA programme.
Management should update PWD-02 to current guidance at its next review.
