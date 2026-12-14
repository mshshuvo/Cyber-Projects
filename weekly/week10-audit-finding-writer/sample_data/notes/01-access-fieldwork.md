# Engagement: Harbourline Payments - Identity and Access Management Review 2026
entity: Harbourline Payments Inc. (fictional)
period: 2026-07-01 to 2026-09-30
scope: Joiner, mover and leaver process; privileged access; remote access; MFA exceptions
auditor: Internal Audit, Technology Risk
as_of: 2026-12-11

<!-- Synthetic fieldwork notes. People, systems, tickets and documents are fictional. -->

## F-01 Leavers keep VPN access after termination
control: ISO27001:A.5.18; NIST-CSF:PR.AA-05
process: Leaver
type: operating
data: confidential
exposure: internet
evidence: WP-IAM-04 (leaver sample), WP-IAM-05 (VPN group export 2026-10-03)
proposed_rating: Medium
owner: Director, IT Service Management
due: 2027-03-31
response: Agreed. VPN removal will be added to the automated Workday leaver workflow.

We sampled 25 leavers from the Workday termination report for Q3 2026. 4 of 25 (16%) VPN
accounts were still active 12 to 47 days after the termination date, and one of them
logged in 9 days after the person left. The Access Management Standard ACS-04 s. 3.2
requires remote access to be revoked within 1 business day of termination. HR emails the
termination report to the service desk weekly and there is no reconciliation between the
HR list and the VPN directory group. A former employee could reach internal systems and
customer data from the internet after leaving, without anyone noticing. Management should
remove VPN access automatically from the Workday termination event and run a weekly
reconciliation of the VPN group against active HR records until the automation is live.

## F-02 Quarterly privileged access reviews not performed
control: ISO27001:A.5.18; ISO27001:A.8.2
process: Privileged access
type: operating
data: cardholder
key_control: yes
regulatory: PCI DSS v4.0.1 Req. 7.2.4
evidence: WP-IAM-09
proposed_rating: High
rating_rationale: Admin group membership in the CDE was unchanged across both missed quarters (verified against WP-IAM-10 change logs), so no unreviewed access was actually granted during the gap.
owner: Head of Infrastructure
due: 2027-02-05
response: Agreed. Reviews reassigned and Q4 review scheduled for January.

Audit tested the 4 quarterly privileged access reviews due in the 12 months to September
2026. 2 of 4 reviews (Q2 and Q3 2026) were not performed for the cardholder data
environment admin groups. The Privileged Access Procedure PAM-01 section 5 requires a
documented quarterly review and PCI DSS 7.2.4 requires all user accounts and access
privileges to be reviewed at least once every six months. The review owner left the
company in March 2026 and no backup reviewer was assigned. Excessive or orphaned admin
rights could go undetected for half a year, which would breach PCI DSS and could lead to
unauthorised changes in the cardholder data environment. Management should assign a named
primary and backup reviewer, track review completion in the GRC calendar, and perform the
missed review now.

## F-03 Shared administrator account on CDE firewalls
control: ISO27001:A.5.16; ISO27001:A.8.2; PCI:8.2.2
process: Privileged access
type: design
data: cardholder
key_control: yes
evidence: WP-IAM-12 (firewall local user export), WP-IAM-13 (walkthrough notes)
proposed_rating: High
owner: Head of Network Security
due: 2027-01-08

Condition: The four firewalls that segment the cardholder data environment are administered
through one local account, "fwadmin". Its password is known to 6 network engineers and to
the managed service provider. Firewall logs record every change as "fwadmin".
Criteria: PCI DSS v4.0.1 Req. 8.2.2 permits shared accounts only on an exception basis with
individual accountability confirmed, and ACS-04 s. 2.1 requires unique IDs for privileged access.
Cause: The firewalls were never integrated with TACACS+ because the vendor contract does not
cover it, and the shared account was set up during the 2023 migration as a temporary measure.
Effect: A change that opens the cardholder data environment could not be traced to a person,
which weakens both prevention and investigation, and would be reported as a PCI DSS
compliance failure at the next assessment.
Recommendation: Integrate the firewalls with TACACS+ and named accounts, vault the local
account for break-glass use only, and amend the managed service contract to require named
provider accounts.
