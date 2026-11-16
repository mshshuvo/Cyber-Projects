# Personal information discovery report

Scan root: `sample_data/fileshare`  
As of: 2026-11-15

- Files: 13 on disk, 13 documents read (archive members included), 100 records
- Personal information in 12 locations (8 high-sensitivity, 1 with no register entry)
- Values found: 319   Unique values: 34 SIN, 1 Health, 4 Passport, 56 DOB, 64 Name, 49 Email, 38 Phone, 11 Postal, 11 IP
- Findings: 27  (Critical 3, High 11, Medium 8, Low 5)  |  coverage gaps 1
- Test/fictional-range values: 133 of 319 (SIN prefix 0/8, NANP 555-01xx, reserved email domains, RFC 5737 IPs)

> Values are masked. The report still describes where personal information lives: protect it like the data itself.

## Findings by type

| Type | Count | Worst | References |
|---|---|---|---|
| Identity-theft kit outside its approved location | 3 | Critical | PIPEDA s.10.1 (RROSH breach reporting); PIPEDA 4.7 safeguards; GDPR Art. 32-34; ISO 27001 A.5.34 |
| Category not in the location's documented purpose | 12 | High | PIPEDA 4.2 / 4.4 / 4.5 (purposes, limiting collection and use); GDPR Art. 5(1)(b)-(c); Quebec Law 25 (s.4-5 necessity); ISO 27001 A.5.34 |
| Personal information with no register entry (no owner, purpose or retention) | 1 | High | PIPEDA 4.1 accountability; GDPR Art. 30 records of processing; ISO 27001 A.5.9 / A.5.12; NIST CSF 2.0 ID.AM-07 |
| Kept past its retention period | 5 | High | PIPEDA 4.5.3 (destroy, erase or anonymise); GDPR Art. 5(1)(e) storage limitation; Quebec Law 25 (s.23); ISO 27001 A.8.10 |
| Minors' personal information where none is expected | 1 | High | OPC: minors' information is sensitive (PIPEDA 4.3 consent); GDPR Art. 8 |
| 'De-identified' data that can be re-identified | 1 | High | GDPR Recital 26; Quebec Law 25 (s.23 anonymisation); ISO/IEC 27559 / 20889; ISO 27001 A.8.11 |
| Location could not be inventoried | 1 | Medium | PIPEDA 4.1 / 4.7; GDPR Art. 30; NIST CSF 2.0 ID.AM-07 |
| Register entry incomplete | 1 | Medium | PIPEDA 4.1.4; GDPR Art. 30(1); ISO 27001 A.5.9 |
| Register entry has no maximum retention | 1 | Medium | PIPEDA 4.5.2 (minimum and maximum retention); GDPR Art. 30(1)(f) |
| Register entry matches nothing | 1 | Low | GDPR Art. 30 (accuracy of the record) |

## Data inventory

| Location | Class | Register / purpose | Owner | Categories | PII records | Unique (keyed) | Sensitivity | Data date | Retention |
|---|---|---|---|---|---|---|---|---|---|
| `kyc/onboarding_2019Q2.csv` | export | KYC-01: FINTRAC client identification (PCMLTFR) | Chief AML Officer | 3 SIN, 4 Passport, 8 DOB, 8 Name, 8 Email, 8 Phone, 8 Postal | 8/8 | 8 Phone, 8 Email, 4 Passport, 3 SIN | High | 2019-06-30 (file name) | 4 of 8 rows past 5 years; 2 under statutory minimum |
| `legacy/crm_dump_2014.xlsx` | archive/backup | **none** | - | 7 SIN, 7 DOB, 7 Name, 7 Phone | 7/7 | 7 SIN, 7 Phone | High | 2014-12-31 (file name) | no register entry |
| `support/ticket_export_2026-10.json` | ticket | SUP-01: Member support case handling | Head of Member Experience | 2 SIN, 1 DOB, 5 Name, 5 Email, 2 Phone, 1 Postal | 5/5 | 5 Email, 2 SIN, 2 Phone | High | 2026-10-31 (file name) | OK until 2028-10-31 |
| `hr/employees_current.csv` | export | HR-01: Employment and payroll administration | Director, People & Culture | 10 SIN, 10 DOB, 20 Name, 10 Email, 10 Phone, 10 Postal | 10/10 | 10 SIN, 10 Email, 10 Phone | High | 2026-11-14 (file mtime) | 1 of 10 rows past 7 years; 2 under statutory minimum |
| `app_logs/onboarding-api.log` | log | LOG-01: Application security and troubleshooting logs | Manager, Platform Engineering | 1 SIN, 2 DOB, 2 Email, 2 Phone, 7 IP | 9/10 | 2 Email, 2 Phone, 1 SIN | High | 2026-11-14 (file mtime) | OK until 2027-02-12 |
| `hr/terminated_employees_2017.csv` | export | HR-01: Employment and payroll administration | Director, People & Culture | 6 SIN, 6 DOB, 12 Name, 6 Email, 6 Phone, 6 Postal | 6/6 | 6 SIN, 6 Email, 6 Phone | High | 2017-12-31 (file name) | 5 of 6 rows past 7 years |
| `archive/payroll_2018.zip!payroll_2018-12.csv` | archive/backup | ARC-01: Payroll records archive | Payroll Manager | 5 SIN, 5 Name | 5/5 | 5 SIN | High | 2018-12-31 (file name) | EXPIRED 2025-12-31 (319 days ago) |
| `shared/benefits/Benefits_enrolment_A_Tremblay.docx` | document | SHR-01: Team collaboration documents | **none** | 1 Health, 2 DOB, 2 Name, 1 Email, 1 Phone | 5/7 | 1 Health, 1 Phone, 1 Email | High | 2026-11-14 (file mtime) | OK until 2029-11-14 |
| `analytics/member_extract_deidentified_2026Q3.csv` | export | ANL-01: Member analytics on de-identified data | Head of Data & Analytics | 12 DOB, 2 Email, 12 Postal | 12/12 | 2 Email | Medium | 2026-09-30 (file name) | OK until 2029-09-30 |
| `marketing/contest_entries_2026.csv` | export | MKT-02: Promotional contest (adults 18+ only) | Marketing Director | 6 DOB, 6 Name, 6 Email, 6 Postal | 6/6 | 5 Email | Medium | 2026-11-15 (file name) | OK until 2027-11-15 |
| `app_logs/onboarding-api-2026-03-02.log` | log | LOG-01: Application security and troubleshooting logs | Manager, Platform Engineering | 2 DOB, 2 Email, 2 Phone, 4 IP | 6/7 | 2 Email, 2 Phone | Medium | 2026-03-02 (file name) | EXPIRED 2026-05-31 (168 days ago) |
| `marketing/newsletter_subscribers.csv` | export | MKT-01: Newsletter (express consent, CASL) | Marketing Director | 8 Name, 8 Email, 9 Postal | 9/10 | 8 Email | Low | 2026-11-14 (file mtime) | no maximum defined |

## Findings

### PII-001 [Critical] Identity-theft kit outside its approved location

- **Location:** `kyc/onboarding_2019Q2.csv` (register KYC-01)
- **Detail:** 3 record(s) hold a government or health ID, a name and a date of birth together where the register does not allow it (first at row 3)
- **Action:** Restrict access now. Remove the government ID or the date of birth if the purpose does not need both. If exposed, this location would likely meet the PIPEDA real-risk-of-significant-harm threshold.
- **References:** PIPEDA s.10.1 (RROSH breach reporting); PIPEDA 4.7 safeguards; GDPR Art. 32-34; ISO 27001 A.5.34

### PII-002 [Critical] Identity-theft kit outside its approved location

- **Location:** `legacy/crm_dump_2014.xlsx`
- **Detail:** 7 record(s) hold a government or health ID, a name and a date of birth together where the register does not allow it (first at Clients row 2)
- **Action:** Restrict access now. Remove the government ID or the date of birth if the purpose does not need both. If exposed, this location would likely meet the PIPEDA real-risk-of-significant-harm threshold.
- **References:** PIPEDA s.10.1 (RROSH breach reporting); PIPEDA 4.7 safeguards; GDPR Art. 32-34; ISO 27001 A.5.34

### PII-003 [Critical] Identity-theft kit outside its approved location

- **Location:** `support/ticket_export_2026-10.json` (register SUP-01)
- **Detail:** 1 record(s) hold a government or health ID, a name and a date of birth together where the register does not allow it (first at item 3)
- **Action:** Restrict access now. Remove the government ID or the date of birth if the purpose does not need both. If exposed, this location would likely meet the PIPEDA real-risk-of-significant-harm threshold.
- **References:** PIPEDA s.10.1 (RROSH breach reporting); PIPEDA 4.7 safeguards; GDPR Art. 32-34; ISO 27001 A.5.34

### PII-004 [High] Category not in the location's documented purpose

- **Location:** `app_logs/onboarding-api.log` (register LOG-01)
- **Detail:** 1 social insurance number value(s); register LOG-01 ('Application security and troubleshooting logs') does not allow SIN (all in test/fictional ranges: confirm they are not real before closing)
- **Examples (masked):** `***-***-173`
- **Action:** Stop writing social insurance numbers to logs: mask at the logger (`pii_scan redact` shows the output), then purge rotated files, the SIEM and log archives. Collect the SIN only where a law requires it (e.g. CRA income reporting); never as a general ID.
- **References:** PIPEDA 4.2 / 4.4 / 4.5 (purposes, limiting collection and use); GDPR Art. 5(1)(b)-(c); Quebec Law 25 (s.4-5 necessity); ISO 27001 A.5.34

### PII-005 [High] Category not in the location's documented purpose

- **Location:** `kyc/onboarding_2019Q2.csv` (register KYC-01)
- **Detail:** 3 social insurance number value(s); register KYC-01 ('FINTRAC client identification (PCMLTFR)') does not allow SIN (all in test/fictional ranges: confirm they are not real before closing)
- **Examples (masked):** `***-***-707`, `***-***-085`, `***-***-802`
- **Action:** Remove the social insurance number values, or move them to a location whose register entry allows them. If the purpose genuinely needs them, document purpose and legal basis in the register first. Collect the SIN only where a law requires it (e.g. CRA income reporting); never as a general ID.
- **References:** PIPEDA 4.2 / 4.4 / 4.5 (purposes, limiting collection and use); GDPR Art. 5(1)(b)-(c); Quebec Law 25 (s.4-5 necessity); ISO 27001 A.5.34

### PII-006 [High] Category not in the location's documented purpose

- **Location:** `shared/benefits/Benefits_enrolment_A_Tremblay.docx` (register SHR-01)
- **Detail:** 1 provincial health card number value(s); register SHR-01 ('Team collaboration documents') does not allow HEALTH_ID
- **Examples (masked):** `*********7KT`
- **Action:** Remove the provincial health card number values, or move them to a location whose register entry allows them. If the purpose genuinely needs them, document purpose and legal basis in the register first.
- **References:** PIPEDA 4.2 / 4.4 / 4.5 (purposes, limiting collection and use); GDPR Art. 5(1)(b)-(c); Quebec Law 25 (s.4-5 necessity); ISO 27001 A.5.34

### PII-007 [High] Category not in the location's documented purpose

- **Location:** `support/ticket_export_2026-10.json` (register SUP-01)
- **Detail:** 2 social insurance number value(s); register SUP-01 ('Member support case handling') does not allow SIN (all in test/fictional ranges: confirm they are not real before closing)
- **Examples (masked):** `***-***-088`, `***-***-511`
- **Action:** Purge social insurance numbers from the ticket system and its exports; mask the field at intake and tell customers not to send them by chat or email. Collect the SIN only where a law requires it (e.g. CRA income reporting); never as a general ID.
- **References:** PIPEDA 4.2 / 4.4 / 4.5 (purposes, limiting collection and use); GDPR Art. 5(1)(b)-(c); Quebec Law 25 (s.4-5 necessity); ISO 27001 A.5.34

### PII-008 [High] Personal information with no register entry (no owner, purpose or retention)

- **Location:** `legacy/crm_dump_2014.xlsx`
- **Detail:** 7 record(s) with social insurance number, date of birth, person name, phone number
- **Examples (masked):** `***-***-088`, `****-**-**`, `L*** M***`, `(***) ***-0136`
- **Action:** Assign an accountable owner, purpose and retention period in the register, or securely destroy it. Until then it is uncontrolled personal information.
- **References:** PIPEDA 4.1 accountability; GDPR Art. 30 records of processing; ISO 27001 A.5.9 / A.5.12; NIST CSF 2.0 ID.AM-07

### PII-009 [High] Kept past its retention period

- **Location:** `archive/payroll_2018.zip!payroll_2018-12.csv` (register ARC-01)
- **Detail:** EXPIRED 2025-12-31 (319 days ago); clock starts at 2018-12-31 (file name)
- **Action:** Destroy, erase or anonymise the location after a legal-hold check, and record the destruction. Fix the process that should have deleted it (lifecycle rule, log rotation, archive purge).
- **References:** PIPEDA 4.5.3 (destroy, erase or anonymise); GDPR Art. 5(1)(e) storage limitation; Quebec Law 25 (s.23); ISO 27001 A.8.10

### PII-010 [High] Kept past its retention period

- **Location:** `hr/employees_current.csv` (register HR-01)
- **Detail:** 1 of 10 rows past 7 years; 2 under statutory minimum; clock starts at each row's 'termination_date'
- **Action:** Destroy or anonymise the 1 expired row(s) after a legal-hold check; keep the rest. Record the destruction (who, what, when, method).
- **References:** PIPEDA 4.5.3 (destroy, erase or anonymise); GDPR Art. 5(1)(e) storage limitation; Quebec Law 25 (s.23); ISO 27001 A.8.10

### PII-011 [High] Kept past its retention period

- **Location:** `hr/terminated_employees_2017.csv` (register HR-01)
- **Detail:** 5 of 6 rows past 7 years; clock starts at each row's 'termination_date'
- **Action:** Destroy or anonymise the 5 expired row(s) after a legal-hold check; keep the rest. Record the destruction (who, what, when, method).
- **References:** PIPEDA 4.5.3 (destroy, erase or anonymise); GDPR Art. 5(1)(e) storage limitation; Quebec Law 25 (s.23); ISO 27001 A.8.10

### PII-012 [High] Kept past its retention period

- **Location:** `kyc/onboarding_2019Q2.csv` (register KYC-01)
- **Detail:** 4 of 8 rows past 5 years; 2 under statutory minimum; clock starts at each row's 'account_closed'
- **Action:** Destroy or anonymise the 4 expired row(s) after a legal-hold check; keep the rest. Record the destruction (who, what, when, method).
- **References:** PIPEDA 4.5.3 (destroy, erase or anonymise); GDPR Art. 5(1)(e) storage limitation; Quebec Law 25 (s.23); ISO 27001 A.8.10

### PII-013 [High] Minors' personal information where none is expected

- **Location:** `marketing/contest_entries_2026.csv` (register MKT-02)
- **Detail:** 2 date(s) of birth show the person is under 18 (first at row 3)
- **Action:** Check the age gate and the consent basis; delete entries under the age of majority unless consent from a parent or guardian is on record, and fix the form that let them in.
- **References:** OPC: minors' information is sensitive (PIPEDA 4.3 consent); GDPR Art. 8

### PII-014 [High] 'De-identified' data that can be re-identified

- **Location:** `analytics/member_extract_deidentified_2026Q3.csv` (register ANL-01)
- **Detail:** direct identifiers present: email address; 12 row(s) combine full date of birth and postal code (quasi-identifiers that single out most individuals)
- **Examples (masked):** `****-**-**`, `l***@example.com`, `M4C ***`
- **Action:** Remove direct identifiers; generalise date of birth to an age band and postal code to the FSA or coarser; then reassess re-identification risk before calling the set de-identified.
- **References:** GDPR Recital 26; Quebec Law 25 (s.23 anonymisation); ISO/IEC 27559 / 20889; ISO 27001 A.8.11

### PII-015 [Medium] Category not in the location's documented purpose

- **Location:** `app_logs/onboarding-api-2026-03-02.log` (register LOG-01)
- **Detail:** 2 date of birth value(s); register LOG-01 ('Application security and troubleshooting logs') does not allow DOB
- **Examples (masked):** `****-**-**`
- **Action:** Stop writing date of births to logs: mask at the logger (`pii_scan redact` shows the output), then purge rotated files, the SIEM and log archives.
- **References:** PIPEDA 4.2 / 4.4 / 4.5 (purposes, limiting collection and use); GDPR Art. 5(1)(b)-(c); Quebec Law 25 (s.4-5 necessity); ISO 27001 A.5.34

### PII-016 [Medium] Category not in the location's documented purpose

- **Location:** `app_logs/onboarding-api.log` (register LOG-01)
- **Detail:** 2 date of birth value(s); register LOG-01 ('Application security and troubleshooting logs') does not allow DOB
- **Examples (masked):** `****-**-**`
- **Action:** Stop writing date of births to logs: mask at the logger (`pii_scan redact` shows the output), then purge rotated files, the SIEM and log archives.
- **References:** PIPEDA 4.2 / 4.4 / 4.5 (purposes, limiting collection and use); GDPR Art. 5(1)(b)-(c); Quebec Law 25 (s.4-5 necessity); ISO 27001 A.5.34

### PII-017 [Medium] Category not in the location's documented purpose

- **Location:** `shared/benefits/Benefits_enrolment_A_Tremblay.docx` (register SHR-01)
- **Detail:** 2 date of birth value(s); register SHR-01 ('Team collaboration documents') does not allow DOB
- **Examples (masked):** `****-**-**`
- **Action:** Remove the date of birth values, or move them to a location whose register entry allows them. If the purpose genuinely needs them, document purpose and legal basis in the register first.
- **References:** PIPEDA 4.2 / 4.4 / 4.5 (purposes, limiting collection and use); GDPR Art. 5(1)(b)-(c); Quebec Law 25 (s.4-5 necessity); ISO 27001 A.5.34

### PII-018 [Medium] Category not in the location's documented purpose

- **Location:** `support/ticket_export_2026-10.json` (register SUP-01)
- **Detail:** 1 date of birth value(s); register SUP-01 ('Member support case handling') does not allow DOB
- **Examples (masked):** `****-**-**`
- **Action:** Purge date of births from the ticket system and its exports; mask the field at intake and tell customers not to send them by chat or email.
- **References:** PIPEDA 4.2 / 4.4 / 4.5 (purposes, limiting collection and use); GDPR Art. 5(1)(b)-(c); Quebec Law 25 (s.4-5 necessity); ISO 27001 A.5.34

### PII-019 [Medium] Kept past its retention period

- **Location:** `app_logs/onboarding-api-2026-03-02.log` (register LOG-01)
- **Detail:** EXPIRED 2026-05-31 (168 days ago); clock starts at 2026-03-02 (file name)
- **Action:** Destroy, erase or anonymise the location after a legal-hold check, and record the destruction. Fix the process that should have deleted it (lifecycle rule, log rotation, archive purge).
- **References:** PIPEDA 4.5.3 (destroy, erase or anonymise); GDPR Art. 5(1)(e) storage limitation; Quebec Law 25 (s.23); ISO 27001 A.8.10

### PII-020 [Medium] Location could not be inventoried

- **Location:** `archive/payroll_2018.zip!t4_slips_2018.csv`
- **Detail:** encrypted archive member; cannot be inventoried. Encrypted is not the same as absent: record it and its key owner
- **Action:** Inventory it by other means (decrypt under the key owner's supervision, or export to text) and record the location in the register either way.
- **References:** PIPEDA 4.1 / 4.7; GDPR Art. 30; NIST CSF 2.0 ID.AM-07

### PII-021 [Medium] Register entry incomplete

- **Location:** `shared/*` (register SHR-01)
- **Detail:** SHR-01: no accountable owner
- **Action:** Complete the entry: every location of personal information needs an accountable owner and purpose.
- **References:** PIPEDA 4.1.4; GDPR Art. 30(1); ISO 27001 A.5.9

### PII-022 [Medium] Register entry has no maximum retention

- **Location:** `marketing/newsletter*` (register MKT-01)
- **Detail:** MKT-01: retention is 'indefinite'
- **Action:** Set a maximum retention period and the event that starts it; 'indefinite' is not a retention period.
- **References:** PIPEDA 4.5.2 (minimum and maximum retention); GDPR Art. 30(1)(f)

### PII-023 [Low] Category not in the location's documented purpose

- **Location:** `app_logs/onboarding-api-2026-03-02.log` (register LOG-01)
- **Detail:** 2 email address value(s); register LOG-01 ('Application security and troubleshooting logs') does not allow EMAIL (all in test/fictional ranges: confirm they are not real before closing)
- **Examples (masked):** `l***@example.com`, `m***@example.com`
- **Action:** Stop writing email addresss to logs: mask at the logger (`pii_scan redact` shows the output), then purge rotated files, the SIEM and log archives.
- **References:** PIPEDA 4.2 / 4.4 / 4.5 (purposes, limiting collection and use); GDPR Art. 5(1)(b)-(c); Quebec Law 25 (s.4-5 necessity); ISO 27001 A.5.34

### PII-024 [Low] Category not in the location's documented purpose

- **Location:** `app_logs/onboarding-api-2026-03-02.log` (register LOG-01)
- **Detail:** 2 phone number value(s); register LOG-01 ('Application security and troubleshooting logs') does not allow PHONE (all in test/fictional ranges: confirm they are not real before closing)
- **Examples (masked):** `(***) ***-0157`, `(***) ***-0193`
- **Action:** Stop writing phone numbers to logs: mask at the logger (`pii_scan redact` shows the output), then purge rotated files, the SIEM and log archives.
- **References:** PIPEDA 4.2 / 4.4 / 4.5 (purposes, limiting collection and use); GDPR Art. 5(1)(b)-(c); Quebec Law 25 (s.4-5 necessity); ISO 27001 A.5.34

### PII-025 [Low] Category not in the location's documented purpose

- **Location:** `app_logs/onboarding-api.log` (register LOG-01)
- **Detail:** 2 email address value(s); register LOG-01 ('Application security and troubleshooting logs') does not allow EMAIL (all in test/fictional ranges: confirm they are not real before closing)
- **Examples (masked):** `t***@example.com`, `a***@example.com`
- **Action:** Stop writing email addresss to logs: mask at the logger (`pii_scan redact` shows the output), then purge rotated files, the SIEM and log archives.
- **References:** PIPEDA 4.2 / 4.4 / 4.5 (purposes, limiting collection and use); GDPR Art. 5(1)(b)-(c); Quebec Law 25 (s.4-5 necessity); ISO 27001 A.5.34

### PII-026 [Low] Category not in the location's documented purpose

- **Location:** `app_logs/onboarding-api.log` (register LOG-01)
- **Detail:** 2 phone number value(s); register LOG-01 ('Application security and troubleshooting logs') does not allow PHONE (all in test/fictional ranges: confirm they are not real before closing)
- **Examples (masked):** `(***) ***-0176`, `(***) ***-0184`
- **Action:** Stop writing phone numbers to logs: mask at the logger (`pii_scan redact` shows the output), then purge rotated files, the SIEM and log archives.
- **References:** PIPEDA 4.2 / 4.4 / 4.5 (purposes, limiting collection and use); GDPR Art. 5(1)(b)-(c); Quebec Law 25 (s.4-5 necessity); ISO 27001 A.5.34

### PII-027 [Low] Register entry matches nothing

- **Location:** `tokenization/*` (register TOK-01)
- **Detail:** TOK-01: matched no scanned location
- **Action:** Remove or correct the entry so the register describes where data actually lives.
- **References:** GDPR Art. 30 (accuracy of the record)

## Detection notes

- IP_ADDRESS: documentation range (RFC 5737): 11
- SIN: non-issued prefix (test/sample range): 34
- Role mailboxes (info@, support@, ...) not counted as personal information: 9

## Categories and sensitivity

| Category | Sensitivity | Values found |
|---|---|---|
| Social Insurance Number | High | 34 |
| Provincial health card number | High | 1 |
| Passport number | High | 4 |
| Date of birth | Medium | 56 |
| Person name | Low | 73 |
| Email address | Low | 50 |
| Phone number | Low | 38 |
| Postal code | Low | 52 |
| IP address | Low | 11 |

---
*Generated by pii_scan. Unique counts use an HMAC with a per-run random key and are not comparable between runs.*
