# Week 06: PII Discovery for PIPEDA / GDPR

A personal information discovery tool that does more than find data. It scans a file share or export folder for **Social Insurance Numbers, health card and passport numbers, dates of birth, names, emails, phone numbers, postal codes and IP addresses**, masks every value, and builds a **data inventory**: one row per location with categories, record counts, unique data subjects, sensitivity, owner, purpose and **retention status**.

Then it compares that inventory with your **data register** (what each location is *supposed* to hold) and reports where reality disagrees: SINs where the purpose doesn't need them, records kept past retention, personal information nobody owns, identity-theft kits in support tickets, minors in an adults-only contest list, and "de-identified" extracts that aren't.

It reads text, CSV/TSV, JSON and JSON Lines, gzip, nested ZIPs, `.docx` and `.xlsx`. Encrypted or unreadable content is reported as a coverage gap. Standard library only.

## Why this matters

Privacy programmes usually have a data map. It's usually a spreadsheet someone filled in from interviews, and it's usually wrong in the same ways:

- **Purpose creep.** KYC files collected the SIN "because the form had a box for it". FINTRAC's identification methods don't require it, and the OPC's guidance is to collect a SIN only where a law requires it (income reporting). Nobody removed the column.
- **Customers volunteer identifiers.** "My SIN is ... if you need to verify me" lands in the ticket system, then in every export of it.
- **Logs are personal-information stores.** A DEBUG payload line writes email, phone and DOB on every request. The rotated log from March is still there long after its 90-day retention.
- **Retention is set but never applied.** HR has a 7-year rule after termination. The 2017 leavers file is still on the share, and so is a payroll ZIP from 2018.
- **"De-identified" isn't.** An analytics extract with full date of birth and full postal code can single out most people, and two rows still carry an email address.
- **Orphaned data.** A legacy CRM workbook with names, SINs and birth dates, in no register and owned by nobody.

Discovery without a register tells you where personal information is. With a register, it tells you where it **shouldn't** be. That's the part that drives remediation, and the part regulators ask about after a breach.

## Framework and regulatory mapping

| Area | Reference | How the tool supports it |
|---|---|---|
| PIPEDA (Schedule 1) | **4.1** accountability, **4.1.4** policies and practices | Every location has to resolve to a register entry with an accountable owner; unmapped data and owner-less entries are findings |
| | **4.2 / 4.4 / 4.5** identifying purposes, limiting collection, use and retention | `OUT_OF_PURPOSE`: categories found that the location's documented purpose does not allow |
| | **4.5.2** minimum and maximum retention; **4.5.3** destroy, erase or anonymise | Retention evaluated per location or per row (`termination_date`, `account_closed`); statutory minimums shown so "destroy" and "must keep" are separated; `indefinite` is a finding |
| | **4.7** safeguards; **s.10.1** breach reporting (real risk of significant harm) | Identity-kit records (government or health ID + name + DOB) flagged Critical where they don't belong: the locations that would drive RROSH in a breach |
| GDPR | **Art. 5(1)(b), (c), (e)** purpose limitation, minimisation, storage limitation | Same checks, same register |
| | **Art. 30** records of processing, **30(1)(f)** time limits for erasure | The register *is* a lightweight RoPA; the inventory is evidence it matches reality |
| | **Art. 8** children; **Recital 26** identifiability; **Art. 32-34** security and breach notification | Minors' DOBs, re-identification risk in "anonymised" sets, breach-impact view |
| Quebec Law 25 | Necessity (s.4-5), destruction or anonymisation (s.23) | Out-of-purpose and retention findings; anonymisation claims tested |
| FINTRAC (PCMLTFA / PCMLTFR) | 5-year record keeping after the business relationship ends | KYC rule uses `account_closed` with a 5-year minimum, so expired rows and rows under statutory hold are counted separately |
| ISO/IEC 27001:2022 | A.5.9 inventory, A.5.12 classification, A.5.34 privacy and PII, A.8.10 deletion, A.8.11 masking | Inventory and classification evidence; deletion backlog; masking in reports and in the `redact` filter |
| ISO/IEC 27701, 27559, 20889 | PIMS, de-identification framework and techniques | Re-identification check on datasets marked `deidentified` |
| NIST CSF 2.0 / Privacy Framework | ID.AM-07 (inventory of data), PR.DS-01 | Data inventory by location with sensitivity |

## How it works

```
 path ─► extract.py ──────────────► detectors.py ───────────────► scanner.py ───────────────────► report.py
         text, CSV/TSV, JSON(L),    per field, label-aware:        register match (first glob)    console
         gzip, nested ZIP,          SIN (Luhn, prefix, BN guard)   inventory per location         report.md
         .docx, .xlsx               health card, passport          retention: row or location     report.json
         → records of labelled      DOB (needs label; age)         findings vs register           inventory.csv
           fields                   name, email (role filter),     keyed-hash unique counts       findings.csv
         gaps: encrypted, binary,   phone (NANP), postal, IPv4                                    (all mode 0600)
           oversized, corrupt       → masked Hit objects
```

**Records, not lines.** A CSV row, a JSON object or a line of text is one record, and fields keep their labels. That is what allows "this row holds a name, a DOB and a SIN" (an identity kit), reading a row's `termination_date` for retention, and trusting a column called `sin` for a bare nine-digit value.

**Detection is label-aware and conservative about identifiers:**

| Category | Accepted when | Never accepted |
|---|---|---|
| SIN | 3-3-3 grouped and Luhn-valid, or nine digits with SIN/NAS context or a `sin` column | Business Numbers (`BN 123456782 RT0001`, GST/HST context); unlabelled nine-digit runs; repeated digits |
| Date of birth | A DOB label nearby or a DOB column; age 0-120 | Any other date (`Release date 2024-05-01`) |
| Health card / passport | Context (`OHIP`, `health card`, `RAMQ`, `passport`) or column | Bare 10-digit numbers, bare `AA123456` codes |
| Email | Valid address | Role mailboxes (`support@`, `privacy@`): counted, not treated as personal |
| Phone | NANP formats, or bare 10 digits in a phone column | Unlabelled digit runs (`invoice 4165550142`) |
| Postal code | `A1A 1A1` with the valid Canada Post letters | Glued or hyphenated codes (`M5V3L9X`, `K1A-0B1-Z`) |
| IP address | Valid IPv4 | Loopback, multicast, netmasks, version strings (`v10.2.3.4`) |

SIN prefixes carry meaning: **0 and 8 are never issued to individuals** (flagged as test/sample data), and **9 is issued to temporary residents** and expires, which is a retention trigger worth knowing about.

**Masking.** SIN `***-***-286`, email `a***@example.com`, phone `(***) ***-0142`, postal code to the FSA only (`M5V ***`), IP to /24 (`203.0.113.***`), name to initials (`A*** T***`), DOB fully masked (only the derived age is kept, in memory, for the minors check). Unique counts use an HMAC with a per-run random key, never a plain hash. Reports are written with mode 0600 because a map of where personal information lives is itself sensitive.

### The data register (`data_register.json`)

```json
{"id": "KYC-01", "path": "kyc/*", "purpose": "FINTRAC client identification (PCMLTFR)",
 "owner": "Chief AML Officer", "legal_basis": "PCMLTFA / PCMLTFR legal obligation",
 "allowed": ["NAME", "DOB", "POSTAL_CODE", "PHONE", "EMAIL", "PASSPORT"],
 "retain": "5y", "retain_min": "5y", "trigger_field": "account_closed"}
```

- `retain` is the maximum (`90d`, `18m`, `7y`, or `indefinite`, which is itself a finding). It runs from the row's `trigger_field` when the file has that column, otherwise from the period in the file name (`_2019Q2` = 2019-06-30, the end of the period), otherwise from the file's mtime.
- `retain_min` is a statutory minimum. Rows still inside it are reported as "under statutory minimum" so a deletion job doesn't delete what FINTRAC or CRA says to keep. A maximum shorter than the minimum is a `REGISTER_CONFLICT`.
- `deidentified: true` marks a dataset that claims to be anonymised: any direct identifier, or full DOB with postal code in one row, is a `REIDENTIFICATION_RISK`.
- `minors: true` says children's data is expected (a youth account programme). Otherwise an under-18 DOB is a `MINORS_DATA` finding.
- The first matching glob wins, so list specific paths before broad ones. Archive members match on their container path.

### Findings

| Finding | Severity | Meaning |
|---|---|---|
| `IDENTITY_KIT` | Critical | Government or health ID + name + DOB in one record, where any part isn't allowed (in HR, where all three are allowed, it's inventory, not a finding) |
| `OUT_OF_PURPOSE` | High (ID), Medium (DOB), Low (contact) | Category the location's purpose doesn't allow |
| `UNMAPPED_LOCATION` | High if sensitive, else Medium | Personal information with no register entry |
| `RETENTION_EXCEEDED` | High if sensitive, else Medium | Location or rows past maximum retention |
| `MINORS_DATA` | High | Under-18 DOBs where none are expected |
| `REIDENTIFICATION_RISK` | High | "De-identified" set with identifiers or quasi-identifier combinations |
| `COVERAGE_GAP` | Medium | Encrypted, binary, oversized or corrupt: not inventoried |
| `REGISTER_*` | Medium/Low | Entry with no owner or purpose, no maximum retention, max < min, or matching nothing |

## Run it

Python 3.10 or later, no dependencies.

```bash
cd weekly/week06-pii-discovery-pipeda

# Scan the synthetic file share against its data register
python -m pii_scan scan sample_data/fileshare --register sample_data/data_register.json \
    --as-of 2026-11-15 --out sample_output

# Scheduled or CI gate: exit 2 if anything High or Critical is found
python -m pii_scan scan /srv/exports --register register.json --fail-on high --out /secure/reports/pii-$(date +%F)

# Log-pipeline redaction filter (stdin -> stdout)
tail -f /var/log/onboarding-api.log | python -m pii_scan redact

# Regenerate the synthetic data
python sample_data/generate_sample.py
```

Options: `--exclude GLOB` (repeatable), `--max-mb N` (default 50; larger files become coverage gaps), `--limit N` console rows, `--quiet` to drop the authorised-use notice. Without `--register` you still get the inventory; every location is then unmapped, which is an honest result.

Run the tests (25 tests):

```bash
python -m unittest -v
```

> **Authorised use only.** Scan only data you own or are authorised to assess. The tool reads local paths only and never connects to a network.

## Sample output

The synthetic file share belongs to a fictional Canadian credit union, Harbourline Credit Union. It has 13 files: HR employee files, a 2019 KYC onboarding export, a support ticket export, a live and a rotated API log, marketing lists, a "de-identified" analytics extract, a legacy CRM workbook, a benefits form in a shared folder, a payroll ZIP with an encrypted member, and a false-positive bait file. **Every identifier is from a range that can't belong to a real person** (see the note at the end).

```
Personal information discovery: sample_data/fileshare  (as of 2026-11-15)
====================================================================================================
Files: 13 on disk, 13 documents read (archive members included), 100 records
Personal information in 12 locations (8 high-sensitivity, 1 with no register entry)
Values found: 319   Unique values: 34 SIN, 1 Health, 4 Passport, 56 DOB, 64 Name, 49 Email, 38 Phone, 11 Postal, 11 IP
Findings: 27  (Critical 3, High 11, Medium 8, Low 5)  |  coverage gaps 1
Test/fictional-range values: 133 of 319 (SIN prefix 0/8, NANP 555-01xx, reserved email domains, RFC 5737 IPs)

Data inventory, worst first
  Worst    Sens   Location                                      Register Categories                        Retention
  Critical High   kyc/onboarding_2019Q2.csv                     KYC-01   3 SIN, 4 Passport, 8 DOB, 8 Nam…  4 of 8 rows past 5 years; 2 under statu…
  Critical High   legacy/crm_dump_2014.xlsx                     -        7 SIN, 7 DOB, 7 Name, 7 Phone     no register entry
  Critical High   support/ticket_export_2026-10.json            SUP-01   2 SIN, 1 DOB, 5 Name, 5 Email, …  OK until 2028-10-31
  High     High   hr/employees_current.csv                      HR-01    10 SIN, 10 DOB, 20 Name, 10 Ema…  1 of 10 rows past 7 years; 2 under stat…
  High     High   app_logs/onboarding-api.log                   LOG-01   1 SIN, 2 DOB, 2 Email, 2 Phone,…  OK until 2027-02-12
  High     High   hr/terminated_employees_2017.csv              HR-01    6 SIN, 6 DOB, 12 Name, 6 Email,…  5 of 6 rows past 7 years
  High     High   archive/payroll_2018.zip!payroll_2018-12.csv  ARC-01   5 SIN, 5 Name                     EXPIRED 2025-12-31 (319 days ago)
  High     High   shared/benefits/Benefits_enrolment_A_Trembl…  SHR-01   1 Health, 2 DOB, 2 Name, 1 Emai…  OK until 2029-11-14
  High     Medium analytics/member_extract_deidentified_2026Q…  ANL-01   12 DOB, 2 Email, 12 Postal        OK until 2029-09-30
  High     Medium marketing/contest_entries_2026.csv            MKT-02   6 DOB, 6 Name, 6 Email, 6 Postal  OK until 2027-11-15
  Medium   Medium app_logs/onboarding-api-2026-03-02.log        LOG-01   2 DOB, 2 Email, 2 Phone, 4 IP     EXPIRED 2026-05-31 (168 days ago)
  -        Low    marketing/newsletter_subscribers.csv          MKT-01   8 Name, 8 Email, 9 Postal         no maximum defined
  (1 location(s) with no personal information: bait/not_personal_info.txt)

Findings (values masked)
  [Critical] PII-001 IDENTITY_KIT           kyc/onboarding_2019Q2.csv                 3 record(s) hold a government or health ID, a name and a date of birth together whe…
  [Critical] PII-002 IDENTITY_KIT           legacy/crm_dump_2014.xlsx                 7 record(s) hold a government or health ID, a name and a date of birth together whe…
  [Critical] PII-003 IDENTITY_KIT           support/ticket_export_2026-10.json        1 record(s) hold a government or health ID, a name and a date of birth together whe…
  [High    ] PII-004 OUT_OF_PURPOSE         app_logs/onboarding-api.log               1 social insurance number value(s); register LOG-01 ('Application security and trou…
  [High    ] PII-005 OUT_OF_PURPOSE         kyc/onboarding_2019Q2.csv                 3 social insurance number value(s); register KYC-01 ('FINTRAC client identification…
  [High    ] PII-006 OUT_OF_PURPOSE         shared/benefits/Benefits_enrolment_A_Tr…  1 provincial health card number value(s); register SHR-01 ('Team collaboration docu…
  [High    ] PII-007 OUT_OF_PURPOSE         support/ticket_export_2026-10.json        2 social insurance number value(s); register SUP-01 ('Member support case handling'…
  [High    ] PII-008 UNMAPPED_LOCATION      legacy/crm_dump_2014.xlsx                 7 record(s) with social insurance number, date of birth, person name, phone number
  [High    ] PII-009 RETENTION_EXCEEDED     archive/payroll_2018.zip!payroll_2018-1…  EXPIRED 2025-12-31 (319 days ago); clock starts at 2018-12-31 (file name)
  [High    ] PII-010 RETENTION_EXCEEDED     hr/employees_current.csv                  1 of 10 rows past 7 years; 2 under statutory minimum; clock starts at each row's 't…
  [High    ] PII-011 RETENTION_EXCEEDED     hr/terminated_employees_2017.csv          5 of 6 rows past 7 years; clock starts at each row's 'termination_date'
  [High    ] PII-012 RETENTION_EXCEEDED     kyc/onboarding_2019Q2.csv                 4 of 8 rows past 5 years; 2 under statutory minimum; clock starts at each row's 'ac…
  [High    ] PII-013 MINORS_DATA            marketing/contest_entries_2026.csv        2 date(s) of birth show the person is under 18 (first at row 3)
  [High    ] PII-014 REIDENTIFICATION_RISK  analytics/member_extract_deidentified_2…  direct identifiers present: email address; 12 row(s) combine full date of birth and…
  [Medium  ] PII-015 OUT_OF_PURPOSE         app_logs/onboarding-api-2026-03-02.log    2 date of birth value(s); register LOG-01 ('Application security and troubleshootin…
  ... 12 more in report.md / findings.csv
```

A full finding from `report.md`:

```
### PII-014 [High] 'De-identified' data that can be re-identified

- Location: analytics/member_extract_deidentified_2026Q3.csv (register ANL-01)
- Detail: direct identifiers present: email address; 12 row(s) combine full date of birth and postal code
  (quasi-identifiers that single out most individuals)
- Examples (masked): ****-**-**, l***@example.com, M4C ***
- Action: Remove direct identifiers; generalise date of birth to an age band and postal code to the FSA or
  coarser; then reassess re-identification risk before calling the set de-identified.
- References: GDPR Recital 26; Quebec Law 25 (s.23 anonymisation); ISO/IEC 27559 / 20889; ISO 27001 A.8.11
```

The redaction filter on the live API log:

```
$ python -m pii_scan redact sample_data/fileshare/app_logs/onboarding-api.log
2026-11-14T08:10:03Z INFO  onboarding-api POST /v1/applications 201 client_ip=198.51.100.*** ms=212
2026-11-14T08:10:04Z DEBUG onboarding-api payload={"email":"t***@example.com","phone":"(***) ***-0176","dob":"****-**-**","consent_marketing":true}
```

Full results: [`sample_output/report.md`](sample_output/report.md) (findings by type, full inventory, every finding with action and references), [`sample_output/inventory.csv`](sample_output/inventory.csv) (the data map, ready to paste into a RoPA), [`sample_output/findings.csv`](sample_output/findings.csv) and [`sample_output/report.json`](sample_output/report.json).

What the sample shows:

- **The same three fields mean different things in different places.** Name, DOB and SIN together in the HR file is expected and only appears in the inventory. The same combination in the KYC export, a support ticket or a legacy workbook is Critical, because no purpose there covers it.
- **Retention has to work per row.** The "current" HR file holds one leaver from 2018 who is past 7 years, and two recent leavers who are still under the CRA minimum. A file-level rule would delete both kinds or neither.
- **KYC needs a floor and a ceiling.** Four 2019 KYC rows are past five years from account closure and can go. Two closed in 2022 and 2024 must stay. Delete too early and you have a FINTRAC problem; keep too long and you have a PIPEDA one.
- **Logs are in scope.** The live log leaks a SIN in a validation error and contact data in DEBUG payloads. The March log is 168 days past its 90-day rule, so the problem has been sitting there all along.
- **"De-identified" was a label, not a property.** Two rows still carry email addresses, and every row has full DOB and full postal code.
- **The register needs auditing too.** The shared-drive entry has no owner, the newsletter is kept "indefinitely", and the token-vault entry points at a folder that doesn't exist.
- **The bait file is clean.** A Business Number, a nine-digit PO, an SKU, a release date, a version string, an ISBN, role mailboxes, glued "postal codes", a netmask and `sin(x)` produce no findings.

## Limitations

- **Pattern-based.** Names are found through labels and columns, not NLP, so a name in a free-text sentence ("spoke with Priya today") is missed. Addresses beyond the postal code, free-text health information and other special categories are not detected. Commercial discovery tools use NER and exact-data matching for this.
- **Canadian-first.** SIN, Ontario and Quebec health card formats, Canadian passports, Canadian postal codes and NANP phones. Other provinces' health numbers, US SSNs, UK NINOs and EU national IDs would need their own validators.
- **Files only.** Databases, SaaS ticketing and HR systems, mailboxes and cloud storage need exports or connectors. Images and PDFs are skipped: scanned ID documents need OCR.
- **mtime is a weak date.** Undated files fall back to modification time, which copies and checkouts reset. Use dated file names or a `trigger_field` for anything retention-critical.
- **Re-identification check is a heuristic.** It flags direct identifiers and full DOB + postal code. A real assessment (ISO/IEC 27559, k-anonymity, motivated-intruder testing) looks at the whole dataset and its release context.
- **Detection is not a legal opinion.** Whether a category is "necessary" for a purpose, and whether a breach meets RROSH, are judgements for the privacy officer. The tool gives them evidence.

## Ideas to extend

- Merge with the [Week 05 cardholder data scanner](../week05-pci-cardholder-data-discovery/) so PANs and personal information share one inventory and one register.
- Add a k-anonymity calculator for `deidentified` datasets (smallest equivalence class over chosen quasi-identifiers).
- Export the inventory as a GDPR Art. 30 / Law 25 register template, and diff two runs to show new, fixed and recurring locations for the Week 52 KRI dashboard.
- A deletion-plan mode that lists the exact expired rows (by locator, never by value) for a destruction ticket, respecting `retain_min`.
- Breach-impact mode: given a set of compromised paths, sum identity-kit records, sensitive categories and minors as inputs to the PIPEDA RROSH assessment and the breach record.
- Optional NER (spaCy) for names and addresses in free text, as an extra dependency.

---
*All data is synthetic. Harbourline Credit Union, its staff, members and files are fictional. SINs use the 0 prefix (never issued to individuals) and pass Luhn only so the detector can be tested; phones use NANP 555-0100 to 555-0199; emails use reserved example domains (RFC 2606); IP addresses use the RFC 5737 documentation ranges; health card numbers start with 0000 and passports use a ZZ prefix. Any resemblance of a generated name to a real person is coincidental. This is not legal advice.*
