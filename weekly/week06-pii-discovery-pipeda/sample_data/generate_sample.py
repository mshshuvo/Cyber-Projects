"""Generate the synthetic file share and data register for Harbourline Credit Union (fictional).

Every value is synthetic and drawn from ranges that cannot belong to a real person:

* SINs start with 0, a prefix ESDC never issues to individuals, and pass the Luhn check.
* Phone numbers use NANP 555-0100 to 555-0199, reserved for fiction.
* Email addresses use example.com / example.org (RFC 2606).
* IP addresses use the RFC 5737 documentation ranges.
* Health card numbers start 0000 and passports use a ZZ prefix; names and dates are invented.

    python sample_data/generate_sample.py       # rewrites sample_data/fileshare/ and data_register.json

Planted on purpose: SINs in KYC files and support tickets, DEBUG logs with contact data and a
rotated log past its 90-day retention, an expired payroll archive with an encrypted member,
row-level retention in HR and KYC files, a benefits form with a health card in a shared folder,
a legacy CRM workbook nobody registered, under-18 contest entries, a "de-identified" analytics
extract that still holds email addresses and full DOB + postal code, a false-positive bait file,
and register entries with no owner, no retention limit, or matching nothing.
"""
from __future__ import annotations

import csv
import gzip
import io
import json
import os
import random
import shutil
import sys
import zipfile
from datetime import datetime
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))
from pii_scan.detectors import luhn_check_digit  # noqa: E402

ROOT = HERE / "fileshare"
ZTIME = (2026, 11, 1, 9, 0, 0)
rng = random.Random(20261115)

FIRST = ["Avery", "Priya", "Mateo", "Chloé", "Farhan", "Mei", "Liam", "Aisha", "Nikolai", "Sofia", "Tariq", "Hannah",
         "Jun", "Olivia", "Rahim", "Gabrielle", "Kwame", "Isabella", "Arjun", "Noor", "Ethan", "Leila", "Santiago",
         "Amara", "Wei", "Zoe", "Omar", "Émile", "Nadia", "Lucas"]
LAST = ["Tremblay", "Sharma", "Gagnon", "Nguyen", "Hossain", "Chen", "MacDonald", "Okafor", "Petrov", "Rossi",
        "Rahman", "Leblanc", "Kim", "Singh", "Bouchard", "Mensah", "Haddad", "Wilson", "Fraser", "Iqbal",
        "Lavoie", "Morales", "Campbell", "Osei", "Dubois"]
AREAS = ["416", "647", "905", "613", "514", "438", "604", "403", "902", "204"]
POSTAL = ["M5V 3L9", "M4C 1B5", "K1P 5J9", "H2X 1Y4", "V6B 4Y8", "T2P 2M5", "L4Z 3K7", "B3H 4R2", "R3C 0V8",
          "M6K 2Z1", "H3B 2Y5", "K2G 1V8"]
USED_SINS: set[str] = set()


def sin(formatted: bool = True) -> str:
    """Luhn-valid SIN in the 0 prefix (never issued to a person)."""
    while True:
        body = "0" + "".join(rng.choice("0123456789") for _ in range(7))
        s = body + luhn_check_digit(body)
        if s not in USED_SINS and len(set(s)) > 3:
            USED_SINS.add(s)
            return f"{s[:3]} {s[3:6]} {s[6:]}" if formatted else s


def phone() -> str:
    return f"{rng.choice(AREAS)}-555-01{rng.randint(0, 99):02d}"


def person() -> tuple[str, str]:
    return rng.choice(FIRST), rng.choice(LAST)


def email(first: str, last: str, domain: str = "example.com") -> str:
    plain = first.lower().replace("é", "e").replace("è", "e")
    return f"{plain}.{last.lower()}{rng.randint(1, 99)}@{domain}"


def dob(lo: int = 1958, hi: int = 2001) -> str:
    return f"{rng.randint(lo, hi)}-{rng.randint(1, 12):02d}-{rng.randint(1, 28):02d}"


def write(rel: str, text: str) -> Path:
    p = ROOT / rel
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(text, encoding="utf-8", newline="\n")
    return p


def to_csv(header: list[str], rows: list[list[str]]) -> str:
    buf = io.StringIO()
    w = csv.writer(buf, lineterminator="\n")
    w.writerow(header)
    w.writerows(rows)
    return buf.getvalue()


def zinfo(name: str) -> zipfile.ZipInfo:
    zi = zipfile.ZipInfo(name, ZTIME)
    zi.compress_type = zipfile.ZIP_DEFLATED
    return zi


def write_docx(rel: str, paragraphs: list[str]) -> None:
    body = "".join(f'<w:p><w:r><w:t xml:space="preserve">{p}</w:t></w:r></w:p>' for p in paragraphs)
    doc = ('<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
           '<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">'
           f"<w:body>{body}</w:body></w:document>")
    p = ROOT / rel
    p.parent.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(p, "w") as z:
        z.writestr(zinfo("[Content_Types].xml"), '<?xml version="1.0"?><Types xmlns="http://schemas.openxmlformats.org/'
                   'package/2006/content-types"><Override PartName="/word/document.xml" ContentType="application/'
                   'vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"/></Types>')
        z.writestr(zinfo("word/document.xml"), doc)


def write_xlsx(rel: str, sheet: str, rows: list[list[str]]) -> None:
    def col(i: int) -> str:
        return chr(65 + i)
    xml_rows = []
    for r, row in enumerate(rows, start=1):
        cells = "".join(f'<c r="{col(i)}{r}" t="inlineStr"><is><t>{v}</t></is></c>' for i, v in enumerate(row) if v)
        xml_rows.append(f'<row r="{r}">{cells}</row>')
    ns = "http://schemas.openxmlformats.org/spreadsheetml/2006/main"
    p = ROOT / rel
    p.parent.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(p, "w") as z:
        z.writestr(zinfo("xl/workbook.xml"), f'<workbook xmlns="{ns}"><sheets><sheet name="{sheet}" sheetId="1"/>'
                   "</sheets></workbook>")
        z.writestr(zinfo("xl/worksheets/sheet1.xml"), f'<worksheet xmlns="{ns}"><sheetData>{"".join(xml_rows)}'
                   "</sheetData></worksheet>")


def mark_encrypted(path: Path, member: str) -> None:
    """Set the 'encrypted' general-purpose flag bit on one member (zipfile clears it when writing)."""
    data = bytearray(path.read_bytes())
    name = member.encode()
    for sig, flag_off, name_off in ((b"PK\x03\x04", 6, 30), (b"PK\x01\x02", 8, 46)):
        i = data.find(sig)
        while i != -1:
            n = int.from_bytes(data[i + name_off - (4 if sig == b"PK\x03\x04" else 18):][:2], "little")
            if data[i + name_off:i + name_off + n] == name:
                data[i + flag_off] |= 0x1
            i = data.find(sig, i + 4)
    path.write_bytes(bytes(data))


def main() -> None:
    if ROOT.exists():
        shutil.rmtree(ROOT)

    # --- HR: employees (row-level retention from termination_date; 7y max, 6y CRA minimum) -------------
    hdr = ["employee_id", "first_name", "last_name", "sin", "date_of_birth", "personal_email", "mobile",
           "postal_code", "hire_date", "termination_date"]
    terms = ["", "", "", "", "", "", "2023-04-28", "2021-09-30", "2018-06-15", ""]
    rows = []
    for i, t in enumerate(terms, start=1):
        f, l = person()
        rows.append([f"E{1000 + i}", f, l, sin(), dob(1965, 2000), email(f, l), phone(), rng.choice(POSTAL),
                     f"20{rng.randint(10, 22)}-0{rng.randint(1, 9)}-15", t])
    write("hr/employees_current.csv", to_csv(hdr, rows))
    rows = []
    for i, t in enumerate(["2016-02-29", "2016-11-30", "2017-05-31", "2017-08-18", "2017-12-22", "2020-01-10"],
                          start=1):
        f, l = person()
        rows.append([f"E07{i:02d}", f, l, sin(), dob(1960, 1995), email(f, l), phone(), rng.choice(POSTAL),
                     "2012-03-01", t])
    write("hr/terminated_employees_2017.csv", to_csv(hdr, rows))

    # --- Shared drive: a benefits form with a health card number --------------------------------------
    f, l = "Avery", "Tremblay"
    write_docx("shared/benefits/Benefits_enrolment_A_Tremblay.docx", [
        "Harbourline Credit Union - Group Benefits Enrolment (scanned and retyped by HR intern)",
        f"Employee name: {f} {l}",
        f"Date of birth: 1987-03-14",
        "Ontario health card (OHIP): 0000 412 337 KT",
        f"Spouse name: Jordan {l}   Spouse DOB: 1986-11-02",
        f"Home phone: 416-555-0137    Email: avery.tremblay@example.com",
        "Dental plan: Family. Effective 2026-01-01.",
    ])

    # --- KYC onboarding (FINTRAC: keep 5y after account closed; SIN is not needed for KYC) -----------
    hdr = ["member_id", "full_name", "date_of_birth", "postal_code", "phone", "email", "id_type", "passport_no",
           "sin", "account_opened", "account_closed"]
    closes = ["", "2020-03-31", "2020-10-15", "2021-06-30", "2022-08-31", "", "2024-01-31", "2019-12-31"]
    rows = []
    for i, c in enumerate(closes, start=1):
        f, l = person()
        passport = f"ZZ{rng.randint(100000, 999999)}" if i % 2 else ""
        legacy_sin = sin() if i in (2, 3, 6) else ""
        rows.append([f"M-19{i:04d}", f"{f} {l}", dob(1950, 1999), rng.choice(POSTAL), phone(), email(f, l, "example.org"),
                     "passport" if passport else "drivers_licence", passport, legacy_sin,
                     f"2019-0{rng.randint(4, 6)}-{rng.randint(10, 28)}", c])
    write("kyc/onboarding_2019Q2.csv", to_csv(hdr, rows))

    # --- Support ticket export: customers volunteer identifiers --------------------------------------
    tickets = []
    s1, s2 = sin(), sin(formatted=False)
    bodies = [
        ("Can't log in", "Hi, locked out again. My SIN is {s1} if you need to verify me. Thanks, Priya"),
        ("Address change", "Moving to {pc}. Please update. Call me at {ph}."),
        ("Mortgage pre-approval", "Attaching my info: DOB 1979-07-21, SIN {s2}, employer Lakeview Dental."),
        ("Card replacement", "Lost my debit card, please send a new one."),
        ("Statement question", "Why was I charged a fee on Oct 3? Reach me at {ph}."),
    ]
    for i, (subj, body) in enumerate(bodies, start=1):
        f, l = person()
        tickets.append({"ticket_id": f"HL-{58210 + i}", "created": f"2026-10-{i * 5:02d}T10:1{i}:00Z",
                        "customer_name": f"{f} {l}", "customer_email": email(f, l), "subject": subj,
                        "body": body.format(s1=s1, s2=s2, pc=rng.choice(POSTAL), ph=phone()),
                        "assignee": "support@harbourline.example"})
    write("support/ticket_export_2026-10.json", json.dumps({"export": "helpdesk", "tickets": tickets}, indent=2,
                                                            ensure_ascii=False))

    # --- Application logs: live log and a rotated one past 90 days -----------------------------------
    def log_lines(day: str, n: int, leak_sin: bool) -> list[str]:
        out = []
        for i in range(n):
            f, l = person()
            ip = f"203.0.113.{rng.randint(2, 250)}" if i % 2 else f"198.51.100.{rng.randint(2, 250)}"
            out.append(f"{day}T08:{10 + i:02d}:03Z INFO  onboarding-api POST /v1/applications 201 client_ip={ip} ms=212")
            if i % 3 == 0:
                out.append(f'{day}T08:{10 + i:02d}:04Z DEBUG onboarding-api payload={{"email":"{email(f, l)}",'
                           f'"phone":"{phone()}","dob":"{dob(1970, 2004)}","consent_marketing":true}}')
        if leak_sin:
            out.append(f"{day}T09:02:41Z WARN  onboarding-api validation failed field=sin value={sin()} "
                       f"client_ip=203.0.113.77 reason=checksum")
        out.append(f"{day}T09:05:00Z INFO  onboarding-api healthcheck ok build=v10.2.3.4 uptime=86400")
        return out
    write("app_logs/onboarding-api.log", "\n".join(log_lines("2026-11-14", 6, True)) + "\n")
    p = ROOT / "app_logs/onboarding-api-2026-03-02.log.gz"
    with gzip.GzipFile(p, "wb", mtime=0) as g:
        g.write(("\n".join(log_lines("2026-03-02", 4, False)) + "\n").encode())

    # --- Marketing: newsletter list (no retention limit) and contest with minors ---------------------
    rows = []
    for i in range(8):
        f, l = person()
        rows.append([email(f, l), f, rng.choice(POSTAL), f"2025-0{rng.randint(1, 9)}-1{rng.randint(0, 9)}"])
    rows += [["info@lakeview-dental.example.com", "", "M4C 1B5", "2025-02-11"],
             ["hello@northbay-outfitters.example.com", "", "", "2025-03-02"]]
    write("marketing/newsletter_subscribers.csv", to_csv(["email", "first_name", "postal_code", "consent_date"], rows))
    rows = []
    for i, born in enumerate(["1991-05-02", "2010-08-19", "1984-12-01", "2012-01-30", "1999-09-09", "1976-04-17"]):
        f, l = person()
        rows.append([f"{f} {l}", email(f, l), born, rng.choice(POSTAL), "Win a $500 RESP top-up"])
    write("marketing/contest_entries_2026.csv",
          to_csv(["full_name", "email", "date_of_birth", "postal_code", "campaign"], rows))

    # --- Analytics: "de-identified" extract -----------------------------------------------------------
    rows = []
    for i in range(12):
        f, l = person()
        rows.append([f"mk_{rng.getrandbits(40):010x}", dob(1950, 2003), rng.choice(POSTAL), rng.choice("FMX"),
                     rng.choice(["chequing", "TFSA", "mortgage", "RRSP"]), rng.choice(["<5k", "5-25k", "25-100k"]),
                     email(f, l) if i in (3, 8) else ""])
    write("analytics/member_extract_deidentified_2026Q3.csv",
          to_csv(["member_key", "dob", "postal_code", "gender", "product", "balance_band", "contact_email"], rows))

    # --- Legacy CRM workbook nobody registered ---------------------------------------------------------
    rows = [["Client Name", "SIN", "Birth Date", "Home Phone", "Notes"]]
    for i in range(7):
        f, l = person()
        rows.append([f"{f} {l}", sin(), dob(1940, 1985), phone(), rng.choice(["RRSP rollover", "joint acct", "deceased?",
                                                                               "moved to BC", ""])])
    write_xlsx("legacy/crm_dump_2014.xlsx", "Clients", rows)

    # --- Payroll archive past retention, with an encrypted member --------------------------------------
    rows = []
    for i in range(5):
        f, l = person()
        rows.append([f"E07{i + 1:02d}", f"{f} {l}", sin(), "2018-12-20"])
    p = ROOT / "archive/payroll_2018.zip"
    p.parent.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(p, "w") as z:
        z.writestr(zinfo("payroll_2018-12.csv"), to_csv(["employee_id", "employee_name", "sin", "pay_date"], rows))
        z.writestr(zinfo("t4_slips_2018.csv"), b"\x8f\x02\x1c\x9a(encrypted payload placeholder)")
    mark_encrypted(p, "t4_slips_2018.csv")   # the scanner must report it as a gap, not skip it

    # --- False-positive bait: none of this is personal information -------------------------------------
    write("bait/not_personal_info.txt", "\n".join([
        "Vendor: Lakeview Dental Inc., BN 123456782 RT0001, GST/HST registered.",
        "Purchase order 987654321 approved; SKU 123-456-780 x 40 units.",
        "Release date 2024-05-01 (no birthday here). Build v10.2.3.4 deployed to 127.0.0.1.",
        "ISBN 978-0-306-40615-7; tracking 1Z999AA10123456784; invoice INV-2026-1115-0042.",
        "Questions: support@harbourline.example or privacy@harbourline.example (role mailboxes).",
        "Branch code M5V3L9X and product code K1A-0B1-Z are not postal codes; neither is 'a1a 1a1'.",
        "Netmask 255.255.255.0; multicast 239.1.1.1; sin(x) = 0.479 for x = 0.5.",
    ]) + "\n")

    # --- Data register ----------------------------------------------------------------------------------
    register = {"organisation": "Harbourline Credit Union (fictional)", "as_of": "2026-11-15", "locations": [
        {"id": "HR-01", "path": "hr/*", "purpose": "Employment and payroll administration",
         "owner": "Director, People & Culture", "legal_basis": "Employment contract; CRA payroll reporting",
         "allowed": ["NAME", "SIN", "DOB", "EMAIL", "PHONE", "POSTAL_CODE"],
         "retain": "7y", "retain_min": "6y", "trigger_field": "termination_date"},
        {"id": "KYC-01", "path": "kyc/*", "purpose": "FINTRAC client identification (PCMLTFR)",
         "owner": "Chief AML Officer", "legal_basis": "PCMLTFA / PCMLTFR legal obligation",
         "allowed": ["NAME", "DOB", "POSTAL_CODE", "PHONE", "EMAIL", "PASSPORT"],
         "retain": "5y", "retain_min": "5y", "trigger_field": "account_closed"},
        {"id": "SUP-01", "path": "support/*", "purpose": "Member support case handling",
         "owner": "Head of Member Experience", "legal_basis": "Contract (member agreement)",
         "allowed": ["NAME", "EMAIL", "PHONE", "POSTAL_CODE"], "retain": "2y"},
        {"id": "LOG-01", "path": "app_logs/*", "purpose": "Application security and troubleshooting logs",
         "owner": "Manager, Platform Engineering", "legal_basis": "Legitimate interest (security)",
         "allowed": ["IP_ADDRESS"], "retain": "90d"},
        {"id": "MKT-01", "path": "marketing/newsletter*", "purpose": "Newsletter (express consent, CASL)",
         "owner": "Marketing Director", "legal_basis": "Express consent",
         "allowed": ["EMAIL", "NAME", "POSTAL_CODE"], "retain": "indefinite"},
        {"id": "MKT-02", "path": "marketing/contest*", "purpose": "Promotional contest (adults 18+ only)",
         "owner": "Marketing Director", "legal_basis": "Consent; contest rules",
         "allowed": ["NAME", "EMAIL", "DOB", "POSTAL_CODE"], "retain": "1y"},
        {"id": "ANL-01", "path": "analytics/*", "purpose": "Member analytics on de-identified data",
         "owner": "Head of Data & Analytics", "legal_basis": "De-identified (outside PIPEDA consent)",
         "allowed": [], "retain": "3y", "deidentified": True},
        {"id": "ARC-01", "path": "archive/payroll_*", "purpose": "Payroll records archive",
         "owner": "Payroll Manager", "legal_basis": "CRA record keeping (6 years)",
         "allowed": ["NAME", "SIN"], "retain": "7y", "retain_min": "6y"},
        {"id": "SHR-01", "path": "shared/*", "purpose": "Team collaboration documents", "owner": "",
         "legal_basis": "", "allowed": ["NAME", "EMAIL", "PHONE"], "retain": "3y"},
        {"id": "TOK-01", "path": "tokenization/*", "purpose": "Token vault exports",
         "owner": "Manager, Platform Engineering", "legal_basis": "Contract", "allowed": ["NAME"], "retain": "1y"},
    ]}
    # Undated files take their data date from mtime; pin it so regenerated runs are reproducible.
    pinned = datetime(2026, 11, 14, 9, 0).timestamp()
    for p in ROOT.rglob("*"):
        if p.is_file():
            os.utime(p, (pinned, pinned))
    (HERE / "data_register.json").write_text(json.dumps(register, indent=2) + "\n", encoding="utf-8")
    print(f"Wrote {sum(1 for p in ROOT.rglob('*') if p.is_file())} files under {ROOT} and data_register.json")


if __name__ == "__main__":
    main()
