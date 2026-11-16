"""Unit tests for the personal information discovery scanner. Run from the project folder: python -m unittest -v

Every identifier here is synthetic: SINs use the never-issued 0 prefix, phones use 555-01xx,
emails use reserved example domains and IPs use RFC 5737 documentation ranges.
"""
from __future__ import annotations

import gzip
import io
import json
import os
import stat
import tempfile
import unittest
import zipfile
from contextlib import redirect_stderr, redirect_stdout
from datetime import date
from pathlib import Path

from pii_scan.cli import main
from pii_scan.detectors import (DOB, EMAIL, HEALTH_ID, IP, NAME, PASSPORT, PHONE, POSTAL, SIN, luhn_check_digit,
                                luhn_valid, parse_date, redact, scan_field, sin_profile)
from pii_scan.extract import Extractor, parse_csv, parse_json
from pii_scan.register import Period, Rule, date_from_path, load_register, match_rule, parse_period
from pii_scan.report import findings_csv, inventory_csv, json_report, markdown_report
from pii_scan.scanner import scan

HERE = Path(__file__).resolve().parents[1]
SAMPLE = HERE / "sample_data"
AS_OF = date(2026, 11, 15)
TEST_SIN = "046454286"            # ESDC's published fictitious example SIN (0 prefix, Luhn-valid)


def kinds(text: str, label: str | None = None) -> list[str]:
    return [h.kind for h in scan_field(text, label, AS_OF)[0]]


def make_sin(prefix: str) -> str:
    body = prefix + "1234567"[: 8 - len(prefix)]
    return body + luhn_check_digit(body)


class TestValidators(unittest.TestCase):
    def test_luhn_and_check_digit(self):
        self.assertTrue(luhn_valid(TEST_SIN))
        self.assertFalse(luhn_valid("046454287"))
        for prefix in "0123456789":
            self.assertTrue(luhn_valid(make_sin(prefix)))

    def test_sin_prefixes(self):
        self.assertEqual(sin_profile(TEST_SIN)[:2], (True, True))           # 0: never issued -> test data
        self.assertEqual(sin_profile(make_sin("8"))[:2], (True, True))
        ok, test, note = sin_profile(make_sin("9"))
        self.assertTrue(ok and not test and "temporary" in note)
        self.assertFalse(sin_profile("111111111")[0])                      # degenerate
        self.assertFalse(sin_profile("046454287")[0])                      # fails Luhn

    def test_parse_date_forms(self):
        self.assertEqual(parse_date("1987-03-14"), date(1987, 3, 14))
        self.assertEqual(parse_date("25/12/1990"), date(1990, 12, 25))     # day-first when unambiguous
        self.assertEqual(parse_date("March 4, 2011"), date(2011, 3, 4))
        self.assertEqual(parse_date("4 Mar 2011"), date(2011, 3, 4))
        self.assertIsNone(parse_date("2026-02-30"))
        self.assertIsNone(parse_date("not a date"))


class TestDetectors(unittest.TestCase):
    def test_sin_formatted_and_contextual(self):
        self.assertEqual(kinds("SIN: 046 454 286"), [SIN])
        self.assertEqual(kinds("ref 046-454-286"), [SIN])                  # 3-3-3 grouping alone (medium)
        self.assertEqual(kinds("my sin is 046454286"), [SIN])
        self.assertEqual(kinds("order 046454286 shipped"), [])             # bare nine digits need context

    def test_business_number_is_not_a_sin(self):
        self.assertEqual(kinds("BN 123456782 RT0001"), [])
        self.assertEqual(kinds("Vendor GST no. 123 456 782"), [])

    def test_sin_column_hint(self):
        hits, _ = scan_field("046454286", "SIN", AS_OF)
        self.assertEqual(hits[0].kind, SIN)
        self.assertEqual(hits[0].masked, "***-***-286")
        self.assertTrue(hits[0].test_data)

    def test_email_role_and_test_domains(self):
        hits, roles = scan_field("a.tremblay@example.com, support@example.com", None, AS_OF)
        self.assertEqual([h.kind for h in hits], [EMAIL])
        self.assertEqual(roles, 1)
        self.assertTrue(hits[0].test_data)
        self.assertEqual(hits[0].masked, "a***@example.com")

    def test_phone_formats_and_fiction_range(self):
        for t in ["(416) 555-0142", "416-555-0142", "+1 416 555 0142", "416.555.0142"]:
            hits, _ = scan_field(f"call {t}", None, AS_OF)
            self.assertEqual([h.kind for h in hits], [PHONE], t)
            self.assertTrue(hits[0].test_data)
        self.assertEqual(kinds("4165550142", "mobile"), [PHONE])
        self.assertEqual(kinds("invoice 4165550142"), [])

    def test_dob_needs_context(self):
        self.assertEqual(kinds("Release date 2024-05-01"), [])
        self.assertEqual(kinds("DOB 1987-03-14"), [DOB])
        hits, _ = scan_field("2012-01-30", "date_of_birth", AS_OF)
        self.assertEqual(hits[0].age, 14)
        self.assertEqual(hits[0].masked, "****-**-**")

    def test_postal_ip_health_passport_name(self):
        self.assertEqual(kinds("Moving to M5V 3L9 soon"), [POSTAL])
        self.assertEqual(kinds("code M5V3L9X or K1A-0B1-Z"), [])
        self.assertEqual(kinds("client_ip=203.0.113.45"), [IP])
        self.assertEqual(kinds("build v10.2.3.4 on 127.0.0.1 mask 255.255.255.0"), [])
        self.assertEqual(kinds("OHIP: 0000 412 337 KT"), [HEALTH_ID])
        self.assertEqual(kinds("RAMQ TREA 8703 1412"), [HEALTH_ID])
        self.assertEqual(kinds("passport ZZ123456"), [PASSPORT])
        self.assertEqual(kinds("ZZ123456"), [])
        self.assertEqual(kinds('name="Avery Tremblay"'), [NAME])

    def test_redact_masks_everything(self):
        line = 'DEBUG payload={"sin":"046 454 286","email":"p.sharma@example.org","dob":"1990-01-02","phone":"613-555-0101"}'
        out = redact(line, AS_OF)
        for raw in ("046 454 286", "p.sharma@", "1990-01-02", "613-555-0101"):
            self.assertNotIn(raw, out)
        self.assertIn("***-***-286", out)


class TestRegister(unittest.TestCase):
    def test_periods(self):
        self.assertEqual(parse_period("7y").add_to(date(2018, 12, 31)), date(2025, 12, 31))
        self.assertEqual(parse_period("90d").add_to(date(2026, 3, 2)), date(2026, 5, 31))
        self.assertEqual(Period(12, "m").add_to(date(2024, 2, 29)), date(2025, 2, 28))
        self.assertIsNone(parse_period("indefinite"))
        with self.assertRaises(ValueError):
            parse_period("seven years")

    def test_date_from_path(self):
        self.assertEqual(date_from_path("kyc/onboarding_2019Q2.csv"), date(2019, 6, 30))
        self.assertEqual(date_from_path("app_logs/api-2026-03-02.log"), date(2026, 3, 2))
        self.assertEqual(date_from_path("support/export_2026-10.json"), date(2026, 10, 31))
        self.assertEqual(date_from_path("archive/payroll_2018.zip!dec.csv"), date(2018, 12, 31))
        self.assertIsNone(date_from_path("marketing/subscribers.csv"))

    def test_load_register_flags_problems(self):
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "reg.json"
            p.write_text(json.dumps({"locations": [
                {"id": "A", "path": "a/*", "purpose": "x", "owner": "", "allowed": ["EMAIL", "SHOE_SIZE"], "retain": "2y"},
                {"id": "B", "path": "a/b*", "purpose": "y", "owner": "o", "retain": "soon"}]}))
            rules = load_register(p)
        self.assertIn("no accountable owner", rules[0].problems)
        self.assertTrue(any("SHOE_SIZE" in x for x in rules[0].problems))
        self.assertTrue(any("not like" in x for x in rules[1].problems))
        self.assertEqual(match_rule(rules, "a/b.csv").id, "A")            # first match wins

    def test_archive_member_matches_container_glob(self):
        r = Rule("ARC", "archive/payroll_*")
        self.assertTrue(r.matches("archive/payroll_2018.zip!inner/file.csv"))


class TestExtract(unittest.TestCase):
    def test_csv_and_json_records(self):
        cols, recs = parse_csv("name,sin\nAvery Tremblay,046454286\n\n")
        self.assertEqual(cols, ["name", "sin"])
        self.assertEqual(len(recs), 1)
        self.assertEqual(recs[0].get("SIN"), "046454286")
        recs = parse_json(json.dumps({"meta": 1, "rows": [{"a": {"email": "x@example.com"}}, {"a": 2}]}))
        self.assertEqual(len(recs), 2)
        self.assertEqual(recs[0].fields[0].label, "email")
        self.assertEqual(len(parse_json('{"a":1}\n{"a":2}\n')), 2)        # JSON Lines

    def test_gzip_zip_and_encrypted_member(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "a.log.gz").write_bytes(gzip.compress(b"SIN: 046 454 286\n"))
            buf = io.BytesIO()
            with zipfile.ZipFile(buf, "w") as z:
                z.writestr("inner.csv", "email\np.sharma@example.org\n")
            (root / "b.zip").write_bytes(buf.getvalue())
            data = bytearray(buf.getvalue())
            data[6] |= 1                                                   # local header flag
            data[data.find(b"PK\x01\x02") + 8] |= 1                       # central directory flag
            (root / "c.zip").write_bytes(bytes(data))
            res = Extractor(root).run()
        paths = {d.path for d in res.documents}
        self.assertIn("a.log", paths)
        self.assertIn("b.zip!inner.csv", paths)
        self.assertEqual([g.path for g in res.gaps], ["c.zip!inner.csv"])


class TestSampleScan(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.rules = load_register(SAMPLE / "data_register.json")
        cls.result = scan(SAMPLE / "fileshare", AS_OF, cls.rules)
        cls.by_type = {}
        for f in cls.result.findings:
            cls.by_type.setdefault(f.type, set()).add(f.path)

    def test_identity_kits_only_where_not_allowed(self):
        kits = self.by_type["IDENTITY_KIT"]
        self.assertEqual(kits, {"kyc/onboarding_2019Q2.csv", "legacy/crm_dump_2014.xlsx",
                                "support/ticket_export_2026-10.json"})
        self.assertNotIn("hr/employees_current.csv", kits)                # HR purpose covers ID + name + DOB

    def test_out_of_purpose_sin(self):
        sin_paths = {f.path for f in self.result.findings if f.type == "OUT_OF_PURPOSE" and f.kinds == [SIN]}
        self.assertEqual(sin_paths, {"kyc/onboarding_2019Q2.csv", "support/ticket_export_2026-10.json",
                                     "app_logs/onboarding-api.log"})

    def test_retention_row_and_location_level(self):
        locs = {l.path: l for l in self.result.locations}
        self.assertEqual(locs["hr/terminated_employees_2017.csv"].rows_expired, 5)
        self.assertEqual(locs["kyc/onboarding_2019Q2.csv"].rows_expired, 4)
        self.assertEqual(locs["kyc/onboarding_2019Q2.csv"].rows_held, 2)
        self.assertTrue(locs["archive/payroll_2018.zip!payroll_2018-12.csv"].retention.startswith("EXPIRED 2025-12-31"))
        self.assertIn("app_logs/onboarding-api-2026-03-02.log", self.by_type["RETENTION_EXCEEDED"])

    def test_minors_reidentification_unmapped_and_register(self):
        self.assertEqual(self.by_type["MINORS_DATA"], {"marketing/contest_entries_2026.csv"})
        self.assertEqual(self.by_type["REIDENTIFICATION_RISK"], {"analytics/member_extract_deidentified_2026Q3.csv"})
        self.assertEqual(self.by_type["UNMAPPED_LOCATION"], {"legacy/crm_dump_2014.xlsx"})
        self.assertEqual(self.by_type["REGISTER_INCOMPLETE"], {"shared/*"})
        self.assertEqual(self.by_type["REGISTER_NO_RETENTION"], {"marketing/newsletter*"})
        self.assertEqual(self.by_type["REGISTER_UNUSED"], {"tokenization/*"})
        self.assertEqual(self.by_type["COVERAGE_GAP"], {"archive/payroll_2018.zip!t4_slips_2018.csv"})

    def test_bait_file_is_clean(self):
        bait = [l for l in self.result.locations if l.path.startswith("bait/")]
        self.assertEqual(len(bait), 1)
        self.assertEqual(bait[0].kinds, [])

    def test_reports_never_contain_raw_values(self):
        raw_sins = set()
        for p in (SAMPLE / "fileshare").rglob("*.csv"):
            for line in p.read_text(encoding="utf-8").splitlines():
                for cell in line.split(","):
                    digits = cell.replace(" ", "")
                    if len(digits) == 9 and digits.isdigit() and digits.startswith("0"):
                        raw_sins.add(cell)
        self.assertTrue(raw_sins)
        blob = markdown_report(self.result) + json_report(self.result) + inventory_csv(self.result) + \
            findings_csv(self.result)
        for s in raw_sins:
            self.assertNotIn(s, blob)
            self.assertNotIn(s.replace(" ", ""), blob)
        self.assertNotIn("avery.tremblay@example.com", blob)


class TestCli(unittest.TestCase):
    def test_scan_writes_private_reports_and_gate(self):
        with tempfile.TemporaryDirectory() as td:
            out = Path(td) / "out"
            with redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()) as err:
                code = main(["scan", str(SAMPLE / "fileshare"), "--register", str(SAMPLE / "data_register.json"),
                             "--as-of", "2026-11-15", "--out", str(out), "--fail-on", "critical"])
            self.assertEqual(code, 2)
            self.assertIn("Authorised use only", err.getvalue())
            for name in ("report.md", "report.json", "inventory.csv", "findings.csv", "console.txt"):
                self.assertTrue((out / name).exists())
                if os.name == "posix":
                    self.assertEqual(stat.S_IMODE((out / name).stat().st_mode), 0o600)

    def test_missing_path(self):
        with redirect_stderr(io.StringIO()):
            self.assertEqual(main(["scan", "/no/such/path", "--quiet"]), 1)


if __name__ == "__main__":
    unittest.main()
