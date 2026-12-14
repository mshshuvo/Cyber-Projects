"""Unit tests. Run from the project folder: python -m unittest"""
import contextlib
import csv
import io
import json
import tempfile
import unittest
from datetime import date
from pathlib import Path

from finding_builder import parser as ps
from finding_builder import portfolio as pfm
from finding_builder import quality as q
from finding_builder import rating as rt
from finding_builder import report
from finding_builder.cli import main
from finding_builder.models import Engagement, Finding, PriorFinding

PROJECT = Path(__file__).resolve().parents[1]
AS_OF = date(2026, 12, 11)
RUBRIC = rt.load_rubric(None)

GOOD_ATTRS = {
    "condition": "We sampled 25 leavers. 4 of 25 VPN accounts were still active after 12 days.",
    "criteria": "The Access Standard ACS-04 s. 3.2 requires removal within 1 business day.",
    "cause": "HR emails the leaver report weekly and there is no reconciliation with the VPN group.",
    "effect": "A former employee could reach internal systems and customer data from the internet.",
    "recommendation": "Automate VPN removal from the HR leaver event and reconcile the VPN group "
                      "weekly.",
}


def finding(fields=None, attrs=None, fid="F-01", title="Leavers keep VPN access") -> Finding:
    base = {"control": "ISO27001:A.5.18", "type": "operating", "data": "confidential",
            "evidence": "WP-1", "owner": "Director, ITSM", "due": "2027-02-01"}
    f = Finding(fid, title, fields={**base, **(fields or {})})
    f.attrs = {**GOOD_ATTRS, **(attrs or {})}
    return f


def codes(f: Finding) -> set[str]:
    return {i.code for i in f.issues}


def run_one(f: Finding, prior=None) -> Finding:
    pfm.build(Engagement("E", {}, [f]), RUBRIC, AS_OF, prior)
    return f


class TestSentences(unittest.TestCase):
    def test_split_keeps_abbreviations_and_section_numbers(self):
        text = ("Discussed with J. Morales on Friday. ACS-04 s. 3.2 requires removal, e.g. via "
                "the HR feed. Mr. Novak agreed. It closed in 2026. 4 of 25 failed.")
        self.assertEqual(ps.split_sentences(text), [
            "Discussed with J. Morales on Friday.",
            "ACS-04 s. 3.2 requires removal, e.g. via the HR feed.",
            "Mr. Novak agreed.", "It closed in 2026.", "4 of 25 failed."])

    def test_classifies_each_attribute(self):
        cases = {
            "4 of 25 (16%) accounts were still active.": "condition",
            "The Access Standard ACS-04 section 3.2 requires removal within one day.": "criteria",
            "This happened because there is no reconciliation of the HR list.": "cause",
            "A former employee could reach customer data from the internet.": "effect",
            "Management should automate removal from the HR feed.": "recommendation",
            "Discussed with the IAM lead on 14 November.": "context",
            "Thanks everyone.": "unclassified",
        }
        for text, expected in cases.items():
            with self.subTest(text=text):
                self.assertEqual(ps.classify(text)[0], expected)

    def test_third_person_recommends_is_criteria_not_recommendation(self):
        self.assertNotEqual(ps.classify("NIST SP 800-63B-4 recommends against forced changes.")[0],
                            "recommendation")


class TestParser(unittest.TestCase):
    NOTES = """# Engagement: Test Audit
period: 2026-01-01 to 2026-03-31
as_of: 2026-04-15

## F-01 Leavers keep access
control: ISO27001:A.5.18; NIST-CSF:PR.AA-05
data: confidential
We sampled 25 leavers. 4 of 25 accounts were still active.
The standard ACS-04 s. 3.2 requires removal within one day.
Cause: HR sends the list by email
and nobody reconciles it.
Management should automate removal.

## F-02: Second finding
- 2 of 10 reviews were missing.
"""

    def test_parses_header_metadata_labels_and_prose(self):
        eng = ps.parse_text(self.NOTES)
        self.assertEqual(eng.name, "Test Audit")
        self.assertEqual(eng.fields["as_of"], "2026-04-15")
        self.assertEqual([f.id for f in eng.findings], ["F-01", "F-02"])
        f = eng.findings[0]
        self.assertEqual(f.controls, ["ISO27001:A.5.18", "NIST-CSF:PR.AA-05"])
        self.assertEqual(f.get("data"), "confidential")
        self.assertIn("4 of 25", f.attrs["condition"])
        self.assertIn("ACS-04", f.attrs["criteria"])
        # A labelled paragraph continues over line breaks and is kept as one sentence.
        self.assertEqual(f.attrs["cause"], "HR sends the list by email and nobody reconciles it.")
        self.assertTrue(all(s.source == "labelled" for s in f.sentences if s.attribute == "cause"))
        self.assertEqual(f.attrs["recommendation"], "Management should automate removal.")
        self.assertEqual(eng.findings[1].title, "Second finding")
        self.assertIn("2 of 10", eng.findings[1].attrs["condition"])

    def test_duplicate_ids_across_files_rejected(self):
        with tempfile.TemporaryDirectory() as d:
            for name in ("a.md", "b.md"):
                Path(d, name).write_text("## F-01 Same\n4 of 5 failed.\n")
            with self.assertRaises(ValueError):
                ps.parse_paths([Path(d)])

    def test_sample_notes_parse_into_eight_complete_structures(self):
        eng = ps.parse_paths([PROJECT / "sample_data" / "notes"])
        self.assertEqual(len(eng.findings), 8)
        self.assertTrue(eng.name.startswith("Harbourline Payments"))


class TestRating(unittest.TestCase):
    def test_exception_rate(self):
        self.assertAlmostEqual(rt.exception_rate("4 of 25 failed"), 0.16)
        self.assertAlmostEqual(rt.exception_rate("17.5% were old"), 0.175)
        self.assertIsNone(rt.exception_rate("some failed"))
        self.assertIsNone(rt.exception_rate("30 of 2 is nonsense"))

    def test_operating_failure_rated_from_facts(self):
        f = finding({"exposure": "internet"})       # confidential 3; 16% -> 3, +1 internet
        r = rt.rate(f, RUBRIC)
        self.assertEqual((r.impact, r.likelihood, r.score, r.computed), (3, 4, 12, "High"))
        self.assertTrue(any("16%" in x for x in r.factors))

    def test_impact_modifiers_and_cap(self):
        f = finding({"data": "cardholder", "key_control": "yes", "regulatory": "PCI DSS 7.2.4"})
        self.assertEqual(rt.rate(f, RUBRIC).impact, 5)

    def test_design_gap_and_compensating_control(self):
        self.assertEqual(rt.rate(finding({"type": "design"}), RUBRIC).likelihood, 4)
        f = finding({"compensating": "session recording"})
        self.assertEqual(rt.rate(f, RUBRIC).likelihood, 2)

    def test_unquantified_condition_assumes_likelihood(self):
        f = finding(attrs={"condition": "Several accounts were active."})
        r = rt.rate(f, RUBRIC)
        self.assertEqual(r.likelihood, 3)
        self.assertTrue(any("assumed" in x for x in r.factors))

    def test_observation_is_low_and_ofi(self):
        r = rt.rate(finding({"type": "observation", "data": "restricted"}), RUBRIC)
        self.assertEqual((r.final, r.iso_class), ("Low", "OFI"))

    def test_downgrade_without_rationale_is_held(self):
        r = rt.rate(finding({"exposure": "internet", "proposed_rating": "Medium"}), RUBRIC)
        self.assertEqual((r.override, r.final), ("UNJUSTIFIED", "High"))

    def test_downgrade_with_rationale_is_accepted(self):
        why = "Membership did not change during the gap, verified against the change logs in WP-10."
        r = rt.rate(finding({"exposure": "internet", "proposed_rating": "Medium",
                             "rating_rationale": why}), RUBRIC)
        self.assertEqual((r.override, r.final), ("ACCEPTED", "Medium"))

    def test_two_band_move_needs_named_approver(self):
        why = "A long and detailed explanation of why the rating should be lower than the rubric."
        fields = {"exposure": "internet", "proposed_rating": "Low", "rating_rationale": why}
        self.assertEqual(rt.rate(finding(fields), RUBRIC).override, "NEEDS_APPROVAL")
        fields["override_approved_by"] = "Chief Audit Executive"
        r = rt.rate(finding(fields), RUBRIC)
        self.assertEqual((r.override, r.final), ("ACCEPTED", "Low"))

    def test_iso_major_for_high_failure_rate(self):
        f = finding(attrs={"condition": "2 of 4 reviews were not performed."})
        self.assertEqual(rt.rate(f, RUBRIC).iso_class, "MAJOR_NC")
        self.assertEqual(rt.rate(finding(), RUBRIC).iso_class, "MINOR_NC")

    def test_custom_rubric(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d, "r.json")
            p.write_text(json.dumps({"sla_days": {"Critical": 14, "High": 30, "Medium": 90,
                                                  "Low": 180}}))
            self.assertEqual(rt.load_rubric(p)["sla_days"]["Critical"], 14)
            p.write_text(json.dumps({"colour": "red"}))
            with self.assertRaises(ValueError):
                rt.load_rubric(p)


class TestQuality(unittest.TestCase):
    def test_well_drafted_finding_is_ready(self):
        f = run_one(finding())
        self.assertEqual(f.status, "READY", [i.message for i in f.issues])

    def test_weak_drafting_is_caught(self):
        f = run_one(finding(attrs={
            "condition": "Some exceptions appear to have not been re-approved. Mr. Novak forgot.",
            "criteria": "",
            "cause": "Human error.",
            "effect": "Non-compliance with policy.",
            "recommendation": "Ensure exceptions are reviewed."}))
        expected = {"Q01_MISSING", "Q02_UNQUANTIFIED", "Q02_VAGUE", "Q03_HEDGED", "Q05_SYMPTOM",
                    "Q06_GENERIC_EFFECT", "Q07_SOFT_REC", "Q08_PERSONAL"}
        self.assertTrue(expected <= codes(f), expected - codes(f))
        self.assertEqual(f.status, "INCOMPLETE")

    def test_best_practice_is_not_a_criterion(self):
        f = run_one(finding(attrs={"criteria": "Industry best practice is to remove access fast."}))
        self.assertIn("Q04_BEST_PRACTICE", codes(f))

    def test_observation_may_omit_criteria(self):
        f = run_one(finding({"type": "observation"}, attrs={"criteria": ""}))
        missing = [i for i in f.issues if i.code == "Q01_MISSING"]
        self.assertEqual([i.severity for i in missing], ["warn"])

    def test_governance_checks(self):
        f = run_one(finding({"evidence": "", "owner": "", "due": ""}))
        self.assertTrue({"G01_NO_EVIDENCE", "G03_NO_OWNER", "G04_NO_DUE"} <= codes(f))
        self.assertIn("G05_DUE_PAST", codes(run_one(finding({"due": "2026-01-01"}))))
        self.assertIn("G04_BAD_DATE", codes(run_one(finding({"due": "31/03/2027"}))))
        self.assertIn("G07_DISAGREED", codes(run_one(finding({"response": "Disagree."}))))

    def test_due_date_beyond_sla_for_final_rating(self):
        f = run_one(finding({"exposure": "internet", "due": "2027-06-30"}))   # High: 60 days
        self.assertIn("G06_BEYOND_SLA", codes(f))
        f = run_one(finding({"exposure": "internet", "due": "2027-01-31"}))
        self.assertNotIn("G06_BEYOND_SLA", codes(f))

    def test_overlap(self):
        self.assertGreater(q.overlap("VPN accounts not removed", "VPN accounts were not removed"),
                           0.9)
        self.assertEqual(q.overlap("", "anything"), 0.0)


class TestPortfolio(unittest.TestCase):
    PRIOR = [PriorFinding("P-3", "2025", "Terminated users retain remote VPN access",
                          "ISO27001:A.5.18", "VPN access removed manually from emailed HR list",
                          "High", "closed", "2025-11-28"),
             PriorFinding("P-7", "2025", "MFA not enforced on legacy webmail", "ISO27001:A.8.5",
                          "Webmail does not support modern authentication", "High", "open", "")]

    def test_repeat_detected_and_raises_likelihood(self):
        f = run_one(finding(title="Leavers keep VPN access after termination"), self.PRIOR)
        self.assertEqual((f.repeat_of, f.repeat_status), ("P-3", "RECURRED_AFTER_CLOSURE"))
        self.assertIn("R03_RECURRED", codes(f))
        self.assertTrue(any("repeat" in x for x in f.rating.factors))

    def test_unrelated_finding_on_same_control_is_not_a_repeat(self):
        f = run_one(finding({"control": "ISO27001:A.8.5"}, title="MFA exceptions not re-approved",
                            attrs={"cause": "The exception register has no review owner."}),
                    self.PRIOR)
        self.assertEqual(f.repeat_of, "")

    def test_each_prior_matches_at_most_one_finding(self):
        a = finding(fid="F-01", title="Leavers keep VPN access after termination")
        b = finding(fid="F-02", title="Leavers retain VPN access")
        pfm.build(Engagement("E", {}, [a, b]), RUBRIC, AS_OF, self.PRIOR)
        self.assertEqual(sorted(x.repeat_of for x in (a, b)), ["", "P-3"])

    def test_themes_systemic_inconsistency_and_opinion(self):
        why = "Membership did not change during the gap, verified against the change logs in WP-10."
        fs = [finding(fid=f"F-0{i}", title=f"Issue {i}") for i in range(1, 4)]
        fs[0].fields.update(exposure="internet", proposed_rating="Medium", rating_rationale=why)
        fs[1].fields.update(exposure="internet")
        pf = pfm.build(Engagement("E", {}, fs), RUBRIC, AS_OF)
        self.assertIn("Monitoring and reconciliation", pf.themes)
        self.assertEqual(pf.systemic[0]["control"], "ISO27001:A.5.18")
        self.assertEqual(pf.inconsistent[0]["findings"], {"F-01": "Medium", "F-02": "High"})
        self.assertEqual(pf.opinion, "Some improvement needed")

    def test_opinion_rules(self):
        self.assertEqual(pfm.opinion_for(["Critical"]), "Unsatisfactory")
        self.assertEqual(pfm.opinion_for(["High", "High"]), "Major improvement needed")
        self.assertEqual(pfm.opinion_for(["Medium"] * 3), "Some improvement needed")
        self.assertEqual(pfm.opinion_for(["Low", "Medium"]), "Effective")

    def test_load_prior_requires_columns(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d, "p.csv")
            p.write_text("id,title\nX,Y\n")
            with self.assertRaises(ValueError):
                pfm.load_prior(p)


class TestEndToEnd(unittest.TestCase):
    def run_cli(self, *args):
        out = io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(io.StringIO()):
            code = main(list(args))
        return code, out.getvalue()

    def test_sample_build_and_register_round_trip(self):
        notes = str(PROJECT / "sample_data" / "notes")
        prior = str(PROJECT / "sample_data" / "prior_register.csv")
        with tempfile.TemporaryDirectory() as d:
            code, out = self.run_cli("build", notes, "--prior", prior, "--out", d)
            self.assertEqual(code, 0)
            self.assertIn("Overall opinion: Unsatisfactory", out)
            self.assertIn("Proposed ratings alone would give: Major improvement needed", out)
            data = json.loads(Path(d, "findings.json").read_text())
            by_id = {f["id"]: f for f in data["findings"]}
            self.assertEqual(by_id["F-01"]["repeat_of"], "IAM-2025-03")
            self.assertEqual(by_id["F-01"]["rating"]["override"], "UNJUSTIFIED")
            self.assertEqual(by_id["F-03"]["rating"]["final"], "Critical")
            self.assertEqual(by_id["F-04"]["status"], "INCOMPLETE")
            self.assertEqual(by_id["F-08"]["rating"]["iso_class"], "OFI")
            self.assertIn("## F-03 Shared administrator account", Path(d, "report.md").read_text())
            # This cycle's register is valid input for next cycle's repeat check.
            with Path(d, "register.csv").open(newline="") as fh:
                rows = list(csv.DictReader(fh))
            self.assertEqual(len(rows), 8)
            self.assertEqual(len(pfm.load_prior(Path(d, "register.csv"))), 8)
            code, _ = self.run_cli("build", notes, "--strict")
            self.assertEqual(code, 2)

    def test_rubric_and_errors(self):
        code, out = self.run_cli("rubric")
        self.assertEqual(code, 0)
        self.assertIn("Score = impact x likelihood", out)
        self.assertEqual(self.run_cli("build", "/no/such/notes.md")[0], 1)

    def test_markdown_lists_rating_basis(self):
        pf = pfm.build(Engagement("E", {}, [finding()]), RUBRIC, AS_OF)
        md = report.markdown(pf)
        self.assertIn("exception rate 16%", md)
        self.assertIn("## Rating method", md)


if __name__ == "__main__":
    unittest.main()
