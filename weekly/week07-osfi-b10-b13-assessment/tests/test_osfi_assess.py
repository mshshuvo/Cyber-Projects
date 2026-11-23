"""Unit tests for the OSFI B-10 / B-13 self-assessment toolkit. Run from the project folder:

    python -m unittest -v

All providers and incidents are fictional.
"""
from __future__ import annotations

import csv
import io
import json
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from datetime import date, datetime, timedelta
from pathlib import Path

from osfi_assess.catalog import BY_ID, QUESTIONS, REQUIRED_PROVISIONS
from osfi_assess.cli import main
from osfi_assess.engine import assess, build_plan
from osfi_assess.incidents import check_incidents
from osfi_assess.models import (Finding, Incident, InputError, Response, Subcontractor, ThirdParty, load_register,
                                load_responses, months_between)
from osfi_assess.report import action_plan_csv, json_report, markdown_report, questionnaire_template
from osfi_assess.scoring import gap_severity, roll_up, score_questionnaire
from osfi_assess.thirdparty import analyse_register, concentration, criticality

HERE = Path(__file__).resolve().parents[1]
SAMPLE = HERE / "sample_data"
AS_OF = date(2026, 11, 22)
RECENT = date(2026, 6, 1)


def tp(**kw) -> ThirdParty:
    """A well-managed Critical arrangement; override fields to create exceptions."""
    base = dict(id="TP-X", name="Example Provider", service="Core service", owner="Owner",
                supports_critical_operation=True, severity=5, substitutability=4, exit_impact=4,
                data_sensitivity="restricted", hosting_provider="Example Cloud", country="CA", cloud=True,
                key_management="customer", portability_assessed=True, subcontractors=[],
                written_agreement=True, provisions=frozenset(range(1, 15)), audit_rights=True,
                incident_notice_hours=4, contract_end=date(2029, 1, 1), last_risk_assessment=RECENT,
                last_due_diligence=RECENT, last_assurance_report=RECENT, bcp_tested=RECENT, exit_plan="tested",
                exit_plan_reviewed=RECENT, financial_health="strong", encryption_at_rest=True)
    base.update(kw)
    return ThirdParty(**base)


def codes(t: ThirdParty) -> set[str]:
    arrs, _ = analyse_register([t], AS_OF)
    return {f.code for f in arrs[0].findings}


class TieringTests(unittest.TestCase):
    def test_tiers_follow_the_four_factors(self):
        self.assertEqual(criticality(tp())[1], "Critical")
        self.assertEqual(criticality(tp(severity=4, substitutability=4, exit_impact=3))[1], "Critical")  # 11 + crit op
        self.assertEqual(criticality(tp(supports_critical_operation=False, severity=4, substitutability=3,
                                        exit_impact=3))[1], "High")
        self.assertEqual(criticality(tp(supports_critical_operation=True, severity=1, substitutability=1,
                                        exit_impact=1))[1], "High")    # critical operation floor
        self.assertEqual(criticality(tp(supports_critical_operation=False, severity=2, substitutability=2,
                                        exit_impact=2))[1], "Medium")
        self.assertEqual(criticality(tp(supports_critical_operation=False, severity=1, substitutability=1,
                                        exit_impact=1, data_sensitivity="none"))[1], "Low")

    def test_restricted_data_lifts_low_to_medium(self):
        pts, tier, basis = criticality(tp(supports_critical_operation=False, severity=1, substitutability=1,
                                          exit_impact=1, data_sensitivity="restricted"))
        self.assertEqual((pts, tier), (3, "Medium"))
        self.assertIn("restricted data", basis)

    def test_downward_override_needs_rationale(self):
        arrs, _ = analyse_register([tp(tier_override="Low")], AS_OF)
        self.assertEqual(arrs[0].tier, "Critical")      # override ignored
        self.assertIn("TIER_OVERRIDE_UNJUSTIFIED", {f.code for f in arrs[0].findings})
        arrs, _ = analyse_register([tp(tier_override="Medium", override_rationale="Approved by CRO 2026-05")], AS_OF)
        self.assertEqual(arrs[0].tier, "Medium")
        self.assertNotIn("TIER_OVERRIDE_UNJUSTIFIED", {f.code for f in arrs[0].findings})

    def test_upward_override_always_applies(self):
        arrs, _ = analyse_register([tp(supports_critical_operation=False, severity=1, substitutability=1,
                                       exit_impact=1, data_sensitivity="none", tier_override="High")], AS_OF)
        self.assertEqual(arrs[0].tier, "High")


class ArrangementTests(unittest.TestCase):
    def test_clean_critical_arrangement_has_no_findings(self):
        self.assertEqual(codes(tp()), set())

    def test_provisions_scale_with_tier(self):
        self.assertIn("PROVISIONS_MISSING", codes(tp(provisions=frozenset(range(1, 14)))))  # Critical needs 14
        low = tp(supports_critical_operation=False, severity=1, substitutability=1, exit_impact=1,
                 data_sensitivity="none", provisions=REQUIRED_PROVISIONS["Low"])
        self.assertNotIn("PROVISIONS_MISSING", codes(low))

    def test_no_written_agreement_is_critical_for_material(self):
        arrs, _ = analyse_register([tp(written_agreement=False)], AS_OF)
        f = [f for f in arrs[0].findings if f.code == "NO_WRITTEN_AGREEMENT"][0]
        self.assertEqual(f.severity, "Critical")

    def test_vendor_notice_must_fit_inside_osfi_24h(self):
        self.assertIn("VENDOR_SLA_OVER_24H", codes(tp(incident_notice_hours=72)))
        self.assertIn("VENDOR_SLA_OVER_24H", codes(tp(incident_notice_hours=None)))
        self.assertNotIn("VENDOR_SLA_OVER_24H", codes(tp(incident_notice_hours=24)))

    def test_stale_activities(self):
        old = date(2025, 1, 1)
        c = codes(tp(last_risk_assessment=old, last_due_diligence=None, bcp_tested=old,
                     last_assurance_report=old))
        self.assertTrue({"RISK_ASSESSMENT_STALE", "DUE_DILIGENCE_STALE", "BCP_NOT_TESTED",
                         "ASSURANCE_STALE"} <= c)

    def test_exit_plans(self):
        self.assertIn("EXIT_PLAN_MISSING", codes(tp(exit_plan="none")))
        self.assertIn("EXIT_PLAN_UNTESTED", codes(tp(exit_plan="documented")))
        self.assertIn("EXIT_PLAN_UNTESTED", codes(tp(exit_plan_reviewed=date(2023, 1, 1))))

    def test_expired_contract_and_audit_rights(self):
        c = codes(tp(contract_end=date(2026, 9, 30), audit_rights=False))
        self.assertTrue({"CONTRACT_EXPIRED", "NO_AUDIT_RIGHTS"} <= c)

    def test_subcontractors_data_and_cloud(self):
        c = codes(tp(subcontractors=[Subcontractor("Sub A", True), Subcontractor("Sub B", False)],
                     encryption_at_rest=False, key_management="provider", portability_assessed=False))
        self.assertTrue({"SUBCONTRACTOR_UNASSESSED", "DATA_SECURITY_GAP", "CLOUD_KEYS_PROVIDER",
                         "CLOUD_PORTABILITY"} <= c)

    def test_weak_financial_health_and_missing_owner(self):
        c = codes(tp(financial_health="weak", owner=""))
        self.assertTrue({"FINANCIAL_HEALTH_WEAK", "REGISTER_INCOMPLETE"} <= c)


class ConcentrationTests(unittest.TestCase):
    def _arrs(self, specs):
        return analyse_register([tp(id=f"TP-{i}", **s) for i, s in enumerate(specs)], AS_OF)[0]

    def test_direct_provider_concentration(self):
        out = concentration(self._arrs([{"hosting_provider": "Cloud A"}] * 3))
        self.assertEqual([f.code for f in out], ["CONCENTRATION_PROVIDER"])

    def test_hidden_fourth_party_concentration(self):
        sub = [Subcontractor("Hoster Z", True)]
        out = concentration(self._arrs([{"hosting_provider": "Hoster Z"}, {"subcontractors": sub},
                                        {"subcontractors": sub}]))
        self.assertIn("CONCENTRATION_FOURTH_PARTY", [f.code for f in out])

    def test_low_tier_arrangements_do_not_count(self):
        low = {"supports_critical_operation": False, "severity": 1, "substitutability": 1, "exit_impact": 1,
               "data_sensitivity": "none", "hosting_provider": "Cloud A"}
        self.assertEqual(concentration(self._arrs([low] * 5)), [])

    def test_geographic_concentration(self):
        out = concentration(self._arrs([{"country": "US", "hosting_provider": f"H{i}"} for i in range(2)]))
        self.assertEqual([f.code for f in out], ["CONCENTRATION_GEOGRAPHY"])


class IncidentTests(unittest.TestCase):
    T0 = datetime(2026, 6, 1, 9, 0)

    def inc(self, **kw) -> Incident:
        base = dict(id="INC-1", title="", third_party_id="TP-X", occurred_at=self.T0,
                    vendor_notified_at=self.T0 + timedelta(hours=2), reportable=True,
                    determined_at=self.T0 + timedelta(hours=4), reported_to_osfi_at=self.T0 + timedelta(hours=10))
        base.update(kw)
        return Incident(**base)

    def run_codes(self, inc):
        return [f.code for f in check_incidents([inc], [tp()])]

    def test_timely_incident_is_clean(self):
        self.assertEqual(self.run_codes(self.inc()), [])

    def test_osfi_late_and_not_reported(self):
        self.assertIn("OSFI_REPORT_LATE", self.run_codes(self.inc(reported_to_osfi_at=self.T0 + timedelta(hours=30))))
        self.assertIn("OSFI_NOT_REPORTED", self.run_codes(self.inc(reported_to_osfi_at=None)))

    def test_clock_runs_from_determination(self):
        # 40h after occurrence but only 20h after determination: on time.
        inc = self.inc(determined_at=self.T0 + timedelta(hours=20), reported_to_osfi_at=self.T0 + timedelta(hours=40))
        self.assertNotIn("OSFI_REPORT_LATE", self.run_codes(inc))

    def test_vendor_breach_of_contract(self):
        self.assertIn("VENDOR_NOTICE_LATE", self.run_codes(self.inc(vendor_notified_at=self.T0 + timedelta(hours=5))))

    def test_unregistered_provider_and_slow_determination(self):
        c = self.run_codes(self.inc(third_party_id="TP-UNKNOWN", determined_at=self.T0 + timedelta(hours=100),
                                    reported_to_osfi_at=self.T0 + timedelta(hours=110)))
        self.assertIn("UNREGISTERED_THIRD_PARTY", c)
        self.assertIn("SLOW_DETERMINATION", c)

    def test_non_reportable_skips_osfi_checks(self):
        self.assertEqual(self.run_codes(self.inc(reportable=False, reported_to_osfi_at=None)), [])


class ScoringTests(unittest.TestCase):
    def full(self, rating=3, **kw) -> dict[str, Response]:
        return {q.id: Response(q.id, rating, "evidence ref", "Owner", RECENT, "") for q in QUESTIONS} | kw

    def result(self, results, qid):
        return next(r for r in results if r.q.id == qid)

    def test_all_established_with_evidence_has_no_gaps(self):
        results, findings = score_questionnaire(self.full(), [], AS_OF)
        self.assertEqual(findings, [])
        self.assertEqual(roll_up(results, lambda r: "all")["all"].validated_pct, 75.0)

    def test_no_evidence_caps_rating(self):
        resp = self.full(**{"B13-07": Response("B13-07", 4, "", "Owner")})
        results, findings = score_questionnaire(resp, [], AS_OF)
        r = self.result(results, "B13-07")
        self.assertEqual((r.self_rating, r.validated), (4, 2))
        self.assertEqual(findings[0].code, "UNSUPPORTED_RATING")

    def test_untested_control_caps_rating(self):
        resp = self.full(**{"B13-18": Response("B13-18", 3, "Backup std", "Owner", date(2025, 1, 1))})
        results, _ = score_questionnaire(resp, [], AS_OF)
        self.assertEqual(self.result(results, "B13-18").validated, 2)
        # The same stale test date does not matter for a question that needs no testing.
        resp = self.full(**{"B13-01": Response("B13-01", 3, "Mandate", "Owner", date(2020, 1, 1))})
        results, _ = score_questionnaire(resp, [], AS_OF)
        self.assertEqual(self.result(results, "B13-01").validated, 3)

    def test_register_contradiction_caps_and_escalates(self):
        ev = [Finding("EXIT_PLAN_MISSING", "High", "TP-9", "", "", "", "", "register")]
        results, findings = score_questionnaire(self.full(), ev, AS_OF)
        r = self.result(results, "B10-13")
        self.assertEqual(r.validated, 2)
        f = next(f for f in findings if f.subject == "B10-13")
        self.assertEqual((f.code, f.severity), ("CONTRADICTED_RATING", "High"))   # weight 3 floor

    def test_na_and_missing(self):
        resp = self.full()
        resp["B13-08"] = Response("B13-08", None)
        del resp["B13-09"]
        results, findings = score_questionnaire(resp, [], AS_OF)
        self.assertIsNone(self.result(results, "B13-08").self_rating)
        self.assertEqual({f.code for f in findings}, {"NA_CORE_EXPECTATION", "NOT_ASSESSED"})

    def test_all_na_scope_has_no_percentage(self):
        resp = self.full(**{"B10-16": Response("B10-16", None, comment="none")})
        results, _ = score_questionnaire(resp, [], AS_OF)
        self.assertIsNone(roll_up(results, lambda r: r.q.area)["3 Special arrangements"].self_pct)

    def test_gap_severity(self):
        core, minor = BY_ID["B10-13"], BY_ID["B10-19"]
        self.assertEqual(gap_severity(core, 0, 3), "Critical")
        self.assertEqual(gap_severity(core, 1, 3), "High")
        self.assertEqual(gap_severity(core, 2, 3), "Medium")
        self.assertEqual(gap_severity(minor, 2, 3), "Low")
        self.assertIsNone(gap_severity(core, 3, 3))


class LoaderAndPlanTests(unittest.TestCase):
    def write(self, text: str) -> Path:
        d = Path(tempfile.mkdtemp())
        p = d / "in.csv"
        p.write_text(text, encoding="utf-8")
        return p

    def test_bad_rating_and_duplicates_rejected(self):
        with self.assertRaises(InputError):
            load_responses(self.write("question_id,rating\nB13-01,7\n"))
        with self.assertRaises(InputError):
            load_responses(self.write("question_id,rating\nB13-01,3\nB13-01,2\n"))
        self.assertIsNone(load_responses(self.write("question_id,rating\nB13-01,N/A\n"))["B13-01"].rating)

    def test_register_validation(self):
        head = "id,name,service,owner,supports_critical_operation,severity,substitutability,exit_impact,data_sensitivity"
        with self.assertRaises(InputError):
            load_register(self.write(head + ",provisions\nTP-1,A,S,O,Y,6,1,1,none,1\n"))     # severity 6
        with self.assertRaises(InputError):
            load_register(self.write(head + ",provisions\nTP-1,A,S,O,Y,3,1,1,none,1;15\n"))  # provision 15
        with self.assertRaises(InputError):
            load_register(self.write("id,name\nTP-1,A\n"))                                   # missing columns

    def test_months_between(self):
        self.assertEqual(months_between(date(2025, 11, 22), date(2026, 11, 22)), 12)
        self.assertEqual(months_between(date(2025, 11, 23), date(2026, 11, 22)), 11)

    def test_plan_priorities_and_due_dates(self):
        f = [Finding("OSFI_NOT_REPORTED", "Critical", "INC-1", "", "", "", "", "incidents"),
             Finding("CLOUD_PORTABILITY", "Medium", "TP-1", "", "", "", "Owner", "register")]
        plan = build_plan(f, AS_OF)
        self.assertEqual([(a.priority, a.due) for a in plan],
                         [("P1", AS_OF + timedelta(days=30)), ("P3", AS_OF + timedelta(days=180))])
        self.assertEqual(plan[0].owner, "Head of Incident Response")


class SampleAndCliTests(unittest.TestCase):
    ARGS = ["assess", "--responses", str(SAMPLE / "responses.csv"), "--register", str(SAMPLE / "third_parties.csv"),
            "--incidents", str(SAMPLE / "incidents.csv"), "--as-of", AS_OF.isoformat(), "--quiet"]

    def run_cli(self, args):
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            code = main(args)
        return code, out.getvalue(), err.getvalue()

    def test_sample_scenario(self):
        from osfi_assess.models import load_incidents
        a = assess(load_responses(SAMPLE / "responses.csv"), load_register(SAMPLE / "third_parties.csv"),
                   load_incidents(SAMPLE / "incidents.csv"), AS_OF)
        tiers = {x.tp.id: x.tier for x in a.arrangements}
        self.assertEqual(tiers["TP-01"], "Critical")
        self.assertEqual(tiers["TP-05"], "High")               # unjustified override to Medium is ignored
        found = {(f.code, f.subject) for f in a.findings}
        for expected in [("OSFI_NOT_REPORTED", "INC-2026-071"), ("CONCENTRATION_PROVIDER", "Nimbus Cloud"),
                         ("CONCENTRATION_FOURTH_PARTY", "Tessellate Hosting"), ("CONTRACT_EXPIRED", "TP-11"),
                         ("CONTRADICTED_RATING", "B10-13"), ("UNSUPPORTED_RATING", "B13-07")]:
            self.assertIn(expected, found)
        self.assertEqual([f for f in a.findings if f.subject == "TP-02"], [])   # the well-run arrangement
        g = a.scores(lambda r: r.q.guideline)
        self.assertLess(g["B-10"].validated_pct, g["B-10"].self_pct)
        self.assertEqual(len(a.actions), len(a.findings))
        json.loads(json_report(a))
        self.assertIn("## Action plan", markdown_report(a))
        self.assertEqual(len(list(csv.reader(io.StringIO(action_plan_csv(a))))), len(a.actions) + 1)

    def test_cli_writes_outputs_and_gates(self):
        with tempfile.TemporaryDirectory() as d:
            code, out, _ = self.run_cli(self.ARGS + ["--out", d])
            self.assertEqual(code, 0)
            self.assertIn("OSFI B-10 / B-13 self-assessment", out)
            for name in ("report.md", "report.json", "action_plan.csv", "console.txt"):
                self.assertTrue((Path(d) / name).exists())
        self.assertEqual(self.run_cli(self.ARGS + ["--fail-on", "critical"])[0], 2)

    def test_cli_input_error_and_template(self):
        code, _, err = self.run_cli(["assess", "--responses", "/nonexistent.csv", "--register", "/nonexistent.csv"])
        self.assertEqual(code, 1)
        self.assertIn("error:", err)
        code, out, _ = self.run_cli(["template"])
        self.assertEqual(code, 0)
        self.assertEqual(len(out.strip().splitlines()), len(QUESTIONS) + 1)
        self.assertEqual(out, questionnaire_template())


if __name__ == "__main__":
    unittest.main()
