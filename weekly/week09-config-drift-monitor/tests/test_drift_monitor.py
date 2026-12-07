"""Unit tests. Run from the project folder: python -m unittest"""
import contextlib
import io
import json
import os
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from fnmatch import fnmatch
from pathlib import Path

from drift_monitor import engine as en
from drift_monitor import report
from drift_monitor.cli import main
from drift_monitor.collector import Collector, effective_sshd, parse_proc_net, sshd_seconds
from drift_monitor.rules import HIGH, LOW, MEDIUM, REVIEW, STRONGER, WEAKER, judge
from drift_monitor.store import GENESIS, Record, Store, parse_time, verify

PROJECT = Path(__file__).resolve().parents[1]
T0 = datetime(2026, 11, 1, 6, tzinfo=timezone.utc)
KEY = b"k" * 32


def at(days: float) -> datetime:
    return T0 + timedelta(days=days)


def rec(days: float, settings: dict, coverage: dict | None = None, **meta) -> Record:
    return Record("h1", at(days), settings, coverage or {}, meta)


def change(**kw) -> en.Change:
    d = dict(id="C1", host="h1", key="sshd.x", expected="", start=at(1), end=at(2),
             status="closed", implementer="a", approver="b", revert_by=None, summary="")
    return en.Change(**{**d, **kw})


class TempCase(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.dir = Path(tmp.name)

    def write(self, rel: str, text: str) -> None:
        p = self.dir / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text)

    def run_cli(self, *args) -> tuple[int, str]:
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf), contextlib.redirect_stderr(buf):
            code = main([str(a) for a in args])
        return code, buf.getvalue()


class StoreTests(TempCase):
    def fill(self, key=None) -> Store:
        s = Store(self.dir)
        for n in range(3):
            s.append("baselines", rec(n, {"a.b": str(n)}), key)
        return s

    def test_chain_verifies_and_links(self):
        rs = self.fill().load("baselines", "h1")
        self.assertEqual(verify(rs), [])
        self.assertEqual(rs[0].prev, GENESIS)
        self.assertEqual(rs[1].prev, rs[0].digest)

    def test_edit_and_removal_detected(self):
        s = self.fill()
        rs = s.load("baselines", "h1")
        rs[1].settings["a.b"] = "edited"
        self.assertIn("digest", verify(rs)[0])
        rs = s.load("baselines", "h1")
        self.assertIn("chain broken", verify([rs[0], rs[2]])[0])

    def test_seal_detects_what_the_chain_cannot(self):
        rs = self.fill(KEY).load("baselines", "h1")
        self.assertEqual(verify(rs, KEY), [])
        rs[2].settings["a.b"] = "edited"
        rs[2].digest = rs[2].compute_digest()
        self.assertEqual(verify(rs), [])
        self.assertIn("invalid seal", verify(rs, KEY)[0])

    def test_unsealed_record_reported_when_key_given(self):
        self.assertIn("not sealed", verify(self.fill().load("baselines", "h1"), KEY)[0])

    def test_rejects_out_of_order_and_bad_host(self):
        s = self.fill()
        with self.assertRaises(ValueError):
            s.append("baselines", rec(1, {}))
        with self.assertRaises(ValueError):
            s.path("snapshots", "../etc")

    def test_history_is_owner_only(self):
        self.assertEqual(os.stat(self.fill().path("baselines", "h1")).st_mode & 0o077, 0)

    def test_parse_time_defaults_to_utc(self):
        self.assertEqual(parse_time("2026-11-01T06:00"), T0)
        self.assertEqual(parse_time("2026-11-01T01:00-05:00"), T0)


class SshdTests(unittest.TestCase):
    def resolve(self, files: dict[str, str]) -> dict[str, str]:
        return effective_sshd(lambda p: files[p],
                              lambda g: sorted(f for f in files if fnmatch("/" + f, g)))

    def test_first_value_wins_through_include(self):
        s = self.resolve({
            "etc/ssh/sshd_config": "Include sshd_config.d/*.conf\nPermitRootLogin no\n",
            "etc/ssh/sshd_config.d/50-x.conf": "PermitRootLogin=yes # tmp\n"})
        self.assertEqual(s["sshd.permitrootlogin"], "yes")

    def test_match_in_include_does_not_leak(self):
        s = self.resolve({
            "etc/ssh/sshd_config": "Include /etc/ssh/a.conf\nMaxAuthTries 3\n",
            "etc/ssh/a.conf": "Match User bob\n  PasswordAuthentication yes\n"})
        self.assertEqual(s["sshd.match(User bob).passwordauthentication"], "yes")
        self.assertEqual(s["sshd.maxauthtries"], "3")

    def test_defaults_multi_and_times(self):
        s = self.resolve({"etc/ssh/sshd_config":
                          "AllowUsers a\nAllowUsers b\nLoginGraceTime 1m30s\n#Port 99\n"})
        self.assertEqual(s["sshd.allowusers"], "a b")
        self.assertEqual(s["sshd.logingracetime"], "90")
        self.assertEqual(s["sshd.port"], "22")
        self.assertEqual(sshd_seconds("none"), "none")


class CollectorTests(TempCase):
    def test_image_collection_stores_no_secrets(self):
        self.write("etc/passwd", "root:x:0:0::/root:/bin/bash\nbob:x:1:1::/home/bob:/bin/sh\n")
        self.write("etc/shadow", "root:!:1::::::\nbob:$6$FAKEHASH:1::::::\n")
        self.write("etc/group", "sudo:x:27:bob\nusers:x:100:bob\n")
        self.write("etc/sudoers", "Defaults use_pty\n# note\n@includedir /etc/sudoers.d\n")
        self.write("etc/sudoers.d/ok", "bob ALL=(ALL) \\\n NOPASSWD: ALL\n")
        self.write("etc/sudoers.d/skip.bak", "eve ALL=(ALL) ALL\n")
        self.write("home/bob/.ssh/authorized_keys", "ssh-ed25519 QUJDREVGR0hJSktMTU5PUA== bob@x\n")
        self.write("etc/cron.d/job", "* * * * * root backup --token FAKETOKEN\n")
        self.write("etc/modprobe.d/x.conf", "install usb_storage /bin/false\nblacklist dccp\n")
        self.write("var/lib/dpkg/status", "Package: a\nStatus: install ok installed\nVersion: 1\n"
                   "\nPackage: gone\nStatus: deinstall ok config-files\nVersion: 2\n")
        s, cov = Collector(self.dir).collect()
        self.assertIn("password=set", s["account.bob"])
        self.assertIn("password=locked", s["account.root"])
        self.assertEqual([k for k in s if k.startswith("group.")], ["group.sudo.bob"])
        self.assertIn("sudoers.bob ALL=(ALL) NOPASSWD: ALL", s)
        self.assertFalse(any("eve" in k for k in s))
        self.assertTrue(any(k.startswith("sshkey.bob.SHA256:") for k in s))
        self.assertEqual(s["modprobe.usb-storage"], "blocked")
        self.assertNotIn("modprobe.dccp", s)
        self.assertEqual(s["package.a"], "1")
        self.assertNotIn("package.gone", s)
        for secret in ("FAKEHASH", "FAKETOKEN", "bob@x"):
            self.assertNotIn(secret, json.dumps(s))
        self.assertEqual(cov["sysctl"], "not_collected")
        self.assertEqual(cov["sshd"], "absent")

    def test_symlink_out_of_image_is_not_followed(self):
        self.write("etc/passwd", "")
        (self.dir / "etc/sudoers").symlink_to("/etc/hostname")
        _, cov = Collector(self.dir).collect()
        self.assertEqual(cov["sudoers"], "unreadable")

    def test_proc_net(self):
        head = "sl local rem st\n"
        v4 = " 0: 0100007F:0277 00000000:0000 0A x\n 1: 00000000:0016 0:0 01 x\n"
        v6 = " 0: 00000000000000000000000001000000:0050 0:0 0A x\n"
        self.assertEqual(parse_proc_net(head + v4, "0A"), [("127.0.0.1", 631)])
        self.assertEqual(parse_proc_net(head + v6, "0A"), [("::1", 80)])


class RuleTests(unittest.TestCase):
    def check(self, key, old, new, severity, direction, base=None):
        v = judge(key, old, new, base or {})
        self.assertEqual((v.severity, v.direction), (severity, direction), f"{key}: {v}")

    def test_severity_and_direction(self):
        on = "uid=5 shell=/bin/bash password=set"
        off = "uid=5 shell=/usr/sbin/nologin password=locked"
        for args in [
            ("sshd.permitrootlogin", "no", "yes", HIGH, WEAKER),
            ("sshd.permitrootlogin", "yes", "prohibit-password", HIGH, STRONGER),
            ("sshd.maxauthtries", "4", "3", MEDIUM, STRONGER),
            ("sshd.clientaliveinterval", "300", "0", MEDIUM, WEAKER),  # 0 = never times out
            ("sshd.ciphers", "aes256-ctr", "aes256-ctr,aes128-cbc", HIGH, WEAKER),
            ("sshd.ciphers", "(default)", "-aes128-cbc", MEDIUM, REVIEW),
            ("sshd.allowgroups", "ops", "(any)", HIGH, WEAKER),
            ("sysctl.net.ipv4.ip_forward", "0", "1", HIGH, WEAKER),
            ("sysctl.kernel.randomize_va_space", "0", "2", HIGH, STRONGER),
            ("account.x", None, "uid=0 shell=/bin/sh password=set", HIGH, WEAKER),
            ("account.x", off, on, HIGH, WEAKER),
            ("account.x", on, off, MEDIUM, STRONGER),
            ("sudoers.bob ALL=(ALL) NOPASSWD: ALL", None, "present", HIGH, WEAKER),
            ("sudoers.Defaults use_pty", "present", None, MEDIUM, WEAKER),
            ("sudoers.Defaults !authenticate", None, "present", HIGH, WEAKER),
            ("sudoers.Defaults timestamp_timeout=-1", None, "present", MEDIUM, REVIEW),
            ("listen.tcp.0.0.0.0:80", None, "open", HIGH, WEAKER),
            ("listen.tcp6.::1:631", None, "open", LOW, REVIEW),
            ("service.auditd.service", "enabled", None, HIGH, WEAKER),
            ("file./etc/x", "mode=0644 s", "mode=0666 s", HIGH, WEAKER),
            ("file./etc/audit/rules.d/a.rules", "mode=0640 a", None, HIGH, WEAKER),
            ("mount./tmp", "nodev,noexec", "nodev", MEDIUM, WEAKER),
            ("modprobe.usb-storage", "blocked", None, MEDIUM, WEAKER),
            ("suid./opt/x", None, "mode=4755", HIGH, WEAKER),
            ("package.auditd", "1", None, HIGH, WEAKER),
            ("package.zlib", "1", "2", LOW, REVIEW),
        ]:
            with self.subTest(args[0]):
                self.check(*args)

    def test_match_block_judged_against_global(self):
        k = "sshd.match(User bob).passwordauthentication"
        base = {"sshd.passwordauthentication": "no"}
        self.check(k, None, "yes", HIGH, WEAKER, base)
        self.check(k, "yes", None, HIGH, STRONGER, base)
        self.check(k, None, "no", LOW, REVIEW, base)


class EpisodeTests(unittest.TestCase):
    def episodes(self, values, baselines=None, coverage=None):
        snaps = [rec(i + 1, {} if v is None else {"sshd.x": v}, (coverage or {}).get(i))
                 for i, v in enumerate(values)]
        return en.build_episodes(snaps, baselines or [rec(0, {"sshd.x": "1"})])

    def test_revert_and_recurrence(self):
        eps = self.episodes(["2", "2", "1", "2"])
        self.assertEqual([(e.outcome, e.recurrence) for e in eps], [("REVERTED", 1), ("OPEN", 2)])
        self.assertEqual(eps[0].days(at(9)), 2)
        self.assertEqual((eps[0].not_before, eps[0].first_seen), (at(0), at(1)))
        self.assertEqual(eps[1].not_before, at(3))

    def test_superseded(self):
        self.assertEqual([e.outcome for e in self.episodes(["2", "3"])], ["SUPERSEDED", "OPEN"])

    def test_absorbed_by_new_baseline(self):
        eps = self.episodes(["2", "2"], [rec(0, {"sshd.x": "1"}), rec(1.5, {"sshd.x": "2"})])
        self.assertEqual([e.outcome for e in eps], ["ABSORBED"])

    def test_unreadable_is_not_removed(self):
        blind = {1: {"sshd": "unreadable"}}
        self.assertEqual(self.episodes(["1", None], coverage=blind), [])
        self.assertEqual(len(self.episodes(["1", None])), 1)

    def test_drift_stays_open_while_blind(self):
        eps = self.episodes(["2", None, "2"], coverage={1: {"sshd": "unreadable"}})
        self.assertEqual([e.outcome for e in eps], ["OPEN"])

    def test_visible_additions_count_even_when_blind(self):
        s = rec(1, {"suid./x": "m"}, {"suid": "unreadable"})
        self.assertEqual(len(en.diff(rec(0, {}), s)), 1)

    def test_snapshots_before_first_baseline_ignored(self):
        self.assertEqual(self.episodes(["2"], [rec(5, {"sshd.x": "1"})]), [])


class AuthorisationTests(unittest.TestCase):
    def outcome(self, *changes, new="2", closed=None, as_of=at(30)):
        v = judge("sshd.x", "1", new, {})
        e = en.Episode("h1", "sshd.x", "1", new, v, at(1.5), at(2.5), closed)
        en.authorise(e, list(changes), as_of)
        return e.auth

    def test_outcomes(self):
        self.assertEqual(self.outcome(change()), "AUTHORISED")
        self.assertEqual(self.outcome(), "UNAUTHORISED")
        self.assertEqual(self.outcome(change(host="h2")), "UNAUTHORISED")
        self.assertEqual(self.outcome(change(expected="9")), "VALUE_MISMATCH")
        self.assertEqual(self.outcome(change(expected="(absent)"), new=None), "AUTHORISED")
        self.assertEqual(self.outcome(change(start=at(9), end=at(10))), "OUT_OF_WINDOW")
        self.assertEqual(self.outcome(change(approver="A")), "INVALID_CHANGE")
        self.assertEqual(self.outcome(change(approver="")), "INVALID_CHANGE")
        self.assertEqual(self.outcome(change(status="draft")), "INVALID_CHANGE")
        for blanket in ("*", "*.*"):
            self.assertEqual(self.outcome(change(key=blanket)), "INVALID_CHANGE")

    def test_temporary_change(self):
        c = change(revert_by=at(5))
        self.assertEqual(self.outcome(c), "OVERSTAYED")
        self.assertEqual(self.outcome(c, closed=at(4)), "AUTHORISED")
        self.assertEqual(self.outcome(c, as_of=at(4)), "AUTHORISED")

    def test_best_match_wins(self):
        self.assertEqual(self.outcome(change(id="A", approver=""), change(id="B")), "AUTHORISED")

    def test_strengthening_is_not_an_alert(self):
        v = judge("sshd.maxauthtries", "4", "3", {})
        self.assertFalse(en.Episode("h", "sshd.maxauthtries", "4", "3", v, T0, T0).is_alert)


class AnalysisTests(unittest.TestCase):
    def test_erosion_names_version_and_reason(self):
        k = "sshd.permitrootlogin"
        out = en.baseline_erosion([rec(0, {k: "no"}), rec(1, {k: "yes"}, accepted={k: "because"}),
                                   rec(2, {k: "yes"})])
        self.assertEqual(out, [(2, k, "no", "yes", HIGH, "because")])

    def test_gaps_and_staleness(self):
        out = en.blind_spots([rec(0, {}), rec(1, {}), rec(4, {})], at(6), timedelta(hours=26))
        self.assertEqual(len(out), 2)

    def test_closed_change_that_never_happened(self):
        snaps = [rec(d, {"sshd.x": "1"}) for d in range(5)]
        r = en.analyse_host("h1", snaps, [rec(-1, {"sshd.x": "1"})], [], at(5), timedelta(days=2))
        self.assertEqual([f[1] for f in en.register_findings([change()], [r], at(5))],
                         ["NOT_OBSERVED"])
        early = change(start=at(-9), end=at(-8))  # before monitoring began: proves nothing
        self.assertEqual(en.register_findings([early], [r], at(5)), [])

    def test_markdown_cells_escaped(self):
        self.assertEqual(report._cell("a|b\nc"), "a\\|b c")


class CliTests(TempCase):
    def approve(self, *extra):
        return self.run_cli("approve", "--store", self.dir, "--host", "h1", "--by", "x",
                            "--change", "C", "--reason", "r", *extra)

    def test_approve_refuses_unexplained_weakening(self):
        s = Store(self.dir)
        s.append("baselines", rec(0, {"sshd.permitrootlogin": "no"}))
        s.append("snapshots", rec(1, {"sshd.permitrootlogin": "yes"}))
        code, out = self.approve()
        self.assertEqual(code, 1)
        self.assertIn("sshd.permitrootlogin=REASON", out)
        code, out = self.approve("--accept", "sshd.permitrootlogin=vendor needs it")
        self.assertEqual(code, 0, out)
        self.assertEqual(s.load("baselines", "h1")[1].meta["accepted"],
                         {"sshd.permitrootlogin": "vendor needs it"})

    def test_approve_refuses_partial_snapshot(self):
        Store(self.dir).append("snapshots", rec(0, {}, {"sudoers": "unreadable"}))
        code, out = self.approve()
        self.assertEqual(code, 1)
        self.assertIn("sudoers", out)

    def test_edited_history_fails_verify_and_report(self):
        s = Store(self.dir)
        for d in (0, 1):
            s.append("snapshots", rec(d, {"sshd.x": "1"}))
        p = s.path("snapshots", "h1")
        p.write_text(p.read_text().replace('"sshd.x": "1"', '"sshd.x": "7"', 1))
        self.assertEqual(self.run_cli("verify", "--store", self.dir)[0], 2)
        code, out = self.run_cli("report", "--store", self.dir, "--fail-on-high")
        self.assertEqual(code, 2)
        self.assertIn("INTEGRITY FAILURE", out)

    def test_clear_errors(self):
        self.assertEqual(self.run_cli("report", "--store", self.dir)[0], 1)
        self.write("k", "short")
        self.assertEqual(
            self.run_cli("verify", "--store", self.dir, "--key-file", self.dir / "k")[0], 1)

    def test_bundled_sample(self):
        data = PROJECT / "sample_data"
        code, out = self.run_cli("report", "--store", data / "history", "--changes",
                                 data / "changes.csv", "--as-of", "2026-12-06T12:00Z",
                                 "--out", self.dir / "out", "--fail-on-high")
        self.assertEqual(code, 2)
        self.assertIn("would miss 8 of the 12 weakening changes", out)
        s = json.loads((self.dir / "out/report.json").read_text())["summary"]
        self.assertEqual((s["episodes"], s["authorised"], s["alerts"], s["alerts_open"],
                          s["absorbed"]), (15, 2, 13, 4, 3))
        self.assertEqual(self.run_cli("verify", "--store", data / "history")[0], 0)


if __name__ == "__main__":
    unittest.main()
