"""Unit tests: python -m unittest -v (from the project folder)."""
from __future__ import annotations

import contextlib
import io
import json
import tempfile
import unittest
from datetime import date
from pathlib import Path

from cis_check import parsers as P
from cis_check.catalog import BY_ID, CATALOG, ERROR, EXCEPTION, FAIL, MANUAL, NA, PASS
from cis_check.cli import main
from cis_check.collect import collect, redact_shadow
from cis_check.engine import (ExceptionRow, InputError, load_exceptions, run_check, run_scan,
                              select_checks)
from cis_check.hostview import LiveHost, SnapshotHost, open_target

ROOT = Path(__file__).resolve().parent.parent
SAMPLE = ROOT / "sample_data"


class Fixture:
    """Builds a throwaway snapshot folder from a dict of files."""

    def __init__(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self._tmp.name)
        self.count = 0

    def host(self, files: dict[str, str], stats: dict[str, tuple[str, int, int]] | None = None,
             units: list[str] | None = None, name: str = "") -> SnapshotHost:
        self.count += 1
        base = self.dir / (name or f"h{self.count}")
        for path, text in files.items():
            p = base / path.lstrip("/")
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(text)
        for u in units or []:
            p = base / "etc/systemd/system/multi-user.target.wants" / u
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text("")
        base.mkdir(parents=True, exist_ok=True)
        (base / "_snapshot.json").write_text(json.dumps({
            "hostname": name or base.name, "os": "Test Linux",
            "stat": {k: {"mode": m, "uid": u, "gid": g} for k, (m, u, g) in (stats or {}).items()}}))
        return SnapshotHost(base)

    def close(self) -> None:
        self._tmp.cleanup()


def status(host, check_id: str) -> tuple[str, str]:
    r = run_check(host, BY_ID[check_id])
    return r.status, r.evidence


class Base(unittest.TestCase):
    def setUp(self) -> None:
        self.fx = Fixture()

    def tearDown(self) -> None:
        self.fx.close()


class TestHostView(Base):
    def test_snapshot_refuses_path_escape(self):
        h = self.fx.host({"/etc/passwd": "root:x:0:0::/root:/bin/bash\n"})
        (h.base / "etc" / "evil").symlink_to("/etc/hostname")
        with self.assertRaises(PermissionError):
            h.read_text("/etc/evil")

    def test_stat_from_manifest_and_unknown(self):
        h = self.fx.host({"/etc/passwd": "", "/etc/group": ""}, {"/etc/passwd": ("0644", 0, 0)})
        self.assertEqual(h.stat("/etc/passwd").mode, 0o644)
        self.assertEqual(h.stat("/etc/group").mode, -1)      # present, mode unknown
        self.assertIsNone(h.stat("/etc/nothing"))

    def test_open_target_kind(self):
        h = self.fx.host({"/etc/hostname": "x\n"})
        self.assertIsInstance(open_target(h.base), SnapshotHost)
        self.assertIsInstance(open_target(self.fx.dir), LiveHost)


class TestSshd(Base):
    MAIN = "Include /etc/ssh/sshd_config.d/*.conf\nPermitRootLogin no\nMaxAuthTries 4\n"

    def test_dropin_read_first_wins_and_shadowed_value_reported(self):
        h = self.fx.host({"/etc/ssh/sshd_config": self.MAIN,
                          "/etc/ssh/sshd_config.d/10-prov.conf": "PermitRootLogin yes\n"})
        st, ev = status(h, "SSH-ROOT-LOGIN")
        self.assertEqual(st, FAIL)
        self.assertIn("10-prov.conf:1", ev)
        self.assertIn("sshd_config:2 sets no", ev)            # the ignored line is named

    def test_include_after_settings_does_not_override(self):
        main = "PermitRootLogin no\nInclude sshd_config.d/*.conf\n"   # relative include
        h = self.fx.host({"/etc/ssh/sshd_config": main,
                          "/etc/ssh/sshd_config.d/x.conf": "PermitRootLogin yes\n"})
        self.assertEqual(status(h, "SSH-ROOT-LOGIN")[0], PASS)

    def test_defaults_apply_when_unset(self):
        h = self.fx.host({"/etc/ssh/sshd_config": "Port 22\n"})
        st, ev = status(h, "SSH-ROOT-LOGIN")
        self.assertEqual(st, FAIL)
        self.assertIn("prohibit-password (compiled-in default)", ev)
        self.assertEqual(status(h, "SSH-MAX-AUTH")[0], FAIL)  # default 6
        self.assertEqual(status(h, "SSH-X11")[0], PASS)       # default no

    def test_match_block_is_not_global(self):
        h = self.fx.host({"/etc/ssh/sshd_config": "X11Forwarding no\nMatch User bob\n X11Forwarding yes\n"})
        cfg = P.parse_sshd(h)
        self.assertEqual(cfg.effective["x11forwarding"].value, "no")
        self.assertNotIn("x11forwarding", cfg.ignored)

    def test_grace_time_units_and_idle(self):
        h = self.fx.host({"/etc/ssh/sshd_config":
                          "LoginGraceTime 1m\nClientAliveInterval 10m\nClientAliveCountMax 2\n"})
        self.assertEqual(status(h, "SSH-GRACE")[0], PASS)
        st, ev = status(h, "SSH-IDLE")
        self.assertEqual(st, FAIL)
        self.assertIn("1200s", ev)

    def test_no_sshd_is_na(self):
        self.assertEqual(status(self.fx.host({}), "SSH-ROOT-LOGIN")[0], NA)


class TestSysctl(Base):
    KEY = "/proc/sys/net/ipv4/tcp_syncookies"

    def test_pass_requires_running_and_persisted(self):
        h = self.fx.host({self.KEY: "1\n", "/etc/sysctl.d/60-cis.conf": "net.ipv4.tcp_syncookies = 1\n"})
        self.assertEqual(status(h, "NET-SYNCOOKIES")[0], PASS)

    def test_not_pinned(self):
        st, ev = status(self.fx.host({self.KEY: "1\n"}), "NET-SYNCOOKIES")
        self.assertEqual(st, FAIL)
        self.assertIn("not pinned", ev)

    def test_later_file_reverts_at_reboot(self):
        h = self.fx.host({self.KEY: "1\n", "/etc/sysctl.d/60-cis.conf": "net.ipv4.tcp_syncookies = 1\n",
                          "/etc/sysctl.d/99-vendor.conf": "net.ipv4.tcp_syncookies=0\n"})
        st, ev = status(h, "NET-SYNCOOKIES")
        self.assertEqual(st, FAIL)
        self.assertIn("99-vendor.conf:1 sets 0, so it reverts at reboot", ev)

    def test_persisted_but_never_loaded(self):
        h = self.fx.host({self.KEY: "0\n", "/etc/sysctl.d/60-cis.conf": "net.ipv4.tcp_syncookies = 1\n"})
        self.assertIn("never loaded", status(h, "NET-SYNCOOKIES")[1])

    def test_precedence_rules(self):
        h = self.fx.host({
            "/usr/lib/sysctl.d/50-default.conf": "a.b = 1\n",
            "/etc/sysctl.d/50-default.conf": "a.b = 2\n",     # same name: /etc masks /usr/lib
            "/usr/lib/sysctl.d/70-x.conf": "c.d = 1\n",
            "/etc/sysctl.d/10-y.conf": "c.d = 2\n",           # earlier name, lower precedence
            "/etc/sysctl.conf": "e/f = 9\n",                  # slash syntax, read last
        })
        vals = P.sysctl_persisted(h)
        self.assertEqual(vals["a.b"].value, "2")
        self.assertEqual(vals["c.d"].value, "1")
        self.assertEqual(vals["e.f"].value, "9")

    def test_missing_key_is_na(self):
        self.assertEqual(status(self.fx.host({}), "NET-IPV6-RA")[0], NA)


class TestFilesystemAndModules(Base):
    def test_module_states(self):
        h = self.fx.host({"/etc/modprobe.d/a.conf": "install cramfs /bin/false\nblacklist udf\n",
                          "/proc/modules": "hfs 1 0 - Live 0x0\n"})
        self.assertEqual(status(h, "MOD-CRAMFS")[0], PASS)
        st, ev = status(h, "MOD-UDF")
        self.assertEqual(st, FAIL)
        self.assertIn("blacklisted only", ev)
        self.assertIn("currently loaded", status(h, "MOD-HFS")[1])
        self.assertIn("loadable on demand", status(h, "MOD-JFFS2")[1])

    def test_mount_options(self):
        h = self.fx.host({"/proc/mounts": "tmpfs /dev/shm tmpfs rw,nosuid,nodev 0 0\n"})
        self.assertEqual(status(h, "MNT-TMP")[0], FAIL)
        self.assertEqual(status(h, "MNT-TMP-NOEXEC")[0], NA)
        self.assertEqual(status(h, "MNT-DEVSHM-NOSUID")[0], PASS)
        self.assertEqual(status(h, "MNT-DEVSHM-NOEXEC")[0], FAIL)

    def test_permissions(self):
        group = "root:x:0:\nshadow:x:42:\n"
        good = self.fx.host({"/etc/shadow": "", "/etc/group": group}, {"/etc/shadow": ("0640", 0, 42)})
        self.assertEqual(status(good, "PERM-SHADOW")[0], PASS)
        bad = self.fx.host({"/etc/shadow": "", "/etc/group": group}, {"/etc/shadow": ("0644", 1000, 0)})
        st, ev = status(bad, "PERM-SHADOW")
        self.assertEqual(st, FAIL)
        self.assertIn("more permissive than 0640", ev)
        self.assertIn("owner is not root", ev)
        unknown = self.fx.host({"/etc/shadow": ""})
        self.assertEqual(status(unknown, "PERM-SHADOW")[0], MANUAL)
        alt = self.fx.host({"/boot/grub2/grub.cfg": ""}, {"/boot/grub2/grub.cfg": ("0600", 0, 0)})
        self.assertEqual(status(alt, "PERM-GRUB")[0], PASS)      # RHEL path


class TestAccounts(Base):
    PASSWD = ("root:x:0:0::/root:/bin/bash\ntoor:x:0:0::/root:/bin/bash\n"
              "www-data:x:33:33::/var/www:/usr/sbin/nologin\npostgres:x:113:120::/var/lib/pg:/bin/bash\n"
              "sync:x:4:65534::/bin:/bin/sync\nalice:x:1001:1001::/home/alice:/bin/bash\n")

    def test_uid0_and_system_shells(self):
        h = self.fx.host({"/etc/passwd": self.PASSWD})
        self.assertIn("toor", status(h, "ACC-UID0")[1])
        st, ev = status(h, "ACC-SYS-SHELL")
        self.assertEqual(st, FAIL)
        self.assertIn("postgres", ev)
        self.assertNotIn("sync", ev)
        self.assertNotIn("alice", ev)

    def test_shadow_parse_never_keeps_hash(self):
        text = "a:$6$salt$abcdef:1:1:99999:7:::\nb::1:1:::::\nc:!$6$x$y:1:1:365:7:::\n"
        parsed = P.parse_shadow(text)
        self.assertEqual({u: e.state for u, e in parsed.items()}, {"a": "set", "b": "empty", "c": "locked"})
        self.assertNotIn("abcdef", repr(parsed))

    def test_redact_shadow(self):
        out = redact_shadow("a:$y$j9T$secret:1:1:365:7:::\nb::1::::::\nc:!$6$x$hash:1::::::\nd:*:1::::::")
        self.assertNotIn("secret", out)
        self.assertNotIn("hash", out)
        self.assertEqual([l.split(":")[1] for l in out.splitlines()], ["$REDACTED$", "", "!", "*"])
        self.assertIn("365", out)                              # ageing fields kept

    def test_empty_password_and_existing_user_max_days(self):
        h = self.fx.host({"/etc/shadow": "svc::1:1:::::\nbob:$REDACTED$:1:1:99999:7:::\n",
                          "/etc/login.defs": "PASS_MAX_DAYS 365\n"})
        self.assertIn("svc", status(h, "ACC-EMPTY-PW")[1])
        st, ev = status(h, "PWD-MAX-DAYS")
        self.assertEqual(st, FAIL)
        self.assertIn("bob", ev)

    def test_faillock_needs_pam(self):
        conf = {"/etc/security/faillock.conf": "deny = 5\n"}
        st, ev = status(self.fx.host(conf), "PWD-LOCKOUT")
        self.assertEqual(st, FAIL)
        self.assertIn("no effect", ev)
        conf["/etc/pam.d/common-auth"] = "auth required pam_faillock.so preauth\n"
        self.assertEqual(status(self.fx.host(conf), "PWD-LOCKOUT")[0], PASS)

    def test_pwquality_dropin_overrides(self):
        h = self.fx.host({"/etc/security/pwquality.conf": "minlen = 14\n",
                          "/etc/security/pwquality.conf.d/90-x.conf": "minlen = 8\n"})
        self.assertEqual(status(h, "PWD-MINLEN")[0], FAIL)

    def test_umask(self):
        self.assertEqual(status(self.fx.host({"/etc/login.defs": "UMASK 077\n"}), "ACC-UMASK")[0], PASS)
        self.assertEqual(status(self.fx.host({"/etc/login.defs": "UMASK 022\n"}), "ACC-UMASK")[0], FAIL)


class TestSudoServicesLogging(Base):
    def test_sudoers_includedir_and_negation(self):
        h = self.fx.host({"/etc/sudoers": "Defaults use_pty\n@includedir /etc/sudoers.d\n",
                          "/etc/sudoers.d/50-ops": "Defaults !use_pty\n",
                          "/etc/sudoers.d/old.bak": 'Defaults logfile="/x"\n'})   # dotted: skipped
        st, ev = status(h, "SUDO-PTY")
        self.assertEqual(st, FAIL)
        self.assertIn("negated", ev)
        self.assertEqual(status(h, "SUDO-LOG")[0], FAIL)

    def test_services_and_packages(self):
        h = self.fx.host({"/var/lib/dpkg/status": "Package: telnet\nStatus: install ok installed\n\n"
                                                  "Package: nis\nStatus: deinstall ok config-files\n"},
                         units=["avahi-daemon.service"])
        self.assertEqual(status(h, "SVC-AVAHI")[0], FAIL)
        self.assertEqual(status(h, "PKG-TELNET")[0], FAIL)
        self.assertEqual(status(h, "PKG-NIS")[0], PASS)       # removed, config left
        rpm = self.fx.host({"/var/lib/rpm/Packages": ""})
        self.assertEqual(status(rpm, "PKG-TELNET")[0], MANUAL)

    def test_firewall_and_time(self):
        one = self.fx.host({"/etc/ufw/ufw.conf": "ENABLED=yes\n"}, units=["chrony.service"])
        self.assertEqual(status(one, "FW-ENABLED")[0], PASS)
        self.assertEqual(status(one, "TIME-SYNC")[0], PASS)
        two = self.fx.host({"/etc/ufw/ufw.conf": "ENABLED=yes\n"},
                           units=["firewalld.service", "chrony.service", "systemd-timesyncd.service"])
        self.assertIn("multiple", status(two, "FW-ENABLED")[1])
        self.assertEqual(status(two, "TIME-SYNC")[0], FAIL)

    def test_audit_watches_both_syntaxes(self):
        rules = "".join(f"-w {p} -p wa -k id\n" for p in ("/etc/passwd", "/etc/group", "/etc/gshadow"))
        rules += "-a always,exit -F path=/etc/shadow -F perm=wa -k id\n"
        h = self.fx.host({"/etc/audit/rules.d/a.rules": rules})
        st, ev = status(h, "AUD-IDENTITY")
        self.assertEqual(st, FAIL)
        self.assertEqual(ev.split(": ")[1], "/etc/sudoers")

    def test_banner(self):
        self.assertEqual(status(self.fx.host({"/etc/issue": "Debian \\n \\l"}), "BAN-ISSUE")[0], FAIL)
        self.assertEqual(status(self.fx.host({"/etc/issue": "Authorized use only\n"}), "BAN-ISSUE")[0], PASS)


class TestEngine(Base):
    def test_unreadable_file_is_error_not_pass(self):
        class Locked(SnapshotHost):
            def read_text(self, path):
                if path == "/etc/shadow":
                    raise PermissionError(13, "denied", path)
                return super().read_text(path)
        base = self.fx.host({"/etc/passwd": ""}).base
        st, ev = status(Locked(base), "ACC-EMPTY-PW")
        self.assertEqual(st, ERROR)
        self.assertIn("run as root", ev)

    def _scan(self, exceptions):
        h1 = self.fx.host({"/etc/passwd": "root:x:0:0::/r:/bin/bash\ntoor:x:0:0::/r:/bin/bash\n"}, name="web1")
        h2 = self.fx.host({"/etc/passwd": "root:x:0:0::/r:/bin/bash\ntoor:x:0:0::/r:/bin/bash\n"}, name="web2")
        checks = [BY_ID["ACC-UID0"], BY_ID["ACC-ROOT-GID"]]
        return run_scan([h1, h2], checks, exceptions, date(2026, 11, 29))

    def test_exception_lifecycle(self):
        ex = [ExceptionRow("E1", "ACC-UID0", "web1", "j", "CISO", date(2027, 1, 1), 2),
              ExceptionRow("E2", "ACC-UID0", "web2", "j", "CISO", date(2026, 1, 1), 3),
              ExceptionRow("E3", "ACC-ROOT-GID", "*", "j", "CISO", date(2027, 1, 1), 4),
              ExceptionRow("E4", "ACC-UID0", "web*", "j", "", date(2027, 1, 1), 5),
              ExceptionRow("E5", "ACC-UID0", "web*", "j", "CISO", None, 6),
              ExceptionRow("E6", "NOPE", "*", "j", "CISO", date(2027, 1, 1), 7)]
        scan = self._scan(ex)
        web1, web2 = scan.hosts
        self.assertEqual(web1.results[0].status, EXCEPTION)
        self.assertEqual(web2.results[0].status, FAIL)
        codes = sorted({(i.exception_id, i.code) for i in scan.register_issues})
        self.assertEqual(codes, [("E2", "EXPIRED"), ("E3", "STALE"), ("E4", "NO_APPROVER"),
                                 ("E5", "NO_EXPIRY"), ("E6", "UNKNOWN_CHECK")])
        # High fail (3) + Low pass (1): 25% raw; web1 with exception 100%
        self.assertAlmostEqual(web1.score, 25.0)
        self.assertAlmostEqual(web1.score_with_exceptions, 100.0)
        self.assertEqual([c.id for c, _ in scan.systemic()], ["ACC-UID0"])

    def test_select_checks(self):
        self.assertEqual(len(select_checks(2)), len(CATALOG))
        self.assertTrue(all(c.level == 1 for c in select_checks(1)))
        self.assertTrue(all(c.id.startswith("SSH-") for c in select_checks(2, only=["SSH-*"])))
        self.assertNotIn("SSH-X11", [c.id for c in select_checks(2, skip=["SSH-X11"])])

    def test_load_exceptions_validation(self):
        p = self.fx.dir / "ex.csv"
        p.write_text("id,check_id,host,justification,approved_by,expires\nE1,ACC-UID0,*,x,y,31/12/2026\n")
        with self.assertRaisesRegex(InputError, "row 2 field expires"):
            load_exceptions(p)
        p.write_text("id,check_id\nE1,ACC-UID0\n")
        with self.assertRaisesRegex(InputError, "missing column"):
            load_exceptions(p)

    def test_every_check_has_mappings(self):
        for c in CATALOG:
            self.assertTrue(all(c.refs.values()), c.id)
            self.assertIn(c.severity, ("High", "Medium", "Low"))


class TestCollect(Base):
    def test_collect_roundtrip_matches_live_view(self):
        root = self.fx.dir / "fakeroot"
        files = {"etc/hostname": "lab01\n", "etc/passwd": "root:x:0:0::/root:/bin/bash\n",
                 "etc/shadow": "root:$6$s$realhash:1:0:99999:7:::\n",
                 "etc/ssh/sshd_config": "PermitRootLogin no\n", "etc/gshadow": "root:::\n",
                 "proc/sys/net/ipv4/tcp_syncookies": "1\n",
                 "etc/sysctl.d/60.conf": "net.ipv4.tcp_syncookies = 1\n",
                 "etc/systemd/system/multi-user.target.wants/auditd.service": ""}
        for rel, text in files.items():
            (root / rel).parent.mkdir(parents=True, exist_ok=True)
            (root / rel).write_text(text)
        (root / "etc/shadow").chmod(0o640)
        out = self.fx.dir / "snap"
        manifest = collect(root, out)
        self.assertEqual(manifest["hostname"], "lab01")
        self.assertNotIn("realhash", (out / "etc/shadow").read_text())
        self.assertEqual((out / "etc/gshadow").read_text(), "")          # placeholder only
        self.assertEqual(manifest["stat"]["/etc/shadow"]["mode"], "0640")
        live, snap = run_scan([LiveHost(root), SnapshotHost(out)]).hosts
        self.assertEqual([r.status for r in live.results], [r.status for r in snap.results])
        with self.assertRaises(FileExistsError):
            collect(root, out)                                             # never overwrites


class TestSampleAndCli(unittest.TestCase):
    def run_cli(self, *argv: str) -> tuple[int, str]:
        buf, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(buf), contextlib.redirect_stderr(err):
            code = main(list(argv))
        return code, buf.getvalue() + err.getvalue()

    def test_sample_scenarios(self):
        hosts = [SnapshotHost(p) for p in sorted((SAMPLE / "hosts").iterdir())]
        scan = run_scan(hosts, exceptions=load_exceptions(SAMPLE / "exceptions.csv"), as_of=date(2026, 11, 29))
        by = {h.hostname: {r.check.id: r for r in h.results} for h in scan.hosts}
        self.assertEqual(by["mc-web01"]["SSH-ROOT-LOGIN"].status, FAIL)
        self.assertEqual(by["mc-web01"]["NET-IP-FORWARD"].status, EXCEPTION)
        self.assertEqual(by["mc-jump01"]["SSH-X11"].status, FAIL)
        self.assertEqual(by["mc-jump01"]["PKG-TELNET"].status, MANUAL)
        self.assertEqual(by["mc-db01"]["ACC-EMPTY-PW"].status, FAIL)
        self.assertIn("99-dbvendor-tuning.conf", by["mc-db01"]["NET-SEND-REDIRECTS"].evidence)
        self.assertEqual(by["mc-db01"]["NET-RP-FILTER"].status, PASS)    # 60-cis beats 10-network-security
        self.assertEqual({c.id for c, _ in scan.systemic()}, {"MOD-USBSTORAGE", "SUDO-LOG"})
        self.assertEqual(sorted(i.code for i in scan.register_issues),
                         ["EXPIRED", "NO_APPROVER", "NO_EXPIRY", "STALE"])

    def test_cli_scan_and_fail_on(self):
        code, out = self.run_cli("scan", "--snapshots", str(SAMPLE / "hosts"), "--as-of", "2026-11-29",
                                 "--quiet", "--fail-on", "high")
        self.assertEqual(code, 2)
        self.assertIn("authorized", out)
        code, _ = self.run_cli("scan", "--snapshots", str(SAMPLE / "hosts"), "--quiet",
                               "--only", "FW-*", "--fail-on", "high")
        self.assertEqual(code, 0)

    def test_cli_reports_and_bad_input(self):
        with tempfile.TemporaryDirectory() as d:
            code, _ = self.run_cli("scan", "--target", str(SAMPLE / "hosts" / "mc-web01"), "--quiet",
                                   "--out", d)
            self.assertEqual(code, 0)
            self.assertEqual({p.name for p in Path(d).iterdir()}, {"report.md", "report.json", "results.csv"})
            data = json.loads((Path(d) / "report.json").read_text())
            self.assertEqual(data["hosts"][0]["hostname"], "mc-web01")
            bad = Path(d) / "bad.csv"
            bad.write_text("id\n")
            code, out = self.run_cli("scan", "--target", str(SAMPLE / "hosts" / "mc-web01"),
                                     "--exceptions", str(bad))
            self.assertEqual(code, 1)
            self.assertIn("missing column", out)


if __name__ == "__main__":
    unittest.main()
