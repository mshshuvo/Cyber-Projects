"""Build 29 days of synthetic history for three servers of a fictional company.

Run from the project folder:  python sample_data/generate_sample.py
Everything is invented. Fingerprints and hashes are derived from labels.
"""
from __future__ import annotations

import base64
import hashlib
import shutil
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))

from drift_monitor.collector import SSHD_DEFAULTS  # noqa: E402
from drift_monitor.store import Record, Store  # noqa: E402


def fp(label: str) -> str:
    return base64.b64encode(hashlib.sha256(label.encode()).digest()).decode().rstrip("=")


def filehash(label: str, mode: str = "0640") -> str:
    return f"mode={mode} owner=0:0 sha256={hashlib.sha256(label.encode()).hexdigest()[:24]}"


def day(month: int, d: int, hour: int = 6) -> datetime:
    return datetime(2026, month, d, hour, tzinfo=timezone.utc)


def hardened(host: str) -> dict[str, str]:
    """A hardened starting point shared by all three hosts."""
    s = {f"sshd.{k}": v for k, v in SSHD_DEFAULTS.items()}
    s.update({
        "sshd.permitrootlogin": "no", "sshd.passwordauthentication": "no",
        "sshd.kbdinteractiveauthentication": "no", "sshd.maxauthtries": "4",
        "sshd.logingracetime": "60", "sshd.clientaliveinterval": "300", "sshd.usepam": "yes",
        "sshd.allowtcpforwarding": "no", "sshd.loglevel": "VERBOSE",
        "sshd.allowgroups": "ssh-admins",
        "sysctl.kernel.randomize_va_space": "2", "sysctl.net.ipv4.ip_forward": "0",
        "sysctl.net.ipv4.tcp_syncookies": "1", "sysctl.net.ipv4.conf.all.accept_redirects": "0",
        "sysctl.net.ipv4.conf.all.log_martians": "1",
        "account.root": "uid=0 shell=/bin/bash password=locked",
        "account.opsadmin": "uid=1001 shell=/bin/bash password=set",
        "account.www-data": "uid=33 shell=/usr/sbin/nologin password=locked",
        "group.sudo.opsadmin": "member",
        "sudoers.Defaults use_pty": "present", "sudoers.%sudo ALL=(ALL:ALL) ALL": "present",
        f"sshkey.opsadmin.SHA256:{fp('opsadmin')}": "ssh-ed25519",
        "listen.tcp.0.0.0.0:22": "open", "service.auditd.service": "enabled",
        "service.ssh.service": "enabled", "cron./etc/crontab": filehash("crontab", "0644"),
        "file./etc/audit/rules.d/50-hardening.rules": filehash("audit"),
        "file./etc/pam.d/sshd": filehash("pam", "0644"),
        "mount./tmp": "nodev,nosuid,noexec", "modprobe.usb-storage": "blocked",
        "suid./usr/bin/sudo": "mode=4755 owner=0:0",
        "package.auditd": "1:3.1.2-2.1", "package.openssl": "3.0.13-0ubuntu3.4",
    })
    if host == "nl-web01":
        s["listen.tcp.0.0.0.0:443"] = "open"
    if host == "nl-db01":
        s["listen.tcp.10.20.0.15:5432"] = "open"
    return s


def state(host: str, t: datetime) -> dict[str, str] | None:
    """Configuration of a host at a time, or None when the collector did not run."""
    s = hardened(host)
    if host == "nl-web01":
        if t >= day(11, 12):  # CHG-1001, a properly approved patch
            s["package.openssl"] = "3.0.13-0ubuntu3.5"
        if t >= day(11, 18):  # a debug console nobody raised a ticket for
            s["listen.tcp.0.0.0.0:8080"] = "open"
            s["service.app-debug.service"] = "enabled"
        for sat in (14, 21, 28):  # passwords switched on every weekend, gone by Monday
            if day(11, sat) <= t < day(11, sat) + timedelta(days=2):
                s["sshd.passwordauthentication"] = "yes"
    if host == "nl-db01":
        if day(11, 15) <= t <= day(11, 17):
            return None  # collector down for three days...
        if t >= day(11, 18):  # ...and this is what came back
            s["sysctl.net.ipv4.conf.all.accept_redirects"] = "1"
            s["account.dbtools"] = "uid=1050 shell=/bin/bash password=set"
        if t >= day(11, 13):  # CHG-1003, temporary vendor access, revert by Nov 20
            s["sudoers.dbvendor ALL=(postgres) NOPASSWD: /usr/bin/pg_upgrade"] = "present"
        if t >= day(11, 25):  # CHG-1005, self-approved
            del s["modprobe.usb-storage"]
    if host == "nl-jump01":
        if t >= day(11, 11):  # CHG-1004, approved hardening
            s["sshd.maxauthtries"] = "3"
        if t >= day(11, 19):  # CHG-1002 approved 600, someone typed 900
            s["sshd.clientaliveinterval"] = "900"
        if day(11, 29) <= t < day(12, 1):  # appeared Saturday night, cleaned up by Tuesday
            s[f"sshkey.root.SHA256:{fp('unknown')}"] = "ssh-ed25519"
            s["account.svc-sync"] = "uid=0 shell=/bin/bash password=set"
            s["file./etc/audit/rules.d/50-hardening.rules"] = filehash("audit-trimmed")
    return s


def main() -> None:
    root = HERE / "history"
    shutil.rmtree(root, ignore_errors=True)
    store = Store(root)
    for host in ("nl-db01", "nl-jump01", "nl-web01"):
        store.append("baselines", Record(host, day(11, 7, 18), hardened(host), meta={
            "approved_by": "J. Okafor", "change": "CHG-0990",
            "reason": "Initial hardened baseline", "accepted": {}}))
        for n in range(29):
            t = day(11, 8) + timedelta(days=n)
            settings = state(host, t)
            if settings is None:
                continue
            coverage = {k.partition(".")[0]: "ok" for k in hardened(host)}
            if host == "nl-jump01" and t >= day(12, 4):  # collector lost its root privilege
                settings = {k: v for k, v in settings.items() if not k.startswith("sudoers.")}
                coverage["sudoers"] = "unreadable"
            store.append("snapshots", Record(host, t, settings, coverage))
        if host == "nl-db01":  # the monthly refresh that makes drift disappear
            refresh = state(host, day(11, 22))
            why = "Monthly baseline refresh"
            store.append("baselines", Record(host, day(11, 22, 18), refresh, meta={
                "approved_by": "P. Lindqvist", "change": "CHG-1010", "reason": why,
                "accepted": {k: why for k in (
                    "sysctl.net.ipv4.conf.all.accept_redirects", "account.dbtools",
                    "sudoers.dbvendor ALL=(postgres) NOPASSWD: /usr/bin/pg_upgrade")}}))


if __name__ == "__main__":
    main()
