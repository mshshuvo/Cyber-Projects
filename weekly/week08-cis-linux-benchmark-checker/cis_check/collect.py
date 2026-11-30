"""Collect a read-only evidence snapshot from a live host.

Run this on the server (as root, so shadow and sudoers are readable), copy the
folder back, and assess it anywhere with `cis_check scan --target <folder>`. It
gives auditors re-performable evidence: the snapshot is exactly what was assessed.

What it does to the target: reads files. It writes only into --out.
What it never copies:
  - password hashes: /etc/shadow keeps user names and ageing fields, but the hash
    field becomes "", "!" (locked) or "$REDACTED$" (set)
  - files whose content isn't needed (grub.cfg, gshadow, crontab): recorded as
    empty placeholders so their owner and mode can still be checked
"""
from __future__ import annotations

import json
import os
import socket
import stat as stat_mod
from datetime import datetime, timezone
from pathlib import Path

from .catalog import SYSCTL_KEYS
from .hostview import SNAPSHOT_MANIFEST, LiveHost

CONTENT_GLOBS = [
    "/etc/os-release", "/etc/hostname",
    "/etc/ssh/sshd_config", "/etc/ssh/sshd_config.d/*.conf",
    "/etc/sysctl.conf", "/etc/sysctl.d/*.conf", "/run/sysctl.d/*.conf",
    "/usr/local/lib/sysctl.d/*.conf", "/usr/lib/sysctl.d/*.conf", "/lib/sysctl.d/*.conf",
    "/proc/mounts", "/proc/modules",
    "/etc/modprobe.d/*.conf", "/usr/lib/modprobe.d/*.conf", "/lib/modprobe.d/*.conf",
    "/etc/default/grub", "/sys/module/apparmor/parameters/enabled", "/etc/selinux/config",
    "/etc/issue", "/etc/issue.net",
    "/var/lib/dpkg/status", "/etc/ufw/ufw.conf",
    "/etc/login.defs", "/etc/security/pwquality.conf", "/etc/security/pwquality.conf.d/*.conf",
    "/etc/security/faillock.conf", "/etc/security/faillock.conf.d/*.conf",
    "/etc/pam.d/common-auth", "/etc/pam.d/system-auth", "/etc/pam.d/password-auth",
    "/etc/passwd", "/etc/group", "/etc/sudoers", "/etc/sudoers.d/*",
    "/etc/systemd/journald.conf", "/etc/systemd/journald.conf.d/*.conf",
    "/etc/audit/audit.rules", "/etc/audit/rules.d/*.rules",
]
PLACEHOLDER_PATHS = ["/boot/grub/grub.cfg", "/boot/grub2/grub.cfg", "/etc/gshadow", "/etc/crontab"]
DIR_PATHS = ["/etc/cron.d", "/var/log/journal", "/var/lib/rpm", "/usr/lib/sysimage/rpm"]


def redact_shadow(text: str) -> str:
    out = []
    for line in text.splitlines():
        f = line.split(":")
        if len(f) >= 2:
            pw = f[1]
            if pw in ("", "!", "*", "!!", "!*"):
                pass                                  # no hash present: keep as is
            elif pw[0] in "!*":
                f[1] = "!"                            # locked account with a hash behind it
            else:
                f[1] = "$REDACTED$"                   # usable password: state only
        out.append(":".join(f))
    return "\n".join(out) + "\n"


def collect(root: str | Path, out: Path) -> dict:
    """Snapshot `root` into `out`. Returns the manifest written to _snapshot.json."""
    host = LiveHost(root)
    out = Path(out)
    if out.exists() and any(out.iterdir()):
        raise FileExistsError(f"{out} is not empty; choose a new folder")
    out.mkdir(parents=True, exist_ok=True)
    stats: dict[str, dict] = {}
    skipped: list[str] = []

    def record(path: str) -> None:
        st = os.lstat(host._p(path))
        stats[path] = {"mode": f"{stat_mod.S_IMODE(st.st_mode):04o}", "uid": st.st_uid,
                       "gid": st.st_gid, "is_dir": stat_mod.S_ISDIR(st.st_mode)}

    def dest(path: str) -> Path:
        d = out / path.lstrip("/")
        d.parent.mkdir(parents=True, exist_ok=True)
        return d

    def copy(path: str, text: str) -> None:
        dest(path).write_text(text, encoding="utf-8")
        record(path)

    paths = [p for g in CONTENT_GLOBS for p in host.glob(g)]
    paths += ["/proc/sys/" + k.replace(".", "/") for k in SYSCTL_KEYS]
    for path in dict.fromkeys(paths):
        try:
            text = host.read_text(path)
        except PermissionError:
            skipped.append(path)
            continue
        if text is not None:
            copy(path, text)
    try:
        shadow = host.read_text("/etc/shadow")
        if shadow is not None:
            copy("/etc/shadow", redact_shadow(shadow))
    except PermissionError:
        skipped.append("/etc/shadow")
    for path in PLACEHOLDER_PATHS:
        if host.exists(path):
            dest(path).write_text("", encoding="utf-8")
            record(path)
    for path in DIR_PATHS:
        if host.is_dir(path):
            dest(path).mkdir(parents=True, exist_ok=True)
            (dest(path) / ".keep").write_text("", encoding="utf-8")   # survives git/zip
            record(path)
    for wants in host.glob("/etc/systemd/system/*.wants"):
        for unit in host.listdir(wants):
            dest(f"{wants}/{unit}").write_text("", encoding="utf-8")   # symlink -> marker

    manifest = {
        "hostname": host.hostname or socket.gethostname(),
        "os": host.os_name,
        "collected_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "collected_from_root": str(root),
        "skipped_unreadable": skipped,
        "stat": stats,
    }
    (out / SNAPSHOT_MANIFEST).write_text(json.dumps(manifest, indent=2), encoding="utf-8")
    return manifest
