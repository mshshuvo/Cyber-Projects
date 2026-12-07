"""Judge each change: how serious it is, and does it weaken or strengthen the host?

A drift report that treats `MaxAuthTries 4 -> 3` like `PermitRootLogin no -> yes`
is one people stop reading. Where direction can be decided from the value it is.
Otherwise it is REVIEW, which is never treated as safe.
"""
from __future__ import annotations

import re
from dataclasses import dataclass

HIGH, MEDIUM, LOW = "High", "Medium", "Low"
WEAKER, STRONGER, REVIEW = "weaker", "stronger", "review"
RANK = {HIGH: 3, MEDIUM: 2, LOW: 1}

# section -> (ISO/IEC 27001:2022, NIST CSF 2.0, PCI DSS v4.0.1)
FRAMEWORKS = {
    "sshd": ("A.8.5, A.8.9", "PR.PS-01, PR.AA-03", "2.2.1, 2.2.7"),
    "sysctl": ("A.8.9, A.8.20", "PR.PS-01", "2.2.1, 2.2.6"),
    "account": ("A.5.16, A.5.18", "PR.AA-01", "8.2.4"),
    "group": ("A.8.2, A.5.18", "PR.AA-05", "7.2.2"),
    "sudoers": ("A.8.2", "PR.AA-05", "7.2.2"),
    "sshkey": ("A.5.17, A.8.5", "PR.AA-01", "8.2.4"),
    "listen": ("A.8.20, A.8.9", "PR.IR-01", "2.2.4"),
    "service": ("A.8.9, A.8.19", "PR.PS-05", "2.2.4"),
    "cron": ("A.8.19, A.8.9", "DE.CM-09", "11.5.2"),
    "file": ("A.8.9, A.8.32", "PR.PS-01, DE.CM-09", "11.5.2"),
    "mount": ("A.8.9", "PR.PS-01", "2.2.6"),
    "modprobe": ("A.8.9, A.7.10", "PR.PS-01", "2.2.4"),
    "suid": ("A.8.18", "PR.AA-05, DE.CM-09", "11.5.2"),
    "package": ("A.8.19, A.8.8", "PR.PS-02", "6.3.3"),
}

# Ordered best -> worst
_ORDERED = {
    "permitrootlogin": (HIGH, ["no", "forced-commands-only", "prohibit-password", "yes"]),
    "passwordauthentication": (HIGH, ["no", "yes"]),
    "permitemptypasswords": (HIGH, ["no", "yes"]),
    "kbdinteractiveauthentication": (MEDIUM, ["no", "yes"]),
    "hostbasedauthentication": (HIGH, ["no", "yes"]),
    "ignorerhosts": (MEDIUM, ["yes", "shosts-only", "no"]),
    "x11forwarding": (LOW, ["no", "yes"]),
    "allowtcpforwarding": (MEDIUM, ["no", "local", "yes"]),
    "permittunnel": (MEDIUM, ["no", "yes"]),
    "permituserenvironment": (MEDIUM, ["no", "yes"]),
    "usepam": (MEDIUM, ["yes", "no"]),
    "loglevel": (MEDIUM, ["VERBOSE", "INFO", "ERROR", "FATAL", "QUIET"]),
}
# Lower is stricter. For the first group 0 means "no limit", the worst value.
_LOWER = {"maxauthtries": False, "logingracetime": True, "clientaliveinterval": True,
          "clientalivecountmax": True}
_WEAK_CRYPTO = re.compile(r"cbc|3des|arcfour|md5|sha1(?!\d)|umac-64|group1-|group14-sha1")
_SYSCTL_GOOD = {
    "kernel.randomize_va_space": ({"2"}, HIGH), "kernel.kptr_restrict": ({"1", "2"}, MEDIUM),
    "kernel.dmesg_restrict": ({"1"}, LOW), "kernel.yama.ptrace_scope": ({"1", "2", "3"}, MEDIUM),
    "fs.protected_symlinks": ({"1"}, MEDIUM), "fs.protected_hardlinks": ({"1"}, MEDIUM),
    "fs.suid_dumpable": ({"0"}, MEDIUM), "net.ipv4.ip_forward": ({"0"}, HIGH),
    "net.ipv4.tcp_syncookies": ({"1"}, MEDIUM),
    "net.ipv4.conf.all.accept_redirects": ({"0"}, MEDIUM),
    "net.ipv4.conf.all.send_redirects": ({"0"}, MEDIUM),
    "net.ipv4.conf.all.accept_source_route": ({"0"}, MEDIUM),
    "net.ipv4.conf.all.rp_filter": ({"1", "2"}, MEDIUM),
    "net.ipv4.conf.all.log_martians": ({"1"}, LOW),
    "net.ipv6.conf.all.accept_redirects": ({"0"}, MEDIUM),
}
_SECURITY_PACKAGES = {"auditd", "aide", "fail2ban", "ufw", "nftables", "apparmor", "rsyslog",
                      "libpam-pwquality", "unattended-upgrades", "clamav"}
_RISKY_PACKAGES = {"telnetd", "rsh-server", "nmap", "netcat-traditional", "netcat-openbsd",
                   "socat", "tcpdump", "gcc", "gdb", "vsftpd", "tftpd-hpa", "anydesk"}
_SECURITY_SERVICES = re.compile(r"^(auditd|rsyslog|ufw|nftables|apparmor|fail2ban|chrony\w*|"
                                r"systemd-timesyncd|unattended-upgrades)\b")


@dataclass(frozen=True)
class Verdict:
    severity: str
    direction: str
    why: str


def _by_presence(old: str | None, new: str | None, added: Verdict, removed: Verdict,
                 changed: Verdict) -> Verdict:
    return added if old is None else removed if new is None else changed


def _sshd(kw: str, old: str | None, new: str | None) -> Verdict:
    if kw in _ORDERED:
        sev, order = _ORDERED[kw]
        low = [x.lower() for x in order]
        if old and new and old.lower() in low and new.lower() in low:
            a, b = low.index(old.lower()), low.index(new.lower())
            return Verdict(sev, WEAKER if b > a else STRONGER,
                           f"SSH {kw} is now {'less' if b > a else 'more'} restrictive")
        return Verdict(sev, REVIEW, f"SSH {kw} changed")
    if kw in _LOWER and (old or "").isdigit() and (new or "").isdigit():
        def cost(v: str) -> float:
            return float("inf") if _LOWER[kw] and v == "0" else int(v)
        worse = cost(new) > cost(old)
        return Verdict(MEDIUM, WEAKER if worse else STRONGER,
                       f"SSH {kw} limit {'relaxed' if worse else 'tightened'}")
    if kw in ("ciphers", "macs", "kexalgorithms"):
        def weak(v: str | None) -> set[str]:
            # A leading '-' removes algorithms from the default, so it adds nothing weak.
            return set() if not v or v.startswith("-") else {
                a for a in v.lstrip("+^").split(",") if _WEAK_CRYPTO.search(a)}
        more, fewer = weak(new) - weak(old), weak(old) - weak(new)
        if more:
            return Verdict(HIGH, WEAKER, f"SSH now offers weak {kw}: {', '.join(sorted(more))}")
        if fewer:
            return Verdict(MEDIUM, STRONGER, f"Weak SSH {kw} removed")
        return Verdict(MEDIUM, REVIEW, f"SSH {kw} changed")
    if kw in ("allowusers", "allowgroups"):
        if new in (None, "(any)"):
            return Verdict(HIGH, WEAKER, f"SSH {kw} restriction removed")
        if old in (None, "(any)"):
            return Verdict(MEDIUM, STRONGER, f"SSH {kw} restriction added")
        extra = set(new.split()) - set(old.split())
        return Verdict(MEDIUM, WEAKER if extra else STRONGER,
                       f"SSH {kw} {'widened' if extra else 'narrowed'}")
    if kw in ("authorizedkeyscommand", "authorizedkeysfile"):
        return Verdict(HIGH, REVIEW, "The source of trusted SSH keys changed")
    return Verdict(MEDIUM, REVIEW, f"SSH {kw} changed")


def _mode(value: str | None) -> int:
    m = re.search(r"mode=(\d+)", value or "")
    return int(m.group(1), 8) if m else 0


def judge(key: str, old: str | None, new: str | None, baseline: dict[str, str]) -> Verdict:
    """Judge one change. old/new are None when the key is absent on that side."""
    section, _, name = key.partition(".")
    if section == "sshd":
        m = re.match(r"match\(.*\)\.(\w+)$", name)
        kw = m.group(1) if m else name
        if m:  # a Match override is judged against the global value it overrides
            old = baseline.get(f"sshd.{kw}") if old is None else old
            new = baseline.get(f"sshd.{kw}") if new is None else new
            if old == new:
                return Verdict(LOW, REVIEW, f"Match block for {kw} repeats the global value")
        return _sshd(kw, old, new)
    if section == "sysctl":
        good, sev = _SYSCTL_GOOD.get(name, (set(), MEDIUM))
        if old in good and new not in good:
            return Verdict(sev, WEAKER, "Kernel parameter moved off its hardened value")
        if new in good and old not in good:
            return Verdict(sev, STRONGER, "Kernel parameter moved to its hardened value")
        return Verdict(LOW, REVIEW, "Kernel parameter changed")
    if section == "account":
        if "password=empty" in (new or "") and "password=empty" not in (old or ""):
            return Verdict(HIGH, WEAKER, "Account has an empty password")
        if name != "root" and (new or "").startswith("uid=0 ") and \
                not (old or "").startswith("uid=0 "):
            return Verdict(HIGH, WEAKER, "Second account with UID 0 (full root)")
        login = bool(new) and not re.search(r"shell=\S*(nologin|false)\b", new)
        if new and old:
            was_login = not re.search(r"shell=\S*(nologin|false)\b", old)
            if login and not was_login:
                return Verdict(HIGH, WEAKER, "Service account given a login shell")
            if was_login and not login:
                return Verdict(MEDIUM, STRONGER, "Account login shell removed")
            unlocked = "password=set" in new and "password=set" not in old
            locked = "password=locked" in new and "password=set" in old
            if unlocked or locked:
                return Verdict(MEDIUM, WEAKER if unlocked else STRONGER,
                               f"Account password {'activated' if unlocked else 'locked'}")
        return _by_presence(
            old, new, Verdict(HIGH if login else LOW, WEAKER if login else REVIEW,
                              "New login account" if login else "New service account"),
            Verdict(LOW, REVIEW, "Account removed"), Verdict(MEDIUM, REVIEW, "Account changed"))
    if section == "group":
        return _by_presence(old, new, Verdict(HIGH, WEAKER, "Added to a privileged group"),
                            Verdict(LOW, STRONGER, "Removed from a privileged group"),
                            Verdict(MEDIUM, REVIEW, "Group entry changed"))
    if section == "sudoers":
        if name.startswith("Defaults"):
            off = re.search(r"!(authenticate|use_pty|requiretty|log\w*|syslog)\b", name)
            safe = not off and re.search(r"\b(use_pty|requiretty|logfile|log_\w+)\b", name)
            if (old is None and off) or (new is None and safe):
                return Verdict(HIGH if "!authenticate" in name else MEDIUM, WEAKER,
                               "sudo safeguard disabled or removed")
            if off or safe:
                return Verdict(LOW, STRONGER, "sudo safeguard added or restored")
            return Verdict(MEDIUM, REVIEW, "sudo default changed")
        broad = "NOPASSWD" in name or re.search(r"\bALL$", name)
        return _by_presence(old, new, Verdict(HIGH if broad else MEDIUM, WEAKER, "New sudo grant"),
                            Verdict(LOW, STRONGER, "sudo grant removed"),
                            Verdict(MEDIUM, REVIEW, "sudo grant changed"))
    if section == "sshkey":
        return _by_presence(old, new, Verdict(HIGH, WEAKER, "New SSH key can log in"),
                            Verdict(LOW, STRONGER, "SSH key removed"),
                            Verdict(MEDIUM, REVIEW, "SSH key restrictions changed"))
    if section == "listen":
        local = re.search(r"\.(127\.|::1:\d+$)", key)
        return _by_presence(
            old, new, Verdict(LOW, REVIEW, "New loopback listener") if local
            else Verdict(HIGH, WEAKER, "New network listener"),
            Verdict(LOW, STRONGER, "Listener closed"), Verdict(LOW, REVIEW, "Listener changed"))
    if section == "service":
        if _SECURITY_SERVICES.match(name):
            return (Verdict(HIGH, WEAKER, "Security service no longer starts at boot")
                    if new is None else Verdict(LOW, STRONGER, "Security service enabled"))
        return _by_presence(old, new, Verdict(MEDIUM, WEAKER, "New service starts at boot"),
                            Verdict(LOW, REVIEW, "Service disabled"),
                            Verdict(LOW, REVIEW, "Service changed"))
    if section in ("file", "cron"):
        if old and new and _mode(new) & 0o022 & ~_mode(old):
            return Verdict(HIGH, WEAKER, "File became group- or world-writable")
        if "ld.so.preload" in name and new:
            return Verdict(HIGH, WEAKER, "Library preloaded into every process")
        if re.search(r"/(audit|pam\.d|nftables|iptables|ufw)\b", name):
            if new is None:
                return Verdict(HIGH, WEAKER, "Audit, PAM or firewall file removed")
            return Verdict(HIGH, REVIEW, "Audit, PAM or firewall file changed")
        return Verdict(MEDIUM, REVIEW, "Scheduled job changed" if section == "cron"
                       else "Monitored file changed")
    if section == "mount":
        a, b = ({o for o in (v or "").split(",") if o != "none"} for v in (old, new))
        if a - b:
            return Verdict(MEDIUM, WEAKER, f"Mount lost {', '.join(sorted(a - b))}")
        return Verdict(LOW, STRONGER if b - a else REVIEW, "Mount options changed")
    if section == "modprobe":
        return (Verdict(MEDIUM, WEAKER, "Kernel module is loadable again") if new is None
                else Verdict(LOW, STRONGER, "Kernel module blocked"))
    if section == "suid":
        return _by_presence(old, new, Verdict(HIGH, WEAKER, "New SUID/SGID program"),
                            Verdict(LOW, STRONGER, "SUID/SGID program removed"),
                            Verdict(MEDIUM, REVIEW, "SUID/SGID mode or owner changed"))
    if section == "package":
        if new is None and name in _SECURITY_PACKAGES:
            return Verdict(HIGH, WEAKER, "Security package removed")
        if old is None and name in _RISKY_PACKAGES:
            return Verdict(MEDIUM, WEAKER, "Dual-use or insecure package installed")
        return Verdict(LOW, REVIEW, "Package added, removed or updated")
    return Verdict(MEDIUM, REVIEW, "Setting changed")
