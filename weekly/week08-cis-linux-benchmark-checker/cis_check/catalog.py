"""The curated check catalogue.

Each check is a read-only function of a HostView that returns (status, evidence).
Checks are grouped by the top-level sections used in current CIS Linux benchmarks
(Ubuntu 22.04/24.04, Debian 12, RHEL 9 family). Recommendation numbers differ
between distributions and benchmark versions, so IDs here are this tool's own
(e.g. SSH-ROOT-LOGIN) and each check names the recommendation topic it covers.

Statuses
  PASS       meets the recommendation
  FAIL       does not meet it (evidence says why, with file:line where possible)
  EXCEPTION  FAIL covered by a valid, approved, unexpired exception (set by the engine)
  MANUAL     could not be decided from files alone (e.g. RPM database)
  NA         not applicable on this host (e.g. no sshd installed)
  ERROR      could not read something; usually "run as root"
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Callable

from . import parsers as P
from .hostview import HostView

PASS, FAIL, EXCEPTION, MANUAL, NA, ERROR = "PASS", "FAIL", "EXCEPTION", "MANUAL", "NA", "ERROR"
STATUSES = (PASS, FAIL, EXCEPTION, MANUAL, NA, ERROR)
SEVERITIES = ("High", "Medium", "Low")
WEIGHT = {"High": 3, "Medium": 2, "Low": 1}

SECTIONS = {
    1: "Initial Setup",
    2: "Services",
    3: "Network",
    4: "Host Based Firewall",
    5: "Access Control",
    6: "Logging and Auditing",
    7: "System Maintenance",
}

#: Framework mapping by control area. Per-check `pci` overrides the area default.
AREAS: dict[str, dict[str, str]] = {
    #                CIS Controls v8.1 safeguard, NIST CSF 2.0, ISO/IEC 27001:2022 Annex A, PCI DSS v4.0.1
    "hardening":   {"cis_v8": "4.1",      "nist_csf": "PR.PS-01",           "iso27001": "A.8.9",          "pci_dss": "2.2.6"},
    "services":    {"cis_v8": "4.8",      "nist_csf": "PR.PS-01, PR.PS-02", "iso27001": "A.8.9, A.8.19",  "pci_dss": "2.2.4"},
    "network":     {"cis_v8": "4.1",      "nist_csf": "PR.IR-01, PR.PS-01", "iso27001": "A.8.20, A.8.9",  "pci_dss": "2.2.6"},
    "firewall":    {"cis_v8": "4.4",      "nist_csf": "PR.IR-01",           "iso27001": "A.8.20",         "pci_dss": "1.2.1"},
    "remote":      {"cis_v8": "4.1, 4.6", "nist_csf": "PR.AA-05, PR.PS-01", "iso27001": "A.8.5, A.8.9",   "pci_dss": "2.2.7"},
    "authn":       {"cis_v8": "5.2",      "nist_csf": "PR.AA-01",           "iso27001": "A.5.17, A.8.5",  "pci_dss": "8.3"},
    "accounts":    {"cis_v8": "4.7, 5.4", "nist_csf": "PR.AA-05",           "iso27001": "A.8.2, A.5.18",  "pci_dss": "8.2.2"},
    "privilege":   {"cis_v8": "5.4, 8.5", "nist_csf": "PR.AA-05, PR.PS-04", "iso27001": "A.8.2, A.8.15",  "pci_dss": "10.2.1.2"},
    "permissions": {"cis_v8": "3.3",      "nist_csf": "PR.AA-05",           "iso27001": "A.8.3, A.8.9",   "pci_dss": "2.2.6, 7.2"},
    "logging":     {"cis_v8": "8.2",      "nist_csf": "PR.PS-04",           "iso27001": "A.8.15",         "pci_dss": "10.2.1"},
    "audit":       {"cis_v8": "8.5",      "nist_csf": "PR.PS-04, DE.CM-09", "iso27001": "A.8.15, A.8.16", "pci_dss": "10.2.1.5"},
    "time":        {"cis_v8": "8.4",      "nist_csf": "PR.PS-04",           "iso27001": "A.8.17",         "pci_dss": "10.6.1"},
}

CheckFn = Callable[[HostView], "tuple[str, str]"]


@dataclass
class Check:
    id: str
    title: str
    section: int
    severity: str
    area: str
    rationale: str
    remediation: str
    fn: CheckFn = field(repr=False)
    level: int = 1                 # CIS profile level
    pci: str = ""                  # overrides AREAS[area]["pci_dss"]

    @property
    def refs(self) -> dict[str, str]:
        refs = dict(AREAS[self.area])
        if self.pci:
            refs["pci_dss"] = self.pci
        return refs

    @property
    def section_name(self) -> str:
        return f"{self.section} {SECTIONS[self.section]}"


CATALOG: list[Check] = []


def add(**kw) -> None:
    CATALOG.append(Check(**kw))


# ======================================================================= helpers

def _octal(mode: int) -> str:
    return f"{mode:04o}"


def _seconds(value: str) -> int | None:
    """sshd time format: 60, 60s, 2m, 1h, 1m30s."""
    total, found = 0, False
    for num, unit in re.findall(r"(\d+)([smhdw]?)", value.lower()):
        total += int(num) * {"": 1, "s": 1, "m": 60, "h": 3600, "d": 86400, "w": 604800}[unit]
        found = True
    return total if found else None


def _int(value: str | None) -> int | None:
    try:
        return int(str(value).strip())
    except (TypeError, ValueError):
        return None


# ============================================================ 1 Initial Setup

def _module_check(name: str) -> CheckFn:
    def fn(h: HostView) -> tuple[str, str]:
        mod = name.replace("-", "_")
        if mod in P.loaded_modules(h):
            return FAIL, f"{name} is currently loaded (/proc/modules)"
        directives = P.modprobe_directives(h).get(mod, [])
        install = [rest for d, rest in directives if d == "install"]
        disabled = any(re.search(r"/(bin/)?(false|true)\b", r) for r in install)
        blacklisted = any(d == "blacklist" for d, _ in directives)
        if disabled:
            return PASS, "not loaded; install directive -> /bin/false" + (
                "; blacklisted" if blacklisted else "")
        if blacklisted:
            return FAIL, ("blacklisted only: blacklist stops alias autoloading, "
                          f"an explicit `modprobe {name}` still loads it")
        return FAIL, "not loaded now, but loadable on demand (no install directive)"
    return fn


for _mod, _sev in [("cramfs", "Low"), ("freevxfs", "Low"), ("hfs", "Low"), ("hfsplus", "Low"),
                   ("jffs2", "Low"), ("udf", "Low"), ("usb-storage", "Medium")]:
    add(id=f"MOD-{_mod.upper().replace('-', '')}", title=f"Ensure {_mod} kernel module is not available",
        section=1, severity=_sev, area="hardening",
        rationale="Unused filesystem and device drivers are kernel attack surface; usb-storage is also a data exfiltration path.",
        remediation=f"printf 'install {_mod} /bin/false\\nblacklist {_mod}\\n' > /etc/modprobe.d/{_mod}.conf; modprobe -r {_mod}",
        fn=_module_check(_mod))


def _mount_separate(point: str) -> CheckFn:
    def fn(h: HostView) -> tuple[str, str]:
        m = P.mounts(h)
        if not m:
            return MANUAL, "/proc/mounts not available"
        return (PASS, f"{point} is a separate mount") if point in m else \
               (FAIL, f"{point} is not a separate mount; it shares the root filesystem")
    return fn


def _mount_option(point: str, option: str) -> CheckFn:
    def fn(h: HostView) -> tuple[str, str]:
        m = P.mounts(h)
        if not m:
            return MANUAL, "/proc/mounts not available"
        if point not in m:
            return NA, f"{point} is not a separate mount (see the partition check)"
        opts = m[point]
        return (PASS, f"{point} mounted with {option}") if option in opts else \
               (FAIL, f"{point} mounted without {option} (options: {','.join(sorted(opts))})")
    return fn


add(id="MNT-TMP", title="Ensure /tmp is a separate partition", section=1, severity="Medium",
    area="hardening", fn=_mount_separate("/tmp"),
    rationale="A separate /tmp limits disk-exhaustion impact and allows nodev/nosuid/noexec.",
    remediation="systemctl unmask tmp.mount && systemctl enable --now tmp.mount (or add a tmpfs line to /etc/fstab)")
for _pt in ("/tmp", "/dev/shm"):
    for _opt, _sev in (("nodev", "Low"), ("nosuid", "Medium"), ("noexec", "Medium")):
        add(id=f"MNT-{_pt.strip('/').replace('/', '').upper()}-{_opt.upper()}",
            title=f"Ensure {_opt} option set on {_pt}", section=1, severity=_sev, area="hardening",
            fn=_mount_option(_pt, _opt),
            rationale=f"{_opt} on world-writable {_pt} blocks a common staging point for payloads and privilege escalation.",
            remediation=f"Add {_opt} to the {_pt} options in /etc/fstab, then mount -o remount {_pt}")


def _sysctl_check(pairs: list[tuple[str, set[str]]]) -> CheckFn:
    """Every key must be correct BOTH at runtime (/proc/sys) and in persisted config."""
    def fn(h: HostView) -> tuple[str, str]:
        persisted = P.sysctl_persisted(h)
        problems, good, present = [], [], 0
        for key, allowed in pairs:
            running = P.sysctl_running(h, key)
            if running is None:
                continue                              # e.g. IPv6 disabled in kernel
            present += 1
            want = "/".join(sorted(allowed))
            saved = persisted.get(key)
            run_ok = running in allowed
            save_ok = saved is not None and saved.value in allowed
            if run_ok and save_ok:
                good.append(f"{key}={running}")
            elif run_ok and saved is None:
                problems.append(f"{key}: running {running} but not pinned in any sysctl file "
                                "(relies on the boot default, which a package or runtime change can alter)")
            elif run_ok:
                problems.append(f"{key}: running {running} but {saved.source} sets {saved.value}, so it reverts at reboot")
            elif save_ok:
                problems.append(f"{key}: {saved.source} sets {saved.value} but running value is {running} "
                                "(config never loaded, or changed at runtime)")
            else:
                problems.append(f"{key}: running {running}, expected {want}" +
                                (f" ({saved.source} sets {saved.value})" if saved else " (not persisted)"))
        if not present:
            return NA, "parameter(s) not present on this kernel"
        return (FAIL, "; ".join(problems)) if problems else (PASS, ", ".join(good))
    return fn


def _sysctl_fix(pairs: list[tuple[str, set[str]]]) -> str:
    lines = [f"{k} = {sorted(v)[-1] if k != 'kernel.yama.ptrace_scope' else '1'}" for k, v in pairs]
    return ("Set in /etc/sysctl.d/60-cis.conf: " + "; ".join(lines) +
            ", then run sysctl --system")


SYSCTL_KEYS: list[str] = []          # every key any check reads; used by `collect`


def add_sysctl(id: str, title: str, section: int, severity: str, area: str,
               pairs: list[tuple[str, set[str]]], rationale: str) -> None:
    SYSCTL_KEYS.extend(k for k, _ in pairs)
    add(id=id, title=title, section=section, severity=severity, area=area,
        fn=_sysctl_check(pairs), rationale=rationale, remediation=_sysctl_fix(pairs))


add_sysctl("SYS-ASLR", "Ensure address space layout randomization is enabled", 1, "High", "hardening",
           [("kernel.randomize_va_space", {"2"})],
           "ASLR makes memory-corruption exploits far less reliable.")
add_sysctl("SYS-SUID-DUMP", "Ensure core dumps of setuid programs are restricted", 1, "Medium", "hardening",
           [("fs.suid_dumpable", {"0"})],
           "Core dumps of privileged processes can expose secrets held in memory.")
add_sysctl("SYS-PTRACE", "Ensure ptrace_scope is restricted", 1, "Low", "hardening",
           [("kernel.yama.ptrace_scope", {"1", "2", "3"})],
           "Unrestricted ptrace lets any process read the memory of others owned by the same user.")


def _mac(h: HostView) -> tuple[str, str]:
    grub = h.read_text("/etc/default/grub") or ""
    for bad in ("apparmor=0", "selinux=0", "enforcing=0"):
        if re.search(rf"GRUB_CMDLINE_LINUX[^\n]*\b{bad}\b", grub):
            return FAIL, f"/etc/default/grub kernel command line contains {bad}"
    aa = (h.read_text("/sys/module/apparmor/parameters/enabled") or "").strip()
    if aa == "Y":
        return PASS, "AppArmor enabled in the running kernel"
    sel = P.parse_kv(h.read_text("/etc/selinux/config") or "", sep="=").get("SELINUX", "")
    if sel in ("enforcing", "permissive"):
        return PASS, f"SELinux {sel} (/etc/selinux/config)" + (
            "; enforcing is required at Level 2" if sel == "permissive" else "")
    if sel == "disabled":
        return FAIL, "SELinux disabled in /etc/selinux/config"
    return FAIL, "neither AppArmor nor SELinux is enabled"


add(id="MAC-ENABLED", title="Ensure a mandatory access control system (AppArmor/SELinux) is enabled",
    section=1, severity="High", area="hardening", fn=_mac,
    rationale="MAC confines compromised services even when they run as root.",
    remediation="Ubuntu/Debian: apt install apparmor && systemctl enable --now apparmor. RHEL: set SELINUX=enforcing in /etc/selinux/config; remove selinux=0/apparmor=0 from GRUB_CMDLINE_LINUX")


def _banner(path: str) -> CheckFn:
    def fn(h: HostView) -> tuple[str, str]:
        text = h.read_text(path)
        if text is None:
            return PASS, f"{path} absent"
        leaks = re.findall(r"\\[mrsv]", text) + re.findall(
            r"(?i)\b(ubuntu|debian|red hat|rhel|centos|rocky|almalinux|fedora|suse)\b", text)
        return (FAIL, f"{path} discloses OS details: {', '.join(sorted(set(leaks)))}") if leaks else \
               (PASS, f"{path} has no OS or kernel details")
    return fn


for _path, _id in (("/etc/issue", "BAN-ISSUE"), ("/etc/issue.net", "BAN-ISSUE-NET")):
    add(id=_id, title=f"Ensure {_path} does not disclose OS information", section=1, severity="Low",
        area="hardening", fn=_banner(_path),
        rationale="OS and kernel versions in pre-login banners help attackers pick exploits.",
        remediation=f"Replace {_path} with your approved authorized-use warning, without \\m \\r \\s \\v or distribution names")


def _perm_check(paths: list[str], max_mode: int, groups: set[str], optional: bool = True) -> CheckFn:
    def fn(h: HostView) -> tuple[str, str]:
        for path in paths:
            st = h.stat(path)
            if st is None:
                continue
            if st.mode < 0:
                return MANUAL, f"{path}: snapshot has no owner/mode for this file"
            gname = P.group_names(h).get(st.gid, str(st.gid))
            owner = "root" if st.uid == 0 else f"uid {st.uid}"
            desc = f"{path} {_octal(st.mode)} {owner}:{gname}"
            issues = []
            if st.mode & ~max_mode:
                issues.append(f"mode more permissive than {_octal(max_mode)}")
            if st.uid != 0:
                issues.append("owner is not root")
            if gname not in groups:
                issues.append(f"group not {'/'.join(sorted(groups))}")
            return (FAIL, f"{desc}: {'; '.join(issues)}") if issues else (PASS, desc)
        return NA, f"{' / '.join(paths)} not present"
    return fn


def add_perm(id: str, paths: list[str], max_mode: int, section: int, severity: str,
             groups: set[str] | None = None, area: str = "permissions", rationale: str = "") -> None:
    groups = groups or {"root"}
    add(id=id, title=f"Ensure permissions on {paths[0]} are configured", section=section,
        severity=severity, area=area, fn=_perm_check(paths, max_mode, groups),
        rationale=rationale or "Weak permissions on security-relevant files allow tampering or disclosure.",
        remediation=f"chown root:{sorted(groups)[0]} {paths[0]} && chmod u-x,go-rwx {paths[0]}  "
                    f"(target {_octal(max_mode)} or stricter)")


add_perm("PERM-GRUB", ["/boot/grub/grub.cfg", "/boot/grub2/grub.cfg"], 0o600, 1, "Medium",
         area="hardening", rationale="Readable boot config reveals boot parameters and any bootloader password hash.")


# ================================================================== 2 Services

def _services(units: list[str]) -> CheckFn:
    def fn(h: HostView) -> tuple[str, str]:
        on = sorted(set(units) & P.enabled_units(h))
        return (FAIL, "enabled: " + ", ".join(on)) if on else (PASS, "not enabled")
    return fn


for _id, _name, _units, _sev in [
    ("SVC-AVAHI", "Avahi (mDNS) daemon", ["avahi-daemon.service", "avahi-daemon.socket"], "Medium"),
    ("SVC-CUPS", "CUPS print server", ["cups.service", "cups.socket", "cups.path"], "Low"),
    ("SVC-RPCBIND", "rpcbind", ["rpcbind.service", "rpcbind.socket"], "Medium"),
    ("SVC-NFS", "NFS server", ["nfs-server.service", "nfs-kernel-server.service"], "Medium"),
    ("SVC-SNMP", "SNMP daemon", ["snmpd.service"], "Medium"),
    ("SVC-FTP", "FTP server", ["vsftpd.service", "proftpd.service", "pure-ftpd.service"], "High"),
    ("SVC-TELNETD", "telnet server / inetd", ["telnet.socket", "inetd.service", "xinetd.service",
                                              "inetutils-inetd.service"], "High"),
    ("SVC-RSYNC", "rsync daemon", ["rsync.service", "rsyncd.service"], "Medium"),
]:
    add(id=_id, title=f"Ensure {_name} is not enabled unless required", section=2, severity=_sev,
        area="services", fn=_services(_units),
        pci="2.2.5" if _id in ("SVC-FTP", "SVC-TELNETD") else "",
        rationale="Every listening service is attack surface; cleartext services also expose credentials.",
        remediation=f"systemctl disable --now {' '.join(_units)} (or remove the package)")


def _packages_absent(pkgs: list[str]) -> CheckFn:
    def fn(h: HostView) -> tuple[str, str]:
        installed = P.dpkg_installed(h)
        if installed is None:
            if h.exists("/var/lib/rpm") or h.exists("/usr/lib/sysimage/rpm"):
                return MANUAL, f"RPM-based host: verify with rpm -q {' '.join(pkgs)}"
            return MANUAL, "no readable package database"
        found = sorted(set(pkgs) & installed)
        return (FAIL, "installed: " + ", ".join(found)) if found else (PASS, "not installed")
    return fn


for _id, _name, _pkgs in [
    ("PKG-TELNET", "telnet client", ["telnet", "inetutils-telnet"]),
    ("PKG-RSH", "rsh client", ["rsh-client", "rsh-redone-client"]),
    ("PKG-NIS", "NIS client", ["nis"]),
    ("PKG-TALK", "talk client", ["talk", "ntalk"]),
    ("PKG-FTP", "FTP client", ["ftp", "tnftp"]),
]:
    add(id=_id, title=f"Ensure {_name} is not installed", section=2, severity="Low", area="services",
        fn=_packages_absent(_pkgs), pci="2.2.5",
        rationale="Cleartext legacy clients invite credentials to be typed over unencrypted channels.",
        remediation=f"apt purge {' '.join(_pkgs)}")


def _time_sync(h: HostView) -> tuple[str, str]:
    units = {"chrony.service", "chronyd.service", "systemd-timesyncd.service", "ntpsec.service", "ntp.service"}
    on = sorted(units & P.enabled_units(h))
    if len(on) > 1:
        return FAIL, "more than one time daemon enabled: " + ", ".join(on)
    return (PASS, f"{on[0]} enabled") if on else (FAIL, "no time synchronization daemon enabled")


add(id="TIME-SYNC", title="Ensure a single time synchronization daemon is in use", section=2,
    severity="Medium", area="time", fn=_time_sync,
    rationale="Without synchronized clocks, log timelines across systems can't be correlated in an incident.",
    remediation="systemctl enable --now chrony (or systemd-timesyncd); disable the others")
add_perm("PERM-CRONTAB", ["/etc/crontab"], 0o600, 2, "Medium",
         rationale="A writable or readable crontab exposes or allows tampering with scheduled root jobs.")
add_perm("PERM-CRON-D", ["/etc/cron.d"], 0o700, 2, "Medium",
         rationale="Files dropped into /etc/cron.d run as the user they name, often root.")


# =================================================================== 3 Network

_NET = [
    ("NET-IP-FORWARD", "Ensure IP forwarding is disabled", "Medium",
     [("net.ipv4.ip_forward", {"0"}), ("net.ipv6.conf.all.forwarding", {"0"})],
     "A host that forwards packets can be used to bypass network segmentation."),
    ("NET-SEND-REDIRECTS", "Ensure packet redirect sending is disabled", "Low",
     [("net.ipv4.conf.all.send_redirects", {"0"}), ("net.ipv4.conf.default.send_redirects", {"0"})],
     "Only routers should send ICMP redirects."),
    ("NET-ACCEPT-REDIRECTS", "Ensure ICMP redirects are not accepted", "Medium",
     [("net.ipv4.conf.all.accept_redirects", {"0"}), ("net.ipv4.conf.default.accept_redirects", {"0"}),
      ("net.ipv6.conf.all.accept_redirects", {"0"}), ("net.ipv6.conf.default.accept_redirects", {"0"})],
     "Accepted redirects let an attacker on the segment reroute traffic through themselves."),
    ("NET-SOURCE-ROUTE", "Ensure source routed packets are not accepted", "Medium",
     [("net.ipv4.conf.all.accept_source_route", {"0"}), ("net.ipv4.conf.default.accept_source_route", {"0"})],
     "Source routing lets the sender choose the path and evade filtering."),
    ("NET-LOG-MARTIANS", "Ensure suspicious packets are logged", "Low",
     [("net.ipv4.conf.all.log_martians", {"1"}), ("net.ipv4.conf.default.log_martians", {"1"})],
     "Logging impossible-source packets helps detect spoofing."),
    ("NET-ICMP-BCAST", "Ensure broadcast ICMP requests are ignored", "Low",
     [("net.ipv4.icmp_echo_ignore_broadcasts", {"1"})],
     "Answering broadcast pings enables smurf amplification."),
    ("NET-RP-FILTER", "Ensure reverse path filtering is enabled", "Medium",
     [("net.ipv4.conf.all.rp_filter", {"1"}), ("net.ipv4.conf.default.rp_filter", {"1"})],
     "Reverse path filtering drops spoofed-source packets."),
    ("NET-SYNCOOKIES", "Ensure TCP SYN cookies are enabled", "Medium",
     [("net.ipv4.tcp_syncookies", {"1"})],
     "SYN cookies keep the host responsive during SYN floods."),
    ("NET-IPV6-RA", "Ensure IPv6 router advertisements are not accepted", "Low",
     [("net.ipv6.conf.all.accept_ra", {"0"}), ("net.ipv6.conf.default.accept_ra", {"0"})],
     "Rogue router advertisements can redirect a server's IPv6 traffic."),
]
for _id, _title, _sev, _pairs, _why in _NET:
    add_sysctl(_id, _title, 3, _sev, "network", _pairs, _why)


# ======================================================= 4 Host Based Firewall

def _firewall(h: HostView) -> tuple[str, str]:
    units = P.enabled_units(h)
    ufw = P.parse_kv(h.read_text("/etc/ufw/ufw.conf") or "", sep="=").get("ENABLED", "").lower()
    active = []
    if ufw == "yes":
        active.append("ufw (ENABLED=yes)")
    for unit in ("firewalld.service", "nftables.service", "iptables.service", "netfilter-persistent.service"):
        if unit in units:
            active.append(unit)
    if len(active) > 1:
        return FAIL, "multiple firewall managers active (rules may conflict): " + ", ".join(active)
    return (PASS, active[0]) if active else (FAIL, "no host firewall enabled (ufw, firewalld or nftables)")


add(id="FW-ENABLED", title="Ensure a single host-based firewall is enabled", section=4, severity="High",
    area="firewall", fn=_firewall,
    rationale="A host firewall is the last line of segmentation when network controls fail or are misconfigured.",
    remediation="Ubuntu: ufw default deny incoming && ufw allow <needed> && ufw enable. RHEL: systemctl enable --now firewalld")


# ============================================================ 5 Access Control

def _ssh(keyword: str, ok: Callable[[str], bool], expect: str) -> CheckFn:
    key = keyword.lower()

    def fn(h: HostView) -> tuple[str, str]:
        cfg = P.parse_sshd(h)
        if cfg is None:
            return NA, "sshd not installed (no /etc/ssh/sshd_config)"
        s = cfg.effective[key]
        where = "compiled-in default" if s.source == "default" else s.source
        ev = f"{keyword} {s.value} ({where})"
        ignored = [i for i in cfg.ignored.get(key, []) if i.value.lower() != s.value.lower()]
        if ignored:
            ev += "; ignored because the first value wins: " + ", ".join(
                f"{i.source} sets {i.value}" for i in ignored)
        return (PASS, ev) if ok(s.value) else (FAIL, f"{ev}; expected {expect}")
    return fn


def _num_le(limit: int, lo: int = 1) -> Callable[[str], bool]:
    return lambda v: (n := _int(v)) is not None and lo <= n <= limit


_SSH = [
    ("SSH-ROOT-LOGIN", "PermitRootLogin", lambda v: v.lower() == "no", "no", "High",
     "Direct root login removes individual accountability and is the first thing brute-forcers try."),
    ("SSH-EMPTY-PW", "PermitEmptyPasswords", lambda v: v.lower() == "no", "no", "High",
     "Accounts with empty passwords must never be reachable remotely."),
    ("SSH-HOSTBASED", "HostbasedAuthentication", lambda v: v.lower() == "no", "no", "Medium",
     "Host-based trust lets one compromised host log in to others."),
    ("SSH-IGNORE-RHOSTS", "IgnoreRhosts", lambda v: v.lower() == "yes", "yes", "Medium",
     ".rhosts trust files bypass authentication."),
    ("SSH-X11", "X11Forwarding", lambda v: v.lower() == "no", "no", "Low",
     "X11 forwarding exposes the client's display to a compromised server."),
    ("SSH-MAX-AUTH", "MaxAuthTries", _num_le(4), "4 or less", "Medium",
     "Fewer attempts per connection slows online guessing and makes it visible in logs."),
    ("SSH-GRACE", "LoginGraceTime", lambda v: (s := _seconds(v)) is not None and 1 <= s <= 60,
     "1-60 seconds", "Low", "Long unauthenticated windows make connection-exhaustion attacks cheaper."),
    ("SSH-LOGLEVEL", "LogLevel", lambda v: v.upper() in ("INFO", "VERBOSE"), "INFO or VERBOSE", "Low",
     "Login events and key fingerprints are needed for investigations."),
    ("SSH-USER-ENV", "PermitUserEnvironment", lambda v: v.lower() == "no", "no", "Medium",
     "User-set environment (e.g. LD_PRELOAD) can bypass restrictions."),
    ("SSH-BANNER", "Banner", lambda v: v.lower() != "none", "a path to the warning banner", "Low",
     "A pre-login warning supports prosecution and states authorized use."),
]
_SSH_FIX = {"SSH-MAX-AUTH": "4", "SSH-GRACE": "60", "SSH-LOGLEVEL": "VERBOSE",
            "SSH-BANNER": "/etc/issue.net"}
for _id, _kw, _ok, _exp, _sev, _why in _SSH:
    add(id=_id, title=f"Ensure sshd {_kw} is {_exp}", section=5, severity=_sev, area="remote",
        fn=_ssh(_kw, _ok, _exp), rationale=_why,
        remediation=f"Set `{_kw} {_SSH_FIX.get(_id, _exp)}` "
                    "in the FIRST file sshd reads (a drop-in in /etc/ssh/sshd_config.d/ "
                    "sorted before others, e.g. 00-cis.conf), then sshd -t && systemctl reload ssh")


def _ssh_idle(h: HostView) -> tuple[str, str]:
    cfg = P.parse_sshd(h)
    if cfg is None:
        return NA, "sshd not installed (no /etc/ssh/sshd_config)"
    iv, cm = cfg.effective["clientaliveinterval"], cfg.effective["clientalivecountmax"]
    i, c = _seconds(iv.value) or 0, _int(cm.value) or 0
    ev = f"ClientAliveInterval {iv.value} ({iv.source}), ClientAliveCountMax {cm.value} ({cm.source})"
    if i <= 0 or c <= 0:
        return FAIL, ev + "; idle sessions are never disconnected"
    if i * c > 900:
        return FAIL, ev + f"; idle sessions survive {i * c}s, over 15 minutes"
    return PASS, ev + f"; idle sessions end after {i * c}s"


add(id="SSH-IDLE", title="Ensure sshd idle sessions are terminated (15 minutes or less)", section=5,
    severity="Medium", area="remote", fn=_ssh_idle, pci="8.2.8",
    rationale="Unattended authenticated sessions can be hijacked; PCI DSS 8.2.8 sets 15 minutes.",
    remediation="Set ClientAliveInterval 300 and ClientAliveCountMax 3 in an early sshd_config.d drop-in")
add_perm("PERM-SSHD-CONFIG", ["/etc/ssh/sshd_config"], 0o600, 5, "Medium", area="remote",
         rationale="Non-root write access to sshd_config is a direct path to remote root.")


def _sudo_default(flag: str, need_value: bool) -> CheckFn:
    def fn(h: HostView) -> tuple[str, str]:
        lines = P.sudoers_lines(h)
        if lines is None:
            return NA, "sudo not installed (no /etc/sudoers)"
        d = P.sudo_defaults(lines).get(flag)
        if d is None or d[0] == "off":
            return FAIL, f"Defaults {flag} not set" + (f" (negated at {d[1]})" if d else "")
        return PASS, f"Defaults {flag}{'=' + d[0] if need_value else ''} ({d[1]})"
    return fn


add(id="SUDO-PTY", title="Ensure sudo commands use a pseudo terminal", section=5, severity="Medium",
    area="privilege", fn=_sudo_default("use_pty", False),
    rationale="Without use_pty, a background process started via sudo can keep access to the terminal.",
    remediation="visudo -f /etc/sudoers.d/00-cis and add: Defaults use_pty")
add(id="SUDO-LOG", title="Ensure sudo has a dedicated log file", section=5, severity="Low",
    area="privilege", fn=_sudo_default("logfile", True),
    rationale="A dedicated sudo log gives a clean record of privileged commands for review.",
    remediation='visudo -f /etc/sudoers.d/00-cis and add: Defaults logfile="/var/log/sudo.log"')


def _shadow(h: HostView) -> dict[str, P.ShadowEntry] | None:
    text = h.read_text("/etc/shadow")
    return None if text is None else P.parse_shadow(text)


def _login_defs_num(key: str, ok: Callable[[int], bool], expect: str,
                    shadow_field: bool = False) -> CheckFn:
    def fn(h: HostView) -> tuple[str, str]:
        raw = P.login_defs(h).get(key)
        n = _int(raw)
        problems = []
        if n is None or not ok(n):
            problems.append(f"/etc/login.defs {key} {raw if raw is not None else 'not set'} (expected {expect})")
        if shadow_field:                           # existing users keep their old values
            sh = _shadow(h) or {}
            bad = sorted(u for u, e in sh.items() if e.state == "set"
                         and (e.max_days is None or not ok(e.max_days)))
            if bad:
                problems.append(f"{len(bad)} user(s) with a password exceed it in /etc/shadow: "
                                + ", ".join(bad[:5]))
        return (FAIL, "; ".join(problems)) if problems else (PASS, f"{key} {n}")
    return fn


add(id="PWD-MAX-DAYS", title="Ensure password expiration is 365 days or less", section=5,
    severity="Medium", area="authn", pci="8.3.9",
    fn=_login_defs_num("PASS_MAX_DAYS", lambda n: 1 <= n <= 365, "365 or less", shadow_field=True),
    rationale="login.defs only applies to new accounts; existing users keep their old maximum.",
    remediation="Set PASS_MAX_DAYS 365 in /etc/login.defs and chage --maxdays 365 <user> for existing users")
add(id="PWD-MIN-DAYS", title="Ensure minimum days between password changes is configured", section=5,
    severity="Low", area="authn", pci="8.3.7",
    fn=_login_defs_num("PASS_MIN_DAYS", lambda n: n >= 1, "1 or more"),
    rationale="A minimum age stops users cycling straight back to a previous password.",
    remediation="Set PASS_MIN_DAYS 1 in /etc/login.defs")
add(id="PWD-WARN", title="Ensure password expiration warning is 7 days or more", section=5,
    severity="Low", area="authn",
    fn=_login_defs_num("PASS_WARN_AGE", lambda n: n >= 7, "7 or more"),
    rationale="Warning users avoids lockouts that lead to rushed, weak resets.",
    remediation="Set PASS_WARN_AGE 7 in /etc/login.defs")


def _pwquality(h: HostView) -> tuple[str, str]:
    conf = P.parse_kv_with_dropins(h, "/etc/security/pwquality.conf", "/etc/security/pwquality.conf.d/*.conf")
    if conf is None:
        return FAIL, "pwquality not configured (no /etc/security/pwquality.conf)"
    n = _int(conf.get("minlen"))
    if n is None:
        return FAIL, "minlen not set (pam_pwquality default is 8)"
    return (PASS, f"minlen = {n}") if n >= 14 else (FAIL, f"minlen = {n}; expected 14 or more")


add(id="PWD-MINLEN", title="Ensure minimum password length is 14 or more", section=5, severity="Medium",
    area="authn", pci="8.3.6", fn=_pwquality,
    rationale="Length is the strongest single factor in password guessing resistance.",
    remediation="Set minlen = 14 in /etc/security/pwquality.conf.d/50-cis.conf")


def _faillock(h: HostView) -> tuple[str, str]:
    conf = P.parse_kv_with_dropins(h, "/etc/security/faillock.conf", "/etc/security/faillock.conf.d/*.conf")
    deny = _int((conf or {}).get("deny"))
    stacks = [p for p in ("/etc/pam.d/common-auth", "/etc/pam.d/system-auth", "/etc/pam.d/password-auth")
              if "pam_faillock" in (h.read_text(p) or "")]
    if not stacks:
        return FAIL, "pam_faillock is not in the PAM auth stack, so no lockout is enforced" + (
            f" (faillock.conf deny = {deny} has no effect)" if deny else "")
    if deny is None or not 1 <= deny <= 5:
        return FAIL, f"deny = {deny if deny is not None else 'not set (default 3 applies only if set in PAM)'}; expected 1-5"
    return PASS, f"deny = {deny}; pam_faillock in {', '.join(stacks)}"


add(id="PWD-LOCKOUT", title="Ensure account lockout after 5 or fewer failed attempts", section=5,
    severity="Medium", area="authn", pci="8.3.4", fn=_faillock,
    rationale="Lockout turns online guessing from unlimited into a handful of attempts.",
    remediation="Set deny = 5 and unlock_time = 900 in /etc/security/faillock.conf and enable pam_faillock (pam-auth-update / authselect enable-feature with-faillock)")


def _umask(h: HostView) -> tuple[str, str]:
    raw = P.login_defs(h).get("UMASK")
    try:
        mask = int(raw or "", 8)
    except ValueError:
        return FAIL, "UMASK not set in /etc/login.defs"
    return (PASS, f"UMASK {raw}") if mask & 0o027 == 0o027 else \
           (FAIL, f"UMASK {raw}; expected 027 or more restrictive")


add(id="ACC-UMASK", title="Ensure default user umask is 027 or more restrictive", section=5,
    severity="Low", area="accounts", fn=_umask,
    rationale="A permissive umask makes every new file readable by all users.",
    remediation="Set UMASK 027 in /etc/login.defs")


def _system_shells(h: HostView) -> tuple[str, str]:
    uid_min = _int(P.login_defs(h).get("UID_MIN")) or 1000
    entries = P.parse_passwd(h.read_text("/etc/passwd") or "")
    allowed = ("nologin", "/bin/false", "/usr/bin/false")
    bad = [f"{e.name} ({e.shell})" for e in entries
           if e.uid < uid_min and e.name not in ("root", "sync", "shutdown", "halt")
           and not e.shell.endswith(allowed)]
    return (FAIL, "system accounts with a login shell: " + ", ".join(bad)) if bad else \
           (PASS, f"all system accounts (UID < {uid_min}) use nologin/false")


add(id="ACC-SYS-SHELL", title="Ensure system accounts do not have a valid login shell", section=5,
    severity="Medium", area="accounts", fn=_system_shells,
    rationale="Service accounts with shells become interactive footholds once their service is compromised.",
    remediation="usermod -s $(command -v nologin) <account>")


# ===================================================== 6 Logging and Auditing

def _syslog(h: HostView) -> tuple[str, str]:
    units = P.enabled_units(h)
    if "rsyslog.service" in units or "syslog-ng.service" in units:
        return PASS, "rsyslog/syslog-ng enabled"
    jd = P.parse_kv_with_dropins(h, "/etc/systemd/journald.conf", "/etc/systemd/journald.conf.d/*.conf") or {}
    storage = jd.get("Storage", "auto")
    if storage == "persistent" or (storage == "auto" and h.is_dir("/var/log/journal")):
        return PASS, f"journald Storage={storage} with /var/log/journal"
    return FAIL, f"no syslog daemon enabled and journald Storage={storage}; logs are lost at reboot"


add(id="LOG-PERSIST", title="Ensure system logs are persisted (rsyslog or persistent journald)",
    section=6, severity="Medium", area="logging", fn=_syslog,
    rationale="Volatile logs vanish at reboot, often exactly when an investigator needs them.",
    remediation="Set Storage=persistent in /etc/systemd/journald.conf.d/50-cis.conf, or enable rsyslog")


def _auditd(h: HostView) -> tuple[str, str]:
    return (PASS, "auditd.service enabled") if "auditd.service" in P.enabled_units(h) else \
           (FAIL, "auditd.service not enabled")


add(id="AUD-ENABLED", title="Ensure auditd is installed and enabled", section=6, severity="Medium",
    area="audit", level=2, fn=_auditd, pci="10.2.1",
    rationale="auditd records security-relevant system calls that syslog never sees.",
    remediation="apt install auditd audispd-plugins && systemctl enable --now auditd")

IDENTITY_FILES = ["/etc/passwd", "/etc/shadow", "/etc/group", "/etc/gshadow", "/etc/sudoers"]


def _audit_identity(h: HostView) -> tuple[str, str]:
    watches = P.audit_watches(h)
    missing = [p for p in IDENTITY_FILES if not {"w", "a"} <= set(watches.get(p, ""))]
    if len(missing) == len(IDENTITY_FILES):
        return FAIL, "no write/attribute watches on identity files"
    return (FAIL, "not watched for write/attribute changes: " + ", ".join(missing)) if missing else \
           (PASS, "all identity files watched with -p wa")


add(id="AUD-IDENTITY", title="Ensure changes to users, groups and sudoers are audited", section=6,
    severity="Medium", area="audit", level=2, fn=_audit_identity,
    rationale="Unrecorded changes to identity files are how persistence (a new UID 0 user) goes unnoticed.",
    remediation="Add '-w <file> -p wa -k identity' for each identity file to /etc/audit/rules.d/50-identity.rules; augenrules --load")


# ======================================================= 7 System Maintenance

add_perm("PERM-PASSWD", ["/etc/passwd"], 0o644, 7, "Medium")
add_perm("PERM-GROUP", ["/etc/group"], 0o644, 7, "Medium")
add_perm("PERM-SHADOW", ["/etc/shadow"], 0o640, 7, "High", groups={"root", "shadow"},
         rationale="Readable password hashes can be cracked offline.")
add_perm("PERM-GSHADOW", ["/etc/gshadow"], 0o640, 7, "Medium", groups={"root", "shadow"})


def _uid0(h: HostView) -> tuple[str, str]:
    zero = [e.name for e in P.parse_passwd(h.read_text("/etc/passwd") or "") if e.uid == 0]
    return (PASS, "only root has UID 0") if zero == ["root"] else (FAIL, "UID 0 accounts: " + ", ".join(zero))


add(id="ACC-UID0", title="Ensure root is the only UID 0 account", section=7, severity="High",
    area="accounts", fn=_uid0,
    rationale="A second UID 0 account is full root under another name, a classic persistence trick.",
    remediation="Remove or renumber any non-root UID 0 account after investigating how it got there")


def _empty_pw(h: HostView) -> tuple[str, str]:
    sh = _shadow(h)
    if sh is None:
        return ERROR, "/etc/shadow not readable"
    empty = sorted(u for u, e in sh.items() if e.state == "empty")
    return (FAIL, "accounts with an empty password: " + ", ".join(empty)) if empty else \
           (PASS, "no empty password fields (hashes are never read into the report)")


add(id="ACC-EMPTY-PW", title="Ensure no account has an empty password field", section=7, severity="High",
    area="authn", fn=_empty_pw, pci="8.3.1",
    rationale="An empty password field means anyone can log in as that account.",
    remediation="passwd -l <account> (lock) and investigate why the password was blank")


def _root_gid(h: HostView) -> tuple[str, str]:
    root = [e for e in P.parse_passwd(h.read_text("/etc/passwd") or "") if e.name == "root"]
    if not root:
        return FAIL, "no root entry in /etc/passwd"
    return (PASS, "root primary GID 0") if root[0].gid == 0 else (FAIL, f"root primary GID {root[0].gid}")


add(id="ACC-ROOT-GID", title="Ensure root's primary group is GID 0", section=7, severity="Low",
    area="accounts", fn=_root_gid,
    rationale="Files root creates inherit its group; a non-zero GID can expose them to that group.",
    remediation="usermod -g 0 root")


BY_ID: dict[str, Check] = {c.id: c for c in CATALOG}
assert len(BY_ID) == len(CATALOG), "duplicate check id"
