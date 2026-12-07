"""Read-only collection of security-relevant host configuration.

Reads files and /proc only: no commands are run, nothing is changed, and there
is no network access. Secrets are never stored: password hashes become a state
(set / locked / empty), SSH public keys become fingerprints, and cron and unit
file contents become hashes.

Output is a flat {key: value} dictionary. The text before the first dot of a
key is its section, and each section has a coverage status so that "could not
read it" is never mistaken for "it was removed".
"""
from __future__ import annotations

import base64
import hashlib
import re
import shlex
import socket
import stat
from pathlib import Path

SSHD_DEFAULTS = {
    "permitrootlogin": "prohibit-password", "passwordauthentication": "yes",
    "permitemptypasswords": "no", "kbdinteractiveauthentication": "yes",
    "pubkeyauthentication": "yes", "hostbasedauthentication": "no", "ignorerhosts": "yes",
    "maxauthtries": "6", "logingracetime": "120", "clientaliveinterval": "0",
    "clientalivecountmax": "3", "x11forwarding": "no", "allowtcpforwarding": "yes",
    "permittunnel": "no", "permituserenvironment": "no", "usepam": "no", "loglevel": "INFO",
    "ciphers": "(default)", "macs": "(default)", "kexalgorithms": "(default)",
    "allowusers": "(any)", "allowgroups": "(any)", "port": "22",
    "authorizedkeyscommand": "none", "authorizedkeysfile": ".ssh/authorized_keys",
}
SSHD_MULTI = {"allowusers", "allowgroups", "port"}  # values accumulate instead of first-wins

SYSCTLS = [
    "kernel.randomize_va_space", "kernel.kptr_restrict", "kernel.dmesg_restrict",
    "kernel.yama.ptrace_scope", "fs.protected_symlinks", "fs.protected_hardlinks",
    "fs.suid_dumpable", "net.ipv4.ip_forward", "net.ipv4.tcp_syncookies",
    "net.ipv4.conf.all.accept_redirects", "net.ipv4.conf.all.send_redirects",
    "net.ipv4.conf.all.accept_source_route", "net.ipv4.conf.all.rp_filter",
    "net.ipv4.conf.all.log_martians", "net.ipv6.conf.all.accept_redirects",
]
PRIV_GROUPS = {"root", "sudo", "wheel", "admin", "adm", "docker", "lxd", "disk", "shadow"}
MOUNTS = {"/tmp", "/var/tmp", "/dev/shm", "/home", "/var", "/var/log", "/var/log/audit", "/boot"}
HASHED_FILES = [
    "etc/pam.d/*", "etc/security/*.conf", "etc/login.defs", "etc/audit/auditd.conf",
    "etc/audit/rules.d/*.rules", "etc/audit/audit.rules", "etc/rsyslog.conf",
    "etc/rsyslog.d/*.conf", "etc/nftables.conf", "etc/iptables/*", "etc/ufw/*.rules",
    "etc/ld.so.preload", "etc/systemd/system/*.service", "etc/systemd/system/*.timer",
    "etc/systemd/system/*.d/*.conf",
]
MODE_ONLY_FILES = ["etc/passwd", "etc/group", "etc/shadow", "etc/gshadow", "etc/ssh/sshd_config"]
CRON_FILES = ["etc/crontab", "etc/cron.d/*", "etc/cron.hourly/*", "etc/cron.daily/*",
              "etc/cron.weekly/*", "etc/cron.monthly/*", "var/spool/cron/crontabs/*",
              "var/spool/cron/*"]
SUID_DIRS = ["usr/bin", "usr/sbin", "usr/lib", "usr/libexec", "usr/local", "opt"]


def _sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()[:24]


class Collector:
    """Collect from a live host (root='/') or a mounted image (root=/mnt/image)."""

    def __init__(self, root: Path | str = "/"):
        self.root = Path(root).resolve()
        self.live = self.root == Path("/")
        self.settings: dict[str, str] = {}
        self.coverage: dict[str, str] = {}

    # -- file access -------------------------------------------------------
    def _path(self, rel: str) -> Path:
        """Map a host path into the root, refusing symlinks that leave the image."""
        p = self.root / rel.lstrip("/")
        if not self.live and not p.resolve().is_relative_to(self.root):
            raise PermissionError(f"{rel} resolves outside the image")
        return p

    def _text(self, rel: str) -> str:
        return self._path(rel).read_text(encoding="utf-8", errors="replace")

    def _glob(self, pattern: str) -> list[str]:
        """Expand a pattern, raising PermissionError if a directory is unreadable."""
        base = self.root / pattern.lstrip("/").split("*")[0].rpartition("/")[0]
        if base.is_dir():
            next(base.iterdir(), None)  # pathlib's glob silently skips unreadable dirs
        return sorted(p.relative_to(self.root).as_posix()
                      for p in self.root.glob(pattern.lstrip("/")))

    def collect(self) -> tuple[dict[str, str], dict[str, str]]:
        for section in ("sshd", "sysctl", "account", "group", "sudoers", "sshkey", "listen",
                        "service", "cron", "file", "mount", "modprobe", "suid", "package"):
            try:
                status = getattr(self, f"_collect_{section}")()
            except FileNotFoundError:
                status = "absent"
            except (OSError, RuntimeError):
                status = "unreadable"
            self.coverage[section] = status or "ok"
        return self.settings, self.coverage

    # -- sections ----------------------------------------------------------
    def _collect_sshd(self) -> None:
        self.settings.update(effective_sshd(self._text, self._glob))

    def _collect_sysctl(self) -> str | None:
        if not self.live:
            return "not_collected"  # runtime values exist only on a running host
        for name in SYSCTLS:
            try:
                self.settings[f"sysctl.{name}"] = " ".join(
                    self._text("proc/sys/" + name.replace(".", "/")).split())
            except FileNotFoundError:
                pass  # kernel feature not present

    def _collect_account(self) -> None:
        states: dict[str, str] = {}
        shadow_ok = True
        try:
            for line in self._text("etc/shadow").splitlines():
                f = line.split(":")
                if len(f) > 1:
                    states[f[0]] = ("empty" if not f[1] else
                                    "locked" if f[1][0] in "!*" else "set")
        except PermissionError:
            shadow_ok = False
        if not shadow_ok:
            # Without shadow every value would look changed, so collect nothing.
            raise PermissionError("shadow")
        for line in self._text("etc/passwd").splitlines():
            f = line.split(":")
            if len(f) >= 7:
                self.settings[f"account.{f[0]}"] = (
                    f"uid={f[2]} shell={f[6]} password={states.get(f[0], 'none')}")

    def _collect_group(self) -> None:
        for line in self._text("etc/group").splitlines():
            f = line.split(":")
            if len(f) >= 4 and f[0] in PRIV_GROUPS:
                for member in filter(None, f[3].split(",")):
                    self.settings[f"group.{f[0]}.{member}"] = "member"

    def _collect_sudoers(self) -> None:
        files, seen = ["etc/sudoers"], set()
        while files:
            rel = files.pop(0)
            if rel in seen:
                continue
            seen.add(rel)
            for line in self._text(rel).replace("\\\n", " ").splitlines():
                m = re.match(r"\s*[#@](includedir|include)\s+(\S+)", line)
                if m:
                    if m.group(1) == "include":
                        files.append(m.group(2).lstrip("/"))
                    else:  # sudo skips names containing a dot or ending in ~
                        files += [p for p in self._glob(m.group(2).rstrip("/") + "/*")
                                  if "." not in Path(p).name and not p.endswith("~")]
                    continue
                line = " ".join(re.sub(r"(^|\s)#(?!\d).*", "", line).split())
                if line:
                    self.settings[f"sudoers.{line}"] = "present"

    def _collect_sshkey(self) -> str | None:
        denied = False
        for line in self._text("etc/passwd").splitlines():
            f = line.split(":")
            if len(f) < 7 or not f[5].startswith("/") or f[5] == "/":
                continue
            for name in ("authorized_keys", "authorized_keys2"):
                try:
                    text = self._text(f"{f[5]}/.ssh/{name}")
                except (FileNotFoundError, NotADirectoryError):
                    continue
                except OSError:
                    denied = True
                    continue
                for key in text.splitlines():
                    m = re.search(r"((?:ssh|ecdsa|sk)-[\w@.-]+)\s+([A-Za-z0-9+/=]{16,})", key)
                    if not m or key.lstrip().startswith("#"):
                        continue
                    try:
                        raw = base64.b64decode(m.group(2))
                    except ValueError:
                        continue
                    fp = base64.b64encode(hashlib.sha256(raw).digest()).decode().rstrip("=")
                    options = key[:m.start()].strip()
                    self.settings[f"sshkey.{f[0]}.SHA256:{fp}"] = (
                        m.group(1) + (f" options={_sha(options.encode())}" if options else ""))
        return "unreadable" if denied else None

    def _collect_listen(self) -> str | None:
        if not self.live:
            return "not_collected"
        for proto, want in (("tcp", "0A"), ("tcp6", "0A"), ("udp", "07"), ("udp6", "07")):
            try:
                text = self._text(f"proc/net/{proto}")
            except FileNotFoundError:
                continue
            for addr, port in parse_proc_net(text, want):
                if proto.startswith("udp") and port >= 32768:
                    continue  # short-lived client sockets
                self.settings[f"listen.{proto}.{addr}:{port}"] = "open"

    def _collect_service(self) -> None:
        for rel in self._glob("etc/systemd/system/*.wants/*"):
            p = Path(rel)
            self.settings[f"service.{p.name}"] = "enabled"

    def _collect_cron(self) -> None:
        self._hash_files("cron", CRON_FILES)

    def _collect_file(self) -> None:
        self._hash_files("file", HASHED_FILES)
        for rel in MODE_ONLY_FILES:
            try:
                st = self._path(rel).stat()
            except FileNotFoundError:
                continue
            self.settings[f"file./{rel}"] = (
                f"mode={stat.S_IMODE(st.st_mode):04o} owner={st.st_uid}:{st.st_gid}")

    def _hash_files(self, section: str, patterns: list[str]) -> None:
        found: dict[str, str] = {}
        for pattern in patterns:
            for rel in self._glob(pattern):
                if not (self.root / rel).is_file():
                    continue
                p = self._path(rel)
                st = p.stat()
                found[f"{section}./{rel}"] = (
                    f"mode={stat.S_IMODE(st.st_mode):04o} owner={st.st_uid}:{st.st_gid} "
                    f"sha256={_sha(p.read_bytes())}")
        self.settings.update(found)

    def _collect_mount(self) -> str | None:
        if not self.live:
            return "not_collected"
        for line in self._text("proc/mounts").splitlines():
            f = line.split()
            if len(f) >= 4 and f[1] in MOUNTS:
                opts = [o for o in ("nodev", "nosuid", "noexec") if o in f[3].split(",")]
                self.settings[f"mount.{f[1]}"] = ",".join(opts) or "none"

    def _collect_modprobe(self) -> None:
        for rel in self._glob("etc/modprobe.d/*.conf"):
            for line in self._text(rel).splitlines():
                m = re.match(r"\s*install\s+(\S+)\s+(?:/usr)?/bin/(?:false|true)\b", line)
                if m:
                    self.settings[f"modprobe.{m.group(1).replace('_', '-')}"] = "blocked"

    def _collect_suid(self) -> None:
        for d in SUID_DIRS:
            base = self.root / d
            if not base.is_dir():
                continue
            for p in base.rglob("*"):
                try:
                    st = p.lstat()
                except FileNotFoundError:
                    continue  # removed while we were walking
                if stat.S_ISREG(st.st_mode) and st.st_mode & (stat.S_ISUID | stat.S_ISGID):
                    rel = p.relative_to(self.root).as_posix()
                    self.settings[f"suid./{rel}"] = (
                        f"mode={stat.S_IMODE(st.st_mode):04o} owner={st.st_uid}:{st.st_gid}")

    def _collect_package(self) -> str | None:
        try:
            text = self._text("var/lib/dpkg/status")
        except FileNotFoundError:
            return "not_collected"  # RPM databases need a binary parser
        for block in text.split("\n\n"):
            f = dict(re.findall(r"^(Package|Status|Version): (.*)$", block, re.M))
            if f.get("Status", "").endswith(" installed") and "Package" in f:
                self.settings[f"package.{f['Package']}"] = f.get("Version", "?")
        return None


def parse_proc_net(text: str, want_state: str) -> list[tuple[str, int]]:
    """Parse /proc/net/{tcp,udp}[6]: addresses are hex, in host-order 32-bit words."""
    out = []
    for line in text.splitlines()[1:]:
        f = line.split()
        if len(f) < 4 or f[3] != want_state:
            continue
        hexaddr, hexport = f[1].split(":")
        raw = b"".join(bytes.fromhex(hexaddr[i:i + 8])[::-1] for i in range(0, len(hexaddr), 8))
        family = socket.AF_INET if len(raw) == 4 else socket.AF_INET6
        out.append((socket.inet_ntop(family, raw), int(hexport, 16)))
    return out


def effective_sshd(read, glob) -> dict[str, str]:
    """Resolve sshd configuration as sshd does.

    The first value read wins, Include files are expanded in place, and a Match
    inside an included file ends with that file. Match overrides are recorded
    separately as sshd.match(<criteria>).<keyword>.
    """
    values: dict[str, list[str]] = {}

    def walk(rel: str, match: str, depth: int) -> None:
        if depth > 16:
            raise RuntimeError("sshd Include nesting too deep")
        for line in read(rel).splitlines():
            m = re.match(r"\s*([A-Za-z0-9]+)(?:\s*=\s*|\s+)(.*\S)", line)
            if not m or line.lstrip().startswith("#"):
                continue
            kw = m.group(1).lower()
            try:
                args = shlex.split(m.group(2), comments=True)
            except ValueError:
                args = m.group(2).split()
            if not args:
                continue
            if kw == "include":
                for pattern in args:
                    full = pattern if pattern.startswith("/") else f"/etc/ssh/{pattern}"
                    for child in glob(full):
                        walk(child, match, depth + 1)
            elif kw == "match":
                match = "" if args[0].lower() == "all" else " ".join(args)
            elif kw in SSHD_DEFAULTS:
                key = f"sshd.match({match}).{kw}" if match else f"sshd.{kw}"
                if kw in SSHD_MULTI:
                    values.setdefault(key, []).extend(args)
                else:
                    value = args[0]
                    if kw in ("logingracetime", "clientaliveinterval"):
                        value = str(sshd_seconds(value))
                    elif value.lower() in ("yes", "no", "without-password"):
                        value = value.lower().replace("without-password", "prohibit-password")
                    values.setdefault(key, [value])

    walk("etc/ssh/sshd_config", "", 0)
    out = {f"sshd.{k}": v for k, v in SSHD_DEFAULTS.items()}
    out.update({k: " ".join(v) for k, v in values.items()})
    return out


def sshd_seconds(text: str) -> int | str:
    """Convert sshd time formats such as 90, 2m or 1h30m to seconds."""
    if not re.fullmatch(r"(\d+[smhdwSMHDW]?)+", text):
        return text
    unit = {"": 1, "s": 1, "m": 60, "h": 3600, "d": 86400, "w": 604800}
    return sum(int(n) * unit[u.lower()] for n, u in re.findall(r"(\d+)([a-zA-Z]?)", text))
