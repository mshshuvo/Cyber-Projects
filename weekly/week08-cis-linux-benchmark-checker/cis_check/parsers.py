"""Parsers that reproduce how Linux actually resolves configuration.

Most false PASSes in hand-rolled hardening scripts come from grepping one file.
The parsers here follow the real precedence rules:

  sshd       OpenSSH uses the FIRST value it reads for a keyword, and Include is
             expanded in place. On Ubuntu and most cloud images sshd_config starts
             with `Include /etc/ssh/sshd_config.d/*.conf`, so a drop-in beats the
             main file. Unset keywords fall back to compiled-in defaults.
  sysctl     systemd-sysctl reads *.conf from /etc, /run and /usr/lib sysctl.d
             (same file name: /etc wins), in lexical order of file name, then
             /etc/sysctl.conf; the LAST assignment wins. The running value lives
             in /proc/sys and can differ from what will be applied at boot.
  PAM/sudo   key = value files with .d drop-ins; sudoers #includedir / @includedir.
"""
from __future__ import annotations

import re
from dataclasses import dataclass

from .hostview import HostView

# --------------------------------------------------------------------------- sshd

#: OpenSSH 9.x compiled-in defaults for the keywords this tool checks.
SSHD_DEFAULTS: dict[str, str] = {
    "permitrootlogin": "prohibit-password",
    "permitemptypasswords": "no",
    "passwordauthentication": "yes",
    "hostbasedauthentication": "no",
    "ignorerhosts": "yes",
    "x11forwarding": "no",
    "maxauthtries": "6",
    "logingracetime": "120",
    "clientaliveinterval": "0",
    "clientalivecountmax": "3",
    "loglevel": "INFO",
    "permituserenvironment": "no",
    "maxstartups": "10:30:100",
    "banner": "none",
}


@dataclass(frozen=True)
class Setting:
    value: str
    source: str      # "file:line" or "default"


@dataclass
class SshdConfig:
    effective: dict[str, Setting]          # keyword (lower case) -> winning value
    ignored: dict[str, list[Setting]]      # later values sshd silently ignores


def parse_sshd(host: HostView, path: str = "/etc/ssh/sshd_config") -> SshdConfig | None:
    """Effective global sshd settings, or None if sshd_config is absent."""
    def build() -> SshdConfig | None:
        if host.read_text(path) is None:
            return None
        cfg = SshdConfig({}, {})
        _sshd_file(host, path, cfg, depth=0)
        for key, value in SSHD_DEFAULTS.items():
            cfg.effective.setdefault(key, Setting(value, "default"))
        return cfg
    return host.cached("sshd:" + path, build)


def _sshd_file(host: HostView, path: str, cfg: SshdConfig, depth: int) -> None:
    if depth > 8:                                    # sshd's own limit is similar
        return
    text = host.read_text(path)
    if text is None:
        return
    for lineno, raw in enumerate(text.splitlines(), 1):
        line = raw.split("#", 1)[0].strip()
        if not line:
            continue
        parts = re.split(r"\s+|=", line, maxsplit=1)
        key = parts[0].lower()
        value = parts[1].strip() if len(parts) > 1 else ""
        if key == "match":
            # Conditional block until end of file: not part of the global config.
            return
        if key == "include":
            for pattern in value.split():
                if not pattern.startswith("/"):
                    pattern = "/etc/ssh/" + pattern
                for inc in host.glob(pattern):
                    _sshd_file(host, inc, cfg, depth + 1)
            continue
        if key not in cfg.effective:                 # first value wins
            cfg.effective[key] = Setting(value, f"{path}:{lineno}")
        else:
            cfg.ignored.setdefault(key, []).append(Setting(value, f"{path}:{lineno}"))


# ------------------------------------------------------------------------- sysctl

SYSCTL_DIRS = ("/etc/sysctl.d", "/run/sysctl.d", "/usr/local/lib/sysctl.d",
               "/usr/lib/sysctl.d", "/lib/sysctl.d")


def sysctl_running(host: HostView, key: str) -> str | None:
    text = host.read_text("/proc/sys/" + key.replace(".", "/"))
    return None if text is None else " ".join(text.split())


def sysctl_persisted(host: HostView) -> dict[str, Setting]:
    """The values systemd-sysctl will apply at the next boot."""
    def build() -> dict[str, Setting]:
        chosen: dict[str, str] = {}                  # file name -> path; earlier dir wins
        for d in SYSCTL_DIRS:
            for path in host.glob(d + "/*.conf"):
                chosen.setdefault(path.rsplit("/", 1)[1], path)
        order = [chosen[name] for name in sorted(chosen)] + ["/etc/sysctl.conf"]
        values: dict[str, Setting] = {}
        for path in order:
            text = host.read_text(path) or ""
            for lineno, raw in enumerate(text.splitlines(), 1):
                line = raw.strip()
                if not line or line[0] in "#;" or "=" not in line:
                    continue
                k, v = line.lstrip("-").split("=", 1)
                k = k.strip().replace("/", ".")
                values[k] = Setting(" ".join(v.split()), f"{path}:{lineno}")  # last wins
        return values
    return host.cached("sysctl_persisted", build)


# ------------------------------------------------------------ simple config files

def parse_kv(text: str, sep: str | None = None) -> dict[str, str]:
    """`KEY value` (sep=None) or `key = value` files; later lines win; keys as written."""
    out: dict[str, str] = {}
    for raw in text.splitlines():
        line = raw.split("#", 1)[0].strip()
        if not line:
            continue
        if sep:
            if sep not in line:
                out[line] = ""
                continue
            k, v = line.split(sep, 1)
        else:
            bits = line.split(None, 1)
            k, v = bits[0], bits[1] if len(bits) > 1 else ""
        out[k.strip()] = v.strip()
    return out


def parse_kv_with_dropins(host: HostView, main: str, dropin_glob: str) -> dict[str, str] | None:
    """`key = value` main file overlaid by drop-ins in name order. None if none exist."""
    files = [main] + host.glob(dropin_glob)
    merged: dict[str, str] = {}
    found = False
    for path in files:
        text = host.read_text(path)
        if text is not None:
            found = True
            merged.update(parse_kv(text, sep="="))
    return merged if found else None


def login_defs(host: HostView) -> dict[str, str]:
    return host.cached("login_defs",
                       lambda: parse_kv(host.read_text("/etc/login.defs") or ""))


# -------------------------------------------------------------- accounts / groups

@dataclass(frozen=True)
class PasswdEntry:
    name: str
    uid: int
    gid: int
    shell: str


def parse_passwd(text: str) -> list[PasswdEntry]:
    out = []
    for line in text.splitlines():
        f = line.split(":")
        if len(f) >= 7 and f[2].lstrip("-").isdigit():
            out.append(PasswdEntry(f[0], int(f[2]), int(f[3]) if f[3].isdigit() else -1, f[6]))
    return out


@dataclass(frozen=True)
class ShadowEntry:
    state: str               # "empty" | "locked" | "set"
    max_days: int | None     # field 5; None = no maximum


def parse_shadow(text: str) -> dict[str, ShadowEntry]:
    """user -> password state and max age. The hash itself is never returned or kept."""
    out = {}
    for line in text.splitlines():
        f = line.split(":")
        if len(f) < 2 or not f[0]:
            continue
        pw = f[1]
        state = "empty" if pw == "" else "locked" if pw[0] in "!*" else "set"
        max_days = int(f[4]) if len(f) > 4 and f[4].isdigit() else None
        out[f[0]] = ShadowEntry(state, max_days)
    return out


def group_names(host: HostView) -> dict[int, str]:
    def build() -> dict[int, str]:
        out = {0: "root"}                            # GID 0 is root on every Linux
        for line in (host.read_text("/etc/group") or "").splitlines():
            f = line.split(":")
            if len(f) >= 3 and f[2].isdigit():
                out[int(f[2])] = f[0]
        return out
    return host.cached("groups", build)


# -------------------------------------------------------------- mounts / modules

def mounts(host: HostView) -> dict[str, set[str]]:
    """mount point -> options, from /proc/mounts (the last mount on a point wins)."""
    def build() -> dict[str, set[str]]:
        out: dict[str, set[str]] = {}
        for line in (host.read_text("/proc/mounts") or "").splitlines():
            f = line.split()
            if len(f) >= 4:
                out[f[1]] = set(f[3].split(","))
        return out
    return host.cached("mounts", build)


def loaded_modules(host: HostView) -> set[str]:
    return host.cached("modules", lambda: {
        line.split()[0] for line in (host.read_text("/proc/modules") or "").splitlines()
        if line.strip()})


def modprobe_directives(host: HostView) -> dict[str, list[tuple[str, str]]]:
    """module -> [(directive, rest)] for install/blacklist lines in modprobe.d."""
    def build() -> dict[str, list[tuple[str, str]]]:
        out: dict[str, list[tuple[str, str]]] = {}
        for d in ("/etc/modprobe.d", "/run/modprobe.d", "/usr/lib/modprobe.d", "/lib/modprobe.d"):
            for path in host.glob(d + "/*.conf"):
                for raw in (host.read_text(path) or "").splitlines():
                    f = raw.split("#", 1)[0].split(None, 2)
                    if len(f) >= 2 and f[0] in ("install", "blacklist"):
                        name = f[1].replace("-", "_")
                        out.setdefault(name, []).append((f[0], f[2] if len(f) > 2 else ""))
        return out
    return host.cached("modprobe", build)


# ------------------------------------------------------------- services/packages

def enabled_units(host: HostView) -> set[str]:
    """Units enabled through *.wants symlinks under /etc/systemd/system."""
    def build() -> set[str]:
        units: set[str] = set()
        for d in host.glob("/etc/systemd/system/*.wants"):
            units.update(host.listdir(d))
        return units
    return host.cached("units", build)


def dpkg_installed(host: HostView) -> set[str] | None:
    """Installed Debian packages, or None when the host has no dpkg database."""
    def build() -> set[str] | None:
        text = host.read_text("/var/lib/dpkg/status")
        if text is None:
            return None
        installed = set()
        for stanza in text.split("\n\n"):
            name = status = ""
            for line in stanza.splitlines():
                if line.startswith("Package:"):
                    name = line.split(":", 1)[1].strip()
                elif line.startswith("Status:"):
                    status = line.split(":", 1)[1].strip()
            if name and status.endswith(" installed") and status.startswith("install"):
                installed.add(name)
        return installed
    return host.cached("dpkg", build)


# ----------------------------------------------------------------- sudo / audit

def sudoers_lines(host: HostView) -> list[tuple[str, str]] | None:
    """(source, line) for every non-comment sudoers line, following include dirs."""
    if host.read_text("/etc/sudoers") is None:
        return None
    out: list[tuple[str, str]] = []
    seen: set[str] = set()

    def walk(path: str, depth: int) -> None:
        if path in seen or depth > 4:
            return
        seen.add(path)
        for lineno, raw in enumerate((host.read_text(path) or "").splitlines(), 1):
            line = raw.strip()
            m = re.match(r"^[#@]includedir\s+(\S+)", line)
            if m:
                for name in host.listdir(m.group(1)):
                    # sudo skips names containing '.' or ending in '~'
                    if "." not in name and not name.endswith("~"):
                        walk(m.group(1).rstrip("/") + "/" + name, depth + 1)
                continue
            m = re.match(r"^[#@]include\s+(\S+)", line)
            if m:
                walk(m.group(1), depth + 1)
                continue
            if line and not line.startswith("#"):
                out.append((f"{path}:{lineno}", line))
    walk("/etc/sudoers", 0)
    return out


def sudo_defaults(lines: list[tuple[str, str]]) -> dict[str, tuple[str, str]]:
    """Global `Defaults` flags/values -> (value, source). '!flag' records 'off'."""
    out: dict[str, tuple[str, str]] = {}
    for source, line in lines:
        m = re.match(r"^Defaults\s+(.*)$", line)        # global Defaults only
        if not m:
            continue
        for item in re.split(r",\s*", m.group(1)):
            item = item.strip()
            if not item:
                continue
            if "=" in item:
                k, v = item.split("=", 1)
                out[k.strip().rstrip("+-")] = (v.strip().strip('"'), source)
            elif item.startswith("!"):
                out[item[1:]] = ("off", source)
            else:
                out[item] = ("on", source)
    return out


def audit_rules(host: HostView) -> list[str]:
    def build() -> list[str]:
        files = host.glob("/etc/audit/rules.d/*.rules")
        if not files:
            files = ["/etc/audit/audit.rules"]
        lines: list[str] = []
        for path in files:
            lines += [l.strip() for l in (host.read_text(path) or "").splitlines()
                      if l.strip() and not l.strip().startswith("#")]
        return lines
    return host.cached("audit_rules", build)


def audit_watches(host: HostView) -> dict[str, str]:
    """path -> permissions watched, from -w and -F path= rules."""
    out: dict[str, str] = {}
    for line in audit_rules(host):
        m = re.search(r"-w\s+(\S+).*?-p\s+([rwxa]+)", line)
        if m:
            out[m.group(1)] = out.get(m.group(1), "") + m.group(2)
            continue
        m = re.search(r"-F\s+path=(\S+).*?-F\s+perm=([rwxa]+)", line)
        if m:
            out[m.group(1)] = out.get(m.group(1), "") + m.group(2)
    return out
