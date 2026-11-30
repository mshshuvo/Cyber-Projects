"""Generate the synthetic sample fleet: three snapshot folders and an exception register.

Maplecrest Credit Union is fictional. Host names, user names and settings are
invented. Password fields are already redacted, exactly as `cis_check collect`
leaves them; no real hash, credential or person appears anywhere.

  mc-web01   Ubuntu 24.04 web front end built from a cloud image. A provisioning
             drop-in re-enables root SSH login; Docker turns IP forwarding on.
  mc-db01    Ubuntu 22.04 PostgreSQL server. Mostly hardened, but a vendor tuning
             file sorts after the CIS file, and a backup account has no password.
  mc-jump01  Rocky Linux 9 bastion. The distribution's own sshd drop-in turns X11
             forwarding back on, and idle SSH sessions live 45 minutes.

Run: python sample_data/generate_sample.py
"""
from __future__ import annotations

import json
import shutil
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))
from cis_check.catalog import SYSCTL_KEYS  # noqa: E402

COLLECTED_AT = "2026-11-27T21:40:00+00:00"

GOOD_SYSCTL = {
    "kernel.randomize_va_space": "2", "fs.suid_dumpable": "0", "kernel.yama.ptrace_scope": "1",
    "net.ipv4.ip_forward": "0", "net.ipv6.conf.all.forwarding": "0",
    "net.ipv4.conf.all.send_redirects": "0", "net.ipv4.conf.default.send_redirects": "0",
    "net.ipv4.conf.all.accept_redirects": "0", "net.ipv4.conf.default.accept_redirects": "0",
    "net.ipv6.conf.all.accept_redirects": "0", "net.ipv6.conf.default.accept_redirects": "0",
    "net.ipv4.conf.all.accept_source_route": "0", "net.ipv4.conf.default.accept_source_route": "0",
    "net.ipv4.conf.all.log_martians": "1", "net.ipv4.conf.default.log_martians": "1",
    "net.ipv4.icmp_echo_ignore_broadcasts": "1",
    "net.ipv4.conf.all.rp_filter": "1", "net.ipv4.conf.default.rp_filter": "1",
    "net.ipv4.tcp_syncookies": "1",
    "net.ipv6.conf.all.accept_ra": "0", "net.ipv6.conf.default.accept_ra": "0",
}
assert set(GOOD_SYSCTL) == set(SYSCTL_KEYS)

CIS_SYSCTL_FILE = "# Managed by config management: CIS Level 1 network and kernel parameters\n" + \
    "".join(f"{k} = {v}\n" for k, v in GOOD_SYSCTL.items())

MODULES = ["cramfs", "freevxfs", "hfs", "hfsplus", "jffs2", "udf"]
MODPROBE = "".join(f"install {m} /bin/false\nblacklist {m}\n" for m in MODULES)

SSHD_HARDENED = """# Maplecrest baseline sshd_config
Include /etc/ssh/sshd_config.d/*.conf

Port 22
PermitRootLogin no
PermitEmptyPasswords no
PasswordAuthentication no
HostbasedAuthentication no
IgnoreRhosts yes
X11Forwarding no
MaxAuthTries 4
LoginGraceTime 60
ClientAliveInterval 300
ClientAliveCountMax 3
LogLevel VERBOSE
PermitUserEnvironment no
Banner /etc/issue.net
Subsystem sftp /usr/lib/openssh/sftp-server

Match Group sftp-only
    X11Forwarding yes
    ForceCommand internal-sftp
"""
BANNER = "Authorized use only. Activity on this system is monitored and logged.\n"

LOGIN_DEFS = """MAIL_DIR        /var/mail
PASS_MAX_DAYS   365
PASS_MIN_DAYS   1
PASS_WARN_AGE   7
UID_MIN         1000
UID_MAX         60000
UMASK           027
ENCRYPT_METHOD  YESCRYPT
"""
DEB_COMMON_AUTH = """auth    required                        pam_faillock.so preauth
auth    [success=1 default=ignore]      pam_unix.so nullok
auth    [default=die]                   pam_faillock.so authfail
auth    requisite                       pam_deny.so
auth    required                        pam_permit.so
"""
AUDIT_RULES = "".join(f"-w {p} -p wa -k identity\n" for p in
                      ["/etc/passwd", "/etc/shadow", "/etc/group", "/etc/gshadow", "/etc/sudoers"])

DEB_PASSWD = [
    "root:x:0:0:root:/root:/bin/bash",
    "daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin",
    "bin:x:2:2:bin:/bin:/usr/sbin/nologin",
    "sys:x:3:3:sys:/dev:/usr/sbin/nologin",
    "sync:x:4:65534:sync:/bin:/bin/sync",
    "www-data:x:33:33:www-data:/var/www:/usr/sbin/nologin",
    "_apt:x:42:65534::/nonexistent:/usr/sbin/nologin",
    "syslog:x:104:111::/home/syslog:/usr/sbin/nologin",
    "sshd:x:105:65534::/run/sshd:/usr/sbin/nologin",
    "a.okafor:x:1001:1001:Ada Okafor (fictional):/home/a.okafor:/bin/bash",
    "j.tremblay:x:1002:1002:Jules Tremblay (fictional):/home/j.tremblay:/bin/bash",
]
DEB_GROUP = ["root:x:0:", "daemon:x:1:", "bin:x:2:", "sys:x:3:", "adm:x:4:syslog",
             "www-data:x:33:", "shadow:x:42:", "sudo:x:27:a.okafor,j.tremblay",
             "syslog:x:111:", "a.okafor:x:1001:", "j.tremblay:x:1002:", "nogroup:x:65534:"]


def shadow_for(passwd: list[str], overrides: dict[str, tuple[str, str]] | None = None) -> str:
    """Redacted shadow: humans '$REDACTED$' (a password is set), system accounts locked."""
    overrides = overrides or {}
    lines = []
    for entry in passwd:
        name, uid = entry.split(":")[0], int(entry.split(":")[2])
        pw, max_days = ("$REDACTED$", "365") if uid >= 1000 else ("!", "")
        if name == "root":
            pw, max_days = "!", ""
        pw, max_days = overrides.get(name, (pw, max_days))
        lines.append(f"{name}:{pw}:20300:1:{max_days}:7:::")
    return "\n".join(lines) + "\n"


def dpkg_status(pkgs: list[str]) -> str:
    return "\n".join(f"Package: {p}\nStatus: install ok installed\nArchitecture: amd64\n" for p in pkgs)


def mounts(tmp: str | None, shm: str) -> str:
    lines = ["/dev/vda1 / ext4 rw,relatime 0 0",
             "proc /proc proc rw,nosuid,nodev,noexec,relatime 0 0",
             f"tmpfs /dev/shm tmpfs {shm} 0 0"]
    if tmp:
        lines.append(f"tmpfs /tmp tmpfs {tmp} 0 0")
    return "\n".join(lines) + "\n"


class HostBuilder:
    def __init__(self, hostname: str, os_name: str) -> None:
        self.hostname, self.os_name = hostname, os_name
        self.files: dict[str, str] = {}
        self.stats: dict[str, tuple[str, int, int, bool]] = {}
        self.units: dict[str, list[str]] = {}
        self.sysctl = dict(GOOD_SYSCTL)

    def file(self, path: str, text: str, mode: str | None = None, uid: int = 0, gid: int = 0) -> None:
        self.files[path] = text
        if mode:
            self.stats[path] = (mode, uid, gid, False)

    def dir(self, path: str, mode: str = "0755", uid: int = 0, gid: int = 0) -> None:
        self.stats[path] = (mode, uid, gid, True)

    def enable(self, target: str, *units: str) -> None:
        self.units.setdefault(target, []).extend(units)

    def write(self, root: Path) -> None:
        base = root / self.hostname
        if base.exists():
            shutil.rmtree(base)
        for k, v in self.sysctl.items():
            self.files["/proc/sys/" + k.replace(".", "/")] = v + "\n"
        for path, text in self.files.items():
            p = base / path.lstrip("/")
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(text, encoding="utf-8")
        for path, (_, _, _, is_dir) in self.stats.items():
            if is_dir:
                d = base / path.lstrip("/")
                d.mkdir(parents=True, exist_ok=True)
                (d / ".keep").write_text("", encoding="utf-8")   # git drops empty folders
        for target, units in self.units.items():
            d = base / "etc/systemd/system" / f"{target}.wants"
            d.mkdir(parents=True, exist_ok=True)
            for u in units:
                (d / u).write_text("", encoding="utf-8")
        manifest = {"hostname": self.hostname, "os": self.os_name, "collected_at": COLLECTED_AT,
                    "collected_from_root": "/", "skipped_unreadable": [],
                    "stat": {p: {"mode": m, "uid": u, "gid": g, "is_dir": d}
                             for p, (m, u, g, d) in sorted(self.stats.items())}}
        (base / "_snapshot.json").write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")


def debian_base(hostname: str, os_name: str, pkgs: list[str]) -> HostBuilder:
    h = HostBuilder(hostname, os_name)
    h.file("/etc/hostname", hostname + "\n")
    h.file("/etc/os-release", f'PRETTY_NAME="{os_name}"\nID=ubuntu\nID_LIKE=debian\n')
    h.file("/etc/ssh/sshd_config", SSHD_HARDENED, "0600")
    # Ubuntu ships loose reverse-path filtering; the CIS file sorts later and wins.
    h.file("/etc/sysctl.d/10-network-security.conf",
           "net.ipv4.conf.default.rp_filter=2\nnet.ipv4.conf.all.rp_filter=2\n")
    h.file("/etc/sysctl.d/60-cis.conf", CIS_SYSCTL_FILE)
    h.file("/etc/sysctl.conf", "# see /etc/sysctl.d\n")
    h.file("/etc/modprobe.d/cis-filesystems.conf", MODPROBE)
    h.file("/proc/mounts", mounts("rw,nosuid,nodev,noexec,relatime", "rw,nosuid,nodev,noexec,relatime"))
    h.file("/proc/modules", "ext4 1003520 1 - Live 0x0\nnf_tables 352256 0 - Live 0x0\n")
    h.file("/sys/module/apparmor/parameters/enabled", "Y\n")
    h.file("/etc/default/grub", 'GRUB_DEFAULT=0\nGRUB_CMDLINE_LINUX_DEFAULT="quiet"\nGRUB_CMDLINE_LINUX=""\n')
    h.file("/etc/issue", BANNER)
    h.file("/etc/issue.net", BANNER)
    h.file("/boot/grub/grub.cfg", "", "0600")
    h.file("/var/lib/dpkg/status", dpkg_status(pkgs))
    h.file("/etc/ufw/ufw.conf", "ENABLED=yes\nLOGLEVEL=low\n")
    h.file("/etc/login.defs", LOGIN_DEFS)
    h.file("/etc/security/pwquality.conf", "minlen = 14\ndcredit = -1\nucredit = -1\nlcredit = -1\n")
    h.file("/etc/security/faillock.conf", "deny = 5\nunlock_time = 900\n")
    h.file("/etc/pam.d/common-auth", DEB_COMMON_AUTH)
    h.file("/etc/passwd", "\n".join(DEB_PASSWD) + "\n", "0644")
    h.file("/etc/group", "\n".join(DEB_GROUP) + "\n", "0644")
    h.file("/etc/shadow", shadow_for(DEB_PASSWD), "0640", 0, 42)
    h.file("/etc/gshadow", "", "0640", 0, 42)
    # No `Defaults logfile`: missing in the shared image, so it fails everywhere.
    h.file("/etc/sudoers", "Defaults env_reset\nDefaults use_pty\n"
                           "root ALL=(ALL:ALL) ALL\n%sudo ALL=(ALL:ALL) ALL\n@includedir /etc/sudoers.d\n")
    h.file("/etc/sudoers.d/README", "# files in this directory are ignored if their name contains a dot\n")
    h.file("/etc/systemd/journald.conf", "[Journal]\nStorage=auto\n")
    h.file("/etc/audit/rules.d/50-identity.rules", AUDIT_RULES)
    h.file("/etc/crontab", "", "0600")
    h.dir("/etc/cron.d", "0700")
    h.enable("multi-user.target", "ssh.service", "chrony.service", "rsyslog.service",
             "auditd.service", "ufw.service", "cron.service")
    return h


def web01() -> HostBuilder:
    h = debian_base("mc-web01", "Ubuntu 24.04.1 LTS",
                    ["openssh-server", "nginx", "chrony", "ufw", "rsyslog", "sudo", "docker.io",
                     "libpam-pwquality", "inetutils-telnet"])
    # A provisioning drop-in, read before the main file: first value wins.
    h.file("/etc/ssh/sshd_config.d/10-provisioning.conf",
           "# added by image build pipeline - TEMPORARY, remove after first boot\nPermitRootLogin yes\n")
    h.file("/etc/ssh/sshd_config.d/50-cloud-init.conf", "PasswordAuthentication no\n")
    h.sysctl["net.ipv4.ip_forward"] = "1"          # Docker flips this at runtime
    h.file("/proc/mounts", mounts(None, "rw,nosuid,nodev,noexec,relatime"))   # /tmp on root fs
    h.file("/boot/grub/grub.cfg", "", "0444")      # update-grub default on many images
    h.file("/etc/issue.net", "Ubuntu 24.04.1 LTS\n")
    h.units["multi-user.target"].remove("auditd.service")
    h.enable("multi-user.target", "nginx.service", "docker.service", "avahi-daemon.service")
    h.enable("sockets.target", "avahi-daemon.socket", "docker.socket")
    return h


def db01() -> HostBuilder:
    passwd = DEB_PASSWD + ["postgres:x:113:120:PostgreSQL administrator:/var/lib/postgresql:/bin/bash",
                           "svc_backup:x:998:998:Backup agent:/var/lib/backup:/bin/sh"]
    h = debian_base("mc-db01", "Ubuntu 22.04.5 LTS",
                    ["openssh-server", "postgresql-16", "chrony", "ufw", "rsyslog", "sudo", "auditd",
                     "libpam-pwquality"])
    h.file("/etc/passwd", "\n".join(passwd) + "\n", "0644")
    h.file("/etc/shadow", shadow_for(passwd, {"svc_backup": ("", ""),
                                              "j.tremblay": ("$REDACTED$", "99999")}), "0640", 0, 42)
    # Vendor tuning file: 99 sorts after 60-cis, so its value is what applies at boot.
    h.file("/etc/sysctl.d/99-dbvendor-tuning.conf",
           "# Supplied by database vendor installer\nvm.swappiness = 1\n"
           "net.ipv4.conf.all.send_redirects = 1\n")
    # CIS file was updated to log martians, but sysctl --system was never run.
    h.sysctl["net.ipv4.conf.all.log_martians"] = "0"
    h.sysctl["net.ipv4.conf.default.log_martians"] = "0"
    # faillock.conf is configured, but pam_faillock was never added to the stack.
    h.file("/etc/pam.d/common-auth", "auth [success=1 default=ignore] pam_unix.so nullok\n"
                                     "auth requisite pam_deny.so\nauth required pam_permit.so\n")
    h.enable("multi-user.target", "postgresql.service")
    return h


def jump01() -> HostBuilder:
    h = HostBuilder("mc-jump01", "Rocky Linux 9.4 (Blue Onyx)")
    h.file("/etc/hostname", "mc-jump01\n")
    h.file("/etc/os-release", 'PRETTY_NAME="Rocky Linux 9.4 (Blue Onyx)"\nID="rocky"\nID_LIKE="rhel centos fedora"\n')
    sshd = (SSHD_HARDENED.replace("MaxAuthTries 4\n", "")
            .replace("ClientAliveInterval 300", "ClientAliveInterval 900")
            .replace("/usr/lib/openssh/sftp-server", "/usr/libexec/openssh/sftp-server"))
    h.file("/etc/ssh/sshd_config", sshd, "0600")
    # The real RHEL 9 vendor drop-in sets X11Forwarding yes and is read first.
    h.file("/etc/ssh/sshd_config.d/50-redhat.conf",
           "# This system is following system-wide crypto policy.\nInclude /etc/crypto-policies/back-ends/opensshserver.config\n"
           "SyslogFacility AUTHPRIV\nChallengeResponseAuthentication no\nGSSAPIAuthentication yes\n"
           "UsePAM yes\nX11Forwarding yes\nPrintMotd no\n")
    h.file("/etc/crypto-policies/back-ends/opensshserver.config", "Ciphers aes256-gcm@openssh.com,aes256-ctr\n")
    h.file("/etc/sysctl.d/60-cis.conf", CIS_SYSCTL_FILE)
    h.file("/usr/lib/sysctl.d/50-default.conf", "kernel.yama.ptrace_scope = 0\nnet.ipv4.conf.all.rp_filter = 2\n")
    h.file("/etc/sysctl.conf", "# sysctl settings are defined through files in /etc/sysctl.d\n")
    # usb-storage only blacklisted: an explicit modprobe still loads it.
    h.file("/etc/modprobe.d/cis-filesystems.conf", MODPROBE + "blacklist usb-storage\n")
    h.file("/proc/mounts", mounts("rw,nosuid,nodev,noexec,relatime", "rw,nosuid,nodev,relatime"))
    h.file("/proc/modules", "xfs 2002944 2 - Live 0x0\n")
    h.file("/etc/selinux/config", "SELINUX=enforcing\nSELINUXTYPE=targeted\n")
    h.file("/etc/default/grub", 'GRUB_CMDLINE_LINUX="crashkernel=auto rhgb quiet"\n')
    h.file("/etc/issue", BANNER)
    h.file("/etc/issue.net", BANNER)
    h.file("/boot/grub2/grub.cfg", "", "0600")
    h.dir("/var/lib/rpm")
    h.file("/etc/login.defs", LOGIN_DEFS)
    h.file("/etc/security/pwquality.conf", "minlen = 14\n")
    h.file("/etc/security/faillock.conf", "deny = 5\nunlock_time = 900\n")
    for f in ("system-auth", "password-auth"):
        h.file(f"/etc/pam.d/{f}", "auth required pam_env.so\nauth required pam_faillock.so preauth silent\n"
                                  "auth sufficient pam_unix.so\nauth [default=die] pam_faillock.so authfail\n")
    passwd = ["root:x:0:0:root:/root:/bin/bash", "bin:x:1:1:bin:/bin:/sbin/nologin",
              "daemon:x:2:2:daemon:/sbin:/sbin/nologin", "sync:x:5:0:sync:/sbin:/bin/sync",
              "shutdown:x:6:0:shutdown:/sbin:/sbin/shutdown", "halt:x:7:0:halt:/sbin:/sbin/halt",
              "sshd:x:74:74:Privilege-separated SSH:/usr/share/empty.sshd:/sbin/nologin",
              "chrony:x:992:987:chrony system user:/var/lib/chrony:/sbin/nologin",
              "s.nguyen:x:1001:1001:Sam Nguyen (fictional):/home/s.nguyen:/bin/bash",
              "a.okafor:x:1002:1002:Ada Okafor (fictional):/home/a.okafor:/bin/bash"]
    h.file("/etc/passwd", "\n".join(passwd) + "\n", "0644")
    h.file("/etc/group", "root:x:0:\nbin:x:1:\nwheel:x:10:s.nguyen,a.okafor\nsshd:x:74:\n", "0644")
    h.file("/etc/shadow", shadow_for(passwd), "0000")
    h.file("/etc/gshadow", "", "0000")
    h.file("/etc/sudoers", "Defaults !visiblepw\nDefaults always_set_home\nDefaults use_pty\n"
                           "root ALL=(ALL) ALL\n%wheel ALL=(ALL) ALL\n#includedir /etc/sudoers.d\n")
    h.file("/etc/sudoers.d/90-bastion", 'Defaults:%wheel timestamp_timeout=5\n')
    h.file("/etc/systemd/journald.conf", "[Journal]\n#Storage=auto\n")
    # Watches everything except sudoers.
    h.file("/etc/audit/rules.d/50-identity.rules", AUDIT_RULES.replace("-w /etc/sudoers -p wa -k identity\n", ""))
    h.file("/etc/crontab", "", "0644")
    h.dir("/etc/cron.d", "0700")
    h.enable("multi-user.target", "sshd.service", "chronyd.service", "rsyslog.service", "auditd.service",
             "firewalld.service", "crond.service")
    return h


EXCEPTIONS = """id,check_id,host,justification,approved_by,expires
EX-01,NET-IP-FORWARD,mc-web01,Docker bridge networking requires IPv4 forwarding until migration to the managed container platform (CHG-4471),Head of Infrastructure,2027-03-31
EX-02,SSH-MAX-AUTH,mc-jump01,Smart-card middleware retries count as auth attempts during the PIV pilot,CISO,2026-09-30
EX-03,ACC-SYS-SHELL,mc-db01,Vendor maintenance scripts run as postgres with a login shell,,2027-06-30
EX-04,SVC-CUPS,mc-web01,Label printing for the branch kiosk project,Head of Infrastructure,2027-01-31
EX-05,SUDO-LOG,mc-jump01,Sudo activity is captured by the PAM session recorder instead,IT Operations Manager,
"""


def main() -> None:
    hosts_dir = HERE / "hosts"
    hosts_dir.mkdir(exist_ok=True)
    for builder in (web01(), db01(), jump01()):
        builder.write(hosts_dir)
    (HERE / "exceptions.csv").write_text(EXCEPTIONS, encoding="utf-8")
    print(f"Wrote 3 snapshots to {hosts_dir} and exceptions.csv")


if __name__ == "__main__":
    main()
