# CIS Linux Benchmark assessment: Maplecrest Credit Union (fictional)

As of **2026-11-29**. 78 read-only checks across 3 host(s). Scores are severity-weighted pass rates (High 3, Medium 2, Low 1) over checks that returned PASS, FAIL or EXCEPTION.

## Summary

| Host | OS | Source | Score | With exceptions | Pass | Fail | Exception | Manual | N/A | Error |
|---|---|---|---|---|---|---|---|---|---|---|
| mc-db01 | Ubuntu 22.04.5 LTS | snapshot 2026-11-27T21:40:00+00:00 | 89.7% | 89.7% | 70 | 8 | 0 | 0 | 0 | 0 |
| mc-jump01 | Rocky Linux 9.4 (Blue Onyx) | snapshot 2026-11-27T21:40:00+00:00 | 89.3% | 89.3% | 65 | 8 | 0 | 5 | 0 | 0 |
| mc-web01 | Ubuntu 24.04.1 LTS | snapshot 2026-11-27T21:40:00+00:00 | 86.3% | 87.8% | 65 | 9 | 1 | 0 | 3 | 0 |

## Systemic failures

These fail on every host where they apply. Fix them once in the build image or configuration management, not host by host.

| Check | Severity | Title |
|---|---|---|
| MOD-USBSTORAGE | Medium | Ensure usb-storage kernel module is not available |
| SUDO-LOG | Low | Ensure sudo has a dedicated log file |

## Fleet matrix

Checks that did not pass everywhere.

| Check | Sev | mc-db01 | mc-jump01 | mc-web01 |
|---|---|---|---|---|
| MOD-USBSTORAGE | M | FAIL | FAIL | FAIL |
| MNT-TMP | M | pass | pass | FAIL |
| MNT-DEVSHM-NOEXEC | M | pass | FAIL | pass |
| BAN-ISSUE-NET | L | pass | pass | FAIL |
| PERM-GRUB | M | pass | pass | FAIL |
| SVC-AVAHI | M | pass | pass | FAIL |
| PKG-TELNET | L | pass | manual | FAIL |
| PKG-RSH | L | pass | manual | pass |
| PKG-NIS | L | pass | manual | pass |
| PKG-TALK | L | pass | manual | pass |
| PKG-FTP | L | pass | manual | pass |
| PERM-CRONTAB | M | pass | FAIL | pass |
| NET-IP-FORWARD | M | pass | pass | exc |
| NET-SEND-REDIRECTS | L | FAIL | pass | pass |
| NET-LOG-MARTIANS | L | FAIL | pass | pass |
| SSH-ROOT-LOGIN | H | pass | pass | FAIL |
| SSH-X11 | L | pass | FAIL | pass |
| SSH-MAX-AUTH | M | pass | FAIL | pass |
| SSH-IDLE | M | pass | FAIL | pass |
| SUDO-LOG | L | FAIL | FAIL | FAIL |
| PWD-MAX-DAYS | M | FAIL | pass | pass |
| PWD-LOCKOUT | M | FAIL | pass | pass |
| ACC-SYS-SHELL | M | FAIL | pass | pass |
| AUD-ENABLED | M | pass | pass | FAIL |
| AUD-IDENTITY | M | pass | FAIL | pass |
| ACC-EMPTY-PW | H | FAIL | pass | pass |

## mc-db01

### FAIL: ACC-EMPTY-PW (High) Ensure no account has an empty password field

- **Evidence:** accounts with an empty password: svc_backup
- **Why it matters:** An empty password field means anyone can log in as that account.
- **Remediation:** `passwd -l <account> (lock) and investigate why the password was blank`
- **CIS section:** 7 System Maintenance (Level 1)  |  CIS Controls v8.1 5.2  |  NIST CSF 2.0 PR.AA-01  |  ISO/IEC 27001:2022 A.5.17, A.8.5  |  PCI DSS v4.0.1 8.3.1

### FAIL: ACC-SYS-SHELL (Medium) Ensure system accounts do not have a valid login shell

- **Evidence:** system accounts with a login shell: postgres (/bin/bash), svc_backup (/bin/sh)
- **Why it matters:** Service accounts with shells become interactive footholds once their service is compromised.
- **Remediation:** `usermod -s $(command -v nologin) <account>`
- **CIS section:** 5 Access Control (Level 1)  |  CIS Controls v8.1 4.7, 5.4  |  NIST CSF 2.0 PR.AA-05  |  ISO/IEC 27001:2022 A.8.2, A.5.18  |  PCI DSS v4.0.1 8.2.2

### FAIL: MOD-USBSTORAGE (Medium) Ensure usb-storage kernel module is not available

- **Evidence:** not loaded now, but loadable on demand (no install directive)
- **Why it matters:** Unused filesystem and device drivers are kernel attack surface; usb-storage is also a data exfiltration path.
- **Remediation:** `printf 'install usb-storage /bin/false\nblacklist usb-storage\n' > /etc/modprobe.d/usb-storage.conf; modprobe -r usb-storage`
- **CIS section:** 1 Initial Setup (Level 1)  |  CIS Controls v8.1 4.1  |  NIST CSF 2.0 PR.PS-01  |  ISO/IEC 27001:2022 A.8.9  |  PCI DSS v4.0.1 2.2.6

### FAIL: PWD-LOCKOUT (Medium) Ensure account lockout after 5 or fewer failed attempts

- **Evidence:** pam_faillock is not in the PAM auth stack, so no lockout is enforced (faillock.conf deny = 5 has no effect)
- **Why it matters:** Lockout turns online guessing from unlimited into a handful of attempts.
- **Remediation:** `Set deny = 5 and unlock_time = 900 in /etc/security/faillock.conf and enable pam_faillock (pam-auth-update / authselect enable-feature with-faillock)`
- **CIS section:** 5 Access Control (Level 1)  |  CIS Controls v8.1 5.2  |  NIST CSF 2.0 PR.AA-01  |  ISO/IEC 27001:2022 A.5.17, A.8.5  |  PCI DSS v4.0.1 8.3.4

### FAIL: PWD-MAX-DAYS (Medium) Ensure password expiration is 365 days or less

- **Evidence:** 1 user(s) with a password exceed it in /etc/shadow: j.tremblay
- **Why it matters:** login.defs only applies to new accounts; existing users keep their old maximum.
- **Remediation:** `Set PASS_MAX_DAYS 365 in /etc/login.defs and chage --maxdays 365 <user> for existing users`
- **CIS section:** 5 Access Control (Level 1)  |  CIS Controls v8.1 5.2  |  NIST CSF 2.0 PR.AA-01  |  ISO/IEC 27001:2022 A.5.17, A.8.5  |  PCI DSS v4.0.1 8.3.9

### FAIL: NET-LOG-MARTIANS (Low) Ensure suspicious packets are logged

- **Evidence:** net.ipv4.conf.all.log_martians: /etc/sysctl.d/60-cis.conf:15 sets 1 but running value is 0 (config never loaded, or changed at runtime); net.ipv4.conf.default.log_martians: /etc/sysctl.d/60-cis.conf:16 sets 1 but running value is 0 (config never loaded, or changed at runtime)
- **Why it matters:** Logging impossible-source packets helps detect spoofing.
- **Remediation:** `Set in /etc/sysctl.d/60-cis.conf: net.ipv4.conf.all.log_martians = 1; net.ipv4.conf.default.log_martians = 1, then run sysctl --system`
- **CIS section:** 3 Network (Level 1)  |  CIS Controls v8.1 4.1  |  NIST CSF 2.0 PR.IR-01, PR.PS-01  |  ISO/IEC 27001:2022 A.8.20, A.8.9  |  PCI DSS v4.0.1 2.2.6

### FAIL: NET-SEND-REDIRECTS (Low) Ensure packet redirect sending is disabled

- **Evidence:** net.ipv4.conf.all.send_redirects: running 0 but /etc/sysctl.d/99-dbvendor-tuning.conf:3 sets 1, so it reverts at reboot
- **Why it matters:** Only routers should send ICMP redirects.
- **Remediation:** `Set in /etc/sysctl.d/60-cis.conf: net.ipv4.conf.all.send_redirects = 0; net.ipv4.conf.default.send_redirects = 0, then run sysctl --system`
- **CIS section:** 3 Network (Level 1)  |  CIS Controls v8.1 4.1  |  NIST CSF 2.0 PR.IR-01, PR.PS-01  |  ISO/IEC 27001:2022 A.8.20, A.8.9  |  PCI DSS v4.0.1 2.2.6

### FAIL: SUDO-LOG (Low) Ensure sudo has a dedicated log file

- **Evidence:** Defaults logfile not set
- **Why it matters:** A dedicated sudo log gives a clean record of privileged commands for review.
- **Remediation:** `visudo -f /etc/sudoers.d/00-cis and add: Defaults logfile="/var/log/sudo.log"`
- **CIS section:** 5 Access Control (Level 1)  |  CIS Controls v8.1 5.4, 8.5  |  NIST CSF 2.0 PR.AA-05, PR.PS-04  |  ISO/IEC 27001:2022 A.8.2, A.8.15  |  PCI DSS v4.0.1 10.2.1.2


## mc-jump01

### FAIL: AUD-IDENTITY (Medium) Ensure changes to users, groups and sudoers are audited

- **Evidence:** not watched for write/attribute changes: /etc/sudoers
- **Why it matters:** Unrecorded changes to identity files are how persistence (a new UID 0 user) goes unnoticed.
- **Remediation:** `Add '-w <file> -p wa -k identity' for each identity file to /etc/audit/rules.d/50-identity.rules; augenrules --load`
- **CIS section:** 6 Logging and Auditing (Level 2)  |  CIS Controls v8.1 8.5  |  NIST CSF 2.0 PR.PS-04, DE.CM-09  |  ISO/IEC 27001:2022 A.8.15, A.8.16  |  PCI DSS v4.0.1 10.2.1.5

### FAIL: MNT-DEVSHM-NOEXEC (Medium) Ensure noexec option set on /dev/shm

- **Evidence:** /dev/shm mounted without noexec (options: nodev,nosuid,relatime,rw)
- **Why it matters:** noexec on world-writable /dev/shm blocks a common staging point for payloads and privilege escalation.
- **Remediation:** `Add noexec to the /dev/shm options in /etc/fstab, then mount -o remount /dev/shm`
- **CIS section:** 1 Initial Setup (Level 1)  |  CIS Controls v8.1 4.1  |  NIST CSF 2.0 PR.PS-01  |  ISO/IEC 27001:2022 A.8.9  |  PCI DSS v4.0.1 2.2.6

### FAIL: MOD-USBSTORAGE (Medium) Ensure usb-storage kernel module is not available

- **Evidence:** blacklisted only: blacklist stops alias autoloading, an explicit `modprobe usb-storage` still loads it
- **Why it matters:** Unused filesystem and device drivers are kernel attack surface; usb-storage is also a data exfiltration path.
- **Remediation:** `printf 'install usb-storage /bin/false\nblacklist usb-storage\n' > /etc/modprobe.d/usb-storage.conf; modprobe -r usb-storage`
- **CIS section:** 1 Initial Setup (Level 1)  |  CIS Controls v8.1 4.1  |  NIST CSF 2.0 PR.PS-01  |  ISO/IEC 27001:2022 A.8.9  |  PCI DSS v4.0.1 2.2.6

### FAIL: PERM-CRONTAB (Medium) Ensure permissions on /etc/crontab are configured

- **Evidence:** /etc/crontab 0644 root:root: mode more permissive than 0600
- **Why it matters:** A writable or readable crontab exposes or allows tampering with scheduled root jobs.
- **Remediation:** `chown root:root /etc/crontab && chmod u-x,go-rwx /etc/crontab  (target 0600 or stricter)`
- **CIS section:** 2 Services (Level 1)  |  CIS Controls v8.1 3.3  |  NIST CSF 2.0 PR.AA-05  |  ISO/IEC 27001:2022 A.8.3, A.8.9  |  PCI DSS v4.0.1 2.2.6, 7.2

### FAIL: SSH-IDLE (Medium) Ensure sshd idle sessions are terminated (15 minutes or less)

- **Evidence:** ClientAliveInterval 900 (/etc/ssh/sshd_config:12), ClientAliveCountMax 3 (/etc/ssh/sshd_config:13); idle sessions survive 2700s, over 15 minutes
- **Why it matters:** Unattended authenticated sessions can be hijacked; PCI DSS 8.2.8 sets 15 minutes.
- **Remediation:** `Set ClientAliveInterval 300 and ClientAliveCountMax 3 in an early sshd_config.d drop-in`
- **CIS section:** 5 Access Control (Level 1)  |  CIS Controls v8.1 4.1, 4.6  |  NIST CSF 2.0 PR.AA-05, PR.PS-01  |  ISO/IEC 27001:2022 A.8.5, A.8.9  |  PCI DSS v4.0.1 8.2.8

### FAIL: SSH-MAX-AUTH (Medium) Ensure sshd MaxAuthTries is 4 or less

- **Evidence:** MaxAuthTries 6 (compiled-in default); expected 4 or less
- **Why it matters:** Fewer attempts per connection slows online guessing and makes it visible in logs.
- **Remediation:** `Set `MaxAuthTries 4` in the FIRST file sshd reads (a drop-in in /etc/ssh/sshd_config.d/ sorted before others, e.g. 00-cis.conf), then sshd -t && systemctl reload ssh`
- **CIS section:** 5 Access Control (Level 1)  |  CIS Controls v8.1 4.1, 4.6  |  NIST CSF 2.0 PR.AA-05, PR.PS-01  |  ISO/IEC 27001:2022 A.8.5, A.8.9  |  PCI DSS v4.0.1 2.2.7

### FAIL: SSH-X11 (Low) Ensure sshd X11Forwarding is no

- **Evidence:** X11Forwarding yes (/etc/ssh/sshd_config.d/50-redhat.conf:7); ignored because the first value wins: /etc/ssh/sshd_config:10 sets no; expected no
- **Why it matters:** X11 forwarding exposes the client's display to a compromised server.
- **Remediation:** `Set `X11Forwarding no` in the FIRST file sshd reads (a drop-in in /etc/ssh/sshd_config.d/ sorted before others, e.g. 00-cis.conf), then sshd -t && systemctl reload ssh`
- **CIS section:** 5 Access Control (Level 1)  |  CIS Controls v8.1 4.1, 4.6  |  NIST CSF 2.0 PR.AA-05, PR.PS-01  |  ISO/IEC 27001:2022 A.8.5, A.8.9  |  PCI DSS v4.0.1 2.2.7

### FAIL: SUDO-LOG (Low) Ensure sudo has a dedicated log file

- **Evidence:** Defaults logfile not set
- **Why it matters:** A dedicated sudo log gives a clean record of privileged commands for review.
- **Remediation:** `visudo -f /etc/sudoers.d/00-cis and add: Defaults logfile="/var/log/sudo.log"`
- **CIS section:** 5 Access Control (Level 1)  |  CIS Controls v8.1 5.4, 8.5  |  NIST CSF 2.0 PR.AA-05, PR.PS-04  |  ISO/IEC 27001:2022 A.8.2, A.8.15  |  PCI DSS v4.0.1 10.2.1.2

### MANUAL: PKG-FTP (Low) Ensure FTP client is not installed

- **Evidence:** RPM-based host: verify with rpm -q ftp tnftp
- **Why it matters:** Cleartext legacy clients invite credentials to be typed over unencrypted channels.
- **Next step:** verify manually or rerun with the access noted above
- **CIS section:** 2 Services (Level 1)  |  CIS Controls v8.1 4.8  |  NIST CSF 2.0 PR.PS-01, PR.PS-02  |  ISO/IEC 27001:2022 A.8.9, A.8.19  |  PCI DSS v4.0.1 2.2.5

### MANUAL: PKG-NIS (Low) Ensure NIS client is not installed

- **Evidence:** RPM-based host: verify with rpm -q nis
- **Why it matters:** Cleartext legacy clients invite credentials to be typed over unencrypted channels.
- **Next step:** verify manually or rerun with the access noted above
- **CIS section:** 2 Services (Level 1)  |  CIS Controls v8.1 4.8  |  NIST CSF 2.0 PR.PS-01, PR.PS-02  |  ISO/IEC 27001:2022 A.8.9, A.8.19  |  PCI DSS v4.0.1 2.2.5

### MANUAL: PKG-RSH (Low) Ensure rsh client is not installed

- **Evidence:** RPM-based host: verify with rpm -q rsh-client rsh-redone-client
- **Why it matters:** Cleartext legacy clients invite credentials to be typed over unencrypted channels.
- **Next step:** verify manually or rerun with the access noted above
- **CIS section:** 2 Services (Level 1)  |  CIS Controls v8.1 4.8  |  NIST CSF 2.0 PR.PS-01, PR.PS-02  |  ISO/IEC 27001:2022 A.8.9, A.8.19  |  PCI DSS v4.0.1 2.2.5

### MANUAL: PKG-TALK (Low) Ensure talk client is not installed

- **Evidence:** RPM-based host: verify with rpm -q talk ntalk
- **Why it matters:** Cleartext legacy clients invite credentials to be typed over unencrypted channels.
- **Next step:** verify manually or rerun with the access noted above
- **CIS section:** 2 Services (Level 1)  |  CIS Controls v8.1 4.8  |  NIST CSF 2.0 PR.PS-01, PR.PS-02  |  ISO/IEC 27001:2022 A.8.9, A.8.19  |  PCI DSS v4.0.1 2.2.5

### MANUAL: PKG-TELNET (Low) Ensure telnet client is not installed

- **Evidence:** RPM-based host: verify with rpm -q telnet inetutils-telnet
- **Why it matters:** Cleartext legacy clients invite credentials to be typed over unencrypted channels.
- **Next step:** verify manually or rerun with the access noted above
- **CIS section:** 2 Services (Level 1)  |  CIS Controls v8.1 4.8  |  NIST CSF 2.0 PR.PS-01, PR.PS-02  |  ISO/IEC 27001:2022 A.8.9, A.8.19  |  PCI DSS v4.0.1 2.2.5


## mc-web01

### FAIL: SSH-ROOT-LOGIN (High) Ensure sshd PermitRootLogin is no

- **Evidence:** PermitRootLogin yes (/etc/ssh/sshd_config.d/10-provisioning.conf:2); ignored because the first value wins: /etc/ssh/sshd_config:5 sets no; expected no
- **Why it matters:** Direct root login removes individual accountability and is the first thing brute-forcers try.
- **Remediation:** `Set `PermitRootLogin no` in the FIRST file sshd reads (a drop-in in /etc/ssh/sshd_config.d/ sorted before others, e.g. 00-cis.conf), then sshd -t && systemctl reload ssh`
- **CIS section:** 5 Access Control (Level 1)  |  CIS Controls v8.1 4.1, 4.6  |  NIST CSF 2.0 PR.AA-05, PR.PS-01  |  ISO/IEC 27001:2022 A.8.5, A.8.9  |  PCI DSS v4.0.1 2.2.7

### FAIL: AUD-ENABLED (Medium) Ensure auditd is installed and enabled

- **Evidence:** auditd.service not enabled
- **Why it matters:** auditd records security-relevant system calls that syslog never sees.
- **Remediation:** `apt install auditd audispd-plugins && systemctl enable --now auditd`
- **CIS section:** 6 Logging and Auditing (Level 2)  |  CIS Controls v8.1 8.5  |  NIST CSF 2.0 PR.PS-04, DE.CM-09  |  ISO/IEC 27001:2022 A.8.15, A.8.16  |  PCI DSS v4.0.1 10.2.1

### FAIL: MNT-TMP (Medium) Ensure /tmp is a separate partition

- **Evidence:** /tmp is not a separate mount; it shares the root filesystem
- **Why it matters:** A separate /tmp limits disk-exhaustion impact and allows nodev/nosuid/noexec.
- **Remediation:** `systemctl unmask tmp.mount && systemctl enable --now tmp.mount (or add a tmpfs line to /etc/fstab)`
- **CIS section:** 1 Initial Setup (Level 1)  |  CIS Controls v8.1 4.1  |  NIST CSF 2.0 PR.PS-01  |  ISO/IEC 27001:2022 A.8.9  |  PCI DSS v4.0.1 2.2.6

### FAIL: MOD-USBSTORAGE (Medium) Ensure usb-storage kernel module is not available

- **Evidence:** not loaded now, but loadable on demand (no install directive)
- **Why it matters:** Unused filesystem and device drivers are kernel attack surface; usb-storage is also a data exfiltration path.
- **Remediation:** `printf 'install usb-storage /bin/false\nblacklist usb-storage\n' > /etc/modprobe.d/usb-storage.conf; modprobe -r usb-storage`
- **CIS section:** 1 Initial Setup (Level 1)  |  CIS Controls v8.1 4.1  |  NIST CSF 2.0 PR.PS-01  |  ISO/IEC 27001:2022 A.8.9  |  PCI DSS v4.0.1 2.2.6

### FAIL: PERM-GRUB (Medium) Ensure permissions on /boot/grub/grub.cfg are configured

- **Evidence:** /boot/grub/grub.cfg 0444 root:root: mode more permissive than 0600
- **Why it matters:** Readable boot config reveals boot parameters and any bootloader password hash.
- **Remediation:** `chown root:root /boot/grub/grub.cfg && chmod u-x,go-rwx /boot/grub/grub.cfg  (target 0600 or stricter)`
- **CIS section:** 1 Initial Setup (Level 1)  |  CIS Controls v8.1 4.1  |  NIST CSF 2.0 PR.PS-01  |  ISO/IEC 27001:2022 A.8.9  |  PCI DSS v4.0.1 2.2.6

### FAIL: SVC-AVAHI (Medium) Ensure Avahi (mDNS) daemon is not enabled unless required

- **Evidence:** enabled: avahi-daemon.service, avahi-daemon.socket
- **Why it matters:** Every listening service is attack surface; cleartext services also expose credentials.
- **Remediation:** `systemctl disable --now avahi-daemon.service avahi-daemon.socket (or remove the package)`
- **CIS section:** 2 Services (Level 1)  |  CIS Controls v8.1 4.8  |  NIST CSF 2.0 PR.PS-01, PR.PS-02  |  ISO/IEC 27001:2022 A.8.9, A.8.19  |  PCI DSS v4.0.1 2.2.4

### FAIL: BAN-ISSUE-NET (Low) Ensure /etc/issue.net does not disclose OS information

- **Evidence:** /etc/issue.net discloses OS details: Ubuntu
- **Why it matters:** OS and kernel versions in pre-login banners help attackers pick exploits.
- **Remediation:** `Replace /etc/issue.net with your approved authorized-use warning, without \m \r \s \v or distribution names`
- **CIS section:** 1 Initial Setup (Level 1)  |  CIS Controls v8.1 4.1  |  NIST CSF 2.0 PR.PS-01  |  ISO/IEC 27001:2022 A.8.9  |  PCI DSS v4.0.1 2.2.6

### FAIL: PKG-TELNET (Low) Ensure telnet client is not installed

- **Evidence:** installed: inetutils-telnet
- **Why it matters:** Cleartext legacy clients invite credentials to be typed over unencrypted channels.
- **Remediation:** `apt purge telnet inetutils-telnet`
- **CIS section:** 2 Services (Level 1)  |  CIS Controls v8.1 4.8  |  NIST CSF 2.0 PR.PS-01, PR.PS-02  |  ISO/IEC 27001:2022 A.8.9, A.8.19  |  PCI DSS v4.0.1 2.2.5

### FAIL: SUDO-LOG (Low) Ensure sudo has a dedicated log file

- **Evidence:** Defaults logfile not set
- **Why it matters:** A dedicated sudo log gives a clean record of privileged commands for review.
- **Remediation:** `visudo -f /etc/sudoers.d/00-cis and add: Defaults logfile="/var/log/sudo.log"`
- **CIS section:** 5 Access Control (Level 1)  |  CIS Controls v8.1 5.4, 8.5  |  NIST CSF 2.0 PR.AA-05, PR.PS-04  |  ISO/IEC 27001:2022 A.8.2, A.8.15  |  PCI DSS v4.0.1 10.2.1.2

### EXCEPTION: NET-IP-FORWARD (Medium) Ensure IP forwarding is disabled

- **Evidence:** net.ipv4.ip_forward: /etc/sysctl.d/60-cis.conf:5 sets 0 but running value is 1 (config never loaded, or changed at runtime) [exception EX-01, approved by Head of Infrastructure, until 2027-03-31]
- **Why it matters:** A host that forwards packets can be used to bypass network segmentation.
- **Remediation:** `Set in /etc/sysctl.d/60-cis.conf: net.ipv4.ip_forward = 0; net.ipv6.conf.all.forwarding = 0, then run sysctl --system`
- **CIS section:** 3 Network (Level 1)  |  CIS Controls v8.1 4.1  |  NIST CSF 2.0 PR.IR-01, PR.PS-01  |  ISO/IEC 27001:2022 A.8.20, A.8.9  |  PCI DSS v4.0.1 2.2.6

## Exception register issues

| Exception | Issue | Detail |
|---|---|---|
| EX-02 | EXPIRED | SSH-MAX-AUTH on mc-jump01: expired 2026-09-30; finding stands |
| EX-03 | NO_APPROVER | ACC-SYS-SHELL on mc-db01: no approver recorded; not applied |
| EX-04 | STALE | SVC-CUPS now passes on mc-web01; retire the exception |
| EX-05 | NO_EXPIRY | SUDO-LOG on mc-jump01: no expiry date; not applied |

## Results by CIS section

| Section | mc-db01 | mc-jump01 | mc-web01 |
|---|---|---|---|
| 1 Initial Setup | 20/21 | 19/21 | 14/18 |
| 2 Services | 16/16 | 10/11 | 14/16 |
| 3 Network | 7/9 | 9/9 | 8/9 |
| 4 Host Based Firewall | 1/1 | 1/1 | 1/1 |
| 5 Access Control | 17/21 | 17/21 | 19/21 |
| 6 Logging and Auditing | 3/3 | 2/3 | 2/3 |
| 7 System Maintenance | 6/7 | 7/7 | 7/7 |

> Generated by cis_check. Read-only assessment; the remediation commands are guidance to apply through change management, never automatically.
