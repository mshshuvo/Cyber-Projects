# Week 08: CIS Benchmark Checker for Linux (read-only)

A read-only checker for a curated set of **78 CIS Linux Benchmark recommendations** (76 Level 1, 2 Level 2). It runs on Ubuntu, Debian and the RHEL family, gives a pass/fail result with file-and-line evidence, and includes remediation guidance mapped to CIS Controls v8.1, NIST CSF 2.0, ISO/IEC 27001:2022 and PCI DSS v4.0.1.

It's built around three ideas:

1. **Resolve configuration the way Linux does, not the way grep does.** sshd keeps the *first* value it reads, and drop-ins in `sshd_config.d/` are read before the rest of `sshd_config`. With sysctl it's the other way round: the *last* value wins, files are ordered by name across `/etc`, `/run` and `/usr/lib`, and the running kernel value can differ from what will be applied at boot. Most hardening scripts check one file and report a false PASS.
2. **Never touch the target.** Every check reads files. No commands run, nothing gets loaded or written. You can point it at the live host, a mounted image, or a **snapshot** collected on one server and assessed somewhere else, so auditors can re-perform the work from the same evidence.
3. **Treat exceptions as part of the baseline.** Approved deviations need an approver and an expiry date. Expired, open-ended and stale exceptions are reported, not silently applied.

Python 3.10 or later, standard library only. No network access, ever.

## Why this matters

Hardening baselines usually fail in a few predictable ways, and the sample fleet below shows each of them:

- **The main config file says the right thing and the server still does the wrong thing.** A provisioning drop-in marked "TEMPORARY" sets `PermitRootLogin yes`. Because it's read first, the `PermitRootLogin no` further down `sshd_config` is ignored. On Rocky Linux 9, the vendor's own `50-redhat.conf` turns `X11Forwarding yes` back on the same way.
- **Runtime and boot disagree.** A database vendor's `99-tuning.conf` sorts after `60-cis.conf` and turns ICMP redirects back on at the next reboot. On the same host someone updated the CIS file and never ran `sysctl --system`, so the running kernel isn't logging martians.
- **The control is configured but not wired in.** `faillock.conf` says `deny = 5`, but `pam_faillock` isn't in the PAM stack, so there's no lockout at all. `login.defs` says passwords expire after 365 days, but that only applies to new accounts, and an existing admin is still on 99999.
- **Half-measures look like controls.** `blacklist usb-storage` stops the module from loading automatically by alias, but an explicit `modprobe usb-storage` still works. CIS asks for `install usb-storage /bin/false`.
- **Exceptions rot.** One expired months ago, one has no approver, one never expires, and one covers a service that's already been removed.

A fleet that scores 86-90% can still accept root logins over SSH. That's why the evidence matters more than the score.

## Framework and regulatory mapping

| Framework | Where it applies | How this tool supports it |
|---|---|---|
| **CIS Benchmarks** (Ubuntu 22.04/24.04, Debian 12, RHEL 9 family) | Sections 1-7: Initial Setup, Services, Network, Host Based Firewall, Access Control, Logging and Auditing, System Maintenance | 78 curated recommendations, with the Level 1/2 profile tagged on each and a `--level 1` filter |
| **CIS Controls v8.1** | 4.1 secure configuration process, 4.4 server firewall, 4.6 secure management, 4.7 default accounts, 4.8 unnecessary services, 5.2 passwords, 5.4 admin privileges, 3.3 ACLs, 8.2/8.4/8.5 audit logs and time sync | Safeguard listed per check |
| **NIST CSF 2.0** | PR.PS-01 configuration management, PR.PS-02 software maintenance, PR.PS-04 log records, PR.AA-01/05 identity and access, PR.IR-01 network protection, DE.CM-09 | Subcategory per check |
| **ISO/IEC 27001:2022** | A.8.9 configuration management (primary), A.8.5, A.5.17, A.8.2, A.8.3, A.8.15-A.8.17, A.8.19, A.8.20 | Control per check. The fleet report and `results.csv` serve as A.8.9 evidence that the baseline is monitored, not just documented |
| **PCI DSS v4.0.1** | 2.2.1-2.2.7 system configuration standards, 8.2.8 idle timeout, 8.3.1/8.3.4/8.3.6/8.3.7/8.3.9 authentication, 10.2.1 audit logs, 10.6.1 time sync, 1.2.1 NSC configuration | Requirement per check. For example, SSH-IDLE tests the 15-minute rule in 8.2.8 by computing `ClientAliveInterval × ClientAliveCountMax` |
| **OSFI B-13** | Domain 2, technology operations: configuration baselines, and Domain 3, cyber security (defend) | Measures and evidences baseline compliance across the estate, with governed exceptions |
| **NIST SP 800-53 Rev. 5** | CM-6 configuration settings, CM-7 least functionality | Same evidence, if you report against 800-53 |

> Recommendation numbering varies by distribution and benchmark version, so the check IDs (for example `SSH-ROOT-LOGIN`) are this tool's own, and each one names the CIS topic it covers. Use the official CIS Benchmark for your distribution as the authoritative text. This is a curated subset, not a CIS-certified product.

## How it works

```
 live host (/) ──┐                               ┌─► console summary
 mounted image ──┼─► hostview.py ─► catalog.py ──┤   report.md   (fleet matrix, evidence, fixes)
 snapshot dir ───┘   read-only      78 checks    │   report.json
   ▲                 file access    │            │   results.csv (one row per host × check)
   │                                ▼            │
 collect.py          parsers.py: sshd first-wins + Include,     engine.py: run, ERROR on unreadable,
 (redacts hashes)    sysctl order + /proc/sys, sudoers           exceptions, weighted scores,
                     includedir, PAM, modprobe, dpkg, mounts     systemic (fleet-wide) failures
```

**Statuses.** `PASS`, `FAIL`, `EXCEPTION` (a failure covered by a valid exception), `MANUAL` (can't be decided from files alone, for example package checks on RPM hosts), `NA` (for example, no sshd installed) and `ERROR` (couldn't read a file, usually because the tool wasn't run as root). A file the tool can't read never turns into a PASS.

**Sysctl checks** look at both the running value in `/proc/sys` and the value that will be applied at boot, and they report four distinct states: pass; correct now but not pinned in any file; correct now but reverts at reboot (with the file and line that will win); or set in a file that was never loaded.

**Snapshots.** `collect` copies only the files the checks need into a folder, along with `_snapshot.json`, which records the hostname, OS, collection time, and owner and mode for each file (git and zip don't preserve those). Password hashes in `/etc/shadow` are replaced with `$REDACTED$` (set), `!` (locked) or left empty, while ageing fields are kept. `grub.cfg`, `gshadow` and `crontab` are copied as empty placeholders, so their permissions can be checked without copying their contents. On this sandbox, a live scan and a scan of its own snapshot produced identical results for all 78 checks.

**Scoring.** Each check is weighted by severity (High 3, Medium 2, Low 1) and scored over PASS/FAIL/EXCEPTION results. The **score** counts exceptions as failures, which is the technical position. The **score with exceptions** counts them as accepted, which is the risk position. A check that fails on every host where it applies is reported as **systemic**: fix it once in the build image or configuration management, not host by host.

**Exception register** (`id, check_id, host, justification, approved_by, expires`; `host` accepts globs like `mc-*`). An exception applies only when it has an approver and an expiry date that hasn't passed. The tool also reports `EXPIRED`, `NO_APPROVER`, `NO_EXPIRY`, `STALE` (the check now passes, so retire the exception) and `UNKNOWN_CHECK`.

## Run it

```bash
cd weekly/week08-cis-linux-benchmark-checker

# Assess the bundled synthetic fleet (three snapshots) with its exception register
python -m cis_check scan --snapshots sample_data/hosts --exceptions sample_data/exceptions.csv \
    --as-of 2026-11-29 --org "Maplecrest Credit Union (fictional)" --out sample_output

# Assess the machine you're on (read-only; run as root so shadow and sudoers are readable)
sudo python -m cis_check scan --out /tmp/cis-report

# Collect a snapshot on a server you administer, then assess it anywhere
sudo python -m cis_check collect --out /tmp/$(hostname)-cis
python -m cis_check scan --target /tmp/web01-cis --target /tmp/db01-cis

# Filter: Level 1 only, SSH only, or skip a check
python -m cis_check scan --level 1 --only 'SSH-*' --skip SSH-BANNER

# Gate a pipeline that builds golden images: exit 2 if any High failure
python -m cis_check scan --target /mnt/image-root --fail-on high --quiet

# List the checks / regenerate the synthetic sample
python -m cis_check catalog
python sample_data/generate_sample.py
```

Run the tests (39 tests):

```bash
python -m unittest -v
```

## Sample output

The sample is **Maplecrest Credit Union**, a fictional institution with three servers: `mc-web01` (Ubuntu 24.04 web front end built from a cloud image), `mc-db01` (Ubuntu 22.04 PostgreSQL) and `mc-jump01` (Rocky Linux 9 bastion). Every host, user and setting is synthetic. The snapshots are in [`sample_data/hosts/`](sample_data/hosts/).

Console output from the first command above ([`sample_output/console.txt`](sample_output/console.txt)):

```
CIS Linux Benchmark checker (read-only)  as of 2026-11-29
Checks: 78 (Level 1: 76, Level 2: 2)   Hosts: 3
====================================================================================================
Host        OS                          Score  w/ exc  PASS FAIL  EXC  MAN   NA  ERR  High fails
mc-db01     Ubuntu 22.04.5 LTS          89.7%   89.7%    70    8    0    0    0    0           1
mc-jump01   Rocky Linux 9.4 (Blue On…   89.3%   89.3%    65    8    0    5    0    0           0
mc-web01    Ubuntu 24.04.1 LTS          86.3%   87.8%    65    9    1    0    3    0           1
Score = severity-weighted pass rate (High 3, Medium 2, Low 1). 'w/ exc' credits approved exceptions.

Systemic failures: fail on every host where they apply (fix the build image, not each host)
  [Medium] MOD-USBSTORAGE       Ensure usb-storage kernel module is not available
  [Low   ] SUDO-LOG             Ensure sudo has a dedicated log file

mc-db01: 8 failure(s), top:
  [High  ] ACC-EMPTY-PW         accounts with an empty password: svc_backup
  [Medium] MOD-USBSTORAGE       not loaded now, but loadable on demand (no install directive)
  [Medium] ACC-SYS-SHELL        system accounts with a login shell: postgres (/bin/bash), svc_backup …
  [Medium] PWD-LOCKOUT          pam_faillock is not in the PAM auth stack, so no lockout is enforced …
  [Medium] PWD-MAX-DAYS         1 user(s) with a password exceed it in /etc/shadow: j.tremblay
  [Low   ] NET-LOG-MARTIANS     net.ipv4.conf.all.log_martians: /etc/sysctl.d/60-cis.conf:15 sets 1 b…
  [Low   ] NET-SEND-REDIRECTS   net.ipv4.conf.all.send_redirects: running 0 but /etc/sysctl.d/99-dbve…
  [Low   ] SUDO-LOG             Defaults logfile not set

mc-jump01: 8 failure(s), top:
  [Medium] MNT-DEVSHM-NOEXEC    /dev/shm mounted without noexec (options: nodev,nosuid,relatime,rw)
  [Medium] MOD-USBSTORAGE       blacklisted only: blacklist stops alias autoloading, an explicit `mod…
  [Medium] PERM-CRONTAB         /etc/crontab 0644 root:root: mode more permissive than 0600
  [Medium] SSH-IDLE             ClientAliveInterval 900 (/etc/ssh/sshd_config:12), ClientAliveCountMa…
  [Medium] SSH-MAX-AUTH         MaxAuthTries 6 (compiled-in default); expected 4 or less
  [Medium] AUD-IDENTITY         not watched for write/attribute changes: /etc/sudoers
  [Low   ] SSH-X11              X11Forwarding yes (/etc/ssh/sshd_config.d/50-redhat.conf:7); ignored …
  [Low   ] SUDO-LOG             Defaults logfile not set

mc-web01: 9 failure(s), top:
  [High  ] SSH-ROOT-LOGIN       PermitRootLogin yes (/etc/ssh/sshd_config.d/10-provisioning.conf:2); …
  [Medium] MNT-TMP              /tmp is not a separate mount; it shares the root filesystem
  [Medium] MOD-USBSTORAGE       not loaded now, but loadable on demand (no install directive)
  [Medium] PERM-GRUB            /boot/grub/grub.cfg 0444 root:root: mode more permissive than 0600
  [Medium] SVC-AVAHI            enabled: avahi-daemon.service, avahi-daemon.socket
  [Medium] AUD-ENABLED          auditd.service not enabled
  [Low   ] BAN-ISSUE-NET        /etc/issue.net discloses OS details: Ubuntu
  [Low   ] PKG-TELNET           installed: inetutils-telnet
  ... 1 more in report.md

Exception register issues
  EX-02    EXPIRED        SSH-MAX-AUTH on mc-jump01: expired 2026-09-30; finding stands
  EX-03    NO_APPROVER    ACC-SYS-SHELL on mc-db01: no approver recorded; not applied
  EX-04    STALE          SVC-CUPS now passes on mc-web01; retire the exception
  EX-05    NO_EXPIRY      SUDO-LOG on mc-jump01: no expiry date; not applied
```

Full evidence lines from [`report.md`](sample_output/report.md):

```
FAIL: SSH-ROOT-LOGIN (High)   PermitRootLogin yes (/etc/ssh/sshd_config.d/10-provisioning.conf:2);
                              ignored because the first value wins: /etc/ssh/sshd_config:5 sets no
FAIL: SSH-X11 (Low)           X11Forwarding yes (/etc/ssh/sshd_config.d/50-redhat.conf:7);
                              ignored because the first value wins: /etc/ssh/sshd_config:10 sets no
FAIL: NET-SEND-REDIRECTS      net.ipv4.conf.all.send_redirects: running 0 but
                              /etc/sysctl.d/99-dbvendor-tuning.conf:3 sets 1, so it reverts at reboot
FAIL: PWD-LOCKOUT             pam_faillock is not in the PAM auth stack, so no lockout is enforced
                              (faillock.conf deny = 5 has no effect)
EXCEPTION: NET-IP-FORWARD     net.ipv4.ip_forward: /etc/sysctl.d/60-cis.conf:5 sets 0 but running value is 1
                              (config never loaded, or changed at runtime) [exception EX-01, approved by
                              Head of Infrastructure, until 2027-03-31]
```

What the sample shows:

- **Every host scores 86-90%, and one of them accepts root logins over SSH.** `mc-web01`'s main `sshd_config` says `PermitRootLogin no`. A "TEMPORARY" image-build drop-in that sshd reads first says `yes`.
- **The vendor's defaults are part of your attack surface.** On the Rocky bastion, the distribution's own `50-redhat.conf` re-enables X11 forwarding. Idle sessions last 45 minutes (900 s × 3), three times the PCI DSS 8.2.8 limit.
- **The database server looks hardened but has a configured control that isn't wired in.** Lockout is set in `faillock.conf` and absent from PAM. A backup service account has an empty password and a shell.
- **Two systemic failures** (usb-storage not disabled and no sudo log file) come from the shared build. Fixing them once in the image clears three findings each.
- **Docker's IP forwarding** is a legitimate, approved, time-bound exception (EX-01). The other four register entries are reported as governance issues.
- **Package checks on the Rocky host are MANUAL**, not PASS. The RPM database can't be read as plain files, so the tool says so instead of guessing.

The full outputs are in [`sample_output/`](sample_output/): `report.md` (summary, systemic failures, fleet matrix, per-host evidence with remediation and framework references, results by CIS section), `report.json`, `results.csv` and `console.txt`.

## Limitations

- **A curated subset.** The full CIS Benchmarks have 250-300+ recommendations per distribution. This tool covers 78 high-value, file-decidable ones. It doesn't do filesystem-wide walks (world-writable files, unowned files, SUID inventory), check bootloader passwords, or cover AIDE, the full set of audit syscall rules, or the PAM password-history settings.
- **Files only, by design.** `sshd -T`, `systemctl is-enabled` and `rpm -q` would be more authoritative, but they run commands. The sshd parser treats a `Match` block as conditional and skips it. Service enablement comes from `*.wants` links under `/etc/systemd/system`, so it doesn't see vendor presets, masked units or services that are running but not enabled.
- **Kernel modules.** A module that isn't built into the kernel at all is reported as "loadable on demand" unless an `install` directive exists. Check `/lib/modules` before raising it as a finding.
- **RPM hosts.** Package checks are MANUAL. Use `rpm -q` or your CMDB.
- **The score isn't a risk measure.** Weights are simple severity weights. One High failure, such as root SSH login, can matter more than a 90% score. Read the evidence.
- **Remediation text is guidance.** Apply it through change management and test it first. Some recommendations (such as a separate `/tmp`, disabling usb-storage, or IP forwarding on container hosts) need judgement, or an exception.

## Ideas to extend

- Add an optional `--with-commands` collector that captures `sshd -T`, `systemctl list-unit-files` and `rpm -qa` output into the snapshot, still read-only, and have the checks prefer it when it's there.
- Add a drift mode: compare two snapshots of the same host and report what changed, with timestamps (week 09 in the [roadmap](../ROADMAP.md) builds on this).
- Load a site profile from YAML to override thresholds (for example `MaxAuthTries 3`) and add organisation-specific checks.
- Export findings in the week 10 audit finding builder format, and feed systemic failures to the golden-image team as one ticket each.
- Add the filesystem-walk checks (world-writable, unowned, SUID/SGID inventory) with a path allowlist and a time budget.

## Project layout

```
cis_check/
  hostview.py  read-only LiveHost / SnapshotHost, path-escape guard, ownership from manifest
  parsers.py   sshd (first-wins, Include, defaults), sysctl precedence, PAM/pwquality, sudoers,
               passwd/shadow (state only), mounts, modprobe, systemd wants, dpkg, audit rules
  catalog.py   78 checks with section, level, severity, rationale, remediation, framework refs
  engine.py    run (ERROR on unreadable), exception register, weighted scores, systemic failures
  collect.py   snapshot collector with hash redaction and stat-only placeholders
  report.py    console, Markdown, JSON, CSV, catalogue listing
  cli.py       scan / collect / catalog
sample_data/   3 synthetic host snapshots, exceptions.csv, and their generator
sample_output/ real output from the sample command
tests/         39 unit tests
```

> Defensive and educational. The tool only reads configuration on systems you own or are authorized to assess, and it makes no network connections. All sample data is synthetic: Maplecrest Credit Union, its hosts and its users are fictional.
