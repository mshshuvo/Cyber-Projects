# Week 09: Hardening Baseline Drift Monitor

Records a Linux host's security configuration, compares every snapshot with an **approved baseline**, and reports drift **over time**: what changed, when, for how long, whether it weakened the host, and whether a valid change ticket covers it.

Python 3.10 or later, standard library only. Read-only on the host, no network access.

## Why this matters

[Week 08](../week08-cis-linux-benchmark-checker/) asked "is this server hardened?" This project asks the harder question: **did it stay that way, and who agreed to the changes?**

A point-in-time comparison misses two kinds of drift:

- **Drift that comes and goes.** In the sample, SSH password login is switched on every weekend and is off again by Monday. On another host, a second UID 0 account and a root SSH key appear for two days, then disappear.
- **Drift that gets approved away.** A "monthly baseline refresh" copies the current state into the baseline. The diff turns clean, and an unapproved login account is now part of the standard.

In the sample, a baseline comparison on the last day would miss **8 of the 12** weakening changes in the month's history.

## What it detects

| Area | What is reported |
|---|---|
| **Direction** | Each change is *weaker*, *stronger* or *review*. `MaxAuthTries 4 → 3` isn't an alert; `PermitRootLogin no → yes` is. Anything undecidable is *review*, never assumed safe |
| **Episodes** | When drift appeared, how long it lasted, and whether it is `OPEN`, `REVERTED`, `SUPERSEDED` or `ABSORBED` into a new baseline. Repeat occurrences are counted |
| **Authorisation** | `AUTHORISED`, `UNAUTHORISED`, `VALUE_MISMATCH` (approved 600, someone typed 900), `OUT_OF_WINDOW`, `OVERSTAYED` (temporary access never rolled back), `INVALID_CHANGE` (self-approved, unapproved or blanket ticket) |
| **Baseline erosion** | Settings weaker today than in baseline **v1**, however many re-approvals ago that happened |
| **Change register** | Segregation-of-duties failures, and `NOT_OBSERVED`: tickets closed as done when nothing ever changed |
| **Blind spots** | Gaps between snapshots, stale hosts, and sections the collector couldn't read |
| **Integrity** | Edited or missing history records |

## Framework and regulatory mapping

| Framework | Where it applies |
|---|---|
| **ISO/IEC 27001:2022** | A.8.9 configuration management (monitored and reviewed), A.8.32 change management, A.5.3 segregation of duties, A.8.2 privileged access |
| **NIST CSF 2.0** | PR.PS-01 configuration management, ID.RA-07 changes and exceptions are managed, DE.CM-09 monitoring of hardware, software and runtime environments |
| **PCI DSS v4.0.1** | 11.5.2 change detection with critical file comparisons at least weekly, 2.2.1 configuration standards, 6.5.1 change control |
| **NIST SP 800-53 Rev. 5** | CM-2 baseline, CM-3 change control, CM-6 settings, SI-7 integrity; SP 800-128 for the overall process |
| **CIS Controls v8.1** | 4.1 secure configuration process |
| **IEC 62443-3-3** | SR 7.6 network and security configuration settings, SR 3.4 software and information integrity (for Linux-based OT hosts) |
| **OSFI B-13** | Technology operations and resilience: change and configuration management |

The Markdown report adds ISO 27001, NIST CSF and PCI DSS references to every finding. They're pointers to the relevant requirement, not a statement of compliance.

## How it works

```
 host ─► collector.py ─► snapshots/<host>.jsonl ─┐
         read-only        hash-chained           ├─► engine.py ─► report.py ─► console
         approve ───────► baselines/<host>.jsonl ┤   episodes      report.md / .json
                          chained, optional HMAC │   authorisation episodes.csv
                          changes.csv ───────────┘   rules.py: severity and direction
```

- **Collected:** effective sshd settings (first value wins, `Include` expanded, `Match` overrides kept separate), kernel parameters, accounts, privileged groups, sudo rules, SSH keys, listening ports, enabled services, cron, PAM/audit/firewall files, mounts, blocked modules, SUID/SGID programs and packages.
- **Never stored:** password hashes (only set/locked/empty), SSH key contents (only fingerprints), cron or unit file contents (only hashes). History files are created owner-only.
- **"Couldn't read" isn't "removed".** If the collector loses root, missing settings in that section become a blind spot instead of false drift, and open drift isn't closed.
- **Timing is an interval.** A change happened between the last clean snapshot and the first drifted one. A ticket counts only if its window overlaps that interval, so more frequent snapshots give stronger evidence.
- **Re-baselining has friction.** `approve` refuses a weaker baseline unless each weaker setting is accepted with its own reason, and refuses a snapshot with unreadable sections.

## Run it

Try the sample:

```bash
cd weekly/week09-config-drift-monitor
python -m drift_monitor report --store sample_data/history \
  --changes sample_data/changes.csv --as-of 2026-12-06T12:00Z --out sample_output
```

Monitor a host you're authorised to assess:

```bash
sudo python -m drift_monitor snapshot --store /var/lib/drift
sudo python -m drift_monitor approve  --store /var/lib/drift --host "$(hostname)" \
  --by "J. Okafor" --change CHG-0990 --reason "Initial hardened baseline"

# then daily, from cron or a systemd timer
sudo python -m drift_monitor snapshot --store /var/lib/drift
sudo python -m drift_monitor report --store /var/lib/drift --changes changes.csv --fail-on-high
```

- `verify` checks the hash chains. `--key-file` (32 bytes or more) seals baselines on `approve` and checks the seals on `report` and `verify`.
- `--fail-on-high` exits 2 on open High drift or an integrity failure.
- `--max-gap-hours` sets the longest acceptable time between snapshots (default 26).
- `snapshot --root /mnt/image --host NAME` reads a mounted image. Runtime sections are marked as not collected.

Change register columns: `change_id,host,key,expected,start,end,status,implementer,approver,revert_by,summary`. `host` and `key` accept wildcards, `expected` and `revert_by` are optional, and times without a zone are UTC.

Run the 35 tests with `python -m unittest`.

## Sample output

Three servers at a fictional payments company over 29 days:

```
Configuration drift report  (as of 2026-12-06 12:00 UTC)
========================================================================
3 hosts, 84 snapshots, 15 drift episodes: 2 authorised, 13 need attention
Open now: 4 (1 High)   Mean days to revert: 2.0   Recurrences: 2
A baseline comparison today would miss 8 of the 12 weakening changes found in the history.

Unauthorised drift over time (severity-weighted):
  nl-db01      ▁▁▁▁▁▃▃▆▆▆▆▆▁▁▂▂▂▂▂▂▂▂▂▂▂▂  now 2, peak 8  (baseline v2)
  nl-jump01    ▁▁▁▁▁▁▁▁▁▁▁▂▂▂▂▂▂▂▂▂▂██▂▂▂▂▂▂  now 2, peak 11  (baseline v1)
  nl-web01     ▁▁▁▁▁▁▃▃▁▁▄▄▄▆▆▄▄▄▄▄▆▆▄▄▄▄▄▄▄  now 5, peak 8  (baseline v1)

Needs attention:
  [High  ] nl-web01   OPEN       UNAUTHORISED   -         listen.tcp.0.0.0.0:8080
           New network listener: (absent) -> open  (Nov 18, 18d)
  [Medium] nl-web01   OPEN       UNAUTHORISED   -         service.app-debug.service
           New service starts at boot: (absent) -> enabled  (Nov 18, 18d)
  [Medium] nl-jump01  OPEN       VALUE_MISMATCH CHG-1002  sshd.clientaliveinterval
           SSH clientaliveinterval limit relaxed: 300 -> 900  (Nov 19, 17d)
  [Medium] nl-db01    OPEN       INVALID_CHANGE CHG-1005  modprobe.usb-storage
           Kernel module is loadable again: blocked -> (absent)  (Nov 25, 11d)
  [High  ] nl-db01    ABSORBED   OVERSTAYED     CHG-1003  sudoers.dbvendor ALL=(postgres) NOPASSWD: /usr/bin/…
           New sudo grant: (absent) -> present  (Nov 13, 10d)
  [High  ] nl-web01   REVERTED   UNAUTHORISED   -         sshd.passwordauthentication
           SSH passwordauthentication is now less restrictive: no -> yes  (Nov 14, 2d)
  ... 7 more

Baseline erosion (weaker than baseline v1):
  [High  ] nl-db01    v2  account.dbtools: (absent) -> uid=1050 shell=/bin/bas…  reason: Monthly baseline refresh
  [High  ] nl-db01    v2  sudoers.dbvendor ALL=(postgres) NOPASSWD: /…: (absent) -> present  reason: Monthly baseline refresh
  [Medium] nl-db01    v2  sysctl.net.ipv4.conf.all.accept_redirects: 0 -> 1  reason: Monthly baseline refresh

Change register problems:
  CHG-1005  SELF_APPROVED  Implementer approved their own change
  CHG-1006  NOT_OBSERVED   Marked closed, but no matching change ever appeared on a host

Blind spots:
  nl-db01    No snapshot for 96h: 2026-11-14 06:00 to 2026-11-18 06:00 UTC
  nl-jump01  'sudoers' not fully readable in 3 of 29 snapshots, last on 2026-12-06
```

Full results: [console.txt](sample_output/console.txt), [report.md](sample_output/report.md), [report.json](sample_output/report.json) and [episodes.csv](sample_output/episodes.csv).

## Limitations

- **Snapshots are samples.** A change made and reversed between two snapshots isn't seen. This complements auditd or an EDR; it doesn't replace real-time monitoring.
- **A root-level attacker can lie to the collector** or rewrite the local chain. Ship history to another system promptly, and keep the HMAC key off the monitored host. Only baselines are sealed. Removing records from the end of a file breaks no chain, but shows up as a stale host.
- **Authorisation is inferred** from host, setting, value and time. It shows that a ticket covers a change, not who made it.
- Ports and kernel values are those visible where the tool runs, so a container sees its own network.
- RPM packages aren't collected. File changes are detected by hash, so the report says *that* a file changed, not which line.
- Each snapshot stores the full state (around 1,200 settings on a typical host), so archive history periodically.

## Ideas to extend

- Pull the change register from ServiceNow or Jira.
- Send snapshots to write-once storage, and seal them there.
- Link each episode to auditd or sudo logs to name who made the change.
- Feed open drift and mean days to revert into a KRI dashboard.

---
*All data is synthetic. Hosts, people and change tickets are fictional.*
