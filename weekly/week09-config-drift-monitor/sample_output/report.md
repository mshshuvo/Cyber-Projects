# Configuration drift report

As of 2026-12-06 12:00 UTC.

| Measure | Value |
|---|---|
| hosts | 3 |
| snapshots | 84 |
| episodes | 15 |
| authorised | 2 |
| alerts | 13 |
| alerts open | 4 |
| open high | 1 |
| alerts closed | 9 |
| absorbed | 3 |
| recurring | 2 |
| weakening | 12 |
| weakening invisible | 8 |
| mean days to revert | 2.0 |
| review | 1 |

## Integrity

Snapshot and baseline chains verified with no breaks.

## Drift needing attention

| Severity | Host | Setting | Baseline | Observed | Why | State | Authorisation | Change | Happened between | Days | ISO 27001 | NIST CSF | PCI DSS |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| High | nl-web01 | `listen.tcp.0.0.0.0:8080` | (absent) | open | New network listener | OPEN | UNAUTHORISED | - | 11-17 06:00 and 11-18 06:00 | 18 | A.8.20, A.8.9 | PR.IR-01 | 2.2.4 |
| Medium | nl-web01 | `service.app-debug.service` | (absent) | enabled | New service starts at boot | OPEN | UNAUTHORISED | - | 11-17 06:00 and 11-18 06:00 | 18 | A.8.9, A.8.19 | PR.PS-05 | 2.2.4 |
| Medium | nl-jump01 | `sshd.clientaliveinterval` | 300 | 900 | SSH clientaliveinterval limit relaxed | OPEN | VALUE_MISMATCH | CHG-1002 | 11-18 06:00 and 11-19 06:00 | 17 | A.8.5, A.8.9 | PR.PS-01, PR.AA-03 | 2.2.1, 2.2.7 |
| Medium | nl-db01 | `modprobe.usb-storage` | blocked | (absent) | Kernel module is loadable again | OPEN | INVALID_CHANGE | CHG-1005 | 11-24 06:00 and 11-25 06:00 | 11 | A.8.9, A.7.10 | PR.PS-01 | 2.2.4 |
| High | nl-db01 | `sudoers.dbvendor ALL=(postgres) NOPASSWD: /usr/bin/pg_upgrade` | (absent) | present | New sudo grant | ABSORBED | OVERSTAYED | CHG-1003 | 11-12 06:00 and 11-13 06:00 | 10 | A.8.2 | PR.AA-05 | 7.2.2 |
| High | nl-web01 | `sshd.passwordauthentication` | no | yes | SSH passwordauthentication is now less restrictive | REVERTED | UNAUTHORISED | - | 11-13 06:00 and 11-14 06:00 | 2 | A.8.5, A.8.9 | PR.PS-01, PR.AA-03 | 2.2.1, 2.2.7 |
| High | nl-db01 | `account.dbtools` | (absent) | uid=1050 shell=/bin/bash password=set | New login account | ABSORBED | UNAUTHORISED | - | 11-14 06:00 and 11-18 06:00 | 5 | A.5.16, A.5.18 | PR.AA-01 | 8.2.4 |
| High | nl-web01 | `sshd.passwordauthentication` | no | yes | SSH passwordauthentication is now less restrictive | REVERTED (occurrence 2) | UNAUTHORISED | - | 11-20 06:00 and 11-21 06:00 | 2 | A.8.5, A.8.9 | PR.PS-01, PR.AA-03 | 2.2.1, 2.2.7 |
| High | nl-web01 | `sshd.passwordauthentication` | no | yes | SSH passwordauthentication is now less restrictive | REVERTED (occurrence 3) | UNAUTHORISED | - | 11-27 06:00 and 11-28 06:00 | 2 | A.8.5, A.8.9 | PR.PS-01, PR.AA-03 | 2.2.1, 2.2.7 |
| High | nl-jump01 | `account.svc-sync` | (absent) | uid=0 shell=/bin/bash password=set | Second account with UID 0 (full root) | REVERTED | UNAUTHORISED | - | 11-28 06:00 and 11-29 06:00 | 2 | A.5.16, A.5.18 | PR.AA-01 | 8.2.4 |
| High | nl-jump01 | `sshkey.root.SHA256:sjpqhDnA3eVRWJPnyQweMjO4YW5jRHDyDcSSi882Cbw` | (absent) | ssh-ed25519 | New SSH key can log in | REVERTED | UNAUTHORISED | - | 11-28 06:00 and 11-29 06:00 | 2 | A.5.17, A.8.5 | PR.AA-01 | 8.2.4 |
| High | nl-jump01 | `file./etc/audit/rules.d/50-hardening.rules` | mode=0640 owner=0:0 sha256=b81f37a043a6f767e7c94d… | mode=0640 owner=0:0 sha256=b2265bc0a91b2dcdf24587… | Audit, PAM or firewall file changed | REVERTED | UNAUTHORISED | - | 11-28 06:00 and 11-29 06:00 | 2 | A.8.9, A.8.32 | PR.PS-01, DE.CM-09 | 11.5.2 |
| Medium | nl-db01 | `sysctl.net.ipv4.conf.all.accept_redirects` | 0 | 1 | Kernel parameter moved off its hardened value | ABSORBED | UNAUTHORISED | - | 11-14 06:00 and 11-18 06:00 | 5 | A.8.9, A.8.20 | PR.PS-01 | 2.2.1, 2.2.6 |

## Other drift (authorised or strengthening)

| Host | Setting | Baseline | Observed | Direction | State | Authorisation | Change |
|---|---|---|---|---|---|---|---|
| nl-jump01 | `sshd.maxauthtries` | 4 | 3 | stronger | OPEN | AUTHORISED | CHG-1004 |
| nl-web01 | `package.openssl` | 3.0.13-0ubuntu3.4 | 3.0.13-0ubuntu3.5 | review | OPEN | AUTHORISED | CHG-1001 |

## Baseline erosion

Settings weaker in the current baseline than in version 1.

| Host | Version | Setting | v1 | Now | Severity | Recorded reason |
|---|---|---|---|---|---|---|
| nl-db01 | v2 | `account.dbtools` | (absent) | uid=1050 shell=/bin/bash password=set | High | Monthly baseline refresh |
| nl-db01 | v2 | `sudoers.dbvendor ALL=(postgres) NOPASSWD: /usr/bin/pg_upgrade` | (absent) | present | High | Monthly baseline refresh |
| nl-db01 | v2 | `sysctl.net.ipv4.conf.all.accept_redirects` | 0 | 1 | Medium | Monthly baseline refresh |

## Change register problems

| Change | Finding | Detail |
|---|---|---|
| CHG-1005 | SELF_APPROVED | Implementer approved their own change |
| CHG-1006 | NOT_OBSERVED | Marked closed, but no matching change ever appeared on a host |

## Blind spots

| Host | Detail |
|---|---|
| nl-db01 | No snapshot for 96h: 2026-11-14 06:00 to 2026-11-18 06:00 UTC |
| nl-jump01 | 'sudoers' not fully readable in 3 of 29 snapshots, last on 2026-12-06 |
