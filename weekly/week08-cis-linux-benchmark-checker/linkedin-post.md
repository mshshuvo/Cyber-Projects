Three Linux servers. All scored 86–90% against a CIS baseline. One of them accepted root logins over SSH.

For week 8 of my 53-project series, I built a read-only CIS Benchmark checker for Linux. It runs 78 curated checks across Ubuntu, Debian and RHEL-family hosts. Every result comes with file-and-line evidence, plus mappings to ISO 27001 A.8.9, NIST CSF 2.0 and PCI DSS Req. 2.

The most useful thing I learned building it: on a hardened server, the main config file usually says the right thing. The problem is what overrides it.

- sshd keeps the FIRST value it reads, and the drop-ins in sshd_config.d are read before the rest of sshd_config. A "temporary" image-build file set PermitRootLogin yes, so the "no" further down was ignored.
- sysctl works the other way round: the LAST value wins. A vendor's 99-tuning.conf quietly undid the 60-cis.conf settings at reboot.
- faillock.conf said "deny = 5", but pam_faillock wasn't in the PAM stack, so there was no lockout at all.

My takeaway: audit the effective configuration, not the file you expect. And put an expiry date and an approver on every exception.

Synthetic data, no network access, and it never changes the host.

https://github.com/mshshuvo/Cyber-Projects/tree/main/weekly/week08-cis-linux-benchmark-checker

#CISBenchmarks #LinuxSecurity #ISO27001 #PCIDSS #CyberRisk
