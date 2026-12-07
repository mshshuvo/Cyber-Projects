Compare a server with its approved baseline today and the result may be clean. That doesn't mean nothing happened.

For week 9 of my 53-project series, I built a hardening drift monitor for Linux. It keeps a month of configuration snapshots and tests every change against the change register.

In my synthetic test data, a comparison on the last day would have missed 8 of 12 changes that weakened security:

- Five had been reversed. SSH password login came on every weekend and was off by Monday. A second root-level account existed for two days.
- Three had been approved away. A "monthly baseline refresh" copied the drift into the baseline, so the diff turned clean.

That second group is the one I'd ask about in an audit. Re-baselining is often treated as housekeeping, but it's a risk acceptance. So the tool won't approve a weaker baseline unless each weaker setting has its own reason, and it always compares back to version 1.

My takeaway: don't just ask "does it match the baseline?" Ask "who changed the baseline, and why?"

Read-only, no network access, synthetic data.

https://github.com/mshshuvo/Cyber-Projects/tree/main/weekly/week09-config-drift-monitor

#ISO27001 #PCIDSS #ChangeManagement #LinuxSecurity #ITAudit
