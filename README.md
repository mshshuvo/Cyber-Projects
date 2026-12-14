# Cyber-Projects

Hands-on cybersecurity and IT risk projects: one launch build on Oct 12, 2026, then one every Sunday for 52 weeks (53 projects in total).

The series runs from governance and audit, through PCI and privacy, vulnerability management and patching, detection and financial crime, to critical infrastructure (OT/ICS), cloud and AI security. Each project is practical, tested and mapped to real frameworks and regulations (ISO/IEC 27001, NIST CSF 2.0, PCI DSS, IEC 62443, OSFI, FINTRAC).

Every project folder includes:
- working Python code with unit tests
- synthetic sample data and real sample output
- a README covering the problem, framework mapping, how to run it, limitations and extensions
- a LinkedIn post draft

See the full plan in [weekly/ROADMAP.md](weekly/ROADMAP.md).

> All tools are defensive and educational. All data is synthetic. Network-facing tools are scope-locked to systems you own or are authorized to test.

## Projects

| Week | Date | Project | Description |
|------|------|---------|-------------|
| 01 | 2026-10-12 | [ISO 27001 SoA Auditor](weekly/week01-iso27001-soa-auditor/) | Cross-checks a Statement of Applicability against Annex A, the risk register and evidence, with clause-referenced findings |
| 02 | 2026-10-18 | [Audit Sampling Calculator & Evidence Tracker](weekly/week02-audit-sampling-calculator/) | Sizes control-test samples with exact attribute-sampling math, draws re-performable hash-ranked samples, checks the population and evaluates the evidence tracker |
| 03 | 2026-10-25 | [Policy Library Linter](weekly/week03-policy-library-linter/) | Lints a Markdown policy library for overdue reviews, vacant owners, unapproved changes, broken cross-references, undefined terms and version drift, with CI and pre-commit support |
| 04 | 2026-11-01 | [Control Crosswalk Engine](weekly/week04-control-crosswalk-engine/) | Tests a control once and shows what its evidence proves across ISO 27001, SOC 2, NIST CSF 2.0 and CIS v8.1, with blast radius of failed evidence, partial-mapping discipline and crosswalk validation |
| 05 | 2026-11-08 | [PCI DSS Cardholder Data Discovery Scanner](weekly/week05-pci-cardholder-data-discovery/) | Finds stored PANs (Luhn and brand validated) and prohibited CVV, track and PIN data across logs, exports, archives, Office files and SQLite, always masked, with a PCI DSS Req. 3 remediation plan and an audited exceptions register |
| 06 | 2026-11-15 | [PII Discovery for PIPEDA / GDPR](weekly/week06-pii-discovery-pipeda/) | Finds and masks SINs, health card and passport numbers, DOBs and contact data, builds a data inventory with owners and row-level retention, and flags out-of-purpose data, identity-theft kits, minors' data and re-identifiable "de-identified" sets against a data register |
| 07 | 2026-11-22 | [OSFI B-10 / B-13 Self-Assessment Toolkit](weekly/week07-osfi-b10-b13-assessment/) | Scores 47 OSFI third-party and technology/cyber risk expectations, validates self-ratings against the third-party register and incident log, tiers arrangements by B-10 criticality, finds provider and fourth-party concentration, tests the 24-hour OSFI reporting clock and builds an owned action plan |
| 08 | 2026-11-29 | [CIS Benchmark Checker for Linux](weekly/week08-cis-linux-benchmark-checker/) | Read-only checks of 78 CIS Linux recommendations on live hosts or redacted snapshots, resolving sshd first-match drop-ins and sysctl boot-vs-runtime precedence, with file:line evidence, governed exceptions, fleet-wide systemic failures and ISO 27001 / NIST CSF / PCI DSS mappings |
| 09 | 2026-12-06 | [Hardening Baseline Drift Monitor](weekly/week09-config-drift-monitor/) | Snapshots Linux security configuration, tracks drift from an approved baseline over time, tests each change against the change register, and exposes transient drift, eroded baselines and monitoring blind spots |
| 10 | 2026-12-13 | [Audit Finding Builder & Rater](weekly/week10-audit-finding-writer/) | Turns raw fieldwork notes into condition, criteria, cause, effect and recommendation, rates each finding with a published rubric, holds unexplained rating overrides, and flags weak drafting, repeat findings, shared root causes and systemic ISO 27001 nonconformities |
