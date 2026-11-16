"""Scan documents, build the personal-information inventory, and raise privacy findings.

The output has two layers:

* **Inventory**: one row per location (file or archive member) with the categories found,
  record counts, unique data subjects (keyed hashes), sensitivity, the register entry that
  governs it, and its retention status. This is the data map PIPEDA accountability and GDPR
  Art. 30 expect you to be able to produce.
* **Findings**: where reality and the register disagree. Personal information with no owner,
  categories outside a location's documented purpose, records past retention, identity-theft
  kits outside their approved home, minors' data, and "de-identified" sets that are not.
"""
from __future__ import annotations

import hashlib
import hmac
import secrets
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from datetime import date
from pathlib import Path

from .detectors import (DOB, GOV_IDS, DIRECT_IDENTIFIERS, KINDS, LABELS, NAME, POSTAL, SENSITIVITY, SIN, Hit,
                        parse_date, scan_field)
from .extract import DEFAULT_EXCLUDES, Document, Extractor, Gap, Limits
from .register import Rule, location_date, match_rule

SEVERITIES = ("Critical", "High", "Medium", "Low")
SEV_RANK = {s: i for i, s in enumerate(SEVERITIES)}
TIER_RANK = {"High": 0, "Medium": 1, "Low": 2, "-": 3}
MAX_EXAMPLES = 3

# Framework references cited per finding type.
REFS = {
    "IDENTITY_KIT": ["PIPEDA s.10.1 (RROSH breach reporting)", "PIPEDA 4.7 safeguards", "GDPR Art. 32-34",
                     "ISO 27001 A.5.34"],
    "OUT_OF_PURPOSE": ["PIPEDA 4.2 / 4.4 / 4.5 (purposes, limiting collection and use)", "GDPR Art. 5(1)(b)-(c)",
                       "Quebec Law 25 (s.4-5 necessity)", "ISO 27001 A.5.34"],
    "UNMAPPED_LOCATION": ["PIPEDA 4.1 accountability", "GDPR Art. 30 records of processing",
                          "ISO 27001 A.5.9 / A.5.12", "NIST CSF 2.0 ID.AM-07"],
    "RETENTION_EXCEEDED": ["PIPEDA 4.5.3 (destroy, erase or anonymise)", "GDPR Art. 5(1)(e) storage limitation",
                           "Quebec Law 25 (s.23)", "ISO 27001 A.8.10"],
    "MINORS_DATA": ["OPC: minors' information is sensitive (PIPEDA 4.3 consent)", "GDPR Art. 8"],
    "REIDENTIFICATION_RISK": ["GDPR Recital 26", "Quebec Law 25 (s.23 anonymisation)", "ISO/IEC 27559 / 20889",
                              "ISO 27001 A.8.11"],
    "COVERAGE_GAP": ["PIPEDA 4.1 / 4.7", "GDPR Art. 30", "NIST CSF 2.0 ID.AM-07"],
    "REGISTER_INCOMPLETE": ["PIPEDA 4.1.4", "GDPR Art. 30(1)", "ISO 27001 A.5.9"],
    "REGISTER_NO_RETENTION": ["PIPEDA 4.5.2 (minimum and maximum retention)", "GDPR Art. 30(1)(f)"],
    "REGISTER_CONFLICT": ["PIPEDA 4.5.2", "FINTRAC PCMLTFR record keeping (5 years)"],
    "REGISTER_UNUSED": ["GDPR Art. 30 (accuracy of the record)"],
}
TYPE_LABEL = {
    "IDENTITY_KIT": "Identity-theft kit outside its approved location",
    "OUT_OF_PURPOSE": "Category not in the location's documented purpose",
    "UNMAPPED_LOCATION": "Personal information with no register entry (no owner, purpose or retention)",
    "RETENTION_EXCEEDED": "Kept past its retention period",
    "MINORS_DATA": "Minors' personal information where none is expected",
    "REIDENTIFICATION_RISK": "'De-identified' data that can be re-identified",
    "COVERAGE_GAP": "Location could not be inventoried",
    "REGISTER_INCOMPLETE": "Register entry incomplete",
    "REGISTER_NO_RETENTION": "Register entry has no maximum retention",
    "REGISTER_CONFLICT": "Maximum retention shorter than statutory minimum",
    "REGISTER_UNUSED": "Register entry matches nothing",
}


@dataclass
class Location:
    path: str
    fmt: str
    rule: Rule | None
    klass: str
    records: int = 0
    pii_records: int = 0
    counts: Counter = field(default_factory=Counter)
    test_counts: Counter = field(default_factory=Counter)
    examples: dict[str, list[str]] = field(default_factory=lambda: defaultdict(list))
    unique: dict[str, set[str]] = field(default_factory=lambda: defaultdict(set))
    data_date: date | None = None
    date_source: str = ""
    retention: str = ""
    rows_expired: int = 0
    rows_held: int = 0
    kit_records: list[tuple[str, frozenset]] = field(default_factory=list)  # (locator, ID kinds in record)
    minors: list[str] = field(default_factory=list)
    quasi_records: int = 0
    roles_skipped: int = 0
    row_level: bool = False
    notes: Counter = field(default_factory=Counter)
    worst: str = "-"

    @property
    def kinds(self) -> list[str]:
        return [k for k in KINDS if self.counts.get(k)]

    @property
    def sensitivity(self) -> str:
        tiers = [SENSITIVITY[k] for k in self.kinds]
        return min(tiers, key=TIER_RANK.get) if tiers else "-"


@dataclass
class Finding:
    id: str
    severity: str
    type: str
    path: str
    detail: str
    action: str
    kinds: list[str] = field(default_factory=list)
    count: int = 0
    examples: list[str] = field(default_factory=list)
    rule_id: str = ""

    @property
    def refs(self) -> list[str]:
        return REFS[self.type]


@dataclass
class ScanResult:
    root: str
    as_of: date
    locations: list[Location]
    findings: list[Finding]
    gaps: list[Gap]
    rules: list[Rule]
    files_seen: int
    documents: int
    records: int
    unique_subjects: dict[str, int]
    test_values: int
    total_values: int

    def by_severity(self) -> Counter:
        return Counter(f.severity for f in self.findings)

    def category_totals(self) -> Counter:
        c: Counter = Counter()
        for loc in self.locations:
            c.update(loc.counts)
        return c


def classify(path: str, fmt: str) -> str:
    p = path.lower()
    if ".log" in p or "/logs/" in p or p.startswith(("logs/", "app_logs/")):
        return "log"
    if "ticket" in p or p.startswith("support/") or "/support/" in p:
        return "ticket"
    if "!" in p or "backup" in p or "archive" in p or "dump" in p:
        return "archive/backup"
    if fmt in ("csv", "xlsx", "json"):
        return "export"
    return "document"


class Fingerprinter:
    """Keyed hash (HMAC-SHA256, per-run random key) so unique counts never expose values."""

    def __init__(self) -> None:
        self._key = secrets.token_bytes(32)

    def __call__(self, kind: str, value: str) -> str:
        return hmac.new(self._key, f"{kind}:{value}".encode(), hashlib.sha256).hexdigest()[:20]


# ----------------------------------------------------------------------------- scanning

def _scan_document(doc: Document, loc: Location, as_of: date, fp: Fingerprinter, global_unique: dict) -> None:
    rule = loc.rule
    trigger = rule.trigger_field if rule and rule.trigger_field else None
    has_trigger_col = bool(trigger and any(r.get(trigger) is not None for r in doc.records[:50]))
    for rec in doc.records:
        loc.records += 1
        hits: list[Hit] = []
        for f in rec.fields:
            h, roles = scan_field(f.value, f.label, as_of)
            hits += h
            loc.roles_skipped += roles
        if not hits:
            continue
        loc.pii_records += 1
        kinds = {h.kind for h in hits}
        for h in hits:
            loc.counts[h.kind] += 1
            if h.test_data:
                loc.test_counts[h.kind] += 1
            if h.detail:
                loc.notes[f"{h.kind}: {h.detail}"] += 1
            if len(loc.examples[h.kind]) < MAX_EXAMPLES and h.masked not in loc.examples[h.kind]:
                loc.examples[h.kind].append(h.masked)
            if h._norm:
                digest = fp(h.kind, h._norm)
                loc.unique[h.kind].add(digest)
                global_unique[h.kind].add(digest)
            if h.kind == DOB and h.age is not None and h.age < 18:
                loc.minors.append(rec.locator)
        if kinds & GOV_IDS and NAME in kinds and DOB in kinds:
            loc.kit_records.append((rec.locator, frozenset(kinds & GOV_IDS)))
        if DOB in kinds and POSTAL in kinds:
            loc.quasi_records += 1
        if has_trigger_col and rule and rule.retain:
            raw = (rec.get(trigger) or "").strip()
            event = parse_date(raw) if raw else None
            if event:
                if rule.retain.add_to(event) < as_of:
                    loc.rows_expired += 1
                elif rule.retain_min and rule.retain_min.add_to(event) >= as_of:
                    loc.rows_held += 1
    loc.row_level = has_trigger_col


def _retention(loc: Location, as_of: date) -> None:
    rule = loc.rule
    if not loc.kinds:
        loc.retention = "-"
    elif rule is None:
        loc.retention = "no register entry"
    elif rule.retain is None:
        loc.retention = "no maximum defined"
    elif loc.row_level:
        loc.retention = (f"{loc.rows_expired} of {loc.pii_records} rows past {rule.retain}" if loc.rows_expired
                         else f"within {rule.retain} (row level)")
        if loc.rows_held:
            loc.retention += f"; {loc.rows_held} under statutory minimum"
    elif loc.data_date is None:
        loc.retention = "date unknown"
    else:
        expiry = rule.retain.add_to(loc.data_date)
        if expiry < as_of:
            loc.retention = f"EXPIRED {expiry} ({(as_of - expiry).days} days ago)"
            loc.rows_expired = loc.pii_records
        else:
            loc.retention = f"OK until {expiry}"


# ----------------------------------------------------------------------------- findings

def _action(ftype: str, loc: Location, kind: str | None = None) -> str:
    label = LABELS.get(kind, "personal information") if kind else "personal information"
    if ftype == "OUT_OF_PURPOSE":
        if loc.klass == "log":
            a = (f"Stop writing {label.lower()}s to logs: mask at the logger (`pii_scan redact` shows the output), "
                 "then purge rotated files, the SIEM and log archives.")
        elif loc.klass == "ticket":
            a = (f"Purge {label.lower()}s from the ticket system and its exports; mask the field at intake and "
                 "tell customers not to send them by chat or email.")
        else:
            a = (f"Remove the {label.lower()} values, or move them to a location whose register entry allows them. "
                 "If the purpose genuinely needs them, document purpose and legal basis in the register first.")
        if kind == SIN:
            a += " Collect the SIN only where a law requires it (e.g. CRA income reporting); never as a general ID."
        return a
    if ftype == "UNMAPPED_LOCATION":
        return ("Assign an accountable owner, purpose and retention period in the register, or securely destroy it. "
                "Until then it is uncontrolled personal information.")
    if ftype == "RETENTION_EXCEEDED":
        if loc.row_level:
            return (f"Destroy or anonymise the {loc.rows_expired} expired row(s) after a legal-hold check; keep the rest. "
                    "Record the destruction (who, what, when, method).")
        return ("Destroy, erase or anonymise the location after a legal-hold check, and record the destruction. "
                "Fix the process that should have deleted it (lifecycle rule, log rotation, archive purge).")
    if ftype == "IDENTITY_KIT":
        return ("Restrict access now. Remove the government ID or the date of birth if the purpose does not need both. "
                "If exposed, this location would likely meet the PIPEDA real-risk-of-significant-harm threshold.")
    if ftype == "MINORS_DATA":
        return ("Check the age gate and the consent basis; delete entries under the age of majority unless consent "
                "from a parent or guardian is on record, and fix the form that let them in.")
    if ftype == "REIDENTIFICATION_RISK":
        return ("Remove direct identifiers; generalise date of birth to an age band and postal code to the FSA or "
                "coarser; then reassess re-identification risk before calling the set de-identified.")
    return ""


def _findings(locations: list[Location], gaps: list[Gap], rules: list[Rule]) -> list[Finding]:
    raw: list[Finding] = []

    def add(sev: str, ftype: str, path: str, detail: str, action: str = "", **kw) -> None:
        raw.append(Finding("", sev, ftype, path, detail, action, **kw))

    for loc in locations:
        if not loc.kinds:
            continue
        high = loc.sensitivity == "High"
        rid = loc.rule.id if loc.rule else ""
        # A kit (ID + name + DOB in one record) is expected in, say, an HR file whose purpose covers all three.
        # It is Critical when any part of it is not allowed where it sits.
        allowed = loc.rule.allowed if loc.rule and not loc.rule.deidentified else frozenset()
        kits = [loc_ for loc_, ids in loc.kit_records if not (ids | {NAME, DOB}).issubset(allowed)]
        if kits:
            add("Critical", "IDENTITY_KIT", loc.path,
                f"{len(kits)} record(s) hold a government or health ID, a name and a date of birth together "
                f"where the register does not allow it (first at {kits[0]})", _action("IDENTITY_KIT", loc),
                kinds=[k for k in loc.kinds if k in GOV_IDS | {NAME, DOB}], count=len(kits), rule_id=rid)
        if loc.rule is None:
            add("High" if high else "Medium", "UNMAPPED_LOCATION", loc.path,
                f"{loc.pii_records} record(s) with {', '.join(LABELS[k].lower() for k in loc.kinds)}",
                _action("UNMAPPED_LOCATION", loc), kinds=loc.kinds, count=loc.pii_records,
                examples=[e for k in loc.kinds for e in loc.examples[k][:1]])
        elif loc.rule.deidentified:
            direct = [k for k in loc.kinds if k in DIRECT_IDENTIFIERS]
            parts = []
            if direct:
                parts.append(f"direct identifiers present: {', '.join(LABELS[k].lower() for k in direct)}")
            if loc.quasi_records:
                parts.append(f"{loc.quasi_records} row(s) combine full date of birth and postal code "
                             "(quasi-identifiers that single out most individuals)")
            if parts:
                add("High", "REIDENTIFICATION_RISK", loc.path, "; ".join(parts), _action("REIDENTIFICATION_RISK", loc),
                    kinds=loc.kinds, count=loc.pii_records, rule_id=rid,
                    examples=[e for k in loc.kinds for e in loc.examples[k][:1]])
        else:
            for k in loc.kinds:
                if k in loc.rule.allowed:
                    continue
                sev = {"High": "High", "Medium": "Medium", "Low": "Low"}[SENSITIVITY[k]]
                note = ""
                if loc.test_counts.get(k) == loc.counts[k]:
                    note = " (all in test/fictional ranges: confirm they are not real before closing)"
                add(sev, "OUT_OF_PURPOSE", loc.path,
                    f"{loc.counts[k]} {LABELS[k].lower()} value(s); register {rid} ('{loc.rule.purpose}') does not "
                    f"allow {k}{note}", _action("OUT_OF_PURPOSE", loc, k), kinds=[k], count=loc.counts[k],
                    examples=loc.examples[k][:MAX_EXAMPLES], rule_id=rid)
        if loc.rows_expired:
            add("High" if high else "Medium", "RETENTION_EXCEEDED", loc.path,
                f"{loc.retention}; clock starts at "
                + (f"each row's '{loc.rule.trigger_field}'" if loc.row_level else f"{loc.data_date} ({loc.date_source})"),
                _action("RETENTION_EXCEEDED", loc), kinds=loc.kinds, count=loc.rows_expired, rule_id=rid)
        if loc.minors and not (loc.rule and loc.rule.minors):
            add("High", "MINORS_DATA", loc.path,
                f"{len(loc.minors)} date(s) of birth show the person is under 18 (first at {loc.minors[0]})",
                _action("MINORS_DATA", loc), kinds=[DOB], count=len(loc.minors), rule_id=rid)

    for g in gaps:
        add("Medium", "COVERAGE_GAP", g.path, g.reason,
            "Inventory it by other means (decrypt under the key owner's supervision, or export to text) and record "
            "the location in the register either way.")
    for r in rules:
        if r.problems:
            add("Medium", "REGISTER_INCOMPLETE", r.path, f"{r.id}: {'; '.join(r.problems)}",
                "Complete the entry: every location of personal information needs an accountable owner and purpose.",
                rule_id=r.id)
        if r.retain is None and not any("retention" in p for p in r.problems):
            add("Medium", "REGISTER_NO_RETENTION", r.path, f"{r.id}: retention is '{r.retain_text or 'missing'}'",
                "Set a maximum retention period and the event that starts it; 'indefinite' is not a retention period.",
                rule_id=r.id)
        if r.retain and r.retain_min and r.retain_min.add_to(date(2000, 1, 1)) > r.retain.add_to(date(2000, 1, 1)):
            add("High", "REGISTER_CONFLICT", r.path, f"{r.id}: maximum {r.retain} is shorter than minimum {r.retain_min}",
                "Align the maximum with the statutory minimum; deleting early is a compliance failure too.", rule_id=r.id)
        if r.matched == 0:
            add("Low", "REGISTER_UNUSED", r.path, f"{r.id}: matched no scanned location",
                "Remove or correct the entry so the register describes where data actually lives.", rule_id=r.id)

    order = list(TYPE_LABEL)
    raw.sort(key=lambda f: (SEV_RANK[f.severity], order.index(f.type), f.path))
    for i, f in enumerate(raw, start=1):
        f.id = f"PII-{i:03d}"
    return raw


def scan(root: Path, as_of: date, rules: list[Rule], limits: Limits | None = None,
         excludes: tuple[str, ...] = DEFAULT_EXCLUDES) -> ScanResult:
    ex = Extractor(root, limits, excludes).run()
    fp = Fingerprinter()
    global_unique: dict[str, set[str]] = defaultdict(set)
    locations = []
    for doc in ex.documents:
        rule = match_rule(rules, doc.path)
        if rule:
            rule.matched += 1
        loc = Location(doc.path, doc.fmt, rule, classify(doc.path, doc.fmt))
        container = root if root.is_file() else root / doc.path.split("!")[0]
        mtime = container.stat().st_mtime if container.exists() else None
        loc.data_date, loc.date_source = location_date(doc.path, mtime)
        if loc.data_date and loc.data_date > as_of:      # period not over yet, or file touched later
            loc.data_date = as_of
        _scan_document(doc, loc, as_of, fp, global_unique)
        _retention(loc, as_of)
        locations.append(loc)

    findings = _findings(locations, ex.gaps, rules)
    worst: dict[str, str] = {}
    for f in findings:
        if f.path not in worst or SEV_RANK[f.severity] < SEV_RANK[worst[f.path]]:
            worst[f.path] = f.severity
    for loc in locations:
        loc.worst = worst.get(loc.path, "-")
    locations.sort(key=lambda l: (SEV_RANK.get(l.worst, 9), TIER_RANK[l.sensitivity], -l.pii_records, l.path))
    total = sum(sum(l.counts.values()) for l in locations)
    tests = sum(sum(l.test_counts.values()) for l in locations)
    return ScanResult(str(root), as_of, locations, findings, ex.gaps, rules, ex.files_seen, len(ex.documents),
                      sum(l.records for l in locations), {k: len(v) for k, v in global_unique.items()}, tests, total)
