"""Input records, findings, and CSV loaders with strict validation.

Three inputs, all CSV so they can come straight out of a GRC tool or a spreadsheet:
  responses.csv      the self-assessment (one row per catalogue question)
  third_parties.csv  the third-party register (one row per arrangement)
  incidents.csv      technology and cyber incidents (optional)
"""
from __future__ import annotations

import csv
from dataclasses import dataclass, field
from datetime import date, datetime
from pathlib import Path

SEVERITIES = ("Critical", "High", "Medium", "Low")
SEV_RANK = {s: i for i, s in enumerate(SEVERITIES)}
TIERS = SEVERITIES  # tiers share the same four labels


class InputError(ValueError):
    """Raised for malformed input; the message names the file, row and field."""


@dataclass
class Finding:
    code: str
    severity: str
    subject: str            # question id, third-party id or incident id
    title: str
    detail: str
    reference: str
    owner: str = ""
    source: str = ""        # "questionnaire" | "register" | "incidents"

    @property
    def rank(self) -> int:
        return SEV_RANK[self.severity]


@dataclass
class Response:
    question_id: str
    rating: int | None      # None = N/A
    evidence: str = ""
    owner: str = ""
    last_tested: date | None = None
    comment: str = ""


@dataclass
class Subcontractor:
    name: str
    assessed: bool


@dataclass
class ThirdParty:
    id: str
    name: str
    service: str
    owner: str
    supports_critical_operation: bool
    severity: int           # 1-5: impact on the FRFI if the provider fails
    substitutability: int   # 1-5: 5 = no practical substitute
    exit_impact: int        # 1-5: impact of exiting or insourcing
    data_sensitivity: str   # none | internal | confidential | restricted
    hosting_provider: str = ""
    country: str = ""
    cloud: bool = False
    key_management: str = ""          # customer | provider | n/a
    portability_assessed: bool = False
    subcontractors: list[Subcontractor] = field(default_factory=list)
    written_agreement: bool = True
    provisions: frozenset[int] = frozenset()
    audit_rights: bool = False
    incident_notice_hours: float | None = None
    contract_end: date | None = None
    last_risk_assessment: date | None = None
    last_due_diligence: date | None = None
    last_assurance_report: date | None = None
    bcp_tested: date | None = None
    exit_plan: str = "none"           # none | documented | tested
    exit_plan_reviewed: date | None = None
    financial_health: str = "adequate"  # strong | adequate | weak
    encryption_at_rest: bool = False
    tier_override: str = ""
    override_rationale: str = ""


@dataclass
class Incident:
    id: str
    title: str
    third_party_id: str
    occurred_at: datetime
    vendor_notified_at: datetime | None
    reportable: bool
    determined_at: datetime | None
    reported_to_osfi_at: datetime | None


# ------------------------------------------------------------------------------------ parsing helpers
_TRUE = {"y", "yes", "true", "1"}
_FALSE = {"n", "no", "false", "0", ""}


def _rows(path: Path, required: set[str]) -> list[tuple[int, dict[str, str]]]:
    try:
        with path.open(encoding="utf-8-sig", newline="") as fh:
            reader = csv.DictReader(fh)
            missing = required - set(reader.fieldnames or [])
            if missing:
                raise InputError(f"{path.name}: missing column(s) {', '.join(sorted(missing))}")
            return [(i, {k: (v or "").strip() for k, v in row.items() if k}) for i, row in enumerate(reader, start=2)]
    except OSError as exc:
        raise InputError(f"cannot read {path}: {exc}") from exc


def _bool(v: str, where: str) -> bool:
    low = v.lower()
    if low in _TRUE:
        return True
    if low in _FALSE:
        return False
    raise InputError(f"{where}: expected yes/no, got {v!r}")


def _date(v: str, where: str) -> date | None:
    if not v:
        return None
    try:
        return date.fromisoformat(v)
    except ValueError:
        raise InputError(f"{where}: expected YYYY-MM-DD, got {v!r}") from None


def _dt(v: str, where: str) -> datetime | None:
    if not v:
        return None
    try:
        return datetime.fromisoformat(v)
    except ValueError:
        raise InputError(f"{where}: expected YYYY-MM-DDTHH:MM, got {v!r}") from None


def _scale(v: str, where: str) -> int:
    try:
        n = int(v)
    except ValueError:
        raise InputError(f"{where}: expected an integer 1-5, got {v!r}") from None
    if not 1 <= n <= 5:
        raise InputError(f"{where}: expected 1-5, got {n}")
    return n


def _choice(v: str, allowed: set[str], where: str, default: str) -> str:
    low = (v or default).lower()
    if low not in allowed:
        raise InputError(f"{where}: expected one of {', '.join(sorted(allowed))}, got {v!r}")
    return low


# ------------------------------------------------------------------------------------ loaders
def load_responses(path: Path) -> dict[str, Response]:
    out: dict[str, Response] = {}
    for line, r in _rows(path, {"question_id", "rating"}):
        where = f"{path.name} row {line}"
        qid = r["question_id"]
        raw = r["rating"].upper()
        if raw in {"N/A", "NA"}:
            rating = None
        else:
            try:
                rating = int(raw)
            except ValueError:
                raise InputError(f"{where}: rating must be 0-4 or N/A, got {r['rating']!r}") from None
            if not 0 <= rating <= 4:
                raise InputError(f"{where}: rating must be 0-4 or N/A, got {rating}")
        if qid in out:
            raise InputError(f"{where}: duplicate response for {qid}")
        out[qid] = Response(qid, rating, r.get("evidence", ""), r.get("owner", ""),
                            _date(r.get("last_tested", ""), f"{where} last_tested"), r.get("comment", ""))
    return out


def _subs(v: str, where: str) -> list[Subcontractor]:
    """`Name:Y;Other:N` -> assessed flags. A bare name means not assessed."""
    subs = []
    for part in filter(None, (p.strip() for p in v.split(";"))):
        name, _, flag = part.partition(":")
        subs.append(Subcontractor(name.strip(), _bool(flag.strip(), f"{where} subcontractors") if flag else False))
    return subs


def _provisions(v: str, where: str) -> frozenset[int]:
    try:
        nums = frozenset(int(p) for p in v.replace(",", ";").split(";") if p.strip())
    except ValueError:
        raise InputError(f"{where}: provisions must be Annex 2 numbers like 1;2;7, got {v!r}") from None
    bad = [n for n in nums if not 1 <= n <= 14]
    if bad:
        raise InputError(f"{where}: Annex 2 provisions are numbered 1-14, got {bad}")
    return nums


REGISTER_COLUMNS = {"id", "name", "service", "owner", "supports_critical_operation", "severity",
                    "substitutability", "exit_impact", "data_sensitivity"}


def load_register(path: Path) -> list[ThirdParty]:
    out: list[ThirdParty] = []
    seen: set[str] = set()
    for line, r in _rows(path, REGISTER_COLUMNS):
        w = f"{path.name} row {line}"
        if not r["id"]:
            raise InputError(f"{w}: id is required")
        if r["id"] in seen:
            raise InputError(f"{w}: duplicate id {r['id']}")
        seen.add(r["id"])
        hours = r.get("incident_notice_hours", "")
        try:
            notice = float(hours) if hours else None
        except ValueError:
            raise InputError(f"{w} incident_notice_hours: expected a number, got {hours!r}") from None
        override = r.get("tier_override", "").capitalize()
        if override and override not in TIERS:
            raise InputError(f"{w} tier_override: expected one of {', '.join(TIERS)}, got {r['tier_override']!r}")
        out.append(ThirdParty(
            id=r["id"], name=r["name"], service=r["service"], owner=r["owner"],
            supports_critical_operation=_bool(r["supports_critical_operation"], f"{w} supports_critical_operation"),
            severity=_scale(r["severity"], f"{w} severity"),
            substitutability=_scale(r["substitutability"], f"{w} substitutability"),
            exit_impact=_scale(r["exit_impact"], f"{w} exit_impact"),
            data_sensitivity=_choice(r["data_sensitivity"], {"none", "internal", "confidential", "restricted"},
                                     f"{w} data_sensitivity", "none"),
            hosting_provider=r.get("hosting_provider", ""), country=r.get("country", "").upper(),
            cloud=_bool(r.get("cloud", ""), f"{w} cloud"),
            key_management=_choice(r.get("key_management", ""), {"customer", "provider", "n/a"},
                                   f"{w} key_management", "n/a"),
            portability_assessed=_bool(r.get("portability_assessed", ""), f"{w} portability_assessed"),
            subcontractors=_subs(r.get("subcontractors", ""), w),
            written_agreement=_bool(r.get("written_agreement", "yes"), f"{w} written_agreement"),
            provisions=_provisions(r.get("provisions", ""), w),
            audit_rights=_bool(r.get("audit_rights", ""), f"{w} audit_rights"),
            incident_notice_hours=notice,
            contract_end=_date(r.get("contract_end", ""), f"{w} contract_end"),
            last_risk_assessment=_date(r.get("last_risk_assessment", ""), f"{w} last_risk_assessment"),
            last_due_diligence=_date(r.get("last_due_diligence", ""), f"{w} last_due_diligence"),
            last_assurance_report=_date(r.get("last_assurance_report", ""), f"{w} last_assurance_report"),
            bcp_tested=_date(r.get("bcp_tested", ""), f"{w} bcp_tested"),
            exit_plan=_choice(r.get("exit_plan", ""), {"none", "documented", "tested"}, f"{w} exit_plan", "none"),
            exit_plan_reviewed=_date(r.get("exit_plan_reviewed", ""), f"{w} exit_plan_reviewed"),
            financial_health=_choice(r.get("financial_health", ""), {"strong", "adequate", "weak"},
                                     f"{w} financial_health", "adequate"),
            encryption_at_rest=_bool(r.get("encryption_at_rest", ""), f"{w} encryption_at_rest"),
            tier_override=override, override_rationale=r.get("override_rationale", ""),
        ))
    return out


def load_incidents(path: Path) -> list[Incident]:
    out = []
    for line, r in _rows(path, {"id", "occurred_at", "reportable"}):
        w = f"{path.name} row {line}"
        occurred = _dt(r["occurred_at"], f"{w} occurred_at")
        if occurred is None:
            raise InputError(f"{w}: occurred_at is required")
        out.append(Incident(
            id=r["id"], title=r.get("title", ""), third_party_id=r.get("third_party_id", ""),
            occurred_at=occurred, vendor_notified_at=_dt(r.get("vendor_notified_at", ""), f"{w} vendor_notified_at"),
            reportable=_bool(r["reportable"], f"{w} reportable"),
            determined_at=_dt(r.get("determined_at", ""), f"{w} determined_at"),
            reported_to_osfi_at=_dt(r.get("reported_to_osfi_at", ""), f"{w} reported_to_osfi_at"),
        ))
    return out


def months_between(earlier: date, later: date) -> int:
    """Whole calendar months from `earlier` to `later` (negative if earlier is in the future)."""
    m = (later.year - earlier.year) * 12 + later.month - earlier.month
    if later.day < earlier.day:
        m -= 1
    return m
