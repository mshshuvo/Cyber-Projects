"""The data register: what personal information each location is *supposed* to hold.

A register entry is a lightweight record of processing (GDPR Art. 30) tied to a path glob:

    {"id": "HR-01", "path": "hr/*", "purpose": "Employment and payroll administration",
     "owner": "Director, People & Culture", "legal_basis": "Employment contract; CRA payroll reporting",
     "allowed": ["NAME", "SIN", "DOB", "EMAIL", "PHONE", "POSTAL_CODE"],
     "retain": "7y", "retain_min": "6y", "trigger_field": "termination_date"}

``retain`` is the maximum retention (``90d``, ``18m``, ``7y`` or ``indefinite``) counted from
``trigger_field`` in each row when present (the event that starts the clock: account closed,
employment ended), otherwise from the date in the file name, otherwise the file's mtime.
``retain_min`` is a statutory minimum (FINTRAC record keeping, CRA payroll records), so the
tool can tell "must destroy" from "must keep". ``deidentified: true`` marks a dataset that
claims to be anonymised; ``minors: true`` says children's data is expected there.

The scanner compares what it finds against this register. Discovery without a register only
tells you where personal information is; with one, it tells you where it should not be.
"""
from __future__ import annotations

import calendar
import fnmatch
import json
import re
from dataclasses import dataclass, field
from datetime import date, datetime, timedelta
from pathlib import Path

from .detectors import KINDS


@dataclass
class Period:
    n: int
    unit: str            # d | m | y

    def add_to(self, start: date) -> date:
        if self.unit == "d":
            return start + timedelta(days=self.n)
        months = self.n * (12 if self.unit == "y" else 1)
        y, m = divmod(start.month - 1 + months, 12)
        y, m = start.year + y, m + 1
        return date(y, m, min(start.day, calendar.monthrange(y, m)[1]))

    def __str__(self) -> str:
        return f"{self.n} {dict(d='days', m='months', y='years')[self.unit]}"


def parse_period(text: str | None) -> Period | None:
    """``"7y"`` -> Period(7, "y"). ``None``/``"indefinite"`` -> None. Raises ValueError if malformed."""
    if text is None or str(text).strip().lower() in ("", "indefinite", "permanent", "none"):
        return None
    m = re.fullmatch(r"\s*(\d+)\s*([dmy])\s*", str(text).lower())
    if not m:
        raise ValueError(f"retention '{text}' is not like 90d, 18m or 7y")
    return Period(int(m.group(1)), m.group(2))


@dataclass
class Rule:
    id: str
    path: str
    purpose: str = ""
    owner: str = ""
    legal_basis: str = ""
    allowed: frozenset[str] = frozenset()
    retain: Period | None = None
    retain_text: str = ""
    retain_min: Period | None = None
    trigger_field: str | None = None
    deidentified: bool = False
    minors: bool = False
    problems: list[str] = field(default_factory=list)
    matched: int = 0

    def matches(self, path: str) -> bool:
        container = path.split("!")[0]
        return fnmatch.fnmatch(container, self.path) or fnmatch.fnmatch(path, self.path)


def load_register(path: Path | None) -> list[Rule]:
    if path is None:
        return []
    data = json.loads(path.read_text(encoding="utf-8"))
    rules = []
    for i, e in enumerate(data.get("locations", data if isinstance(data, list) else []), start=1):
        rule = Rule(id=str(e.get("id") or f"R{i:02d}"), path=str(e.get("path", "")),
                    purpose=e.get("purpose", ""), owner=e.get("owner", ""), legal_basis=e.get("legal_basis", ""),
                    retain_text=str(e.get("retain", "")), trigger_field=e.get("trigger_field"),
                    deidentified=bool(e.get("deidentified", False)), minors=bool(e.get("minors", False)))
        allowed = [str(a).upper() for a in e.get("allowed", [])]
        unknown = [a for a in allowed if a not in KINDS]
        if unknown:
            rule.problems.append(f"unknown categories {', '.join(unknown)}")
        rule.allowed = frozenset(a for a in allowed if a in KINDS)
        for key, attr in (("retain", "retain"), ("retain_min", "retain_min")):
            try:
                setattr(rule, attr, parse_period(e.get(key)))
            except ValueError as exc:
                rule.problems.append(str(exc))
        if not rule.path:
            rule.problems.append("no path")
        if not rule.owner.strip():
            rule.problems.append("no accountable owner")
        if not rule.purpose.strip():
            rule.problems.append("no documented purpose")
        rules.append(rule)
    return rules


def match_rule(rules: list[Rule], path: str) -> Rule | None:
    """First matching entry wins, so put specific globs before broad ones."""
    for r in rules:
        if r.path and r.matches(path):
            return r
    return None


# ----------------------------------------------------------------------------- data dates

_PATH_DATES = [
    (re.compile(r"(?<!\d)(\d{4})-(\d{2})-(\d{2})(?!\d)"), lambda m: date(int(m[1]), int(m[2]), int(m[3]))),
    (re.compile(r"(?<!\d)(\d{4})[-_ ]?[Qq]([1-4])(?![\d])"),
     lambda m: _month_end(int(m[1]), int(m[2]) * 3)),
    (re.compile(r"(?<!\d)(\d{4})-(\d{2})(?![\d-])"), lambda m: _month_end(int(m[1]), int(m[2]))),
    (re.compile(r"(?<!\d)((?:19|20)\d{2})(?!\d)"), lambda m: date(int(m[1]), 12, 31)),
]


def _month_end(y: int, m: int) -> date:
    return date(y, m, calendar.monthrange(y, m)[1])


def date_from_path(path: str) -> date | None:
    """The period a file covers, from its name: the *end* of that period, so retention is not shortened.

    The last path component that carries a date wins ("archive/payroll_2018.zip!dec.csv" -> 2018-12-31).
    """
    for part in reversed(re.split(r"[/!]", path)):
        for rx, build in _PATH_DATES:
            ms = list(rx.finditer(part))
            if ms:
                try:
                    return build(ms[-1])
                except ValueError:
                    continue
    return None


def location_date(path: str, mtime: float | None) -> tuple[date | None, str]:
    d = date_from_path(path)
    if d:
        return d, "file name"
    if mtime is not None:
        return datetime.fromtimestamp(mtime).date(), "file mtime"
    return None, "unknown"
