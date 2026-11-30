"""Run checks against one or more hosts, apply the exception register, score, compare.

Exceptions (approved deviations) are part of every real hardening programme: the
database server that genuinely needs IP forwarding, the legacy app that needs
X11. They're also where baselines quietly rot. So exceptions here must be
approved, time-bound and specific, and the register is itself checked:

  applied        FAIL -> EXCEPTION, counted separately in the score
  EXPIRED        past its expiry date: the FAIL stands
  NO_APPROVER    no approver recorded: not applied
  NO_EXPIRY      open-ended: not applied (an exception without an end date is a policy change)
  STALE          the check now passes: retire the exception
  UNKNOWN_CHECK  refers to a check id this tool doesn't have
"""
from __future__ import annotations

import csv
import fnmatch
from dataclasses import dataclass, field
from datetime import date
from pathlib import Path

from .catalog import (CATALOG, ERROR, EXCEPTION, FAIL, NA, PASS, WEIGHT, BY_ID, Check)
from .hostview import HostView


class InputError(ValueError):
    """Malformed input; the message names the file, row and field."""


@dataclass
class Result:
    check: Check
    status: str
    evidence: str
    exception_id: str = ""


@dataclass
class HostResult:
    hostname: str
    os_name: str
    kind: str
    collected_at: str
    results: list[Result]

    def count(self, status: str) -> int:
        return sum(1 for r in self.results if r.status == status)

    def _score(self, credit: tuple[str, ...]) -> float | None:
        scored = [r for r in self.results if r.status in (PASS, FAIL, EXCEPTION)]
        total = sum(WEIGHT[r.check.severity] for r in scored)
        if not total:
            return None
        return 100.0 * sum(WEIGHT[r.check.severity] for r in scored if r.status in credit) / total

    @property
    def score(self) -> float | None:
        """Weighted pass rate; exceptions count as failures (the technical position)."""
        return self._score((PASS,))

    @property
    def score_with_exceptions(self) -> float | None:
        """Weighted pass rate counting approved exceptions as accepted (the risk position)."""
        return self._score((PASS, EXCEPTION))

    def failures(self) -> list[Result]:
        order = {"High": 0, "Medium": 1, "Low": 2}
        return sorted((r for r in self.results if r.status == FAIL),
                      key=lambda r: (order[r.check.severity], r.check.section, r.check.id))


@dataclass
class ExceptionRow:
    id: str
    check_id: str
    host: str                  # hostname or glob, e.g. "db*" or "*"
    justification: str
    approved_by: str
    expires: date | None
    row: int


@dataclass
class RegisterIssue:
    exception_id: str
    code: str
    detail: str


@dataclass
class ScanResult:
    as_of: date
    hosts: list[HostResult]
    register_issues: list[RegisterIssue] = field(default_factory=list)

    def systemic(self) -> list[tuple[Check, list[str]]]:
        """Checks failing on every host where they apply (2+ hosts): an image/build issue."""
        if len(self.hosts) < 2:
            return []
        out = []
        for check in CATALOG:
            applicable, failing = 0, []
            for h in self.hosts:
                r = next((r for r in h.results if r.check.id == check.id), None)
                if r and r.status in (PASS, FAIL, EXCEPTION):
                    applicable += 1
                    if r.status in (FAIL, EXCEPTION):
                        failing.append(h.hostname)
            if applicable >= 2 and len(failing) == applicable:
                out.append((check, failing))
        return out


# ------------------------------------------------------------------ running

def run_check(host: HostView, check: Check) -> Result:
    """Run one check. Unreadable files become ERROR, never a silent PASS."""
    try:
        status, evidence = check.fn(host)
    except PermissionError as exc:
        status, evidence = ERROR, f"permission denied ({exc.filename or exc}); run as root"
    except Exception as exc:                          # a bug or odd file must not stop the scan
        status, evidence = ERROR, f"{type(exc).__name__}: {exc}"
    return Result(check, status, evidence)


def select_checks(level: int = 2, only: list[str] | None = None,
                  skip: list[str] | None = None) -> list[Check]:
    """Filter the catalogue by CIS level and id globs (e.g. --only 'SSH-*')."""
    out = []
    for c in CATALOG:
        if c.level > level:
            continue
        if only and not any(fnmatch.fnmatch(c.id, p) for p in only):
            continue
        if skip and any(fnmatch.fnmatch(c.id, p) for p in skip):
            continue
        out.append(c)
    return out


def scan_host(host: HostView, checks: list[Check]) -> HostResult:
    return HostResult(host.hostname, host.os_name, host.kind,
                      getattr(host, "collected_at", ""), [run_check(host, c) for c in checks])


# --------------------------------------------------------------- exceptions

EXCEPTION_COLUMNS = ("id", "check_id", "host", "justification", "approved_by", "expires")


def load_exceptions(path: Path) -> list[ExceptionRow]:
    with open(path, newline="", encoding="utf-8") as fh:
        reader = csv.DictReader(fh)
        missing = [c for c in EXCEPTION_COLUMNS if c not in (reader.fieldnames or [])]
        if missing:
            raise InputError(f"{path}: missing column(s): {', '.join(missing)}")
        rows = []
        for n, rec in enumerate(reader, start=2):
            rec = {k: (v or "").strip() for k, v in rec.items() if k}
            if not rec["id"] or not rec["check_id"]:
                raise InputError(f"{path} row {n}: id and check_id are required")
            expires = None
            if rec["expires"]:
                try:
                    expires = date.fromisoformat(rec["expires"])
                except ValueError:
                    raise InputError(f"{path} row {n} field expires: "
                                     f"{rec['expires']!r} is not YYYY-MM-DD") from None
            rows.append(ExceptionRow(rec["id"], rec["check_id"], rec["host"] or "*",
                                     rec["justification"], rec["approved_by"], expires, n))
    return rows


def apply_exceptions(scan: ScanResult, exceptions: list[ExceptionRow]) -> None:
    issues = scan.register_issues
    for ex in exceptions:
        if ex.check_id not in BY_ID:
            issues.append(RegisterIssue(ex.id, "UNKNOWN_CHECK", f"no check named {ex.check_id}"))
            continue
        valid = True
        if not ex.approved_by:
            issues.append(RegisterIssue(ex.id, "NO_APPROVER",
                                        f"{ex.check_id} on {ex.host}: no approver recorded; not applied"))
            valid = False
        if ex.expires is None:
            issues.append(RegisterIssue(ex.id, "NO_EXPIRY",
                                        f"{ex.check_id} on {ex.host}: no expiry date; not applied"))
            valid = False
        elif ex.expires < scan.as_of:
            issues.append(RegisterIssue(ex.id, "EXPIRED",
                                        f"{ex.check_id} on {ex.host}: expired {ex.expires}; finding stands"))
            valid = False
        for h in scan.hosts:
            if not fnmatch.fnmatch(h.hostname, ex.host):
                continue
            for r in h.results:
                if r.check.id != ex.check_id:
                    continue
                if r.status == PASS:
                    issues.append(RegisterIssue(ex.id, "STALE",
                                                f"{ex.check_id} now passes on {h.hostname}; retire the exception"))
                elif r.status == FAIL and valid:
                    r.status, r.exception_id = EXCEPTION, ex.id
                    r.evidence += f" [exception {ex.id}, approved by {ex.approved_by}, until {ex.expires}]"


def run_scan(hosts: list[HostView], checks: list[Check] | None = None,
             exceptions: list[ExceptionRow] | None = None, as_of: date | None = None) -> ScanResult:
    checks = checks if checks is not None else select_checks()
    scan = ScanResult(as_of or date.today(), [scan_host(h, checks) for h in hosts])
    if exceptions:
        apply_exceptions(scan, exceptions)
    return scan


__all__ = ["InputError", "Result", "HostResult", "ScanResult", "ExceptionRow", "RegisterIssue",
           "run_check", "select_checks", "scan_host", "load_exceptions", "apply_exceptions",
           "run_scan", "NA"]
