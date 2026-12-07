"""Turn snapshot history into drift episodes, and test each against change control."""
from __future__ import annotations

import csv
from collections import Counter
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from fnmatch import fnmatchcase
from pathlib import Path

from .rules import HIGH, RANK, REVIEW, STRONGER, WEAKER, Verdict, judge
from .store import Record, parse_time, verify

ABSENT = "(absent)"

# Authorisation outcomes
AUTHORISED = "AUTHORISED"          # valid change covers host, key, value and time
OVERSTAYED = "OVERSTAYED"          # temporary change not rolled back by its revert-by date
VALUE_MISMATCH = "VALUE_MISMATCH"  # change approved something different
OUT_OF_WINDOW = "OUT_OF_WINDOW"    # right change, wrong time
INVALID_CHANGE = "INVALID_CHANGE"  # self-approved, unapproved or blanket ticket
UNAUTHORISED = "UNAUTHORISED"      # no change record at all

# How an episode ended
OPEN, REVERTED, SUPERSEDED, ABSORBED = "OPEN", "REVERTED", "SUPERSEDED", "ABSORBED"


@dataclass(frozen=True)
class Change:
    id: str
    host: str
    key: str
    expected: str
    start: datetime
    end: datetime
    status: str
    implementer: str
    approver: str
    revert_by: datetime | None
    summary: str

    @property
    def defects(self) -> list[str]:
        out = []
        if not self.approver:
            out.append("NO_APPROVER")
        elif self.approver.casefold() == self.implementer.casefold():
            out.append("SELF_APPROVED")
        if self.status not in ("approved", "implemented", "closed"):
            out.append("NOT_APPROVED")
        if not self.key.strip("*?."):
            out.append("BLANKET_SCOPE")  # a ticket covering everything controls nothing
        if self.end < self.start:
            out.append("BAD_WINDOW")
        return out


def load_changes(path: Path) -> list[Change]:
    out = []
    with open(path, newline="", encoding="utf-8-sig") as f:
        for n, row in enumerate(csv.DictReader(f), 2):
            r = {(k or "").strip().lower(): (v or "").strip() for k, v in row.items()
                 if not isinstance(v, list)}
            try:
                out.append(Change(
                    r["change_id"], r["host"], r["key"], r.get("expected", ""),
                    parse_time(r["start"]), parse_time(r["end"]), r["status"].lower(),
                    r["implementer"], r["approver"],
                    parse_time(r["revert_by"]) if r.get("revert_by") else None,
                    r.get("summary", "")))
            except (KeyError, ValueError) as e:
                raise ValueError(f"{path}:{n}: bad change record ({e})") from e
    return out


def diff(baseline: Record, snap: Record) -> dict[str, tuple[str | None, str | None]]:
    """Keys that differ from the baseline.

    In a section the collector could not fully read, a missing key means
    "unknown", so it is not reported as removed. Anything seen still counts.
    """
    out = {}
    for key in baseline.settings.keys() | snap.settings.keys():
        old, new = baseline.settings.get(key), snap.settings.get(key)
        section = key.partition(".")[0]
        if old == new or (new is None and snap.blind(section)):
            continue
        if old is None and baseline.blind(section):
            continue  # the baseline never saw this section, so there is nothing to drift from
        out[key] = (old, new)
    return out


@dataclass
class Episode:
    """One continuous period in which one key held one unapproved value."""
    host: str
    key: str
    old: str | None
    new: str | None
    verdict: Verdict
    not_before: datetime  # last time the host was seen without this drift
    first_seen: datetime
    closed_at: datetime | None = None
    outcome: str = OPEN
    auth: str = UNAUTHORISED
    change_id: str = ""
    recurrence: int = 1

    @property
    def section(self) -> str:
        return self.key.partition(".")[0]

    @property
    def is_alert(self) -> bool:
        """Needs a human: not properly authorised and not a clear improvement."""
        return self.auth != AUTHORISED and self.verdict.direction != STRONGER

    def days(self, as_of: datetime) -> float:
        return ((self.closed_at or as_of) - self.first_seen).total_seconds() / 86400


@dataclass
class HostResult:
    host: str
    snapshots: int = 0
    last_seen: datetime | None = None
    baseline_version: int = 0
    episodes: list[Episode] = field(default_factory=list)
    trend: list[tuple[datetime, int]] = field(default_factory=list)
    blind_spots: list[str] = field(default_factory=list)
    integrity: list[str] = field(default_factory=list)
    # (version, key, value in v1, value now, severity, accepted reason)
    erosion: list[tuple[int, str, str, str, str, str]] = field(default_factory=list)


def in_force(baselines: list[Record], at: datetime) -> int:
    """Index of the baseline in force at a time, or -1."""
    return max((i for i, b in enumerate(baselines) if b.at <= at), default=-1)


def build_episodes(snaps: list[Record], baselines: list[Record]) -> list[Episode]:
    done: list[Episode] = []
    active: dict[str, Episode] = {}
    visible_at: dict[str, datetime] = {}  # section -> last time it was fully seen
    for snap in snaps:
        i = in_force(baselines, snap.at)
        if i < 0:
            continue
        base = baselines[i]
        drift = diff(base, snap)
        for key, ep in list(active.items()):
            value = snap.settings.get(key)
            if value is None and snap.blind(ep.section):
                continue  # cannot tell, so it stays open
            if key in drift and drift[key][1] == ep.new:
                continue
            # Same value as before but no longer drift: the baseline moved to meet it.
            ep.outcome = (ABSORBED if value == ep.new else
                          SUPERSEDED if key in drift else REVERTED)
            ep.closed_at = snap.at
            done.append(active.pop(key))
        for key, (old, new) in drift.items():
            if key not in active:
                seen = visible_at.get(key.partition(".")[0], base.at)
                active[key] = Episode(snap.host, key, old, new,
                                      judge(key, old, new, base.settings), seen, snap.at)
        for section in {k.partition(".")[0] for k in base.settings} | snap.coverage.keys():
            if not snap.blind(section):
                visible_at[section] = snap.at
    episodes = sorted(done + list(active.values()), key=lambda e: (e.first_seen, e.key))
    counts: Counter = Counter()
    for ep in episodes:
        counts[(ep.key, ep.new)] += 1
        ep.recurrence = counts[(ep.key, ep.new)]
    return episodes


def authorise(ep: Episode, changes: list[Change], as_of: datetime) -> None:
    """Set ep.auth and ep.change_id from the best-matching change record.

    The change happened somewhere between not_before and first_seen, so that
    interval has to overlap the approved window.
    """
    preference = [AUTHORISED, OVERSTAYED, VALUE_MISMATCH, OUT_OF_WINDOW, INVALID_CHANGE]
    results = []
    for c in changes:
        if not (fnmatchcase(ep.host, c.host) and (fnmatchcase(ep.key, c.key) or ep.key == c.key)):
            continue
        overlap = c.start <= ep.first_seen and c.end >= ep.not_before
        if c.defects:
            if not overlap:
                continue
            result = INVALID_CHANGE
        elif not overlap:
            result = OUT_OF_WINDOW
        elif c.expected and c.expected != (ep.new if ep.new is not None else ABSENT):
            result = VALUE_MISMATCH
        elif c.revert_by and (ep.closed_at or as_of) > c.revert_by:
            result = OVERSTAYED
        else:
            result = AUTHORISED
        results.append((preference.index(result), result, c.id))
    if results:
        _, ep.auth, ep.change_id = min(results)


def baseline_erosion(baselines: list[Record]) -> list[tuple[int, str, str, str, str, str]]:
    """Settings that are weaker in the current baseline than in version 1.

    Re-baselining makes drift vanish from a diff. Comparing with the first
    approved baseline shows what was quietly given up along the way.
    """
    if len(baselines) < 2:
        return []
    first, now = baselines[0], baselines[-1]
    out = []
    for key, (old, new) in diff(first, now).items():
        v = judge(key, old, new, first.settings)
        if v.direction != WEAKER:
            continue
        # Version in which the current value arrived (walk back while unchanged).
        n = len(baselines)
        while n > 1 and baselines[n - 2].settings.get(key) == new:
            n -= 1
        reason = baselines[n - 1].meta.get("accepted", {}).get(key, "")
        out.append((n, key, old or ABSENT, new or ABSENT, v.severity, reason))
    return sorted(out, key=lambda e: (-RANK[e[4]], e[1]))


def blind_spots(snaps: list[Record], as_of: datetime, max_gap: timedelta) -> list[str]:
    out = []
    points = [s.at for s in snaps] + [as_of]
    for a, b in zip(points, points[1:]):
        if b - a > max_gap:
            hours = (b - a).total_seconds() / 3600
            out.append(f"No snapshot for {hours:.0f}h: {a:%Y-%m-%d %H:%M} to {b:%Y-%m-%d %H:%M} UTC")
    for section in sorted({s for r in snaps for s in r.coverage}):
        missed = [r for r in snaps if r.blind(section)]
        if missed:
            out.append(f"'{section}' not fully readable in {len(missed)} of {len(snaps)} "
                       f"snapshots, last on {missed[-1].at:%Y-%m-%d}")
    return out


def analyse_host(host: str, snaps: list[Record], baselines: list[Record], changes: list[Change],
                 as_of: datetime, max_gap: timedelta, key: bytes | None = None) -> HostResult:
    r = HostResult(host)
    r.integrity = ([f"snapshots: {p}" for p in verify(snaps)] +
                   [f"baselines: {p}" for p in verify(baselines, key)])
    for kind, records in (("snapshots", snaps), ("baselines", baselines)):
        if any(rec.host != host for rec in records):
            r.integrity.append(f"{kind}: file contains records for another host")
    snaps = [s for s in snaps if s.at <= as_of]
    baselines = [b for b in baselines if b.at <= as_of]
    r.snapshots, r.baseline_version = len(snaps), len(baselines)
    r.blind_spots = blind_spots(snaps, as_of, max_gap)
    if not baselines:
        r.blind_spots.append("No approved baseline: drift cannot be assessed")
    else:
        unseen = [s for s in sorted(baselines[-1].coverage) if baselines[-1].blind(s)]
        if unseen:
            r.blind_spots.append(f"Baseline v{len(baselines)} never saw: {', '.join(unseen)}")
    if not snaps:
        r.blind_spots.append("No snapshots: the host is not being monitored")
        return r
    r.last_seen = snaps[-1].at
    r.episodes = build_episodes(snaps, baselines)
    for ep in r.episodes:
        authorise(ep, changes, as_of)
    for s in snaps:
        r.trend.append((s.at, sum(
            RANK[e.verdict.severity] for e in r.episodes
            if e.is_alert and e.first_seen <= s.at and (not e.closed_at or e.closed_at > s.at))))
    r.erosion = baseline_erosion(baselines)
    return r


def register_findings(changes: list[Change], results: list[HostResult],
                      as_of: datetime) -> list[tuple[str, str, str]]:
    """Problems with the change register itself: (change id, finding, detail)."""
    detail = {
        "NO_APPROVER": "No approver recorded",
        "SELF_APPROVED": "Implementer approved their own change",
        "NOT_APPROVED": "Status is not approved, implemented or closed",
        "BLANKET_SCOPE": "Key pattern matches everything, so it cannot authorise drift",
        "BAD_WINDOW": "Window ends before it starts",
    }
    out = []
    for c in changes:
        out += [(c.id, d, detail[d]) for d in c.defects]
        matched = any(fnmatchcase(e.host, c.host) and
                      (fnmatchcase(e.key, c.key) or e.key == c.key) and
                      e.first_seen >= c.start and e.not_before <= c.end
                      for r in results for e in r.episodes)
        if c.status in ("implemented", "closed") and c.end < as_of and not matched:
            # Only claim this if some matching host was being watched after the window.
            watched = any(fnmatchcase(r.host, c.host) and r.last_seen and r.last_seen > c.end and
                          r.trend and r.trend[0][0] <= c.start for r in results)
            if watched:
                out.append((c.id, "NOT_OBSERVED",
                            f"Marked {c.status}, but no matching change ever appeared on a host"))
    return out


def summary(results: list[HostResult], as_of: datetime) -> dict:
    eps = [e for r in results for e in r.episodes]
    alerts = [e for e in eps if e.is_alert]
    weak = [e for e in alerts if e.verdict.direction == WEAKER]
    closed = [e for e in alerts if e.closed_at]
    reverted = [e for e in alerts if e.outcome == REVERTED]
    return {
        "hosts": len(results), "snapshots": sum(r.snapshots for r in results),
        "episodes": len(eps), "authorised": sum(e.auth == AUTHORISED for e in eps),
        "alerts": len(alerts), "alerts_open": sum(e.outcome == OPEN for e in alerts),
        "open_high": sum(e.outcome == OPEN and e.verdict.severity == HIGH for e in alerts),
        "alerts_closed": len(closed),
        "absorbed": sum(e.outcome == ABSORBED for e in alerts),
        "recurring": sum(e.recurrence > 1 for e in alerts),
        "weakening": len(weak), "weakening_invisible": sum(e.outcome != OPEN for e in weak),
        "mean_days_to_revert": (round(sum(e.days(as_of) for e in reverted) / len(reverted), 1)
                                if reverted else None),
        "review": sum(e.verdict.direction == REVIEW for e in alerts),
    }
