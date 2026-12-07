"""Console, Markdown, JSON and CSV output."""
from __future__ import annotations

import csv
import io
import json
from datetime import datetime

from .engine import ABSENT, OPEN, Episode, HostResult, summary
from .rules import FRAMEWORKS, RANK
from .store import format_time

BARS = "▁▂▃▄▅▆▇█"


def sparkline(values: list[int], peak: int) -> str:
    return "".join(BARS[round(v / peak * 7) if peak else 0] for v in values)


def _short(text: str | None, n: int) -> str:
    text = ABSENT if text is None else text
    return text if len(text) <= n else text[:n - 1] + "…"


def ranked_alerts(results: list[HostResult]) -> list[Episode]:
    """Open first, then by severity, then weakening ahead of review."""
    return sorted((e for r in results for e in r.episodes if e.is_alert),
                  key=lambda e: (e.outcome != OPEN, -RANK[e.verdict.severity],
                                 e.verdict.direction != "weaker", e.first_seen, e.host, e.key))


def console(results: list[HostResult], register: list[tuple[str, str, str]],
            as_of: datetime) -> str:
    s = summary(results, as_of)
    out = [f"Configuration drift report  (as of {as_of:%Y-%m-%d %H:%M} UTC)", "=" * 72]
    broken = [(r.host, p) for r in results for p in r.integrity]
    if broken:
        out += ["!! INTEGRITY FAILURE: do not rely on this report until explained"]
        out += [f"   {h}: {p}" for h, p in broken] + [""]
    out.append(f"{s['hosts']} hosts, {s['snapshots']} snapshots, {s['episodes']} drift episodes: "
               f"{s['authorised']} authorised, {s['alerts']} need attention")
    out.append(f"Open now: {s['alerts_open']} ({s['open_high']} High)   "
               f"Mean days to revert: {s['mean_days_to_revert'] or 'n/a'}   "
               f"Recurrences: {s['recurring']}")
    if s["weakening"]:
        out.append(f"A baseline comparison today would miss {s['weakening_invisible']} of the "
                   f"{s['weakening']} weakening changes found in the history.")
    out += ["", "Unauthorised drift over time (severity-weighted):"]
    peak = max((v for r in results for _, v in r.trend), default=0)
    for r in results:
        vals = [v for _, v in r.trend]
        if vals:
            out.append(f"  {r.host:<12} {sparkline(vals, peak)}  now {vals[-1]}, peak {max(vals)}"
                       f"  (baseline v{r.baseline_version})")
    out += ["", "Needs attention:"]
    alerts = ranked_alerts(results)
    if not alerts:
        out.append("  nothing")
    for e in alerts:
        again = f" x{e.recurrence}" if e.recurrence > 1 else ""
        out.append(f"  [{e.verdict.severity:<6}] {e.host:<10} {e.outcome:<10} {e.auth:<14} "
                   f"{e.change_id or '-':<9} {_short(e.key, 52)}{again}")
        out.append(f"{'':11}{e.verdict.why}: {_short(e.old, 36)} -> {_short(e.new, 36)}  "
                   f"({e.first_seen:%b %d}, {e.days(as_of):.0f}d)")
    erosion = [(r.host, *e) for r in results for e in r.erosion]
    if erosion:
        out += ["", "Baseline erosion (weaker than baseline v1):"]
        out += [f"  [{sev:<6}] {h:<10} v{v}  {_short(k, 44)}: {_short(a, 24)} -> {_short(b, 24)}"
                f"  reason: {why or 'none recorded'}" for h, v, k, a, b, sev, why in erosion]
    if register:
        out += ["", "Change register problems:"]
        out += [f"  {c:<9} {f:<14} {d}" for c, f, d in register]
    spots = [(r.host, b) for r in results for b in r.blind_spots]
    if spots:
        out += ["", "Blind spots:"] + [f"  {h:<10} {b}" for h, b in spots]
    return "\n".join(out)


def _cell(text: object) -> str:
    return str(text).replace("\\", "\\\\").replace("|", "\\|").replace("\n", " ")


def _table(head: list[str], rows: list[list[object]]) -> list[str]:
    return ["| " + " | ".join(head) + " |", "|" + "---|" * len(head)] + [
        "| " + " | ".join(_cell(c) for c in row) + " |" for row in rows] + [""]


def markdown(results: list[HostResult], register: list[tuple[str, str, str]],
             as_of: datetime) -> str:
    s = summary(results, as_of)
    out = ["# Configuration drift report", "", f"As of {as_of:%Y-%m-%d %H:%M} UTC.", ""]
    out += _table(["Measure", "Value"], [[k.replace("_", " "), v if v is not None else "n/a"]
                                         for k, v in s.items()])
    out += ["## Integrity", ""]
    broken = [f"- **{r.host}**: {p}" for r in results for p in r.integrity]
    out += (broken or ["Snapshot and baseline chains verified with no breaks."]) + [""]
    out += ["## Drift needing attention", ""]
    out += _table(
        ["Severity", "Host", "Setting", "Baseline", "Observed", "Why", "State", "Authorisation",
         "Change", "Happened between", "Days", "ISO 27001", "NIST CSF", "PCI DSS"],
        [[e.verdict.severity, e.host, f"`{_short(e.key, 80)}`", _short(e.old, 50),
          _short(e.new, 50), e.verdict.why,
          e.outcome + (f" (occurrence {e.recurrence})" if e.recurrence > 1 else ""), e.auth,
          e.change_id or "-", f"{e.not_before:%m-%d %H:%M} and {e.first_seen:%m-%d %H:%M}",
          f"{e.days(as_of):.0f}", *FRAMEWORKS.get(e.section, ("A.8.9", "PR.PS-01", "2.2.1"))]
         for e in ranked_alerts(results)])
    out += ["## Other drift (authorised or strengthening)", ""]
    out += _table(
        ["Host", "Setting", "Baseline", "Observed", "Direction", "State", "Authorisation", "Change"],
        [[e.host, f"`{_short(e.key, 80)}`", _short(e.old, 50), _short(e.new, 50),
          e.verdict.direction, e.outcome, e.auth, e.change_id or "-"]
         for r in results for e in r.episodes if not e.is_alert])
    out += ["## Baseline erosion", "",
            "Settings weaker in the current baseline than in version 1.", ""]
    out += _table(["Host", "Version", "Setting", "v1", "Now", "Severity", "Recorded reason"],
                  [[r.host, f"v{v}", f"`{k}`", a, b, sev, why or "none"]
                   for r in results for v, k, a, b, sev, why in r.erosion])
    out += ["## Change register problems", ""]
    out += _table(["Change", "Finding", "Detail"], [list(x) for x in register])
    out += ["## Blind spots", ""]
    out += _table(["Host", "Detail"], [[r.host, b] for r in results for b in r.blind_spots])
    return "\n".join(out)


def _episode_dict(e: Episode, as_of: datetime) -> dict:
    return {
        "host": e.host, "key": e.key, "baseline": e.old, "observed": e.new,
        "severity": e.verdict.severity, "direction": e.verdict.direction, "why": e.verdict.why,
        "authorisation": e.auth, "change_id": e.change_id, "state": e.outcome,
        "needs_attention": e.is_alert, "occurrence": e.recurrence,
        "not_before": format_time(e.not_before), "first_seen": format_time(e.first_seen),
        "closed_at": format_time(e.closed_at) if e.closed_at else None,
        "days": round(e.days(as_of), 1)}


def to_json(results: list[HostResult], register: list[tuple[str, str, str]],
            as_of: datetime) -> str:
    return json.dumps({
        "as_of": format_time(as_of), "summary": summary(results, as_of),
        "hosts": [{
            "host": r.host, "snapshots": r.snapshots, "baseline_version": r.baseline_version,
            "integrity": r.integrity, "blind_spots": r.blind_spots,
            "trend": [[format_time(t), v] for t, v in r.trend],
            "erosion": [dict(zip(("version", "key", "v1", "now", "severity", "reason"), e))
                        for e in r.erosion],
            "episodes": [_episode_dict(e, as_of) for e in r.episodes]} for r in results],
        "change_register": [dict(zip(("change_id", "finding", "detail"), x)) for x in register],
    }, indent=2)


def to_csv(results: list[HostResult], as_of: datetime) -> str:
    rows = [_episode_dict(e, as_of) for r in results for e in r.episodes]
    buf = io.StringIO()
    if rows:
        w = csv.DictWriter(buf, fieldnames=list(rows[0]), lineterminator="\n")
        w.writeheader()
        for row in rows:  # stop spreadsheet apps treating host-supplied text as a formula
            w.writerow({k: "'" + v if isinstance(v, str) and v[:1] in ("=", "+", "-", "@") else v
                        for k, v in row.items()})
    return buf.getvalue()
