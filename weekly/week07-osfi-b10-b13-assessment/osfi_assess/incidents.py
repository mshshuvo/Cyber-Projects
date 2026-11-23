"""Incident timeliness checks: vendor-to-FRFI notice against the contract, and FRFI-to-OSFI reporting
against the 24-hour expectation in OSFI's Technology and Cyber Security Incident Reporting Advisory.
"""
from __future__ import annotations

from datetime import datetime

from .catalog import OSFI_REPORT_HOURS
from .models import Finding, Incident, ThirdParty

SLOW_DETERMINATION_HOURS = 72


def _hours(start: datetime, end: datetime) -> float:
    return (end - start).total_seconds() / 3600


def check_incidents(incidents: list[Incident], register: list[ThirdParty]) -> list[Finding]:
    by_id = {tp.id: tp for tp in register}
    out: list[Finding] = []

    def add(code: str, sev: str, inc: Incident, title: str, detail: str, ref: str, owner: str = "") -> None:
        out.append(Finding(code, sev, inc.id, title, f"{inc.title}: {detail}" if inc.title else detail, ref,
                           owner or "Head of Incident Response", "incidents"))

    for inc in incidents:
        tp = by_id.get(inc.third_party_id) if inc.third_party_id else None
        if inc.third_party_id and tp is None:
            add("UNREGISTERED_THIRD_PARTY", "High", inc, "Incident at a provider missing from the register",
                f"third party {inc.third_party_id!r} is not in the third-party register", "B-10 s.1.2.2, s.2.4.2")

        if inc.third_party_id:
            if inc.vendor_notified_at is None:
                add("VENDOR_NOTICE_LATE", "Medium", inc, "Vendor notification time not recorded",
                    "cannot evidence when the provider told the FRFI", "B-10 s.2.4.2 (P11)",
                    tp.owner if tp else "")
            else:
                lag = _hours(inc.occurred_at, inc.vendor_notified_at)
                sla = tp.incident_notice_hours if tp else None
                if sla is not None and lag > sla:
                    add("VENDOR_NOTICE_LATE", "High", inc, "Provider breached its notification obligation",
                        f"notified after {lag:.1f}h against a {sla:g}h contractual obligation",
                        "B-10 s.2.4.2 (P11), Annex 2 #8", tp.owner if tp else "")
                elif sla is None and lag > OSFI_REPORT_HOURS:
                    add("VENDOR_NOTICE_LATE", "Medium", inc, "Slow provider notification",
                        f"notified after {lag:.1f}h with no contractual obligation to measure against",
                        "B-10 s.2.4.2 (P11), Annex 2 #8", tp.owner if tp else "")

        if not inc.reportable:
            continue
        known_at = inc.vendor_notified_at or inc.occurred_at
        if inc.determined_at is None:
            add("OSFI_REPORT_LATE", "Medium", inc, "Reportability determination time not recorded",
                "the 24-hour clock runs from determination; without it timeliness cannot be evidenced",
                "OSFI Incident Reporting Advisory; B-13 s.3.4 (P17)")
        elif _hours(known_at, inc.determined_at) > SLOW_DETERMINATION_HOURS:
            add("SLOW_DETERMINATION", "Low", inc, "Slow reportability determination",
                f"{_hours(known_at, inc.determined_at):.1f}h from awareness to determination; a slow "
                "determination quietly delays the OSFI clock", "OSFI Incident Reporting Advisory; B-13 s.3.4")
        if inc.reported_to_osfi_at is None:
            add("OSFI_NOT_REPORTED", "Critical", inc, "Reportable incident not reported to OSFI",
                "marked reportable with no OSFI report recorded", "OSFI Incident Reporting Advisory; B-13 s.3.4 (P17)")
        elif inc.determined_at is not None:
            lag = _hours(inc.determined_at, inc.reported_to_osfi_at)
            if lag > OSFI_REPORT_HOURS:
                add("OSFI_REPORT_LATE", "High", inc, "OSFI report outside 24 hours",
                    f"reported {lag:.1f}h after determination", "OSFI Incident Reporting Advisory; B-13 s.3.4 (P17)")
    return out
