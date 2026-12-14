"""Data structures shared by the parser, the checks, the rating engine and the reports."""
from __future__ import annotations

from dataclasses import dataclass, field
from datetime import date

# The five attributes of a well-formed finding (IIA Global Internal Audit Standards 2024,
# Standards 14.2 to 14.4): what is, what should be, why it happened, so what, and what to do about it.
ATTRIBUTES = ("condition", "criteria", "cause", "effect", "recommendation")

# Issue severities, most serious first.
ERROR, WARN, INFO = "error", "warn", "info"
SEVERITY_ORDER = {ERROR: 0, WARN: 1, INFO: 2}


@dataclass
class Sentence:
    """One sentence of free-text notes and the attribute it was assigned to."""
    text: str
    attribute: str          # one of ATTRIBUTES, "context" or "unclassified"
    source: str             # "labelled" (auditor wrote "Cause: ...") or "inferred"
    score: int = 0          # keyword score behind an inferred assignment


@dataclass
class Issue:
    """A quality or governance problem with a finding, ready to fix before issuing."""
    code: str
    severity: str
    message: str
    attribute: str = ""


@dataclass
class Rating:
    """The rubric result for one finding, with every factor that moved it."""
    impact: int
    likelihood: int
    score: int
    computed: str                        # band from the rubric
    final: str                           # band that goes in the report
    proposed: str = ""                   # band the auditor proposed, if any
    override: str = ""                   # "", ACCEPTED, UNJUSTIFIED, NEEDS_APPROVAL
    factors: list[str] = field(default_factory=list)
    exception_rate: float | None = None  # e.g. 4 of 25 -> 0.16
    iso_class: str = ""                  # MAJOR_NC, MINOR_NC, OFI or ""


@dataclass
class Finding:
    """A finding assembled from notes: the five attributes plus rating inputs."""
    id: str
    title: str
    fields: dict[str, str] = field(default_factory=dict)      # raw "key: value" metadata
    attrs: dict[str, str] = field(default_factory=dict)       # the five attributes as prose
    sentences: list[Sentence] = field(default_factory=list)
    line: int = 0
    source_file: str = ""
    issues: list[Issue] = field(default_factory=list)
    rating: Rating | None = None
    repeat_of: str = ""          # prior finding id
    repeat_status: str = ""      # RECURRED_AFTER_CLOSURE or STILL_OPEN
    themes: list[str] = field(default_factory=list)
    due: date | None = None

    def get(self, key: str, default: str = "") -> str:
        return self.fields.get(key, default).strip()

    def flag(self, key: str) -> bool:
        return self.get(key).lower() in ("yes", "y", "true", "1")

    @property
    def controls(self) -> list[str]:
        """Control references such as 'ISO27001:A.5.18', split on ';' or ','."""
        raw = self.get("control").replace(",", ";")
        return [c.strip() for c in raw.split(";") if c.strip()]

    @property
    def status(self) -> str:
        """READY to issue, NEEDS_WORK (warnings only) or INCOMPLETE (errors)."""
        sev = {i.severity for i in self.issues}
        return "INCOMPLETE" if ERROR in sev else "NEEDS_WORK" if WARN in sev else "READY"


@dataclass
class Engagement:
    """Header of a notes file: the audit the findings belong to."""
    name: str = "Unnamed engagement"
    fields: dict[str, str] = field(default_factory=dict)
    findings: list[Finding] = field(default_factory=list)


@dataclass
class PriorFinding:
    """A row of last cycle's finding register, used to spot repeat findings."""
    id: str
    engagement: str
    title: str
    control: str
    cause: str
    rating: str
    status: str
    closed: str
