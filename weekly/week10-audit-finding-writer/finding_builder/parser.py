"""Turn raw fieldwork notes into structured findings.

Notes are plain Markdown, written the way auditors actually write them:

    # Engagement: Identity and Access Management Review 2026
    period: 2026-07-01 to 2026-09-30

    ## F-01 Leavers keep VPN access
    control: ISO27001:A.5.18
    data: confidential
    Sampled 25 leavers. 4 of 25 still had VPN access 12 to 47 days later. ...
    Cause: the HR report is emailed weekly and nobody reconciles it.

Known ``key: value`` lines become metadata. A line starting with an attribute label
("Criteria:", "Root cause:", "So what:" ...) fills that attribute. Everything else is split
into sentences and each sentence is assigned to the most likely attribute by keyword cues.
Every assignment is kept with its provenance, so the auditor can see and correct it.
"""
from __future__ import annotations

import re
from pathlib import Path

from .models import ATTRIBUTES, Engagement, Finding, Sentence

# Metadata keys accepted under a finding heading. Anything else that looks like
# "word: text" is treated as prose, so a sentence such as "Note: ..." is not lost.
META_KEYS = {
    "control", "process", "type", "data", "exposure", "key_control", "regulatory",
    "compensating", "evidence", "proposed_rating", "rating_rationale", "override_approved_by",
    "owner", "due", "response", "impact", "likelihood", "auditor",
}

# Labels auditors use for each attribute, normalised to lower case without punctuation.
LABELS = {
    "condition": "condition", "observation": "condition", "finding": "condition",
    "what we found": "condition", "issue": "condition", "observed": "condition",
    "criteria": "criteria", "criterion": "criteria", "requirement": "criteria",
    "expectation": "criteria", "standard": "criteria",
    "cause": "cause", "root cause": "cause", "why": "cause", "reason": "cause",
    "effect": "effect", "impact statement": "effect", "risk": "effect", "so what": "effect",
    "consequence": "effect", "exposure statement": "effect",
    "recommendation": "recommendation", "recommendations": "recommendation",
    "action": "recommendation", "fix": "recommendation", "agreed action": "recommendation",
}

# Keyword cues for unlabelled sentences: (regex, weight). Weights reflect how strongly a
# cue signals the attribute; "should" almost always introduces a recommendation, while a
# bare number only hints at a condition.
CUES: dict[str, list[tuple[str, int]]] = {
    "recommendation": [
        (r"\bshould\b", 4), (r"\b(we |audit )?recommend(ation)?\b", 4), (r"\bwe suggest", 4), (r"\bmanagement to\b", 3),
        (r"^(consider|ensure|implement|introduce|automate|assign|define|perform|review|"
         r"remove|update|establish|enforce|retire|replace|document)\b", 3),
        (r"\bneeds? to\b", 2),
    ],
    "criteria": [
        (r"\brequire[sd]?\b", 3), (r"\bpolicy\b", 2), (r"\bstandard\b", 2), (r"\bstates?\b", 2),
        (r"\bin accordance with\b", 3), (r"\bper (the )?\b[A-Z]", 1), (r"\bmust\b", 2),
        (r"\b(section|clause|s\.)\s?\d", 2), (r"\b(ISO|PCI DSS|NIST|OSFI|FINTRAC|SOC 2|CIS)\b", 2),
        (r"\b(procedure|guideline|regulation|mandates?)\b", 2), (r"\bexpected to\b", 2), (r"\brecommends\b", 2),
    ],
    "cause": [
        (r"\bbecause\b", 4), (r"\bdue to\b", 4), (r"\broot cause\b", 4), (r"\bthere (is|was) no\b", 3),
        (r"\black of\b", 3), (r"\bno (process|owner|reconciliation|procedure|backup|monitoring)\b", 3),
        (r"\b(not assigned|not defined|unclear|unaware|not aware)\b", 3), (r"\brel(y|ies|ied) on\b", 2),
        (r"\bmanual(ly)?\b", 2), (r"\bby email\b", 1), (r"\bnobody\b", 2), (r"\bleft the\b", 2),
    ],
    "effect": [
        (r"\bcould\b", 3), (r"\bmay\b", 2), (r"\bmight\b", 2), (r"\brisk\b", 2),
        (r"\bexpos(e|es|ed|ure)\b", 2), (r"\bresult(s|ing)? in\b", 3), (r"\blead(s)? to\b", 3),
        (r"\bunable to\b", 2), (r"\bincrease[sd]?\b", 1), (r"\bwould\b", 2), (r"\bpenalt", 2),
    ],
    "condition": [
        (r"\b\d+\s+(of|out of)\s+\d+\b", 4), (r"\d+(\.\d+)?\s?%", 3), (r"\bsampled\b", 3),
        (r"\b(we|audit) (found|noted|observed|identified|tested|inspected)\b", 3),
        (r"\b(were|was) (still )?(active|not|missing|enabled)\b", 2), (r"\bdid not\b", 2),
        (r"\d", 1),
    ],
}
# Sentences that record how evidence was obtained rather than any attribute.
CONTEXT = re.compile(r"^(discussed with|spoke (to|with)|met with|meeting with|walkthrough|"
                     r"per discussion|interviewed|source:|see wp|workpaper)", re.I)

# Order used to break ties; a tie between criteria and condition goes to condition, since
# auditors describe what they saw far more often than they quote the rule.
TIE_ORDER = ("recommendation", "cause", "effect", "condition", "criteria")

HEADING = re.compile(r"^##\s+(?P<id>[A-Za-z]+-?\d+[A-Za-z0-9.-]*)\s*[:.\-–]?\s*(?P<title>.*)$")
KEYVAL = re.compile(r"^(?P<key>[A-Za-z][A-Za-z _-]{0,30}?)\s*:\s*(?P<value>.*)$")
ABBREV = {"e.g.", "i.e.", "s.", "no.", "approx.", "vs.", "mr.", "ms.", "mrs.", "dr.", "etc.",
          "ref.", "sec.", "fig."}


def norm_key(key: str) -> str:
    return re.sub(r"[\s-]+", "_", key.strip().lower())


def split_sentences(text: str) -> list[str]:
    """Split prose into sentences without breaking on 'J. Smith', 's. 3.2' or 'e.g.'."""
    text = " ".join(text.split())
    out, start = [], 0
    for m in re.finditer(r"[.!?](?=\s+[A-Z0-9\"'(])", text):
        prev = text[start:m.end()].split()[-1].lower() if text[start:m.end()].split() else ""
        if prev in ABBREV or re.fullmatch(r"[a-z]\.", prev):   # 'J. Smith', 'e.g.'
            continue
        out.append(text[start:m.end()].strip())
        start = m.end()
    tail = text[start:].strip()
    if tail:
        out.append(tail)
    return [s for s in out if s]


def classify(sentence: str) -> tuple[str, int]:
    """Return (attribute, score) for one unlabelled sentence."""
    if CONTEXT.search(sentence):
        return "context", 0
    # Cues that look for a capital letter must stay case-sensitive; the rest ignore case.
    scores = {attr: sum(w for pat, w in cues
                        if re.search(pat, sentence, 0 if "[A-Z]" in pat else re.I))
              for attr, cues in CUES.items()}
    best = max(scores.values())
    if best == 0:
        return "unclassified", 0
    winners = [a for a in TIE_ORDER if scores[a] == best]
    return winners[0], best


def _add(finding: Finding, attr: str, text: str, source: str) -> None:
    for s in split_sentences(text):
        finding.sentences.append(Sentence(s, attr, source))


def parse_text(text: str, source_file: str = "") -> Engagement:
    """Parse one notes document into an Engagement with its findings."""
    eng = Engagement()
    current: Finding | None = None
    label: str | None = None          # attribute a labelled paragraph is still filling
    para: list[str] = []              # unlabelled prose waiting to be classified

    def flush() -> None:
        """Turn the buffered paragraph into sentences: labelled, or classified one by one."""
        nonlocal para
        if current is not None and para:
            text = " ".join(para)
            if label:
                _add(current, label, text, "labelled")
            else:
                for s in split_sentences(text):
                    attr, score = classify(s)
                    current.sentences.append(Sentence(s, attr, "inferred", score))
        para = []

    for n, raw in enumerate(text.splitlines(), 1):
        line = raw.strip()
        if line.startswith("<!--") or (line.startswith("# ") and current is None and not
                                       line.lower().startswith("# engagement")):
            continue
        if line.lower().startswith("# engagement"):
            eng.name = line.split(":", 1)[-1].strip() or eng.name
            continue
        h = HEADING.match(line)
        if h:
            flush()
            label = None
            current = Finding(h["id"].upper(), h["title"].strip() or "(untitled)", line=n,
                              source_file=source_file)
            eng.findings.append(current)
            continue
        if not line:
            flush()
            label = None
            continue
        kv = KEYVAL.match(line)
        if kv:
            key = norm_key(kv["key"])
            lab = LABELS.get(re.sub(r"[_]+", " ", key))
            if current is None:
                eng.fields[key] = kv["value"].strip()
                continue
            if key in META_KEYS and not para and label is None:
                current.fields[key] = kv["value"].strip()
                continue
            if lab:
                flush()
                label = lab
                para = [kv["value"]]
                continue
        if current is None:
            continue
        # A label covers the sentence it starts, even across line breaks. Once a line ends a
        # sentence, the next line goes back to being classified on its own.
        if label and para and re.search(r"[.!?][\"')]?$", para[-1]):
            flush()
            label = None
        para.append(re.sub(r"^[-*]\s+", "", line))   # bullet points are just prose
    flush()
    for f in eng.findings:
        f.attrs = {a: " ".join(s.text for s in f.sentences if s.attribute == a) for a in ATTRIBUTES}
    return eng


def parse_file(path: Path) -> Engagement:
    return parse_text(path.read_text(encoding="utf-8"), str(path))


def parse_paths(paths: list[Path]) -> Engagement:
    """Parse one or more files (or folders of .md files) into a single engagement."""
    files: list[Path] = []
    for p in paths:
        files += sorted(p.glob("*.md")) if p.is_dir() else [p]
    if not files:
        raise ValueError("no notes files found")
    merged = Engagement()
    seen: set[str] = set()
    for fp in files:
        eng = parse_file(fp)
        if eng.name != "Unnamed engagement" and merged.name == "Unnamed engagement":
            merged.name = eng.name
        merged.fields = {**eng.fields, **merged.fields}
        for f in eng.findings:
            if f.id in seen:
                raise ValueError(f"duplicate finding id {f.id} in {fp}:{f.line}")
            seen.add(f.id)
            merged.findings.append(f)
    return merged
