"""Detectors for personal information in a field of text.

A *field* is a value plus an optional label: a CSV cell with its column header, a JSON leaf
with its key, or a whole line of free text with no label. Labels matter. A bare nine-digit
number is almost never worth reporting, but the same number in a column called ``sin`` is a
Social Insurance Number, and a date is only a date of birth when something says so.

Each detector returns ``Hit`` objects. ``masked`` is the only rendering of a value that ever
leaves this module; the normalised value is kept in a private field so the scanner can count
unique data subjects with a keyed hash, and is never written to a report.

Categories and why they are treated differently:

* Government and health identifiers (SIN, provincial health card, passport): high sensitivity.
  The OPC treats the SIN as a key to identity theft; health numbers are health information.
* Date of birth: medium. Alone it is a quasi-identifier; with a name and an ID it completes an
  identity-theft kit, and it reveals when a data subject is a minor.
* Contact and network data (name, email, phone, postal code, IP address): low on their own,
  but they are what turns a "de-identified" extract back into personal information.
"""
from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass, field
from datetime import date

# Kinds of personal information
SIN = "SIN"
HEALTH_ID = "HEALTH_ID"
PASSPORT = "PASSPORT"
DOB = "DOB"
EMAIL = "EMAIL"
PHONE = "PHONE"
POSTAL = "POSTAL_CODE"
IP = "IP_ADDRESS"
NAME = "NAME"

KINDS = (SIN, HEALTH_ID, PASSPORT, DOB, NAME, EMAIL, PHONE, POSTAL, IP)
LABELS = {SIN: "Social Insurance Number", HEALTH_ID: "Provincial health card number", PASSPORT: "Passport number",
          DOB: "Date of birth", NAME: "Person name", EMAIL: "Email address", PHONE: "Phone number",
          POSTAL: "Postal code", IP: "IP address"}
SENSITIVITY = {SIN: "High", HEALTH_ID: "High", PASSPORT: "High", DOB: "Medium",
               NAME: "Low", EMAIL: "Low", PHONE: "Low", POSTAL: "Low", IP: "Low"}
GOV_IDS = frozenset({SIN, HEALTH_ID, PASSPORT})
DIRECT_IDENTIFIERS = frozenset({SIN, HEALTH_ID, PASSPORT, NAME, EMAIL, PHONE})


@dataclass
class Hit:
    kind: str
    start: int
    end: int
    masked: str
    confidence: str = "high"      # high | medium
    detail: str = ""
    test_data: bool = False       # reserved / non-issued range: synthetic or test value
    age: int | None = None        # DOB only: age in whole years at the scan date
    _norm: str | None = field(default=None, repr=False, compare=False)


# ----------------------------------------------------------------------------- labels

def norm_label(label: str | None) -> str:
    return re.sub(r"[^a-z0-9]", "", (label or "").lower())


# Column headers / JSON keys (normalised) that say what a value is.
COLUMN_HINTS: dict[str, str] = {}
for _kind, _names in {
    SIN: "sin sinno sinnumber socialinsurancenumber socialinsuranceno nas numeroassurancesociale employeesin",
    HEALTH_ID: "healthcard healthcardnumber healthnumber hcn ohip ohipnumber ramq phn healthcardno",
    PASSPORT: "passport passportno passportnumber",
    DOB: "dob dateofbirth birthdate birthday datenaissance ddn birthdt",
    NAME: ("name fullname firstname lastname givenname surname familyname customername employeename "
           "membername contactname clientname legalname preferredname nom prenom"),
    EMAIL: "email emailaddress mail courriel personalemail workemail contactemail",
    PHONE: "phone phonenumber tel telephone mobile cell cellphone homephone workphone contactphone",
    POSTAL: "postal postalcode postcode zip zipcode codepostal",
    IP: "ip ipaddress clientip remoteaddr remoteip sourceip srcip",
}.items():
    for _n in _names.split():
        COLUMN_HINTS[_n] = _kind

# Free-text context words, looked for shortly before a candidate value.
CONTEXT = {
    SIN: re.compile(r"(?i)(\bsin\b|s\.i\.n\.?|social[ _-]?insurance|\bnas\b|assurance[ _-]sociale)"),
    HEALTH_ID: re.compile(r"(?i)(health[ _-]?(card|number|no\b|num)|\bohip\b|\bhcn\b|\bramq\b|\bphn\b|carte[ _-]sant)"),
    PASSPORT: re.compile(r"(?i)passport|passeport"),
    DOB: re.compile(r"(?i)(\bdob\b|d\.o\.b|date[ _-]?of[ _-]?birth|birth[ _-]?date|birthday|\bborn\b|date[ _-]de[ _-]naissance|\bddn\b)"),
    PHONE: re.compile(r"(?i)(phone|\btel\b|mobile|\bcell\b|\bfax\b|t[ée]l[ée]phone|call me|reach me)"),
}
WINDOW = 40  # characters before a value searched for context

# Business Numbers (CRA) are nine digits too; "BN 123456782 RT0001" is not a SIN.
BN_CONTEXT = re.compile(r"(?i)(\bbn\b|business[ _-]?number|\bgst\b|\bhst\b|\brt\d{4}|\brc\d{4}|\brp\d{4})")


def _ctx(kind: str, text: str, start: int) -> bool:
    return bool(CONTEXT[kind].search(text[max(0, start - WINDOW):start]))


def _boundary_ok(text: str, start: int, end: int) -> bool:
    """A value must not be glued to letters, digits or underscores on either side."""
    before = text[start - 1] if start > 0 else ""
    after = text[end] if end < len(text) else ""
    return not (before.isalnum() or after.isalnum() or before == "_" or after == "_")


# ----------------------------------------------------------------------------- validators

def luhn_valid(digits: str) -> bool:
    """Mod-10 check used by the SIN (and by card numbers)."""
    total = 0
    for i, ch in enumerate(reversed(digits)):
        d = int(ch)
        if i % 2:
            d = d * 2 - 9 if d > 4 else d * 2
        total += d
    return total % 10 == 0


def luhn_check_digit(partial: str) -> str:
    """Digit that makes ``partial + digit`` Luhn-valid (used by the sample generator)."""
    return str((10 - sum(
        (d * 2 - 9 if d > 4 else d * 2) if i % 2 == 0 else d
        for i, d in enumerate(int(c) for c in reversed(partial))) % 10) % 10)


def sin_profile(digits: str) -> tuple[bool, bool, str]:
    """Return (plausible, test_range, note) for a nine-digit candidate.

    The first digit encodes where a SIN was issued. 0 is never issued to a person (ESDC uses it
    for fictitious examples) and 8 is not used for individuals, so both are treated as test data.
    9 is issued to temporary residents and expires, which matters for retention.
    """
    if len(digits) != 9 or not digits.isdigit() or not luhn_valid(digits) or len(set(digits)) == 1:
        return False, False, ""
    first = digits[0]
    if first in "08":
        return True, True, "non-issued prefix (test/sample range)"
    if first == "9":
        return True, False, "9-series (temporary resident; expires)"
    return True, False, ""


RESERVED_EMAIL_DOMAINS = ("example.com", "example.net", "example.org")
RESERVED_TLDS = (".test", ".example", ".invalid", ".localhost")
ROLE_MAILBOXES = frozenset("""info support help admin sales billing accounts noreply no-reply donotreply privacy
security webmaster postmaster hr careers jobs contact hello marketing office team service abuse""".split())


def email_profile(addr: str) -> tuple[bool, bool]:
    """Return (is_role_mailbox, is_test_domain)."""
    local, _, domain = addr.lower().rpartition("@")
    domain = domain.rstrip(".")
    test = domain in RESERVED_EMAIL_DOMAINS or domain.endswith(tuple("." + d for d in RESERVED_EMAIL_DOMAINS)) \
        or domain.endswith(RESERVED_TLDS)
    return local.split("+")[0] in ROLE_MAILBOXES, test


def phone_is_fictional(npa: str, nxx: str, line: str) -> bool:
    """NANP reserves 555-0100 to 555-0199 for fiction and examples."""
    return nxx == "555" and 100 <= int(line) <= 199


DOC_NETS = [ipaddress.ip_network(n) for n in ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24")]

MONTHS = {m: i for i, m in enumerate(
    "jan feb mar apr may jun jul aug sep oct nov dec".split(), start=1)}


def parse_date(text: str) -> date | None:
    """Parse the common written forms of a date. Returns None when nothing valid is found."""
    t = text.strip()
    m = re.fullmatch(r"(\d{4})[-/.](\d{1,2})[-/.](\d{1,2})(?:[T ].*)?", t)
    if m:
        y, mo, d = map(int, m.groups())
        return _mk(y, mo, d)
    m = re.fullmatch(r"(\d{1,2})[-/.](\d{1,2})[-/.](\d{4})", t)
    if m:
        a, b, y = map(int, m.groups())
        # Day-first when the first part cannot be a month; otherwise month-first.
        return _mk(y, b, a) if a > 12 else (_mk(y, a, b) or _mk(y, b, a))
    m = re.fullmatch(r"(\d{1,2})[ -]([A-Za-z]{3,9})\.?[ -,]+(\d{4})", t)
    if m and m.group(2)[:3].lower() in MONTHS:
        return _mk(int(m.group(3)), MONTHS[m.group(2)[:3].lower()], int(m.group(1)))
    m = re.fullmatch(r"([A-Za-z]{3,9})\.? (\d{1,2}),? (\d{4})", t)
    if m and m.group(1)[:3].lower() in MONTHS:
        return _mk(int(m.group(3)), MONTHS[m.group(1)[:3].lower()], int(m.group(2)))
    return None


def _mk(y: int, m: int, d: int) -> date | None:
    try:
        return date(y, m, d)
    except ValueError:
        return None


def age_on(born: date, on: date) -> int:
    return on.year - born.year - ((on.month, on.day) < (born.month, born.day))


# ----------------------------------------------------------------------------- masking

def mask_sin(d: str) -> str:
    return f"***-***-{d[-3:]}"


def mask_email(addr: str) -> str:
    local, _, domain = addr.rpartition("@")
    return f"{local[0]}***@{domain}"


def mask_phone(digits: str) -> str:
    return f"(***) ***-{digits[-4:]}"


def mask_postal(code: str) -> str:
    return code.replace(" ", "").replace("-", "")[:3].upper() + " ***"   # FSA only, an area not a street


def mask_ip(ip: str) -> str:
    return ".".join(ip.split(".")[:3]) + ".***"


def mask_name(name: str) -> str:
    return " ".join(p[0] + "***" for p in name.split() if p)


def mask_tail(value: str, keep: int = 3) -> str:
    v = re.sub(r"[\s-]", "", value)
    return "*" * max(len(v) - keep, 3) + v[-keep:]


# ----------------------------------------------------------------------------- patterns

SIN_GROUPED = re.compile(r"(?<!\d)(\d{3})([ -])(\d{3})\2(\d{3})(?!\d)")
SIN_BARE = re.compile(r"(?<!\d)\d{9}(?!\d)")
EMAIL_RE = re.compile(r"(?<![\w.+-])[A-Za-z0-9][A-Za-z0-9._%+-]{0,63}@(?:[A-Za-z0-9-]+\.)+[A-Za-z]{2,24}(?![\w-])")
PHONE_RE = re.compile(r"(?<![\w+])(?:\+?1[ .-]?)?(?:\(([2-9]\d{2})\)\s?|([2-9]\d{2})([ .-]))([2-9]\d{2})[ .-](\d{4})(?!\d)")
PHONE_BARE = re.compile(r"(?<!\d)(?:\+?1)?([2-9]\d{2})([2-9]\d{2})(\d{4})(?!\d)")
POSTAL_RE = re.compile(r"(?<![A-Za-z0-9-])([ABCEGHJ-NPRSTVXY]\d[ABCEGHJ-NPRSTV-Z]) (\d[ABCEGHJ-NPRSTV-Z]\d)(?![A-Za-z0-9-])")
POSTAL_BARE = re.compile(r"(?i)^([ABCEGHJ-NPRSTVXY]\d[ABCEGHJ-NPRSTV-Z])[ -]?(\d[ABCEGHJ-NPRSTV-Z]\d)$")
IPV4_RE = re.compile(r"(?<![\d.])(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)(?![\d.])")
VERSION_BEFORE = re.compile(r"(?i)(\bv|version|ver\.?|build|release|firmware|fw)\s*[:=]?\s*$")
# Ontario: 10 digits (often 4-3-3) plus an optional two-letter version code. Quebec RAMQ: 4 letters + 8 digits.
HEALTH_ON = re.compile(r"(?<![\w])(\d{4})[ -]?(\d{3})[ -]?(\d{3})(?:[ -]?([A-Z]{2}))?(?![\w])")
HEALTH_QC = re.compile(r"(?<![\w])([A-Z]{4})[ ]?(\d{4})[ ]?(\d{4})(?![\w])")
PASSPORT_RE = re.compile(r"(?<![\w])([A-Z]{2}\d{6})(?![\w])")
DATE_RE = re.compile(r"(?<!\d)(\d{4}[-/.]\d{1,2}[-/.]\d{1,2}|\d{1,2}[-/.]\d{1,2}[-/.]\d{4}|"
                     r"\d{1,2}[ -][A-Za-z]{3,9}\.?[ -,]+\d{4}|[A-Za-z]{3,9}\.? \d{1,2},? \d{4})(?!\d)")
NAME_KV = re.compile(r"""(?i)\b(?:full[ _-]?name|first[ _-]?name|last[ _-]?name|customer[ _-]?name|employee[ _-]?name|"""
                     r"""member[ _-]?name|client[ _-]?name|legal[ _-]?name|name)["']?\s*[:=]\s*["']?"""
                     r"""(?-i:([A-Z][a-zA-Z'À-ſ-]+(?: [A-Z][a-zA-Z'À-ſ-]+){0,3}))""")
NAME_VALUE = re.compile(r"^[A-Za-zÀ-ſ][A-Za-z'À-ſ.-]*(?: [A-Za-zÀ-ſ][A-Za-z'À-ſ.-]*){0,4}$")


# ----------------------------------------------------------------------------- detectors

def _hinted(value: str, hint: str, today: date) -> list[Hit]:
    """A column or key told us what the value is: validate the whole value as that kind."""
    v = value.strip()
    if not v:
        return []
    n = len(value) - len(value.lstrip())
    s, e = n, n + len(v)
    if hint == SIN:
        digits = re.sub(r"[ -]", "", v)
        ok, test, note = sin_profile(digits)
        return [Hit(SIN, s, e, mask_sin(digits), "high", note, test, _norm=digits)] if ok else []
    if hint == DOB:
        born = parse_date(v)
        if born and 0 <= age_on(born, today) <= 120 and born <= today:
            return [Hit(DOB, s, e, "****-**-**", "high", "", False, age_on(born, today), _norm=born.isoformat())]
        return []
    if hint == NAME:
        if NAME_VALUE.match(v) and not v.lower() in {"n/a", "na", "none", "null", "unknown", "test"}:
            return [Hit(NAME, s, e, mask_name(v), "high", _norm=v.lower())]
        return []
    if hint == PHONE:
        digits = re.sub(r"\D", "", v)
        m = PHONE_BARE.fullmatch(digits)
        if m:
            return [Hit(PHONE, s, e, mask_phone(digits), "high", "", phone_is_fictional(*m.groups()), _norm=digits[-10:])]
        return []
    if hint == POSTAL:
        m = POSTAL_BARE.match(v)
        return [Hit(POSTAL, s, e, mask_postal(v), "high", _norm=(m.group(1) + m.group(2)).upper())] if m else []
    if hint == HEALTH_ID:
        if re.fullmatch(r"\d{4}[ -]?\d{3}[ -]?\d{3}(?:[ -]?[A-Za-z]{2})?|[A-Za-z]{4} ?\d{4} ?\d{4}", v):
            return [Hit(HEALTH_ID, s, e, mask_tail(v), "high", _norm=re.sub(r"[\s-]", "", v).upper())]
        return []
    if hint == PASSPORT:
        return [Hit(PASSPORT, s, e, mask_tail(v), "high", _norm=v.upper())] if re.fullmatch(r"[A-Za-z]{2}\d{6}", v) else []
    # EMAIL and IP hints fall through to the free-text detectors, which validate fully.
    return []


def find_sins(text: str) -> list[Hit]:
    hits = []
    for m in SIN_GROUPED.finditer(text):
        digits = m.group(1) + m.group(3) + m.group(4)
        ok, test, note = sin_profile(digits)
        if not ok or BN_CONTEXT.search(text[max(0, m.start() - WINDOW):m.end() + 8]):
            continue
        conf = "high" if _ctx(SIN, text, m.start()) else "medium"
        hits.append(Hit(SIN, m.start(), m.end(), mask_sin(digits), conf, note, test, _norm=digits))
    for m in SIN_BARE.finditer(text):
        # Unformatted nine-digit numbers are everywhere (order ids, BNs); require SIN context.
        ok, test, note = sin_profile(m.group())
        if ok and _ctx(SIN, text, m.start()) and not BN_CONTEXT.search(text[max(0, m.start() - WINDOW):m.end() + 8]):
            hits.append(Hit(SIN, m.start(), m.end(), mask_sin(m.group()), "high", note, test, _norm=m.group()))
    return hits


def find_emails(text: str) -> tuple[list[Hit], int]:
    """Return (personal email hits, number of role mailboxes skipped)."""
    hits, roles = [], 0
    for m in EMAIL_RE.finditer(text):
        role, test = email_profile(m.group())
        if role:
            roles += 1
            continue
        hits.append(Hit(EMAIL, m.start(), m.end(), mask_email(m.group()), "high", "", test, _norm=m.group().lower()))
    return hits, roles


def find_phones(text: str) -> list[Hit]:
    hits = []
    for m in PHONE_RE.finditer(text):
        npa = m.group(1) or m.group(2)
        nxx, line = m.group(4), m.group(5)
        conf = "high" if _ctx(PHONE, text, m.start()) else "medium"
        hits.append(Hit(PHONE, m.start(), m.end(), mask_phone(line), conf, "", phone_is_fictional(npa, nxx, line),
                        _norm=npa + nxx + line))
    return hits


def find_postal(text: str) -> list[Hit]:
    return [Hit(POSTAL, m.start(), m.end(), mask_postal(m.group()), "medium", _norm=m.group(1) + m.group(2))
            for m in POSTAL_RE.finditer(text)]


def find_ips(text: str) -> list[Hit]:
    hits = []
    for m in IPV4_RE.finditer(text):
        if VERSION_BEFORE.search(text[max(0, m.start() - 12):m.start()]):
            continue
        ip = ipaddress.ip_address(m.group())
        if ip.is_loopback or ip.is_unspecified or ip.is_multicast or ip.is_reserved or ip.is_link_local \
                or m.group().startswith("255."):
            continue
        test = any(ip in n for n in DOC_NETS)
        detail = "documentation range (RFC 5737)" if test else ("private range" if ip.is_private else "")
        hits.append(Hit(IP, m.start(), m.end(), mask_ip(m.group()), "medium", detail, test, _norm=m.group()))
    return hits


def find_dobs(text: str, today: date) -> list[Hit]:
    """Dates count as a date of birth only with a DOB label shortly before them."""
    hits = []
    for m in DATE_RE.finditer(text):
        if not _ctx(DOB, text, m.start()):
            continue
        born = parse_date(m.group())
        if born and born <= today and 0 <= age_on(born, today) <= 120:
            hits.append(Hit(DOB, m.start(), m.end(), "****-**-**", "high", "", False, age_on(born, today),
                            _norm=born.isoformat()))
    return hits


def find_health_ids(text: str) -> list[Hit]:
    hits = []
    for rx in (HEALTH_ON, HEALTH_QC):
        for m in rx.finditer(text):
            if _ctx(HEALTH_ID, text, m.start()):
                hits.append(Hit(HEALTH_ID, m.start(), m.end(), mask_tail(m.group()), "high",
                                "Quebec RAMQ format" if rx is HEALTH_QC else "",
                                _norm=re.sub(r"[\s-]", "", m.group())))
    return hits


def find_passports(text: str) -> list[Hit]:
    return [Hit(PASSPORT, m.start(), m.end(), mask_tail(m.group()), "high", _norm=m.group())
            for m in PASSPORT_RE.finditer(text) if _ctx(PASSPORT, text, m.start())]


def find_names(text: str) -> list[Hit]:
    return [Hit(NAME, m.start(1), m.end(1), mask_name(m.group(1)), "high", _norm=m.group(1).lower())
            for m in NAME_KV.finditer(text)]


def _dedupe(hits: list[Hit]) -> list[Hit]:
    """Drop hits that overlap a stronger one (e.g. a health number that also looks like a phone)."""
    priority = {k: i for i, k in enumerate(KINDS)}
    kept: list[Hit] = []
    for h in sorted(hits, key=lambda h: (priority[h.kind], h.confidence != "high", h.start)):
        if all(h.end <= k.start or h.start >= k.end for k in kept):
            kept.append(h)
    return sorted(kept, key=lambda h: h.start)


def scan_field(value: str, label: str | None = None, today: date | None = None) -> tuple[list[Hit], int]:
    """Detect personal information in one field. Returns (hits, role mailboxes skipped)."""
    today = today or date.today()
    hint = COLUMN_HINTS.get(norm_label(label))
    if hint and hint not in (EMAIL, IP):
        hinted = _hinted(value, hint, today)
        if hinted:
            return hinted, 0
    hits: list[Hit] = []
    hits += find_sins(value)
    hits += find_health_ids(value)
    hits += find_passports(value)
    hits += find_dobs(value, today)
    hits += find_names(value)
    emails, roles = find_emails(value)
    hits += emails
    hits += find_phones(value)
    hits += find_postal(value)
    hits += find_ips(value)
    if hint == PHONE and not any(h.kind == PHONE for h in hits):
        hits += _hinted(value, PHONE, today)
    return _dedupe(hits), roles


def redact(text: str, today: date | None = None) -> str:
    """Replace every detected value in free text with its masked form (a log-pipeline filter)."""
    hits, _ = scan_field(text, None, today)
    out, pos = [], 0
    for h in hits:
        out.append(text[pos:h.start])
        out.append(h.masked)
        pos = h.end
    out.append(text[pos:])
    return "".join(out)
