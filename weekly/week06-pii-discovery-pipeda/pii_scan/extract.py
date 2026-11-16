"""Turn files into *records*: the unit privacy analysis needs.

A record is one row of a CSV or spreadsheet, one object in a JSON array, or one line of free
text. Keeping fields together with their labels is what lets the scanner say "this row holds a
name, a date of birth and a SIN" (an identity-theft kit) instead of three unrelated hits, and
lets retention rules read a per-row date such as ``termination_date``.

Supported: text in common encodings, CSV/TSV, JSON and JSON Lines, gzip, ZIP (nested, with
zip-bomb limits), .docx paragraphs and .xlsx sheets. Anything that cannot be read (encrypted
members, oversized or unknown binary files) is returned as a coverage gap, because an
inventory that silently skips files is not an inventory.
"""
from __future__ import annotations

import csv
import fnmatch
import gzip
import io
import json
import re
import zipfile
from dataclasses import dataclass, field
from pathlib import Path, PurePosixPath
from typing import Iterator
from xml.etree import ElementTree as ET

DEFAULT_EXCLUDES = (".git/*", "*/.git/*", "__pycache__/*", "*/__pycache__/*", "node_modules/*", "*/node_modules/*")
TEXT_EXT = {".txt", ".log", ".md", ".csv", ".tsv", ".json", ".jsonl", ".ndjson", ".xml", ".html", ".htm", ".sql",
            ".yaml", ".yml", ".ini", ".cfg", ".conf", ".eml", ".msg", ".rtf", ""}
SKIP_EXT = {".png", ".jpg", ".jpeg", ".gif", ".ico", ".woff", ".woff2", ".ttf", ".mp3", ".mp4", ".pyc"}
W_NS = "{http://schemas.openxmlformats.org/wordprocessingml/2006/main}"
S_NS = "{http://schemas.openxmlformats.org/spreadsheetml/2006/main}"


@dataclass
class Limits:
    max_file_bytes: int = 50 * 1024 * 1024
    max_archive_depth: int = 2
    max_expanded_bytes: int = 200 * 1024 * 1024
    max_ratio: int = 200


@dataclass
class Field:
    label: str | None
    value: str


@dataclass
class Record:
    locator: str                 # "row 4", "line 12", "item 3", "Sheet1 row 2"
    fields: list[Field]

    def get(self, label: str) -> str | None:
        want = re.sub(r"[^a-z0-9]", "", label.lower())
        for f in self.fields:
            if f.label and re.sub(r"[^a-z0-9]", "", f.label.lower()) == want:
                return f.value
        return None


@dataclass
class Document:
    path: str                    # relative display path; archive members use "!"
    fmt: str                     # csv | json | text | docx | xlsx
    records: list[Record]
    columns: list[str] = field(default_factory=list)


@dataclass
class Gap:
    path: str
    reason: str


@dataclass
class ExtractResult:
    documents: list[Document] = field(default_factory=list)
    gaps: list[Gap] = field(default_factory=list)
    files_seen: int = 0


def decode(data: bytes) -> str:
    if data.startswith(b"\xef\xbb\xbf"):
        return data[3:].decode("utf-8", errors="replace")
    if data.startswith((b"\xff\xfe", b"\xfe\xff")):
        return data.decode("utf-16", errors="replace")
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError:
        return data.decode("cp1252", errors="replace")


def _looks_binary(data: bytes) -> bool:
    sample = data[:4096]
    return b"\x00" in sample or (sum(b < 9 or 13 < b < 32 for b in sample) > len(sample) * 0.1 if sample else False)


# ----------------------------------------------------------------------------- parsers

def parse_csv(text: str, delimiter: str = ",") -> tuple[list[str], list[Record]]:
    rows = list(csv.reader(io.StringIO(text), delimiter=delimiter))
    if not rows:
        return [], []
    header = [h.strip() for h in rows[0]]
    records = []
    for i, row in enumerate(rows[1:], start=2):
        if not any(c.strip() for c in row):
            continue
        fields = [Field(header[j] if j < len(header) else None, c) for j, c in enumerate(row)]
        records.append(Record(f"row {i}", fields))
    return header, records


def _leaves(obj: object, key: str | None = None) -> Iterator[Field]:
    if isinstance(obj, dict):
        for k, v in obj.items():
            yield from _leaves(v, str(k))
    elif isinstance(obj, list):
        for v in obj:
            yield from _leaves(v, key)
    elif obj is not None:
        yield Field(key, str(obj))


def parse_json(text: str) -> list[Record] | None:
    """Each object in the main array is a record. Returns None if the text is not JSON."""
    stripped = text.strip()
    try:
        data = json.loads(stripped)
        items = None
    except json.JSONDecodeError:
        try:   # JSON Lines
            items = [json.loads(line) for line in stripped.splitlines() if line.strip()]
            data = None
        except json.JSONDecodeError:
            return None
    if items is None:
        if isinstance(data, list):
            items = data
        elif isinstance(data, dict):
            arrays = [v for v in data.values() if isinstance(v, list) and v and all(isinstance(x, dict) for x in v)]
            items = max(arrays, key=len) if arrays else [data]
        else:
            items = [data]
    return [Record(f"item {i}", list(_leaves(it))) for i, it in enumerate(items, start=1)]


def parse_text(text: str) -> list[Record]:
    return [Record(f"line {i}", [Field(None, line)]) for i, line in enumerate(text.splitlines(), start=1) if line.strip()]


def parse_docx(zf: zipfile.ZipFile) -> list[Record]:
    root = ET.fromstring(zf.read("word/document.xml"))
    records = []
    for i, p in enumerate(root.iter(W_NS + "p"), start=1):
        text = "".join(t.text or "" for t in p.iter(W_NS + "t"))
        if text.strip():
            records.append(Record(f"paragraph {i}", [Field(None, text)]))
    return records


def _col_index(ref: str) -> int:
    n = 0
    for ch in re.match(r"[A-Z]+", ref).group():
        n = n * 26 + ord(ch) - 64
    return n - 1


def parse_xlsx(zf: zipfile.ZipFile) -> tuple[list[str], list[Record]]:
    """Read every worksheet; the first non-empty row of each sheet is its header."""
    shared: list[str] = []
    if "xl/sharedStrings.xml" in zf.namelist():
        for si in ET.fromstring(zf.read("xl/sharedStrings.xml")).iter(S_NS + "si"):
            shared.append("".join(t.text or "" for t in si.iter(S_NS + "t")))
    names = {}
    if "xl/workbook.xml" in zf.namelist():
        for i, sh in enumerate(ET.fromstring(zf.read("xl/workbook.xml")).iter(S_NS + "sheet"), start=1):
            names[f"xl/worksheets/sheet{i}.xml"] = sh.get("name", f"Sheet{i}")
    columns, records = [], []
    for member in sorted(n for n in zf.namelist() if re.fullmatch(r"xl/worksheets/sheet\d+\.xml", n)):
        sheet = names.get(member, PurePosixPath(member).stem)
        header: list[str] | None = None
        for row in ET.fromstring(zf.read(member)).iter(S_NS + "row"):
            cells: dict[int, str] = {}
            for c in row.iter(S_NS + "c"):
                v = c.find(S_NS + "v")
                if c.get("t") == "inlineStr":
                    val = "".join(t.text or "" for t in c.iter(S_NS + "t"))
                elif v is None:
                    continue
                elif c.get("t") == "s":
                    val = shared[int(v.text)]
                else:
                    val = v.text or ""
                cells[_col_index(c.get("r", "A1"))] = val
            if not cells:
                continue
            width = max(cells) + 1
            values = [cells.get(i, "") for i in range(width)]
            if header is None:
                header = values
                columns += [h for h in header if h not in columns]
                continue
            fields = [Field(header[i] if i < len(header) else None, v) for i, v in enumerate(values)]
            records.append(Record(f"{sheet} row {row.get('r', '?')}", fields))
    return columns, records


# ----------------------------------------------------------------------------- walker

class Extractor:
    def __init__(self, root: Path, limits: Limits | None = None, excludes: tuple[str, ...] = DEFAULT_EXCLUDES):
        self.root = root
        self.limits = limits or Limits()
        self.excludes = excludes
        self.result = ExtractResult()

    def _excluded(self, rel: str) -> bool:
        return any(fnmatch.fnmatch(rel, pat) for pat in self.excludes)

    def run(self) -> ExtractResult:
        paths = [self.root] if self.root.is_file() else sorted(p for p in self.root.rglob("*") if p.is_file())
        for p in paths:
            rel = p.name if self.root.is_file() else p.relative_to(self.root).as_posix()
            if p.is_symlink() or self._excluded(rel):
                continue
            self.result.files_seen += 1
            size = p.stat().st_size
            if size > self.limits.max_file_bytes:
                self.result.gaps.append(Gap(rel, f"file larger than {self.limits.max_file_bytes // 2**20} MB; not read"))
                continue
            try:
                self._handle(rel, p.read_bytes(), 0)
            except OSError as exc:
                self.result.gaps.append(Gap(rel, f"unreadable: {exc.strerror or exc}"))
        return self.result

    def _handle(self, rel: str, data: bytes, depth: int) -> None:
        name = rel.split("!")[-1].lower()
        ext = PurePosixPath(name).suffix
        if ext in SKIP_EXT:
            return
        if ext == ".gz":
            try:
                inner = gzip.decompress(data)
            except (OSError, EOFError) as exc:
                self.result.gaps.append(Gap(rel, f"corrupt gzip: {exc}"))
                return
            self._handle(rel[:-3] if rel.lower().endswith(".gz") else rel, inner, depth)
            return
        if data[:4] == b"PK\x03\x04":
            self._zip(rel, data, depth, ext)
            return
        if _looks_binary(data):
            self.result.gaps.append(Gap(rel, "binary format not parsed (convert or export to text to inventory it)"))
            return
        text = decode(data)
        if ext in (".csv", ".tsv"):
            cols, recs = parse_csv(text, "\t" if ext == ".tsv" else ",")
            self.result.documents.append(Document(rel, "csv", recs, cols))
            return
        if ext in (".json", ".jsonl", ".ndjson"):
            recs = parse_json(text)
            if recs is not None:
                self.result.documents.append(Document(rel, "json", recs))
                return
        self.result.documents.append(Document(rel, "text", parse_text(text)))

    def _zip(self, rel: str, data: bytes, depth: int, ext: str) -> None:
        try:
            zf = zipfile.ZipFile(io.BytesIO(data))
        except zipfile.BadZipFile:
            self.result.gaps.append(Gap(rel, "corrupt ZIP"))
            return
        with zf:
            names = zf.namelist()
            if ext == ".docx" or "word/document.xml" in names:
                self.result.documents.append(Document(rel, "docx", parse_docx(zf)))
                return
            if ext == ".xlsx" or "xl/workbook.xml" in names:
                cols, recs = parse_xlsx(zf)
                self.result.documents.append(Document(rel, "xlsx", recs, cols))
                return
            if depth >= self.limits.max_archive_depth:
                self.result.gaps.append(Gap(rel, f"archive nested deeper than {self.limits.max_archive_depth}; not opened"))
                return
            expanded = 0
            for info in zf.infolist():
                member = f"{rel}!{info.filename}"
                if info.is_dir():
                    continue
                if info.flag_bits & 0x1:
                    self.result.gaps.append(Gap(member, "encrypted archive member; cannot be inventoried. "
                                                        "Encrypted is not the same as absent: record it and its key owner"))
                    continue
                if info.compress_size and info.file_size / info.compress_size > self.limits.max_ratio:
                    self.result.gaps.append(Gap(member, "compression ratio too high (possible zip bomb); not expanded"))
                    continue
                expanded += info.file_size
                if expanded > self.limits.max_expanded_bytes:
                    self.result.gaps.append(Gap(member, "archive expands past the size limit; rest not read"))
                    return
                self._handle(member, zf.read(info), depth + 1)
