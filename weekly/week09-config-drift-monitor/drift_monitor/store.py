"""Append-only, hash-chained JSON Lines storage for snapshots and baselines.

Every record carries the digest of the one before it, so editing or removing a
record in the middle of a file is detectable. A chain alone cannot stop someone
who can rewrite the whole file, so baselines can also be sealed with an HMAC
whose key lives somewhere the monitored host's administrators cannot read.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import os
import re
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path

GENESIS = "0" * 64
HOST_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,252}$")


def parse_time(text: str) -> datetime:
    """Parse ISO 8601. Times without a zone are treated as UTC."""
    t = datetime.fromisoformat(text.strip().replace("Z", "+00:00"))
    return (t if t.tzinfo else t.replace(tzinfo=timezone.utc)).astimezone(timezone.utc)


def format_time(t: datetime) -> str:
    return t.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


@dataclass
class Record:
    """One observation of a host (snapshot) or one approved state (baseline)."""
    host: str
    at: datetime
    settings: dict[str, str]
    # section -> "ok" | "absent" | "unreadable" | "not_collected"
    coverage: dict[str, str] = field(default_factory=dict)
    # Baselines only: approved_by, change, reason, accepted {key: reason}
    meta: dict = field(default_factory=dict)
    prev: str = GENESIS
    digest: str = ""
    seal: str = ""

    def body(self) -> dict:
        return {"host": self.host, "at": format_time(self.at), "settings": self.settings,
                "coverage": self.coverage, "meta": self.meta, "prev": self.prev}

    def compute_digest(self) -> str:
        text = json.dumps(self.body(), sort_keys=True, separators=(",", ":"))
        return hashlib.sha256(text.encode()).hexdigest()

    def blind(self, section: str) -> bool:
        """True if the collector could not fully see this section."""
        return self.coverage.get(section, "ok") in ("unreadable", "not_collected")


def make_seal(digest: str, key: bytes) -> str:
    return hmac.new(key, digest.encode(), hashlib.sha256).hexdigest()


class Store:
    """Directory holding snapshots/<host>.jsonl and baselines/<host>.jsonl."""

    def __init__(self, root: Path):
        self.root = Path(root)

    def path(self, kind: str, host: str) -> Path:
        if not HOST_RE.match(host):
            raise ValueError(f"unsafe host name {host!r}")
        return self.root / kind / f"{host}.jsonl"

    def hosts(self) -> list[str]:
        return sorted({p.stem for kind in ("snapshots", "baselines")
                       for p in (self.root / kind).glob("*.jsonl")})

    def load(self, kind: str, host: str) -> list[Record]:
        path = self.path(kind, host)
        if not path.exists():
            return []
        out = []
        for n, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
            if not line.strip():
                continue
            try:
                d = json.loads(line)
                out.append(Record(d["host"], parse_time(d["at"]), d["settings"], d["coverage"],
                                  d["meta"], d["prev"], d["digest"], d.get("seal", "")))
            except (ValueError, KeyError, TypeError) as e:
                raise ValueError(f"{path}:{n}: unreadable record ({e})") from e
        return out

    def append(self, kind: str, rec: Record, key: bytes | None = None) -> Record:
        path = self.path(kind, rec.host)
        rec.at = rec.at.replace(microsecond=0)
        existing = self.load(kind, rec.host)
        if existing and rec.at <= existing[-1].at:
            raise ValueError(f"{kind} record for {rec.host} must be later than "
                             f"{format_time(existing[-1].at)}")
        rec.prev = existing[-1].digest if existing else GENESIS
        rec.digest = rec.compute_digest()
        rec.seal = make_seal(rec.digest, key) if key else ""
        path.parent.mkdir(parents=True, exist_ok=True)
        # Account names and key fingerprints are sensitive: owner-only file.
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
        with os.fdopen(fd, "a", encoding="utf-8") as f:
            f.write(json.dumps({**rec.body(), "digest": rec.digest, "seal": rec.seal},
                               sort_keys=True) + "\n")
        return rec


def verify(records: list[Record], key: bytes | None = None) -> list[str]:
    """Return integrity problems. With a key, every record must carry a valid seal."""
    problems, prev = [], GENESIS
    for n, r in enumerate(records, 1):
        where = f"record {n} ({format_time(r.at)})"
        if r.compute_digest() != r.digest:
            problems.append(f"{where}: content does not match its digest")
        if r.prev != prev:
            problems.append(f"{where}: chain broken, a record was removed, inserted or replaced")
        if key is not None and not hmac.compare_digest(r.seal, make_seal(r.digest, key)):
            problems.append(f"{where}: {'invalid seal' if r.seal else 'not sealed'}")
        prev = r.digest
    return problems
