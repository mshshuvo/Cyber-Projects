"""A read-only view of a Linux host's filesystem.

Every check in this tool reads files. Nothing runs a command, loads a module or
writes to the target. That makes the checks safe to run on production servers and
lets the same code assess two kinds of target:

  LiveHost      the machine you're on (root "/", or a mounted image such as /mnt/img)
  SnapshotHost  a folder produced by `cis_check collect` on another server, with a
                _snapshot.json manifest carrying hostname, OS and file ownership/modes
                (git and zip don't preserve those, so the manifest does)

Paths passed to the view are always absolute target paths such as "/etc/passwd".
"""
from __future__ import annotations

import json
import os
import stat as stat_mod
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable

SNAPSHOT_MANIFEST = "_snapshot.json"


@dataclass(frozen=True)
class StatInfo:
    mode: int        # permission bits only, e.g. 0o640
    uid: int
    gid: int
    is_dir: bool = False


class HostView:
    """Base class: file access relative to a base directory, plus a parse cache."""

    def __init__(self, base: Path, hostname: str, os_name: str, kind: str) -> None:
        self.base = Path(base)
        self.hostname = hostname
        self.os_name = os_name
        self.kind = kind                       # "live" | "snapshot"
        self._cache: dict[str, Any] = {}

    # -- path handling --------------------------------------------------------
    def _p(self, path: str) -> Path:
        if not path.startswith("/"):
            raise ValueError(f"target paths must be absolute: {path!r}")
        return self.base / path.lstrip("/")

    # -- file access (read-only) ---------------------------------------------
    def read_text(self, path: str) -> str | None:
        """File contents, or None if absent. PermissionError propagates on purpose:
        the engine reports it as ERROR ("run as root") instead of a false PASS."""
        p = self._p(path)
        if not p.is_file():
            return None
        return p.read_text(encoding="utf-8", errors="replace")

    def exists(self, path: str) -> bool:
        return os.path.lexists(self._p(path))

    def is_dir(self, path: str) -> bool:
        return self._p(path).is_dir()

    def listdir(self, path: str) -> list[str]:
        p = self._p(path)
        try:
            return sorted(os.listdir(p)) if p.is_dir() else []
        except PermissionError:
            raise
        except OSError:
            return []

    def glob(self, pattern: str) -> list[str]:
        """Absolute target paths matching a glob such as /etc/sysctl.d/*.conf."""
        rel = pattern.lstrip("/")
        out = []
        for match in self.base.glob(rel):
            out.append("/" + match.relative_to(self.base).as_posix())
        return sorted(out)

    def stat(self, path: str) -> StatInfo | None:
        raise NotImplementedError

    def cached(self, key: str, fn: Callable[[], Any]) -> Any:
        """Memoise a parse result for this host (sshd config, sysctl files...)."""
        if key not in self._cache:
            self._cache[key] = fn()
        return self._cache[key]


def _read_os_release(view: HostView) -> str:
    text = view.read_text("/etc/os-release") or ""
    for line in text.splitlines():
        if line.startswith("PRETTY_NAME="):
            return line.split("=", 1)[1].strip().strip('"')
    return "unknown"


class LiveHost(HostView):
    """The running system (or a mounted filesystem image) at `root`."""

    def __init__(self, root: str | Path = "/") -> None:
        super().__init__(Path(root), hostname="", os_name="", kind="live")
        name = (self.read_text("/etc/hostname") or "").strip()
        self.hostname = name or os.uname().nodename
        self.os_name = _read_os_release(self)

    def stat(self, path: str) -> StatInfo | None:
        try:
            st = os.lstat(self._p(path))
        except FileNotFoundError:
            return None
        return StatInfo(stat_mod.S_IMODE(st.st_mode), st.st_uid, st.st_gid,
                        stat_mod.S_ISDIR(st.st_mode))


class SnapshotHost(HostView):
    """A folder collected from another host. Ownership and modes come from the manifest."""

    def __init__(self, folder: str | Path) -> None:
        folder = Path(folder)
        manifest_path = folder / SNAPSHOT_MANIFEST
        if not manifest_path.is_file():
            raise FileNotFoundError(f"{folder}: no {SNAPSHOT_MANIFEST}; is this a snapshot?")
        meta = json.loads(manifest_path.read_text(encoding="utf-8"))
        super().__init__(folder, hostname=meta.get("hostname", folder.name),
                         os_name=meta.get("os", "unknown"), kind="snapshot")
        self.collected_at: str = meta.get("collected_at", "")
        self._stats: dict[str, StatInfo] = {
            path: StatInfo(int(v["mode"], 8), int(v["uid"]), int(v["gid"]),
                           bool(v.get("is_dir", False)))
            for path, v in meta.get("stat", {}).items()
        }

    def _p(self, path: str) -> Path:
        p = super()._p(path)
        # A snapshot is untrusted input: refuse paths that escape the folder.
        if not p.resolve().is_relative_to(self.base.resolve()):
            raise PermissionError(f"path escapes snapshot: {path}")
        return p

    def stat(self, path: str) -> StatInfo | None:
        if path in self._stats:
            return self._stats[path]
        return None if not self.exists(path) else StatInfo(-1, -1, -1)  # unknown


def open_target(target: str | Path) -> HostView:
    """A snapshot folder if it has a manifest, otherwise a live root."""
    p = Path(target)
    if (p / SNAPSHOT_MANIFEST).is_file():
        return SnapshotHost(p)
    return LiveHost(p)
