"""Walking a source folder (spec/archive.md section 4.2): depth-first, each directory's
entries sorted by their name bytes, symlinks never followed, the folder only read."""

from __future__ import annotations

import os
import stat
from dataclasses import dataclass
from typing import Iterator

from .excludes import Excludes


@dataclass
class Found:
    path: str  # relative, "/"-separated
    kind: str  # file, dir, symlink, other
    st: os.stat_result | None
    target: str | None = None  # symlinks
    excluded_by: str | None = None
    error: str | None = None  # couldn't stat, or couldn't list a directory

    @property
    def mode(self) -> str:
        return f"{stat.S_IMODE(self.st.st_mode) & 0o777:04o}"


def _kind(st: os.stat_result) -> str:
    if stat.S_ISREG(st.st_mode):
        return "file"
    if stat.S_ISDIR(st.st_mode):
        return "dir"
    if stat.S_ISLNK(st.st_mode):
        return "symlink"
    return "other"


def walk(root: str, excludes: Excludes) -> Iterator[Found]:
    def listdir(rel: str) -> tuple[list[str], str | None]:
        full = os.path.join(root, rel) if rel else root
        try:
            names = os.listdir(full)
        except OSError as e:
            return [], e.strerror or str(e)
        return sorted(names, key=os.fsencode), None

    def visit(rel_dir: str) -> Iterator[Found]:
        names, err = listdir(rel_dir)
        if err:
            yield Found(rel_dir, "unlisted", None, error=f"can't list the folder: {err}")
            return
        for name in names:
            rel = f"{rel_dir}/{name}" if rel_dir else name
            full = os.path.join(root, rel)
            try:
                st = os.lstat(full)
            except OSError as e:
                yield Found(rel, "other", None, error=e.strerror or str(e))
                continue
            kind = _kind(st)
            pattern = excludes.match(rel, kind == "dir")
            if pattern:
                yield Found(rel, kind, st, excluded_by=pattern)
                continue
            if kind == "symlink":
                try:
                    target = os.readlink(full)
                except OSError as e:
                    yield Found(rel, kind, st, error=e.strerror or str(e))
                    continue
                yield Found(rel, kind, st, target=target)
            elif kind == "dir":
                yield Found(rel, kind, st)
                yield from visit(rel)
            else:
                yield Found(rel, kind, st)

    yield from visit("")
