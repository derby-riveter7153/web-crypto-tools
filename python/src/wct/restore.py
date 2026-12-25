"""Restoring (spec/archive.md section 8.1): export the latest state into a new, empty folder.

Never writes through a symlink, refuses unsafe paths, and renames names the target can't
hold (case or Unicode collisions, invalid names) to "name (2).ext", reporting each.
"""

from __future__ import annotations

import errno
import hashlib
import json
import os
from dataclasses import dataclass, field

from . import agecli, archive, manifest
from .verify import check_info


@dataclass
class RestoreReport:
    written: int = 0
    statuses: list[tuple[str, str]] = field(default_factory=list)  # problems: (status, path)
    renamed: list[tuple[str, str]] = field(default_factory=list)  # (archive path, written as)
    problems: list[str] = field(default_factory=list)

    @property
    def ok(self) -> bool:
        return not self.problems and not self.statuses


def _split_ext(name: str) -> tuple[str, str]:
    stem, dot, ext = name.rpartition(".")
    return (stem, "." + ext) if dot and stem else (name, "")


class Target:
    """Maps archive paths to paths under the target folder, creating directories."""

    def __init__(self, root: str, report: RestoreReport):
        self.root = root
        self.report = report
        self.real: dict[str, str] = {"": root}  # archive path -> real path
        self.kind: dict[str, str] = {"": "dir"}
        self.taken: set[str] = set()  # real paths created

    def _place(self, arch: str, kind: str) -> str | None:
        parent, _, name = arch.rpartition("/")
        if self.kind.get(parent) == "symlink" or any(
                self.kind.get("/".join(arch.split("/")[:i])) == "symlink"
                for i in range(1, arch.count("/") + 1)):
            self.report.problems.append(f"refused, its folder is a symlink: {manifest.safe(arch)}")
            return None
        real_parent = self.dir(parent)
        if real_parent is None:
            return None
        orig = name
        n = 1
        candidate = name
        while True:
            real = os.path.join(real_parent, candidate)
            if not os.path.lexists(real):
                try:
                    self._create(real, kind)
                except OSError as e:
                    # a name this disk won't hold (macOS: bytes that aren't UTF-8): write it
                    # with those bytes as \xNN instead, and report it
                    escaped = manifest.safe(name)
                    if e.errno in (errno.EILSEQ, errno.EINVAL) and escaped != name:
                        name = candidate = escaped
                        continue
                    raise
                break
            n += 1
            stem, ext = _split_ext(name)
            candidate = f"{stem} ({n}){ext}" if kind != "dir" else f"{name} ({n})"
        if candidate != orig:
            self.report.renamed.append((arch, os.path.relpath(real, self.root)))
        self.real[arch] = real
        self.kind[arch] = kind
        self.taken.add(real)
        return real

    @staticmethod
    def _create(real: str, kind: str) -> None:
        if kind == "dir":
            os.mkdir(real, 0o700)
        elif kind == "file":
            os.close(os.open(real, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0), 0o600))
        # symlinks are created by the caller (needs the target)

    def dir(self, arch: str) -> str | None:
        if arch in self.real:
            return self.real[arch] if self.kind[arch] == "dir" else None
        return self._place(arch, "dir")

    def file(self, arch: str) -> str | None:
        if arch in self.real:
            self.report.problems.append(f"stored twice: {manifest.safe(arch)}")
            return None
        return self._place(arch, "file")

    def symlink(self, arch: str, target: str) -> str | None:
        if arch in self.real:
            self.report.problems.append(f"stored twice: {manifest.safe(arch)}")
            return None
        parent, _, name = arch.rpartition("/")
        real_parent = self.dir(parent)
        if real_parent is None:
            return None
        n, candidate = 1, name
        while os.path.lexists(os.path.join(real_parent, candidate)):
            n += 1
            stem, ext = _split_ext(name)
            candidate = f"{stem} ({n}){ext}"
        real = os.path.join(real_parent, candidate)
        os.symlink(target, real)
        if candidate != name:
            self.report.renamed.append((arch, os.path.relpath(real, self.root)))
        self.real[arch] = real
        self.kind[arch] = "symlink"
        return real


def _write_file(real: str, f) -> tuple[str, int]:
    fd = os.open(real, os.O_WRONLY | os.O_TRUNC | getattr(os, "O_NOFOLLOW", 0))
    with os.fdopen(fd, "wb") as out:
        return archive.hash_stream(f, out.write)


def _read_pass(w: archive.Wrapper, identity: agecli.Secret, tgt: Target, report: RestoreReport,
               want, hashes: dict[str, str]) -> tuple[dict | None, dict | None]:
    """One payload: write the data entries for which want(path) is true.
    Returns (BACKUP-INFO, manifest entries)."""
    info = entries = None
    with archive.decrypt_payload(w, identity) as (tar, dec):
        for ev in archive.events(tar):
            if ev.kind == "info":
                info = json.loads(ev.data)
                check_info(info, w.info, report.problems)
            elif ev.kind == "manifest":
                head, entries = archive.parse_manifest(ev.data)
                if head.get("id") != w.info["id"]:
                    report.problems.append(f"{w.info['name']}: MANIFEST.jsonl belongs to another archive")
            elif ev.kind in ("file", "dir", "symlink") and want(ev.path):
                if ev.kind == "file":
                    real = tgt.file(ev.path)
                    if real:
                        hashes[ev.path], _ = _write_file(real, ev.fileobj)
                        report.written += 1
                elif ev.kind == "dir":
                    tgt.dir(ev.path)
                else:
                    tgt.symlink(ev.path, ev.member.linkname)
    if not dec.payload_ok:
        report.problems.append(f"{w.info['name']}: the payload's SHA-256 doesn't match ARCHIVE-INFO.json")
    return info, entries


def restore(base: archive.Wrapper, delta: archive.Wrapper | None, identity: agecli.Secret,
            to: str) -> RestoreReport:
    report = RestoreReport()
    if base.info["kind"] != "base":
        raise archive.ArchiveError(f"{base.info['name']} is not a base archive")
    if delta is not None:
        if delta.info["kind"] != "delta":
            raise archive.ArchiveError(f"{delta.info['name']} is not a delta")
        if delta.info.get("base") != base.info["id"]:
            raise archive.ArchiveError(f"{delta.info['name']} belongs to another base "
                                       f"({delta.info.get('base', '?')[:8]}), not {base.info['name']}")
    if os.path.lexists(to) and (not os.path.isdir(to) or os.listdir(to)):
        raise archive.ArchiveError(f"{to} must be a new or empty folder")
    os.makedirs(to, exist_ok=True)
    root = os.path.realpath(to)
    tgt = Target(root, report)
    hashes: dict[str, str] = {}
    if delta is not None:
        _, final = _read_pass(delta, identity, tgt, report, lambda p: True, hashes)
        if final is None:
            raise archive.ArchiveError(f"{delta.info['name']}: no MANIFEST.jsonl")
        from_base = {p for p, e in final.items() if e.get("in") == "base"}
        _read_pass(base, identity, tgt, report, lambda p: p in from_base, hashes)
    else:
        _, final = _read_pass(base, identity, tgt, report, lambda p: True, hashes)
        if final is None:
            raise archive.ArchiveError(f"{base.info['name']}: no MANIFEST.jsonl")

    # check every entry, create missing directories, then apply modes and times
    for path, e in final.items():
        t = e["type"]
        if t == "dir":
            tgt.dir(path)
        elif t == "file":
            if path not in hashes:
                report.statuses.append(("MISSING", path))
            elif hashes[path] != e.get("sha256"):
                report.statuses.append(("MISMATCH", path))
        elif t == "symlink" and path not in tgt.real:
            report.statuses.append(("MISSING", path))
    for path in hashes:
        if path not in final:
            report.statuses.append(("EXTRA", path))
    dirs = []
    for path, e in final.items():
        real = tgt.real.get(path)
        if real is None:
            continue
        mtime = int(e.get("mtime_ns", 0))
        if e["type"] == "dir":
            dirs.append((real, e))
        elif e["type"] == "file":
            os.chmod(real, int(e.get("mode", "0644"), 8) & 0o777)
            os.utime(real, ns=(mtime, mtime))
        elif e["type"] == "symlink" and os.utime in os.supports_follow_symlinks:
            os.utime(real, ns=(mtime, mtime), follow_symlinks=False)
    for real, e in sorted(dirs, key=lambda d: -d[0].count(os.sep)):
        mtime = int(e.get("mtime_ns", 0))
        os.chmod(real, int(e.get("mode", "0755"), 8) & 0o777)
        os.utime(real, ns=(mtime, mtime))
    return report
