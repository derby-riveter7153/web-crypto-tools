"""Verifying an archive (spec/archive.md section 7.1): decrypt and check, writing nothing."""

from __future__ import annotations

import hashlib
import json
import os
from dataclasses import dataclass, field

from . import agecli, archive, manifest


@dataclass
class Report:
    statuses: list[tuple[str, str]] = field(default_factory=list)  # (status, path)
    problems: list[str] = field(default_factory=list)
    info: dict | None = None  # BACKUP-INFO.json
    manifest: dict[str, dict] | None = None
    skipped: str = ""

    def count(self, status: str) -> int:
        return sum(1 for s, _ in self.statuses if s == status)

    @property
    def ok(self) -> bool:
        return not self.problems and all(s == "OK" for s, _ in self.statuses)


def check_info(binfo: dict, ainfo: dict, problems: list[str]) -> None:
    if binfo.get("format") != archive.PAYLOAD_FORMAT or binfo.get("version") != archive.VERSION:
        problems.append("BACKUP-INFO.json: unknown format or version")
    for k in ("id", "name", "kind", "created"):
        if binfo.get(k) != ainfo.get(k):
            problems.append(f"BACKUP-INFO.json and ARCHIVE-INFO.json differ in {k!r}")
    if ainfo.get("kind") == "delta":
        if (binfo.get("base") or {}).get("id") != ainfo.get("base"):
            problems.append("BACKUP-INFO.json and ARCHIVE-INFO.json differ in the base")


def compare(report: Report, stored: dict[str, tuple[str, object]], control: dict[str, bytes],
            sums: dict[bytes, str] | None) -> None:
    """stored: path -> (kind, sha256 for files / target for symlinks / None)."""
    entries = report.manifest or {}
    if report.manifest is None:
        report.problems.append("MANIFEST.jsonl is missing")
    if sums is None:
        report.problems.append("SHA256SUMS is missing")
        sums = {}
    for name, data in control.items():
        got = hashlib.sha256(data).hexdigest()
        if sums.get(name.encode()) not in (None, got):
            report.problems.append(f"{name}: SHA-256 differs from SHA256SUMS")
    for path, e in entries.items():
        if e.get("in") != "this":
            continue
        have = stored.get(path)
        if have is None:
            report.statuses.append(("MISSING", path))
            continue
        kind, value = have
        if kind != e["type"]:
            report.statuses.append(("MISMATCH", path))
        elif kind == "file":
            in_sums = sums.get(os.fsencode(f"data/{path}"))
            ok = value == e.get("sha256") and in_sums == value
            report.statuses.append(("OK" if ok else "MISMATCH", path))
        elif kind == "symlink":
            report.statuses.append(("OK" if value == e.get("target") else "MISMATCH", path))
        else:
            report.statuses.append(("OK", path))
    for path in stored:
        if entries.get(path, {}).get("in") != "this":
            report.statuses.append(("EXTRA", path))


def verify(w: archive.Wrapper, identity: agecli.Secret) -> Report:
    report = Report()
    stored: dict[str, tuple[str, object]] = {}
    control: dict[str, bytes] = {}
    sums = None
    first = True
    with archive.decrypt_payload(w, identity) as (tar, dec):
        for ev in archive.events(tar):
            if first and ev.kind != "info":
                report.problems.append("the payload doesn't start with BACKUP-INFO.json")
            first = False
            if ev.kind == "info":
                control[ev.name] = ev.data
                report.info = json.loads(ev.data)
                check_info(report.info, w.info, report.problems)
            elif ev.kind == "file":
                digest, n = archive.hash_stream(ev.fileobj)
                stored[ev.path] = ("file", digest)
            elif ev.kind == "dir":
                stored[ev.path] = ("dir", None)
            elif ev.kind == "symlink":
                stored[ev.path] = ("symlink", ev.member.linkname)
            elif ev.kind == "manifest":
                control[ev.name] = ev.data
                head, report.manifest = archive.parse_manifest(ev.data)
                if head.get("id") != w.info["id"]:
                    report.problems.append("MANIFEST.jsonl belongs to another archive")
            elif ev.kind == "sums":
                sums = manifest.parse_sums(ev.data)
            elif ev.kind == "skipped":
                report.skipped = ev.data.decode("utf-8", "replace")
            else:
                report.problems.append(f"unexpected entry in the payload: {manifest.safe(ev.name)}")
    if not dec.payload_ok:
        report.problems.insert(0, "the payload's SHA-256 doesn't match ARCHIVE-INFO.json")
    compare(report, stored, control, sums)
    return report
