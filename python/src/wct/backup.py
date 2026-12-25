"""Making, verifying and uploading archives (spec/archive.md section 6)."""

from __future__ import annotations

import json
import os
import shutil
import time
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path

from . import __version__, agecli, archive, destination, manifest, passphrase, rclone
from .catalog import Source, write_atomic
from .excludes import DEFAULT_EXCLUDES_VERSION, Excludes
from .scan import walk
from .verify import verify

CHANGES = ("NEW", "UPDATED", "METADATA", "DELETED", "SKIPPED")


class BackupError(Exception):
    pass


@dataclass
class Change:
    status: str
    path: str
    kind: str = ""
    detail: str = ""
    size: int | None = None


@dataclass
class Result:
    name: str
    kind: str
    path: Path  # the local wrapper
    info: dict  # ARCHIVE-INFO
    changes: list[Change] = field(default_factory=list)
    files: int = 0  # files in the manifest
    stored: int = 0  # files stored
    stored_bytes: int = 0

    def count(self, status: str) -> int:
        return sum(1 for c in self.changes if c.status == status)


def leftovers(src: Source, cfg: dict) -> list[Path]:
    """Files in the work folder that belong to no waiting archive: what an interrupted
    backup left behind (a waiting archive always has its .pending.json, written last)."""
    work = src.work_dir(cfg)
    if not work.is_dir():
        return []
    waiting = {p.name[:-len(".pending.json")] for p in work.glob("*.pending.json")}
    out = []
    for p in work.iterdir():
        for suffix in (".backup.tar", ".base-manifest.jsonl"):
            if p.name.endswith(suffix) and p.name.startswith(f"{cfg['label']}-") \
                    and p.name[:-len(suffix)] not in waiting:
                out.append(p)
    return sorted(out)


def archive_name(label: str, kind: str, created: datetime, base_name: str | None = None) -> str:
    """label-TIME-base for a base; for a delta, its base's name with -delta-TIME in place of
    -base, so a sorted listing groups each base with its deltas (spec/archive.md section 2)."""
    t = created.strftime("%Y-%m-%dT%H%M%SZ")
    if kind == "base":
        return f"{label}-{t}-base"
    stem = base_name[:-len("-base")] if base_name.endswith("-base") else base_name
    return f"{stem}-delta-{t}"


def now_utc() -> datetime:
    return datetime.now(timezone.utc).replace(microsecond=0)


def human(n: int) -> str:
    for unit in ("B", "KiB", "MiB", "GiB", "TiB"):
        if n < 1024 or unit == "TiB":
            return f"{n} {unit}" if unit == "B" else f"{n:.1f} {unit}"
        n /= 1024
    return str(n)


def key_entries(cfg: dict) -> list[dict]:
    """ARCHIVE-INFO keys: the passphrase, or the derived keys (scheme, secret, identifier,
    fingerprint)."""
    if cfg.get("passphrase"):
        return [{"scheme": passphrase.SCHEME, "secret": "words", "identifier": cfg["passphrase"]["name"]}]
    return [{k: key[k] for k in ("scheme", "secret", "identifier", "fingerprint") if k in key}
            for key in cfg["keys"] if key.get("identifier")]


def fingerprints(cfg: dict) -> list[str]:
    """What the source's archives are encrypted to; a delta needs the same as its base."""
    if cfg.get("passphrase"):
        return ["passphrase:{name}:{id}".format(**cfg["passphrase"])]
    return sorted(k["fingerprint"] for k in cfg["keys"])


def load_base_manifest(src: Source) -> dict[str, dict]:
    out = {}
    for i, line in enumerate(manifest.iter_lines(src.base_manifest_path)):
        if i == 0:
            continue
        out[manifest.entry_path(line)] = line
    return out


def make(src: Source, cfg: dict, kind: str, identity: agecli.Secret) -> Result:
    """Steps 2–3: walk, write the wrapper locally, read it back and verify it."""
    if kind not in ("base", "delta"):
        raise ValueError(kind)
    base_rec = src.current_base()
    if kind == "delta":
        if base_rec is None:
            raise BackupError("no base yet: make one with --base")
        if base_rec.get("keys") != fingerprints(cfg):
            raise BackupError("the source's keys changed since the base: make a new base with --base")
        if not src.base_manifest_path.exists():
            raise BackupError("the base's manifest is missing from the catalog: make a new base with --base")
        base_entries = load_base_manifest(src)
    else:
        base_entries = {}
    root = cfg["path"]
    if not os.path.isdir(root):
        raise BackupError(f"the source folder isn't there: {root}")
    taken = {a["name"] for a in src.archives()}
    while True:
        created = now_utc()
        name = archive_name(cfg["label"], kind, created, base_rec["name"] if kind == "delta" else None)
        if name not in taken:
            break
        time.sleep(1)
    archive_id = str(uuid.uuid4())
    created_s = created.strftime("%Y-%m-%dT%H:%M:%SZ")
    work = src.work_dir(cfg)
    work.mkdir(parents=True, exist_ok=True, mode=0o700)
    dest = work / f"{name}.backup.tar"
    info = {"format": archive.FORMAT, "version": archive.VERSION, "id": archive_id, "name": name,
            "kind": kind}
    if kind == "delta":
        info["base"] = base_rec["id"]
    info.update(created=created_s, keys=key_entries(cfg))
    binfo = {"format": archive.PAYLOAD_FORMAT, "version": archive.VERSION, "id": archive_id,
             "name": name, "kind": kind}
    if kind == "delta":
        binfo["base"] = {"id": base_rec["id"], "name": base_rec["name"]}
    binfo.update(created=created_s, label=cfg["label"], source=root,
                 tool=f"wct {__version__} (python)",
                 default_excludes=DEFAULT_EXCLUDES_VERSION if cfg.get("default_excludes", True) else 0,
                 exclude=list(cfg.get("exclude", [])))
    excludes = Excludes(cfg.get("exclude", []), cfg.get("default_excludes", True))
    result = Result(name, kind, dest, {})
    local_lines: list[dict] = []
    skipped: list[tuple[str, str]] = []
    mtime_now = int(created.timestamp()) * 1_000_000_000

    def produce(stream) -> None:
        pw = archive.PayloadWriter(stream)
        try:
            pw.add_bytes("BACKUP-INFO.json",
                         json.dumps(binfo, indent=2, ensure_ascii=False).encode() + b"\n", mtime_now)
            seen = set()
            for f in walk(root, excludes):
                if f.excluded_by:
                    result.changes.append(Change("EXCLUDED", f.path, f.kind, f.excluded_by))
                    continue
                if f.error:
                    result.changes.append(Change("SKIPPED", f.path, f.kind, f.error))
                    skipped.append((f.path, f.error))
                    continue
                if f.kind == "other":
                    result.changes.append(Change("SKIPPED", f.path, f.kind, "not a regular file, folder or symlink"))
                    skipped.append((f.path, "not a regular file, folder or symlink"))
                    continue
                seen.add(f.path)
                entry = _entry(pw, root, f, base_entries.get(f.path), kind, result, skipped)
                if entry is not None:
                    local_lines.append(entry)
            if kind == "delta":
                for path, e in base_entries.items():
                    if path not in seen:
                        result.changes.append(Change("DELETED", path, e["type"]))
            if skipped:
                pw.add_bytes("SKIPPED.txt", b"".join(
                    os.fsencode(manifest.safe(p)) + b"\t" + r.encode() + b"\n" for p, r in skipped), mtime_now)
            head = manifest.header(archive_id, kind, base_rec["id"] if kind == "delta" else None)
            man = manifest.write([head] + local_lines)
            pw.add_bytes("MANIFEST.jsonl", man, mtime_now)
            pw.add_bytes("SHA256SUMS", b"".join(pw.sums), mtime_now, summed=False)
            pw.close()
        except BaseException:
            pw.abandon()
            raise

    if bool(cfg.get("passphrase")) != isinstance(identity, agecli.Passphrase):
        raise BackupError("the secret given isn't the kind this source uses")
    recipients = identity if cfg.get("passphrase") else [k["public_key"] for k in cfg["keys"]]
    try:
        result.info = archive.write_wrapper(str(dest), info, recipients, produce)
        # 3. read it back from disk, decrypt, check every file
        w = archive.open_wrapper(str(dest))
        report = verify(w, identity)
        if not report.ok:
            bad = [f"{s} {manifest.safe(p)}" for s, p in report.statuses if s != "OK"][:5]
            raise BackupError("the new archive didn't verify: " + "; ".join(report.problems + bad))
        result.files = sum(1 for e in local_lines if e["type"] == "file")
        result.stored = sum(1 for e in local_lines if e["type"] == "file" and e["in"] == "this")
        result.stored_bytes = sum(e["size"] for e in local_lines if e["type"] == "file" and e["in"] == "this")
        # pending record: everything step 6 needs, so `wct upload` can finish it later
        rec = {"id": archive_id, "name": name, "kind": kind,
               "base": base_rec["id"] if kind == "delta" else None, "created": created_s,
               "files": result.files, "stored_files": result.stored, "stored_bytes": result.stored_bytes,
               "keys": fingerprints(cfg), "wrapper_size": dest.stat().st_size,
               "wrapper_sha256": archive.sha256_file(str(dest)),
               "verified": now_utc().strftime("%Y-%m-%dT%H:%M:%SZ")}
        if kind == "base":
            write_atomic(work / f"{name}.base-manifest.jsonl", manifest.write([
                manifest.header(archive_id, kind, None)] + local_lines, local=True))
        write_atomic(work / f"{name}.pending.json", (json.dumps(rec, indent=2) + "\n").encode())
    except BaseException:  # interrupted or failed: nothing is left behind
        for p in (dest, work / f"{name}.base-manifest.jsonl", work / f"{name}.pending.json"):
            if p.exists():
                p.unlink()
        raise
    return result


def _entry(pw: archive.PayloadWriter, root: str, f, base: dict | None, kind: str,
           result: Result, skipped: list) -> dict | None:
    st = f.st
    full = os.path.join(root, f.path)
    mode = f.mode
    e = manifest.path_fields(f.path)
    e["type"] = f.kind
    if f.kind != "symlink":
        e["mode"] = mode
    e["mtime_ns"] = st.st_mtime_ns
    meta_changed = base is not None and (base.get("mode") != e.get("mode") or base.get("mtime_ns") != e["mtime_ns"])
    same_type = base is not None and base["type"] == f.kind

    def note(status: str, detail: str = "", size: int | None = None):
        result.changes.append(Change(status, f.path, f.kind, detail, size))

    def meta_detail() -> str:
        parts = []
        if base.get("mode") != e.get("mode"):
            parts.append(f"mode {base.get('mode')} → {e.get('mode')}")
        if base.get("mtime_ns") != e["mtime_ns"]:
            parts.append("modified time")
        return ", ".join(parts)

    if f.kind == "dir":
        if kind == "base" or base is None or not same_type or meta_changed:
            pw.add_dir(f.path, st.st_mode, st.st_mtime_ns)
            e["in"] = "this"
            note("NEW" if base is None else "UPDATED" if not same_type else "METADATA",
                 meta_detail() if same_type else "")
        else:
            e["in"] = "base"
            note("NO_CHANGE")
        return e
    if f.kind == "symlink":
        e["target"] = f.target
        changed_target = not same_type or base.get("target") != f.target
        if kind == "base" or base is None or changed_target or meta_changed:
            pw.add_symlink(f.path, f.target, st.st_mtime_ns)
            e["in"] = "this"
            note("NEW" if base is None else "UPDATED" if changed_target else "METADATA",
                 f"→ {manifest.safe(f.target)}" if changed_target else "")
        else:
            e["in"] = "base"
            note("NO_CHANGE")
        return e
    # regular file
    e["size"] = st.st_size
    e["ino"], e["ctime_ns"] = st.st_ino, st.st_ctime_ns
    if kind == "delta" and same_type:
        quick = (base.get("size"), base.get("mtime_ns"), base.get("ctime_ns"), base.get("ino")) == \
            (st.st_size, st.st_mtime_ns, st.st_ctime_ns, st.st_ino) and not base.get("changed_during_backup")
        if quick:
            e["sha256"], e["in"] = base["sha256"], "base"
            note("NO_CHANGE")
            return e
        try:
            with open(full, "rb") as fh:
                digest, n = archive.hash_stream(fh)
        except OSError as err:
            note("SKIPPED", f"can't read: {err.strerror or err}")
            skipped.append((f.path, f"can't read: {err.strerror or err}"))
            return None
        if n == base.get("size") and digest == base.get("sha256"):
            e["sha256"], e["in"] = digest, "base"
            note("METADATA" if meta_changed else "NO_CHANGE", meta_detail() if meta_changed else "")
            return e
    try:
        stored = pw.add_file(f.path, full, st.st_size, st.st_mode, st.st_mtime_ns)
    except OSError as err:
        note("SKIPPED", f"can't read: {err.strerror or err}")
        skipped.append((f.path, f"can't read: {err.strerror or err}"))
        return None
    e["sha256"], e["in"] = stored.sha256, "this"
    if stored.changed:
        e["changed_during_backup"] = True
        note("SKIPPED", "changed during backup (stored as read)", st.st_size)
        skipped.append((f.path, "changed during backup"))
    elif base is None:
        note("NEW", "", st.st_size)
    else:
        note("UPDATED", f"(was {human(base['size'])})" if same_type and "size" in base else "", st.st_size)
    return e


def upload(src: Source, cfg: dict, pending: Path, log=lambda m: None) -> dict:
    """Steps 4–7 for a pending archive: upload, check the remote copy, record, delete."""
    rec = json.loads(pending.read_text())
    local = pending.with_name(f"{rec['name']}.backup.tar")
    if not local.exists():
        raise BackupError(f"{local} is missing")
    destination.require(cfg["remote"], src.label)
    destination.check_room(cfg["remote"], local.stat().st_size)
    remote = rclone.join(cfg["remote"], local.name)
    log(f"uploading to {remote}…")
    rclone.copyto(str(local), remote)
    rec["uploaded"] = now_utc().strftime("%Y-%m-%dT%H:%M:%SZ")
    log("checking the uploaded copy…")
    status = rclone.check(remote, rec["wrapper_size"], rec["wrapper_sha256"], fallback_dir=str(local.parent))
    if status != "ok":
        raise BackupError({"missing": "the upload isn't there", "size": "the uploaded copy has the wrong size",
                           "mismatch": "the uploaded copy's SHA-256 doesn't match"}[status]
                          + f"; the local copy is kept: {local}")
    rec["remote_checked"] = now_utc().strftime("%Y-%m-%dT%H:%M:%SZ")
    rec["remote"] = remote
    if rec["kind"] == "base":
        bm = pending.with_name(f"{rec['name']}.base-manifest.jsonl")
        src.dir.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(bm, src.base_manifest_path.with_suffix(".tmp"))
        os.replace(src.base_manifest_path.with_suffix(".tmp"), src.base_manifest_path)
        bm.unlink()
    src.add_archive(rec)
    local.unlink()
    pending.unlink()
    return rec
