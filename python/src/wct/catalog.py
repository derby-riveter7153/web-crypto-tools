"""The catalog (spec/archive.md section 5.3): one directory per source, never in the source.

~/Library/Application Support/wct/sources/<label>/ on macOS, ~/.local/state/wct/... elsewhere,
or $WCT_HOME/sources/<label>/.
"""

from __future__ import annotations

import json
import os
import re
import shutil
import sys
import tempfile
from pathlib import Path

LABEL_RE = re.compile(r"^[a-z0-9][a-z0-9-]{0,39}$")


class CatalogError(Exception):
    pass


def home() -> Path:
    if os.environ.get("WCT_HOME"):
        return Path(os.environ["WCT_HOME"])
    if sys.platform == "darwin":
        return Path.home() / "Library" / "Application Support" / "wct"
    state = os.environ.get("XDG_STATE_HOME") or str(Path.home() / ".local" / "state")
    return Path(state) / "wct"


def write_atomic(path: Path, data: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    fd, tmp = tempfile.mkstemp(prefix=f".{path.name}.", dir=path.parent)
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, path)
    except BaseException:
        Path(tmp).unlink(missing_ok=True)
        raise


class Source:
    def __init__(self, label: str):
        self.label = label
        self.dir = home() / "sources" / label

    # config.json
    @property
    def config_path(self) -> Path:
        return self.dir / "config.json"

    def exists(self) -> bool:
        return self.config_path.is_file()

    def load(self) -> dict:
        try:
            cfg = json.loads(self.config_path.read_text())
        except FileNotFoundError:
            raise CatalogError(f"no source {self.label!r}") from None
        if cfg.get("catalog") != 1:
            raise CatalogError(f"{self.config_path}: unknown catalog version")
        return cfg

    def save(self, cfg: dict) -> None:
        write_atomic(self.config_path, (json.dumps(cfg, indent=2, ensure_ascii=False) + "\n").encode())

    # archives.jsonl
    @property
    def archives_path(self) -> Path:
        return self.dir / "archives.jsonl"

    def archives(self) -> list[dict]:
        try:
            with open(self.archives_path) as f:
                return [json.loads(l) for l in f if l.strip()]
        except FileNotFoundError:
            return []

    def add_archive(self, rec: dict) -> None:
        old = self.archives_path.read_bytes() if self.archives_path.exists() else b""
        line = json.dumps(rec, ensure_ascii=False).encode() + b"\n"
        write_atomic(self.archives_path, old + line)

    def current_base(self) -> dict | None:
        bases = [a for a in self.archives() if a["kind"] == "base"]
        return bases[-1] if bases else None

    def latest_delta(self) -> dict | None:
        base = self.current_base()
        if not base:
            return None
        deltas = [a for a in self.archives() if a["kind"] == "delta" and a["base"] == base["id"]]
        return deltas[-1] if deltas else None

    # base-manifest.jsonl
    @property
    def base_manifest_path(self) -> Path:
        return self.dir / "base-manifest.jsonl"

    # local copies waiting for upload
    @property
    def pending_dir(self) -> Path:
        return self.dir / "pending"

    def work_dir(self, cfg: dict) -> Path:
        return Path(cfg["work_dir"]) if cfg.get("work_dir") else self.pending_dir

    def pending(self, cfg: dict) -> list[Path]:
        d = self.work_dir(cfg)
        return sorted(d.glob("*.pending.json")) if d.is_dir() else []

    def remove(self) -> None:
        shutil.rmtree(self.dir)


def sources() -> list[Source]:
    d = home() / "sources"
    if not d.is_dir():
        return []
    return [Source(p.name) for p in sorted(d.iterdir()) if (p / "config.json").is_file()]


def resolve(label: str | None) -> Source:
    if label:
        s = Source(label)
        if not s.exists():
            raise CatalogError(f"no source {label!r} (wct source list)")
        return s
    all_ = sources()
    if len(all_) == 1:
        return all_[0]
    if not all_:
        raise CatalogError("no sources yet: wct source add PATH --label LABEL --remote REMOTE")
    raise CatalogError("several sources: choose one with -s LABEL (" +
                       ", ".join(s.label for s in all_) + ")")
