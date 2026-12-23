"""rclone, for Google Drive (or any remote): upload, check by SHA-256, download."""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import time
from pathlib import Path


class RcloneError(Exception):
    pass


def binary() -> str:
    """$WCT_RCLONE, then ~/.local/bin (where wct install-rclone puts it), then PATH."""
    if os.environ.get("WCT_RCLONE"):
        return os.environ["WCT_RCLONE"]
    local = Path.home() / ".local" / "bin" / "rclone"
    if local.is_file() and os.access(local, os.X_OK):
        return str(local)
    path = shutil.which("rclone")
    if not path:
        raise RcloneError("rclone not found: run `wct install-rclone`, then set up a Google "
                          "Drive remote with `rclone config`")
    return path


def join(remote: str, name: str) -> str:
    return remote + name if remote.endswith((":", "/")) else f"{remote}/{name}"


def _run(*args: str) -> subprocess.CompletedProcess:
    return subprocess.run([binary(), *args], capture_output=True, text=True)


STATS_INTERVAL = "1s"  # how often rclone reports progress
QUIET_EVERY = 60.0     # seconds between progress lines when standard error isn't a terminal


def _human(n: float) -> str:
    for unit in ("B", "KiB", "MiB", "GiB", "TiB"):
        if n < 1024 or unit == "TiB":
            return f"{n:.0f} {unit}" if unit == "B" else f"{n:.1f} {unit}"
        n /= 1024
    return str(n)


def _duration(s: float) -> str:
    s = int(s)
    if s < 60:
        return f"{s} s"
    if s < 3600:
        return f"{s // 60} min"
    return f"{s // 3600} h {s % 3600 // 60:02d} min"


class Progress:
    """One line of progress from rclone's stats: redrawn in place on a terminal, otherwise
    printed every QUIET_EVERY seconds (so a short transfer prints nothing)."""

    def __init__(self, verb: str, stream=None, tty: bool | None = None, clock=time.monotonic):
        self.verb = verb
        self.stream = stream or sys.stderr
        self.tty = self.stream.isatty() if tty is None else tty
        self.clock = clock
        self.started = clock()
        self.last = self.started
        self.width = 0

    @staticmethod
    def line(verb: str, stats: dict) -> str:
        done, total = stats.get("bytes") or 0, stats.get("totalBytes") or 0
        parts = [f"  {verb}  {_human(done)}" + (f" of {_human(total)}  {100 * done // total}%" if total else "")]
        if stats.get("speed"):
            parts.append(f"{_human(stats['speed'])}/s")
        if stats.get("eta") and done < total:
            parts.append(f"about {_duration(stats['eta'])} left")
        return "  ".join(parts)

    def update(self, stats: dict) -> None:
        text = self.line(self.verb, stats)
        if self.tty:
            self.stream.write("\r" + text.ljust(self.width))
            self.width = len(text)
            self.stream.flush()
        elif self.clock() - self.last >= QUIET_EVERY:
            self.last = self.clock()
            self.stream.write(text + "\n")
            self.stream.flush()

    def done(self) -> None:
        if self.tty and self.width:
            self.stream.write("\n")
            self.stream.flush()


def _transfer(src: str, dest: str, verb: str, failed: str, progress: Progress | None) -> None:
    """rclone copyto, reading its JSON log: progress records go to `progress`, the rest are
    kept for the error message."""
    progress = progress or Progress(verb)
    proc = subprocess.Popen([binary(), "copyto", src, dest, "--use-json-log", "--stats", STATS_INTERVAL,
                             "--stats-log-level", "NOTICE"],
                            stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE,
                            text=True, errors="replace")
    messages = []
    try:
        for raw in proc.stderr:
            try:
                rec = json.loads(raw)
            except json.JSONDecodeError:
                rec = None
            if isinstance(rec, dict) and isinstance(rec.get("stats"), dict):
                progress.update(rec["stats"])
            elif isinstance(rec, dict):
                messages.append(str(rec.get("msg", "")).strip())
            elif raw.strip():
                messages.append(raw.strip())
    finally:
        code = proc.wait()
        progress.done()
    if code:
        detail = "\n".join(m for m in messages if m)[-500:]
        raise RcloneError(f"{failed} failed: {detail}")


def copyto(local: str, remote_path: str, progress: Progress | None = None) -> None:
    _transfer(local, remote_path, "uploading", "upload", progress)


def download(remote_path: str, local: str, progress: Progress | None = None) -> None:
    _transfer(remote_path, local, "downloading", "download", progress)


def stat(remote_path: str) -> dict | None:
    """{'size': ...} of a remote file, or None if it isn't there."""
    r = _run("lsjson", remote_path)
    if r.returncode:
        return None
    try:
        entries = json.loads(r.stdout or "[]")
    except json.JSONDecodeError:
        raise RcloneError(f"rclone lsjson gave unexpected output: {r.stdout[:200]!r}") from None
    name = remote_path.rsplit("/", 1)[-1].rsplit(":", 1)[-1]
    for e in entries:
        if not e.get("IsDir") and e.get("Name") == name:
            return {"size": e.get("Size")}
    return None


def sha256(remote_path: str) -> str | None:
    """The remote's own SHA-256 of a file, without downloading; None if it has none."""
    r = _run("hashsum", "sha256", remote_path)
    if r.returncode:
        return None
    for line in r.stdout.splitlines():
        h = line.split(" ", 1)[0].strip().lower()
        if len(h) == 64 and all(c in "0123456789abcdef" for c in h):
            return h
    return None


def check(remote_path: str, size: int, digest: str, fallback_dir: str | None = None) -> str:
    """'ok', 'missing', 'size', 'mismatch' or 'no-hash' (when fallback_dir is None).
    With fallback_dir, a file the remote has no SHA-256 for is downloaded there and hashed."""
    st = stat(remote_path)
    if st is None:
        return "missing"
    if st["size"] != size:
        return "size"
    h = sha256(remote_path)
    if h is None:
        if fallback_dir is None:
            return "no-hash"
        from .archive import sha256_file
        tmp = os.path.join(fallback_dir, ".download-check")
        try:
            download(remote_path, tmp, Progress("downloading to check"))
            h = sha256_file(tmp)
        finally:
            if os.path.exists(tmp):
                os.unlink(tmp)
    return "ok" if h == digest else "mismatch"
