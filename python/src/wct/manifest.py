"""MANIFEST.jsonl and SHA256SUMS (spec/archive.md sections 4.3, 4.4).

Paths are str as os gives them (non-UTF-8 bytes as surrogate escapes); os.fsencode gives the
original bytes back.
"""

from __future__ import annotations

import base64
import json
import os
from typing import Iterable, Iterator

LOCAL_FIELDS = ("ino", "ctime_ns", "changed_during_backup")


def path_bytes(path: str) -> bytes:
    return os.fsencode(path)


def path_fields(path: str) -> dict:
    raw = path_bytes(path)
    try:
        return {"path": raw.decode("utf-8")}
    except UnicodeDecodeError:
        return {"path_b64": base64.b64encode(raw).decode("ascii")}


def entry_path(line: dict) -> str:
    if "path" in line:
        return os.fsdecode(line["path"].encode("utf-8"))
    return os.fsdecode(base64.b64decode(line["path_b64"], validate=True))


def check_path(path: str) -> None:
    """Relative, '/'-separated, no empty, '.' or '..' components."""
    if not path or path.startswith("/") or any(p in ("", ".", "..") for p in path.split("/")):
        raise ValueError(f"unsafe path in archive: {safe(path)}")


def dumps(obj: dict) -> bytes:
    return json.dumps(obj, ensure_ascii=False, separators=(", ", ": ")).encode("utf-8") + b"\n"


def header(archive_id: str, kind: str, base_id: str | None) -> dict:
    h = {"manifest": 1, "id": archive_id, "kind": kind}
    if base_id:
        h["base"] = base_id
    return h


def write(lines: Iterable[dict], local: bool = False) -> bytes:
    out = []
    for d in lines:
        if not local:
            d = {k: v for k, v in d.items() if k not in LOCAL_FIELDS}
        out.append(dumps(d))
    return b"".join(out)


def parse(data: bytes) -> tuple[dict, dict[str, dict]]:
    """Returns (header, {path: entry}) in archive order."""
    # split on LF only: JSON may hold U+2028 and other characters str.splitlines() splits on
    lines = [l for l in data.decode("utf-8").split("\n") if l.strip()]
    if not lines:
        raise ValueError("empty manifest")
    head = json.loads(lines[0])
    if head.get("manifest") != 1:
        raise ValueError("not a version 1 manifest")
    entries: dict[str, dict] = {}
    for line in lines[1:]:
        e = json.loads(line)
        p = entry_path(e)
        check_path(p)
        entries[p] = e
    return head, entries


def iter_lines(path: os.PathLike) -> Iterator[dict]:
    with open(path, "rb") as f:
        for line in f:
            if line.strip():
                yield json.loads(line)


# --- SHA256SUMS ---

def sums_line(digest: str, name: bytes) -> bytes:
    if any(c in name for c in b"\\\n\r"):
        esc = name.replace(b"\\", b"\\\\").replace(b"\n", b"\\n").replace(b"\r", b"\\r")
        return b"\\" + digest.encode() + b"  " + esc + b"\n"
    return digest.encode() + b"  " + name + b"\n"


def parse_sums(data: bytes) -> dict[bytes, str]:
    out = {}
    for line in data.split(b"\n"):
        if not line:
            continue
        escaped = line.startswith(b"\\")
        if escaped:
            line = line[1:]
        digest, name = line[:64].decode("ascii"), line[66:]
        if line[64:66] != b"  ":
            raise ValueError("bad SHA256SUMS line")
        if escaped:
            name = (name.replace(b"\\\\", b"\0").replace(b"\\n", b"\n").replace(b"\\r", b"\r")
                    .replace(b"\0", b"\\"))
        out[name] = digest
    return out


def safe(path: str) -> str:
    """For printing: control characters and non-UTF-8 bytes as \\xNN."""
    raw = path_bytes(path)
    out = []
    text = raw.decode("utf-8", errors="surrogateescape")
    for ch in text:
        o = ord(ch)
        if 0xDC80 <= o <= 0xDCFF:
            out.append(f"\\x{o - 0xDC00:02x}")
        elif o < 0x20 or o == 0x7F or 0x80 <= o < 0xA0:
            out.append(f"\\x{o:02x}" if o < 0x100 else ch)
        else:
            out.append(ch)
    return "".join(out)
