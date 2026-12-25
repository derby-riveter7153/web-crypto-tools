"""Backup archive files (spec/archive.md sections 1–4): writing and reading.

wrapper (ustar): README.txt, payload.tar.age, ARCHIVE-INFO.json
payload (pax tar, age-encrypted): BACKUP-INFO.json, data/…, SKIPPED.txt, MANIFEST.jsonl, SHA256SUMS
"""

from __future__ import annotations

import hashlib
import io
import json
import os
import re
import subprocess
import tarfile
import threading
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Callable, Iterator, List, Union

from . import agecli, manifest, passphrase

FORMAT = "web-crypto-tools backup"
PAYLOAD_FORMAT = "web-crypto-tools backup payload"
VERSION = 1
KEY_SCHEME = "web-crypto-tools key v1"
WRAPPER_MEMBERS = ("README.txt", "payload.tar.age", "ARCHIVE-INFO.json")
CHUNK = 1 << 20
NAME_RE = re.compile(r"^([a-z0-9][a-z0-9-]*)-(\d{4}-\d{2}-\d{2}T\d{6}Z)-(base|delta)$")
REPO = "https://github.com/derby-riveter7153/web-crypto-tools"
PAGE = "https://derby-riveter7153.github.io/web-crypto-tools/"
FROZEN_PAGE = PAGE + "v1/"  # release 1, kept unchanged (DESIGN.md section 5.1)


class ArchiveError(Exception):
    pass


# ---------------------------------------------------------------------------------------
# ustar headers for the wrapper (section 3.2): sizes of 8 GiB or more in base-256

def _octal(value: int, width: int) -> bytes:
    return f"{value:0{width - 1}o}".encode("ascii") + b"\0"


def _size_field(size: int) -> bytes:
    if size < 8 ** 11:
        return _octal(size, 12)
    return bytes([0x80]) + size.to_bytes(11, "big")


def ustar_header(name: str, size: int, mtime: int, mode: int = 0o644) -> bytes:
    raw = name.encode("ascii")
    assert len(raw) < 100
    h = bytearray(512)
    h[0:len(raw)] = raw
    h[100:108] = _octal(mode, 8)
    h[108:116] = _octal(0, 8)
    h[116:124] = _octal(0, 8)
    h[124:136] = _size_field(size)
    h[136:148] = _octal(mtime, 12)
    h[148:156] = b" " * 8
    h[156:157] = b"0"
    h[257:263] = b"ustar\0"
    h[263:265] = b"00"
    h[329:337] = _octal(0, 8)
    h[337:345] = _octal(0, 8)
    chk = sum(h)
    h[148:156] = f"{chk:06o}".encode("ascii") + b"\0 "
    return bytes(h)


def _pad(n: int) -> bytes:
    return b"\0" * (-n % 512)


def readme(info: dict) -> bytes:
    keys = "\n".join(f"  {k.get('identifier', '(a key made with age-keygen)')}"
                     + (f"   fingerprint {k['fingerprint']}" if k.get("fingerprint") else "")
                     for k in info["keys"])
    base = ""
    if info["kind"] == "delta":
        stem = info["name"].split("-delta-")[0] if "-delta-" in info["name"] else None
        named = f"{stem}-base.backup.tar, " if stem else ""
        base = f"\nIt is a delta: restore its base ({named}id {info['base']}) first, then this.\n"

    name = passphrase_name(info)
    if name is not None:
        how, opt, tail = f"""It is encrypted with a passphrase: BIP-39 words, which its owner calls "{name}" (the name is
only a reminder). They are on paper somewhere, or split into share sheets; the recovery page
combines those:
  {PAGE}recover.html
  {FROZEN_PAGE}recover.html   (the same page, frozen at release 1)

With age 1.3 or later (https://age-encryption.org), in a new, empty folder:""", "", """age asks for the words. Type them in lowercase, each in full, with one space between them.
The wct command-line tool does all of this too: wct restore."""
    else:
        how, opt, tail = f"""To restore, first get the private key, identity.txt. It is made from a secret (words or a
passphrase, or share sheets of it) and an identifier, by the recovery page:
  {PAGE}recover.html
  {FROZEN_PAGE}recover.html   (the same page, frozen at release 1)

Then, with age 1.3 or later (https://age-encryption.org), in a new, empty folder:""", " -i identity.txt", f"""The wct command-line tool does all of this too: wct restore. How the key is made is written
down in spec/key.md. Keys for this archive:
{keys}"""
    return f"""This is an encrypted backup archive: {info['name']}
{base}
payload.tar.age     the backed-up files: a tar archive, encrypted with age
ARCHIVE-INFO.json   public details: what opens it, and the payload's SHA-256

{how}

  tar -xOf {info['name']}.backup.tar payload.tar.age | age -d{opt} | tar -x
  shasum -a 256 -c SHA256SUMS        (Linux: sha256sum -c SHA256SUMS)

{tail}

Restoring a delta with stock tools: extract the base first, then the delta, into the same
folder. The delta's MANIFEST.jsonl lists exactly which files belong.

Formats, tools and source: {REPO}
""".encode("utf-8")


# ---------------------------------------------------------------------------------------
# Writing

class _HashingReader:
    """Reads exactly `size` bytes of a file: stops early if it grew, pads with zeros if it
    shrank, and hashes what it returns."""

    def __init__(self, f, size: int):
        self.f, self.left = f, size
        self.sha = hashlib.sha256()
        self.short = False

    def read(self, n: int = -1) -> bytes:
        if self.left <= 0:
            return b""
        n = self.left if n < 0 else min(n, self.left)
        data = b"" if self.short else self.f.read(n)
        if len(data) < n:
            self.short = True
            data += b"\0" * (n - len(data))
        self.left -= len(data)
        self.sha.update(data)
        return data

    def grew(self) -> bool:
        return not self.short and self.f.read(1) != b""


@dataclass
class Stored:
    sha256: str
    changed: bool


class PayloadWriter:
    """Writes the payload tar (pax) to a stream, keeping SHA256SUMS as it goes."""

    def __init__(self, stream):
        self.tar = tarfile.open(fileobj=stream, mode="w|", format=tarfile.PAX_FORMAT,
                                encoding="utf-8", errors="surrogateescape")
        self.sums: list[bytes] = []

    def _info(self, name: str, kind: bytes, mode: int, mtime_ns: int) -> tarfile.TarInfo:
        ti = tarfile.TarInfo(name)
        ti.type = kind
        ti.mode = mode & 0o777
        ti.mtime = mtime_ns // 1_000_000_000 if mtime_ns % 1_000_000_000 == 0 else mtime_ns / 1e9
        ti.uid = ti.gid = 0
        ti.uname = ti.gname = ""
        return ti

    def abandon(self) -> None:
        """Give up on the stream (its reader is gone): nothing more is written, and Python
        won't try to flush it later and print an error."""
        self.tar.closed = True
        self.tar.fileobj.closed = True

    def add_bytes(self, name: str, data: bytes, mtime_ns: int, summed: bool = True) -> None:
        ti = self._info(name, tarfile.REGTYPE, 0o644, mtime_ns)
        ti.size = len(data)
        self.tar.addfile(ti, io.BytesIO(data))
        if summed:
            self.sums.append(manifest.sums_line(hashlib.sha256(data).hexdigest(),
                                                os.fsencode(name)))

    def add_dir(self, path: str, mode: int, mtime_ns: int) -> None:
        self.tar.addfile(self._info(f"data/{path}", tarfile.DIRTYPE, mode, mtime_ns))

    def add_symlink(self, path: str, target: str, mtime_ns: int) -> None:
        ti = self._info(f"data/{path}", tarfile.SYMTYPE, 0o777, mtime_ns)
        ti.linkname = target
        self.tar.addfile(ti)

    def add_file(self, path: str, full: str, size: int, mode: int, mtime_ns: int) -> Stored:
        ti = self._info(f"data/{path}", tarfile.REGTYPE, mode, mtime_ns)
        ti.size = size
        before = os.lstat(full)
        with open(full, "rb", buffering=0) as f:
            r = _HashingReader(f, size)
            self.tar.addfile(ti, r)
            grew = r.grew()
        after = os.lstat(full)
        changed = r.short or grew or (before.st_mtime_ns, before.st_size, before.st_ctime_ns) != \
            (after.st_mtime_ns, after.st_size, after.st_ctime_ns)
        digest = r.sha.hexdigest()
        self.sums.append(manifest.sums_line(digest, os.fsencode(f"data/{path}")))
        return Stored(digest, changed)

    def close(self) -> None:
        self.tar.close()


Recipients = Union[List[str], agecli.Passphrase]  # public keys, or one passphrase: age mixes neither


def _age_encrypt(to: Recipients, produce: Callable[[object], None], out, chunk=CHUNK):
    """Runs produce(stdin_of_age) in a thread; copies age's output to `out`.
    Returns (size, sha256) of the ciphertext."""
    age = agecli.age()
    agecli.check_version(age)
    pipes = dict(stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    if isinstance(to, agecli.Passphrase):
        with agecli.secret_args(to) as (args, opts):
            proc = subprocess.Popen([age, "-e", *args], **pipes, **opts)
    else:
        args = [age, "-e"]
        for r in to:
            if not r.startswith("age1pq1"):
                raise ArchiveError(f"not a post-quantum recipient: {r[:16]}…")
            args += ["-r", r]
        proc = subprocess.Popen(args, **pipes)
    failure: list[BaseException] = []

    def feed():
        try:
            produce(proc.stdin)
        except BaseException as e:  # reported below
            failure.append(e)
        finally:
            try:
                proc.stdin.close()
            except OSError:
                pass

    t = threading.Thread(target=feed, daemon=True)
    t.start()
    sha, size = hashlib.sha256(), 0
    while chunk_ := proc.stdout.read(chunk):
        out.write(chunk_)
        sha.update(chunk_)
        size += len(chunk_)
    t.join()
    err = proc.stderr.read().decode(errors="replace").strip()
    code = proc.wait()
    if failure:
        raise failure[0]
    if code != 0:
        raise ArchiveError(f"age failed: {err}")
    return size, sha.hexdigest()


def write_wrapper(dest: str, info: dict, recipients: Recipients,
                  produce: Callable[[object], None]) -> dict:
    """Write a wrapper file; produce(stream) writes the payload tar. Returns ARCHIVE-INFO."""
    mtime = int(info_time(info["created"]))
    fd = os.open(dest, os.O_RDWR | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "r+b") as f:
        rd = readme(info)
        f.write(ustar_header("README.txt", len(rd), mtime) + rd + _pad(len(rd)))
        hdr_at = f.tell()
        f.write(ustar_header("payload.tar.age", 0, mtime))
        size, sha = _age_encrypt(recipients, produce, f)
        f.write(_pad(size))
        end = f.tell()
        f.seek(hdr_at)
        f.write(ustar_header("payload.tar.age", size, mtime))
        f.seek(end)
        full = dict(info, payload={"size": size, "sha256": sha})
        body = json.dumps(full, indent=2, ensure_ascii=False).encode("utf-8") + b"\n"
        f.write(ustar_header("ARCHIVE-INFO.json", len(body), mtime) + body + _pad(len(body)))
        f.write(b"\0" * 1024)
        f.flush()
        os.fsync(f.fileno())
    return full


def info_time(created: str) -> float:
    return datetime.strptime(created, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc).timestamp()


# ---------------------------------------------------------------------------------------
# Reading

@dataclass
class Wrapper:
    path: str
    info: dict
    payload_offset: int
    payload_size: int


def open_wrapper(path: str) -> Wrapper:
    try:
        with tarfile.open(path, "r:", encoding="utf-8") as tar:
            members = tar.getmembers()
            names = tuple(m.name for m in members)
            if names != WRAPPER_MEMBERS:
                raise ArchiveError(f"{os.path.basename(path)}: not a backup archive "
                                   f"(members: {', '.join(names[:5]) or 'none'})")
            info = json.loads(tar.extractfile(members[2]).read())
            payload = members[1]
    except tarfile.TarError as e:
        raise ArchiveError(f"{os.path.basename(path)}: not a tar file ({e})") from None
    if info.get("format") != FORMAT:
        raise ArchiveError(f"{os.path.basename(path)}: not a {FORMAT} archive")
    if info.get("version") != VERSION:
        raise ArchiveError(f"{os.path.basename(path)}: archive version {info.get('version')}, "
                           f"this tool reads version {VERSION}")
    for k in ("id", "name", "kind", "created", "keys", "payload"):
        if k not in info:
            raise ArchiveError(f"{os.path.basename(path)}: ARCHIVE-INFO.json lacks {k!r}")
    if payload.size != info["payload"]["size"]:
        raise ArchiveError(f"{os.path.basename(path)}: payload is {payload.size} bytes, "
                           f"ARCHIVE-INFO.json says {info['payload']['size']}: damaged or truncated")
    return Wrapper(path, info, payload.offset_data, payload.size)


def sha256_file(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while b := f.read(CHUNK):
            h.update(b)
    return h.hexdigest()


class Decryption:
    """Result holder for a decrypting read: the payload SHA-256 is known once it's done."""
    payload_sha256: str | None = None
    payload_ok: bool | None = None


@contextmanager
def decrypt_payload(w: Wrapper, identity: agecli.Secret) -> Iterator[tuple[tarfile.TarFile, Decryption]]:
    """Stream-decrypt the payload. The identity or the words reach age through a pipe.
    The payload's SHA-256 is computed as it is read; check result.payload_ok afterwards."""
    age = agecli.age()
    agecli.check_version(age)
    with agecli.secret_args(identity) as (args, opts):
        proc = subprocess.Popen([age, "-d", *args], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                stderr=subprocess.PIPE, **opts)
    result = Decryption()
    failure: list[BaseException] = []

    def feed():
        sha = hashlib.sha256()
        try:
            with open(w.path, "rb") as f:
                f.seek(w.payload_offset)
                left = w.payload_size
                while left:
                    b = f.read(min(CHUNK, left))
                    if not b:
                        raise ArchiveError("archive truncated")
                    sha.update(b)
                    left -= len(b)
                    proc.stdin.write(b)
        except BrokenPipeError:
            pass
        except BaseException as e:
            failure.append(e)
        finally:
            try:
                proc.stdin.close()
            except OSError:
                pass
            result.payload_sha256 = sha.hexdigest()

    t = threading.Thread(target=feed, daemon=True)
    t.start()
    ok = False
    try:
        try:
            tar = tarfile.open(fileobj=proc.stdout, mode="r|", encoding="utf-8",
                               errors="surrogateescape")
            yield tar, result
        except tarfile.TarError as e:
            raise ArchiveError(_failure(w, proc, f"can't read the payload: {e}")) from None
        ok = True
    finally:
        if not ok:
            proc.kill()
        try:  # read whatever is left, so age and the feeder finish
            while proc.stdout.read(CHUNK):
                pass
        except (OSError, ValueError):
            pass
        t.join()
    if failure:
        raise failure[0]
    err = proc.stderr.read().decode(errors="replace").strip()
    code = proc.wait()
    result.payload_ok = result.payload_sha256 == w.info["payload"]["sha256"]
    if code != 0:
        raise ArchiveError(_failure(w, proc, f"age couldn't decrypt the payload: {err}", err))


def _failure(w: Wrapper, proc, fallback: str, err: str | None = None) -> str:
    """Why decryption failed: a damaged payload (checked by its SHA-256), or age's message."""
    if err is None:
        try:
            proc.wait(timeout=10)
        except subprocess.TimeoutExpired:
            proc.kill()
        err = proc.stderr.read().decode(errors="replace").strip()
    h = hashlib.sha256()
    with open(w.path, "rb") as f:
        f.seek(w.payload_offset)
        left = w.payload_size
        while left and (b := f.read(min(CHUNK, left))):
            h.update(b)
            left -= len(b)
    if h.hexdigest() != w.info["payload"]["sha256"]:
        return "the payload's SHA-256 doesn't match ARCHIVE-INFO.json: the archive is damaged"
    first = err.splitlines()[0] if err else ""
    if "no identity matched" in err:
        return "this key doesn't open the archive (age: no identity matched any of the recipients)"
    if agecli.wrong_passphrase(err):
        return "these words don't open the archive"
    return f"{fallback.split(':')[0]}: {first or fallback}"


def opens(w: Wrapper, words: agecli.Passphrase) -> bool:
    """Whether the words open the payload, from its first bytes."""
    with open(w.path, "rb") as f:
        f.seek(w.payload_offset)
        return agecli.opens(f.read(min(w.payload_size, 1024)), words)


def passphrase_name(info: dict) -> str | None:
    """The name of the passphrase that opens this archive, or None if keys do."""
    for k in info.get("keys", []):
        if k.get("scheme") == passphrase.SCHEME:
            return k.get("identifier", "")
    return None


# Events from reading a payload tar, in archive order.

@dataclass
class Event:
    kind: str  # info, dir, symlink, file, skipped, manifest, sums, other
    name: str  # member name
    path: str | None = None  # under data/: the relative path
    member: tarfile.TarInfo | None = None
    data: bytes | None = None  # control files
    fileobj: object = None  # file contents (read it before the next event)


CONTROL = {"BACKUP-INFO.json": "info", "SKIPPED.txt": "skipped", "MANIFEST.jsonl": "manifest",
           "SHA256SUMS": "sums"}


def events(tar: tarfile.TarFile) -> Iterator[Event]:
    for m in tar:
        name = m.name
        if name in CONTROL and m.isreg():
            yield Event(CONTROL[name], name, member=m, data=tar.extractfile(m).read())
        elif name.startswith("data/") and len(name) > 5:
            path = name[5:].rstrip("/") if m.isdir() else name[5:]
            try:
                manifest.check_path(path)
            except ValueError as e:
                raise ArchiveError(str(e)) from None
            if m.isdir():
                yield Event("dir", name, path, m)
            elif m.issym():
                yield Event("symlink", name, path, m)
            elif m.isreg():
                yield Event("file", name, path, m, fileobj=tar.extractfile(m))
            else:
                yield Event("other", name, path, m)
        else:
            yield Event("other", name, member=m)


def parse_manifest(data: bytes) -> tuple[dict, dict[str, dict]]:
    try:
        return manifest.parse(data)
    except (ValueError, KeyError) as e:
        raise ArchiveError(f"MANIFEST.jsonl can't be read: {e}") from None


def hash_stream(f, sink=None) -> tuple[str, int]:
    h, n = hashlib.sha256(), 0
    while b := f.read(CHUNK):
        h.update(b)
        n += len(b)
        if sink:
            sink(b)
    return h.hexdigest(), n
