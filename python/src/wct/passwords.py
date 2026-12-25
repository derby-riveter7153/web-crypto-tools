"""wct passwords: back up the Passwords app's export, encrypted, without the plain CSV ever
reaching a disk.

1. Make a scratch area in RAM: on macOS a RAM disk (hdiutil), on Linux a private folder in
   /dev/shm. Nothing written there reaches a disk, and Spotlight doesn't index it.
2. Ask the user to export their passwords into it (Passwords: File > Export All Passwords).
3. Rename the export <date>_<user>_passwords.csv.
4. Encrypt it with age to the source's keys and/or --recipient public keys (no secret needed),
   and optionally (--verify) decrypt it again and compare. For a source that uses a passphrase,
   the words are asked for first, and the result is always checked.
5. Move <date>_<user>_passwords.csv.age to --out-dir.
6. Delete the scratch area, always: on success, on failure and on Ctrl-C.
"""
from __future__ import annotations

import csv
import getpass
import hashlib
import io
import os
import plistlib
import re
import secrets
import shutil
import subprocess
import sys
import tempfile
from contextlib import contextmanager
from datetime import datetime
from pathlib import Path
from typing import Iterator

from . import agecli, catalog, keyspec, kit
from .cli_archive import Fail, identity_for, info, secret_for

RAM_MB = 64  # room for the export, its encrypted copy and the decrypted check


def _run(*args: str) -> str:
    p = subprocess.run(args, capture_output=True, text=True)
    if p.returncode:
        raise Fail(f"{args[0]} failed: {(p.stderr or p.stdout).strip()}")
    return p.stdout


@contextmanager
def mac_ram_disk(size_mb: int = RAM_MB) -> Iterator[Path]:
    """A RAM disk, mounted under /Volumes; ejected (and its memory freed) on the way out."""
    dev = _run("hdiutil", "attach", "-nomount", f"ram://{size_mb * 2048}").strip().split()[0]
    try:
        name = f"wct-passwords-{secrets.token_hex(3)}"
        _run("diskutil", "erasevolume", "HFS+", name, dev)
        mount = plistlib.loads(_run("diskutil", "info", "-plist", dev).encode()).get("MountPoint")
        if not mount:
            raise Fail(f"the RAM disk {dev} didn't mount")
        root = Path(mount)
        (root / ".metadata_never_index").touch()  # keep Spotlight out
        yield root
    finally:
        subprocess.run(["hdiutil", "detach", dev, "-force"], capture_output=True)


@contextmanager
def shm_dir() -> Iterator[Path]:
    """A private folder in /dev/shm (RAM on Linux); removed on the way out."""
    root = Path(tempfile.mkdtemp(prefix="wct-passwords-", dir="/dev/shm"))
    try:
        yield root
    finally:
        shutil.rmtree(root, ignore_errors=True)


def ram_scratch():
    if sys.platform == "darwin":
        return mac_ram_disk()
    if sys.platform.startswith("linux") and os.path.isdir("/dev/shm"):
        return shm_dir()
    raise Fail("no RAM scratch area on this system (macOS or Linux with /dev/shm only)", 2)


_USER = re.compile(r"[A-Za-z0-9._-]+")


def out_name(user: str, when: datetime) -> str:
    return f"{when.strftime('%Y-%m-%d')}_{user}_passwords.csv"


def recipients_for(a) -> list[str] | agecli.Passphrase:
    """The public keys to encrypt to: --recipient, and the source's keys (-s, or the only source
    when no --recipient is given). For a source that uses a passphrase: its words, asked for."""
    extra = [kit.check_recipient(r) for r in a.recipient or []]
    keys = []
    if a.source or not extra:
        cfg = catalog.resolve(a.source).load()
        if cfg.get("passphrase"):
            if extra:
                raise Fail("source {label} uses a passphrase, which age can't combine with --recipient".format(**cfg), 2)
            return secret_for(cfg)
        keys = [k["public_key"] for k in cfg["keys"] if k.get("public_key")]
    keys += extra
    keys = list(dict.fromkeys(keys))
    if not keys:
        raise Fail("no public keys to encrypt to: give -s LABEL or --recipient age1pq1…", 2)
    return keys


def count_entries(data: bytes) -> int | None:
    """Rows in the export, if it looks like the Passwords app's CSV (a Password column)."""
    try:
        rows = list(csv.reader(io.StringIO(data.decode("utf-8-sig"))))
    except (UnicodeDecodeError, csv.Error):
        return None
    if not rows or not any(h.strip().lower() == "password" for h in rows[0]):
        return None
    return len(rows) - 1


def wait_for_export(scratch: Path, ask=input) -> Path:
    """Wait until the user says the export is saved, and find it."""
    while True:
        answer = ask("Press Return once it is saved (or type q to cancel): ").strip().lower()
        if answer == "q":
            raise Fail("cancelled: nothing was kept", 1)
        found = [p for p in scratch.iterdir() if p.suffix.lower() == ".csv" and not p.name.startswith(".")]
        if len(found) == 1:
            return found[0]
        if not found:
            info(f"no .csv file in {scratch} yet")
        else:
            info(f"{len(found)} .csv files in {scratch}: delete all but the export")


def age_encrypt(src: Path, dest: Path, recipients: list[str] | agecli.Passphrase) -> None:
    age = agecli.age()
    agecli.check_version(age)
    if isinstance(recipients, agecli.Passphrase):
        with agecli.secret_args(recipients) as (opts, more), open(src, "rb") as f:
            p = subprocess.run([age, "-e", *opts, "-o", str(dest)], stdin=f, capture_output=True, **more)
        if p.returncode:
            raise Fail(f"age failed: {p.stderr.decode(errors='replace').strip()}")
        return
    args = [age, "-e", "-o", str(dest)]
    for r in recipients:
        args += ["-r", r]
    with open(src, "rb") as f:
        p = subprocess.run(args, stdin=f, capture_output=True)
    if p.returncode:
        raise Fail(f"age failed: {p.stderr.decode(errors='replace').strip()}")


def age_decrypt_sha256(src: Path, identity: agecli.Secret) -> str:
    """The SHA-256 of the decrypted file; the plaintext only passes through this process."""
    age = agecli.age()
    with agecli.secret_args(identity) as (args, opts):
        proc = subprocess.Popen([age, "-d", *args, str(src)], stdout=subprocess.PIPE,
                                stderr=subprocess.PIPE, **opts)
    sha = hashlib.sha256()
    for chunk in iter(lambda: proc.stdout.read(1 << 16), b""):
        sha.update(chunk)
    err = proc.stderr.read()
    if proc.wait():
        raise Fail(f"age couldn't decrypt the result: {err.decode(errors='replace').strip()}")
    return sha.hexdigest()


def move_into(src: Path, out_dir: Path) -> Path:
    """Copy across volumes under a temporary name, sync, rename into place, delete the source."""
    final = out_dir / src.name
    part = out_dir / f".{src.name}.partial"
    with open(src, "rb") as fi, open(part, "xb") as fo:
        shutil.copyfileobj(fi, fo)
        fo.flush()
        os.fsync(fo.fileno())
    if final.exists():
        part.unlink()
        raise Fail(f"{final} appeared meanwhile: nothing was overwritten")
    os.replace(part, final)
    src.unlink()
    return final


def cmd_passwords(a, scratch_factory=ram_scratch, ask=input, now=datetime.now) -> int:
    out_dir = Path(a.out_dir).expanduser()
    if not out_dir.is_dir():
        raise Fail(f"--out-dir {out_dir} isn't a folder", 2)
    user = a.user or getpass.getuser()
    if not _USER.fullmatch(user):
        raise Fail(f"the user name {user!r} can only have letters, digits, '.', '_' and '-'", 2)
    name = out_name(user, now())
    if (out_dir / f"{name}.age").exists():
        raise Fail(f"{out_dir / (name + '.age')} exists already: nothing was overwritten", 2)
    recipients = recipients_for(a)
    direct = isinstance(recipients, agecli.Passphrase)
    keys = None
    if a.verify and not direct:  # which passphrase keys can check the result
        cfg = catalog.resolve(a.source).load()
        keys = [k for k in cfg["keys"] if k.get("identifier") and k.get("public_key") in recipients]
        if not keys:
            raise Fail("--verify needs a source key made from a passphrase among the recipients", 2)

    with scratch_factory() as scratch:
        info(f"Scratch area in memory: {scratch}")
        info("Export your passwords and save the file in that folder:\n"
             "  Passwords app (macOS 15 and later): File > Export All Passwords…\n"
             "  Older macOS: System Settings > Passwords, the ••• menu, Export All Passwords…")
        if sys.platform == "darwin" and not a.no_open:
            subprocess.run(["open", str(scratch)], capture_output=True)
            subprocess.run(["open", "-a", "Passwords"], capture_output=True)
        export = wait_for_export(scratch, ask)
        plain = export.with_name(name)
        export.rename(plain)
        data = plain.read_bytes()
        n = count_entries(data)
        if n is None:
            info("warning: this doesn't look like a Passwords export (no Password column); encrypting it anyway")
        plain_sha = hashlib.sha256(data).hexdigest()
        del data
        enc = plain.with_name(f"{name}.age")
        age_encrypt(plain, enc, recipients)
        if keys or direct:
            identity = recipients if direct else identity_for(keys)
            if age_decrypt_sha256(enc, identity) != plain_sha:
                raise Fail("the encrypted file doesn't decrypt to the export: nothing was kept")
            info("✓ decrypts to the export")
        final = move_into(enc, out_dir)
    info("Scratch area deleted.")
    fps = ("with the passphrase " + catalog.resolve(a.source).load()["passphrase"]["name"] if direct
           else "to " + ", ".join(keyspec.fingerprint(r) for r in recipients))
    print(f"{final}")
    count = "an unknown number of entries" if n is None else f"{n} entr{'y' if n == 1 else 'ies'}"
    print(f"  {count}, encrypted {fps}")
    return 0


def register(sub) -> None:
    p = sub.add_parser("passwords", help="export the Passwords app into memory, encrypt it, save the .age file")
    p.add_argument("--out-dir", required=True, metavar="DIR", help="where <date>_<user>_passwords.csv.age goes")
    p.add_argument("-s", "--source", metavar="LABEL", help="encrypt to this source's keys (the default if there is one source)")
    p.add_argument("--recipient", action="append", metavar="AGE1PQ1…", help="a public key to encrypt to (repeatable)")
    p.add_argument("--user", help="the name in the file name (default: your login name)")
    p.add_argument("--verify", action="store_true", help="ask for the passphrase and check the result decrypts")
    p.add_argument("--no-open", action="store_true", help="don't open the folder and the Passwords app (macOS)")
    p.set_defaults(func=cmd_passwords)
