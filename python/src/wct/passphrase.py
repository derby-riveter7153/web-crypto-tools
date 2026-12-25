"""Stored passphrases (spec/archive.md section 5.6): a name, and a check value, never the words.

The check value is a small file that age encrypted with the words: a salted scrypt value in a
standard format. Whether words are right is asked of age itself: do they open it? A guess costs
the same against this file as against a backup.
"""
from __future__ import annotations

import hashlib
import re
from pathlib import Path

from . import agecli, catalog, keyspec

SCHEME = "age passphrase"  # in ARCHIVE-INFO.json, where a derived key has archive.KEY_SCHEME
NAME_RE = re.compile(r"[a-z0-9][a-z0-9@._+-]{0,63}")


class PassphraseError(ValueError):
    pass


def folder() -> Path:
    return catalog.home() / "passphrases"


def canonical_name(name: str) -> str:
    n = keyspec.canonical_identifier(name)
    if not NAME_RE.fullmatch(n):
        raise PassphraseError("a passphrase's name is letters, digits and @ . _ + -, starting with a "
                              "letter or digit (at most 64)")
    return n


def path(name: str) -> Path:
    return folder() / f"{canonical_name(name)}.age"


def exists(name: str) -> bool:
    return path(name).is_file()


def names() -> list[str]:
    d = folder()
    return sorted(p.name[:-4] for p in d.glob("*.age") if NAME_RE.fullmatch(p.name[:-4])) if d.is_dir() else []


def _contents(name: str) -> bytes:
    return f"web-crypto-tools passphrase check: {canonical_name(name)}\n".encode("ascii")


def from_typed(text: str) -> agecli.Passphrase:
    """The words as age gets them: canonical BIP-39 words, joined by single spaces."""
    return agecli.Passphrase(keyspec.canonical_words(text))


def add(name: str, words: agecli.Passphrase) -> str:
    """Store the check value, once it has been read back. Returns the canonical name."""
    name = canonical_name(name)
    if exists(name):
        raise PassphraseError(f"a passphrase named {name!r} is stored already")
    data = agecli.encrypt(_contents(name), words)
    if agecli.decrypt(data, words) != _contents(name):
        raise PassphraseError("the check value doesn't open again: nothing was stored")
    catalog.write_atomic(path(name), data)
    return name


def check(name: str, words: agecli.Passphrase) -> bool:
    """Whether these are the words stored under this name."""
    try:
        data = path(name).read_bytes()
    except FileNotFoundError:
        raise PassphraseError(f"no stored passphrase named {name!r}: wct passphrase add {name}") from None
    try:
        got = agecli.decrypt(data, words)
    except agecli.WrongPassphrase:
        return False
    if got != _contents(name):
        raise PassphraseError(f"{path(name)} isn't the check value for {name!r}")
    return True


def ident(name: str) -> str:
    """Which stored value this is: tells apart two passphrases that had the same name in turn."""
    try:
        return hashlib.sha256(path(name).read_bytes()).hexdigest()[:8]
    except FileNotFoundError:
        raise PassphraseError(f"no stored passphrase named {name!r}: wct passphrase add {name}") from None


def used_by(name: str) -> list[str]:
    return [s.label for s in catalog.sources() if (s.load().get("passphrase") or {}).get("name") == name]


def remove(name: str) -> None:
    ident(name)  # it must exist
    users = used_by(canonical_name(name))
    if users:
        raise PassphraseError(f"the passphrase {name!r} is used by: {', '.join(users)}")
    path(name).unlink()
