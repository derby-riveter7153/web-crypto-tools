"""Key derivation, scheme v1 (spec/key.md, frozen).

Secret (BIP-39 words or a passphrase) + identifier -> AGE-SECRET-KEY-PQ-1...
Must reproduce every vector in vectors/key.json. Every constant here changes the derived
key: changing any of them is a new scheme version, never an edit to v1.
"""

from __future__ import annotations

import hashlib
import re
import secrets
import unicodedata
from dataclasses import dataclass
from importlib import resources

from nacl import pwhash

from . import bech32

DOMAIN = "web-crypto-tools age-pq v1 argon2id m=262144 t=3 p=1"
MIN_WORDS = 8
MIN_PASSPHRASE_CHARS = 20
BITS_PER_WORD = 11
ARGON2_MEMORY_KIB = 262144  # 256 MiB
ARGON2_ITERATIONS = 3  # parallelism 1, version 0x13: libsodium's only choices
SEED_BYTES = 32
HRP = "age-secret-key-pq-"
MODES = ("words", "passphrase")

WORDLIST_SHA256 = "2f5eed53a4727b4bf8880d8f3f199efc90e58503646d9ff8eff3a2ed3b24dbda"


def _load_wordlist() -> list[str]:
    raw = resources.files("wct").joinpath("data/bip39-english.txt").read_bytes()
    if hashlib.sha256(raw).hexdigest() != WORDLIST_SHA256:
        raise RuntimeError("bip39-english.txt is not the official BIP-39 English list")
    words = raw.decode("ascii").split()
    assert len(words) == 2048
    return words


WORDLIST = _load_wordlist()
_WORDS = frozenset(WORDLIST)
_BY_PREFIX = {w[:4]: w for w in WORDLIST}  # the first 4 letters are unique

# The whitespace set of spec/key.md (the same as JavaScript's \s), spelled out so that
# Python's idea of whitespace (which includes U+0085 and others) doesn't leak in.
_WS = "[\t\n\v\f\r \u00a0\u1680\u2000-\u200a\u2028\u2029\u202f\u205f\u3000\ufeff]+"
_TRIM = re.compile(f"^{_WS}|{_WS}$")
_RUNS = re.compile(_WS)


class InputError(ValueError):
    """Input that can't be turned into a password or identifier."""


class WordError(InputError):
    pass


class PassphraseError(InputError):
    pass


class IdentifierError(InputError):
    pass


def _lower_each(s: str) -> str:
    # Each code point on its own: default full mapping, no final-sigma or locale rules.
    return "".join(c.lower() for c in s)


def parse_words(text: str) -> tuple[list[str], list[str]]:
    """Free-form input to BIP-39 words. Returns (words, tokens that are not words)."""
    s = _lower_each(unicodedata.normalize("NFKD", text))
    tokens: list[str] = []
    cur = ""
    for c in s:
        if unicodedata.category(c)[0] in "LM":  # letters and combining marks make words
            cur += c
        elif cur:
            tokens.append(cur)
            cur = ""
    if cur:
        tokens.append(cur)
    words, errors = [], []
    for t in tokens:
        w = t if t in _WORDS else None
        if w is None and len(t) >= 4:
            cand = _BY_PREFIX.get(t[:4])
            if cand and cand.startswith(t):
                w = cand
        (words if w else errors).append(w or t)
    return words, errors


def canonical_words(text: str) -> str:
    words, errors = parse_words(text)
    if errors:
        raise WordError("not BIP-39 words: " + ", ".join(errors))
    if len(words) < MIN_WORDS:
        raise WordError(f"{len(words)} words; at least {MIN_WORDS} are needed")
    return " ".join(words)


def canonical_passphrase(text: str) -> str:
    p = _RUNS.sub(" ", _TRIM.sub("", unicodedata.normalize("NFKD", text)))
    if len(p) < MIN_PASSPHRASE_CHARS:  # len() counts code points
        raise PassphraseError(f"{len(p)} characters; at least {MIN_PASSPHRASE_CHARS} are needed")
    return p


def password_for(secret: str, mode: str = "words") -> str:
    if mode == "words":
        return canonical_words(secret)
    if mode == "passphrase":
        return canonical_passphrase(secret)
    raise ValueError(f"unknown input mode: {mode}")


def canonical_identifier(identifier: str) -> str:
    """Surrounding whitespace removed, then printable ASCII only (U+0020 to U+007E), with A-Z
    lowercased. No Unicode tables are involved. Raises IdentifierError for any other character;
    an empty result is returned as ''."""
    s = _TRIM.sub("", identifier)
    for c in s:
        if not " " <= c <= "~":
            u = f"U+{ord(c):04X}"
            shown = f'"{c}" ({u})' if unicodedata.category(c)[0] in "LNPS" else u
            raise IdentifierError("the identifier must be plain ASCII (letters, digits, "
                                  f"punctuation, spaces); {shown} is not")
    return "".join(chr(ord(c) + 32) if "A" <= c <= "Z" else c for c in s)


def salt_for(identifier: str) -> bytes:
    ident = canonical_identifier(identifier)
    return hashlib.sha256(DOMAIN.encode("ascii") + ident.encode("ascii")).digest()[:16]


def encode_identity(seed: bytes) -> str:
    if len(seed) != SEED_BYTES:
        raise ValueError("seed must be 32 bytes")
    return bech32.encode(HRP, seed).upper()


def fingerprint(recipient: str) -> str:
    """The last 8 characters of an age1pq1... public key, as two groups of 4."""
    if not re.fullmatch(r"age1pq1[02-9ac-hj-np-z]{8,}", recipient):
        raise ValueError("not an age1pq1… public key")
    t = recipient[-8:]
    return f"{t[:4]}-{t[4:]}"


def generate_words(count: int = MIN_WORDS) -> list[str]:
    """Uniformly random words: 2048 divides 65536, so masking 16 random bits is unbiased."""
    return [WORDLIST[int.from_bytes(secrets.token_bytes(2), "big") & 0x7FF] for _ in range(count)]


@dataclass(frozen=True, repr=False)
class Derived:
    password: str
    salt: bytes
    seed: bytes
    identity: str

    def __repr__(self) -> str:  # never show the secret parts by accident
        return "Derived(<secret>)"


def derive(secret: str, identifier: str, mode: str = "words", *,
           memory_kib: int = ARGON2_MEMORY_KIB, iterations: int = ARGON2_ITERATIONS) -> Derived:
    password = password_for(secret, mode)
    if not canonical_identifier(identifier):
        raise InputError("identifier is empty")
    salt = salt_for(identifier)
    seed = pwhash.argon2id.kdf(
        SEED_BYTES, password.encode("utf-8"), salt,
        opslimit=iterations, memlimit=memory_kib * 1024,
    )
    return Derived(password, salt, seed, encode_identity(seed))
