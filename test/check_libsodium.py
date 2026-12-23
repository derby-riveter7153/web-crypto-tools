"""Independent implementation of scheme v1 in Python, with Argon2id from libsodium.

Recomputes every vector in vectors/key.json from the secret (BIP-39 words or a passphrase)
and identifier, checking each intermediate value. It shows that a port built on libsodium
(as the Python tools will be) gives identical keys.

    pip install pynacl bech32
    python3 test/check_libsodium.py
"""
import hashlib
import json
import pathlib
import re
import sys
import unicodedata

import bech32
from nacl import pwhash

HERE = pathlib.Path(__file__).parent
DOMAIN = "web-crypto-tools age-pq v1 argon2id m=262144 t=3 p=1"
WORDS = (HERE / "bip39-english.txt").read_text().split()
BY_PREFIX = {w[:4]: w for w in WORDS}
MIN_WORDS = 8
MIN_PASSPHRASE = 20
WS = "[\t\n\v\f\r \u00a0\u1680\u2000-\u200a\u2028\u2029\u202f\u205f\u3000\ufeff]+"


def lower_each(s: str) -> str:
    return "".join(c.lower() for c in s)  # per code point: no final-sigma rule


def canonical_words(text: str) -> str:
    s = lower_each(unicodedata.normalize("NFKD", text))
    tokens, cur = [], ""
    for c in s + " ":
        if unicodedata.category(c)[0] in "LM":  # letters and marks make words
            cur += c
        elif cur:
            tokens.append(cur)
            cur = ""
    words = []
    for t in tokens:
        w = t if t in WORDS else BY_PREFIX.get(t[:4]) if len(t) >= 4 else None
        if w is None or not w.startswith(t):
            raise ValueError(f"not a BIP-39 word: {t!r}")
        words.append(w)
    if len(words) < MIN_WORDS:
        raise ValueError(f"{len(words)} words; at least {MIN_WORDS} are needed")
    return " ".join(words)


def canonical_passphrase(text: str) -> str:
    s = re.sub(f"^{WS}|{WS}$", "", unicodedata.normalize("NFKD", text))
    s = re.sub(WS, " ", s)
    if len(s) < MIN_PASSPHRASE:  # Python str length counts code points
        raise ValueError(f"{len(s)} characters; at least {MIN_PASSPHRASE} are needed")
    return s


def canonical_identifier(ident: str) -> str:
    s = re.sub(f"^{WS}|{WS}$", "", ident)
    if not re.fullmatch("[ -~]*", s):
        raise ValueError(f"identifier is not printable ASCII: {s!r}")
    return s.translate({c: c + 32 for c in range(ord("A"), ord("Z") + 1)})


def derive(secret: str, ident: str, mode: str):
    canon = canonical_words if mode == "words" else canonical_passphrase
    password = canon(secret).encode()
    salt = hashlib.sha256(DOMAIN.encode() + canonical_identifier(ident).encode()).digest()[:16]
    seed = pwhash.argon2id.kdf(32, password, salt, opslimit=3, memlimit=262144 * 1024)
    identity = bech32.bech32_encode("age-secret-key-pq-", bech32.convertbits(seed, 8, 5)).upper()
    return password, salt, seed, identity


def main() -> int:
    vectors = json.loads((HERE.parent / "vectors" / "key.json").read_text())["vectors"]
    failed = 0
    for v in vectors:
        password, salt, seed, identity = derive(v["secret"], v["id"], v["mode"])
        got = (password.hex(), salt.hex(), seed.hex(), identity)
        want = (v["password_hex"], v["salt_hex"], v["seed_hex"], v["identity"])
        ok = got == want
        failed += not ok
        print(f"{'ok  ' if ok else 'FAIL'}  {v['mode']:10}  {v['secret'][:30]!r} / {v['id']!r}")
        if not ok:
            for name, g, w in zip(("password", "salt", "seed", "identity"), got, want):
                if g != w:
                    print(f"      {name}: got {g}\n      {' ' * len(name)}  want {w}")
    print(f"\n{failed} failed" if failed else "\nall passed")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
