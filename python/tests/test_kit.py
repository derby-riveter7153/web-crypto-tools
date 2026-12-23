from __future__ import annotations

import hashlib
import json
import re
import unicodedata

import pytest

from conftest import ROOT
from wct import kit

KV = json.loads((ROOT / "vectors" / "kit.json").read_text())
KEYS = json.loads((ROOT / "vectors" / "key.json").read_text())["vectors"]


def test_frozen_copy_is_the_newest():
    docs = ROOT / "docs"
    newest = max((d for d in docs.iterdir() if d.is_dir() and d.name[1:].isdigit() and d.name[0] == "v"),
                 key=lambda d: int(d.name[1:]))
    assert kit.FROZEN == {"url": f"{kit.PAGE}{newest.name}/",
                          "sums": hashlib.sha256((newest / "SHA256SUMS").read_bytes()).hexdigest()}
    assert KV["frozen"] == kit.FROZEN


@pytest.mark.parametrize("v", KV["kits"], ids=lambda v: v["kit"]["title"])
def test_vectors(v):
    """The same kit and text as src/kit.js."""
    k = kit.make_kit(v["input"])
    assert k == v["kit"]
    assert kit.kit_text(k, KV["frozen"]) == v["text"]
    assert kit.kit_text(k) == v["text_unfrozen"]


def test_checks():
    pk = KEYS[0]["recipient"]
    assert kit.check_recipient(f"  {pk[:900].upper()}\n {pk[900:]}\n") == pk
    with pytest.raises(kit.KitError, match="classic"):
        kit.check_recipient("age1ql3z7hjy54pw3hyww5ayyfg7zqgvc7w3j2elw8zmrj2kg5sfn9aqmcac8p")
    with pytest.raises(kit.KitError, match="checksum"):
        kit.check_recipient(pk[:-1] + ("c" if pk[-1] == "a" else "a"))
    with pytest.raises(kit.KitError, match="private key.*nobody else"):
        kit.check_recipient(KEYS[0]["identity"])
    for labelled in [f"public key:  {pk}", f"Public key: {pk}\n", f"# public key: {pk}", f"{pk} (alice)"]:
        assert kit.check_recipient(labelled) == pk
    with pytest.raises(kit.KitError, match="this starts “alice@exampl…”"):
        kit.check_recipient("alice@example.com")
    fp = KEYS[0]["fingerprint"]
    for bad, match in [({"keys": []}, "at least one"),
                       ({"keys": [{"id": " ", "mode": "words", "fingerprint": fp}]}, "identifier"),
                       ({"keys": [{"id": "a", "mode": "pin", "fingerprint": fp}]}, "choose"),
                       ({"keys": [{"id": "a", "mode": "words"}]}, "fingerprint"),
                       ({"keys": [{"id": "a", "mode": "words", "fingerprint": fp}, {"id": "b", "mode": "words", "fingerprint": "x"}]}, "^Key 2: "),
                       ({"keys": [{"id": "a", "mode": "words", "fingerprint": fp}], "set": "909c-d4d", "k": 2, "n": 3}, "8 hex"),
                       ({"keys": [{"id": "a", "mode": "words", "fingerprint": fp}], "set": "909c-d4dc", "k": 4, "n": 3}, "k of n"),
                       ({"keys": [{"id": "a", "mode": "words", "fingerprint": fp}], "set": "909c-d4dc", "k": "x", "n": 3}, "k of n")]:
        with pytest.raises(kit.KitError, match=match):
            kit.make_kit(bad)


def _bech32(hrp: str, data: bytes) -> str:
    """Bech32, written here from BIP-173 rather than taken from wct."""
    def polymod(values):
        chk = 1
        for v in values:
            top, chk = chk >> 25, (chk & 0x1FFFFFF) << 5 ^ v
            for i, g in enumerate((0x3B6A57B2, 0x26508E6D, 0x1EA119FA, 0x3D4233DD, 0x2A1462B3)):
                chk ^= g if top >> i & 1 else 0
        return chk
    bits = "".join(f"{b:08b}" for b in data)
    bits += "0" * (-len(bits) % 5)
    five = [int(bits[i:i + 5], 2) for i in range(0, len(bits), 5)]
    head = [ord(c) >> 5 for c in hrp] + [0] + [ord(c) & 31 for c in hrp]
    chk = polymod(head + five + [0] * 6) ^ 1
    five += [chk >> 5 * (5 - i) & 31 for i in range(6)]
    return hrp + "1" + "".join("qpzry9x8gf2tvdw0s3jn54khce6mua7l"[v] for v in five)


def test_if_the_tools_are_gone():
    """The key, made by following only the kit's printed steps, with none of wct's code: first
    its example, every intermediate value, then other vectors typed carelessly."""
    from nacl.bindings import crypto_pwhash_ALG_ARGON2ID13, crypto_pwhash_alg
    text = kit.kit_text(kit.make_kit(KV["kits"][0]["input"]))
    steps = text.split("If the tools are gone\n")[1]
    flat = " ".join(steps.split())
    domain, *_ = [line.strip() for line in steps.splitlines() if line.startswith("    ")]
    example = dict(line.split(None, 1) for line in steps.split("(not your key):")[1].split("\n") if line.strip())
    n, digits = map(int, re.search(r"the first (\d+) bytes \((\d+) hex digits\) of the SHA-256", flat).groups())
    kib, passes, lanes, size = map(int, re.search(
        r"memory (\d+) KiB, (\d+) passes, (\d+) lane, (\d+) bytes out", flat).groups())
    prefix = re.search(r"with prefix (\S+) and no version number", flat).group(1)
    assert digits == 2 * n and lanes == 1 and "Argon2id, version 0x13" in flat  # what ARGON2ID13 is
    listed = (ROOT / "test" / "bip39-english.txt").read_text().split()

    def make(secret, ident, mode):
        if mode == "words":
            password = " ".join(next(w for w in listed if w[:4] == t[:4]) for t in secret.lower().split())
        else:
            password = " ".join(unicodedata.normalize("NFKD", secret).split())
        ident = ident.strip().lower()
        salt = hashlib.sha256((domain + ident).encode()).digest()[:n]
        seed = crypto_pwhash_alg(size, password.encode(), salt, passes, kib * 1024, crypto_pwhash_ALG_ARGON2ID13)
        return password, salt.hex(), seed.hex(), _bech32(prefix, seed).upper()

    alice = KEYS[0]
    password, salt, seed, key = make(example["password"], example["identifier"], "words")
    assert (password, salt, seed) == (example["password"], example["salt"], example["seed"])
    assert key == alice["identity"] and example["fingerprint"] == alice["fingerprint"]
    short = " ".join(w[:4].upper() for w in example["password"].split())
    assert make(short, " Alice@Example.com ", "words")[3] == alice["identity"]
    phrase = next(v for v in KEYS if v["mode"] == "passphrase")
    assert make(phrase["secret"], phrase["id"], "passphrase")[3] == phrase["identity"]
