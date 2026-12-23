import hashlib

import pytest

from conftest import VECTORS, keygen_available
from wct import bech32, keyspec

FROZEN_VECTORS_SHA256 = "23ab987c5f8eb53ff2660f251556ebfa5ef0f0d4bdb485530936a329947f62fb"


def test_vectors_file_is_frozen():
    assert hashlib.sha256(VECTORS.read_bytes()).hexdigest() == FROZEN_VECTORS_SHA256


def test_constants():
    assert len(keyspec.DOMAIN.encode()) == 52
    assert len(keyspec.WORDLIST) == 2048 and keyspec.WORDLIST[0] == "abandon"


def test_vector_inputs(vectors):
    """Canonical password and salt, without the slow part."""
    for v in vectors:
        assert keyspec.password_for(v["secret"], v["mode"]) == v["password"]
        assert keyspec.password_for(v["secret"], v["mode"]).encode().hex() == v["password_hex"]
        assert keyspec.salt_for(v["id"]).hex() == v["salt_hex"]


@pytest.mark.slow
def test_vectors(vectors):
    for i, v in enumerate(vectors):
        d = keyspec.derive(v["secret"], v["id"], v["mode"])
        assert d.seed.hex() == v["seed_hex"], i
        assert d.identity == v["identity"], i
        assert keyspec.fingerprint(v["recipient"]) == v["fingerprint"], i


@pytest.mark.skipif(not keygen_available(), reason="no age-keygen 1.3+ (wct install-age, or set WCT_AGE_KEYGEN)")
def test_recipients_with_age(vectors):
    from wct import agecli
    for v in vectors[:2] + vectors[6:8]:
        assert agecli.recipient_of(v["identity"]) == v["recipient"]


def test_words_canonical():
    w = "abandon " * 7 + "about"
    assert keyspec.canonical_words(w.upper().replace(" ", "-")) == w
    assert keyspec.canonical_words("  aban, ABOU; " + "abandon " * 6 + "zoo!!") == \
        "abandon about " + "abandon " * 6 + "zoo"
    with pytest.raises(keyspec.WordError, match="at least 8"):
        keyspec.canonical_words("abandon " * 7)
    with pytest.raises(keyspec.WordError, match="abc"):
        keyspec.canonical_words("abc " + "abandon " * 8)  # too short to be a prefix
    with pytest.raises(keyspec.WordError, match="abandonx"):
        keyspec.canonical_words("abandonx " + "abandon " * 8)
    # digits are separators, so this is fine:
    assert keyspec.canonical_words("abandon1about2" + "zoo3" * 6).split()[:2] == ["abandon", "about"]


def test_passphrase_rules():
    with pytest.raises(keyspec.PassphraseError, match="19 characters"):
        keyspec.canonical_passphrase("nineteen characters")
    assert keyspec.canonical_passphrase("exactly twenty chars") == "exactly twenty chars"
    assert keyspec.canonical_passphrase("  exactly \t twenty \u3000 chars \n") == "exactly twenty chars"
    with pytest.raises(keyspec.PassphraseError, match="19 characters"):
        keyspec.canonical_passphrase("nineteen    chars ok!!")
    # NFKD: ten é (NFC) are twenty code points
    assert len(keyspec.canonical_passphrase("\u00e9" * 10)) == 20
    # U+0085 and U+200B are not whitespace in this spec
    assert keyspec.canonical_passphrase("a\u0085b" + "x" * 18) == "a\u0085b" + "x" * 18


def test_modes_agree_on_canonical_words():
    w = " ".join(keyspec.WORDLIST[:8])
    assert keyspec.password_for(w, "words") == keyspec.password_for(w, "passphrase")
    with pytest.raises(ValueError):
        keyspec.password_for(w, "other")


def test_identifier():
    assert keyspec.canonical_identifier("  Alice@Example.COM \n") == "alice@example.com"
    assert keyspec.canonical_identifier("\u3000\xa0ID X\u2028") == "id x"  # any WS is trimmed
    assert keyspec.canonical_identifier("a  b-c") == "a  b-c"
    ascii = "".join(map(chr, range(0x20, 0x7F)))
    assert keyspec.canonical_identifier("x" + ascii) == "x" + ascii.replace(
        "ABCDEFGHIJKLMNOPQRSTUVWXYZ", "abcdefghijklmnopqrstuvwxyz")
    assert keyspec.canonical_identifier(" \t ") == ""
    for bad in ["ü", "e\u0301", "ＩＤ", "ΟΔΟΣ", "a\tb", "a\xa0b", "a\x85", "a\x7f", "x\U0001F600"]:
        with pytest.raises(keyspec.IdentifierError):
            keyspec.canonical_identifier(bad)
    with pytest.raises(keyspec.IdentifierError, match=r'plain ASCII.*"é" \(U\+00E9\) is not'):
        keyspec.canonical_identifier("café")
    with pytest.raises(keyspec.InputError):
        keyspec.derive(" ".join(keyspec.WORDLIST[:8]), " \t ", iterations=1, memory_kib=8)


def test_bech32_roundtrip_and_errors():
    seed = bytes(range(32))
    s = keyspec.encode_identity(seed)
    assert s.startswith("AGE-SECRET-KEY-PQ-1")
    assert bech32.decode(s) == ("age-secret-key-pq-", seed)
    bad = s[:-1] + ("Q" if s[-1] != "Q" else "P")
    with pytest.raises(ValueError):
        bech32.decode(bad)
    with pytest.raises(ValueError):
        bech32.decode(s[:-3] + s[-3:].lower())


def test_fingerprint():
    assert keyspec.fingerprint("age1pq1" + "q" * 50 + "acde2345") == "acde-2345"
    for bad in ("age1qqqqqqqqqq", "age1pq1short", "AGE1PQ1" + "q" * 20):
        with pytest.raises(ValueError):
            keyspec.fingerprint(bad)


def test_generate():
    for n in (8, 12, 24):
        words = keyspec.generate_words(n)
        assert len(words) == n and all(w in keyspec.WORDLIST for w in words)
        assert keyspec.canonical_words(" ".join(words)) == " ".join(words)
    seen = {w for _ in range(500) for w in keyspec.generate_words(8)}
    assert len(seen) > 1500  # 4000 draws from 2048 cover about 86%


def test_repr_hides_secrets():
    d = keyspec.derive(" ".join(keyspec.WORDLIST[:8]), "x", iterations=1, memory_kib=8)
    assert "AGE-SECRET" not in repr(d) and d.identity not in str(d)
