"""Secret sharing compatible with gfshare (spec/shares.md).

Shamir per byte in GF(2^8) with polynomial 0x11d, the secret as the constant term; share x
holds f(x). Share files are gfshare's: raw bytes named <stem>.<NNN>. Share sheets add a set
ID, threshold, per-share check value and the key fingerprint, outside the share bytes.
"""

from __future__ import annotations

import hashlib
import itertools
import math
import re
import secrets
from dataclasses import dataclass, field
from pathlib import Path

from . import keyspec

# GF(2^8) with x^8 + x^4 + x^3 + x^2 + 1, generator 2 (as libgfshare's tables)
_EXP = [0] * 510
_LOG = [0] * 256
_v = 1
for _i in range(255):
    _EXP[_i] = _v
    _LOG[_v] = _i
    _v <<= 1
    if _v & 0x100:
        _v ^= 0x11D
for _i in range(255, 510):
    _EXP[_i] = _EXP[_i - 255]


def gf_mul(a: int, b: int) -> int:
    return 0 if a == 0 or b == 0 else _EXP[_LOG[a] + _LOG[b]]


def gf_div(a: int, b: int) -> int:
    if b == 0:
        raise ZeroDivisionError
    return 0 if a == 0 else _EXP[(_LOG[a] - _LOG[b]) % 255]


BLOCK = 64
MAX_SHARES = 255
DEFAULT_K, DEFAULT_N = 3, 5
# "direct": BIP-39 words used as an age passphrase as they are, with no key derived from them.
STEMS = {"words": "words.txt", "passphrase": "passphrase.txt", "direct": "words.txt"}
MODE_NAMES = {"words": "BIP-39 words", "passphrase": "passphrase", "direct": "age passphrase"}


class ShareError(ValueError):
    pass


def password_for(secret: str, mode: str) -> str:
    return keyspec.password_for(secret, "words" if mode == "direct" else mode)


# --- the secret file (section 2) ---

def secret_file(password: str) -> bytes:
    """Canonical password -> S, spaces, line feed; a multiple of 64 bytes."""
    s = password.encode("utf-8")
    if b"\n" in s or s.endswith(b" ") or not s:
        raise ShareError("the secret must be one line, not ending in a space")
    pad = -(len(s) + 1) % BLOCK
    return s + b" " * pad + b"\n"


def read_secret_file(data: bytes) -> str:
    if data.endswith(b"\n"):
        data = data[:-1]
    try:
        return data.rstrip(b" ").decode("utf-8")
    except UnicodeDecodeError:
        raise ShareError("the combined secret is not text: wrong or mixed shares") from None


# --- splitting and combining (sections 3 and 6) ---

def random_share_numbers(n: int) -> list[int]:
    """n distinct numbers in 1..255, uniformly at random, in increasing order."""
    return sorted(secrets.SystemRandom().sample(range(1, 256), n))


def split(data: bytes, k: int, xs: list[int],
          coefficients: list[bytes] | None = None) -> dict[int, bytes]:
    """Share bytes for each x. coefficients[j-1] holds, per byte, the coefficient of x^j."""
    if not 2 <= k <= len(xs) <= MAX_SHARES:
        raise ShareError("need 2 ≤ threshold ≤ shares ≤ 255")
    if len(set(xs)) != len(xs) or not all(1 <= x <= 255 for x in xs):
        raise ShareError("share numbers must be distinct, from 1 to 255")
    if coefficients is None:
        coefficients = [secrets.token_bytes(len(data)) for _ in range(k - 1)]
    if len(coefficients) != k - 1 or any(len(c) != len(data) for c in coefficients):
        raise ShareError("need k − 1 coefficient strings as long as the secret")
    polys = [data] + list(coefficients)  # polys[j] = coefficients of x^j
    out = {}
    for x in xs:
        y = bytearray(len(data))
        for i in range(len(data)):
            acc = 0
            for c in reversed(polys):  # Horner, highest degree first
                acc = gf_mul(acc, x) ^ c[i]
            y[i] = acc
        out[x] = bytes(y)
    return out


def combine(shares: dict[int, bytes]) -> bytes:
    """Lagrange interpolation at 0, per byte. Uses every share given."""
    if len(shares) < 2:
        raise ShareError("need at least 2 shares")
    lengths = {len(v) for v in shares.values()}
    if len(lengths) != 1:
        raise ShareError("shares differ in length: they are not from the same split")
    out = bytearray(lengths.pop())
    for xi, yi in shares.items():
        li = 1
        for xj in shares:
            if xj != xi:
                li = gf_mul(li, gf_div(xj, xj ^ xi))
        for i, b in enumerate(yi):
            out[i] ^= gf_mul(b, li)
    return bytes(out)


# --- share sheets (section 5) ---

def check_value(x: int, data: bytes) -> str:
    h = hashlib.sha256(bytes([x]) + data).hexdigest()[:8]
    return f"{h[:4]}-{h[4:]}"


def new_set_id() -> str:
    h = secrets.token_hex(4)
    return f"{h[:4]}-{h[4:]}"


@dataclass
class Share:
    number: int
    data: bytes
    threshold: int | None = None  # None: a gfshare file, threshold unknown
    count: int | None = None
    set_id: str | None = None
    label: str = ""
    mode: str | None = None
    identifiers: list[str] = field(default_factory=list)
    fingerprint: str | None = None
    check: str | None = None  # as read from a sheet
    source: str = ""

    @property
    def name(self) -> str:
        return f"share {self.number:03d}" + (f" ({self.source})" if self.source else "")


_W = 18  # label column


def format_sheet(sh: Share) -> str:
    lines = [f"--- BEGIN GFSHARE SHARE {file_name(sh)} ---",
             f"Share {sh.number:03d} · any {sh.threshold} of {sh.count}",
             f"{'Set:':<{_W}}{sh.set_id}"]
    if sh.label:
        lines.append(f"{'Label:':<{_W}}{sh.label}")
    lines.append(f"{'Secret:':<{_W}}{MODE_NAMES[sh.mode or 'words']}")
    for ident in sh.identifiers:
        lines.append(f"{'Identifier:':<{_W}}{ident}")
    if sh.fingerprint:
        lines.append(f"{'Key fingerprint:':<{_W}}{sh.fingerprint}")
    lines.append("Data:")
    hx = sh.data.hex()
    groups = [hx[i:i + 4] for i in range(0, len(hx), 4)]
    for i in range(0, len(groups), 8):
        lines.append("  " + " ".join(groups[i:i + 8]))
    lines.append(f"{'Check:':<{_W}}{check_value(sh.number, sh.data)}")
    lines.append(f"--- END GFSHARE SHARE {file_name(sh)} ---")
    return "\n".join(lines) + "\n"


PAGE = "derby-riveter7153.github.io/web-crypto-tools"


def recovery_note(sh: Share) -> str:
    """Instructions printed under a sheet: recover with stock tools (xxd, shasum, gfcombine).

    The commands are this sheet's own: its file name, its share number as a byte, and the
    check value to expect. Combining stops reading a sheet at its Check line, so the note can
    be pasted along with it."""
    stem = STEMS[sh.mode or "words"]
    f = file_name(sh)
    k = sh.threshold
    more = k - 1
    what = "the passphrase" if sh.mode == "passphrase" else "the BIP-39 words"
    ident = "an identifier above" if sh.identifiers else "its identifier"
    if sh.mode == "direct":
        last = ["5. The words open the files as they are. For a file ending .age, run",
                "     age -d -o FILE FILE.age",
                "   and type them when it asks: lowercase, in full, one space between.",
                "   The recovery kit says how to open backup archives. The web page",
                "   takes these sheets, and gives the words:",
                f"   {PAGE}/recover.html"]
    else:
        last = [f"5. Make the key from the secret and {ident}, with",
                "   `wct key` or the web page:",
                f"   {PAGE}/recover.html",
                *([f"   Its fingerprint must be {sh.fingerprint}."] if sh.fingerprint else [])]
    lines = [
        "Recovering with gfshare instead of the web page",
        "(gfcombine: on Debian/Ubuntu, apt install gfshare; xxd and shasum come",
        "with macOS)",
        "",
        "Each sheet becomes the gfshare file named on its BEGIN line; for",
        f"this sheet, {f}.",
        "",
        "1. Type in this sheet. In Terminal, in a new empty folder, run",
        f"     xxd -r -p > {f}",
        "   then type the Data lines (spaces and line breaks don't matter),",
        "   press Return, then Ctrl-D.",
        f"2. Check the typing. This must print {check_value(sh.number, sh.data).replace('-', '')} "
        "(the Check line,",
        "   without the dash):",
        f"     (printf '\\{sh.number:03o}'; cat {f}) | shasum -a 256 | cut -c1-8",
        "   If it doesn't, go back to step 1.",
        f"3. Do steps 1 and 2 for {more} more sheet{'s' if more > 1 else ''}, any {k} in all, "
        "in the",
        "   same folder, using the commands printed on each. Then run",
        f"     gfcombine -o {stem} {stem}.*",
        f"4. The first line of {stem} is the secret ({what}); the",
        "   spaces after it are padding.",
        *last,
        "",
        *(["gfcombine checks nothing itself: step 2 and the fingerprint are the",
           "checks."] if sh.fingerprint else ["gfcombine checks nothing itself: step 2 is the check."]),
    ]
    return "\n".join(lines) + "\n"


def file_name(sh: Share) -> str:
    """The gfshare file name for a share: words.txt.017."""
    return f"{STEMS[sh.mode or 'words']}.{sh.number:03d}"


def sheet_with_note(sh: Share) -> str:
    """A sheet as printed or saved: the sheet, then how to recover with stock tools."""
    return format_sheet(sh) + "\n" + recovery_note(sh)


_BEGIN = re.compile(r"^-+\s*begin\s+gfshare\s+share\s+(\S+)\s*-*$", re.I)
_END = re.compile(r"^-+\s*end\s+gfshare\s+share\b.*$", re.I)
_HEAD = re.compile(r"^\s*share\s+(\d{1,3})\s*(?:·|-|:)?\s*any\s+(\d+)\s+of\s+(\d+)\s*$", re.I)
_FIELD = re.compile(r"^\s*([a-z][a-z ]*?)\s*:\s*(.*?)\s*$", re.I)
_HEX8 = re.compile(r"^([0-9a-f]{4})-?([0-9a-f]{4})$")
_FP = re.compile(r"^([02-9ac-hj-np-z]{4})-?([02-9ac-hj-np-z]{4})$")  # Bech32 characters


def _norm8(value: str, what: str, where: str) -> str:
    m = _HEX8.match(value.strip().lower())
    if not m:
        raise ShareError(f"{where}: {what} should be 8 hex digits, got {value!r}")
    return f"{m[1]}-{m[2]}"


def parse_sheets(text: str, source: str = "") -> list[Share]:
    """Every share sheet in a text (typed, pasted or saved)."""
    shares: list[Share] = []
    cur: Share | None = None
    in_data = False
    hexdigits: list[str] = []
    begin: str | None = None  # file name on the BEGIN line before the current sheet

    def finish() -> None:
        nonlocal cur, begin
        if cur is None:
            return
        where = cur.name
        hx = "".join(hexdigits)
        if not hx or len(hx) % 2 or re.search(r"[^0-9a-f]", hx):
            raise ShareError(f"{where}: Data is not whole bytes of hex")
        cur.data = bytes.fromhex(hx)
        if cur.check is None:
            raise ShareError(f"{where}: no Check line")
        if begin is not None and begin != file_name(cur):
            raise ShareError(f"{where}: the BEGIN line names {begin}, but the sheet is "
                             f"{file_name(cur)}")
        shares.append(cur)
        cur, begin = None, None

    for raw in text.splitlines():
        line = raw.strip()
        if not line:
            continue
        b = _BEGIN.match(line)
        if b:
            if cur is not None:
                finish()  # a sheet cut short: no Check line
            begin = b[1].lower()
            continue
        if _END.match(line):
            continue
        m = _HEAD.match(line)
        if m:
            finish()
            in_data, hexdigits = False, []
            num, k, n = (int(g) for g in m.groups())
            cur = Share(number=num, data=b"", threshold=k, count=n, source=source)
            if not 1 <= num <= 255 or not 2 <= k <= n <= 255:
                raise ShareError(f"{cur.name}: bad share number or 'any {k} of {n}'")
            continue
        if cur is None:
            continue  # text around the sheets
        f = _FIELD.match(line)
        if f and not (in_data and re.fullmatch(r"[0-9a-fA-F\s]+", line)):
            key, value = f[1].lower(), f[2]
            in_data = False
            if key == "set":
                cur.set_id = _norm8(value, "Set", cur.name)
            elif key == "label":
                cur.label = value
            elif key == "secret":
                modes = {v.lower(): k for k, v in MODE_NAMES.items()}
                if value.lower() not in modes:
                    raise ShareError(f"{cur.name}: Secret should be '{MODE_NAMES['words']}', "
                                     f"'{MODE_NAMES['passphrase']}' or '{MODE_NAMES['direct']}'")
                cur.mode = modes[value.lower()]
            elif key == "identifier":
                cur.identifiers.append(value)
            elif key == "key fingerprint":
                m = _FP.match(value.strip().lower())
                if not m:
                    raise ShareError(f"{cur.name}: Key fingerprint should be 8 characters "
                                     f"like q8x2-kf7m, got {value!r}")
                cur.fingerprint = f"{m[1]}-{m[2]}"
            elif key == "data":
                in_data = True
                hexdigits.append(re.sub(r"\s", "", value.lower()))
            elif key == "check":  # the last line of a sheet
                cur.check = _norm8(value, "Check", cur.name)
                finish()
                in_data = False
            else:
                raise ShareError(f"{cur.name}: unknown field {f[1]!r}")
            continue
        if in_data:
            hexdigits.append(re.sub(r"\s", "", line.lower()))
            continue
        raise ShareError(f"{cur.name}: can't read line {line!r}")
    finish()
    return shares


def read_share_file(path: Path) -> list[Share]:
    """A share sheet (text) or a gfshare file (raw bytes, number in the name's last 3 chars)."""
    raw = path.read_bytes()
    try:
        text = raw.decode("utf-8")
        if _HEAD.search(text.split("\n", 1)[0]) or any(_HEAD.match(l.strip())
                                                       for l in text.splitlines()):
            return parse_sheets(text, source=path.name)
    except UnicodeDecodeError:
        pass
    m = re.search(r"(\d{3})$", path.name)
    if not m or not 1 <= int(m[1]) <= 255:
        raise ShareError(f"{path.name}: not a share sheet, and the name doesn't end in a "
                         "share number (.001 to .255) as gfshare files do")
    return [Share(number=int(m[1]), data=raw, source=path.name)]


# --- recovery (section 6) ---

@dataclass
class Recovered:
    secret: str
    mode: str
    used: list[int]
    threshold: int | None
    identifiers: list[str]
    fingerprint: str | None  # expected, from the sheets
    notes: list[str]


def _consistent(shares: list[Share], attr: str, what: str) -> object:
    values = {getattr(s, attr) for s in shares if getattr(s, attr) is not None}
    if len(values) > 1:
        raise ShareError(f"the shares disagree on {what}: " + ", ".join(sorted(map(str, values))))
    return values.pop() if values else None


def check_shares(shares: list[Share]) -> tuple[int | None, str | None]:
    """Steps 2–4. Returns (threshold, mode) as far as the sheets say."""
    if not shares:
        raise ShareError("no shares given")
    for s in shares:
        if s.check is not None and s.check != check_value(s.number, s.data):
            raise ShareError(f"{s.name}: the check value doesn't match: a typo in its Data "
                             "or Check, or the wrong share number")
    nums = [s.number for s in shares]
    dup = sorted({n for n in nums if nums.count(n) > 1})
    if dup:
        same = all(len({s.data for s in shares if s.number == d}) == 1 for d in dup)
        if not same:
            raise ShareError(f"two different shares numbered {', '.join(f'{d:03d}' for d in dup)}")
        raise ShareError(f"share {', '.join(f'{d:03d}' for d in dup)} given twice")
    _consistent(shares, "set_id", "the set")
    if len({len(s.data) for s in shares}) > 1:
        raise ShareError("the shares differ in length: they are not from the same split")
    k = _consistent(shares, "threshold", "the threshold")
    _consistent(shares, "count", "the share count")
    mode = _consistent(shares, "mode", "the kind of secret")
    _consistent(shares, "fingerprint", "the key fingerprint")
    if k is not None and len(shares) < k:
        more = k - len(shares)
        raise ShareError(f"{len(shares)} shares; this set needs {k}: {more} more")
    if len(shares) < 2:
        raise ShareError("need at least 2 shares")
    return k, mode  # type: ignore[return-value]


def decode_secret(data: bytes, mode: str | None) -> tuple[str, str]:
    """Step 6: the cheap check. Returns (secret, mode)."""
    secret = read_secret_file(data)
    if mode != "passphrase":
        try:
            return keyspec.canonical_words(secret), mode or "words"
        except keyspec.InputError:
            if mode is not None:
                raise ShareError("the combined secret isn't BIP-39 words: "
                                 "wrong or mixed shares") from None
    try:
        return keyspec.canonical_passphrase(secret), "passphrase"
    except keyspec.InputError:
        raise ShareError("the combined secret is too short to be a passphrase: "
                         "wrong or mixed shares") from None


def _subsets(shares: list[Share], k: int, limit: int = 2000):
    n = 0
    for combo in itertools.combinations(shares, k):
        yield combo
        n += 1
        if n >= limit:
            return


def recover(shares: list[Share], fingerprint_of=None) -> Recovered:
    """Combine and check. fingerprint_of(secret, mode, identifier) -> fingerprint is the
    end-to-end check (one key derivation); without it only the cheap checks run."""
    mistyped = [s for s in shares if s.check is not None and s.check != check_value(s.number, s.data)]
    k_sheets = next((s.threshold for s in shares if s.threshold), None)
    notes: list[str] = []
    if mistyped and k_sheets and len(shares) - len(mistyped) >= k_sheets:
        shares = [s for s in shares if s not in mistyped]
        notes.append("check value doesn't match (a typo?), not used: "
                     + ", ".join(s.name for s in mistyped))
    k, mode = check_shares(shares)
    expected = next((s.fingerprint for s in shares if s.fingerprint), None)
    identifiers = next((s.identifiers for s in shares if s.identifiers), [])
    can_verify = bool(expected and identifiers and fingerprint_of)

    def verified(secret: str, m: str) -> bool:
        return fingerprint_of(secret, m, identifiers[0]) == expected

    if k is None:  # gfshare files: threshold unknown, use them all
        k_used = len(shares)
        groups = [tuple(shares)]
    else:
        k_used = k
        groups = list(_subsets(shares, k))
    # combine each k-subset; group the subsets by the secret they give
    by_value: dict[bytes, list[tuple[Share, ...]]] = {}
    for g in groups:
        by_value.setdefault(combine({s.number: s.data for s in g}), []).append(g)
    candidates = []  # (secret, mode, subsets), most-agreed first
    for value, subsets in sorted(by_value.items(), key=lambda kv: -len(kv[1])):
        try:
            candidates.append((*decode_secret(value, mode), subsets))
        except ShareError:
            pass
    chosen = None
    if can_verify:
        for secret, m, subsets in candidates[:8]:  # one key derivation each
            if verified(secret, m):
                chosen = (secret, m, subsets)
                notes.append(f"key fingerprint {expected} matches the sheets")
                break
    elif candidates and (len(candidates) == 1 or len(candidates[0][2]) > len(candidates[1][2])):
        chosen = candidates[0]
        if not expected and mode != "direct":
            notes.append("no key fingerprint on the shares: compare the key with your records")
    if chosen:
        secret, m, subsets = chosen
        good = {s.number for g in subsets for s in g}
        bad = [s for s in shares if s.number not in good]
        if bad:
            notes.append("inconsistent with the others, not used: "
                         + ", ".join(s.name for s in bad))
        return Recovered(secret, m, sorted(s.number for s in subsets[0]), k, identifiers,
                         expected, notes)
    if len(by_value) == 1:
        if can_verify and candidates:
            raise ShareError("the shares combine, but the key fingerprint doesn't match the "
                             "sheets: a wrong share, or a share from another set")
        raise ShareError("the shares don't combine to a valid secret: a wrong share, too few "
                         "shares, or shares from different splits")
    raise ShareError("the shares are inconsistent, and no subset of them gives "
                     + ("the key on the sheets" if can_verify else "a secret that can be "
                        "trusted") + "; with exactly the threshold, a bad share can't be "
                     "identified")


# --- the recovery check (section 3.1) ---

LIST_LIMIT = 1000  # most combinations tried and listed one by one


@dataclass
class Check:
    total: int               # how many combinations there are
    tried: list[list[int]]   # the share numbers of each one combined
    all: bool                # whether that was all of them


def check_combinations(shares: list[Share], k: int, file: bytes) -> Check:
    """Check that every combination of k of these shares gives back `file`, the secret file.

    Up to LIST_LIMIT combinations, each one is tried. Beyond that, the first k - 1 shares are
    combined with each other share: if all of those give the secret, every share is on the one
    polynomial that the k - 1 shares and the secret fix, so every combination gives it."""
    total = math.comb(len(shares), k)
    every = total <= LIST_LIMIT
    groups = (itertools.combinations(shares, k) if every
              else ((*shares[:k - 1], s) for s in shares[k - 1:]))
    tried = []
    for g in groups:
        numbers = [s.number for s in g]
        if combine({s.number: s.data for s in g}) != file:
            raise ShareError(f"shares {','.join(f'{x:03d}' for x in numbers)} do NOT recover the "
                             "secret: don't use this set, split again")
        tried.append(numbers)
    return Check(total, tried, every)


def check_report(ss: ShareSet) -> str:
    """The recovery check as text. Must match checkReport in src/shares.js."""
    s, c = ss.shares[0], ss.check
    lines = [f"Recovery check: set {s.set_id}, any {s.threshold} of {s.count}"]
    if s.label:
        lines.append(f"Label: {s.label}")
    if s.fingerprint:
        lines.append(f"Key fingerprint: {s.fingerprint}")
    lines += ["", "Shares combined from the finished sheets and compared with the secret:", ""]
    lines += [f"{','.join(f'{x:03d}' for x in g)}: Recovered OK" for g in c.tried]
    lines.append("")
    if c.total == 1:
        lines.append("The only combination recovers the secret.")
    elif c.all:
        lines.append(f"All {c.total:,} combinations recover the secret.")
    else:
        lines += [f"All {c.total:,} combinations recover the secret. That is too many to list: the",
                  f"{len(c.tried)} above prove the rest (spec/shares.md section 3.1)."]
    lines.append("There is no secret and no share data on this page.")
    return "\n".join(lines) + "\n"


# --- making a set (section 3) ---

@dataclass
class ShareSet:
    file: bytes
    shares: list[Share]
    check: Check


def make_set(secret: str, mode: str, k: int = DEFAULT_K, n: int = DEFAULT_N, *,
             xs: list[int] | None = None, label: str = "", identifiers: list[str] = (),
             fingerprint: str | None = None, set_id: str | None = None,
             coefficients: list[bytes] | None = None) -> ShareSet:
    password = password_for(secret, mode)
    data = secret_file(password)
    if not 2 <= k <= n <= MAX_SHARES:
        raise ShareError("need 2 ≤ threshold ≤ shares ≤ 255")
    xs = xs if xs is not None else random_share_numbers(n)
    if len(xs) != n:
        raise ShareError("need one share number per share")
    raw = split(data, k, xs, coefficients)
    sid = set_id or new_set_id()
    shares = [Share(number=x, data=raw[x], threshold=k, count=n, set_id=sid, label=label,
                    mode=mode, identifiers=list(identifiers), fingerprint=fingerprint)
              for x in xs]
    # Checked from the sheets' own text, as someone combining them would read it.
    read = [p for s in shares for p in parse_sheets(sheet_with_note(s))]
    return ShareSet(data, shares, check_combinations(read, k, data))
