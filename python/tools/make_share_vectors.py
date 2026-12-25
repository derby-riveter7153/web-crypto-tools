"""Build vectors/shares.json (spec/shares.md section 8).

Needs the real gfshare 2.0.0 tools: GFSPLIT=/path/gfsplit GFCOMBINE=/path/gfcombine.
Writes OUT (default vectors/shares.new.json), never vectors/shares.json itself.
Coefficients come from SHAKE-256 of the split's name, so reruns give the same splits; the
gfsplit section is random each run (gfsplit picks its own share numbers and coefficients).
"""

from __future__ import annotations

import hashlib
import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path

from wct import shares

ROOT = Path(__file__).resolve().parents[2]
KEYS = json.loads((ROOT / "vectors/key.json").read_text())["vectors"]
GFSPLIT, GFCOMBINE = os.environ["GFSPLIT"], os.environ["GFCOMBINE"]


def coeffs(name: str, k: int, length: int) -> list[bytes]:
    return [hashlib.shake_256(f"wct shares vector {name} x^{j}".encode()).digest(length)
            for j in range(1, k)]


def gfcombine(stem_shares: dict[int, bytes]) -> bytes:
    with tempfile.TemporaryDirectory() as d:
        files = []
        for x, data in stem_shares.items():
            f = Path(d) / f"s.{x:03d}"
            f.write_bytes(data)
            files.append(str(f))
        subprocess.run([GFCOMBINE, "-o", f"{d}/out", *files], check=True)
        return Path(f"{d}/out").read_bytes()


SPLITS = [
    # name, key vector (or None), k, xs, label, identifiers
    ("alice-words-3of5", KEYS[0], 3, [17, 42, 99, 180, 233], "family backup 2026",
     [KEYS[0]["id"], "alice backup"]),
    ("passphrase-5of5", KEYS[7], 5, [1, 2, 3, 4, 5], "", [KEYS[7]["id"]]),
    ("words-2of2-ends", KEYS[1], 2, [1, 255], "", []),
    ("words24-2of3", {"mode": "words", "secret": " ".join(
        ["zoo", "legal", "winner", "thank", "year", "wave", "sausage", "worth"] * 3),
        "id": None, "fingerprint": None}, 2, [7, 8, 9], "", []),
    # an age passphrase: the words open the files, and "home" is only their name
    ("direct-3of5", {"mode": "direct", "secret": KEYS[0]["secret"]}, 3, [5, 60, 119, 201, 254],
     "family backup 2026", ["home"]),
]

out = {"spec": "spec/shares.md v1",
       "field": "GF(2^8), reduction polynomial 0x11d; share x holds f(x), f(0) = secret byte",
       "coefficients": "coefficients_hex[j-1] holds, per byte, the coefficient of x^j",
       "secret_files": [], "splits": [], "gfsplit": [], "combine": []}

for n in (62, 63, 64):  # len(F) = 64, 64, 128
    pw = ("padding test " * 6)[:n]
    f = shares.secret_file(pw)
    out["secret_files"].append({"password": pw, "file_hex": f.hex(), "length": len(f)})

made = {}
for name, kv, k, xs, label, ids in SPLITS:
    pw = shares.password_for(kv["secret"], kv["mode"])
    f = shares.secret_file(pw)
    c = coeffs(name, k, len(f))
    fp = kv.get("fingerprint") if ids else None
    ss = shares.make_set(kv["secret"], kv["mode"], k, len(xs), xs=xs, label=label,
                         identifiers=ids, fingerprint=fp,
                         set_id=hashlib.sha256(name.encode()).hexdigest()[:4] + "-" +
                         hashlib.sha256(name.encode()).hexdigest()[4:8], coefficients=c)
    assert ss.file == f
    assert gfcombine({s.number: s.data for s in ss.shares[:k]}) == f, name
    assert gfcombine({s.number: s.data for s in ss.shares[-k:]}) == f, name
    made[name] = ss
    out["splits"].append({
        "name": name, "mode": kv["mode"], "secret": kv["secret"], "password": pw,
        "k": k, "n": len(xs), "set": ss.shares[0].set_id, "label": label,
        "identifiers": ids, "fingerprint": fp, "file_hex": f.hex(),
        "coefficients_hex": [x.hex() for x in c],
        "shares": [{"x": s.number, "hex": s.data.hex(),
                    "check": shares.check_value(s.number, s.data),
                    "sheet": shares.format_sheet(s),
                    "note": shares.recovery_note(s)} for s in ss.shares],
        "check_report": shares.check_report(ss)})

# more combinations than are listed (3,003): the k - 1 shares plus each other one
f = shares.secret_file(KEYS[0]["secret"])
c = coeffs("check-5of15", 5, len(f))
xs = list(range(10, 160, 10))
ss = shares.make_set(KEYS[0]["secret"], "words", 5, 15, xs=xs, set_id="1505-1505", coefficients=c)
out["check_large"] = {"mode": "words", "secret": KEYS[0]["secret"], "k": 5, "xs": xs,
                      "set": "1505-1505", "coefficients_hex": [x.hex() for x in c],
                      "check_report": shares.check_report(ss)}

with tempfile.TemporaryDirectory() as d:
    for kv, k, n in ((KEYS[0], 3, 5), (KEYS[7], 2, 4)):
        pw = shares.password_for(kv["secret"], kv["mode"])
        src = Path(d) / "secret"
        src.write_bytes(shares.secret_file(pw))
        for old in Path(d).glob("g.*"):
            old.unlink()
        subprocess.run([GFSPLIT, "-n", str(k), "-m", str(n), str(src), f"{d}/g"], check=True)
        got = {int(p.name[-3:]): p.read_bytes() for p in Path(d).glob("g.*")}
        assert len(got) == n
        out["gfsplit"].append({"tool": "gfsplit (libgfshare 2.0.0)", "mode": kv["mode"],
                               "password": pw, "file_hex": src.read_bytes().hex(), "k": k,
                               "n": n, "shares": [{"x": x, "hex": v.hex()}
                                                  for x, v in sorted(got.items())]})

# combining cases, as sheet texts
a = out["splits"][0]["shares"]
p5 = out["splits"][1]["shares"]
e = out["splits"][2]["shares"]
typo = a[1]["sheet"].replace(a[1]["hex"][:4], f"{(int(a[1]['hex'][:4], 16) ^ 1):04x}", 1)
# a share from a different split of the same secret (same numbers, other coefficients)
other = shares.make_set(KEYS[0]["secret"], "words", 3, 5, xs=[17, 42, 99, 180, 233],
                        label="family backup 2026", identifiers=[KEYS[0]["id"]],
                        fingerprint=KEYS[0]["fingerprint"], set_id="0000-0000",
                        coefficients=coeffs("other", 3, len(made["alice-words-3of5"].file)))
foreign = shares.format_sheet(other.shares[4])
foreign_same_set = foreign.replace("0000-0000", out["splits"][0]["set"])
out["combine"] = [
    {"name": "any 3 of 5", "sheets": [a[0]["sheet"], a[2]["sheet"], a[4]["sheet"]],
     "secret": out["splits"][0]["password"], "used": [17, 99, 233]},
    {"name": "all 5 of 5, extra shares ok", "sheets": [s["sheet"] for s in a],
     "secret": out["splits"][0]["password"]},
    {"name": "k = n = 5 passphrase", "sheets": [s["sheet"] for s in p5],
     "secret": out["splits"][1]["password"]},
    {"name": "shares 1 and 255", "sheets": [s["sheet"] for s in e],
     "secret": out["splits"][2]["password"]},
    {"name": "age passphrase", "sheets": [s["sheet"] for s in out["splits"][4]["shares"][1:4]],
     "secret": out["splits"][4]["password"], "used": [60, 119, 201]},
    {"name": "too few", "sheets": [a[0]["sheet"], a[1]["sheet"]], "error": "1 more"},
    {"name": "typo caught by the check value", "sheets": [a[0]["sheet"], typo, a[2]["sheet"]],
     "error": "check value", "bad": 42},
    {"name": "typo among k+1: set aside", "sheets": [a[0]["sheet"], typo, a[2]["sheet"],
     a[3]["sheet"]], "secret": out["splits"][0]["password"], "mistyped": [42]},
    {"name": "mixed sets rejected", "sheets": [a[0]["sheet"], a[1]["sheet"], foreign],
     "error": "disagree on the set"},
    {"name": "wrong share among k+1 identified", "sheets": [a[0]["sheet"], a[1]["sheet"],
     a[2]["sheet"], foreign_same_set], "secret": out["splits"][0]["password"],
     "inconsistent": [233]},
    {"name": "wrong share among exactly k: detected", "sheets": [a[0]["sheet"], a[1]["sheet"],
     foreign_same_set], "error": "valid secret"},
    {"name": "duplicate share", "sheets": [a[0]["sheet"], a[0]["sheet"], a[1]["sheet"]],
     "error": "given twice"},
]

dest = Path(os.environ.get("OUT", ROOT / "vectors/shares.new.json"))
dest.write_text(json.dumps(out, indent=1, ensure_ascii=False) + "\n")
print(f"wrote {dest}", file=sys.stderr)
