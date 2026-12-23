from __future__ import annotations

import itertools
import dataclasses
import json
import os
import re
import shutil
import subprocess

import pytest

from conftest import ROOT, keygen_available
from wct import keyspec, shares

V = json.loads((ROOT / "vectors" / "shares.json").read_text())


def sheets_to_shares(texts):
    return [s for t in texts for s in shares.parse_sheets(t)]


def test_field():
    assert shares.gf_mul(2, 0x80) == 0x1D  # x^8 reduced by 0x11d
    for a in range(1, 256):
        assert shares.gf_mul(a, shares.gf_div(1, a)) == 1


def test_secret_files():
    for v in V["secret_files"]:
        f = shares.secret_file(v["password"])
        assert f.hex() == v["file_hex"] and len(f) == v["length"] and len(f) % 64 == 0
        assert shares.read_secret_file(f) == v["password"]
    assert [v["length"] for v in V["secret_files"]] == [64, 64, 128]
    with pytest.raises(shares.ShareError):
        shares.secret_file("ends in a space ")


@pytest.mark.parametrize("v", V["splits"], ids=lambda v: v["name"])
def test_deterministic_splits(v):
    f = bytes.fromhex(v["file_hex"])
    assert keyspec.password_for(v["secret"], v["mode"]) == v["password"]
    assert shares.secret_file(v["password"]) == f
    xs = [s["x"] for s in v["shares"]]
    got = shares.split(f, v["k"], xs, [bytes.fromhex(c) for c in v["coefficients_hex"]])
    for s in v["shares"]:
        assert got[s["x"]].hex() == s["hex"]
        assert shares.check_value(s["x"], got[s["x"]]) == s["check"]
        sh = shares.Share(s["x"], got[s["x"]], v["k"], v["n"], v["set"], v["label"], v["mode"],
                          v["identifiers"], v["fingerprint"])
        assert shares.format_sheet(sh) == s["sheet"]
        (back,) = shares.parse_sheets(s["sheet"])
        assert (back.number, back.data, back.set_id, back.mode, back.identifiers,
                back.fingerprint, back.label) == (s["x"], got[s["x"]], v["set"], v["mode"],
                                                  v["identifiers"], v["fingerprint"], v["label"])
    for combo in itertools.combinations(v["shares"], v["k"]):
        assert shares.combine({s["x"]: bytes.fromhex(s["hex"]) for s in combo}) == f


@pytest.mark.parametrize("v", V["gfsplit"], ids=lambda v: f"gfsplit-{v['k']}of{v['n']}")
def test_real_gfsplit_shares(v):
    f = bytes.fromhex(v["file_hex"])
    for combo in itertools.combinations(v["shares"], v["k"]):
        assert shares.combine({s["x"]: bytes.fromhex(s["hex"]) for s in combo}) == f
        got = [shares.Share(s["x"], bytes.fromhex(s["hex"])) for s in combo]
        r = shares.recover(got)
        assert r.secret == v["password"] and r.mode == v["mode"]


@pytest.mark.parametrize("c", V["combine"], ids=lambda c: c["name"])
def test_combine_cases(c):
    got = sheets_to_shares(c["sheets"])
    if "error" in c:
        with pytest.raises(shares.ShareError, match=c["error"]):
            shares.recover(got)
        return
    r = shares.recover(got)
    assert r.secret == c["secret"]
    if "used" in c:
        assert r.used == c["used"]
    if "mistyped" in c:
        assert any("check value" in n and f"share {c['mistyped'][0]:03d}" in n for n in r.notes)
    if "inconsistent" in c:
        assert any("inconsistent" in n and f"share {c['inconsistent'][0]:03d}" in n
                   for n in r.notes)


@pytest.mark.slow
@pytest.mark.skipif(not keygen_available(), reason="no age-keygen 1.3+ (wct install-age, or set WCT_AGE_KEYGEN)")
def test_fingerprint_check():
    from wct.cli import _Keys
    keys = _Keys()
    a = V["splits"][0]["shares"]
    r = shares.recover(sheets_to_shares([a[0]["sheet"], a[3]["sheet"], a[4]["sheet"]]),
                       fingerprint_of=keys.fingerprint)
    assert any("matches" in n for n in r.notes)
    # a sheet set whose fingerprint was altered on every sheet: combines, but fails end to end
    bad = [a[i]["sheet"].replace("wcnt-6rra", "aaaa-aaaa") for i in (0, 1, 2)]
    with pytest.raises(shares.ShareError, match="fingerprint doesn't match"):
        shares.recover(sheets_to_shares(bad), fingerprint_of=keys.fingerprint)


def test_sheet_parsing_is_tolerant():
    s = V["splits"][0]["shares"][0]
    text = s["sheet"].upper().replace("SHARE", "Share").replace("·", "-")
    text = text.replace("ANY", "any").replace(" OF ", " of ")
    # rewrap Data with no spaces, remove hyphens from Check and Set, add text around
    hexdata = s["hex"].upper()
    lines = [l for l in text.splitlines() if not l.startswith("  ")]
    i = lines.index("DATA:")
    lines[i:i + 1] = ["Data: " + hexdata[:50], hexdata[50:]]
    lines = ["notes from the safe deposit box", ""] + [l.replace(s["check"].upper(),
             s["check"].replace("-", "").upper()) for l in lines] + ["", "end"]
    (sh,) = shares.parse_sheets("\n".join(lines))
    assert sh.data.hex() == s["hex"] and sh.check == s["check"] and sh.mode == "words"


def test_parse_errors():
    s = V["splits"][0]["shares"][0]["sheet"]
    with pytest.raises(shares.ShareError, match="unknown field"):
        shares.parse_sheets(s.replace("Label:", "Lable:"))
    with pytest.raises(shares.ShareError, match="whole bytes"):
        shares.parse_sheets(s.replace("e9b6 ", "e9b "))
    with pytest.raises(shares.ShareError, match="no Check"):
        shares.parse_sheets("\n".join(l for l in s.splitlines() if not l.startswith("Check")))


def _make(v, xs, set_id):
    return shares.make_set(v["secret"], v["mode"], v["k"], len(xs), xs=xs, set_id=set_id,
                           label=v.get("label", ""), identifiers=v.get("identifiers", []),
                           fingerprint=v.get("fingerprint"),
                           coefficients=[bytes.fromhex(c) for c in v["coefficients_hex"]])


def test_every_combination_is_checked_and_listed():
    for v in V["splits"]:
        ss = _make(v, [s["x"] for s in v["shares"]], v["set"])
        assert shares.check_report(ss) == v["check_report"]
        assert ss.check.all and len(ss.check.tried) == ss.check.total
    big = V["check_large"]
    ss_big = _make(big, big["xs"], big["set"])
    assert shares.check_report(ss_big) == big["check_report"]
    assert (ss_big.check.total, len(ss_big.check.tried), ss_big.check.all) == (3003, 11, False)
    # one wrong byte in any one share is caught, listed one by one or not
    first = V["splits"][0]
    for ss, k in ((_make(first, [s["x"] for s in first["shares"]], first["set"]), 3), (ss_big, 5)):
        for i, sh in enumerate(ss.shares):
            bad = list(ss.shares)
            bad[i] = dataclasses.replace(sh, data=sh.data[:9] + bytes([sh.data[9] ^ 1]) + sh.data[10:])
            with pytest.raises(shares.ShareError, match="do NOT recover"):
                shares.check_combinations(bad, k, ss.file)


def test_random_split_roundtrip():
    for mode, secret in (("words", " ".join(keyspec.generate_words(12))),
                         ("passphrase", "Correct Horse Battery Staple, 2026!")):
        ss = shares.make_set(secret, mode, 3, 6)
        xs = [s.number for s in ss.shares]
        assert len(set(xs)) == 6 and all(1 <= x <= 255 for x in xs)
        assert len({s.set_id for s in ss.shares}) == 1
        r = shares.recover(sheets_to_shares([shares.format_sheet(s) for s in ss.shares[2:5]]))
        assert r.secret == keyspec.password_for(secret, mode) and r.mode == mode


def test_coefficients_are_fresh():
    w = " ".join(keyspec.WORDLIST[:8])
    a = shares.make_set(w, "words", 2, 2, xs=[1, 2])
    b = shares.make_set(w, "words", 2, 2, xs=[1, 2])
    assert a.shares[0].data != b.shares[0].data


@pytest.mark.skipif(not os.environ.get("GFCOMBINE"), reason="set GFCOMBINE to gfcombine 2.0.0")
def test_gfcombine_reads_our_files(tmp_path):
    ss = shares.make_set(" ".join(keyspec.generate_words(8)), "words", 3, 5)
    files = []
    for s in ss.shares[1:4]:
        f = tmp_path / f"words.txt.{s.number:03d}"
        f.write_bytes(s.data)
        files.append(str(f))
    subprocess.run([os.environ["GFCOMBINE"], "-o", str(tmp_path / "out"), *files], check=True)
    assert (tmp_path / "out").read_bytes() == ss.file


# --- the recovery note printed under each sheet -----------------------------------------------

def test_recovery_notes_match_the_vectors():
    for sp in V["splits"]:
        for s in sp["shares"]:
            (sh,) = shares.parse_sheets(s["sheet"])
            assert shares.recovery_note(sh) == s["note"]
            assert shares.sheet_with_note(sh) == s["sheet"] + "\n" + s["note"]
            # a sheet pasted together with its note reads the same
            (again,) = shares.parse_sheets(shares.sheet_with_note(sh) + "\n" + s["sheet"] + s["note"])[:1]
            assert again.data == sh.data and again.check == sh.check
            assert max(len(line) for line in s["note"].splitlines()) <= 72


def test_recovery_note_without_fingerprint_or_identifier():
    ss = shares.make_set("correct horse battery staple, 2026!", "passphrase", 2, 3)
    note = shares.recovery_note(ss.shares[0])
    assert "passphrase.txt." in note and "(the passphrase)" in note
    assert "for 1 more sheet, any 2 in all" in note and "its identifier" in note
    assert "fingerprint must" not in note and "step 2 is the check." in note


@pytest.mark.skipif(not (shutil.which("xxd") and shutil.which("shasum") and os.environ.get("GFCOMBINE")),
                    reason="needs xxd, shasum and GFCOMBINE (gfcombine 2.0.0)")
def test_recovery_note_commands_work_as_printed(tmp_path):
    """Type the Data lines of k sheets into the printed commands, check each, combine."""
    for i, sp in enumerate(V["splits"]):
        d = tmp_path / str(i)
        d.mkdir()
        k = int(re.search(r"any (\d+) of", sp["shares"][0]["sheet"]).group(1))
        for s in sp["shares"][:k]:
            cmds = [line.strip() for line in s["note"].splitlines() if line.startswith("     ")]
            typed = s["sheet"].split("Data:\n")[1].split("Check:")[0]  # as on paper
            subprocess.run(cmds[0], shell=True, cwd=d, input=typed.encode(), check=True)
            out = subprocess.run(cmds[1], shell=True, cwd=d, capture_output=True, text=True, check=True)
            assert out.stdout.strip() == s["check"].replace("-", "")
            combine = cmds[2]
        # gfcombine as printed, in the folder holding just the files made
        argv = combine.split()
        assert argv[:2] == ["gfcombine", "-o"] and argv[3] == argv[2] + ".*"
        out_name = argv[2]
        subprocess.run(os.environ["GFCOMBINE"] + combine[len("gfcombine"):], shell=True, cwd=d,
                       check=True)
        first = (d / out_name).read_bytes().split(b"\n")[0].rstrip(b" ").decode()
        assert first == sp["password"]


def test_begin_and_end_lines():
    text = V["splits"][0]["shares"][0]["sheet"]
    assert text.startswith("--- BEGIN GFSHARE SHARE words.txt.017 ---\n")
    assert text.endswith("--- END GFSHARE SHARE words.txt.017 ---\n")
    bare = "\n".join(text.splitlines()[1:-1])
    assert shares.parse_sheets(bare)[0].data == shares.parse_sheets(text)[0].data  # optional
    # loose typing of the lines is fine
    loose = text.replace("--- BEGIN GFSHARE SHARE words.txt.017 ---", "-----begin  gfshare share WORDS.TXT.017")
    assert shares.parse_sheets(loose)[0].number == 17
    with pytest.raises(shares.ShareError, match="BEGIN line names words.txt.017, but the sheet is words.txt.018"):
        shares.parse_sheets(text.replace("Share 017", "Share 018"))
    with pytest.raises(shares.ShareError, match="BEGIN line names words.txt.017, but the sheet is passphrase.txt.017"):
        shares.parse_sheets(text.replace("BIP-39 words", "passphrase"))
    with pytest.raises(shares.ShareError, match="no Check line"):  # cut short by the next sheet
        shares.parse_sheets(text.split("Check:")[0] + V["splits"][0]["shares"][1]["sheet"])
