import io
import sys

import pytest

from conftest import keygen_available
from wct import keyspec
from wct.cli import main


def run(capsys, monkeypatch, argv, stdin=""):
    monkeypatch.setattr(sys, "stdin", io.StringIO(stdin))
    code = main(argv)
    out, err = capsys.readouterr()
    return code, out, err


def test_generate(capsys, monkeypatch):
    code, out, _ = run(capsys, monkeypatch, ["generate", "-n", "12"])
    assert code == 0 and len(out.split()) == 12
    assert keyspec.canonical_words(out) == out.strip()


def test_key_rejects_bad_words_fast(capsys, monkeypatch):
    code, out, err = run(capsys, monkeypatch, ["key", "--id", "x"], "abandon abandon\n")
    assert code == 2 and "at least 8" in err and out == ""


def test_key_confirm_mismatch(capsys, monkeypatch):
    w = " ".join(keyspec.WORDLIST[:8])
    code, _, err = run(capsys, monkeypatch, ["key", "--id", "x", "--confirm"], f"{w}\n{w} zoo\n")
    assert code == 2 and "differ" in err


@pytest.mark.slow
@pytest.mark.skipif(not keygen_available(), reason="no age-keygen 1.3+ (wct install-age, or set WCT_AGE_KEYGEN)")
def test_key_vectors(capsys, monkeypatch, vectors):
    v = vectors[7]  # passphrase mode
    code, out, err = run(capsys, monkeypatch, ["key", "--passphrase", "--id", v["id"]],
                         v["secret"] + "\n")
    assert code == 0, err
    assert f"public key:  {v['recipient']}" in out and v["fingerprint"] in out
    assert "AGE-SECRET" not in out + err
    v = vectors[0]
    code, out, _ = run(capsys, monkeypatch, ["key", "--identity", "--id", v["id"]], v["secret"] + "\n")
    assert code == 0 and out.splitlines()[-1] == v["identity"]
    assert f"# public key: {v['recipient']}" in out


def test_split_writes_sheets_with_recovery_notes(capsys, monkeypatch, tmp_path):
    from wct import shares
    w = " ".join(keyspec.WORDLIST[:8])
    code, out, _ = run(capsys, monkeypatch, ["split", "--out", str(tmp_path / "s"), "-k", "2",
                                             "-n", "3", "--sequential"], f"{w}\n{w}\n")
    assert code == 0
    for pair in ("001,002", "001,003", "002,003"):
        assert f"{pair}: Recovered OK\n" in out
    report = (tmp_path / "s" / "recovery-check.txt").read_text()
    assert report in out and "All 3 combinations recover the secret." in report
    for x in (1, 2, 3):
        text = (tmp_path / "s" / f"share-{x:03d}.txt").read_text()
        (sh,) = shares.parse_sheets(text)
        assert text == shares.sheet_with_note(sh)
        assert f"xxd -r -p > words.txt.{x:03d}\n" in text and "gfcombine -o words.txt words.txt.*" in text
        assert sh.data == (tmp_path / "s" / f"words.txt.{x:03d}").read_bytes()
    code, out, _ = run(capsys, monkeypatch, ["combine", "--show", str(tmp_path / "s" / "share-001.txt"),
                                             str(tmp_path / "s" / "share-003.txt")])
    assert code == 0 and w in out


def test_help_lists_every_command_by_topic(capsys):
    from wct import cli
    with pytest.raises(SystemExit) as e:
        main(["--help"])
    out = capsys.readouterr().out
    assert e.value.code == 0 and out.startswith("usage: wct [-h] [--version] COMMAND ...\n")
    commands = set(cli.build_parser()._subparsers._group_actions[0].choices)
    listed = [c for _, cmds in cli.TOPICS for c in cmds]
    assert sorted(listed) == sorted(commands)  # each command in exactly one topic
    for title, cmds in cli.TOPICS:
        block = out.split(f"\n{title}:\n")[1].split("\n\n")[0]
        assert [line.split()[0] for line in block.splitlines() if not line.startswith("    ")] == list(cmds)
    assert out.index("Keys:") < out.index("Tools:") < out.index("Run wct COMMAND --help")
    assert max(map(len, out.splitlines())) <= 79


def test_topics_must_cover_every_command(monkeypatch):
    from wct import cli
    monkeypatch.setattr(cli, "TOPICS", cli.TOPICS[:-1])  # drop Tools
    with pytest.raises(AssertionError, match="install-age"):
        cli.build_parser()


@pytest.mark.parametrize("argv,usage", [(["backup", "--help"], "usage: wct backup [-h]"),
                                        (["source", "add", "--help"], "usage: wct source add [-h]"),
                                        (["keys", "check", "--help"], "usage: wct keys check [-h]")])
def test_subcommand_usage(capsys, argv, usage):
    with pytest.raises(SystemExit):
        main(argv)
    assert capsys.readouterr().out.startswith(usage)
