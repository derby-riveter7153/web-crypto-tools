"""Stored passphrases, and archives encrypted with one (spec/archive.md section 5.6)."""
from __future__ import annotations

import io
import json
import os
import pty
import re
import shutil
import subprocess
import sys
import tarfile
import time

import pytest

from conftest import ROOT, keygen_available
from test_drill import same_tree
from wct import agecli, archive, catalog, passphrase

W8 = "abandon ability able about above absent absorb abstract"
OTHER = "zoo zoo zoo zoo zoo zoo zoo wrong"
RCLONE = os.environ.get("WCT_RCLONE") or shutil.which("rclone")
needs_age = pytest.mark.skipif(not keygen_available(), reason="needs age 1.3+")
needs_rclone = pytest.mark.skipif(not RCLONE, reason="needs rclone")


@pytest.fixture
def run(tmp_path, monkeypatch, capsys):
    from wct.cli import main
    monkeypatch.setenv("WCT_HOME", str(tmp_path / "home"))
    monkeypatch.setenv("RCLONE_CONFIG", "/dev/null")

    def go(argv, stdin="", code=0):
        monkeypatch.setattr(sys, "stdin", io.StringIO(stdin))
        try:
            got = main([str(a) for a in argv])
        except SystemExit as e:
            got = e.code
        out, err = capsys.readouterr()
        assert got == code, (out, err)
        return out + err
    return go


@needs_age
def test_store_check_remove(run, tmp_path):
    # Typed untidily, twice and differently: the same canonical words.
    out = run(["passphrase", "add", "Home"], "ABAN-abil able abou abov abse abso abst\n" + W8 + "\n")
    assert "stored home: 8 words" in out
    f = tmp_path / "home" / "passphrases" / "home.age"
    data = f.read_bytes()
    assert data.startswith(b"age-encryption.org/v1\n-> scrypt ") and b" 18\n" in data[:80]
    assert (f.stat().st_mode & 0o777) == 0o600
    assert not any(w in data for w in (b"abandon", b"abstract"))
    # A stock age file: opened with nothing of wct's.
    assert agecli.decrypt(data, agecli.Passphrase(W8)) == b"web-crypto-tools passphrase check: home\n"
    assert "✓ the words match" in run(["passphrase", "check", "home"], W8.upper() + "\n")
    assert "aren't the words" in run(["passphrase", "check", "home"], OTHER + "\n", code=1)
    assert "not BIP-39 words: abl" in run(["passphrase", "check", "home"], W8.replace("able", "abl") + "\n", code=1)
    assert "stored already" in run(["passphrase", "add", "home"], f"{W8}\n{W8}\n", code=2)
    assert "home" in run(["passphrase", "list"]) and "not used" in run(["passphrase", "list"])
    run(["passphrase", "remove", "home"])
    assert not f.exists() and "no stored passphrase" in run(["passphrase", "check", "home"], code=1)


@needs_age
def test_only_words_and_safe_names(run, tmp_path):
    assert "differ" in run(["passphrase", "add", "home"], f"{W8}\n{OTHER}\n", code=2)
    assert "not BIP-39 words" in run(["passphrase", "add", "home"], "correct horse battery staple 2026!\n" * 2, code=2)
    assert "at least 8" in run(["passphrase", "add", "home"], "abandon ability\n" * 2, code=2)
    for bad in ("../x", "a/b", ".hidden", "a b", "é", ""):
        assert run(["passphrase", "add", bad], f"{W8}\n{W8}\n", code=2 if bad == "é" else 1)
    assert "terminal" in run(["passphrase", "add", "home", "--generate"], code=2)
    assert passphrase.names() == []


@needs_age
def test_words_never_reach_arguments_or_environment(monkeypatch):
    monkeypatch.setenv("AGE_PASSPHRASE", OTHER)
    monkeypatch.setenv("AGE_PASSPHRASE_WORK_FACTOR", "2")
    words = agecli.Passphrase(W8)
    assert W8 not in repr(words)
    with agecli.secret_args(words) as (args, opts):
        assert not any(w in f"{args} {opts['env']}" for w in (W8, OTHER))
    assert b" 18\n" in agecli.encrypt(b"x", words)[:80]


def test_missing_plugin_is_explained(monkeypatch, tmp_path):
    (tmp_path / "age").write_text("#!/bin/sh\n")
    monkeypatch.setenv("WCT_AGE", str(tmp_path / "age"))
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("PATH", str(tmp_path))
    with pytest.raises(agecli.AgeError, match="wct install-age"):
        with agecli.secret_args(agecli.Passphrase(W8)):
            pass


def with_tty(cmd: str, cwd, env, typed: str) -> str:
    """Run a shell command with a terminal, typing at each prompt for the passphrase."""
    pid, fd = pty.fork()
    if pid == 0:
        os.chdir(cwd)
        os.execvpe("bash", ["bash", "-o", "pipefail", "-c", cmd], env)
    out, answered = b"", 0
    while True:
        try:
            got = os.read(fd, 4096)
        except OSError:
            break
        if not got:
            break
        out += got
        if len(re.findall(rb"(?i)enter passphrase", out)) > answered:
            answered += 1
            time.sleep(0.2)  # let age turn echo off first
            os.write(fd, typed.encode() + b"\n")
    _, status = os.waitpid(pid, 0)
    os.close(fd)
    assert status == 0 and answered, out.decode(errors="replace")
    return out.decode(errors="replace")


@needs_age
@needs_rclone
@pytest.mark.slow
def test_backup_and_recover_from_paper(run, tmp_path, monkeypatch):
    src = tmp_path / "Documents"
    (src / "Taxes").mkdir(parents=True)
    (src / "notes.txt").write_text("first\n")
    (src / "Taxes" / "return.pdf").write_bytes(os.urandom(70_000))
    drive = tmp_path / "Volumes" / "BackupDrive" / "documents"
    add = ["source", "add", src, "--label", "documents", "--remote", drive]

    assert "wct passphrase add" in run(add, code=2)
    assert "no stored passphrase" in run([*add, "--passphrase", "home"], code=1)
    run(["passphrase", "add", "home"], f"{W8}\n{W8}\n")
    assert "can't combine" in run([*add, "--passphrase", "home", "--id", "alice"], code=2)
    assert "passphrase home" in run(add)  # the only one stored is the default
    assert "is used by: documents" in run(["passphrase", "remove", "home"], code=1)
    assert "passphrase home" in run(["source", "list"]) and re.search(r"passphrase +home", run(["source", "show"]))

    # Wrong words stop the backup before anything is written.
    assert "aren't the words" in run(["backup", "--base"], OTHER + "\n", code=1)
    assert not list(drive.glob("*.backup.tar"))
    run(["backup", "--base"], W8 + "\n")
    time.sleep(1.1)
    (src / "notes.txt").write_text("second\n")
    run(["backup"], W8.upper() + "\n")
    base, delta = sorted(drive.glob("*.backup.tar"))
    with tarfile.open(base) as t:
        info = json.load(t.extractfile("ARCHIVE-INFO.json"))
        readme = t.extractfile("README.txt").read().decode()
        assert t.extractfile("payload.tar.age").read(80).startswith(b"age-encryption.org/v1\n-> scrypt ")
    assert info["keys"] == [{"scheme": "age passphrase", "secret": "words", "identifier": "home"}]
    assert "identity.txt" not in readme and 'calls "home"' in readme and "| age -d | tar -x" in readme

    # Split the stored words, and print the kit.
    assert "aren't the words" in run(["split", "--name", "home", "--out", tmp_path / "no"], OTHER + "\n", code=1)
    out = run(["split", "--name", "home", "-k", "2", "-n", "3", "--out", tmp_path / "split"], W8 + "\n")
    set_id = re.search(r"set (\S+): any 2 of 3", out).group(1)
    kit = run(["kit", "--shares", f"{set_id}:2:3"])
    assert "identity.txt" not in kit and "Fingerprint" not in kit and "abandon" not in kit
    sheets = [p.read_text() for p in sorted((tmp_path / "split").glob("share-*.txt"))[1:]]

    # A new computer: the kit, two sheets and the drive.
    monkeypatch.setenv("WCT_HOME", str(tmp_path / "new-home"))
    (tmp_path / "paper.txt").write_text("\n".join(sheets))
    assert W8 not in run(["combine", tmp_path / "paper.txt"])
    assert run(["combine", "--show", tmp_path / "paper.txt"]).splitlines()[0] == W8
    assert "not of a key" in run(["combine", "--identity", tmp_path / "paper.txt"], code=2)

    # With stock tools: the commands printed on the kit, typing the words at age's own prompt.
    block = kit.split("In a new, empty\n  folder:")[1].split("age asks for the words")[0]
    stock = [line.strip() for line in block.splitlines() if line.startswith("    ")]
    assert len(stock) == 4 and all("identity" not in c for c in stock)
    stock_out = tmp_path / "stock"
    stock_out.mkdir()
    env = {**os.environ, "PATH": f"{os.path.dirname(agecli.age())}{os.pathsep}{os.environ['PATH']}"}
    for cmd in stock:
        cmd = cmd.replace("BASE.backup.tar", str(base)).replace("DELTA.backup.tar", str(delta))
        if "age -d" in cmd:
            with_tty(cmd, stock_out, env, W8)
        else:
            subprocess.run(cmd, shell=True, cwd=stock_out, env=env, check=True, capture_output=True)
    assert same_tree(src, stock_out / "data")

    # With wct, which has nothing stored here: the words are checked against the archives.
    assert "aren't the words" in run(["restore", base, delta, "--to", tmp_path / "bad"], OTHER + "\n", code=1)
    assert not (tmp_path / "bad").exists()
    run(["restore", base, delta, "--to", tmp_path / "wct"], W8 + "\n")
    assert same_tree(src, tmp_path / "wct")
    assert "0 mismatch" in run(["verify", base], W8 + "\n")
    assert "not to a key" in run(["verify", base, "--identity-file", "x"], code=2)

    # Damage is told apart from wrong words.
    data = bytearray(base.read_bytes())
    data[len(data) // 2] ^= 1
    (tmp_path / "damaged.backup.tar").write_bytes(data)
    assert "damaged" in run(["verify", tmp_path / "damaged.backup.tar"], W8 + "\n", code=1)


@needs_age
@needs_rclone
def test_changing_what_a_source_uses(run, tmp_path):
    src = tmp_path / "src"
    src.mkdir()
    (src / "a").write_text("a")
    for name, words in (("one", W8), ("two", OTHER)):
        run(["passphrase", "add", name], f"{words}\n{words}\n")
    add = ["source", "add", src, "--label", "docs", "--remote", tmp_path / "drive"]
    assert "stored: one, two" in run(add, code=2)
    run([*add, "--passphrase", "one"])
    run(["backup", "--base"], W8 + "\n")
    assert "must be a base" in run(["source", "edit", "--passphrase", "two"])
    assert "keys changed" in run(["backup"], OTHER + "\n", code=1)
    # The same name with other words is another passphrase.
    run(["passphrase", "remove", "one"])
    run(["passphrase", "add", "one"], f"{OTHER}\n{OTHER}\n")
    run(["source", "edit", "--passphrase", "one"])
    assert "keys changed" in run(["backup"], OTHER + "\n", code=1)
    # Back to a derived key, and to a passphrase again.
    run(["source", "edit", "--add-id", "alice@example.com"], f"{W8}\n{W8}\n")
    cfg = catalog.Source("docs").load()
    assert "passphrase" not in cfg and len(cfg["keys"]) == 1
    run(["backup", "--base"], W8 + "\n")
    run(["source", "edit", "--passphrase", "two"])
    cfg = catalog.Source("docs").load()
    assert cfg["keys"] == [] and cfg["passphrase"]["name"] == "two"


def test_kit_kinds_do_not_mix():
    from wct import kit
    with pytest.raises(kit.KitError, match="combined"):
        kit.make_kit({"keys": [{"id": "a", "mode": "direct"}, {"id": "b", "mode": "words", "fingerprint": "wcnt-6rra"}]})


@needs_age
def test_vectors():
    """Files made by age and by the web page, opened with the words."""
    v = json.loads((ROOT / "vectors" / "passphrase.json").read_text())
    for typed in v["typed"]:
        assert passphrase.from_typed(typed).words == v["words"]
    for made_by, file in v["files"].items():
        assert agecli.decrypt(file.encode(), agecli.Passphrase(v["words"])).decode() == v["contents"], made_by
        with pytest.raises(agecli.WrongPassphrase):
            agecli.decrypt(file.encode(), agecli.Passphrase(OTHER))
