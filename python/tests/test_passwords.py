from __future__ import annotations

import io
import json
import os
import subprocess
import sys
from contextlib import contextmanager
from datetime import datetime

import pytest

from conftest import ROOT, keygen_available
from wct import agecli, archive, catalog, passphrase, passwords
from wct.cli import build_parser
from wct.cli_archive import Fail

KEYS = json.loads((ROOT / "vectors" / "key.json").read_text())["vectors"]
ALICE, BOB = KEYS[0], KEYS[1]
needs_age = pytest.mark.skipif(not keygen_available(), reason="needs age 1.3+")
NOW = datetime(2026, 12, 19, 9, 30)
EXPORT = ("Title,URL,Username,Password,Notes,OTPAuth\r\n"
          'example.com,https://example.com/,alice,"p,ss""word","two\nlines",\r\n'
          "bank,https://bank.example/,alice,hunter2,,otpauth://totp/x?secret=ABC\r\n").encode()


@pytest.fixture
def home(tmp_path, monkeypatch):
    monkeypatch.setenv("WCT_HOME", str(tmp_path / "home"))
    catalog.Source("docs").save({
        "catalog": 1, "label": "docs", "path": str(tmp_path), "remote": "gdrive:x", "default_excludes": True,
        "exclude": [], "keys": [{"scheme": archive.KEY_SCHEME, "secret": "words", "identifier": ALICE["id"],
                                 "public_key": ALICE["recipient"], "fingerprint": ALICE["fingerprint"]}]})
    out = tmp_path / "out"
    out.mkdir()
    return out


class Run:
    """wct passwords with the real scratch area, and a stand-in for the person exporting."""

    def __init__(self, replies):
        self.replies = list(replies)  # each: a callable(scratch) doing what the person does, then a reply
        self.scratch = None
        self.asked = 0

    @contextmanager
    def scratch_factory(self):
        with passwords.ram_scratch() as s:
            self.scratch = s
            yield s

    def ask(self, prompt):
        self.asked += 1
        step = self.replies.pop(0)
        return step(self.scratch) if callable(step) else step

    def __call__(self, *argv):
        args = build_parser().parse_args(["passwords", *argv])
        return passwords.cmd_passwords(args, scratch_factory=self.scratch_factory, ask=self.ask, now=lambda: NOW)


def export(name="Passwords.csv", data=EXPORT):
    def step(scratch):
        (scratch / name).write_bytes(data)
        return ""
    return step


def decrypt(path, identity):
    ident = path.parent / "id.txt"
    ident.write_text(identity + "\n")
    try:
        return subprocess.run([agecli.age(), "-d", "-i", str(ident), str(path)], capture_output=True, check=True).stdout
    finally:
        ident.unlink()


@pytest.mark.skipif(not os.path.isdir("/dev/shm"), reason="needs /dev/shm")
@needs_age
def test_export_encrypted_and_scratch_deleted(home, capsys):
    run = Run(["", export()])  # Return pressed too early, then the export is there
    assert run("--out-dir", str(home), "--user", "alice", "--recipient", BOB["recipient"], "-s", "docs") == 0
    out = home / "2026-12-19_alice_passwords.csv.age"
    assert sorted(p.name for p in home.iterdir()) == [out.name]
    assert decrypt(out, ALICE["identity"]) == EXPORT and decrypt(out, BOB["identity"]) == EXPORT
    assert str(run.scratch).startswith("/dev/shm/") and not run.scratch.exists()
    o, e = capsys.readouterr()
    assert "no .csv file" in e and "Scratch area deleted" in e
    assert f"2 entries, encrypted to {ALICE['fingerprint']}, {BOB['fingerprint']}" in o


@pytest.mark.skipif(not os.path.isdir("/dev/shm"), reason="needs /dev/shm")
@needs_age
def test_verify_with_the_passphrase(home, monkeypatch, capsys):
    monkeypatch.setattr(sys, "stdin", io.StringIO(ALICE["secret"] + "\n"))
    run = Run([export("whatever.CSV")])
    assert run("--out-dir", str(home), "--user", "alice", "--verify") == 0  # the only source's keys
    assert "✓ decrypts to the export" in capsys.readouterr().err
    assert decrypt(home / "2026-12-19_alice_passwords.csv.age", ALICE["identity"]) == EXPORT
    monkeypatch.setattr(sys, "stdin", io.StringIO("abandon " * 7 + "about\n"))
    run = Run([export()])
    with pytest.raises(Fail, match="doesn't match the key"):
        run("--out-dir", str(home), "--user", "bob", "--verify")
    assert not run.scratch.exists() and sorted(p.name for p in home.iterdir()) == ["2026-12-19_alice_passwords.csv.age"]


@pytest.mark.skipif(not os.path.isdir("/dev/shm"), reason="needs /dev/shm")
@needs_age
def test_with_a_stored_passphrase(home, monkeypatch, capsys):
    """The words are asked for before the export, and the result is always checked."""
    words = passphrase.from_typed(ALICE["secret"])
    passphrase.add("home", words)
    src = catalog.Source("docs")
    src.save({**src.load(), "keys": [], "passphrase": {"name": "home", "id": passphrase.ident("home")}})
    monkeypatch.setattr(sys, "stdin", io.StringIO("abandon " * 11 + "about\n"))
    run = Run([])
    with pytest.raises(Fail):
        run("--out-dir", str(home), "--user", "alice")
    assert run.asked == 0 and not any(home.iterdir())  # the wrong words: nothing was exported
    with pytest.raises(Fail, match="can't combine"):
        run("--out-dir", str(home), "--user", "alice", "-s", "docs", "--recipient", BOB["recipient"])
    monkeypatch.setattr(sys, "stdin", io.StringIO(ALICE["secret"] + "\n"))
    run = Run([export()])
    assert run("--out-dir", str(home), "--user", "alice") == 0
    o, e = capsys.readouterr()
    assert "✓ decrypts to the export" in e and "encrypted with the passphrase home" in o
    assert agecli.decrypt((home / "2026-12-19_alice_passwords.csv.age").read_bytes(), words) == EXPORT
    assert not run.scratch.exists()


@pytest.mark.skipif(not os.path.isdir("/dev/shm"), reason="needs /dev/shm")
def test_nothing_kept_when_cancelled_or_failing(home, monkeypatch):
    def two(scratch):
        export("a.csv")(scratch)
        return export("b.csv")(scratch)
    run = Run([two, "q"])  # two files: asked to remove one; then cancelled
    with pytest.raises(Fail, match="cancelled"):
        run("--out-dir", str(home), "--user", "alice")
    assert not run.scratch.exists() and not any(home.iterdir())

    def boom(*a):
        raise KeyboardInterrupt
    monkeypatch.setattr(passwords, "age_encrypt", boom)
    run = Run([export()])
    with pytest.raises(KeyboardInterrupt):
        run("--out-dir", str(home), "--user", "alice")
    assert not run.scratch.exists() and not any(home.iterdir())


def test_refusals(home, tmp_path):
    run = Run([])
    (home / "2026-12-19_alice_passwords.csv.age").write_text("x")
    with pytest.raises(Fail, match="exists already"):
        run("--out-dir", str(home), "--user", "alice")
    with pytest.raises(Fail, match="can only have"):
        run("--out-dir", str(home), "--user", "a/b")
    with pytest.raises(Fail, match="isn't a folder"):
        run("--out-dir", str(tmp_path / "nope"))
    with pytest.raises(Exception, match="classic"):
        run("--out-dir", str(home), "--user", "bob", "--recipient", "age1ql3z7hjy54pw3hyww5ayyfg7zqgvc7w3j2elw8zmrj2kg5sfn9aqmcac8p")
    assert run.asked == 0 and run.scratch is None  # refused before any scratch area was made


def test_count_entries():
    assert passwords.count_entries(EXPORT) == 2
    assert passwords.count_entries(b"\xef\xbb\xbf" + EXPORT) == 2  # with a byte-order mark
    assert passwords.count_entries(b"name,value\nx,y\n") is None
    assert passwords.count_entries(b"\xff\xfe") is None


def test_mac_ram_disk_is_always_ejected(monkeypatch, tmp_path):
    calls = []
    mount = tmp_path / "vol"
    mount.mkdir()

    def fake_run(*args):
        calls.append(args[:2])
        if args[:2] == ("hdiutil", "attach"):
            assert args[3] == f"ram://{passwords.RAM_MB * 2048}"
            return "/dev/disk9                                         \n"
        if args[:2] == ("diskutil", "erasevolume"):
            if fail:
                raise Fail("diskutil failed")
            return ""
        if args[:2] == ("diskutil", "info"):
            import plistlib
            return plistlib.dumps({"MountPoint": str(mount)}).decode()
        raise AssertionError(args)
    detached = []
    monkeypatch.setattr(passwords, "_run", fake_run)
    monkeypatch.setattr(passwords.subprocess, "run", lambda args, **k: detached.append(args))
    fail = False
    with passwords.mac_ram_disk() as root:
        assert root == mount and (root / ".metadata_never_index").exists()
    assert detached == [["hdiutil", "detach", "/dev/disk9", "-force"]]
    fail = True
    with pytest.raises(Fail):
        with passwords.mac_ram_disk():
            pass
    assert detached[-1] == ["hdiutil", "detach", "/dev/disk9", "-force"] and len(detached) == 2
