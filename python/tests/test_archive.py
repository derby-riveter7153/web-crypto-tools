from __future__ import annotations

import io
import json
import os
import shutil
import subprocess
import sys
import tarfile
import time

import pytest

from conftest import ROOT
from wct import agecli, archive, backup, catalog, destination, excludes, manifest, restore, verify

KEYS = json.loads((ROOT / "vectors" / "key.json").read_text())["vectors"]
ALICE = KEYS[0]


def age_ok() -> bool:
    try:
        agecli.check_version(agecli.age())
        return True
    except agecli.AgeError:
        return False


needs_age = pytest.mark.skipif(not age_ok(), reason="no age 1.3+ (wct install-age, or set WCT_AGE)")


# ---- excludes -----------------------------------------------------------------------------

def test_excludes():
    ex = excludes.Excludes(["*.tmp", "Projects/build", "Caches/", "[ab]?.log"])
    m = ex.match
    assert m(".DS_Store", False) and m("a/b/.DS_Store", False)
    assert m("x/._foo", False) and m(".Spotlight-V100", True) and not m(".Spotlight-V100", False)
    assert m("Icon\r", False) and not m("Icon", False)
    assert m("deep/x.tmp", False) and not m("x.tmpl", False)
    assert m("Projects/build", True) and not m("other/Projects/build", True)
    assert m("a/Caches", True) and not m("a/Caches", False)
    assert m("a1.log", False) and not m("c1.log", False) and not m("a/1.log", False)
    assert not m(".localized", False)
    assert excludes.Excludes([], defaults=False).match(".DS_Store", False) is None
    for bad in ("", "a/../b", "[abc"):
        with pytest.raises(excludes.PatternError):
            excludes.Pattern(bad)


def test_hashing_reader_pads_and_truncates():
    r = archive._HashingReader(io.BytesIO(b"abc"), 5)
    assert r.read() == b"abc\0\0" and r.short
    r = archive._HashingReader(io.BytesIO(b"abcdef"), 4)
    assert r.read(10) == b"abcd" and r.grew()


def test_sums_escaping():
    lines = manifest.sums_line("a" * 64, b"data/x") + manifest.sums_line("b" * 64, b"data/new\nline\\x")
    assert lines.split(b"\n")[1].startswith(b"\\" + b"b" * 64)
    assert manifest.parse_sums(lines) == {b"data/x": "a" * 64, b"data/new\nline\\x": "b" * 64}


def test_ustar_header_base256():
    h = archive.ustar_header("payload.tar.age", 9 * 1024 ** 3, 0)
    assert h[124] == 0x80 and int.from_bytes(h[125:136], "big") == 9 * 1024 ** 3
    ti = tarfile.TarInfo.frombuf(h, "utf-8", "strict")
    assert ti.size == 9 * 1024 ** 3 and ti.name == "payload.tar.age"


# ---- making archives ----------------------------------------------------------------------

def make_source(tmp_path):
    src = tmp_path / "src"
    (src / "a" / "b").mkdir(parents=True)
    (src / "empty").mkdir()
    (src / "a" / "one.txt").write_text("one\n")
    (src / "a" / "b" / "two.bin").write_bytes(os.urandom(200_000))
    (src / "Cre\u0300me.txt").write_text("decomposed")
    (src / "line\u2028sep").write_text("u2028")
    (src / ".DS_Store").write_text("x")
    (src / "same-size.txt").write_text("AAAA")
    with open(os.fsencode(src) + b"/bad\xff.txt", "wb") as f:
        f.write(b"non-utf8 name")
    (src / "back\\slash").write_text("bs")
    (src / "new\nline").write_text("nl")
    (src / "zero").write_text("")
    os.symlink("a/one.txt", src / "link")
    os.mkfifo(src / "fifo")
    return src


@pytest.fixture
def env(tmp_path, monkeypatch):
    monkeypatch.setenv("WCT_HOME", str(tmp_path / "home"))
    src = make_source(tmp_path)
    s = catalog.Source("test")
    cfg = {"catalog": 1, "label": "test", "path": str(src),
           "keys": [{"scheme": archive.KEY_SCHEME, "secret": "words", "identifier": ALICE["id"],
                     "public_key": ALICE["recipient"], "fingerprint": ALICE["fingerprint"]}],
           "remote": str(tmp_path / "remote"), "default_excludes": True, "exclude": ["*.tmp"]}
    s.save(cfg)
    destination.prepare(cfg["remote"], "test")  # as wct source add does for a folder
    return tmp_path, src, s, cfg


def local_upload(s, cfg):
    """What backup.upload does, without rclone: move into the 'remote' folder and record."""
    out = []
    for p in s.pending(cfg):
        rec = json.loads(p.read_text())
        dest = os.path.join(cfg["remote"], f"{rec['name']}.backup.tar")
        os.makedirs(cfg["remote"], exist_ok=True)
        shutil.move(str(p.with_name(f"{rec['name']}.backup.tar")), dest)
        if rec["kind"] == "base":
            shutil.move(str(p.with_name(f"{rec['name']}.base-manifest.jsonl")), s.base_manifest_path)
        s.add_archive(rec)
        p.unlink()
        out.append(dest)
    return out


def statuses(result):
    return {(c.status, c.path) for c in result.changes}


def test_archive_names_group_by_base():
    from datetime import datetime, timezone
    t1 = datetime(2026, 12, 16, 5, 16, 0, tzinfo=timezone.utc)
    t2 = datetime(2026, 12, 23, 5, 16, 0, tzinfo=timezone.utc)
    base = backup.archive_name("photos", "base", t1)
    assert base == "photos-2026-12-16T051600Z-base"
    assert backup.archive_name("photos", "delta", t2, base) == "photos-2026-12-16T051600Z-delta-2026-12-23T051600Z"
    names = sorted([base, backup.archive_name("photos", "delta", t2, base),
                    backup.archive_name("photos", "base", t2)])
    assert names[1].startswith(base[:-5])  # a base, then its deltas, then the next base
    rd = archive.readme({"name": names[1], "kind": "delta", "base": "a3e9c2d4", "keys": []}).decode()
    assert "restore its base (photos-2026-12-16T051600Z-base.backup.tar, id a3e9c2d4) first" in rd


@needs_age
def test_history_groups_each_base_with_its_deltas(env, capsys):
    from wct import cli_archive
    tmp, src, s, cfg = env
    for kind in ("base", "delta", "delta", "base", "delta"):
        backup.make(s, cfg, kind, ALICE["identity"])
        local_upload(s, cfg)
        time.sleep(1.01)  # names hold the time to the second
    names = [r["name"] for r in s.archives()]
    assert names == sorted(names)
    assert names[1].startswith(names[0][:-5] + "-delta-") and names[4].startswith(names[3][:-5] + "-delta-")
    cli_archive.cmd_history(type("A", (), {"source": "test"})())
    groups = capsys.readouterr().out.split("\n\n")
    assert len(groups) == 2
    assert groups[0].count("superseded, can be deleted") == 3
    assert "current base" in groups[1] and "latest" in groups[1]


@needs_age
def test_base_delta_verify_restore(env):
    tmp, src, s, cfg = env
    r = backup.make(s, cfg, "base", ALICE["identity"])
    st = statuses(r)
    assert ("EXCLUDED", ".DS_Store") in st and ("SKIPPED", "fifo") in st
    assert ("NEW", os.fsdecode(b"bad\xff.txt")) in st and ("NEW", "link") in st and ("NEW", "empty") in st
    [base] = local_upload(s, cfg)
    info = archive.open_wrapper(base).info
    assert info["kind"] == "base" and info["keys"][0]["fingerprint"] == ALICE["fingerprint"]
    assert "payload" in info and "path" not in json.dumps(info)  # no file names in public metadata

    time.sleep(0.02)
    (src / "a" / "one.txt").write_text("ONE changed\n")
    os.chmod(src / "a" / "b" / "two.bin", 0o600)
    (src / "back\\slash").unlink()
    (src / "c.txt").write_text("new")
    os.unlink(src / "link")
    os.symlink("c.txt", src / "link")
    # replaced in place, same size, old modification time (as cp -p does)
    old = os.stat(src / "same-size.txt")
    (src / "same-size.txt").unlink()
    (src / "same-size.txt").write_text("BBBB")
    os.utime(src / "same-size.txt", ns=(old.st_atime_ns, old.st_mtime_ns))
    (src / "x.tmp").write_text("excluded by the source's pattern")
    r = backup.make(s, cfg, "delta", ALICE["identity"])
    st = statuses(r)
    assert ("UPDATED", "a/one.txt") in st
    assert ("UPDATED", "same-size.txt") in st
    assert ("METADATA", "a/b/two.bin") in st
    assert ("NEW", "c.txt") in st and ("UPDATED", "link") in st
    assert ("DELETED", "back\\slash") in st and ("EXCLUDED", "x.tmp") in st
    assert ("NO_CHANGE", "zero") in st
    [delta] = local_upload(s, cfg)
    rec = s.archives()[1]
    assert rec["stored_files"] == 3  # one.txt, same-size.txt, c.txt

    for path in (base, delta):
        rep = verify.verify(archive.open_wrapper(path), ALICE["identity"])
        assert rep.ok, (rep.problems, rep.statuses)
    out = tmp / "out"
    rr = restore.restore(archive.open_wrapper(base), archive.open_wrapper(delta), ALICE["identity"], str(out))
    assert rr.ok, (rr.problems, rr.statuses)
    diff = subprocess.run(["diff", "-r", "--no-dereference", str(src), str(out)], capture_output=True, text=True)
    assert sorted(diff.stdout.splitlines()) == sorted([f"Only in {src}: .DS_Store", f"Only in {src}: fifo",
                                                      f"Only in {src}: x.tmp"])
    for rel in ("a/b/two.bin", "same-size.txt", "a"):
        a, b = os.lstat(src / rel), os.lstat(out / rel)
        assert (a.st_mode, a.st_mtime_ns) == (b.st_mode, b.st_mtime_ns), rel
    assert os.readlink(out / "link") == "c.txt"

    # base alone: the state at the base
    rr = restore.restore(archive.open_wrapper(base), None, ALICE["identity"], str(tmp / "out-base"))
    assert rr.ok and (tmp / "out-base" / "a" / "one.txt").read_text() == "one\n"
    assert (tmp / "out-base" / "back\\slash").exists()

    # stock tools: tar | age -d | tar -x, then sha256sum -c, base then delta
    if shutil.which("tar") and shutil.which("sha256sum"):
        ident = tmp / "id.txt"
        ident.write_text(ALICE["identity"] + "\n")
        stock = tmp / "stock"
        stock.mkdir()
        for path in (base, delta):
            subprocess.run(f"tar -xOf {path} payload.tar.age | {agecli.age()} -d -i {ident} | tar -x 2>/dev/null",
                           shell=True, cwd=stock, check=True)
            subprocess.run(["sha256sum", "--quiet", "-c", "SHA256SUMS"], cwd=stock, check=True)
        assert (stock / "data" / "a" / "one.txt").read_text() == "ONE changed\n"
        assert (stock / "data" / "back\\slash").exists()  # stock tools keep deleted files


@needs_age
def test_delta_refused_without_base_or_after_key_change(env):
    tmp, src, s, cfg = env
    with pytest.raises(backup.BackupError, match="no base"):
        backup.make(s, cfg, "delta", ALICE["identity"])
    backup.make(s, cfg, "base", ALICE["identity"])
    local_upload(s, cfg)
    cfg["keys"].append({"public_key": KEYS[1]["recipient"], "fingerprint": KEYS[1]["fingerprint"]})
    with pytest.raises(backup.BackupError, match="keys changed"):
        backup.make(s, cfg, "delta", ALICE["identity"])


@needs_age
def test_two_recipients(env):
    tmp, src, s, cfg = env
    cfg["keys"].append({"public_key": KEYS[1]["recipient"], "fingerprint": KEYS[1]["fingerprint"]})
    backup.make(s, cfg, "base", ALICE["identity"])
    [path] = local_upload(s, cfg)
    w = archive.open_wrapper(path)
    assert [k["fingerprint"] for k in w.info["keys"]] == [ALICE["fingerprint"]]  # derived keys only
    for k in (ALICE, KEYS[1]):
        assert verify.verify(w, k["identity"]).ok
    with pytest.raises(archive.ArchiveError, match="doesn.t open"):
        verify.verify(w, KEYS[3]["identity"])  # [2] is alice again


@needs_age
def test_damage_is_detected(env):
    tmp, src, s, cfg = env
    backup.make(s, cfg, "base", ALICE["identity"])
    [path] = local_upload(s, cfg)
    w = archive.open_wrapper(path)
    data = bytearray(open(path, "rb").read())
    flipped = tmp / "flipped.backup.tar"
    data[w.payload_offset + w.payload_size // 2] ^= 1
    flipped.write_bytes(data)
    with pytest.raises(archive.ArchiveError, match="SHA-256 doesn't match"):
        verify.verify(archive.open_wrapper(str(flipped)), ALICE["identity"])
    truncated = tmp / "truncated.backup.tar"
    truncated.write_bytes(open(path, "rb").read()[: w.payload_offset + 1000])
    with pytest.raises(archive.ArchiveError):
        archive.open_wrapper(str(truncated))
    (tmp / "not.tar").write_bytes(b"hello")
    with pytest.raises(archive.ArchiveError, match="not a tar"):
        archive.open_wrapper(str(tmp / "not.tar"))


def crafted(tmp, entries, name="evil"):
    """A wrapper whose payload holds the given (TarInfo, bytes) entries, plus a matching
    manifest-less ending: for checking that readers refuse unsafe paths."""
    info = {"format": archive.FORMAT, "version": 1, "id": "00000000-0000-4000-8000-000000000000",
            "name": f"x-2026-01-01T000000Z-base", "kind": "base", "created": "2026-01-01T00:00:00Z",
            "keys": []}

    def produce(stream):
        with tarfile.open(fileobj=stream, mode="w|", format=tarfile.PAX_FORMAT) as t:
            b = json.dumps({"format": archive.PAYLOAD_FORMAT, "version": 1, **{k: info[k] for k in ("id", "name", "kind", "created")}}).encode()
            ti = tarfile.TarInfo("BACKUP-INFO.json")
            ti.size = len(b)
            t.addfile(ti, io.BytesIO(b))
            for ti, data in entries:
                t.addfile(ti, io.BytesIO(data) if data is not None else None)
            m = json.dumps({"manifest": 1, "id": info["id"], "kind": "base"}).encode() + b"\n"
            ti = tarfile.TarInfo("MANIFEST.jsonl")
            ti.size = len(m)
            t.addfile(ti, io.BytesIO(m))
    path = str(tmp / f"{name}.backup.tar")
    archive.write_wrapper(path, info, [ALICE["recipient"]], produce)
    return archive.open_wrapper(path)


def _ti(name, kind=tarfile.REGTYPE, data=b"", link=""):
    ti = tarfile.TarInfo(name)
    ti.type = kind
    ti.size = len(data) if kind == tarfile.REGTYPE else 0
    ti.linkname = link
    return ti, (data if kind == tarfile.REGTYPE else None)


@needs_age
def test_restore_refuses_unsafe_paths(tmp_path):
    w = crafted(tmp_path, [_ti("data/../escape.txt", data=b"x")], "dotdot")
    with pytest.raises(archive.ArchiveError, match="unsafe path"):
        restore.restore(w, None, ALICE["identity"], str(tmp_path / "o1"))
    assert not (tmp_path / "escape.txt").exists()
    w = crafted(tmp_path, [_ti("data/link", tarfile.SYMTYPE, link=str(tmp_path)),
                           _ti("data/link/planted.txt", data=b"x")], "through-symlink")
    rr = restore.restore(w, None, ALICE["identity"], str(tmp_path / "o2"))
    assert any("symlink" in p for p in rr.problems)
    assert not (tmp_path / "planted.txt").exists()


def test_restore_renames_collisions(tmp_path, monkeypatch):
    """A case-insensitive disk, simulated: Photo.jpg and photo.jpg can't both exist."""
    real_lexists = os.path.lexists

    def ci_lexists(p):
        d, n = os.path.split(p)
        return real_lexists(p) or (os.path.isdir(d) and any(x.lower() == n.lower() for x in os.listdir(d)))
    monkeypatch.setattr(restore.os.path, "lexists", ci_lexists)
    rep = restore.RestoreReport()
    t = restore.Target(str(tmp_path), rep)
    assert t.file("Photo.jpg").endswith("Photo.jpg")
    assert t.file("photo.jpg").endswith("photo (2).jpg")
    assert t.dir("Dir").endswith("Dir") and t.dir("dir").endswith("dir (2)")
    assert t.file("dir/x").endswith("dir (2)/x")
    assert rep.renamed == [("photo.jpg", "photo (2).jpg"), ("dir", "dir (2)")]


# ---- the command line, with rclone ---------------------------------------------------------

def rclone_ok():
    return bool(os.environ.get("WCT_RCLONE") or shutil.which("rclone"))


@needs_age
@pytest.mark.slow
@pytest.mark.skipif(not rclone_ok(), reason="no rclone (set WCT_RCLONE)")
def test_cli_flow(tmp_path, monkeypatch, capsys):
    from wct.cli import main
    monkeypatch.setenv("WCT_HOME", str(tmp_path / "home"))
    monkeypatch.setenv("RCLONE_CONFIG", "/dev/null")
    src = tmp_path / "src"
    (src / "sub").mkdir(parents=True)
    (src / "a.txt").write_text("hello")
    (src / "sub" / "b.txt").write_text("b")
    remote = tmp_path / "remote" / "backups"
    secret = ALICE["secret"]

    def run(argv, stdin=""):
        monkeypatch.setattr(sys, "stdin", io.StringIO(stdin))
        code = main(argv)
        out, err = capsys.readouterr()
        return code, out, err

    code, out, err = run(["source", "add", str(src), "--label", "demo", "--remote", str(remote),
                          "--id", ALICE["id"]], f"{secret}\n{secret}\n")
    assert code == 0 and ALICE["fingerprint"] in out, err
    code, out, err = run(["backup", "--base"], secret + "\n")
    assert code == 0, err
    assert "NEW        a.txt" in out and "checked, local copy deleted" in out
    code, out, err = run(["backup"], "abandon " * 7 + "about\n")
    assert code == 1 and "doesn't match the key" in err
    time.sleep(0.02)
    (src / "a.txt").write_text("hello again")
    code, out, err = run(["backup", "-s", "demo"], secret + "\n")
    assert code == 0 and "UPDATED    a.txt" in out, err
    code, out, err = run(["history"])
    assert "current base" in out and "latest" in out
    # names group each base with its deltas
    names = sorted(p.name for p in remote.glob("*.backup.tar"))
    assert len(names) == 2 and names[0].endswith("-base.backup.tar")
    assert names[1].startswith(names[0][:-len("-base.backup.tar")] + "-delta-20")
    # the recovery kit: the same text as src/kit.js makes, plus this source's archives
    code, out, err = run(["kit", "--shares", "909cd4dc:2:3", "--where", "Second drive, in the safe"])
    assert code == 0, err
    from wct import kit
    k = kit.make_kit({"title": "demo", "keys": [{"id": ALICE["id"], "mode": "words", "fingerprint": ALICE["fingerprint"]}],
                      "set": "909cd4dc", "k": 2, "n": 3,
                      "where": f"Folder {remote} on an external drive\nSecond drive, in the safe"})
    assert "age1pq1" not in out
    assert out.startswith(kit.kit_text(k, kit.FROZEN))
    s = catalog.resolve("demo")
    assert f"Current base  {s.current_base()['name']}.backup.tar" in out
    assert f"Latest delta  {s.latest_delta()['name']}.backup.tar" in out
    code, out, err = run(["kit", "--shares", "909cd4dc:3"])
    assert code == 2 and "SET:K:N" in err
    code, out, err = run(["kit", "--shares", "909cd4dc:4:3"])
    assert code == 2 and "k of n" in err
    code, out, err = run(["kit", "--out", str(tmp_path / "kit.txt")])
    assert code == 0 and (tmp_path / "kit.txt").read_text().startswith("RECOVERY KIT: demo")
    code, out, err = run(["check"])
    assert code == 0 and out.count("OK ") == 2
    code, out, err = run(["download", "--to", str(tmp_path / "dl")])
    assert code == 0, err
    files = sorted(str(p) for p in (tmp_path / "dl").glob("*.backup.tar"))
    code, out, err = run(["verify", files[1]], secret + "\n")
    assert code == 0 and "0 mismatch" in out, err
    code, out, err = run(["restore", *files, "--to", str(tmp_path / "out")], secret + "\n")
    assert code == 0, err
    assert (tmp_path / "out" / "a.txt").read_text() == "hello again"
    # damage in the remote is found by check
    victim = sorted(remote.glob("*-delta-*.backup.tar"))[0]
    data = bytearray(victim.read_bytes())
    data[-2000] ^= 1
    victim.write_bytes(data)
    code, out, err = run(["check"])
    assert code == 1 and "MISMATCH" in out
    code, out, err = run(["source", "remove"], "")
    assert code == 2
    code, out, err = run(["source", "remove", "--confirm", "demo"])
    assert code == 0 and not catalog.sources()


@needs_age
@pytest.mark.skipif(not rclone_ok(), reason="no rclone (set WCT_RCLONE)")
def test_upload_falls_back_to_download_when_remote_has_no_hash(env, monkeypatch):
    tmp, src, s, cfg = env
    real = os.environ.get("WCT_RCLONE") or shutil.which("rclone")
    fake = tmp / "rclone-nohash"
    fake.write_text(f'#!/bin/sh\nif [ "$1" = hashsum ]; then echo "                                                                  x"; exit 0; fi\nexec {real} "$@"\n')
    fake.chmod(0o755)
    monkeypatch.setenv("WCT_RCLONE", str(fake))
    monkeypatch.setenv("RCLONE_CONFIG", "/dev/null")
    backup.make(s, cfg, "base", ALICE["identity"])
    [pending] = s.pending(cfg)
    rec = backup.upload(s, cfg, pending)
    assert rec["remote_checked"] and not s.pending(cfg)
    from wct import rclone
    remote = rclone.join(cfg["remote"], rec["name"] + ".backup.tar")
    assert rclone.check(remote, rec["wrapper_size"], rec["wrapper_sha256"]) == "no-hash"


# ---- Ctrl-C ---------------------------------------------------------------------------------

@needs_age
@pytest.mark.parametrize("where", ["while writing", "while hashing", "while recording"])
def test_interrupted_backup_leaves_nothing(env, monkeypatch, capfd, where):
    tmp, src, s, cfg = env
    def stop(*a, **k):
        raise KeyboardInterrupt
    target = {"while writing": (manifest, "write"), "while hashing": (archive, "sha256_file"),
              "while recording": (backup, "write_atomic")}[where]
    if where == "while recording":  # the base manifest is written, then Ctrl-C on .pending.json
        real = backup.write_atomic
        monkeypatch.setattr(backup, "write_atomic",
                            lambda p, d: real(p, d) if p.name.endswith(".base-manifest.jsonl") else stop())
    else:
        monkeypatch.setattr(*target, stop)
    with pytest.raises(KeyboardInterrupt):
        backup.make(s, cfg, "base", ALICE["identity"])
    work = s.work_dir(cfg)
    assert not work.exists() or not any(work.iterdir())
    assert "Exception ignored" not in capfd.readouterr().err


def test_leftovers_of_an_interrupted_backup(env):
    tmp, src, s, cfg = env
    work = s.work_dir(cfg)
    work.mkdir(parents=True)
    for n in ("test-2026-01-01T000000Z-base.backup.tar", "test-2026-01-01T000000Z-base.base-manifest.jsonl",
              "test-2026-02-01T000000Z-base.backup.tar", "test-2026-02-01T000000Z-base.base-manifest.jsonl",
              "test-2026-02-01T000000Z-base.pending.json", "other-2026-01-01T000000Z-base.backup.tar", "notes.txt"):
        (work / n).write_text("x")
    assert [p.name for p in backup.leftovers(s, cfg)] == [
        "test-2026-01-01T000000Z-base.backup.tar", "test-2026-01-01T000000Z-base.base-manifest.jsonl"]


def test_interrupted_upload_says_how_to_finish(env, monkeypatch, capsys):
    from wct import cli_archive
    tmp, src, s, cfg = env
    def stop(*a, **k):
        raise KeyboardInterrupt
    monkeypatch.setattr(backup, "upload", stop)
    pending = s.work_dir(cfg) / "x.pending.json"
    with pytest.raises(KeyboardInterrupt):
        cli_archive._finish(s, cfg, pending)
    e = capsys.readouterr().err
    assert "interrupted: the archive is kept locally" in e and "finish with: wct upload -s test" in e
