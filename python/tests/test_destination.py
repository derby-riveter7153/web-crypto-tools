"""Backing up to a folder on a drive: markers, unplugged drives, FAT32, free space."""
from __future__ import annotations

import io
import json
import os
import shutil
import sys
from collections import namedtuple

import pytest

from conftest import ROOT
from wct import destination as d

ALICE = json.loads((ROOT / "vectors" / "key.json").read_text())["vectors"][0]


def test_normalize():
    assert d.normalize("gdrive:backups/photos") == "gdrive:backups/photos"
    assert d.normalize("gdrive:") == "gdrive:"
    assert d.normalize("/Volumes/Backup/photos/") == "/Volumes/Backup/photos"
    assert d.normalize("/Volumes/Backup//x/../photos") == "/Volumes/Backup/photos"
    assert d.normalize("~/backups") == os.path.expanduser("~/backups")
    for bad in ("backups", "gdrive/backups:x", "./x", ""):
        with pytest.raises(d.DestinationError, match="neither an rclone remote"):
            d.normalize(bad)


def test_volume_root():
    assert d.volume_root("/Volumes/Backup/wct/photos") == "/Volumes/Backup"
    assert d.volume_root("/Volumes/My Passport") == "/Volumes/My Passport"
    assert d.volume_root("/media/alice/USB/x") == "/media/alice/USB"
    assert d.volume_root("/run/media/alice/USB/x") == "/run/media/alice/USB"
    assert d.volume_root("/mnt/backup/x") == "/mnt/backup"
    assert d.volume_root("/Users/alice/backups") is None
    assert d.volume_root("/Volumes") is None


def test_prepare_and_require(tmp_path):
    dest = str(tmp_path / "drive" / "wct" / "photos")
    assert d.prepare(dest, "photos") == []
    assert json.loads(open(os.path.join(dest, ".wct-destination-photos")).read())["source"] == "photos"
    d.require(dest, "photos")
    d.require("gdrive:backups", "photos")  # remotes aren't checked here
    with pytest.raises(d.DestinationError, match="isn't marked as this source's backup folder"):
        d.require(dest, "other")
    os.rename(tmp_path / "drive", tmp_path / "gone")
    with pytest.raises(d.DestinationError, match="doesn't exist: is the backup drive connected"):
        d.require(dest, "photos")


def test_unmounted_volume(tmp_path, monkeypatch):
    vol = tmp_path / "Volumes" / "Backup"
    vol.mkdir(parents=True)  # a plain folder where the drive would be mounted
    monkeypatch.setattr(d, "volume_root", lambda p: str(vol) if p.startswith(str(vol)) else None)
    dest = str(vol / "photos")
    with pytest.raises(d.DestinationError, match="isn't mounted: connect the drive"):
        d.prepare(dest, "photos")
    assert not os.path.exists(dest)  # nothing written where the drive would be
    with pytest.raises(d.DestinationError, match="the backup drive isn't connected: .* isn't mounted"):
        d.require(dest, "photos")


def test_mount_tables():
    mac = ("/dev/disk3s1s1 on / (apfs, sealed, local, read-only, journaled)\n"
           "devfs on /dev (devfs, local, nobrowse)\n"
           "/dev/disk4s1 on /Volumes/NO NAME (msdos, local, nodev, nosuid, noowners, noatime)\n"
           "/dev/disk5s1 on /Volumes/My Passport (exfat, local, nodev, nosuid, noowners)\n"
           "map auto_home on /System/Volumes/Data/home (autofs, automounted, nobrowse)\n")
    m = d.parse_macos_mount(mac)
    assert ("/Volumes/NO NAME", "msdos") in m and ("/", "apfs") in m
    assert d.type_for("/Volumes/NO NAME/wct/photos", m) == "msdos"
    assert d.type_for("/Volumes/My Passport/x", m) == "exfat"
    assert d.type_for("/Volumes/NO NAMEX/x", m) == "apfs"  # not a prefix match on names
    linux = ("/dev/sda1 / ext4 rw,relatime 0 0\n"
             "/dev/sdb1 /media/alice/MY\\040USB vfat rw,nosuid 0 0\n")
    m = d.parse_proc_mounts(linux)
    assert d.type_for("/media/alice/MY USB/backups", m) == "vfat"
    assert d.type_for("/home/alice", m) == "ext4"
    assert d.type_for("/x", []) is None


def test_fs_type_here(tmp_path):
    assert d.fs_type(str(tmp_path)) or sys.platform not in ("linux", "darwin")


def test_check_room(tmp_path, monkeypatch):
    dest = str(tmp_path)
    d.check_room(dest, 1000)
    d.check_room("gdrive:x", 10 ** 15)  # remotes aren't checked here
    monkeypatch.setattr(d, "fs_type", lambda p: "msdos")
    d.check_room(dest, d.FAT_MAX - d.ROOM - 1)
    with pytest.raises(d.DestinationError, match="FAT32 .* can't hold files over 4 GiB, and this archive is 5.0 GiB"):
        d.check_room(dest, 5 * 1024 ** 3)
    assert "FAT32" in d.prepare(str(tmp_path / "fat"), "x")[0]
    monkeypatch.setattr(d, "fs_type", lambda p: "apfs")
    Usage = namedtuple("Usage", "total used free")
    monkeypatch.setattr(d.shutil, "disk_usage", lambda p: Usage(10 ** 12, 0, 3 * 1024 ** 3))
    d.check_room(dest, 2 * 1024 ** 3)
    with pytest.raises(d.DestinationError, match="not enough room .* needs 5.0 GiB, 3.0 GiB is free"):
        d.check_room(dest, 5 * 1024 ** 3)


# ---- the command line --------------------------------------------------------------------

def _age_ok():
    from wct import agecli
    try:
        agecli.check_version(agecli.age())
        return True
    except agecli.AgeError:
        return False


@pytest.mark.skipif(not (_age_ok() and (os.environ.get("WCT_RCLONE") or shutil.which("rclone"))),
                    reason="needs age 1.3+ and rclone (WCT_AGE, WCT_RCLONE)")
def test_cli_with_a_drive(tmp_path, monkeypatch, capsys):
    from wct.cli import main
    monkeypatch.setenv("WCT_HOME", str(tmp_path / "home"))
    monkeypatch.setenv("RCLONE_CONFIG", "/dev/null")
    src = tmp_path / "src"
    src.mkdir()
    (src / "a.txt").write_text("hello")
    ident = tmp_path / "key.txt"
    ident.write_text(ALICE["identity"] + "\n")
    drive = tmp_path / "drive"
    dest = drive / "wct" / "docs"

    def run(*argv):
        monkeypatch.setattr(sys, "stdin", io.StringIO(""))
        code = main(list(argv))
        out, err = capsys.readouterr()
        return code, out, err

    code, out, err = run("source", "add", str(src), "--label", "docs", "--remote", "backups",
                         "--recipient", ALICE["recipient"])
    assert code == 1 and "neither an rclone remote" in err
    code, out, err = run("source", "add", str(src), "--label", "docs", "--remote", str(dest),
                         "--recipient", ALICE["recipient"])
    assert code == 0 and "(a folder; marked for this source)" in out, err
    assert (dest / ".wct-destination-docs").is_file()
    code, out, err = run("kit")  # a public key only: nothing to recover it from on paper
    assert code == 2 and "no key made from a secret" in err
    code, out, err = run("backup", "--base", "--identity-file", str(ident))
    assert code == 0 and "checked, local copy deleted" in out, err
    assert len(list(dest.glob("*-base.backup.tar"))) == 1
    # the drive is unplugged: refused up front, nothing written
    os.rename(drive, tmp_path / "unplugged")
    for argv in (("backup", "--identity-file", str(ident)), ("check",), ("download", "--to", str(tmp_path / "dl"))):
        code, out, err = run(*argv)
        assert code == 1 and "is the backup drive connected?" in err, (argv, err)
    assert not drive.exists() and not (tmp_path / "dl").exists()
    os.rename(tmp_path / "unplugged", drive)
    (src / "a.txt").write_text("hello again, longer")
    code, out, err = run("backup", "--identity-file", str(ident))
    assert code == 0 and "UPDATED    a.txt" in out, err
    code, out, err = run("check")
    assert code == 0 and out.count("OK ") == 2
    # archives copied to a new drive: marked again with source edit
    new = tmp_path / "new-drive" / "docs"
    shutil.copytree(dest, new, ignore=shutil.ignore_patterns(".wct-destination-*"))
    code, out, err = run("source", "edit", "--remote", str(new))
    assert code == 0 and (new / ".wct-destination-docs").is_file(), err
    code, out, err = run("check")
    assert code == 0 and out.count("OK ") == 2
