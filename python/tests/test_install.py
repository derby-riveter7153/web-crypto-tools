from __future__ import annotations

import hashlib
import io
import os
import subprocess
import sys
import tarfile
from pathlib import Path

import pytest

from wct import install

FAKE_AGE = b"#!/bin/sh\necho " + install.AGE_VERSION.encode() + b"\n"


def make_tarball(path: Path, members: dict[str, bytes], symlink: str | None = None) -> str:
    with tarfile.open(path, "w:gz") as tar:
        for name, data in members.items():
            info = tarfile.TarInfo(name)
            info.size, info.mode = len(data), 0o755
            tar.addfile(info, io.BytesIO(data))
        if symlink:
            info = tarfile.TarInfo(symlink)
            info.type, info.linkname = tarfile.SYMTYPE, "/etc/passwd"
            tar.addfile(info)
    return hashlib.sha256(path.read_bytes()).hexdigest()


@pytest.fixture
def host_key():
    try:
        return install.platform_key()
    except install.InstallError:
        pytest.skip("no pinned build for this machine")


def test_platform_keys():
    assert install.platform_key("Darwin", "arm64") == "darwin-arm64"
    assert install.platform_key("Darwin", "x86_64") == "darwin-amd64"
    assert install.platform_key("Linux", "aarch64") == "linux-arm64"
    with pytest.raises(install.InstallError):
        install.platform_key("Windows", "AMD64")
    assert install.tarball_url("darwin-arm64") == (
        "https://github.com/FiloSottile/age/releases/download/v1.4.0/age-v1.4.0-darwin-arm64.tar.gz")


def test_pinned_hashes_look_right():
    assert set(install.AGE_SHA256) == {"darwin-arm64", "darwin-amd64", "linux-amd64", "linux-arm64"}
    assert all(len(h) == 64 and int(h, 16) >= 0 for h in install.AGE_SHA256.values())


def test_installs_checked_tarball(tmp_path, monkeypatch, host_key):
    tgz = tmp_path / "age.tar.gz"
    digest = make_tarball(tgz, {"age/age": FAKE_AGE, "age/age-keygen": b"#!/bin/sh\n", "age/age-plugin-batchpass": b"#!/bin/sh\n",
                                "age/LICENSE": b"x", "age/age-plugin-pq": b"x"})
    monkeypatch.setitem(install.AGE_SHA256, host_key, digest)
    dest = tmp_path / "bin"
    paths = install.install(dest, from_file=tgz, key=host_key)
    assert sorted(p.name for p in paths) == ["age", "age-keygen", "age-plugin-batchpass"]
    assert sorted(os.listdir(dest)) == ["age", "age-keygen", "age-plugin-batchpass"]  # nothing else, no temp files
    assert os.access(dest / "age", os.X_OK)
    # reinstall over it is fine
    install.install(dest, from_file=tgz, key=host_key)


def test_refuses_wrong_hash(tmp_path, host_key):
    tgz = tmp_path / "age.tar.gz"
    make_tarball(tgz, {"age/age": FAKE_AGE, "age/age-keygen": b"x"})
    dest = tmp_path / "bin"
    with pytest.raises(install.InstallError, match="SHA-256"):
        install.install(dest, from_file=tgz, key=host_key)
    assert not dest.exists()


def test_refuses_symlink_member(tmp_path, monkeypatch, host_key):
    tgz = tmp_path / "age.tar.gz"
    digest = make_tarball(tgz, {"age/age": FAKE_AGE}, symlink="age/age-keygen")
    monkeypatch.setitem(install.AGE_SHA256, host_key, digest)
    with pytest.raises(install.InstallError, match="not a regular file"):
        install.install(tmp_path / "bin", from_file=tgz, key=host_key)


def test_refuses_wrong_version(tmp_path, monkeypatch, host_key):
    tgz = tmp_path / "age.tar.gz"
    digest = make_tarball(tgz, {"age/age": b"#!/bin/sh\necho v1.2.0\n", "age/age-keygen": b"x", "age/age-plugin-batchpass": b"x"})
    monkeypatch.setitem(install.AGE_SHA256, host_key, digest)
    with pytest.raises(install.InstallError, match="v1.2.0"):
        install.install(tmp_path / "bin", from_file=tgz, key=host_key)


@pytest.mark.skipif(not os.environ.get("WCT_NETWORK_TESTS"), reason="set WCT_NETWORK_TESTS=1")
def test_real_download(tmp_path):
    dest = tmp_path / "bin"
    install.install(dest)
    out = subprocess.run([dest / "age-keygen", "-pq"], capture_output=True, text=True).stdout
    assert "AGE-SECRET-KEY-PQ-1" in out


def test_cli_install_from_file(tmp_path, monkeypatch, host_key):
    tgz = tmp_path / "age.tar.gz"
    digest = make_tarball(tgz, {"age/age": FAKE_AGE, "age/age-keygen": b"#!/bin/sh\n", "age/age-plugin-batchpass": b"#!/bin/sh\n"})
    monkeypatch.setitem(install.AGE_SHA256, host_key, digest)
    from wct.cli import main
    assert main(["install-age", "--from", str(tgz), "--dir", str(tmp_path / "b")]) == 0
    bad = tmp_path / "bad.tar.gz"
    bad.write_bytes(tgz.read_bytes() + b"\0")
    assert main(["install-age", "--from", str(bad), "--dir", str(tmp_path / "c")]) == 1


# --- rclone: a zip, checked the same way ---------------------------------------------------

def make_zip(path: Path, key: str, members: dict[str, bytes], symlink: bool = False) -> str:
    import stat
    import zipfile
    top = f"rclone-{install.RCLONE.version}-{install.RCLONE.platform_name(key)}"
    with zipfile.ZipFile(path, "w") as z:
        for name, data in members.items():
            info = zipfile.ZipInfo(f"{top}/{name}")
            info.external_attr = ((stat.S_IFLNK if symlink else stat.S_IFREG) | 0o755) << 16
            z.writestr(info, data)
    return hashlib.sha256(path.read_bytes()).hexdigest()


def test_rclone_pins_and_urls():
    r = install.RCLONE
    assert set(r.sha256) == set(install.PLATFORMS) == set(install.AGE.sha256)
    assert all(len(h) == 64 and int(h, 16) >= 0 for h in r.sha256.values())
    assert r.url("darwin-arm64") == (
        f"https://github.com/rclone/rclone/releases/download/{r.version}/rclone-{r.version}-osx-arm64.zip")
    assert r.member("linux-amd64", "rclone") == f"rclone-{r.version}-linux-amd64/rclone"
    assert r.version_ok(f"rclone {r.version}\n- os/version: x\n") and not r.version_ok("rclone v1.0.0\n")


def test_rclone_installs_checked_zip(tmp_path, monkeypatch, host_key):
    z = tmp_path / "rclone.zip"
    fake = f"#!/bin/sh\necho 'rclone {install.RCLONE.version}'\necho '- os/version: test'\n".encode()
    digest = make_zip(z, host_key, {"rclone": fake, "README.txt": b"x"})
    monkeypatch.setitem(install.RCLONE.sha256, host_key, digest)
    from wct.cli import main
    assert main(["install-rclone", "--from", str(z), "--dir", str(tmp_path / "bin")]) == 0
    assert sorted(p.name for p in (tmp_path / "bin").iterdir()) == ["rclone"]
    assert os.access(tmp_path / "bin" / "rclone", os.X_OK)
    bad = tmp_path / "bad.zip"
    bad.write_bytes(z.read_bytes() + b"\0")
    assert main(["install-rclone", "--from", str(bad), "--dir", str(tmp_path / "c")]) == 1
    assert not (tmp_path / "c").exists()


def test_rclone_refuses_symlink_and_wrong_version(tmp_path, monkeypatch, host_key):
    z = tmp_path / "link.zip"
    monkeypatch.setitem(install.RCLONE.sha256, host_key, make_zip(z, host_key, {"rclone": b"/etc/passwd"}, symlink=True))
    with pytest.raises(install.InstallError, match="not a regular file"):
        install.install(tmp_path / "b", from_file=z, key=host_key, tool=install.RCLONE)
    z2 = tmp_path / "old.zip"
    monkeypatch.setitem(install.RCLONE.sha256, host_key, make_zip(z2, host_key, {"rclone": b"#!/bin/sh\necho 'rclone v1.0.0'\n"}))
    with pytest.raises(install.InstallError, match="v1.0.0"):
        install.install(tmp_path / "c", from_file=z2, key=host_key, tool=install.RCLONE)


def test_rclone_found_in_local_bin(tmp_path, monkeypatch):
    from wct import rclone
    monkeypatch.delenv("WCT_RCLONE", raising=False)
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setattr(Path, "home", classmethod(lambda cls: tmp_path))
    exe = tmp_path / ".local" / "bin" / "rclone"
    exe.parent.mkdir(parents=True)
    exe.write_text("#!/bin/sh\n")
    exe.chmod(0o755)
    assert rclone.binary() == str(exe)


@pytest.mark.skipif(not os.environ.get("WCT_NETWORK_TESTS"), reason="set WCT_NETWORK_TESTS=1")
def test_real_rclone_download(tmp_path):
    dest = tmp_path / "bin"
    install.install(dest, tool=install.RCLONE)
    out = subprocess.run([dest / "rclone", "version"], capture_output=True, text=True).stdout
    assert out.startswith(f"rclone {install.RCLONE.version}")
