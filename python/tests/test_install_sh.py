"""install.sh: a per-user install in ~/.local/share/wct, linked from ~/.local/bin."""
from __future__ import annotations

import os
import shutil
import subprocess
import sys

import pytest

from conftest import ROOT

SCRIPT = ROOT / "python" / "install.sh"
# The interpreter itself, not this test environment (which has wct installed)
PY = shutil.which(f"python{sys.version_info[0]}.{sys.version_info[1]}",
                  path=os.path.join(sys.base_prefix, "bin")) or sys.executable
BLOCK = "# >>> wct >>>"


@pytest.mark.parametrize("shell", ["sh", "bash", "dash", "zsh"])
def test_syntax(shell):
    if not shutil.which(shell):
        pytest.skip(f"no {shell}")
    subprocess.run([shell, "-n", str(SCRIPT)], check=True)


def test_is_executable():
    assert os.access(SCRIPT, os.X_OK)


def _run(home, *args):
    env = {"HOME": str(home), "PATH": "/usr/bin:/bin"}
    env.update({k: v for k, v in os.environ.items()
                if k.lower() in ("https_proxy", "http_proxy", "no_proxy", "ssl_cert_file",
                                 "pip_cert", "pip_index_url")})
    return subprocess.run(["sh", str(SCRIPT), "--python", PY, *args], env=env,
                          stdin=subprocess.DEVNULL, capture_output=True, text=True)


@pytest.mark.skipif(not os.environ.get("WCT_NETWORK_TESTS"), reason="set WCT_NETWORK_TESTS=1")
def test_install_update_uninstall(tmp_path):
    home = tmp_path / "home dir"  # a space, as in some home folders
    home.mkdir()
    (home / ".zshrc").write_text("export FOO=1\n")
    (home / ".bash_profile").write_text("alias ll='ls -l'\n")
    for _ in range(2):  # the second run updates in place
        r = _run(home, "--profile", "--no-tools")
        assert r.returncode == 0, r.stderr
    link = home / ".local" / "bin" / "wct"
    assert link.is_symlink() and str(home / ".local" / "share" / "wct") in os.readlink(link)
    assert subprocess.run([str(link), "--help"], capture_output=True).returncode == 0
    for name in (".zshrc", ".bashrc", ".bash_profile"):
        assert (home / name).read_text().count(BLOCK) == 1, name
    assert not (home / ".profile").exists()  # bash reads ~/.bash_profile at login here
    if shutil.which("bash"):
        out = subprocess.run(["bash", "-lc", "command -v wct"], env={"HOME": str(home), "PATH": "/usr/bin:/bin"},
                             capture_output=True, text=True).stdout.strip()
        assert out == str(link)
    r = _run(home, "--uninstall")
    assert r.returncode == 0, r.stderr
    assert not link.exists() and not (home / ".local" / "share" / "wct").exists()
    assert (home / ".zshrc").read_text() == "export FOO=1\n"
    assert (home / ".bash_profile").read_text() == "alias ll='ls -l'\n"


def test_refuses_old_python(tmp_path):
    fake = tmp_path / "python3"
    fake.write_text("#!/bin/sh\n"
                    "case \"$*\" in *version_info*) exit 1 ;; *) echo 3.8.10 ;; esac\n")
    fake.chmod(0o755)
    r = subprocess.run(["sh", str(SCRIPT), "--python", str(fake), "--no-profile", "--no-tools"],
                       env={"HOME": str(tmp_path), "PATH": "/usr/bin:/bin"},
                       stdin=subprocess.DEVNULL, capture_output=True, text=True)
    assert r.returncode == 1 and "3.8.10; wct needs Python 3.9 or later" in r.stderr
    assert not (tmp_path / ".local").exists()
