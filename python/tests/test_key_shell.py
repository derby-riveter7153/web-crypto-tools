"""spec/key.md section 7, the worked example with shell tools: run its command blocks in one
bash session and check that each prints exactly the output block shown after it.

The reference `argon2` program isn't installed here, so a stand-in takes its place: it accepts
only the arguments the example uses (salt as raw bytes, -id -t 3 -m 18 -p 1 -l 32 -r) and the
password on standard input, and computes Argon2id with libsodium, as wct does.
"""
from __future__ import annotations

import os
import re
import shutil
import subprocess
import sys

import pytest

from conftest import ROOT, keygen_available

SHIM = r'''import sys, nacl.pwhash
args = sys.argv[1:]
assert args[1:] == ["-id", "-t", "3", "-m", "18", "-p", "1", "-l", "32", "-r"], args
salt = __import__("os").fsencode(args[0])
assert len(salt) == 16, salt
pw = sys.stdin.buffer.read()
print(nacl.pwhash.argon2id.kdf(32, pw, salt, opslimit=3, memlimit=1 << 28).hex())
'''


def blocks():
    text = (ROOT / "spec" / "key.md").read_text()
    section = text.split("## 7. Worked example")[1].split("\n## ")[0]
    pairs = re.findall(r"```sh\n(.*?)```\n\n```text\n(.*?)```", section, re.S)
    assert len(pairs) == 5, "each sh block is followed by its text block"
    return pairs


@pytest.mark.skipif(not (keygen_available() and shutil.which("bash") and shutil.which("xxd")
                         and shutil.which("shasum")), reason="needs bash, xxd, shasum and age-keygen")
def test_worked_example_runs_as_printed(tmp_path):
    from wct import agecli
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    shim = bin_dir / "argon2"
    shim.write_text(f"#!{sys.executable}\n{SHIM}")
    shim.chmod(0o755)
    (bin_dir / "age-keygen").symlink_to(agecli.age_keygen())
    pairs = blocks()
    marker = "@@@ next block @@@"
    script = f"\necho '{marker}'\n".join(code for code, _ in pairs)
    env = {**os.environ, "PATH": f"{bin_dir}{os.pathsep}{os.environ['PATH']}", "LC_ALL": "C"}
    r = subprocess.run(["bash", "-e", "-c", script], cwd=tmp_path, env=env, capture_output=True, text=True)
    assert r.returncode == 0, r.stderr
    outputs = r.stdout.split(f"{marker}\n")
    assert outputs == [out for _, out in pairs]
    assert not (tmp_path / "identity.txt").exists()


def test_worked_example_matches_the_first_vector():
    import json
    v = json.loads((ROOT / "vectors" / "key.json").read_text())["vectors"][0]
    shown = [out.strip() for _, out in blocks()]
    assert shown[1] == v["salt_hex"] and shown[2] == v["seed_hex"] and shown[3] == v["identity"]
    assert shown[4] == v["fingerprint"].replace("-", "")
    code = blocks()[0][0]
    assert f"ID='{v['id']}'" in code and f"PASSWORD='{v['password']}'" in code
