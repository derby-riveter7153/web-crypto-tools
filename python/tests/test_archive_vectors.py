"""The committed archives in vectors/archive/: what every reader (this tool,
stock tar + age + sha256sum) must verify and restore."""

from __future__ import annotations

import base64
import hashlib
import json
import os
import shutil
import subprocess

import pytest

from conftest import ROOT
from test_archive import needs_age
from wct import agecli, archive, restore, verify

D = ROOT / "vectors" / "archive"
E = json.loads((D / "expected.json").read_text())


def listing(root) -> list[dict]:
    """The same form as expected.json's 'restored'."""
    out = []

    def visit(rel: bytes):
        full = os.fsencode(root) + (b"/" + rel if rel else b"")
        for name in sorted(os.listdir(full)):
            r = rel + b"/" + name if rel else name
            p = full + b"/" + name
            st = os.lstat(p)
            try:
                e = {"path": r.decode()}
            except UnicodeDecodeError:
                e = {"path_b64": base64.b64encode(r).decode()}
            if os.path.islink(p):
                e.update(type="symlink", target=os.readlink(p).decode(), mtime_ns=st.st_mtime_ns)
            elif os.path.isdir(p):
                e.update(type="dir", mode=f"{st.st_mode & 0o777:04o}", mtime_ns=st.st_mtime_ns)
                out.append(e)
                visit(r)
                continue
            else:
                e.update(type="file", mode=f"{st.st_mode & 0o777:04o}", mtime_ns=st.st_mtime_ns,
                         size=st.st_size, sha256=hashlib.sha256(open(p, "rb").read()).hexdigest())
            out.append(e)
    visit(b"")
    return out


def test_files_match_expected():
    for k in ("base", "delta"):
        assert archive.sha256_file(str(D / E[k]["file"])) == E[k]["wrapper_sha256"]
        w = archive.open_wrapper(str(D / E[k]["file"]))
        assert (w.info["id"], w.info["kind"]) == (E[k]["id"], k)
    assert archive.open_wrapper(str(D / E["delta"]["file"])).info["base"] == E["base"]["id"]


@needs_age
@pytest.mark.parametrize("who", ["alice", "bob"])
def test_verify_with_each_key(who):
    for k in ("base", "delta"):
        rep = verify.verify(archive.open_wrapper(str(D / E[k]["file"])), E["keys"][who]["identity"])
        assert rep.ok, (rep.problems, rep.statuses)


@needs_age
def test_restore_gives_expected(tmp_path):
    ident = E["keys"]["alice"]["identity"]
    b, d = (archive.open_wrapper(str(D / E[k]["file"])) for k in ("base", "delta"))
    rr = restore.restore(b, d, ident, str(tmp_path / "latest"))
    assert rr.ok and not rr.renamed
    assert listing(tmp_path / "latest") == E["delta"]["restored"]
    rr = restore.restore(b, None, ident, str(tmp_path / "at-base"))
    assert rr.ok
    assert listing(tmp_path / "at-base") == E["base"]["restored"]


@needs_age
@pytest.mark.skipif(not (shutil.which("tar") and shutil.which("sha256sum")), reason="needs tar and sha256sum")
def test_stock_tools(tmp_path):
    ident = tmp_path / "id.txt"
    ident.write_text(E["keys"]["bob"]["identity"] + "\n")
    for k in ("base", "delta"):
        subprocess.run(f"tar -xOf '{D / E[k]['file']}' payload.tar.age | {agecli.age()} -d -i {ident} "
                       "| tar -x 2>/dev/null", shell=True, cwd=tmp_path, check=True)
        subprocess.run(["sha256sum", "--quiet", "-c", "SHA256SUMS"], cwd=tmp_path, check=True)
    assert (tmp_path / "data" / "a" / "one.txt").read_bytes() == b"ONE, changed\n"


@needs_age
def test_damaged_copies_fail(tmp_path):
    raw = (D / E["base"]["file"]).read_bytes()
    w = archive.open_wrapper(str(D / E["base"]["file"]))
    for name, data, err in [
        ("flipped", raw[:w.payload_offset + 3000] + bytes([raw[w.payload_offset + 3000] ^ 1]) + raw[w.payload_offset + 3001:], "damaged"),
        ("flipped-header", raw[:w.payload_offset + 20] + bytes([raw[w.payload_offset + 20] ^ 1]) + raw[w.payload_offset + 21:], "damaged"),
    ]:
        p = tmp_path / f"{name}.backup.tar"
        p.write_bytes(data)
        with pytest.raises(archive.ArchiveError, match=err):
            verify.verify(archive.open_wrapper(str(p)), E["keys"]["alice"]["identity"])
    p = tmp_path / "truncated.backup.tar"
    p.write_bytes(raw[: w.payload_offset + w.payload_size // 2])
    with pytest.raises(archive.ArchiveError):
        archive.open_wrapper(str(p))
