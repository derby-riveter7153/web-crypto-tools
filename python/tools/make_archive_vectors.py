"""Build vectors/archive/ (spec/archive.md section 9): a base and a delta written by wct, and
what restoring them must give.

Needs age 1.3+ (WCT_AGE). Writes OUT (default vectors/archive.new/), never vectors/archive/.
The archives can't be reproduced byte for byte (random ids, age's randomness), so the
committed files are the vectors; rerun only to replace them deliberately.
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
import shutil
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
OUT = Path(os.environ.get("OUT", ROOT / "vectors" / "archive.new"))
KEYS = json.loads((ROOT / "vectors/key.json").read_text())["vectors"]
ALICE, BOB = KEYS[0], KEYS[1]
T0 = 1_767_225_600_000_000_000  # 2026-01-01T00:00:00Z, in ns


def put(root: Path, rel: bytes, data: bytes, mode=0o644, mtime=T0):
    p = os.fsencode(root) + b"/" + rel
    os.makedirs(os.path.dirname(p), exist_ok=True)
    with open(p, "wb") as f:
        f.write(data)
    os.chmod(p, mode)
    os.utime(p, ns=(mtime, mtime))


def fix_dir_times(root: Path, mtime=T0):
    for d, dirs, _ in sorted(os.walk(os.fsencode(root)), key=lambda x: -x[0].count(b"/")):
        for x in dirs:
            os.utime(os.path.join(d, x), ns=(mtime, mtime), follow_symlinks=False)


def snapshot(root: Path, skip=(b".DS_Store",)) -> list[dict]:
    """What a restore of the folder must give, in walk order."""
    out = []

    def visit(rel: bytes):
        full = os.fsencode(root) + (b"/" + rel if rel else b"")
        for name in sorted(os.listdir(full)):
            if name in skip:
                continue
            r = rel + b"/" + name if rel else name
            p = full + b"/" + name
            st = os.lstat(p)
            e = {"path": r.decode()} if _utf8(r) else {"path_b64": base64.b64encode(r).decode()}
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


def _utf8(b: bytes) -> bool:
    try:
        b.decode("utf-8")
        return True
    except UnicodeDecodeError:
        return False


def main():
    tmp = Path(tempfile.mkdtemp())
    os.environ["WCT_HOME"] = str(tmp / "home")
    from wct import archive, backup, catalog
    src = tmp / "src"
    src.mkdir()
    put(src, b"a/one.txt", b"one\n")
    put(src, b"a/b/two.bin", bytes(range(256)) * 16)
    put(src, b"run.sh", b"#!/bin/sh\necho hi\n", 0o755)
    put(src, b"same-size.txt", b"AAAA")
    put(src, b"rename-me.txt", b"I will be renamed")
    put(src, b"Photo.jpg", b"upper")
    put(src, b"photo.jpg", b"lower")
    put(src, "Café.txt".encode(), b"NFC")
    put(src, "Cafe\u0301.txt".encode(), b"NFD")
    put(src, b"bad\xff.txt", b"not UTF-8")
    put(src, b"back\\slash", b"bs")
    put(src, b"new\nline", b"nl")
    put(src, b"zero", b"")
    put(src, b".DS_Store", b"excluded")
    (src / "empty").mkdir()
    os.symlink("a/one.txt", src / "link")
    os.utime(src / "link", ns=(T0, T0), follow_symlinks=False)
    fix_dir_times(src)

    s = catalog.Source("vectors")
    cfg = {"catalog": 1, "label": "vectors", "path": str(src),
           "keys": [{"scheme": archive.KEY_SCHEME, "secret": "words", "identifier": ALICE["id"],
                     "public_key": ALICE["recipient"], "fingerprint": ALICE["fingerprint"]},
                    {"public_key": BOB["recipient"], "fingerprint": BOB["fingerprint"]}],
           "remote": str(tmp / "remote"), "default_excludes": True, "exclude": []}
    s.save(cfg)
    OUT.mkdir(parents=True, exist_ok=True)

    def finish():
        [p] = s.pending(cfg)
        rec = json.loads(p.read_text())
        shutil.move(str(p.with_name(f"{rec['name']}.backup.tar")), OUT / f"{rec['name']}.backup.tar")
        if rec["kind"] == "base":
            shutil.move(str(p.with_name(f"{rec['name']}.base-manifest.jsonl")), s.base_manifest_path)
        s.add_archive(rec)
        p.unlink()
        return rec

    backup.make(s, cfg, "base", ALICE["identity"])
    base = finish()
    at_base = snapshot(src)

    t1 = T0 + 86_400_000_000_000
    put(src, b"a/one.txt", b"ONE, changed\n", mtime=t1)
    old = os.stat(src / "same-size.txt")
    os.unlink(src / "same-size.txt")
    put(src, b"same-size.txt", b"BBBB", mtime=old.st_mtime_ns)  # replaced in place, old mtime
    os.chmod(src / "a/b/two.bin", 0o600)
    os.rename(src / "rename-me.txt", src / "renamed.txt")
    os.unlink(os.fsencode(src) + b"/back\\slash")
    put(src, b"c.txt", b"new in the delta", mtime=t1)
    os.unlink(src / "link")
    os.symlink("c.txt", src / "link")
    os.utime(src / "link", ns=(t1, t1), follow_symlinks=False)
    fix_dir_times(src, t1)
    time.sleep(0.01)
    backup.make(s, cfg, "delta", ALICE["identity"])
    delta = finish()
    at_delta = snapshot(src)

    expected = {
        "spec": "spec/archive.md v1",
        "made_by": "python/tools/make_archive_vectors.py",
        "keys": {"alice": {"secret": ALICE["secret"], "identifier": ALICE["id"],
                           "identity": ALICE["identity"], "fingerprint": ALICE["fingerprint"]},
                 "bob": {"identity": BOB["identity"], "note": "second recipient, a public key only"}},
        "base": {"file": f"{base['name']}.backup.tar", "id": base["id"], "name": base["name"],
                 "wrapper_sha256": base["wrapper_sha256"], "restored": at_base},
        "delta": {"file": f"{delta['name']}.backup.tar", "id": delta["id"], "name": delta["name"],
                  "base": base["id"], "wrapper_sha256": delta["wrapper_sha256"],
                  "stored_files": delta["stored_files"], "restored": at_delta},
        "collisions_on_macos": [["Photo.jpg", "photo.jpg"], ["Café.txt", "Cafe\u0301.txt"]],
        "excluded": [".DS_Store"],
    }
    (OUT / "expected.json").write_text(json.dumps(expected, indent=1, ensure_ascii=False) + "\n")
    shutil.rmtree(tmp)
    print(f"wrote {OUT}", file=sys.stderr)


if __name__ == "__main__":
    main()
