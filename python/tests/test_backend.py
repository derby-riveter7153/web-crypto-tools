"""backend/wct_backend.py builds wct with the standard library alone (pyproject.toml)."""

from __future__ import annotations

import base64
import hashlib
import sys
import tarfile
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "backend"))
import wct_backend  # noqa: E402


def test_wheel_holds_the_package_data_and_entry_point(tmp_path):
    name = wct_backend.build_wheel(str(tmp_path))
    assert name == "wct-0.1.0-py3-none-any.whl"
    with zipfile.ZipFile(tmp_path / name) as z:
        names = set(z.namelist())
        src = {p.relative_to(ROOT / "src").as_posix() for p in (ROOT / "src").rglob("*")
               if p.is_file() and "__pycache__" not in p.parts}
        assert src <= names and "wct/data/bip39-english.txt" in names
        assert "[console_scripts]\nwct = wct.cli:main\n" == z.read("wct-0.1.0.dist-info/entry_points.txt").decode()
        meta = z.read("wct-0.1.0.dist-info/METADATA").decode()
        assert "Requires-Python: >=3.9" in meta and "Requires-Dist: pynacl>=1.5" in meta
        for line in z.read("wct-0.1.0.dist-info/RECORD").decode().splitlines():
            path, digest, size = line.split(",")
            if digest:
                data = z.read(path)
                want = base64.urlsafe_b64encode(hashlib.sha256(data).digest()).rstrip(b"=").decode()
                assert digest == f"sha256={want}" and int(size) == len(data), path


def test_wheel_is_reproducible(tmp_path):
    (tmp_path / "a").mkdir()
    (tmp_path / "b").mkdir()
    a = wct_backend.build_wheel(str(tmp_path / "a"))
    b = wct_backend.build_wheel(str(tmp_path / "b"))
    assert (tmp_path / "a" / a).read_bytes() == (tmp_path / "b" / b).read_bytes()


def test_editable_and_sdist(tmp_path):
    name = wct_backend.build_editable(str(tmp_path))
    with zipfile.ZipFile(tmp_path / name) as z:
        assert z.read("_wct_editable.pth").decode().strip() == str(ROOT / "src")
    sdist = wct_backend.build_sdist(str(tmp_path))
    with tarfile.open(tmp_path / sdist) as t:
        names = t.getnames()
    assert {"wct-0.1.0/pyproject.toml", "wct-0.1.0/backend/wct_backend.py",
            "wct-0.1.0/src/wct/data/bip39-english.txt", "wct-0.1.0/PKG-INFO"} <= set(names)
    assert wct_backend.get_requires_for_build_wheel() == []
