"""The build backend for wct (PEP 517 and PEP 660), kept in the repository.

wct is pure Python, so building it needs no downloaded tool: this module writes the wheel
(and the sdist, and the editable wheel uv uses) with the standard library alone. pip and uv
load it from here (pyproject.toml: backend-path), so installing wct fetches nothing beyond the
hash-pinned packages in requirements.txt.

Metadata comes from pyproject.toml. Python 3.9 has no TOML reader, so only the simple forms
used there are read; anything else is an error, not a guess.
"""

from __future__ import annotations

import base64
import hashlib
import io
import os
import re
import tarfile
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
TAG = "py3-none-any"
# A fixed time for archive entries, so the same source gives the same wheel.
EPOCH = (2026, 1, 1, 0, 0, 0)


def _project() -> dict:
    text = (ROOT / "pyproject.toml").read_text(encoding="utf-8")

    def section(name: str) -> str:
        m = re.search(rf"^\[{re.escape(name)}\]\n(.*?)(?=^\[|\Z)", text, re.M | re.S)
        if not m:
            raise RuntimeError(f"pyproject.toml has no [{name}]")
        return m.group(1)

    def value(body: str, key: str) -> str:
        m = re.search(rf'^{key} = "([^"\n]*)"$', body, re.M)
        if not m:
            raise RuntimeError(f"pyproject.toml: {key} must be a plain string")
        return m.group(1)

    proj = section("project")
    deps = re.search(r"^dependencies = \[(.*?)\]$", proj, re.M)
    if not deps:
        raise RuntimeError("pyproject.toml: dependencies must be a one-line list")
    scripts = dict(re.findall(r'^([A-Za-z0-9_-]+) = "([^"\n]+)"$', section("project.scripts"), re.M))
    return {
        "name": value(proj, "name"),
        "version": value(proj, "version"),
        "summary": value(proj, "description"),
        "requires_python": value(proj, "requires-python"),
        "readme": value(proj, "readme"),
        "dependencies": re.findall(r'"([^"]+)"', deps.group(1)),
        "scripts": scripts,
    }


def _package_files() -> list[Path]:
    src = ROOT / "src"
    return sorted(p for p in src.rglob("*")
                  if p.is_file() and "__pycache__" not in p.parts and p.suffix != ".pyc")


def _metadata(p: dict) -> str:
    lines = [
        "Metadata-Version: 2.1",
        f"Name: {p['name']}",
        f"Version: {p['version']}",
        f"Summary: {p['summary']}",
        f"Requires-Python: {p['requires_python']}",
        *(f"Requires-Dist: {d}" for d in p["dependencies"]),
        "Description-Content-Type: text/markdown",
        "",
        (ROOT / p["readme"]).read_text(encoding="utf-8"),
    ]
    return "\n".join(lines)


def _dist_info(p: dict) -> dict[str, str]:
    return {
        "METADATA": _metadata(p),
        "WHEEL": f"Wheel-Version: 1.0\nGenerator: wct_backend\nRoot-Is-Purelib: true\nTag: {TAG}\n",
        "entry_points.txt": "[console_scripts]\n"
                            + "".join(f"{k} = {v}\n" for k, v in p["scripts"].items()),
    }


def _write_wheel(directory: str, files: dict[str, bytes]) -> str:
    p = _project()
    name = f"{p['name']}-{p['version']}-{TAG}.whl"
    info = f"{p['name']}-{p['version']}.dist-info"
    entries = dict(files)
    for n, text in _dist_info(p).items():
        entries[f"{info}/{n}"] = text.encode("utf-8")
    record = []
    for n, data in entries.items():
        digest = base64.urlsafe_b64encode(hashlib.sha256(data).digest()).rstrip(b"=").decode()
        record.append(f"{n},sha256={digest},{len(data)}")
    record.append(f"{info}/RECORD,,")
    entries[f"{info}/RECORD"] = ("\n".join(record) + "\n").encode("utf-8")
    with zipfile.ZipFile(os.path.join(directory, name), "w", zipfile.ZIP_DEFLATED) as z:
        for n, data in entries.items():
            zi = zipfile.ZipInfo(n, EPOCH)
            zi.external_attr = 0o644 << 16
            zi.compress_type = zipfile.ZIP_DEFLATED
            z.writestr(zi, data)
    return name


# ---- PEP 517 ----------------------------------------------------------------------------

def get_requires_for_build_wheel(config_settings=None):
    return []


def get_requires_for_build_sdist(config_settings=None):
    return []


def get_requires_for_build_editable(config_settings=None):
    return []


def prepare_metadata_for_build_wheel(metadata_directory, config_settings=None):
    p = _project()
    info = f"{p['name']}-{p['version']}.dist-info"
    d = Path(metadata_directory) / info
    d.mkdir(parents=True, exist_ok=True)
    for n, text in _dist_info(p).items():
        (d / n).write_text(text, encoding="utf-8")
    return info


prepare_metadata_for_build_editable = prepare_metadata_for_build_wheel


def build_wheel(wheel_directory, config_settings=None, metadata_directory=None):
    src = ROOT / "src"
    return _write_wheel(wheel_directory, {
        f.relative_to(src).as_posix(): f.read_bytes() for f in _package_files()})


def build_editable(wheel_directory, config_settings=None, metadata_directory=None):
    """PEP 660: a wheel holding a .pth file that puts src/ on sys.path."""
    p = _project()
    return _write_wheel(wheel_directory, {f"_{p['name']}_editable.pth": f"{ROOT / 'src'}\n".encode()})


def build_sdist(sdist_directory, config_settings=None):
    p = _project()
    base = f"{p['name']}-{p['version']}"
    name = f"{base}.tar.gz"
    paths = [ROOT / "pyproject.toml", ROOT / p["readme"], Path(__file__).resolve(), *_package_files()]
    with tarfile.open(os.path.join(sdist_directory, name), "w:gz", format=tarfile.PAX_FORMAT) as tar:
        for f in paths:
            data = f.read_bytes()
            ti = tarfile.TarInfo(f"{base}/{f.relative_to(ROOT).as_posix()}")
            ti.size, ti.mode, ti.mtime = len(data), 0o644, 1767225600
            tar.addfile(ti, io.BytesIO(data))
        pkg = f"Metadata-Version: 2.1\nName: {p['name']}\nVersion: {p['version']}\n".encode()
        ti = tarfile.TarInfo(f"{base}/PKG-INFO")
        ti.size, ti.mode, ti.mtime = len(pkg), 0o644, 1767225600
        tar.addfile(ti, io.BytesIO(pkg))
    return name
