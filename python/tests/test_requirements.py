"""requirements.txt (made by tools/make_requirements.py) must match uv.lock: every package wct
installs, at the locked version, with exactly the locked hashes. Offline: reads the files only."""

from __future__ import annotations

import re
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def norm(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


def requirements() -> dict[tuple[str, str], set[str]]:
    out: dict[tuple[str, str], set[str]] = {}
    text = (ROOT / "requirements.txt").read_text()
    for block in re.split(r"\n(?=[A-Za-z])", text):
        m = re.match(r"([A-Za-z0-9_.-]+)==([^\s;\\]+)", block)
        if m:
            out[(norm(m.group(1)), m.group(2))] = set(re.findall(r"--hash=sha256:([0-9a-f]{64})", block))
    return out


def lock() -> dict[tuple[str, str], dict]:
    """uv.lock's packages: (name, version) -> {deps: [names], hashes: set}. A small reader,
    since tomllib needs Python 3.11."""
    out = {}
    for block in (ROOT / "uv.lock").read_text().split("\n[[package]]\n")[1:]:
        block = block.split("\n[package.dev-dependencies]")[0]
        name = norm(re.search(r'^name = "([^"]+)"', block, re.M).group(1))
        version = re.search(r'^version = "([^"]+)"', block, re.M).group(1)
        deps_m = re.search(r"^dependencies = \[(.*?)^\]", block, re.M | re.S)
        deps = [norm(d) for d in re.findall(r'name = "([^"]+)"', deps_m.group(1))] if deps_m else []
        out[(name, version)] = {"deps": deps, "hashes": set(re.findall(r'hash = "sha256:([0-9a-f]{64})"', block))}
    return out


def test_runtime_packages_match_the_lock():
    locked = lock()
    names: dict[str, list[tuple[str, str]]] = {}
    for key in locked:
        names.setdefault(key[0], []).append(key)
    # everything wct needs at run time: its dependencies, theirs, ... (not the dev group)
    want, todo = set(), [d for k in names["wct"] for d in locked[k]["deps"]]
    while todo:
        for key in names[todo.pop()]:
            if key not in want:
                want.add(key)
                todo.extend(locked[key]["deps"])
    reqs = requirements()
    runtime = reqs
    assert set(runtime) == want, "requirements.txt is stale: run tools/make_requirements.py"
    for key in want:
        assert runtime[key] == locked[key]["hashes"], f"{key}: hashes differ from uv.lock"
        assert runtime[key], f"{key}: no hashes"


def test_build_needs_nothing_downloaded():
    """wct is built by backend/wct_backend.py, from the standard library: no build tool to fetch."""
    text = (ROOT / "pyproject.toml").read_text()
    assert re.search(r"^requires = \[\]$", text, re.M)
    assert 'build-backend = "wct_backend"' in text and 'backend-path = ["backend"]' in text
    assert not any(k[0] == "uv-build" for k in requirements())


def test_install_commands_enforce_hashes():
    text = (ROOT / "requirements.txt").read_text()
    assert "--require-hashes -r python/requirements.txt" in text
    assert "--no-deps --no-build-isolation ./python" in text
    for block in re.split(r"\n(?=[A-Za-z])", text):
        if re.match(r"[A-Za-z]", block):
            assert "==" in block.split()[0] and "--hash=sha256:" in block, block.splitlines()[0]
