"""Writes python/requirements.txt: every package wct installs, pinned, with SHA-256 hashes.

The packages come from uv.lock (`uv export`). wct itself is built by backend/wct_backend.py,
in the repository, so there is no build tool to fetch. With this file pip installs nothing
whose hash isn't listed (see README.md, "Setup"). tests/test_requirements.py checks the file
against uv.lock.

Run after changing dependencies:  uv lock && uv run python tools/make_requirements.py
"""

from __future__ import annotations

import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
HEADER = """\
# Every package wct installs, pinned, with SHA-256 hashes: made by tools/make_requirements.py
# from uv.lock. Don't edit by hand. Install (pip checks every hash):
#   python3 -m pip install --user --require-hashes -r python/requirements.txt
#   python3 -m pip install --user --no-deps --no-build-isolation ./python
"""


def run(*args: str, stdin: str | None = None) -> str:
    return subprocess.run(args, cwd=ROOT, input=stdin, capture_output=True, text=True, check=True).stdout


def main() -> int:
    run("uv", "lock", "--check")
    runtime = run("uv", "export", "--locked", "--no-dev", "--no-emit-project", "--no-header",
                  "--format", "requirements-txt")
    text = HEADER + "\n" + runtime.strip() + "\n"
    (ROOT / "requirements.txt").write_text(text)
    print(f"wrote {ROOT / 'requirements.txt'}: {text.count('--hash=')} hashes")
    return 0


if __name__ == "__main__":
    sys.exit(main())
