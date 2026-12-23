"""The official age command-line tools (v1.3 or later, for post-quantum keys).

The private key is only ever passed through a pipe, never a file or an argument.
"""

from __future__ import annotations

import os
import re
import shutil
import subprocess
from pathlib import Path

MIN_VERSION = (1, 3, 0)


class AgeError(RuntimeError):
    pass


def _find(name: str, env: str) -> str:
    """$WCT_AGE / $WCT_AGE_KEYGEN, then ~/.local/bin (where wct install-age puts it), then PATH."""
    if os.environ.get(env):
        return os.environ[env]
    local = Path.home() / ".local" / "bin" / name
    if local.is_file() and os.access(local, os.X_OK):
        return str(local)
    path = shutil.which(name)
    if not path:
        raise AgeError(f"{name} not found: run `wct install-age`, or set {env}")
    return path


def age_keygen() -> str:
    return _find("age-keygen", "WCT_AGE_KEYGEN")


def age() -> str:
    return _find("age", "WCT_AGE")


def version(binary: str) -> tuple[int, int, int]:
    out = subprocess.run([binary, "--version"], capture_output=True, text=True).stdout
    m = re.search(r"v?(\d+)\.(\d+)\.(\d+)", out)
    if not m:
        raise AgeError(f"can't tell the version of {binary}: {out.strip()!r}")
    return tuple(int(x) for x in m.groups())  # type: ignore[return-value]


def check_version(binary: str) -> None:
    v = version(binary)
    if v < MIN_VERSION:
        raise AgeError(f"{binary} is version {'.'.join(map(str, v))}; post-quantum keys need "
                       f"{'.'.join(map(str, MIN_VERSION))} or later: run `wct install-age`")


def recipient_of(identity: str) -> str:
    """The public key (age1pq1...) of an identity, computed by age-keygen -y.

    The identity goes to age-keygen on standard input, through a pipe.
    """
    keygen = age_keygen()
    check_version(keygen)
    r = subprocess.run([keygen, "-y"], input=identity + "\n", capture_output=True, text=True)
    if r.returncode != 0:
        raise AgeError(f"age-keygen -y failed: {r.stderr.strip()}")
    recipient = r.stdout.strip()
    if not recipient.startswith("age1pq1"):
        raise AgeError(f"age-keygen -y gave an unexpected result: {recipient[:20]!r}")
    return recipient
