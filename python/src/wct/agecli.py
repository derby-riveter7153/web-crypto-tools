"""The official age command-line tools (v1.3 or later, for post-quantum keys).

The private key, or the words of a passphrase, are only ever passed through a pipe, never a
file, an argument or an environment variable. age itself reads passphrases only from a terminal;
its companion age-plugin-batchpass, from the same release, takes them from a pipe.
"""

from __future__ import annotations

import os
import re
import shutil
import subprocess
from contextlib import contextmanager
from dataclasses import dataclass, field
from pathlib import Path
from typing import Iterator, Union

MIN_VERSION = (1, 3, 0)


class AgeError(RuntimeError):
    pass


class WrongPassphrase(AgeError):
    pass


@dataclass(frozen=True)
class Passphrase:
    """Words used directly as an age passphrase (no key is derived): canonical BIP-39 words."""
    words: str = field(repr=False)


Secret = Union[str, Passphrase]  # what opens a file: a private key (AGE-SECRET-KEY-PQ-1…), or words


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


PLUGIN = "age-plugin-batchpass"


def _plugin_dir() -> str:
    """The folder of age-plugin-batchpass: next to age if it is there, else as _find does."""
    beside = Path(age()).parent / PLUGIN
    if beside.is_file() and os.access(beside, os.X_OK):
        return str(beside.parent)
    try:
        return str(Path(_find(PLUGIN, "WCT_AGE_PLUGIN_BATCHPASS")).parent)
    except AgeError:
        raise AgeError(f"{PLUGIN} not found: it comes with age 1.3 or later; run `wct install-age` "
                       "to install it") from None


@contextmanager
def secret_args(secret: Secret) -> Iterator[tuple[list[str], dict]]:
    """(age's options, subprocess options) that give age this secret through a pipe."""
    if isinstance(secret, Passphrase):
        plugin_dir = _plugin_dir()
    r, w = os.pipe()
    try:
        try:
            data = secret.words if isinstance(secret, Passphrase) else secret
            os.write(w, data.encode("ascii") + b"\n")
        finally:
            os.close(w)
        if isinstance(secret, Passphrase):
            env = {k: v for k, v in os.environ.items() if not k.startswith("AGE_PASSPHRASE")}
            env["AGE_PASSPHRASE_FD"] = str(r)
            env["PATH"] = plugin_dir + os.pathsep + env.get("PATH", os.defpath)
            yield ["-j", "batchpass"], {"pass_fds": (r,), "env": env}
        else:
            yield ["-i", f"/dev/fd/{r}"], {"pass_fds": (r,)}
    finally:
        os.close(r)


def _run(mode: str, data: bytes, secret: Secret) -> subprocess.CompletedProcess:
    binary = age()
    check_version(binary)
    with secret_args(secret) as (args, opts):
        return subprocess.run([binary, mode, *args], input=data, capture_output=True, **opts)


def wrong_passphrase(message: str) -> bool:
    return "incorrect passphrase" in message


def encrypt(data: bytes, secret: Passphrase) -> bytes:
    """A small piece of data, encrypted with the words."""
    r = _run("-e", data, secret)
    if r.returncode:
        raise AgeError(f"age failed: {r.stderr.decode(errors='replace').strip()}")
    return r.stdout


def decrypt(data: bytes, secret: Secret) -> bytes:
    r = _run("-d", data, secret)
    if r.returncode:
        msg = r.stderr.decode(errors="replace").strip()
        raise (WrongPassphrase if wrong_passphrase(msg) else AgeError)(f"age couldn't decrypt: {msg}")
    return r.stdout


def opens(start: bytes, secret: Passphrase) -> bool:
    """Whether the words open an age file, given its first bytes (the header is enough: age
    refuses wrong words before it reads any contents)."""
    r = _run("-d", start, secret)
    return not wrong_passphrase(r.stderr.decode(errors="replace"))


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
