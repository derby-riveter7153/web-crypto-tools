"""Fetch a pinned release of a tool wct runs (age, rclone), check it against known SHA-256
hashes, install it into ~/.local/bin.

The hashes below are those of the release archives on GitHub, each checked against the
project's own signature before being copied here, not only against what GitHub serves:

- age v1.4.0: the Sigsum proof (age's SIGSUM.md), checked 2026-12-17 with sigsum-verify
  v0.13.1, policy sigsum-generic-2025-1 and the keys in age's SIGSUM.md.
- rclone v1.76.1: the PGP-signed SHA256SUMS of the release, checked 2026-12-17 with gpg
  against key FBF737ECE9F8AB18604BD2AC93935E02FF3B54FA (Nick Craig-Wood), from the KEYS file
  in rclone's repository and the fingerprint in its docs (release_signing.md).

An archive is downloaded to a temporary file, hashed, and only opened if the hash matches.
Only the named binaries are read from it, and only if they are regular files.
"""

from __future__ import annotations

import hashlib
import os
import platform
import shutil
import stat
import subprocess
import tarfile
import tempfile
import urllib.request
import zipfile
from dataclasses import dataclass
from pathlib import Path

DEFAULT_DIR = Path.home() / ".local" / "bin"
PLATFORMS = ("darwin-amd64", "darwin-arm64", "linux-amd64", "linux-arm64")


class InstallError(RuntimeError):
    pass


@dataclass(frozen=True)
class Tool:
    name: str
    version: str
    sha256: dict  # platform key -> SHA-256 of the release archive
    archive: str  # "tar.gz" or "zip"
    binaries: tuple  # names installed
    version_args: tuple  # run to check the installed version

    def platform_name(self, key: str) -> str:
        return key.replace("darwin", "osx") if self.name == "rclone" else key

    def archive_name(self, key: str) -> str:
        return f"{self.name}-{self.version}-{self.platform_name(key)}.{self.archive}"

    def url(self, key: str) -> str:
        repo = {"age": "FiloSottile/age", "rclone": "rclone/rclone"}[self.name]
        return f"https://github.com/{repo}/releases/download/{self.version}/{self.archive_name(key)}"

    def member(self, key: str, binary: str) -> str:
        """The binary's path inside the archive."""
        if self.name == "age":
            return f"age/{binary}"
        return f"{self.name}-{self.version}-{self.platform_name(key)}/{binary}"

    def version_ok(self, output: str) -> bool:
        first = output.strip().splitlines()[0] if output.strip() else ""
        return first in (self.version, f"{self.name} {self.version}")


AGE = Tool(
    name="age", version="v1.4.0", archive="tar.gz", binaries=("age", "age-keygen", "age-plugin-batchpass"),
    version_args=("--version",),
    sha256={
        "darwin-arm64": "4df1e454ac5385da12332df159e74c1c834cd59aac80dc084d0dcac3a9ce4876",
        "darwin-amd64": "1e85787809b37cd1917f67029f47f47ee9c9940545beb1f60e08ee5feac3fade",
        "linux-amd64": "63d2f666efd5456eff86c956449ecb322f2b6eb6c5a5af4714ebb318650867cd",
        "linux-arm64": "2d6f8a8c3eb30f365103993601a71fce71e57eeccf6a4c43c42192f899eab436",
    },
)
RCLONE = Tool(
    name="rclone", version="v1.76.1", archive="zip", binaries=("rclone",),
    version_args=("version",),
    sha256={
        "darwin-arm64": "f8a11796fca19cf93e8f2ea9975c63ce976b48975af3f3ccf734441479eac292",
        "darwin-amd64": "e87e6578a46f1f4fc6c47f06cc998b738c6ef4499ead8409f1a85fef63386213",
        "linux-amd64": "76e009a1d5d9325eeec3f9e0f6140c48f7b06a8cc66cec4d8ce8f1024ffa6c31",
        "linux-arm64": "3eef4b7ed3f71f9d8c37ab63939caafb35f61441819bb91c53b4ce5c1181c698",
    },
)
TOOLS = {t.name: t for t in (AGE, RCLONE)}

# The names used before rclone was added.
AGE_VERSION = AGE.version
AGE_SHA256 = AGE.sha256
BINARIES = AGE.binaries


def platform_key(system: str | None = None, machine: str | None = None) -> str:
    system = (system or platform.system()).lower()
    machine = (machine or platform.machine()).lower()
    arch = {"arm64": "arm64", "aarch64": "arm64", "x86_64": "amd64", "amd64": "amd64"}.get(machine)
    key = f"{system}-{arch}"
    if key not in PLATFORMS:
        raise InstallError(f"no pinned build for {system}/{machine}")
    return key


def tarball_name(key: str) -> str:
    return AGE.archive_name(key)


def tarball_url(key: str) -> str:
    return AGE.url(key)


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def download(url: str, dest: Path) -> None:
    # curl uses the system's trusted certificates on macOS, which some Python builds
    # don't; fall back to urllib where there is no curl.
    curl = shutil.which("curl")
    if curl:
        r = subprocess.run([curl, "-fsSL", "--proto", "=https", "--tlsv1.2", "-o", str(dest), url],
                           capture_output=True, text=True)
        if r.returncode != 0:
            raise InstallError(f"download failed: {r.stderr.strip()}")
        return
    try:
        with urllib.request.urlopen(url, timeout=60) as resp, open(dest, "wb") as f:
            shutil.copyfileobj(resp, f)
    except OSError as e:
        raise InstallError(f"download failed: {e}") from e


def check_archive(path: Path, key: str, tool: Tool = AGE) -> None:
    got = sha256_file(path)
    if got != tool.sha256[key]:
        raise InstallError(f"{path.name}: SHA-256 is {got}, expected {tool.sha256[key]}; "
                           "not installing")


check_tarball = check_archive


def _open_member(archive, path: Path, member: str, tool: Tool):
    """A file object for one regular-file member of a checked archive."""
    if tool.archive == "tar.gz":
        try:
            m = archive.getmember(member)
        except KeyError:
            raise InstallError(f"{member} is not in {path.name}") from None
        if not m.isreg():
            raise InstallError(f"{member} in the archive is not a regular file")
        return archive.extractfile(m)
    try:
        info = archive.getinfo(member)
    except KeyError:
        raise InstallError(f"{member} is not in {path.name}") from None
    if not stat.S_ISREG(info.external_attr >> 16):
        raise InstallError(f"{member} in the archive is not a regular file")
    return archive.open(info)


def extract(path: Path, key: str, dest_dir: Path, tool: Tool = AGE) -> list[Path]:
    """Install the tool's binaries from a checked archive. Nothing else is read."""
    dest_dir.mkdir(parents=True, exist_ok=True)
    installed = []
    opener = tarfile.open(path, "r:gz") if tool.archive == "tar.gz" else zipfile.ZipFile(path)
    with opener as archive:
        for name in tool.binaries:
            src = _open_member(archive, path, tool.member(key, name), tool)
            target = dest_dir / name
            fd, tmp = tempfile.mkstemp(prefix=f".{name}.", dir=dest_dir)
            try:
                with os.fdopen(fd, "wb") as out, src:
                    shutil.copyfileobj(src, out)
                os.chmod(tmp, 0o755)
                os.replace(tmp, target)  # atomic: a running copy is never half-written
            except BaseException:
                Path(tmp).unlink(missing_ok=True)
                raise
            installed.append(target)
    return installed


def install(dest_dir: Path = DEFAULT_DIR, from_file: Path | None = None,
            key: str | None = None, tool: Tool = AGE) -> list[Path]:
    """Download (or take from_file), check the hash, install. Returns installed paths."""
    key = key or platform_key()
    with tempfile.TemporaryDirectory() as tmp:
        if from_file is None:
            path = Path(tmp) / tool.archive_name(key)
            download(tool.url(key), path)
        else:
            path = Path(from_file)
        check_archive(path, key, tool)
        installed = extract(path, key, dest_dir, tool)
    if key == _host_key():  # a build for another machine can't run here
        out = subprocess.run([str(dest_dir / tool.binaries[0]), *tool.version_args],
                             capture_output=True, text=True)
        if not tool.version_ok(out.stdout):
            first = out.stdout.strip().splitlines()[0] if out.stdout.strip() else ""
            raise InstallError(f"installed {tool.name} reports {first!r}, not {tool.version}")
    return installed


def _host_key() -> str | None:
    try:
        return platform_key()
    except InstallError:
        return None


def on_path(directory: Path) -> bool:
    d = directory.resolve()
    return any(Path(p).resolve() == d for p in os.environ.get("PATH", "").split(os.pathsep) if p)
