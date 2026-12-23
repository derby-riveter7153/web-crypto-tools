"""Backing up to a folder on a mounted volume (an external drive), not an rclone remote.

A source's remote is either an rclone remote (`gdrive:backups/photos`) or an absolute folder
path (`/Volumes/Backup/photos`). rclone copies to a folder as to any remote; what a folder needs
besides:

- `wct source add` / `source edit --remote` make the folder and put a marker file in it.
  Commands that use the folder first check the marker, so an unplugged drive is reported as such
  and nothing is written where the drive would be mounted.
- Before copying an archive, the folder's filesystem and free space are checked: FAT32 (MS-DOS)
  can't hold a file over 4 GiB.
"""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import sys

from .rclone import RcloneError


class DestinationError(RcloneError):
    pass


FAT = {"msdos", "vfat", "fat", "fat32", "msdosfs"}
FAT_MAX = 4 * 1024 ** 3 - 1  # the largest file FAT32 holds
ROOM = 16 * 1024 ** 2  # spare room asked for besides the archive


def marker(label: str) -> str:
    return f".wct-destination-{label}"


def is_local(remote: str) -> bool:
    return remote.startswith("/")


def normalize(remote: str) -> str:
    """The remote as stored: an rclone remote as given, a folder as an absolute path."""
    remote = remote.strip()
    if remote.startswith("~"):
        remote = os.path.expanduser(remote)
    if is_local(remote):
        return os.path.normpath(remote)
    if ":" in remote.split("/", 1)[0]:
        return remote
    raise DestinationError(
        f"{remote!r} is neither an rclone remote (like gdrive:backups/photos) nor an absolute "
        f"folder path (like /Volumes/Backup/photos)")


def volume_root(path: str) -> str | None:
    """Where a removable volume holding path would be mounted, or None for other paths."""
    parts = path.split("/")
    for prefix, depth in ((["", "Volumes"], 3), (["", "media"], 4), (["", "run", "media"], 5),
                          (["", "mnt"], 3)):
        if parts[:len(prefix)] == prefix and len(parts) >= depth:
            return "/".join(parts[:depth])
    return None


def _not_mounted(path: str) -> str | None:
    root = volume_root(path)
    if root and not os.path.ismount(root):
        return root
    return None


def ensure_mounted(remote: str) -> None:
    """For a folder on a removable volume: refuse if the volume isn't mounted."""
    root = _not_mounted(remote) if is_local(remote) else None
    if root:
        raise DestinationError(f"{root} isn't mounted: connect the drive, then run this again")


def prepare(remote: str, label: str) -> list[str]:
    """Make the folder and its marker; return warnings to show."""
    ensure_mounted(remote)
    try:
        os.makedirs(remote, exist_ok=True)
        with open(os.path.join(remote, marker(label)), "w") as f:
            json.dump({"wct destination": 1, "source": label}, f)
            f.write("\n")
    except OSError as e:
        raise DestinationError(f"can't set up {remote}: {e.strerror or e}") from None
    warnings = []
    if fs_type(remote) in FAT:
        warnings.append(f"{remote} is on a FAT32 (MS-DOS) volume, which can't hold files over "
                        f"4 GiB: an archive bigger than that will be refused. exFAT or APFS has "
                        f"no such limit.")
    return warnings


def require(remote: str, label: str) -> None:
    """For a folder remote: check that it is there, marked, i.e. its drive is connected."""
    if not is_local(remote):
        return
    if os.path.isfile(os.path.join(remote, marker(label))):
        return
    root = _not_mounted(remote)
    if root:
        raise DestinationError(f"the backup drive isn't connected: {root} isn't mounted. "
                               f"Connect it and run this again.")
    if not os.path.isdir(remote):
        raise DestinationError(f"{remote} doesn't exist: is the backup drive connected?")
    raise DestinationError(
        f"{remote} isn't marked as this source's backup folder (no {marker(label)} in it). If it "
        f"is the right folder (say, the archives were copied to a new drive), mark it with: "
        f"wct source edit -s {label} --remote {remote}")


def _gib(n: int) -> str:
    return f"{n / 1024 ** 3:.1f} GiB" if n >= 1024 ** 3 else f"{n / 1024 ** 2:.1f} MiB"


def check_room(remote: str, size: int) -> None:
    """For a folder remote: refuse an archive its filesystem can't hold or has no room for."""
    if not is_local(remote):
        return
    if size > FAT_MAX and fs_type(remote) in FAT:
        raise DestinationError(
            f"{remote} is on a FAT32 (MS-DOS) volume, which can't hold files over 4 GiB, and "
            f"this archive is {_gib(size)}. Reformat the drive as exFAT or APFS, or back up "
            f"elsewhere (wct source edit --remote)")
    free = shutil.disk_usage(remote).free
    if free < size + ROOM:
        raise DestinationError(f"not enough room in {remote}: the archive needs {_gib(size)}, "
                               f"{_gib(free)} is free")


# ---- filesystem type, from the mount table ---------------------------------------------------

_MAC_LINE = re.compile(r"^.+? on (.+) \(([^,()]+)[,)]")


def parse_macos_mount(text: str) -> list[tuple[str, str]]:
    """(mount point, type) from macOS `mount` output:
    /dev/disk4s1 on /Volumes/NO NAME (msdos, local, nodev, nosuid, noowners)"""
    out = []
    for line in text.splitlines():
        m = _MAC_LINE.match(line)
        if m:
            out.append((m[1], m[2].strip().lower()))
    return out


def _unescape(s: str) -> str:
    return re.sub(r"\\([0-7]{3})", lambda m: chr(int(m[1], 8)), s)


def parse_proc_mounts(text: str) -> list[tuple[str, str]]:
    """(mount point, type) from /proc/self/mounts: device mountpoint type options 0 0."""
    out = []
    for line in text.splitlines():
        f = line.split()
        if len(f) >= 3:
            out.append((_unescape(f[1]), f[2].lower()))
    return out


def type_for(path: str, mounts: list[tuple[str, str]]) -> str | None:
    """The type of the mount holding path: the longest mount point that contains it."""
    best = None
    for point, kind in mounts:
        p = point.rstrip("/") or "/"
        if path == p or path.startswith(p if p == "/" else p + "/"):
            if best is None or len(p) > len(best[0]):
                best = (p, kind)
    return best[1] if best else None


def fs_type(path: str) -> str | None:
    """The filesystem type of path ('apfs', 'exfat', 'msdos', 'vfat', …), or None if unknown."""
    path = os.path.realpath(path)
    try:
        if sys.platform == "darwin":
            r = subprocess.run(["/sbin/mount"], capture_output=True, text=True)
            mounts = parse_macos_mount(r.stdout)
        else:
            with open("/proc/self/mounts") as f:
                mounts = parse_proc_mounts(f.read())
    except OSError:
        return None
    return type_for(path, mounts)
