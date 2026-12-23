from __future__ import annotations

import io
import os
import shutil

import pytest

from wct import rclone

needs_rclone = pytest.mark.skipif(not (os.environ.get("WCT_RCLONE") or shutil.which("rclone")),
                                  reason="no rclone (set WCT_RCLONE)")
GiB = 1 << 30


def test_line():
    s = {"bytes": int(12.4 * GiB), "totalBytes": int(91.5 * GiB), "speed": 23.1 * (1 << 20), "eta": 3500}
    assert rclone.Progress.line("uploading", s) == "  uploading  12.4 GiB of 91.5 GiB  13%  23.1 MiB/s  about 58 min left"
    assert rclone.Progress.line("uploading", {**s, "eta": 7300}).endswith("about 2 h 01 min left")
    assert rclone.Progress.line("uploading", {"bytes": 0, "totalBytes": 100, "speed": 0, "eta": None}) == \
        "  uploading  0 B of 100 B  0%"
    assert rclone.Progress.line("downloading", {"bytes": 2048}) == "  downloading  2.0 KiB"


def test_terminal_redraws_one_line():
    out = io.StringIO()
    p = rclone.Progress("uploading", out, tty=True)
    p.update({"bytes": 10 * (1 << 20), "totalBytes": 100 * (1 << 20), "speed": 5 * (1 << 20), "eta": 18})
    p.update({"bytes": 100 * (1 << 20), "totalBytes": 100 * (1 << 20)})
    p.done()
    first, second = out.getvalue().split("\r")[1:]
    assert first.startswith("  uploading  10.0 MiB of 100.0 MiB  10%  5.0 MiB/s  about 18 s left")
    assert second == "  uploading  100.0 MiB of 100.0 MiB  100%".ljust(len(first.rstrip())) + "\n"


def test_log_gets_a_line_a_minute():
    out, now = io.StringIO(), [0.0]
    p = rclone.Progress("uploading", out, tty=False, clock=lambda: now[0])
    for t in (1, 30, 61, 90, 125):
        now[0] = t
        p.update({"bytes": t, "totalBytes": 200})
    p.done()
    assert out.getvalue().splitlines() == ["  uploading  61 B of 200 B  30%", "  uploading  125 B of 200 B  62%"]


@needs_rclone
def test_real_transfer_reports_progress(tmp_path, monkeypatch):
    monkeypatch.setenv("RCLONE_CONFIG", "/dev/null")
    monkeypatch.setenv("RCLONE_BWLIMIT", "40M")  # slow enough to report a few times
    monkeypatch.setattr(rclone, "STATS_INTERVAL", "200ms")
    src = tmp_path / "a.bin"
    src.write_bytes(os.urandom(30 << 20))
    out = io.StringIO()
    rclone.copyto(str(src), str(tmp_path / "remote" / "a.bin"), rclone.Progress("uploading", out, tty=True))
    assert (tmp_path / "remote" / "a.bin").read_bytes() == src.read_bytes()
    lines = out.getvalue().split("\r")[1:]
    assert len(lines) >= 2 and all(" of 30.0 MiB " in l for l in lines)
    assert lines[-1].startswith("  uploading  30.0 MiB of 30.0 MiB  100%") and lines[-1].endswith("\n")


@needs_rclone
def test_errors_are_readable(tmp_path, monkeypatch):
    monkeypatch.setenv("RCLONE_CONFIG", "/dev/null")
    (tmp_path / "a").write_text("x")
    with pytest.raises(rclone.RcloneError) as e:
        rclone.copyto(str(tmp_path / "a"), "nosuchremote:x/a", rclone.Progress("uploading", io.StringIO()))
    msg = str(e.value)
    assert msg.startswith("upload failed: ") and "nosuchremote" in msg and '{"level"' not in msg
    with pytest.raises(rclone.RcloneError, match="^download failed: "):
        rclone.download(str(tmp_path / "missing"), str(tmp_path / "b"), rclone.Progress("downloading", io.StringIO()))
