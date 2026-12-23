"""The recovery drill (RECOVERY.md), end to end, from paper only.

Back up a folder to a drive, split the secret into share sheets and print the recovery kit.
Then, on a "new computer" (an empty wct home) knowing only the kit and 2 of the 3 sheets:
recover the secret by following a sheet's note with stock tools, derive the key and check
its fingerprint against the kit, find the archives where the kit says, and restore them
twice: with the stock commands printed on the kit, and with wct restore.
"""
from __future__ import annotations

import filecmp
import io
import json
import os
import re
import shutil
import subprocess
import sys
import time

import pytest

from conftest import ROOT, keygen_available

KEYS = json.loads((ROOT / "vectors" / "key.json").read_text())["vectors"]
ALICE = KEYS[0]

needs = pytest.mark.skipif(
    not (keygen_available() and (os.environ.get("WCT_RCLONE") or shutil.which("rclone"))
         and shutil.which("xxd") and shutil.which("shasum") and os.environ.get("GFCOMBINE")),
    reason="needs age 1.3+, rclone, xxd, shasum and GFCOMBINE (gfcombine 2.0.0)")


def same_tree(a, b) -> bool:
    c = filecmp.dircmp(a, b)
    return (not c.left_only and not c.right_only and not c.diff_files and not c.funny_files
            and all(same_tree(a / d, b / d) for d in c.common_dirs))


@needs
@pytest.mark.slow
def test_recovery_drill_from_paper(tmp_path, monkeypatch, capsys):
    from wct import agecli
    from wct.cli import main

    def run(argv, stdin=""):
        monkeypatch.setattr(sys, "stdin", io.StringIO(stdin))
        code = main(argv)
        out, err = capsys.readouterr()
        assert code == 0, err
        return out

    monkeypatch.setenv("RCLONE_CONFIG", "/dev/null")
    monkeypatch.setenv("WCT_HOME", str(tmp_path / "home"))
    secret = ALICE["secret"]
    src = tmp_path / "Documents"
    (src / "Taxes 2026").mkdir(parents=True)
    (src / "notes.txt").write_text("first\n")
    (src / "Taxes 2026" / "return.pdf").write_bytes(os.urandom(70_000))
    (src / "café ü.txt").write_text("unicode name\n")
    (src / "old.txt").write_text("deleted later\n")
    drive = tmp_path / "Volumes" / "BackupDrive" / "wct" / "documents"

    # ---- before: back up, split the secret, print the kit --------------------------------------
    run(["source", "add", str(src), "--label", "documents", "--remote", str(drive), "--id", ALICE["id"]],
        f"{secret}\n{secret}\n")
    run(["backup", "--base"], secret + "\n")
    time.sleep(1.1)  # a new second: archive names hold the time
    (src / "notes.txt").write_text("second\n")
    (src / "new.txt").write_text("added\n")
    (src / "old.txt").unlink()
    run(["backup"], secret + "\n")
    out = run(["split", "--out", str(tmp_path / "split"), "-k", "2", "-n", "3", "--id", ALICE["id"]],
              f"{secret}\n{secret}\n")
    set_id = re.search(r"set (\S+): any 2 of 3", out).group(1)
    kit_text = run(["kit", "--title", "Documents", "--shares", f"{set_id}:2:3"])
    paper = {"kit": kit_text,
             "sheets": [p.read_text() for p in sorted((tmp_path / "split").glob("share-*.txt"))[1:]]}
    assert len(paper["sheets"]) == 2 and "AGE-SECRET-KEY-PQ-1" not in kit_text.replace("PQ-1…", "")

    # ---- after: a new computer, the paper, and the drive ----------------------------------------
    monkeypatch.setenv("WCT_HOME", str(tmp_path / "new-home"))
    kit = paper["kit"]
    ident = re.search(r"^  Identifier   (.+)$", kit, re.M).group(1)
    fp = re.search(r"^  Fingerprint  (.+)$", kit, re.M).group(1)
    assert f"Set {set_id.replace('-', '')[:4]}-{set_id.replace('-', '')[4:]}: any 2 of the 3" in kit

    # 1. The secret, from 2 sheets, following each sheet's note: type the Data lines into xxd,
    #    check them with shasum, then gfcombine.
    work = tmp_path / "combine"
    work.mkdir()
    for sheet in paper["sheets"]:
        cmds = [line.strip() for line in sheet.split("--- END GFSHARE")[1].splitlines() if line.startswith("     ")]
        typed = sheet.split("Data:\n")[1].split("Check:")[0]
        subprocess.run(cmds[0], shell=True, cwd=work, input=typed.encode(), check=True)
        check = re.search(r"Check:\s+(\S+)", sheet).group(1).replace("-", "")
        got = subprocess.run(cmds[1], shell=True, cwd=work, capture_output=True, text=True, check=True)
        assert got.stdout.strip() == check
        combine = cmds[2]
    subprocess.run(os.environ["GFCOMBINE"] + combine[len("gfcombine"):], shell=True, cwd=work, check=True)
    words = (work / combine.split()[2]).read_text().split("\n")[0].strip()

    # 2. The key: derive it, and check its fingerprint against the kit.
    identity = run(["key", "--id", ident, "--identity"], words + "\n")
    pub = re.search(r"# public key: (\S+)", identity).group(1)
    assert pub[-8:-4] + "-" + pub[-4:] == fp
    (tmp_path / "identity.txt").write_text(identity)

    # 3. The archives, where the kit says: the newest base and the newest delta after it.
    where = " ".join(kit.split("WHERE THE FILES ARE\n")[1].split("\n\n")[0].split())  # lines may wrap
    folder = re.match(r"Folder (\S+) on an external drive", where).group(1)
    names = sorted(p.name for p in os.scandir(folder) if p.name.endswith(".backup.tar"))
    base = [n for n in names if n.endswith("-base.backup.tar")][-1]
    delta = [n for n in names if n.startswith(base[:-len("-base.backup.tar")] + "-delta-")][-1]

    # 4a. With stock tools: the commands printed on the kit, BASE and DELTA filled in.
    block = kit.split("In a new, empty\n  folder:")[1].split("Every line should")[0].split("\n\n")
    stock = [line.strip() for part in block for line in part.splitlines() if line.startswith("    ")]
    assert len(stock) == 4 and stock[0].startswith("tar -xOf BASE.backup.tar")
    out_stock = tmp_path / "restored-stock"
    out_stock.mkdir()
    age_dir = os.path.dirname(agecli.age())
    env = {**os.environ, "PATH": f"{age_dir}{os.pathsep}{os.environ['PATH']}"}
    for cmd in stock:
        cmd = (cmd.replace("BASE.backup.tar", str(drive / base)).replace("DELTA.backup.tar", str(drive / delta))
               .replace("identity.txt", str(tmp_path / "identity.txt")))
        subprocess.run(cmd, shell=True, cwd=out_stock, env=env, check=True, capture_output=True)
    # As the kit says: the deleted file is still there, and the delta's manifest lists what belongs.
    manifest = [json.loads(line) for line in (out_stock / "MANIFEST.jsonl").read_text().splitlines()]
    belongs = {m["path"] for m in manifest if "path" in m}
    assert {"notes.txt", "new.txt", "Taxes 2026/return.pdf"} <= belongs
    assert (out_stock / "data" / "old.txt").exists() and "old.txt" not in belongs
    (out_stock / "data" / "old.txt").unlink()
    assert same_tree(src, out_stock / "data")

    # 4b. With wct, as the kit says, on the new computer.
    run(["restore", str(drive / base), str(drive / delta), "--to", str(tmp_path / "restored-wct")], words + "\n")
    assert same_tree(src, tmp_path / "restored-wct")
