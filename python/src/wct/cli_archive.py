"""wct passphrase / source / backup / upload / history / check / download / verify / restore / keys / kit."""

from __future__ import annotations

import argparse
import os
import sys
from pathlib import Path

from . import agecli, archive, backup, catalog, destination, keyspec, kit, manifest, passphrase, prompt, rclone
from .catalog import CatalogError, Source
from .excludes import DEFAULT_EXCLUDES, PatternError, validate


class Fail(Exception):
    """An error to print, with an exit status."""

    def __init__(self, msg: str, code: int = 1):
        super().__init__(msg)
        self.code = code


def err(msg: str) -> None:
    print(f"wct: {msg}", file=sys.stderr)


def info(msg: str) -> None:
    print(msg, file=sys.stderr)


# ---- keys ---------------------------------------------------------------------------------

def detect_mode(secret: str, force_passphrase: bool) -> str:
    if force_passphrase:
        keyspec.canonical_passphrase(secret)
        return "passphrase"
    words, errors = keyspec.parse_words(secret)
    if not errors and len(words) >= keyspec.MIN_WORDS:
        return "words"
    keyspec.canonical_passphrase(secret)
    return "passphrase"


def new_passphrase_key(identifier: str, force_passphrase: bool) -> dict:
    ident = keyspec.canonical_identifier(identifier)
    if not ident:
        raise Fail("an identifier can't be empty", 2)
    try:
        secret = prompt.read_secret_twice(f"Passphrase or words for {ident}: ")
        mode = detect_mode(secret, force_passphrase)
    except (ValueError, EOFError) as e:
        raise Fail(str(e), 2) from None
    info(f"Deriving the key for {ident} ({'BIP-39 words' if mode == 'words' else 'passphrase'}; "
         "Argon2id, 256 MiB)…")
    d = keyspec.derive(secret, ident, mode)
    pub = agecli.recipient_of(d.identity)
    fp = keyspec.fingerprint(pub)
    info(f"  {ident}: key fingerprint {fp}")
    return {"scheme": archive.KEY_SCHEME, "secret": mode, "identifier": ident,
            "public_key": pub, "fingerprint": fp}


def recipient_key(pub: str) -> dict:
    pub = pub.strip()
    try:
        fp = keyspec.fingerprint(pub)
    except ValueError:
        raise Fail(f"not a post-quantum public key (age1pq1…): {pub[:20]}…", 2) from None
    return {"public_key": pub, "fingerprint": fp}


def ask_words(name: str, right) -> agecli.Passphrase:
    """Ask for the words of a passphrase until right(words) says they are the ones."""
    tries = 3 if sys.stdin.isatty() else 1
    for attempt in range(tries):
        try:
            words = passphrase.from_typed(prompt.read_secret(f"Words for {name!r}: "))
            if right(words):
                return words
            msg = f"these aren't the words for {name!r}"
        except EOFError:
            raise Fail("no words given", 2) from None
        except keyspec.InputError as e:
            msg = str(e)
        if attempt + 1 < tries:
            err(msg + "; try again")
    raise Fail(msg)


def identity_for(keys: list[dict], identity_file: str | None = None, want: str | None = None,
                 opens=None) -> agecli.Secret:
    """What opens files encrypted to `keys`. For a passphrase, its words, checked with
    opens(words), or against the stored check value. Otherwise the private key for one of them:
    from a file, or by asking for a passphrase and checking it against the key's fingerprint
    (and public key, when known)."""
    direct = next((k for k in keys if k.get("scheme") == passphrase.SCHEME), None)
    if direct:
        if identity_file or want:
            raise Fail("this is encrypted with a passphrase, not to a key: leave out "
                       + ("--identity-file" if identity_file else "--key"), 2)
        name = direct.get("identifier", "")
        return ask_words(name, opens or (lambda words: passphrase.check(name, words)))
    if identity_file:
        lines = [l.strip() for l in Path(identity_file).read_text().splitlines()]
        ids = [l for l in lines if l.startswith("AGE-SECRET-KEY-PQ-1")]
        if not ids:
            raise Fail(f"{identity_file}: no AGE-SECRET-KEY-PQ-1… line")
        fps = {k.get("fingerprint") for k in keys}
        for i in ids:
            if not keys or keyspec.fingerprint(agecli.recipient_of(i)) in fps:
                return i
        raise Fail(f"{identity_file}: none of its keys opens this archive")
    derived = [k for k in keys if k.get("identifier")]
    if want:
        derived = [k for k in derived if k["identifier"] == keyspec.canonical_identifier(want)]
    if not derived:
        raise Fail("no passphrase key for this; use --identity-file with the private key", 2)
    key = derived[0]
    tries = 3 if sys.stdin.isatty() else 1
    for attempt in range(tries):
        try:
            secret = prompt.read_secret(f"Passphrase for {key['identifier']} "
                                        f"(key {key['fingerprint']}): ")
        except EOFError:
            raise Fail("no passphrase given", 2) from None
        modes = [key["secret"]] if key.get("secret") else ["words", "passphrase"]
        for mode in modes:
            try:
                keyspec.password_for(secret, mode)
            except keyspec.InputError:
                continue
            info("Deriving the key (Argon2id, 256 MiB)…")
            d = keyspec.derive(secret, key["identifier"], mode)
            pub = agecli.recipient_of(d.identity)
            if keyspec.fingerprint(pub) == key["fingerprint"] and pub == key.get("public_key", pub):
                return d.identity
        msg = f"this passphrase doesn't match the key for {key['identifier']}"
        if attempt + 1 < tries:
            err(msg + "; try again")
    raise Fail(msg)


# ---- stored passphrases -------------------------------------------------------------------

def cmd_passphrase_add(a) -> int:
    name = passphrase.canonical_name(a.name)
    if passphrase.exists(name):
        raise Fail(f"a passphrase named {name!r} is stored already", 2)
    try:
        if a.generate:
            if not sys.stdin.isatty():
                raise Fail("--generate shows the words and asks for them back: run it in a terminal", 2)
            words = agecli.Passphrase(" ".join(keyspec.generate_words(a.generate)))
            print(f"Write these words on paper, in order:\n\n  {words.words}\n")
            ask_words(name, lambda typed: typed == words)
        else:
            words = passphrase.from_typed(prompt.read_secret(f"Words for {name!r}: "))
            if passphrase.from_typed(prompt.read_secret("Again: ")) != words:
                raise Fail("the two entries differ", 2)
    except (keyspec.InputError, EOFError) as e:
        raise Fail(str(e), 2) from None
    passphrase.add(name, words)
    print(f"stored {name}: {len(words.words.split())} words")
    info(f"Only a check value is stored ({passphrase.path(name)}), not the words: your paper is the only copy.\n"
         f"next: wct source add PATH --label LABEL --remote REMOTE --passphrase {name}")
    return 0


def cmd_passphrase_list(a) -> int:
    names = passphrase.names()
    if not names:
        info("no passphrases stored yet: wct passphrase add NAME --generate")
    for n in names:
        users = passphrase.used_by(n)
        print(f"{n:<24} {'used by ' + ', '.join(users) if users else 'not used by a source'}")
    return 0


def cmd_passphrase_check(a) -> int:
    name = passphrase.canonical_name(a.name)
    passphrase.ident(name)  # it must be stored: say so before asking
    ask_words(name, lambda words: passphrase.check(name, words))
    print("✓ the words match")
    return 0


def cmd_passphrase_remove(a) -> int:
    passphrase.remove(a.name)
    info(f"{passphrase.canonical_name(a.name)} removed. Files encrypted with its words still open with them.")
    return 0


# ---- sources ------------------------------------------------------------------------------

def _use_passphrase(name: str) -> dict:
    """The source's setting for a stored passphrase."""
    name = passphrase.canonical_name(name)
    return {"name": name, "id": passphrase.ident(name)}


def _describe(cfg: dict) -> list[str]:
    """What the source's archives are encrypted to, a line each."""
    if cfg.get("passphrase"):
        return [f"passphrase {cfg['passphrase']['name']}"]
    return [f"{k['fingerprint']}  {k.get('identifier', '(public key only)')}" for k in cfg["keys"]]


def check_readable(path: str) -> None:
    """D14: macOS protects some folders; explain Full Disk Access rather than skip files."""
    try:
        names = os.listdir(path)
        for n in names[:20]:
            p = os.path.join(path, n)
            if os.path.isfile(p) and not os.path.islink(p):
                with open(p, "rb") as f:
                    f.read(1)
                break
    except PermissionError:
        msg = f"can't read {path}: permission denied."
        if sys.platform == "darwin":
            msg += ("\nmacOS protects some folders (Desktop, Documents, Downloads, Photos, external and "
                    "network volumes…). Give the app you run wct from (Terminal, iTerm…) Full Disk "
                    "Access: System Settings → Privacy & Security → Full Disk Access, add it, then "
                    "restart it.")
        raise Fail(msg)


def cmd_source_add(a) -> int:
    label = a.label
    if not catalog.LABEL_RE.match(label):
        raise Fail("a label is lowercase letters, digits and hyphens, starting with a letter or digit", 2)
    src = Source(label)
    if src.exists():
        raise Fail(f"a source {label!r} already exists (wct source show -s {label})", 2)
    path = os.path.realpath(os.path.expanduser(a.path))
    if not os.path.isdir(path):
        raise Fail(f"not a folder: {a.path}", 2)
    check_readable(path)
    try:
        validate(a.exclude or [])
    except PatternError as e:
        raise Fail(str(e), 2) from None
    if a.passphrase and (a.id or a.recipient):
        raise Fail("give --passphrase, or keys (--id, --recipient): age can't combine them in one file", 2)
    name = a.passphrase
    if not (name or a.id or a.recipient):
        stored = passphrase.names()
        if len(stored) != 1:
            raise Fail("say what to encrypt with: --passphrase NAME"
                       + (f" (stored: {', '.join(stored)})" if stored else ", after wct passphrase add NAME --generate")
                       + ", or keys with --id IDENTIFIER or --recipient age1pq1…", 2)
        name = stored[0]
    direct = _use_passphrase(name) if name else None
    rclone.binary()
    remote = destination.normalize(a.remote)
    destination.ensure_mounted(remote)  # before asking for passphrases
    keys = [new_passphrase_key(i, a.freeform) for i in a.id or []]
    keys += [recipient_key(r) for r in a.recipient or []]
    if len({k["fingerprint"] for k in keys}) != len(keys):
        raise Fail("the same key is given twice", 2)
    warnings = destination.prepare(remote, label) if destination.is_local(remote) else []
    cfg = {"catalog": 1, "label": label, "path": path, "keys": keys, "remote": remote,
           "default_excludes": not a.no_default_excludes, "exclude": a.exclude or []}
    if direct:
        cfg["passphrase"] = direct
    if a.work_dir:
        cfg["work_dir"] = os.path.realpath(os.path.expanduser(a.work_dir))
    src.save(cfg)
    print(f"source {label}: {path}")
    print(f"  remote  {remote}" + ("  (a folder; marked for this source)" if destination.is_local(remote) else ""))
    for w in warnings:
        err(w)
    for line in _describe(cfg):
        print(f"  key     {line}")
    info(f"catalog: {src.dir}\nnext: wct backup --base -s {label}")
    return 0


def cmd_source_list(a) -> int:
    all_ = catalog.sources()
    if not all_:
        info("no sources yet: wct source add PATH --label LABEL --remote REMOTE --passphrase NAME")
        return 0
    for s in all_:
        cfg = s.load()
        arcs = s.archives()
        last = arcs[-1]["created"][:10] if arcs else "never"
        fps = (_describe(cfg)[0] if cfg.get("passphrase")
               else "keys " + ", ".join(k["fingerprint"] for k in cfg["keys"]))
        print(f"{s.label:<16} {cfg['path']}\n{'':16} {fps}; last backup {last}; remote {cfg['remote']}")
    return 0


def cmd_source_show(a) -> int:
    s = catalog.resolve(a.source)
    cfg = s.load()
    print(f"label             {cfg['label']}")
    print(f"path              {cfg['path']}")
    print(f"remote            {cfg['remote']}")
    if cfg.get("passphrase"):
        print(f"passphrase        {cfg['passphrase']['name']}")
    for k in cfg["keys"]:
        print(f"key               {k['fingerprint']}  {k.get('identifier', '(public key only)')}"
              + (f"  [{k['secret']}]" if k.get("secret") else ""))
    print(f"default excludes  {'on (version 1)' if cfg.get('default_excludes', True) else 'off'}")
    for p in cfg.get("exclude", []):
        print(f"exclude           {p}")
    if cfg.get("work_dir"):
        print(f"work folder       {cfg['work_dir']}")
    print(f"catalog           {s.dir}")
    return 0


def cmd_source_edit(a) -> int:
    s = catalog.resolve(a.source)
    cfg = s.load()
    keys_before = backup.fingerprints(cfg)
    if a.path:
        p = os.path.realpath(os.path.expanduser(a.path))
        if not os.path.isdir(p):
            raise Fail(f"not a folder: {a.path}", 2)
        check_readable(p)
        cfg["path"] = p
    if a.remote:
        cfg["remote"] = destination.normalize(a.remote)
        if destination.is_local(cfg["remote"]):
            for w in destination.prepare(cfg["remote"], s.label):
                err(w)
    if a.work_dir is not None:
        if a.work_dir:
            cfg["work_dir"] = os.path.realpath(os.path.expanduser(a.work_dir))
        else:
            cfg.pop("work_dir", None)
    try:
        validate(a.add_exclude or [])
    except PatternError as e:
        raise Fail(str(e), 2) from None
    for p in a.add_exclude or []:
        if p not in cfg["exclude"]:
            cfg["exclude"].append(p)
    for p in a.remove_exclude or []:
        if p not in cfg["exclude"]:
            raise Fail(f"no exclude {p!r}", 2)
        cfg["exclude"].remove(p)
    if a.default_excludes:
        cfg["default_excludes"] = a.default_excludes == "on"
    for fp in a.remove_key or []:
        left = [k for k in cfg["keys"] if k["fingerprint"] != fp.lower()]
        if len(left) == len(cfg["keys"]):
            raise Fail(f"no key with fingerprint {fp}", 2)
        cfg["keys"] = left
    if a.passphrase and (a.add_id or a.add_recipient):
        raise Fail("give --passphrase, or keys (--add-id, --add-recipient): age can't combine them in one file", 2)
    if a.passphrase:  # instead of the keys
        cfg["passphrase"], cfg["keys"] = _use_passphrase(a.passphrase), []
    elif a.add_id or a.add_recipient:  # instead of the passphrase
        cfg.pop("passphrase", None)
    cfg["keys"] += [new_passphrase_key(i, a.freeform) for i in a.add_id or []]
    cfg["keys"] += [recipient_key(r) for r in a.add_recipient or []]
    if not cfg["keys"] and not cfg.get("passphrase"):
        raise Fail("a source needs at least one key, or a passphrase", 2)
    if len({k["fingerprint"] for k in cfg["keys"]}) != len(cfg["keys"]):
        raise Fail("the same key is given twice", 2)
    s.save(cfg)
    info(f"source {s.label} saved")
    if backup.fingerprints(cfg) != keys_before and s.current_base():
        info("the keys changed: the next backup must be a base (wct backup --base)")
    return 0


def cmd_source_remove(a) -> int:
    s = catalog.resolve(a.source)
    typed = a.confirm
    if typed is None:
        if not sys.stdin.isatty():
            raise Fail("type the label to confirm: --confirm LABEL", 2)
        typed = input(f"This deletes the catalog of {s.label} (not the folder, not the archives).\n"
                      f"Type the label to confirm: ").strip()
    if typed != s.label:
        raise Fail("not removed", 2)
    s.remove()
    info(f"source {s.label} removed")
    return 0


# ---- backing up ---------------------------------------------------------------------------

def _print_changes(r: backup.Result, all_: bool) -> None:
    for c in r.changes:
        if not all_ and c.status not in backup.CHANGES:
            continue
        size = backup.human(c.size) if c.size is not None and c.status in ("NEW", "UPDATED") else ""
        print(f"{c.status:<10} {manifest.safe(c.path) + ('/' if c.kind == 'dir' else ''):<40} "
              f"{size:>10}  {c.detail}".rstrip())
    counts = [(s.lower().replace("_", " "), r.count(s)) for s in
              ("NEW", "UPDATED", "METADATA", "DELETED", "SKIPPED", "NO_CHANGE", "EXCLUDED")]
    print("summary: " + ", ".join(f"{n:,} {s}" for s, n in counts if n or s in ("new", "updated")))


def _finish(s: Source, cfg: dict, pending: Path) -> dict:
    try:
        rec = backup.upload(s, cfg, pending, log=info)
    except (rclone.RcloneError, backup.BackupError) as e:
        raise Fail(f"{e}\nthe archive is kept locally; retry with: wct upload -s {s.label}") from None
    except KeyboardInterrupt:
        print(file=sys.stderr)  # past the ^C and any progress line
        err(f"interrupted: the archive is kept locally ({pending.parent}); "
            f"finish with: wct upload -s {s.label}")
        raise
    return rec


def secret_for(cfg: dict, identity_file: str | None = None, want: str | None = None) -> agecli.Secret:
    """What opens a source's archives, asked for and checked."""
    if cfg.get("passphrase"):
        used = cfg["passphrase"]
        if passphrase.ident(used["name"]) != used["id"]:
            raise Fail(f"the passphrase stored as {used['name']!r} isn't the one source {cfg['label']} was set up "
                       f"with; to use it: wct source edit -s {cfg['label']} --passphrase {used['name']}")
        return identity_for(backup.key_entries(cfg), identity_file, want)
    return identity_for(cfg["keys"], identity_file, want)


def cmd_backup(a) -> int:
    s = catalog.resolve(a.source)
    cfg = s.load()
    if s.pending(cfg):
        raise Fail(f"an archive is waiting for upload: wct upload -s {s.label}")
    for p in backup.leftovers(s, cfg):  # an interrupted backup's partial files
        info(f"removing {p.name}, left by an interrupted backup")
        p.unlink()
    rclone.binary()
    destination.require(cfg["remote"], s.label)  # before the passphrase and the long read
    kind = "base" if a.base else "delta"
    if kind == "delta" and not s.current_base():
        raise Fail("no base yet: make one with wct backup --base", 2)
    identity = secret_for(cfg, a.identity_file, a.key)  # 1. a typo is caught now
    base = s.current_base()
    info(f"{'base' if kind == 'base' else 'delta of ' + base['name'] + ' (' + base['id'][:8] + ')'}: "
         f"reading {cfg['path']}, encrypting, then verifying…")
    try:
        r = backup.make(s, cfg, kind, identity)
    except backup.BackupError as e:
        raise Fail(str(e)) from None
    _print_changes(r, a.all)
    info(f"{r.name}: {r.stored:,} files stored ({backup.human(r.stored_bytes)}), verified")
    pending = s.work_dir(cfg) / f"{r.name}.pending.json"
    rec = _finish(s, cfg, pending)
    print(f"verified, uploaded to {cfg['remote']}, checked, local copy deleted")
    if kind == "base" and len([x for x in s.archives() if x["kind"] == "base"]) > 1:
        info(f"older archives are now superseded: see wct history, and delete them from "
             f"{cfg['remote']} when you're ready")
    return 2 if r.count("SKIPPED") else 0


def cmd_upload(a) -> int:
    s = catalog.resolve(a.source)
    cfg = s.load()
    pend = s.pending(cfg)
    if not pend:
        info("nothing waiting for upload")
        return 0
    for p in pend:
        rec = _finish(s, cfg, p)
        print(f"{rec['name']}: uploaded, checked, local copy deleted")
    return 0


def _status(s: Source, rec: dict) -> str:
    base = s.current_base()
    latest = s.latest_delta()
    if base and rec["id"] == base["id"]:
        return "current base"
    if latest and rec["id"] == latest["id"]:
        return "latest"
    return "superseded, can be deleted"


def cmd_history(a) -> int:
    """The archives, each base followed by its deltas, groups separated by a blank line."""
    s = catalog.resolve(a.source)
    arcs = s.archives()
    if not arcs:
        info("no archives yet")
        return 0
    width = max(40, *(len(r["name"]) for r in arcs))
    print(f"  {'id':<9} {'name':<{width}} {'kind':<6} {'files':>8} {'stored':>10}  {'uploaded':<10}  status")
    groups: dict[str, list[dict]] = {}
    for r in arcs:
        groups.setdefault(r.get("base") or r["id"], []).append(r)
    for i, group in enumerate(groups.values()):
        if i:
            print()
        for r in group:
            print(f"  {r['id'][:8]:<9} {r['name']:<{width}} {r['kind']:<6} {r.get('stored_files', 0):>8,} "
                  f"{backup.human(r.get('stored_bytes', 0)):>10}  {r.get('uploaded', '')[:10]:<10}  {_status(s, r)}")
    for p in s.pending(s.load()):
        print(f"  (waiting for upload: {p.name.removesuffix('.pending.json')})")
    return 0


def cmd_check(a) -> int:
    s = catalog.resolve(a.source)
    cfg = s.load()
    destination.require(cfg["remote"], s.label)
    bad = 0
    for r in s.archives():
        remote = rclone.join(cfg["remote"], f"{r['name']}.backup.tar")
        st = rclone.check(remote, r["wrapper_size"], r["wrapper_sha256"])
        label = {"ok": "OK", "missing": "MISSING", "size": "MISMATCH", "mismatch": "MISMATCH",
                 "no-hash": "NO_HASH"}[st]
        note = {"size": "size differs", "no-hash": "the remote has no SHA-256 for it; size matches"}.get(st, "")
        print(f"{label:<9} {r['name']:<40} {_status(s, r):<28} {note}".rstrip())
        if st in ("missing", "size", "mismatch"):
            bad += 1
    if bad:
        err(f"{bad} archive(s) missing or damaged in the remote: make a new base (wct backup --base)")
        return 1
    return 0


def cmd_download(a) -> int:
    s = catalog.resolve(a.source)
    cfg = s.load()
    base = s.current_base()
    if not base:
        raise Fail("no base yet")
    destination.require(cfg["remote"], s.label)
    to = Path(a.to).expanduser()
    to.mkdir(parents=True, exist_ok=True)
    for r in [base] + ([s.latest_delta()] if s.latest_delta() else []):
        name = f"{r['name']}.backup.tar"
        dest = to / name
        if dest.exists():
            raise Fail(f"{dest} already exists")
        info(f"downloading {name}…")
        rclone.download(rclone.join(cfg["remote"], name), str(dest))
        if archive.sha256_file(str(dest)) != r["wrapper_sha256"]:
            raise Fail(f"{dest}: SHA-256 doesn't match the catalog: the copy in the remote is damaged")
        print(dest)
    got = sorted(str(p) for p in to.glob("*.backup.tar"))
    info(f"checked. Restore with: wct restore {' '.join(got)} --to FOLDER")
    return 0


# ---- verifying and restoring --------------------------------------------------------------

def _open(path: str) -> archive.Wrapper:
    if not os.path.isfile(path):
        raise Fail(f"no such file: {path}", 2)
    return archive.open_wrapper(path)


def _keys_for(w: archive.Wrapper) -> list[dict]:
    """The archive's keys, with public keys from the catalog where it knows them."""
    keys = [dict(k) for k in w.info.get("keys", [])]
    known = {k["fingerprint"]: k for s in catalog.sources() for k in s.load()["keys"]}
    for k in keys:
        if k.get("fingerprint") in known and "public_key" in known[k["fingerprint"]]:
            k["public_key"] = known[k["fingerprint"]]["public_key"]
    return keys


def cmd_verify(a) -> int:
    from .verify import verify
    w = _open(a.file)
    info(f"{w.info['name']} ({w.info['kind']}, id {w.info['id'][:8]})")
    identity = identity_for(_keys_for(w), a.identity_file, a.key, lambda words: archive.opens(w, words))
    info("decrypting and checking every file…")
    rep = verify(w, identity)
    for st, p in rep.statuses:
        if a.all or st != "OK":
            print(f"{st:<9} {manifest.safe(p)}")
    for p in rep.problems:
        print(f"PROBLEM   {p}")
    n = len(rep.statuses)
    print(f"summary: {rep.count('OK'):,} ok, {rep.count('MISMATCH')} mismatch, "
          f"{rep.count('MISSING')} missing, {rep.count('EXTRA')} extra of {n:,} entries stored"
          + ("" if rep.ok else "; NOT OK"))
    return 0 if rep.ok else 1


def cmd_restore(a) -> int:
    from .restore import restore
    files = [_open(f) for f in a.files]
    if len(files) > 2:
        raise Fail("give a base, and optionally its newest delta", 2)
    files.sort(key=lambda w: w.info["kind"] != "base")
    base, delta = files[0], (files[1] if len(files) > 1 else None)
    identity = identity_for(_keys_for(base), a.identity_file, a.key,
                            lambda words: all(archive.opens(w, words) for w in files))
    info(f"restoring {base.info['name']}" + (f" + {delta.info['name']}" if delta else "")
         + f" into {a.to}…")
    rep = restore(base, delta, identity, os.path.expanduser(a.to))
    for st, p in rep.statuses:
        print(f"{st:<9} {manifest.safe(p)}")
    for arch, real in rep.renamed:
        print(f"RENAMED   {manifest.safe(arch)} → {manifest.safe(real)}")
    for p in rep.problems:
        print(f"PROBLEM   {p}")
    print(f"summary: {rep.written:,} files written to {a.to}"
          + ("" if rep.ok else f"; {len(rep.statuses) + len(rep.problems)} problems"))
    return 0 if rep.ok else 1


def cmd_keys_check(a) -> int:
    s = catalog.resolve(a.source)
    cfg = s.load()
    secret_for(cfg, None, a.key)
    print("✓ the passphrase matches")
    return 0


def kit_input(cfg: dict, a) -> dict:
    """The kit's details for a source: its passphrase keys, where its archives go, and the options."""
    keys = [{"id": cfg["passphrase"]["name"], "mode": "direct"}] if cfg.get("passphrase") else [
            {"id": k["identifier"], "mode": k["secret"], "fingerprint": k["fingerprint"]}
            for k in cfg["keys"] if k.get("identifier") and k.get("secret") and k.get("fingerprint")]
    if not keys:
        raise Fail(f"source {cfg['label']} has no key made from a secret: a kit is for keys made from a secret", 2)
    remote = cfg["remote"]
    where = (f"Folder {remote} on an external drive" if destination.is_local(remote)
             else f"rclone remote {remote}")
    inp = {"title": a.title or cfg["label"], "keys": keys, "where": "\n".join([where, *(a.where or [])]),
           "notes": a.notes or ""}
    if a.shares:
        parts = a.shares.split(":")
        if len(parts) != 3:
            raise Fail("--shares is SET:K:N, as on the share sheets, like 909c-d4dc:3:5", 2)
        inp.update(set=parts[0], k=parts[1], n=parts[2])
    return inp


def cmd_kit(a) -> int:
    s = catalog.resolve(a.source)
    cfg = s.load()
    inp = kit_input(cfg, a)
    try:
        k = kit.make_kit(inp)
    except kit.KitError as e:
        raise Fail(str(e), 2) from None
    out = [kit.kit_text(k, kit.FROZEN).rstrip("\n"), "", f"THIS SOURCE ({backup.now_utc().strftime('%Y-%m-%d')})",
           f"  Label         {cfg['label']}", f"  Folder        {cfg['path']}", f"  Remote        {cfg['remote']}"]
    base, latest = s.current_base(), s.latest_delta()
    out.append(f"  Current base  {base['name']}.backup.tar" if base else "  Current base  (none yet)")
    if latest:
        out.append(f"  Latest delta  {latest['name']}.backup.tar")
    others = [k["fingerprint"] for k in cfg["keys"] if not k.get("identifier")]
    if others:
        out += kit.wrap("Also encrypted to keys known only by their public key (not in this kit): "
                        + ", ".join(others) + ".")
    text = "\n".join(out) + "\n"
    if a.out:
        Path(a.out).write_text(text, encoding="utf-8")
        info(f"wrote {a.out}")
    else:
        sys.stdout.write(text)
    return 0


# ---- parser -------------------------------------------------------------------------------

def register(sub) -> None:
    def src_opt(p):
        p.add_argument("-s", "--source", metavar="LABEL", help="the source (may be left out if there is only one)")

    def key_opts(p):
        p.add_argument("--key", metavar="IDENTIFIER", help="which passphrase key to use")
        p.add_argument("--identity-file", metavar="FILE", help="a private key file instead of a passphrase")

    pp = sub.add_parser("passphrase", help="store, check or forget the words that encrypt your backups "
                                           "(only a check value is kept)")
    ps = pp.add_subparsers(dest="passphrase_command", required=True, metavar="COMMAND")
    p = ps.add_parser("add", help="store BIP-39 words under a name")
    p.add_argument("name", metavar="NAME", help="a name for the words, e.g. home; it isn't secret, and isn't needed to decrypt")
    p.add_argument("--generate", nargs="?", type=int, choices=(8, 12, 16, 24), const=8, metavar="N",
                   help="make N random words (default 8), show them, and ask for them back from your paper")
    p.set_defaults(func=cmd_passphrase_add)
    p = ps.add_parser("list", help="the names stored, and which sources use them")
    p.set_defaults(func=cmd_passphrase_list)
    p = ps.add_parser("check", help="check (or practise) the words")
    p.add_argument("name", metavar="NAME")
    p.set_defaults(func=cmd_passphrase_check)
    p = ps.add_parser("remove", help="forget a passphrase that no source uses")
    p.add_argument("name", metavar="NAME")
    p.set_defaults(func=cmd_passphrase_remove)

    so = sub.add_parser("source", help="add, list, show, edit or remove sources")
    ss = so.add_subparsers(dest="source_command", required=True, metavar="COMMAND")
    p = ss.add_parser("add", help="create a source")
    p.add_argument("path")
    p.add_argument("--label", required=True)
    p.add_argument("--remote", required=True, help="where archives go: an rclone remote (gdrive:backups/photos) or a folder "
                        "on a drive (/Volumes/Backup/photos)")
    p.add_argument("--passphrase", metavar="NAME", help="encrypt with a stored passphrase (wct passphrase add); "
                        "the default when just one is stored")
    p.add_argument("--id", action="append", metavar="IDENTIFIER",
                   help="or: encrypt to a key derived from a secret and this identifier (repeatable)")
    p.add_argument("--freeform", action="store_true", help="with --id: the secret is a passphrase even if it looks like BIP-39 words")
    p.add_argument("--recipient", action="append", metavar="AGE1PQ1…", help="a key by its public key (repeatable)")
    p.add_argument("--exclude", action="append", metavar="PATTERN")
    p.add_argument("--no-default-excludes", action="store_true")
    p.add_argument("--work-dir", metavar="DIR", help="where archives are written before upload")
    p.set_defaults(func=cmd_source_add)
    p = ss.add_parser("list", help="all sources")
    p.set_defaults(func=cmd_source_list)
    p = ss.add_parser("show", help="one source's settings")
    src_opt(p)
    p.set_defaults(func=cmd_source_show)
    p = ss.add_parser("edit", help="change a source")
    src_opt(p)
    p.add_argument("--path")
    p.add_argument("--remote")
    p.add_argument("--work-dir", metavar="DIR", help="'' for the default")
    p.add_argument("--add-exclude", action="append", metavar="PATTERN")
    p.add_argument("--remove-exclude", action="append", metavar="PATTERN")
    p.add_argument("--default-excludes", choices=("on", "off"))
    p.add_argument("--passphrase", metavar="NAME", help="encrypt with this stored passphrase, instead of what is used now")
    p.add_argument("--add-id", action="append", metavar="IDENTIFIER", help="add a derived key (replaces a passphrase)")
    p.add_argument("--freeform", action="store_true", help="with --add-id: the secret is a passphrase, not words")
    p.add_argument("--add-recipient", action="append", metavar="AGE1PQ1…")
    p.add_argument("--remove-key", action="append", metavar="FINGERPRINT")
    p.set_defaults(func=cmd_source_edit)
    p = ss.add_parser("remove", help="delete a source's catalog (not the folder, not the archives)")
    src_opt(p)
    p.add_argument("--confirm", metavar="LABEL", help="the label, to confirm without being asked")
    p.set_defaults(func=cmd_source_remove)

    p = sub.add_parser("backup", help="make a delta (or --base), verify, upload, check, delete the local copy")
    src_opt(p)
    key_opts(p)
    p.add_argument("--base", action="store_true", help="a new base: everything in the folder")
    p.add_argument("--all", action="store_true", help="list every entry, not just changes")
    p.set_defaults(func=cmd_backup)
    p = sub.add_parser("upload", help="retry uploading archives waiting for it")
    src_opt(p)
    p.set_defaults(func=cmd_upload)
    p = sub.add_parser("history", help="the archives made")
    src_opt(p)
    p.set_defaults(func=cmd_history)
    p = sub.add_parser("check", help="check every archive in the remote by SHA-256, downloading nothing")
    src_opt(p)
    p.set_defaults(func=cmd_check)
    p = sub.add_parser("download", help="fetch the current base and latest delta, checking them")
    src_opt(p)
    p.add_argument("--to", required=True, metavar="DIR")
    p.set_defaults(func=cmd_download)
    p = sub.add_parser("verify", help="decrypt an archive and check every file, writing nothing")
    p.add_argument("file")
    key_opts(p)
    p.add_argument("--all", action="store_true", help="list every file")
    p.set_defaults(func=cmd_verify)
    p = sub.add_parser("restore", help="export a base (and its newest delta) into a new folder")
    p.add_argument("files", nargs="+", metavar="ARCHIVE")
    p.add_argument("--to", required=True, metavar="DIR")
    key_opts(p)
    p.set_defaults(func=cmd_restore)
    k = sub.add_parser("keys", help="check that you have the secret for a source")
    ks = k.add_subparsers(dest="keys_command", required=True, metavar="COMMAND")
    p = ks.add_parser("check", help="check (or practise) the words or passphrase")
    src_opt(p)
    p.add_argument("--key", metavar="IDENTIFIER")
    p.set_defaults(func=cmd_keys_check)

    p = sub.add_parser("kit", help="print the recovery kit for a source (no secret on it)")
    src_opt(p)
    p.add_argument("--title", help="the kit's title (default: the source's label)")
    p.add_argument("--where", action="append", metavar="TEXT",
                   help="another place the archives are, e.g. a second drive (repeatable)")
    p.add_argument("--shares", metavar="SET:K:N", help="the secret is split: the set ID, k and n from the share sheets")
    p.add_argument("--notes", metavar="TEXT")
    p.add_argument("--out", metavar="FILE", help="write the kit to FILE instead of printing it")
    p.set_defaults(func=cmd_kit)


ERRORS = (Fail, CatalogError, passphrase.PassphraseError, archive.ArchiveError, backup.BackupError, rclone.RcloneError)
