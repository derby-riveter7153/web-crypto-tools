"""The wct command."""

from __future__ import annotations

import argparse
import os
import sys
import textwrap
from pathlib import Path

from . import __version__, agecli, cli_archive, install, keyspec, passphrase, passwords, prompt, shares


def _err(msg: str) -> None:
    print(f"wct: {msg}", file=sys.stderr)


def cmd_generate(args: argparse.Namespace) -> int:
    print(" ".join(keyspec.generate_words(args.count)))
    return 0


def cmd_key(args: argparse.Namespace) -> int:
    mode = "passphrase" if args.passphrase else "words"
    ident = keyspec.canonical_identifier(args.id)
    if not ident:
        _err("the identifier is empty")
        return 2
    if args.identity and sys.stdout.isatty():
        _err("--identity writes the private key: send it to a file or a pipe, not the terminal")
        return 2
    label = "Passphrase: " if mode == "passphrase" else "BIP-39 words: "
    read = prompt.read_secret_twice if args.confirm else prompt.read_secret
    try:
        secret = read(label)
        keyspec.password_for(secret, mode)  # check the input before the slow part
    except keyspec.InputError as e:
        _err(str(e))
        return 2
    except (ValueError, EOFError) as e:
        _err(str(e))
        return 2
    if mode == "passphrase":
        print("note: a passphrase is only as strong as it is unguessable; "
              "generated words are safer (wct generate)", file=sys.stderr)
    print("Deriving (Argon2id, 256 MiB)…", file=sys.stderr)
    derived = keyspec.derive(secret, args.id, mode)
    recipient = agecli.recipient_of(derived.identity)
    if args.identity:
        print(f"# identifier: {ident}")
        print(f"# public key: {recipient}")
        print(derived.identity)
        return 0
    print(f"identifier:  {ident}")
    print(f"public key:  {recipient}")
    print(f"fingerprint: {keyspec.fingerprint(recipient)}")
    return 0


def _install_tool(tool: install.Tool, args: argparse.Namespace) -> int:
    key = args.platform or install.platform_key()
    dest = Path(args.dir).expanduser()
    src = args.from_file or tool.url(key)
    print(f"{tool.name} {tool.version} for {key}", file=sys.stderr)
    print(f"  from    {src}", file=sys.stderr)
    print(f"  sha256  {tool.sha256[key]} (pinned)", file=sys.stderr)
    paths = install.install(dest, from_file=args.from_file, key=key, tool=tool)
    for p in paths:
        print(f"installed {p}")
    if not install.on_path(dest):
        found = ("wct finds it there anyway, but for the shell add it"
                 if dest.resolve() == install.DEFAULT_DIR.resolve() else "add it")
        print(f"note: {dest} is not on your PATH; {found}, e.g. in ~/.zshrc: "
              f"export PATH=\"{dest}:$PATH\"", file=sys.stderr)
    return 0


def cmd_install_age(args: argparse.Namespace) -> int:
    return _install_tool(install.AGE, args)


def cmd_install_rclone(args: argparse.Namespace) -> int:
    return _install_tool(install.RCLONE, args)


class _Keys:
    """Key derivations done so far: each costs about a second."""

    def __init__(self) -> None:
        self.done: dict[tuple[str, str, str], tuple[keyspec.Derived, str]] = {}

    def get(self, secret: str, mode: str, ident: str) -> tuple[keyspec.Derived, str]:
        k = (secret, mode, ident)
        if k not in self.done:
            print(f"Deriving the key for {keyspec.canonical_identifier(ident)} "
                  "(Argon2id, 256 MiB)…", file=sys.stderr)
            d = keyspec.derive(secret, ident, mode)
            self.done[k] = (d, agecli.recipient_of(d.identity))
        return self.done[k]

    def fingerprint(self, secret: str, mode: str, ident: str) -> str:
        return keyspec.fingerprint(self.get(secret, mode, ident)[1])


def cmd_split(args: argparse.Namespace) -> int:
    mode = "direct" if args.name else "passphrase" if args.passphrase else "words"
    if args.name and (args.id or args.passphrase):
        _err("--name is for a stored passphrase: leave out --id and --passphrase")
        return 2
    name = passphrase.canonical_name(args.name) if args.name else None
    if name:
        passphrase.ident(name)  # it must be stored: say so before asking
    k, n = args.threshold, args.shares
    if not 2 <= k <= n <= 255:
        _err("need 2 ≤ threshold (-k) ≤ shares (-n) ≤ 255")
        return 2
    out = Path(args.out).expanduser()
    if out.exists() and (not out.is_dir() or any(out.iterdir())):
        _err(f"{out} must be a new or empty folder")
        return 2
    for i in args.id or []:
        keyspec.canonical_identifier(i)  # refuse a non-ASCII identifier before the prompts
    label = "Passphrase: " if mode == "passphrase" else "BIP-39 words: "
    try:
        if name:
            secret = cli_archive.ask_words(name, lambda words: passphrase.check(name, words)).words
        else:
            secret = prompt.read_secret_twice(label)
            keyspec.password_for(secret, mode)
    except (ValueError, EOFError) as e:
        _err(str(e))
        return 2
    fp = None
    if args.id:
        fp = _Keys().fingerprint(secret, mode, args.id[0])
    elif not name:
        print("note: without --id the sheets carry no key fingerprint, so combining can't "
              "check the result end to end", file=sys.stderr)
    xs = list(range(1, n + 1)) if args.sequential else None
    try:
        ss = shares.make_set(secret, mode, k, n, xs=xs, label=args.label or "",
                             identifiers=[name] if name else
                             [keyspec.canonical_identifier(i) for i in args.id or []], fingerprint=fp)
    except shares.ShareError as e:
        _err(str(e))
        return 1
    out.mkdir(parents=True, exist_ok=True)
    stem = shares.STEMS[mode]
    for sh in ss.shares:
        for name, data in ((f"{stem}.{sh.number:03d}", sh.data),
                           (f"share-{sh.number:03d}.txt", shares.sheet_with_note(sh).encode())):
            fd = os.open(out / name, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(fd, "wb") as f:
                f.write(data)
    report = shares.check_report(ss)
    # The files as written must hold the shares that were just checked.
    for sh in ss.shares:
        for name in (f"{stem}.{sh.number:03d}", f"share-{sh.number:03d}.txt"):
            if [s.data for s in shares.read_share_file(out / name)] != [sh.data]:
                _err(f"{out / name} doesn't read back as written: don't use this set")
                return 1
    fd = os.open(out / "recovery-check.txt", os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        f.write(report)
    nums = " ".join(f"{s.number:03d}" for s in ss.shares)
    print(f"set {ss.shares[0].set_id}: any {k} of {n} shares recover the secret")
    print(f"shares {nums} in {out}/")
    print(f"  share-NNN.txt  share sheets, to print or copy by hand")
    print(f"  {stem}.NNN  the same shares as gfshare files (gfcombine -o {stem} {stem}.*)")
    print("  recovery-check.txt  the list below, for your own records")
    if fp:
        print(f"key fingerprint {fp} ({keyspec.canonical_identifier(args.id[0])})")
    print()
    print(report, end="")
    print("Give each share to a different place; delete this folder once they are printed "
          "or copied.", file=sys.stderr)
    return 0


def cmd_combine(args: argparse.Namespace) -> int:
    if args.identity and sys.stdout.isatty():
        _err("--identity writes the private key: send it to a file or a pipe, not the terminal")
        return 2
    if args.id:
        keyspec.canonical_identifier(args.id)  # refuse a non-ASCII identifier up front
    try:
        if args.files:
            got = [s for f in args.files for s in shares.read_share_file(Path(f))]
        else:
            if sys.stdin.isatty():
                print("Paste or type the share sheets, then press Ctrl-D:", file=sys.stderr)
            got = shares.parse_sheets(sys.stdin.read(), source="input")
        keys = _Keys()
        r = shares.recover(got, fingerprint_of=keys.fingerprint)
    except shares.ShareError as e:
        _err(str(e))
        return 1
    print(f"recovered from shares {', '.join(f'{x:03d}' for x in r.used)}"
          + (f" (any {r.threshold} of the set)" if r.threshold else ""), file=sys.stderr)
    for note in r.notes:
        print(f"note: {note}", file=sys.stderr)
    if r.mode == "direct":  # the words open files as they are: there is no key
        if args.identity or args.id:
            _err("these shares are of an age passphrase, not of a key: use --show for the words")
            return 2
        if args.show:
            print(r.secret)
        else:
            print(f"The words{f' for {r.identifiers[0]!r}' if r.identifiers else ''} check out. Add --show to print "
                  "them; type them when age or wct asks.", file=sys.stderr)
        return 0
    ident = args.id or (r.identifiers[0] if r.identifiers else None)
    if args.identity and not ident:
        _err("--identity needs an identifier: none on the shares, so give --id")
        return 2
    if args.show:
        print(r.secret)
    if ident:
        d, recipient = keys.get(r.secret, r.mode, ident)
        if args.identity:
            print(f"# identifier: {keyspec.canonical_identifier(ident)}")
            print(f"# public key: {recipient}")
            print(d.identity)
        else:
            print(f"identifier:  {keyspec.canonical_identifier(ident)}")
            print(f"public key:  {recipient}")
            print(f"fingerprint: {keyspec.fingerprint(recipient)}")
    elif not args.show:
        print("The secret checks out. Add --id ID to derive its key, or --show to print it.",
              file=sys.stderr)
    return 0


# The commands in `wct --help`, by topic, in this order. Their one-line descriptions are
# the help= given to each command below.
TOPICS = (
    ("Keys", ("generate", "passphrase", "key", "keys")),
    ("Shares", ("split", "combine")),
    ("Backups", ("source", "backup", "upload", "history", "check", "passwords")),
    ("Recovery", ("kit", "download", "verify", "restore")),
    ("Tools", ("install-age", "install-rclone")),
)


def _topics_help(sub: argparse._SubParsersAction) -> str:
    """The command list for `wct --help`, grouped by TOPICS."""
    summary = {a.dest: a.help or "" for a in sub._choices_actions}
    listed = [c for _, cmds in TOPICS for c in cmds]
    missing = [c for c in summary if c not in listed]
    if missing or len(set(listed)) != len(listed) or set(listed) - set(summary):
        raise AssertionError(f"TOPICS doesn't list each command once: {missing or listed}")
    width = max(map(len, listed)) + 2
    out = []
    for title, cmds in TOPICS:
        out.append(f"{title}:")
        for c in cmds:
            out.extend(textwrap.wrap(summary[c], 79, initial_indent=f"  {c:<{width}}",
                                     subsequent_indent=" " * (width + 2)))
        out.append("")
    out.append("Run wct COMMAND --help for a command's options.")
    return "\n".join(out)


DESCRIPTION = "Backup and recovery tools."


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="wct", usage="wct [-h] [--version] COMMAND ...",
                                formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--version", action="version", version=f"wct {__version__}")
    # prog: subcommand usage reads "wct backup ...", not built from the custom usage above
    sub = p.add_subparsers(dest="command", required=True, metavar="COMMAND", prog="wct")

    g = sub.add_parser("generate", help="print random BIP-39 words for a new key")
    g.add_argument("-n", "--count", type=int, choices=(8, 12, 16, 24), default=8,
                   help="number of words (default 8: 88 bits)")
    g.set_defaults(func=cmd_generate)

    k = sub.add_parser("key", help="derive a key from words or a passphrase; show its public key")
    k.add_argument("--id", required=True, help="the key's identifier, e.g. an email address")
    k.add_argument("--passphrase", action="store_true",
                   help="the secret is a passphrase (case and punctuation count), not words")
    k.add_argument("--confirm", action="store_true", help="ask for the secret twice")
    k.add_argument("--identity", action="store_true",
                   help="write the private key (age identity file) to standard output; "
                        "refused when that is a terminal")
    k.set_defaults(func=cmd_key)

    sp = sub.add_parser("split", help="split a secret into shares (gfshare-compatible) and sheets")
    sp.add_argument("--out", required=True, metavar="DIR", help="new or empty folder for the shares")
    sp.add_argument("-k", "--threshold", type=int, default=shares.DEFAULT_K,
                    help=f"shares needed to recover (default {shares.DEFAULT_K})")
    sp.add_argument("-n", "--shares", type=int, default=shares.DEFAULT_N,
                    help=f"shares to make (default {shares.DEFAULT_N})")
    sp.add_argument("--passphrase", action="store_true", help="the secret is a passphrase, not words")
    sp.add_argument("--id", action="append", metavar="ID",
                    help="an identifier used with this secret (repeatable); the first one's key "
                         "fingerprint goes on the sheets")
    sp.add_argument("--name", metavar="NAME",
                    help="split a stored passphrase (wct passphrase add), checking the words first")
    sp.add_argument("--label", help="free text printed on every sheet")
    sp.add_argument("--sequential", action="store_true",
                    help="number shares 1..n instead of at random")
    sp.set_defaults(func=cmd_split)

    c = sub.add_parser("combine", help="recover a secret from share sheets or gfshare files")
    c.add_argument("files", nargs="*", metavar="FILE",
                   help="share sheets or gfshare files; none: read sheets from standard input")
    c.add_argument("--id", help="identifier to derive the key for (default: the sheets' first)")
    c.add_argument("--show", action="store_true", help="print the recovered secret")
    c.add_argument("--identity", action="store_true",
                   help="write the private key to standard output (refused to a terminal)")
    c.set_defaults(func=cmd_combine)

    cli_archive.register(sub)
    passwords.register(sub)

    for tool, func in ((install.AGE, cmd_install_age), (install.RCLONE, cmd_install_rclone)):
        i = sub.add_parser(f"install-{tool.name}",
                           help=f"download {tool.name} {tool.version}, check its SHA-256, install it")
        i.add_argument("--dir", default=str(install.DEFAULT_DIR),
                       help=f"where to put {' and '.join(tool.binaries)} (default ~/.local/bin)")
        i.add_argument("--from", dest="from_file", metavar="ARCHIVE",
                       help="install from an archive already downloaded (still hash-checked)")
        i.add_argument("--platform", choices=sorted(tool.sha256),
                       help="the build to fetch (default: this machine's)")
        i.set_defaults(func=func)
    sub.help = argparse.SUPPRESS  # listed by topic instead, before the options
    p.description = DESCRIPTION + "\n\n" + _topics_help(sub)
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        return args.func(args)
    except cli_archive.Fail as e:
        _err(str(e))
        return e.code
    except keyspec.IdentifierError as e:
        _err(str(e))
        return 2
    except (agecli.AgeError, install.InstallError, *cli_archive.ERRORS) as e:
        _err(str(e))
        return 1
    except KeyboardInterrupt:
        print(file=sys.stderr)
        return 130
