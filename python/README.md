# wct — Python tools

Command-line tools for the Mac (and Linux): backups encrypted with
BIP-39 words directly, or to age post-quantum keys made from words or a passphrase, exactly as the web page derives them (`spec/key.md`, scheme v1). Shares (`spec/shares.md`),
compatible with gfshare's `gfsplit` / `gfcombine`. Encrypted backup archives (`spec/archive.md`), uploaded to Google Drive with rclone.

## Setup

Every download is pinned and hash-checked: the Python packages (`requirements.txt`, made from
`uv.lock`), and age and rclone (`wct install-age`, `wct install-rclone`, against SHA-256s in
the code). Nothing installs with an unchecked hash.

**With `install.sh`** (recommended; no sudo). From the repository root:

```sh
python/install.sh
```

It makes a private Python environment in `~/.local/share/wct` with the Python you have
(the one that comes with macOS is fine: 3.9, from the Command Line Tools; `--python PY` picks
another), installs the pinned packages into it with `--require-hashes`, builds wct from this
folder, and links `~/.local/bin/wct` to it. It then asks whether to add `~/.local/bin` to
PATH in `~/.zshrc`, `~/.bashrc` and bash's login file (`~/.bash_profile`, `~/.bash_login` or
`~/.profile`), between `# >>> wct >>>` and `# <<< wct <<<` lines, and whether to install age
and rclone (`wct install-age`, `wct install-rclone`). `--profile` / `--no-profile`,
`--tools` / `--no-tools` and `--yes` answer in advance.

- **Update**: `git pull`, then `python/install.sh` again. It builds a fresh environment and
  keeps the old one until the new one works.
- **Uninstall**: `python/install.sh --uninstall` removes the environment, the link and the
  profile lines (age and rclone stay in `~/.local/bin`).
- An earlier `pip install --user` of wct (the steps below) is found, and the script offers to
  remove it, so that only one `wct` is on PATH.

**By hand, with the Python that comes with macOS** (3.9). From the repository root:

```sh
python3 -m pip install --user --require-hashes -r python/requirements.txt
python3 -m pip install --user --no-deps --no-build-isolation ./python
export PATH="$HOME/Library/Python/3.9/bin:$HOME/.local/bin:$PATH"   # also add to ~/.zshrc
wct install-age
wct install-rclone
```

The first pip command installs PyNaCl (and cffi, pycparser), refusing any file whose SHA-256
isn't listed. The second installs wct itself and downloads nothing: it is built by
`backend/wct_backend.py`, a small build script in this repository that uses only Python's
standard library, so there is no build tool to fetch.

**With [uv](https://docs.astral.sh/uv/)**, which checks every package against `uv.lock`:

```sh
uv run --locked --project python wct install-age
uv run --locked --project python wct --help
```

(`uv tool install` doesn't check hashes, so it isn't used.) Python 3.9 or later; the tests
run on 3.9 and 3.13. After changing dependencies: `uv lock`, then
`uv run python tools/make_requirements.py`; a test fails if `requirements.txt` is stale.

## Commands

`wct --help` lists them by the same topics; `wct COMMAND --help` gives each one's options.

**Keys**

A source is encrypted either with a stored **passphrase** (words used directly, the simplest to
recover: `age -d` asks for them) or to one or more **keys** (derived from a secret and an
identifier, or someone's public key: encrypting needs no secret, and there can be several).

| | |
|---|---|
| `wct passphrase add NAME [--generate [8\|12\|16\|24]]` | store BIP-39 words under a name; only a check value is kept, never the words |
| `wct passphrase list` / `check NAME` / `remove NAME` | the names stored; practise the words; forget them |
| `wct generate [-n 8\|12\|16\|24]` | random BIP-39 words for a new key |
| `wct key --id ID [--passphrase] [--confirm]` | derive the key; print identifier, public key, fingerprint |
| `wct key --id ID --identity > key.txt` | write the private key as an age identity file (refused to a terminal) |
| `wct keys check` | practise the words or passphrase a source uses |

**Shares**

| | |
|---|---|
| `wct split --out DIR [-k 3] [-n 5] [--id ID] [--label L]` | split the secret into share sheets (`share-NNN.txt`) and gfshare files; checks and lists every combination that recovers it (`recovery-check.txt`) |
| `wct split --name NAME --out DIR` | the same for a stored passphrase, whose words are checked first |
| `wct combine [FILE…] [--show] [--identity]` | recover from sheets (files, or pasted on standard input) or gfshare files |

**Backups**

| | |
|---|---|
| `wct source add PATH --label L --remote gdrive:backups/L [--passphrase NAME \| --id ID…]` | a folder to back up, the stored passphrase or the keys (public only are stored) to encrypt with, its remote and excludes; also `source list / show / edit / remove` |
| `wct backup [--base] [--all] [-s L]` | make a delta (or a base), print the changes, verify, upload with rclone, check by SHA-256, delete the local copy |
| `wct upload` / `history` / `check` | retry an upload; list archives; check them in the remote |
| `wct passwords --out-dir DIR [-s L] [--recipient AGE1PQ1…] [--verify]` | export the Passwords app into a RAM disk, encrypt it to the keys, save `<date>_<user>_passwords.csv.age` in DIR, delete the RAM disk |

**Recovery**

| | |
|---|---|
| `wct kit [-s L] [--shares SET:K:N] [--where TEXT] [--out FILE]` | the recovery kit as text (no secret on it); see [RECOVERY.md](../RECOVERY.md) |
| `wct download --to DIR` | fetch the current base and latest delta, checking them |
| `wct verify FILE` | decrypt and check every file, writing nothing |
| `wct restore BASE [DELTA] --to DIR` | export the latest state to a new folder |

**Tools**

| | |
|---|---|
| `wct install-age [--dir DIR] [--from TARBALL]` | install age, age-keygen and age-plugin-batchpass |
| `wct install-rclone [--dir DIR] [--from ZIP]` | install rclone |

The secret is read without echo on a terminal, or as one line from standard input.

### Backing up your passwords

The Passwords app can export everything as a CSV file, unencrypted. `wct passwords` keeps that
file off the disk:

```sh
wct passwords --out-dir /Volumes/BackupDrive/passwords
```

It makes a RAM disk (Spotlight kept out), opens it in Finder with the Passwords app, and waits
while you export into it (File > Export All Passwords…). It then renames the export
`2026-12-19_alice_passwords.csv`, encrypts it with age to the source's keys (or
`--recipient` keys: only public keys are needed, so no passphrase is asked), moves
`2026-12-19_alice_passwords.csv.age` into `--out-dir`, and ejects the RAM disk. The RAM disk
is ejected however the command ends, Ctrl-C included. `--verify` asks for the passphrase and
checks that the result decrypts to the export before anything is deleted. If the source
uses a passphrase, its words are asked for first, and the check is always made. To read it later:
`age -d -i identity.txt FILE.age > passwords.csv` (with a passphrase, without `-i identity.txt`), or the web page's Encrypt or decrypt, and keep that
copy somewhere just as temporary.

### Backing up to an external drive

`--remote` takes a folder path as well as an rclone remote:

```sh
wct source add ~/Documents --label documents-usb --remote /Volumes/BackupDrive/wct/documents --passphrase home
```

The drive must be connected: `source add` creates the folder and marks it as this source's
(`.wct-destination-documents-usb`). Every later `backup`, `upload`, `check` and `download`
checks for that mark first, so with the drive unplugged they stop with "the backup drive
isn't connected" instead of writing anything to the internal disk. On a FAT32 (MS-DOS) drive
an archive over 4 GiB is refused before copying (exFAT and APFS have no such limit), as is
one bigger than the free space; it then waits for `wct upload`. To keep copies in Google Drive
*and* on a drive, add the same folder twice, under two labels. If you move the archives to a
new drive, mark the new folder with `wct source edit -s documents-usb --remote NEWPATH`.
Details: `spec/archive.md` section 5.5.

## Archives

Needs [rclone](https://rclone.org) with a Google Drive remote (`wct install-rclone`, then
`rclone config`). The catalog (settings, check values, public keys, the archives made, the base's file list)
is kept in `~/Library/Application Support/wct/`, never in the folder backed up. Losing it only
means the next backup is a base.

```sh
wct passphrase add home --generate   # write the words down; it asks for them back
wct source add ~/Pictures/export --label photos --remote gdrive:backups/photos --passphrase home
wct backup --base        # first, and now and then: everything
wct backup               # then: what changed since the base
wct history              # superseded archives can be deleted in Drive
```

## age

wct calls the official `age` and `age-keygen` (1.3 or later, for post-quantum keys). It looks
in `$WCT_AGE` / `$WCT_AGE_KEYGEN`, then `~/.local/bin`, then `PATH`. For passphrases it also needs
`age-plugin-batchpass`, from the same release, next to `age`: if an earlier `wct install-age`
didn't install it, run that again.

`wct install-age` downloads age v1.4.0 for this machine from age's GitHub releases. It checks
the tarball's SHA-256 against a hash pinned in `src/wct/install.py` before opening it, and
installs only `age`, `age-keygen` and `age-plugin-batchpass`. The pinned hashes were checked against the age project's
Sigsum transparency-log proofs when they were pinned, not just against what GitHub served
(see age's `SIGSUM.md`). With `--from`, a tarball downloaded earlier is installed, after the
same check.

`wct install-rclone` does the same for rclone v1.76.1 (a zip from rclone's GitHub releases),
installing only `rclone`. Its pinned hashes were checked against the release's PGP-signed
`SHA256SUMS`, signed by rclone's release key `FBF737ECE9F8AB18604BD2AC93935E02FF3B54FA`.
wct looks for rclone in `$WCT_RCLONE`, then `~/.local/bin`, then `PATH`.

## Tests

```sh
cd python && uv run pytest   # everything (Argon2id at 256 MiB: ~10 s)
uv run pytest -m "not slow"
WCT_NETWORK_TESTS=1 uv run pytest -k real_download
```

The tests check every vector in `vectors/key.json` (and that file's frozen SHA-256) and
`vectors/shares.json`, and the public keys through age-keygen when it is installed. With
`GFCOMBINE=/path/to/gfcombine` they also have the real gfcombine read our shares.
`tools/make_share_vectors.py` regenerates the share vectors (needs `GFSPLIT` and
`GFCOMBINE`); it writes `vectors/shares.new.json`. `vectors/kit.json` is made by the web page's
code (`node test/make-kit-vectors.mjs`), and `wct kit` must match it byte for byte.
`tests/test_drill.py` (derived key) and `tests/test_passphrase.py` (passphrase) run the recovery
drill end to end from the kit and share sheets alone
(needs age, rclone, `xxd`, `shasum` and `GFCOMBINE`).
