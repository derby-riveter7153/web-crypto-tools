# Design: backup and recovery tools

Tools to back up data encrypted, and to recover it years later from nothing but a secret
written on paper (or enough shares of it) and the backup files, even if this project, its
web site and the original devices are gone.

This document describes the system as a whole and records the decisions behind it. The
formats themselves are specified in [`spec/`](spec/):

| Spec | Defines | Status |
| --- | --- | --- |
| [spec/key.md](spec/key.md) | Secret (BIP-39 words or passphrase) + identifier → age post-quantum key; key fingerprint | Frozen (v1); implemented in the web page and wct |
| [spec/shares.md](spec/shares.md) | Splitting the secret into gfshare-compatible shares; share sheets | Draft |
| [spec/archive.md](spec/archive.md) | Disaster-recovery archives: a base and a delta (changes since the base), each tar + manifest → age, in an unencrypted wrapper (identifier, SHA-256); upload to Google Drive; restore | Draft |

## 1. Principles

1. **The words or key can be recovered with only a browser** and enough shares, or the secret. The
   web pages, hosted on a public GitHub repository (section 5.1), combine shares, make the key
   and decrypt `.age` files, with nothing installed.
2. **Everything else needs only stock tools.** Everything is in standard formats: age, tar,
   gfshare and `sha256sum` files. A backup archive opens with `tar`, `age` and `shasum`, by the
   commands printed on the kit. With a passphrase, that is all. With a derived key there is one
   custom step, turning the secret into the key, which is
   specified in a page of text and has two independent implementations (browser and Python).
3. **Nothing secret is stored.** The tools keep a public key, or for a passphrase a check value
   (a salted scrypt value, in an age file). The secret is typed when something must be decrypted (verifying a new backup, or a
   restore), used in memory, and discarded.
4. **Disaster recovery, not version control.** The goal is the latest state of a folder
   after a loss: a base, plus one delta with everything changed since. No history of
   versions, no retention rules, no scheduling.
5. **Every step can be checked.** Share check values catch typos, the key fingerprint
   confirms the key, the wrapper's SHA-256s confirm a stored copy, the manifest confirms
   every file. A mistake shows up at the step where it happened.
6. **A backup isn't done until a restore has been tested.** Verifying an archive is built
   in, and cheap enough to do routinely.

## 2. The tools

| # | Tool | Where | Status |
| --- | --- | --- | --- |
| 1 | **Shamir splitter and combiner** | Web page, Python | Implemented ([shares.md](spec/shares.md)) |
| 2 | **Key derivation, encrypt and decrypt** | Web pages (section 5), Python | Implemented |
| 3 | **Archive format** | Python writes, uploads, verifies and restores; stock tools restore | Implemented ([archive.md](spec/archive.md)) |
| 4 | **Python tools for the Mac** | Command line | Implemented (section 6) |
| 5 | **Menu bar app** (AgeBar): encrypt, decrypt and verify from Finder | macOS, sandboxed | Designed ([mac/DESIGN.md](mac/DESIGN.md)) |

### How they fit

```
                    ┌──────────── (1) split ────────────▶ share sheets (any k of n)
secret ─────────────┤                                           │
(BIP-39 words or    │◀────────── (1) combine ───────────────────┘
 passphrase)        │
                    └── (2) derive, with identifier ──▶ age identity ──▶ public key + fingerprint
                                                              │                │
files ──(3) tar → age(N keys) → wrapper ──▶ Google Drive (base, delta)             │
                                                     │        │                │
                 (3) check / verify / restore ◀──────┴────────┘                │
                          (4) Python: all of the above on the Mac ◀────────────┘ (backup needs only this)
```

### Backing up (Python, on the Mac)

1. `wct passphrase add home --generate`, once: words to write down, checked by typing them back.
   Then `wct source add ~/Pictures/Export --label photos --passphrase home`: what to encrypt with
   (or `--id` for derived keys, of which only the public key is stored), its
   Google Drive location (an rclone remote) and its excludes.
2. `wct backup --base -s photos`: a base archive of everything. It's written locally,
   read back, decrypted and checked against its manifest, uploaded with rclone, checked in
   Google Drive by SHA-256, and the local copy deleted. The change list is printed.
3. `wct backup -s photos`, whenever wanted: a delta with everything changed since the base,
   handled the same way. Older deltas are no longer needed once a newer one is uploaded.
4. Occasionally `wct backup --base` again, then delete the old base and its deltas in
   Google Drive yourself.

### Recovering

1. Gather the secret: from memory or paper, or combine k share sheets (web or Python, or by
   hand with `xxd -r -p` and `gfcombine`).
2. For a passphrase, there is no step 2. For a key, derive it: web page or `wct key`. The fingerprint is compared with the one in the archive's public metadata and on paper.
3. Download the base and the newest delta from Google Drive (browser or `wct download`). A
   delta's name starts with its base's name, so a listing groups them.
4. Restore them into an empty folder: `wct restore`, or stock tools
   (`tar -xOf X.backup.tar payload.tar.age | age -d -i identity.txt | tar -x`, without `-i identity.txt` for a passphrase; base first,
   then `sha256sum -c SHA256SUMS`). The identifier to derive the key with is in each file's
   public `ARCHIVE-INFO.json`.

### The recovery kit

Made by `create.html` along with the key, or as text by `wct kit`. It holds **no secret** and no
public key. It says:

- for a derived key, the identifier and **key fingerprint**, large: what a recovery checks the
  typed secret against; for a passphrase, its name;
- which kind of secret it is (age passphrase, or the BIP-39 words or passphrase a key is made from);
- where the encrypted files are, and any notes;
- for shares: k of n, the set ID, a table of who holds which share, and the check that every
  combination recovers the secret;
- how to recover: get the key, open the files, and for a derived key how it is made, from
  [spec/key.md](spec/key.md) in brief, with the SHA-256 of the frozen copy's `SHA256SUMS`.

If the secret is split, each share holder gets a packet with their share and the same page on how
to recover (W5). [RECOVERY.md](RECOVERY.md) is the drill checklist, and a test runs the drill end
to end from the kit and share sheets alone.

Keep a copy of the web pages (`docs/`) and of the specs in Google Drive next to the
backups. They are small, and they make the backups self-describing.

## 3. Decisions made

| ID | Decision | Why |
| --- | --- | --- |
| K1 | age v1.3+ **post-quantum** keys (ML-KEM-768 + X25519) only; classic recipients refused | Backups are long-lived: protect against data collected now and decrypted later. age itself accepts a mix, but a mix is only as strong as its classic key. |
| K2 | One derivation: Argon2id (256 MiB, t = 3, p = 1) → 32-byte seed → `AGE-SECRET-KEY-PQ-1…` | Deterministic: the same secret always gives the same key. Argon2id parameters fit phones. |
| K3 | 16-byte salt from SHA-256(domain ‖ identifier) | libsodium only accepts 16-byte salts, and it's the most portable Argon2id. |
| K4 | **Two input modes**, BIP-39 words (≥ 8, canonical encoding) and unconstrained passphrase, feeding the **same** derivation | Canonical words give the same key in either mode, so choosing the wrong mode at recovery can only cause a mismatch that the fingerprint catches. |
| K5 | Identifier: trimmed, **printable ASCII only**, A–Z lowercased (amended 2026-12-19; it was NFKD and Unicode lowercasing) | Identifiers are things like email addresses; case differences shouldn't change keys. ASCII needs no Unicode tables, which differ between languages and versions, and the identifier isn't secret, so the limit costs nothing. Keys for ASCII identifiers didn't change. |
| K6 | **Key fingerprint** = last 8 characters of the public key; **no checksum word** | Catches a wrong secret immediately, needs no spec change to BIP-39 mode, and is safe to print because it derives from the public key. |
| K7 | Nothing printed is a fast hash of the secret | A SHA-256 of a passphrase on a share sheet would let its holder test guesses without Argon2. |
| K8 | Keys are **per source folder**, kept in its catalog. The Python tool stores **public keys only**: no passphrase, no private key, no hash of either. Each decryption re-derives the key from the passphrase and checks it against the stored public key | Nothing secret is on disk. The public key already confirms a passphrase; a stored hash would add a format and no protection (each guess costs an Argon2id run either way). |
| K9 | Key scheme v1 is **frozen** (2026-12-16): both input modes and the fingerprint, with the vectors in `vectors/key.json` (tested by SHA-256). Any change is a new scheme version with a new domain string | A change would make existing backups unrecoverable with the new tools. |
| K10 | Domain string `web-crypto-tools age-pq v1 argon2id m=262144 t=3 p=1`, the same for both input modes | Renamed from a draft that said `bip39`, before any real key existed. |
| K11 | Passphrases: at least 20 characters (code points); a warning about made-up passphrases, no strength meter | Length is checkable; strength meters mislead. |
| K12 | **Or a passphrase instead of keys** (2026-12-25): canonical BIP-39 words (≥ 8) that age encrypts with directly, stored in wct under a name with a check value (an age file encrypted with the words; archive.md section 5.6). The default for new sources and on the web page; derived keys stay as the option | The simplest recovery: `age -d` and the words, with no identifier and no scheme of our own. Costs: one passphrase per file and no other key beside it, and the words are needed to encrypt. A typed check value because a typo while encrypting would lock files with unknown words; the web page asks for them twice. |
| K13 | The check value is age's own format, not a hash of ours; made-up passphrases aren't accepted for direct use | A guess costs the same as against a backup, and anyone can test it with `age -d`. scrypt is only as good as the words are random. |
| S1 | Secret sharing **gfshare-compatible** (GF(2⁸)/0x11d), not SLIP-39 | Requirement: shares usable with stock `gfsplit` / `gfcombine`. Cost: gfshare has no integrity checks, so share sheets add them outside the share bytes. |
| S2 | Shares protect the **secret** (words or passphrase), not the derived key | The secret is the master for every identifier. |
| S3 | Secret file padded with spaces to a multiple of 64 bytes, then a line feed | Shares don't reveal a passphrase's length; `gfcombine` output stays a usable text file. |
| S4 | Share sheets: hex data, per-share check, set ID, threshold, identifier, key fingerprint | Typos caught per share; mixed sets rejected; sheets self-describing. |
| S5 | Default split: **3 of 5**, random share numbers (as gfsplit). QR codes on share sheets: not now | Survives losing two sheets; a thief needs three. QR codes need an encoder in the page and a camera to read. |
| A1 | Payload: tar (pax) → age, binary; no compression | Stock tools restore it; photos and video don't compress. |
| A2 | `BACKUP-INFO.json` first, data under `data/`, then `MANIFEST.jsonl` (SHA-256 of every file) and `SHA256SUMS` last | Single-pass streaming; `sha256sum -c` works with stock tools; no name collisions. |
| A3 | Names, counts and per-file hashes are encrypted | A per-file hash would let anyone holding a known file confirm it's in the backup. |
| A4 | **Unencrypted wrapper**: README, `payload.tar.age`, and public `ARCHIVE-INFO.json` with the **key identifier and fingerprint** and the **payload's SHA-256** | Archives describe themselves, and can be checked without the passphrase. Costs one `tar -xO` step with stock tools. |
| A5 | Encrypted to **N post-quantum keys** per source; a second key recommended | Forgetting one passphrase doesn't lose the backups. |
| A6 | **Base and delta**; a delta holds everything changed **since the base**, and its manifest lists the whole folder | A restore needs just two files; older deltas can be deleted; deletions are recorded. |
| A7 | Archive names carry the UTC date and time; each archive has a UUID, by which a delta names its base | Names sort and never collide; renamed files still match. |
| A8 | Changes detected by size, times and inode against the base's manifest, not by modification date alone | Copied files often keep old modification times. |
| A9 | **Catalog** per source in the user's application data: settings, public keys, list of archives, the base's manifest. Source folders are only read. If lost, the next backup is a new base | Deltas can be made when archives exist only in Drive. Source folders may be read-only. |
| A10 | **Every backup is verified** (read back, decrypted, checked against its manifest) before upload; every backup asks for the passphrase | A backup isn't done until it's proven restorable. |
| A11 | **Upload with rclone to Google Drive**, check the copy by SHA-256 (Drive's own hash, no download; P5), then **delete the local copy** | One place for the backups; Google credentials stay with rclone. |
| A12 | **No repair data**: damage is detected by SHA-256 (`wct check`), and the remedy is a new base | Judged enough for this use. |
| A13 | The tools **never delete** anything in Drive; `wct history` marks superseded archives, and the user deletes them | Simple and safe. |
| A14 | Each backup prints a **status per entry** (`NEW`, `UPDATED`, `METADATA`, `NO_CHANGE`, `DELETED`, `SKIPPED`, `EXCLUDED`): changes by default, all with `--all` | You see exactly what a backup contains. |
| A15 | **Default excludes** for system files (`.DS_Store`, `._*`, `.Spotlight-V100/`, `.fseventsd/`, `.Trashes/`, …), versioned in the spec, plus per-source patterns | Rebuilt automatically, useless restored. |
| A16 | **Restore = export** of the latest state into a new, empty folder; colliding names renamed and reported | Disaster recovery: get the data out safely, let the user sort it. |
| A17 | **Out of scope:** point-in-time history, retention policies, scheduling, compression, splitting into parts, iCloud placeholder files, snapshots, Mac metadata beyond permissions and times | Keeps the tools small. |
| A18 | **Or a folder on a drive** as the remote (`/Volumes/Backup/photos`): marked by `source add`, checked before every use (an unplugged drive is reported, nothing is written in its place), FAT32's 4 GiB limit and free space checked before copying (archive.md 5.5). One remote per source: for Drive *and* a drive, add the folder twice | Offline copies without a cloud account; an unmounted drive can't silently fill the internal disk. |
| A19 | **Archive names group by base:** a delta is named after its base, `photos-2026-12-16T051600Z-delta-2026-12-23T051600Z` (archive.md section 2), and `wct history` lists each base with its deltas | Any folder listing shows which delta goes with which base, the kit's instructions stay simple, and an old group is deleted with one pattern. Pairing still goes by id, never by name. |
| W1 | Web tools are single static files, libraries vendored, CSP blocks all network access, installable for offline use | Usable from GitHub Pages, from disk, or offline on a phone; nothing can leak. |
| W2 | Web file output streams: Save as… (Chrome, Edge), private storage (others), memory (fallback) | Large files without holding them in memory; measured flat at about 60–90 MB extra. Tested on iPhone Safari (2026-12): private storage, written directly (`createWritable`), saved correctly. |
| W3 | Encryption in the browser with typage, age's official TypeScript implementation | Matches `age-keygen -y` and interoperates with Go age in both directions (tested). |
| W4 | **The web pages recover the key and decrypt `.age` files; they don't restore archives** (2026-12-23; until then the page also checked, verified and restored them) | An archive is an age file inside a tar file: a person, or an AI, can open it with stock tools from the commands on the kit. The pages lose a tar reader, a zip writer and the archive format. |
| W5 | **A packet per share holder** (2026-12-23): their share and how to recover, on two pages. The owner's packet has no share and is printed last, so double-sided printing never puts two packets on one sheet of paper | All the shares in one document would be the secret. Any k holders can recover without the owner. |
| W6 | Every key and share version stays readable by every later page; each release also frozen at `docs/vN/` | Backups outlive tool versions. |
| W7 | **Pages follow what someone came to do** (2026-12-23): `create.html` (once), `crypt.html` (now and then), `recover.html` (rarely, under stress), and a home page that leads to them | One page used to do four jobs; the secret was typed twice to make a kit, and a recovery crossed two pages. |
| W8 | **The kit has no public key**, and its one QR code opens the recovery page | A recovery never needs the public key, and it was mistaken for something to keep. The kit's text is shared with `wct kit` through `vectors/kit.json`. |
| W9 | Without shares, no kit until the written copy has been typed again and matches | A miscopied word would otherwise be found only at recovery, when it is too late. |
| P1 | Python tools call the official `age` command (v1.3+; `wct install-age` or Homebrew) for encryption | The reference implementation does the cryptography; Python handles formats. |
| P2 | `wct source add` tests that the folder can be read, and if macOS denies access, explains how to give the terminal Full Disk Access | Otherwise files would just show up as `SKIPPED`. |
| P3 | The Python tool replaces the Swift port in the original notes. Its command is `wct` | Python covers the Mac without an app to build and sign. The name is short and can still change before release. |
| P4 | The private key reaches `age` through a **pipe** (`age -d -i /dev/fd/N`), never a file; the encrypted data goes to standard input | Nothing secret touches the disk. Tested with age 1.4 (`-i -` can't be used, since standard input carries the data). |
| P5 | Uploaded copies are checked against **Google Drive's own SHA-256**, read by rclone without downloading (`rclone hashsum sha256`); download and hash only if Drive has none for the file | Confirmed in rclone's Drive backend: Drive stores MD5, SHA-1 and SHA-256, though a small fraction of files may lack the last two. |
| P6 | `wct install-age` and `wct install-rclone` download a **pinned** release (age v1.4.0, rclone v1.76.1) from GitHub into `~/.local/bin`, check its **SHA-256 against a hash in the source** before opening it, and install only the binaries (`age`, `age-keygen`; `rclone`). wct looks in `$WCT_AGE` / `$WCT_RCLONE`, then `~/.local/bin`, then `PATH` | One command each sets up a new Mac, with no Homebrew and no trust in whatever the download serves. Each pinned hash was checked against the project's own signature when it was pinned: age's Sigsum transparency-log proof, rclone's PGP-signed SHA256SUMS. `--from` installs a copy kept with the recovery kit, under the same check. |
| P7 | **Every dependency is pinned and hash-checked.** Python packages: `uv.lock`, and `python/requirements.txt` made from it for `pip --require-hashes`; a test fails if they drift. wct itself is built by an in-repository backend (standard library only), so building it downloads nothing. npm packages: exact versions, and `package-lock.json` integrity hashes checked by `npm ci`; a test checks both. age and rclone: P6 | Nothing is installed on trust in a download, and nothing can change version silently. |
| P8 | **`wct passwords`**: the Passwords app's export is written only to a RAM disk made for it (`hdiutil` on macOS, `/dev/shm` on Linux), encrypted there to public keys, the `.age` file moved out, and the RAM disk ejected however the command ends | The plain export never reaches a disk, so there is nothing to shred; encrypting needs no passphrase. |

## 4. Open decisions

| ID | Question | Recommendation |
| --- | --- | --- |
| D19 | Exact formats: JSON encoding, pattern matching on non-UTF-8 names | Settle when writing the vectors. |

## 5. Web pages

All pages follow W1: one HTML file each, no network, offline-capable.

- **`index.html`**: leads to the other three, and says how it works.
- **`create.html`**: generate or type words, with a name; or a secret with an identifier → the key
  and its fingerprint; retype the written copy; then the recovery kit, split into shares or not, printed
  as packets. Remaking the kit after a correction keeps the same shares; another k or n makes a
  new set, and the page says to destroy the old one. Leaving with unprinted shares asks first.
- **`crypt.html`**: encrypt and decrypt files (several at once) and text, with words alone (typed
  twice to encrypt), or a key from words, a passphrase or a private key.
- **`recover.html`**: share sheets (typed, pasted or as files, counted as they come) → the
  words, or the key, checked against the fingerprint; or a secret → its key; then how to open the files.
  Shares made by `gfsplit` are supported.

A secret or key is never passed from page to page: it would have to go through storage or the
address bar. It is copied, or typed again.

### 5.1 Hosting and permanence

- The repository is **public** on GitHub, and the pages are served by GitHub Pages from
  `docs/` on `main`. Anyone can use the page and audit it, and a recovery needs no account.
- **Old archives stay readable forever.** Every version of the tools reads every format
  version any earlier one wrote. Format changes add a version, never change one. Test
  vectors for each version stay in the repository and the browser tests run them.
- **Frozen copies:** each release is also kept at a fixed path (`docs/v1/`, …) and tagged,
  with its SHA-256 in `docs/SHA256SUMS`, so the copy you tested your recovery with stays
  available unchanged.
- **Not depending on GitHub:** each page is one self-contained file. Keep a copy in the
  recovery kit and next to the backups in Google Drive; it works opened from disk. Forks and clones of the
  public repository are further copies.
- **Nothing secret in the repository:** no keys, real backups or personal data. Commits are
  authored with a no-reply address. Check this before making the repository public.

## 6. Python tools

One command with subcommands: a uv project in `python/`, run with `uv run --project python wct`
or installed with pip from the hash-pinned `python/requirements.txt` (nothing installed system-wide). Requires Python 3.9+ (macOS's own `python3` will do) and `age` v1.3+ (`wct install-age`, P6).

Commands that work on a source take `-s LABEL`, which may be left out when there is only one
source.

| Command | Needs | Does |
| --- | --- | --- |
| `wct source add PATH --label L` | identifier + passphrase (twice) per key, or public keys | Create a source: keys (public only), Google Drive remote, excludes |
| `wct source list` / `wct source show` | catalog | All sources; one source's settings |
| `wct source edit` | catalog | Change path, remote, excludes or keys (validated; new keys need a new base) |
| `wct source remove` | catalog | Delete the source's catalog (asks you to type the label); never the folder or the archives |
| `wct backup [--base] [--all]` | passphrase, rclone | Make a base or a delta (changes since the base), print the change list, verify, upload, check in Drive, delete the local copy (archive.md section 6) |
| `wct upload` | rclone | Retry an upload that failed, then check and delete the local copy |
| `wct history` | catalog | The archives made, marking the current base, the latest delta, and superseded ones that can be deleted |
| `wct check` | catalog, rclone | Check every archive in Drive against its recorded SHA-256, without downloading |
| `wct download --to DIR` | catalog, rclone | Fetch the current base and latest delta, checking their SHA-256s |
| `wct verify FILE [--all]` | passphrase | Decrypt an archive and check every file (`OK`, `MISMATCH`, `MISSING`, `EXTRA`), writing nothing |
| `wct restore BASE [DELTA] --to DIR` | passphrase | Export the latest state into a new, empty folder, verifying every file |
| `wct keys check` | passphrase | Check (or practise) a passphrase against the source's stored public key |
| `wct split --out DIR [-k 3] [-n 5] [--id ID]` | secret (twice) | Write share sheets and gfshare files; every combination of k is checked to recover the secret, and listed (shares.md 3.1) |
| `wct combine [FILE…] [--show]` | shares | Sheets (files or pasted) or gfshare files, including `gfsplit`'s; checks each sheet, then the key fingerprint; prints the key, the secret only with `--show` |
| `wct generate` | — | Generate BIP-39 words |
| `wct key --id ID [--passphrase]` | secret | Derive a key; print identifier, public key and fingerprint (`--identity` writes the private key to a file or pipe, never a terminal) |
| `wct install-age` | network, or `--from TARBALL` | Install the pinned age release, hash-checked (P6) |
| `wct install-rclone` | network, or `--from ZIP` | Install the pinned rclone release, hash-checked (P6) |

Dependencies: rclone (configured once with a Google Drive remote), PyNaCl (libsodium, for Argon2id), the standard library (`tarfile`, `hashlib`,
`secrets`, `unicodedata`), and the `age` command. Shamir is about 40 lines, Bech32 about 30; no
library is needed for either.

Secrets are read with a hidden prompt (never as command-line arguments, which other processes
can see), never logged, and never written to disk (D7).

## 7. Threat model

**Protected against:**
- whoever holds the backup files (cloud provider, thief, finder of a lost drive), including
  an attacker who keeps them until quantum computers exist;
- losing up to n − k share sheets, and theft of up to k − 1;
- typos and mixed-up shares during recovery (caught by checks, not silently wrong);
- a damaged or truncated archive (the wrapper's SHA-256s, age authentication and the manifest).

**Not protected against:**
- a compromised device while backing up (it sees the files anyway) or while recovering (it
  sees the secret);
- a weak passphrase a person made up (Argon2id slows guessing; it can't add entropy);
- losing the secret **and** enough shares: then the data is gone, by design;
- tampered tool code. Mitigations: vendored libraries, published SHA-256 of the page, an
  offline copy kept with the kit, and the installed web app keeps running the copy it
  installed;
- coercion.

**Visible to whoever holds a backup file** (Google, or anyone with access to the Drive
folder), by design (archive.md section 3.1): the key identifier and fingerprint, whether it's
a base or a delta and which base a delta belongs with, when it was made, its size, and the
number of keys. Choose an identifier you don't mind being seen. Not visible: file names,
file counts, per-file hashes, or the source folder's path.

## 8. Repository layout

```
DESIGN.md            this document
README.md            what it is, how to use it
RECOVERY.md          the recovery kit and the drill checklist
spec/                key.md, shares.md, archive.md (normative)
docs/                the web pages as served by GitHub Pages (built, committed)
src/                 web page sources
python/              the Mac tools (wct)
mac/                 the menu bar app (designed: mac/DESIGN.md)
vectors/             shared test vectors, used by the web tests and the Python tests
test/                web tests
```

## 9. Build plan

Each step ends with tests in both implementations against shared vectors, and with stock-tool
interop where it applies.

1. **Key v1 completion:** done. Passphrase mode and fingerprint in the page; vectors; v1
   frozen (K9).
2. **Python core:** done. `key`, `generate`, `install-age`; Argon2id via PyNaCl; every
   vector in `vectors/key.json` checked, public keys through age-keygen (`python/`).
3. **Shares:** Python `split` / `combine`: done, against the real `gfsplit` / `gfcombine`
   both ways (`vectors/shares.json`), and the web pages, tested against the same vectors.
4. **Archives:** Python `source add` / `backup` (base, delta, verify, upload, check, delete) /
   `history` / `check` / `download` / `verify` / `restore`: done, tested against stock
   `tar` + `age` + `sha256sum -c` and a local rclone remote. Shared vectors
   (`vectors/archive/`): done. The web page restored archives too until 2026-12-23 (W4).
5. **Publish:** pages frozen as release 1 in `docs/v1/` (own offline cache, pinned by a
   test, named in every archive's README); history checked: no secrets or personal data, all
   commits from a no-reply address. Left: make the repository public (the owner, in GitHub
   settings), tag `v1`, and confirm the Pages site serves `v1/`.
6. **Recovery kit:** done. `create.html` (printed packets) and `wct kit` (the same steps, checked
   against `vectors/kit.json`); the drill written up as a
   checklist in [RECOVERY.md](RECOVERY.md), and run end to end by `python/tests/test_drill.py`
   from the kit's text and 2 of 3 share sheets, restoring with the stock commands printed on
   the kit and with `wct restore`.
7. **Web pages reworked** around creating, encrypting and recovering (W4, W5, W7–W9): done. Still
   to do: the browser tests in WebKit and Firefox (not installed where this was built).
