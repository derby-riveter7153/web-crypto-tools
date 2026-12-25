# Archive spec: encrypted backup archives, v1

**Status: implemented** in Python (`wct`, python/), checked against stock `tar` + `age` +
`sha256sum -c` and against vectors (section 9). The web pages make the key that opens an
archive but don't read archives.

## Overview

This is **disaster recovery**, not version control. The aim is to get the latest state of a
folder back after losing the computer, the disk or the folder.

```
wct backup --base     tar → age → wrapper → verify → upload to Google Drive → check → delete local copy
wct backup            the same, for a delta: everything changed since the base
wct backup --base     occasionally, a new base; then delete the old base and its deltas in Drive yourself
```

- A **base** archive holds everything in the source folder.
- A **delta** archive holds everything that changed **since the base**: new and changed
  files, and a list of what was deleted. Each delta replaces the previous one, so a restore
  needs only **the base and the newest delta**, and older deltas can be deleted.
- Each archive is one file: a plain, **unencrypted wrapper** around an **age-encrypted
  payload** (a tar of the files, with a manifest of their SHA-256 hashes). The wrapper's
  public metadata says which key opens the payload, and the payload's SHA-256.
- Each archive is verified (decrypted and compared with its manifest), **uploaded** to
  Google Drive with rclone, checked there by SHA-256, and then the **local copy is
  deleted**.
- The Python tool keeps a small **catalog** per source folder on the computer, so that it
  can make deltas when the archives exist only in Google Drive.
- **Nothing of ours is needed to restore one**: `tar`, `age` and `shasum` do it (8.2).

Recovery with stock tools alone:

```sh
tar -xOf photos-2026-12-16T051600Z-base.backup.tar payload.tar.age \
  | age -d -i identity.txt | tar -x
shasum -a 256 -c SHA256SUMS            # Linux: sha256sum -c SHA256SUMS
```

## 1. Layers

```
files → tar (pax), with manifest → age (N recipients) → wrapper tar (with public ARCHIVE-INFO.json)
```

| Layer | Requirement |
| --- | --- |
| payload tar | POSIX.1-2001 **pax** format (writers). Readers also accept ustar and GNU tar. Contents in section 4. Not compressed: photos and video don't compress. |
| age | age v1, **binary** (not armored), encrypted to **N ≥ 1 recipients, all post-quantum** (`age1pq1…`, stanza type `mlkem768x25519`). Any one of the matching identities decrypts. Writers refuse classic recipients: age accepts a mix, but the file is then only as strong as the classic key. |
| wrapper | Uncompressed ustar, section 3. |

**Recipients:** the source's catalog lists them (section 5), so every archive of a source is
encrypted to the same set. Usually that's the key derived from the user's passphrase, and
optionally a **second key** kept elsewhere, so that forgetting one passphrase doesn't lose
the backups.

## 2. Name and id

```
base:   <label>-<TIME>-base.backup.tar
delta:  <label>-<TIME of its base>-delta-<TIME>.backup.tar
TIME:   <YYYY-MM-DD>T<HHMMSS>Z

e.g.  photos-2026-12-16T051600Z-base.backup.tar
      photos-2026-12-16T051600Z-delta-2026-12-19T051600Z.backup.tar
      photos-2026-12-16T051600Z-delta-2026-12-23T051600Z.backup.tar
      photos-2027-01-20T051600Z-base.backup.tar
      photos-2027-01-20T051600Z-delta-2027-01-24T051600Z.backup.tar
```

- Label: lowercase a–z, 0–9 and hyphens; names the source.
- TIME: when the backup started, in UTC to the second. Names never collide.
- A delta's name is its base's name with `-delta-<TIME>` in place of `-base`. So names sort
  in **groups**: each base, then its deltas in time order, the newest group last. A restore
  needs the newest base and the newest delta of the same group; a whole superseded group is
  deleted by one pattern (`photos-2026-12-16T051600Z-*`).

Names are for people. Readers never pair archives by name: a delta names its base by id, and
a delta whose base id differs from the base given is refused. Archives named before groups
(`<label>-<TIME>-delta.backup.tar`, as in `vectors/archive/`) are read the same way.

The name without `.backup.tar` is the archive's **name**. Each archive also has an **id**, a
random UUID (version 4, lowercase), chosen when the backup starts. The id is how a delta
refers to its base, so a renamed file is still matched. Commands accept either the name or
the first 8 or more characters of the id.

## 3. The wrapper

A plain, uncompressed tar, holding exactly these members, in this order:

```
README.txt            what this file is and how to restore it, in plain text
payload.tar.age       the encrypted payload
ARCHIVE-INFO.json     public metadata, last
```

### 3.1 ARCHIVE-INFO.json

The **only** unencrypted metadata. It's written last because it holds the payload's SHA-256,
which is only known once the payload is written.

```json
{
  "format": "web-crypto-tools backup",
  "version": 1,
  "id": "5f0c3b9e-8a41-4d27-8e1f-04a9b3d8c217",
  "name": "photos-2026-12-16T051600Z-delta-2026-12-23T051600Z",
  "kind": "delta",
  "base": "a3e9c2d4-7b1f-4e08-9c35-2f6d8e1b0a47",
  "created": "2026-12-23T05:16:00Z",
  "keys": [
    { "scheme": "web-crypto-tools key v1", "secret": "words", "identifier": "alice@example.com", "fingerprint": "q8x2-kf7m" }
  ],
  "payload": { "size": 1873400512, "sha256": "c1d8…" }
}
```

| Field | Meaning |
| --- | --- |
| `format`, `version` | Readers refuse a major version they don't support. |
| `id`, `name`, `kind`, `created` | As in section 2. `kind` is `base` or `delta`. |
| `base` | Deltas only: the id of the base archive they belong with. |
| `keys` | For each recipient **derived** from a passphrase ([key.md](key.md)): the scheme, the input mode (`secret`: `words` or `passphrase`, as on share sheets), the identifier and the key fingerprint. With the passphrase, that's everything needed to recreate the identity, and the fingerprint confirms the passphrase before anything is decrypted. Recipients not derived (made with `age-keygen`) aren't listed. For a payload encrypted with a **passphrase** (5.6), one entry only: `{ "scheme": "age passphrase", "secret": "words", "identifier": "home" }`, where the identifier is the passphrase's name: a reminder of which words to look for, not needed to decrypt. |
| `payload` | Size in bytes and SHA-256 (lowercase hex) of `payload.tar.age` as stored, encrypted. |

**Not public:** file names, file counts, per-file hashes and the source folder's path. These
are in the encrypted payload. Per-file hashes in particular must stay encrypted: they would
let anyone holding a known file confirm that it's in the backup.

**The identifier is public.** It isn't secret ([key.md](key.md)): knowing it doesn't make
guessing the passphrase cheaper than a full Argon2id derivation per guess. But it shows whose
backup it is, if it's an email address or a name.

### 3.2 Writing the wrapper

A tar header states a member's size before its contents, and the encrypted payload's size is
only known at the end. The writer writes a placeholder header, streams the payload, then goes
back and rewrites the header with the real size and checksum. It writes to a local file, so
that is always possible. The wrapper uses **ustar** headers, with sizes of 8 GiB or more in
the base-256 form of the size field, which GNU tar, bsdtar and Python's `tarfile` all read.

### 3.3 README.txt

A short plain-text note: what the file is, the stock-tool restore commands (section 8.2), and
where the tools and specs live (the public GitHub repository and web page). An archive found
years later explains itself.

## 4. The payload: contents of the encrypted tar

In this order:

```
BACKUP-INFO.json      first entry: what this archive is
data/…                the files, directories and symlinks stored in this archive
SKIPPED.txt           optional: paths that could not be included, with the reason
MANIFEST.jsonl        the whole source folder, with a SHA-256 per file
SHA256SUMS            last entry: the same hashes, for stock `sha256sum -c`
```

Everything backed up lives under `data/`, so the control files can't collide with a
backed-up file. The manifest and SHA256SUMS come last because the hashes are computed as the
files stream past.

### 4.1 BACKUP-INFO.json

```json
{
  "format": "web-crypto-tools backup payload",
  "version": 1,
  "id": "5f0c3b9e-8a41-4d27-8e1f-04a9b3d8c217",
  "name": "photos-2026-12-16T051600Z-delta-2026-12-23T051600Z",
  "kind": "delta",
  "base": { "id": "a3e9c2d4-7b1f-4e08-9c35-2f6d8e1b0a47", "name": "photos-2026-12-16T051600Z-base" },
  "created": "2026-12-23T05:16:00Z",
  "label": "photos",
  "source": "/Users/alice/Pictures/Photos export",
  "tool": "wct 0.1 (python)",
  "default_excludes": 1,
  "exclude": ["*.tmp"]
}
```

Required: `format`, `version`, `id`, `name`, `kind`, `created`, and for a delta `base`. The
rest is informational. Readers ignore fields they don't know.

### 4.2 Data entries

| Entry type | Stored as | Notes |
| --- | --- | --- |
| Regular file | file (`0`) | Contents as read. |
| Directory | directory (`5`) | Written before its contents. Empty directories are kept. |
| Symlink | symlink (`2`) | Target stored verbatim; **never followed** when backing up. |
| Hard link | regular file | Each name stored with its own copy of the contents. |
| Anything else (device, FIFO, socket) | not stored | Listed in `SKIPPED.txt`. |

A base stores every entry. A delta stores only entries that are new or changed since the
base (section 6.2).

**Paths:** `data/` followed by the path relative to the source folder, with `/` between
components; no empty, `.` or `..` components; the bytes the file system gave, with **no
Unicode normalization**; a depth-first walk with each directory's entries sorted by their name
bytes. Files larger than 8 GiB use pax `size` records.

**Metadata:** modification time, and permission bits only (`mode & 0o777`). Owner and group
0. No extended attributes, ACLs or resource forks, and no AppleDouble `._*` entries.

A name that isn't valid UTF-8 is stored with the pax record `hdrcharset=BINARY`. GNU tar
warns that it ignores that keyword, and extracts the original bytes all the same.

**Files that change during backup:** the writer stores exactly the size in the tar header:
it stops early if the file grew, or pads with zero bytes if it shrank. It hashes the bytes
actually stored, lists the path in `SKIPPED.txt` with the reason `changed during backup`, and
warns the user.

### 4.3 MANIFEST.jsonl

The manifest describes **the whole source folder at backup time**. For each entry it says
whether its contents are in this archive or in the base. So a base's manifest, or a delta's
manifest together with its base, is all a restore needs. Deleted files are simply not
listed.

UTF-8, [JSON Lines](https://jsonlines.org): one JSON object per line, each ending with LF.
A header line, then one line per entry in archive order:

```json
{"manifest": 1, "id": "5f0c3b9e-8a41-4d27-8e1f-04a9b3d8c217", "kind": "delta", "base": "a3e9c2d4-7b1f-4e08-9c35-2f6d8e1b0a47"}
{"path": "2024", "type": "dir", "mode": "0755", "mtime_ns": 1709288533000000000, "in": "base"}
{"path": "2024/IMG_0001.HEIC", "type": "file", "size": 2481233, "mode": "0644", "mtime_ns": 1709288533123456789, "sha256": "9f86d081…", "in": "base"}
{"path": "2024/IMG_0002.HEIC", "type": "file", "size": 1993050, "mode": "0644", "mtime_ns": 1734930000000000000, "sha256": "60303ae2…", "in": "this"}
{"path": "latest", "type": "symlink", "target": "2024/IMG_0002.HEIC", "mtime_ns": 1734930000000000000, "in": "this"}
```

| Field | Meaning |
| --- | --- |
| `path` | Relative to the source folder, without `data/`. `path_b64` (standard base64) instead, if the bytes aren't valid UTF-8. |
| `type` | `file`, `dir` or `symlink`. |
| `size`, `sha256` | Files only: size in bytes, and SHA-256 of the contents in lowercase hex. |
| `mode` | Permission bits, four octal digits. Not for symlinks. |
| `mtime_ns` | Modification time, in integer nanoseconds since 1970-01-01 UTC. |
| `target` | Symlinks only: the link target, verbatim. |
| `in` | `this` if this archive stores the entry under `data/<path>`, `base` if the base does. Always `this` in a base. |

A file whose contents are unchanged but whose mode or time changed stays `in: base`, with the
new mode and time in the manifest.

### 4.4 SHA256SUMS

The hashes of the files stored in **this** archive, in the format of GNU coreutils
`sha256sum` (and macOS `shasum -a 256`), so that stock tools can verify an extraction:
`<64 lowercase hex digits><two spaces><path>\n`, with one line each for `BACKUP-INFO.json`,
`MANIFEST.jsonl` and every regular file, paths relative to the payload root. A path
containing a backslash, LF or CR is escaped as coreutils does (the line starts with `\`, and
`\` becomes `\\`, LF `\n`, CR `\r`).

## 5. Sources, keys and the catalog

### 5.1 Sources

A **source** is a folder to back up, with a label, its keys, where its archives go (its
**remote**, section 5.5) and its excludes. **Source folders are only ever read**: they may be read-only, and the tools never
write into them.

| Command | Does |
| --- | --- |
| `wct source add PATH --label L` | Create a source: set up its keys (5.2), its remote and its excludes. |
| `wct source list` | All sources: label, path, keys' fingerprints, last backup. |
| `wct source show -s L` | One source's settings. |
| `wct source edit -s L` | Change the path, remote or excludes (validated). Changing the keys is allowed too; the next backup must then be a base. |
| `wct source remove -s L` | Delete the source's catalog, after you type the label. Never touches the folder or the archives. |

Commands that work on a source take `-s LABEL`, which may be left out when there is only one
source.

### 5.2 Keys

When a source is created (or its keys edited), for each **passphrase key** the tool asks for
the identifier and the passphrase twice, derives the identity ([key.md](key.md)), shows the
fingerprint, and stores only the scheme, identifier, **public key** and fingerprint. A key
made elsewhere is added by its public key alone.

**A key's passphrase and its private key are never stored**, in any form: no file, no keychain,
no hash. The public key already confirms a passphrase, and a hash would add nothing: with
either, each guess costs a full Argon2id derivation.

Whenever something must be decrypted (verifying a new archive, `wct verify`, `wct restore`),
the tool asks for the passphrase for the identifier in the archive's ARCHIVE-INFO.json,
re-derives the identity, and checks its fingerprint (and public key, when the catalog is at
hand). A mismatch is reported as "this passphrase doesn't match the key for
alice@example.com", before anything is decrypted. The identity is kept in memory only and
discarded when the command ends. It reaches age through a **pipe**, never a file: the tool
opens a pipe, starts `age -d -i /dev/fd/N` with the pipe's read end as descriptor N, and
writes the identity into it, while the encrypted data goes to age's standard input. (age 1.4
accepts this; `-i -` can't be used, because standard input carries the data.)

### 5.3 The catalog

One directory per source, in the user's application data, never in the source folder:

```
~/Library/Application Support/wct/sources/photos/     (elsewhere: ~/.local/state/wct/sources/photos/)
  config.json          path, label, keys (public only), remote, excludes
  archives.jsonl       the archives made, oldest first
  base-manifest.jsonl  the current base's manifest, with local fields for change detection
```

**config.json:**

```json
{
  "catalog": 1,
  "label": "photos",
  "path": "/Volumes/Media/Photos export",
  "keys": [
    { "scheme": "web-crypto-tools key v1", "secret": "words", "identifier": "alice@example.com", "public_key": "age1pq1…", "fingerprint": "q8x2-kf7m" },
    { "public_key": "age1pq1…", "fingerprint": "z3pa-08xw" }
  ],
  "remote": "gdrive:backups/photos",
  "default_excludes": true,
  "exclude": ["*.tmp"]
}
```

**archives.jsonl:** one line per archive uploaded:

```json
{"id": "a3e9c2d4-7b1f-4e08-9c35-2f6d8e1b0a47", "name": "photos-2026-12-16T051600Z-base", "kind": "base", "base": null, "created": "2026-12-16T05:16:00Z", "files": 18233, "stored_files": 18233, "stored_bytes": 98214455123, "keys": ["q8x2-kf7m", "z3pa-08xw"], "wrapper_size": 98217064448, "wrapper_sha256": "4be1…", "verified": "2026-12-16T06:02:11Z", "uploaded": "2026-12-16T06:40:02Z", "remote_checked": "2026-12-16T06:40:05Z", "remote": "gdrive:backups/photos/photos-2026-12-16T051600Z-base.backup.tar"}
```

`keys` lists the fingerprints the archive was encrypted to: a delta is refused when the
source's keys no longer match its base's. `wrapper_sha256` is the SHA-256 of the **whole** wrapper file. A file can't hold its own hash,
so the catalog keeps it, and the copy in Google Drive is checked against it.

**base-manifest.jsonl:** a copy of the current base's MANIFEST.jsonl, with local fields for
each file: `ino` (inode number), `ctime_ns`, and `changed_during_backup: true` where it
applies. Only the current base's manifest is needed, because every delta is relative to it.

The catalog holds file names in the clear. It stays on the computer, and is never stored in
or next to the archives. Nothing in it is needed for recovery: **if it's lost, the next
backup is simply a new base.**

### 5.4 Excludes

Patterns are matched against paths relative to the source folder:

- `*` matches any characters except `/`, `?` matches one, `[…]` a set;
- a pattern without `/` matches a name at any depth (`*.tmp`); one with `/` is anchored to
  the source folder (`Projects/build`);
- a trailing `/` matches only directories, and everything inside them (`Caches/`). An
  excluded directory isn't entered.

**Default excludes** (unless `default_excludes` is false): files that macOS and other systems
create for their own use, which are rebuilt automatically and of no use restored:

| Pattern | What it is |
| --- | --- |
| `.DS_Store` | Finder window and icon settings |
| `._*` | AppleDouble files (extended attributes and resource forks on non-Mac volumes) |
| `.Spotlight-V100/`, `.fseventsd/` | Spotlight index, file-system event log |
| `.Trashes/`, `.Trash/`, `.TemporaryItems/` | Trash and temporary files |
| `.DocumentRevisions-V100/` | Version history store of a volume |
| `.PKInstallSandboxManager/`, `.PKInstallSandboxManager-SystemSoftware/` | Installer scratch space |
| `.apdisk`, `.com.apple.timemachine.donotpresent` | Network-volume and Time Machine markers |
| `.AppleDouble/`, `.AppleDB/`, `.AppleDesktop/` | Metadata on network (AFP) shares |
| `Icon\r` (`Icon` followed by a carriage return) | Custom folder icon; its data is in a resource fork, which isn't stored |
| `Thumbs.db`, `ehthumbs.db`, `desktop.ini` | Windows thumbnail caches and folder settings |

The list is version 1 of the default excludes; BACKUP-INFO.json records which version was
used. A change in excludes applies from the next backup: a newly excluded file counts as
deleted, a newly included one as new.

### 5.5 Remotes: Google Drive or a drive

A source's remote is one of:

- an **rclone remote**, `NAME:PATH` (`gdrive:backups/photos`): any remote set up with
  `rclone config`, normally Google Drive;
- an **absolute folder path** (`/Volumes/Backup/photos`, or `~/…`, stored expanded): a folder
  on a locally mounted volume such as an external drive. rclone copies to it like any remote.

Anything else (a relative path such as `backups`, likely a remote whose colon was left out) is
refused. For a folder:

- `wct source add` and `wct source edit --remote` create the folder and write a marker file
  in it, `.wct-destination-<label>` (`{"wct destination": 1, "source": "<label>"}`). On a
  volume's usual mount point (`/Volumes/X`, `/media/USER/X`, `/run/media/USER/X`, `/mnt/X`)
  they first require `X` to be mounted, so that nothing is created where an unplugged drive
  would be.
- `wct backup` (before asking for the passphrase), `upload`, `check` and `download` require
  the marker. Without it they stop: "the backup drive isn't connected" when the volume isn't
  mounted, "doesn't exist: is the backup drive connected?" when the folder is missing, and
  otherwise a pointer to `wct source edit --remote` to mark the folder again (archives copied
  to a new drive, say).
- Before copying an archive, the filesystem and free space are checked: an archive over
  4 GiB is refused on FAT32 (MS-DOS, `msdos` / `vfat`), which can't hold such a file (adding
  the folder there gives a warning), and so is one bigger than the free space. The archive
  stays waiting for `wct upload`.
- The remote check (7.2) reads the file and hashes it, as rclone does for a local folder.

One source has one remote. To keep copies both in Drive and on a drive, add the folder twice,
under two labels: each has its own bases and deltas.

### 5.6 Passphrases

Instead of keys, a source can use one **passphrase**: BIP-39 words that age encrypts with
directly (its `scrypt` recipient, as `age -p` makes, at age's default work factor of 18). age
allows no other recipient beside it, so a source has either one passphrase or one or more keys.
Changing from one to the other, like any change of keys, means a new base.

- **The words** are always the canonical encoding of at least 8 BIP-39 words ([key.md](key.md)
  section 1a): lowercase, in full, joined by single spaces. The tools canonicalize what is typed
  and refuse anything else; `age` itself takes exactly what is typed.
- **The name** is an identifier ([key.md](key.md) section 2) made only of a–z, 0–9 and
  `@ . _ + -`, starting with a letter or digit, at most 64 characters. It plays no part in the
  encryption.
- **The check value** is all that is stored: `passphrases/<name>.age` beside `sources/` in the
  user's application data, an age file encrypted with the words that holds the line
  `web-crypto-tools passphrase check: <name>`. It is a salted scrypt value in a standard format,
  so a guess costs the same against it as against an archive. The words match if age opens it.

`wct backup` asks for the words and checks them against the check value before it reads anything:
a mistyped word would otherwise lock the archive with words nobody has written down. The source
also records the first 8 hex digits of the check value's SHA-256, so that another passphrase later
stored under the same name isn't taken for this one. `wct verify` and `wct restore` check the
words against the archive itself, so they need nothing stored.

The words reach age through a pipe, never an argument, a file or an environment variable. The
`age` command reads passphrases only from a terminal, so wct uses `age-plugin-batchpass`, from the
same release (`age -j batchpass`, with the pipe's number in `AGE_PASSPHRASE_FD`).

| Command | Does |
| --- | --- |
| `wct passphrase add NAME [--generate]` | Store a check value, for words typed twice, or made at random and typed back from paper. |
| `wct passphrase list` / `check NAME` | The names and the sources using them / whether you have the words. |
| `wct passphrase remove NAME` | Forget it; refused while a source uses it. |
| `wct source add … --passphrase NAME` | Use it for a source. It is the default when exactly one is stored and no key is given. |

## 6. Backing up

### 6.1 The steps

`wct backup --base -s photos` makes a base, `wct backup -s photos` a delta of the current base
(refused if there is no base yet, or if the keys have changed since it). Either way, the tool:

1. asks for the passphrase and checks it against the source's key (section 5.2), so that a
   typo is caught before any work is done;
2. walks the folder, prints the change list (section 6.3), and writes the wrapper to a local
   temporary folder;
3. syncs and closes it, **reads it back from disk**, checks the payload's SHA-256 against
   ARCHIVE-INFO.json, decrypts it and checks every file against the manifest (section 7.1);
4. uploads it to the source's remote with rclone (`rclone copyto FILE REMOTE/NAME`); for a
   folder remote, after checking its marker, filesystem and free space (5.5);
5. checks the uploaded copy: Google Drive computes a SHA-256 of every stored file, and
   rclone reads it without downloading (`rclone hashsum sha256 REMOTE/NAME`). It must equal
   the wrapper's SHA-256. If Drive reports no SHA-256 for the file (rclone's documentation
   says a small fraction of files lack one), the tool downloads the file and hashes it
   instead;
6. records the archive in the catalog (for a base, replacing `base-manifest.jsonl`);
7. **deletes the local copy.**

If steps 2–3 fail, nothing is uploaded or recorded. If step 4 or 5 fails, the local file is
kept, the error says where it is, and `wct upload -s photos` retries the upload and check.
The local file is deleted only after a successful remote check.

**Interrupted (Ctrl-C):** before the archive is complete, nothing is kept: the partial
archive is deleted, and `<name>.pending.json` is written last, so a file without it is never
taken for a finished archive (`wct backup` removes any such leftovers, saying so). During the
upload or the check, the archive is complete and is kept; the message says to finish with
`wct upload`. rclone leaves no partial file at the remote: Google Drive shows a file only once
its upload completes, and on a drive rclone writes under a temporary name.

Local copies are written to the catalog's `pending/` folder, or the source's `work_dir` (for a
volume with more room). An archive waiting there is described by `<name>.pending.json` (its
future archives.jsonl line) and, for a base, `<name>.base-manifest.jsonl`. A new backup is
refused while one is waiting.

### 6.2 What a delta stores

A delta compares the folder with the **base's** manifest (from the catalog):

| Entry | Stored in the delta? | Manifest `in` |
| --- | --- | --- |
| Path not in the base | Yes | `this` |
| File with the same `size`, `mtime_ns`, `ctime_ns` and `ino` as in the base, not marked `changed_during_backup` | No, and not read | `base` |
| File with any of those different | Read and hashed; stored only if size or SHA-256 differ from the base | `this` if stored, otherwise `base` (with the new mode and time) |
| Directory or symlink new, or with a different mode, time or target | Yes | `this` |
| In the base, no longer in the folder | — | not listed |

A file whose times changed is read twice: once to hash it, and again to store it if the hash
differs. Comparing the change time and inode as well as the modification time catches files
replaced in place with an old modification time (`cp -p`, `rsync -t`).

Each delta holds everything changed since the base, so deltas grow over time. When one gets
large compared with the base, make a new base.

### 6.3 What is printed

Each entry gets a status, relative to the base (in a base, everything is `NEW`):

| Status | Meaning |
| --- | --- |
| `NEW` | Not in the base |
| `UPDATED` | Contents changed, or the entry changed type or symlink target |
| `METADATA` | Same contents; only permissions or modification time changed |
| `NO_CHANGE` | Same as in the base |
| `DELETED` | In the base, no longer in the folder |
| `SKIPPED` | Should have been stored but couldn't: unreadable, special file, or changed during backup |
| `EXCLUDED` | Matched an exclude pattern |

By default the tool prints the changes (`NEW`, `UPDATED`, `METADATA`, `DELETED`, `SKIPPED`)
and a summary; `--all` prints every entry, including `NO_CHANGE` and `EXCLUDED`.

```
$ wct backup -s photos
delta of photos-2026-12-16T051600Z-base (a3e9c2d4)
NEW        2024/IMG_0003.HEIC                      2.1 MiB
UPDATED    albums/trip.json                        4.2 KiB  (was 4.0 KiB)
METADATA   2024/IMG_0001.HEIC                      mode 0644 → 0600
DELETED    2023/blurry.jpg
SKIPPED    tmp/fifo                                not a regular file
summary: 1 new, 1 updated, 1 metadata, 1 deleted, 1 skipped, 18,228 no change, 312 excluded
verified, uploaded to gdrive:backups/photos, checked, local copy deleted
```

Paths are printed safely: control characters and bytes that aren't valid UTF-8 appear as
`\xNN`. The list goes to standard output, progress to standard error. Exit status: 0 for
success, 1 for failure, 2 for success with warnings (`SKIPPED` entries).

### 6.4 History

`wct history -s photos` lists the archives from the catalog:

```
  id        name                                                kind     files     stored  uploaded    status
  9e41c0b2  photos-2026-11-16T051600Z-base                      base    18,102   91.1 GiB  2026-11-16  superseded, can be deleted
  77b0e5d1  photos-2026-11-16T051600Z-delta-2026-11-23T051600Z  delta      688    1.6 GiB  2026-11-23  superseded, can be deleted

  a3e9c2d4  photos-2026-12-16T051600Z-base                      base    18,233   91.5 GiB  2026-12-16  current base
  5f0c3b9e  photos-2026-12-16T051600Z-delta-2026-12-23T051600Z  delta      742    1.7 GiB  2026-12-23  superseded, can be deleted
  c81d07aa  photos-2026-12-16T051600Z-delta-2026-12-30T051600Z  delta      801    1.8 GiB  2026-12-30  latest
```

Each base is listed with its deltas, groups separated by a blank line. Archives belonging to an older base, and deltas older than the latest, are shown as
superseded: a restore doesn't need them. The tools never delete anything in Google Drive;
you delete superseded archives there yourself.

## 7. Checking

### 7.1 Verify

`wct verify FILE` decrypts an archive and checks it, writing nothing:

1. the payload's SHA-256 against ARCHIVE-INFO.json;
2. the passphrase against the key (section 5.2);
3. `BACKUP-INFO.json` against ARCHIVE-INFO.json (id, kind, base);
4. every stored file's SHA-256 against MANIFEST.jsonl and SHA256SUMS.

The payload is read once: its SHA-256 is computed as it is decrypted. If decryption fails, it
is hashed again on its own, so that the error says whether the file is damaged (the hash
differs) or the key is wrong.

Each file is reported as `OK`, `MISMATCH` (contents differ), `MISSING` (in the manifest with
`in: this` but not in the payload) or `EXTRA` (in the payload but not in the manifest). By
default only problems are printed, then a summary; `--all` lists every file. Exit status 0
means everything is `OK`.

### 7.2 Remote check

`wct check -s photos` checks every archive in the catalog against the remote (Google Drive,
or a folder: 5.5): present, and with the SHA-256 recorded in the catalog. It downloads and
decrypts nothing, so it can be run any time. A mismatch means the copy in Drive is damaged:
it can't be repaired, so make a new base. (The archives carry no repair data; the SHA-256
check is judged enough.)

## 8. Restoring

Restoring **exports** the latest state of the folder into a new, empty folder, and leaves
the rest to you. It never restores into the original location, and never merges with or
overwrites existing files.

### 8.1 With wct

`wct restore BASE [DELTA] --to DIR` (DIR must not exist, or be empty), given the base and
optionally its newest delta:

1. Check each file's payload SHA-256 against its ARCHIVE-INFO.json, and that the delta's
   `base` is the base's `id`.
2. Ask for the passphrase and check it.
3. Take the manifest from the delta if there is one, otherwise from the base.
4. Read the base's payload, extracting the entries marked `in: base` (or all of them, without
   a delta), then the delta's, extracting the entries marked `in: this`. Verify each file's
   SHA-256 against the manifest as it is written.
5. Apply modes and modification times, directories last.
6. Report the result: files written, and anything missing, different or renamed.

`wct download -s photos --to DIR` fetches the current base and latest delta from Google Drive
first, checking their SHA-256s. Without the Python tool, download them from drive.google.com
in a browser, and restore them as in 8.2.

**Names the target can't hold:** if two paths collide on the target (macOS usually treats
`Photo.jpg` and `photo.jpg`, or two Unicode spellings of a name, as the same) or a name isn't
valid there, the second is written as `name (2).ext` and listed in the report.

**Safety:** refuse any path that is absolute or contains `..`; never write through a symlink
(a symlink from the archive is created as a link, and any later entry whose path passes
through it is refused); restore permission bits without setuid, setgid or sticky.

### 8.2 With stock tools

```sh
# 1. What opens it is public:
tar -xOf BASE.backup.tar ARCHIVE-INFO.json
# 2. Derive identity.txt from the passphrase and that identifier (the recovery page, or key.md).
# 3. Extract the base, then the newest delta, into the same empty folder:
tar -xOf BASE.backup.tar  payload.tar.age | age -d -i identity.txt | tar -x
shasum -a 256 -c SHA256SUMS
tar -xOf DELTA.backup.tar payload.tar.age | age -d -i identity.txt | tar -x
shasum -a 256 -c SHA256SUMS
```

Two things differ from a restore with our tools: files deleted since the base are still there,
and files whose only change was their mode or time keep the old ones. The delta's
`MANIFEST.jsonl` lists exactly which paths belong. This needs age v1.3 or later, for
post-quantum keys.

For an archive encrypted with a passphrase (its scheme is `age passphrase`), skip step 2 and leave
out `-i identity.txt`: age asks for the words.

## 9. Vectors

[vectors/archive/](../vectors/archive/), made by `python/tools/make_archive_vectors.py`: a base
and a delta written by wct, encrypted to two keys (alice's, derived from key vector 0, and
bob's, key vector 1, as a public key only), and `expected.json` with both identities and the
exact listing a restore must give (types, modes, times, sizes, SHA-256s, symlink targets),
for the base alone and for the base with the delta.

The delta changes a file, replaces one in place with the same size and its old modification
time, changes a mode, renames, deletes, adds, and retargets a symlink. Both archives hold an
empty directory, an executable, an empty file, decomposed and precomposed names, a name that
isn't UTF-8, names with a backslash and a newline, a symlink, and pairs of names that collide
on a Mac (`Photo.jpg` and `photo.jpg`; `Café.txt` in NFC and NFD). `.DS_Store` is excluded.

Every reader must verify both with either key, and restore them to exactly the expected
listing; stock `tar` + `age` + `sha256sum -c` must too. Damaged copies (a flipped byte in the
payload, a truncated file) must fail, saying the archive is damaged. Archives of 8 GiB or more
are checked by generating a header (the base-256 size form), not stored.
