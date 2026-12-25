# Recovery: the kit and the drill

A backup you have never restored is a hope. This page is the checklist for making the
recovery kit and for a **recovery drill**: getting your files back with only the things you
would really have after losing your computer. Do the drill once after setting up, and again
once a year or whenever something changes (a new key, new shares, a new drive).

## What you keep, and where

| Thing | Secret? | Where |
| --- | --- | --- |
| The **secret** (BIP-39 words or passphrase) | Yes | On paper somewhere safe, apart from the backups |
| Or **share sheets**: any *k* of *n* recover the secret | Each one alone reveals nothing | With *n* different people or places |
| The **recovery kit**: what opens the files (a passphrase's name, or a key's identifier and fingerprint), where the backups are, how to recover | No | With the backups, in a drawer, in a document folder; more copies are fine |
| The **backups**: `*.backup.tar` files | Encrypted | Google Drive and/or a drive, as set up with `wct source add` |

The kit holds no secret, so it can be stored anywhere and copied freely. If the secret is split,
each share holder's packet also says how to recover, so any *k* of them can do it without you.

## Making the kit

Either:

- **On the web page:** [Create a key](docs/create.html). Generate the words (or type the ones you
  have), check your written copy, fill in what the kit protects and where the files are, and
  choose whether to split the secret. **Print everything**, then put each holder's two pages
  together and give them out; the last packet is yours. Do it in one sitting: the same shares
  can't be printed again later.
- **With wct:** `wct kit -s LABEL [--shares SET:K:N] [--where "second drive, in the safe"]`
  prints the kit as text, with the source's folder, remote and current archives. It holds no
  shares: `wct split` makes those.

A kit is for one of two things, and says which. An **age passphrase**: the words open the files as
they are. Or a **key**: made from the words (or a passphrase) and an identifier, and checked by its
fingerprint.

Your packet has the name, or the identifier and key fingerprint, the table of who holds which share (the
share numbers are filled in; write the names by hand), where the files are, how to recover, and
the check that every combination of shares works. A holder's packet has their share, then how
to recover: get the words or key, open the files, and for a key how it is made, in case every
copy of the tools is gone. The QR code opens the recovery page.

## The drill

Use a computer or phone that has never had your secret, and nothing but the paper and the
backups: no saved files, no password manager, no `~/.wct`.

1. **The secret.**
   - [ ] From memory or paper; or
   - [ ] from *k* share sheets: on the web page's **Recover**, or with no page at all by
     following the note printed under each sheet (`xxd -r -p`, `shasum`, `gfcombine`).
   - [ ] Every sheet's **Check** value matched as you typed it.
2. **The key.** Skip this if the kit says “age passphrase”: type the words, lowercase, in full, with
   one space between, whenever `age` asks.
   - [ ] On **Recover** (or with `wct key --id ID --identity`), with the identifier on the kit.
   - [ ] Saved as `identity.txt`.
   - [ ] The key fingerprint is the one on the kit. If not, the secret or the identifier is
     mistyped: nothing else can make it differ.
3. **The archives.**
   - [ ] Found where the kit says (Drive folder, drive).
   - [ ] Picked the newest `…-base.backup.tar`, and the newest delta of that base: the names
     start the same way, with `-delta-` and a time in place of `-base`
     (`photos-2026-12-16T051600Z-delta-2026-12-23T051600Z.backup.tar`).
4. **Restore**, into a new empty folder, one way or more:
   - [ ] `wct restore BASE DELTA --to NEW-FOLDER` (after `git clone` and `python/install.sh`);
   - [ ] stock tools, with the commands on the kit (`tar`, `age` 1.3 or later, `shasum -c`);
   - [ ] single `.age` files: the web page's **Encrypt or decrypt**.
5. **Compare.**
   - [ ] A few files you know open and look right; the file count is about what you expect.
   - [ ] Every restore reported no mismatches (`shasum` says OK on every line).
6. **Afterwards.**
   - [ ] Delete the restored copy and any `identity.txt`, and close the page (it keeps nothing).
   - [ ] Fix whatever was hard, and note the date of the drill on the kit.

If anything failed, the backups are not yet a recovery: find out why before relying on them.

## What is tested automatically

`python/tests/test_drill.py` runs this drill end to end (wherever `age`, `rclone`, `xxd`,
`shasum` and `gfcombine` are installed; otherwise it is skipped): it backs a folder
up to a drive (a base, then a delta with a changed, an added and a deleted file), splits the
secret into 3 sheets and makes the kit with `wct kit`. Then, with an empty wct home and only
the kit's text and 2 of the sheets, it follows a sheet's note with `xxd`, `shasum` and
`gfcombine`, derives the key and checks the kit's fingerprint, finds the archives where the
kit says, and restores them twice: with the stock commands as printed on the kit, and with
`wct restore`. Both must give back the folder exactly. The web page's kit, and recovering from its
sheets, are tested in Chromium (`test/browser.mjs`), and `vectors/kit.json` holds the page's text, which `wct kit`
must reproduce byte for byte.

`python/tests/test_passphrase.py` does the same for a passphrase, typing the words at `age`'s own
prompt.

The drill on paper is still worth doing: it tests the parts no test can, such as whether the
sheets can be found, whether the handwriting can be read, and whether you remember what to do.
