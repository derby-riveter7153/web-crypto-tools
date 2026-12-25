# Shares spec: gfshare-compatible secret splitting, v1

**Status: implemented** in Python (`wct split`, `wct combine`) and in the web page
(`create.html`, `recover.html`, `src/shares.js`), both checked against the same vectors and against the real
`gfsplit` / `gfcombine` 2.0.0 in both directions. Vectors:
[vectors/shares.json](../vectors/shares.json).

This document is normative for the web splitter and the Python `split` / `combine` tools.
It splits the secret of [key.md](key.md) (BIP-39 words or an unconstrained passphrase) into
shares such that any *k* of *n* recover it and fewer reveal nothing about it.

Shares are **byte-for-byte compatible with gfshare** (`libgfshare`, `gfsplit`, `gfcombine`,
checked against version 2.0.0): shares made here combine with `gfcombine`, and shares made by
`gfsplit` combine here. Everything this spec adds (the share sheet's metadata and check
values) sits outside the share bytes, so compatibility is kept.

## 1. gfshare, as implemented

From the libgfshare 2.0.0 source, and confirmed by combining in both directions:

- Shamir secret sharing applied **independently to each byte** of the secret, in GF(2⁸)
  with reduction polynomial x⁸ + x⁴ + x³ + x² + 1 (**0x11d**).
- For each byte position, a random polynomial of degree k − 1 whose value at x = 0 is the
  secret byte. Share number *x* (1 to 255) holds the polynomial's values at *x*.
- A share is a **binary file of the same length as the secret**, named `<stem>.<NNN>`,
  where NNN is the share number as 3 decimal digits (`secret.042`). The share number
  exists **only in the file name**. There is no header, no threshold, no checksum.
- `gfsplit` picks distinct random share numbers; the random coefficients come from
  `/dev/urandom`.
- `gfcombine` with too few shares, a wrong share or a damaged byte **silently produces
  garbage**. This spec adds the checks gfshare lacks.

## 2. The secret file

The bytes that are split are a small text file built from the password bytes of
[key.md](key.md) section 1:

```
S = password bytes: BIP-39 canonical words, or the normalized unconstrained passphrase
F = S ‖ (0x20 × p) ‖ 0x0A        p ≥ 0 the smallest such that len(F) is a multiple of 64
```

- S never contains a line feed or ends in a space (both modes guarantee it), so the
  padding is unambiguous: to read the secret back, remove the final 0x0A, then all trailing
  0x20.
- **Padding** hides the secret's exact length: every share is as long as F, so without it a
  share would reveal the length of a passphrase. With it, shares reveal only a 64-byte
  bucket: 8 BIP-39 words are usually 64 bytes (128 if the words are unusually long), 24
  words usually 192.
- `gfcombine` output is therefore an ordinary one-line text file holding the secret,
  followed by invisible spaces. Feeding it to the key derivation works unchanged, because
  both input modes trim whitespace.
- Default stems: `words.txt` (BIP-39 mode, and an age passphrase) and `passphrase.txt` (unconstrained), so share
  files are `words.txt.042` and `gfcombine -o words.txt …` gives a sensible name.

## 3. Splitting

Parameters: threshold k and share count n with 2 ≤ k ≤ n ≤ 255.

1. Build F (section 2). In BIP-39 mode, first parse and canonicalize the words, rejecting
   non-words; in unconstrained mode, normalize and enforce the minimum length.
2. Choose n **distinct share numbers** in 1–255. Default: uniformly at random, as `gfsplit`
   does. Sequential 1…n is also valid. Share numbers are not secret.
3. For each byte position i, choose k − 1 coefficients **uniformly at random from a
   cryptographic RNG** (`crypto.getRandomValues`, Python `secrets`). Fresh coefficients for
   every byte and every split.
4. Share x's byte i = f_i(x), where f_i(0) = F[i] and f_i has those coefficients, evaluated
   in GF(2⁸)/0x11d.
5. Choose a random **set ID**: 4 random bytes, written as 8 hex digits. It is printed on every
   share of this split, so shares from different splits of the same secret can be told apart.
6. Produce each share as a binary file (section 4) and as a share sheet (section 5).

### 3.1 The recovery check

Before a set is shown or handed out, the writer checks that **every combination of k shares
recovers the secret**, reading the shares back from the text of the finished sheets, and lists
the combinations by share number:

```
017,042,099: Recovered OK
017,042,180: Recovered OK
…
All 10 combinations recover the secret.
```

If any combination fails, the set is refused. Up to 1,000 combinations, each one is combined
and listed. Beyond that (10 of 20 has 184,756), the first k − 1 shares are combined with each
of the other n − k + 1. That is a proof for all of them: the k − 1 shares and the secret at
x = 0 are k points, which fix one polynomial of degree below k; a share that gives the secret
together with those k − 1 lies on it; and any k shares on it give the secret.

The web page puts the list in the owner's packet of the recovery kit; `wct split` prints it
and writes `recovery-check.txt`. It holds no secret and no share data, only share numbers,
the set ID, the label and the key fingerprint. It is for whoever made the split: the share
sheets don't carry it. It shows that the sheets were right when made, not that a printed or
copied sheet is still readable; for that, combine from the paper (RECOVERY.md).

Re-splitting does **not** revoke old shares: k shares of an old split still recover the
secret. To retire shares, destroy them, or change the secret.

## 4. Binary share files

Exactly gfshare's format: the share bytes, nothing else, named `<stem>.<NNN>`. Readers take
the share number from the last three characters of the name, as `gfcombine` does.

## 5. Share sheet (text form)

What gets printed or written down. A BEGIN line naming the share's gfshare file, the fields
in this order one per line, then an END line:

```
--- BEGIN GFSHARE SHARE words.txt.017 ---
Share 017 · any 3 of 5
Set:              909c-d4dc
Label:            family backup 2026
Secret:           BIP-39 words
Identifier:       alice@example.com
Identifier:       alice backup
Key fingerprint:  wcnt-6rra
Data:
  e9b6 3c7a b3f8 7be1 3454 825d 75b7 1b05
  b69d 1479 5343 b245 ae51 9f72 3808 6372
  dc06 c1d9 34b6 f5ba fe9e 00a8 8939 d70a
  6fe2 a783 bdf6 f915 39a2 a9db 86e0 5ec4
Check:            5f8f-1e32
--- END GFSHARE SHARE words.txt.017 ---
```

| Field | Content | Secret? |
| --- | --- | --- |
| `--- BEGIN GFSHARE SHARE <stem>.NNN ---` | the gfshare file this sheet stands for (section 2 stem, share number) | no |
| `Share NNN · any k of n` | share number (3 digits, as in the file name), threshold, count | no |
| `Set` | set ID (section 3, step 5) | no |
| `Label` | free text, optional | no |
| `Secret` | `BIP-39 words` or `passphrase`: the input mode for key derivation; or `age passphrase`: BIP-39 words used as an age passphrase directly, with no key derived ([archive.md](archive.md) section 5.6) | no |
| `Identifier` | one line per identifier used with this secret, optional but recommended; for an `age passphrase`, the name it is kept under | no |
| `Key fingerprint` | [key.md](key.md) section 6, for the first identifier (Bech32 characters, not hex) | no |
| `Data` | the share bytes in lowercase hex, groups of 4 digits, 8 groups (16 bytes) per line | share only |
| `Check` | first 4 bytes of SHA-256(x ‖ share bytes), x as one byte; as hex in two groups of 4 | no |
| `--- END GFSHARE SHARE <stem>.NNN ---` | the same file name | no |

Readers accept upper- or lowercase, any whitespace in `Data`, and the hyphen in `Check`,
`Set` or `Key fingerprint` being present or not. A sheet ends at its `Check` line; text
before, between and after sheets is ignored, so several sheets can be pasted at once.
Fields left out (`Label`, `Identifier`, `Key fingerprint`) are simply absent.

The BEGIN and END lines are optional for readers, which accept any number of hyphens and
any case. When a BEGIN line is present, its file name must be the one the sheet gives
(share number and `Secret`), or the sheet is refused: this catches a mistyped share number
or `Secret` line. A BEGIN line inside an unfinished sheet ends it, so that sheet is refused
for lacking its `Check` line. The END line is ignored.

Files written by `wct split`: `share-NNN.txt` (the sheet) and `<stem>.NNN` (the gfshare
file) for each share, in a new folder, readable only by the owner. The sheet names don't end
in a share number, so `gfcombine -o words.txt words.txt.*` picks up only the gfshare files.

**Recovery note.** Every printed sheet, and every `share-NNN.txt`, is followed by a blank
line and a note on recovering with stock tools only (`xxd`, `shasum`, `gfcombine`), for when
neither the web page nor `wct` is at hand. The note carries this sheet's own commands, so it
can be followed from paper:

1. `xxd -r -p > <stem>.NNN`, then type the `Data` lines and Ctrl-D: the gfshare file.
2. `(printf '\OOO'; cat <stem>.NNN) | shasum -a 256 | cut -c1-8`, where `\OOO` is the share
   number as a 3-digit octal escape (share 017 → `\021`). It must print the `Check` value
   without its hyphen: this is the `Check` definition above, done in the shell.
3. Steps 1 and 2 for k sheets in one empty folder, then `gfcombine -o <stem> <stem>.*`.
4. The first line of `<stem>` is the secret (section 2: the spaces after it are padding).
5. Make the key with `wct key` or the web page (`recover.html`); its fingerprint must match the
   sheet's. For an `age passphrase` instead: `age -d` with the words, as they are.

The note says that the file name is on the BEGIN line, the number of sheets still needed,
and that `gfcombine` checks nothing itself. Its exact text is `recovery_note` in
`python/src/wct/shares.py` and `recoveryNote` in `src/shares.js`, and is in the vectors
(section 8); lines are at most 72 characters. Readers stop at the `Check` line, so a pasted
sheet may include its note.

Nothing on a sheet is a fast function of the secret. In particular the sheet **never**
carries a SHA-256 (or similar) of the secret: for a passphrase, that would let anyone
holding one sheet test guesses without Argon2. The key fingerprint is the end-to-end check
instead, and checking a guess against it costs a full key derivation.

## 6. Combining

1. Read shares from sheets (typed or pasted) or binary files.
2. For each sheet share, verify `Check`. A share that fails is named as mistyped. If enough
   other shares remain to meet the threshold, it is set aside (and reported); otherwise
   combining stops there. Binary files and `gfsplit` shares have no check value.
3. Reject mixed `Set` IDs, duplicate share numbers and differing lengths.
4. With fewer shares than the threshold, stop and say how many more are needed. (For
   `gfsplit` shares the threshold is unknown; all given shares are used.)
5. Combine any k shares by Lagrange interpolation at x = 0, per byte, in GF(2⁸)/0x11d.
6. Read the secret back: remove the final 0x0A and trailing 0x20. It must be valid UTF-8.
   In BIP-39 mode, or for an age passphrase, it must parse as at least 8 BIP-39 words: a cheap check that catches most
   wrong combinations without Argon2.
7. Derive the key with the identifier and compare the key fingerprint. This is the
   end-to-end check, and it costs one derivation (about a second). An age passphrase has no
   fingerprint: steps 2, 3 and 6 are the checks, and then whether the words open a file.
8. With more than k shares, every k-subset is combined (no derivation needed), and subsets
   are grouped by the secret they give. Candidates that pass step 6 are checked in order of
   how many subsets agree, one derivation each, until one matches the fingerprint. Shares in
   no matching subset are reported as inconsistent with the rest. Without a fingerprint, a
   candidate is accepted only if it is the only one passing step 6 or more subsets agree on
   it than on any other. With exactly k shares a bad share can be detected but not
   identified.

Tools show the recovered secret only after the user asks, and offer to derive the key
directly without displaying it.

## 7. Security notes

- Fewer than k shares reveal nothing about the secret except its padded length (section 2).
- Share numbers, set IDs, check values, identifiers and the key fingerprint are not secret.
- A share sheet is only as safe as where it is kept. Choose k so that losing n − k sheets
  still leaves recovery possible, and stealing k − 1 does not.
- The RNG matters: coefficients must come from a cryptographic RNG. (gfsplit uses a weak
  RNG for share numbers only, which is harmless; its coefficients come from /dev/urandom.)

## 8. Vectors

[vectors/shares.json](../vectors/shares.json), made by `python/tools/make_share_vectors.py`
with the real gfshare 2.0.0 tools, which it also uses to combine every deterministic split
before writing:

- `secret_files`: padding at 62, 63 and 64 bytes of secret (files of 64, 64 and 128 bytes).
- `splits`: deterministic splits: secret, share numbers, the coefficients for every byte
  (`coefficients_hex[j-1]` is the coefficient of x^j), and the expected share bytes, check
  values, share sheets and recovery notes (`note`). Includes 3 of 5 with label and two
  identifiers, 5 of 5 (passphrase), 2 of 2 with shares 1 and 255, and 24 words. Each has its
  recovery check (`check_report`, section 3.1).
- `check_large`: the recovery check of a 5 of 15 split, too many combinations to list.
- `gfsplit`: secret files and the shares the real `gfsplit` made from them. Every k-subset
  must give the secret back.
- `combine`: sheet sets with the expected secret or error: any k, more than k, too few, a
  typo (stops with k; set aside with k + 1), mixed sets, a wrong share among k + 1
  (identified) and among exactly k (detected), a duplicate.
