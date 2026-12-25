# Key derivation spec, scheme v1

This document is normative. [`src/derive.js`](../src/derive.js) is the reference
implementation, and [`vectors/key.json`](../vectors/key.json) holds the reference vectors.
Any implementation (the web page, the Python tools, anything else) is correct only if it
reproduces every vector, including the intermediate values.

**Status**

| Part | Status |
| --- | --- |
| Everything below | **Frozen** (2026-12-16; amended 2026-12-19 to allow only printable ASCII identifiers, which changed no key for an identifier that was ASCII). Implemented in the web page, with vectors for both input modes. The vectors file's SHA-256 is `23ab987c5f8eb53ff2660f251556ebfa5ef0f0d4bdb485530936a329947f62fb`, and the tests check it. |

Changing any value in the derivation changes every key. Now that v1 is frozen, a change is a new scheme
version with a new domain string, never an edit to v1.

## Overview

```
secret → input mode (BIP-39 or unconstrained) → password bytes
id     → trim WS → printable ASCII only → lowercase A–Z                  = id bytes
salt   = first 16 bytes of SHA-256(UTF-8(DOMAIN) ‖ id bytes)      (‖: joined directly, nothing between)
seed   = Argon2id(password, salt; m = 262144 KiB, t = 3, p = 1, v = 0x13, 32 bytes)
key    = uppercase(Bech32("age-secret-key-pq-", seed))   → AGE-SECRET-KEY-PQ-1…
```

(Words can also be used directly as an age passphrase, with none of this:
[archive.md](archive.md) section 5.6. This spec is for keys.)

There is **one derivation** and two ways of turning what someone typed into the password
bytes. Both modes produce the same key for the same password bytes. A canonical BIP-39 word
string passes through unconstrained-mode normalization unchanged, so canonical words give the
same key in either mode.

## 1. Password: input modes

### 1a. BIP-39 mode

The words come from the
[BIP-39 English word list](https://github.com/bitcoin/bips/blob/master/bip-0039/english.txt):
2,048 lowercase ASCII words, each identified by its first 4 letters. The file's SHA-256 is
`2f5eed53a4727b4bf8880d8f3f199efc90e58503646d9ff8eff3a2ed3b24dbda`, and a copy is in
`test/bip39-english.txt`. Only the word list is used: there is no BIP-39 checksum, mnemonic
length rule or BIP-39 seed derivation, so any number of words from 8 up is valid.

The canonical encoding of a word sequence is the full words, lowercase, joined by single
U+0020 spaces, as ASCII bytes. For example: `abandon ability able about above absent absorb abstract`.

To get there from what someone typed:

1. Apply Unicode **NFKD** (this folds fullwidth letters such as `Ａ` to ASCII).
2. Lowercase each code point (see section 2).
3. Split into tokens: a token is a maximal run of letters and combining marks (Unicode
   general categories L* and M*). Every other character only separates tokens, so spaces,
   hyphens, underscores, punctuation, digits and line breaks are all equivalent.
4. Resolve each token to a word:
   - if the token is a word, it is that word;
   - otherwise, if it has at least 4 letters and is the start of a word, it is that word.
     It can be the start of at most one, because no two words share their first 4 letters;
   - otherwise it is an error. Nothing is skipped or guessed, so `ablé`, `abandn` and `aba`
     are all rejected.
5. Fewer than **8** words is an error.

`1. ABANDON-Ability_able, abou abov ＡＢＳＥＮＴ absorb.Abstract` encodes to the same bytes as the
example above.

**Generating words:** each word is `wordlist[r & 0x7FF]`, where `r` is a uniformly random 16-bit
value from a cryptographic RNG. That is unbiased because 2,048 divides 65,536. Each word adds 11
bits: the default of 8 words is 88 bits; 12, 16 and 24 words give 132, 176 and 264 bits.

### 1b. Unconstrained (passphrase) mode

For a passphrase that is not (or not only) BIP-39 words. Case and punctuation matter; only
Unicode form and whitespace are normalized:

1. Apply Unicode **NFKD**.
2. Remove leading and trailing runs of **WS**.
3. Replace each remaining run of **WS** with a single U+0020.
4. Encode as **UTF-8**. That is the password.
5. Fewer than **20** code points (counted after step 3) is an error.

Nothing else changes: `Correct Horse` and `correct horse` are different passphrases.
Because line breaks are WS, the result is always a single line.

Implementations must warn that a passphrase a person made up is only as strong as it is
unpredictable, and should offer to generate BIP-39 words instead. They should not try to score
passphrase strength.

## 2. Identifier

1. Remove leading and trailing runs of **WS** (below).
2. What remains must be **printable ASCII**: U+0020 to U+007E (letters, digits, punctuation
   and the space). Any other character is an error that names it; nothing is converted or
   dropped. Inner characters are kept as they are: `a-b` and `a b` are different identifiers.
3. Lowercase **A–Z** to a–z. Nothing else changes.
4. The result, as ASCII bytes, is the identifier. If it is empty, refuse to derive.

So `  Alice@Example.COM` (with a tab after it) gives `alice@example.com`, and `café`, `ＩＤ`
(fullwidth) and `a<tab>b` are refused.

No Unicode table is involved: normalization and lowercasing outside ASCII depend on the
Unicode version a language ships, and versions have changed existing lowercase mappings (the
Cherokee letters, in Unicode 8). An identifier is not secret and only separates keys, so
limiting it to ASCII costs nothing, and every implementation gets the same bytes or the same
refusal. (The first draft of v1 allowed any Unicode identifier, with NFKD and per-code-point
lowercasing; for ASCII input that gave the same bytes as these rules, so no ASCII key changed.)

The identifier only separates keys made from the same secret. It is not secret, and it is
printed on recovery kits and share sheets.

## 3. Salt

```
DOMAIN = "web-crypto-tools age-pq v1 argon2id m=262144 t=3 p=1"   (52 bytes, ASCII)
salt   = first 16 bytes of SHA-256(DOMAIN ‖ identifier bytes)
```

No separator and no length prefix: the domain string is a fixed constant, so the
concatenation is unambiguous. 16 bytes because libsodium's `crypto_pwhash` accepts no other
salt length. The same DOMAIN is used in both input modes, so it names no mode. (An earlier
draft had `bip39` in it; it was changed before any real key existed.)

## 4. Argon2id

| Parameter | Value |
| --- | --- |
| Variant | Argon2id |
| Version | 0x13 (19) |
| Memory | 262144 KiB = 268435456 bytes (256 MiB) |
| Iterations (t) | 3 |
| Parallelism (p) | 1 |
| Password | the password bytes from section 1 |
| Output | 32 bytes |
| Secret / associated data | none |

## 5. Encoding

Bech32 as in BIP-173 (the **original** checksum constant 1, **not** Bech32m), HRP
`age-secret-key-pq-`, data = the 32-byte seed converted from 8-bit to 5-bit groups with
padding. Ignore the 90-character limit (the result is 77 characters, but age recipients are
much longer). Uppercase the whole string.

The result is an age (v1.3+) post-quantum identity: the seed of an ML-KEM-768 + X25519
hybrid key. Its recipient (public key, `age1pq1…`) is computed by age itself
(`age-keygen -y`, or typage's `identityToRecipient`); each vector lists it.

## 6. Key fingerprint

A short code, written down next to the secret and printed on share sheets, that confirms a
recovered or retyped secret gives the right key:

```
fingerprint = the last 8 characters of the recipient (age1pq1…), shown as two groups of 4
              e.g. recipient …q8x2kf7m  →  fingerprint  q8x2-kf7m
```

- The last 6 characters of a Bech32 string are its checksum, a function of the whole
  public key, so the fingerprint changes with any change of key. A wrong secret matches by
  chance with probability about 2⁻⁴⁰.
- With stock tools: `age-keygen -y identity.txt | tail -c 9` prints it (plus a newline).
- It is derived from the **public** key, so it reveals nothing an attacker could not get from
  any file encrypted to the key, and checking a guessed secret against it still costs a full
  Argon2id derivation. Never print a fast hash of the secret itself (SHA-256 of the words or
  passphrase): that would let anyone holding the paper test guesses without Argon2.

## 7. Worked example, with shell tools (informative)

The first vector, derived step by step in `bash` with stock tools: `xxd`, `shasum`, `sed`,
the reference **`argon2`** command-line program (from
[phc-winner-argon2](https://github.com/P-H-C/phc-winner-argon2); `brew install argon2` or
`apt install argon2`) and **age** 1.3 or later. Bech32 is done in bash itself, below. Each
command block is followed by its exact output; `python/tests/test_key_shell.py` runs these
blocks and checks every output shown. Run them in `bash`: on a Mac, Terminal's shell is zsh,
where the Bech32 function below doesn't work, so type `bash` first.

**The inputs**, already canonical (sections 1 and 2): the identifier lowercase with no
spaces around it, the words lowercase and separated by single spaces. Words typed any other
way (numbered, abbreviated, in capitals) need the rules of section 1, which `wct key` and the
web page apply.

```sh
DOMAIN='web-crypto-tools age-pq v1 argon2id m=262144 t=3 p=1'
ID='alice@example.com'
PASSWORD='abandon ability able about above absent absorb abstract'
printf '%s%s' "$DOMAIN" "$ID" | xxd
```

```text
00000000: 7765 622d 6372 7970 746f 2d74 6f6f 6c73  web-crypto-tools
00000010: 2061 6765 2d70 7120 7631 2061 7267 6f6e   age-pq v1 argon
00000020: 3269 6420 6d3d 3236 3231 3434 2074 3d33  2id m=262144 t=3
00000030: 2070 3d31 616c 6963 6540 6578 616d 706c   p=1alice@exampl
00000040: 652e 636f 6d                             e.com
```

The domain string and the identifier are simply joined: no separator, no length, no
newline. 52 + 17 = 69 bytes.

**The salt** is the first 16 bytes (32 hex digits) of their SHA-256:

```sh
SALT=$(printf '%s%s' "$DOMAIN" "$ID" | shasum -a 256 | cut -c1-32)
echo "$SALT"
```

```text
5564ad41fa7c15b301817235aabd3180
```

**Argon2id.** The `argon2` program takes the salt as raw bytes in its first argument and the
password on standard input; `-m 18` is 2¹⁸ KiB = 256 MiB, `-r` prints the output in hex.
The salt's hex is turned back into bytes with `printf` (the `x` keeps a final 0x0a byte from
being dropped by `$(…)`). The password goes in with `printf '%s'`: no trailing newline.

```sh
SALT_BYTES=$(printf "$(printf '%s' "$SALT" | sed 's/../\\x&/g')x"); SALT_BYTES=${SALT_BYTES%x}
SEED=$(printf '%s' "$PASSWORD" | argon2 "$SALT_BYTES" -id -t 3 -m 18 -p 1 -l 32 -r)
echo "$SEED"
```

```text
7ee0bb9d021acd8f45d1d48fafc8995b1f3198a833f61ab433b6d04fac3ec323
```

A command-line argument can't hold a 0x00 byte, so for an identifier whose salt has a `00`
byte (about 1 in 16) this way of calling `argon2` can't work; use an Argon2id library there
(the Porting table). Vector 15's salt starts with a `00` byte, to catch an implementation
that treats the salt as text.

**Bech32**, in plain bash (works in the bash 3.2 that macOS ships): the seed's 32 bytes as
5-bit groups, the BIP-173 checksum (constant 1, not Bech32m), then uppercase.

```sh
# bech32 HRP HEX: Bech32 (BIP-173, checksum constant 1) of the bytes in HEX, in lowercase
bech32() {
  local hrp=$1 hex=$2 cs=qpzry9x8gf2tvdw0s3jn54khce6mua7l
  local acc=0 bits=0 i c x top chk=1 out
  local -a d v g
  g=(0x3b6a57b2 0x26508e6d 0x1ea119fa 0x3d4233dd 0x2a1462b3)
  for ((i = 0; i < ${#hex}; i += 2)); do            # bytes to 5-bit groups, padded
    acc=$(( (acc << 8) | 16#${hex:i:2} )); bits=$((bits + 8))
    while ((bits >= 5)); do bits=$((bits - 5)); d+=($(( (acc >> bits) & 31 ))); done
    acc=$(( acc & ((1 << bits) - 1) ))
  done
  if ((bits > 0)); then d+=($(( (acc << (5 - bits)) & 31 ))); fi
  for ((i = 0; i < ${#hrp}; i++)); do c=$(printf '%d' "'${hrp:i:1}"); v+=($((c >> 5))); done
  v+=(0)
  for ((i = 0; i < ${#hrp}; i++)); do c=$(printf '%d' "'${hrp:i:1}"); v+=($((c & 31))); done
  v+=("${d[@]}" 0 0 0 0 0 0)
  for x in "${v[@]}"; do                            # the BIP-173 checksum
    top=$((chk >> 25)); chk=$(( ((chk & 0x1ffffff) << 5) ^ x ))
    for ((i = 0; i < 5; i++)); do if (( (top >> i) & 1 )); then chk=$((chk ^ g[i])); fi; done
  done
  chk=$((chk ^ 1))
  out="${hrp}1"
  for x in "${d[@]}"; do out="$out${cs:x:1}"; done
  for ((i = 0; i < 6; i++)); do out="$out${cs:$(( (chk >> (5 * (5 - i))) & 31 )):1}"; done
  echo "$out"
}
KEY=$(bech32 age-secret-key-pq- "$SEED" | tr a-z A-Z)
echo "$KEY"
```

```text
AGE-SECRET-KEY-PQ-10MSTH8GZRTXC73W36J86LJYETV0NRX9GX0MP4DPNKMGYLTP7CV3SCDXNE8
```

**The public key and fingerprint**, from age itself: the last 8 characters of the
recipient, shown as `wcnt-6rra`.

```sh
printf '%s\n' "$KEY" > identity.txt
age-keygen -y identity.txt | tail -c 9
rm identity.txt
```

```text
wcnt6rra
```

## WS: the whitespace set

Exactly these code points (the same set as JavaScript's `\s`):

```
U+0009–U+000D   tab, LF, VT, FF, CR
U+0020          space
U+00A0          no-break space
U+1680          Ogham space mark
U+2000–U+200A   en quad … hair space
U+2028 U+2029   line and paragraph separators
U+202F          narrow no-break space
U+205F          medium mathematical space
U+3000          ideographic space
U+FEFF          zero-width no-break space (BOM)
```

U+0085 (NEL) and U+200B (zero-width space) are **not** in the set, though some languages
(Swift among them) count U+0085 as whitespace.

## Vectors

[`vectors/key.json`](../vectors/key.json) holds `spec` (the constants) and `vectors`. Each
vector has the inputs `mode` (`words` or `passphrase`), `secret` and `id`, then `password`
(the canonical string), `password_hex`, `salt_hex`, `seed_hex`, `identity`, `recipient` and
`fingerprint`.

- Vector 3 is vector 1 typed messily (numbering, mixed case, hyphens, prefixes, fullwidth
  letters, an untrimmed uppercase identifier) and gives the same key.
- Vector 7 is vector 1's words in passphrase mode: the same key.
- Vectors 8–10: a passphrase, the same in lowercase (a different key), and the first with
  messy whitespace (the same key as vector 8).
- Vectors 11–13: the same passphrase with composed accents, decomposed accents and fullwidth
  letters: one key.
- Vectors 6 and 14: BIP-39 words and a Greek passphrase, with an identifier that has capitals,
  inner spaces and punctuation.
- Vector 15: an identifier whose salt starts with a `00` byte (`001f98a6…`). The salt is
  16 raw bytes, never a string: an implementation that stops at a zero byte fails here.

`test/make-vectors.mjs` generated them; `test/test.mjs` checks them against this
implementation and `age-keygen`, and `test/check_libsodium.py` against an independent Python
implementation on libsodium.

## Porting

Work on Unicode code points (in Swift, `unicodeScalars`, not `Character`s) and build the
bytes from them. Then compare every intermediate value against the vectors.

| Step | Python | Swift |
| --- | --- | --- |
| Word list | ship `bip39-english.txt`, check its SHA-256 | same |
| NFKD | `unicodedata.normalize("NFKD", s)` | `s.decomposedStringWithCompatibilityMapping` |
| Lowercase each code point | `"".join(c.lower() for c in s)` | `s.unicodeScalars.map { $0.properties.lowercaseMapping }.joined()` |
| Letters and marks | `unicodedata.category(c)[0] in "LM"` | `scalar.properties.generalCategory`, the `L*` and `M*` cases |
| WS | match the code points above yourself | same; not `CharacterSet.whitespacesAndNewlines` |
| Random words | `secrets.randbelow(2048)` | `Int.random(in: 0..<2048)` |
| SHA-256 | `hashlib.sha256` | CryptoKit `SHA256` |
| Argon2id | PyNaCl `nacl.pwhash.argon2id.kdf(32, pw, salt, opslimit=3, memlimit=268435456)` | libsodium `crypto_pwhash(…, crypto_pwhash_ALG_ARGON2ID13)` |
| Bech32 | the `bech32` package, or BIP-173's reference code | BIP-173's reference code, checksum constant 1 |

`test/check_libsodium.py` is a complete second implementation of BIP-39 mode in about 60
lines of Python.

## Security notes

- The secret is the only secret. BIP-39 words must be generated, not chosen: 8 random words
  give 88 bits, and at about a second of Argon2id per guess on a laptop a brute-force search
  is far out of reach. Use more words for a larger margin against future hardware.
- Argon2 makes each guess expensive, but it adds no entropy. Words or passphrases a person
  picked are far weaker than their length suggests.
- Knowing the identifier, the scheme or the key fingerprint doesn't help an attacker who
  lacks the secret: each guess still costs a full derivation.

## Verification

`npm test` checks the word list against the official file; the canonical encoding
(separators, case, numbering, prefixes, fullwidth letters, rejections, the minimum count);
that generated words reach all 2,048 words; the identifier rules and the salt hash; that
hash-wasm (WASM) and @noble/hashes (pure JS) agree on Argon2id, at the full parameters too;
Bech32 against BIP-173 test strings; and every vector at every intermediate step. With
`AGE_KEYGEN` set to an age v1.3+ binary, it also checks each identity with `age-keygen -y`.
`test/check_libsodium.py` recomputes every vector independently with libsodium.
`python/tests/test_key_shell.py` runs the shell walkthrough of section 7 and checks each output
it shows.
`npm run test:browser` derives every vector through the built page in Chromium.
