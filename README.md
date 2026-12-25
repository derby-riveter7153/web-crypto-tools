# web-crypto-tools

Tools for encrypted backups that you can recover years later from paper: random words, or
enough shares of them, and nothing else that has to be kept.

The web pages in `docs/` do three things:

| Page | For |
| --- | --- |
| **Create a key** (`create.html`) | Once, at the start: get random words, check what you wrote down, and print the **recovery kit**, with the words split into shares if you like. The words encrypt files directly, or make an [age](https://age-encryption.org) post-quantum key |
| **Encrypt or decrypt** (`crypt.html`) | Files, one or several at a time, or text |
| **Recover** (`recover.html`) | From share sheets back to the words or key |

They run entirely in the browser: libraries are vendored into each file, and a
Content-Security-Policy blocks all network access. They work saved to disk and opened from
there, or from GitHub Pages, where they also install for offline use, including as an iPhone
home-screen app.

**Words or a key?** Random words used directly are the default, and the simplest to recover: any
age tool opens the files with them. A key made from words and an identifier has a public half, so
files can be encrypted without the secret, to several keys, or by other people; recovering takes
one more step.

How a key is made is fully specified in [spec/key.md](spec/key.md), with reference vectors in
`vectors/key.json` that any other implementation must reproduce, and a guide to porting it.
Key scheme version 1 is frozen: the same inputs will always give the same key. `python/` has
the command-line tools for the Mac (`wct`), which make and restore backup archives, and
`mac/` a menu bar app. [DESIGN.md](DESIGN.md) describes the whole, and [spec/](spec/) the
formats.

## Use

Open `docs/index.html`.

### Create a key

1. **The secret.** Choose random words, or a key made from words or from a passphrase. Press **Generate** for random BIP-39 words (8 by default, 88 bits;
   12, 16 or 24 for more) and write them on paper. For a key, a passphrase can be used instead: at least 20
   characters, where case, accents and punctuation matter. Generated words are safer than a
   passphrase you made up. Words used directly only need a name,
   such as “home”, to tell you later which words they are: press **Use these words**. For a key, type
   an identifier, such as your email address, and press **Create the key**. It takes a second or more (Argon2id with 256 MiB). The **key fingerprint**
   (`wcnt-6rra`), the public key's last 8 characters, confirms later that you have the same key.
   The public and private keys are there if you open **Public and private key**.
2. **Check what you wrote down** by typing it again from the paper.
3. **Recovery kit.** Say what it protects and where the encrypted files are, choose whether to
   split the secret (any 3 of 5 by default), press **Make the kit**, and print.

With shares, the kit is a set of **packets**: one for each share holder, with their share and
how to recover, and one for you, with no share in it: a table to note who holds which share, and
the check that every combination of shares recovers the secret. All the packets together are the
secret, so don't save them as one PDF. The shares are random: once you leave the page they can't
be printed again, and splitting again makes a new set that doesn't mix with the old one, while
the old one keeps working. Without shares, the kit is two pages with no secret on them, and the
page insists on checking your written copy first.

The shares are compatible with gfshare's `gfsplit` / `gfcombine`. Each sheet adds a check value
and, for a key, its fingerprint, so typos and wrong shares are caught, and prints the exact `xxd` /
`shasum` / `gfcombine` commands to recover with stock tools ([spec/shares.md](spec/shares.md)).

### Encrypt or decrypt

Give your words, or your key as words or a passphrase with its identifier, or a private key
(`AGE-SECRET-KEY-PQ-1…`); to encrypt with words alone, type them twice. Then choose
files or paste text. To encrypt to other people, add their `age1pq1…` public keys
(age can't combine those with words alone); to encrypt
only to them, you need no key of your own. Several files at once are done one after another,
and one that fails doesn't stop the rest. Files come out in age's binary format (`name.age`),
text ASCII-armored. Only post-quantum public keys are accepted: age itself lets you mix in classic
`age1…` keys, but the file is then only as strong as the classic key.

### Recover

Type or paste the share sheets (or choose their files): the page counts them, and says which
one has a typo. For words used directly, it shows the words. For a key, or if you type the words or passphrase and the identifier, it gives the key, checked
against the fingerprint on the sheets, to copy into **Encrypt or decrypt** or to save as
`identity.txt` for the `age` tool. The page and the kit both give the commands to open a
`.backup.tar` archive made by `wct`; the pages don't restore those themselves. Practise it:
[RECOVERY.md](RECOVERY.md) is the checklist.

### Where files go

Files are streamed: read, encrypted or decrypted, and written in chunks, so memory use stays
flat whatever the file size. Where the output goes depends on the browser, and the page says
which it is using:

| Browser | Output | Memory |
| --- | --- | --- |
| Chrome, Edge (desktop) | **Save as…**: you choose the file first, then it is written as it is processed. For several files you choose a folder; nothing in it is replaced (`name (2).ext`) | Flat, any size |
| iPhone, Android, Firefox, Safari on Mac (served over https) | Written to the browser's private storage for this page, then offered with **Save** or **Share…** (on iPhone, Share → Save to Files) | Flat; needs free storage |
| Page opened from a file, except in Chrome or Edge | Collected in memory, then offered with **Save** | Grows with the files; a warning appears above 250 MB |

Results in private storage stay there, readable only by this page, until the next results
replace them, **Clear all** is pressed, or the page is next opened. If decryption fails part-way
(a damaged or truncated file), nothing of that file is kept. Output is compatible with the `age`
command-line tool (v1.3+) in both directions. Encryption and decryption use
[typage](https://github.com/FiloSottile/typage), age's official TypeScript implementation.

To check that copies of the pages haven't been modified, in the folder that holds them and
`SHA256SUMS`:

```sh
shasum -a 256 --ignore-missing -c SHA256SUMS
```

## Releases and frozen copies

The pages say which release they are. Each release is also kept, unchanged, in its own
folder: release 1 is `docs/v1/` (on GitHub Pages, `…/web-crypto-tools/v1/`), with its own
`SHA256SUMS`. The main pages keep improving and always read every share that any earlier release wrote, but the copy you practised a recovery with stays exactly as it was.
Each frozen copy installs for offline use on its own, next to the main pages. A test pins
the frozen files, so a change to them can't go unnoticed, and `npm run freeze` refuses to
overwrite one.

## Offline and on iPhone

From GitHub Pages (or any https host), the page saves itself for offline use the first time
it loads, using a service worker; the page then says "✓ Saved for offline use".

On iPhone:

1. Open the page in Safari while online.
2. Share → **Add to Home Screen**.
3. Open it once **from the home-screen icon** while still online, and wait for
   "✓ Saved for offline use". The home-screen app keeps its own storage, separate from
   Safari, so this step matters.
4. From then on it opens and derives keys with no connection.

The saved copy is used even when online, so the code that runs is the code that was
installed. After a new version is deployed, opening the app online downloads it in the
background, and the next launch runs it.

Opened from a file, the page doesn't need any of this: it never uses the network.

## Hosting on GitHub Pages

Settings → Pages → Deploy from a branch → `main` and the `/docs` folder.
No build runs on GitHub; the committed files in `docs/` are served as is.

## Python tools (Mac)

`python/` holds `wct`, the command-line tools. It derives the same keys as the page and
installs a hash-checked age and rclone. Every dependency is pinned with its hash: see
[python/README.md](python/README.md). To install (or update) for your user, no sudo:
`python/install.sh`. It works with macOS's own Python (3.9) or any later one.

```sh
uv run --locked --project python wct install-age      # age v1.4.0 into ~/.local/bin
uv run --locked --project python wct install-rclone   # rclone v1.76.1 into ~/.local/bin
uv run --locked --project python wct key --id alice@example.com
```

See [python/README.md](python/README.md).

## Developing

Node 18+ is needed only to change the page. The page itself has no build step at deploy time.

```sh
npm ci
npm test                 # Node tests (AGE_KEYGEN=/path/to/age-keygen also checks against age; FULL=1 adds full-size Argon2 cross-check)
npm run build            # src/ → docs/ (page, service worker, manifest, icons, SHA256SUMS), reproducible
npm run freeze           # once per release: also copy the build to docs/v<RELEASE>/ (RELEASE in build.mjs)
npm run test:browser     # needs Playwright: drives the built page in Chromium
```

| Path | What it is |
| --- | --- |
| `src/derive.js` | The derivation and the `SPEC` constants |
| `src/derive-worker.js` | Runs the derivation in a throwaway worker, embedded in the page |
| `src/agefile.js` | Encryption and decryption with typage, streamed; post-quantum recipients only |
| `src/output.js`, `src/opfs-worker.js` | Where streamed output goes: Save as…, private storage (direct or via a worker), or memory |
| `src/<page>.html`, `src/<page>-app.js` | Each page: `home` (index.html), `create`, `crypt`, `recover` |
| `src/layout.html`, `src/ui.js`, `src/style.css` | What the pages share |
| `src/shares.js` | Splitting, combining, share sheets and their checks |
| `src/kit.js` | The recovery kit: its checks and text, the same as `wct kit` |
| `src/sw.js`, `src/manifest.webmanifest`, `src/icon*` | Offline support and home-screen icon (PNGs rendered from `icon.svg`) |
| `build.mjs` | Bundles with esbuild, inlines everything, fills in CSP hashes |
| `test/test.mjs` | Unit and cross-implementation tests, test vectors, encryption and interop with the `age` tool |
| `test/browser.mjs` | End-to-end test of the built pages: vectors, creating a key, the kit and its printed pages, encrypting and decrypting in every output mode, recovery, no network requests or CSP errors, and offline use (`ONLY=crypt,recover` runs just those groups) |
| `test/bip39-english.txt` | The official BIP-39 English word list, for tests and ports |
| `test/make-vectors.mjs` | Generates the reference vectors in `vectors/key.json` (v1 is frozen: they must never change) |
| `test/make-kit-vectors.mjs` | Generates `vectors/kit.json`, the recovery kit's text, which `wct kit` must reproduce (regenerate after changing the kit's wording) |
| `test/check_libsodium.py` | Independent Python + libsodium implementation; checks every vector (`pip install pynacl bech32`) |

Libraries, all pinned exactly in `package.json`: [hash-wasm](https://github.com/Daninet/hash-wasm)
(Argon2id, SHA-256), [@scure/base](https://github.com/paulmillr/scure-base) (Bech32), the
word list from [@scure/bip39](https://github.com/paulmillr/scure-bip39) and
[age-encryption](https://github.com/FiloSottile/typage) (typage, with its @noble dependencies) are bundled into the page;
[qrcode-generator](https://github.com/kazuhikoarase/qrcode-generator) (MIT, no dependencies)
draws the recovery kit's QR code. The tests also use @noble/hashes directly, as an independent
Argon2id implementation to check hash-wasm against.

## Cryptography notice

This repository contains cryptographic software. Some countries restrict the import,
possession, use or re-export of encryption software: check the laws where you are before
using it.

It is published as freely available open source, and it uses no cryptography of its own
design. Only published, standard algorithms are used, mostly through the libraries above, PyNaCl
(libsodium) and the [age](https://age-encryption.org) tool:

- encryption: age's post-quantum recipients, ML-KEM-768 (FIPS 203) with X25519 (RFC 7748),
  and ChaCha20-Poly1305 (RFC 8439) with HKDF-SHA-256 (RFC 5869);
- key derivation: Argon2id (RFC 9106) and SHA-256 (FIPS 180-4);
- secret sharing: Shamir's scheme over GF(2⁸), compatible with gfshare.

In the United States, publicly available encryption source code that uses only standard
cryptography is not subject to the Export Administration Regulations, and no notification is
required (EAR §742.15(b)). This notice is not legal advice.
