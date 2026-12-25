# Design: the Mac menu bar app

A small macOS menu bar app, **Age Manager**, to encrypt, decrypt and verify files with age from
Finder, using the keys of [spec/key.md](../spec/key.md). Section 10 has the results of the spike
that settled the design; section 9 says how to build and install it.

It complements the other tools rather than replacing them: the web pages recover the key
after a disaster (they need nothing installed), and `wct` stays the backup tool. Age Manager
is for everyday encryption of files on this Mac.

## 1. Principles

1. **No cryptography of its own beyond the key scheme.** Encryption and decryption are done
   by the official `age` program, bundled and pinned. The app adds file handling, a user
   interface and the key derivation of spec/key.md, which it must reproduce exactly (all
   vectors in `vectors/key.json`).
2. **Sandboxed.** The app has no network access and touches only files the user hands it.
3. **Secrets are derived, not stored.** Settings hold public information only (identifier,
   public key, fingerprint). A private key is derived from the secret each time, or, if the
   user chooses, kept encrypted to a Secure Enclave key (section 5).
4. **Every dependency is pinned and checked**, as for the rest of the project (DESIGN.md P6,
   P7): age, age-plugin-se and the Argon2 source, each by version and SHA-256.
5. **Nothing is lost by accident.** Output is written to a partial file and renamed only on
   success; existing files are never overwritten; an original is deleted only after its
   encrypted copy has been decrypted and matched byte for byte (section 7).

## 2. Decisions

| # | Decision | Why |
| --- | --- | --- |
| M1 | A **menu bar app**, always running | Finder actions need it running anyway, and it can hold an unlocked key for a session without a separate daemon. |
| M2 | **Sandboxed**; the key scheme is implemented in the app (Swift), with **Argon2id from C source** compiled in | A sandboxed app can't run `wct`. Implementing spec/key.md in Swift is small and fully checked by the vectors; Argon2id is the one part that shouldn't be rewritten. |
| M3 | Encryption and decryption by the **bundled `age`** (v1.4.0, the same pin as `wct install-age`), run as a child process | The reference implementation does the cryptography (DESIGN.md P1). |
| M4 | Saved keys are protected by **age-plugin-se** (Secure Enclave, Touch ID with any enrolled finger), in its **post-quantum** mode | The key never leaves the Secure Enclave and use needs a fingerprint; the Keychain was judged more exposed. Post-quantum keeps saved keys in line with K1. |
| M5 | Settings store **identifier, secret kind, public key and fingerprint**; never the secret or (unless saved under M4) the private key | Encrypting needs only the public key. The same rule as `wct` (K8). |
| M6 | A **session**: an unlocked key stays in memory for a set time, and is cleared at screen lock, sleep, user switch, Quit and "Lock now" | One unlock per working session, not per file. |
| M7 | Output goes **next to the original**: `name.ext` → `name.ext.age`, and back. This needs a **folder grant**: the user picks a folder once (for example their home folder), kept as a security-scoped bookmark | What a Finder user expects. The sandbox lets the app read the files it is handed but not create anything beside them, and macOS's related-items mechanism is too narrow (section 10). |
| M8 | After a **verified** encryption the original is **deleted** (moved to the Trash by default; see section 7) | The point of encrypting a file in place. Verification is what makes deleting safe. |
| M9 | **Verify** means decrypting to the end. After encrypting, the decrypted bytes' SHA-256 must also equal the original's | age authenticates every chunk, so a full decryption checks the whole file; the hash proves the encrypted file holds exactly the original. |
| M10 | No `age -p` (age's own passphrase mode) | age reads that passphrase only from a terminal (checked with v1.4.0), and the keys of spec/key.md cover the need. **To revisit** (2026-12-25): wct and the web pages can now encrypt with words directly (spec/archive.md section 5.6), and this app can't open those files yet. `age-plugin-batchpass` would lift the terminal limit. |

## 3. What it looks like

**Menu bar menu:**

- the session: "Unlocked: alice@example.com (wcnt-6rra), 12 min left" and **Lock now**, or
  "Locked";
- **🔒 Encrypt files…**, **🔓 Decrypt files…**, **🔐 Verify files…** (the same as the Finder
  actions, with a file picker);
- **Settings…**, **Quit**.

**Settings:**

- **Keys:** a list showing identifier, secret kind, fingerprint, and how it unlocks (its secret,
  or Touch ID or the password if it is saved).
  - **Add key:** identifier, secret kind (BIP-39 words or passphrase), the secret twice. The
    app derives the key (a few seconds), shows the fingerprint for the user to compare with
    their recovery kit, and stores the public details (M5).
  - **Remove key:** deletes its details and its saved private key, if any. Files encrypted to
    it are untouched, and the key can be added again from its secret at any time.
  - **Save for Touch ID / Password** (per key, off by default), or **Forget saved copy**: see
    section 5.
- **Folders:** the folders Age Manager may write in (M7). The first time it is handed a file outside
  them, it offers to add that file's folder (or the home folder) instead of failing.
- **Session timeout:** off (unlock for each action), 5, 15 (default), 60 minutes.
- **After a verified encryption:** move the original to the Trash (default), delete it, or
  keep it.
- **Saved keys unlock with:** set by the build (section 5): Touch ID for a release, the Mac
  password for a development build. Keys already saved keep theirs; **Remove all saved keys**
  starts again.
- About: versions, the launch self-check, and the pinned SHA-256 of age, age-keygen and
  age-plugin-se.

**Finder** (right-click, one or many files): **🔒 Encrypt with Age Manager**, and for `.age`
files **🔓 Decrypt with Age Manager** and **🔐 Verify with Age Manager**. Section 10 covers how
these get into the menu. (Services can't have their own icons, so the emoji is in the title.)
The app's icon is the 🔒 emoji, drawn at build time (`tools/make-icon.swift`).

**Finder tags:** every file Age Manager writes gets **Secure Files**, plus **Secure - Encrypted**
(`.age` files) or **Secure - Decrypted** (files decrypted from them). It also keeps the other
tags of the file it came from (a decrypted file doesn't inherit "Secure - Encrypted"). They can
be found from Finder's sidebar or a Smart Folder.

## 4. Key scheme in the app

A Swift module, `AgeKeys`, implements spec/key.md version 1:

- the BIP-39 word list (shipped as `bip39-english.txt`, checked by its SHA-256), canonical
  words, canonical passphrase, the identifier rule (printable ASCII), the WS set;
- salt = first 16 bytes of SHA-256(DOMAIN ‖ identifier) (CryptoKit);
- Argon2id, m = 262144 KiB, t = 3, p = 1, 32 bytes: the reference C implementation
  (phc-winner-argon2, the one the spec names), vendored as source at a pinned commit with its
  SHA-256 recorded, compiled as a C target. No prebuilt library;
- Bech32 (BIP-173, checksum constant 1) and the fingerprint.

Its tests run every vector in `vectors/key.json`, every intermediate value included, and the
identifier and word rejections of the JavaScript and Python tests. The porting table in
spec/key.md lists the Swift calls (NFKD, per-code-point lowercase, letters and marks).

Deriving takes 256 MiB and a few seconds; it runs off the main thread with a progress
indicator, and the buffers are cleared afterwards (best effort: Swift gives no guarantee).

## 5. Saved keys (age-plugin-se)

- **The seal key**, made the first time a key is saved: the bundled `age-plugin-se keygen --pq
  --access-control A` creates a post-quantum key (ML-KEM-768 + P-256) in the Secure Enclave,
  with A set by the build: `any-biometry` (Touch ID) for releases, `passcode` for development
  builds (no Touch ID on a virtual Mac), or `any-biometry-or-passcode`. `tools/make-app.sh`
  writes it into Info.plist as `AgeManagerSealAccess` (from `AGE_MANAGER_SEAL_ACCESS`), where
  the code signature seals it.
  Its identity file (a handle to the enclave key, useless on any other Mac) is kept as
  `Saved Keys/seal-key.txt` in the container; its recipient is the `age1tagpq1…` line in it.
- **Saving a key:** the key is unlocked (from the session, or its secret), its age identity is
  encrypted to the seal key's recipient (age 1.4 does that by itself: a `mlkem768p256tagv2`
  stanza) and stored as `Saved Keys/<fingerprint>.age`. The app then opens it once, so the user
  confirms with Touch ID or the password straight away; if that fails, the copy is removed.
- **Unlocking a saved key:** age decrypts the file with the seal key's identity on descriptor 3,
  running the bundled plugin (found on a `PATH` set to the app's own folder, nothing else); the
  enclave asks for Touch ID or the password. The result must give the stored public key again,
  or it is refused. The key goes into the session (M6). If it fails or is cancelled, the app
  asks for the secret instead.
- **If the enclave key is gone** (another Mac, a reset, the files deleted), unlocking falls back
  to the secret, which can save the key again. A saved key is a convenience copy, never the
  only one.
- **Forget saved copy** deletes one file; removing a key forgets its saved copy too; **Remove all
  saved keys** deletes the folder, seal key included.

age-plugin-se v0.3.0 is pinned (`mac/pins.json`: release zip, binary and license). It is the
first release that decrypts the `…tagv2` stanzas age 1.4 writes. `Age Manager --se-test` saves
and loads a random key through the Secure Enclave inside the sandboxed app (with a seal key
that needs no prompt); `app-check` runs it.

## 6. Running age

For each file the app starts the bundled age with `posix_spawn` and three pipes:

| Descriptor | Carries |
| --- | --- |
| 0 (stdin) | the input file, written by the app, which counts bytes for the progress bar |
| 1 (stdout) | the output, read by the app and written to the partial file (or only hashed, for Verify) |
| 2 (stderr) | age's messages, shown if it fails |
| 3 | the private key, for decrypting and verifying: `-i /dev/fd/3` |

So a secret never appears in arguments, the environment or a file, and the app sees every byte
for progress and hashing. Encrypting: `age -e -r RECIPIENT`. Decrypting and verifying:
`age -d -i /dev/fd/3`. For a saved key, the same with the plugin identity, and the plugin on
age's `PATH` (both inside the app bundle; section 5).

**Pins.** `mac/pins.json` pins every external input by SHA-256: the age release archive and
its two binaries, the age-plugin-se release zip, binary and license, and the Argon2 source
archive (whose vendored files are also listed in `Sources/CArgon2/SHA256SUMS`).
`tools/fetch-pinned.sh` downloads age and age-plugin-se and refuses anything that doesn't match, and the build bundles only binaries that
match. Signing the app re-signs the bundled binaries (it adds the sandbox entitlements), which
changes their bytes, so at launch the app checks instead its own code signature, which seals
every file in the bundle, and runs `age --version` and `age-plugin-se --version`; it refuses to
work if any of this fails. `runner-check` checks that
`pins.json`, `Pins.swift` and wct's own pin of age agree.

## 7. File handling

**Encrypt** `report.pdf` with Verify on (the default):

1. Stream `report.pdf` through age into `report.pdf.age.partial`, hashing the input (SHA-256)
   on the way.
2. Rename `report.pdf.age.partial` to `report.pdf.age`. If that name exists, the file is
   skipped with an error: nothing is ever overwritten.
3. **Verify:** decrypt `report.pdf.age` with the key (unlocked once for the whole batch),
   hashing the output and discarding it. It must decrypt to the end and the hash must match
   step 1.
4. Only then, the original is moved to the Trash (default), deleted, or kept, as Settings say.
   If verification fails, the `.age` file is removed and the original is kept.

With Verify off, the original is always kept: nothing is deleted on an unverified copy.

**Decrypt** `report.pdf.age` → `report.pdf` through `report.pdf.partial`, renamed on success.
The `.age` file is kept. A name that doesn't end in `.age` gets `.decrypted` appended.

**Verify** decrypts to the end and discards the output; nothing is written.

**Deleting doesn't erase.** Moving to the Trash or deleting removes the file from the folder,
not its earlier copies: APFS snapshots, Time Machine, iCloud Drive versions and the SSD itself
may keep the plaintext. The app says so where the setting is chosen.

**Many files:** handled one at a time, in Finder's order. For Decrypt the user chooses the key
once for all files or per file. With one key for all, a file that key can't open is marked
"not encrypted to this key" and the rest go on; failed files can then be retried with another
key.

## 8. Progress window

One window per action: a row per file with its name, a progress bar, and when done its result:

- ✓ encrypted and verified (original moved to the Trash)
- ✓ encrypted, not verified
- ✓ decrypted
- ✓ verified
- ✗ with the reason, in age's words where there are some

A total at the top ("3 of 7 files, 1.2 of 4.8 GB"), and **Cancel**, which stops the current
file, removes its partial file and leaves the rest untouched.

## 9. Code and build

```
mac/
  DESIGN.md                 this document
  Package.swift
  App/                      Info.plist (Finder actions, .age type) and the entitlements
  Sources/AgeKeys/          spec/key.md in Swift (section 4)
  Sources/CArgon2/          phc-winner-argon2, vendored at a pinned commit
  Sources/AgeRunner/        running age with the four descriptors; partial files; hashing;
                            the Secure Enclave seal (age-plugin-se)
  Sources/AgeManagerCore/   the app's logic: keys, unlocking, session, grants, batches, saved
                            keys, Finder tags, the launch self-check
  Sources/AgeManager/       the menu bar app (AppKit and SwiftUI)
  Sources/*-check/          agekeys-check, runner-check, app-check
  pins.json                 age, age-plugin-se and Argon2: version, URL, SHA-256
  tools/fetch-pinned.sh     download and check age and age-plugin-se
  tools/make-app.sh         build, assemble and sign ~/Applications/Age Manager.app
  tools/make-release.sh     a release for any Mac, in dist/ (INSTALL.md)
  tools/install-release.sh  installs it; copied into dist/ as install.sh
  INSTALL.md                building here, installing on another Mac
```

- Swift Package Manager; no third-party Swift packages. The Command Line Tools are enough to
  build and sign it; Xcode is not needed. (SwiftUI's `@State` is a macro whose plugin comes only
  with Xcode, so the app doesn't use it.)
- Tests are command-line checkers, like `test/test.mjs`: XCTest and Swift Testing's macros come
  only with Xcode. `agekeys-check` runs the rules of spec/key.md and every vector (set
  `AGE_KEYGEN` to also check each public key with age-keygen); `runner-check` runs AgeRunner
  against the real pinned age; `app-check` runs AgeManagerCore, and with `AGE_MANAGER_APP` set
  to a built app, runs its self-check and Secure Enclave test inside the sandbox and checks
  that a changed file breaks the signature.
- `make-app.sh` refuses to bundle a binary whose SHA-256 doesn't match `pins.json`, and signs
  the app ad hoc with hardened runtime and the sandbox entitlements (the bundled binaries
  with `com.apple.security.inherit`). No Apple developer account is needed.

**Installing** is in [INSTALL.md](INSTALL.md): the build Mac runs `tools/make-release.sh`,
which builds the app, runs its self-check and Secure Enclave test, and fills the git-ignored
`dist/` with the zip, its SHA-256, `install.sh` and INSTALL.md. Any Mac (no developer tools
needed) then runs `dist/install.sh`, which checks the SHA-256, the signature and the self-check
before installing.

## 10. The spike: results

`mac/spike/` is a throwaway menu bar app (SpikeBar) built to answer these questions. Run on
2026-12-20 on macOS 27.2, on a virtual Mac (Apple silicon), built with the Command Line Tools
only (Swift 6.4.2) and signed ad hoc.

| Question | Result |
| --- | --- |
| Does the sandboxed app run, ad-hoc signed? | **Yes.** Hardened runtime plus the sandbox entitlement. |
| Do the bundled age and age-keygen run inside the sandbox? | **Yes**, signed with `com.apple.security.inherit`. `age-keygen -pq` makes a post-quantum test key. |
| Finder actions through macOS Services, many files? | **Yes.** The service receives every file, and the sandbox grants read and write access to each. |
| Can the app create `name.ext.age` beside the original? | **Not by itself.** Creating any file beside it is refused. A related item (`NSIsRelatedItemType`) may only *replace* the extension (`photo.age`, or `README.age` for a file with none), never add one (`photo.jpg.age`, `NOTES.decrypted`). Access to it ends when the coordinated write ends, so the app couldn't even reopen it to verify it, and a partial file is impossible. |
| With a folder grant? | **Yes, everything works.** The user picks the folder once in an open panel; it is kept as an app-scoped security-scoped bookmark (`com.apple.security.files.bookmarks.app-scope`). Encrypting through `name.ext.age.partial` and `renamex_np(RENAME_EXCL)`, verifying by SHA-256, moving the original to the Trash and decrypting back all work; the decrypted files are identical to the originals; an existing output is never overwritten. |
| Does the grant survive a relaunch and a rebuild? | **Yes**, including after a rebuild that changed the code hash (CDHash), with ad-hoc signing. |
| age with only fds 0-3 inherited, key on `-i /dev/fd/3` | **Yes.** `posix_spawn` with `POSIX_SPAWN_CLOEXEC_DEFAULT`; the key goes over a pipe on fd 3. |
| age-plugin-se inside the sandbox | **Yes.** A virtual Mac on macOS 27 has a Secure Enclave (not Touch ID). The plugin, signed to inherit the sandbox and found on age's `PATH`, makes post-quantum seal keys and opens sealed keys; `--se-test` checks it in every build. The Touch ID and password prompts are tested by hand. |
| A RAM disk for viewing decrypted files | **No.** `hdiutil attach ram://` works outside the sandbox but fails inside it ("Device not configured"), and a sandboxed app can't see when another app closes a file. The "View File" idea was dropped rather than leave the sandbox. |

Also seen: service calls made while the app showed its folder dialog were delivered only
later. The real app should run its work off the main thread and keep dialogs short.

## 11. Open

- Whether Age Manager should also encrypt to other people's public keys (keys added by public key
  only, with no secret). Not in the first version.
