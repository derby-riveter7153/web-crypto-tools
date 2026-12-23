# Installing Age Manager

Age Manager is built on one Mac (the **build Mac**, which has Apple's Command Line Tools) and
installed on another (the **target Mac**, which needs nothing but macOS). The build writes
everything the target needs into one folder, `mac/dist/`. Git ignores that folder. The target
Mac opens that folder, from a shared folder or a copy, and runs `install.sh`.

The same steps work on a single Mac: build, then run `dist/install.sh` there.

## Requirements

- Both Macs: macOS 14 or later, Apple silicon (the bundled age is the arm64 build).
- Build Mac: the Command Line Tools (`xcode-select --install`), git and internet access. Xcode
  isn't needed.
- Target Mac: nothing to install.

## 1. Build (on the build Mac)

```
cd web-crypto-tools
git pull
mac/tools/make-release.sh
```

This:

1. downloads age and age-plugin-se and refuses them unless they match the SHA-256 in
   `mac/pins.json`;
2. builds the app, signs it (ad hoc, sandboxed), and runs its two built-in checks: the
   self-check (signature, age and age-plugin-se versions) and a save-and-load through the
   Secure Enclave;
3. fills `mac/dist/`:

```
mac/dist/
  AgeManager-0.1.0.zip          the app
  AgeManager-0.1.0.zip.sha256   its SHA-256
  install.sh                    the installer
  INSTALL.md                    this file
```

### Touch ID or password

Each build fixes how saved keys unlock (Settings → Keys → Save for …):

| Build | Saved keys unlock with |
| --- | --- |
| `mac/tools/make-release.sh` | Touch ID (`any-biometry`) |
| `mac/tools/make-app.sh` (development: builds and installs on the build Mac) | the Mac's password (`passcode`), which works without Touch ID, as on a virtual Mac |

To choose another, set `AGE_MANAGER_SEAL_ACCESS` to `any-biometry`, `any-biometry-or-passcode`
or `passcode`, for example `AGE_MANAGER_SEAL_ACCESS=any-biometry-or-passcode
mac/tools/make-release.sh`. The setting is written into the app's Info.plist, which the code
signature seals, so it can't be changed afterwards. The self-check line that the build and the
installer print ends with it.

## 2. Install (on the target Mac)

Open `mac/dist/` on the target Mac (for example through a shared folder) and run:

```
"/path/to/mac/dist/install.sh"
```

With no argument it installs the newest `AgeManager-*.zip` beside it. To install a particular
version, name it: `install.sh /path/to/AgeManager-0.1.0.zip`.

The installer:

1. checks the zip against its `.sha256` file;
2. unpacks the app into a temporary folder, checks its code signature, and runs its self-check;
3. quits a running Age Manager, replaces `~/Applications/Age Manager.app`, registers the Finder
   actions, and starts it.

It stops at the first check that fails, and nothing is installed.

## 3. First run

- The lock appears in the menu bar. Settings opens if there are no keys yet.
- **Keys → Add Key…**: the identifier and secret from your recovery kit. Compare the
  fingerprint with the kit.
- **Keys → Save for Touch ID…** (optional): unlock with Touch ID instead of the secret, on this
  Mac only.
- In Finder, right-click files: **🔒 Encrypt with Age Manager**, and for `.age` files **🔓 Decrypt
  with Age Manager** and **🔐 Verify with Age Manager**. The first time in a folder, the app asks
  for permission to write there. If the items are missing, turn them on in System Settings →
  Keyboard → Keyboard Shortcuts → Services → Files and Folders.

## Updating

On the build Mac, `git pull` and run `mac/tools/make-release.sh` again. On the target Mac, run
`dist/install.sh` again. Keys, folder permissions and saved keys are kept: they live in the app's
container (`~/Library/Containers/dev.wct.agemanager`), not in the app.

A new version number comes from `CFBundleShortVersionString` in `mac/App/Info.plist`. Rebuilding
the same version replaces that version's zip.

## Notes

- **How the files get to the target Mac matters.** A shared folder, a network volume or a USB
  drive work as they are. AirDrop, Messages, email or a browser mark the files as downloaded,
  and Gatekeeper then blocks the app because it is signed ad hoc rather than by a registered
  Apple developer. If that happens, allow it once in System Settings → Privacy & Security →
  "Open Anyway". The installer's checks still run first.
- **Changing the setting** applies to the next seal key. Keys already saved keep the setting
  they were saved with (Settings → General says so) until you choose **Remove All Saved Keys…**
  and save them again.
- **Saved keys belong to one Mac.** Each is sealed to that Mac's Secure Enclave. On another Mac,
  save the key again. Keys added from their secrets work on any Mac.
- **Uninstalling:** quit Age Manager, delete `~/Applications/Age Manager.app`, and run
  `/System/Library/CoreServices/pbs -update` to remove the Finder actions. To remove the stored
  keys, folder permissions and saved keys too, delete
  `~/Library/Containers/dev.wct.agemanager`.

How the app works, and why it is built this way, is in [DESIGN.md](DESIGN.md).
