#!/bin/bash
# Builds "Age Manager.app" into ~/Applications (or $AGE_MANAGER_APP), with the pinned age,
# age-keygen and age-plugin-se bundled. Each helper is signed to inherit the app's sandbox, then
# the app is signed ad hoc with the sandbox and the hardened runtime. At launch the app checks its
# own signature, which seals every file in it (AgeManagerCore/SelfCheck.swift).
set -euo pipefail
here=$(cd "$(dirname "$0")/.." && pwd)
build=${AGE_MANAGER_BUILD:-$TMPDIR/agemanager-build}
app=${AGE_MANAGER_APP:-$HOME/Applications/Age Manager.app}
# Saved keys' access control (age-plugin-se --access-control). Development builds default to the
# Mac's password, which works on a Mac without Touch ID (such as a virtual one); make-release.sh
# sets any-biometry (Touch ID).
seal_access=${AGE_MANAGER_SEAL_ACCESS:-passcode}
case "$seal_access" in
  any-biometry|any-biometry-or-passcode|passcode) ;;
  *) echo "AGE_MANAGER_SEAL_ACCESS must be any-biometry, any-biometry-or-passcode or passcode" >&2; exit 1 ;;
esac
sha() { shasum -a 256 "$1" | cut -c1-64; }
pin() { plutil -extract "$1" raw -o - "$here/pins.json"; }

# Fetch and check age and age-plugin-se against mac/pins.json (refuses any mismatch), and check
# the extracted binaries again here, just before they go into the app.
tools=$("$here/tools/fetch-pinned.sh")
for f in "age age.age_sha256" "age-keygen age.age_keygen_sha256" "age-plugin-se age_plugin_se.binary_sha256"; do
  set -- $f
  [ "$(sha "$tools/$1")" = "$(pin "$2")" ] || { echo "$tools/$1 doesn't match its pin: refused" >&2; exit 1; }
done

swift build -c release --package-path "$here" --scratch-path "$build" --product AgeManager

# The icon: the 🔒 emoji, drawn now (tools/make-icon.swift).
swiftc -O "$here/tools/make-icon.swift" -o "$build/make-icon"
rm -rf "$build/AppIcon.iconset"
"$build/make-icon" "$build/AppIcon.iconset"
iconutil -c icns "$build/AppIcon.iconset" -o "$build/AppIcon.icns"

rm -rf "$app"
mkdir -p "$app/Contents/MacOS" "$app/Contents/Resources"
cp "$here/App/Info.plist" "$app/Contents/Info.plist"
plutil -replace AgeManagerSealAccess -string "$seal_access" "$app/Contents/Info.plist"
cp "$build/release/AgeManager" "$app/Contents/MacOS/AgeManager"
cp "$tools/age" "$tools/age-keygen" "$tools/age-plugin-se" "$app/Contents/MacOS/"
cp "$build/AppIcon.icns" "$app/Contents/Resources/AppIcon.icns"
cp "$tools/LICENSE" "$app/Contents/Resources/LICENSE-age.txt"
cp "$tools/LICENSE-age-plugin-se" "$app/Contents/Resources/LICENSE-age-plugin-se.txt"
cp "$here/Sources/CArgon2/LICENSE" "$app/Contents/Resources/LICENSE-argon2.txt"
cp "$here/pins.json" "$app/Contents/Resources/pins.json"
for b in age age-keygen age-plugin-se; do
  codesign --force --sign - --options runtime --entitlements "$here/App/helper.entitlements" "$app/Contents/MacOS/$b"
done
codesign --force --sign - --options runtime --entitlements "$here/App/app.entitlements" "$app"
codesign --verify --strict --deep --verbose=1 "$app"
# Register the Finder actions, unless this is a build for another Mac (tools/make-release.sh).
if [ -z "${AGE_MANAGER_NO_REGISTER:-}" ]; then
  /System/Library/Frameworks/CoreServices.framework/Frameworks/LaunchServices.framework/Support/lsregister -f "$app"
  /System/Library/CoreServices/pbs -update
fi
echo "built $app (saved keys: $seal_access)"
