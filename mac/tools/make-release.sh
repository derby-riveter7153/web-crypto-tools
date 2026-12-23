#!/bin/bash
# Builds Age Manager for installing on another Mac, which needs no developer tools:
#   mac/dist/AgeManager-VERSION.zip and mac/dist/AgeManager-VERSION.zip.sha256
# dist/ also gets install.sh (tools/install-release.sh) and INSTALL.md, so the other Mac needs only
# that folder: it runs dist/install.sh (it checks the SHA-256 and the signature). See INSTALL.md.
set -euo pipefail
here=$(cd "$(dirname "$0")/.." && pwd)
version=$(plutil -extract CFBundleShortVersionString raw -o - "$here/App/Info.plist")
dist="$here/dist"
stage="$dist/stage-$version"
zip="$dist/AgeManager-$version.zip"
rm -rf "$stage" "$zip" "$zip.sha256"
mkdir -p "$stage"
# Releases save keys for Touch ID unless told otherwise.
AGE_MANAGER_APP="$stage/Age Manager.app" AGE_MANAGER_NO_REGISTER=1 \
  AGE_MANAGER_SEAL_ACCESS=${AGE_MANAGER_SEAL_ACCESS:-any-biometry} "$here/tools/make-app.sh"
# The checks a release must pass: the launch self-check and the saved-key test, inside the app.
"$stage/Age Manager.app/Contents/MacOS/AgeManager" --self-check
"$stage/Age Manager.app/Contents/MacOS/AgeManager" --se-test
ditto -c -k --keepParent "$stage/Age Manager.app" "$zip"
rm -rf "$stage"
(cd "$dist" && shasum -a 256 "$(basename "$zip")" > "$(basename "$zip").sha256")
cp "$here/tools/install-release.sh" "$dist/install.sh"
cp "$here/INSTALL.md" "$dist/INSTALL.md"
chmod +x "$dist/install.sh"
cat "$zip.sha256"
echo "release: $zip"
