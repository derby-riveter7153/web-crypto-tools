#!/bin/bash
# Builds SpikeBar.app into ~/Applications with the pinned age bundled, signed ad hoc with the
# sandbox. Usage: make-spike.sh AGE_DIR   (AGE_DIR: the output of ../tools/fetch-pinned.sh)
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
age_dir=$1
build=${SPIKE_BUILD:-$TMPDIR/spikebar-build}
app="$HOME/Applications/SpikeBar.app"

# Only the pinned release binaries (mac/pins.json; tools/fetch-pinned.sh fetches and checks them).
pins="$here/../pins.json"
for b in age age-keygen; do
  want=$(plutil -extract "age.$(echo $b | tr - _)_sha256" raw -o - "$pins")
  got=$(shasum -a 256 "$age_dir/$b" | cut -c1-64)
  [ "$got" = "$want" ] || { echo "$age_dir/$b has SHA-256 $got, pinned $want: refused" >&2; exit 1; }
done

swift build -c release --package-path "$here" --scratch-path "$build"
rm -rf "$app"
mkdir -p "$app/Contents/MacOS"
cp "$here/Info.plist" "$app/Contents/Info.plist"
cp "$build/release/SpikeBar" "$app/Contents/MacOS/SpikeBar"
cp "$age_dir/age" "$age_dir/age-keygen" "$app/Contents/MacOS/"
for b in age age-keygen; do
  codesign --force --sign - --options runtime --entitlements "$here/helper.entitlements" "$app/Contents/MacOS/$b"
done
codesign --force --sign - --options runtime --entitlements "$here/app.entitlements" "$app"
codesign --verify --strict --verbose=1 "$app"
/System/Library/Frameworks/CoreServices.framework/Frameworks/LaunchServices.framework/Support/lsregister -f "$app"
/System/Library/CoreServices/pbs -update
echo "built $app"
