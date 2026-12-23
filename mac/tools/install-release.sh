#!/bin/bash
# Installs a release built by tools/make-release.sh into ~/Applications. Needs only macOS itself.
# Usage: install-release.sh [AgeManager-VERSION.zip]   (with its .sha256 beside it)
# With no argument, installs the newest AgeManager-*.zip in the script's own folder: make-release.sh
# copies this script into dist/ as install.sh, so the other Mac can run dist/install.sh.
# Checks the zip's SHA-256 and the app's signature, replaces any installed copy (quitting it
# first), and registers the Finder actions. Keys, folders and saved keys are kept: they live in
# the app's container (~/Library/Containers/dev.wct.agemanager), not in the app.
set -euo pipefail
if [ $# -eq 0 ]; then
  here=$(cd "$(dirname "$0")" && pwd)
  latest=$(ls -t "$here"/AgeManager-*.zip 2>/dev/null | head -1 || true)
  [ -n "$latest" ] || { echo "install: no AgeManager-*.zip in $here" >&2; exit 1; }
  set -- "$latest"
fi
zip=$(cd "$(dirname "$1")" && pwd)/$(basename "$1")
echo "installing $zip"
sums="$zip.sha256"
[ -f "$sums" ] || { echo "install: $sums is missing" >&2; exit 1; }
want=$(cut -c1-64 "$sums")
got=$(shasum -a 256 "$zip" | cut -c1-64)
[ "$got" = "$want" ] || { echo "install: $zip has SHA-256 $got, expected $want: refused" >&2; exit 1; }

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
ditto -x -k "$zip" "$tmp"
new="$tmp/Age Manager.app"
codesign --verify --strict --deep "$new" || { echo "install: the app's signature doesn't hold: refused" >&2; exit 1; }
"$new/Contents/MacOS/AgeManager" --self-check

dest="$HOME/Applications/Age Manager.app"
mkdir -p "$HOME/Applications"
pkill -x AgeManager 2>/dev/null && sleep 1 || true
rm -rf "$dest"
ditto "$new" "$dest"
/System/Library/Frameworks/CoreServices.framework/Frameworks/LaunchServices.framework/Support/lsregister -f "$dest"
/System/Library/CoreServices/pbs -update
open "$dest"
echo "installed $dest"
