#!/bin/bash
# Downloads age and age-plugin-se (mac/pins.json) into DIR (default mac/.build/pinned). Each
# download is checked against its pinned SHA-256 before anything is extracted, and each extracted
# binary is checked again before it is used.
# Prints DIR/age, the folder holding age, age-keygen, age-plugin-se and their licenses.
# Refuses on any mismatch.
set -euo pipefail
here=$(cd "$(dirname "$0")/.." && pwd)
pins="$here/pins.json"
dir=${1:-$here/.build/pinned}
pin() { plutil -extract "$1" raw -o - "$pins"; }
sha() { shasum -a 256 "$1" | cut -c1-64; }

# fetch URL SHA256 FILE: downloads URL to FILE unless FILE already has the pinned hash.
fetch() {
  local url=$1 want=$2 file=$3
  if [ -f "$file" ] && [ "$(sha "$file")" = "$want" ]; then return; fi
  rm -f "$file"
  curl -sSfL -o "$file.part" "$url"
  local got; got=$(sha "$file.part")
  if [ "$got" != "$want" ]; then
    rm -f "$file.part"
    echo "fetch-pinned: $url has SHA-256 $got, pinned $want: refused" >&2
    exit 1
  fi
  mv "$file.part" "$file"
}

# check FILE SHA256: an extracted file must match its pin, or the whole folder is removed.
check() {
  local got; got=$(sha "$1")
  if [ "$got" != "$2" ]; then
    rm -rf "$dir/age"
    echo "fetch-pinned: $1 has SHA-256 $got, pinned $2: refused" >&2
    exit 1
  fi
}

mkdir -p "$dir"
age_url=$(pin age.url)
age_archive="$dir/$(basename "$age_url")"
fetch "$age_url" "$(pin age.archive_sha256)" "$age_archive"

se_url=$(pin age_plugin_se.url)
se_archive="$dir/$(basename "$se_url")"
fetch "$se_url" "$(pin age_plugin_se.archive_sha256)" "$se_archive"
se_license="$dir/age-plugin-se-$(pin age_plugin_se.version)-LICENSE.txt"
fetch "$(pin age_plugin_se.license_url)" "$(pin age_plugin_se.license_sha256)" "$se_license"

rm -rf "$dir/age"
tar -xzf "$age_archive" -C "$dir" age/age age/age-keygen age/LICENSE
check "$dir/age/age" "$(pin age.age_sha256)"
check "$dir/age/age-keygen" "$(pin age.age_keygen_sha256)"
unzip -q "$se_archive" age-plugin-se -d "$dir/age"
check "$dir/age/age-plugin-se" "$(pin age_plugin_se.binary_sha256)"
cp "$se_license" "$dir/age/LICENSE-age-plugin-se"
echo "$dir/age"
