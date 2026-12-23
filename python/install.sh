#!/bin/sh
# Install or update wct for this user, no sudo:
#   - a private Python environment at ~/.local/share/wct (PyNaCl and its dependencies from
#     requirements.txt, every file hash-checked; wct itself built from this folder, nothing
#     downloaded for it),
#   - the command ~/.local/bin/wct (a link into that environment),
#   - optionally, ~/.local/bin on PATH in the zsh and bash profiles,
#   - optionally, age and rclone in ~/.local/bin (wct install-age, wct install-rclone).
# Run it again to update; --uninstall removes all but age and rclone.
set -eu

usage() {
  cat <<'EOF'
usage: install.sh [options]
  --python PY      the Python to use (default: python3; 3.9 or later)
  --profile        add ~/.local/bin to PATH in ~/.zshrc, ~/.bashrc and bash's login file
                   (~/.bash_profile, ~/.bash_login or ~/.profile); without this or
                   --no-profile, asks
  --no-profile     leave the shell profiles alone
  --tools          install or update age and rclone in ~/.local/bin; without this or
                   --no-tools, asks
  --no-tools       don't
  --yes            answer yes to every question
  --uninstall      remove the environment, the wct link and the profile lines
EOF
}

PY=python3
PROFILE=ask
TOOLS=ask
YES=no
UNINSTALL=no
while [ $# -gt 0 ]; do
  case "$1" in
    --python) [ $# -ge 2 ] || { usage >&2; exit 2; }; PY=$2; shift ;;
    --profile) PROFILE=yes ;;
    --no-profile) PROFILE=no ;;
    --tools) TOOLS=yes ;;
    --no-tools) TOOLS=no ;;
    --yes|-y) YES=yes ;;
    --uninstall) UNINSTALL=yes ;;
    -h|--help) usage; exit 0 ;;
    *) echo "install.sh: unknown option $1" >&2; usage >&2; exit 2 ;;
  esac
  shift
done

SRC=$(cd "$(dirname "$0")" && pwd)
DEST=$HOME/.local/share/wct
BIN=$HOME/.local/bin
LINK=$BIN/wct
BEGIN='# >>> wct >>>'
END='# <<< wct <<<'

say() { printf '%s\n' "$*"; }
die() { printf 'install.sh: %s\n' "$*" >&2; exit 1; }

# ask QUESTION DEFAULT(yes|no): yes with --yes; the default without a terminal
ask() {
  [ "$YES" = yes ] && return 0
  if [ ! -t 0 ]; then [ "$2" = yes ]; return; fi
  if [ "$2" = yes ]; then hint='[Y/n]'; else hint='[y/N]'; fi
  printf '%s %s ' "$1" "$hint"
  read -r a || a=
  case "$a" in
    [Yy]*) return 0 ;;
    [Nn]*) return 1 ;;
    *) [ "$2" = yes ] ;;
  esac
}

# zsh reads ~/.zshrc. bash reads ~/.bashrc when started as a plain interactive shell, and
# at login (as macOS Terminal starts it) the first of ~/.bash_profile, ~/.bash_login and
# ~/.profile that exists; ~/.profile is made if none does. The lines are POSIX sh, so they
# are fine in ~/.profile, which other shells read too.
profiles() {
  printf '%s\n' "$HOME/.zshrc" "$HOME/.bashrc"
  for f in "$HOME/.bash_profile" "$HOME/.bash_login" "$HOME/.profile"; do
    if [ -f "$f" ] || [ "$f" = "$HOME/.profile" ]; then printf '%s\n' "$f"; return 0; fi
  done
}

# Remove our block from a file, keeping the file itself (and any link to it) in place.
remove_block() {
  [ -f "$1" ] && grep -qF "$BEGIN" "$1" || return 0
  grep -qF "$END" "$1" || die "$1 has a '$BEGIN' line but no '$END' line: fix it by hand"
  tmp=$(mktemp)
  sed "/^$BEGIN/,/^$END/d" "$1" >"$tmp"
  cat "$tmp" >"$1"
  rm -f "$tmp"
}

add_block() {
  remove_block "$1"
  # ~/.local/bin goes first, and only once however often the file is read
  cat >>"$1" <<'EOF'
# >>> wct >>> added by web-crypto-tools python/install.sh; install.sh --uninstall removes it
case ":$PATH:" in *":$HOME/.local/bin:"*) ;; *) PATH="$HOME/.local/bin:$PATH"; export PATH ;; esac
# <<< wct <<<
EOF
}

if [ "$UNINSTALL" = yes ]; then
  if [ -L "$LINK" ]; then
    case "$(readlink "$LINK")" in "$DEST"/*) rm -f "$LINK"; say "removed $LINK" ;; esac
  fi
  [ -d "$DEST" ] && rm -rf "$DEST" && say "removed $DEST"
  profiles | while IFS= read -r f; do
    if [ -f "$f" ] && grep -qF "$BEGIN" "$f"; then remove_block "$f"; say "removed the wct lines from $f"; fi
  done
  say "age and rclone, if installed, are still in $BIN."
  exit 0
fi

[ -f "$SRC/pyproject.toml" ] && [ -f "$SRC/requirements.txt" ] || die "run this script from its folder in the repository (python/install.sh)"
command -v "$PY" >/dev/null 2>&1 || die "$PY not found (use --python)"
"$PY" -c 'import sys; sys.exit(sys.version_info < (3, 9))' 2>/dev/null \
  || die "$PY is $("$PY" -c 'import sys; print(sys.version.split()[0])' 2>/dev/null || echo '?'); wct needs Python 3.9 or later"
"$PY" -c 'import venv, ensurepip' 2>/dev/null \
  || die "$PY can't make environments (on Debian/Ubuntu: apt install python3-venv)"
# An earlier `pip install --user` of wct: its script is in ~/Library/Python/3.x/bin on macOS
# (and can come first on PATH), or is ~/.local/bin/wct itself on Linux. Offer to remove it.
if "$PY" -m pip --disable-pip-version-check show wct >/dev/null 2>&1; then
  say "There is a wct installed into $PY itself (an earlier pip install --user)."
  # without a terminal, only with --yes
  if { [ -t 0 ] || [ "$YES" = yes ]; } && ask "Remove it, so that $LINK is the only wct?" yes; then
    "$PY" -m pip --disable-pip-version-check uninstall -y -q wct || die "removing it failed"
    say "removed it"
  else
    say "Kept it. To remove it later: $PY -m pip uninstall wct"
  fi
fi
if [ -e "$LINK" ] && [ ! -L "$LINK" ]; then
  die "$LINK exists and isn't a link made by this script; move it away first (if it is the earlier wct above, run again with --yes to remove it)"
fi

# Build afresh each time, keeping the previous environment until the new one works.
# (Environments can't be moved after they are made: their scripts name their own path.)
mkdir -p "$(dirname "$DEST")" "$BIN"
if [ -d "$DEST.old" ]; then  # an earlier run was interrupted: keep whichever copy works
  if "$DEST/bin/wct" --help >/dev/null 2>&1; then rm -rf "$DEST.old"; else rm -rf "$DEST"; mv "$DEST.old" "$DEST"; fi
fi
[ -d "$DEST" ] && mv "$DEST" "$DEST.old"
restore() {
  rm -rf "$DEST"
  [ -d "$DEST.old" ] && mv "$DEST.old" "$DEST"
  die "$1; nothing was changed"
}
say "Making the environment in $DEST with $("$PY" -c 'import sys; print("Python", sys.version.split()[0])')"
"$PY" -m venv "$DEST" || restore "making the environment failed"
pip_() { "$DEST/bin/python" -m pip --disable-pip-version-check --no-input -q "$@"; }
say "Installing PyNaCl, cffi and pycparser (hash-checked against requirements.txt)"
pip_ install --require-hashes -r "$SRC/requirements.txt" || restore "installing the pinned packages failed"
say "Installing wct from $SRC"
pip_ install --no-deps --no-build-isolation "$SRC" || restore "installing wct failed"
"$DEST/bin/wct" --help >/dev/null 2>&1 || restore "the new wct doesn't run"
rm -rf "$DEST.old"
ln -sfn "$DEST/bin/wct" "$LINK"
say "Installed $LINK"

if [ "$PROFILE" = ask ]; then
  if ask "Add $BIN to PATH in your zsh and bash profiles?" no; then PROFILE=yes; else PROFILE=no; fi
fi
if [ "$PROFILE" = yes ]; then
  profiles | while IFS= read -r f; do add_block "$f"; say "updated $f"; done
fi

if [ "$TOOLS" = ask ]; then
  if ask "Install or update age and rclone in $BIN (pinned versions, hash-checked)?" no; then TOOLS=yes; else TOOLS=no; fi
fi
if [ "$TOOLS" = yes ]; then
  PATH="$BIN:$PATH" "$LINK" install-age  # the final message says what to do about PATH
  PATH="$BIN:$PATH" "$LINK" install-rclone
fi

case ":$PATH:" in
  *":$BIN:"*) say "Done: run wct --help" ;;
  *)
    if [ "$PROFILE" = yes ]; then
      say "Done. Open a new terminal (or run: export PATH=\"$BIN:\$PATH\"), then: wct --help"
    else
      say "Done. $BIN isn't on PATH: run $LINK --help, or add it to PATH (install.sh --profile)"
    fi
    ;;
esac
