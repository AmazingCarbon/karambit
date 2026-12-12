#!/usr/bin/env bash
# Build everything and install:
#   ~/.local/bin/karambit, ~/.local/bin/karambit-se-helper   (CLI)
#   ~/Applications/Karambit.app                            (GUI, helper bundled inside)
#
# Usage: ./install.sh [--check] [--cli-only] | -h | --help
#   (no flag)   preflight, then build and install the CLI, the helper and the app
#   --check     preflight only: check the tools, build and write nothing
#   --cli-only  install the helper and the CLI only; no app, no Node (refused when
#               an app is already installed, see the preflight)
# The preflight runs before any build step and lists every problem with its fix.
#
# Pin ordering (threat model, "Required owner install ordering"): while the OLD
# trusted daemon/helper pair is still installed, it authenticates you (Touch ID)
# and stages the NEW pair's pins. Only then are the binaries replaced. Replacing
# first would leave no trusted helper to approve the new one.
# Run from a plain terminal (not an agent): pin and daemon stop are human-only.
set -euo pipefail
cd "$(dirname "$0")"

usage() {
  cat <<'EOF'
Usage: ./install.sh [--check] [--cli-only]
       ./install.sh -h | --help

Build Karambit and install it.

  (no flag)   check the tools, then build and install the CLI, the helper and the app
  --check     check the tools only; build and install nothing
  --cli-only  build and install the CLI and the helper only; no app, no Node.
              Refused when the app is already installed: the app would stay on the old build.
  -h, --help  print this text

Install paths: KARAMBIT_BIN_DIR (default ~/.local/bin), KARAMBIT_APP_DIR (default ~/Applications).
EOF
}

CHECK=0
CLI_ONLY=0
for arg in "$@"; do
  case "$arg" in
    --check) CHECK=1 ;;
    --cli-only) CLI_ONLY=1 ;;
    -h|--help) usage; exit 0 ;;
    *) echo "install.sh: unknown argument: $arg" >&2; usage >&2; exit 2 ;;
  esac
done

BIN="${KARAMBIT_BIN_DIR:-$HOME/.local/bin}"
APPS="${KARAMBIT_APP_DIR:-$HOME/Applications}"

# --- Preflight: check the tools before any build step. It builds and writes nothing. ---
# Every problem is collected, then printed with its fix; any problem ends the script (exit 1).
PROBLEMS=""
NPROBLEMS=0
FOUND=""
RUSTUP_INSTALL="curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh   (see https://rustup.rs)"
problem() {  # problem MESSAGE FIX
  NPROBLEMS=$((NPROBLEMS + 1))
  PROBLEMS="${PROBLEMS}preflight: $1"$'\n'"  fix: $2"$'\n'
}

# ver_ge A B: true when version A >= version B. Numeric compare of major.minor.patch;
# a missing part is 0, a suffix such as -nightly or -beta.2 is ignored.
ver_ge() {
  local a b i x y
  IFS=. read -r -a a <<<"${1%%[!0-9.]*}"
  IFS=. read -r -a b <<<"${2%%[!0-9.]*}"
  for i in 0 1 2; do
    x="${a[$i]:-0}"
    y="${b[$i]:-0}"
    if [ "$((10#$x))" -gt "$((10#$y))" ]; then return 0; fi
    if [ "$((10#$x))" -lt "$((10#$y))" ]; then return 1; fi
  done
  return 0
}

# The minimum Rust version is read from the manifests (the highest rust-version wins).
MANIFESTS="crates/core/Cargo.toml crates/cli/Cargo.toml"
if [ "$CLI_ONLY" = 0 ]; then MANIFESTS="$MANIFESTS app/src-tauri/Cargo.toml"; fi
MIN_RUST=""
for m in $MANIFESTS; do
  [ -f "$m" ] || continue
  v="$(sed -n 's/^rust-version[[:space:]]*=[[:space:]]*"\([0-9][0-9.]*\)".*/\1/p' "$m" | head -1)"
  if [ -n "$v" ] && { [ -z "$MIN_RUST" ] || ver_ge "$v" "$MIN_RUST"; }; then MIN_RUST="$v"; fi
done

check_rust_tool() {  # check_rust_tool cargo|rustc
  local t="$1" out v
  if ! command -v "$t" >/dev/null 2>&1; then
    problem "$t not found" "$RUSTUP_INSTALL"
  elif ! out="$("$t" --version 2>/dev/null)"; then
    problem "$t is installed but does not run" "rustup default stable"
  else
    v="$(printf '%s\n' "$out" | awk '{print $2; exit}')"
    if [ -n "$MIN_RUST" ] && ! ver_ge "$v" "$MIN_RUST"; then
      problem "$t ${v:-unknown} is older than the minimum Rust version $MIN_RUST" "rustup update stable"
    else
      FOUND="${FOUND}  $t $v"$'\n'
    fi
  fi
}
check_rust_tool cargo
check_rust_tool rustc

# On a Mac without the command line tools, /usr/bin/swift is a stub that opens an install
# dialog. So ask xcode-select first and call swift only when the tools are there.
if ! xcode-select -p >/dev/null 2>&1; then
  problem "the Xcode command line tools are not installed (swift)" "xcode-select --install"
elif ! SWIFT_OUT="$(swift --version 2>&1)"; then
  problem "swift is installed but does not run" "xcode-select --install"
else
  FOUND="${FOUND}  swift ${SWIFT_OUT%%$'\n'*}"$'\n'
fi

if command -v codesign >/dev/null 2>&1; then
  FOUND="${FOUND}  codesign"$'\n'
else
  problem "codesign not found" "codesign is part of macOS (/usr/bin/codesign): put /usr/bin on your PATH"
fi

if [ "$CLI_ONLY" = 0 ]; then
  for t in node npm; do
    if ! command -v "$t" >/dev/null 2>&1; then
      problem "$t not found (needed for the app)" "brew install node   (or see https://nodejs.org); or use ./install.sh --cli-only"
    elif ! out="$("$t" --version 2>/dev/null)"; then
      problem "$t is installed but does not run" "brew install node   (or see https://nodejs.org)"
    else
      FOUND="${FOUND}  $t $out"$'\n'
    fi
  done
elif [ -e "$APPS/Karambit.app" ] || [ -L "$APPS/Karambit.app" ]; then
  problem "--cli-only does not build or update the app. The installed app at $APPS/Karambit.app would stay on the old build while the CLI, the daemon and the helper change." \
    "run ./install.sh (full install), or remove the app first: $APPS/Karambit.app"
fi

if [ "$NPROBLEMS" -gt 0 ]; then
  printf '%s' "$PROBLEMS" >&2
  echo "preflight failed: $NPROBLEMS problem(s). Nothing was built or changed." >&2
  exit 1
fi
echo "==> preflight ok"
printf '%s' "$FOUND"
if [ -n "$MIN_RUST" ]; then
  echo "  minimum Rust version: $MIN_RUST (read from the Cargo.toml files)"
else
  echo "  minimum Rust version: none declared in the Cargo.toml files"
fi
if [ "$CHECK" = 1 ]; then exit 0; fi

TRIPLE="$(rustc -vV | awk '/^host/{print $2}')"
TARGET="${CARGO_TARGET_DIR:-$PWD/target}"

# Hardened runtime (ad-hoc, no Apple account): the kernel refuses a same-user debugger
# attach and dyld ignores DYLD_* for these binaries. Signing changes the bytes, so it must
# happen before the pins are staged, and the helper is signed once, before the app copies it,
# so ~/.local/bin and the app bundle carry the same pinned helper.
# A signature is new bytes each time, so an already hardened binary is left as it is (an
# unchanged rebuild then needs no new pin and no Touch ID).
sign() {
  for f in "$@"; do
    if codesign -dv "$f" 2>&1 | grep -q 'flags=.*runtime' && codesign --verify --strict "$f" 2>/dev/null; then continue; fi
    codesign --force --sign - --options runtime "$f"
  done
}

echo "==> se-helper (Swift)"
(cd se-helper && swift build -c release)
HELPER="se-helper/.build/release/karambit-se-helper"
sign "$HELPER"
mkdir -p app/src-tauri/binaries  # gitignored; absent in fresh worktrees
cp "$HELPER" "app/src-tauri/binaries/karambit-se-helper-$TRIPLE"

echo "==> karambit CLI (Rust)"
cargo build --release -p karambit-cli
sign "$TARGET/release/karambit"

if [ "$CLI_ONLY" = 0 ]; then  # the app block is skipped by --cli-only
echo "==> Karambit.app (Tauri)"
(cd app && npm ci --no-fund --no-audit && npm run build)
APP="$TARGET/release/bundle/macos/Karambit.app"
# The bundle is copied fresh by every build: sign the GUI, then seal the bundle. The bundle
# seal does not re-sign the nested helper, whose pinned bytes must not change.
codesign --force --sign - --options runtime "$APP/Contents/MacOS/karambit-gui"
codesign --force --sign - --options runtime "$APP"
cmp -s "$HELPER" "$APP/Contents/MacOS/karambit-se-helper" || { echo "bundled helper differs from the signed helper; NOT installing" >&2; exit 1; }
codesign --verify --deep --strict "$APP"
fi

NEW_CLI="$TARGET/release/karambit"
NEW_HELPER="$PWD/$HELPER"
if [ "$CLI_ONLY" = 0 ]; then mkdir -p "$BIN" "$APPS"; else mkdir -p "$BIN"; fi

if [ -x "$BIN/karambit" ] && [ -d "${KARAMBIT_DIR:-$HOME/.local/share/karambit}/keys" ]; then
  echo "==> staging pins with the installed (trusted) pair — Touch ID"
  if cmp -s "$NEW_CLI" "$BIN/karambit" && cmp -s "$NEW_HELPER" "$BIN/karambit-se-helper"; then
    echo "    binaries unchanged; nothing to stage"
  elif ! "$BIN/karambit" helper pin --stage-daemon "$NEW_CLI" --stage-helper "$NEW_HELPER"; then
    echo "pin staging failed; NOT replacing binaries (your install is unchanged)." >&2
    exit 1
  fi
fi

install -m 0755 "$NEW_CLI" "$BIN/karambit"
install -m 0755 "$NEW_HELPER" "$BIN/karambit-se-helper"
if [ "$CLI_ONLY" = 0 ]; then
  rm -rf "$APPS/Karambit.app"
  cp -R "$APP" "$APPS/"
fi

# Restart the lease daemon on the new binary (ends active leases). Fresh vaults
# (no keys yet) get their first pins from `karambit init`.
"$BIN/karambit" daemon stop >/dev/null 2>&1 || true

echo
if [ "$CLI_ONLY" = 0 ]; then
  echo "installed: $BIN/karambit, $BIN/karambit-se-helper, $APPS/Karambit.app"
else
  echo "installed: $BIN/karambit, $BIN/karambit-se-helper"
fi

# Tell the user when the bin directory is not on PATH. Shell files are never edited.
# The note comes before `status`: that line can end the script under pipefail.
BIN_DIR="${BIN%/}"
case ":$PATH:" in
  *":$BIN_DIR:"*|*":$BIN_DIR/:"*) ;;
  *)
    BIN_SHOW="$BIN_DIR"
    # shellcheck disable=SC2016  # the literal $HOME is printed on purpose
    if [ "$BIN_DIR" = "$HOME/.local/bin" ]; then BIN_SHOW='$HOME/.local/bin'; fi
    echo
    echo "note: $BIN_SHOW is not on your PATH, so the shell will not find 'karambit' yet."
    echo "Add this line to ~/.zshrc, then open a new terminal:"
    echo "  export PATH=\"$BIN_SHOW:\$PATH\""
    echo "Or run the next command with the full path:"
    echo "  \"$BIN_SHOW/karambit\" init --paper"
    echo
    ;;
esac
"$BIN/karambit" status | head -20
