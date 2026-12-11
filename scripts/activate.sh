#!/bin/sh
# Put a new Karambit build in place. This is the ONE implementation of activation.
# It is called by:
#   - install.sh (the source build), from the checkout
#   - the release installer (scripts/karambit-install.sh), from a copy in the release
#     tarball, after the installer has verified the tarball
#
# Usage: activate.sh --cli FILE --helper FILE [--app DIR] --bin-dir DIR --app-dir DIR
#   --cli FILE      the new karambit binary
#   --helper FILE   the new karambit-se-helper binary
#   --app DIR       the new Karambit.app (no --app = CLI-only install)
#   --bin-dir DIR   where karambit and karambit-se-helper are installed
#   --app-dir DIR   where Karambit.app is installed
#
# Pin ordering (threat model, "Required owner install ordering"): while the OLD
# trusted daemon/helper pair is still installed, it authenticates you (Touch ID)
# and stages the NEW pair's pins. Only then are the binaries replaced. Replacing
# first would leave no trusted helper to approve the new one.
# Run from a plain terminal (not an agent): pin and daemon stop are human-only.
# This script never uses sudo and never edits shell files.
#
# The option names (--cli --helper --app --bin-dir --app-dir) are an interface. An installer
# that is built into an older `karambit` calls the activate.sh of a NEWER tarball. Do not
# rename or remove an option.
set -eu

# System tools are called by absolute path, so a changed PATH cannot swap them. PATH itself
# is not changed: the PATH note at the end reads the real PATH of the user.

usage() {
  cat <<'EOF'
Usage: activate.sh --cli FILE --helper FILE [--app DIR] --bin-dir DIR --app-dir DIR
EOF
}

CLI=""
HELPER=""
APP=""
BIN=""
APPS=""
while [ $# -gt 0 ]; do
  case "$1" in
    --cli|--helper|--app|--bin-dir|--app-dir)
      if [ $# -lt 2 ] || [ -z "$2" ]; then
        echo "activate.sh: $1 needs a value" >&2
        usage >&2
        exit 2
      fi
      case "$1" in
        --cli) CLI="$2" ;;
        --helper) HELPER="$2" ;;
        --app) APP="$2" ;;
        --bin-dir) BIN="$2" ;;
        --app-dir) APPS="$2" ;;
      esac
      shift 2
      ;;
    -h|--help) usage; exit 0 ;;
    *) echo "activate.sh: unknown argument: $1" >&2; usage >&2; exit 2 ;;
  esac
done
missing_option() {
  echo "activate.sh: missing required option: $1" >&2
  usage >&2
  exit 2
}
if [ -z "$CLI" ]; then missing_option --cli; fi
if [ -z "$HELPER" ]; then missing_option --helper; fi
if [ -z "$BIN" ]; then missing_option --bin-dir; fi
if [ -z "$APPS" ]; then missing_option --app-dir; fi

# --- Checks. Nothing is written before they all pass. ---
NEW_CLI="$CLI"
NEW_HELPER="$HELPER"
if [ ! -f "$NEW_CLI" ] || [ -L "$NEW_CLI" ]; then echo "activate.sh: --cli is not a regular file (or it is a symlink): $NEW_CLI" >&2; exit 1; fi
if [ ! -f "$NEW_HELPER" ] || [ -L "$NEW_HELPER" ]; then echo "activate.sh: --helper is not a regular file (or it is a symlink): $NEW_HELPER" >&2; exit 1; fi
if [ -n "$APP" ]; then
  # "rm -rf $APPS/Karambit.app" and "cp -R $APP $APPS/" are right only for this name.
  # BSD cp -R with a trailing slash would copy the contents, so one slash is removed.
  APP="${APP%/}"
  if [ ! -d "$APP" ] || [ -L "$APP" ]; then echo "activate.sh: --app is not a directory (or it is a symlink): $APP" >&2; exit 1; fi
  case "$APP" in
    Karambit.app|*/Karambit.app) ;;
    *) echo "activate.sh: --app must be a directory named Karambit.app: $APP" >&2; exit 1 ;;
  esac
fi

if [ -z "$APP" ] && { [ -e "$APPS/Karambit.app" ] || [ -L "$APPS/Karambit.app" ]; }; then
  echo "activate.sh: a CLI-only install does not update the app. The installed app at $APPS/Karambit.app would stay on the old build while the CLI, the daemon and the helper change." >&2
  echo "  fix: run the full install, or remove the app first: $APPS/Karambit.app" >&2
  echo "Nothing was changed." >&2
  exit 1
fi

# --- Activation ---
KEYS_DIR="${KARAMBIT_DIR:-$HOME/.local/share/karambit}/keys"
PINS_STAGED=0
if [ -n "$APP" ]; then /bin/mkdir -p "$BIN" "$APPS"; else /bin/mkdir -p "$BIN"; fi

if [ -x "$BIN/karambit" ] && [ -d "$KEYS_DIR" ]; then
  echo "==> staging pins with the installed (trusted) pair — Touch ID"
  if /usr/bin/cmp -s "$NEW_CLI" "$BIN/karambit" && /usr/bin/cmp -s "$NEW_HELPER" "$BIN/karambit-se-helper"; then
    echo "    binaries unchanged; nothing to stage"
  elif ! "$BIN/karambit" helper pin --stage-daemon "$NEW_CLI" --stage-helper "$NEW_HELPER"; then
    echo "pin staging failed; NOT replacing binaries (your install is unchanged)." >&2
    exit 1
  else
    PINS_STAGED=1
  fi
fi

/usr/bin/install -m 0755 "$NEW_CLI" "$BIN/karambit"
/usr/bin/install -m 0755 "$NEW_HELPER" "$BIN/karambit-se-helper"
if [ -n "$APP" ]; then
  /bin/rm -rf "$APPS/Karambit.app"
  /bin/cp -R "$APP" "$APPS/"
fi

# Restart the lease daemon on the new binary (ends active leases). Fresh vaults
# (no keys yet) get their first pins from `karambit init`.
"$BIN/karambit" daemon stop >/dev/null 2>&1 || true

echo
if [ -n "$APP" ]; then
  echo "installed: $BIN/karambit, $BIN/karambit-se-helper, $APPS/Karambit.app"
else
  echo "installed: $BIN/karambit, $BIN/karambit-se-helper"
fi

# Tell the user when the bin directory is not on PATH. Shell files are never edited.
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
"$BIN/karambit" status | /usr/bin/head -20 || true

# Next step. The old binaries stay on the trusted list until the new pins are approved.
if [ "$PINS_STAGED" = 1 ]; then
  echo
  echo "Next: the old binaries stay on the trusted list until you run 'karambit helper pin' (Touch ID)."
  echo "Run it from a plain terminal, not from an agent."
elif [ ! -d "$KEYS_DIR" ]; then
  echo
  echo "Next: karambit init --paper"
fi
