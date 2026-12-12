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
# Environment: the release installer sets KARAMBIT_INSTALL_VERIFIED to a short text that
# says which checks it did. This script shows the text in the final block. An older script
# ignores the variable. The source build (install.sh) does not set it.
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

# Mirrors Paths::initialized in crates/core/src/store.rs.
# Keep this check in both standalone installer scripts.
vault_initialized() {
  [ -e "$1/keys/bio.key" ] && [ -e "$1/keys/open.key" ]
}

# Status can pin the pair before init.
has_trust_state() {
  [ -e "$1/keys/helper.sha256" ] || [ -e "$1/keys/daemon.sha256" ] || vault_initialized "$1"
}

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
KDIR="${KARAMBIT_DIR:-$HOME/.local/share/karambit}"
PINS_STAGED=0
HAD_PINS_OR_VAULT=0
if has_trust_state "$KDIR"; then HAD_PINS_OR_VAULT=1; fi
# An installed karambit that can stage the new pins. Without one, nothing here has approved
# the new build for a vault that already exists (for example after --uninstall).
HAD_CLI=0
if [ -x "$BIN/karambit" ]; then HAD_CLI=1; fi
CHECK_BEFORE_APP=0
HAD_BIN_DIR=0
if [ -d "$BIN" ]; then HAD_BIN_DIR=1; fi
if [ "$HAD_CLI" = 0 ] && [ "$HAD_PINS_OR_VAULT" = 1 ]; then
  CHECK_BEFORE_APP=1
  # Rollback can remove only files that this run creates.
  for FILE in "$BIN/karambit" "$BIN/karambit-se-helper"; do
    if [ -e "$FILE" ] || [ -L "$FILE" ]; then
      echo "activate.sh: $FILE already exists. Nothing was installed." >&2
      exit 1
    fi
  done
fi
if [ -n "$APP" ] && [ "$CHECK_BEFORE_APP" = 0 ]; then
  /bin/mkdir -p "$BIN" "$APPS"
else
  /bin/mkdir -p "$BIN"
fi

if [ "$HAD_CLI" = 1 ] && [ "$HAD_PINS_OR_VAULT" = 1 ]; then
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
install_app() {
  if [ -n "$APP" ]; then
    /bin/rm -rf "$APPS/Karambit.app"
    /bin/cp -R "$APP" "$APPS/"
  fi
}

if [ "$CHECK_BEFORE_APP" = 0 ]; then install_app; fi

# Restart the lease daemon on the new binary. This ends active leases.
"$BIN/karambit" daemon stop >/dev/null 2>&1 || true

# Check that the new CLI runs. Limit the output that the check can print.
echo
echo "Check: karambit status"
ST_RC=0
ST_OUT="$("$BIN/karambit" status 2>&1 </dev/null)" || ST_RC=$?
if [ -n "$ST_OUT" ]; then printf '%s\n' "$ST_OUT" | /usr/bin/head -20 | /usr/bin/sed 's/^/  /'; fi

TRUST_NOTE=0
if [ "$CHECK_BEFORE_APP" = 1 ]; then
  case "$ST_OUT" in
    *"is not the pinned karambit"*|*"doesn't match the pinned"*)
      "$BIN/karambit" daemon stop >/dev/null 2>&1 || true
      /bin/rm -f -- "$BIN/karambit" "$BIN/karambit-se-helper"
      if [ "$HAD_BIN_DIR" = 0 ]; then /bin/rmdir "$BIN" 2>/dev/null || true; fi
      echo
      cat <<'EOF'
Karambit on this Mac trusts another build, and it refuses this one. Nothing was installed.
Install the version that you had before, then update it (Touch ID):
  curl -fsSL https://karambit.carbonx1.in/install.sh | sh -s -- --version X
  karambit update
X is that version ('--uninstall' printed it). If you do not know it, try the releases one at a time.
The installer keeps a build only when Karambit accepts it.
A copy built from source cannot be downloaded again. Then only its own two binaries are accepted.
Do not run 'karambit helper pin'. It needs an installed build that is trusted.
EOF
      exit 1
      ;;
  esac
  if [ "$ST_RC" != 0 ]; then TRUST_NOTE=1; fi
  if [ -n "$APP" ]; then /bin/mkdir -p "$APPS"; fi
  install_app
fi
if [ "$ST_RC" != 0 ]; then
  echo "note: 'karambit status' did not finish (exit $ST_RC). The files are installed."
fi

# The version of what was installed. Only safe characters are printed.
KVER=""
if KOUT="$("$BIN/karambit" --version 2>/dev/null </dev/null)"; then
  case "$KOUT" in
    "karambit "?*) KVER="$(printf '%s' "${KOUT#karambit }" | /usr/bin/tr -cd 'A-Za-z0-9._+-')" ;;
  esac
fi

BIN_DIR="${BIN%/}"
APPS_DIR="${APPS%/}"
echo
if [ -n "$KVER" ]; then echo "Karambit $KVER is installed."; else echo "Karambit is installed."; fi
printf '  %-9s%s\n' CLI "$BIN_DIR/karambit"
printf '  %-9s%s\n' helper "$BIN_DIR/karambit-se-helper"
if [ -n "$APP" ]; then printf '  %-9s%s\n' app "$APPS_DIR/Karambit.app"; fi
# The installer sets this variable. It says which checks the installer did. The text is
# filtered, so a value from outside cannot print control characters.
if [ -n "${KARAMBIT_INSTALL_VERIFIED:-}" ]; then
  VERIFIED="$(printf '%s' "$KARAMBIT_INSTALL_VERIFIED" | /usr/bin/tr -cd 'A-Za-z0-9 ,.:()_-')"
  if [ -n "$VERIFIED" ]; then printf '  %-9s%s\n' verified "$VERIFIED"; fi
fi

# The next command. The old binaries stay on the trusted list until the new pins are approved.
if [ "$PINS_STAGED" = 1 ]; then
  NEXT_CMD="helper pin"
elif [ "$TRUST_NOTE" = 1 ]; then
  NEXT_CMD=""
elif ! vault_initialized "$KDIR"; then
  NEXT_CMD="init --paper"
else
  NEXT_CMD="status"
fi

# Tell the user when the bin directory is not on PATH. Shell files are never edited.
case ":$PATH:" in
  *":$BIN_DIR:"*|*":$BIN_DIR/:"*) ;;
  *)
    BIN_SHOW="$BIN_DIR"
    # shellcheck disable=SC2016  # the literal $HOME is printed on purpose
    if [ "$BIN_DIR" = "$HOME/.local/bin" ]; then BIN_SHOW='$HOME/.local/bin'; fi
    # The login shell of the user is in SHELL. The shell that runs this script is sh.
    SH_NAME="${SHELL:-}"
    SH_NAME="${SH_NAME##*/}"
    echo
    echo "note: $BIN_SHOW is not on your PATH, so the shell will not find 'karambit' yet."
    case "$SH_NAME" in
      zsh)
        echo "Add this line to ~/.zshrc, then open a new terminal:"
        echo "  export PATH=\"$BIN_SHOW:\$PATH\""
        ;;
      bash)
        echo "Add this line to ~/.bash_profile, then open a new terminal:"
        echo "  export PATH=\"$BIN_SHOW:\$PATH\""
        ;;
      fish)
        echo "Run this command once, then open a new terminal:"
        echo "  fish_add_path \"$BIN_SHOW\""
        ;;
      *)
        echo "Add $BIN_SHOW to the PATH of your shell, then open a new terminal."
        ;;
    esac
    if [ -n "$NEXT_CMD" ]; then
      echo "Or use the full path now:"
      echo "  \"$BIN_SHOW/karambit\" $NEXT_CMD"
    fi
    ;;
esac

echo
if [ "$PINS_STAGED" = 1 ]; then
  echo "Next: karambit helper pin"
  echo "The old binaries stay on the trusted list until you run it (Touch ID). Run it from a plain terminal, not from an agent."
elif [ "$NEXT_CMD" = "init --paper" ]; then
  echo "Next: karambit init --paper"
  echo "It makes the vault and a paper backup key (Touch ID)."
elif [ "$TRUST_NOTE" = 1 ]; then
  cat <<'EOF'
WARNING: 'karambit status' did not finish, so the installer could not check that Karambit on this Mac accepts this build.
Run 'karambit status'. If it says "is not the pinned karambit": uninstall this copy, install the version that you had before, then run 'karambit update'.
EOF
elif [ "$ST_RC" != 0 ]; then
  echo "Next: run 'karambit status' again. It did not finish (see the note above)."
else
  echo "Next: nothing. Karambit is ready (try: karambit status)."
fi
