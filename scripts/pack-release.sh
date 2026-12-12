#!/bin/sh
# Make the release files from built and signed artifacts.
# It is called by install.sh --dist (the release workflow) and by the install test.
#
# Usage: pack-release.sh --version V --cli FILE --helper FILE --app DIR --out DIR
#
# It writes three files into DIR:
#   karambit-V-macos-arm64.tar.gz   the tarball (top directory karambit-V-macos-arm64/)
#   karambit-install.sh             the one-command installer
#   SHA256SUMS                      SHA-256 of the two files above
# The tarball holds only regular files and directories: karambit, karambit-se-helper,
# Karambit.app/, activate.sh, LICENSE, NOTICE, THIRD_PARTY_NOTICES.md.
# Every check runs before anything is written to DIR. A failed check leaves DIR as it was.
set -eu
umask 022
LC_ALL=C
export LC_ALL

usage() {
  cat <<'EOF'
Usage: pack-release.sh --version V --cli FILE --helper FILE --app DIR --out DIR
EOF
}

die() {
  echo "pack-release.sh: $*" >&2
  exit 1
}

VERSION=""
CLI=""
HELPER=""
APP=""
OUT=""
while [ $# -gt 0 ]; do
  case "$1" in
    --version|--cli|--helper|--app|--out)
      if [ $# -lt 2 ] || [ -z "$2" ]; then
        echo "pack-release.sh: $1 needs a value" >&2
        usage >&2
        exit 2
      fi
      case "$1" in
        --version) VERSION="$2" ;;
        --cli) CLI="$2" ;;
        --helper) HELPER="$2" ;;
        --app) APP="$2" ;;
        --out) OUT="$2" ;;
      esac
      shift 2
      ;;
    -h|--help) usage; exit 0 ;;
    *) echo "pack-release.sh: unknown argument: $1" >&2; usage >&2; exit 2 ;;
  esac
done
missing_option() {
  echo "pack-release.sh: missing required option: $1" >&2
  usage >&2
  exit 2
}
if [ -z "$VERSION" ]; then missing_option --version; fi
if [ -z "$CLI" ]; then missing_option --cli; fi
if [ -z "$HELPER" ]; then missing_option --helper; fi
if [ -z "$APP" ]; then missing_option --app; fi
if [ -z "$OUT" ]; then missing_option --out; fi

# The repository root is the parent of this script's directory.
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
for f in scripts/activate.sh scripts/karambit-install.sh LICENSE NOTICE THIRD_PARTY_NOTICES.md; do
  if [ ! -f "$ROOT/$f" ] || [ -L "$ROOT/$f" ]; then die "missing file in the repository: $f"; fi
done

# --- Checks. Nothing is written to --out before they all pass. ---
case "$VERSION" in
  ""|[!0-9]*|*[!0-9A-Za-z.-]*) die "the version is not valid: $VERSION (it must start with a digit and use only 0-9 A-Z a-z . -)" ;;
esac

if [ ! -f "$CLI" ] || [ -L "$CLI" ]; then die "--cli is not a regular file (or it is a symlink): $CLI"; fi
if [ ! -f "$HELPER" ] || [ -L "$HELPER" ]; then die "--helper is not a regular file (or it is a symlink): $HELPER"; fi
APP="${APP%/}"
if [ ! -d "$APP" ] || [ -L "$APP" ]; then die "--app is not a directory (or it is a symlink): $APP"; fi
case "$APP" in
  Karambit.app|*/Karambit.app) ;;
  *) die "--app must be a directory named Karambit.app: $APP" ;;
esac

# --version touches no vault. This runs the binary that was just built.
CLI_SAYS="$("$CLI" --version 2>/dev/null)" || CLI_SAYS=""
if [ "$CLI_SAYS" != "karambit $VERSION" ]; then
  die "the CLI reports \"$CLI_SAYS\", the package version is $VERSION"
fi

NOT_PLAIN="$(/usr/bin/find "$APP" ! -type f ! -type d)"
if [ -n "$NOT_PLAIN" ]; then
  die "the app bundle holds an entry that is not a regular file or a directory (a symlink?): $NOT_PLAIN"
fi

if ! cmp -s "$HELPER" "$APP/Contents/MacOS/karambit-se-helper"; then
  die "the bundled helper differs from the signed helper (its bytes are pinned)"
fi

# check_signed FILE: a valid signature (strict) and the hardened runtime flag.
check_signed() {
  /usr/bin/codesign --verify --strict "$1" >/dev/null 2>&1 || return 1
  # Match the CodeDirectory line only. Other lines (for example Identifier=) are set by the signer.
  /usr/bin/codesign -dv "$1" 2>&1 | /usr/bin/grep -Eq '^CodeDirectory .*flags=0x[0-9a-fA-F]+\([^)]*runtime[^)]*\)'
}
for f in "$CLI" "$HELPER" "$APP/Contents/MacOS/karambit-gui"; do
  if ! check_signed "$f"; then die "not signed with a valid signature and the hardened runtime: $f"; fi
done
if ! /usr/bin/codesign --verify --deep --strict "$APP" >/dev/null 2>&1; then
  die "the app bundle does not pass codesign --verify --deep --strict: $APP"
fi

# The release installer and the uninstall refuse files that fail the checks below. So a release
# must never hold such files. These two values must equal the build settings:
#   MIN_MACOS: minimumSystemVersion in app/src-tauri/tauri.conf.json and the .macOS(.v13)
#              platform in se-helper/Package.swift
#   APP_ID:    identifier in app/src-tauri/tauri.conf.json
MIN_MACOS=13.0
APP_ID=dev.local.karambit

# check_ident FILE NAME: the code signing identifier is NAME or NAME-<hex digits>.
# A real build gets an identifier such as karambit-<40 hex digits> from codesign.
check_ident() {
  /usr/bin/codesign -dv "$1" 2>&1 | /usr/bin/grep -Eq "^Identifier=$2(-[0-9a-f]+)?\$"
}
if ! check_ident "$CLI" karambit; then
  die "the code signing identifier of --cli must be karambit or karambit-<hex digits>: $CLI"
fi
if ! check_ident "$HELPER" karambit-se-helper; then
  die "the code signing identifier of --helper must be karambit-se-helper or karambit-se-helper-<hex digits>: $HELPER"
fi

APP_PLIST="$APP/Contents/Info.plist"
if [ ! -f "$APP_PLIST" ] || [ -L "$APP_PLIST" ]; then die "the app bundle has no regular file Contents/Info.plist: $APP"; fi
APP_ID_GOT="$(/usr/bin/plutil -extract CFBundleIdentifier raw -o - "$APP_PLIST" 2>/dev/null)" || APP_ID_GOT=""
if [ "$APP_ID_GOT" != "$APP_ID" ]; then
  die "the bundle identifier of the app is \"$APP_ID_GOT\", it must be $APP_ID"
fi

# The minimum macOS version of each binary (the minos value of vtool) must not be higher than
# MIN_MACOS. A binary that needs a newer macOS would not start on a supported Mac.
if [ ! -x /usr/bin/vtool ]; then
  die "vtool is not installed. The Xcode command line tools provide it (run: xcode-select --install)."
fi
for f in "$CLI" "$HELPER" "$APP/Contents/MacOS/karambit-gui"; do
  BUILD_INFO="$(/usr/bin/vtool -show-build "$f" 2>/dev/null)" || die "vtool cannot read the build settings of $f"
  MINOS_BAD="$(printf '%s\n' "$BUILD_INFO" | /usr/bin/awk -v max="$MIN_MACOS" '
    function tri(v,   a) { split(v, a, "."); return (a[1] + 0) * 1000000 + (a[2] + 0) * 1000 + (a[3] + 0) }
    $1 == "minos" { seen = 1; if (tri($2) > tri(max)) bad = bad " " $2 }
    END { if (!seen) print "none"; else print bad }')"
  case "$MINOS_BAD" in
    none) die "vtool shows no minimum macOS version (minos) for $f" ;;
    "") ;;
    *) die "$f needs macOS$MINOS_BAD or newer. The minimum is $MIN_MACOS." ;;
  esac
done

# --- Stage, then pack. The stage directory is removed on every exit. ---
TOP="karambit-$VERSION-macos-arm64"
STAGE=""
cleanup() {
  if [ -n "$STAGE" ] && [ -d "$STAGE" ]; then rm -rf "$STAGE"; fi
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
trap 'exit 129' HUP
STAGE="$(/usr/bin/mktemp -d "${TMPDIR:-/tmp}/karambit-pack.XXXXXX")"

mkdir "$STAGE/$TOP"
install -m 0755 "$CLI" "$STAGE/$TOP/karambit"
install -m 0755 "$HELPER" "$STAGE/$TOP/karambit-se-helper"
cp -RX "$APP" "$STAGE/$TOP/Karambit.app"
install -m 0755 "$ROOT/scripts/activate.sh" "$STAGE/$TOP/activate.sh"
for f in LICENSE NOTICE THIRD_PARTY_NOTICES.md; do
  install -m 0644 "$ROOT/$f" "$STAGE/$TOP/$f"
done

# The copies must still be what was checked.
cmp -s "$CLI" "$STAGE/$TOP/karambit" || die "the staged CLI differs from the input"
cmp -s "$HELPER" "$STAGE/$TOP/karambit-se-helper" || die "the staged helper differs from the input"
if ! /usr/bin/codesign --verify --deep --strict "$STAGE/$TOP/Karambit.app" >/dev/null 2>&1; then
  die "the staged app bundle does not pass codesign --verify --deep --strict"
fi

COPYFILE_DISABLE=1 /usr/bin/tar --no-xattrs --no-mac-metadata -czf "$STAGE/$TOP.tar.gz" -C "$STAGE" "$TOP"

# Only regular files (-) and directories (d) are allowed in the tarball.
LIST="$(/usr/bin/tar -tvzf "$STAGE/$TOP.tar.gz")" || die "cannot list the tarball that was just made"
BAD_TYPES="$(printf '%s\n' "$LIST" | /usr/bin/awk 'substr($0, 1, 1) != "-" && substr($0, 1, 1) != "d"')"
if [ -n "$BAD_TYPES" ]; then
  die "the tarball holds an entry that is not a regular file or a directory: $BAD_TYPES"
fi

# --- All checks passed: write the release files. ---
mkdir -p "$OUT"
cp "$STAGE/$TOP.tar.gz" "$OUT/$TOP.tar.gz"
install -m 0644 "$ROOT/scripts/karambit-install.sh" "$OUT/karambit-install.sh"
(cd "$OUT" && /usr/bin/shasum -a 256 "$TOP.tar.gz" karambit-install.sh > SHA256SUMS)

echo "==> release files"
echo "  $OUT/$TOP.tar.gz"
echo "  $OUT/karambit-install.sh"
echo "  $OUT/SHA256SUMS"
