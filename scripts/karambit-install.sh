#!/bin/sh
# Karambit release installer (macOS, Apple Silicon). It is a release asset:
#   curl --proto '=https' --tlsv1.2 -fsSL <release>/karambit-install.sh | sh
# `karambit update` embeds this same file and runs it with --update.
#
# What it does, in this order: read the release SHA256SUMS, download the tarball, check
# the SHA-256, check the build provenance with `gh` when gh is available, check the
# tarball entries, extract it, check the signatures (ad-hoc, hardened runtime), and then
# run activate.sh from the tarball. activate.sh is the only part that writes to the
# install directories. It never uses sudo and never edits shell files.
#
# A partly downloaded copy of this file must do nothing. So this file holds only function
# definitions, and the last line starts the program. Do not add any other top-level command.
# Every system tool is called by its absolute path. Only gh is looked up on PATH.

say() {
  printf '%s\n' "$*"
}

say_err() {
  printf 'karambit-install: %s\n' "$*" >&2
}

die() {
  say_err "$*"
  exit 1
}

usage() {
  cat <<'EOF'
Usage: karambit-install.sh [--check] [--cli-only] [--version X] [--require-provenance]
                           [--update]
       karambit-install.sh -h | --help

Install Karambit from a GitHub release (macOS, Apple Silicon).

  (no flag)              install the latest release: the CLI, the helper and the app
  --check                print the installed version and the latest release; write nothing
  --cli-only             install the CLI and the helper only. Refused when the app is
                         already installed: the app would stay on the old build.
  --version X            install release X (a leading v is accepted), also when X is
                         older than the installed version
  --require-provenance   stop when the build provenance cannot be verified with gh
  --update               update what is installed (used by 'karambit update'). It needs an
                         installed karambit. When the app is not installed, it is not added.
  -h, --help             print this text

Install paths: KARAMBIT_BIN_DIR (default ~/.local/bin), KARAMBIT_APP_DIR (default ~/Applications).
This installer never uses sudo.
EOF
}

# valid_version V: true when V starts with a digit and uses only 0-9 A-Z a-z . -
valid_version() {
  case "$1" in
    ""|[!0-9]*|*[!0-9A-Za-z.-]*) return 1 ;;
  esac
  return 0
}

# ver_triple V: print "major minor patch". A missing part is 0. A suffix after the first
# character that is not a digit or a dot is ignored. awk %d keeps 08 from being octal.
ver_triple() {
  printf '%s\n' "${1%%[!0-9.]*}" | /usr/bin/awk -F. '{ printf "%d %d %d\n", $1 + 0, $2 + 0, $3 + 0 }'
}

# ver_cmp A B: print -1, 0 or 1 (numeric compare of major.minor.patch).
ver_cmp() {
  VC_A="$(ver_triple "$1")"
  VC_B="$(ver_triple "$2")"
  printf '%s\n%s\n' "$VC_A" "$VC_B" | /usr/bin/awk '
    NR == 1 { split($0, a, " ") }
    NR == 2 { split($0, b, " ") }
    END {
      for (i = 1; i <= 3; i++) {
        if (a[i] + 0 > b[i] + 0) { print 1; exit }
        if (a[i] + 0 < b[i] + 0) { print -1; exit }
      }
      print 0
    }'
}

# shellcheck disable=SC2329  # called by the trap in main
cleanup() {
  if [ -n "${TMP:-}" ] && [ -d "$TMP" ]; then /bin/rm -rf "$TMP"; fi
}

parse_args() {
  while [ $# -gt 0 ]; do
    case "$1" in
      --check) CHECK=1 ;;
      --cli-only) CLI_ONLY=1 ;;
      --require-provenance) REQUIRE_PROV=1 ;;
      --update) UPDATE=1 ;;
      --version)
        if [ $# -lt 2 ]; then
          say_err "--version needs a value"
          usage >&2
          exit 2
        fi
        WANT="$2"
        HAVE_WANT=1
        shift
        ;;
      --version=*)
        WANT="${1#--version=}"
        HAVE_WANT=1
        ;;
      -h|--help) usage; exit 0 ;;
      *) say_err "unknown argument: $1"; usage >&2; exit 2 ;;
    esac
    shift
  done
}

# Test mode changes ONLY where the release files come from (and it enables the platform
# hook). Every check still runs. There is no URL override of any kind.
setup_test_mode() {
  TEST_MODE=0
  TEST_DIR=""
  if [ -n "${KARAMBIT_INSTALL_TEST_RELEASES:-}" ]; then
    TEST_MODE=1
    TEST_DIR="$KARAMBIT_INSTALL_TEST_RELEASES"
    say_err "TEST MODE: release files come from the local directory $TEST_DIR, not from GitHub."
    case "$TEST_DIR" in
      /*) ;;
      *) die "KARAMBIT_INSTALL_TEST_RELEASES must be an absolute path: $TEST_DIR" ;;
    esac
    if [ ! -d "$TEST_DIR" ]; then die "KARAMBIT_INSTALL_TEST_RELEASES is not a directory: $TEST_DIR"; fi
  fi
}

# detect_platform: set PL_OS and PL_ARCH. A Mac with Apple Silicon can run a shell under
# Rosetta, where uname -m says x86_64. sysctl tells the real hardware.
detect_platform() {
  if [ "$TEST_MODE" = 1 ] && [ -n "${KARAMBIT_INSTALL_TEST_PLATFORM:-}" ]; then
    IFS=' ' read -r PL_OS PL_ARCH _ <<EOF
$KARAMBIT_INSTALL_TEST_PLATFORM
EOF
    return 0
  fi
  PL_OS="$(/usr/bin/uname -s)"
  PL_ARCH="$(/usr/bin/uname -m)"
  if [ "$PL_OS" = Darwin ] && [ "$PL_ARCH" != arm64 ]; then
    if [ "$(/usr/sbin/sysctl -n hw.optional.arm64 2>/dev/null)" = 1 ]; then PL_ARCH=arm64; fi
  fi
}

# check_platform OS ARCH
check_platform() {
  if [ "$1" != Darwin ]; then
    die "Karambit runs on macOS on Apple Silicon only. This is $1."
  fi
  if [ "$2" != arm64 ]; then
    die "this installer has builds for Apple Silicon (arm64) only. On an Intel Mac, build from source: https://github.com/AmazingCarbon/karambit#install"
  fi
}

# fetch SUBPATH DEST: get one release file. Test mode reads a local directory.
fetch() {
  if [ "$TEST_MODE" = 1 ]; then
    /bin/cat "$TEST_DIR/$1" > "$2"
  else
    /usr/bin/curl --proto '=https' --proto-redir '=https' --tlsv1.2 --connect-timeout 30 -fsSL --retry 2 -o "$2" "$BASE/$1"
  fi
}

# fetch_text SUBPATH: print one release file on stdout.
fetch_text() {
  if [ "$TEST_MODE" = 1 ]; then
    /bin/cat "$TEST_DIR/$1"
  else
    /usr/bin/curl --proto '=https' --proto-redir '=https' --tlsv1.2 --connect-timeout 30 -fsSL --retry 2 "$BASE/$1"
  fi
}

# resolve_release: read SHA256SUMS. Set TARGET_VER, TARBALL and TARBALL_SHA.
# The file must hold exactly one tarball line: "<64 hex>  karambit-<version>-macos-arm64.tar.gz".
resolve_release() {
  if [ "$HAVE_WANT" = 1 ]; then
    SUMS_PATH="download/v$WANT/SHA256SUMS"
  else
    SUMS_PATH="latest/download/SHA256SUMS"
  fi
  if [ "$HAVE_WANT" = 1 ]; then
    SUMS="$(fetch_text "$SUMS_PATH")" ||
      die "release $WANT was not found (cannot read $SUMS_PATH)."
  else
    SUMS="$(fetch_text "$SUMS_PATH")" ||
      die "cannot read the release checksum file ($SUMS_PATH). The latest release must be published and not marked as a pre-release."
  fi

  SEL="$(printf '%s\n' "$SUMS" | /usr/bin/awk 'NF == 2 && $2 ~ /^karambit-[0-9][0-9A-Za-z.-]*-macos-arm64\.tar\.gz$/ { print }')"
  NSEL="$(printf '%s\n' "$SEL" | /usr/bin/awk 'END { print NR }')"
  if [ -z "$SEL" ] || [ "$NSEL" != 1 ]; then
    die "the checksum file is not valid: it must hold exactly one karambit tarball line."
  fi
  TARBALL_SHA="$(printf '%s\n' "$SEL" | /usr/bin/awk '{ print $1 }')"
  TARBALL="$(printf '%s\n' "$SEL" | /usr/bin/awk '{ print $2 }')"
  case "$TARBALL_SHA" in
    *[!0-9a-f]*) die "the checksum file is not valid: the SHA-256 value is not 64 lower-case hex digits." ;;
  esac
  if [ "${#TARBALL_SHA}" != 64 ]; then
    die "the checksum file is not valid: the SHA-256 value is not 64 lower-case hex digits."
  fi
  TARGET_VER="${TARBALL#karambit-}"
  TARGET_VER="${TARGET_VER%-macos-arm64.tar.gz}"
  if ! valid_version "$TARGET_VER"; then die "the checksum file is not valid: the version in it is not valid."; fi
  if [ "$HAVE_WANT" = 1 ] && [ "$TARGET_VER" != "$WANT" ]; then
    die "the checksum file lists version $TARGET_VER, not the requested version $WANT."
  fi
}

# read_installed: set INST to the installed version, or "" (not installed or unknown).
read_installed() {
  INST=""
  if [ -f "$BIN/karambit" ] && [ -x "$BIN/karambit" ]; then
    INST_OUT="$("$BIN/karambit" --version 2>/dev/null </dev/null)" || INST_OUT=""
    case "$INST_OUT" in
      "karambit "*) INST="${INST_OUT#karambit }" ;;
    esac
    if ! valid_version "$INST"; then INST=""; fi
  fi
}

# verify_provenance FILE VERSION
verify_provenance() {
  VP_NOTE="Only the SHA-256 checksum from the same release was checked."
  if ! command -v gh >/dev/null 2>&1; then
    say "provenance: NOT verified (gh is not installed). $VP_NOTE"
    if [ "$REQUIRE_PROV" = 1 ]; then die "--require-provenance: gh is not installed. Nothing was installed."; fi
    return 0
  fi
  if ! gh auth status --hostname github.com >/dev/null 2>&1 </dev/null; then
    say "provenance: NOT verified (gh is not signed in to github.com; run gh auth login). $VP_NOTE"
    if [ "$REQUIRE_PROV" = 1 ]; then die "--require-provenance: gh is not signed in to github.com. Nothing was installed."; fi
    return 0
  fi
  if gh attestation verify "$1" --repo "$REPO" --hostname github.com \
    --signer-workflow "$REPO/.github/workflows/release.yml" \
    --source-ref "refs/tags/v$2" --deny-self-hosted-runners >/dev/null </dev/null; then
    say "provenance: verified with gh (built by the release workflow of $REPO from tag v$2)"
  else
    die "the build provenance check failed for $TARBALL. Nothing was installed. If your gh is old, update it and try again."
  fi
}

# check_listing FILE TOP: look at the tarball entries BEFORE extraction.
# Names: all start with TOP/, none is absolute, none has a '..' component.
# Types: only regular files (-) and directories (d).
check_listing() {
  LIST_NAMES="$(/usr/bin/tar -tzf "$1")" || die "cannot read the tarball entries. Nothing was installed."
  LIST_TYPES="$(/usr/bin/tar -tvzf "$1")" || die "cannot read the tarball entries. Nothing was installed."
  if ! printf '%s\n' "$LIST_NAMES" | /usr/bin/awk -v top="$2/" '
    {
      seen = 1
      if (substr($0, 1, length(top)) != top) bad = 1
      if (substr($0, 1, 1) == "/") bad = 1
      n = split($0, parts, "/")
      for (i = 1; i <= n; i++) if (parts[i] == "..") bad = 1
    }
    END { if (!seen || bad) exit 1; exit 0 }'; then
    die "the tarball holds an entry that is not allowed (a name outside $2/, an absolute name or a '..' name). Nothing was installed."
  fi
  if ! printf '%s\n' "$LIST_TYPES" | /usr/bin/awk '
    {
      seen = 1
      c = substr($0, 1, 1)
      if (c != "-" && c != "d") bad = 1
    }
    END { if (!seen || bad) exit 1; exit 0 }'; then
    die "the tarball holds an entry that is not allowed (only regular files and directories are allowed). Nothing was installed."
  fi
}

# check_extracted ROOT: look at what tar wrote.
check_extracted() {
  NOT_PLAIN="$(/usr/bin/find "$TMP/x" ! -type f ! -type d)"
  if [ -n "$NOT_PLAIN" ]; then
    die "the extracted tarball holds an entry that is not allowed (a symlink or a special file). Nothing was installed."
  fi
  for f in karambit karambit-se-helper activate.sh; do
    if [ ! -f "$1/$f" ] || [ -L "$1/$f" ]; then
      die "the tarball does not hold a regular file $f. Nothing was installed."
    fi
  done
  if [ "$CLI_ONLY" = 0 ] && { [ ! -d "$1/Karambit.app" ] || [ -L "$1/Karambit.app" ]; }; then
    die "the tarball does not hold the directory Karambit.app. Nothing was installed."
  fi
}

# check_signed FILE: a valid signature (strict) and the hardened runtime flag.
check_signed() {
  /usr/bin/codesign --verify --strict "$1" >/dev/null 2>&1 || return 1
  # Match the CodeDirectory line only. Other lines (for example Identifier=) are set by the signer.
  /usr/bin/codesign -dv "$1" 2>&1 | /usr/bin/grep -Eq '^CodeDirectory .*flags=0x[0-9a-fA-F]+\([^)]*runtime[^)]*\)'
}

# check_signatures ROOT
check_signatures() {
  for f in karambit karambit-se-helper; do
    if ! check_signed "$1/$f"; then
      die "$f is not signed with a valid signature and the hardened runtime. Nothing was installed."
    fi
  done
  if [ "$CLI_ONLY" = 0 ]; then
    if ! check_signed "$1/Karambit.app/Contents/MacOS/karambit-gui"; then
      die "Karambit.app/Contents/MacOS/karambit-gui is not signed with a valid signature and the hardened runtime. Nothing was installed."
    fi
    if ! /usr/bin/codesign --verify --deep --strict "$1/Karambit.app" >/dev/null 2>&1; then
      die "Karambit.app does not pass the signature check (codesign --verify --deep --strict). Nothing was installed."
    fi
    if ! /usr/bin/cmp -s "$1/karambit-se-helper" "$1/Karambit.app/Contents/MacOS/karambit-se-helper"; then
      die "the helper inside Karambit.app differs from karambit-se-helper. Nothing was installed."
    fi
  fi
  say "==> signatures ok (ad-hoc, hardened runtime; this is not a notarization)"
}

# print_check: the one line of --check.
print_check() {
  if [ "$HAVE_WANT" = 1 ]; then
    CK_LATEST="release $TARGET_VER is the one asked for"
    CK_SAME="it is release $TARGET_VER"
    CK_NEWER="release $TARGET_VER"
    CK_HINT=""
  else
    CK_LATEST="the latest release is $TARGET_VER"
    CK_SAME="it is the latest release"
    CK_NEWER="the latest release $TARGET_VER"
    CK_HINT=" (update available: karambit update)"
  fi
  if [ -z "$INST" ]; then
    say "karambit: not installed; $CK_LATEST"
  elif [ "$REL_CMP" = -1 ]; then
    say "karambit: $INST is installed; $CK_LATEST$CK_HINT"
  elif [ "$REL_CMP" = 0 ]; then
    say "karambit: $INST is installed; $CK_SAME"
  else
    say "karambit: $INST is installed; it is newer than $CK_NEWER"
  fi
}

main() {
  set -eu
  umask 022
  LC_ALL=C
  export LC_ALL
  REPO=AmazingCarbon/karambit
  BASE="https://github.com/$REPO/releases"
  CHECK=0
  CLI_ONLY=0
  UPDATE=0
  REQUIRE_PROV=0
  WANT=""
  HAVE_WANT=0
  TMP=""

  parse_args "$@"
  if [ -z "${HOME:-}" ]; then die "HOME is not set."; fi
  BIN="${KARAMBIT_BIN_DIR:-$HOME/.local/bin}"
  APPS="${KARAMBIT_APP_DIR:-$HOME/Applications}"
  # Step 15 changes into the temp directory. A relative path would then point inside it,
  # so both paths are made absolute against the directory the user started in.
  case "$BIN" in /*) ;; *) BIN="$PWD/$BIN" ;; esac
  case "$APPS" in /*) ;; *) APPS="$PWD/$APPS" ;; esac
  setup_test_mode
  if [ "$HAVE_WANT" = 1 ]; then
    WANT="${WANT#v}"
    if ! valid_version "$WANT"; then die "not a valid version: $WANT"; fi
  fi

  # 1. Platform.
  detect_platform
  check_platform "$PL_OS" "$PL_ARCH"

  # 2. Tools.
  for tool in /usr/bin/curl /usr/bin/tar /usr/bin/shasum /usr/bin/codesign; do
    if [ ! -x "$tool" ]; then die "required tool not found: $tool"; fi
  done

  # 3. --update, and the CLI-only rule. Both run before any network use.
  if [ "$UPDATE" = 1 ]; then
    if [ ! -f "$BIN/karambit" ] || [ ! -x "$BIN/karambit" ]; then
      die "karambit is not installed in $BIN; use the installer"
    fi
    if [ ! -e "$APPS/Karambit.app" ] && [ ! -L "$APPS/Karambit.app" ]; then CLI_ONLY=1; fi
  fi
  # This rule is skipped for --check: --check writes nothing, and activate.sh checks the rule
  # again before any write.
  if [ "$CHECK" = 0 ] && [ "$CLI_ONLY" = 1 ] && { [ -e "$APPS/Karambit.app" ] || [ -L "$APPS/Karambit.app" ]; }; then
    say_err "a CLI-only install does not update the app. The installed app at $APPS/Karambit.app would stay on the old build while the CLI, the daemon and the helper change."
    say_err "fix: run the installer without --cli-only, or remove the app first: $APPS/Karambit.app"
    say_err "Nothing was changed."
    exit 1
  fi

  # 6. Resolve the release, then compare it with what is installed.
  resolve_release
  read_installed
  REL_CMP=""
  if [ -n "$INST" ]; then
    REL_CMP="$(ver_cmp "$INST" "$TARGET_VER")"
    # The same numbers with another text (for example a suffix) is not the same release.
    # An installed version with no suffix is newer than the same numbers with a suffix
    # (1.0.0 is newer than 1.0.0-rc1). In every other case the target is taken as newer.
    if [ "$REL_CMP" = 0 ] && [ "$INST" != "$TARGET_VER" ]; then
      if [ "$INST" = "${INST%%[!0-9.]*}" ] && [ "$TARGET_VER" != "${TARGET_VER%%[!0-9.]*}" ]; then
        REL_CMP=1
      else
        REL_CMP=-1
      fi
    fi
  fi

  # 8. Decide.
  if [ "$CHECK" = 1 ]; then
    print_check
    exit 0
  fi
  if [ "$HAVE_WANT" = 0 ] && [ "$REL_CMP" = 1 ]; then
    say "karambit $INST is installed and is newer than the latest release $TARGET_VER. Nothing was changed. To install $TARGET_VER: --version $TARGET_VER"
    exit 0
  fi
  if [ "$HAVE_WANT" = 0 ] && [ "$INST" = "$TARGET_VER" ] && [ -e "$BIN/karambit-se-helper" ] &&
    { [ "$CLI_ONLY" = 1 ] || [ -e "$APPS/Karambit.app" ]; }; then
    say "karambit $TARGET_VER is installed and is the latest release. Nothing to do. To install it again: --version $TARGET_VER"
    exit 0
  fi

  # 9. Temp directory. From here on, this script writes only inside $TMP.
  trap cleanup EXIT
  trap 'exit 130' INT
  trap 'exit 143' TERM
  trap 'exit 129' HUP
  TMP="$(/usr/bin/mktemp -d "${TMPDIR:-/tmp}/karambit-install.XXXXXX")"

  # 10. Download and check the SHA-256.
  say "==> karambit $TARGET_VER: download"
  fetch "download/v$TARGET_VER/$TARBALL" "$TMP/$TARBALL" || die "cannot download $TARBALL. Nothing was installed."
  GOT_SHA="$(/usr/bin/shasum -a 256 "$TMP/$TARBALL" | /usr/bin/awk '{ print $1 }')"
  if [ "$GOT_SHA" != "$TARBALL_SHA" ]; then
    die "SHA-256 mismatch for $TARBALL: expected $TARBALL_SHA, got $GOT_SHA. Nothing was installed."
  fi
  say "==> checksum ok (SHA-256)"

  # 11. Provenance.
  verify_provenance "$TMP/$TARBALL" "$TARGET_VER"

  # 12-13. Check the entries, then extract.
  TOP="karambit-$TARGET_VER-macos-arm64"
  check_listing "$TMP/$TARBALL" "$TOP"
  /bin/mkdir "$TMP/x"
  /usr/bin/tar -xzf "$TMP/$TARBALL" -C "$TMP/x" || die "cannot extract $TARBALL. Nothing was installed."
  ROOT="$TMP/x/$TOP"
  check_extracted "$ROOT"

  # 14. Signatures.
  check_signatures "$ROOT"

  # 15. Activate. No exec: the trap must remove $TMP.
  set -- --cli "$ROOT/karambit" --helper "$ROOT/karambit-se-helper" --bin-dir "$BIN" --app-dir "$APPS"
  if [ "$CLI_ONLY" = 0 ]; then set -- "$@" --app "$ROOT/Karambit.app"; fi
  # Run activate.sh from inside its directory. Do not put the temp path in the arguments
  # of sh. Agent detection reads the path segments of the first arguments of every process
  # in the caller chain. A temp segment such as "pi" would make it refuse a human as an agent.
  # The --cli, --helper and --app values stay absolute: they come later in the list.
  RC=0
  (cd "$ROOT" && /bin/sh ./activate.sh "$@") || RC=$?
  exit "$RC"
}

{ main "$@"; }
