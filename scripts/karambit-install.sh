#!/bin/sh
# Karambit release installer (macOS, Apple Silicon). It is a release asset. Install the
# latest release with one of these commands:
#   curl -fsSL https://karambit.carbonx1.in/install.sh | sh
#   curl --proto '=https' --tlsv1.2 -fsSL https://github.com/AmazingCarbon/karambit/releases/latest/download/karambit-install.sh | sh
# To pass a flag through the pipe, use `sh -s --`, for example:
#   curl -fsSL https://karambit.carbonx1.in/install.sh | sh -s -- --cli-only
# `karambit update` embeds this same file and runs it with --update.
#
# What it does, in this order: check the machine (not root, macOS, Apple Silicon, macOS 13.0
# or newer), read the release SHA256SUMS, download the tarball, check the SHA-256, check the
# build provenance with `gh` when gh is available, check the tarball entries, extract it,
# check the signatures (ad-hoc, hardened runtime), and then run activate.sh from the
# tarball. activate.sh is the only part that writes to the install directories.
# With --uninstall it removes the files that it can prove are Karambit files and keeps all
# user data. It never uses sudo and never edits shell files. It never reads stdin.
#
# A partly downloaded copy of this file must do nothing. So this file holds only function
# definitions, and the last line starts the program. Do not add any other top-level command.
# Every system tool is called by its absolute path. Only gh is looked up on PATH.

say() {
  printf '%s\n' "$*"
}

# say_err TEXT: one line on stderr with the program name. It is not an error line.
say_err() {
  printf 'karambit-install: %s\n' "$*" >&2
}

# setup_colour: set the colour codes. They stay empty unless the stream is a terminal,
# NO_COLOR is unset or empty, and TERM is not dumb. stdout and stderr are decided apart.
setup_colour() {
  O_BOLD=""
  O_GREEN=""
  O_YELLOW=""
  O_OFF=""
  E_RED=""
  E_OFF=""
  if [ -z "${NO_COLOR:-}" ] && [ "${TERM:-}" != dumb ]; then
    CL_ESC="$(printf '\033')"
    if [ -t 1 ]; then
      O_BOLD="${CL_ESC}[1m"
      O_GREEN="${CL_ESC}[32m"
      O_YELLOW="${CL_ESC}[33m"
      O_OFF="${CL_ESC}[0m"
    fi
    if [ -t 2 ]; then
      E_RED="${CL_ESC}[31m"
      E_OFF="${CL_ESC}[0m"
    fi
  fi
}

# step N TOTAL TEXT: a bold step header on stdout. Nothing is printed for --check.
step() {
  if [ "${CHECK:-0}" = 1 ]; then return 0; fi
  printf '%s[%s/%s] %s%s\n' "$O_BOLD" "$1" "$2" "$3" "$O_OFF"
}

# detail TEXT: a detail line under a step (6 spaces).
detail() {
  if [ "${CHECK:-0}" = 1 ]; then return 0; fi
  printf '      %s\n' "$*"
}

# vline LABEL COLOUR WORD REST: a result line of step 3. COLOUR is green or yellow.
vline() {
  if [ "${CHECK:-0}" = 1 ]; then return 0; fi
  case "$2" in
    green) VL_COLOUR="$O_GREEN" ;;
    *) VL_COLOUR="$O_YELLOW" ;;
  esac
  printf '      %-12s%s%s%s%s\n' "$1" "$VL_COLOUR" "$3" "$O_OFF" "$4"
}

err_line() {
  printf 'karambit-install: %serror:%s %s\n' "${E_RED:-}" "${E_OFF:-}" "$*" >&2
}

fix_line() {
  printf '  fix: %s\n' "$*" >&2
}

# fail CAUSE [FIX [LAST]]: print the error, the fix and the last line, then exit 1.
# LAST is "Nothing was installed." (or changed, or removed) by default. It is printed only
# when it is true. Pass an empty LAST when something was changed.
fail() {
  err_line "$1"
  if [ -n "${2:-}" ]; then fix_line "$2"; fi
  if [ $# -ge 3 ]; then FAIL_LAST="$3"; else FAIL_LAST="${NOTHING:-}"; fi
  if [ -n "$FAIL_LAST" ]; then printf '%s\n' "$FAIL_LAST" >&2; fi
  exit 1
}

# usage_error TEXT: a wrong command line. Exit 2.
usage_error() {
  err_line "$1"
  usage >&2
  exit 2
}

usage() {
  cat <<'EOF'
Karambit installer for macOS on Apple Silicon.

Install the latest release:
  curl -fsSL https://karambit.carbonx1.in/install.sh | sh

The same, straight from GitHub (it does not use the project site):
  curl --proto '=https' --tlsv1.2 -fsSL https://github.com/AmazingCarbon/karambit/releases/latest/download/karambit-install.sh | sh

To pass a flag through the one-line command, put it after "sh -s --":
  curl -fsSL https://karambit.carbonx1.in/install.sh | sh -s -- --cli-only

Usage: karambit-install.sh [FLAG ...]
       karambit-install.sh -h | --help

Flags:
  (no flag)              install the latest release: the CLI, the helper and the app
  --check                print the installed version and the latest release; write nothing
  --cli-only             install the CLI and the helper only. Refused when the app is
                         already installed: the app would stay on the old build.
  --version X            install release X (a leading v is accepted), also when X is
                         older than the installed version
  --require-provenance   stop when the build provenance cannot be verified with gh
  --update               update what is installed (used by 'karambit update'). It needs an
                         installed karambit. When the app is not installed, it is not added.
  --uninstall            remove the CLI, the helper and the app. It keeps your vault, your
                         keys and all other data. It cannot be combined with another flag.
  -h, --help             print this text

Install paths:
  CLI and helper   ~/.local/bin      (change it with KARAMBIT_BIN_DIR)
  app              ~/Applications    (change it with KARAMBIT_APP_DIR)
  vault and keys   ~/.local/share/karambit (the installer never changes it)

This installer never uses sudo. It never edits your shell files. It never deletes your vault.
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
      --uninstall) UNINSTALL=1 ;;
      --version)
        if [ $# -lt 2 ]; then usage_error "--version needs a value"; fi
        WANT="$2"
        HAVE_WANT=1
        shift
        ;;
      --version=*)
        WANT="${1#--version=}"
        HAVE_WANT=1
        ;;
      -h|--help) usage; exit 0 ;;
      *) usage_error "unknown argument: $1" ;;
    esac
    shift
  done
  if [ "$UNINSTALL" = 1 ] &&
    { [ "$CHECK" = 1 ] || [ "$CLI_ONLY" = 1 ] || [ "$HAVE_WANT" = 1 ] || [ "$REQUIRE_PROV" = 1 ] || [ "$UPDATE" = 1 ]; }; then
    usage_error "--uninstall cannot be combined with --check, --cli-only, --version, --require-provenance or --update"
  fi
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
      *) fail "KARAMBIT_INSTALL_TEST_RELEASES must be an absolute path: $TEST_DIR" "" "" ;;
    esac
    if [ ! -d "$TEST_DIR" ]; then fail "KARAMBIT_INSTALL_TEST_RELEASES is not a directory: $TEST_DIR" "" ""; fi
  fi
}

# sys_tool NAME: /usr/bin/NAME when it is executable, else NAME from PATH. It is used only
# before the OS check, because a Linux system can have another layout.
sys_tool() {
  if [ -x "/usr/bin/$1" ]; then printf '%s\n' "/usr/bin/$1"; else printf '%s\n' "$1"; fi
}

# check_machine: root, OS, architecture, Rosetta note, macOS version. It runs before any
# network use. --uninstall needs only the root check and the OS check.
# The test hook KARAMBIT_INSTALL_TEST_PLATFORM (test mode only) is
#   "<os> <arch> [<os-version> [<rosetta 0|1> [<uid>]]]"
# A missing field means "use the real value".
check_machine() {
  PL_OS=""
  PL_ARCH=""
  PL_VER=""
  PL_ROSETTA=""
  PL_UID=""
  if [ "$TEST_MODE" = 1 ] && [ -n "${KARAMBIT_INSTALL_TEST_PLATFORM:-}" ]; then
    IFS=' ' read -r PL_OS PL_ARCH PL_VER PL_ROSETTA PL_UID _ <<EOF
$KARAMBIT_INSTALL_TEST_PLATFORM
EOF
  fi

  # 1. Root. The install goes into the home folder of the user.
  if [ -z "$PL_UID" ]; then PL_UID="$("$(sys_tool id)" -u)"; fi
  if [ "$PL_UID" = 0 ]; then
    fail "do not run this installer as root or with sudo. Karambit installs into your home folder." \
      "run the same command as your normal user, without sudo."
  fi

  # 2. OS. Do nothing that is specific to macOS before this check.
  if [ -z "$PL_OS" ]; then PL_OS="$("$(sys_tool uname)" -s)" || PL_OS=unknown; fi
  if [ "$PL_OS" != Darwin ]; then
    fail "Karambit runs on macOS on Apple Silicon only. This system is $PL_OS. Linux and Windows are on the roadmap."
  fi
  if [ "$UNINSTALL" = 1 ]; then return 0; fi

  # 3. Architecture. A shell under Rosetta says x86_64, but the Mac is Apple Silicon and the
  # binaries (arm64) run natively. sysctl tells the real hardware.
  if [ -z "$PL_ARCH" ]; then PL_ARCH="$(/usr/bin/uname -m)"; fi
  if [ "$PL_ARCH" != arm64 ]; then
    if [ -z "$PL_ROSETTA" ]; then
      PL_ROSETTA=0
      if [ "$(/usr/sbin/sysctl -n hw.optional.arm64 2>/dev/null)" = 1 ]; then PL_ROSETTA=1; fi
    fi
    if [ "$PL_ARCH" = x86_64 ] && [ "$PL_ROSETTA" = 1 ]; then
      if [ "$CHECK" = 0 ]; then say "note: this shell runs under Rosetta. The install is the native arm64 build."; fi
    else
      fail "this installer has builds for Apple Silicon (arm64) only. On an Intel Mac, build from source: https://github.com/AmazingCarbon/karambit#build-from-source"
    fi
  fi

  # 4. macOS version.
  if [ -z "$PL_VER" ]; then PL_VER="$(/usr/bin/sw_vers -productVersion)" || PL_VER=""; fi
  if ! valid_version "$PL_VER"; then
    fail "cannot read the macOS version of this Mac." "run: sw_vers -productVersion"
  fi
  if [ "$(ver_cmp "$PL_VER" "$MIN_MACOS")" = -1 ]; then
    fail "Karambit needs macOS $MIN_MACOS or newer. This Mac has macOS $PL_VER." \
      "update macOS, then run the installer again."
  fi
}

# net_error CODE WHAT [NAME]: print the cause and the fix for a failed download. CODE is the
# exit code of curl. WHAT is "latest" (the checksum file of the latest release), "version"
# (the checksum file of release NAME) or "file" (the file NAME). It prints only. The caller
# exits.
net_error() {
  case "$2" in
    latest) NE_WHAT="the checksum file of the latest release" ;;
    version) NE_WHAT="the checksum file of release $3" ;;
    *) NE_WHAT="$3" ;;
  esac
  NE_FIX=""
  case "$1" in
    6)
      NE_CAUSE="cannot download $NE_WHAT: the host name github.com cannot be resolved (DNS)."
      NE_FIX="check the network connection, then run the command again."
      ;;
    7|28)
      NE_CAUSE="cannot download $NE_WHAT: cannot connect to github.com, or the connection timed out."
      NE_FIX="check the network connection. Behind a proxy, set https_proxy (curl reads it)."
      ;;
    5|97)
      NE_CAUSE="cannot download $NE_WHAT: the proxy does not answer."
      NE_FIX="correct or unset the proxy variable (https_proxy, HTTPS_PROXY or ALL_PROXY)."
      ;;
    35|60|77)
      NE_CAUSE="cannot download $NE_WHAT: the TLS connection to github.com failed."
      NE_FIX="a proxy that inspects TLS, or a wrong system clock, can cause this. Check both."
      ;;
    22)
      case "$2" in
        latest)
          NE_CAUSE="no published release was found."
          NE_FIX="the latest release must be published and not marked as a pre-release."
          ;;
        version)
          NE_CAUSE="release $3 was not found."
          NE_FIX="check the version number. Releases: https://github.com/AmazingCarbon/karambit/releases"
          ;;
        *)
          NE_CAUSE="$3 was not found on GitHub."
          NE_FIX="run the installer again. If the file is still missing, the release is damaged."
          ;;
      esac
      ;;
    *)
      NE_CAUSE="the download of $NE_WHAT failed (curl exit $1)."
      NE_FIX="run the command again."
      ;;
  esac
  err_line "$NE_CAUSE"
  fix_line "$NE_FIX"
  if [ -n "${NOTHING:-}" ]; then printf '%s\n' "$NOTHING" >&2; fi
}

# net_get SUBPATH DEST: get one release file from GitHub. An empty DEST writes to stdout.
# This is the only place that builds the curl options. curl shows a progress bar only when
# it writes a file and stderr is a terminal.
net_get() {
  NG_URL="$BASE/$1"
  NG_DEST="$2"
  set -- --proto '=https' --proto-redir '=https' --tlsv1.2 --connect-timeout 30 \
    --retry 3 --retry-delay 2 -fSL
  if [ -n "$NG_DEST" ] && [ -t 2 ]; then set -- "$@" --progress-bar; else set -- "$@" -s; fi
  if [ -n "$NG_DEST" ]; then set -- "$@" -o "$NG_DEST"; fi
  /usr/bin/curl "$@" "$NG_URL"
}

# fetch SUBPATH DEST: get one release file. Test mode reads a local directory. A missing
# file gives exit code 22, as curl does for a 404 answer.
fetch() {
  if [ "$TEST_MODE" = 1 ]; then
    if [ ! -f "$TEST_DIR/$1" ]; then return 22; fi
    /bin/cat "$TEST_DIR/$1" > "$2"
  else
    net_get "$1" "$2"
  fi
}

# fetch_text SUBPATH: print one release file on stdout.
fetch_text() {
  if [ "$TEST_MODE" = 1 ]; then
    if [ ! -f "$TEST_DIR/$1" ]; then return 22; fi
    /bin/cat "$TEST_DIR/$1"
  else
    net_get "$1" ""
  fi
}

# resolve_release: read SHA256SUMS. Set TARGET_VER, TARBALL and TARBALL_SHA.
# The file must hold exactly one tarball line: "<64 hex>  karambit-<version>-macos-arm64.tar.gz".
resolve_release() {
  if [ "$HAVE_WANT" = 1 ]; then
    SUMS_PATH="download/v$WANT/SHA256SUMS"
    SUMS_WHAT=version
  else
    SUMS_PATH="latest/download/SHA256SUMS"
    SUMS_WHAT=latest
  fi
  SUMS_RC=0
  SUMS="$(fetch_text "$SUMS_PATH")" || SUMS_RC=$?
  if [ "$SUMS_RC" != 0 ]; then
    net_error "$SUMS_RC" "$SUMS_WHAT" "$WANT"
    exit 1
  fi

  SEL="$(printf '%s\n' "$SUMS" | /usr/bin/awk 'NF == 2 && $2 ~ /^karambit-[0-9][0-9A-Za-z.-]*-macos-arm64\.tar\.gz$/ { print }')"
  NSEL="$(printf '%s\n' "$SEL" | /usr/bin/awk 'END { print NR }')"
  if [ -z "$SEL" ] || [ "$NSEL" != 1 ]; then
    fail "the checksum file is not valid: it must hold exactly one karambit tarball line." "$SUMS_FIX"
  fi
  TARBALL_SHA="$(printf '%s\n' "$SEL" | /usr/bin/awk '{ print $1 }')"
  TARBALL="$(printf '%s\n' "$SEL" | /usr/bin/awk '{ print $2 }')"
  case "$TARBALL_SHA" in
    *[!0-9a-f]*) fail "the checksum file is not valid: the SHA-256 value is not 64 lower-case hex digits." "$SUMS_FIX" ;;
  esac
  if [ "${#TARBALL_SHA}" != 64 ]; then
    fail "the checksum file is not valid: the SHA-256 value is not 64 lower-case hex digits." "$SUMS_FIX"
  fi
  TARGET_VER="${TARBALL#karambit-}"
  TARGET_VER="${TARGET_VER%-macos-arm64.tar.gz}"
  if ! valid_version "$TARGET_VER"; then fail "the checksum file is not valid: the version in it is not valid." "$SUMS_FIX"; fi
  if [ "$HAVE_WANT" = 1 ] && [ "$TARGET_VER" != "$WANT" ]; then
    fail "the checksum file lists version $TARGET_VER, not the requested version $WANT." "$SUMS_FIX"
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

# verify_provenance FILE VERSION: set PROV_TEXT (a short text for activate.sh).
verify_provenance() {
  VP_NOTE="Only the checksum was checked."
  if ! command -v gh >/dev/null 2>&1; then
    if [ "$REQUIRE_PROV" = 1 ]; then
      fail "--require-provenance: gh is not installed, so the build provenance cannot be verified." \
        "install gh (https://cli.github.com), run 'gh auth login', then run the installer again. Or run it without --require-provenance."
    fi
    vline provenance yellow "NOT verified" ": gh is not installed. $VP_NOTE"
    PROV_TEXT="no (gh is not installed)"
    return 0
  fi
  if ! gh auth status --hostname github.com >/dev/null 2>&1 </dev/null; then
    if [ "$REQUIRE_PROV" = 1 ]; then
      fail "--require-provenance: gh is not signed in to github.com, so the build provenance cannot be verified." \
        "run 'gh auth login', then run the installer again. Or run it without --require-provenance."
    fi
    vline provenance yellow "NOT verified" ": gh is not signed in to github.com (run: gh auth login). $VP_NOTE"
    PROV_TEXT="no (gh is not signed in)"
    return 0
  fi
  if gh attestation verify "$1" --repo "$REPO" --hostname github.com \
    --signer-workflow "$REPO/.github/workflows/release.yml" \
    --source-ref "refs/tags/v$2" --deny-self-hosted-runners >/dev/null </dev/null; then
    vline provenance green verified " with gh (release workflow of $REPO, tag v$2)"
    PROV_TEXT="yes"
  else
    fail "the build provenance check failed for $TARBALL." \
      "do not install this release. If your gh is old, update it and try again. If the check fails again, report it at $ISSUES_URL"
  fi
}

# check_listing FILE TOP: look at the tarball entries BEFORE extraction.
# Names: all start with TOP/, none is absolute, none has a '..' component.
# Types: only regular files (-) and directories (d).
check_listing() {
  LIST_NAMES="$(/usr/bin/tar -tzf "$1")" || fail "cannot read the tarball entries." "$DAMAGED_FIX"
  LIST_TYPES="$(/usr/bin/tar -tvzf "$1")" || fail "cannot read the tarball entries." "$DAMAGED_FIX"
  if ! printf '%s\n' "$LIST_NAMES" | /usr/bin/awk -v top="$2/" '
    {
      seen = 1
      if (substr($0, 1, length(top)) != top) bad = 1
      if (substr($0, 1, 1) == "/") bad = 1
      n = split($0, parts, "/")
      for (i = 1; i <= n; i++) if (parts[i] == "..") bad = 1
    }
    END { if (!seen || bad) exit 1; exit 0 }'; then
    fail "the tarball holds an entry that is not allowed (a name outside $2/, an absolute name or a '..' name)." "$DAMAGED_FIX"
  fi
  if ! printf '%s\n' "$LIST_TYPES" | /usr/bin/awk '
    {
      seen = 1
      c = substr($0, 1, 1)
      if (c != "-" && c != "d") bad = 1
    }
    END { if (!seen || bad) exit 1; exit 0 }'; then
    fail "the tarball holds an entry that is not allowed (only regular files and directories are allowed)." "$DAMAGED_FIX"
  fi
}

# check_extracted ROOT: look at what tar wrote.
check_extracted() {
  NOT_PLAIN="$(/usr/bin/find "$TMP/x" ! -type f ! -type d)"
  if [ -n "$NOT_PLAIN" ]; then
    fail "the extracted tarball holds an entry that is not allowed (a symlink or a special file)." "$DAMAGED_FIX"
  fi
  for f in karambit karambit-se-helper activate.sh; do
    if [ ! -f "$1/$f" ] || [ -L "$1/$f" ]; then
      fail "the tarball does not hold a regular file $f." "$DAMAGED_FIX"
    fi
  done
  if [ "$CLI_ONLY" = 0 ] && { [ ! -d "$1/Karambit.app" ] || [ -L "$1/Karambit.app" ]; }; then
    fail "the tarball does not hold the directory Karambit.app." "$DAMAGED_FIX"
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
      fail "$f is not signed with a valid signature and the hardened runtime." "$DAMAGED_FIX"
    fi
  done
  if [ "$CLI_ONLY" = 0 ]; then
    if ! check_signed "$1/Karambit.app/Contents/MacOS/karambit-gui"; then
      fail "Karambit.app/Contents/MacOS/karambit-gui is not signed with a valid signature and the hardened runtime." "$DAMAGED_FIX"
    fi
    if ! /usr/bin/codesign --verify --deep --strict "$1/Karambit.app" >/dev/null 2>&1; then
      fail "Karambit.app does not pass the signature check (codesign --verify --deep --strict)." "$DAMAGED_FIX"
    fi
    if ! /usr/bin/cmp -s "$1/karambit-se-helper" "$1/Karambit.app/Contents/MacOS/karambit-se-helper"; then
      fail "the helper inside Karambit.app differs from karambit-se-helper." "$DAMAGED_FIX"
    fi
  fi
  vline signatures green ok " (ad hoc, hardened runtime; not notarized)"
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

# --------------------------------------------------------------------------- uninstall

# add_bad PATH REASON: record one failed proof of the uninstall.
add_bad() {
  BAD="$BAD  $1: $2$NL"
}

# prove_binary PATH IDENT: PATH must be a Karambit program of this user. IDENT is the
# codesign identifier without the build suffix. A real build has an identifier such as
# karambit-<40 hex digits>. A failed proof adds to BAD. It never runs the file.
prove_binary() {
  if [ -L "$1" ]; then add_bad "$1" "is a symbolic link"; return 0; fi
  if [ ! -f "$1" ]; then add_bad "$1" "is not a regular file"; return 0; fi
  if [ "$(/usr/bin/stat -f %u "$1")" != "$ME" ]; then add_bad "$1" "is not owned by you"; fi
  if ! check_signed "$1"; then add_bad "$1" "has no valid signature with the hardened runtime"; fi
  if ! /usr/bin/codesign -dv "$1" 2>&1 | /usr/bin/grep -Eq "^Identifier=$2(-[0-9a-f]+)?\$"; then
    add_bad "$1" "does not have the code signing identifier of a Karambit program ($2)"
  fi
}

# prove_app PATH: PATH must be the Karambit app of this user.
prove_app() {
  if [ -L "$1" ]; then add_bad "$1" "is a symbolic link"; return 0; fi
  if [ ! -d "$1" ]; then add_bad "$1" "is not a directory"; return 0; fi
  if [ "$(/usr/bin/stat -f %u "$1")" != "$ME" ]; then add_bad "$1" "is not owned by you"; fi
  PA_PLIST="$1/Contents/Info.plist"
  PA_GUI="$1/Contents/MacOS/karambit-gui"
  if [ -L "$1/Contents" ] || [ -L "$1/Contents/MacOS" ]; then add_bad "$1" "has a symbolic link in Contents"; return 0; fi
  if [ ! -f "$PA_PLIST" ] || [ -L "$PA_PLIST" ]; then
    add_bad "$1" "has no regular file Contents/Info.plist"
  else
    PA_ID="$(/usr/bin/plutil -extract CFBundleIdentifier raw -o - "$PA_PLIST" 2>/dev/null)" || PA_ID=""
    if [ "$PA_ID" != "$APP_ID" ]; then add_bad "$1" "does not have the bundle identifier $APP_ID"; fi
  fi
  if [ ! -f "$PA_GUI" ] || [ -L "$PA_GUI" ]; then add_bad "$1" "has no regular file Contents/MacOS/karambit-gui"; fi
}

# print_data: say which user data is kept. The uninstall never removes it.
print_data() {
  PD_LINES=""
  if [ -e "$KDIR" ] || [ -L "$KDIR" ]; then
    PD_LINES="$PD_LINES  $KDIR   (vault, keys, pins, configuration, audit log)$NL"
  fi
  for PD_SUB in "Application Support" WebKit Caches; do
    PD_PATH="$HOME/Library/$PD_SUB/$APP_ID"
    if [ -e "$PD_PATH" ] || [ -L "$PD_PATH" ]; then PD_LINES="$PD_LINES  $PD_PATH   (app data)$NL"; fi
  done
  if [ -z "$PD_LINES" ]; then
    say "No Karambit data folder was found."
  else
    say "Your data was NOT removed:"
    printf '%s' "$PD_LINES"
  fi
}

# print_vault_note VERSION: say that the vault trusts the build that was removed. The vault
# keeps SHA-256 pins of the binaries, and a new build can only be added by an installed,
# trusted build. A release of one version is always the same bytes. VERSION may be empty.
print_vault_note() {
  if [ ! -d "$KDIR/keys" ]; then return 0; fi
  if [ -z "$1" ]; then
    say "Your vault trusts the Karambit build that you removed. A different build cannot open it."
    say "Install the same version again first, then run 'karambit update'."
    say "This works when the removed copy came from a release. A copy built from source cannot be downloaded again."
    return 0
  fi
  say "Your vault trusts the Karambit build that you removed ($1). A different build cannot open it."
  say "To use the vault again later, install that same version first, then update:"
  say "  curl -fsSL https://karambit.carbonx1.in/install.sh | sh -s -- --version $1"
  say "  karambit update"
  say "This works when the removed copy came from a release. A copy built from source cannot be downloaded again."
}

# remove_path KIND PATH: remove one proven path. KIND is file or app. A path that became a
# symbolic link after the proof is refused. Afterwards the path must be gone.
remove_path() {
  if [ -L "$2" ]; then
    fail "$2 changed while the uninstall was running (it is a symbolic link now). It was not removed." \
      "check the file, then run the uninstall again." ""
  fi
  if [ "$1" = app ]; then /bin/rm -rf -- "$2"; else /bin/rm -f -- "$2"; fi
  if [ -e "$2" ] || [ -L "$2" ]; then
    fail "cannot remove $2. This script never uses sudo." \
      "check who owns the path and what protects it, then remove it by hand." ""
  fi
  detail "removed $2"
}

# uninstall_main: remove the CLI, the helper and the app. It keeps all user data.
uninstall_main() {
  U_CLI="$BIN/karambit"
  U_HELPER="$BIN/karambit-se-helper"
  U_APP="$APPS/Karambit.app"
  KDIR="${KARAMBIT_DIR:-$HOME/.local/share/karambit}"
  ME="$(/usr/bin/id -u)"
  for tool in /usr/bin/codesign /usr/bin/stat /usr/bin/plutil /usr/bin/grep /usr/bin/sed /bin/ps /bin/rm; do
    if [ ! -x "$tool" ]; then fail "required tool not found: $tool"; fi
  done

  # 1. Prove every item that exists, before anything is stopped or removed.
  step 1 3 "Check what is installed"
  U_VER=""
  HAS_CLI=0
  HAS_HELPER=0
  HAS_APP=0
  if [ -e "$U_CLI" ] || [ -L "$U_CLI" ]; then HAS_CLI=1; fi
  if [ -e "$U_HELPER" ] || [ -L "$U_HELPER" ]; then HAS_HELPER=1; fi
  if [ -e "$U_APP" ] || [ -L "$U_APP" ]; then HAS_APP=1; fi
  if [ "$HAS_CLI" = 0 ] && [ "$HAS_HELPER" = 0 ] && [ "$HAS_APP" = 0 ]; then
    say "Karambit is not installed in $BIN or $APPS. Nothing to remove."
    print_data
    exit 0
  fi
  BAD=""
  MANUAL=""
  CLI_NOTE=""
  if [ "$HAS_CLI" = 1 ]; then
    BAD0="$BAD"
    prove_binary "$U_CLI" karambit
    if [ "$BAD" = "$BAD0" ]; then
      # The file passed every other proof. Only now it is run, and only for its version.
      CLI_OUT="$("$U_CLI" --version 2>/dev/null </dev/null)" || CLI_OUT=""
      CLI_VER="${CLI_OUT#karambit }"
      case "$CLI_OUT" in
        "karambit "*) if valid_version "$CLI_VER"; then CLI_NOTE=" ($CLI_OUT)"; U_VER="$CLI_VER"; fi ;;
      esac
      if [ -z "$CLI_NOTE" ]; then add_bad "$U_CLI" "does not print 'karambit <version>' for --version"; fi
    fi
    if [ "$BAD" != "$BAD0" ]; then MANUAL="$MANUAL  rm -- '$U_CLI'$NL"; fi
  fi
  if [ "$HAS_HELPER" = 1 ]; then
    BAD0="$BAD"
    prove_binary "$U_HELPER" karambit-se-helper
    if [ "$BAD" != "$BAD0" ]; then MANUAL="$MANUAL  rm -- '$U_HELPER'$NL"; fi
  fi
  if [ "$HAS_APP" = 1 ]; then
    BAD0="$BAD"
    prove_app "$U_APP"
    if [ "$BAD" != "$BAD0" ]; then MANUAL="$MANUAL  rm -r -- '$U_APP'$NL"; fi
  fi
  if [ "$HAS_CLI" = 1 ]; then detail "$(printf '%-8s%s%s' CLI "$U_CLI" "$CLI_NOTE")"; else detail "$(printf '%-8s%s' CLI 'not installed')"; fi
  if [ "$HAS_HELPER" = 1 ]; then detail "$(printf '%-8s%s' helper "$U_HELPER")"; else detail "$(printf '%-8s%s' helper 'not installed')"; fi
  if [ "$HAS_APP" = 1 ]; then detail "$(printf '%-8s%s' app "$U_APP")"; else detail "$(printf '%-8s%s' app 'not installed')"; fi
  if [ -n "$BAD" ]; then
    err_line "some files are not proven to be Karambit files, so the uninstall does not remove anything:"
    printf '%s' "$BAD" >&2
    fix_line "if you are sure that you want to remove them, remove them by hand:"
    printf '%s' "$MANUAL" >&2
    printf '%s\n' "$NOTHING" >&2
    exit 1
  fi
  # An open app would keep running from files that are gone. ps prints the full path of each
  # process. grep -Fx matches the whole line, as a fixed string.
  if [ "$HAS_APP" = 1 ] &&
    /bin/ps -axo comm= 2>/dev/null | /usr/bin/grep -Fxq -- "$U_APP/Contents/MacOS/karambit-gui"; then
    fail "Karambit.app is open." "quit Karambit, then run the uninstall again."
  fi

  # 2. Stop the daemon. A daemon that keeps running after its files are gone still serves
  # leases from the old binary, so the uninstall must not leave that state. 'daemon stop'
  # is for a human in a plain terminal: an agent or an SSH session gets a non-zero exit.
  step 2 3 "Stop the daemon"
  if [ "$HAS_CLI" = 1 ]; then
    DS_RC=0
    DS_OUT="$("$U_CLI" daemon stop 2>&1 </dev/null)" || DS_RC=$?
    if [ -n "$DS_OUT" ]; then
      printf '%s\n' "$DS_OUT" | /usr/bin/sed 's/^/      /'
    else
      detail "the daemon stop command finished"
    fi
    if [ "$DS_RC" != 0 ]; then
      fail "cannot stop the Karambit daemon (exit $DS_RC)." \
        "run the uninstall from a plain terminal, not from an agent or an SSH session."
    fi
  else
    detail "no CLI is installed, so no daemon stop was run"
  fi

  # 3. Remove. The app first, the helper next, the CLI last. Only these three names are
  # removed, never the folders that hold them.
  step 3 3 "Remove the files"
  if [ "$HAS_APP" = 1 ]; then remove_path app "$U_APP"; fi
  if [ "$HAS_HELPER" = 1 ]; then remove_path file "$U_HELPER"; fi
  if [ "$HAS_CLI" = 1 ]; then remove_path file "$U_CLI"; fi

  say ""
  say "Karambit is removed."
  print_data
  print_vault_note "$U_VER"
  say "To install again: curl -fsSL https://karambit.carbonx1.in/install.sh | sh"
  exit 0
}

# --------------------------------------------------------------------------- main

main() {
  set -eu
  umask 022
  LC_ALL=C
  export LC_ALL
  REPO=AmazingCarbon/karambit
  BASE="https://github.com/$REPO/releases"
  ISSUES_URL="https://github.com/$REPO/issues"
  # The lowest macOS version that Karambit supports. It must equal minimumSystemVersion in
  # app/src-tauri/tauri.conf.json and the .macOS(.v13) platform in se-helper/Package.swift.
  MIN_MACOS=13.0
  # The bundle identifier of the app. It must equal identifier in app/src-tauri/tauri.conf.json.
  APP_ID=dev.local.karambit
  NL='
'
  CHECK=0
  CLI_ONLY=0
  UPDATE=0
  REQUIRE_PROV=0
  UNINSTALL=0
  WANT=""
  HAVE_WANT=0
  TMP=""
  NOTHING=""
  PROV_TEXT=""
  SUMS_FIX="run the installer again. If it fails again, report it at $ISSUES_URL"
  DAMAGED_FIX="do not install this release. Run the installer again. If it fails again, report it at $ISSUES_URL"

  setup_colour
  parse_args "$@"
  if [ "$UNINSTALL" = 1 ]; then
    NOTHING="Nothing was removed."
  elif [ "$CHECK" = 1 ]; then
    NOTHING="Nothing was changed."
  else
    NOTHING="Nothing was installed."
  fi
  if [ -z "${HOME:-}" ]; then fail "HOME is not set." "set HOME to your home folder, then run the installer again."; fi
  BIN="${KARAMBIT_BIN_DIR:-$HOME/.local/bin}"
  APPS="${KARAMBIT_APP_DIR:-$HOME/Applications}"
  # Step 15 changes into the temp directory. A relative path would then point inside it,
  # so both paths are made absolute against the directory the user started in.
  case "$BIN" in /*) ;; *) BIN="$PWD/$BIN" ;; esac
  case "$APPS" in /*) ;; *) APPS="$PWD/$APPS" ;; esac
  # A trailing slash would change the text of the paths that are shown and compared.
  while [ "${BIN%/}" != "$BIN" ]; do BIN="${BIN%/}"; done
  while [ "${APPS%/}" != "$APPS" ]; do APPS="${APPS%/}"; done
  if [ -z "$BIN" ] || [ -z "$APPS" ]; then
    fail "an install folder is empty or is the root folder." "check KARAMBIT_BIN_DIR and KARAMBIT_APP_DIR."
  fi
  setup_test_mode
  if [ "$HAVE_WANT" = 1 ]; then
    WANT="${WANT#v}"
    if ! valid_version "$WANT"; then fail "not a valid version: $WANT" "use a version such as 0.1.0."; fi
  fi

  if [ "$UNINSTALL" = 1 ]; then
    say "Karambit uninstall"
    say ""
  elif [ "$CHECK" = 0 ]; then
    say "Karambit installer (macOS on Apple Silicon)"
    say ""
  fi

  # 1. The machine.
  check_machine
  if [ "$UNINSTALL" = 1 ]; then uninstall_main; fi

  # 2. Tools.
  for tool in /usr/bin/curl /usr/bin/tar /usr/bin/shasum /usr/bin/codesign; do
    if [ ! -x "$tool" ]; then fail "required tool not found: $tool"; fi
  done

  # 3. --update, and the CLI-only rule. Both run before any network use.
  if [ "$UPDATE" = 1 ]; then
    if [ ! -f "$BIN/karambit" ] || [ ! -x "$BIN/karambit" ]; then
      fail "karambit is not installed in $BIN, so there is nothing to update." \
        "run the installer without --update."
    fi
    if [ ! -e "$APPS/Karambit.app" ] && [ ! -L "$APPS/Karambit.app" ]; then CLI_ONLY=1; fi
  fi
  # This rule is skipped for --check: --check writes nothing, and activate.sh checks the rule
  # again before any write.
  if [ "$CHECK" = 0 ] && [ "$CLI_ONLY" = 1 ] && { [ -e "$APPS/Karambit.app" ] || [ -L "$APPS/Karambit.app" ]; }; then
    fail "a CLI-only install does not update the app. The installed app at $APPS/Karambit.app would stay on the old build while the CLI, the daemon and the helper change." \
      "run the installer without --cli-only, or remove the app first: $APPS/Karambit.app" \
      "Nothing was changed."
  fi

  # 6. Resolve the release, then compare it with what is installed.
  step 1 4 "Find the release"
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
  if [ "$HAVE_WANT" = 1 ]; then
    detail "release $TARGET_VER (asked for with --version)"
  else
    detail "latest release: $TARGET_VER"
  fi
  if [ -n "$INST" ]; then detail "installed: $INST"; else detail "installed: none"; fi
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
  step 2 4 "Download"
  detail "$TARBALL"
  DL_RC=0
  fetch "download/v$TARGET_VER/$TARBALL" "$TMP/$TARBALL" || DL_RC=$?
  if [ "$DL_RC" != 0 ]; then
    net_error "$DL_RC" file "$TARBALL"
    exit 1
  fi
  step 3 4 "Verify"
  GOT_SHA="$(/usr/bin/shasum -a 256 "$TMP/$TARBALL" | /usr/bin/awk '{ print $1 }')"
  if [ "$GOT_SHA" != "$TARBALL_SHA" ]; then
    fail "SHA-256 mismatch for $TARBALL: expected $TARBALL_SHA, got $GOT_SHA." "$DAMAGED_FIX"
  fi
  vline checksum green ok " (SHA-256 from the release)"

  # 11. Provenance.
  verify_provenance "$TMP/$TARBALL" "$TARGET_VER"

  # 12-13. Check the entries, then extract.
  TOP="karambit-$TARGET_VER-macos-arm64"
  check_listing "$TMP/$TARBALL" "$TOP"
  /bin/mkdir "$TMP/x"
  /usr/bin/tar -xzf "$TMP/$TARBALL" -C "$TMP/x" || fail "cannot extract $TARBALL." "$DAMAGED_FIX"
  ROOT="$TMP/x/$TOP"
  check_extracted "$ROOT"
  vline contents green ok " (regular files and folders only, all in one folder)"

  # 14. Signatures.
  check_signatures "$ROOT"

  # 15. Activate. No exec: the trap must remove $TMP. activate.sh prints what was verified.
  step 4 4 "Install"
  KARAMBIT_INSTALL_VERIFIED="checksum yes, provenance $PROV_TEXT, signatures yes"
  export KARAMBIT_INSTALL_VERIFIED
  set -- --cli "$ROOT/karambit" --helper "$ROOT/karambit-se-helper" --bin-dir "$BIN" --app-dir "$APPS"
  if [ "$CLI_ONLY" = 0 ]; then set -- "$@" --app "$ROOT/Karambit.app"; fi
  # Run activate.sh from inside its directory. Do not put the temp path in the arguments
  # of sh. Agent detection reads the path segments of the first arguments of every process
  # in the caller chain. A temp segment such as "pi" would make it refuse a human as an agent.
  # The --cli, --helper and --app values stay absolute: they come later in the list.
  RC=0
  (cd "$ROOT" && /bin/sh ./activate.sh "$@") || RC=$?
  if [ "$RC" != 0 ]; then
    err_line "the install step stopped (exit $RC). Read the messages above."
  fi
  exit "$RC"
}

{ main "$@"; }
