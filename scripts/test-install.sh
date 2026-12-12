#!/bin/bash
# shellcheck disable=SC2329  # helper functions are called by name through expect()
# Offline test of scripts/activate.sh, scripts/pack-release.sh and scripts/karambit-install.sh.
#
# Needs only cc, codesign, tar and shasum (the Xcode command line tools). No network.
# It never touches the real home: every script under test runs through ONE wrapper
# (run_env) with `env -i`, a scratch HOME, a scratch TMPDIR and a PATH without gh.
# The installer runs in test mode: the release files come from a local directory, and
# every check (checksum, tar entries, signatures, provenance) still runs.
# The binaries are small C stubs. They are never real Karambit binaries.
#
# Usage: bash scripts/test-install.sh
#        bash scripts/test-install.sh --transcript
# --transcript runs only the setup and one fresh install (the script text on stdin of sh,
# as `curl | sh` does). It prints what the install wrote, with the scratch home as $HOME.
# That text is for the documentation. No test case runs.
set -u

REPO="$(cd "$(dirname "$0")/.." && pwd)"
INSTALL="$REPO/scripts/karambit-install.sh"
ACTIVATE="$REPO/scripts/activate.sh"
PACK="$REPO/scripts/pack-release.sh"

TRANSCRIPT=0
case "${1:-}" in
  "") ;;
  --transcript) TRANSCRIPT=1 ;;
  *) echo "usage: bash scripts/test-install.sh [--transcript]" >&2; exit 2 ;;
esac

for tool in cc codesign tar shasum; do
  if ! command -v "$tool" >/dev/null 2>&1; then
    echo "test-install.sh: $tool is needed (install the Xcode command line tools)" >&2
    exit 1
  fi
done
if [ ! -x /usr/bin/vtool ]; then
  echo "test-install.sh: /usr/bin/vtool is needed (install the Xcode command line tools)" >&2
  exit 1
fi

# The scratch directory has a physical path (no symlink). ps prints the physical path of a
# running program, and the uninstall compares it with the install path.
SCRATCH="$(cd "$(mktemp -d)" && pwd -P)" || exit 1
BG_PIDS=""
stop_bg() {  # stop the background stub processes of the "app is open" case
  local pid
  for pid in $BG_PIDS; do kill "$pid" 2>/dev/null; wait "$pid" 2>/dev/null; done
  BG_PIDS=""
}
cleanup() { stop_bg; rm -rf "$SCRATCH"; }
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
trap 'exit 129' HUP

PASSED=0
FAILED=0
CASE_NAME=""
CASE_ERRS=""

# Per-case state, set by new_env.
CASE_DIR=""
H=""
T=""
BIN=""
APPS=""
LOG=""
REL=""
RUN_PATH="/usr/bin:/bin"
STDIN_FILE="/dev/null"
RUN_CWD=""
XENV=()
RC=0
SNAP0=""

die() {
  echo "test-install.sh: $*" >&2
  exit 1
}

# ---------------------------------------------------------------- test harness

new_env() {  # new_env NAME: a fresh scratch home and temp dir
  CASE_DIR="$SCRATCH/case_$1"
  rm -rf "$CASE_DIR"
  mkdir -p "$CASE_DIR/home" "$CASE_DIR/tmp"
  H="$CASE_DIR/home"
  T="$CASE_DIR/tmp"
  BIN="$H/bin"
  APPS="$H/Applications"
  LOG="$CASE_DIR/stub.log"
  : > "$LOG"
  XENV=()
  RUN_PATH="/usr/bin:/bin"
  STDIN_FILE="/dev/null"
  RUN_CWD=""
  REL="$REL_OK"
}

# run_env CMD ARGS...: the ONE wrapper. It sets RC; stdout and stderr go to $CASE_DIR/out and /err.
# KARAMBIT_DIR is never set, so the vault path is inside the scratch HOME.
run_env() {
  if [ -z "$REL" ]; then die "internal error: no test release directory (the installer would use the network)"; fi
  # RUN_CWD (a directory inside the scratch home) is the working directory when it is set.
  # XENV comes after the fixed variables; env takes the last value of a name.
  (
    if [ -n "$RUN_CWD" ]; then cd "$RUN_CWD" || exit 125; fi
    exec /usr/bin/env -i HOME="$H" TMPDIR="$T" PATH="$RUN_PATH" \
      KARAMBIT_BIN_DIR="$BIN" KARAMBIT_APP_DIR="$APPS" \
      KARAMBIT_INSTALL_TEST_RELEASES="$REL" KARAMBIT_STUB_LOG="$LOG" \
      ${XENV[@]+"${XENV[@]}"} "$@"
  ) < "$STDIN_FILE" > "$CASE_DIR/out" 2> "$CASE_DIR/err"
  RC=$?
  if [ -n "$(find "$T" -mindepth 1 -maxdepth 1)" ]; then
    CASE_ERRS="$CASE_ERRS  expected: the script removes its temp files (left: $(find "$T" -mindepth 1 -maxdepth 1 | head -3 | tr '\n' ' '))"$'\n'
    rm -rf "${T:?}"/* "${T:?}"/.[!.]* 2>/dev/null
  fi
}

run_inst() {  # run_inst SHELL ARGS...: run the installer
  local sh="$1"
  shift
  run_env "$sh" "$INSTALL" "$@"
  expect "stderr has the TEST MODE line" has_err 'TEST MODE: release files come from the local directory'
}

begin_case() {
  CASE_NAME="$1"
  CASE_ERRS=""
}

end_case() {
  if [ -z "$CASE_ERRS" ]; then
    echo "ok - $CASE_NAME"
    PASSED=$((PASSED + 1))
  else
    echo "FAIL - $CASE_NAME"
    printf '%s' "$CASE_ERRS"
    echo "  --- last stdout ---"
    sed 's/^/  | /' "$CASE_DIR/out"
    echo "  --- last stderr ---"
    sed 's/^/  | /' "$CASE_DIR/err"
    echo "  --- stub log ---"
    sed 's/^/  | /' "$LOG"
    FAILED=$((FAILED + 1))
  fi
}

expect() {  # expect DESCRIPTION CMD...
  local desc="$1"
  shift
  if ! "$@" >/dev/null 2>&1; then CASE_ERRS="$CASE_ERRS  expected: $desc"$'\n'; fi
}

has_text() { grep -qF -- "$1" "$CASE_DIR/out" "$CASE_DIR/err"; }
has_out() { grep -qF -- "$1" "$CASE_DIR/out"; }
has_err() { grep -qF -- "$1" "$CASE_DIR/err"; }
lacks_text() { ! has_text "$1"; }
log_has() { grep -q -- "$1" "$LOG"; }
log_lacks() { ! grep -q -- "$1" "$LOG"; }

snapshot() {  # one line per entry of the scratch home: kind, path, mode, size, SHA-256
  (
    cd "$H" || exit 1
    /usr/bin/find . | LC_ALL=C sort | while IFS= read -r p; do
      if [ -L "$p" ]; then
        printf 'L %s -> %s\n' "$p" "$(readlink "$p")"
      elif [ -d "$p" ]; then
        printf 'D %s %s\n' "$p" "$(stat -f %Lp "$p")"
      else
        printf 'F %s %s %s\n' "$p" "$(stat -f '%Lp %z' "$p")" "$(shasum -a 256 < "$p" | cut -d' ' -f1)"
      fi
    done
  )
}
take_snap() { SNAP0="$(snapshot)"; }
snap_same() { [ "$(snapshot)" = "$SNAP0" ]; }

rc_zero() { [ "$RC" -eq 0 ]; }
rc_nonzero() { [ "$RC" -ne 0 ]; }

# ---------------------------------------------------------------- fixtures

STUBS="$SCRATCH/stubs"
mkdir -p "$STUBS"

write_stub_source() {
  cat > "$SCRATCH/stub.c" <<'EOF'
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>
#ifndef STUB_BANNER
#define STUB_BANNER "karambit"
#endif
#ifndef STUB_NAME
#define STUB_NAME "stub"
#endif
#ifndef STUB_VERSION
#define STUB_VERSION "0.0.0"
#endif
static int make_keys_dir(const char *home, char *path, size_t size) {
  int len = snprintf(path, size, "%s/.local/share/karambit/keys", home);
  if (len < 0 || (size_t)len >= size) return -1;
  for (char *end = path + strlen(home) + 1; ; end++) {
    if (*end != '/' && *end != '\0') continue;
    char separator = *end;
    *end = '\0';
    if (mkdir(path, 0700) != 0 && errno != EEXIST) return -1;
    if (separator == '\0') return 0;
    *end = separator;
  }
}

static int write_stub_pin(const char *dir, const char *name) {
  char path[PATH_MAX];
  int len = snprintf(path, sizeof(path), "%s/%s", dir, name);
  if (len < 0 || (size_t)len >= sizeof(path)) return -1;
  int fd = open(path, O_WRONLY | O_CREAT | O_EXCL, 0600);
  if (fd < 0) return errno == EEXIST ? 0 : -1;
  const char body[] = "synthetic " STUB_NAME "\n";
  ssize_t written = write(fd, body, sizeof(body) - 1);
  int closed = close(fd);
  return written == sizeof(body) - 1 && closed == 0 ? 0 : -1;
}

/* The status self-test can bootstrap the daemon pin and then the helper pin.
   Use synthetic pin contents under the scratch HOME. */
static int bootstrap_stub_pins(void) {
  const char *home = getenv("HOME");
  char dir[PATH_MAX];
  char path[PATH_MAX];
  if (home == NULL || *home == '\0' || make_keys_dir(home, dir, sizeof(dir)) != 0) return -1;
  const char *key_files[] = {"bio.key", "open.key", "agent.key", "pub.json"};
  for (size_t i = 0; i < sizeof(key_files) / sizeof(key_files[0]); i++) {
    int len = snprintf(path, sizeof(path), "%s/%s", dir, key_files[i]);
    if (len < 0 || (size_t)len >= sizeof(path)) return -1;
    if (access(path, F_OK) == 0) return 0;
  }
  if (write_stub_pin(dir, "daemon.sha256") != 0) return -1;
  return write_stub_pin(dir, "helper.sha256");
}

/* A stand-in for a Karambit binary.
   --version prints the version and is not logged (the installer calls it to read the
   installed version). "sleep" waits 60 seconds (the "app is open" case kills it). "status"
   prints one line. With KARAMBIT_STUB_PIN=mismatch, "status" does what the real karambit does
   when its binary is not on the pin list of the vault (crates/core/src/daemon.rs,
   verify_daemon; crates/cli/src/main.rs, main): one line on stderr, exit 1.
   Any other call is logged as: NAME ARG1 ARG2 ... */
int main(int argc, char **argv) {
  const char *log;
  const char *fail;
  int i;
  if (argc > 1 && strcmp(argv[1], "--version") == 0) {
    printf("%s %s\n", STUB_BANNER, STUB_VERSION);
    return 0;
  }
  if (argc > 1 && strcmp(argv[1], "sleep") == 0) {
    sleep(60);
    return 0;
  }
  log = getenv("KARAMBIT_STUB_LOG");
  if (log != NULL && *log != '\0') {
    FILE *f = fopen(log, "a");
    if (f != NULL) {
      fputs(STUB_NAME, f);
      for (i = 1; i < argc; i++) {
        fputc(' ', f);
        fputs(argv[i], f);
      }
      fputc('\n', f);
      fclose(f);
    }
  }
  fail = getenv("KARAMBIT_STUB_FAIL");
  if (fail != NULL && argc > 1 && strcmp(fail, argv[1]) == 0 && strcmp(fail, "status") != 0) return 1;
  if (argc > 1 && strcmp(argv[1], "status") == 0) {
    const char *pin = getenv("KARAMBIT_STUB_PIN");
    if (pin != NULL && strcmp(pin, "mismatch") == 0) {
      fprintf(stderr, "karambit: refusing to use an unverified daemon: %s is not the pinned karambit (see `karambit helper pin`)\n", argv[0]);
      return 1;
    }
    if (bootstrap_stub_pins() != 0) {
      fprintf(stderr, "stub status: could not bootstrap test pins\n");
      return 1;
    }
    if (fail != NULL && strcmp(fail, "status") == 0) return 1;
    printf("stub status: all good\n");
  }
  return 0;
}
EOF
}

# Real builds get identifiers such as karambit-<40 hex digits> from codesign.
ID_CLI="karambit-55554944260b3d66daaa35349a9381449ad72574"
ID_HELPER="karambit-se-helper-55554944e5208220f7b83fe59a7f0fec9912cb05"

# build_stub OUT NAME VERSION [nosign]: sign as install.sh does, unless nosign.
# (cc signs ad hoc on Apple Silicon, but without the hardened runtime flag.)
# A NAME that starts with cli gets the CLI identifier, helper the helper identifier.
# Environment of the call: STUB_MIN (minimum macOS, default 13.0), STUB_IDENT (another
# identifier), STUB_BANNER_TEXT (the first word that --version prints).
build_stub() {
  local ident=""
  case "$2" in
    cli*) ident="$ID_CLI" ;;
    helper*) ident="$ID_HELPER" ;;
  esac
  if [ -n "${STUB_IDENT:-}" ]; then ident="$STUB_IDENT"; fi
  cc "-mmacosx-version-min=${STUB_MIN:-13.0}" -o "$1" "-DSTUB_NAME=\"$2\"" "-DSTUB_VERSION=\"$3\"" \
    "-DSTUB_BANNER=\"${STUB_BANNER_TEXT:-karambit}\"" "$SCRATCH/stub.c" || die "cc failed for $1"
  if [ "${4:-}" != nosign ]; then
    codesign --force --sign - --options runtime ${ident:+--identifier "$ident"} "$1" >/dev/null 2>&1 || die "codesign failed for $1"
  fi
}

# make_app DIR GUI_STUB HELPER_STUB [BUNDLE_ID]: a fake Karambit.app, sealed as install.sh does.
# The default bundle identifier is the real one (APP_ID_REAL).
APP_ID_REAL="dev.local.karambit"
make_app() {
  mkdir -p "$1/Contents/MacOS"
  cat > "$1/Contents/Info.plist" <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>CFBundleExecutable</key><string>karambit-gui</string>
  <key>CFBundleIdentifier</key><string>${4:-$APP_ID_REAL}</string>
  <key>CFBundleName</key><string>Karambit</string>
  <key>CFBundlePackageType</key><string>APPL</string>
  <key>CFBundleVersion</key><string>1</string>
</dict>
</plist>
EOF
  cp "$2" "$1/Contents/MacOS/karambit-gui"
  cp "$3" "$1/Contents/MacOS/karambit-se-helper"
  codesign --force --sign - --options runtime "$1/Contents/MacOS/karambit-gui" >/dev/null 2>&1 || die "codesign failed (gui)"
  codesign --force --sign - --options runtime "$1" >/dev/null 2>&1 || die "codesign failed (bundle)"
  codesign --verify --deep --strict "$1" || die "the fake app does not verify"
}

# pack_release VERSION CLI APP OUTDIR: the REAL pack-release.sh, through the wrapper.
pack_release() {
  run_env /bin/sh "$PACK" --version "$1" --cli "$2" --helper "$STUBS/helper" --app "$3" --out "$4"
  if [ "$RC" -ne 0 ]; then
    cat "$CASE_DIR/err" >&2
    die "pack-release.sh failed for version $1"
  fi
}

REL_OK="$SCRATCH/rel"
TOP9="karambit-9.9.9-macos-arm64"
TAR9="$TOP9.tar.gz"
APP998="$SCRATCH/app998/Karambit.app"
APP999="$SCRATCH/app999/Karambit.app"

setup() {
  REL_OK="$SCRATCH/rel"
  new_env setup
  write_stub_source
  build_stub "$STUBS/cli998" cli998 9.9.8
  build_stub "$STUBS/cli999" cli999 9.9.9
  build_stub "$STUBS/cli9910" cli9910 9.9.10
  build_stub "$STUBS/cli999_unsigned" cli999 9.9.9 nosign
  build_stub "$STUBS/cli_rc1" clirc1 9.9.9-rc1
  # Signed WITHOUT the hardened runtime, but its identifier looks like a runtime flag.
  # codesign -dv prints it on an Identifier= line. Only the CodeDirectory line may count.
  build_stub "$STUBS/cli999_fakeflag" cli999 9.9.9 nosign
  codesign --force --sign - --identifier 'flags=0x0(runtime)' "$STUBS/cli999_fakeflag" >/dev/null 2>&1 || die "codesign failed (fakeflag)"
  codesign -dv "$STUBS/cli999_fakeflag" 2>&1 | grep -qxF 'Identifier=flags=0x0(runtime)' || die "the fakeflag stub has no Identifier=flags=0x0(runtime) line"
  codesign -dv "$STUBS/cli999_fakeflag" 2>&1 | grep -q 'flags=.*runtime' || die "the old test would not match the fakeflag stub"
  if codesign -dv "$STUBS/cli999_fakeflag" 2>&1 | grep -Eq '^CodeDirectory .*flags=0x[0-9a-fA-F]+\([^)]*runtime[^)]*\)'; then die "the fakeflag stub has the runtime flag"; fi
  build_stub "$STUBS/helper" helper 0
  build_stub "$STUBS/helper_other" helper_other 0
  # Stubs that the uninstall and the pack checks must refuse.
  STUB_IDENT="other-tool-id" build_stub "$STUBS/cli999_badid" cli999 9.9.9
  STUB_IDENT="other-tool-id" build_stub "$STUBS/helper_badid" helper 0
  STUB_BANNER_TEXT="other-tool" build_stub "$STUBS/cli999_otherbanner" cli999 9.9.9
  STUB_MIN="14.0" build_stub "$STUBS/cli999_min14" cli999 9.9.9
  STUB_MIN="14.0" build_stub "$STUBS/helper_min14" helper 0
  STUB_MIN="14.0" build_stub "$STUBS/gui999_min14" gui999 9.9.9
  build_stub "$STUBS/gui998" gui998 9.9.8
  build_stub "$STUBS/gui999" gui999 9.9.9
  mkdir -p "$SCRATCH/app998" "$SCRATCH/app999"
  make_app "$APP998" "$STUBS/gui998" "$STUBS/helper"
  make_app "$APP999" "$STUBS/gui999" "$STUBS/helper"

  pack_release 9.9.8 "$STUBS/cli998" "$APP998" "$SCRATCH/pack998"
  pack_release 9.9.9 "$STUBS/cli999" "$APP999" "$SCRATCH/pack999"
  pack_release 9.9.9-rc1 "$STUBS/cli_rc1" "$APP999" "$SCRATCH/packrc1"
  # Lay the files out as the installer fetches them.
  mkdir -p "$REL_OK/latest/download" "$REL_OK/download/v9.9.8" "$REL_OK/download/v9.9.9"
  cp "$SCRATCH"/pack999/* "$REL_OK/download/v9.9.9/"
  cp "$SCRATCH"/pack998/* "$REL_OK/download/v9.9.8/"
  cp "$SCRATCH/pack999/SHA256SUMS" "$REL_OK/latest/download/SHA256SUMS"
  # A second tree whose latest release is 9.9.9-rc1.
  cp -R "$REL_OK" "$SCRATCH/rel_rc1"
  mkdir -p "$SCRATCH/rel_rc1/download/v9.9.9-rc1"
  cp "$SCRATCH"/packrc1/* "$SCRATCH/rel_rc1/download/v9.9.9-rc1/"
  cp "$SCRATCH/packrc1/SHA256SUMS" "$SCRATCH/rel_rc1/latest/download/SHA256SUMS"
  [ "$(wc -l < "$SCRATCH/pack999/SHA256SUMS" | tr -d ' ')" = 2 ] || die "SHA256SUMS must have two lines"
}

# put_installed CLI_STUB [APP_DIR]: an installed state in the scratch home.
put_installed() {
  mkdir -p "$BIN"
  install -m 0755 "$1" "$BIN/karambit"
  install -m 0755 "$STUBS/helper" "$BIN/karambit-se-helper"
  if [ -n "${2:-}" ]; then
    mkdir -p "$APPS"
    cp -R "$2" "$APPS/Karambit.app"
  fi
}
put_vault() {
  local keys="$H/.local/share/karambit/keys"
  mkdir -p "$keys"
  : > "$keys/bio.key"
  : > "$keys/open.key"
}

# copy_rel NAME: a writable copy of the good release tree. Sets RELX.
copy_rel() {
  RELX="$SCRATCH/rel_$1"
  rm -rf "$RELX"
  cp -R "$REL_OK" "$RELX"
}

# rel_with_tarball NAME TGZ: a release tree whose 9.9.9 tarball is TGZ, with a MATCHING
# SHA256SUMS, so that only the later checks can stop it. Sets RELX.
rel_with_tarball() {
  local sum
  copy_rel "$1"
  cp "$2" "$RELX/download/v9.9.9/$TAR9"
  sum="$(shasum -a 256 "$2" | cut -d' ' -f1)"
  printf '%s  %s\n' "$sum" "$TAR9" > "$RELX/download/v9.9.9/SHA256SUMS"
  cp "$RELX/download/v9.9.9/SHA256SUMS" "$RELX/latest/download/SHA256SUMS"
}

# unpack_good NAME: the good 9.9.9 tarball, extracted in a scratch dir. Sets HX.
unpack_good() {
  HX="$SCRATCH/hx_$1"
  rm -rf "$HX"
  mkdir -p "$HX"
  /usr/bin/tar -xzf "$SCRATCH/pack999/$TAR9" -C "$HX" || die "cannot unpack the good tarball"
}

retar() {  # retar OUT [tar args after the options]: pack $HX/$TOP9 again
  COPYFILE_DISABLE=1 /usr/bin/tar --no-xattrs -czf "$1" -C "$HX" "${@:2}" "$TOP9" || die "retar failed"
}

# ---------------------------------------------------------------- cases

case_01_fresh_install() {
  local sh
  for sh in /bin/sh /bin/bash; do
    begin_case "fresh full install, run by $sh"
    new_env "01_$(basename "$sh")"
    run_inst "$sh"
    expect "exit 0" rc_zero
    expect "CLI is the 9.9.9 stub" cmp -s "$BIN/karambit" "$STUBS/cli999"
    expect "helper is the helper stub" cmp -s "$BIN/karambit-se-helper" "$STUBS/helper"
    expect "CLI mode 755" test "$(stat -f %Lp "$BIN/karambit")" = 755
    expect "helper mode 755" test "$(stat -f %Lp "$BIN/karambit-se-helper")" = 755
    expect "the app is installed" test -d "$APPS/Karambit.app"
    expect "the installed app has the 9.9.9 GUI" cmp -s "$APPS/Karambit.app/Contents/MacOS/karambit-gui" "$APP999/Contents/MacOS/karambit-gui"
    expect "the installed app verifies" codesign --verify --deep --strict "$APPS/Karambit.app"
    expect "log: daemon stop" log_has '^cli999 daemon stop$'
    expect "log: status" log_has '^cli999 status$'
    expect "log: no helper pin" log_lacks 'helper pin'
    expect "output: checksum ok" has_out 'checksum    ok (SHA-256 from the release)'
    expect "output: provenance not verified" has_out 'provenance  NOT verified: gh is not installed. Only the checksum was checked.'
    expect "output: contents ok" has_out 'contents    ok (regular files and folders only, all in one folder)'
    expect "output: signatures ok" has_out 'signatures  ok (ad hoc, hardened runtime; not notarized)'
    expect "status created the keys directory" test -d "$H/.local/share/karambit/keys"
    expect "output: next step init" out_line 'Next: karambit init --paper'
    end_case
  done
}

case_02_check_empty() {
  begin_case "--check on an empty home writes nothing, prints one line"
  new_env 02
  take_snap
  run_inst /bin/sh --check
  expect "exit 0" rc_zero
  expect "exactly one line on stdout" test "$(wc -l < "$CASE_DIR/out" | tr -d ' ')" = 1
  expect "the line says: not installed, latest 9.9.9" has_out 'karambit: not installed; the latest release is 9.9.9'
  expect "snapshot unchanged" snap_same
  expect "the bin dir was not created" test ! -e "$BIN"
  end_case
}

case_03_bad_checksum() {
  local first repl
  begin_case "bad checksum is refused"
  new_env 03
  copy_rel badsum
  first="$(head -c 1 "$RELX/download/v9.9.9/SHA256SUMS")"
  if [ "$first" = 0 ]; then repl=1; else repl=0; fi
  for f in "$RELX/download/v9.9.9/SHA256SUMS" "$RELX/latest/download/SHA256SUMS"; do
    sed "1s/^./$repl/" "$f" > "$f.new" && mv "$f.new" "$f"
  done
  REL="$RELX"
  take_snap
  run_inst /bin/sh
  expect "exit not 0" rc_nonzero
  expect "message: SHA-256 mismatch" has_text 'SHA-256 mismatch'
  expect "snapshot unchanged" snap_same
  end_case
}

case_04_truncated_tarball() {
  local size
  begin_case "truncated tarball is refused"
  new_env 04
  copy_rel trunc
  size="$(wc -c < "$RELX/download/v9.9.9/$TAR9" | tr -d ' ')"
  head -c $((size / 2)) "$SCRATCH/pack999/$TAR9" > "$RELX/download/v9.9.9/$TAR9"
  REL="$RELX"
  take_snap
  run_inst /bin/sh
  expect "exit not 0" rc_nonzero
  expect "snapshot unchanged" snap_same
  end_case
}

case_05_second_run() {
  local log_before
  begin_case "second run, same version: nothing to do"
  new_env 05
  run_inst /bin/sh
  expect "first run: exit 0" rc_zero
  take_snap
  log_before="$(cat "$LOG")"
  run_inst /bin/sh
  expect "exit 0" rc_zero
  expect "output: Nothing to do" has_text 'Nothing to do'
  expect "snapshot unchanged" snap_same
  expect "stub log unchanged" test "$(cat "$LOG")" = "$log_before"
  end_case
}

case_06_update_with_vault() {
  begin_case "update with a vault: pins are staged by the OLD pair, then files change"
  new_env 06
  put_installed "$STUBS/cli998" "$APP998"
  put_vault
  run_inst /bin/sh
  expect "exit 0" rc_zero
  expect "line 1 of the log: the OLD 9.9.8 stub stages the new pair" \
    test "$(sed -n 1p "$LOG" | sed -n "s|^cli998 helper pin --stage-daemon .*/$TOP9/karambit --stage-helper .*/$TOP9/karambit-se-helper\$|match|p")" = match
  expect "line 2 of the log: daemon stop by the NEW 9.9.9 stub" test "$(sed -n 2p "$LOG")" = 'cli999 daemon stop'
  expect "CLI is now the 9.9.9 stub" cmp -s "$BIN/karambit" "$STUBS/cli999"
  expect "the app is the 9.9.9 app" cmp -s "$APPS/Karambit.app/Contents/MacOS/karambit-gui" "$APP999/Contents/MacOS/karambit-gui"
  expect "output: next step helper pin" has_text "karambit helper pin"
  expect "output: no init hint" lacks_text 'Next: karambit init'
  end_case
}

case_07_staging_fails() {
  begin_case "staging fails: nothing is replaced"
  new_env 07
  put_installed "$STUBS/cli998" "$APP998"
  put_vault
  XENV=(KARAMBIT_STUB_FAIL=helper)
  take_snap
  run_inst /bin/sh
  expect "exit not 0" rc_nonzero
  expect "output: NOT replacing binaries" has_text 'NOT replacing binaries'
  expect "CLI is still the 9.9.8 stub" cmp -s "$BIN/karambit" "$STUBS/cli998"
  expect "the app is unchanged" cmp -s "$APPS/Karambit.app/Contents/MacOS/karambit-gui" "$APP998/Contents/MacOS/karambit-gui"
  expect "snapshot unchanged" snap_same
  end_case
}

case_08_same_binaries_with_vault() {
  begin_case "same binaries with a vault: nothing to stage"
  new_env 08
  put_installed "$STUBS/cli999" "$APP999"
  put_vault
  run_inst /bin/sh --version 9.9.9
  expect "exit 0" rc_zero
  expect "output: binaries unchanged" has_text 'binaries unchanged; nothing to stage'
  expect "log: no helper pin" log_lacks 'helper pin'
  expect "output: no next step for pins" lacks_text "karambit helper pin"
  end_case
}

case_09_no_downgrade() {
  begin_case "no downgrade without --version"
  new_env 09
  put_installed "$STUBS/cli9910" "$APP999"
  take_snap
  run_inst /bin/sh
  expect "exit 0" rc_zero
  expect "output: newer" has_text 'newer'
  expect "snapshot unchanged" snap_same
  run_inst /bin/sh --version 9.9.8
  expect "--version 9.9.8: exit 0" rc_zero
  expect "--version 9.9.8: the 9.9.8 CLI is installed" cmp -s "$BIN/karambit" "$STUBS/cli998"
  expect "--version 9.9.8: the 9.9.8 app is installed" cmp -s "$APPS/Karambit.app/Contents/MacOS/karambit-gui" "$APP998/Contents/MacOS/karambit-gui"
  end_case
}

case_10_cli_only() {
  begin_case "--cli-only: empty home, then a home with an installed app"
  new_env 10a
  run_inst /bin/sh --cli-only
  expect "exit 0" rc_zero
  expect "CLI is installed" cmp -s "$BIN/karambit" "$STUBS/cli999"
  expect "no app" test ! -e "$APPS/Karambit.app"
  expect "no app directory content" test -z "$(ls -A "$APPS" 2>/dev/null)"
  new_env 10b
  put_installed "$STUBS/cli998" "$APP998"
  take_snap
  run_inst /bin/sh --cli-only
  expect "app installed: exit not 0" rc_nonzero
  expect "app installed: output says the app would stay" has_text 'does not update the app'
  expect "app installed: output: Nothing was changed" has_text 'Nothing was changed'
  expect "app installed: snapshot unchanged" snap_same
  expect "app installed: no stub call" test ! -s "$LOG"
  end_case
}

case_11_update() {
  begin_case "--update: nothing installed, CLI-only install, full install"
  new_env 11a
  take_snap
  run_inst /bin/sh --update
  expect "(a) exit not 0" rc_nonzero
  expect "(a) message: not installed" has_text 'is not installed in'
  expect "(a) snapshot unchanged" snap_same
  new_env 11b
  put_installed "$STUBS/cli998"
  run_inst /bin/sh --update
  expect "(b) exit 0" rc_zero
  expect "(b) CLI updated to 9.9.9" cmp -s "$BIN/karambit" "$STUBS/cli999"
  expect "(b) the app is NOT added" test ! -e "$APPS/Karambit.app"
  new_env 11c
  put_installed "$STUBS/cli998" "$APP998"
  run_inst /bin/sh --update
  expect "(c) exit 0" rc_zero
  expect "(c) CLI updated to 9.9.9" cmp -s "$BIN/karambit" "$STUBS/cli999"
  expect "(c) app updated to 9.9.9" cmp -s "$APPS/Karambit.app/Contents/MacOS/karambit-gui" "$APP999/Contents/MacOS/karambit-gui"
  end_case
}

case_12_platform() {
  begin_case "platform checks"
  new_env 12a
  XENV=("KARAMBIT_INSTALL_TEST_PLATFORM=Linux x86_64")
  take_snap
  run_inst /bin/sh
  expect "Linux: exit not 0" rc_nonzero
  expect "Linux: message has macOS" has_text 'macOS'
  expect "Linux: snapshot unchanged" snap_same
  new_env 12b
  XENV=("KARAMBIT_INSTALL_TEST_PLATFORM=Darwin x86_64 14.0 0")
  take_snap
  run_inst /bin/sh
  expect "Intel Mac: exit not 0" rc_nonzero
  expect "Intel Mac: message has build from source" has_text 'build from source'
  expect "Intel Mac: snapshot unchanged" snap_same
  end_case
}

case_13_hostile_tarballs() {
  begin_case "hostile tarballs with a matching SHA256SUMS"
  # (a) an entry outside the top directory
  new_env 13a
  unpack_good 13a
  echo payload > "$HX/payload"
  COPYFILE_DISABLE=1 /usr/bin/tar --no-xattrs -czf "$SCRATCH/hostile_a.tgz" -C "$HX" -s '|^payload$|../evil|' payload "$TOP9" || die "cannot build hostile tarball (a)"
  expect "(a) the tarball really has a ../evil entry" test "$(/usr/bin/tar -tzf "$SCRATCH/hostile_a.tgz" | grep -cx '\.\./evil')" = 1
  rel_with_tarball hostile_a "$SCRATCH/hostile_a.tgz"
  REL="$RELX"
  take_snap
  run_inst /bin/sh
  expect "(a) exit not 0" rc_nonzero
  expect "(a) message: entry not allowed" has_text 'not allowed'
  expect "(a) snapshot unchanged" snap_same
  expect "(a) no evil file under the scratch dir" test -z "$(find "$SCRATCH" -name evil 2>/dev/null)"
  # (b) a symlink entry inside the top directory
  new_env 13b
  unpack_good 13b
  ln -s /etc/passwd "$HX/$TOP9/link"
  retar "$SCRATCH/hostile_b.tgz"
  expect "(b) the tarball really has a symlink entry" test "$(/usr/bin/tar -tvzf "$SCRATCH/hostile_b.tgz" | grep -c '^l')" = 1
  rel_with_tarball hostile_b "$SCRATCH/hostile_b.tgz"
  REL="$RELX"
  take_snap
  run_inst /bin/sh
  expect "(b) exit not 0" rc_nonzero
  expect "(b) message: entry not allowed" has_text 'not allowed'
  expect "(b) snapshot unchanged" snap_same
  # (c) the CLI is replaced by a binary without the hardened runtime
  new_env 13c
  unpack_good 13c
  cp "$STUBS/cli999_unsigned" "$HX/$TOP9/karambit"
  retar "$SCRATCH/hostile_c.tgz"
  rel_with_tarball hostile_c "$SCRATCH/hostile_c.tgz"
  REL="$RELX"
  take_snap
  run_inst /bin/sh
  expect "(c) exit not 0" rc_nonzero
  expect "(c) message: hardened runtime" has_text 'hardened runtime'
  expect "(c) snapshot unchanged" snap_same
  # (d) the bundled helper differs from the top-level helper (the bundle is sealed again)
  new_env 13d
  unpack_good 13d
  cp "$STUBS/helper_other" "$HX/$TOP9/Karambit.app/Contents/MacOS/karambit-se-helper"
  codesign --force --sign - --options runtime "$HX/$TOP9/Karambit.app" >/dev/null 2>&1 || die "cannot seal hostile app (d)"
  retar "$SCRATCH/hostile_d.tgz"
  rel_with_tarball hostile_d "$SCRATCH/hostile_d.tgz"
  REL="$RELX"
  take_snap
  run_inst /bin/sh
  expect "(d) exit not 0" rc_nonzero
  expect "(d) message: helper differs" has_text 'differs'
  expect "(d) snapshot unchanged" snap_same
  # (e) the CLI has no hardened runtime, but its identifier says flags=0x0(runtime)
  new_env 13e
  unpack_good 13e
  cp "$STUBS/cli999_fakeflag" "$HX/$TOP9/karambit"
  retar "$SCRATCH/hostile_e.tgz"
  rel_with_tarball hostile_e "$SCRATCH/hostile_e.tgz"
  REL="$RELX"
  take_snap
  run_inst /bin/sh
  expect "(e) exit not 0" rc_nonzero
  expect "(e) message: hardened runtime" has_text 'hardened runtime'
  expect "(e) snapshot unchanged" snap_same
  end_case
}

make_fake_gh() {
  mkdir -p "$SCRATCH/fakegh"
  cat > "$SCRATCH/fakegh/gh" <<'EOF'
#!/bin/sh
# A stand-in for gh. It logs its arguments and exits as FAKE_GH_AUTH / FAKE_GH_VERIFY say.
echo "gh $*" >> "$FAKE_GH_LOG"
case "$1 $2" in
  "auth status") exit "${FAKE_GH_AUTH:-0}" ;;
  "attestation verify") exit "${FAKE_GH_VERIFY:-0}" ;;
esac
exit 0
EOF
  chmod 755 "$SCRATCH/fakegh/gh"
}

gh_env() {  # gh_env AUTH VERIFY: put the fake gh first on PATH
  RUN_PATH="$SCRATCH/fakegh:/usr/bin:/bin"
  XENV=("FAKE_GH_LOG=$CASE_DIR/gh.log" "FAKE_GH_AUTH=$1" "FAKE_GH_VERIFY=$2")
}

case_14_provenance() {
  local want
  make_fake_gh
  begin_case "provenance with a fake gh"
  new_env 14a
  gh_env 0 0
  run_inst /bin/sh
  expect "(a) exit 0" rc_zero
  expect "(a) CLI installed" cmp -s "$BIN/karambit" "$STUBS/cli999"
  expect "(a) output: provenance verified" has_out 'provenance  verified with gh (release workflow of AmazingCarbon/karambit, tag v9.9.9)'
  for want in 'attestation verify' '--repo AmazingCarbon/karambit' \
    '--signer-workflow AmazingCarbon/karambit/.github/workflows/release.yml' \
    '--source-ref refs/tags/v9.9.9' '--deny-self-hosted-runners'; do
    expect "(a) gh was called with: $want" grep -qF -- "$want" "$CASE_DIR/gh.log"
  done
  new_env 14b
  gh_env 1 0
  run_inst /bin/sh
  expect "(b) exit 0" rc_zero
  expect "(b) CLI installed" cmp -s "$BIN/karambit" "$STUBS/cli999"
  expect "(b) output: NOT verified" has_out 'provenance  NOT verified: gh is not signed in to github.com (run: gh auth login). Only the checksum was checked.'
  new_env 14c
  gh_env 1 0
  take_snap
  run_inst /bin/sh --require-provenance
  expect "(c) exit not 0" rc_nonzero
  expect "(c) message: gh is not signed in" has_err '--require-provenance: gh is not signed in'
  expect "(c) snapshot unchanged" snap_same
  new_env 14d
  gh_env 0 1
  take_snap
  run_inst /bin/sh
  expect "(d) exit not 0" rc_nonzero
  expect "(d) output: provenance check failed" has_text 'provenance check failed'
  expect "(d) snapshot unchanged" snap_same
  new_env 14e
  take_snap
  run_inst /bin/sh --require-provenance
  expect "(e) exit not 0" rc_nonzero
  expect "(e) message: gh is not installed" has_err '--require-provenance: gh is not installed'
  expect "(e) snapshot unchanged" snap_same
  end_case
}

case_15_partial_script() {
  local size n bad="" lengths
  begin_case "a partly downloaded installer does nothing"
  new_env 15
  size="$(wc -c < "$INSTALL" | tr -d ' ')"
  expect "the last line is exactly: { main \"\$@\"; }" test "$(tail -n 1 "$INSTALL")" = '{ main "$@"; }'
  expect "the file ends with one newline" test "$(tail -c 2 "$INSTALL" | od -An -c | tr -d ' ')" = '}\n'
  # Every 61 bytes, and the last 40 lengths below the full size. The length size-1 is the
  # whole script without its last newline: it is a complete program that runs main, so it
  # is left out here.
  lengths=""
  n=1
  while [ "$n" -le $((size - 2)) ]; do lengths="$lengths $n"; n=$((n + 61)); done
  n=$((size - 41))
  while [ "$n" -le $((size - 2)) ]; do lengths="$lengths $n"; n=$((n + 1)); done
  take_snap
  for n in $lengths; do
    head -c "$n" "$INSTALL" > "$CASE_DIR/prefix"
    STDIN_FILE="$CASE_DIR/prefix"
    run_env /bin/sh -s --
    if ! snap_same || [ -s "$LOG" ]; then bad="$bad $n"; fi
  done
  STDIN_FILE=/dev/null
  expect "no prefix changed anything or called a stub (bad lengths:$bad)" test -z "$bad"
  end_case
}

case_16_update_call_form() {
  begin_case "the 'karambit update' call form: /bin/sh -c \"<script text>\" karambit-install --check"
  new_env 16
  take_snap
  run_env /bin/sh -c "$(cat "$INSTALL")" karambit-install --check
  expect "exit 0" rc_zero
  expect "one line on stdout" test "$(wc -l < "$CASE_DIR/out" | tr -d ' ')" = 1
  expect "the line says: not installed" has_out 'karambit: not installed; the latest release is 9.9.9'
  expect "snapshot unchanged" snap_same
  end_case
}

case_17_test_mode_guard() {
  begin_case "test mode guard"
  new_env 17
  REL="relative/dir"
  take_snap
  run_env /bin/sh "$INSTALL" --check
  expect "relative dir: exit not 0" rc_nonzero
  expect "relative dir: message: absolute path" has_text 'must be an absolute path'
  expect "relative dir: snapshot unchanged" snap_same
  REL="$CASE_DIR/does-not-exist"
  run_env /bin/sh "$INSTALL" --check
  expect "missing dir: exit not 0" rc_nonzero
  expect "missing dir: message: not a directory" has_text 'is not a directory'
  REL="$REL_OK"
  # Every test-mode run says so on stderr (run_inst checks it too).
  run_inst /bin/sh --check
  run_inst /bin/sh --version '../x'
  XENV=("KARAMBIT_INSTALL_TEST_PLATFORM=Linux x86_64")
  run_inst /bin/sh
  XENV=()
  run_inst /bin/sh --version 9.9.8 --check
  expect "--version 9.9.8 --check: the one line names release 9.9.8" has_out 'release 9.9.8'
  end_case
}

case_18_argument_checks() {
  begin_case "argument checks"
  new_env 18
  take_snap
  run_env /bin/sh "$ACTIVATE"
  expect "activate.sh without arguments: exit 2" test "$RC" -eq 2
  run_env /bin/sh "$ACTIVATE" --cli
  expect "activate.sh with --cli and no value: exit 2" test "$RC" -eq 2
  run_env /bin/sh "$ACTIVATE" --nope
  expect "activate.sh with an unknown argument: exit 2" test "$RC" -eq 2
  run_env /bin/sh "$ACTIVATE" --cli "$STUBS/cli999" --helper "$STUBS/helper" --bin-dir "$BIN"
  expect "activate.sh without --app-dir: exit 2" test "$RC" -eq 2
  run_env /bin/sh "$ACTIVATE" --cli "$H/nope" --helper "$STUBS/helper" --bin-dir "$BIN" --app-dir "$APPS"
  expect "activate.sh with a missing --cli file: exit 1" test "$RC" -eq 1
  run_inst /bin/sh --version '../x'
  expect "--version '../x': exit not 0" rc_nonzero
  run_inst /bin/sh --version ''
  expect "--version '': exit not 0" rc_nonzero
  run_env /bin/sh "$INSTALL" --version
  expect "--version without a value: exit 2" test "$RC" -eq 2
  run_env /bin/sh "$INSTALL" --bogus
  expect "unknown argument: exit 2" test "$RC" -eq 2
  run_inst /bin/sh --version 9.9.7
  expect "--version 9.9.7 (not published): exit not 0" rc_nonzero
  expect "--version 9.9.7: message says the release was not found" has_text 'release 9.9.7 was not found'
  mkdir -p "$CASE_DIR/wrongname"
  cp -R "$APP999" "$CASE_DIR/wrongname/Other.app"
  run_env /bin/sh "$ACTIVATE" --cli "$STUBS/cli999" --helper "$STUBS/helper" --app "$CASE_DIR/wrongname/Other.app" --bin-dir "$BIN" --app-dir "$APPS"
  expect "activate.sh with an app not named Karambit.app: exit 1" test "$RC" -eq 1
  expect "activate.sh with a wrong app name: message" has_text 'named Karambit.app'
  ln -s "$APP999" "$CASE_DIR/wrongname/Karambit.app"
  run_env /bin/sh "$ACTIVATE" --cli "$STUBS/cli999" --helper "$STUBS/helper" --app "$CASE_DIR/wrongname/Karambit.app" --bin-dir "$BIN" --app-dir "$APPS"
  expect "activate.sh with a symlink as the app: exit 1" test "$RC" -eq 1
  ln -s "$STUBS/cli999" "$CASE_DIR/wrongname/cli_link"
  run_env /bin/sh "$ACTIVATE" --cli "$CASE_DIR/wrongname/cli_link" --helper "$STUBS/helper" --bin-dir "$BIN" --app-dir "$APPS"
  expect "activate.sh with a symlink as the CLI: exit 1" test "$RC" -eq 1
  expect "snapshot unchanged" snap_same
  expect "no stub call" test ! -s "$LOG"
  end_case
}

case_19_pack_refusals() {
  begin_case "pack-release.sh refuses bad input and writes nothing"
  new_env 19
  local out="$CASE_DIR/out_pack"
  run_env /bin/sh "$PACK" --version 9.9.7 --cli "$STUBS/cli999" --helper "$STUBS/helper" --app "$APP999" --out "$out"
  expect "version mismatch: exit 1" test "$RC" -eq 1
  expect "version mismatch: message" has_text 'the package version is 9.9.7'
  expect "version mismatch: no out dir" test ! -e "$out"
  run_env /bin/sh "$PACK" --version 1.0/x --cli "$STUBS/cli999" --helper "$STUBS/helper" --app "$APP999" --out "$out"
  expect "invalid version: exit 1" test "$RC" -eq 1
  expect "invalid version: no out dir" test ! -e "$out"
  run_env /bin/sh "$PACK" --version 9.9.9 --cli "$STUBS/cli999_unsigned" --helper "$STUBS/helper" --app "$APP999" --out "$out"
  expect "no hardened runtime: exit 1" test "$RC" -eq 1
  expect "no hardened runtime: no out dir" test ! -e "$out"
  run_env /bin/sh "$PACK" --version 9.9.9 --cli "$STUBS/cli999_fakeflag" --helper "$STUBS/helper" --app "$APP999" --out "$out"
  expect "fake runtime flag in the identifier: exit 1" test "$RC" -eq 1
  expect "fake runtime flag in the identifier: message" has_text 'hardened runtime'
  expect "fake runtime flag in the identifier: no out dir" test ! -e "$out"
  run_env /bin/sh "$PACK" --version 9.9.9 --cli "$STUBS/cli999" --helper "$STUBS/helper_other" --app "$APP999" --out "$out"
  expect "bundled helper differs: exit 1" test "$RC" -eq 1
  expect "bundled helper differs: no out dir" test ! -e "$out"
  mkdir -p "$CASE_DIR/app_link"
  cp -R "$APP999" "$CASE_DIR/app_link/Karambit.app"
  ln -s /etc/passwd "$CASE_DIR/app_link/Karambit.app/Contents/link"
  run_env /bin/sh "$PACK" --version 9.9.9 --cli "$STUBS/cli999" --helper "$STUBS/helper" --app "$CASE_DIR/app_link/Karambit.app" --out "$out"
  expect "symlink in the app: exit 1" test "$RC" -eq 1
  expect "symlink in the app: no out dir" test ! -e "$out"
  run_env /bin/sh "$PACK" --version 9.9.9 --cli "$STUBS/cli999"
  expect "missing options: exit 2" test "$RC" -eq 2
  end_case
}

case_20_suffix_versions() {
  begin_case "version suffix: 9.9.9 is newer than 9.9.9-rc1"
  new_env 20a
  put_installed "$STUBS/cli999" "$APP999"
  REL="$SCRATCH/rel_rc1"
  take_snap
  run_inst /bin/sh
  expect "(i) exit 0" rc_zero
  expect "(i) output: newer" has_text 'newer'
  expect "(i) snapshot unchanged" snap_same
  new_env 20b
  put_installed "$STUBS/cli_rc1" "$APP999"
  run_inst /bin/sh
  expect "(ii) exit 0" rc_zero
  expect "(ii) the 9.9.9 CLI is installed" cmp -s "$BIN/karambit" "$STUBS/cli999"
  end_case
}

case_21_relative_paths() {
  begin_case "a relative KARAMBIT_BIN_DIR and KARAMBIT_APP_DIR are made absolute"
  new_env 21
  mkdir -p "$H/work"
  RUN_CWD="$H/work"
  XENV=(KARAMBIT_BIN_DIR=relbin KARAMBIT_APP_DIR=relapps)
  run_inst /bin/sh
  expect "exit 0" rc_zero
  expect "CLI is in <workdir>/relbin" cmp -s "$H/work/relbin/karambit" "$STUBS/cli999"
  expect "the app is in <workdir>/relapps" test -d "$H/work/relapps/Karambit.app"
  expect "nothing named relbin under the scratch TMPDIR" test -z "$(find "$T" -name relbin)"
  end_case
}

# ---------------------------------------------------------------- cases for the output

ESC="$(printf '\033')"
has_esc() { LC_ALL=C grep -q "$ESC" "$CASE_DIR/out" "$CASE_DIR/err"; }
no_esc() { ! has_esc; }
# The last line of stdout that is not empty.
last_out_line() { awk 'NF { l = $0 } END { print l }' "$CASE_DIR/out"; }
last_line_is_next_block() {
  case "$(last_out_line)" in
    "It makes the vault"*|"Next:"*|"The old binaries stay"*) return 0 ;;
  esac
  return 1
}
out_line() { grep -qxF -- "$1" "$CASE_DIR/out"; }

case_22_stdin_install() {
  local sh
  for sh in /bin/sh /bin/bash /bin/dash; do
    begin_case "fresh install with the script on stdin (curl | sh), run by $sh"
    new_env "22_$(basename "$sh")"
    STDIN_FILE="$INSTALL"
    run_env "$sh"
    STDIN_FILE=/dev/null
    expect "stderr has the TEST MODE line" has_err 'TEST MODE: release files come from the local directory'
    expect "exit 0" rc_zero
    expect "the CLI is installed" cmp -s "$BIN/karambit" "$STUBS/cli999"
    expect "the app is installed" test -d "$APPS/Karambit.app"
    expect "first line: the installer title" test "$(sed -n 1p "$CASE_DIR/out")" = 'Karambit installer (macOS on Apple Silicon)'
    expect "step 1 header" out_line '[1/4] Find the release'
    expect "step 2 header" out_line '[2/4] Download'
    expect "step 3 header" out_line '[3/4] Verify'
    expect "step 4 header" out_line '[4/4] Install'
    expect "latest release line" out_line '      latest release: 9.9.9'
    expect "installed line" out_line '      installed: none'
    expect "tarball name line" out_line "      $TAR9"
    expect "checksum line" out_line '      checksum    ok (SHA-256 from the release)'
    expect "provenance line" out_line '      provenance  NOT verified: gh is not installed. Only the checksum was checked.'
    expect "contents line" out_line '      contents    ok (regular files and folders only, all in one folder)'
    expect "signatures line" out_line '      signatures  ok (ad hoc, hardened runtime; not notarized)'
    expect "status check line" out_line 'Check: karambit status'
    expect "status output is indented" out_line '  stub status: all good'
    expect "final block: title" out_line 'Karambit 9.9.9 is installed.'
    expect "final block: CLI" out_line "  CLI      $BIN/karambit"
    expect "final block: helper" out_line "  helper   $BIN/karambit-se-helper"
    expect "final block: app" out_line "  app      $APPS/Karambit.app"
    expect "final block: verified" out_line '  verified checksum yes, provenance no (gh is not installed), signatures yes'
    expect "the Next block is last" last_line_is_next_block
    expect "the last line is the init explanation" test "$(last_out_line)" = 'It makes the vault and a paper backup key (Touch ID).'
    expect "no ESC byte without a terminal" no_esc
    end_case
  done
}

case_23_flags_through_stdin() {
  begin_case "flags through 'sh -s --' with the script on stdin"
  new_env 23a
  STDIN_FILE="$INSTALL"
  take_snap
  run_env /bin/sh -s -- --check
  STDIN_FILE=/dev/null
  expect "--check: exit 0" rc_zero
  expect "--check: one line on stdout" test "$(wc -l < "$CASE_DIR/out" | tr -d ' ')" = 1
  expect "--check: the line says not installed" has_out 'karambit: not installed; the latest release is 9.9.9'
  expect "--check: snapshot unchanged" snap_same
  expect "--check: no ESC byte" no_esc
  new_env 23b
  STDIN_FILE="$INSTALL"
  run_env /bin/dash -s -- --cli-only
  STDIN_FILE=/dev/null
  expect "--cli-only under dash: exit 0" rc_zero
  expect "--cli-only under dash: the CLI is installed" cmp -s "$BIN/karambit" "$STUBS/cli999"
  expect "--cli-only under dash: no app" test ! -e "$APPS/Karambit.app"
  expect "--cli-only under dash: no app line in the final block" lacks_text '  app      '
  new_env 23c
  STDIN_FILE="$INSTALL"
  run_env /bin/sh -s -- --version 9.9.8
  STDIN_FILE=/dev/null
  expect "--version 9.9.8: exit 0" rc_zero
  expect "--version 9.9.8: the 9.9.8 CLI is installed" cmp -s "$BIN/karambit" "$STUBS/cli998"
  expect "--version 9.9.8: step 1 line" out_line '      release 9.9.8 (asked for with --version)'
  end_case
}

case_24_path_note() {
  local shell_value
  begin_case "the PATH note follows the login shell"
  new_env 24a
  XENV=("SHELL=/bin/zsh")
  run_inst /bin/sh
  expect "zsh: exit 0" rc_zero
  expect "zsh: note" has_out "note: $BIN is not on your PATH, so the shell will not find 'karambit' yet."
  expect "zsh: file" out_line 'Add this line to ~/.zshrc, then open a new terminal:'
  expect "zsh: line" out_line "  export PATH=\"$BIN:\$PATH\""
  expect "zsh: full path" out_line 'Or use the full path now:'
  expect "zsh: full path command" out_line "  \"$BIN/karambit\" init --paper"
  new_env 24b
  XENV=("SHELL=/bin/bash")
  run_inst /bin/sh
  expect "bash: file" out_line 'Add this line to ~/.bash_profile, then open a new terminal:'
  expect "bash: line" out_line "  export PATH=\"$BIN:\$PATH\""
  new_env 24c
  XENV=("SHELL=/usr/local/bin/fish")
  run_inst /bin/sh
  expect "fish: text" out_line 'Run this command once, then open a new terminal:'
  expect "fish: line" out_line "  fish_add_path \"$BIN\""
  expect "fish: no export line" lacks_text 'export PATH='
  # An empty SHELL stands for an unset one: bash (the sh of macOS) sets an unset SHELL itself.
  new_env 24d
  XENV=("SHELL=")
  run_inst /bin/sh
  expect "empty SHELL: text" out_line "Add $BIN to the PATH of your shell, then open a new terminal."
  expect "empty SHELL: full path" out_line "  \"$BIN/karambit\" init --paper"
  new_env 24g
  XENV=("SHELL=/bin/tcsh")
  run_inst /bin/sh
  expect "other shell: text" out_line "Add $BIN to the PATH of your shell, then open a new terminal."
  new_env 24e
  XENV=("SHELL=/bin/zsh" "PATH=$BIN:/usr/bin:/bin")
  run_inst /bin/sh
  expect "on PATH: exit 0" rc_zero
  expect "on PATH: no note" lacks_text 'is not on your PATH'
  expect "on PATH: no full path hint" lacks_text 'Or use the full path now'
  expect "on PATH: the final block is still there" has_out 'Karambit 9.9.9 is installed.'
  new_env 24f
  XENV=("SHELL=/bin/zsh" "KARAMBIT_BIN_DIR=$H/.local/bin")
  run_inst /bin/sh
  # shellcheck disable=SC2016  # the literal $HOME is the expected text
  shell_value='  export PATH="$HOME/.local/bin:$PATH"'
  expect "default folder: the note shows the literal \$HOME" out_line "$shell_value"
  expect "default folder: the final block shows the real path" out_line "  CLI      $H/.local/bin/karambit"
  end_case
}

case_25_next_line() {
  begin_case "the Next line"
  new_env 25a
  run_inst /bin/sh
  expect "fresh: next init" out_line 'Next: karambit init --paper'
  expect "fresh: init explanation" out_line 'It makes the vault and a paper backup key (Touch ID).'
  new_env 25b
  put_installed "$STUBS/cli998" "$APP998"
  put_vault
  XENV=("SHELL=/bin/zsh")
  run_inst /bin/sh
  expect "staged pins: next helper pin" out_line 'Next: karambit helper pin'
  expect "staged pins: explanation" out_line 'The old binaries stay on the trusted list until you run it (Touch ID). Run it from a plain terminal, not from an agent.'
  expect "staged pins: the last line is the explanation" last_line_is_next_block
  expect "staged pins: the full path hint names helper pin" out_line "  \"$BIN/karambit\" helper pin"
  new_env 25c
  put_installed "$STUBS/cli999" "$APP999"
  put_vault
  run_inst /bin/sh --version 9.9.9
  expect "vault and same binaries: next nothing" out_line 'Next: nothing. Karambit is ready (try: karambit status).'
  expect "vault and same binaries: no init line" lacks_text 'karambit init'
  expect "vault and same binaries: no pin line" lacks_text 'helper pin'
  end_case
}

case_26_verified_line() {
  begin_case "the verified line of the final block"
  make_fake_gh
  new_env 26a
  run_inst /bin/sh
  expect "installer, no gh: verified line" out_line '  verified checksum yes, provenance no (gh is not installed), signatures yes'
  new_env 26b
  gh_env 0 0
  run_inst /bin/sh
  expect "installer, gh ok: verified line" out_line '  verified checksum yes, provenance yes, signatures yes'
  new_env 26c
  gh_env 1 0
  run_inst /bin/sh
  expect "installer, gh not signed in: verified line" out_line '  verified checksum yes, provenance no (gh is not signed in), signatures yes'
  new_env 26d
  run_env /bin/sh "$ACTIVATE" --cli "$STUBS/cli999" --helper "$STUBS/helper" --bin-dir "$BIN" --app-dir "$APPS"
  expect "activate.sh alone: exit 0" rc_zero
  expect "activate.sh alone: final block" out_line 'Karambit 9.9.9 is installed.'
  expect "activate.sh alone: no verified line" test -z "$(grep '^  verified ' "$CASE_DIR/out")"
  new_env 26e
  XENV=("KARAMBIT_INSTALL_VERIFIED=ok$(printf '\033[31m')red")
  run_env /bin/sh "$ACTIVATE" --cli "$STUBS/cli999" --helper "$STUBS/helper" --bin-dir "$BIN" --app-dir "$APPS"
  expect "control characters in the variable are dropped" out_line '  verified ok31mred'
  expect "no ESC byte in the output" no_esc
  end_case
}

case_27_status_failure() {
  begin_case "a failed 'karambit status' does not fail the install"
  new_env 27
  XENV=(KARAMBIT_STUB_FAIL=status)
  run_inst /bin/sh
  expect "exit 0" rc_zero
  expect "the CLI is installed" cmp -s "$BIN/karambit" "$STUBS/cli999"
  expect "the note names the exit code" out_line "note: 'karambit status' did not finish (exit 1). The files are installed."
  expect "the final block follows" out_line 'Karambit 9.9.9 is installed.'
  expect "status created the keys directory" test -d "$H/.local/share/karambit/keys"
  expect "no vault warning" lacks_text 'WARNING'
  expect "next init" out_line 'Next: karambit init --paper'
  end_case
}

case_28_machine_checks() {
  local row name plat text
  begin_case "machine checks with the platform hook"
  for row in \
    "linux|Linux x86_64|Karambit runs on macOS on Apple Silicon only. This system is Linux. Linux and Windows are on the roadmap." \
    "intel|Darwin x86_64 14.0 0|On an Intel Mac, build from source: https://github.com/AmazingCarbon/karambit#build-from-source" \
    "old|Darwin arm64 12.7|Karambit needs macOS 13.0 or newer. This Mac has macOS 12.7." \
    "root|Darwin arm64 14.0 0 0|do not run this installer as root or with sudo."; do
    name="${row%%|*}"
    row="${row#*|}"
    plat="${row%%|*}"
    text="${row#*|}"
    new_env "28_$name"
    XENV=("KARAMBIT_INSTALL_TEST_PLATFORM=$plat")
    take_snap
    run_inst /bin/sh
    expect "$name: exit 1" test "$RC" -eq 1
    expect "$name: the message" has_err "$text"
    expect "$name: the error line has the prefix" has_err 'karambit-install: error: '
    expect "$name: Nothing was installed" has_err 'Nothing was installed.'
    expect "$name: it stops before step 1 (no network use)" lacks_text '[1/4]'
    expect "$name: snapshot unchanged" snap_same
  done
  new_env 28_old_fix
  XENV=("KARAMBIT_INSTALL_TEST_PLATFORM=Darwin arm64 12.7")
  run_inst /bin/sh
  expect "old macOS: the fix line" has_err '  fix: update macOS, then run the installer again.'
  new_env 28_linux_dash
  XENV=("KARAMBIT_INSTALL_TEST_PLATFORM=Linux x86_64")
  take_snap
  run_inst /bin/dash
  expect "Linux under dash: exit 1" test "$RC" -eq 1
  expect "Linux under dash: the message" has_err 'This system is Linux.'
  expect "Linux under dash: snapshot unchanged" snap_same
  new_env 28_rosetta
  XENV=("KARAMBIT_INSTALL_TEST_PLATFORM=Darwin x86_64 14.0 1")
  run_inst /bin/sh
  expect "Rosetta: exit 0" rc_zero
  expect "Rosetta: the CLI is installed" cmp -s "$BIN/karambit" "$STUBS/cli999"
  expect "Rosetta: the note" out_line 'note: this shell runs under Rosetta. The install is the native arm64 build.'
  new_env 28_rosetta_check
  XENV=("KARAMBIT_INSTALL_TEST_PLATFORM=Darwin x86_64 14.0 1")
  run_inst /bin/sh --check
  expect "Rosetta with --check: exit 0" rc_zero
  expect "Rosetta with --check: still one line on stdout" test "$(wc -l < "$CASE_DIR/out" | tr -d ' ')" = 1
  new_env 28_min
  XENV=("KARAMBIT_INSTALL_TEST_PLATFORM=Darwin arm64 13.0")
  run_inst /bin/sh
  expect "macOS 13.0: exit 0" rc_zero
  expect "macOS 13.0: the CLI is installed" cmp -s "$BIN/karambit" "$STUBS/cli999"
  new_env 28_26
  XENV=("KARAMBIT_INSTALL_TEST_PLATFORM=Darwin arm64 26.2")
  run_inst /bin/sh
  expect "macOS 26.2: exit 0" rc_zero
  new_env 28_real
  # No hook: the checks use the real values of this Mac.
  run_inst /bin/sh --check
  expect "no hook: the real Mac is accepted" rc_zero
  end_case
}

# data_snap: the user data under the scratch home (paths and SHA-256 of the files).
data_snap() {
  (
    cd "$H" || exit 1
    /usr/bin/find .local/share Library 2>/dev/null | LC_ALL=C sort
    /usr/bin/find .local/share Library -type f -exec shasum -a 256 {} + 2>/dev/null | LC_ALL=C sort
  )
}

# install_full NAME [ARGS...]: a fresh scratch home with the 9.9.9 install; the stub log is
# empty afterwards. It sets the data folders that the uninstall must keep.
install_full() {
  new_env "$1"
  shift
  run_inst /bin/sh "$@"
  if [ "$RC" -ne 0 ]; then cat "$CASE_DIR/err" >&2; die "install for the uninstall test failed"; fi
  : > "$LOG"
}
put_user_data() {
  put_vault
  mkdir -p "$H/Library/Application Support/dev.local.karambit"
  echo "key bytes" > "$H/.local/share/karambit/keys/k1"
  echo "vault bytes" > "$H/.local/share/karambit/vault.db"
  echo "app data" > "$H/Library/Application Support/dev.local.karambit/state"
}

case_29_uninstall_full() {
  local data_before
  begin_case "--uninstall: removes the three files and keeps the folders, other files and all data"
  install_full 29a
  put_user_data
  echo "not karambit" > "$BIN/other-tool"
  data_before="$(data_snap)"
  run_inst /bin/sh --uninstall
  expect "exit 0" rc_zero
  expect "the CLI is gone" test ! -e "$BIN/karambit"
  expect "the helper is gone" test ! -e "$BIN/karambit-se-helper"
  expect "the app is gone" test ! -e "$APPS/Karambit.app"
  expect "the bin folder is still there" test -d "$BIN"
  expect "the app folder is still there" test -d "$APPS"
  expect "the other file in the bin folder is still there" test "$(cat "$BIN/other-tool")" = "not karambit"
  expect "the user data is byte-identical" test "$(data_snap)" = "$data_before"
  expect "log: daemon stop ran (before the CLI was removed)" log_has '^cli999 daemon stop$'
  expect "log: nothing else ran" test "$(wc -l < "$LOG" | tr -d ' ')" = 1
  expect "title" test "$(sed -n 1p "$CASE_DIR/out")" = 'Karambit uninstall'
  expect "step 1 header" out_line '[1/3] Check what is installed'
  expect "step 2 header" out_line '[2/3] Stop the daemon'
  expect "step 3 header" out_line '[3/3] Remove the files'
  expect "step 1: CLI line" out_line "      CLI     $BIN/karambit (karambit 9.9.9)"
  expect "step 1: helper line" out_line "      helper  $BIN/karambit-se-helper"
  expect "step 1: app line" out_line "      app     $APPS/Karambit.app"
  expect "step 3: removed app" out_line "      removed $APPS/Karambit.app"
  expect "step 3: removed helper" out_line "      removed $BIN/karambit-se-helper"
  expect "step 3: removed CLI" out_line "      removed $BIN/karambit"
  expect "the daemon stop step comes before the removal lines" test "$(grep -n '^\[2/3\]' "$CASE_DIR/out" | cut -d: -f1)" -lt "$(grep -n '^      removed ' "$CASE_DIR/out" | head -1 | cut -d: -f1)"
  expect "output: Karambit is removed." out_line 'Karambit is removed.'
  expect "output: data heading" out_line 'Your data was NOT removed:'
  expect "output: the vault folder" has_out "  $H/.local/share/karambit   (vault, keys, pins, configuration, audit log)"
  expect "output: the app data folder" has_out "  $H/Library/Application Support/dev.local.karambit   (app data)"
  expect "output: install again" out_line 'To install again: curl -fsSL https://karambit.carbonx1.in/install.sh | sh'
  expect "no ESC byte" no_esc
  end_case
}

case_30_uninstall_cli_only() {
  begin_case "--uninstall after a CLI-only install"
  install_full 30 --cli-only
  run_inst /bin/sh --uninstall
  expect "exit 0" rc_zero
  expect "the CLI is gone" test ! -e "$BIN/karambit"
  expect "the helper is gone" test ! -e "$BIN/karambit-se-helper"
  expect "the app line says not installed" out_line '      app     not installed'
  expect "output: Karambit is removed." out_line 'Karambit is removed.'
  expect "the keys directory was kept" test -d "$H/.local/share/karambit/keys"
  expect "output: the data folder was kept" out_line 'Your data was NOT removed:'
  expect "trust note" out_line 'Karambit on this Mac accepts only builds that it trusts. To use it here again, install the version that you removed first, then update:'
  end_case
}

case_31_uninstall_nothing_installed() {
  begin_case "--uninstall with nothing installed changes nothing"
  new_env 31
  put_user_data
  take_snap
  run_inst /bin/sh --uninstall
  expect "exit 0" rc_zero
  expect "message" has_out "Karambit is not installed in $BIN or $APPS. Nothing to remove."
  expect "the data block" out_line 'Your data was NOT removed:'
  expect "snapshot unchanged" snap_same
  expect "no stub call" test ! -s "$LOG"
  end_case
}

case_32_uninstall_daemon_stop_fails() {
  begin_case "--uninstall: a failed daemon stop removes nothing"
  install_full 32
  XENV=(KARAMBIT_STUB_FAIL=daemon)
  take_snap
  run_inst /bin/sh --uninstall
  expect "exit 1" test "$RC" -eq 1
  expect "snapshot unchanged" snap_same
  expect "log: daemon stop was called" log_has '^cli999 daemon stop$'
  expect "error text" has_err 'cannot stop the Karambit daemon (exit 1).'
  expect "fix text" has_err '  fix: run the uninstall from a plain terminal, not from an agent or an SSH session.'
  expect "Nothing was removed." has_err 'Nothing was removed.'
  end_case
}

# proof_case NAME MUTATION TEXT...: install, break one thing, run --uninstall. It must refuse
# and change nothing. Every TEXT must be in the output.
proof_case() {
  local name="$1" mutation="$2" text
  shift 2
  install_full "33_$name"
  "$mutation"
  take_snap
  run_inst /bin/sh --uninstall
  expect "$name: exit 1" test "$RC" -eq 1
  expect "$name: snapshot unchanged" snap_same
  expect "$name: Nothing was removed." has_err 'Nothing was removed.'
  expect "$name: the daemon was not stopped" log_lacks 'daemon stop'
  expect "$name: the manual command is shown" has_err 'remove them by hand'
  for text in "$@"; do
    expect "$name: message has: $text" has_err "$text"
  done
}
mut_cli_symlink() { rm -f "$BIN/karambit"; ln -s "$STUBS/cli999" "$BIN/karambit"; }
mut_cli_other_banner() { cp "$STUBS/cli999_otherbanner" "$BIN/karambit"; }
mut_cli_bad_id() { cp "$STUBS/cli999_badid" "$BIN/karambit"; }
mut_cli_no_runtime() { cp "$STUBS/cli999_unsigned" "$BIN/karambit"; }
mut_helper_bad_id() { cp "$STUBS/helper_badid" "$BIN/karambit-se-helper"; }
mut_app_symlink() { mv "$APPS/Karambit.app" "$CASE_DIR/realapp"; ln -s "$CASE_DIR/realapp" "$APPS/Karambit.app"; }
mut_app_bad_bundle() { /usr/bin/plutil -replace CFBundleIdentifier -string other.bundle.id "$APPS/Karambit.app/Contents/Info.plist"; }
mut_app_no_gui() { rm -f "$APPS/Karambit.app/Contents/MacOS/karambit-gui"; }
mut_two_problems() { mut_cli_symlink; mut_app_no_gui; }

case_33_uninstall_proofs() {
  begin_case "--uninstall refuses every item that fails its proof"
  proof_case cli_symlink mut_cli_symlink "home/bin/karambit: is a symbolic link"
  expect "cli_symlink: the link target is still there" test -f "$STUBS/cli999"
  proof_case cli_other_banner mut_cli_other_banner "does not print 'karambit <version>' for --version"
  proof_case cli_bad_id mut_cli_bad_id 'code signing identifier'
  proof_case cli_no_runtime mut_cli_no_runtime 'hardened runtime'
  proof_case helper_bad_id mut_helper_bad_id "home/bin/karambit-se-helper: does not have the code signing identifier"
  proof_case app_symlink mut_app_symlink "home/Applications/Karambit.app: is a symbolic link"
  expect "app_symlink: the target folder survived" test -f "$CASE_DIR/realapp/Contents/MacOS/karambit-gui"
  proof_case app_bad_bundle mut_app_bad_bundle 'does not have the bundle identifier dev.local.karambit'
  proof_case app_no_gui mut_app_no_gui 'has no regular file Contents/MacOS/karambit-gui'
  proof_case two_problems mut_two_problems "home/bin/karambit: is a symbolic link" 'has no regular file Contents/MacOS/karambit-gui'
  end_case
}

case_34_uninstall_app_open() {
  local pid n
  begin_case "--uninstall refuses while the app is open"
  install_full 34
  "$APPS/Karambit.app/Contents/MacOS/karambit-gui" sleep > /dev/null 2>&1 &
  pid=$!
  BG_PIDS="$BG_PIDS $pid"
  n=0
  while [ "$n" -lt 50 ] && ! /bin/ps -axo comm= | grep -qFx -- "$APPS/Karambit.app/Contents/MacOS/karambit-gui"; do
    sleep 0.1
    n=$((n + 1))
  done
  expect "the fake GUI process is running" /bin/ps -p "$pid"
  take_snap
  run_inst /bin/sh --uninstall
  expect "open: exit 1" test "$RC" -eq 1
  expect "open: message" has_err 'Karambit.app is open.'
  expect "open: fix" has_err '  fix: quit Karambit, then run the uninstall again.'
  expect "open: Nothing was removed." has_err 'Nothing was removed.'
  expect "open: snapshot unchanged" snap_same
  expect "open: the daemon was not stopped" log_lacks 'daemon stop'
  stop_bg
  run_inst /bin/sh --uninstall
  expect "closed: exit 0" rc_zero
  expect "closed: the app is gone" test ! -e "$APPS/Karambit.app"
  expect "closed: the CLI is gone" test ! -e "$BIN/karambit"
  end_case
}

case_35_uninstall_flag_combinations() {
  local flag
  begin_case "--uninstall with another flag is a usage error"
  install_full 35
  take_snap
  for flag in --check --cli-only --require-provenance --update; do
    run_env /bin/sh "$INSTALL" --uninstall "$flag"
    expect "--uninstall $flag: exit 2" test "$RC" -eq 2
    expect "--uninstall $flag: message" has_err '--uninstall cannot be combined with'
  done
  run_env /bin/sh "$INSTALL" --version 9.9.9 --uninstall
  expect "--version --uninstall: exit 2" test "$RC" -eq 2
  expect "snapshot unchanged" snap_same
  expect "no stub call" test ! -s "$LOG"
  end_case
}

case_36_uninstall_through_stdin() {
  local sh
  for sh in /bin/sh /bin/dash; do
    begin_case "--uninstall with the script on stdin, run by $sh"
    install_full "36_$(basename "$sh")"
    STDIN_FILE="$INSTALL"
    run_env "$sh" -s -- --uninstall
    STDIN_FILE=/dev/null
    expect "exit 0" rc_zero
    expect "the CLI is gone" test ! -e "$BIN/karambit"
    expect "the app is gone" test ! -e "$APPS/Karambit.app"
    expect "output: Karambit is removed." out_line 'Karambit is removed.'
    end_case
  done
}

case_37_reinstall_after_uninstall() {
  begin_case "install again after an uninstall that kept the data: the same build"
  install_full 37
  put_user_data
  run_inst /bin/sh --uninstall
  expect "the uninstall: exit 0" rc_zero
  : > "$LOG"
  run_inst /bin/sh
  expect "the install: exit 0" rc_zero
  expect "the CLI is installed" cmp -s "$BIN/karambit" "$STUBS/cli999"
  expect "the app is installed" test -d "$APPS/Karambit.app"
  expect "the keys folder is still there" test -f "$H/.local/share/karambit/keys/k1"
  expect "no pin staging (there was no installed CLI)" log_lacks 'helper pin'
  expect "no staging text" lacks_text 'staging pins'
  expect "status finished, so the vault accepts this build: ready" out_line 'Next: nothing. Karambit is ready (try: karambit status).'
  expect "no warning" lacks_text 'WARNING'
  end_case
}

# lib_call ARGS...: source the installer without its last line in a /bin/sh child and call a
# function. The installer holds only function definitions, so sourcing prints nothing.
lib_call() {
  sed '$d' "$INSTALL" > "$CASE_DIR/lib.sh"
  # shellcheck disable=SC2016  # the child shell expands $1 and $@, not this shell
  run_env /bin/sh -c '. "$1"; shift; NOTHING="Nothing was installed."; "$@"' sh "$CASE_DIR/lib.sh" "$@"
}

case_38_network_errors() {
  begin_case "network error texts (net_error) and ver_cmp"
  new_env 38
  lib_call net_error 6 file karambit-9.9.9-macos-arm64.tar.gz
  expect "6: exit 0 (it only prints)" rc_zero
  expect "6: stdout is empty" test ! -s "$CASE_DIR/out"
  expect "6: cause names the file" has_err 'karambit-install: error: cannot download karambit-9.9.9-macos-arm64.tar.gz: the host name github.com cannot be resolved (DNS).'
  expect "6: fix" has_err '  fix: check the network connection, then run the command again.'
  expect "6: last line" has_err 'Nothing was installed.'
  lib_call net_error 7 latest
  expect "7: cause" has_err 'cannot download the checksum file of the latest release: cannot connect to github.com, or the connection timed out.'
  expect "7: fix names https_proxy" has_err 'Behind a proxy, set https_proxy (curl reads it).'
  lib_call net_error 28 latest
  expect "28: cause" has_err 'cannot connect to github.com, or the connection timed out.'
  lib_call net_error 22 latest
  expect "22 latest: cause" has_err 'karambit-install: error: no published release was found.'
  expect "22 latest: fix" has_err 'not marked as a pre-release'
  lib_call net_error 22 version 9.9.7
  expect "22 version: cause" has_err 'karambit-install: error: release 9.9.7 was not found.'
  lib_call net_error 22 file karambit-9.9.9-macos-arm64.tar.gz
  expect "22 file: cause" has_err 'karambit-9.9.9-macos-arm64.tar.gz was not found on GitHub.'
  lib_call net_error 35 file x.tar.gz
  expect "35: cause" has_err 'the TLS connection to github.com failed.'
  expect "35: fix" has_err 'wrong system clock'
  lib_call net_error 60 file x.tar.gz
  expect "60: cause" has_err 'the TLS connection to github.com failed.'
  lib_call net_error 77 file x.tar.gz
  expect "77: cause" has_err 'the TLS connection to github.com failed.'
  lib_call net_error 5 file x.tar.gz
  expect "5: cause" has_err 'the proxy does not answer.'
  expect "5: fix" has_err 'correct or unset the proxy variable'
  lib_call net_error 97 file x.tar.gz
  expect "97: cause" has_err 'the proxy does not answer.'
  lib_call net_error 99 file x.tar.gz
  expect "99: cause" has_err 'the download of x.tar.gz failed (curl exit 99).'
  expect "99: fix" has_err '  fix: run the command again.'
  lib_call ver_cmp 12.7 13.0
  expect "ver_cmp 12.7 13.0 is -1" test "$(cat "$CASE_DIR/out")" = -1
  lib_call ver_cmp 13.0 13.0
  expect "ver_cmp 13.0 13.0 is 0" test "$(cat "$CASE_DIR/out")" = 0
  lib_call ver_cmp 26.2 13.0
  expect "ver_cmp 26.2 13.0 is 1" test "$(cat "$CASE_DIR/out")" = 1
  lib_call ver_cmp 9.9 13.0
  expect "ver_cmp 9.9 13.0 is -1 (numeric, not text)" test "$(cat "$CASE_DIR/out")" = -1
  end_case
}

case_39_constants() {
  local min_conf min_inst min_pack id_conf id_inst id_pack
  begin_case "constants agree with the build settings"
  min_conf="$(sed -n 's/.*"minimumSystemVersion": *"\([^"]*\)".*/\1/p' "$REPO/app/src-tauri/tauri.conf.json")"
  min_inst="$(sed -n 's/^ *MIN_MACOS=\([0-9.]*\).*/\1/p' "$INSTALL")"
  min_pack="$(sed -n 's/^ *MIN_MACOS=\([0-9.]*\).*/\1/p' "$PACK")"
  id_conf="$(sed -n 's/^ *"identifier": *"\([^"]*\)".*/\1/p' "$REPO/app/src-tauri/tauri.conf.json")"
  id_inst="$(sed -n 's/^ *APP_ID=\([A-Za-z0-9.]*\).*/\1/p' "$INSTALL")"
  id_pack="$(sed -n 's/^ *APP_ID=\([A-Za-z0-9.]*\).*/\1/p' "$PACK")"
  expect "tauri.conf.json has a minimumSystemVersion" test -n "$min_conf"
  expect "installer MIN_MACOS equals minimumSystemVersion" test "$min_inst" = "$min_conf"
  expect "pack-release.sh MIN_MACOS equals minimumSystemVersion" test "$min_pack" = "$min_conf"
  expect "Package.swift has .macOS(.v${min_conf%%.*})" grep -q "\\.macOS(\\.v${min_conf%%.*})" "$REPO/se-helper/Package.swift"
  expect "tauri.conf.json has an identifier" test -n "$id_conf"
  expect "installer APP_ID equals identifier" test "$id_inst" = "$id_conf"
  expect "pack-release.sh APP_ID equals identifier" test "$id_pack" = "$id_conf"
  expect "the test fixture bundle id equals identifier" test "$APP_ID_REAL" = "$id_conf"
  end_case
}

case_40_pack_new_refusals() {
  local out
  begin_case "pack-release.sh refuses a wrong identifier, a wrong bundle id and a newer minimum macOS"
  new_env 40
  out="$CASE_DIR/out_pack"
  run_env /bin/sh "$PACK" --version 9.9.9 --cli "$STUBS/cli999_badid" --helper "$STUBS/helper" --app "$APP999" --out "$out"
  expect "wrong CLI identifier: exit 1" test "$RC" -eq 1
  expect "wrong CLI identifier: message" has_err 'code signing identifier of --cli'
  expect "wrong CLI identifier: nothing written" test ! -e "$out"
  mkdir -p "$CASE_DIR/app_badhelper"
  make_app "$CASE_DIR/app_badhelper/Karambit.app" "$STUBS/gui999" "$STUBS/helper_badid"
  run_env /bin/sh "$PACK" --version 9.9.9 --cli "$STUBS/cli999" --helper "$STUBS/helper_badid" --app "$CASE_DIR/app_badhelper/Karambit.app" --out "$out"
  expect "wrong helper identifier: exit 1" test "$RC" -eq 1
  expect "wrong helper identifier: message" has_err 'code signing identifier of --helper'
  expect "wrong helper identifier: nothing written" test ! -e "$out"
  mkdir -p "$CASE_DIR/app_badid"
  make_app "$CASE_DIR/app_badid/Karambit.app" "$STUBS/gui999" "$STUBS/helper" other.bundle.id
  run_env /bin/sh "$PACK" --version 9.9.9 --cli "$STUBS/cli999" --helper "$STUBS/helper" --app "$CASE_DIR/app_badid/Karambit.app" --out "$out"
  expect "wrong bundle id: exit 1" test "$RC" -eq 1
  expect "wrong bundle id: message" has_err 'the bundle identifier of the app is "other.bundle.id", it must be dev.local.karambit'
  expect "wrong bundle id: nothing written" test ! -e "$out"
  run_env /bin/sh "$PACK" --version 9.9.9 --cli "$STUBS/cli999_min14" --helper "$STUBS/helper" --app "$APP999" --out "$out"
  expect "CLI needs macOS 14.0: exit 1" test "$RC" -eq 1
  expect "CLI needs macOS 14.0: message" has_err 'needs macOS 14.0 or newer. The minimum is 13.0.'
  expect "CLI needs macOS 14.0: nothing written" test ! -e "$out"
  mkdir -p "$CASE_DIR/app_min14"
  make_app "$CASE_DIR/app_min14/Karambit.app" "$STUBS/gui999_min14" "$STUBS/helper"
  run_env /bin/sh "$PACK" --version 9.9.9 --cli "$STUBS/cli999" --helper "$STUBS/helper" --app "$CASE_DIR/app_min14/Karambit.app" --out "$out"
  expect "GUI needs macOS 14.0: exit 1" test "$RC" -eq 1
  expect "GUI needs macOS 14.0: message" has_err 'karambit-gui needs macOS 14.0 or newer'
  expect "GUI needs macOS 14.0: nothing written" test ! -e "$out"
  mkdir -p "$CASE_DIR/app_helper_min14"
  make_app "$CASE_DIR/app_helper_min14/Karambit.app" "$STUBS/gui999" "$STUBS/helper_min14"
  run_env /bin/sh "$PACK" --version 9.9.9 --cli "$STUBS/cli999" --helper "$STUBS/helper_min14" --app "$CASE_DIR/app_helper_min14/Karambit.app" --out "$out"
  expect "helper needs macOS 14.0: exit 1" test "$RC" -eq 1
  expect "helper needs macOS 14.0: message" has_err 'helper_min14 needs macOS 14.0 or newer'
  expect "helper needs macOS 14.0: nothing written" test ! -e "$out"
  end_case
}

case_41_help_text() {
  begin_case "--help shows the one-line command, the flags and the paths"
  new_env 41
  run_env /bin/sh "$INSTALL" --help
  expect "exit 0" rc_zero
  expect "one-line command" has_out 'curl -fsSL https://karambit.carbonx1.in/install.sh | sh'
  expect "direct GitHub command" has_out "curl --proto '=https' --tlsv1.2 -fsSL https://github.com/AmazingCarbon/karambit/releases/latest/download/karambit-install.sh | sh"
  expect "flag pass-through" has_out 'curl -fsSL https://karambit.carbonx1.in/install.sh | sh -s -- --cli-only'
  for flag in --check --cli-only --version --require-provenance --update --uninstall; do
    expect "flag $flag" has_out "$flag"
  done
  expect "KARAMBIT_BIN_DIR" has_out 'KARAMBIT_BIN_DIR'
  expect "KARAMBIT_APP_DIR" has_out 'KARAMBIT_APP_DIR'
  expect "no sudo, no vault delete" has_out 'never uses sudo'
  expect "the vault is kept" has_out 'never deletes your vault'
  end_case
}

case_42_colour() {
  begin_case "colour only on a terminal, without NO_COLOR, and when TERM is not dumb"
  new_env 42a
  XENV=(TERM=xterm-256color)
  run_env /usr/bin/script -q /dev/null /bin/sh "$INSTALL"
  expect "terminal: exit 0" rc_zero
  expect "terminal: the output has an ESC byte" has_esc
  expect "terminal: the install worked" cmp -s "$BIN/karambit" "$STUBS/cli999"
  new_env 42b
  XENV=(TERM=xterm-256color NO_COLOR=1)
  run_env /usr/bin/script -q /dev/null /bin/sh "$INSTALL"
  expect "NO_COLOR: exit 0" rc_zero
  expect "NO_COLOR: no ESC byte" no_esc
  expect "NO_COLOR: the install worked" cmp -s "$BIN/karambit" "$STUBS/cli999"
  new_env 42c
  XENV=(TERM=dumb)
  run_env /usr/bin/script -q /dev/null /bin/sh "$INSTALL"
  expect "TERM=dumb: no ESC byte" no_esc
  new_env 42d
  XENV=(TERM=xterm-256color)
  run_env /bin/sh "$INSTALL"
  expect "no terminal: no ESC byte" no_esc
  end_case
}

case_43_uninstall_with_vault() {
  begin_case "--uninstall with a vault: the version and the command to install it again"
  install_full 43
  put_user_data
  run_inst /bin/sh --uninstall
  expect "exit 0" rc_zero
  expect "vault note: the version" has_out 'Karambit on this Mac accepts only builds that it trusts. To use it here again, install the version that you removed first, then update:'
  expect "vault note: install command" out_line '  curl -fsSL https://karambit.carbonx1.in/install.sh | sh -s -- --version 9.9.9'
  expect "vault note: source build limit" out_line 'This works when the removed copy came from a release. A copy built from source cannot be downloaded again.'
  expect "the note is after the data list" test "$(grep -n '^Your data was NOT removed:' "$CASE_DIR/out" | cut -d: -f1)" -lt "$(grep -n '^Karambit on this Mac accepts only builds' "$CASE_DIR/out" | cut -d: -f1)"
  expect "the install-again line is still last" test "$(last_out_line)" = 'To install again: curl -fsSL https://karambit.carbonx1.in/install.sh | sh'
  end_case
}

case_44_uninstall_without_vault() {
  begin_case "--uninstall before init reports trust only when pins exist"
  install_full 44
  expect "status left a helper pin" test -f "$H/.local/share/karambit/keys/helper.sha256"
  expect "status left a daemon pin" test -f "$H/.local/share/karambit/keys/daemon.sha256"
  mkdir -p "$H/Library/Application Support/dev.local.karambit"
  echo "app data" > "$H/Library/Application Support/dev.local.karambit/state"
  run_inst /bin/sh --uninstall
  expect "exit 0" rc_zero
  expect "the data block names the app data" out_line 'Your data was NOT removed:'
  expect "trust note" out_line 'Karambit on this Mac accepts only builds that it trusts. To use it here again, install the version that you removed first, then update:'
  new_env 44b
  put_installed "$STUBS/cli999" "$APP999"
  mkdir -p "$H/.local/share/karambit/keys"
  run_inst /bin/sh --uninstall
  expect "empty keys directory: exit 0" rc_zero
  expect "empty keys directory: no trust note" lacks_text 'Karambit on this Mac accepts only builds'
  end_case
}

# A vault, and no installed karambit: the uninstall removed it (or it never was installed).
case_45_vault_without_cli_build_matches() {
  begin_case "install onto a vault with no installed CLI, the build matches: ready"
  new_env 45
  put_user_data
  run_inst /bin/sh
  expect "exit 0" rc_zero
  expect "the CLI is installed" cmp -s "$BIN/karambit" "$STUBS/cli999"
  expect "log: status ran" log_has '^cli999 status$'
  expect "log: no pin staging" log_lacks 'helper pin'
  expect "ready is the last line" test "$(last_out_line)" = 'Next: nothing. Karambit is ready (try: karambit status).'
  expect "no warning" lacks_text 'WARNING'
  end_case
}

case_46_vault_without_cli_build_differs() {
  begin_case "install onto a vault with no installed CLI, the build does not match: warning and fix"
  new_env 46a
  put_user_data
  XENV=(KARAMBIT_STUB_PIN=mismatch SHELL=/bin/zsh)
  run_inst /bin/sh
  expect "exit 1" test "$RC" -eq 1
  expect "the CLI was rolled back" test ! -e "$BIN/karambit"
  expect "the helper was rolled back" test ! -e "$BIN/karambit-se-helper"
  expect "no app was installed" test ! -e "$APPS/Karambit.app"
  expect "the status output is shown" has_out 'is not the pinned karambit'
  expect "no success message" lacks_text 'Karambit 9.9.9 is installed.'
  expect "no generic activation error" lacks_text 'the install step stopped'
  expect "no init line" lacks_text 'karambit init'
  expect "status followed by daemon stop" test "$(tail -n 2 "$LOG")" = "$(printf '%s\n' 'cli999 status' 'cli999 daemon stop')"
  new_env 46b
  put_user_data
  XENV=(KARAMBIT_STUB_FAIL=status)
  run_inst /bin/sh
  expect "status failed for another reason: exit 0" rc_zero
  expect "inconclusive check keeps the CLI" cmp -s "$BIN/karambit" "$STUBS/cli999"
  expect "inconclusive check keeps the helper" cmp -s "$BIN/karambit-se-helper" "$STUBS/helper"
  expect "inconclusive check installs the app" test -d "$APPS/Karambit.app"
  expect "conditional warning" out_line "WARNING: 'karambit status' did not finish, so the installer could not check that Karambit on this Mac accepts this build."
  expect "conditional: the fix is last" test "$(last_out_line)" = "Run 'karambit status'. If it says \"is not the pinned karambit\": uninstall this copy, install the version that you had before, then run 'karambit update'."
  expect "conditional: no ready line" lacks_text 'Karambit is ready'
  new_env 46c
  put_installed "$STUBS/cli999" "$APP999"
  put_vault
  XENV=(KARAMBIT_STUB_FAIL=status)
  run_inst /bin/sh --version 9.9.9
  expect "installed CLI, same binaries, status failed: exit 0" rc_zero
  expect "not ready" lacks_text 'Karambit is ready'
  expect "not the vault warning (the installed CLI was there)" lacks_text 'WARNING'
  expect "the next line asks for another status" out_line "Next: run 'karambit status' again. It did not finish (see the note above)."
  end_case
}

case_47_update_without_vault() {
  begin_case "update before init stages existing pins and skips an empty keys directory"
  new_env 47
  run_inst /bin/sh --version 9.9.8
  expect "the first install succeeded" rc_zero
  local keys="$H/.local/share/karambit/keys"
  expect "status wrote the helper pin" test -f "$keys/helper.sha256"
  expect "status wrote the daemon pin" test -f "$keys/daemon.sha256"
  expect "no bio key" test ! -e "$keys/bio.key"
  expect "no open key" test ! -e "$keys/open.key"

  : > "$LOG"
  XENV=(KARAMBIT_STUB_FAIL=helper)
  run_inst /bin/sh --update
  expect "staging refusal stops the update" rc_nonzero
  expect "the old CLI is still installed" cmp -s "$BIN/karambit" "$STUBS/cli998"

  : > "$LOG"
  XENV=()
  run_inst /bin/sh --update
  expect "the update succeeded" rc_zero
  expect "the old CLI stages before replacement, once" \
    test "$(sed -E 's| --stage-daemon .* --stage-helper .*| --stage-daemon B --stage-helper B|' "$LOG")" = \
      "$(printf '%s\n' 'cli998 helper pin --stage-daemon B --stage-helper B' 'cli999 daemon stop' 'cli999 status')"
  expect "the CLI is now the 9.9.9 stub" cmp -s "$BIN/karambit" "$STUBS/cli999"
  expect "next prune the staged pins" out_line 'Next: karambit helper pin'

  new_env 47empty
  put_installed "$STUBS/cli998" "$APP998"
  mkdir -p "$H/.local/share/karambit/keys"
  XENV=(KARAMBIT_STUB_FAIL=helper)
  run_inst /bin/sh --update
  expect "the update with no pins succeeded" rc_zero
  expect "no staging or Touch ID calls" test "$(cat "$LOG")" = "$(printf '%s\n' 'cli999 daemon stop' 'cli999 status')"
  expect "next init" out_line 'Next: karambit init --paper'
  end_case
}

case_48_reinstall_before_init() {
  begin_case "install over first-use pins after uninstall"
  new_env 48
  run_inst /bin/sh --version 9.9.8
  expect "first install succeeded" rc_zero
  run_inst /bin/sh --uninstall
  expect "uninstall succeeded" rc_zero
  expect "no CLI is installed" test ! -e "$BIN/karambit"
  expect "uninstall kept the daemon pin" test -f "$H/.local/share/karambit/keys/daemon.sha256"
  mkdir -p "$APPS"
  cp -R "$APP998" "$APPS/Karambit.app"
  echo "keep the old app" > "$APPS/Karambit.app/keep"
  take_snap
  : > "$LOG"
  XENV=(KARAMBIT_STUB_PIN=mismatch)
  run_inst /bin/sh
  expect "different release refused" test "$RC" -eq 1
  expect "the CLI was rolled back" test ! -e "$BIN/karambit"
  expect "the helper was rolled back" test ! -e "$BIN/karambit-se-helper"
  expect "the app and scratch home are unchanged" snap_same
  expect "status followed by daemon stop" test "$(tail -n 2 "$LOG")" = "$(printf '%s\n' 'cli999 status' 'cli999 daemon stop')"
  expect "no generic activation error" lacks_text 'the install step stopped'
  expect "no init hint" lacks_text 'karambit init --paper'
  expect "no staging" log_lacks 'helper pin'
  local refusal
  refusal="$(cat <<'EOF'
Karambit on this Mac trusts another build, and it refuses this one. Nothing was installed.
Install the version that you had before, then update it (Touch ID):
  curl -fsSL https://karambit.carbonx1.in/install.sh | sh -s -- --version X
  karambit update
X is that version ('--uninstall' printed it). If you do not know it, try the releases one at a time.
The installer keeps a build only when Karambit accepts it.
A copy built from source cannot be downloaded again. Then only its own two binaries are accepted.
Do not run 'karambit helper pin'. It needs an installed build that is trusted.
EOF
)"
  expect "the exact refusal block is last" test "$(tail -n 8 "$CASE_DIR/out")" = "$refusal"
  XENV=()
  run_inst /bin/sh --version 9.9.8
  expect "trusted release installed" rc_zero
  expect "no warning" lacks_text 'WARNING'
  expect "next init" out_line 'Next: karambit init --paper'
  expect "init explanation is last" test "$(last_out_line)" = 'It makes the vault and a paper backup key (Touch ID).'
  end_case
}

# transcript: one fresh install with the script text on stdin of sh, as `curl | sh` does. The
# scratch home is shown as $HOME. The TEST MODE line on stderr is the only difference from
# what a user sees.
transcript() {
  new_env transcript
  XENV=("KARAMBIT_BIN_DIR=$H/.local/bin" "SHELL=/bin/zsh")
  STDIN_FILE="$INSTALL"
  run_env /bin/sh
  STDIN_FILE=/dev/null
  echo "--- stdout ---"
  # shellcheck disable=SC2016  # the literal $HOME is the replacement text
  sed -e "s|$H|\$HOME|g" "$CASE_DIR/out"
  echo "--- stderr ---"
  # shellcheck disable=SC2016  # the literal $HOME is the replacement text
  sed -e "s|$REL|<test release directory>|g" -e "s|$H|\$HOME|g" "$CASE_DIR/err"
  echo "--- exit code: $RC ---"
}

setup
if [ "$TRANSCRIPT" = 1 ]; then
  transcript
  exit 0
fi
case_01_fresh_install
case_02_check_empty
case_03_bad_checksum
case_04_truncated_tarball
case_05_second_run
case_06_update_with_vault
case_07_staging_fails
case_08_same_binaries_with_vault
case_09_no_downgrade
case_10_cli_only
case_11_update
case_12_platform
case_13_hostile_tarballs
case_14_provenance
case_15_partial_script
case_16_update_call_form
case_17_test_mode_guard
case_18_argument_checks
case_19_pack_refusals
case_20_suffix_versions
case_21_relative_paths
case_22_stdin_install
case_23_flags_through_stdin
case_24_path_note
case_25_next_line
case_26_verified_line
case_27_status_failure
case_28_machine_checks
case_29_uninstall_full
case_30_uninstall_cli_only
case_31_uninstall_nothing_installed
case_32_uninstall_daemon_stop_fails
case_33_uninstall_proofs
case_34_uninstall_app_open
case_35_uninstall_flag_combinations
case_36_uninstall_through_stdin
case_37_reinstall_after_uninstall
case_38_network_errors
case_39_constants
case_40_pack_new_refusals
case_41_help_text
case_42_colour
case_43_uninstall_with_vault
case_44_uninstall_without_vault
case_45_vault_without_cli_build_matches
case_46_vault_without_cli_build_differs
case_47_update_without_vault
case_48_reinstall_before_init

echo
echo "$PASSED passed, $FAILED failed"
if [ "$FAILED" -ne 0 ]; then exit 1; fi
exit 0
