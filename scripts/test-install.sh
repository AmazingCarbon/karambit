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
set -u

REPO="$(cd "$(dirname "$0")/.." && pwd)"
INSTALL="$REPO/scripts/karambit-install.sh"
ACTIVATE="$REPO/scripts/activate.sh"
PACK="$REPO/scripts/pack-release.sh"

for tool in cc codesign tar shasum; do
  if ! command -v "$tool" >/dev/null 2>&1; then
    echo "test-install.sh: $tool is needed (install the Xcode command line tools)" >&2
    exit 1
  fi
done

SCRATCH="$(mktemp -d)" || exit 1
cleanup() { rm -rf "$SCRATCH"; }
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
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#ifndef STUB_NAME
#define STUB_NAME "stub"
#endif
#ifndef STUB_VERSION
#define STUB_VERSION "0.0.0"
#endif
/* A stand-in for a Karambit binary. It opens nothing except the log file it is told to use.
   --version prints the version and is not logged (the installer calls it to read the
   installed version). Any other call is logged as: NAME ARG1 ARG2 ... */
int main(int argc, char **argv) {
  const char *log;
  const char *fail;
  int i;
  if (argc > 1 && strcmp(argv[1], "--version") == 0) {
    printf("karambit %s\n", STUB_VERSION);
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
  if (fail != NULL && argc > 1 && strcmp(fail, argv[1]) == 0) return 1;
  return 0;
}
EOF
}

# build_stub OUT NAME VERSION [nosign]: sign as install.sh does, unless nosign.
# (cc signs ad hoc on Apple Silicon, but without the hardened runtime flag.)
build_stub() {
  cc -o "$1" "-DSTUB_NAME=\"$2\"" "-DSTUB_VERSION=\"$3\"" "$SCRATCH/stub.c" || die "cc failed for $1"
  if [ "${4:-}" != nosign ]; then
    codesign --force --sign - --options runtime "$1" >/dev/null 2>&1 || die "codesign failed for $1"
  fi
}

# make_app DIR GUI_STUB HELPER_STUB: a fake Karambit.app, sealed as install.sh does.
make_app() {
  mkdir -p "$1/Contents/MacOS"
  cat > "$1/Contents/Info.plist" <<'EOF'
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>CFBundleExecutable</key><string>karambit-gui</string>
  <key>CFBundleIdentifier</key><string>test.karambit.fakeapp</string>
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
put_keys() { mkdir -p "$H/.local/share/karambit/keys"; }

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
    expect "output: checksum ok" has_text 'checksum ok'
    expect "output: provenance not verified" has_text 'provenance: NOT verified'
    expect "output: next step init" has_text 'Next: karambit init --paper'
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
  put_keys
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
  put_keys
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
  put_keys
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
  XENV=("KARAMBIT_INSTALL_TEST_PLATFORM=Darwin x86_64")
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
  expect "(a) output: provenance: verified" has_text 'provenance: verified'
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
  expect "(b) output: NOT verified" has_text 'NOT verified'
  new_env 14c
  gh_env 1 0
  take_snap
  run_inst /bin/sh --require-provenance
  expect "(c) exit not 0" rc_nonzero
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

setup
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

echo
echo "$PASSED passed, $FAILED failed"
if [ "$FAILED" -ne 0 ]; then exit 1; fi
exit 0
