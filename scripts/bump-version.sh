#!/bin/sh
# Set the Karambit version in every file that holds it.
#
# Usage: bump-version.sh [--allow-downgrade] NEW_VERSION
#
# NEW_VERSION is X.Y.Z, with an optional leading v. The script changes these places and no other:
#   crates/core/Cargo.toml        package version
#   crates/cli/Cargo.toml         package version, and the version of the karambit-core dependency
#   app/src-tauri/Cargo.toml      package version
#   app/src-tauri/tauri.conf.json "version"
#   Cargo.lock                    the version of the three workspace packages only
#
# All edits are made, or none: on any failure the files are restored. The script never commits,
# tags or pushes. It works on macOS (bash 3.2 or sh, BSD sed and awk).
set -eu

ROOT="$(cd "$(dirname "$0")/.." && pwd)"

CORE_TOML=crates/core/Cargo.toml
CLI_TOML=crates/cli/Cargo.toml
GUI_TOML=app/src-tauri/Cargo.toml
TAURI_CONF=app/src-tauri/tauri.conf.json
LOCK=Cargo.lock
FILES="$CORE_TOML $CLI_TOML $GUI_TOML $TAURI_CONF $LOCK"

# Each place that holds the version has a label. site_file, site_read and site_write use it.
SITES="core_pkg cli_pkg cli_dep gui_pkg tauri_conf lock_core lock_cli lock_gui"

BACKUP=""   # directory with a copy of each file, made before the first edit
TOUCHED=0   # 1 once a file may have been changed
DONE=0      # 1 when the work is finished and the files must stay as they are
WORK=""     # scratch directory

usage() {
  cat <<'EOF'
Usage: scripts/bump-version.sh [--allow-downgrade] NEW_VERSION
       scripts/bump-version.sh -h | --help

Set the Karambit version in every file that holds it:
  crates/core/Cargo.toml, crates/cli/Cargo.toml (also the karambit-core dependency),
  app/src-tauri/Cargo.toml, app/src-tauri/tauri.conf.json, and the three workspace
  packages in Cargo.lock.

NEW_VERSION is X.Y.Z, with an optional leading v (for example 0.2.0 or v0.2.0).

The script refuses when:
  - NEW_VERSION is not valid (exit 2);
  - NEW_VERSION is the same as the current version;
  - NEW_VERSION is lower than the current version (use --allow-downgrade to allow it);
  - a place is missing, or the places do not hold the same version.

All edits are made, or none: on any failure the files are restored. The script checks the
result with "cargo metadata --locked --offline". It never commits, tags or pushes.
EOF
}

say() { printf '%s\n' "$*"; }
err() { printf 'bump-version: %s\n' "$*" >&2; }

# die CODE MESSAGE...: print the message, then exit (the exit trap restores the files).
die() {
  code="$1"; shift
  err "$*"
  exit "$code"
}

restore() {
  [ -n "$BACKUP" ] || return 0
  rc=0
  n=0
  for f in $FILES; do
    n=$((n + 1))
    # A file that is the same as its backup was not changed (it may also be read-only): skip it.
    if cmp -s "$BACKUP/$n" "$ROOT/$f"; then continue; fi
    cp -p "$BACKUP/$n" "$ROOT/$f" || rc=1
  done
  return "$rc"
}

on_exit() {
  status=$?
  trap - EXIT INT TERM HUP
  if [ "$DONE" != 1 ] && [ "$TOUCHED" = 1 ]; then
    if restore; then
      err "all files were restored to their previous content."
    else
      err "could not restore every file. Check with: git -C \"$ROOT\" status"
    fi
  fi
  [ -z "$WORK" ] || rm -rf "$WORK"
  [ -z "$BACKUP" ] || rm -rf "$BACKUP"
  exit "$status"
}

# --- version rules ------------------------------------------------------------------------

# strict_version V: true when V is X.Y.Z. Each part is digits, with no leading zero (Cargo and
# semver refuse 01) and at most 9 digits (so shell arithmetic cannot overflow). This is narrower
# than valid_version in karambit-install.sh, so the installer accepts every version made here.
strict_version() {
  case "$1" in
    ""|*[!0-9.]*|.*|*.|*..*) return 1 ;;
  esac
  sv_major="${1%%.*}"
  sv_rest="${1#*.}"
  [ "$sv_rest" != "$1" ] || return 1
  sv_minor="${sv_rest%%.*}"
  sv_patch="${sv_rest#*.}"
  [ "$sv_patch" != "$sv_rest" ] || return 1
  case "$sv_patch" in *.*) return 1 ;; esac
  for sv_p in "$sv_major" "$sv_minor" "$sv_patch"; do
    case "$sv_p" in
      0) ;;
      0*) return 1 ;;
    esac
    [ "${#sv_p}" -le 9 ] || return 1
  done
  return 0
}

# ver_cmp A B: print -1, 0 or 1. Both must pass strict_version.
ver_cmp() {
  a="$1"; b="$2"
  a1="${a%%.*}"; a_rest="${a#*.}"; a2="${a_rest%%.*}"; a3="${a_rest#*.}"
  b1="${b%%.*}"; b_rest="${b#*.}"; b2="${b_rest%%.*}"; b3="${b_rest#*.}"
  for pair in "$a1 $b1" "$a2 $b2" "$a3 $b3"; do
    # shellcheck disable=SC2086  # a pair is exactly two numbers
    set -- $pair
    if [ "$1" -lt "$2" ]; then echo -1; return 0; fi
    if [ "$1" -gt "$2" ]; then echo 1; return 0; fi
  done
  echo 0
}

# --- readers and writers, one per place -----------------------------------------------------
# A reader prints one line for each match, so a place that is missing or doubled is seen.

# pkg_field FILE KEY: print the value of KEY (name or version) in the [package] section.
pkg_field() {
  awk -v key="$2" '
    /^\[/ { insec = ($0 ~ /^\[package\][ \t]*$/) }
    insec && $0 ~ ("^" key "[ \t]*=[ \t]*\"") {
      s = $0
      sub("^" key "[ \t]*=[ \t]*\"", "", s)
      sub("\".*$", "", s)
      print s
    }
  ' "$ROOT/$1"
}

# set_pkg_version FILE VERSION: print the file with the [package] version replaced.
set_pkg_version() {
  awk -v v="$2" '
    /^\[/ { insec = ($0 ~ /^\[package\][ \t]*$/) }
    insec && !done && /^version[ \t]*=[ \t]*"/ {
      sub(/"[^"]*"/, "\"" v "\"")
      done = 1
    }
    { print }
  ' "$ROOT/$1"
}

cli_dep_read() {
  awk '
    /^karambit-core[ \t]*=/ && /path[ \t]*=[ \t]*"\.\.\/core"/ {
      if (match($0, /version[ \t]*=[ \t]*"[^"]*"/)) {
        s = substr($0, RSTART, RLENGTH)
        sub(/^version[ \t]*=[ \t]*"/, "", s)
        sub(/"$/, "", s)
        print s
      } else {
        print "(no version)"
      }
    }
  ' "$ROOT/$CLI_TOML"
}

cli_dep_write() {
  awk -v v="$1" '
    /^karambit-core[ \t]*=/ && /path[ \t]*=[ \t]*"\.\.\/core"/ {
      sub(/version[ \t]*=[ \t]*"[^"]*"/, "version = \"" v "\"")
    }
    { print }
  ' "$ROOT/$CLI_TOML"
}

# The only top-level "version" key of tauri.conf.json has exactly two spaces of indent.
tauri_read() {
  sed -n 's/^  "version"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' "$ROOT/$TAURI_CONF"
}

tauri_write() {
  sed 's/^\(  "version"[[:space:]]*:[[:space:]]*"\)[^"]*"/\1'"$1"'"/' "$ROOT/$TAURI_CONF"
}

# lock_read NAME: print the version of the Cargo.lock entry with this package name.
lock_read() {
  awk -v want="$1" '
    /^\[\[package\]\]/ { inpkg = 1; name = ""; next }
    /^\[/ { inpkg = 0 }
    inpkg && /^name = "/ { name = $0; sub(/^name = "/, "", name); sub(/".*$/, "", name) }
    inpkg && name == want && /^version = "/ {
      s = $0; sub(/^version = "/, "", s); sub(/".*$/, "", s); print s
    }
  ' "$ROOT/$LOCK"
}

# lock_write NAME VERSION: print Cargo.lock with the version of this one package replaced.
lock_write() {
  awk -v want="$1" -v v="$2" '
    /^\[\[package\]\]/ { inpkg = 1; name = ""; print; next }
    /^\[/ { inpkg = 0 }
    inpkg && /^name = "/ { name = $0; sub(/^name = "/, "", name); sub(/".*$/, "", name) }
    inpkg && name == want && /^version = "/ { print "version = \"" v "\""; next }
    { print }
  ' "$ROOT/$LOCK"
}

site_file() {
  case "$1" in
    core_pkg) echo "$CORE_TOML" ;;
    cli_pkg|cli_dep) echo "$CLI_TOML" ;;
    gui_pkg) echo "$GUI_TOML" ;;
    tauri_conf) echo "$TAURI_CONF" ;;
    lock_*) echo "$LOCK" ;;
  esac
}

site_name() {
  case "$1" in
    cli_dep) echo "$CLI_TOML (karambit-core dependency)" ;;
    lock_core) echo "$LOCK ($CORE_NAME)" ;;
    lock_cli) echo "$LOCK ($CLI_NAME)" ;;
    lock_gui) echo "$LOCK ($GUI_NAME)" ;;
    *) site_file "$1" ;;
  esac
}

site_read() {
  case "$1" in
    core_pkg) pkg_field "$CORE_TOML" version ;;
    cli_pkg) pkg_field "$CLI_TOML" version ;;
    gui_pkg) pkg_field "$GUI_TOML" version ;;
    cli_dep) cli_dep_read ;;
    tauri_conf) tauri_read ;;
    lock_core) lock_read "$CORE_NAME" ;;
    lock_cli) lock_read "$CLI_NAME" ;;
    lock_gui) lock_read "$GUI_NAME" ;;
  esac
}

# site_write LABEL VERSION: print the new content of the file of this place.
site_write() {
  case "$1" in
    core_pkg) set_pkg_version "$CORE_TOML" "$2" ;;
    cli_pkg) set_pkg_version "$CLI_TOML" "$2" ;;
    gui_pkg) set_pkg_version "$GUI_TOML" "$2" ;;
    cli_dep) cli_dep_write "$2" ;;
    tauri_conf) tauri_write "$2" ;;
    lock_core) lock_write "$CORE_NAME" "$2" ;;
    lock_cli) lock_write "$CLI_NAME" "$2" ;;
    lock_gui) lock_write "$GUI_NAME" "$2" ;;
  esac
}

# survey: read every place into $WORK/survey (label, value; "-" when missing, "!" when found more
# than once). Return 1 when a place is missing or doubled. The values are in $WORK/values.
survey() {
  : > "$WORK/survey"
  sv_bad=0
  for label in $SITES; do
    out="$(site_read "$label")"
    if [ -z "$out" ]; then
      printf '%s\t%s\n' "$label" "-" >> "$WORK/survey"
      sv_bad=1
    elif [ "$(printf '%s\n' "$out" | wc -l | tr -d ' ')" != 1 ]; then
      printf '%s\t%s\n' "$label" "!" >> "$WORK/survey"
      sv_bad=1
    else
      printf '%s\t%s\n' "$label" "$out" >> "$WORK/survey"
    fi
  done
  return "$sv_bad"
}

print_survey() {
  while IFS="$(printf '\t')" read -r label value; do
    case "$value" in
      -) say "  $(site_name "$label"): not found" >&2 ;;
      '!') say "  $(site_name "$label"): found more than once" >&2 ;;
      *) say "  $(site_name "$label"): $value" >&2 ;;
    esac
  done < "$WORK/survey"
}

# --- main -------------------------------------------------------------------------------------

ALLOW_DOWN=0
WANT=""
while [ $# -gt 0 ]; do
  case "$1" in
    -h|--help) usage; exit 0 ;;
    --allow-downgrade) ALLOW_DOWN=1 ;;
    -*) err "unknown option: $1"; usage >&2; exit 2 ;;
    *)
      if [ -n "$WANT" ]; then err "more than one version given."; usage >&2; exit 2; fi
      WANT="$1"
      ;;
  esac
  shift
done
if [ -z "$WANT" ]; then err "no version given."; usage >&2; exit 2; fi

NEW="${WANT#v}"
if ! strict_version "$NEW"; then
  err "not a valid version: $WANT"
  err "use X.Y.Z with plain numbers and no leading zeros, for example 0.2.0 or v0.2.0."
  exit 2
fi

for f in $FILES; do
  [ -f "$ROOT/$f" ] || die 1 "file not found: $f (run the script from a Karambit checkout)."
done

WORK="$(mktemp -d "${TMPDIR:-/tmp}/bump-version.XXXXXX")"
trap on_exit EXIT
trap 'exit 130' INT TERM HUP

CORE_NAME="$(pkg_field "$CORE_TOML" name)"
CLI_NAME="$(pkg_field "$CLI_TOML" name)"
GUI_NAME="$(pkg_field "$GUI_TOML" name)"
if [ -z "$CORE_NAME" ] || [ -z "$CLI_NAME" ] || [ -z "$GUI_NAME" ]; then
  die 1 "cannot read the package name from one of the three Cargo.toml files."
fi

if ! survey; then
  err "a place that holds the version is missing, or found more than once:"
  print_survey
  err "nothing was changed."
  exit 1
fi

OLD="$(cut -f2 "$WORK/survey" | sort -u)"
if [ "$(printf '%s\n' "$OLD" | wc -l | tr -d ' ')" != 1 ]; then
  err "the places do not hold the same version:"
  print_survey
  err "nothing was changed. Make them equal first (a half-bumped tree), then run the script again."
  exit 1
fi
if ! strict_version "$OLD"; then
  die 1 "the current version is not X.Y.Z: $OLD. Nothing was changed."
fi

if [ "$NEW" = "$OLD" ]; then
  die 1 "the version is already $OLD. Nothing was changed."
fi
if [ "$(ver_cmp "$NEW" "$OLD")" = -1 ] && [ "$ALLOW_DOWN" != 1 ]; then
  die 1 "$NEW is lower than the current version $OLD. Use --allow-downgrade to allow it. Nothing was changed."
fi

# Back up every file, then edit. From here, any exit that is not a success restores the files.
BACKUP="$(mktemp -d "${TMPDIR:-/tmp}/bump-version-backup.XXXXXX")"
n=0
for f in $FILES; do
  n=$((n + 1))
  cp -p "$ROOT/$f" "$BACKUP/$n"
done
TOUCHED=1

for label in $SITES; do
  file="$(site_file "$label")"
  site_write "$label" "$NEW" > "$WORK/new" || die 1 "cannot edit $(site_name "$label")."
  [ -s "$WORK/new" ] || die 1 "the edit of $(site_name "$label") gave an empty file."
  # cat keeps the mode and the owner of the file.
  cat "$WORK/new" > "$ROOT/$file" || die 1 "cannot write $file."
done

# Every place must now hold the new version, and nothing else may have changed in the file layout.
if ! survey; then
  err "a place is missing after the edit:"
  print_survey
  exit 1
fi
if [ "$(cut -f2 "$WORK/survey" | sort -u)" != "$NEW" ]; then
  err "a place does not hold $NEW after the edit:"
  print_survey
  exit 1
fi

# Cargo.lock must match the manifests: --locked fails when cargo would change it. The lock is
# checked for the whole graph. --filter-platform only limits which crate sources cargo must have
# in its offline cache: without it, cargo wants the sources of crates for other platforms (Windows,
# Android) that a Mac does not download.
if ! command -v cargo >/dev/null 2>&1; then
  die 1 "cargo is not installed, so Cargo.lock cannot be checked."
fi
HOST="$(rustc -vV 2>/dev/null | sed -n 's/^host: //p')"
set -- --locked --offline --format-version 1
if [ -n "$HOST" ]; then set -- "$@" --filter-platform "$HOST"; fi
if ! (cd "$ROOT" && cargo metadata "$@" >/dev/null 2> "$WORK/cargo.err"); then
  err "cargo metadata $* failed:"
  sed 's/^/  /' "$WORK/cargo.err" >&2
  exit 1
fi

DONE=1

say "Version changed: $OLD -> $NEW"
say "Files changed:"
for f in $FILES; do say "  $f"; done
say ""
say "Cargo.lock was checked with: cargo metadata $*"
say "Nothing was committed, tagged or pushed. Next:"
say "  1. Move the [Unreleased] entries of CHANGELOG.md under $NEW."
say "  2. Review the change (git diff), commit it on a branch, and open a pull request."
say "  3. After it is merged, tag the merged commit on main and push the tag:"
say "       git tag v$NEW <commit>"
say "       git push origin v$NEW"
