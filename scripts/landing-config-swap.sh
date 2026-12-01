#!/usr/bin/env bash
# Moves the migrated config tree into place: tar the live one, rename it aside, rename the staged one in.
set -euo pipefail

dry_run=0
case "${1:-}" in
  --dry-run) dry_run=1 ;;
  '') ;;
  *) echo "usage: $0 [--dry-run]" >&2; exit 2 ;;
esac

live="${SSHEPHERD_LANDING_LIVE:-$HOME/.config/sshepherd}"
staging="${SSHEPHERD_LANDING_STAGING:-$HOME/.config/sshepherd.v2-staging}"
state="${SSHEPHERD_STATE_DIR:-$HOME/.local/state/sshepherd}"
stamp="$(date -u +%Y%m%dT%H%M%SZ)"
backup="$state/config-backup-$stamp.tgz"
previous="$live.v1-$stamp"
marker="$staging/.migrated-at"

fail() { echo "landing-config-swap: $1" >&2; exit 2; }

[ -d "$live" ] && [ ! -L "$live" ] || fail "live config $live is not a directory"
[ -d "$staging" ] || fail "staged config $staging does not exist; build it with: sshepherd recipe migrate --out $staging"
[ -f "$marker" ] || fail "$staging was not written by recipe migrate (no .migrated-at)"
[ ! -e "$previous" ] || fail "$previous already exists"

changed="$(find "$live" -newer "$marker" ! -name .DS_Store)"
[ -z "$changed" ] || fail "the live config changed after the staged copy was made; migrate again. Changed:
$changed"

echo "backup: $backup"
echo "rename: $live -> $previous"
echo "rename: $staging -> $live"
if [ "$dry_run" -eq 1 ]; then
  echo "dry run: nothing was touched"
  exit 0
fi

mkdir -p "$state"
(umask 077 && tar -czf "$backup" -C "$(dirname "$live")" "$(basename "$live")")
[ -s "$backup" ] || fail "the backup $backup is empty; nothing was renamed"
mv "$live" "$previous"
if ! mv "$staging" "$live"; then
  mv "$previous" "$live"
  fail "could not move the staged config into place; the old one is back"
fi
echo "done; undo with: mv $live $staging && mv $previous $live"
