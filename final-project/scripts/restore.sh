#!/usr/bin/env bash
#
# restore.sh - restore the SQLite scan store from a backup made by backup.sh.
#
# Uses SQLite's `.restore` (the online backup API in reverse) to rebuild the live database
# file from a snapshot. STOP THE APP FIRST so nothing writes mid-restore:
#     docker compose down         # or stop just the app service
#     scripts/restore.sh backups/scans-20250101T000000Z.sqlite3
#     docker compose up -d
#
# Usage:
#   scripts/restore.sh <backup-file> [target-db]
#
#   <backup-file>  A backup produced by backup.sh.
#   [target-db]    Where to restore to (default $ONO_DB or ./.ono-data/scans.sqlite3).
#
# Environment overrides:
#   ONO_DATA_DIR   directory holding the store   (default ./.ono-data; matches Settings.data_dir)
#   ONO_DB         full path to the .sqlite3     (default $ONO_DATA_DIR/scans.sqlite3)
#
# The existing target (if any) is moved aside to <target>.pre-restore-<timestamp> before the
# restore, so a mistaken restore is itself undoable.

set -euo pipefail

if [[ $# -lt 1 || "${1:-}" == "-h" || "${1:-}" == "--help" ]]; then
  sed -n '2,21p' "$0"
  exit "$([[ $# -lt 1 ]] && echo 1 || echo 0)"
fi

here="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
data_dir="${ONO_DATA_DIR:-$here/.ono-data}"
backup_file="$1"
target="${2:-${ONO_DB:-$data_dir/scans.sqlite3}}"

if ! command -v sqlite3 >/dev/null 2>&1; then
  echo "restore: sqlite3 CLI not found (install it, e.g. apt-get install -y sqlite3)" >&2
  exit 1
fi

if [[ ! -f "$backup_file" ]]; then
  echo "restore: backup file not found: $backup_file" >&2
  exit 1
fi

if ! sqlite3 "$backup_file" 'PRAGMA integrity_check;' | grep -q '^ok$'; then
  echo "restore: backup failed its integrity check; refusing to restore from $backup_file" >&2
  exit 1
fi

mkdir -p "$(dirname "$target")"
if [[ -f "$target" ]]; then
  aside="$target.pre-restore-$(date -u +%Y%m%dT%H%M%SZ)"
  echo "restore: moving current database aside -> $aside"
  mv "$target" "$aside"
fi

echo "restore: $backup_file -> $target (SQLite .restore)"
sqlite3 "$target" ".restore '$backup_file'"

if ! sqlite3 "$target" 'PRAGMA integrity_check;' | grep -q '^ok$'; then
  echo "restore: integrity check FAILED on the restored database $target" >&2
  exit 1
fi

echo "restore: OK - start the app again (docker compose up -d)"
