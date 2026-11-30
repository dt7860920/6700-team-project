#!/usr/bin/env bash
#
# backup.sh - take a consistent, timestamped backup of the SQLite scan store.
#
# It uses SQLite's ONLINE BACKUP API (the `.backup` command), NOT `cp`: copying a live
# database file can capture a torn write or miss the -wal/-shm sidecars and produce a corrupt
# copy. `.backup` snapshots a transactionally consistent image even while the app is running.
#
# Usage:
#   scripts/backup.sh [backup-dir]
#
#   [backup-dir]   Where to write the backup (default ./backups). Created if missing.
#
# Environment overrides:
#   ONO_DATA_DIR   directory holding the store   (default ./.ono-data; matches Settings.data_dir)
#   ONO_DB         full path to the .sqlite3     (default $ONO_DATA_DIR/scans.sqlite3)
#
# The scan store is SqliteScanStore at <data_dir>/scans.sqlite3 (see src/ono/store.py). It
# only exists when the app runs with SCAN_STORE=sqlite; the default in-memory store has
# nothing on disk to back up. If the store lives inside a container volume, either point
# ONO_DB at the host mount of that volume or run this via `docker compose exec`.
#
# Copy the backup OFF the instance: the script prints the scp command to do so.

set -euo pipefail

if [[ "${1:-}" == "-h" || "${1:-}" == "--help" ]]; then
  sed -n '2,25p' "$0"
  exit 0
fi

here="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
data_dir="${ONO_DATA_DIR:-$here/.ono-data}"
db="${ONO_DB:-$data_dir/scans.sqlite3}"
backup_dir="${1:-$here/backups}"

if ! command -v sqlite3 >/dev/null 2>&1; then
  echo "backup: sqlite3 CLI not found (install it, e.g. apt-get install -y sqlite3)" >&2
  exit 1
fi

if [[ ! -f "$db" ]]; then
  echo "backup: no scan database at $db" >&2
  echo "backup: is the app running with SCAN_STORE=sqlite? set ONO_DB to its path otherwise." >&2
  exit 1
fi

mkdir -p "$backup_dir"
ts="$(date -u +%Y%m%dT%H%M%SZ)"
dest="$backup_dir/scans-$ts.sqlite3"

echo "backup: $db -> $dest (SQLite online .backup)"
sqlite3 "$db" ".backup '$dest'"

# A quick integrity check so a bad backup is caught now, not at restore time.
if ! sqlite3 "$dest" 'PRAGMA integrity_check;' | grep -q '^ok$'; then
  echo "backup: integrity check FAILED on $dest" >&2
  exit 1
fi

size="$(du -h "$dest" | cut -f1)"
echo "backup: OK ($size)"
echo "backup: copy it off this instance with, for example:"
echo "        scp <user>@<instance-host>:$dest ./"
