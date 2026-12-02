"""Scan / finding persistence.

Two implementations behind one :class:`ScanStore` contract:

* :class:`InMemoryScanStore` - the original dict-backed store, lost on restart. Still the
  default for the mock backend and tests (fast, no file).
* :class:`SqliteScanStore` - a durable single-file store (stdlib ``sqlite3``; the plan
  blesses SQLite as the DuckDB alternative, section 8.6). Scans and their findings survive
  a restart, which is also what gives the learning loop a data substrate. Selected with
  ``scan_store=sqlite`` in settings.

Scans are *live* records: the background worker updates them (status, progress, stage
results) while the API and UI read them, so every mutation goes through
:meth:`ScanStore.update_scan`, which applies the change atomically.
"""

from __future__ import annotations

import logging
import sqlite3
import threading
import time
from collections.abc import Callable
from pathlib import Path
from typing import Protocol

from ono.models import Finding, Scan

log = logging.getLogger(__name__)


class ScanStore(Protocol):
    """Minimal persistence contract used by the service and API layers."""

    def put_scan(self, scan: Scan, findings: list[Finding]) -> None: ...
    def update_scan(self, scan_id: str, change: Callable[[Scan], Scan]) -> Scan | None: ...
    def get_scan(self, scan_id: str) -> Scan | None: ...
    def get_findings(self, scan_id: str) -> list[Finding] | None: ...
    def get_finding(self, finding_id: str) -> Finding | None: ...
    def list_scans(self, limit: int, offset: int, owner: str | None = None) -> list[Scan]: ...
    def count_scans(self, owner: str | None = None) -> int: ...


class InMemoryScanStore:
    """Thread-safe dict-backed store. Lost on restart - fine for the skeleton.

    Bounded (issue #115): without eviction a long-running server accumulates every scan and
    finding forever. ``max_scans`` caps the number retained (the oldest are dropped first) and
    an optional ``ttl_s`` drops scans older than that age. Eviction runs on every write and
    takes the scan's findings with it, so the three dicts cannot grow without limit. The
    durable :class:`SqliteScanStore` is unaffected (it is meant to retain everything).

    Insertion order (Python dicts preserve it) is the eviction order; :meth:`put_scan` moves an
    updated scan to the most-recent end so a re-put scan is not evicted as if it were stale.
    """

    def __init__(
        self,
        *,
        max_scans: int | None = None,
        ttl_s: float | None = None,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        if max_scans is not None and max_scans < 1:
            msg = "max_scans must be >= 1 or None"
            raise ValueError(msg)
        if ttl_s is not None and ttl_s <= 0:
            msg = "ttl_s must be > 0 or None"
            raise ValueError(msg)
        self._lock = threading.Lock()
        self._scans: dict[str, Scan] = {}
        self._findings_by_scan: dict[str, list[Finding]] = {}
        self._findings: dict[str, Finding] = {}
        self._inserted_at: dict[str, float] = {}  # scan_id -> clock() when last put
        self._max_scans = max_scans
        self._ttl_s = ttl_s
        self._clock = clock

    def put_scan(self, scan: Scan, findings: list[Finding]) -> None:
        with self._lock:
            # Drop any prior copy so re-inserting moves the scan to the most-recent end.
            if scan.scan_id in self._scans:
                self._forget(scan.scan_id)
            self._scans[scan.scan_id] = scan
            self._findings_by_scan[scan.scan_id] = list(findings)
            self._inserted_at[scan.scan_id] = self._clock()
            for finding in findings:
                self._findings[finding.finding_id] = finding
            self._evict()

    def _forget(self, scan_id: str) -> None:
        """Remove a scan and its findings from every index. Caller holds the lock."""
        self._scans.pop(scan_id, None)
        self._inserted_at.pop(scan_id, None)
        for finding in self._findings_by_scan.pop(scan_id, []):
            self._findings.pop(finding.finding_id, None)

    def _evict(self) -> None:
        """Enforce the TTL then the cap. Caller holds the lock."""
        if self._ttl_s is not None:
            cutoff = self._clock() - self._ttl_s
            for scan_id in [sid for sid, t in self._inserted_at.items() if t < cutoff]:
                self._forget(scan_id)
        if self._max_scans is not None:
            while len(self._scans) > self._max_scans:
                oldest = next(iter(self._scans))  # insertion order = eviction order
                self._forget(oldest)

    def update_scan(self, scan_id: str, change: Callable[[Scan], Scan]) -> Scan | None:
        """Replace the record with ``change(current)`` under the lock; None if unknown."""
        with self._lock:
            current = self._scans.get(scan_id)
            if current is None:
                return None
            updated = change(current)
            self._scans[scan_id] = updated
            return updated

    def get_scan(self, scan_id: str) -> Scan | None:
        with self._lock:
            return self._scans.get(scan_id)

    def get_findings(self, scan_id: str) -> list[Finding] | None:
        with self._lock:
            found = self._findings_by_scan.get(scan_id)
            return list(found) if found is not None else None

    def get_finding(self, finding_id: str) -> Finding | None:
        with self._lock:
            return self._findings.get(finding_id)

    def list_scans(self, limit: int, offset: int, owner: str | None = None) -> list[Scan]:
        """Newest-first page of scans (ordered by ``created_at`` descending).

        When ``owner`` is given, only that owner's scans are returned (per-owner access
        control, issue #114 follow-up); ``None`` lists every scan (in-process callers).
        """
        with self._lock:
            values = (
                self._scans.values()
                if owner is None
                else [s for s in self._scans.values() if s.owner == owner]
            )
            ordered = sorted(values, key=lambda s: s.created_at, reverse=True)
        return ordered[offset : offset + limit]

    def count_scans(self, owner: str | None = None) -> int:
        with self._lock:
            if owner is None:
                return len(self._scans)
            return sum(1 for s in self._scans.values() if s.owner == owner)


def _migration_1_initial(conn: sqlite3.Connection) -> None:
    """Create the scan and finding tables and the findings-by-scan index."""
    conn.executescript(
        """
        CREATE TABLE IF NOT EXISTS scans (
            scan_id TEXT PRIMARY KEY,
            created_at REAL NOT NULL,
            owner TEXT NOT NULL DEFAULT '',
            data TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS findings (
            finding_id TEXT PRIMARY KEY,
            scan_id TEXT NOT NULL,
            ordinal INTEGER NOT NULL,
            data TEXT NOT NULL
        );
        CREATE INDEX IF NOT EXISTS findings_by_scan ON findings(scan_id, ordinal);
        """
    )


def _migration_2_owner(conn: sqlite3.Connection) -> None:
    """Add ``scans.owner`` for per-owner access control on a database created before the
    column existed (issue #114 follow-up); a no-op once the column is present."""
    columns = {row["name"] for row in conn.execute("PRAGMA table_info(scans)")}
    if "owner" not in columns:
        conn.execute("ALTER TABLE scans ADD COLUMN owner TEXT NOT NULL DEFAULT ''")


# Ordered, numbered schema migrations: ``(version, name, apply)``. :meth:`SqliteScanStore.
# _run_migrations` applies each exactly once, gated by ``PRAGMA user_version``. Append new
# steps; never edit a shipped one, and keep them additive (expand-only) so an older release
# can still read the database (split a breaking change into expand/contract across releases).
_MIGRATIONS: list[tuple[int, str, Callable[[sqlite3.Connection], None]]] = [
    (1, "create scans + findings tables", _migration_1_initial),
    (2, "add scans.owner for per-owner access control", _migration_2_owner),
]


class SqliteScanStore:
    """Durable single-file store (stdlib sqlite3). Survives restarts; thread-safe.

    Records are stored as their pydantic JSON so the schema is just ``(id -> json)``: the
    :class:`~ono.models.Scan` / :class:`~ono.models.Finding` models stay the single source of
    truth and gain fields without a migration. A shared connection guarded by one lock is
    enough for the scan workers' short writes.
    """

    def __init__(self, path: Path | str) -> None:
        self.path = str(path)
        if self.path != ":memory:":
            Path(self.path).parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()
        self._conn = sqlite3.connect(self.path, check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        self._run_migrations()

    def _run_migrations(self) -> None:
        """Bring the schema up to date by applying each pending numbered migration once.

        ``PRAGMA user_version`` records the highest migration already applied, so every
        migration in :data:`_MIGRATIONS` runs exactly once per database and a redeploy that
        introduces a new one applies only that step. A database that already holds data is
        snapshotted first (:meth:`_backup_before_migrate`) so a failed migration is
        recoverable. Migrations here are additive (expand-only); a change that would break a
        rollback must be split into expand and contract steps across two releases.
        """
        with self._conn:
            current = int(self._conn.execute("PRAGMA user_version").fetchone()[0])
        pending = [m for m in _MIGRATIONS if m[0] > current]
        if not pending:
            return
        self._backup_before_migrate(current)
        for version, name, apply in pending:
            with self._conn:
                apply(self._conn)
                self._conn.execute(f"PRAGMA user_version = {version}")
            log.info("store: applied migration %d (%s)", version, name)

    def _backup_before_migrate(self, from_version: int) -> None:
        """Snapshot a non-empty database beside itself before the first schema change.

        Uses SQLite's online ``.backup`` (never a raw file copy, which can tear a live
        write). No-op for an in-memory store or a database with no ``scans`` rows to protect
        (a brand-new file has nothing to lose). Never fails the migration: a backup error is
        logged and the migration proceeds, since the alternative is a store that cannot start.
        """
        if self.path == ":memory:":
            return
        try:
            has_scans = self._conn.execute(
                "SELECT 1 FROM sqlite_master WHERE type='table' AND name='scans' LIMIT 1"
            ).fetchone()
            if not has_scans or not self._conn.execute("SELECT 1 FROM scans LIMIT 1").fetchone():
                return
            stamp = time.strftime("%Y%m%dT%H%M%SZ", time.gmtime())
            dest = f"{self.path}.pre-migrate-v{from_version}-{stamp}"
            with sqlite3.connect(dest) as backup:
                self._conn.backup(backup)
            log.info("store: backed up to %s before migrating from v%d", dest, from_version)
        except sqlite3.Error as exc:  # pragma: no cover - defensive
            log.warning("store: pre-migration backup failed (%s); migrating anyway", exc)

    def close(self) -> None:
        with self._lock:
            self._conn.close()

    def put_scan(self, scan: Scan, findings: list[Finding]) -> None:
        with self._lock, self._conn:
            self._conn.execute(
                "INSERT INTO scans (scan_id, created_at, owner, data) VALUES (?, ?, ?, ?) "
                "ON CONFLICT(scan_id) DO UPDATE SET data = excluded.data, owner = excluded.owner",
                (scan.scan_id, scan.created_at.timestamp(), scan.owner, scan.model_dump_json()),
            )
            self._conn.execute("DELETE FROM findings WHERE scan_id = ?", (scan.scan_id,))
            self._conn.executemany(
                "INSERT OR REPLACE INTO findings (finding_id, scan_id, ordinal, data) "
                "VALUES (?, ?, ?, ?)",
                [
                    (f.finding_id, scan.scan_id, i, f.model_dump_json())
                    for i, f in enumerate(findings)
                ],
            )

    def update_scan(self, scan_id: str, change: Callable[[Scan], Scan]) -> Scan | None:
        with self._lock, self._conn:
            row = self._conn.execute(
                "SELECT data FROM scans WHERE scan_id = ?", (scan_id,)
            ).fetchone()
            if row is None:
                return None
            updated = change(Scan.model_validate_json(row["data"]))
            self._conn.execute(
                "UPDATE scans SET data = ? WHERE scan_id = ?",
                (updated.model_dump_json(), scan_id),
            )
            return updated

    def get_scan(self, scan_id: str) -> Scan | None:
        with self._lock:
            row = self._conn.execute(
                "SELECT data FROM scans WHERE scan_id = ?", (scan_id,)
            ).fetchone()
        return Scan.model_validate_json(row["data"]) if row is not None else None

    def get_findings(self, scan_id: str) -> list[Finding] | None:
        with self._lock:
            scan = self._conn.execute(
                "SELECT 1 FROM scans WHERE scan_id = ?", (scan_id,)
            ).fetchone()
            if scan is None:
                return None
            rows = self._conn.execute(
                "SELECT data FROM findings WHERE scan_id = ? ORDER BY ordinal", (scan_id,)
            ).fetchall()
        return [Finding.model_validate_json(r["data"]) for r in rows]

    def get_finding(self, finding_id: str) -> Finding | None:
        with self._lock:
            row = self._conn.execute(
                "SELECT data FROM findings WHERE finding_id = ?", (finding_id,)
            ).fetchone()
        return Finding.model_validate_json(row["data"]) if row is not None else None

    def list_scans(self, limit: int, offset: int, owner: str | None = None) -> list[Scan]:
        """Newest-first page of scans (the ``created_at`` column drives the order).

        When ``owner`` is given, only that owner's scans are returned (per-owner access
        control, issue #114 follow-up); ``None`` lists every scan (in-process callers).
        """
        with self._lock:
            if owner is None:
                rows = self._conn.execute(
                    "SELECT data FROM scans ORDER BY created_at DESC, scan_id DESC "
                    "LIMIT ? OFFSET ?",
                    (limit, offset),
                ).fetchall()
            else:
                rows = self._conn.execute(
                    "SELECT data FROM scans WHERE owner = ? "
                    "ORDER BY created_at DESC, scan_id DESC LIMIT ? OFFSET ?",
                    (owner, limit, offset),
                ).fetchall()
        return [Scan.model_validate_json(r["data"]) for r in rows]

    def count_scans(self, owner: str | None = None) -> int:
        with self._lock:
            if owner is None:
                row = self._conn.execute("SELECT COUNT(*) AS n FROM scans").fetchone()
            else:
                row = self._conn.execute(
                    "SELECT COUNT(*) AS n FROM scans WHERE owner = ?", (owner,)
                ).fetchone()
        return int(row["n"])
