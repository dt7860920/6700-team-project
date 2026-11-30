"""In-memory scan store bounds (issue #115): the dict store used to grow without limit.

A ``max_scans`` cap and an optional ``ttl_s`` now evict old scans (with their findings) on
every write, so a long-running server cannot exhaust memory. The durable ``SqliteScanStore``
keeps everything (tested in ``test_learning``) and is deliberately untouched here.
"""

from __future__ import annotations

from datetime import datetime, timedelta
from itertools import count

from ono.models import Finding, Scan, TraceStep, finding_id_for, fingerprint_for, utcnow
from ono.store import InMemoryScanStore, SqliteScanStore


def _scan(scan_id: str) -> Scan:
    return Scan(
        scan_id=scan_id,
        target_id="pygoat",
        status="done",
        model_backend="mock",
        created_at=utcnow(),
        findings_count=1,
    )


def _finding(scan_id: str, file: str = "app/db.py", line: int = 14, cwe: str = "CWE-89") -> Finding:
    return Finding(
        finding_id=finding_id_for(scan_id, "poc", file, line, cwe),
        fingerprint=fingerprint_for("poc", file, line, cwe),
        scan_id=scan_id,
        target_id="poc",
        title=f"{cwe} at {file}:{line}",
        cwe=cwe,
        severity="high",
        file=file,
        line_range=(line, line),
        trace=[TraceStep(file=file, line=line, symbol="sink", note="sink")],
        confidence=0.8,
        rung=2,
        verified=False,
        description="model-asserted",
        patch_diff="",
    )


def test_unbounded_by_default() -> None:
    store = InMemoryScanStore()
    for i in range(50):
        store.put_scan(_scan(f"scn_{i}"), [])
    assert store.get_scan("scn_0") is not None
    assert store.get_scan("scn_49") is not None


def test_cap_evicts_the_oldest_scans_and_their_findings() -> None:
    store = InMemoryScanStore(max_scans=3)
    for i in range(5):
        sid = f"scn_{i}"
        store.put_scan(_scan(sid), [_finding(sid)])
    # only the three most recent survive
    assert store.get_scan("scn_0") is None
    assert store.get_scan("scn_1") is None
    assert store.get_scan("scn_2") is not None
    assert store.get_scan("scn_4") is not None
    # the evicted scan's findings are gone from every index too
    assert store.get_findings("scn_0") is None
    assert store.get_finding(_finding("scn_0").finding_id) is None
    # the survivors are still fully addressable
    assert store.get_findings("scn_4") is not None
    assert store.get_finding(_finding("scn_4").finding_id) is not None


def test_reput_refreshes_recency_so_it_is_not_evicted_as_stale() -> None:
    store = InMemoryScanStore(max_scans=2)
    store.put_scan(_scan("a"), [])
    store.put_scan(_scan("b"), [])
    store.put_scan(_scan("a"), [])  # touch "a" -> it becomes the most recent
    store.put_scan(_scan("c"), [])  # this evicts the now-oldest, "b"
    assert store.get_scan("b") is None
    assert store.get_scan("a") is not None
    assert store.get_scan("c") is not None


def test_ttl_evicts_scans_older_than_the_window() -> None:
    clock = count(step=10)  # 0, 10, 20, ... seconds between writes
    store = InMemoryScanStore(ttl_s=15, clock=lambda: float(next(clock)))
    store.put_scan(_scan("old"), [])  # inserted at t=0 (read clock once)
    store.put_scan(_scan("mid"), [])  # t=20 -> "old" (age 20 > 15) evicted on this write
    assert store.get_scan("old") is None
    assert store.get_scan("mid") is not None


# ---------------------------------------------------------------------------
# list_scans: newest-first pagination for the history view (issue #114)
# ---------------------------------------------------------------------------


def _scan_at(scan_id: str, created: datetime) -> Scan:
    return _scan(scan_id).model_copy(update={"created_at": created})


def test_list_scans_is_newest_first() -> None:
    store = InMemoryScanStore()
    base = utcnow()
    # Insert out of chronological order; list must still return newest created_at first.
    store.put_scan(_scan_at("mid", base + timedelta(seconds=10)), [])
    store.put_scan(_scan_at("old", base), [])
    store.put_scan(_scan_at("new", base + timedelta(seconds=20)), [])
    assert [s.scan_id for s in store.list_scans(limit=10, offset=0)] == ["new", "mid", "old"]
    assert store.count_scans() == 3


def test_list_scans_limit_and_offset_page_through() -> None:
    store = InMemoryScanStore()
    base = utcnow()
    for i in range(5):  # scn_0 oldest ... scn_4 newest
        store.put_scan(_scan_at(f"scn_{i}", base + timedelta(seconds=i)), [])
    assert [s.scan_id for s in store.list_scans(limit=2, offset=0)] == ["scn_4", "scn_3"]
    assert [s.scan_id for s in store.list_scans(limit=2, offset=2)] == ["scn_2", "scn_1"]
    assert [s.scan_id for s in store.list_scans(limit=2, offset=4)] == ["scn_0"]
    assert store.list_scans(limit=2, offset=10) == []  # past the end
    assert store.count_scans() == 5


def test_list_scans_carries_the_rung_histogram() -> None:
    store = InMemoryScanStore()
    scan = _scan("scn_h").model_copy(update={"findings_by_rung": {2: 3, 4: 1}})
    store.put_scan(scan, [])
    (row,) = store.list_scans(limit=10, offset=0)
    assert row.findings_by_rung == {2: 3, 4: 1}


def test_sqlite_list_scans_is_newest_first_and_pages() -> None:
    store = SqliteScanStore(":memory:")
    base = utcnow()
    for i in range(3):  # scn_0 oldest ... scn_2 newest
        store.put_scan(
            _scan_at(f"scn_{i}", base + timedelta(seconds=i)).model_copy(
                update={"findings_by_rung": {3: i}}
            ),
            [],
        )
    assert [s.scan_id for s in store.list_scans(limit=10, offset=0)] == ["scn_2", "scn_1", "scn_0"]
    assert [s.scan_id for s in store.list_scans(limit=1, offset=1)] == ["scn_1"]
    assert store.count_scans() == 3
    # the histogram survives the JSON round-trip through sqlite (keys become ints again)
    assert store.list_scans(limit=1, offset=0)[0].findings_by_rung == {3: 2}
    store.close()
