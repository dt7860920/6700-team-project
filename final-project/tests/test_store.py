"""In-memory scan store bounds (issue #115): the dict store used to grow without limit.

A ``max_scans`` cap and an optional ``ttl_s`` now evict old scans (with their findings) on
every write, so a long-running server cannot exhaust memory. The durable ``SqliteScanStore``
keeps everything (tested in ``test_learning``) and is deliberately untouched here.
"""

from __future__ import annotations

from itertools import count

from ono.models import Finding, Scan, TraceStep, finding_id_for, fingerprint_for, utcnow
from ono.store import InMemoryScanStore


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
