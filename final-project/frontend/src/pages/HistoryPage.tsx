// Scan history dashboard (#/history): every past scan the store holds, newest first, from
// GET /scans — target, status, a per-rung findings histogram, language badges and a relative
// time. Each row links to that scan's report. Pages with limit/offset ("load more"), and
// handles the empty ("no scans yet"), auth-required and error cases honestly (issues #55 /
// #45 / #39 — making past runs and their options inspectable; #35 languages).

import { useCallback, useEffect, useState } from "react";
import { Link } from "react-router-dom";
import { ApiError, api } from "../api/client";
import type { ScanListItem, ScanStatus } from "../api/types";
import { LanguageBadges, RungHistogram } from "../components/Badges";
import { relativeTime } from "../lib/labels";

const PAGE_SIZE = 50;

const STATUS_PILL: Record<ScanStatus, { dot: string; text: string; label: string }> = {
  queued: { dot: "bg-faint", text: "text-muted", label: "Queued" },
  running: { dot: "bg-clay animate-pulse", text: "text-clay", label: "Running" },
  done: { dot: "bg-ok", text: "text-ok", label: "Done" },
  failed: { dot: "bg-sev-critical", text: "text-sev-critical", label: "Failed" },
};

function StatusPill({ status }: { status: ScanStatus }) {
  const s = STATUS_PILL[status];
  return (
    <span className={`inline-flex items-center gap-1.5 font-mono text-xs font-semibold ${s.text}`}>
      <span className={`h-2 w-2 shrink-0 rounded-full ${s.dot}`} aria-hidden />
      {s.label}
    </span>
  );
}

function HistoryRow({ scan }: { scan: ScanListItem }) {
  const name = scan.target_name ?? scan.target_id;
  return (
    <Link
      to={`/scan/${scan.scan_id}`}
      className="card grid grid-cols-1 gap-3 transition hover:shadow-lift md:grid-cols-[minmax(0,1fr)_7rem_auto_minmax(0,14rem)_6rem] md:items-center md:gap-4"
    >
      <div className="min-w-0">
        <div className="truncate font-sans text-[15px] font-semibold text-ink">{name}</div>
        <div className="truncate font-mono text-xs text-faint">{scan.scan_id}</div>
      </div>

      <div className="md:justify-self-start">
        <StatusPill status={scan.status} />
      </div>

      <div className="flex items-center gap-2 md:justify-self-start">
        <RungHistogram byRung={scan.findings_by_rung} total={scan.findings_count} />
        <span className="font-mono text-xs text-faint">
          {scan.findings_count} finding{scan.findings_count === 1 ? "" : "s"}
        </span>
      </div>

      <div className="min-w-0 md:justify-self-start">
        {scan.languages.length > 0 ? (
          <LanguageBadges languages={scan.languages} max={4} />
        ) : (
          <span className="text-xs text-faint">—</span>
        )}
      </div>

      <div className="font-mono text-xs text-faint md:justify-self-end md:text-right">
        {relativeTime(scan.created_at)}
      </div>
    </Link>
  );
}

interface Props {
  authRequired: boolean;
  signedIn: boolean;
  onSignIn: () => void;
}

export function HistoryPage({ authRequired, signedIn, onSignIn }: Props) {
  const [scans, setScans] = useState<ScanListItem[]>([]);
  const [total, setTotal] = useState(0);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [needsAuth, setNeedsAuth] = useState(false);

  const loadPage = useCallback(async (offset: number) => {
    setLoading(true);
    setError(null);
    try {
      const page = await api.listScans(PAGE_SIZE, offset);
      setTotal(page.total);
      setScans((prev) => (offset === 0 ? page.scans : [...prev, ...page.scans]));
      setNeedsAuth(false);
    } catch (err) {
      if (err instanceof ApiError && err.status === 401) {
        setNeedsAuth(true);
      } else {
        setError(err instanceof ApiError ? err.detail : "Could not load scan history.");
      }
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void loadPage(0);
  }, [loadPage]);

  const hasMore = scans.length < total;

  return (
    <div className="mx-auto max-w-4xl space-y-5 px-4 py-8 md:px-8">
      <div className="flex flex-wrap items-baseline justify-between gap-2">
        <h1 className="font-serif text-2xl font-normal text-ink">Scan history</h1>
        {total > 0 && (
          <span className="font-mono text-xs text-faint">
            {scans.length} of {total} scan{total === 1 ? "" : "s"}
          </span>
        )}
      </div>

      {error && (
        <div className="card border-sev-critical/40 text-sm text-sev-critical">{error}</div>
      )}

      {/* Auth-required (signed out): a quiet sign-in prompt rather than a bounce to GitHub. */}
      {needsAuth && (
        <div className="card text-center">
          <p className="text-base font-semibold text-ink">Sign in to view scan history</p>
          <p className="mx-auto mt-2 max-w-[48ch] text-sm text-muted">
            This instance requires sign-in to read scans. Your past runs will appear here once you
            are signed in.
          </p>
          {authRequired && !signedIn && (
            <button className="btn-soft mx-auto mt-4" onClick={onSignIn}>
              Sign in with GitHub
            </button>
          )}
        </div>
      )}

      {/* Rows + header. */}
      {!needsAuth && scans.length > 0 && (
        <div className="space-y-2">
          <div className="hidden grid-cols-[minmax(0,1fr)_7rem_auto_minmax(0,14rem)_6rem] gap-4 px-5 md:grid">
            {["Target", "Status", "Findings by rung", "Languages", "Started"].map((h) => (
              <span key={h} className="eyebrow">
                {h}
              </span>
            ))}
          </div>
          {scans.map((s) => (
            <HistoryRow key={s.scan_id} scan={s} />
          ))}
        </div>
      )}

      {/* Empty: a scan store with nothing in it yet. */}
      {!needsAuth && !error && !loading && scans.length === 0 && (
        <div className="card text-center">
          <p className="text-base font-semibold text-ink">No scans yet</p>
          <p className="mx-auto mt-2 max-w-[48ch] text-sm text-muted">
            Past scans will appear here once you run one. Start from{" "}
            <Link to="/" className="text-claydeep hover:underline">
              New scan
            </Link>
            .
          </p>
        </div>
      )}

      {loading && scans.length === 0 && !needsAuth && (
        <p className="font-mono text-sm text-muted">Loading scan history…</p>
      )}

      {hasMore && !needsAuth && (
        <div className="flex justify-center pt-1">
          <button
            className="btn-soft"
            disabled={loading}
            onClick={() => void loadPage(scans.length)}
          >
            {loading ? "Loading…" : `Load more (${total - scans.length} remaining)`}
          </button>
        </div>
      )}
    </div>
  );
}
