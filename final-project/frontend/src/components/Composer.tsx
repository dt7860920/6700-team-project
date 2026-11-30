import type { InfoResponse, SourceCheck, TargetSummary } from "../api/types";
import { Logo } from "./Logo";

// The one scan-entry surface has two modes, chosen from the Source dropdown.
// They map 1:1 onto what POST /scans accepts:
//   example → { target_id }                    (an allowlisted demo target)
//   git     → { repo_url, authorized_to_scan }  (a public GitHub repo)
// The backend has no codebase-upload endpoint, so there is no upload mode.
export type ScanMode = "example" | "git";

interface Props {
  mode: ScanMode;
  onMode: (mode: ScanMode) => void;
  targets: TargetSummary[];
  selected: string | null;
  onSelect: (id: string) => void;
  repoUrl: string;
  onRepoUrl: (value: string) => void;
  repoCheck: SourceCheck | null;
  repoChecking: boolean;
  repoCheckError: string | null;
  onCheckSource: () => void;
  authorizedToScan: boolean;
  onAuthorizedToScan: (value: boolean) => void;
  onAnalyze: () => void;
  busy: boolean;
  info: InfoResponse | null;
}

const MODES: { id: ScanMode; label: string }[] = [
  { id: "example", label: "Example target" },
  { id: "git", label: "Git repository URL" },
];

export function Composer({
  mode,
  onMode,
  targets,
  selected,
  onSelect,
  repoUrl,
  onRepoUrl,
  repoCheck,
  repoChecking,
  repoCheckError,
  onCheckSource,
  authorizedToScan,
  onAuthorizedToScan,
  onAnalyze,
  busy,
  info,
}: Props) {
  // Example targets only — any "snippet" pseudo-target the backend lists is not a scannable demo.
  const exampleTargets = targets.filter((t) => t.target_id !== "snippet");
  const current = exampleTargets.find((t) => t.target_id === selected) ?? null;
  const repoScanningAvailable = info?.model_backend === "service";

  const canAnalyze =
    !busy &&
    (mode === "example"
      ? !!current
      : repoScanningAvailable && !!repoCheck?.scan_ready && authorizedToScan);

  return (
    <div className="mx-auto w-full max-w-2xl">
      {/* greeting — describes what this deployment actually does. */}
      <div className="mb-5 text-center">
        <div className="mb-2 flex items-center justify-center gap-3">
          <Logo size={26} className="text-clay" />
          <h2 className="font-serif text-3xl font-normal text-ink">Let&apos;s find the real ones</h2>
        </div>
        <p className="mx-auto max-w-[46ch] text-sm text-muted">
          Static analysis shortlists candidates, the agent investigates them, and a deterministic
          verifier proves the real ones. Fixes and detection rules appear when produced.
        </p>
      </div>

      {/* One card, one primary action. The Source dropdown picks what to scan;
          the body below changes with it. */}
      <div className="rounded-[22px] border border-border bg-card shadow-card">
        {/* source selector */}
        <div className="flex items-center gap-3 rounded-t-[22px] border-b border-border bg-sand/60 px-5 py-3">
          <label htmlFor="scan-source" className="text-sm font-medium text-muted">
            Source
          </label>
          <select
            id="scan-source"
            aria-label="Scan source"
            value={mode}
            onChange={(e) => onMode(e.target.value as ScanMode)}
            disabled={busy}
            className="flex-1 rounded-[12px] border border-border bg-card px-3 py-2 text-sm font-medium text-ink transition disabled:cursor-not-allowed disabled:opacity-50"
          >
            {MODES.map((m) => (
              <option key={m.id} value={m.id}>
                {m.label}
              </option>
            ))}
          </select>
        </div>

        {/* body */}
        <div className="px-5 py-5">
          {mode === "example" && (
            <div className="space-y-3">
              <div>
                <label htmlFor="example-target" className="mb-1 block text-sm font-medium text-ink">
                  Example target
                </label>
                <select
                  id="example-target"
                  className="w-full rounded-lg border border-border bg-white px-3 py-2 text-sm font-medium text-ink focus:border-clay focus:outline-none"
                  value={current?.target_id ?? ""}
                  onChange={(e) => onSelect(e.target.value)}
                  disabled={busy || exampleTargets.length === 0}
                >
                  <option value="" disabled>
                    Choose a target…
                  </option>
                  {exampleTargets.map((t) => (
                    <option key={t.target_id} value={t.target_id}>
                      {t.name} · {t.kind}
                    </option>
                  ))}
                </select>
              </div>
              {current ? (
                <div className="rounded-xl border border-border bg-sand/50 p-3 text-sm">
                  <p className="text-muted">{current.description}</p>
                  <p className="mt-2 flex flex-wrap items-center gap-x-3 gap-y-1 text-xs text-faint">
                    <span>Languages: {current.languages.join(", ") || "—"}</span>
                    {current.source && current.source !== "inline" && (
                      <a
                        href={current.source}
                        target="_blank"
                        rel="noreferrer"
                        className="text-claydeep hover:underline"
                      >
                        source ↗
                      </a>
                    )}
                  </p>
                </div>
              ) : (
                <p className="text-sm text-faint">
                  Pick a pre-loaded target to scan. These run in the egress-blocked sandbox.
                </p>
              )}
            </div>
          )}

          {mode === "git" && (
            <div className="space-y-3">
              <div>
                <label htmlFor="public-repo-url" className="mb-1 block text-sm font-medium text-ink">
                  Public GitHub repository URL
                </label>
                <div className="flex flex-wrap gap-2">
                  <input
                    id="public-repo-url"
                    type="url"
                    className="min-w-[220px] flex-1 rounded-lg border border-border bg-white px-3 py-2 text-sm text-ink focus:border-clay focus:outline-none"
                    placeholder="https://github.com/owner/repository"
                    value={repoUrl}
                    onChange={(e) => onRepoUrl(e.target.value)}
                    disabled={busy}
                  />
                  <button
                    type="button"
                    className="btn-ghost px-4"
                    onClick={onCheckSource}
                    disabled={busy || repoChecking || !repoUrl.trim()}
                  >
                    {repoChecking ? "Checking…" : "Check source"}
                  </button>
                </div>
                <p className="mt-1 text-xs text-muted">
                  Public GitHub repositories only. No account connection or private-repo access.
                </p>
              </div>
              {repoCheckError && (
                <p role="alert" className="text-sm text-sev-critical">{repoCheckError}</p>
              )}
              {repoCheck && (
                <div className="rounded-xl border border-border bg-sand/50 p-3 text-sm">
                  <p className="font-medium text-ink">
                    {repoCheck.scan_ready ? "Source checked" : "No supported code language detected"}
                    {" · "}{repoCheck.repository}
                  </p>
                  <p className="mt-1 text-muted">
                    Default branch: <code>{repoCheck.default_branch}</code> · GitHub size: {repoCheck.size_mb} MB
                  </p>
                  <p className="mt-1 text-muted">
                    Detected languages: {repoCheck.languages.join(", ") || "none"}
                  </p>
                  <p className="mt-1 text-muted">
                    GitHub language totals are hints; eligibility can vary by file.
                  </p>
                  {repoCheck.unsupported_languages.length > 0 && (
                    <p className="mt-1 text-amber-800">
                      May not be analyzed: {repoCheck.unsupported_languages.join(", ")}
                    </p>
                  )}
                  <p className="mt-1 text-muted">{repoCheck.message}</p>
                </div>
              )}
              <label className="flex items-start gap-2 text-sm text-body">
                <input
                  type="checkbox"
                  className="mt-1 accent-clay"
                  checked={authorizedToScan}
                  onChange={(e) => onAuthorizedToScan(e.target.checked)}
                  disabled={busy || !repoScanningAvailable || !repoCheck?.scan_ready}
                />
                <span>I’m authorized to scan this public repository and understand its source is processed by the configured analysis service.</span>
              </label>
              <p className="border-t border-border pt-2 text-xs text-muted">
                Repository files are cloned with server-side time and size limits. ONO analyzes supported source files; it does not run repository code. With the real service backend, the Docker sandbox is checked before cloning. No file or archive uploads are accepted.
              </p>
              {!repoScanningAvailable && (
                <p role="status" className="text-sm text-amber-800">
                  Repository scanning requires the real service backend. Mock mode only returns demo results.
                </p>
              )}
            </div>
          )}
        </div>

        {/* footer row — one primary action */}
        <div className="flex items-center justify-end border-t border-border px-3 py-3">
          <button className="btn-primary px-5" onClick={onAnalyze} disabled={!canAnalyze}>
            {busy ? (
              <>
                <span className="h-3.5 w-3.5 animate-spin rounded-full border-2 border-white/40 border-t-white" />
                Scanning…
              </>
            ) : (
              <>
                Analyze <span aria-hidden>→</span>
              </>
            )}
          </button>
        </div>
      </div>

      {/* subtle, clearly-labeled model indicator — pulled from /info, not hardcoded */}
      {info && (
        <p className="mt-3 text-center text-xs text-faint">
          Model:{" "}
          <span className="font-mono text-muted">{info.model_name}</span>
          <span className="mx-1 text-border2">·</span>
          <span className="font-mono">{info.model_backend} backend</span>
        </p>
      )}
    </div>
  );
}
