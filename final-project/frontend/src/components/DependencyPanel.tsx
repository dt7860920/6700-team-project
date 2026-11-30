// Dependency (SCA) panel for the scan report: the OSV.dev scan of the target's declared
// dependencies, folded into the scan result (issue #138 / surfacing new data). Malicious
// packages lead with danger styling, then CVE/GHSA findings; KEV ("known-exploited") and
// high-EPSS findings carry a priority badge so the reader triages worst-first. When there
// are no findings — or the SCA run was skipped/degraded — it shows an honest empty state in
// the same spirit as the findings empty-states, never a bare "0".

import type { DependencyFinding, ScaReport } from "../api/types";
import { HIGH_EPSS, advisoryUrl } from "../lib/labels";

function KevBadge() {
  return (
    <span
      className="badge border-sev-critical/40 bg-sev-critical/10 font-semibold uppercase tracking-wide text-sev-critical"
      title="CISA Known Exploited Vulnerabilities — exploitation has been observed in the wild. Patch first."
    >
      <span aria-hidden>⚠</span> KEV
    </span>
  );
}

function EpssBadge({ epss, percentile }: { epss: number; percentile: number | null }) {
  const pct = Math.round(epss * 100);
  const pctl = percentile != null ? ` · ${Math.round(percentile * 100)}th pctl` : "";
  return (
    <span
      className="badge border-sev-high/40 bg-sev-high/10 font-semibold text-sev-high"
      title={`EPSS ${pct}% — estimated probability of exploitation in the next 30 days${pctl}. Flagged because it is at or above ${Math.round(
        HIGH_EPSS * 100,
      )}%.`}
    >
      EPSS {pct}%
    </span>
  );
}

function MaliciousBadge() {
  return (
    <span
      className="badge border-sev-critical/50 bg-sev-critical/15 font-semibold uppercase tracking-wide text-sev-critical"
      title="OSV malicious-package advisory (MAL-): this package itself is malicious, not merely a vulnerable version. Remove it."
    >
      <span aria-hidden>☣</span> Malicious package
    </span>
  );
}

function DependencyRow({ f }: { f: DependencyFinding }) {
  const highEpss = f.epss != null && f.epss >= HIGH_EPSS;
  const accent = f.is_malicious
    ? "border-l-sev-critical/70"
    : f.kev
      ? "border-l-sev-high/60"
      : "border-l-border2";

  return (
    <article className={`card border-l-4 ${accent}`}>
      <div className="flex flex-wrap items-center gap-2">
        {f.is_malicious && <MaliciousBadge />}
        {f.kev && <KevBadge />}
        {highEpss && f.epss != null && <EpssBadge epss={f.epss} percentile={f.epss_percentile} />}
        {f.ecosystem && (
          <span className="badge text-muted" title="Package ecosystem">
            {f.ecosystem}
          </span>
        )}
        {f.severity && (
          <span className="badge text-muted" title="CVSS severity as reported by OSV">
            {f.severity}
          </span>
        )}
      </div>

      <h3 className="mt-3 break-all font-mono text-base font-semibold text-ink">
        {f.package}
        <span className="text-muted">@{f.version}</span>
      </h3>

      {f.summary && (
        <p className="mt-2 max-w-[66ch] text-pretty text-sm leading-relaxed text-muted">
          {f.summary}
        </p>
      )}

      {f.vuln_ids.length > 0 && (
        <div className="mt-3 flex flex-wrap items-center gap-1.5">
          {f.vuln_ids.map((id) => (
            <a
              key={id}
              href={advisoryUrl(id)}
              target="_blank"
              rel="noreferrer"
              className="badge font-mono text-muted hover:border-border2 hover:text-ink"
              title="Open this advisory"
            >
              {id} ↗
            </a>
          ))}
        </div>
      )}

      <dl className="mt-3 flex flex-wrap gap-x-6 gap-y-1 border-t border-border pt-3 text-xs">
        <div className="flex gap-1.5">
          <dt className="text-faint">Fixed in</dt>
          <dd className="font-mono text-ink">
            {f.fixed_versions.length > 0 ? f.fixed_versions.join(", ") : "no fix published"}
          </dd>
        </div>
        {f.manifest && (
          <div className="flex gap-1.5">
            <dt className="text-faint">Manifest</dt>
            <dd className="font-mono text-muted">{f.manifest}</dd>
          </div>
        )}
      </dl>
    </article>
  );
}

// Honest empty / degraded state — never a bare "0 dependency findings".
function ScaEmptyState({ sca }: { sca: ScaReport }) {
  const style =
    sca.status === "degraded"
      ? { ring: "border-sev-medium/50 text-sev-medium", glyph: "!", title: "Dependency scan was degraded" }
      : sca.status === "skipped"
        ? { ring: "border-border2 text-muted", glyph: "–", title: "Dependency scan was skipped" }
        : { ring: "border-ok/40 text-ok", glyph: "✓", title: "No vulnerable dependencies flagged" };

  const body =
    sca.status === "ok"
      ? `Checked ${sca.dependencies_scanned} declared dependenc${
          sca.dependencies_scanned === 1 ? "y" : "ies"
        } against OSV.dev and none matched a known-vulnerable or malicious advisory. Coverage is bounded by the manifests found and OSV's data, so this is “nothing known”, not a guarantee.`
      : sca.status === "degraded"
        ? "The dependency scan ran but could not complete fully (e.g. OSV was slow or unreachable), so results may be incomplete. It did not fail the code scan."
        : "No dependency manifests were found to scan, or SCA was disabled for this run.";

  return (
    <div className="card text-center">
      <div className={`mx-auto flex h-11 w-11 items-center justify-center rounded-full border text-lg ${style.ring}`}>
        {style.glyph}
      </div>
      <p className="mt-3 text-base font-semibold text-ink">{style.title}</p>
      <p className="mx-auto mt-2 max-w-[56ch] text-sm leading-relaxed text-muted">{body}</p>
      {sca.detail && (
        <p className="mx-auto mt-3 max-w-[56ch] border-t border-border pt-2 font-mono text-xs text-faint">
          {sca.detail}
        </p>
      )}
    </div>
  );
}

export function DependencyPanel({ sca }: { sca: ScaReport }) {
  const malicious = sca.findings.filter((f) => f.is_malicious);
  const vulnerable = sca.findings.filter((f) => !f.is_malicious);
  const kevCount = sca.findings.filter((f) => f.kev).length;
  const epssCount = sca.findings.filter((f) => f.epss != null && f.epss >= HIGH_EPSS).length;

  return (
    <section className="space-y-4">
      <div className="flex flex-wrap items-baseline justify-between gap-2">
        <h2 className="font-serif text-xl font-normal text-ink">Dependency vulnerabilities</h2>
        <span className="font-mono text-xs text-faint">
          {sca.dependencies_scanned} dependenc{sca.dependencies_scanned === 1 ? "y" : "ies"} scanned · OSV.dev
        </span>
      </div>

      {sca.findings.length === 0 ? (
        <ScaEmptyState sca={sca} />
      ) : (
        <>
          <div className="card">
            <div className="flex flex-wrap items-center gap-x-4 gap-y-1 text-sm">
              <span className="font-semibold text-ink">
                {sca.findings.length} affected package{sca.findings.length === 1 ? "" : "s"}
              </span>
              {malicious.length > 0 && (
                <span className="text-sev-critical">{malicious.length} malicious</span>
              )}
              {kevCount > 0 && <span className="text-sev-high">{kevCount} known-exploited (KEV)</span>}
              {epssCount > 0 && (
                <span className="text-muted">
                  {epssCount} high-EPSS (≥ {Math.round(HIGH_EPSS * 100)}%)
                </span>
              )}
            </div>
            {sca.status === "degraded" && (
              <p className="mt-2 border-t border-border pt-2 text-xs text-sev-medium">
                Results may be incomplete — the dependency scan was degraded
                {sca.detail ? `: ${sca.detail}` : "."}
              </p>
            )}
          </div>

          {malicious.length > 0 && (
            <div className="space-y-3">
              <div className="eyebrow text-sev-critical">Malicious packages · remove immediately</div>
              {malicious.map((f) => (
                <DependencyRow key={`${f.manifest}:${f.package}@${f.version}`} f={f} />
              ))}
            </div>
          )}

          {vulnerable.length > 0 && (
            <div className="space-y-3">
              {malicious.length > 0 && <div className="eyebrow">Known-vulnerable dependencies</div>}
              {vulnerable.map((f) => (
                <DependencyRow key={`${f.manifest}:${f.package}@${f.version}`} f={f} />
              ))}
            </div>
          )}
        </>
      )}
    </section>
  );
}
