import type { Finding, Scan } from "../api/types";
import { SEVERITY_LABELS, SEVERITY_ORDER, classifyEmpty, hiddenBelowRung } from "../lib/labels";
import { SEV_FILL } from "./Badges";
import { FindingCard } from "./FindingCard";
import { RungLegend, SeverityLegend } from "./Legend";

// "Posture" strip: one square per finding, worst first. A ring marks the proven
// ones so the proven/asserted split is visible at the summary too (issue #64).
function PostureStrip({ findings }: { findings: Finding[] }) {
  const ordered = [...findings].sort(
    (a, b) => SEVERITY_ORDER.indexOf(a.severity) - SEVERITY_ORDER.indexOf(b.severity),
  );
  return (
    <div className="flex flex-wrap gap-1">
      {ordered.map((f) => (
        <span
          key={f.finding_id}
          title={`${SEVERITY_LABELS[f.severity]} · ${f.verified ? "proven" : "model-asserted"}`}
          className={`h-3.5 w-3.5 rounded-[4px] ${SEV_FILL[f.severity]} ${
            f.verified ? "ring-1 ring-ok/60 ring-offset-1 ring-offset-card" : "opacity-60"
          }`}
        />
      ))}
    </div>
  );
}

function Summary({ scan, findings }: { scan: Scan; findings: Finding[] }) {
  const bySev = SEVERITY_ORDER.map(
    (s) => [s, findings.filter((f) => f.severity === s).length] as const,
  ).filter(([, n]) => n > 0);
  const proven = findings.filter((f) => f.verified).length;
  const asserted = findings.length - proven;
  const hidden = hiddenBelowRung(scan.message);

  return (
    <div className="card">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <div className="eyebrow">Repository posture</div>
          <h2 className="mt-1.5 font-sans text-lg font-semibold text-ink">
            {findings.length} finding{findings.length === 1 ? "" : "s"}
            <span className="ml-2 font-mono text-xs font-normal text-muted">
              {bySev.map(([s, n]) => `${n} ${SEVERITY_LABELS[s].toLowerCase()}`).join(" · ")}
            </span>
          </h2>
        </div>
        <PostureStrip findings={findings} />
      </div>

      {/* Proven vs model-asserted split, stated honestly (issues #64/#122). */}
      <div className="mt-3 flex flex-wrap items-center gap-x-4 gap-y-1 border-t border-border pt-3 text-xs">
        <span className="flex items-center gap-1.5">
          <span className="h-2 w-2 rounded-full bg-ok" />
          <span className={proven > 0 ? "text-ink" : "text-faint"}>
            {proven} proven <span className="text-faint">(verifier reproduced)</span>
          </span>
        </span>
        <span className="flex items-center gap-1.5">
          <span className="h-2 w-2 rounded-full bg-sev-medium" />
          <span className={asserted > 0 ? "text-ink" : "text-faint"}>
            {asserted} model-asserted <span className="text-faint">(unverified lead{asserted === 1 ? "" : "s"})</span>
          </span>
        </span>
      </div>

      {hidden && (
        <p className="mt-3 rounded-lg border border-border bg-sand/60 px-3 py-2 text-xs text-muted">
          {hidden.hidden} more finding{hidden.hidden === 1 ? "" : "s"} below rung {hidden.minRung}{" "}
          {hidden.hidden === 1 ? "is" : "are"} hidden by the rung filter — lower <code>min_rung</code> to
          include {hidden.hidden === 1 ? "it" : "them"}.
        </p>
      )}
    </div>
  );
}

// 0 findings is NOT one state. Driven off the honest Scan.message so "clean"
// never reads the same as "the model dismissed candidates" or "filtered out"
// (issues #31/#33/#40).
function EmptyState({ scan }: { scan: Scan }) {
  const info = classifyEmpty(scan.message);

  const style: Record<string, { ring: string; glyph: string; mark: string; title: string; body: string }> = {
    clean: {
      ring: "border-ok/40 text-ok",
      glyph: "✓",
      mark: "No vulnerabilities flagged",
      title: "No vulnerabilities flagged",
      body: "The pipeline ran to completion and nothing was flagged. Coverage is still bounded by the static-analysis shortlist and the model, so treat this as “nothing found”, not a proof the code is safe.",
    },
    "no-candidates": {
      ring: "border-ok/40 text-ok",
      glyph: "✓",
      mark: "Nothing to analyze",
      title: "No candidates to analyze",
      body: "Static analysis and threat mapping surfaced no candidate sinks, so model analysis and verification were skipped. Nothing was flagged — but coverage is bounded by the shortlist, so this is not a guarantee the code is safe.",
    },
    "none-confirmed": {
      ring: "border-sev-medium/50 text-sev-medium",
      glyph: "?",
      mark: "Analyzed, none confirmed",
      title: `${info.candidates ?? "Some"} candidate${info.candidates === 1 ? "" : "s"} analyzed — none confirmed`,
      body: "The model looked at the candidates but could not confirm a vulnerability in any of them. That can mean the leads were false positives, or that the model missed a real issue. This is different from “nothing to analyze” — review the activity log before trusting it.",
    },
    filtered: {
      ring: "border-clay/40 text-claydeep",
      glyph: "⛉",
      mark: "Hidden by the rung filter",
      title: `${info.hidden ?? "Some"} finding${info.hidden === 1 ? "" : "s"} hidden below rung ${info.minRung ?? "?"}`,
      body: `Findings exist, but all of them are below the rung ${info.minRung ?? "?"} threshold you requested, so the list is empty. The code is not necessarily clean — lower min_rung to see the withheld finding${info.hidden === 1 ? "" : "s"}.`,
    },
  };

  const s = style[info.kind] ?? style.clean;

  return (
    <div className="card animate-fade-up text-center">
      <div className={`mx-auto flex h-11 w-11 items-center justify-center rounded-full border text-lg ${s.ring}`}>
        {s.glyph}
      </div>
      <p className="mt-3 text-base font-semibold text-ink">{s.title}</p>
      <p className="mx-auto mt-2 max-w-[52ch] text-sm leading-relaxed text-muted">{s.body}</p>
      {scan.message && (
        <p className="mx-auto mt-3 max-w-[52ch] border-t border-border pt-2 font-mono text-xs text-faint">
          {scan.message}
        </p>
      )}
    </div>
  );
}

export function FindingsList({ scan, findings }: { scan: Scan; findings: Finding[] }) {
  if (findings.length === 0) {
    return (
      <div className="space-y-4">
        <EmptyState scan={scan} />
        <RungLegend />
        <SeverityLegend />
      </div>
    );
  }

  const ordered = [...findings].sort(
    (a, b) =>
      SEVERITY_ORDER.indexOf(a.severity) - SEVERITY_ORDER.indexOf(b.severity) ||
      b.rung - a.rung,
  );

  return (
    <div className="space-y-4">
      <Summary scan={scan} findings={findings} />
      <RungLegend />
      <SeverityLegend />
      {ordered.map((f, i) => (
        <div key={f.finding_id} className="animate-fade-up" style={{ animationDelay: `${i * 60}ms` }}>
          <FindingCard finding={f} />
        </div>
      ))}
    </div>
  );
}
