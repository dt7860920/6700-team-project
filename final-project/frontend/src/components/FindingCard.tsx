import { useState } from "react";
import type { Finding } from "../api/types";
import { hasRealCwe, locationOf, verdictOf } from "../lib/labels";
import {
  ConfidenceBadge,
  CweBadge,
  RungBadge,
  SeverityBadge,
  VerdictBadge,
} from "./Badges";
import { DiffView } from "./DiffView";
import { Trace } from "./Trace";

export function FindingCard({ finding }: { finding: Finding }) {
  const [showPatch, setShowPatch] = useState(false);
  const [showRule, setShowRule] = useState(false);

  const verdict = verdictOf(finding);
  const showCwe = hasRealCwe(finding.cwe);
  const hasPatch = finding.patch_diff.trim().length > 0;
  const hasRule = !!finding.detection_rule && finding.detection_rule.trim().length > 0;

  // A left accent makes proven vs model-asserted scannable down the list (#64).
  const accent = verdict === "proven" ? "border-l-ok/70" : "border-l-sev-medium/60";

  return (
    <article className={`card border-l-4 ${accent} transition hover:shadow-lift`}>
      <div className="flex flex-wrap items-center gap-2">
        <SeverityBadge severity={finding.severity} />
        {showCwe && <CweBadge cwe={finding.cwe} />}
        <RungBadge rung={finding.rung} />
        <VerdictBadge verdict={verdict} />
        <ConfidenceBadge confidence={finding.confidence} verified={finding.verified} />
      </div>

      <h3 className="mt-3 max-w-[70ch] text-lg font-semibold leading-snug text-ink">
        {finding.title}
      </h3>
      <div className="mt-1 font-mono text-xs text-faint">
        {locationOf(finding.file, finding.line_range)}
      </div>

      {verdict === "asserted" && (
        <p className="mt-2 text-xs text-sev-medium">
          Model-asserted lead — the verifier has not reproduced this. Confirm before acting.
        </p>
      )}

      {finding.description && (
        <p className="mt-3 max-w-[58ch] text-pretty text-sm leading-relaxed text-muted">
          {finding.description}
        </p>
      )}

      <Trace steps={finding.trace} />

      {/* Only show a patch/detection rule when one actually exists — never claim
          an artifact this finding does not carry (issues #58/#63). */}
      {hasPatch && (
        <div className="mt-4">
          <button
            className="btn-ghost px-3 py-1.5 text-xs"
            onClick={() => setShowPatch((v) => !v)}
            aria-expanded={showPatch}
          >
            {showPatch ? "▾ Hide patch" : "▸ Proposed patch"}
          </button>
          {showPatch && <DiffView diff={finding.patch_diff} />}
        </div>
      )}

      {hasRule && (
        <div className="mt-3">
          <button
            className="btn-ghost px-3 py-1.5 text-xs"
            onClick={() => setShowRule((v) => !v)}
            aria-expanded={showRule}
          >
            {showRule ? "▾ Hide detection rule" : "▸ Detection rule"}
          </button>
          {showRule && (
            <pre className="mt-2 overflow-x-auto rounded-lg border border-border bg-sand p-3 font-mono text-xs text-body">
              <code>{finding.detection_rule}</code>
            </pre>
          )}
        </div>
      )}
    </article>
  );
}
