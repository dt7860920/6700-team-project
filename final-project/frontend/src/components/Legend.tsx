// Persistent keys so the rung ladder and severity scale have ONE definition the
// cards can be read against (issues #62/#63 for rungs, #44 for severity).

import type { Rung, Severity } from "../api/types";
import { RUNG_HELP, RUNG_LABELS, SEVERITY_HELP, SEVERITY_LABELS, SEVERITY_ORDER } from "../lib/labels";
import { SEV_FILL } from "./Badges";

const RUNGS: Rung[] = [1, 2, 3, 4, 5];

export function RungLegend() {
  return (
    <details className="card group" open>
      <summary className="flex cursor-pointer list-none items-center justify-between gap-2">
        <span className="eyebrow">Rung ladder · how far each finding was proven</span>
        <span className="text-xs text-faint transition group-open:rotate-90">▸</span>
      </summary>
      <ol className="mt-3 space-y-2">
        {RUNGS.map((r) => (
          <li key={r} className="flex gap-3 text-sm">
            <span className="mt-0.5 flex h-5 w-9 shrink-0 items-center justify-center rounded-full border border-claydeep/30 bg-claysoft/50 font-mono text-xs font-semibold text-claydeep">
              {r}/5
            </span>
            <span className="min-w-0">
              <span className="font-medium text-ink">{RUNG_LABELS[r]}</span>
              <span className="text-muted"> — {RUNG_HELP[r]}</span>
            </span>
          </li>
        ))}
      </ol>
      <p className="mt-3 border-t border-border pt-2 text-xs text-faint">
        Each rung adds proof: rung 1–2 are <span className="text-sev-medium">model-asserted</span>;
        rung 3+ are <span className="text-ok">proven</span> by the deterministic verifier.
      </p>
    </details>
  );
}

export function SeverityLegend() {
  return (
    <details className="card group">
      <summary className="flex cursor-pointer list-none items-center justify-between gap-2">
        <span className="eyebrow">Severity scale · expected impact</span>
        <span className="text-xs text-faint transition group-open:rotate-90">▸</span>
      </summary>
      <ul className="mt-3 space-y-2">
        {SEVERITY_ORDER.map((s: Severity) => (
          <li key={s} className="flex items-start gap-3 text-sm">
            <span className={`mt-1.5 h-2.5 w-2.5 shrink-0 rounded-[3px] ${SEV_FILL[s]}`} aria-hidden />
            <span className="min-w-0">
              <span className="font-medium text-ink">{SEVERITY_LABELS[s]}</span>
              <span className="text-muted"> — {SEVERITY_HELP[s]}</span>
            </span>
          </li>
        ))}
      </ul>
      <p className="mt-3 border-t border-border pt-2 text-xs text-faint">
        Severity reflects the weakness class (CWE) and impact, not whether the finding is proven —
        read it alongside the rung and verdict.
      </p>
    </details>
  );
}
