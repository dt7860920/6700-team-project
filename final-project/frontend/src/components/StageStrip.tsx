// A plain-language reading of the pipeline, in words, next to the live graph.
// A stage that had nothing to process reads "Skipped" — not a green check that
// looks like completed work (issue #54).

import type { Scan, StageName } from "../api/types";
import { STAGE_LABELS, STAGE_ORDER } from "../lib/labels";

type Cell = "ok" | "skipped" | "failed" | "active" | "pending";

const WORD: Record<Cell, string> = {
  ok: "Done",
  skipped: "Skipped",
  failed: "Failed",
  active: "Running",
  pending: "Pending",
};

const TONE: Record<Cell, string> = {
  ok: "border-ok/40 bg-ok/5 text-ok",
  skipped: "border-border2 bg-sand text-faint",
  failed: "border-sev-critical/40 bg-sev-critical/5 text-sev-critical",
  active: "border-clay/50 bg-claysoft/40 text-claydeep",
  pending: "border-border bg-card text-faint",
};

const DOT: Record<Cell, string> = {
  ok: "bg-ok",
  skipped: "bg-faint/40",
  failed: "bg-sev-critical",
  active: "bg-clay animate-pulse",
  pending: "bg-border2",
};

function cellFor(scan: Scan, stage: StageName): Cell {
  const reported = scan.pipeline.find((p) => p.stage === stage);
  if (reported) return reported.status;
  const firstPending = STAGE_ORDER.find((s) => !scan.pipeline.some((p) => p.stage === s));
  if (scan.status === "running" && stage === firstPending) return "active";
  return "pending";
}

export function StageStrip({ scan }: { scan: Scan }) {
  return (
    <div className="card">
      <div className="mb-2.5 flex items-center justify-between">
        <span className="eyebrow">Pipeline</span>
        <span className="text-xs text-faint">
          <span className="text-ok">Done</span> · <span className="text-faint">Skipped = nothing to process</span>
        </span>
      </div>
      <div className="flex flex-wrap gap-2">
        {STAGE_ORDER.map((stage) => {
          const c = cellFor(scan, stage);
          const note = scan.pipeline.find((p) => p.stage === stage)?.summary;
          return (
            <span
              key={stage}
              className={`inline-flex items-center gap-1.5 rounded-full border px-2.5 py-1 text-xs font-medium ${TONE[c]}`}
              title={note || WORD[c]}
            >
              <span className={`h-1.5 w-1.5 rounded-full ${DOT[c]}`} aria-hidden />
              {STAGE_LABELS[stage]}
              <span className="font-normal opacity-80">· {WORD[c]}</span>
            </span>
          );
        })}
      </div>
    </div>
  );
}
