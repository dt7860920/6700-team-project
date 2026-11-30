import type { Rung, Severity } from "../api/types";
import {
  RUNG_HELP,
  RUNG_LABELS,
  SEVERITY_HELP,
  SEVERITY_LABELS,
  UNVERIFIED_CONFIDENCE_CAP,
  type Verdict,
  cweUrl,
} from "../lib/labels";

// One severity palette, used by every badge/swatch so colors stay consistent
// across the UI (issue #44).
export const SEV_CLASS: Record<Severity, string> = {
  low: "border-sev-low/30 bg-sev-low/5 text-sev-low",
  medium: "border-sev-medium/30 bg-sev-medium/5 text-sev-medium",
  high: "border-sev-high/30 bg-sev-high/5 text-sev-high",
  critical: "border-sev-critical/40 bg-sev-critical/10 text-sev-critical",
};

export const SEV_FILL: Record<Severity, string> = {
  critical: "bg-sev-critical",
  high: "bg-sev-high",
  medium: "bg-sev-medium",
  low: "bg-sev-low",
};

export function SeverityBadge({ severity }: { severity: Severity }) {
  return (
    <span
      className={`badge font-semibold uppercase tracking-wide ${SEV_CLASS[severity]}`}
      title={`${SEVERITY_LABELS[severity]} severity — ${SEVERITY_HELP[severity]}`}
    >
      <span className={`h-1.5 w-1.5 rounded-full ${SEV_FILL[severity]}`} aria-hidden />
      {SEVERITY_LABELS[severity]}
    </span>
  );
}

// Just the rung reached (1-5). What each rung *means* lives in the persistent
// legend — one definition, so the card can never contradict it (issues #62/#63).
export function RungBadge({ rung }: { rung: Rung }) {
  return (
    <span
      className="badge border-claydeep/30 bg-claysoft/50 font-semibold text-claydeep"
      title={`Rung ${rung}/5 — ${RUNG_LABELS[rung]}. ${RUNG_HELP[rung]}`}
    >
      rung {rung}/5
    </span>
  );
}

// Proven vs model-asserted, unmistakable at a glance (issues #64/#122). The
// green check appears ONLY when the deterministic verifier proved the finding
// (verified === true, rung >= 3). Unproven findings get a clearly different,
// non-check amber state — never a check mark.
export function VerdictBadge({ verdict }: { verdict: Verdict }) {
  if (verdict === "proven") {
    return (
      <span
        className="badge border-ok/40 bg-ok/10 font-semibold text-ok"
        title="Proven: the deterministic verifier reproduced this in the sandbox (rung ≥ 3)."
      >
        <span aria-hidden>✓</span> Proven
      </span>
    );
  }
  return (
    <span
      className="badge border-sev-medium/40 bg-sev-medium/10 font-semibold text-sev-medium"
      title="Model-asserted: flagged by the model but not reproduced by the verifier. Treat as a lead, not a confirmed vulnerability."
    >
      <span aria-hidden>◐</span> Model-asserted
    </span>
  );
}

export function CweBadge({ cwe }: { cwe: string }) {
  return (
    <a
      href={cweUrl(cwe)}
      target="_blank"
      rel="noreferrer"
      className="badge text-muted hover:border-border2 hover:text-ink"
      title="Open the CWE definition at cwe.mitre.org"
    >
      {cwe} ↗
    </a>
  );
}

// Confidence is a model self-estimate. While unproven it is capped (0.8), so a
// capped 80% must not read as near-certainty (issue #30): label it as an
// estimate and name the ceiling. A verified finding reports it plainly.
export function ConfidenceBadge({
  confidence,
  verified,
}: {
  confidence: number;
  verified: boolean;
}) {
  const pct = Math.round(confidence * 100);
  if (verified) {
    return (
      <span className="badge text-muted" title="Model confidence in this proven finding.">
        confidence {pct}%
      </span>
    );
  }
  const capped = confidence >= UNVERIFIED_CONFIDENCE_CAP;
  return (
    <span
      className="badge border-sev-medium/25 text-sev-medium"
      title={`Model self-estimate, not a measured probability. Capped at ${Math.round(
        UNVERIFIED_CONFIDENCE_CAP * 100,
      )}% until the finding is proven${capped ? " — this one is at the cap" : ""}.`}
    >
      model estimate {pct}%{capped ? " (capped)" : ""}
    </span>
  );
}
