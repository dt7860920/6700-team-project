// Display text ported verbatim from src/ono/ui.py so the React UI reads
// identically to the API's own vocabulary.

import type { Rung, Severity, StageName } from "../api/types";

export const RUNG_LABELS: Record<Rung, string> = {
  1: "flagged line",
  2: "CWE + patch",
  3: "reachability proven",
  4: "fix proven",
  5: "detection rule",
};

export const RUNG_HELP: Record<Rung, string> = {
  1: "A line looks vulnerable. No CWE, no fix yet.",
  2: "Plus the weakness class (CWE) and a proposed patch.",
  3: "Plus a read-only proof that attacker input really reaches the sink.",
  4: "Plus proof the fix works: patch applies, the proof no longer fires, tests pass.",
  5: "Plus a detection rule to catch exploitation until the patch ships.",
};

export const STAGE_LABELS: Record<StageName, string> = {
  ingest: "Fetch target",
  sast: "Static analysis",
  plan: "Plan",
  analyze: "Agent analysis",
  verify: "Verify",
};

export const STAGE_ORDER: StageName[] = ["ingest", "sast", "plan", "analyze", "verify"];

export const SEVERITY_ORDER: Severity[] = ["critical", "high", "medium", "low"];

export const SEVERITY_LABELS: Record<Severity, string> = {
  critical: "Critical",
  high: "High",
  medium: "Medium",
  low: "Low",
};

// Plain-language guidance so analysts read severity consistently (issue #44).
export const SEVERITY_HELP: Record<Severity, string> = {
  critical: "Remote code execution or equivalent full compromise; fix first.",
  high: "Serious impact (e.g. injection, auth bypass); fix urgently.",
  medium: "Meaningful weakness, usually needs other conditions to exploit.",
  low: "Limited impact or hard to reach; fix when convenient.",
};

// A finding's proof state — the single source of truth for the verdict shown on
// a card (issues #64, #122). "verified" is set by the deterministic verifier and
// ONLY ever true at rung >= 3; everything else is a model assertion, never a check.
export type Verdict = "proven" | "asserted";

export const verdictOf = (f: { verified: boolean }): Verdict =>
  f.verified ? "proven" : "asserted";

// Confidence is a model self-estimate and is capped (currently 0.8) while a
// finding is unproven, so 0.8 on an unverified finding is the ceiling, not
// near-certainty (issue #30). Only a verified finding may report above the cap.
export const UNVERIFIED_CONFIDENCE_CAP = 0.8;

// Does the finding carry a real CWE id? A rung-1 "flagged line" need not have
// one, and the card must not render a CWE it does not have (issues #62/#63).
export const hasRealCwe = (cwe: string | null | undefined): boolean =>
  !!cwe && /CWE-\d+/i.test(cwe) && !/CWE-0+\b/i.test(cwe);

// How an empty (0-finding) scan should be read. A clean result must never look
// like a dismissed candidate or a filtered one (issues #31/#33/#40). Driven off
// the honest Scan.message the backend now emits.
export type EmptyKind = "no-candidates" | "none-confirmed" | "filtered" | "clean";

export interface EmptyInfo {
  kind: EmptyKind;
  hidden?: number; // findings hidden below the rung threshold (filtered)
  minRung?: number; // the rung threshold that hid them (filtered)
  candidates?: number; // candidates analyzed but not confirmed (none-confirmed)
}

export function classifyEmpty(message: string | null | undefined): EmptyInfo {
  const m = (message ?? "").toLowerCase();
  if (/below (?:the )?(?:threshold|rung)/.test(m)) {
    // "...(N finding(s) below threshold hidden)" — take the count next to
    // "below", not the leading "0 findings".
    const hidden = Number(/(\d+)\s+findings?\s+below\s+(?:the\s+)?threshold/.exec(m)?.[1] ?? 0);
    const minRung = Number(/rung\s*>?=?\s*(\d+)/.exec(m)?.[1] ?? 0);
    return { kind: "filtered", hidden, minRung };
  }
  if (/no candidate/.test(m)) return { kind: "no-candidates" };
  if (/none could be confirmed|none confirmed|candidate\(s\) analyzed|candidates analyzed/.test(m)) {
    const candidates = Number(/(\d+)\s+candidate/.exec(m)?.[1] ?? 0);
    return { kind: "none-confirmed", candidates };
  }
  return { kind: "clean" };
}

// Any "N more ... below rung M hidden" suffix on a non-empty summary (issue #40),
// so a filtered-down result still says results were withheld.
export function hiddenBelowRung(message: string | null | undefined): { hidden: number; minRung: number } | null {
  const m = (message ?? "").toLowerCase();
  const hit = /(\d+)\s+more\s+finding[^.]*below\s+rung\s*(\d+)\s+hidden/.exec(m);
  if (!hit) return null;
  return { hidden: Number(hit[1]), minRung: Number(hit[2]) };
}

export const cweUrl = (cwe: string): string => {
  const num = cwe.replace(/\D/g, "");
  return `https://cwe.mitre.org/data/definitions/${num}.html`;
};

// Authoritative page for a dependency advisory id (SCA panel): CVE -> NVD, GHSA -> GitHub
// advisories, everything else (OSV-, MAL-, PYSEC-, GO-, …) -> OSV.dev, which aggregates them.
export const advisoryUrl = (id: string): string => {
  if (/^CVE-/i.test(id)) return `https://nvd.nist.gov/vuln/detail/${id}`;
  if (/^GHSA-/i.test(id)) return `https://github.com/advisories/${id}`;
  return `https://osv.dev/vulnerability/${id}`;
};

// EPSS at or above this probability marks a dependency finding as a priority ("likely to be
// exploited in the next 30 days"). Mirrors the KEV/EPSS prioritisation the SCA backend does.
export const HIGH_EPSS = 0.5;

export const locationOf = (file: string, range: [number, number]): string => {
  const [start, end] = range;
  return start === end ? `${file}:${start}` : `${file}:${start}-${end}`;
};

// Coarse "3m ago / 2h ago / 5d ago" for list rows (history dashboard). Mirrors the
// sidebar's own relTime so recents and history read the same.
export function relativeTime(iso: string): string {
  const diff = Date.now() - new Date(iso).getTime();
  const m = Math.round(diff / 60000);
  if (m < 1) return "just now";
  if (m < 60) return `${m}m ago`;
  const h = Math.round(m / 60);
  if (h < 24) return `${h}h ago`;
  return `${Math.round(h / 24)}d ago`;
}
