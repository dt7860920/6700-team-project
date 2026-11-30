// Typed mirror of the ONO API schemas (src/ono/models.py). The OpenAPI document
// at /docs is the authoritative contract; keep these in sync with it.

export type Severity = "low" | "medium" | "high" | "critical";
export type ScanStatus = "queued" | "running" | "done" | "failed";
export type StageName = "ingest" | "sast" | "plan" | "analyze" | "verify";
export type StageStatus = "ok" | "skipped" | "failed";
export type Rung = 1 | 2 | 3 | 4 | 5;
// An SCA run's own health, so a failed/timed-out dependency scan never fails the scan.
export type ScaStatus = "ok" | "skipped" | "degraded";

export interface TargetSummary {
  target_id: string;
  name: string;
  kind: string;
  languages: string[];
  description: string;
  source: string;
  snapshot: string;
  authorized: boolean;
}

export interface TargetsResponse {
  targets: TargetSummary[];
}

export interface InfoResponse {
  app_name: string;
  version: string;
  environment: string;
  model_backend: string;
  model_name: string;
  targets_registered: number;
  // Present once the auth backend is deployed; absent (falsy) means auth is off.
  auth_required?: boolean;
  // Which code is running (absent on older servers; null when unknown).
  git_branch?: string | null;
  git_commit?: string | null;
  pr_number?: number | null;
  pr_url?: string | null;
}

export interface Me {
  login: string;
}

export interface TraceStep {
  file: string;
  line: number;
  symbol: string;
  note: string;
}

export interface Finding {
  finding_id: string;
  fingerprint: string;
  scan_id: string;
  target_id: string;
  title: string;
  cwe: string; // e.g. "CWE-89"
  severity: Severity;
  file: string;
  line_range: [number, number];
  trace: TraceStep[];
  confidence: number; // 0..1
  rung: Rung;
  verified: boolean;
  description: string;
  patch_diff: string;
  detection_rule: string | null;
  verification?: Verification | null;
}

export interface VerificationCheck {
  name: string;
  status: "passed" | "failed" | "skipped";
  detail: string;
}

export interface Verification {
  checks: VerificationCheck[];
  poc?: string | null;
  evidence?: string | null;
  dependencies?: string | null;
}

export interface StageResult {
  stage: StageName;
  status: StageStatus;
  duration_ms: number;
  summary: string;
}

// --- Dependency (SCA) report, folded into a scan result (src/ono/sca/scan.py) -------
export interface DependencyFinding {
  ecosystem: string;
  package: string;
  version: string;
  vuln_ids: string[]; // best-id first (CVE, else GHSA, else OSV)
  severity: string; // CVSS vector/score if OSV carries one (free text, not the Severity scale)
  fixed_versions: string[];
  summary: string;
  manifest: string; // workspace-relative manifest the dependency came from
  is_malicious: boolean; // OSV MAL- advisory — not merely a vulnerable version
  kev: boolean; // a CVE alias is in CISA's Known Exploited Vulnerabilities catalog
  epss: number | null; // max EPSS exploitation probability (0..1) over this finding's CVEs
  epss_percentile: number | null; // EPSS percentile (0..1) of the scoring CVE
}

export interface ScaReport {
  status: ScaStatus; // ok | skipped | degraded
  detail: string; // why it was skipped/degraded, or a summary
  dependencies_scanned: number;
  findings: DependencyFinding[];
  priority?: string; // KEV/EPSS prioritization summary (optional on older servers)
}

export interface ProgressEvent {
  at: string; // ISO datetime
  message: string;
}

export interface Scan {
  scan_id: string;
  target_id: string;
  target_name?: string | null;
  // Languages detected in the scanned source (for language badges). Absent on older servers.
  languages?: string[];
  status: ScanStatus;
  model_backend: string;
  created_at: string;
  started_at: string | null;
  completed_at: string | null;
  findings_count: number;
  // Histogram of kept findings by rung (1-5), e.g. {2: 3, 4: 1}. Empty while queued/running.
  findings_by_rung?: Record<number, number>;
  // Dependency (SCA) report folded into the scan result; null for snippet scans or when
  // SCA is disabled / has not completed. Absent on older servers.
  sca?: ScaReport | null;
  pipeline: StageResult[];
  progress: string;
  events: ProgressEvent[];
  message: string;
}

// --- Scan history (GET /scans) ------------------------------------------------------
// A trimmed projection of Scan — enough for a history row without fetching each scan.
export interface ScanListItem {
  scan_id: string;
  target_id: string;
  target_name?: string | null;
  languages: string[];
  status: ScanStatus;
  created_at: string;
  completed_at: string | null;
  findings_count: number;
  findings_by_rung: Record<number, number>;
}

export interface ScanListResponse {
  scans: ScanListItem[];
  total: number; // total scans the store holds (across all pages)
  limit: number; // page size that was applied (capped server-side)
  offset: number; // number of scans skipped before this page
}

export interface ScanOptions {
  snippet?: string | null;
  max_findings?: number;
  min_rung?: Rung;
}

export interface ScanRequest {
  target_id?: string;
  repo_url?: string;
  authorized_to_scan?: boolean;
  options?: ScanOptions;
}

export interface SourceCheck {
  repository: string;
  canonical_url: string;
  default_branch: string;
  size_mb: number;
  languages: string[];
  supported_languages: string[];
  unsupported_languages: string[];
  scan_ready: boolean;
  message: string;
}

export interface ApiError {
  detail: string;
}

export const isTerminal = (s: ScanStatus): boolean => s === "done" || s === "failed";
