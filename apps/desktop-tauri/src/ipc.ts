/**
 * Strictly typed wrappers for the nine audited IPC commands (Spec 05 §3 + Spec 06).
 *
 * This is the only module that talks to the Rust backend. It imports
 * `@tauri-apps/api/core` explicitly at build time. `withGlobalTauri` is false,
 * so no global Tauri object is ever injected into the WebView.
 */

import { invoke } from "@tauri-apps/api/core";

export type Profile = "family" | "starter" | "pro" | "agency";
export type Severity = "info" | "low" | "medium" | "high" | "critical";
export type Domain =
  | "os-hygiene"
  | "persistence"
  | "secrets-at-rest"
  | "crypto-and-pq"
  | "edge-and-tls"
  | "ai-and-mcp"
  | "code-security"
  | "finops-efficiency";

export interface Finding {
  rule_id: string;
  min_profile: Profile;
  severity: Severity;
  domain: Domain;
  title: string;
  plain_summary: string;
  technical_detail: string;
  location: string | null;
  remediation: string;
  blast_radius?: string;
  auto_fixable: boolean;
  compliance_tags: string[];
}

export interface WaivedFinding {
  finding: Finding;
  reason: string;
  owner: string;
  expires_on: string;
}

export interface ScanReport {
  schema_version: string;
  tool: { name: string; version: string };
  profile: Profile;
  target: string;
  generated_at: string;
  duration_ms: number;
  checks_run: number;
  checks_skipped: number;
  findings: Finding[];
  waived?: WaivedFinding[];
  errors: string[];
}

export interface PlannedAction {
  action_id: string;
  finding_id: string;
  profile: Profile;
  description: string;
  target_path: string | null;
  unified_diff: string;
  requires_elevation: boolean;
}

export interface SnapshotEntry {
  target_path: string;
  backup_filename: string;
  pre_sha256: string;
  post_sha256: string;
  posix_mode: number | null;
}

export interface SnapshotManifest {
  snapshot_id: string;
  created_at: string;
  actions_applied: string[];
  entries: SnapshotEntry[];
}

export interface VerificationSummary {
  before_grade: string;
  after_grade: string;
  resolved_count: number;
  remaining_count: number;
  post_report: ScanReport;
  before_report?: ScanReport | null;
}

export interface ApplyRemediationResult {
  manifest: SnapshotManifest;
  verification?: VerificationSummary | null;
}

export interface UndoResult {
  snapshot_id: string;
  restored: string[];
}

export type ReportFormat = "json" | "pdf" | "proof-pdf" | "html" | "ci-workflow";

export interface BrandInput {
  agency_name: string;
  client_name: string;
  engagement_id: string;
  primary_color: string;
  accent_color: string;
}

export interface ExportResult {
  path: string;
  format: ReportFormat;
  bytes: number;
}

export interface HistoryPoint {
  id: string;
  generated_at: string;
  profile: Profile;
  target: string;
  grade: string;
  total: number;
  critical: number;
  high: number;
  medium: number;
  low: number;
  info: number;
}

export interface DriftSummary {
  previous_grade: string;
  baseline_at?: string | null;
  new_count: number;
  resolved_count: number;
  unchanged_count: number;
  unscanned_count?: number;
  has_baseline_for_proof: boolean;
  new_findings?: Finding[];
  resolved_findings?: Finding[];
}

export interface FixSnippet {
  id: string;
  platform: string;
  title: string;
  rules_addressed: string[];
  language: string;
  code: string;
}

export interface GuardStatus {
  enabled: boolean;
  platform: string;
  schedule: string;
  config_path: string | null;
}

export interface GuideStep {
  title: string;
  detail: string;
  command?: string | null;
}

export interface OsGuide {
  rule_id: string;
  platform: string;
  steps: GuideStep[];
}

export interface PostureInsights {
  history: HistoryPoint[];
  drift: DriftSummary | null;
  fix_snippets: FixSnippet[];
  ci_workflow: string;
  guard: GuardStatus;
  guides?: OsGuide[];
}

export type GuardAction = "status" | "enable-weekly" | "disable" | "check-update";

export interface UpdateCheckResult {
  current_version: string;
  latest_version: string | null;
  update_available: boolean;
  has_checksums: boolean;
  release_url: string;
  message: string;
}

export interface GuardActionResult {
  guard: GuardStatus;
  update: UpdateCheckResult | null;
}

export type SystemSettingTarget =
  | "disk-encryption"
  | "firewall"
  | "system-updates"
  | "privacy-camera"
  | "privacy-microphone"
  | "privacy-screen-recording"
  | "privacy-accessibility"
  | "screen-sharing"
  | "network-dns";

export interface OpenSettingResult {
  target: SystemSettingTarget;
  launched: boolean;
  hint: string;
}

export interface UiError {
  code: "invalid_request" | "forbidden" | "internal" | string;
  message: string;
}

/** Narrow an unknown rejection to the sanitized backend error shape. */
export function toUiError(error: unknown): UiError {
  if (
    typeof error === "object" &&
    error !== null &&
    "code" in error &&
    "message" in error
  ) {
    const { code, message } = error as { code: unknown; message: unknown };
    if (typeof code === "string" && typeof message === "string") {
      return { code, message };
    }
  }
  return { code: "internal", message: "The audit could not be completed." };
}

export async function runScan(input: {
  profile: Profile;
  repoPath?: string;
  repoPaths?: string[];
  domains: string[];
  /** Re-run only the host adapter ("Re-check Now"). Skips the repo walk. */
  hostOnly?: boolean;
  /** Opt-in git history depth for SECRET-005 deleted-secret scan (Pro+ only). */
  historyDepth?: number;
  /** Opt-in OSV vulnerability query for SUPPLY-003 (Starter+ only). */
  checkAdvisories?: boolean;
}): Promise<ScanReport> {
  return invoke<ScanReport>("run_scan", {
    request: {
      profile: input.profile,
      repo_path: input.repoPath ?? null,
      repo_paths: input.repoPaths ?? [],
      domains: input.domains,
      host_only: input.hostOnly ?? null,
      history_depth: input.historyDepth ?? null,
      check_advisories: input.checkAdvisories ?? null,
    },
  });
}

export async function previewRemediation(input: {
  profile: Profile;
  findingIds: string[];
  repoPath?: string;
}): Promise<PlannedAction[]> {
  return invoke<PlannedAction[]>("preview_remediation", {
    request: {
      profile: input.profile,
      finding_ids: input.findingIds,
      repo_path: input.repoPath ?? null,
    },
  });
}

export interface WaiverDraft {
  rule_id: string;
  location_glob?: string | null;
  reason: string;
  owner: string;
  /** ISO-8601 YYYY-MM-DD; must be in the future. */
  expires_on: string;
}

export async function applyRemediation(input: {
  actionIds: string[];
  userConfirmed: boolean;
  repoPath?: string;
  profile?: Profile;
  verify?: boolean;
  waiverDraft?: WaiverDraft;
}): Promise<ApplyRemediationResult> {
  return invoke<ApplyRemediationResult>("apply_remediation", {
    request: {
      action_ids: input.actionIds,
      user_confirmed: input.userConfirmed,
      repo_path: input.repoPath ?? null,
      profile: input.profile ?? null,
      verify: input.verify ?? null,
      waiver_draft: input.waiverDraft ?? null,
    },
  });
}

export async function undoRemediation(input: {
  snapshotId: string;
  force: boolean;
}): Promise<UndoResult> {
  return invoke<UndoResult>("undo_remediation", {
    request: { snapshot_id: input.snapshotId, force: input.force },
  });
}

export async function exportReport(input: {
  report: ScanReport;
  format: ReportFormat;
  destPath: string;
  brand?: BrandInput;
  baselineReport?: ScanReport;
  baselineId?: string;
}): Promise<ExportResult> {
  return invoke<ExportResult>("export_report", {
    request: {
      report: input.report,
      format: input.format,
      dest_path: input.destPath,
      brand: input.brand ?? null,
      baseline_report: input.baselineReport ?? null,
      baseline_id: input.baselineId ?? null,
    },
  });
}

export async function listSnapshots(): Promise<SnapshotManifest[]> {
  return invoke<SnapshotManifest[]>("list_snapshots");
}

export async function openSystemSetting(
  target: SystemSettingTarget,
): Promise<OpenSettingResult> {
  return invoke<OpenSettingResult>("open_system_setting", {
    request: { target },
  });
}

export async function getPostureInsights(input: {
  profile: Profile;
  currentReport?: ScanReport | null;
  baselineId?: string | null;
}): Promise<PostureInsights> {
  return invoke<PostureInsights>("get_posture_insights", {
    request: {
      profile: input.profile,
      current_report: input.currentReport ?? null,
      baseline_id: input.baselineId ?? null,
    },
  });
}

export async function manageGuard(action: GuardAction): Promise<GuardActionResult> {
  return invoke<GuardActionResult>("manage_guard", {
    request: { action },
  });
}

/** The nine audited commands (Spec 05 §3 + Spec 06 Waves 5A–5C). */
export const IPC_COMMANDS = [
  "run_scan",
  "preview_remediation",
  "apply_remediation",
  "undo_remediation",
  "export_report",
  "list_snapshots",
  "open_system_setting",
  "get_posture_insights",
  "manage_guard",
] as const;
