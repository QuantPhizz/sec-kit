/**
 * Strictly typed wrappers for the five IPC commands (Spec 05 §3).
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
  auto_fixable: boolean;
  compliance_tags: string[];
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

export interface UndoResult {
  snapshot_id: string;
  restored: string[];
}

export type ReportFormat = "json" | "pdf";

export interface ExportResult {
  path: string;
  format: ReportFormat;
  bytes: number;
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
  domains: string[];
}): Promise<ScanReport> {
  return invoke<ScanReport>("run_scan", {
    request: {
      profile: input.profile,
      repo_path: input.repoPath ?? null,
      domains: input.domains,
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

export async function applyRemediation(input: {
  actionIds: string[];
  userConfirmed: boolean;
  repoPath?: string;
}): Promise<SnapshotManifest> {
  return invoke<SnapshotManifest>("apply_remediation", {
    request: {
      action_ids: input.actionIds,
      user_confirmed: input.userConfirmed,
      repo_path: input.repoPath ?? null,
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
}): Promise<ExportResult> {
  return invoke<ExportResult>("export_report", {
    request: {
      report: input.report,
      format: input.format,
      dest_path: input.destPath,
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

/** The seven audited commands (Spec 05 §3 + Spec 06 §2.3–2.4). */
export const IPC_COMMANDS = [
  "run_scan",
  "preview_remediation",
  "apply_remediation",
  "undo_remediation",
  "export_report",
  "list_snapshots",
  "open_system_setting",
] as const;
