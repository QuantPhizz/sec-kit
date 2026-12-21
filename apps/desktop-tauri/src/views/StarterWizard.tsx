import { useCallback, useEffect, useState } from "react";
import { open, save } from "@tauri-apps/plugin-dialog";
import type { PlannedAction, ScanReport, SnapshotManifest, VerificationSummary } from "../ipc";
import {
  applyRemediation,
  exportReport,
  listSnapshots,
  previewRemediation,
  undoRemediation,
  toUiError,
} from "../ipc";
import { shortenPath } from "../format";

/** Tier 1A — AI Starter Kit: keychain migration and MCP diff review. */

/** One-line before→after summary shown after an Apply & Verify run. */
function describeVerification(
  manifest: SnapshotManifest,
  verification: VerificationSummary | null,
): string {
  const applied = `Applied ${manifest.actions_applied.length} change(s). Saved in Rollback Vault (${manifest.snapshot_id}).`;
  if (verification === null) return applied;
  const grade = `Posture ${verification.before_grade} → ${verification.after_grade}.`;
  return `${applied} ${grade} ${verification.resolved_count} resolved, ${verification.remaining_count} actionable remaining.`;
}

interface Props {
  report: ScanReport | null;
  projectPath: string | null;
  scanning: boolean;
  onSelectProject: (path: string | null) => void;
  onReportUpdated?: (next: ScanReport, baseline?: ScanReport | null) => void;
  error: string | null;
}

const STARTER_EXTRA_RULES = ["NET-001", "NET-002", "PERSIST-001"];

function isAiRule(ruleId: string): boolean {
  return (
    ruleId.startsWith("MCP-") ||
    ruleId.startsWith("SECRET-") ||
    STARTER_EXTRA_RULES.includes(ruleId)
  );
}

export default function StarterWizard({
  report,
  projectPath,
  scanning,
  onSelectProject,
  onReportUpdated,
  error: scanError,
}: Props) {
  const [actions, setActions] = useState<PlannedAction[]>([]);
  const [selected, setSelected] = useState<string[]>([]);
  const [manifest, setManifest] = useState<SnapshotManifest | null>(null);
  const [verification, setVerification] = useState<VerificationSummary | null>(null);
  const [vault, setVault] = useState<SnapshotManifest[]>([]);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);

  const refreshVault = useCallback(async () => {
    try {
      const list = await listSnapshots();
      setVault(list);
    } catch {
      // Non-fatal: vault loads opportunistically.
    }
  }, []);

  useEffect(() => {
    void refreshVault();
  }, [refreshVault]);

  const aiFindings = (report?.findings ?? []).filter((finding) => isAiRule(finding.rule_id));

  async function plan(): Promise<void> {
    setBusy(true);
    setError(null);
    setNotice(null);
    try {
      const planned = await previewRemediation({
        profile: "starter",
        findingIds: [],
        ...(projectPath !== null ? { repoPath: projectPath } : {}),
      });
      setActions(planned);
      setSelected(planned.map((action) => action.action_id));
      if (planned.length === 0) {
        if (aiFindings.length === 0) {
          setNotice("Nothing to change — your AI configuration already looks clean.");
        } else if (projectPath === null) {
          setNotice(
            `No automatic fixes are available for the ${aiFindings.length} detected issue(s) below — review them manually, or select a project folder to check .env secrets and project MCP configs.`,
          );
        } else {
          setNotice(
            `No automatic fixes are available for the ${aiFindings.length} detected issue(s) below — follow the manual remediation steps on each card.`,
          );
        }
      }
    } catch (caught) {
      setError(toUiError(caught).message);
    } finally {
      setBusy(false);
    }
  }

  async function apply(): Promise<void> {
    setBusy(true);
    setError(null);
    try {
      const result = await applyRemediation({
        actionIds: selected,
        userConfirmed: true,
        profile: "starter",
        verify: true,
        ...(projectPath !== null ? { repoPath: projectPath } : {}),
      });
      setManifest(result.manifest);
      const nextVerification = result.verification ?? null;
      setVerification(nextVerification);
      if (nextVerification !== null) {
        onReportUpdated?.(nextVerification.post_report, nextVerification.before_report ?? null);
      }
      setActions([]);
      setNotice(describeVerification(result.manifest, nextVerification));
      await refreshVault();
    } catch (caught) {
      setError(toUiError(caught).message);
    } finally {
      setBusy(false);
    }
  }

  async function undoSnapshot(snapshotId: string): Promise<void> {
    setBusy(true);
    setError(null);
    try {
      const result = await undoRemediation({ snapshotId, force: false });
      setNotice(`Restored ${result.restored.length} file(s) from snapshot ${result.snapshot_id}.`);
      if (manifest?.snapshot_id === snapshotId) {
        setManifest(null);
        setVerification(null);
      }
      await refreshVault();
    } catch (caught) {
      setError(toUiError(caught).message);
    } finally {
      setBusy(false);
    }
  }

  async function undo(): Promise<void> {
    if (manifest === null) return;
    await undoSnapshot(manifest.snapshot_id);
  }

  /**
   * Export the verified before→after proof. The backend pairs the recorded
   * pre-apply history entry with this post-apply report.
   */
  async function exportProof(): Promise<void> {
    if (verification === null) return;
    setBusy(true);
    setError(null);
    try {
      const destPath = await save({
        title: "Save Remediation Proof PDF",
        defaultPath: "sec-kit-remediation-proof.pdf",
        filters: [{ name: "PDF document", extensions: ["pdf"] }],
      });
      if (destPath === null) return;
      const result = await exportReport({
        report: verification.post_report,
        format: "proof-pdf",
        destPath,
        ...(verification.before_report !== null && verification.before_report !== undefined
          ? { baselineReport: verification.before_report }
          : {}),
      });
      setNotice(`Proof PDF written to ${shortenPath(result.path)}.`);
    } catch (caught) {
      setError(toUiError(caught).message);
    } finally {
      setBusy(false);
    }
  }

  function toggle(actionId: string): void {
    setSelected((current) =>
      current.includes(actionId)
        ? current.filter((id) => id !== actionId)
        : [...current, actionId],
    );
  }

  async function chooseFolder(): Promise<void> {
    setError(null);
    try {
      const chosen = await open({ directory: true, multiple: false, title: "Select project folder" });
      if (typeof chosen === "string") {
        setActions([]);
        setSelected([]);
        setManifest(null);
        setVerification(null);
        setNotice(null);
        onSelectProject(chosen);
      }
    } catch (caught) {
      setError(toUiError(caught).message);
    }
  }

  function clearFolder(): void {
    setActions([]);
    setSelected([]);
    setManifest(null);
    setVerification(null);
    setNotice(null);
    onSelectProject(null);
  }

  return (
    <section className="space-y-6">
      <div className="card">
        <div className="flex flex-wrap items-start justify-between gap-3">
          <div className="min-w-0">
            <h2 className="text-base font-semibold">Project folder (optional)</h2>
            {projectPath === null ? (
              <p className="mt-1 text-sm text-shield-muted">No folder selected</p>
            ) : (
              <p className="mt-1 truncate font-mono text-sm text-shield-text" title={projectPath}>
                {shortenPath(projectPath)}
              </p>
            )}
          </div>
          <div className="flex shrink-0 gap-2">
            <button type="button" className="btn-quiet" onClick={chooseFolder} disabled={scanning}>
              Select Project Folder
            </button>
            {projectPath !== null && (
              <button type="button" className="btn-quiet" onClick={clearFolder} disabled={scanning}>
                Clear
              </button>
            )}
          </div>
        </div>
        <p className="mt-3 text-xs text-shield-muted">
          Device checks and your global AI configuration (~/.claude, Claude Desktop, Cursor) are
          always scanned. Selecting a folder additionally audits that project and enables .env
          keychain migration and MCP pinning against it.
        </p>
        {scanError !== null && (
          <p className="mt-3 rounded-lg border border-shield-bad bg-red-950/40 p-3 text-sm text-red-200">
            {scanError}
          </p>
        )}
      </div>

      <div className="card">
        <h2 className="text-xl font-bold">AI Hygiene &amp; Secrets</h2>
        <p className="mt-2 text-sm text-shield-muted">
          Plaintext API keys are moved into your operating system's keychain, and MCP servers are
          pinned to exact versions. Nothing is written until you confirm, and every change can be
          undone.
        </p>
        <div className="mt-4 flex flex-wrap gap-3">
          <button type="button" className="btn-primary" onClick={plan} disabled={busy}>
            {busy ? "Working…" : "Preview changes"}
          </button>
          <button
            type="button"
            className="btn-quiet"
            onClick={apply}
            disabled={busy || selected.length === 0}
          >
            Apply &amp; Verify {selected.length > 0 ? `(${selected.length})` : ""}
          </button>
          {verification !== null && (
            <button type="button" className="btn-quiet" onClick={exportProof} disabled={busy}>
              Export Proof PDF
            </button>
          )}
          <button
            type="button"
            className="btn-quiet"
            onClick={undo}
            disabled={busy || manifest === null}
          >
            Undo last change
          </button>
        </div>
        {notice !== null && (
          <p className="mt-4 rounded-lg border border-shield-line bg-shield-bg p-3 text-sm">
            {notice}
          </p>
        )}
        {error !== null && (
          <p className="mt-4 rounded-lg border border-shield-bad bg-red-950/40 p-3 text-sm text-red-200">
            {error}
          </p>
        )}
      </div>

      <div className="card">
        <h3 className="text-base font-semibold">Detected issues</h3>
        {aiFindings.length === 0 ? (
          <p className="mt-2 text-sm text-shield-muted">
            No AI-stack issues were found in this scan.
          </p>
        ) : (
          <ul className="mt-3 space-y-3">
            {aiFindings.map((finding) => (
              <li key={`${finding.rule_id}-${finding.location ?? "x"}`} className="rounded-lg border border-shield-line p-3">
                <div className="flex items-start justify-between gap-3">
                  <span className="text-sm font-semibold">{finding.title}</span>
                  <span className="badge bg-shield-line text-shield-text">{finding.rule_id}</span>
                </div>
                <p className="mt-1 text-sm text-shield-muted">{finding.plain_summary}</p>
                {finding.blast_radius !== undefined && finding.blast_radius !== "" && (
                  <p className="mt-1 text-xs italic text-shield-muted">
                    If ignored: {finding.blast_radius}
                  </p>
                )}
                {finding.technical_detail !== "" && (
                  <p className="mt-1 font-mono text-xs text-shield-muted">
                    {finding.technical_detail}
                  </p>
                )}
                {finding.remediation !== "" && (
                  <p className="mt-2 text-sm text-shield-muted">
                    <span className="font-medium text-shield-text">What to do: </span>
                    {finding.remediation}
                  </p>
                )}
              </li>
            ))}
          </ul>
        )}
      </div>

      {actions.length > 0 && (
        <div className="card">
          <h3 className="text-base font-semibold">Review the exact changes</h3>
          <p className="mt-1 text-sm text-shield-muted">
            Secrets are already redacted below. Uncheck anything you do not want to change.
          </p>
          <ul className="mt-4 space-y-4">
            {actions.map((action) => (
              <li key={action.action_id} className="rounded-lg border border-shield-line">
                <label className="flex items-start gap-3 p-3">
                  <input
                    type="checkbox"
                    className="mt-1 h-4 w-4 accent-blue-600"
                    checked={selected.includes(action.action_id)}
                    onChange={() => toggle(action.action_id)}
                  />
                  <span>
                    <span className="block text-sm font-semibold">{action.description}</span>
                    <span className="block font-mono text-xs text-shield-muted">
                      {action.target_path ?? "(in-memory)"}
                    </span>
                  </span>
                </label>
                <pre className="max-h-64 overflow-auto rounded-b-lg bg-shield-bg p-3 font-mono text-xs leading-relaxed">
                  {action.unified_diff}
                </pre>
              </li>
            ))}
          </ul>
        </div>
      )}

      {manifest !== null && (
        <div className="card border-l-4 border-shield-good">
          <h3 className="text-base font-semibold">Rollback available</h3>
          <p className="mt-1 text-sm text-shield-muted">
            Snapshot <span className="font-mono text-shield-text">{manifest.snapshot_id}</span>{" "}
            holds the original bytes of {manifest.entries.length} file(s).
          </p>
          <ul className="mt-3 space-y-1">
            {manifest.entries.map((entry) => (
              <li key={entry.target_path} className="font-mono text-xs text-shield-muted">
                {entry.target_path}
              </li>
            ))}
          </ul>
          <p className="mt-3 rounded-lg border border-shield-line bg-shield-bg p-2.5 text-xs text-shield-muted">
            Migrated <span className="font-mono text-shield-text">.env</span> keys to your OS
            keychain? Launch your app without plaintext secrets on disk using{" "}
            <span className="font-mono text-shield-text">sec-kit run -- npm run dev</span>.
          </p>
        </div>
      )}

      <div className="card">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div>
            <h3 className="text-base font-semibold">Rollback Vault</h3>
            <p className="mt-0.5 text-xs text-shield-muted">
              Every applied fix is stored with SHA-256 verification so you can restore earlier
              states even after restarting Sec-Kit.
            </p>
          </div>
          <button
            type="button"
            className="btn-quiet text-xs"
            onClick={() => void refreshVault()}
            disabled={busy}
          >
            Refresh Vault
          </button>
        </div>
        {vault.length === 0 ? (
          <p className="mt-3 text-sm text-shield-muted">
            No snapshots saved yet. Snapshots appear here after you apply a remediation.
          </p>
        ) : (
          <ul className="mt-3 space-y-2">
            {vault.slice(0, 8).map((snap) => (
              <li
                key={snap.snapshot_id}
                className="flex flex-wrap items-center justify-between gap-3 rounded-lg border border-shield-line p-3"
              >
                <div className="min-w-0">
                  <p className="font-mono text-xs font-semibold text-shield-text">
                    {snap.snapshot_id}
                  </p>
                  <p className="mt-0.5 text-xs text-shield-muted">
                    {snap.created_at} · {snap.entries.length} file(s) ·{" "}
                    {snap.actions_applied.length} action(s)
                  </p>
                </div>
                <button
                  type="button"
                  className="btn-quiet text-xs"
                  disabled={busy}
                  onClick={() => void undoSnapshot(snap.snapshot_id)}
                >
                  Undo
                </button>
              </li>
            ))}
          </ul>
        )}
      </div>
    </section>
  );
}
