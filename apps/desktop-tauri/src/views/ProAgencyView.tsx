import { useEffect, useMemo, useState } from "react";
import { open } from "@tauri-apps/plugin-dialog";
import type {
  BrandInput,
  Domain,
  Finding,
  PlannedAction,
  ScanReport,
  OsGuide,
  PostureInsights,
  Severity,
  SnapshotManifest,
} from "../ipc";
import {
  applyRemediation,
  getPostureInsights,
  previewRemediation,
  undoRemediation,
  toUiError,
} from "../ipc";
import { shortenPath } from "../format";
import SolutionsPanel from "./SolutionsPanel";
import AgencyPanels from "./AgencyPanels";
import FindingsInspector from "./FindingsInspector";
import WaiverModal from "./WaiverModal";
import {
  DOMAIN_ORDER,
  buildSeveritySegments,
  computeGrade,
  countSeverities,
  domainLabel,
  frameworkBucket,
  gradeBadgeClass,
  parseDomains,
} from "./proHelpers";

/**
 * Tier 1B (Pro Kit) & Tier 2 (Agency Audit) desktop HUD.
 *
 * Strictly zero inline styles (`style-src 'self'`), zero direct network calls
 * (`connect-src 'none'`), and wired exclusively through the nine audited IPC
 * commands.
 */

export type AdvancedMode = "pro" | "agency";

interface Props {
  mode: AdvancedMode;
  report: ScanReport | null;
  projectPath: string | null;
  portfolioPaths: string[];
  brand: BrandInput;
  domains: string[];
  scanning: boolean;
  error: string | null;
  onSelectProject: (path: string | null) => void;
  onReportUpdated?: (next: ScanReport, baseline?: ScanReport | null) => void;
  onChangePortfolio: (paths: string[]) => void;
  onChangeBrand: (brand: BrandInput) => void;
  onChangeDomains: (domains: string[]) => void;
  scanHistory?: boolean;
  checkAdvisories?: boolean;
  selectedBaselineId?: string | null;
  onChangeScanHistory?: (enabled: boolean) => void;
  onChangeCheckAdvisories?: (enabled: boolean) => void;
  onSelectBaselineId?: (id: string | null) => void;
  onRunScan: (domainsOverride?: string[], portfolioOverride?: string[]) => void;
  /** Re-run only the host adapter: no repository walk, no domain probes. */
  onRecheckHost: () => void;
  onExport: () => void;
  onExportProof: () => void;
}

export default function ProAgencyView({
  mode,
  report,
  projectPath,
  portfolioPaths,
  brand,
  domains,
  scanning,
  error: scanError,
  onSelectProject,
  onReportUpdated,
  onChangePortfolio,
  onChangeBrand,
  onChangeDomains,
  scanHistory = false,
  checkAdvisories = false,
  selectedBaselineId = null,
  onChangeScanHistory,
  onChangeCheckAdvisories,
  onSelectBaselineId,
  onRunScan,
  onExport,
  onExportProof,
  onRecheckHost,
}: Props) {
  const [domainInput, setDomainInput] = useState<string>(domains.join(", "));
  const [selectedDomain, setSelectedDomain] = useState<Domain | "all">("all");
  const [selectedSeverity, setSelectedSeverity] = useState<Severity | "all">("all");

  const [actions, setActions] = useState<PlannedAction[]>([]);
  const [selectedActions, setSelectedActions] = useState<string[]>([]);
  const [manifest, setManifest] = useState<SnapshotManifest | null>(null);
  const [busy, setBusy] = useState(false);
  const [remError, setRemError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);

  const [insights, setInsights] = useState<PostureInsights | null>(null);
  const [waiverTarget, setWaiverTarget] = useState<Finding | null>(null);
  const [waiverOwner, setWaiverOwner] = useState<string>("");
  const [waiverReason, setWaiverReason] = useState<string>("");
  const [waiverExpires, setWaiverExpires] = useState<string>(() => {
    const dt = new Date(Date.now() + 90 * 24 * 60 * 60 * 1000);
    return dt.toISOString().slice(0, 10);
  });
  const [waiverScopeLocation, setWaiverScopeLocation] = useState<boolean>(true);
  const [waiverError, setWaiverError] = useState<string | null>(null);

  // One posture fetch serves both the plan cards and the Findings Inspector, so
  // a re-scan never issues two identical IPC calls.
  useEffect(() => {
    let alive = true;
    void (async () => {
      try {
        const res = await getPostureInsights({
          profile: mode,
          currentReport: report,
          baselineId: selectedBaselineId,
        });
        if (alive) setInsights(res);
      } catch {
        // Guides are additive; a failure must not break the findings list.
        if (alive) setInsights(null);
      }
    })();
    return () => {
      alive = false;
    };
  }, [mode, report, selectedBaselineId]);

  const guideByRule = useMemo(() => {
    const map = new Map<string, OsGuide>();
    for (const guide of insights?.guides ?? []) {
      if (!map.has(guide.rule_id)) map.set(guide.rule_id, guide);
    }
    return map;
  }, [insights]);

  const findings = useMemo(() => report?.findings ?? [], [report]);
  const counts = useMemo(() => countSeverities(findings), [findings]);
  const grade = report === null ? "—" : computeGrade(counts);
  const segments = useMemo(() => buildSeveritySegments(counts, 240), [counts]);

  const domainCounts = useMemo(() => {
    const map = new Map<Domain, number>();
    for (const d of DOMAIN_ORDER) {
      map.set(d, 0);
    }
    for (const finding of findings) {
      map.set(finding.domain, (map.get(finding.domain) ?? 0) + 1);
    }
    return map;
  }, [findings]);

  const filteredFindings = useMemo(
    () =>
      findings.filter((finding) => {
        if (selectedDomain !== "all" && finding.domain !== selectedDomain) return false;
        if (selectedSeverity !== "all" && finding.severity !== selectedSeverity) return false;
        return true;
      }),
    [findings, selectedDomain, selectedSeverity],
  );

  const finopsFindings = useMemo(
    () => findings.filter((finding) => finding.rule_id.startsWith("FINOPS-")),
    [findings],
  );

  const crosswalkGroups = useMemo(() => {
    const buckets: Record<"OWASP Agentic" | "NIST PQC" | "SOC 2" | "FinOps", Set<string>> = {
      "OWASP Agentic": new Set(),
      "NIST PQC": new Set(),
      "SOC 2": new Set(),
      FinOps: new Set(),
    };
    for (const finding of findings) {
      for (const tag of finding.compliance_tags) {
        const bucket = frameworkBucket(tag);
        if (bucket !== null) {
          buckets[bucket].add(`${tag} (${finding.rule_id})`);
        }
      }
    }
    return buckets;
  }, [findings]);

  function runWithDomains(): void {
    const parsed = parseDomains(domainInput);
    onChangeDomains(parsed);
    onRunScan(parsed);
  }

  async function chooseFolder(): Promise<void> {
    setRemError(null);
    try {
      const chosen = await open({ directory: true, multiple: false, title: "Select project folder" });
      if (typeof chosen === "string") {
        setActions([]);
        setSelectedActions([]);
        setManifest(null);
        setNotice(null);
        onSelectProject(chosen);
      }
    } catch (caught) {
      setRemError(toUiError(caught).message);
    }
  }

  function clearFolder(): void {
    setActions([]);
    setSelectedActions([]);
    setManifest(null);
    setNotice(null);
    onSelectProject(null);
  }

  async function planRemediations(): Promise<void> {
    setBusy(true);
    setRemError(null);
    setNotice(null);
    try {
      const planned = await previewRemediation({
        profile: mode,
        findingIds: [],
        ...(projectPath !== null ? { repoPath: projectPath } : {}),
      });
      setActions(planned);
      setSelectedActions(planned.map((action) => action.action_id));
      if (planned.length === 0) {
        if (findings.length === 0) {
          setNotice("Nothing to change — no remediable issues were detected.");
        } else {
          setNotice(
            "No automatic patches are available for the findings below — use the remediation guidance on each card.",
          );
        }
      }
    } catch (caught) {
      setRemError(toUiError(caught).message);
    } finally {
      setBusy(false);
    }
  }

  async function applyRemediations(): Promise<void> {
    setBusy(true);
    setRemError(null);
    try {
      const result = await applyRemediation({
        actionIds: selectedActions,
        userConfirmed: true,
        profile: mode === "agency" ? "agency" : "pro",
        verify: true,
        ...(projectPath !== null ? { repoPath: projectPath } : {}),
      });
      setManifest(result.manifest);
      setActions([]);
      const verification = result.verification ?? null;
      if (verification !== null) {
        onReportUpdated?.(verification.post_report, verification.before_report ?? null);
      }
      setNotice(
        verification === null
          ? `Applied ${result.manifest.actions_applied.length} change(s). Rollback snapshot ${result.manifest.snapshot_id} is ready.`
          : `Applied ${result.manifest.actions_applied.length} change(s). Posture ${verification.before_grade} → ${verification.after_grade}, ${verification.resolved_count} resolved, ${verification.remaining_count} actionable remaining. Snapshot ${result.manifest.snapshot_id}.`,
      );
    } catch (caught) {
      setRemError(toUiError(caught).message);
    } finally {
      setBusy(false);
    }
  }

  async function undoLast(): Promise<void> {
    if (manifest === null) return;
    setBusy(true);
    setRemError(null);
    try {
      const result = await undoRemediation({ snapshotId: manifest.snapshot_id, force: false });
      setNotice(`Restored ${result.restored.length} file(s) from snapshot ${result.snapshot_id}.`);
      setManifest(null);
      runWithDomains();
    } catch (caught) {
      setRemError(toUiError(caught).message);
    } finally {
      setBusy(false);
    }
  }

  function openWaiverModal(finding: Finding): void {
    setWaiverTarget(finding);
    setWaiverReason("");
    setWaiverError(null);
    setWaiverScopeLocation(finding.location !== null && finding.location !== "");
  }

  async function submitWaiver(): Promise<void> {
    if (waiverTarget === null || projectPath === null) return;
    if (waiverOwner.trim() === "" || waiverReason.trim() === "" || waiverExpires.trim() === "") {
      setWaiverError("Owner, expiry date (YYYY-MM-DD), and reason are all required.");
      return;
    }
    setBusy(true);
    setWaiverError(null);
    setRemError(null);
    try {
      const locationGlob =
        waiverScopeLocation && waiverTarget.location !== null && waiverTarget.location !== ""
          ? waiverTarget.location.replace(/:\d+$/, "")
          : null;
      const result = await applyRemediation({
        actionIds: ["waiver-manager"],
        userConfirmed: true,
        profile: mode === "agency" ? "agency" : "pro",
        repoPath: projectPath,
        verify: true,
        waiverDraft: {
          rule_id: waiverTarget.rule_id,
          location_glob: locationGlob,
          reason: waiverReason.trim(),
          owner: waiverOwner.trim(),
          expires_on: waiverExpires.trim(),
        },
      });
      setManifest(result.manifest);
      const verification = result.verification ?? null;
      if (verification !== null) {
        onReportUpdated?.(verification.post_report, verification.before_report ?? null);
      }
      setNotice(
        `Recorded waiver for ${waiverTarget.rule_id} until ${waiverExpires.trim()} in .sec-kit.toml (rollback snapshot ${result.manifest.snapshot_id}).`,
      );
      setWaiverTarget(null);
    } catch (caught) {
      setWaiverError(toUiError(caught).message);
    } finally {
      setBusy(false);
    }
  }

  function toggleAction(actionId: string): void {
    setSelectedActions((current) =>
      current.includes(actionId)
        ? current.filter((id) => id !== actionId)
        : [...current, actionId],
    );
  }

  const isAgency = mode === "agency";
  const hasRepoTarget = projectPath !== null || portfolioPaths.length > 0;

  return (
    <section className="space-y-6">
      {/* Scope & Edge/PQ Probe Controls */}
      <div className="card space-y-4">
        <div className="flex flex-wrap items-start justify-between gap-3">
          <div>
            <h2 className="text-xl font-bold">
              {isAgency ? "Agency Audit Engine" : "Pro Kit — PQ, Edge & Code Audit"}
            </h2>
            <p className="mt-1 text-sm text-shield-muted">
              {isAgency
                ? "Full-stack audit with Cloud/LLM FinOps cost-leak rules, OWASP Agentic / NIST PQC / SOC 2 compliance crosswalk, and executive PDF blueprints."
                : "Audits device hygiene, Post-Quantum SSH/TLS readiness, live DNSSEC/CAA/DMARC/HSTS edge probes, AI/MCP configs, and static code security."}
            </p>
          </div>
          <div className="flex shrink-0 gap-2">
            <button
              type="button"
              className="btn-primary"
              onClick={runWithDomains}
              disabled={scanning}
            >
              {scanning ? "Auditing…" : isAgency ? "Run Agency Audit" : "Run Pro Audit"}
            </button>
            <button
              type="button"
              className="btn-quiet"
              onClick={onExport}
              disabled={report === null}
            >
              {isAgency ? "Export Blueprint" : "Export Report"}
            </button>
          </div>
        </div>

        <div className="grid gap-4 md:grid-cols-2">
          <div className="rounded-lg border border-shield-line bg-shield-bg p-3">
            <div className="flex items-center justify-between gap-2">
              <span className="text-xs font-semibold uppercase tracking-wide text-shield-muted">
                Project folder (optional)
              </span>
              <div className="flex gap-2">
                <button
                  type="button"
                  className="rounded border border-shield-line px-2.5 py-1 text-xs font-semibold text-shield-text hover:bg-shield-line disabled:opacity-50"
                  onClick={chooseFolder}
                  disabled={scanning}
                >
                  Select Folder
                </button>
                {projectPath !== null && (
                  <button
                    type="button"
                    className="rounded border border-shield-line px-2.5 py-1 text-xs font-semibold text-shield-muted hover:bg-shield-line disabled:opacity-50"
                    onClick={clearFolder}
                    disabled={scanning}
                  >
                    Clear
                  </button>
                )}
              </div>
            </div>
            <p
              className="mt-2 truncate font-mono text-xs text-shield-text"
              title={projectPath ?? "No project folder selected"}
            >
              {projectPath === null ? "Device + global AI configs only" : shortenPath(projectPath, 54)}
            </p>
          </div>

          <div className="rounded-lg border border-shield-line bg-shield-bg p-3">
            <label
              htmlFor="edge-domains"
              className="block text-xs font-semibold uppercase tracking-wide text-shield-muted"
            >
              Live PQ TLS &amp; DNS domains (optional)
            </label>
            <input
              id="edge-domains"
              type="text"
              value={domainInput}
              onChange={(event) => setDomainInput(event.target.value)}
              placeholder="e.g. cloudflare.com, example.com"
              className="mt-2 w-full rounded border border-shield-line bg-shield-panel px-2.5 py-1.5 font-mono text-xs text-shield-text placeholder:text-shield-muted"
            />
          </div>
        </div>

        <div className="flex flex-wrap gap-4 rounded-lg border border-shield-line bg-shield-bg px-3 py-2.5 text-xs">
          <label className="flex cursor-pointer items-center gap-2 text-shield-text">
            <input
              type="checkbox"
              className="h-3.5 w-3.5 accent-blue-600"
              checked={scanHistory}
              disabled={scanning}
              onChange={(event) => onChangeScanHistory?.(event.target.checked)}
            />
            <span>
              Scan git history for deleted secrets (<span className="font-mono">SECRET-005</span> ·
              last 50 commits)
            </span>
          </label>
          <label className="flex cursor-pointer items-center gap-2 text-shield-text">
            <input
              type="checkbox"
              className="h-3.5 w-3.5 accent-blue-600"
              checked={checkAdvisories}
              disabled={scanning}
              onChange={(event) => onChangeCheckAdvisories?.(event.target.checked)}
            />
            <span>
              Check OSV advisories (<span className="font-mono">SUPPLY-003</span> · sends package
              names/versions over Rust TLS)
            </span>
          </label>
          {!hasRepoTarget &&
            (scanHistory || checkAdvisories ? (
              <p className="w-full text-xs text-amber-200">
                Enabled — these checks will run automatically once you select a project folder
                above (or add a portfolio repo).
              </p>
            ) : (
              <p className="w-full text-xs text-shield-muted">
                Project-scoped checks — select a project folder above to run them.
              </p>
            ))}
        </div>

        {scanError !== null && (
          <p className="rounded-lg border border-shield-bad bg-red-950/40 p-3 text-sm text-red-200">
            {scanError}
          </p>
        )}
      </div>

      {/* Telemetry & Severity HUD */}
      <div className="card">
        <div className="flex flex-wrap items-center justify-between gap-4">
          <div className="flex items-center gap-4">
            <div
              className={`flex h-14 w-14 shrink-0 items-center justify-center rounded-xl border-2 bg-shield-bg text-2xl font-bold ${gradeBadgeClass(grade)}`}
              aria-label={`Posture grade ${grade}`}
            >
              {grade}
            </div>
            <div>
              <h3 className="text-base font-semibold">
                {report === null
                  ? "Awaiting audit run"
                  : `${findings.length} finding(s) across ${report.checks_run} check(s)`}
              </h3>
              <p className="text-xs text-shield-muted">
                {report === null
                  ? "Run an audit above to inspect posture, PQ readiness, and compliance coverage."
                  : `Target: ${report.target} · ${report.duration_ms} ms`}
              </p>
            </div>
          </div>

          <div className="flex flex-col items-end gap-2">
            <svg
              viewBox="0 0 240 12"
              className="h-3 w-60 overflow-hidden rounded-full bg-shield-bg"
              role="img"
              aria-label="Severity distribution chart"
            >
              <rect x="0" y="0" width="240" height="12" className="fill-shield-line" />
              {segments.map((segment) => (
                <rect
                  key={segment.key}
                  x={segment.x}
                  y="0"
                  width={segment.width}
                  height="12"
                  className={segment.fillClass}
                />
              ))}
            </svg>
            <div className="flex flex-wrap gap-2 text-xs">
              <span className="text-red-300">Crit {counts.critical}</span>
              <span className="text-orange-300">High {counts.high}</span>
              <span className="text-yellow-200">Med {counts.medium}</span>
              <span className="text-blue-200">Low {counts.low}</span>
              <span className="text-shield-muted">Info {counts.info}</span>
            </div>
          </div>
        </div>

        {/* Interactive Domain & Severity Filters */}
        <div className="mt-4 flex flex-wrap gap-1.5 border-t border-shield-line pt-4">
          <button
            type="button"
            className={
              selectedDomain === "all"
                ? "rounded-md bg-shield-accent px-2.5 py-1 text-xs font-semibold text-white"
                : "rounded-md border border-shield-line px-2.5 py-1 text-xs font-semibold text-shield-muted hover:text-shield-text"
            }
            onClick={() => setSelectedDomain("all")}
          >
            All domains ({findings.length})
          </button>
          {DOMAIN_ORDER.map((domain) => {
            const count = domainCounts.get(domain) ?? 0;
            if (!isAgency && domain === "finops-efficiency" && count === 0) return null;
            return (
              <button
                key={domain}
                type="button"
                className={
                  selectedDomain === domain
                    ? "rounded-md bg-shield-accent px-2.5 py-1 text-xs font-semibold text-white"
                    : "rounded-md border border-shield-line px-2.5 py-1 text-xs font-semibold text-shield-muted hover:text-shield-text"
                }
                onClick={() => setSelectedDomain(domain)}
              >
                {domainLabel(domain)} ({count})
              </button>
            );
          })}
        </div>

        <div className="mt-2 flex flex-wrap gap-1.5">
          {(["all", "critical", "high", "medium", "low", "info"] as const).map((sev) => (
            <button
              key={sev}
              type="button"
              className={
                selectedSeverity === sev
                  ? "rounded-md bg-shield-line px-2.5 py-0.5 text-xs font-semibold uppercase text-shield-text"
                  : "rounded-md px-2.5 py-0.5 text-xs font-semibold uppercase text-shield-muted hover:text-shield-text"
              }
              onClick={() => setSelectedSeverity(sev)}
            >
              {sev}
            </button>
          ))}
        </div>
      </div>

      {isAgency && (
        <AgencyPanels
          projectPath={projectPath}
          finopsFindings={finopsFindings}
          crosswalkGroups={crosswalkGroups}
        />
      )}

      {/* Pro / Agency Safe Remediation Engine */}
      <div className="card">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div>
            <h3 className="text-base font-semibold">Safe Remediation (PQ SSH, Git Signing, Keychain &amp; MCP)</h3>
            <p className="mt-1 text-xs text-shield-muted">
              Preview exact redacted diffs before applying. Every write creates an owner-only rollback snapshot.
            </p>
          </div>
          <div className="flex flex-wrap gap-2">
            <button
              type="button"
              className="btn-primary"
              onClick={planRemediations}
              disabled={busy}
            >
              {busy ? "Working…" : "Preview fixes"}
            </button>
            <button
              type="button"
              className="btn-quiet"
              onClick={applyRemediations}
              disabled={busy || selectedActions.length === 0}
            >
              Apply &amp; Verify {selectedActions.length > 0 ? `(${selectedActions.length})` : ""}
            </button>
            <button
              type="button"
              className="btn-quiet"
              onClick={undoLast}
              disabled={busy || manifest === null}
            >
              Undo last change
            </button>
          </div>
        </div>

        {notice !== null && (
          <p className="mt-3 rounded-lg border border-shield-line bg-shield-bg p-3 text-sm">
            {notice}
          </p>
        )}
        {remError !== null && (
          <p className="mt-3 rounded-lg border border-shield-bad bg-red-950/40 p-3 text-sm text-red-200">
            {remError}
          </p>
        )}

        {actions.length > 0 && (
          <ul className="mt-4 space-y-3">
            {actions.map((action) => (
              <li key={action.action_id} className="rounded-lg border border-shield-line">
                <label className="flex items-start gap-3 p-3">
                  <input
                    type="checkbox"
                    className="mt-1 h-4 w-4 accent-blue-600"
                    checked={selectedActions.includes(action.action_id)}
                    onChange={() => toggleAction(action.action_id)}
                  />
                  <span>
                    <span className="block text-sm font-semibold">{action.description}</span>
                    <span className="block font-mono text-xs text-shield-muted">
                      {action.finding_id} · {action.target_path ?? "(in-memory)"}
                    </span>
                  </span>
                </label>
                <pre className="max-h-56 overflow-auto rounded-b-lg bg-shield-bg p-3 font-mono text-xs leading-relaxed">
                  {action.unified_diff}
                </pre>
              </li>
            ))}
          </ul>
        )}

        {manifest !== null && (
          <div className="mt-4 rounded-lg border border-shield-good bg-green-950/20 p-3 text-xs">
            <span className="font-semibold text-green-200">Rollback ready:</span>{" "}
            <span className="font-mono text-shield-text">{manifest.snapshot_id}</span> (
            {manifest.entries.length} file(s) backed up)
          </div>
        )}
      </div>

      <SolutionsPanel
        mode={mode}
        report={report}
        portfolioPaths={portfolioPaths}
        brand={brand}
        scanning={scanning}
        insights={insights}
        selectedBaselineId={selectedBaselineId}
        {...(onSelectBaselineId !== undefined ? { onSelectBaselineId } : {})}
        onChangePortfolio={onChangePortfolio}
        onChangeBrand={onChangeBrand}
        onRunPortfolioScan={(paths) => onRunScan(undefined, paths)}
        onExportProof={onExportProof}
      />

      <FindingsInspector
        report={report}
        projectPath={projectPath}
        findings={findings}
        filteredFindings={filteredFindings}
        guideByRule={guideByRule}
        busy={busy}
        scanning={scanning}
        onRecheckHost={onRecheckHost}
        onOpenWaiver={openWaiverModal}
      />

      {waiverTarget !== null && (
        <WaiverModal
          waiverTarget={waiverTarget}
          waiverOwner={waiverOwner}
          waiverExpires={waiverExpires}
          waiverReason={waiverReason}
          waiverScopeLocation={waiverScopeLocation}
          waiverError={waiverError}
          busy={busy}
          onChangeOwner={setWaiverOwner}
          onChangeExpires={setWaiverExpires}
          onChangeReason={setWaiverReason}
          onChangeScopeLocation={setWaiverScopeLocation}
          onClose={() => setWaiverTarget(null)}
          onSubmit={() => void submitWaiver()}
        />
      )}
    </section>
  );
}
