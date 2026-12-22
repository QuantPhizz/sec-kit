import { useEffect, useMemo, useState } from "react";
import { open, save } from "@tauri-apps/plugin-dialog";
import type { BrandInput, HistoryPoint, PostureInsights, ScanReport } from "../ipc";
import { exportReport, getPostureInsights, toUiError } from "../ipc";
import { shortenPath } from "../format";
import type { AdvancedMode } from "./ProAgencyView";

/**
 * Wave 5B Solutions Panel for Pro Kit and Agency Audit:
 * - Local Posture Trend SVG Sparkline + Fixed/New drift badges
 * - Copy-paste Edge & DNS remediation generator (Nginx/Caddy/Cloudflare/Vercel/DNS)
 * - 1-click GitHub Actions SARIF CI Gate export
 * - Agency-only: Multi-Repo Portfolio picker, White-Label Branding Studio, Before->After Proof PDF
 *
 * Strictly zero inline styles (`style-src 'self'`) and zero WebView network APIs (`connect-src 'none'`).
 */

interface Props {
  mode: AdvancedMode;
  report: ScanReport | null;
  portfolioPaths: string[];
  brand: BrandInput;
  scanning: boolean;
  onChangePortfolio: (paths: string[]) => void;
  onChangeBrand: (brand: BrandInput) => void;
  onRunPortfolioScan: (paths: string[]) => void;
  onExportProof: () => void;
  selectedBaselineId?: string | null;
  onSelectBaselineId?: (id: string | null) => void;
  /** Fetched by the parent so the Findings Inspector can reuse it. */
  insights?: PostureInsights | null;
}

function gradeScore(grade: string): number {
  switch (grade) {
    case "A":
      return 100;
    case "B":
      return 80;
    case "C":
      return 60;
    case "D":
      return 35;
    case "F":
      return 15;
    default:
      return 50;
  }
}

function sparklinePoints(history: HistoryPoint[]): { polyline: string; dots: Array<{ cx: number; cy: number; grade: string }> } {
  const recent = history.slice(-12);
  if (recent.length === 0) return { polyline: "", dots: [] };
  const width = 260;
  const height = 56;
  const padX = 12;
  const padY = 10;
  const innerW = width - padX * 2;
  const innerH = height - padY * 2;
  const step = recent.length > 1 ? innerW / (recent.length - 1) : 0;

  const dots = recent.map((pt, idx) => {
    const cx = recent.length === 1 ? width / 2 : Math.round(padX + idx * step);
    const cy = Math.round(padY + innerH - (gradeScore(pt.grade) / 100) * innerH);
    return { cx, cy, grade: pt.grade };
  });
  const polyline = dots.map((d) => `${d.cx},${d.cy}`).join(" ");
  return { polyline, dots };
}

export default function SolutionsPanel({
  mode,
  report,
  portfolioPaths,
  brand,
  scanning,
  onChangePortfolio,
  onChangeBrand,
  onRunPortfolioScan,
  onExportProof,
  selectedBaselineId,
  onSelectBaselineId,
  insights: providedInsights,
}: Props) {
  const [fetchedInsights, setFetchedInsights] = useState<PostureInsights | null>(null);
  // A parent-supplied snapshot wins, so one IPC call serves both panels.
  const insights = providedInsights ?? fetchedInsights;
  const [activeSnippetId, setActiveSnippetId] = useState<string>("");
  const [copied, setCopied] = useState(false);
  const [driftView, setDriftView] = useState<"split" | "new" | "resolved">("split");
  const [showDriftDiff, setShowDriftDiff] = useState(false);
  const [notice, setNotice] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    if (providedInsights) return;
    let alive = true;
    void (async () => {
      try {
        const res = await getPostureInsights({
          profile: mode,
          currentReport: report,
        });
        if (!alive) return;
        setFetchedInsights(res);
        if (res.fix_snippets.length > 0) {
          setActiveSnippetId((cur) =>
            res.fix_snippets.some((s) => s.id === cur) ? cur : (res.fix_snippets[0]?.id ?? ""),
          );
        }
      } catch {
        // Non-fatal: insights panel degrades gracefully.
      }
    })();
    return () => {
      alive = false;
    };
  }, [mode, report, providedInsights]);

  const targetHistory = useMemo(() => {
    const all = insights?.history ?? [];
    if (!report) return all;
    return all.filter((pt) => pt.target === report.target);
  }, [insights?.history, report]);

  const spark = useMemo(() => sparklinePoints(targetHistory), [targetHistory]);

  // Prior scans matching the active report's target scope (newest first) for the Baseline Picker.
  const matchingBaselines = useMemo(() => {
    if (!report) return [];
    const curMs = Date.parse(report.generated_at);
    return targetHistory
      .filter((pt) => {
        const ptMs = Date.parse(pt.generated_at);
        if (!Number.isNaN(curMs) && !Number.isNaN(ptMs) && ptMs === curMs) return false;
        return pt.generated_at !== report.generated_at;
      })
      .slice()
      .reverse();
  }, [targetHistory, report]);

  const activeSnippet = useMemo(() => {
    const list = insights?.fix_snippets ?? [];
    return list.find((s) => s.id === activeSnippetId) ?? list[0] ?? null;
  }, [insights?.fix_snippets, activeSnippetId]);

  async function copySnippet(code: string): Promise<void> {
    try {
      await navigator.clipboard.writeText(code);
      setCopied(true);
      setTimeout(() => setCopied(false), 1800);
    } catch {
      setError("Could not access clipboard; select and copy the snippet directly.");
    }
  }

  async function exportCiGate(): Promise<void> {
    if (!report) return;
    setError(null);
    setNotice(null);
    try {
      const dest = await save({
        title: "Save GitHub Actions Security Gate",
        defaultPath: "sec-kit.yml",
        filters: [{ name: "YAML Workflow", extensions: ["yml", "yaml"] }],
      });
      if (!dest) return;
      const result = await exportReport({
        report,
        format: "ci-workflow",
        destPath: dest,
      });
      setNotice(`Saved GitHub Actions CI gate to ${result.path} (${result.bytes} bytes).`);
    } catch (caught) {
      setError(toUiError(caught).message);
    }
  }

  async function addPortfolioRepo(): Promise<void> {
    setError(null);
    try {
      const chosen = await open({
        directory: true,
        multiple: false,
        title: "Add repository to Agency portfolio",
      });
      if (typeof chosen === "string" && !portfolioPaths.includes(chosen)) {
        const next = [...portfolioPaths, chosen];
        onChangePortfolio(next);
      }
    } catch (caught) {
      setError(toUiError(caught).message);
    }
  }

  function removePortfolioRepo(path: string): void {
    onChangePortfolio(portfolioPaths.filter((p) => p !== path));
  }

  return (
    <div className="space-y-6">
      {/* Posture History & Drift + CI Gate */}
      <div className="card">
        <div className="flex flex-wrap items-start justify-between gap-4">
          <div className="space-y-1">
            <h3 className="text-base font-semibold">Posture Trend &amp; Continuous Protection</h3>
            <p className="text-xs text-shield-muted">
              Tracks redacted local scan history to verify fixes and detect new regressions.
            </p>
            {report !== null && matchingBaselines.length === 0 && (
              <p className="mt-2 inline-block rounded-md border border-shield-line bg-shield-bg px-2.5 py-1 text-xs text-shield-muted">
                Baseline recorded (1 scan for this target) — run a 2nd scan or apply a fix to compare drift and unlock the Baseline picker.
              </p>
            )}
            {insights?.drift !== null && insights?.drift !== undefined && (
              <div className="mt-2 flex flex-wrap gap-2 text-xs">
                <span className="rounded-md border border-shield-line bg-shield-bg px-2 py-0.5 text-shield-muted">
                  Previous grade:{" "}
                  <strong className="text-shield-text">{insights.drift.previous_grade}</strong>
                </span>
                <span className="rounded-md bg-green-950/60 px-2 py-0.5 text-green-200">
                  {insights.drift.resolved_count} resolved
                </span>
                <span className="rounded-md bg-red-950/60 px-2 py-0.5 text-red-200">
                  {insights.drift.new_count} new
                </span>
                <span className="rounded-md bg-shield-bg px-2 py-0.5 text-shield-muted">
                  {insights.drift.unchanged_count} unchanged
                </span>
                {(insights.drift.unscanned_count ?? 0) > 0 && (
                  <span className="rounded-md bg-yellow-950/60 px-2 py-0.5 text-yellow-200">
                    {insights.drift.unscanned_count} out of scope
                  </span>
                )}
              </div>
            )}
          </div>

          <div className="flex flex-wrap items-center gap-2">
            {spark.dots.length > 0 && (
              <svg
                viewBox="0 0 260 56"
                width={260}
                height={56}
                role="img"
                aria-label="Posture grade history sparkline"
                className="rounded-lg border border-shield-line bg-shield-bg"
              >
                {spark.dots.length > 1 && (
                  <polyline
                    fill="none"
                    stroke="currentColor"
                    strokeWidth="2"
                    className="text-shield-accent"
                    points={spark.polyline}
                  />
                )}
                {spark.dots.map((d, idx) => (
                  <circle
                    key={`${d.cx}-${d.cy}-${idx}`}
                    cx={d.cx}
                    cy={d.cy}
                    r={3.5}
                    className="fill-shield-accent"
                  />
                ))}
              </svg>
            )}
          </div>
        </div>

        <div className="mt-4 flex flex-wrap items-center gap-2">
          {matchingBaselines.length > 0 && onSelectBaselineId !== undefined && (
            <label className="flex items-center gap-2 text-xs text-shield-muted">
              <span>Baseline:</span>
              <select
                aria-label="Baseline snapshot for drift and Proof PDF"
                value={selectedBaselineId ?? ""}
                onChange={(event) => {
                  const next = event.target.value;
                  onSelectBaselineId(next === "" ? null : next);
                }}
                className="rounded-lg border border-shield-line bg-shield-bg px-2.5 py-1 text-xs text-shield-text"
              >
                <option value="">Auto (previous for drift · earliest for Proof PDF)</option>
                {matchingBaselines.map((pt) => (
                  <option key={pt.id} value={pt.id}>
                    {pt.generated_at.slice(0, 16).replace("T", " ")} UTC · Grade {pt.grade} ({pt.total})
                  </option>
                ))}
              </select>
            </label>
          )}
          {insights?.drift !== null &&
            insights?.drift !== undefined &&
            ((insights.drift.new_findings?.length ?? 0) > 0 ||
              (insights.drift.resolved_findings?.length ?? 0) > 0) && (
              <button
                type="button"
                className="btn-quiet text-xs"
                onClick={() => setShowDriftDiff((prev) => !prev)}
              >
                {showDriftDiff ? "Hide Drift Diff" : "Inspect Side-by-Side Drift Diff"}
              </button>
            )}
          <button
            type="button"
            className="btn-quiet text-xs"
            onClick={() => void exportCiGate()}
            disabled={report === null}
          >
            Export GitHub Actions CI Gate (.yml)
          </button>
          <button
            type="button"
            className="btn-primary text-xs"
            onClick={onExportProof}
            disabled={report === null}
          >
            Export Before → After Proof PDF
          </button>
        </div>

        {showDriftDiff && insights?.drift !== null && insights?.drift !== undefined && (
          <div className="mt-4 rounded-xl border border-shield-line bg-shield-bg p-3.5">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <p className="text-xs font-semibold text-shield-text">
                Baseline → Current Drift Diff
                {insights.drift.baseline_at ? (
                  <span className="ml-2 font-normal text-shield-muted">
                    (vs. {insights.drift.baseline_at})
                  </span>
                ) : null}
              </p>
              <div className="flex gap-1">
                {(["split", "new", "resolved"] as const).map((tab) => (
                  <button
                    key={tab}
                    type="button"
                    onClick={() => setDriftView(tab)}
                    className={
                      driftView === tab
                        ? "rounded-md bg-shield-accent px-2.5 py-1 text-xs font-semibold text-white"
                        : "rounded-md border border-shield-line px-2.5 py-1 text-xs text-shield-muted hover:text-shield-text"
                    }
                  >
                    {tab === "split"
                      ? "Side-by-Side"
                      : tab === "new"
                        ? `New (${insights.drift?.new_count ?? 0})`
                        : `Resolved (${insights.drift?.resolved_count ?? 0})`}
                  </button>
                ))}
              </div>
            </div>

            <div
              className={
                driftView === "split" ? "mt-3 grid gap-3 md:grid-cols-2" : "mt-3 grid gap-3"
              }
            >
              {(driftView === "split" || driftView === "new") && (
                <div className="rounded-lg border border-red-900/50 bg-red-950/20 p-2.5">
                  <p className="text-xs font-semibold text-red-200">
                    New Regressions ({insights.drift.new_count})
                  </p>
                  {(insights.drift.new_findings?.length ?? 0) === 0 ? (
                    <p className="mt-1.5 text-xs text-shield-muted">
                      No new regressions since the previous scan.
                    </p>
                  ) : (
                    <ul className="mt-2 space-y-1.5">
                      {(insights.drift.new_findings ?? []).map((f, idx) => (
                        <li
                          key={`${f.rule_id}-${f.location ?? idx}`}
                          className="rounded border border-red-900/40 bg-shield-bg/70 px-2.5 py-1.5 text-xs"
                        >
                          <div className="flex items-center justify-between gap-2">
                            <span className="font-mono font-semibold text-red-200">
                              + {f.rule_id}
                            </span>
                            <span className="uppercase text-shield-muted">{f.severity}</span>
                          </div>
                          <p className="mt-0.5 text-shield-text">{f.title}</p>
                          {f.location && (
                            <p className="mt-0.5 font-mono text-shield-muted">
                              {shortenPath(f.location, 48)}
                            </p>
                          )}
                        </li>
                      ))}
                    </ul>
                  )}
                </div>
              )}

              {(driftView === "split" || driftView === "resolved") && (
                <div className="rounded-lg border border-green-900/50 bg-green-950/20 p-2.5">
                  <p className="text-xs font-semibold text-green-200">
                    Resolved Since Baseline ({insights.drift.resolved_count})
                  </p>
                  {(insights.drift.resolved_findings?.length ?? 0) === 0 ? (
                    <p className="mt-1.5 text-xs text-shield-muted">
                      No baseline findings closed yet.
                    </p>
                  ) : (
                    <ul className="mt-2 space-y-1.5">
                      {(insights.drift.resolved_findings ?? []).map((f, idx) => (
                        <li
                          key={`${f.rule_id}-${f.location ?? idx}`}
                          className="rounded border border-green-900/40 bg-shield-bg/70 px-2.5 py-1.5 text-xs"
                        >
                          <div className="flex items-center justify-between gap-2">
                            <span className="font-mono font-semibold text-green-200">
                              − {f.rule_id}
                            </span>
                            <span className="uppercase text-shield-muted">{f.severity}</span>
                          </div>
                          <p className="mt-0.5 text-shield-text">{f.title}</p>
                          {f.location && (
                            <p className="mt-0.5 font-mono text-shield-muted">
                              {shortenPath(f.location, 48)}
                            </p>
                          )}
                        </li>
                      ))}
                    </ul>
                  )}
                </div>
              )}
            </div>
          </div>
        )}

        {notice !== null && (
          <p className="mt-3 rounded-lg border border-shield-good bg-green-950/30 p-2.5 text-xs text-green-200">
            {notice}
          </p>
        )}
        {error !== null && (
          <p className="mt-3 rounded-lg border border-shield-bad bg-red-950/30 p-2.5 text-xs text-red-200">
            {error}
          </p>
        )}
      </div>

      {/* Copy-Paste Edge & DNS Remediation Generator */}
      {insights !== null && insights.fix_snippets.length > 0 && activeSnippet !== null && (
        <div className="card">
          <div className="flex flex-wrap items-start justify-between gap-3">
            <div>
              <h3 className="text-base font-semibold">Deploy-Ready Edge &amp; DNS Fixes</h3>
              <p className="mt-0.5 text-xs text-shield-muted">
                Generated directly from failing TLS, header, and DNS rules in this scan.
              </p>
            </div>
            <button
              type="button"
              className="btn-quiet text-xs"
              onClick={() => void copySnippet(activeSnippet.code)}
            >
              {copied ? "Copied!" : `Copy ${activeSnippet.platform} Config`}
            </button>
          </div>

          <div className="mt-3 flex flex-wrap gap-1.5">
            {insights.fix_snippets.map((snippet) => (
              <button
                key={snippet.id}
                type="button"
                onClick={() => setActiveSnippetId(snippet.id)}
                className={
                  snippet.id === activeSnippet.id
                    ? "rounded-lg bg-shield-accent px-3 py-1 text-xs font-semibold text-white"
                    : "rounded-lg border border-shield-line px-3 py-1 text-xs text-shield-muted hover:text-shield-text"
                }
              >
                {snippet.platform}
              </button>
            ))}
          </div>

          <p className="mt-3 text-xs font-medium text-shield-text">
            {activeSnippet.title} ·{" "}
            <span className="font-mono text-shield-muted">
              {activeSnippet.rules_addressed.join(", ")}
            </span>
          </p>
          <pre className="mt-2 max-h-64 overflow-auto rounded-lg border border-shield-line bg-shield-bg p-3 font-mono text-xs leading-relaxed text-shield-text">
            {activeSnippet.code}
          </pre>
        </div>
      )}

      {/* Agency-Only: Multi-Repo Portfolio + White-Label Branding Studio */}
      {mode === "agency" && (
        <div className="grid gap-4 lg:grid-cols-2">
          <div className="card space-y-3">
            <div className="flex items-start justify-between gap-2">
              <div>
                <h3 className="text-base font-semibold">Multi-Repo Client Portfolio</h3>
                <p className="mt-0.5 text-xs text-shield-muted">
                  Audit several client repositories in a single consolidated blueprint.
                </p>
              </div>
              <button
                type="button"
                className="btn-quiet text-xs"
                onClick={() => void addPortfolioRepo()}
                disabled={scanning}
              >
                + Add Repo
              </button>
            </div>

            {portfolioPaths.length === 0 ? (
              <p className="text-xs text-shield-muted">
                No extra portfolio repositories queued. Click &ldquo;+ Add Repo&rdquo; to batch-audit
                multiple projects together.
              </p>
            ) : (
              <>
                <ul className="space-y-1.5">
                  {portfolioPaths.map((p) => (
                    <li
                      key={p}
                      className="flex items-center justify-between gap-2 rounded-lg border border-shield-line bg-shield-bg px-2.5 py-1.5 text-xs"
                    >
                      <span className="truncate font-mono" title={p}>
                        {shortenPath(p, 44)}
                      </span>
                      <button
                        type="button"
                        className="text-shield-muted hover:text-red-300"
                        onClick={() => removePortfolioRepo(p)}
                      >
                        Remove
                      </button>
                    </li>
                  ))}
                </ul>
                <button
                  type="button"
                  className="btn-primary text-xs"
                  disabled={scanning}
                  onClick={() => onRunPortfolioScan(portfolioPaths)}
                >
                  {scanning ? "Auditing…" : `Audit Portfolio (${portfolioPaths.length} repos)`}
                </button>
              </>
            )}
          </div>

          <div className="card space-y-3">
            <div>
              <h3 className="text-base font-semibold">Agency White-Label Branding</h3>
              <p className="mt-0.5 text-xs text-shield-muted">
                Applied automatically to exported Blueprint &amp; Remediation Proof PDFs.
              </p>
            </div>
            <div className="grid gap-2 sm:grid-cols-2">
              <label className="block text-xs">
                <span className="text-shield-muted">Agency Name</span>
                <input
                  type="text"
                  value={brand.agency_name}
                  placeholder="sec-kit"
                  onChange={(e) => onChangeBrand({ ...brand, agency_name: e.target.value })}
                  className="mt-1 w-full rounded-lg border border-shield-line bg-shield-bg px-2.5 py-1.5 text-xs text-shield-text"
                />
              </label>
              <label className="block text-xs">
                <span className="text-shield-muted">Client Name</span>
                <input
                  type="text"
                  value={brand.client_name}
                  placeholder="Confidential"
                  onChange={(e) => onChangeBrand({ ...brand, client_name: e.target.value })}
                  className="mt-1 w-full rounded-lg border border-shield-line bg-shield-bg px-2.5 py-1.5 text-xs text-shield-text"
                />
              </label>
              <label className="block text-xs">
                <span className="text-shield-muted">Engagement ID</span>
                <input
                  type="text"
                  value={brand.engagement_id}
                  placeholder="ENG-2026-042"
                  onChange={(e) => onChangeBrand({ ...brand, engagement_id: e.target.value })}
                  className="mt-1 w-full rounded-lg border border-shield-line bg-shield-bg px-2.5 py-1.5 text-xs text-shield-text"
                />
              </label>
              <div className="grid grid-cols-2 gap-2">
                <label className="block text-xs">
                  <span className="text-shield-muted">Primary Hex</span>
                  <input
                    type="text"
                    value={brand.primary_color}
                    placeholder="#0F172A"
                    onChange={(e) => onChangeBrand({ ...brand, primary_color: e.target.value })}
                    className="mt-1 w-full rounded-lg border border-shield-line bg-shield-bg px-2 py-1.5 font-mono text-xs text-shield-text"
                  />
                </label>
                <label className="block text-xs">
                  <span className="text-shield-muted">Accent Hex</span>
                  <input
                    type="text"
                    value={brand.accent_color}
                    placeholder="#2563EB"
                    onChange={(e) => onChangeBrand({ ...brand, accent_color: e.target.value })}
                    className="mt-1 w-full rounded-lg border border-shield-line bg-shield-bg px-2 py-1.5 font-mono text-xs text-shield-text"
                  />
                </label>
              </div>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
