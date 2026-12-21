import { useState } from "react";
import { save } from "@tauri-apps/plugin-dialog";
import type { BrandInput, ReportFormat, ScanReport } from "../ipc";
import { exportReport, toUiError } from "../ipc";

/** One-click scrubbed "Export Safe Report" / White-Labeled Blueprint / Remediation Proof PDF. */

interface Props {
  report: ScanReport;
  initialFormat?: ReportFormat;
  baselineReport?: ScanReport | null;
  baselineId?: string | null;
  brand?: BrandInput;
  onClose: () => void;
}

export default function ReportModal({
  report,
  initialFormat = "pdf",
  baselineReport,
  baselineId,
  brand,
  onClose,
}: Props) {
  const [format, setFormat] = useState<ReportFormat>(initialFormat);
  const [busy, setBusy] = useState(false);
  const [message, setMessage] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  const allowAdvanced = report.profile === "pro" || report.profile === "agency";

  async function exportNow(): Promise<void> {
    setBusy(true);
    setError(null);
    setMessage(null);
    try {
      const defaultName =
        format === "proof-pdf"
          ? "sec-kit-remediation-proof.pdf"
          : format === "pdf"
            ? "sec-kit-report.pdf"
            : format === "html"
              ? "sec-kit-report.html"
              : format === "ci-workflow"
                ? "sec-kit.yml"
                : "sec-kit-report.json";
      const filter =
        format === "pdf" || format === "proof-pdf"
          ? { name: "PDF document", extensions: ["pdf"] }
          : format === "html"
            ? { name: "HTML report", extensions: ["html"] }
            : format === "ci-workflow"
              ? { name: "YAML workflow", extensions: ["yml", "yaml"] }
              : { name: "JSON report", extensions: ["json"] };

      const destination = await save({
        title: "Save Safe Report",
        defaultPath: defaultName,
        filters: [filter],
      });
      if (destination === null) {
        setBusy(false);
        return;
      }
      const result = await exportReport({
        report,
        format,
        destPath: destination,
        ...(brand !== undefined ? { brand } : {}),
        ...(baselineReport !== null && baselineReport !== undefined ? { baselineReport } : {}),
        ...(baselineId !== null && baselineId !== undefined && baselineId !== ""
          ? { baselineId }
          : {}),
      });
      setMessage(`Saved ${result.path} (${Math.max(1, Math.round(result.bytes / 1024))} KB).`);
    } catch (caught) {
      setError(toUiError(caught).message);
    } finally {
      setBusy(false);
    }
  }

  const total = report.findings.length;

  return (
    <div className="fixed inset-0 flex items-center justify-center bg-black/70 p-6">
      <div
        role="dialog"
        aria-modal="true"
        aria-labelledby="export-title"
        className="w-full max-w-lg rounded-2xl border border-shield-line bg-shield-panel p-6"
      >
        <h2 id="export-title" className="text-lg font-bold">
          {format === "proof-pdf" ? "Export Before → After Proof PDF" : "Export a Safe Report"}
        </h2>
        <p className="mt-2 text-sm text-shield-muted">
          This file is safe to text or email. Passwords, API keys, tokens, and personal file names
          are removed before it is written.
        </p>

        <dl className="mt-4 grid grid-cols-2 gap-2 text-sm">
          <dt className="text-shield-muted">Findings</dt>
          <dd className="text-right font-semibold">{total}</dd>
          <dt className="text-shield-muted">Checks run</dt>
          <dd className="text-right font-semibold">{report.checks_run}</dd>
          <dt className="text-shield-muted">Target</dt>
          <dd className="truncate text-right font-mono text-xs">{report.target}</dd>
        </dl>

        <fieldset className="mt-5">
          <legend className="text-sm font-semibold">Format</legend>
          <div className="mt-2 flex flex-wrap gap-3">
            <label className="flex items-center gap-2 text-sm">
              <input
                type="radio"
                name="format"
                className="h-4 w-4 accent-blue-600"
                checked={format === "pdf"}
                onChange={() => setFormat("pdf")}
              />
              PDF Blueprint
            </label>
            <label className="flex items-center gap-2 text-sm">
              <input
                type="radio"
                name="format"
                className="h-4 w-4 accent-blue-600"
                checked={format === "html"}
                onChange={() => setFormat("html")}
              />
              Interactive HTML
            </label>
            {allowAdvanced && (
              <label className="flex items-center gap-2 text-sm">
                <input
                  type="radio"
                  name="format"
                  className="h-4 w-4 accent-blue-600"
                  checked={format === "proof-pdf"}
                  onChange={() => setFormat("proof-pdf")}
                />
                Before → After Proof PDF
              </label>
            )}
            <label className="flex items-center gap-2 text-sm">
              <input
                type="radio"
                name="format"
                className="h-4 w-4 accent-blue-600"
                checked={format === "json"}
                onChange={() => setFormat("json")}
              />
              JSON for support
            </label>
          </div>
        </fieldset>

        {message !== null && (
          <p className="mt-4 rounded-lg border border-shield-good bg-green-950/40 p-3 text-sm text-green-200">
            {message}
          </p>
        )}
        {error !== null && (
          <p className="mt-4 rounded-lg border border-shield-bad bg-red-950/40 p-3 text-sm text-red-200">
            {error}
          </p>
        )}

        <div className="mt-6 flex justify-end gap-3">
          <button type="button" className="btn-quiet" onClick={onClose} disabled={busy}>
            Close
          </button>
          <button type="button" className="btn-primary" onClick={exportNow} disabled={busy}>
            {busy ? "Saving…" : "Choose location & save"}
          </button>
        </div>
      </div>
    </div>
  );
}
