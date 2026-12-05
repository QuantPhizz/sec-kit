import { useCallback, useState } from "react";
import type { Profile, ScanReport } from "./ipc";
import { runScan, toUiError } from "./ipc";
import FamilyDashboard from "./views/FamilyDashboard";
import StarterWizard from "./views/StarterWizard";
import ReportModal from "./views/ReportModal";

type Tab = "family" | "starter";

export default function App() {
  const [tab, setTab] = useState<Tab>("family");
  const [report, setReport] = useState<ScanReport | null>(null);
  const [projectPath, setProjectPath] = useState<string | null>(null);
  const [scanning, setScanning] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [exporting, setExporting] = useState(false);

  const scan = useCallback(
    async (requested?: Profile, repoPath?: string | null) => {
      const profile: Profile = requested ?? (tab === "family" ? "family" : "starter");
      const target = repoPath === undefined ? projectPath : repoPath;
      setScanning(true);
      setError(null);
      try {
        const result = await runScan({
          profile,
          domains: [],
          ...(target !== null ? { repoPath: target } : {}),
        });
        setReport(result);
      } catch (caught) {
        setError(toUiError(caught).message);
      } finally {
        setScanning(false);
      }
    },
    [tab, projectPath],
  );

  /**
   * Selecting or clearing a folder re-runs the starter scan against the new
   * target and drops any stale report so diffs cannot be previewed against a
   * folder the user is no longer looking at.
   */
  const changeProject = useCallback(
    (path: string | null) => {
      setProjectPath(path);
      setReport(null);
      void scan("starter", path);
    },
    [scan],
  );

  /**
   * Each tab needs a report for its own profile: the Starter tab audits home
   * directory AI configs that a Family scan never reads. Switching tabs
   * therefore triggers a scan when the current report does not match.
   */
  const selectTab = useCallback(
    (next: Tab) => {
      setTab(next);
      const wanted: Profile = next === "family" ? "family" : "starter";
      if (report === null || report.profile !== wanted) {
        void scan(wanted);
      }
    },
    [report, scan],
  );

  const tabClass = (value: Tab): string =>
    value === tab
      ? "rounded-lg bg-shield-accent px-4 py-2 text-sm font-semibold text-white"
      : "rounded-lg px-4 py-2 text-sm font-semibold text-shield-muted hover:text-shield-text";

  return (
    <div className="mx-auto flex h-full max-w-5xl flex-col gap-6 p-6">
      <header className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <p className="text-xs font-semibold uppercase tracking-widest text-shield-accent">
            Sec-Kit
          </p>
          <h1 className="text-2xl font-bold">Security Shield</h1>
        </div>
        <nav aria-label="Sections" className="flex gap-1 rounded-xl border border-shield-line p-1">
          <button type="button" className={tabClass("family")} onClick={() => selectTab("family")}>
            Family Shield
          </button>
          <button type="button" className={tabClass("starter")} onClick={() => selectTab("starter")}>
            AI Starter Kit
          </button>
        </nav>
      </header>

      <main className="flex-1 overflow-y-auto pb-8">
        {tab === "family" ? (
          <FamilyDashboard
            report={report}
            scanning={scanning}
            error={error}
            onScan={() => void scan()}
            onExport={() => setExporting(true)}
          />
        ) : (
          <StarterWizard
            report={report}
            projectPath={projectPath}
            scanning={scanning}
            onSelectProject={changeProject}
            error={error}
          />
        )}
      </main>

      <footer className="border-t border-shield-line pt-3 text-xs text-shield-muted">
        Read-only by default. This app never connects to the internet from the window, never reads
        arbitrary files, and keeps a rollback snapshot for every change.
      </footer>

      {exporting && report !== null && (
        <ReportModal report={report} onClose={() => setExporting(false)} />
      )}
    </div>
  );
}
