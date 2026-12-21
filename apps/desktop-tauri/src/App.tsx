import { useCallback, useState } from "react";
import type { BrandInput, Profile, ReportFormat, ScanReport } from "./ipc";
import { runScan, toUiError } from "./ipc";
import FamilyDashboard from "./views/FamilyDashboard";
import StarterWizard from "./views/StarterWizard";
import ProAgencyView from "./views/ProAgencyView";
import ReportModal from "./views/ReportModal";

type Tab = Profile;

const DEFAULT_BRAND: BrandInput = {
  agency_name: "",
  client_name: "",
  engagement_id: "",
  primary_color: "#0F172A",
  accent_color: "#2563EB",
};

export default function App() {
  const [tab, setTab] = useState<Tab>("family");
  const [report, setReport] = useState<ScanReport | null>(null);
  const [proofBaseline, setProofBaseline] = useState<ScanReport | null>(null);
  const [selectedBaselineId, setSelectedBaselineId] = useState<string | null>(null);
  const [projectPath, setProjectPath] = useState<string | null>(null);
  const [portfolioPaths, setPortfolioPaths] = useState<string[]>([]);
  const [scanHistory, setScanHistory] = useState(false);
  const [checkAdvisories, setCheckAdvisories] = useState(false);
  const [brand, setBrand] = useState<BrandInput>(DEFAULT_BRAND);
  const [domains, setDomains] = useState<string[]>([]);
  const [scanning, setScanning] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [exportFormat, setExportFormat] = useState<ReportFormat | null>(null);

  const scan = useCallback(
    async (
      requested?: Profile,
      repoPath?: string | null,
      domainList?: string[],
      portfolioOverride?: string[],
      hostOnly?: boolean,
    ) => {
      const profile: Profile = requested ?? tab;
      const target = repoPath === undefined ? projectPath : repoPath;
      const activeDomains =
        profile === "pro" || profile === "agency" ? (domainList ?? domains) : [];
      const activePortfolio =
        profile === "agency" ? (portfolioOverride ?? portfolioPaths) : [];
      const hasRepoTarget = target !== null || activePortfolio.length > 0;
      const useHistory =
        hostOnly !== true &&
        hasRepoTarget &&
        scanHistory &&
        (profile === "pro" || profile === "agency");
      const useAdvisories =
        hostOnly !== true && hasRepoTarget && checkAdvisories && profile !== "family";
      setScanning(true);
      setError(null);
      try {
        const result = await runScan({
          profile,
          domains: activeDomains,
          ...(target !== null ? { repoPath: target } : {}),
          ...(activePortfolio.length > 0 ? { repoPaths: activePortfolio } : {}),
          ...(hostOnly === true ? { hostOnly: true } : {}),
          ...(useHistory ? { historyDepth: 50 } : {}),
          ...(useAdvisories ? { checkAdvisories: true } : {}),
        });
        setReport(result);
        setProofBaseline(null);
      } catch (caught) {
        setError(toUiError(caught).message);
      } finally {
        setScanning(false);
      }
    },
    [tab, projectPath, domains, portfolioPaths, scanHistory, checkAdvisories],
  );

  const changeProject = useCallback(
    (path: string | null) => {
      setProjectPath(path);
      setSelectedBaselineId(null);
      setReport(null);
      const targetProfile: Profile = tab === "family" ? "starter" : tab;
      void scan(targetProfile, path);
    },
    [scan, tab],
  );

  const handleReportUpdated = useCallback((next: ScanReport, baseline?: ScanReport | null) => {
    setReport(next);
    if (baseline !== undefined) {
      setProofBaseline(baseline);
    }
  }, []);

  const selectTab = useCallback(
    (next: Tab) => {
      setTab(next);
      setSelectedBaselineId(null);
      if (report === null || report.profile !== next) {
        void scan(next);
      }
    },
    [report, scan],
  );

  const tabClass = (value: Tab): string =>
    value === tab
      ? "rounded-lg bg-shield-accent px-3.5 py-2 text-sm font-semibold text-white"
      : "rounded-lg px-3.5 py-2 text-sm font-semibold text-shield-muted hover:text-shield-text";

  return (
    <div className="mx-auto flex h-full max-w-5xl flex-col gap-6 p-6">
      <header className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <p className="text-xs font-semibold uppercase tracking-widest text-shield-accent">
            Sec-Kit
          </p>
          <h1 className="text-2xl font-bold">Security Shield</h1>
        </div>
        <nav
          aria-label="Sections"
          className="flex flex-wrap gap-1 rounded-xl border border-shield-line p-1"
        >
          <button type="button" className={tabClass("family")} onClick={() => selectTab("family")}>
            Family Shield
          </button>
          <button
            type="button"
            className={tabClass("starter")}
            onClick={() => selectTab("starter")}
          >
            AI Starter Kit
          </button>
          <button type="button" className={tabClass("pro")} onClick={() => selectTab("pro")}>
            Pro Kit
          </button>
          <button type="button" className={tabClass("agency")} onClick={() => selectTab("agency")}>
            Agency Audit
          </button>
        </nav>
      </header>

      <main className="flex-1 overflow-y-auto pb-8">
        {tab === "family" && (
          <FamilyDashboard
            report={report}
            scanning={scanning}
            error={error}
            onScan={() => void scan("family")}
            onExport={() => setExportFormat("pdf")}
          />
        )}
        {tab === "starter" && (
          <StarterWizard
            report={report}
            projectPath={projectPath}
            scanning={scanning}
            onSelectProject={changeProject}
            onReportUpdated={handleReportUpdated}
            error={error}
          />
        )}
        {(tab === "pro" || tab === "agency") && (
          <ProAgencyView
            mode={tab}
            report={report}
            projectPath={projectPath}
            portfolioPaths={portfolioPaths}
            brand={brand}
            domains={domains}
            scanning={scanning}
            error={error}
            scanHistory={scanHistory}
            checkAdvisories={checkAdvisories}
            selectedBaselineId={selectedBaselineId}
            onChangeScanHistory={setScanHistory}
            onChangeCheckAdvisories={setCheckAdvisories}
            onSelectBaselineId={setSelectedBaselineId}
            onSelectProject={changeProject}
            onReportUpdated={handleReportUpdated}
            onChangePortfolio={setPortfolioPaths}
            onChangeBrand={setBrand}
            onChangeDomains={setDomains}
            onRunScan={(override, portfolio) => void scan(tab, undefined, override, portfolio)}
            onRecheckHost={() => void scan(tab, undefined, undefined, undefined, true)}
            onExport={() => setExportFormat("pdf")}
            onExportProof={() => setExportFormat("proof-pdf")}
          />
        )}
      </main>

      <footer className="border-t border-shield-line pt-3 text-xs text-shield-muted">
        Read-only by default. This app never connects to the internet from the window, never reads
        arbitrary files, and keeps a rollback snapshot for every change.
      </footer>

      {exportFormat !== null && report !== null && (
        <ReportModal
          report={report}
          initialFormat={exportFormat}
          {...(proofBaseline !== null ? { baselineReport: proofBaseline } : {})}
          {...(selectedBaselineId !== null ? { baselineId: selectedBaselineId } : {})}
          {...(tab === "agency" ? { brand } : {})}
          onClose={() => setExportFormat(null)}
        />
      )}
    </div>
  );
}
