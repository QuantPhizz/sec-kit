import type { Finding, OsGuide, ScanReport } from "../ipc";
import OsGuideSteps from "./OsGuide";
import { domainLabel, isFrameworkTag, severityBadgeClass } from "./proHelpers";

interface Props {
  report: ScanReport | null;
  projectPath: string | null;
  findings: Finding[];
  filteredFindings: Finding[];
  guideByRule: Map<string, OsGuide>;
  busy: boolean;
  scanning: boolean;
  onRecheckHost: () => void;
  onOpenWaiver: (finding: Finding) => void;
}

export default function FindingsInspector({
  report,
  projectPath,
  findings,
  filteredFindings,
  guideByRule,
  busy,
  scanning,
  onRecheckHost,
  onOpenWaiver,
}: Props) {
  return (
    <>
      {/* Findings Inspector */}
      <div className="card">
        <div className="flex items-center justify-between gap-2">
          <div>
            <h3 className="text-base font-semibold">
              Findings Inspector ({filteredFindings.length}
              {filteredFindings.length !== findings.length ? ` of ${findings.length}` : ""})
            </h3>
            {projectPath === null && (
              <p className="mt-1 text-xs text-shield-muted">
                Select a project folder above to record expiring{" "}
                <span className="font-mono">.sec-kit.toml</span> waivers.
              </p>
            )}
          </div>
          <button
            type="button"
            className="btn-quiet text-xs"
            onClick={onRecheckHost}
            disabled={busy || scanning}
            title="Re-read only this machine's settings — no repository walk, no domain probes"
          >
            Re-check this machine
          </button>
        </div>

        {filteredFindings.length === 0 ? (
          <p className="mt-2 text-sm text-shield-muted">
            {report === null
              ? "Run an audit to populate findings."
              : "No findings match the selected domain and severity filters."}
          </p>
        ) : (
          <ul className="mt-3 space-y-3">
            {filteredFindings.map((finding, index) => {
              const tags = finding.compliance_tags.filter(isFrameworkTag);
              return (
                <li
                  key={`${finding.rule_id}-${finding.location ?? index}`}
                  className="rounded-lg border border-shield-line p-3.5"
                >
                  <div className="flex flex-wrap items-start justify-between gap-2">
                    <div className="flex flex-wrap items-center gap-2">
                      <span className={`badge ${severityBadgeClass(finding.severity)}`}>
                        {finding.severity}
                      </span>
                      <span className="font-mono text-xs font-semibold text-shield-text">
                        {finding.rule_id}
                      </span>
                      <span className="text-sm font-semibold">{finding.title}</span>
                    </div>
                    <div className="flex items-center gap-2">
                      <span className="rounded bg-shield-bg px-2 py-0.5 text-xs text-shield-muted">
                        {domainLabel(finding.domain)}
                      </span>
                      {projectPath !== null && finding.rule_id !== "POLICY-001" && (
                        <button
                          type="button"
                          className="rounded border border-shield-line px-2 py-0.5 text-xs font-semibold text-shield-muted hover:bg-shield-line hover:text-shield-text disabled:opacity-50"
                          title="Record an expiring risk exception in .sec-kit.toml without changing code"
                          disabled={busy}
                          onClick={() => onOpenWaiver(finding)}
                        >
                          Waive (No Fix)
                        </button>
                      )}
                    </div>
                  </div>

                  {finding.plain_summary !== "" && (
                    <p className="mt-2 text-sm text-shield-muted">{finding.plain_summary}</p>
                  )}
                  {finding.blast_radius !== undefined && finding.blast_radius !== "" && (
                    <p className="mt-1 text-xs italic text-shield-muted">
                      If ignored: {finding.blast_radius}
                    </p>
                  )}
                  {guideByRule.get(finding.rule_id) !== undefined && (
                    <OsGuideSteps guide={guideByRule.get(finding.rule_id)!} />
                  )}
                  {finding.technical_detail !== "" && (
                    <p className="mt-1.5 font-mono text-xs text-shield-muted">
                      {finding.technical_detail}
                    </p>
                  )}
                  {finding.location !== null && finding.location !== "" && (
                    <p className="mt-1 font-mono text-xs text-shield-muted">
                      Location: {finding.location}
                    </p>
                  )}
                  {finding.remediation !== "" && (
                    <p className="mt-2 text-sm text-shield-muted">
                      <span className="font-medium text-shield-text">What to do: </span>
                      {finding.remediation}
                    </p>
                  )}
                  {tags.length > 0 && (
                    <div className="mt-2 flex flex-wrap gap-1.5">
                      {tags.map((tag) => (
                        <span
                          key={tag}
                          className="rounded border border-shield-line bg-shield-bg px-2 py-0.5 font-mono text-xs text-shield-muted"
                        >
                          {tag}
                        </span>
                      ))}
                    </div>
                  )}
                </li>
              );
            })}
          </ul>
        )}
      </div>

      {report !== null && (report.waived?.length ?? 0) > 0 && (
        <div className="card">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div>
              <h3 className="text-base font-semibold">
                Waived / Risk-Accepted Findings ({report.waived?.length ?? 0})
              </h3>
              <p className="mt-0.5 text-xs text-shield-muted">
                Active unexpired waivers loaded from{" "}
                <span className="font-mono">.sec-kit.toml</span>. Expired waivers automatically
                re-activate and raise <span className="font-mono">POLICY-001</span>.
              </p>
            </div>
          </div>
          <ul className="mt-3 space-y-2">
            {(report.waived ?? []).map((item, idx) => (
              <li
                key={`${item.finding.rule_id}-${idx}`}
                className="rounded-lg border border-shield-line bg-shield-bg p-3 text-xs"
              >
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div className="flex items-center gap-2">
                    <span className="rounded bg-shield-line/50 px-2 py-0.5 font-mono font-semibold text-shield-text">
                      WAIVED
                    </span>
                    <span className="font-mono font-semibold text-shield-text">
                      {item.finding.rule_id}
                    </span>
                    <span className="text-shield-text">{item.finding.title}</span>
                  </div>
                  <span className="font-mono text-shield-muted">
                    owner: {item.owner} · expires: {item.expires_on}
                  </span>
                </div>
                <p className="mt-1.5 text-shield-muted">Reason: {item.reason}</p>
              </li>
            ))}
          </ul>
        </div>
      )}
    </>
  );
}
