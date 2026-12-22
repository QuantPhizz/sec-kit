import type { Finding } from "../ipc";
import type { CrosswalkFramework } from "./proHelpers";

interface Props {
  projectPath: string | null;
  finopsFindings: Finding[];
  crosswalkGroups: Record<CrosswalkFramework, Set<string>>;
}

export default function AgencyPanels({
  projectPath,
  finopsFindings,
  crosswalkGroups,
}: Props) {
  return (
<div className="grid gap-4 md:grid-cols-2">
          <div className="card">
            <div className="flex items-center justify-between gap-2">
              <h3 className="text-base font-semibold">FinOps Cost-Leak Monitor</h3>
              <span
                className={`badge ${
                  finopsFindings.length === 0
                    ? "bg-green-900 text-green-200"
                    : "bg-orange-900 text-orange-100"
                }`}
              >
                {finopsFindings.length === 0 ? "No leaks" : `${finopsFindings.length} alert(s)`}
              </span>
            </div>
            {finopsFindings.length === 0 ? (
              <p className="mt-2 text-sm text-shield-muted">
                {projectPath === null
                  ? "Select a project folder above to scan for unbounded cron loops, uncached frontier LLM calls, and runaway cloud spend (FINOPS-001 to FINOPS-004)."
                  : "No Cloud or LLM FinOps cost-leak patterns detected in the selected project."}
              </p>
            ) : (
              <ul className="mt-3 space-y-2">
                {finopsFindings.map((finding) => (
                  <li
                    key={`${finding.rule_id}-${finding.location ?? "finops"}`}
                    className="rounded-lg border border-shield-line p-2.5 text-xs"
                  >
                    <div className="flex items-center justify-between gap-2">
                      <span className="font-semibold text-shield-text">{finding.title}</span>
                      <span className="font-mono text-orange-200">{finding.rule_id}</span>
                    </div>
                    <p className="mt-1 text-shield-muted">{finding.plain_summary}</p>
                  </li>
                ))}
              </ul>
            )}
          </div>

          <div className="card">
            <h3 className="text-base font-semibold">Compliance Crosswalk</h3>
            <p className="mt-1 text-xs text-shield-muted">
              Live control mapping for OWASP Agentic Top 10, NIST PQC, SOC 2 CC6/CC7, and FinOps.
            </p>
            <dl className="mt-3 space-y-2 text-xs">
              {(["OWASP Agentic", "NIST PQC", "SOC 2", "FinOps"] as const).map((framework) => {
                const items = Array.from(crosswalkGroups[framework]);
                return (
                  <div
                    key={framework}
                    className="rounded-lg border border-shield-line bg-shield-bg p-2.5"
                  >
                    <dt className="flex items-center justify-between font-semibold text-shield-text">
                      <span>{framework}</span>
                      <span className="text-shield-muted">{items.length} mapped</span>
                    </dt>
                    <dd className="mt-1 font-mono text-shield-muted">
                      {items.length === 0 ? "No triggered controls" : items.join(" · ")}
                    </dd>
                  </div>
                );
              })}
            </dl>
          </div>
        </div>
  );
}
