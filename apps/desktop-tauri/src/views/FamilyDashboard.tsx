import type { Finding, ScanReport, Severity } from "../ipc";

/** Tier 0 — Family Shield. Zero jargon, strictly read-only. */

export type Posture = "unchecked" | "protected" | "attention" | "action";

export interface ShieldCard {
  id: string;
  label: string;
  detail: string;
  ruleIds: string[];
}

/** The seven plain-English checks from Spec 05 §4.1. */
export const SHIELD_CARDS: ShieldCard[] = [
  {
    id: "encryption",
    label: "Disk Encryption",
    detail: "Your files are locked if the device is lost or stolen.",
    ruleIds: ["OS-001"],
  },
  {
    id: "firewall",
    label: "Firewall Protection",
    detail: "Other devices on the network cannot reach in.",
    ruleIds: ["OS-002"],
  },
  {
    id: "updates",
    label: "System & Browser Updates",
    detail: "Security fixes install on their own.",
    ruleIds: ["OS-005", "OS-009", "OS-011"],
  },
  {
    id: "startup",
    label: "Startup & ClickFix Check",
    detail: "Nothing unfamiliar launches when you turn the computer on.",
    ruleIds: ["PERSIST-001", "PERSIST-004"],
  },
  {
    id: "extensions",
    label: "Browser Extensions",
    detail: "No add-on can read everything you type or browse.",
    ruleIds: ["PERSIST-003"],
  },
  {
    id: "remote",
    label: "Remote Access Tools",
    detail: "Nobody can take control of the screen without you knowing.",
    ruleIds: ["PERSIST-002"],
  },
  {
    id: "dns",
    label: "Encrypted DNS & Hosts File",
    detail: "Your browsing lookups are private and not redirected.",
    ruleIds: ["OS-008", "PERSIST-004"],
  },
];

/** Explicit switch avoids indexed-access undefined under `noUncheckedIndexedAccess`. */
function rank(severity: Severity): number {
  switch (severity) {
    case "info":
      return 0;
    case "low":
      return 1;
    case "medium":
      return 2;
    case "high":
      return 3;
    case "critical":
      return 4;
  }
}

const RANK_HIGH = 3;
const RANK_MEDIUM = 2;

export function worstSeverity(findings: Finding[], ruleIds: string[]): Severity | null {
  let worst: Severity | null = null;
  for (const finding of findings) {
    if (!ruleIds.includes(finding.rule_id)) continue;
    if (worst === null || rank(finding.severity) > rank(worst)) {
      worst = finding.severity;
    }
  }
  return worst;
}

export function postureFor(report: ScanReport | null): Posture {
  // Never show green before a scan has actually run.
  if (!report) return "unchecked";
  let worst = 0;
  for (const finding of report.findings) {
    worst = Math.max(worst, rank(finding.severity));
  }
  if (worst >= RANK_HIGH) return "action";
  if (worst >= RANK_MEDIUM) return "attention";
  return "protected";
}

const POSTURE_COPY: Record<Posture, { title: string; body: string; ring: string; dot: string }> = {
  unchecked: {
    title: "Ready to check",
    body: "This computer has not been checked yet. Run a check to see how it is doing.",
    ring: "border-shield-line",
    dot: "bg-shield-muted",
  },
  protected: {
    title: "Protected",
    body: "Everything we checked looks healthy. No action needed today.",
    ring: "border-shield-good",
    dot: "bg-shield-good",
  },
  attention: {
    title: "Attention Needed",
    body: "A few settings could be stronger. These are quick, safe fixes.",
    ring: "border-shield-warn",
    dot: "bg-shield-warn",
  },
  action: {
    title: "Action Required",
    body: "Something important needs fixing. Follow the steps below.",
    ring: "border-shield-bad",
    dot: "bg-shield-bad",
  },
};

type Tone = "unknown" | "good" | "warn" | "bad";

const CARD_TONE: Record<Tone, string> = {
  unknown: "border-shield-line",
  good: "border-shield-good",
  warn: "border-shield-warn",
  bad: "border-shield-bad",
};

const CARD_BADGE: Record<Tone, string> = {
  unknown: "bg-shield-line text-shield-muted",
  good: "bg-green-900 text-green-200",
  warn: "bg-yellow-900 text-yellow-100",
  bad: "bg-red-900 text-red-100",
};

const CARD_TEXT: Record<Tone, string> = {
  unknown: "Not checked yet",
  good: "Looks good",
  warn: "Worth a look",
  bad: "Needs fixing",
};

function toneFor(severity: Severity | null, scanned: boolean): Tone {
  if (!scanned) return "unknown";
  if (severity === null) return "good";
  if (rank(severity) >= RANK_HIGH) return "bad";
  if (rank(severity) >= RANK_MEDIUM) return "warn";
  return "good";
}

interface Props {
  report: ScanReport | null;
  scanning: boolean;
  error: string | null;
  onScan: () => void;
  onExport: () => void;
}

export default function FamilyDashboard({
  report,
  scanning,
  error,
  onScan,
  onExport,
}: Props) {
  const posture = postureFor(report);
  const copy = POSTURE_COPY[posture];
  const findings = report?.findings ?? [];
  const scanned = report !== null;

  return (
    <section className="space-y-6">
      <div className={`card border-l-4 ${copy.ring}`}>
        <div className="flex items-start gap-4">
          <span className={`mt-2 h-3 w-3 shrink-0 rounded-full ${copy.dot}`} aria-hidden="true" />
          <div className="space-y-1">
            <h2 className="text-xl font-bold">{copy.title}</h2>
            <p className="text-sm text-shield-muted">{copy.body}</p>
          </div>
        </div>
        <div className="mt-5 flex flex-wrap gap-3">
          <button type="button" className="btn-primary" onClick={onScan} disabled={scanning}>
            {scanning ? "Checking…" : "Check this computer"}
          </button>
          <button
            type="button"
            className="btn-quiet"
            onClick={onExport}
            disabled={report === null}
          >
            Export Safe Report
          </button>
        </div>
        {error !== null && (
          <p className="mt-4 rounded-lg border border-shield-bad bg-red-950/40 p-3 text-sm text-red-200">
            {error}
          </p>
        )}
      </div>

      <div className="grid gap-4 sm:grid-cols-2">
        {SHIELD_CARDS.map((card) => {
          const tone = toneFor(worstSeverity(findings, card.ruleIds), scanned);
          const related = findings.filter((finding) => card.ruleIds.includes(finding.rule_id));
          return (
            <article key={card.id} className={`card border-l-4 ${CARD_TONE[tone]}`}>
              <div className="flex items-start justify-between gap-3">
                <h3 className="text-base font-semibold">{card.label}</h3>
                <span className={`badge ${CARD_BADGE[tone]}`}>{CARD_TEXT[tone]}</span>
              </div>
              <p className="mt-2 text-sm text-shield-muted">{card.detail}</p>
              {related.length > 0 && (
                <ul className="mt-3 space-y-2">
                  {related.slice(0, 3).map((finding) => (
                    <li key={`${finding.rule_id}-${finding.location ?? "x"}`} className="text-sm">
                      <span className="font-medium">{finding.title}</span>
                      {finding.plain_summary !== "" && (
                        <span className="block text-shield-muted">{finding.plain_summary}</span>
                      )}
                      {finding.remediation !== "" && (
                        <span className="block text-shield-muted">
                          <span className="font-medium text-shield-text">What to do: </span>
                          {finding.remediation}
                        </span>
                      )}
                    </li>
                  ))}
                </ul>
              )}
            </article>
          );
        })}
      </div>

      {report !== null && (
        <p className="text-xs text-shield-muted">
          Checked {report.checks_run} items on {report.target}. Everything shown here has been
          scrubbed of passwords, tokens, and personal file names.
        </p>
      )}
    </section>
  );
}
