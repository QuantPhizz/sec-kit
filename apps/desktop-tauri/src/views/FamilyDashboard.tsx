import { useEffect, useState } from "react";
import type {
  Finding,
  GuardStatus,
  ScanReport,
  Severity,
  SystemSettingTarget,
  UpdateCheckResult,
} from "../ipc";
import { manageGuard, openSystemSetting, toUiError } from "../ipc";

/** Tier 0 — Family Shield. Plain English, read-only, with guided OS settings deep-links. */

export type Posture = "unchecked" | "protected" | "attention" | "action";

export interface ShieldCard {
  id: string;
  label: string;
  detail: string;
  ruleIds: string[];
  settingTarget?: SystemSettingTarget;
  settingLabel?: string;
  alwaysShowSetting?: boolean;
  /** Shown under the settings button when the linked pane cannot clear the finding. */
  settingCaveat?: string;
}

/** The eight plain-English Family Shield checks (Spec 05 §4.1 + Spec 06 §2.1). */
export const SHIELD_CARDS: ShieldCard[] = [
  {
    id: "encryption",
    label: "Disk Encryption",
    detail: "Checks whether the startup disk is encrypted, so files are unreadable if the device is lost or stolen.",
    ruleIds: ["OS-001"],
    settingTarget: "disk-encryption",
    settingLabel: "Open Encryption Settings",
  },
  {
    id: "firewall",
    label: "Firewall Protection",
    detail: "Checks whether the firewall is on, so other devices on the network cannot reach in.",
    ruleIds: ["OS-002"],
    settingTarget: "firewall",
    settingLabel: "Open Firewall Settings",
  },
  {
    id: "privacy",
    label: "Camera, Mic & Screen Privacy",
    detail: "Checks which apps can use your webcam, microphone, or record your screen.",
    ruleIds: ["PRIV-001", "PRIV-002", "PRIV-003", "PRIV-004", "OS-007"],
    settingTarget: "privacy-camera",
    settingLabel: "Review Privacy Settings",
    alwaysShowSetting: true,
  },
  {
    id: "updates",
    label: "System & Browser Updates",
    detail: "Checks whether security updates install automatically and whether the system is current.",
    ruleIds: ["OS-005", "OS-009", "OS-011"],
    settingTarget: "system-updates",
    settingLabel: "Open Update Settings",
  },
  {
    id: "startup",
    label: "Startup & ClickFix Check",
    detail: "Checks what starts automatically at boot, and whether each item is signed by a publisher macOS can verify.",
    ruleIds: ["PERSIST-001"],
  },
  {
    id: "extensions",
    label: "Browser Extensions & Bridges",
    detail: "Checks browser add-ons and native helpers for access that lets them read what you type or act outside the browser.",
    ruleIds: ["PERSIST-003", "EXT-001", "EXT-002"],
  },
  {
    id: "remote",
    label: "Remote Access Tools",
    detail: "Checks for software that can take control of the screen or run unattended, and whether it starts on its own.",
    ruleIds: ["PERSIST-002"],
    settingTarget: "screen-sharing",
    settingLabel: "Open Sharing Settings",
    settingCaveat:
      "Sharing settings only control Apple's own Screen Sharing service. An installed remote-access app (GoToMeeting, TeamViewer, AnyDesk, and similar) has to be removed with its own uninstaller.", 
  },
  {
    id: "dns",
    label: "Encrypted DNS & Hosts File",
    detail: "Checks whether DNS lookups are encrypted and whether the hosts file has been altered.",
    ruleIds: ["OS-008", "PERSIST-004"],
    settingTarget: "network-dns",
    settingLabel: "Open Network Settings",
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

function privacyTargetFor(related: Finding[]): SystemSettingTarget {
  if (related.some((f) => f.rule_id === "PRIV-002")) return "privacy-screen-recording";
  if (related.some((f) => f.rule_id === "PRIV-004")) return "privacy-accessibility";
  if (related.some((f) => f.rule_id === "PRIV-001")) return "privacy-camera";
  if (related.some((f) => f.rule_id === "PRIV-003")) return "privacy-microphone";
  if (related.some((f) => f.rule_id === "OS-007")) return "screen-sharing";
  return "privacy-camera";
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
    body: "A few settings could be stronger. Use the guided settings buttons below, then re-check.",
    ring: "border-shield-warn",
    dot: "bg-shield-warn",
  },
  action: {
    title: "Action Required",
    body: "Something important needs fixing. Open the matching setting below, adjust it, and re-check.",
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
  const [guideHint, setGuideHint] = useState<string | null>(null);
  const [guideError, setGuideError] = useState<string | null>(null);
  const [guard, setGuard] = useState<GuardStatus | null>(null);
  const [updateInfo, setUpdateInfo] = useState<UpdateCheckResult | null>(null);
  const [guardBusy, setGuardBusy] = useState(false);
  // Count completed scans. A card still failing after a re-check needs an
  // explanation, otherwise the unchanged colour reads as the app being broken.
  const [scanCount, setScanCount] = useState(0);
  useEffect(() => {
    if (report !== null) {
      setScanCount((count) => count + 1);
    }
  }, [report]);

  useEffect(() => {
    void (async () => {
      try {
        const res = await manageGuard("status");
        setGuard(res.guard);
      } catch {
        // Non-fatal
      }
    })();
  }, []);

  async function toggleWeeklyGuard(): Promise<void> {
    setGuardBusy(true);
    setGuideError(null);
    try {
      const action = guard?.enabled ? "disable" : "enable-weekly";
      const res = await manageGuard(action);
      setGuard(res.guard);
    } catch (caught) {
      setGuideError(toUiError(caught).message);
    } finally {
      setGuardBusy(false);
    }
  }

  async function runUpdateCheck(): Promise<void> {
    setGuardBusy(true);
    setGuideError(null);
    try {
      const res = await manageGuard("check-update");
      setGuard(res.guard);
      setUpdateInfo(res.update);
    } catch (caught) {
      setGuideError(toUiError(caught).message);
    } finally {
      setGuardBusy(false);
    }
  }

  const posture = postureFor(report);
  const copy = POSTURE_COPY[posture];
  const findings = report?.findings ?? [];
  const scanned = report !== null;

  async function launchSetting(target: SystemSettingTarget): Promise<void> {
    setGuideError(null);
    try {
      const res = await openSystemSetting(target);
      if (res.launched) {
        setGuideHint(`Opened ${res.hint}. Once updated, click "Re-check now" to confirm.`);
      } else {
        setGuideHint(`Open ${res.hint} manually, then click "Re-check now" to confirm.`);
      }
    } catch (caught) {
      setGuideError(toUiError(caught).message);
    }
  }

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
            {scanning ? "Checking…" : scanned ? "Re-check now" : "Check this computer"}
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
        {guideHint !== null && (
          <div className="mt-4 flex flex-wrap items-center justify-between gap-3 rounded-lg border border-shield-accent/50 bg-shield-bg p-3 text-sm">
            <span>{guideHint}</span>
            <button type="button" className="btn-quiet text-xs" onClick={onScan} disabled={scanning}>
              Re-check now
            </button>
          </div>
        )}
        {(error !== null || guideError !== null) && (
          <p className="mt-4 rounded-lg border border-shield-bad bg-red-950/40 p-3 text-sm text-red-200">
            {error ?? guideError}
          </p>
        )}
      </div>

      <div className="grid gap-4 sm:grid-cols-2">
        {SHIELD_CARDS.map((card) => {
          const tone = toneFor(worstSeverity(findings, card.ruleIds), scanned);
          const related = findings.filter((finding) => card.ruleIds.includes(finding.rule_id));
          const target: SystemSettingTarget | undefined =
            card.id === "privacy" ? privacyTargetFor(related) : card.settingTarget;
          const showSettingBtn =
            target !== undefined &&
            ((scanned && (tone === "warn" || tone === "bad")) || Boolean(card.alwaysShowSetting));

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
                      {finding.location !== null && (
                        <span className="mt-0.5 block break-all font-mono text-xs text-shield-muted">
                          {finding.location}
                        </span>
                      )}
                      {finding.plain_summary !== "" && (
                        <span className="block text-shield-muted">{finding.plain_summary}</span>
                      )}
                      {finding.blast_radius !== undefined &&
                        finding.blast_radius !== "" &&
                        finding.blast_radius !== finding.plain_summary && (
                          <span className="mt-0.5 block text-xs italic text-shield-muted">
                            Why it matters: {finding.blast_radius}
                          </span>
                        )}
                      {finding.technical_detail !== "" && (
                        <details className="mt-1">
                          <summary className="cursor-pointer text-xs text-shield-accent">
                            Show what was found
                          </summary>
                          <span className="mt-1 block break-all font-mono text-xs text-shield-muted">
                            {finding.technical_detail}
                          </span>
                        </details>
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
              {scanned && scanCount > 1 && (tone === "warn" || tone === "bad") && (
                <p className="mt-3 text-xs text-shield-muted">
                  Still detected after re-check. Changing a setting will not clear this — follow
                  the steps above, then re-check again.
                </p>
              )}
              {showSettingBtn && target !== undefined && (
                <div className="mt-4 flex flex-wrap gap-2">
                  <button
                    type="button"
                    className="btn-quiet text-xs"
                    onClick={() => void launchSetting(target)}
                  >
                    {card.settingLabel ?? "Open System Settings"}
                  </button>
                  {card.settingCaveat !== undefined && (
                    <p className="w-full text-xs text-shield-muted">{card.settingCaveat}</p>
                  )}
                  {card.id === "privacy" && (
                    <button
                      type="button"
                      className="btn-quiet text-xs"
                      onClick={() => void launchSetting("privacy-screen-recording")}
                    >
                      Screen Recording Settings
                    </button>
                  )}
                </div>
              )}
            </article>
          );
        })}
      </div>

      <div className="card flex flex-wrap items-center justify-between gap-4">
        <div>
          <h3 className="text-sm font-semibold">Ongoing Protection &amp; Updates</h3>
          <p className="mt-0.5 text-xs text-shield-muted">
            {guard?.enabled
              ? `Quiet Weekly Checkup is ON (${guard.schedule}). Runs locally offline.`
              : "Optional local weekly checkup (off by default) and manual verified update check."}
          </p>
          {updateInfo !== null && (
            <p className="mt-1.5 text-xs text-shield-text">{updateInfo.message}</p>
          )}
        </div>
        <div className="flex flex-wrap gap-2">
          <button
            type="button"
            className="btn-quiet text-xs"
            disabled={guardBusy}
            onClick={() => void toggleWeeklyGuard()}
          >
            {guard?.enabled ? "Turn Off Weekly Checkup" : "Enable Quiet Weekly Checkup"}
          </button>
          <button
            type="button"
            className="btn-quiet text-xs"
            disabled={guardBusy}
            onClick={() => void runUpdateCheck()}
          >
            Check for Updates
          </button>
        </div>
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
