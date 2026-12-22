import type { Domain, Finding, Severity } from "../ipc";

export type CrosswalkFramework = "OWASP Agentic" | "NIST PQC" | "SOC 2" | "FinOps";

export interface SeverityCounts {
  critical: number;
  high: number;
  medium: number;
  low: number;
  info: number;
}

export const DOMAIN_ORDER: Domain[] = [
  "crypto-and-pq",
  "edge-and-tls",
  "code-security",
  "ai-and-mcp",
  "secrets-at-rest",
  "finops-efficiency",
  "os-hygiene",
  "persistence",
];

export function domainLabel(domain: Domain): string {
  switch (domain) {
    case "crypto-and-pq":
      return "PQ & Crypto";
    case "edge-and-tls":
      return "Edge & DNS";
    case "code-security":
      return "Code Security";
    case "ai-and-mcp":
      return "AI & MCP";
    case "secrets-at-rest":
      return "Secrets";
    case "finops-efficiency":
      return "FinOps";
    case "os-hygiene":
      return "OS Hygiene";
    case "persistence":
      return "Persistence";
  }
}

export function severityBadgeClass(severity: Severity): string {
  switch (severity) {
    case "critical":
      return "bg-red-900 text-red-100";
    case "high":
      return "bg-orange-900 text-orange-100";
    case "medium":
      return "bg-yellow-900 text-yellow-100";
    case "low":
      return "bg-blue-900 text-blue-100";
    case "info":
      return "bg-shield-line text-shield-muted";
  }
}

export function gradeBadgeClass(grade: string): string {
  switch (grade) {
    case "A":
      return "border-shield-good text-green-300";
    case "B":
      return "border-blue-500 text-blue-200";
    case "C":
      return "border-shield-warn text-yellow-200";
    case "D":
      return "border-orange-500 text-orange-200";
    case "F":
      return "border-shield-bad text-red-200";
    default:
      return "border-shield-line text-shield-muted";
  }
}

/** Matches `crates/report/src/pdf.rs::grade_for` exactly. */
export function computeGrade(counts: SeverityCounts): string {
  if (counts.critical > 0) return "F";
  if (counts.high >= 3) return "D";
  if (counts.high > 0) return "C";
  if (counts.medium > 0) return "B";
  return "A";
}

export function countSeverities(findings: Finding[]): SeverityCounts {
  const counts: SeverityCounts = { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
  for (const finding of findings) {
    switch (finding.severity) {
      case "critical":
        counts.critical += 1;
        break;
      case "high":
        counts.high += 1;
        break;
      case "medium":
        counts.medium += 1;
        break;
      case "low":
        counts.low += 1;
        break;
      case "info":
        counts.info += 1;
        break;
    }
  }
  return counts;
}

/** Parse comma, semicolon, or whitespace-separated domains into clean tokens. */
export function parseDomains(raw: string): string[] {
  const unique = new Set<string>();
  for (const part of raw.split(/[\s,;]+/)) {
    const trimmed = part.trim().toLowerCase();
    if (trimmed !== "") {
      unique.add(trimmed);
    }
  }
  return Array.from(unique);
}

/** Keep only formal compliance framework tags (matches Typst PDF crosswalk). */
export function isFrameworkTag(tag: string): boolean {
  return (
    tag.startsWith("SOC2-") ||
    tag.startsWith("NIST-") ||
    tag.startsWith("OWASP-") ||
    tag.startsWith("FINOPS-")
  );
}

export function frameworkBucket(tag: string): "OWASP Agentic" | "NIST PQC" | "SOC 2" | "FinOps" | null {
  if (tag.startsWith("OWASP-")) return "OWASP Agentic";
  if (tag.startsWith("NIST-")) return "NIST PQC";
  if (tag.startsWith("SOC2-")) return "SOC 2";
  if (tag.startsWith("FINOPS-")) return "FinOps";
  return null;
}

export interface BarSegment {
  key: Severity;
  x: number;
  width: number;
  fillClass: string;
}

export function buildSeveritySegments(counts: SeverityCounts, totalWidth: number): BarSegment[] {
  const total = counts.critical + counts.high + counts.medium + counts.low + counts.info;
  if (total === 0) return [];
  const entries: Array<{ key: Severity; count: number; fillClass: string }> = [
    { key: "critical", count: counts.critical, fillClass: "fill-red-600" },
    { key: "high", count: counts.high, fillClass: "fill-orange-500" },
    { key: "medium", count: counts.medium, fillClass: "fill-yellow-500" },
    { key: "low", count: counts.low, fillClass: "fill-blue-500" },
    { key: "info", count: counts.info, fillClass: "fill-slate-500" },
  ];
  const segments: BarSegment[] = [];
  let cursor = 0;
  for (const entry of entries) {
    if (entry.count === 0) continue;
    const width = Math.max(4, Math.round((entry.count / total) * totalWidth));
    const clamped = Math.min(width, totalWidth - cursor);
    if (clamped > 0) {
      segments.push({ key: entry.key, x: cursor, width: clamped, fillClass: entry.fillClass });
      cursor += clamped;
    }
  }
  return segments;
}

