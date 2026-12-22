import assert from "node:assert/strict";
import { after, before, describe, it } from "node:test";
import React from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { createServer } from "vite";

/**
 * Zero-dependency Desktop HUD DOM & CSP verification suite (Spec 08 Track 4).
 *
 * Uses Vite's built-in SSR module loader + `react-dom/server` (no Playwright,
 * Puppeteer, or Electron packages) so `scripts/tauri_hardening_audit.py` stays
 * strictly green while every tier view is rendered and verified in CI.
 */

let vite;

const SAMPLE_BRAND = {
  agency_name: "Acme Security",
  client_name: "Globex",
  engagement_id: "ENG-2026-07",
  primary_color: "#0F172A",
  accent_color: "#2563EB",
};

const SAMPLE_REPORT = {
  schema_version: "1.0",
  tool: { name: "sec-kit", version: "0.5.0" },
  profile: "agency",
  target: "repo:/work/demo",
  generated_at: "2026-12-07T22:00:00Z",
  duration_ms: 42,
  checks_run: 14,
  checks_skipped: 0,
  findings: [
    {
      rule_id: "MCP-010",
      min_profile: "starter",
      severity: "high",
      domain: "ai-and-mcp",
      title: "Hidden Unicode / BiDi prompt-smuggling characters detected",
      plain_summary: "Invisible characters can hide malicious agent instructions.",
      technical_detail: "2 invisible/BiDi codepoint(s) found",
      location: "AGENTS.md",
      remediation: "Strip invisible Unicode Tag and BiDi override characters.",
      auto_fixable: false,
      compliance_tags: ["OWASP-AGENTIC-01", "OWASP-AGENTIC-04"],
    },
    {
      rule_id: "INFRA-001",
      min_profile: "pro",
      severity: "high",
      domain: "code-security",
      title: "Dockerfile does not switch to a non-root USER",
      plain_summary: "Running containers as root widens compromise blast radius.",
      technical_detail: "No non-root USER instruction found",
      location: "Dockerfile",
      remediation: "Add USER nonroot before ENTRYPOINT/CMD.",
      auto_fixable: false,
      compliance_tags: ["SOC2-CC6.1", "SOC2-CC6.6"],
    },
    {
      rule_id: "EXT-002",
      min_profile: "family",
      severity: "high",
      domain: "persistence",
      title: "Suspicious browser native messaging host",
      plain_summary: "A browser helper points to a temporary folder.",
      technical_detail: "temp-staged native messaging host",
      location: "~/Library/Application Support/Google/Chrome/NativeMessagingHosts/bad.json",
      remediation: "Remove the unfamiliar native messaging host manifest.",
      auto_fixable: false,
      compliance_tags: ["OWASP-AGENTIC-05"],
    },
  ],
  waived: [
    {
      finding: {
        rule_id: "NET-002",
        min_profile: "starter",
        severity: "medium",
        domain: "os-hygiene",
        title: "Local server bound to wildcard interface",
        plain_summary: "Dev server listens on all interfaces.",
        technical_detail: "0.0.0.0:3000",
        location: ".env",
        remediation: "Bind to 127.0.0.1.",
        auto_fixable: true,
        compliance_tags: ["SOC2-CC6.6"],
      },
      reason: "Isolated local lab fixture",
      owner: "qa-team",
      expires_on: "2027-12-31",
    },
  ],
  errors: [],
};

function assertStrictCspHtml(html, label) {
  assert.ok(html.length > 0, `${label} rendered empty HTML`);
  assert.ok(
    !/\sstyle="/i.test(html),
    `${label} emitted an inline style attribute (violates style-src 'self')`,
  );
  assert.ok(
    !html.includes("javascript:"),
    `${label} emitted a javascript: URL`,
  );
}

before(async () => {
  vite = await createServer({
    server: { middlewareMode: true },
    appType: "custom",
    logLevel: "error",
    optimizeDeps: { noDiscovery: true },
  });
});

after(async () => {
  if (vite) {
    await vite.close();
  }
});

describe("Sec-Kit Desktop 4-tier HUD DOM verification", () => {
  it("Family Shield renders exactly 8 plain-English cards incl. EXT-002 with zero dev jargon", async () => {
    const mod = await vite.ssrLoadModule("/src/views/FamilyDashboard.tsx");
    assert.equal(mod.SHIELD_CARDS.length, 8);
    const extCard = mod.SHIELD_CARDS.find((c) => c.id === "extensions");
    assert.ok(extCard, "extensions card missing");
    assert.ok(extCard.ruleIds.includes("EXT-002"), "EXT-002 must map to extensions card");

    const html = renderToStaticMarkup(
      React.createElement(mod.default, {
        report: { ...SAMPLE_REPORT, profile: "family" },
        scanning: false,
        error: null,
        onScan: () => {},
        onExport: () => {},
      }),
    );
    assertStrictCspHtml(html, "FamilyDashboard");
    assert.ok(html.includes("Browser Extensions &amp; Bridges"));
    assert.ok(html.includes("Camera, Mic &amp; Screen Privacy"));
    assert.ok(!html.includes("FinOps"), "Family Shield must not leak FinOps jargon");
    assert.ok(!html.includes("Nginx"), "Family Shield must not leak Nginx jargon");
  });

  it("AI Starter Kit renders MCP-010/011 findings and Rollback Vault cleanly", async () => {
    const mod = await vite.ssrLoadModule("/src/views/StarterWizard.tsx");
    const html = renderToStaticMarkup(
      React.createElement(mod.default, {
        report: { ...SAMPLE_REPORT, profile: "starter" },
        projectPath: "/work/demo",
        scanning: false,
        onSelectProject: () => {},
        error: null,
      }),
    );
    assertStrictCspHtml(html, "StarterWizard");
    assert.ok(html.includes("MCP-010"), "StarterWizard must surface MCP-010");
    assert.ok(html.includes("Rollback Vault"), "StarterWizard must render Rollback Vault");
  });

  it("Pro & Agency View renders findings, compliance crosswalk, and Waived risk acceptances", async () => {
    const mod = await vite.ssrLoadModule("/src/views/ProAgencyView.tsx");
    const html = renderToStaticMarkup(
      React.createElement(mod.default, {
        mode: "agency",
        report: SAMPLE_REPORT,
        projectPath: "/work/demo",
        portfolioPaths: ["/work/demo"],
        brand: SAMPLE_BRAND,
        domains: ["example.com"],
        scanning: false,
        error: null,
        onSelectProject: () => {},
        onChangePortfolio: () => {},
        onChangeBrand: () => {},
        onChangeDomains: () => {},
        onRunScan: () => {},
        onExport: () => {},
        onExportProof: () => {},
      }),
    );
    assertStrictCspHtml(html, "ProAgencyView");
    assert.ok(html.includes("INFRA-001"), "ProAgencyView must render INFRA-001");
    assert.ok(html.includes("Waived / Risk-Accepted Findings (1)"));
    assert.ok(html.includes("WAIVED"));
    assert.ok(html.includes("owner: qa-team"));
    assert.ok(html.includes("expires: 2027-12-31"));
    assert.ok(html.includes("Isolated local lab fixture"));
    assert.ok(html.includes("Waive (No Fix)"), "ProAgencyView must expose Waive (No Fix) action");
    assert.ok(html.includes("SECRET-005"), "ProAgencyView must expose opt-in git history toggle");
    assert.ok(html.includes("SUPPLY-003"), "ProAgencyView must expose opt-in OSV advisory toggle");
  });

  it("Pro & Agency View keeps deep-scan toggles interactive before folder selection and shows baseline cue", async () => {
    const mod = await vite.ssrLoadModule("/src/views/ProAgencyView.tsx");
    const html = renderToStaticMarkup(
      React.createElement(mod.default, {
        mode: "pro",
        report: SAMPLE_REPORT,
        projectPath: null,
        portfolioPaths: [],
        brand: SAMPLE_BRAND,
        domains: [],
        scanning: false,
        error: null,
        onSelectProject: () => {},
        onChangePortfolio: () => {},
        onChangeBrand: () => {},
        onChangeDomains: () => {},
        onRunScan: () => {},
        onExport: () => {},
        onExportProof: () => {},
      }),
    );
    assertStrictCspHtml(html, "ProAgencyView (no folder)");
    for (const ruleId of ["SECRET-005", "SUPPLY-003"]) {
      const idx = html.indexOf(ruleId);
      assert.ok(idx !== -1, `${ruleId} label missing`);
      const labelStart = html.lastIndexOf("<label", idx);
      const labelHtml = html.slice(labelStart, idx);
      const inputMatch = labelHtml.match(/<input[^>]*>/);
      assert.ok(inputMatch, `${ruleId} checkbox input missing`);
      assert.ok(
        !/\bdisabled(?:=|\b)/i.test(inputMatch[0]),
        `${ruleId} checkbox must not be disabled before folder selection: ${inputMatch[0]}`,
      );
    }
    assert.ok(
      html.includes("Baseline recorded (1 scan for this target)"),
      "SolutionsPanel must render single-scan baseline cue",
    );
    assert.ok(
      html.includes("Project-scoped checks — select a project folder above to run them."),
      "ProAgencyView must show project-scoped cue when no folder is selected",
    );
    assert.ok(
      html.includes("Select a project folder above to record expiring"),
      "Findings Inspector must show no-folder waiver hint",
    );
  });

  it("App shell renders tier tabs and zero inline styles", async () => {
    const mod = await vite.ssrLoadModule("/src/App.tsx");
    const html = renderToStaticMarkup(React.createElement(mod.default));
    assertStrictCspHtml(html, "App");
    assert.ok(html.includes("Family Shield"));
    assert.ok(html.includes("AI Starter"));
    assert.ok(html.includes("Pro Kit"));
    assert.ok(html.includes("Agency Audit"));
  });
});
