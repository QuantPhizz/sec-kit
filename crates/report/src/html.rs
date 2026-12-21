//! Self-contained interactive HTML client report (Spec 09 §4 Add #8).
//!
//! The deliverable is a single file an agency hands to a client. Two invariants
//! are enforced structurally rather than by convention:
//!
//! 1. **Zero outbound requests.** A restrictive `<meta http-equiv="Content-Security-Policy">`
//!    is emitted, and no `http://`/`https://` reference appears in any `src`,
//!    `href`, or `import` — so even offline preview cannot phone home.
//! 2. **XSS-safe by construction.** Report data is serialized into a
//!    `<script type="application/json">` block with `<`, `>`, `&`, U+2028 and
//!    U+2029 escaped, and the renderer builds every node with
//!    `document.createElement` + `textContent`. There is no `innerHTML` anywhere.

use sec_kit_core::{Profile, ScanReport};

use crate::brand::{BrandConfig, sanitize_hex_color};
use crate::drift::DriftReport;

/// Escape a JSON payload for safe embedding inside a `<script>` element.
///
/// `</script>`, `<!--`, and the JavaScript line terminators U+2028/U+2029 are
/// all neutralized, so no payload can break out of the element or the JSON
/// literal.
pub fn escape_json_for_script(json: &str) -> String {
    let mut out = String::with_capacity(json.len() + 16);
    for ch in json.chars() {
        match ch {
            '<' => out.push_str("\\u003c"),
            '>' => out.push_str("\\u003e"),
            '&' => out.push_str("\\u0026"),
            '\u{2028}' => out.push_str("\\u2028"),
            '\u{2029}' => out.push_str("\\u2029"),
            other => out.push(other),
        }
    }
    out
}

/// Escape a string for use in HTML text or an attribute value.
pub fn escape_html(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for ch in text.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            other => out.push(other),
        }
    }
    out
}

/// Serialize the report payload embedded in the document.
///
/// The posture grade is computed in Rust and shipped with the data so the
/// renderer cannot drift from the CLI/PDF grading rule.
fn payload(report: &ScanReport, drift: Option<&DriftReport>) -> String {
    let mut value = serde_json::json!({
        "tool": { "name": "sec-kit", "version": env!("CARGO_PKG_VERSION") },
        "grade": crate::grade_for(&report.counts()),
        "report": report,
    });
    if let Some(drift) = drift {
        value["drift"] = serde_json::to_value(drift).unwrap_or(serde_json::Value::Null);
    }
    serde_json::to_string(&value).unwrap_or_else(|_| "{}".to_owned())
}

/// The CSP that makes a stray network reference inert.
const CONTENT_SECURITY_POLICY: &str = "default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; img-src data:; base-uri 'none'; form-action 'none'";

/// Render a complete, self-contained HTML report.
pub fn to_html(report: &ScanReport, brand: &BrandConfig, drift: Option<&DriftReport>) -> String {
    let clean = report.sanitized();
    let primary = sanitize_hex_color(&brand.primary_color, "#0F172A");
    let accent = sanitize_hex_color(&brand.accent_color, "#2563EB");
    let data = escape_json_for_script(&payload(&clean, drift));

    let agency = escape_html(&brand.agency_name);
    let client = escape_html(&brand.client_name);
    let engagement = escape_html(&brand.engagement_id);
    let target = escape_html(&clean.target);
    let profile = escape_html(profile_label(clean.profile));

    format!(
        r#"<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="{csp}">
<meta name="referrer" content="no-referrer">
<title>{agency} — Security Posture Report — {client}</title>
<style>
:root {{ --primary: {primary}; --accent: {accent}; }}
* {{ box-sizing: border-box; }}
body {{ margin: 0; font-family: ui-sans-serif, system-ui, -apple-system, "Segoe UI", Roboto, sans-serif;
  color: #0f172a; background: #f8fafc; line-height: 1.5; }}
header {{ background: var(--primary); color: #f8fafc; padding: 28px 32px; }}
header h1 {{ margin: 0 0 6px; font-size: 22px; letter-spacing: -0.01em; }}
header .meta {{ font-size: 13px; opacity: 0.82; }}
main {{ max-width: 1100px; margin: 0 auto; padding: 28px 24px 64px; }}
.cards {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(150px, 1fr)); gap: 12px; margin-bottom: 22px; }}
.card {{ background: #fff; border: 1px solid #e2e8f0; border-radius: 10px; padding: 14px 16px; }}
.card .label {{ font-size: 11px; text-transform: uppercase; letter-spacing: 0.06em; color: #64748b; }}
.card .value {{ font-size: 26px; font-weight: 650; margin-top: 2px; }}
.grade {{ color: var(--accent); }}
.toolbar {{ display: flex; flex-wrap: wrap; gap: 6px; margin-bottom: 14px; }}
.pill {{ border: 1px solid #cbd5e1; background: #fff; border-radius: 999px; padding: 5px 12px;
  font-size: 12px; cursor: pointer; color: #334155; }}
.pill[aria-pressed="true"] {{ background: var(--accent); border-color: var(--accent); color: #fff; }}
.tabs {{ display: flex; gap: 4px; border-bottom: 1px solid #e2e8f0; margin-bottom: 16px; }}
.tab {{ border: 0; background: none; padding: 9px 14px; font-size: 13px; cursor: pointer;
  color: #64748b; border-bottom: 2px solid transparent; }}
.tab[aria-selected="true"] {{ color: var(--accent); border-bottom-color: var(--accent); font-weight: 600; }}
table {{ width: 100%; border-collapse: collapse; background: #fff; border: 1px solid #e2e8f0;
  border-radius: 10px; overflow: hidden; font-size: 13px; }}
th {{ text-align: left; font-size: 11px; text-transform: uppercase; letter-spacing: 0.05em;
  color: #64748b; padding: 10px 12px; background: #f1f5f9; border-bottom: 1px solid #e2e8f0; }}
td {{ padding: 10px 12px; border-bottom: 1px solid #f1f5f9; vertical-align: top; }}
tr:last-child td {{ border-bottom: 0; }}
.sev {{ font-weight: 600; font-size: 11px; text-transform: uppercase; letter-spacing: 0.04em; }}
.impact {{ margin: 4px 0 0; font-size: 12px; color: #475569; font-style: italic; }}
.sev-critical {{ color: #b91c1c; }} .sev-high {{ color: #c2410c; }}
.sev-medium {{ color: #a16207; }} .sev-low {{ color: #15803d; }} .sev-info {{ color: #475569; }}
.empty {{ color: #64748b; font-style: italic; padding: 18px 4px; }}
pre {{ background: #0f172a; color: #e2e8f0; padding: 12px; border-radius: 8px; overflow-x: auto;
  font-size: 12px; white-space: pre-wrap; word-break: break-word; }}
button.copy {{ font-size: 11px; border: 1px solid #cbd5e1; background: #fff; border-radius: 6px;
  padding: 3px 9px; cursor: pointer; color: #334155; margin-top: 6px; }}
@media print {{
  body {{ background: #fff; }}
  .toolbar, .tabs, button.copy {{ display: none !important; }}
  .card, table {{ break-inside: avoid; }}
  header {{ -webkit-print-color-adjust: exact; print-color-adjust: exact; }}
}}
</style>
</head>
<body>
<header>
  <h1>{agency}</h1>
  <div class="meta">{client} · Engagement {engagement} · {profile} · {target}</div>
</header>
<main>
  <section class="cards" id="summary"></section>
  <div class="toolbar" id="severity-filters"></div>
  <div class="tabs" id="tabs" role="tablist"></div>
  <div id="panel"></div>
</main>
<script type="application/json" id="sec-kit-data">{data}</script>
<script>
(function () {{
  "use strict";
  var DATA = JSON.parse(document.getElementById("sec-kit-data").textContent);
  var REPORT = DATA.report;
  var FINDINGS = REPORT.findings || [];
  var WAIVED = REPORT.waived || [];

  function el(tag, className, text) {{
    var node = document.createElement(tag);
    if (className) node.className = className;
    if (text !== undefined && text !== null) node.textContent = String(text);
    return node;
  }}

  function domainLabel(domain) {{
    return String(domain || "").replace(/([a-z])([A-Z])/g, "$1 $2");
  }}

  // ---- summary cards
  var counts = {{ critical: 0, high: 0, medium: 0, low: 0, info: 0 }};
  FINDINGS.forEach(function (f) {{
    var key = String(f.severity || "").toLowerCase();
    if (counts[key] !== undefined) counts[key] += 1;
  }});
  var summary = document.getElementById("summary");
  [
    ["Grade", DATA.grade || ""],
    ["Critical", counts.critical],
    ["High", counts.high],
    ["Medium", counts.medium],
    ["Low", counts.low],
    ["Info", counts.info],
    ["Waived", WAIVED.length]
  ].forEach(function (pair) {{
    var card = el("div", "card");
    card.appendChild(el("div", "label", pair[0]));
    card.appendChild(el("div", pair[0] === "Grade" ? "value grade" : "value", pair[1]));
    summary.appendChild(card);
  }});

  // ---- filter state
  var activeSeverities = {{ critical: true, high: true, medium: true, low: true, info: true }};
  var activeTab = "findings";

  function severityCount(severity) {{
    return FINDINGS.filter(function (f) {{
      return String(f.severity || "").toLowerCase() === severity;
    }}).length;
  }}

  ["critical", "high", "medium", "low", "info"].forEach(function (severity) {{
    var pill = el("button", "pill");
    pill.type = "button";
    pill.setAttribute("aria-pressed", "true");
    pill.textContent = severity + " (" + severityCount(severity) + ")";
    pill.addEventListener("click", function () {{
      activeSeverities[severity] = !activeSeverities[severity];
      pill.setAttribute("aria-pressed", activeSeverities[severity] ? "true" : "false");
      render();
    }});
    document.getElementById("severity-filters").appendChild(pill);
  }});

  // ---- tabs
  var TABS = [
    ["findings", "Findings"],
    ["soc2", "SOC 2"],
    ["nist", "NIST PQC"],
    ["owasp", "OWASP Agentic"],
    ["finops", "FinOps"],
    ["waived", "Waived"]
  ];
  if (DATA.drift) TABS.push(["drift", "Before \u2192 After"]);

  var tabsHost = document.getElementById("tabs");
  TABS.forEach(function (pair) {{
    var tab = el("button", "tab", pair[1]);
    tab.type = "button";
    tab.setAttribute("role", "tab");
    tab.setAttribute("aria-selected", pair[0] === activeTab ? "true" : "false");
    tab.addEventListener("click", function () {{
      activeTab = pair[0];
      Array.prototype.forEach.call(tabsHost.children, function (child) {{
        child.setAttribute("aria-selected", child === tab ? "true" : "false");
      }});
      render();
    }});
    tabsHost.appendChild(tab);
  }});

  function visibleFindings() {{
    return FINDINGS.filter(function (f) {{
      return activeSeverities[String(f.severity || "").toLowerCase()] !== false;
    }});
  }}

  // ---- findings table
  function findingsTable(rows) {{
    if (!rows.length) return el("p", "empty", "No findings match the current filters.");
    var table = el("table");
    var head = el("tr");
    ["Severity", "Rule", "Title", "Location", "Remediation"].forEach(function (label) {{
      head.appendChild(el("th", null, label));
    }});
    var thead = el("thead");
    thead.appendChild(head);
    table.appendChild(thead);
    var body = el("tbody");
    rows.forEach(function (f) {{
      var tr = el("tr");
      var severity = String(f.severity || "").toLowerCase();
      tr.appendChild(el("td", "sev sev-" + severity, severity));
      tr.appendChild(el("td", null, f.rule_id || ""));
      tr.appendChild(el("td", null, f.title || ""));
      tr.appendChild(el("td", null, f.location || ""));
      var fix = el("td");
      if (f.plain_summary) fix.appendChild(document.createTextNode(f.plain_summary));
      if (f.blast_radius) {{
        var impact = el("p", "impact", "If ignored: " + f.blast_radius);
        fix.appendChild(impact);
      }}
      if (f.remediation) {{
        fix.appendChild(el("p", "impact", "Fix:"));
      }}
      if (f.remediation) {{
        var pre = el("pre", null, f.remediation);
        pre.style.display = "none";
        var toggle = el("button", "copy", "Show fix");
        toggle.type = "button";
        toggle.addEventListener("click", function () {{
          var shown = pre.style.display !== "none";
          pre.style.display = shown ? "none" : "block";
          toggle.textContent = shown ? "Show fix" : "Hide fix";
        }});
        fix.appendChild(toggle);
        fix.appendChild(pre);
      }}
      tr.appendChild(fix);
      body.appendChild(tr);
    }});
    table.appendChild(body);
    return table;
  }}

  // ---- compliance crosswalk
  function crosswalkTable(prefix, label) {{
    var rows = visibleFindings().filter(function (f) {{
      return (f.compliance_tags || []).some(function (tag) {{
        return String(tag).indexOf(prefix) === 0;
      }});
    }});
    if (!rows.length) return el("p", "empty", "No " + label + " controls are implicated.");
    var table = el("table");
    var thead = el("thead");
    var head = el("tr");
    ["Control", "Rule", "Finding"].forEach(function (l) {{ head.appendChild(el("th", null, l)); }});
    thead.appendChild(head);
    table.appendChild(thead);
    var body = el("tbody");
    rows.forEach(function (f) {{
      (f.compliance_tags || []).forEach(function (tag) {{
        if (String(tag).indexOf(prefix) !== 0) return;
        var tr = el("tr");
        tr.appendChild(el("td", null, tag));
        tr.appendChild(el("td", null, f.rule_id || ""));
        tr.appendChild(el("td", null, f.title || ""));
        body.appendChild(tr);
      }});
    }});
    table.appendChild(body);
    return table;
  }}

  function waivedTable() {{
    if (!WAIVED.length) return el("p", "empty", "No risk acceptances are on record.");
    var table = el("table");
    var thead = el("thead");
    var head = el("tr");
    ["Rule", "Owner", "Expires", "Reason"].forEach(function (l) {{ head.appendChild(el("th", null, l)); }});
    thead.appendChild(head);
    table.appendChild(thead);
    var body = el("tbody");
    WAIVED.forEach(function (w) {{
      var finding = w.finding || {{}};
      var tr = el("tr");
      tr.appendChild(el("td", null, finding.rule_id || ""));
      tr.appendChild(el("td", null, w.owner || ""));
      tr.appendChild(el("td", null, w.expires_on || ""));
      tr.appendChild(el("td", null, w.reason || ""));
      body.appendChild(tr);
    }});
    table.appendChild(body);
    return table;
  }}

  function driftTable() {{
    var d = DATA.drift || {{}};
    var table = el("table");
    var thead = el("thead");
    var head = el("tr");
    ["Change", "Severity", "Rule", "Location"].forEach(function (l) {{ head.appendChild(el("th", null, l)); }});
    thead.appendChild(head);
    table.appendChild(thead);
    var body = el("tbody");
    function add(kind, list) {{
      (list || []).forEach(function (f) {{
        var tr = el("tr");
        tr.appendChild(el("td", null, kind));
        tr.appendChild(el("td", null, f.severity || ""));
        tr.appendChild(el("td", null, f.rule_id || ""));
        tr.appendChild(el("td", null, f.location || ""));
        body.appendChild(tr);
      }});
    }}
    add("New", d.new_findings);
    add("Resolved", d.resolved_findings);
    add("Out of Scope", d.unscanned_findings);
    add("Unchanged", d.unchanged_findings);
    if (!body.children.length) return el("p", "empty", "No drift recorded.");
    table.appendChild(body);
    return table;
  }}

  function render() {{
    var panel = document.getElementById("panel");
    while (panel.firstChild) panel.removeChild(panel.firstChild);
    if (activeTab === "findings") panel.appendChild(findingsTable(visibleFindings()));
    else if (activeTab === "soc2") panel.appendChild(crosswalkTable("SOC2", "SOC 2"));
    else if (activeTab === "nist") panel.appendChild(crosswalkTable("NIST", "NIST PQC"));
    else if (activeTab === "owasp") panel.appendChild(crosswalkTable("OWASP", "OWASP Agentic"));
    else if (activeTab === "finops") panel.appendChild(crosswalkTable("FINOPS", "FinOps"));
    else if (activeTab === "waived") panel.appendChild(waivedTable());
    else panel.appendChild(driftTable());
  }}

  render();
}})();
</script>
</body>
</html>
"#,
        csp = CONTENT_SECURITY_POLICY,
        primary = primary,
        accent = accent,
        data = data,
        agency = agency,
        client = client,
        engagement = engagement,
        target = target,
        profile = profile,
    )
}

fn profile_label(profile: Profile) -> &'static str {
    match profile {
        Profile::Family => "Family",
        Profile::Starter => "Starter",
        Profile::Pro => "Pro",
        Profile::Agency => "Agency",
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use sec_kit_core::{Domain, Finding, Severity};

    fn report_with(findings: Vec<Finding>) -> ScanReport {
        let mut report = ScanReport::new(Profile::Pro, "repo:~/client-app");
        for finding in findings {
            report.push(finding);
        }
        report
    }

    fn xss_payload() -> &'static str {
        "</script><img src=x onerror=alert(1)><!--"
    }

    #[test]
    fn document_declares_a_restrictive_csp_and_no_remote_resources() {
        let html = to_html(&report_with(Vec::new()), &BrandConfig::default(), None);
        assert!(html.contains("http-equiv=\"Content-Security-Policy\""));
        assert!(html.contains("default-src 'none'"));
        assert!(html.contains("img-src data:"));

        // No fetchable remote reference anywhere.
        for needle in ["http://", "https://", "//cdn", "<link ", "<img "] {
            assert!(
                !html.contains(needle),
                "self-contained report must not reference {needle}"
            );
        }
        assert!(!html.contains("fetch("));
        assert!(!html.contains("XMLHttpRequest"));
    }

    #[test]
    fn adversarial_payloads_in_titles_and_locations_are_escaped() {
        let finding = Finding::new(
            "CODE-002",
            xss_payload(),
            Severity::High,
            Domain::CodeSecurity,
        )
        .with_location("</script><img src=x onerror=alert(1)>.env:1")
        .with_technical_detail("</script><svg onload=alert(1)>");
        let html = to_html(&report_with(vec![finding]), &BrandConfig::default(), None);

        // The raw sequence must never appear; it is JSON-escaped inside the payload.
        assert!(
            !html.contains("</script><img"),
            "an unescaped </script> would break out of the data block"
        );
        assert!(html.contains("\\u003c/script\\u003e"));

        // And the renderer never uses innerHTML.
        assert!(!html.contains("innerHTML"));
        assert!(!html.contains("outerHTML"));
        assert!(!html.contains("insertAdjacentHTML"));
        assert!(!html.contains("document.write"));
    }

    #[test]
    fn escaping_covers_every_breakout_vector() {
        let escaped = escape_json_for_script("a<b>c&d\u{2028}e\u{2029}f");
        assert_eq!(escaped, "a\\u003cb\\u003ec\\u0026d\\u2028e\\u2029f");
        assert!(!escaped.contains('<'));
        assert!(!escaped.contains('>'));
        assert!(!escaped.contains('\u{2028}'));
    }

    #[test]
    fn html_entity_escaping_handles_all_five_characters() {
        assert_eq!(
            escape_html(r#"<a href="x">'&'"#),
            "&lt;a href=&quot;x&quot;&gt;&#39;&amp;&#39;"
        );
    }

    #[test]
    fn brand_colors_are_sanitized_and_injected() {
        let brand = BrandConfig {
            agency_name: "Sunset <Sec>".to_owned(),
            client_name: "Acme & Co".to_owned(),
            engagement_id: "ENG-1".to_owned(),
            primary_color: "javascript:alert(1)".to_owned(),
            accent_color: "#2563EB".to_owned(),
        };
        let html = to_html(&report_with(Vec::new()), &brand, None);
        // A non-hex color falls back rather than reaching the stylesheet.
        assert!(html.contains("--primary: #0F172A"));
        assert!(html.contains("--accent: #2563EB"));
        assert!(!html.contains("javascript:alert"));
        // Names are entity-escaped in the header.
        assert!(html.contains("Sunset &lt;Sec&gt;"));
        assert!(html.contains("Acme &amp; Co"));
    }

    #[test]
    fn drift_tab_appears_only_when_a_baseline_is_supplied() {
        let before = report_with(vec![
            Finding::new(
                "PQ-008",
                "SHA-1 is used",
                Severity::High,
                Domain::CryptoAndPq,
            )
            .with_location("a.rs:1"),
        ]);
        let after = report_with(Vec::new());
        let drift = crate::drift::drift(&after, &before);

        // The tab label is static JS; what matters is whether drift *data* is
        // embedded, which is what the tab gates on (`DATA.drift`).
        let without = to_html(&after, &BrandConfig::default(), None);
        assert!(
            !without.contains("\"drift\":"),
            "no drift payload should be embedded without a baseline"
        );

        let with = to_html(&after, &BrandConfig::default(), Some(&drift));
        assert!(
            with.contains("\"drift\":"),
            "drift payload should be embedded when a baseline is supplied"
        );
        assert!(
            with.contains("resolved_findings"),
            "the resolved list is what a client cares about"
        );
    }

    #[test]
    fn grade_is_computed_in_rust_and_shipped_with_the_payload() {
        let critical = report_with(vec![Finding::new(
            "SECRET-003",
            "Provider API key",
            Severity::Critical,
            Domain::SecretsAtRest,
        )]);
        let html = to_html(&critical, &BrandConfig::default(), None);
        assert!(
            html.contains("\"grade\":\"F\""),
            "a critical finding must grade F, and the grade must ship in the payload"
        );

        let clean = to_html(&report_with(Vec::new()), &BrandConfig::default(), None);
        assert!(clean.contains("\"grade\":\"A\""));
    }

    #[test]
    fn report_data_is_sanitized_before_embedding() {
        let finding = Finding::new(
            "SECRET-003",
            "Provider API key",
            Severity::Critical,
            Domain::SecretsAtRest,
        )
        .with_technical_detail("token: sk-proj-a1B2c3D4e5F6g7H8i9J0k1L2m3N4")
        .with_location("/Users/alice/app/.env:2");
        let html = to_html(&report_with(vec![finding]), &BrandConfig::default(), None);

        assert!(
            !html.contains("sk-proj-a1B2c3D4e5F6g7H8i9J0k1L2m3N4"),
            "a raw token must never reach a client deliverable"
        );
        assert!(!html.contains("alice"), "home usernames must be scrubbed");
    }
}
