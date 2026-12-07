// sec-kit deterministic security blueprint (Spec 04 §5.4).
// Data is injected by crates/report/src/pdf.rs as a JSON string.

#let data = __SEC_KIT_DATA__

#let primary = rgb(data.primary_color)
#let accent = rgb(data.accent_color)
#let muted = rgb("#64748B")
#let rule-stroke = 0.6pt + rgb("#CBD5E1")

#set document(title: "sec-kit Security Blueprint", author: data.agency_name)
#set page(
  paper: "a4",
  margin: (x: 2cm, y: 2.2cm),
  footer: context [
    #set text(size: 7.5pt, fill: muted)
    #grid(
      columns: (1fr, 1fr),
      align: (left, right),
      [#box([sec-kit · #data.profile_label])],
      [Page #counter(page).display() of #counter(page).final().first()],
    )
  ],
)
#set text(font: "Libertinus Serif", size: 9.5pt, fill: rgb("#0F172A"))
#set par(justify: true, leading: 0.62em)

// ---------------------------------------------------------------- cover
#page(footer: none)[
  #v(2.6cm)
  #text(size: 9pt, fill: accent, weight: "bold", tracking: 1.4pt)[SECURITY POSTURE BLUEPRINT]
  #v(0.5cm)
  #text(size: 25pt, weight: "bold", fill: primary)[#data.agency_name]
  #v(0.15cm)
  #text(size: 11.5pt, fill: muted)[Prepared for #data.client_name]
  #v(1.6cm)
  #line(length: 100%, stroke: 1.4pt + accent)
  #v(1.1cm)
  // Rows with an empty value (for example an unset engagement id) are omitted.
  #let meta = (
    ("Engagement", data.engagement_id),
    ("Profile", data.profile_label),
    ("Target", data.target),
    ("Generated", data.generated_at),
    ("Engine", "sec-kit " + data.tool_version),
  ).filter(pair => pair.at(1) != "")
  #grid(
    columns: (1fr, 1fr),
    row-gutter: 0.55cm,
    ..meta
      .map(pair => ([*#pair.at(0)*], [#box(pair.at(1))]))
      .flatten(),
  )
  #v(1fr)
  #block(
    fill: rgb("#F1F5F9"),
    inset: 0.55cm,
    radius: 3pt,
    width: 100%,
  )[
    #text(size: 8.5pt, fill: muted)[
      This report was produced by a read-only audit engine. Every evidence fragment
      has passed through a redaction boundary; no credentials, tokens, or personal
      identifiers are present in this document.
    ]
  ]
]

// ---------------------------------------------------------- exec summary
#pagebreak()
#heading(level: 1)[#text(size: 16pt, weight: "bold", fill: primary)[Executive Summary]]

#grid(
  columns: (2.6cm, 1fr),
  column-gutter: 0.5cm,
  align: (center + horizon, left),
  block(
    fill: primary,
    inset: 0.3cm,
    radius: 4pt,
    width: 2.4cm,
    height: 2.4cm,
    align(center + horizon, text(size: 34pt, weight: "bold", fill: white)[#data.grade]),
  ),
  [
    #text(size: 11pt, weight: "bold")[Posture grade: #data.grade]
    #v(0.2cm)
    #text(fill: muted)[
      #data.counts.total findings across #data.checks_run checks
      (#data.checks_skipped skipped).
    ]
    #v(0.25cm)
    #text(fill: muted)[
      #data.counts.critical critical · #data.counts.high high ·
      #data.counts.medium medium · #data.counts.low low · #data.counts.info info
    ]
  ],
)

#v(0.7cm)
#heading(level: 2)[#text(size: 12pt, weight: "bold")[Severity distribution]]
#let bars = (
  ("Critical", data.counts.critical, rgb("#B91C1C")),
  ("High", data.counts.high, rgb("#EA580C")),
  ("Medium", data.counts.medium, rgb("#CA8A04")),
  ("Low", data.counts.low, rgb("#2563EB")),
  ("Info", data.counts.info, rgb("#64748B")),
)
#table(
  columns: (2.2cm, 1fr, 1.1cm),
  stroke: none,
  row-gutter: 0.18cm,
  ..bars
    .map(pair => {
      let label = pair.at(0)
      let count = pair.at(1)
      let color = pair.at(2)
      (
        text(size: 8.5pt)[#label],
        box(width: 100%, height: 0.32cm, fill: rgb("#E2E8F0"), radius: 1.5pt)[
          #box(
            width: if data.counts.total > 0 { (count / data.counts.total) * 100% } else { 0% },
            height: 100%,
            fill: color,
            radius: 1.5pt,
          )
        ],
        align(right, text(size: 8.5pt)[#count]),
      )
    })
    .flatten(),
)
#v(0.6cm)

#heading(level: 2)[#text(size: 12pt, weight: "bold")[Top immediate actions]]
#if data.top_actions.len() == 0 [
  No high or critical findings were detected. Maintain the current baseline and
  re-run after material changes.
] else [
  #for (index, action) in data.top_actions.enumerate() [
    #block(inset: (left: 0.35cm), stroke: (left: 2pt + accent))[
      #text(weight: "bold")[#(index + 1). #action.title]
      #v(0.05cm)
      #text(size: 8.5pt, fill: muted)[#action.remediation]
    ]
    #v(0.28cm)
  ]
]

// -------------------------------------------------------- crosswalk matrix
#pagebreak()
#heading(level: 1)[#text(size: 16pt, weight: "bold", fill: primary)[Compliance Crosswalk]]
#text(fill: muted)[Mapping of detected rules to OWASP Agentic Top 10, NIST PQC, and SOC 2 Trust Services Criteria.]
#v(0.45cm)

#if data.crosswalk.len() == 0 [
  No mapped findings in this engagement.
] else [
  #table(
    // `auto` keeps rule IDs on one line; `box` makes each identifier
    // non-breaking so `PERSIST-001` never splits at the hyphen.
    columns: (auto, 1fr, 5.6cm),
    stroke: rule-stroke,
    inset: 0.14cm,
    align: (left, left, left),
    table.header(
      text(size: 8pt, weight: "bold")[Rule],
      text(size: 8pt, weight: "bold")[Finding],
      text(size: 8pt, weight: "bold")[Controls],
    ),
    ..data.crosswalk
      .map(row => (
        box(text(size: 8pt)[#row.rule_id]),
        text(size: 8pt)[#row.title],
        row.tags
          .map(tag => box(text(size: 7.5pt, fill: muted)[#tag]))
          .join(text(", ")),
      ))
      .flatten(),
  )
]

// --------------------------------------------------------------- findings
#pagebreak()
#heading(level: 1)[#text(size: 16pt, weight: "bold", fill: primary)[Detailed Findings]]
#text(fill: muted)[Ordered by severity. Evidence snippets are redacted.]
#v(0.45cm)

#if data.findings.len() == 0 [
  No findings were recorded for this target.
] else [
  #for finding in data.findings [
    #block(
      breakable: false,
      width: 100%,
      inset: 0.35cm,
      radius: 2pt,
      stroke: (left: 2.5pt + accent),
      fill: rgb("#F8FAFC"),
    )[
      #grid(
        columns: (1fr, auto),
        align: (left, right),
        [#box(text(size: 10pt, weight: "bold")[#finding.rule_id]) — #finding.title],
        text(size: 7.5pt, weight: "bold", fill: muted)[#finding.severity_label],
      )
      #v(0.12cm)
      #text(size: 8.5pt)[#finding.plain_summary]
      #if finding.technical_detail != "" [
        #v(0.12cm)
        #text(size: 7.5pt, fill: muted)[Evidence: #finding.technical_detail]
      ]
      #if finding.location != "" [
        #v(0.06cm)
        #text(size: 7.5pt, fill: muted)[Location: #finding.location]
      ]
      #if finding.remediation != "" and finding.remediation != finding.plain_summary [
        #v(0.12cm)
        #text(size: 8pt)[*Remediation:* #finding.remediation]
      ]
      #if finding.compliance != "" [
        #v(0.06cm)
        #text(size: 7pt, fill: muted)[Controls: #box(finding.compliance)]
      ]
      #if finding.auto_fixable [
        #v(0.06cm)
        #text(size: 7pt, fill: accent)[Automated diff available via `sec-kit diff`.]
      ]
    ]
    #v(0.3cm)
  ]
]

#if data.waived.len() > 0 [
  #v(0.5cm)
  #heading(level: 1)[#text(size: 14pt, weight: "bold", fill: primary)[Waived / Risk-Accepted Findings]]
  #text(size: 8.5pt, fill: muted)[Active unexpired waivers from `.sec-kit.toml`. Each waiver expires automatically on its review date.]
  #v(0.25cm)
  #table(
    columns: (auto, 1fr, auto, auto, 4.5cm),
    stroke: rule-stroke,
    inset: 0.16cm,
    align: (left, left, left, left, left),
    table.header(
      text(size: 8pt, weight: "bold")[Rule],
      text(size: 8pt, weight: "bold")[Finding],
      text(size: 8pt, weight: "bold")[Owner],
      text(size: 8pt, weight: "bold")[Expires],
      text(size: 8pt, weight: "bold")[Justification],
    ),
    ..data.waived
      .map(w => (
        box(text(size: 8pt)[#w.rule_id]),
        text(size: 8pt)[#w.title],
        text(size: 7.5pt, fill: muted)[#w.owner],
        box(text(size: 7.5pt, fill: muted)[#w.expires_on]),
        text(size: 7.5pt)[#w.reason],
      ))
      .flatten(),
  )
]
