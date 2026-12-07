// sec-kit Before -> After Remediation Proof Certificate (Spec 06 Wave 5B).
// Data is injected by crates/report/src/pdf.rs as a Typst literal.

#let data = __SEC_KIT_DATA__

#let primary = rgb(data.primary_color)
#let accent = rgb(data.accent_color)
#let muted = rgb("#64748B")
#let good = rgb("#15803D")
#let warn = rgb("#B45309")
#let bad = rgb("#B91C1C")
#let rule-stroke = 0.6pt + rgb("#CBD5E1")

#set document(title: "sec-kit Remediation Proof", author: data.agency_name)
#set page(
  paper: "a4",
  margin: (x: 2cm, y: 2.2cm),
  footer: context [
    #set text(size: 7.5pt, fill: muted)
    #grid(
      columns: (1fr, 1fr),
      align: (left, right),
      [#box([sec-kit · Remediation Proof · #data.profile_label])],
      [Page #counter(page).display() of #counter(page).final().first()],
    )
  ],
)
#set text(font: "Libertinus Serif", size: 9.5pt, fill: rgb("#0F172A"))
#set par(justify: true, leading: 0.62em)

// ------------------------------------------------------------------ header
#text(size: 9pt, fill: accent, weight: "bold", tracking: 1.4pt)[REMEDIATION PROOF CERTIFICATE]
#v(0.35cm)
#text(size: 22pt, weight: "bold", fill: primary)[#data.agency_name]
#v(0.1cm)
#text(size: 11pt, fill: muted)[Prepared for #data.client_name]
#v(0.6cm)
#line(length: 100%, stroke: 1.4pt + accent)
#v(0.7cm)

// ---------------------------------------------------- before -> after hero
#grid(
  columns: (1fr, auto, 1fr),
  column-gutter: 0.6cm,
  align: (center + horizon, center + horizon, center + horizon),
  block(
    fill: rgb("#F8FAFC"),
    stroke: rule-stroke,
    inset: 0.45cm,
    radius: 4pt,
    width: 100%,
  )[
    #text(size: 8pt, weight: "bold", fill: muted)[BASELINE POSTURE]
    #v(0.2cm)
    #text(size: 32pt, weight: "bold", fill: primary)[#data.before_grade]
    #v(0.15cm)
    #text(size: 8.5pt, fill: muted)[#data.before_total finding(s)]
    #v(0.05cm)
    #text(size: 7.5pt, fill: muted)[#data.before_at]
  ],
  text(size: 22pt, weight: "bold", fill: accent)[→],
  block(
    fill: rgb("#F0FDF4"),
    stroke: 1pt + good,
    inset: 0.45cm,
    radius: 4pt,
    width: 100%,
  )[
    #text(size: 8pt, weight: "bold", fill: good)[VERIFIED POSTURE]
    #v(0.2cm)
    #text(size: 32pt, weight: "bold", fill: good)[#data.after_grade]
    #v(0.15cm)
    #text(size: 8.5pt, fill: muted)[#data.after_total finding(s)]
    #v(0.05cm)
    #text(size: 7.5pt, fill: muted)[#data.after_at]
  ],
)

#v(0.6cm)
#grid(
  columns: (1fr, 1fr, 1fr),
  column-gutter: 0.4cm,
  block(fill: rgb("#F0FDF4"), inset: 0.35cm, radius: 3pt, width: 100%)[
    #text(size: 8pt, fill: good, weight: "bold")[RESOLVED]
    #v(0.1cm)
    #text(size: 16pt, weight: "bold", fill: good)[#data.resolved_count]
  ],
  block(fill: rgb("#F8FAFC"), inset: 0.35cm, radius: 3pt, width: 100%)[
    #text(size: 8pt, fill: muted, weight: "bold")[REMAINING]
    #v(0.1cm)
    #text(size: 16pt, weight: "bold", fill: primary)[#data.unchanged_count]
  ],
  block(fill: rgb("#FEF2F2"), inset: 0.35cm, radius: 3pt, width: 100%)[
    #text(size: 8pt, fill: bad, weight: "bold")[NEW REGRESSIONS]
    #v(0.1cm)
    #text(size: 16pt, weight: "bold", fill: bad)[#data.new_count]
  ],
)

#v(0.5cm)
#let meta = (
  ("Engagement", data.engagement_id),
  ("Target", data.target),
  ("Profile", data.profile_label),
  ("Engine", "sec-kit " + data.tool_version),
).filter(pair => pair.at(1) != "")
#grid(
  columns: (3.2cm, 1fr),
  row-gutter: 0.25cm,
  ..meta.map(pair => ([*#pair.at(0)*], [#box(pair.at(1))])).flatten(),
)

#v(0.7cm)
#heading(level: 1)[#text(size: 14pt, weight: "bold", fill: primary)[Resolved Findings & Closed Controls]]
#v(0.25cm)
#if data.resolved.len() == 0 [
  #text(fill: muted)[No baseline findings were closed between these two snapshots.]
] else [
  #table(
    columns: (auto, 1fr, auto, 4.6cm),
    stroke: rule-stroke,
    inset: 0.16cm,
    align: (left, left, left, left),
    table.header(
      text(size: 8pt, weight: "bold")[Rule],
      text(size: 8pt, weight: "bold")[Closed Finding],
      text(size: 8pt, weight: "bold")[Severity],
      text(size: 8pt, weight: "bold")[Controls Satisfied],
    ),
    ..data.resolved
      .map(row => (
        box(text(size: 8pt)[#row.rule_id]),
        text(size: 8pt)[#row.title],
        text(size: 7.5pt, fill: good, weight: "bold")[#row.severity_label],
        text(size: 7.5pt, fill: muted)[#row.compliance],
      ))
      .flatten(),
  )
]

#if data.remaining.len() > 0 [
  #v(0.6cm)
  #heading(level: 1)[#text(size: 14pt, weight: "bold", fill: primary)[Remaining Open Items]]
  #v(0.25cm)
  #table(
    columns: (auto, 1fr, auto),
    stroke: rule-stroke,
    inset: 0.16cm,
    align: (left, left, left),
    table.header(
      text(size: 8pt, weight: "bold")[Rule],
      text(size: 8pt, weight: "bold")[Open Finding],
      text(size: 8pt, weight: "bold")[Severity],
    ),
    ..data.remaining
      .map(row => (
        box(text(size: 8pt)[#row.rule_id]),
        text(size: 8pt)[#row.title],
        text(size: 7.5pt, fill: warn, weight: "bold")[#row.severity_label],
      ))
      .flatten(),
  )
]

#v(0.5cm)
#block(fill: rgb("#F1F5F9"), inset: 0.45cm, radius: 3pt, width: 100%)[
  #text(size: 8pt, fill: muted)[
    Generated offline by the deterministic sec-kit audit engine. All evidence paths,
    credentials, tokens, and personal identifiers were scrubbed prior to rendering.
  ]
]
