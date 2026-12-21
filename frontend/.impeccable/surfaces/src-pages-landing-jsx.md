---
version: 1
slug: "src-pages-landing-jsx"
primary_target: "src/pages/Landing.jsx"
related_targets: ["src/components/landing","src/layout/TopBar.jsx"]
---

Scope: public landing page `/` (src/pages/Landing.jsx, src/components/landing/*, src/layout/TopBar.jsx). Mode: Persuade. The future operator console inherits the same world (the "tool").

Audience: hackathon judges, security/platform engineers, security leaders. Action: open the source on GitHub; "Request a scan" goes to GitHub issues until a backend flow exists. Proof on hand: the public repository only; demo and NIST results join later when the user says so. No invented customers, numbers or benchmarks; sample data is labelled.

Pinned by the user (redesign, replaces the canon build): "from [v0-flowf.vercel.app] apply the look, feel & typography & layout & design philosophy & basically everything else into what's currently built for the tool & colour combination" and "from [impeccable.style gallery 12383c9fd1f15e94, 'Stratum'] apply ... everything else ... for the overall layout". Confirmed: dark FlowForge colours on the landing page; "the tool" means both the hero visual and the future console.

## Direction contract

THESIS: A node-editor product drawn as an architectural page: FlowForge's dark, grey, mono-typed workflow canvas carries the product, placed inside Stratum's framed blueprint layout. The hero visual is Sentinella's own migration pipeline as a working node graph, not an illustration of one.

OWN-WORLD: Near-black neutral ground (#0a0a0a), node surfaces #121212, input wells #1f1f1f, 1px #262626 hairlines, dashed #525252 edges with round handles, dotted canvas. White primary button with black text; everything else grey. Colour only for state, always with a word: orange classical, blue hybrid, green PQC-preferred. Geist Mono for headings, labels, nav, buttons and data; Geist Sans for running paragraphs (translation: FlowForge has no prose). 4–8px radii, no glow. Page framed by vertical hairlines with crosshair marks; sections split by hairlines.

STORY: Find the crypto you didn't write, sort each service into auto-fix / proxy / plan-only, move it through reversible steps, act only inside a signed scope; then open the source.

FIRST VIEWPORT: Framed header (wordmark; Product, How it works, Security, Questions centred; boxed "Request a scan ↗"). Left: three-line mono headline, short subhead, white "View the source" and "How it works ↓". Right: dotted canvas with four nodes (Discover → Classify → Remediate → Ledger) joined by dashed edges, corner labels "estate / payments-api" and "Sample data". Under it, a three-cell strip (Discover · Remediate · Assure) spanning the frame.

FORM: seed: none (pinned) — "apply the look, feel & typography & layout & design philosophy & basically everything else". Signature interaction: the strip's cells select stages and light their nodes in the graph while the graph runs its classical → staged → hybrid loop; the scope panel runs the agent's real authorisation order (signatures, expiry, host, service) live as visitors change the request.

FINISH: unreviewed and undocumented is unfinished; this build ends with the finish review, the verdict, DESIGN.md, and every shipping raster carrying its provenance

ADAPTATIONS (cited after finish review):
- Hero graph stays 2x2, not FlowForge's free left-to-right layout: the hero's right column is about 550px, too narrow for four nodes in a row. Nodes are staggered 32px so every edge is an S-curve between handles, as in FlowForge.
- Stratum's blue accent band becomes FlowForge's white (the primary colour): "Every step reversible."
- FlowForge's zoom stack and minimap are left out: on a static figure they would be controls that do nothing.
