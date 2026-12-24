---
version: 1
slug: "src-console-consoleapp-jsx"
primary_target: "src/console/ConsoleApp.jsx"
related_targets: ["src/console","src/pages/Login.jsx"]
---

## Scope

The operator console: `/login` and `/app/*` (Overview, Estate, Inventory, Remediation, Ledger). Mode: Operate. Lazy-loaded so `/` ships marketing only.

## Audience and job

Security and platform engineers running a migration: see what was found and by which method, read the CBOM, move one service at a time through `discovered → staged → hybrid → pqc_preferred → classical_deprecated` and back, watch live handshakes, and check the ledger. Viewers read; operators and admins act.

## Constraints

- Backend-confirmed truth: no optimistic updates on remediation or policy actions; a card shows "pending" until the gateway answers.
- Every gateway read route except `/api/stream` serves built-in sample data until the Postgres store is wired: one persistent "Sample data" marker in the top bar (user decision, 2026-12-23).
- Ledger reads return 501 (storage and signed tree head pending): the ledger timeline says so with the gateway's own message; health comes from the stream.
- Policy has no read route: the toggle cannot show the current setting and says so.
- Full-width tool frame, not the landing page's 78rem column (user decision, 2026-12-23).

## Direction contract

THESIS: The console is the landing page's node editor put to work. It refuses the category default of a sidebar, a grid of same-size KPI cards and a chart library's palette; every panel is a FlowForge node (40px title bar, wells, hairlines) and every state colour sits beside its word.

OWN-WORLD: Near-black grey ladder (ground, panel, well), 1px hairlines, white as the only action and selection colour, amber/blue/green/rose only for classical/hybrid/pqc/refused with the word. Geist Mono for every label, value, control and table cell; Geist Sans only for sentences. Nodes with title bars, data in wells, dashed edges between round handles on a dotted canvas for the dependency graph.

STORY: An engineer opens the console, sees at once how much of the estate is still classical and whether handshakes are flowing, drills into a service or finding, and moves one migration a step forward or back, trusting that what the screen says is what the backend confirmed.

FIRST VIEWPORT: Full-width sticky bar (wordmark, five mono tabs with a white inset underline on the active one, stream status word, "Sample data" marker, account menu with role). Overview below it: a hairline-divided state strip (coverage, findings by risk, classical/hybrid/pqc share as a segmented bar with words, open remediations), then a two-column row: the live handshake node (per-10s bars by outcome, legend with words) left, a migrations node and the ledger node right.

FORM: Spec-pinned structure (frontend spec §5B–F: ConsoleTopBar tabs, KPI row, DiscoveryTable, MethodCoverageBars, DependencyGraph, CbomBrowser with a FindingDrawer that opens from the top, ClassTabs, MigrationCard, PolicyToggle, PlanList, LedgerTimeline, HealthPanel). seed: none (pinned) — "Top-bar only", "FindingDrawer — opens from the top (not a side panel)", "UI only reflects backend-confirmed state". Signature interaction: the MigrationCard's lifecycle pips; an action turns the target pip into a pulsing "pending" well until the gateway confirms, then the pip fills white. Motion grammar: 150–250ms state transitions only, the edge-flow march on graph edges, all behind prefers-reduced-motion.

FINISH: unreviewed and undocumented is unfinished; this build ends with the finish review, the verdict, DESIGN.md, and every shipping raster carrying its provenance

## Unresolved

- Findings table virtualisation waits for real volumes (cursor pagination first).
- Dependency graph's remediation-order overlay waits for the orchestrator's ordering.
