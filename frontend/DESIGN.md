---
name: Sentinella
description: Post-quantum migration for the crypto you didn't write.
colors:
  ground: "#0a0a0a"
  panel: "#121212"
  raised: "#1a1a1a"
  well: "#1f1f1f"
  line: "#262626"
  edge: "#525252"
  dot: "#292929"
  ink: "#e6e6e6"
  muted: "#a3a3a3"
  faint: "#8a8a8a"
  primary: "#fafafa"
  primary-ink: "#0a0a0a"
  classical: "#e68a33"
  hybrid: "#6b93f0"
  pqc: "#2eb88a"
  refused: "#fb7185"
typography:
  display:
    fontFamily: "Geist Mono Variable, ui-monospace, monospace"
    fontSize: "clamp(2.1rem, 3.9vw, 3.4rem)"
    fontWeight: 500
    lineHeight: 1.08
    letterSpacing: "-0.05em"
  headline:
    fontFamily: "Geist Mono Variable, ui-monospace, monospace"
    fontSize: "clamp(1.75rem, 3vw, 2.5rem)"
    fontWeight: 500
    lineHeight: 1.15
    letterSpacing: "-0.04em"
  title:
    fontFamily: "Geist Mono Variable, ui-monospace, monospace"
    fontSize: "15px"
    fontWeight: 500
    lineHeight: 1.4
  lead:
    fontFamily: "Geist Variable, ui-sans-serif, system-ui, sans-serif"
    fontSize: "17px"
    fontWeight: 400
    lineHeight: 1.625
  body:
    fontFamily: "Geist Variable, ui-sans-serif, system-ui, sans-serif"
    fontSize: "16px"
    fontWeight: 400
    lineHeight: 1.625
  body-sm:
    fontFamily: "Geist Variable, ui-sans-serif, system-ui, sans-serif"
    fontSize: "14px"
    fontWeight: 400
    lineHeight: 1.625
  fine:
    fontFamily: "Geist Variable, ui-sans-serif, system-ui, sans-serif"
    fontSize: "13px"
    fontWeight: 400
    lineHeight: 1.5
  control:
    fontFamily: "Geist Mono Variable, ui-monospace, monospace"
    fontSize: "14px"
    fontWeight: 500
    lineHeight: 1.43
  nav:
    fontFamily: "Geist Mono Variable, ui-monospace, monospace"
    fontSize: "13px"
    fontWeight: 400
    lineHeight: 1.5
  label:
    fontFamily: "Geist Mono Variable, ui-monospace, monospace"
    fontSize: "12px"
    fontWeight: 400
    lineHeight: 1.33
  code:
    fontFamily: "Geist Mono Variable, ui-monospace, monospace"
    fontSize: "12.5px"
    fontWeight: 400
    lineHeight: "24px"
  data:
    fontFamily: "Geist Mono Variable, ui-monospace, monospace"
    fontSize: "11px"
    fontWeight: 400
    lineHeight: 1.45
rounded:
  sm: "2px"
  DEFAULT: "4px"
  md: "6px"
  lg: "8px"
  full: "9999px"
spacing:
  gutter: "24px"
  gutter-md: "40px"
  section: "96px"
  band: "80px"
  head-gap: "56px"
  node-gap-y: "48px"
  node-gap-x: "56px"
  node-pad: "12px"
components:
  button-primary:
    backgroundColor: "{colors.primary}"
    textColor: "{colors.primary-ink}"
    typography: "{typography.control}"
    rounded: "{rounded.md}"
    padding: "0 16px"
    height: "40px"
  button-primary-hover:
    backgroundColor: "#ffffff"
    textColor: "{colors.primary-ink}"
  button-secondary:
    backgroundColor: "{colors.panel}"
    textColor: "{colors.ink}"
    typography: "{typography.control}"
    rounded: "{rounded.md}"
    padding: "0 16px"
    height: "40px"
  button-secondary-hover:
    backgroundColor: "{colors.well}"
  button-header:
    backgroundColor: "{colors.panel}"
    textColor: "{colors.ink}"
    typography: "{typography.nav}"
    rounded: "{rounded.md}"
    padding: "0 14px"
    height: "36px"
  node:
    backgroundColor: "{colors.panel}"
    textColor: "{colors.ink}"
    rounded: "{rounded.md}"
  node-titlebar:
    textColor: "{colors.ink}"
    typography: "{typography.label}"
    padding: "0 12px"
    height: "40px"
  well:
    backgroundColor: "{colors.well}"
    textColor: "{colors.ink}"
    typography: "{typography.data}"
    rounded: "{rounded.DEFAULT}"
    padding: "6px 8px"
  chip-classical:
    textColor: "{colors.classical}"
    typography: "{typography.data}"
    rounded: "{rounded.DEFAULT}"
    padding: "2px 6px"
  chip-hybrid:
    textColor: "{colors.hybrid}"
    typography: "{typography.data}"
    rounded: "{rounded.DEFAULT}"
    padding: "2px 6px"
  chip-refused:
    textColor: "{colors.refused}"
    typography: "{typography.label}"
    rounded: "{rounded.DEFAULT}"
    padding: "2px 6px"
  chip-authorised:
    backgroundColor: "{colors.primary}"
    textColor: "{colors.primary-ink}"
    typography: "{typography.label}"
    rounded: "{rounded.DEFAULT}"
    padding: "2px 6px"
  tag-in-development:
    textColor: "{colors.faint}"
    typography: "{typography.data}"
    rounded: "{rounded.DEFAULT}"
    padding: "0 6px"
  canvas:
    backgroundColor: "{colors.ground}"
    rounded: "{rounded.lg}"
    padding: "16px 28px 20px"
  scope-panel:
    backgroundColor: "{colors.panel}"
    textColor: "{colors.ink}"
    rounded: "{rounded.lg}"
  segmented-option:
    backgroundColor: "{colors.panel}"
    textColor: "{colors.muted}"
    typography: "{typography.label}"
    rounded: "{rounded.md}"
    padding: "8px 12px"
  segmented-option-selected:
    backgroundColor: "{colors.well}"
    textColor: "{colors.ink}"
  band:
    backgroundColor: "{colors.primary}"
    textColor: "{colors.primary-ink}"
    padding: "80px 40px"
---

# Design System: Sentinella

## Overview

**Creative North Star: "The Node Editor in the Blueprint Frame"**

Sentinella is drawn as a working node editor set inside an architectural page. The tool half comes from FlowForge (bound by the user in PRODUCT.md's Brand Commitments): a near-black neutral ground, grey node surfaces with 40px title bars, darker input wells, 1px hairlines, dashed edges between round handles, and a dotted canvas. The page half comes from Stratum: a single framed column with vertical hairlines down both sides, sections ruled across it, crosshair marks where the rules meet the frame, and a heading-left / paragraph-right section opening. The product is never illustrated; it is shown as the graph it actually runs (discover, classify, remediate, ledger), with sample data labelled as such.

The system is grey by conviction. White is the one action and selection colour; every other surface is a step on a neutral ladder from #0a0a0a to #fafafa. Colour enters only to report a cryptographic state (classical, hybrid, post-quantum, refused) and always beside the word for that state, so nothing depends on hue. Mono type carries the machine voice (headings, labels, navigation, buttons, data); a sans carries the human explanation. Density is calm on the page and tight inside nodes, where 11px mono data sits in wells at 12px padding.

Depth is tonal, not lit: panels sit one step above the ground, wells one step above panels, and the only shadow is a single soft drop under graph nodes so they read as objects on the canvas. There is no glow, no gradient, and no accent hue. The same vocabulary (node, well, edge, canvas dots) is the contract for the future operator console.

**Key Characteristics:**
- Neutral grey ladder; white is the only action colour.
- State colour only for crypto state, always with its word.
- Geist Mono for structure and data, Geist Sans for prose.
- Node-editor components: title bar, wells, handles, dashed edges, dotted canvas.
- A 78rem framed column with vertical hairlines, crosshairs and border-top section rules.
- Radii of 4 to 8px; flat tonal layering with one soft node shadow.

## Colors

A neutral, near-black grey ladder with one white action colour and four state colours that only ever appear next to their own word.

### Primary
- **Plain White** (primary): the only action and selection colour. Fills the primary button, the selected-stage underline (an inset 2px bottom bar), the remediation progress pips, the "authorised" chip, the focus ring, and the full-bleed rollback band. Text on it is **Ground Black** (primary-ink). Hover goes to pure #ffffff.

### Tertiary
State colours, never decoration.
- **Classical Amber** (classical): a service or handshake still on classical key exchange (X25519, RSA). Text in this colour on a 10% tint of itself, with the word "classical".
- **Hybrid Blue** (hybrid): a hybrid post-quantum handshake (X25519MLKEM768). Text on a 10% tint, with the word "hybrid".
- **PQC Green** (pqc): reserved for the pqc_preferred state. Defined as a token, not used on the landing page; the console uses it the same way, text on a 10% tint with its word.
- **Refusal Rose** (refused): an authorisation the agent refused. Used only in the scope panel: the refused step, the "refused" chip, and a 10% tint on the manifest line that failed.

### Neutral
- **Ground Black** (ground): page background, canvas background, and the result box inside the scope panel. Also the text colour on white.
- **Node Grey** (panel): node bodies, the scope panel, secondary buttons, segmented options, the selected strip cell.
- **Raised Grey** (raised): token for a surface between panel and well; not used on the landing page. Reserve it for console surfaces that need a step above a panel without becoming a well.
- **Well Grey** (well): input wells inside nodes, unreached progress pips, hover fill for secondary buttons, the selected segmented option, the passing manifest line.
- **Hairline** (line): every 1px rule: page frame, section rules, node borders and title-bar dividers, list dividers, panel borders.
- **Edge Grey** (edge): dashed graph edges, crosshair marks, and the border of a selected segmented option.
- **Canvas Dot** (dot): the 1px dots of the canvas grid (16px pitch).
- **Ink** (ink): primary text, headings, the last line of a two-tone heading, active controls.
- **Muted** (muted): body prose, the first lines of two-tone headings, nav links at rest, icons.
- **Faint** (faint): metadata only: canvas corner labels, "in development" tags, sample-data notes, fine print, field legends. Never body copy.

### Named Rules
**The One White Rule.** White is the only colour that means "act" or "selected". No second accent, no coloured buttons, no coloured links.

**The Word Beside the Colour Rule.** A state colour never appears without the state's word next to it, and never on anything that is not a crypto or authorisation state. Remove the colour and the meaning must survive.

**The Grey Ladder Rule.** Surfaces step ground, panel, well (each one notch lighter); a component is placed by stepping, not by inventing a new grey.

## Typography

**Display Font:** Geist Mono Variable (with ui-monospace, monospace)
**Body Font:** Geist Variable (with ui-sans-serif, system-ui, sans-serif)
**Label/Mono Font:** Geist Mono Variable

**Character:** The mono is the tool talking: headings, labels, navigation, buttons and every piece of data. The sans is a person explaining: running paragraphs only, because FlowForge has no prose to borrow. Tabular numerals are on wherever mono is set.

### Hierarchy
- **Display** (500, clamp(2.1rem, 3.9vw, 3.4rem), 1.08, -0.05em): the hero headline only. Three lines, the first two in muted, the last in ink.
- **Headline** (500, clamp(1.75rem, 3vw, 2.5rem), 1.15, -0.04em): section headings, often two-tone (ink line, muted line). The white band runs a step larger (clamp(1.75rem, 3.2vw, 2.75rem), 1.12); the closing call to action a step smaller (clamp(1.6rem, 2.6vw, 2.25rem)).
- **Title** (mono 500, 15px): list-item headings such as the three remediation classes, and the wordmark (600).
- **Lead** (sans 400, 17px, 1.625): the hero subhead only, max 30rem.
- **Body** (sans 400, 16px, 1.625): section paragraphs, FAQ answers, max 24 to 40rem.
- **Body small** (sans 400, 14px, 1.625): strip cells, node prose, definition values, security points.
- **Control** (mono 500, 14px): buttons, text links with arrows, FAQ questions, strip-cell names.
- **Fine / Nav** (13px): nav links and the header button in mono; fine print and footer text in sans.
- **Label** (mono 400, 12px): field legends, definition terms, panel headers, segmented options, node title bars.
- **Code** (mono 400, 12.5px, 24px line): the scope manifest.
- **Data** (mono 400, 11px): everything inside a node body, canvas corner labels, state chips, "in development" tags.

### Named Rules
**The Machine Voice Rule.** If it is a heading, label, control, nav item or a value, it is mono. If it is a sentence of explanation, it is sans.

**The Two-Tone Heading Rule.** Multi-line headings split by colour, not weight: the setup line in muted, the claim in ink. Weight stays 500.

## Layout

The page is one framed column: `max-width: 78rem`, centred, with 1px hairline borders down both sides from md (768px) up. The sticky header repeats the same column and side rules so the frame runs from the top of the viewport. Every section is separated by a full-width `border-top` hairline; where a rule meets the frame, an 11px crosshair (edge grey, hidden below md) marks the junction.

Gutters are 24px, 40px from md. Sections run 96px top and bottom; the white band and closing call to action run 80px. A section opens with **SectionHead** (heading left, paragraph right, two equal columns from lg with a 64px gap) and its content follows 56px below. Split sections (the three classes, the FAQ) use a 5fr/7fr grid from lg, with the left column sticky in the classes section. Lists inside sections are ruled top and bottom with hairline dividers between items.

The hero is 5fr/6fr from lg: text left, graph canvas right. Below it a three-cell strip spans the frame, cells divided by hairlines. On mobile the strip stacks, the nav anchors drop to a second scrollable row under the wordmark (four items, no menu), and graphs reflow to one column with straight vertical edges.

Breakpoints are Tailwind's: sm 640px, md 768px, lg 1024px.

### Named Rules
**The Ruled Frame Rule.** Sections are separated by a hairline across the frame, never by background changes or spacing alone. The one exception is the white band.

## Elevation & Depth

Flat and tonal. Depth comes from stepping surfaces (ground, panel, well) and 1px hairlines. The only shadow is a soft drop under graph nodes so they sit on the canvas as objects. No glow, no coloured shadow, no hard offset shadow.

### Shadow Vocabulary
- **Node drop** (`box-shadow: 0 10px 15px -3px rgb(0 0 0 / 0.35)`): graph nodes on a dotted canvas only.
- **Selection underline** (`box-shadow: inset 0 -2px 0 var(--color-primary)`): the selected strip cell. A state marker, not elevation.

### Named Rules
**The One Shadow Rule.** Only nodes on a canvas cast a shadow. Panels, buttons and cards stay flat.

## Shapes

Small, firm corners: 4px for wells, chips and tags; 6px for buttons, nodes, segmented options and inline sample rows; 8px for canvases and the scope panel. Round shapes are reserved for graph handles (8px circles) and progress pips. The page frame and section rules are square. Edges are dashed (4 4) curves, 1.25px, non-scaling.

## Components

### Buttons
- **Shape:** gently squared (6px), 40px tall, 16px side padding, mono 14px medium, 8px icon gap.
- **Primary:** white fill, black text. One per view region: "View the source" in the hero and closing call to action. Hover to #ffffff.
- **Secondary:** panel fill, 1px hairline border, ink text; hover to well. The header's "Request a scan" is the 36px, 13px variant with a trailing up-right arrow.
- **Text link:** mono 14px ink with a trailing arrow icon, hover to white. Used for in-page jumps ("How it works ↓").
- **Focus:** a global 2px white outline, 3px offset, 4px radius.

### Chips and tags
- **State chip:** mono 11px, 4px radius, 2px by 6px padding, text in the state colour on a 10% tint of itself, containing the state word ("classical", "hybrid", "classical, no PQC").
- **Neutral chip:** the same shape with a hairline border and muted text ("proxy", "plan").
- **In-development tag:** mono 11px faint text, a 1px hairline border and 4px radius when it stands alone in a row; borderless and right-aligned as the aside of a node title bar. It marks every feature that is not built yet, wherever that feature is named.

### Node
The FlowForge node is the system's signature unit. A panel-grey body, 1px hairline border, 6px radius and the node drop shadow. A 40px title bar, divided from the body by a hairline, holds a 14px muted icon, the name in mono 12px ink, and an optional aside pushed right in mono 11px faint (a mode such as "proxy", or "in development"). The body pads 12px and stacks its contents 8px apart in mono 11px.
- **Wells:** inputs and values sit in well-grey rows, 4px radius, 6px by 8px padding, ink text, with a state chip pushed right when the value has a state.
- **Handles and edges:** connections are drawn only with the shared `Edge` (src/components/landing/ui.jsx): a dashed edge-grey path ending in two 8px round handles, anchored on the title-bar centre line (19px from the top) when running sideways and 24px in from the left when running down.
- **Lit:** the node whose stage is selected switches its border to #737373. Nodes outside the selection fade title and body to 35% opacity; the border and surface stay.

### Graph canvas
A ground-black field with the `canvas-dots` grid (1px dots, 16px pitch), a hairline border and 8px radius, 16px top and 20px to 28px side padding. Corner labels sit top-left and top-right in mono 11px faint (a path such as "estate / payments-api", and "Sample data" whenever the content is illustrative). Graphs are figures: the canvas is aria-hidden and a screen-reader caption narrates the same story.
- **Hero adaptation:** the four nodes sit in a 2x2 grid (the right column is about 550px, too narrow for a row). Nodes in a row are staggered 32px, so every sideways edge is an S-curve between handles. Below sm the grid is one column with straight vertical edges.
- **Pipeline adaptation:** wide surfaces lay nodes left to right with straight edges (four columns from lg), stacking vertically below.

### Stage strip
A row of toggle buttons (aria-pressed) spanning the frame under the hero, divided by hairlines. Each cell: mono 14px name with a muted icon, then sans 14px muted description. Hover fills panel at 60%; selected fills panel and carries the white inset underline, and lights the matching nodes in the graph above.

### Scope panel
An 8px panel with a hairline border and three bands: a header bar (file icon, filename in ink, "Interactive · sample manifest" right in faint), a body split in two from lg (numbered manifest code on the left, controls on the right), and a footer note with an info icon. Controls are segmented radio groups. The result box is ground-black with a hairline border: the checks in order, each with a check, cross or dash icon and screen-reader text ("passed", "refused", "not reached"), then a verdict chip ("authorised" white, "refused" rose) and the message. The result region is a polite live region. The manifest line a check points at is highlighted in well (pass) or a 10% rose tint (refused).

### Segmented control
Radio inputs rendered as option labels: panel fill, hairline border, 6px radius, 8px by 12px padding, mono 12px muted. Checked moves to well fill, edge-grey border and ink text. Keyboard focus draws the white outline on the label.

### Navigation
Sticky header on ground with a hairline bottom rule, 64px tall, inside the framed column. Wordmark left (a white rounded tile with a black ring-and-dot mark, then "Sentinella" in mono 15px semibold), four anchors centred in mono 13px muted (hover to ink), the header button right. Below lg the anchors wrap to a second horizontally scrolling row. The footer repeats the wordmark with mono 12px links.

### FAQ
Native `details` rows between hairline dividers. Question in mono 14px ink with a muted plus icon that rotates 45 degrees when open (200ms, only when motion is allowed); answer in sans 16px muted, max 40rem.

### White band
Stratum's accent band, translated into FlowForge's one colour: a full-bleed white section (80px vertical padding) with crosshairs at its top corners. Heading in black, second line #525252; paragraph #404040; the state sequence drawn as mono 12px pills with #d4d4d4 borders joined by #a3a3a3 connectors. One per page, reserved for the single promise the page must not lose ("Every step reversible.").

### Motion
- **Graph loop:** the hero graph advances one scripted event every 1100ms, holds five ticks on the finished run, then replays. New well rows enter with `row-in` (4px rise and fade, 420ms, cubic-bezier(0.16, 1, 0.3, 1)); progress pips fill over 700ms; lit and dim changes take 300ms.
- **Edge flow:** dashed edges march (`stroke-dashoffset` to -16 over 1.4s, linear, infinite).
- **Reduced motion:** with `prefers-reduced-motion: reduce`, the graph renders its finished state with no timer, `row-in` and `edge-flow` do not run, smooth scrolling is off, and the FAQ icon does not animate. Every animation is opt-in under `prefers-reduced-motion: no-preference` or `motion-safe`.

### Accessibility
WCAG 2.2 AA is the floor. Muted and faint text clear 4.5:1 on ground, panel and well; state text is paired with its word; every interactive control has the global white focus ring; toggles expose `aria-pressed`, radios are real inputs, the scope result is a live region, and decorative icons, edges and canvases are aria-hidden with a text equivalent. Anchored sections offset for the sticky header (4.5rem scroll margin).

## Do's and Don'ts

### Do:
- **Do** keep white (#fafafa) as the only action and selection colour: primary button, selected underline, progress, focus ring, "authorised".
- **Do** put the state word beside every state colour, as text on a 10% tint of that colour.
- **Do** set headings, labels, nav, buttons and data in Geist Mono, and running prose in Geist Sans.
- **Do** build tool surfaces from the node vocabulary: 40px title bar (icon, name, aside), well rows, round handles, dashed edges via the shared `Edge`, and the `canvas-dots` field. The operator console reuses this vocabulary rather than inventing cards.
- **Do** place every page section inside the 78rem framed column and separate sections with a border-top hairline, with crosshairs where rules meet the frame.
- **Do** open sections with SectionHead: heading left, paragraph right.
- **Do** label anything illustrative as "Sample data" and anything unbuilt as "in development".
- **Do** gate every animation behind `prefers-reduced-motion: no-preference` and render the finished state when motion is reduced.
- **Do** stagger nodes in a constrained grid by 32px so sideways edges read as S-curves.

### Don't:
- **Don't** add a second accent hue, coloured buttons, gradients or glows.
- **Don't** use classical, hybrid, pqc or refused colours for decoration, emphasis or branding.
- **Don't** use faint (#8a8a8a) for body copy; it is for metadata only.
- **Don't** add shadows to anything but nodes on a canvas.
- **Don't** add controls that do nothing on a static figure (zoom stacks, minimaps).
- **Don't** use more than one white band per page.
