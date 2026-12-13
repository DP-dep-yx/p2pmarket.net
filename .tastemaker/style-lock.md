# Style lock — p2pmarket.net

Established: 2026-11-29. Source: Aurora design system of the shipped platform (single `index.html`, CSS custom properties), verified against the live site. Adapted from the `tastemaker` style-lock format (codeswithroh/tastemaker, MIT).

> **Rule of the lock:** every future UI change in this repo reuses these exact tokens. Do not re-derive a palette or type pairing from scratch — that drift is what this file exists to prevent. New sections/components must pass the anti-slop gates at the bottom before shipping.

## Palette

- Background: `#0c1214` (role: page backdrop, dark teal-black)
- Surface: `#152024` (role: panels, cards, input fields)
- Surface high: `#1c2a30` (role: dropdowns, elevated rows, search results)
- Text primary: `#edf3f5` (role: headings, strong copy)
- Text muted: `#94a8b0` (role: secondary copy, descriptions)
- Primary / cyan: `#63c7d6` (role: links, accents, chips, focus)
- Tertiary / mint: `#87d69b` (role: success, verified states, seller accents)
- Warning / amber: `#e8b954` (role: demo badges, caution)
- Error / rose: `#f27474` (role: failures, reverts)
- On-primary label: `#0c1214` (dark text on cyan/mint buttons)
- Outline: `#38515c` (role: strong hairline) · Outline-variant: `#213138` (role: default 1px hairline)

Aurora glows (background only, never on text): cyan radial top-left, mint radial bottom-right, opacity 10–16%.

## Color contract (measured 2026-11-29, WCAG)

- Text-safe (≥4.5): text/bg 16.85 · text/surface 14.83 · text/surface-high 13.17 · muted/bg 7.63 · muted/surface 6.71 · cyan/bg 9.59 · cyan/surface 8.44 · cyan/surface-high 7.5 · mint/bg 10.9 · mint/surface 9.59 · amber/bg 10.34 · amber/surface 9.1 · error/bg 6.77
- On-primary: bg/cyan 9.59 · bg/mint 10.9 — dark labels on accent buttons are safe.
- Decorative (<3.0): aurora glow layers — background use only.

Practical read: **every palette pair we ship is text-safe.** Even `muted` on surfaces clears 4.5:1. Keep it that way: new colors must be measured before use, not assumed.

## Typography

- Headline + body: Inter (400/500/600/700/800)
- Labels, data, code, chips: JetBrains Mono (400/500/600), uppercase + letterspacing `0.06em` for kickers
- Scale: fluid clamps (`--display-size` … `--label-size`), body base 16px, headings track `-0.025em`

## Shape language

- Radius: 0.5rem controls · 0.75rem panels · full (999px) chips/pills
- Depth: **no shadows as decoration**. Panels are flat surfaces separated by 1px hairlines; the only soft shadow allowed is on floating/sticky elements (e.g. the pinned search strip).
- Borders: exactly **one** border per element. No frame-in-frame, no card-in-card double outlines.

## Density & spacing

- Base unit 4pt (`--space-xs` … `--space-3xl`); sections breathe with `--space-2xl`
- Marketing grids: asymmetric splits (7/5, 0.95/1.05), never mechanically equal thirds on narrative rows
- Icons: lucide, small (14–16px), stroke-inherited colors

## Motion

- Micro-transitions only: `--dur-micro` on hover/border/color; smooth scroll for in-page jumps; reveal-on-scroll (`IntersectionObserver`) adds `is-visible` once — no looping animations, no parallax.

## Anti-slop gates (check before shipping any UI change)

1. **No purple/indigo/violet gradients.** Palette is teal-black + cyan + mint. "AI-slop indigo" is the single fastest way to make the platform look generated.
2. **One hairline per element.** If a change stacks borders, double frames or shadow+border on the same card — redo it.
3. **No dead symmetry in narrative sections.** Hero/roles/toolkit rows are asymmetric splits with varied content; only data tables may be strictly regular.
4. **No robots, no humanoids, no glowing brains** in imagery. Enterprise-infrastructure aesthetic: panels, hairlines, node graphs, holographic data cards (see `og-banner.jpg`, `v2-01…07.jpg`).
5. **Glow ≤ 16% opacity, background only.** If text sits on a glow, add a scrim first.
6. **Buttons carry dark labels** (`#0c1214`) on cyan/mint fills — never white-on-cyan.
7. **No new accent colors** without a measured contrast entry added to the contract above.

## Light theme (default since 2026-12-12; dark above is the opt-in variant)

The site loads light by default; a header toggle switches to the dark palette above and stores the choice in `localStorage` (`p2p-theme`). Both pages carry `class="theme-light"` on `<html>`; removing it gives the dark palette. Tokens live in `assets/styles.css` under `:root.theme-light`.

- Background `#f6f7f9` · Surface (panels, bands) `#ffffff` · Surface low `#eef1f5` · Surface high `#e4e9ef`
- Text `#0f1b2d` · Muted `#46566a`
- Primary (deep blue) `#1d4f91` · Verified / success `#17714a` · Caution `#8a5d00` · Error `#b3261e`
- Outline `#b4bfcc` · Outline-variant `#dbe1e9` · Form-control border `#76859a`
- On-primary label is **white** on the deep-blue fill (the dark-label rule applies to the cyan/mint fills of the dark theme).
- Labels and kickers use Inter (600, uppercase, `0.07em`); JetBrains Mono stays for addresses and code only.
- No decorative shadows in the light theme either; separation is tone plus 1px hairlines.

Measured contrast (WCAG): text/bg 16.12 · text/surface 17.28 · muted/bg 7.0 · muted/surface 7.5 · primary/bg 7.59 · primary/surface 8.14 · green/bg 5.6 · green/surface 6.0 · amber/bg 5.37 · amber/surface 5.76 · error/bg 6.1 · white/primary 8.14 · control border/surface 3.76 (≥3:1 non-text). Every text pair is ≥4.5:1.

## Page structure

- `financing.html` (`/financing`; `/` redirects here) — borrower-facing financing page (hero, how it works, validation, transparency, foundation, request form).
- `marketplace.html` — the marketplace and trade protocol detail (benefits, pricing, $1 registration)
- `how-it-works.html` — how the marketplace works: plain-English basics, glossary, node architecture, step-by-step role walkthrough, MCP & CLI toolkit, security. Served at `/marketplace` in production (Workers Assets strips `.html`); keep `marketplace.html` in links so the plain static preview works.
- `assets/styles.css`, `assets/app.js` — shared styles and script for both pages.

## Assets already on-brand

`og-banner.jpg` (social card, 1200×630) · `v2-01.jpg … v2-07.jpg` (X thread series, 1200×675) · `favicon.svg`.
