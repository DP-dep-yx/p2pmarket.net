# p2pmarket.net — agent instructions

Decentralized trade protocol on Base L2. Live site served by the Cloudflare Worker in `worker/`.

## Design taste lock (read before ANY UI change)

The project has an established design system — do not re-derive or "freshen" it.

1. Before building, styling, restyling, or improving any UI in this repo, read `.tastemaker/style-lock.md` and reuse its exact tokens (palette, type, radii, spacing).
2. Run new UI through the **anti-slop gates** in the lock (numbered list at the bottom): no purple/indigo gradients, one hairline per element, no dead symmetry in narrative sections, no robots/humanoids in imagery, glow ≤16% background-only, dark labels on accent buttons, no unmeasured colors.
3. If the user pastes a reference/inspiration, extract its DNA and re-express it in OUR tokens — never import foreign palettes wholesale.
4. New images for the brand (banners, illustrations) follow the enterprise-infrastructure aesthetic; text on images must be verified character-by-character after generation.
5. When the user asks "why does this look AI-generated" — audit against the gate list and return a ranked punch list; do not edit until told.

## Operations

- Deploy: `cd worker && CLOUDFLARE_API_TOKEN=$(cat ~/.config/cloudflare/workers-token) npm run deploy` (static assets are synced from the repo root by `worker/scripts/sync-assets.mjs`; the sync excludes `.tastemaker/`, `AGENTS.md`, `README.md`, `worker/`).
- Contracts (Base mainnet + Sepolia addresses), the SIWE backend, and the MCP server (`mcp.p2pmarket.net`) are documented in `README.md` §6–7.
- Repo: `https://github.com/DP-dep-yx/p2pmarket.net`, branch `main`.
