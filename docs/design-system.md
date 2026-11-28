# Privo Design System

Privo uses one unified **matte dark** visual language across the landing page
(`privo.club`), the gateway root (`/`), server-rendered auth/OAuth pages
(`/admin/signin`, `/connect/*`, `/oauth/authorize`), and the embedded Admin UI
(`/admin/*`).

All assets are self-hosted with zero external CDNs and strict Content-Security-Policy
headers (`default-src 'none'` on gateway pages, `default-src 'self'` on `site/`).

## Source of truth

Canonical design assets live in `design/`:

- `design/tokens.css` — CSS custom properties for surfaces, borders, ink, brand,
  protocol semantics, typography, radii, and layout.
- `design/brand/favicon.svg` — The Privo coral-to-amber rounded `P` mark.
- `design/fonts/` — Self-hosted `Geist` (400, 500, 600, 700) and `Geist Mono` (400)
  `.woff2` files (~149 KB total).

Because `site/Dockerfile` builds from `site/` alone and the Go binary embeds
`internal/web/assets/` + `web/dist/`, run:

```sh
make design-sync   # copy canonical tokens, mark, and fonts to site/ and internal/web/
make design-check  # verify synced copies match design/ byte-for-byte
```

## Palette & semantics

| Token | Value | Usage |
| --- | --- | --- |
| `--bg` | `#090a0c` | Primary canvas |
| `--surface` (`--card`) | `#0e1014` | Panels, cards, sidebar |
| `--surface-2` | `#14171d` | Elevated panels, inputs, hover rows |
| `--surface-3` | `#1b1f27` | Active pills, pressed surfaces |
| `--code-bg` | `#060709` | Code blocks, JSON arguments, schema diffs |
| `--line` / `--line-2` | `rgba(255,255,255,0.08 / 0.15)` | Hairline borders & interactive frames |
| `--fg` | `#f3f4f6` | Headings, primary values, monochrome primary CTA bg |
| `--text` | `#949ba6` | Body copy, secondary labels |
| `--muted` | `#646b77` | Metadata, table column headers, group kickers |
| `--brand` | `#ff7a59` | Privo coral — focus rings, active nav cue, brand mark |
| `--ok` / `--ok-bg` / `--ok-line` | `#34d399` | Allow decisions, healthy/up servers, positive diffs |
| `--ask` / `--ask-bg` / `--ask-line` | `#fbbf24` | Pending approvals, review badges, warnings |
| `--deny` / `--deny-bg` / `--deny-line` | `#f87171` | Denials, blocked/down servers, destructive actions |

## Typography

- **UI sans:** `Geist` (`--sans`), crisp negative tracking on headings (`-0.03em` on `h1`),
  `font-variant-numeric: tabular-nums` on KPI counts, timestamps, and telemetry tables.
- **Technical / protocol:** `Geist Mono` (`--mono`) for tool names (`alias__tool`),
  server URLs, token prefixes, JSON arguments, schema diffs, and sidebar section kickers.

## Admin UI shell (Grouped Sidebar)

The Admin UI (`web/src/app.tsx`) uses a fixed 236px left sidebar on desktop and a
collapsible slide-over drawer on mobile (`<= 860px`), organizing pages into three
role-filtered groups (empty groups are omitted automatically):

- **Workspace:** Start, Approvals, Connections, Tokens
- **Gateway:** Servers, Rules, Teams, People, Clients
- **Observe:** Activity

## Controls & interaction principles

- **Primary actions** use monochrome high contrast (`--fg` background, `--bg` text)
  rather than loud colored fills; semantic tints (`--ok`, `--ask`, `--deny`) are
  reserved for protocol state and explicit approve/deny decisions.
- **Focus rings** always use `2px solid var(--brand)` with `2px` offset (`:focus-visible`).
- **No inline styles or scripts:** every component uses semantic CSS classes; `web/`
  never injects raw HTML (`web/src/source.test.ts`).
