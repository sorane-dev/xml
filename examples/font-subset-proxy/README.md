# Same-Origin Full-Document Bunsen Mincho (文選明朝) Font Subset Proxy Reference

Reference handler for `build.sh --strict-csp --font-proxy /api/font-subset` designed to pair with [`sorane-dev/font`](https://github.com/sorane-dev/font) (`sorane-font`).

## Why Full-Document Subsetting?

Applying a specialized font (such as Bunsen Mincho / 文選明朝) only to isolated IVS/gaiji `<span>` tags produces visually jarring glyph-weight and proportion mismatches inside names and prose. Instead:

1. **Dynamic Subset Mode (`--font-proxy /api/font-subset`)**: The browser collects all unique characters + IVS sequences across the entire rendered document (typically 300–1,200 characters), POSTs the sorted codepoint set to `/api/font-subset`, and applies the resulting ~40–150 KB WOFF2 uniformly across the entire preview document.
2. **Static Chunk Bundle Mode (`--font-bundle /fonts/bunsen-manifest.json`)**: For zero-backend static hosting (`sorane.dev` / Cloudflare Pages / intranet), pre-slice Bunsen Mincho into base-grouped WOFF2 chunks (where every base character's full IVS `cmap` format 14 variations live in the same chunk as its base character) with SHA-384 hashes in `bunsen-manifest.json`.
3. **Standalone Offline `viewer.html`**: Remains lightweight with zero bundled font bloat—uses locally installed `Bunsen Mincho` / `IPAmjMincho` or a user-selected local `.woff2`/`.ttf`/`.otf` file (with optional `build.sh --embed-font` for air-gapped LGWAN single-file builds).
