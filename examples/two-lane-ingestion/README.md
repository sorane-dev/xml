# Zero-Trust Two-Lane Document Ingestion Reference

Reference implementation of the **Browser-Side Rendering + Zero-Trust Two-Lane Server Ingestion** architecture documented in [`docs/roadmap-v0.14-v1.0.md`](../../docs/roadmap-v0.14-v1.0.md).

## Why Two Lanes?

1. **XXE / XSLT RCE elimination**: Untrusted XML / ZIP documents are audited, verified, previewed, and CDR-disarmed inside the browser Web Worker (`@sorane/xml` WASM) instead of a server-side legacy XML/XSLT processor.
2. **Signature preservation vs. clean ingestion**: Because Content Disarm & Reconstruction (CDR) intentionally re-serializes XML (invalidating embedded XMLDSig signatures), production portals separate storage into two lanes:
   - **Lane A (Original Legal Evidence — WORM)**: Stores raw original bytes as an opaque blob keyed by `input_sha256` without ever invoking an unsafe XML parser.
   - **Lane B (Business Data — Clean IR / CDR)**: Re-runs `sorane-xml` server-side CDR/audit on the payload (zero trust in client claims), verifies `output_safe === true`, and ingests only the reconstructed clean XML or structured JSON IR into downstream databases or AI pipelines.

## Usage

Plug [`server.mjs`](./server.mjs) into Node 22, Cloudflare Workers, Deno, or Bun by supplying a `serverDisarm` function backed by `@sorane/xml` (`disarmDocumentJson` / `processDocumentJson`) or a native Rust `sorane-xml` service.

## Lane C: Browser-to-Server Render Submission (ADR-003)

[`server.mjs`](./server.mjs) also exports `createRenderSubmissionHandler` implementing the ADR-003 Lane C presentation store for browser-rendered OOXML / PDF / XML outputs (`Strict-CSP HTML`, `Strict-CSP SVG`, `IR JSON`, thumbnails, or `PDF/A`):

- **Mode A (`mode: "mode_a"`, primary)**: Applicant browser submits `{ original_base64, rendered_base64, envelope }`. The server always runs `serverSanitize` and deterministically recomputes the output from Lane A original bytes via `serverRecompute`, promoting `trust_state` to `"server_verified"` only on exact SHA-256 + `options_sha256` match (blocking Split-View spoofing with HTTP `422`).
- **Mode B (`mode: "mode_b"`)**: Authenticated staff browser registers a cached render (`trust_state: "staff_cached"`) after `authorizeStaff` and `serverSanitize`.
- **Mode C (`mode: "mode_c"`)**: Applicant signs the rendered payload as the legal original (`trust_state: "applicant_signed_render"`) verified via `verifyApplicantSignature`.

### Wiring Mode A with the Native `sorane-xml` CLI

```js
import {
  createRenderSubmissionHandler,
  createSoraneCliRenderRecomputer,
} from "./server.mjs";

const handleModeA = createRenderSubmissionHandler({
  mode: "mode_a",
  serverSanitize: async (bytes) => ({ safe: true, cleanBytes: bytes }),
  serverRecompute: createSoraneCliRenderRecomputer({ binPath: "sorane-xml" }),
});
```

For standalone verification against `sorane-xml verify-render --json`, use `createSoraneCliRenderVerifier({ binPath: "sorane-xml" })`.
In `viewer-strict`, set `data-render-endpoint="/api/render-submit"` on `<html>` (same-origin only) to enable direct Lane C submission from the OOXML export panel.
