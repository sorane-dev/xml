# Zero-Trust Two-Lane Document Ingestion Reference

Reference implementation of the **Browser-Side Rendering + Zero-Trust Two-Lane Server Ingestion** architecture documented in [`docs/roadmap-v0.14-v1.0.md`](../../docs/roadmap-v0.14-v1.0.md).

## Why Two Lanes?

1. **XXE / XSLT RCE elimination**: Untrusted XML / ZIP documents are audited, verified, previewed, and CDR-disarmed inside the browser Web Worker (`@sorane/xml` WASM) instead of a server-side legacy XML/XSLT processor.
2. **Signature preservation vs. clean ingestion**: Because Content Disarm & Reconstruction (CDR) intentionally re-serializes XML (invalidating embedded XMLDSig signatures), production portals separate storage into two lanes:
   - **Lane A (Original Legal Evidence — WORM)**: Stores raw original bytes as an opaque blob keyed by `input_sha256` without ever invoking an unsafe XML parser.
   - **Lane B (Business Data — Clean IR / CDR)**: Re-runs `sorane-xml` server-side CDR/audit on the payload (zero trust in client claims), verifies `output_safe === true`, and ingests only the reconstructed clean XML or structured JSON IR into downstream databases or AI pipelines.

## Usage

Plug [`server.mjs`](./server.mjs) into Node 22, Cloudflare Workers, Deno, or Bun by supplying a `serverDisarm` function backed by `@sorane/xml` (`disarmDocumentJson` / `processDocumentJson`) or a native Rust `sorane-xml` service.
