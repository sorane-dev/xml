# Same-Origin Revocation, AIA & Hash-Only TSA Proxy Reference (v2)

Reference implementation of the optional same-origin CRL/OCSP/AIA revocation and hash-only RFC 3161 TSA proxy contract documented in [`docs/egov-adoption-readiness.md`](../../docs/egov-adoption-readiness.md) and [`docs/roadmap-v0.14-v1.0.md`](../../docs/roadmap-v0.14-v1.0.md) for portals deploying the Strict-CSP public document viewer (`viewer-strict`).

## Build Viewer with Proxy Enabled

```bash
crates/sorane-xml/wasm/viewer/build.sh \
  --strict-csp \
  --revocation-proxy /api/revocation \
  --tsa-proxy /api/tsa \
  target/viewer-strict
```

## Endpoints

- `POST /api/revocation`: Accepts `certificates_sha256` (hash-routed CRL lookup), `ocsp_requests` (RFC 6960 DER forwarded to operator-allowlisted `responder_id`), and `aia_issuers` (allowlisted intermediate CA DER fetch), returning `{ crls, ocsp_responses, intermediates, server_time }`.
- `POST /api/tsa`: Accepts `{ tsa_id, tsq_der_base64 }` (hash-only RFC 3161 `TimeStampReq` DER) and returns `{ tsa_id, tsr_der_base64 }` for zero-upload client-side LTV evidence upgrading.

## Security Properties

- **Same-origin only**: The viewer refuses cross-origin proxy URLs (`url.origin === window.location.origin`).
- **Metadata minimization**: Only SHA-256 hashes, OCSP/TSA DER queries, and allowlisted IDs are sent—never document contents.
- **SSRF prevention**: [`worker.mjs`](./worker.mjs) never accepts raw URLs from clients; all upstream endpoints resolve exclusively through operator-allowlisted maps with `redirect: "error"` and strict byte caps.
- **Zero trust in the proxy**: Every returned CRL, OCSP, intermediate CA, and TSA DER blob is cryptographically verified inside the browser's Rust/Wasm engine against the configured trust anchors.
