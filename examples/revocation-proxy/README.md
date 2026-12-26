# Same-Origin Revocation Proxy Reference (`--revocation-proxy`)

Reference implementation of the optional same-origin CRL/OCSP revocation proxy contract documented in [`docs/egov-adoption-readiness.md`](../../docs/egov-adoption-readiness.md) for portals deploying the Strict-CSP public document viewer (`viewer-strict`).

## Build Viewer with Proxy Enabled

```bash
crates/sorane-xml/wasm/viewer/build.sh \
  --strict-csp \
  --revocation-proxy /api/revocation \
  target/viewer-strict
```

## Security Properties

- **Same-origin only**: The viewer refuses cross-origin proxy URLs (`url.origin === window.location.origin`).
- **Metadata minimization**: Only SHA-256 certificate fingerprints (`certificates_sha256`) are sent—never document contents.
- **SSRF prevention**: [`worker.mjs`](./worker.mjs) fetches only operator-allowlisted CRL URLs (`REVOCATION_CRL_URLS` or `DEFAULT_CRL_ALLOWLIST`) with `redirect: "error"` and a 16 MiB size limit.
- **Zero trust in the proxy**: Every returned CRL/OCSP DER blob is cryptographically verified inside the browser's Rust/Wasm engine against the configured trust anchors.
