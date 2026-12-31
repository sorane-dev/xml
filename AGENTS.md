# AGENTS.md — `sorane-dev/xml`

This workspace provides `sorane-xml` (XML audit/CDR, XSLT 1.0, XMLDSig/XAdES, ASiC, TrustListPool, Strict-CSP viewer, `@sorane/xml` Wasm) and `sorane-gov` (Sans-IO Japanese e-Gov filing, e-Tax, eLTAX, and Law API v2).

- **Conformance Tier**: Tier 2 (Crypto / CBOM)
- **License**: `MIT OR Apache-2.0` (clean-room only; never copy code from `AGPL-3.0-only` or CLA-restricted repositories)

## Normative Hierarchy

Follow the `sorane-dev` English-canonical normative hierarchy hosted in [`sorane-dev/sorane`](https://github.com/sorane-dev/sorane):

1. **`SORANE-SEC-GL`**: https://sorane.dev/security/toc.html
2. **`SORANE-ARCH`**: https://sorane.dev/architecture/toc.html
3. **`SORANE-CODE`**: https://sorane.dev/coding-practice/toc.html

## Repository Invariants

- **Workspace direction (`ARCH-LIC-02`)**: `sorane-gov` depends unidirectionally on `sorane-xml` (and optionally `sorane-trust`); `sorane-xml` MUST NOT depend on `sorane-gov`.
- **Memory safety & XML CDR (`CODE-RUST-01`, `CODE-RUST-03`)**: Preserve `#![forbid(unsafe_code)]`, `#![cfg_attr(not(test), deny(clippy::unwrap_used, clippy::expect_used))]`, Sans-IO, `wasm32-unknown-unknown`, DTD/XXE/XInclude rejection, and C14N/depth/expansion budgets.
- **SemVer & Schema contracts (`CODE-TEST-02`)**: Follow [docs/v1-stability-policy.md](docs/v1-stability-policy.md); keep `#[non_exhaustive]` on extensible public types and keep `schemas/*.schema.json` (hosted at `https://sorane.dev/schemas/`) synchronized with `json_schema_contracts.rs` and `scripts/sync-wasm-loaders.mjs --check`.
- **Zero-upload Strict-CSP viewer (`CODE-WEB-01`)**: Preserve `connect-src 'none'` on standalone `viewer.html`, zero `'unsafe-inline'`, and SHA-384 verification on `viewer-strict`.

## Local Verification

```bash
cargo fmt --all --check
cargo clippy --locked --workspace --all-targets -- -D warnings
cargo check --locked --workspace --target wasm32-unknown-unknown --lib
cargo test --locked --workspace
```
