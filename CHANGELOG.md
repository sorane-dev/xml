# Changelog

All notable changes to `sorane-xml`, `sorane-gov-xml`, and the public document viewer are documented here.

## Unreleased

- Extracted `sorane-xml`, `sorane-gov-xml`, and the public document viewer from [`sorane-dev/mark`](https://github.com/sorane-dev/mark) into a dedicated repository (`sorane-dev/xml`) with preserved git history, focused workspace `Cargo.lock`, dedicated CI/release workflows, and package-scoped CycloneDX 1.6 SBOM generation.
- Modularized `crates/sorane-gov-xml/wasm/viewer/viewer.mjs` into 7 focused ES modules under `viewer/modules/` with deterministic zero-dependency bundling in `assemble.mjs`.

## 0.12.0 (2026-12-25 — extracted from `sorane-dev/mark`)

- e-Gov official adoption readiness: XAdES-XL/A and PAdES-LT/LTA (`/DSS`) offline LTV verification, Strict-CSP split viewer bundle (`--strict-csp`, zero `'unsafe-inline'`, SHA-384 SRI, optional same-origin `--revocation-proxy`), multi-file & folder drop Virtual ZIP packaging, A4 print auto-fit, JIS X 8341-3:2016 AA accessibility alignment, and CycloneDX 1.6 SBOM generation.
- Prior release history (v0.1.0–v0.12.0) is preserved in [`sorane-dev/mark/CHANGELOG.md`](https://github.com/sorane-dev/mark/blob/main/CHANGELOG.md) and in this repository's git log.
