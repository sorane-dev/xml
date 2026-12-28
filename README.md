# soraneXML

Clean-room, `#![forbid(unsafe_code)]`, permissive-licensed (`MIT OR Apache-2.0`) Rust & WebAssembly suite for XML security auditing, Content Disarm & Reconstruction (CDR), pure-Rust XSLT 1.0 rendering, XMLDSig / XAdES / PAdES signature verification, international & Japanese public-document inspection, and the offline / Strict-CSP Japanese public document viewer (`公文書ビューア`).

Extracted from [`sorane-dev/mark`](https://github.com/sorane-dev/mark) so that XML processing, cryptographic signature verification, SBOMs, and the public document viewer evolve with a focused, minimal supply chain and independent release cycle.

## Crate & Package

| Crate / Package | Purpose |
| --- | --- |
| [`crates/sorane-xml`](crates/sorane-xml/README.md) (`@sorane/xml`) | Unified XML security auditor (`audit_xml_security`), CDR disarmer (`disarm_xml` / `disarm_svg` / `disarm_zip`), pure-Rust XSLT 1.0 renderer, XMLDSig / XAdES / RFC 3161 / PDF (PAdES) verifier, international XML formats (ISO 20022, UBL/Peppol/JP PINT, FHIR, XBRL/iXBRL, LandXML/KML/GPX, CycloneDX/SPDX/JVN/SCAP, JATS/TEI/EPUB, SAML/XACML), Japanese public-document formats & CA trust anchors (`jp-gov`, `jp-trust-anchors`: e-Gov, e-Tax, eLTAX, MynaPortal, MOJ, JMA, PMDA, GPKI/LGPKI/MOJ CRCA/JPKI), CLI (`sorane-xml`), optional `sorane-mark` `FenceRenderer` adapter, and the offline / Strict-CSP **公文書ビューア** (`viewer.html` & `viewer-strict`). |

> Note: The legacy `sorane-gov-xml` / `@sorane/gov-xml` facade crate has been merged into `sorane-xml` / `@sorane/xml`.

## Quick Start

```sh
# Static XXE / XInclude / XSLT / ZIP / XSW security audit
cargo run --locked -p sorane-xml --features cli -- audit untrusted.xml --json

# Inspect and verify XML / e-Gov ZIP / PDF documents (single file or batch directory)
cargo run --locked -p sorane-xml --features cli -- inspect notice.xml --json
cargo run --locked -p sorane-xml --features cli -- verify signed-notice.xml --trust-anchor root.pem --ltv-bundle ltv-evidence-bundle.json
cargo run --locked -p sorane-xml --features cli -- verify ./documents --format sarif
cargo run --locked -p sorane-xml --features cli -- diff before.xml after.xml
cargo run --locked -p sorane-xml --features cli -- list-formats --json

# Build the standalone offline public document viewer (viewer.html)
crates/sorane-xml/wasm/viewer/build.sh target/viewer.html

# Build the Strict-CSP split viewer bundle (zero 'unsafe-inline', SHA-384 SRI, SHA256SUMS.txt)
crates/sorane-xml/wasm/viewer/build.sh --strict-csp target/viewer-strict

# Generate a SHA-384 signed XSL / xml_view catalog manifest for --xsl-catalog
node scripts/build-xsl-catalog.mjs ./catalog --out ./catalog/manifest.json

# Generate a package-scoped CycloneDX 1.6 SBOM
node scripts/generate-sbom.mjs --package sorane-xml --features local-viewer --target wasm32-unknown-unknown target/sorane-xml.cdx.json
```

## Documentation

- [`sorane-xml` Guide (General-Purpose & Japanese Official XML)](docs/gov-xml-guide.md)
- [アーキテクチャ・セキュリティ設計書（Pure Rust / Wasm 構成と Xalan-J 等との安全性比較）](docs/architecture-and-security-design.md)
- [e-Gov・行政ポータル向け公文書ビューア導入ガイド（Adoption Readiness）](docs/egov-adoption-readiness.md)
- [改善ロードマップ & ブラウザ×サーバー連携アーキテクチャ設計（v0.14–v1.0）](docs/roadmap-v0.14-v1.0.md)
- [v1.0 Stability & SemVer Policy](docs/v1-stability-policy.md)
- [Security Policy & Supply-Chain Governance](SECURITY.md)
- [`sorane-xml` Crate README](crates/sorane-xml/README.md)
- [`@sorane/xml` WebAssembly README](crates/sorane-xml/wasm/README.md)
- [Official JSON Schemas (`schemas/`, Draft 2020-12)](schemas/): `gov-document`, `verification-report`, `ltv-evidence-bundle`, `cdr-disarm-report`, `semantic-diff`, `xsl-catalog-manifest`, `font-bundle-manifest`, `xml-view`
- [Markdown Fence Showcase (`sorane-mark` adapter)](examples/gov-xml-showcase.md)
- [Same-Origin Revocation / AIA / Hash-Only TSA Proxy Reference](examples/revocation-proxy/README.md)
- [Full-Document Bunsen Mincho Font Subset Proxy Reference](examples/font-subset-proxy/README.md)
- [Zero-Trust Two-Lane Ingestion Reference](examples/two-lane-ingestion/README.md)

## License

Licensed under either the [MIT license](LICENSE-MIT) or the [Apache License, Version 2.0](LICENSE-APACHE), at your option.
