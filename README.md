# soraneXML

Clean-room, `#![forbid(unsafe_code)]`, permissive-licensed (`MIT OR Apache-2.0`) Rust & WebAssembly suite for XML security auditing, Content Disarm & Reconstruction (CDR), pure-Rust XSLT 1.0 rendering, XMLDSig / XAdES / PAdES signature verification, international & Japanese public-document inspection, and the offline / Strict-CSP Japanese public document viewer (`公文書ビューア`).

Extracted from [`sorane-dev/mark`](https://github.com/sorane-dev/mark) so that XML processing, cryptographic signature verification, SBOMs, and the public document viewer evolve with a focused, minimal supply chain and independent release cycle.

## Crates & Packages

| Crate / Package | Purpose |
| --- | --- |
| [`crates/sorane-xml`](crates/sorane-xml/README.md) (`@sorane/xml`) | Unified XML security auditor (`audit_xml_security`), CDR disarmer (`disarm_xml` / `disarm_svg` / `disarm_zip` / `disarm_pdf`), pure-Rust XSLT 1.0 renderer, XMLDSig / XAdES / RFC 3161 / PAdES verifier (re-exporting `sorane-trust` and `sorane-pdf` for full v1.x compatibility), international & Japanese public-document formats (`jp-gov`), CLI (`sorane-xml`), optional `sorane-mark` `FenceRenderer` adapter, and the offline / Strict-CSP **公文書ビューア** (`viewer.html` & `viewer-strict`). |
| [`crates/sorane-gov`](crates/sorane-gov/README.md) (`sorane-gov`) | Clean-room, `#![forbid(unsafe_code)]`, Sans-IO Japanese public-sector electronic filing (e-Gov API v2, OAuth 2.0 PKCE, `DataRoot` ZIP, dynamic skeleton XML form IR, CALS/JPO/MOJ/PMDA), pure-Rust enveloped XML-DSig signer (`bergshamra-xml`/`bergshamra-c14n`), NTA e-Tax (`.xtx`) / eLTAX, and e-Gov Law API v2 client. |
| [`crates/sorane-ooxml`](crates/sorane-ooxml/README.md) (`sorane-ooxml`) | Clean-room, `#![forbid(unsafe_code)]`, Sans-IO OOXML (`.docx` / `.xlsx` / `.pptx`) security auditor, bounded OPC structural inspector, deterministic Strict-CSP HTML5 / PPTX SVG / OMML / DrawingML chart renderer, and browser-to-server `RenderEnvelope` Mode A verifier for electronic filing attachments ([ADR-003](docs/adr-003-ooxml-attachment-handling.md)). |
| [`sorane-dev/trust`](https://github.com/sorane-dev/trust) (`sorane-trust` on crates.io) | Standalone clean-room, Sans-IO X.509 metadata parser, PKI path & revocation validator (`certval`), CMS `SignedData` signing & verification, RFC 3161 timestamps, experimental PQC (ML-DSA / SLH-DSA), zero-upload LTV evidence bundles, and Japanese public CA trust anchors (`jp-trust-anchors`: GPKI / LGPKI / MOJ CRCA / JPKI). |
| [`sorane-dev/pdf`](https://github.com/sorane-dev/pdf) (`sorane-pdf` on crates.io, `@sorane/pdf`) | Standalone pure-Rust PDF inspector, bounded text extractor, Strict-CSP-safe PDF-to-SVG renderer (CFF 1.0 glyphs, CCITT G4 fax, Adobe-Japan1 CMap, vertical writing, Shading gradients, Indexed rasters, `/AP` annotations), static PDF security auditor & Shadow Attack detector, PDF CDR disarmer, PDF/A-3 hybrid embedding, PAdES B-B/T/LT/LTA signing & verification, CLI (`sorane-pdf`), and `@sorane/pdf` WebAssembly package with WebCrypto signing. |

> Note: The legacy `sorane-gov-xml` / `@sorane/gov-xml` facade crate has been merged into `sorane-xml` / `@sorane/xml`. `sorane-trust` and `sorane-pdf` have been extracted into standalone repositories ([`sorane-dev/trust`](https://github.com/sorane-dev/trust), [`sorane-dev/pdf`](https://github.com/sorane-dev/pdf)) and published to crates.io per [ADR-001](docs/adr-001-trust-pdf-workspace-split.md).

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
- [ADR-001: `sorane-trust`・`sorane-pdf`・`sorane-xml` の3クレート分割と段階的リポジトリ分離計画](docs/adr-001-trust-pdf-workspace-split.md)
- [ADR-002: ETSI トラストリスト（TSL / LOTL）における `sorane-trust` と `sorane-xml` の責務境界](docs/adr-002-trust-list-boundary.md)
- [ADR-003: 電子申請添付ファイル向け OOXML 処理基盤（`sorane-ooxml`）およびブラウザ→サーバー・レンダリング連携設計](docs/adr-003-ooxml-attachment-handling.md)
- [アーキテクチャ・セキュリティ設計書（Pure Rust / Wasm 構成と Xalan-J 等との安全性比較）](docs/architecture-and-security-design.md)
- [Security, Browser-Parsed Content Authenticity, and Implementation Authenticity Analysis (English)](docs/security-and-authenticity-analysis.md)
- [e-Gov・行政ポータル向け公文書ビューア導入ガイド（Adoption Readiness）](docs/egov-adoption-readiness.md)
- [改善ロードマップ & ブラウザ×サーバー連携アーキテクチャ設計（v0.14–v1.0）](docs/roadmap-v0.14-v1.0.md)
- [v1.0 Stability & SemVer Policy](docs/v1-stability-policy.md)
- [Security Policy & Supply-Chain Governance](SECURITY.md)
- [`sorane-xml` Crate README](crates/sorane-xml/README.md)
- [`@sorane/xml` WebAssembly README](crates/sorane-xml/wasm/README.md)
- [Official JSON Schemas (`schemas/`, Draft 2020-12)](schemas/): `gov-document`, `verification-report`, `ltv-evidence-bundle`, `cdr-disarm-report`, `render-envelope`, `semantic-diff`, `xsl-catalog-manifest`, `font-bundle-manifest`, `xml-view`
- [Markdown Fence Showcase (`sorane-mark` adapter)](examples/gov-xml-showcase.md)
- [Same-Origin Revocation / AIA / Hash-Only TSA Proxy Reference](examples/revocation-proxy/README.md)
- [Full-Document Bunsen Mincho Font Subset Proxy Reference](examples/font-subset-proxy/README.md)
- [Zero-Trust Two-Lane Ingestion Reference](examples/two-lane-ingestion/README.md)

## License

Licensed under either the [MIT license](LICENSE-MIT) or the [Apache License, Version 2.0](LICENSE-APACHE), at your option.
