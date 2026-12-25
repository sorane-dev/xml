# soraneXML

Clean-room, `#![forbid(unsafe_code)]`, permissive-licensed (`MIT OR Apache-2.0`) Rust & WebAssembly suite for XML security auditing, Content Disarm & Reconstruction (CDR), pure-Rust XSLT 1.0 rendering, XMLDSig / XAdES / PAdES signature verification, and the Japanese public document viewer (`公文書ビューア`).

Extracted from [`sorane-dev/mark`](https://github.com/sorane-dev/mark) so that XML processing, cryptographic signature verification, SBOMs, and the public document viewer evolve with a focused, minimal supply chain and independent release cycle.

## Workspace Crates & Packages

| Crate / Package | Purpose |
| --- | --- |
| [`crates/sorane-xml`](crates/sorane-xml/README.md) (`@sorane/xml`) | General-purpose XML security auditor (`audit_xml_security`), CDR disarmer (`disarm_xml` / `disarm_svg` / `disarm_zip`), pure-Rust XSLT 1.0 renderer, XMLDSig/XAdES/RFC 3161/PDF verifier, international XML formats (ISO 20022, UBL/Peppol/JP PINT, FHIR, XBRL/iXBRL, LandXML/KML/GPX, CycloneDX/SPDX/JVN/SCAP, JATS/TEI/EPUB, SAML/XACML), and optional `sorane-mark` `FenceRenderer` adapter. |
| [`crates/sorane-gov-xml`](crates/sorane-gov-xml/README.md) (`@sorane/gov-xml`) | Japanese public-document distribution enabling `jp-gov` and `jp-trust-anchors` (GPKI / LGPKI / MOJ CRCA / JPKI), CLI (`sorane-gov-xml`), and the offline / Strict-CSP **公文書ビューア** (`viewer.html` & `viewer-strict`). |

## Quick Start

```sh
# Static XXE / XInclude / XSLT / ZIP / XSW security audit
cargo run --locked -p sorane-xml --features cli -- audit untrusted.xml --json

# Inspect and verify Japanese official XML / e-Gov ZIP / PDF documents
cargo run --locked -p sorane-gov-xml --features cli -- inspect notice.xml --json
cargo run --locked -p sorane-gov-xml --features cli -- verify signed-notice.xml --trust-anchor root.pem
cargo run --locked -p sorane-gov-xml --features cli -- list-formats --json

# Build the standalone offline public document viewer (viewer.html)
crates/sorane-gov-xml/wasm/viewer/build.sh target/viewer.html

# Build the Strict-CSP split viewer bundle (zero 'unsafe-inline', SHA-384 SRI, SHA256SUMS.txt)
crates/sorane-gov-xml/wasm/viewer/build.sh --strict-csp target/viewer-strict

# Generate a package-scoped CycloneDX 1.6 SBOM
node scripts/generate-sbom.mjs --package sorane-gov-xml --features local-viewer --target wasm32-unknown-unknown target/sorane-gov-xml.cdx.json
```

## Documentation

- [General-Purpose XML (`sorane-xml`) & Japanese Official XML (`sorane-gov-xml`) Guide](docs/gov-xml-guide.md)
- [e-Gov・行政ポータル向け公文書ビューア導入ガイド（Adoption Readiness）](docs/egov-adoption-readiness.md)
- [Security Policy & Supply-Chain Governance](SECURITY.md)
- [`sorane-xml` Crate README](crates/sorane-xml/README.md)
- [`sorane-gov-xml` Crate README](crates/sorane-gov-xml/README.md)
- [Declarative XML View JSON Schema](schemas/xml-view.schema.json)
- [Markdown Fence Showcase (`sorane-mark` adapter)](examples/gov-xml-showcase.md)

## License

Licensed under either the [MIT license](LICENSE-MIT) or the [Apache License, Version 2.0](LICENSE-APACHE), at your option.
