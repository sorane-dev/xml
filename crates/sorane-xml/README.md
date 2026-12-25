# sorane-xml

Clean-room, permissive-licensed (`MIT OR Apache-2.0`), `#![forbid(unsafe_code)]` general-purpose XML security auditor, format reader, pure-Rust XSLT 1.0 form renderer, XMLDSig verifier, and optional `sorane-mark` `FenceRenderer` adapter.

> **Japanese public-document distribution**: If you want e-Gov, e-Tax, eLTAX, NTA deduction certificates, MOJ, MynaPortal, JMA, PMDA, CALS, GSI/PLATEAU, and bundled Japanese CA trust anchors (`GPKI`, `LGPKI`, `MOJ CRCA`, `JPKI`) enabled out of the box alongside the standalone `viewer.html`, use [`sorane-gov-xml`](../sorane-gov-xml/README.md) (or enable `features = ["jp-gov", "jp-trust-anchors"]` on `sorane-xml`).

## Highlights

- **Static XXE / XInclude / XSLT / XSW security audit (`security_audit`)**: Detects internal DTD entity declarations, external entities (`SYSTEM`/`PUBLIC`), parameter entities, Billion Laughs expansion, XInclude, dangerous XSLT constructs (`document()`, `xsl:import`, `xsl:include`), encoding mismatches, ZIP slip/bomb patterns, and XML Signature Wrapping (XSW) indicators without executing untrusted XML.
- **International / general XML formats enabled by default**:
  - ISO 20022 / ZEDI (`pain.001`/`002`, `pacs.008`, `camt.052`–`054`)
  - UBL 2.1 / Peppol BIS / JP PINT trade documents
  - HL7 FHIR R4 / JP Core XML (and JSON / HL7 v2 helpers)
  - XBRL & Inline XBRL (iXBRL XHTML) financial reports
  - Security SBOM & advisory XML (CycloneDX, SPDX RDF/XML, JVN iPedia, OVAL/XCCDF/SCAP)
  - Academic/publishing XML (JATS/BITS, EPUB OPF/NCX, TEI P5) and RSS/Atom feeds
  - Enterprise XML (IFCXML, DCAT RDF/XML, SAML 2.0 / XACML, OOXML / ODF)
  - Geospatial XML (LandXML 1.2, KML 2.2 / GPX 1.1) with North-up SVG previews
  - Declarative JSON `xml_view` v1/v2 definitions and `infer_xml_view`
- **Safe by default**: `allow_dtd = false`, bounded parser depth/node/byte limits, Zip-Slip and decompression-bomb checks, XSLT step/recursion/output budgets, and HTML sanitization for sandboxed iframes.
- **Opt-in Japanese public-document support**: Enable `jp-gov` for Japanese agency formats and `jp-trust-anchors` to embed official Japanese CA DER certificates (empty slices returned when disabled).

## Feature Flags

| Feature | Default | Purpose |
| --- | --- | --- |
| `xslt` | Yes | Pure-Rust XSLT 1.0 engine, HTML sanitizer, and `render_xml_with_xsl*` |
| `zip` | Yes | Bounded Central-Directory ZIP reader (`CP932` filenames, Zip-Slip guard) |
| `jp-gov` | No | Japanese public-document readers (e-Gov, e-Tax/eLTAX, Myna, PMDA, JMA, Law, JPO, MOJ, CALS, GSI, PLATEAU, Borehole) |
| `jp-trust-anchors` | No | Embeds official Japanese CA DER certificates (GPKI, LGPKI, MOJ CRCA, JPKI) |
| `sorane-mark` | No | Exposes `XmlFenceRenderer` / `GovXmlFenceRenderer` adapter |
| `signature-verification` | No | XMLDSig, XAdES, RFC 3161, and offline certificate validation |
| `pdf-signature-verification` | No | PDF detached CMS / RFC 3161 signature verification |
| `experimental-pqc` | No | Opt-in post-quantum signature verification (ML-DSA / SLH-DSA / Composite ML-DSA for X.509, CMS, PDF, RFC 3161, and draft XMLDSig) |
| `cli` | No | Builds the `sorane-xml` CLI (`audit`, `inspect`, `verify`, `render`, `validate-view`, `list-formats`) |
| `wasm` | No | Exposes `wasm-bindgen` entry points for `@sorane/xml` |
| `local-viewer` | No | Enables standalone viewer entry points (pulls in `jp-gov` & `jp-trust-anchors`) |

## CLI Usage

```sh
cargo run --locked -p sorane-xml --features cli -- audit untrusted.xml --json
cargo run --locked -p sorane-xml --features cli -- audit package.zip
cargo run --locked -p sorane-xml --features cli -- inspect payment.xml --json
cargo run --locked -p sorane-xml --features cli -- verify signed.xml --trust-anchor root.pem
cargo run --locked -p sorane-xml --features cli -- list-formats --json
```

## WebAssembly (`@sorane/xml`)

```sh
crates/sorane-xml/wasm/build.sh target/xml-wasm
```

See [wasm/README.md](wasm/README.md) for usage.

## License

Licensed under either the [MIT license](https://github.com/sorane-dev/mark/blob/main/LICENSE-MIT) or the [Apache License, Version 2.0](https://github.com/sorane-dev/mark/blob/main/LICENSE-APACHE), at your option.
