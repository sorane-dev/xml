# sorane-xml

Clean-room, permissive-licensed (`MIT OR Apache-2.0`), `#![forbid(unsafe_code)]` XML security auditor, format reader (international & Japanese public documents), pure-Rust XSLT 1.0 form renderer, XMLDSig/XAdES/PAdES verifier, offline public-document viewer, and optional `sorane-mark` `FenceRenderer` adapter.

## Highlights

- **Static XXE / XInclude / XSLT / XSW security audit (`security_audit`)**: Fails closed on malformed/node-limited XML and detects internal DTD entity declarations, external entities (`SYSTEM`/`PUBLIC`), parameter entities, Billion Laughs expansion, XInclude, dangerous XSLT constructs (`document()`, `doc()`, `xsl:import`/`include`/`result-document`/`evaluate`, extension scripts), UTF-7 / encoding mismatches, ZIP slip/bomb patterns, and XML Signature Wrapping (XSW) indicators (incl. `wsu:Id`) without executing untrusted XML.
- **Content Disarm & Reconstruction (`disarm`) & one-shot pipeline (`pipeline`)**: Rebuilds canonical UTF-8 XML, allowlisted SVG, and clean ZIP archives (`disarm_xml`, `disarm_svg`, `disarm_zip`, `disarm_document`) across `GovDocument`, `Strict`, and `AiIngest` profiles with before/after SHA-256 hashes, `signature_invalidated` tracking, and SARIF 2.1.0 output (`to_sarif_json()`), plus unified `process_document` for WASM and backend pipelines.
- **International & Japanese public-document XML formats enabled by default**:
  - ISO 20022 / ZEDI (`pain.001`/`002`, `pacs.008`, `camt.052`–`054`)
  - UBL 2.1 / Peppol BIS / JP PINT trade documents (`parse_jp_pint_invoice`, `build_jp_pint_invoice_xml`)
  - HL7 FHIR R4 / JP Core XML (and JSON / HL7 v2 helpers)
  - XBRL & Inline XBRL (iXBRL XHTML) financial reports (`parse_edinet_package_files`, `parse_edinet_zip`)
  - Security SBOM & advisory XML (CycloneDX, SPDX RDF/XML, JVN iPedia, OVAL/XCCDF/SCAP)
  - Academic/publishing XML (JATS/BITS, EPUB OPF/NCX, TEI P5) and RSS/Atom feeds
  - Enterprise XML (IFCXML, DCAT RDF/XML, SAML 2.0 / XACML, OOXML / ODF)
  - Geospatial XML (LandXML 1.2, KML 2.2 / GPX 1.1, GSI FGD GML / DEM, PLATEAU CityGML) with North-up SVG previews
  - Japanese public-document formats (`jp-gov`): e-Gov, e-Tax, eLTAX, NTA deduction certificates, MOJ, MynaPortal, JMA, PMDA, e-Gov Law, JPO, CALS, Borehole, plus bundled official CA trust anchors (`jp-trust-anchors`: GPKI, LGPKI, MOJ CRCA, JPKI)
  - Declarative JSON `xml_view` v1/v2 definitions and `infer_xml_view`
- **Safe by default**: `allow_dtd = false`, bounded parser depth (`DEFAULT_MAX_XML_DEPTH = 128`), node, and byte limits, `decode_xml_bytes_strict` / `XmlParseOptions::strict()`, Zip-Slip / CRC-32 / overlapping-LFH decompression-bomb checks, XSLT step/XPath-depth/recursion/output budgets, and mXSS-hardened HTML sanitization (`SandboxOptions::strict()`, `STRICT_SANDBOX_CSP`).
- **Minimal builds supported**: Disable default features (`default-features = false, features = ["xslt", "zip"]`) to exclude Japanese agency formats and bundled CA DER certificates when not needed.

## Feature Flags

| Feature | Default | Purpose |
| --- | --- | --- |
| `xslt` | Yes | Pure-Rust XSLT 1.0 engine, HTML sanitizer, and `render_xml_with_xsl*` |
| `zip` | Yes | Bounded Central-Directory ZIP reader (`CP932` filenames, Zip-Slip guard) |
| `pdf` | Yes | Pure-Rust PDF security audit, CDR (`disarm_pdf`), metadata/XMP/embedded-XML inspection, and Strict-CSP-safe SVG page renderer (`render_pdf_page_svg`) |
| `jp-gov` | Yes | Japanese public-document readers (e-Gov, e-Tax/eLTAX, Myna, PMDA, JMA, Law, JPO, MOJ, CALS, GSI, PLATEAU, Borehole) |
| `jp-trust-anchors` | Yes | Embeds official Japanese CA DER certificates (GPKI, LGPKI, MOJ CRCA, JPKI) |
| `sorane-mark` | No | Exposes `XmlFenceRenderer` / `GovXmlFenceRenderer` adapter |
| `signature-verification` | No | XMLDSig, XAdES, RFC 3161, and offline certificate validation |
| `pdf-signature-verification` | No | PDF detached CMS / `adbe.pkcs7.sha1` / RFC 3161 signature & Shadow Attack verification |
| `experimental-pqc` | No | Opt-in post-quantum signature verification (ML-DSA / SLH-DSA / Composite ML-DSA for X.509, CMS, PDF, RFC 3161, and draft XMLDSig) |
| `cli` | No | Builds the `sorane-xml` CLI (`audit`, `inspect`, `verify`, `render`, `diff`, `font-coverage`, `redact`, `ltv-request`, `validate-view`, `list-formats`) |
| `wasm` | No | Exposes `wasm-bindgen` entry points for `@sorane/xml` |
| `local-viewer` | No | Enables standalone / Strict-CSP public document viewer entry points |

## CLI Usage

```sh
cargo run --locked -p sorane-xml --features cli -- audit untrusted.xml --json
cargo run --locked -p sorane-xml --features cli -- audit package.zip
cargo run --locked -p sorane-xml --features cli -- inspect payment.xml --json
cargo run --locked -p sorane-xml --features cli -- verify signed.xml --trust-anchor root.pem --ltv-bundle ltv-evidence-bundle.json
cargo run --locked -p sorane-xml --features cli -- verify ./documents --format sarif
cargo run --locked -p sorane-xml --features cli -- diff before.xml after.xml
cargo run --locked -p sorane-xml --features cli -- font-coverage notice.xml --json
cargo run --locked -p sorane-xml --features cli -- redact notice.xml --mode pseudonymize
cargo run --locked -p sorane-xml --features cli -- ltv-request signed.xml
cargo run --locked -p sorane-xml --features cli -- list-formats --json
```

## WebAssembly (`@sorane/xml`) & Public Document Viewer

```sh
crates/sorane-xml/wasm/build.sh target/xml-wasm
crates/sorane-xml/wasm/viewer/build.sh --strict-csp target/viewer-strict
```

See [wasm/README.md](wasm/README.md) for usage.

## License

Licensed under either the [MIT license](https://github.com/sorane-dev/xml/blob/main/LICENSE-MIT) or the [Apache License, Version 2.0](https://github.com/sorane-dev/xml/blob/main/LICENSE-APACHE), at your option.
