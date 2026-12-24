# sorane-gov-xml

Clean-room, permissive-licensed (`MIT OR Apache-2.0`), `#![forbid(unsafe_code)]` Japanese official XML reader, pure-Rust XSLT 1.0 form renderer, and optional `sorane-mark` [`FenceRenderer`](https://github.com/sorane-dev/mark/blob/main/src/ext.rs) adapter.

## Design Principles

- **Optional verification dependencies**. XMLDSig verification enables Bergshamra canonicalization, RustCrypto signature checking, and certval for offline certificate validation. The default Rust library build uses the inspection and rendering dependencies.
- **Zero bloat to `sorane-mark`**: `sorane-mark` does not depend on `sorane-gov-xml`; opt in from your host by enabling the `sorane-mark` feature on `sorane-gov-xml`.
- **Safe by default**: DTD internal subsets rejected (external-only `<!DOCTYPE ... SYSTEM>` stripped), Zip-Slip and decompression-bomb limits enforced, XSLT recursion/step/output budgets enforced, and transformed HTML sanitized for sandboxed iframe rendering (preserving Quirks Mode without forcing `<!doctype html>`).

## Supported Formats

| Format | `DocKind` | Fence Language |
| --- | --- | --- |
| e-Gov / Japan Pension Service XML & ZIP (incl. nested ZIP, CP932) | `EgovOfficial` / `EgovPackage` | `egov-xml`, `egov-notice` |
| e-Gov standard Japanese law XML (`<Law>` / `<LawFullText>`) | `EgovLaw` | `egov-law-xml`, `law-xml` |
| NTA e-Tax (`.xtx` / XML) & eLTAX | `Etax` / `Eltax` | `etax`, `eltax` |
| NTA electronic tax deduction certificates, withholding slips & payment reports (`TEG104`–`TEG109`, `TEG200`/`TEG204`, `TEG300`, `TEG407`–`TEG408`, `TEG700`, `TEG800`–`TEG913`, `HSZ361`, `HSZ401`, `HSZ831`, `HSZ841`, `HSZ941`) | `TaxDeductionCert` | `tax-deduction`, `kojo-xml` |
| MOJ Online Registration & Deposit XML (登記完了証・登記識別情報通知・不動産/商業/法人/動産/債権譲渡登記・供託・電子公証) | `MojTouki` | `moj-touki`, `touki-xml` |
| MOJ Cadastral Map XML (登記所備付地図 XML; parcel table, shoelace area, North-up SVG boundary map) | `MojCadastralMap` | `moj-map`, `chizu-xml` |
| MynaPortal HL7 CDA 特定健診・電子処方箋 & 医療費通知 | `MynaHealthCheck` / `MynaMedicalExpense` | `myna-xml` |
| HL7 FHIR R4 / JP Core clinical XML (`Bundle`, `Composition`, `MedicationRequest`, etc.) | `FhirDocument` | `fhir-xml`, `jp-fhir` |
| PMDA electronic package insert XML (医療用医薬品・医療機器 電子添文) | `PmdaPackageInsert` | `pmda-xml`, `packins-xml` |
| JP PINT / Peppol BIS / UBL 2.1 trade documents (`Invoice`, `CreditNote`, `Order`, `OrderResponse`, `OrderResponseSimple`, `DespatchAdvice`, `ReceiptAdvice`, `ApplicationResponse` / MLR) | `JpPintInvoice` | `jp-pint`, `peppol-ubl`, `ubl-xml` |
| ISO 20022 / Zengin EDI (ZEDI) financial XML (`pain.001`/`002`, `camt.052`–`054`) | `Iso20022` | `iso20022`, `zengin-xml` |
| FSA EDINET / TDnet XBRL & Inline XBRL (iXBRL XHTML) financial disclosure XML (DEI metadata, units, contexts, `scale`/`sign`/`ix:exclude`/`ix:continuation`, facts) | `EdinetXbrl` | `edinet-xbrl`, `xbrl-xml`, `ixbrl` |
| JMA disaster XML & Atom feeds, L-Alert / EDXL & OASIS CAP 1.2/1.1 | `JmaDisaster` / `LAlertCommons` | `jma-xml`, `l-alert`, `cap-xml` |
| JPO / WIPO ST.96 & ST.36 patent XML | `JpoPatent` | `jpo-xml` |
| MLIT borehole columnar log XML (ボーリング柱状図 XML / KuniJiban; strata, SPT N-values, SVG columnar diagram) | `BoringLog` | `boring-xml`, `kunijiban` |
| MLIT/MAFF/municipal CALS/EC XML | `CalsEc` | `cals-xml` |
| MLIT i-Construction J-LandXML / LandXML 1.2 (alignments with arc interpolation, TIN surfaces, North-up SVG plan view) | `LandXml` | `landxml`, `j-landxml` |
| GSI FGD/DKGD/DKGNI GML (incl. DEM & projected CRS) & MLIT KSJ GML with North-up SVG map | `GsiGml` | `gsi-gml`, `fgd-gml`, `ksj-gml` |
| MLIT PLATEAU / CityGML 2.0 & 3.0 (i-UR `uro:`/`urf:`, `BuildingDetailAttribute`, height-shaded North-up SVG footprint map) | `PlateauCityGml` | `citygml`, `plateau-gml` |
| KML 2.2 / GPX 1.1 geospatial XML with North-up SVG map (does not shadow `sorane-mark`'s `gpx` fence) | `GeoXml` | `kml`, `kml-xml`, `gpx-xml` |
| Declarative JSON XML view definitions | `CustomXmlView` | — (`formats::xml_view::apply_xml_view`) |
| Arbitrary well-formed XML | `GenericXml` | `gov-xml` |

Bundled official Japanese CA DER certificates (GPKI JGCA/OSCA, LGPKI R2, MOJ CRCA 2022–2026, JPKI 2019/2023) are available via `sorane_gov_xml::trust_anchors` (`all_trust_presets`, `jp_public_document_anchor_ders`, etc.) and shared with the standalone `viewer.html`.

Inspection surfaces the subject, issuer, Japanese CA hint (JPKI / MOJ Legal Affairs Bureau / LGPKI / GPKI / NTA / JPS), serial number, validity period, and signature algorithm of embedded certificates. Use signature verification for cryptographic checks against the original input.

## Feature Flags

| Feature | Purpose |
| --- | --- |
| `default` (`xslt`, `zip`) | Pure-Rust XSLT 1.0 engine, HTML sanitizer, and bounded ZIP reader |
| `xslt` | `XsltEngine` trait, `PureRustXslt1Engine`, `sanitize_form_html`, `render_xml_with_xsl` |
| `zip` | Central-Directory ZIP reader (`CP932` filenames, Zip-Slip guard, nested ZIP expansion) |
| `sorane-mark` | Exposes `GovXmlFenceRenderer` implementing `sorane_mark::FenceRenderer` |
| `signature-verification` | Enables XMLDSig and optional offline certificate validation |
| `pdf-signature-verification` | Adds the PDF parser and PDF signature verification |
| `cli` | Builds the `sorane-gov-xml` CLI, including XML, ZIP and PDF `verify` |
| `wasm` | Exposes `wasm-bindgen` entry points for `wasm32-unknown-unknown` |

## `sorane-mark` Adapter Example

```rust
use sorane_gov_xml::GovXmlFenceRenderer;
use sorane_mark::{RenderExtensions, RenderOptions, render_with_extensions};

let renderer = GovXmlFenceRenderer::new();
let mut ext = RenderExtensions::new().before_builtin(renderer);
let doc = render_with_extensions(markdown, &RenderOptions::default(), &mut ext)?;
```

Supported fence attributes: `layout=table|svg|markdown|form|source`, `xsl=<rel_path>` (for `layout=form`), and `source=full`.

## Extensibility (`FormatRegistry` & `xml_view` v2)

All built-in readers, custom Rust [`XmlFormatHandler`](https://github.com/sorane-dev/mark/blob/main/crates/sorane-gov-xml/src/registry.rs) implementations, and declarative JSON views (`version: 1` or `2`) share a single priority-ordered `FormatRegistry`.

- **Zero-code format additions (`xml_view` v2)**: match by `names`, `namespace_prefix`, `stylesheet_contains`, `any_elements`, or attributes; map `field`, `group`, and `table` sections with `code_map`, `format` (`jp-era-date`, `compact-date`, `jpy`, `comma-int`), `title_path`, `include_unmapped_fields`, and custom `fence_languages`. View-extracted `FieldEntry` items retain display labels in `path` and populate canonical namespace/sibling-indexed `source_path` values (`canonical_element_path`). Use `XmlViewMatch` / `match_xml_views*` / `FormatRegistry::match_views*` to distinguish 0, 1, or multiple matching definitions. Schema: [`schemas/xml-view.schema.json`](https://github.com/sorane-dev/mark/blob/main/schemas/xml-view.schema.json).
- **Public sniffing, bounded parsing & config-aware caching**: `looks_like_xml`, `sniff_head`, `XmlParseOptions`, `DoctypePolicy` (`StripExternal` / `RejectAll`, both keeping `allow_dtd = false`), `parse_xml_with_options`, and `PreparedXml::{from_bytes_with_options, parse_with_options}` are exposed at crate root (compatible with `default-features = false`). `FormatRegistry::config_fingerprint` integrates with `sorane_mark::FenceRenderer::cache_key` so `GovXmlFenceRenderer` never serves stale cached HTML when views change.
- **Single-pass `PreparedXml` / `ParsedXml` & registry-aware ZIP packages**: built-in handlers reuse a single parsed DOM; `render_xml_with_xsl_with_registry` and `render_official_package_with_registry` route package XML entries through your `FormatRegistry`.
- **Smart `generic` fallback**: automatically infers titles, key metadata, compact/era dates, and repeating sibling tables for unknown well-formed XMLs.

```rust
use sorane_gov_xml::{FormatRegistry, GovXmlFenceRenderer};

let mut registry = FormatRegistry::builtin();
registry.register_views_dir(std::path::Path::new("views"))?;
let doc = registry.inspect(xml_bytes)?;
let renderer = GovXmlFenceRenderer::new().with_registry(&registry);
```

## CLI Usage

```sh
cargo run --locked -p sorane-gov-xml --features cli -- inspect notice.xml
cargo run --locked -p sorane-gov-xml --features cli -- audit untrusted.xml --json
cargo run --locked -p sorane-gov-xml --features cli -- audit package.zip
cargo run --locked -p sorane-gov-xml --features cli -- inspect notice.xml --print-html
cargo run --locked -p sorane-gov-xml --features cli -- inspect notice.xml --view views/custom.json --json
cargo run --locked -p sorane-gov-xml --features cli -- inspect notice.xml --views-dir views/
cargo run --locked -p sorane-gov-xml --features cli -- validate-view views/
cargo run --locked -p sorane-gov-xml --features cli -- list-formats --json --views-dir views/
cargo run --locked -p sorane-gov-xml --features cli -- inspect package.zip --json
cargo run --locked -p sorane-gov-xml --features cli -- verify signed-notice.xml
cargo run --locked -p sorane-gov-xml --features cli -- verify signed-application.zip
cargo run --locked -p sorane-gov-xml --features cli -- verify signed-document.pdf
cargo run --locked -p sorane-gov-xml --features cli -- verify signed-notice.xml --trust-anchor root.pem --intermediate issuing-ca.pem --at 2026-12-23T00:00:00Z
cargo run --locked -p sorane-gov-xml --features cli -- render package.zip --out-dir dist/
cargo run --locked -p sorane-gov-xml --features cli -- render package.zip --view views/custom.json --views-dir views/ --out-dir dist/
```

For e-Gov ZIPs, `verify` checks application configuration files named
`kousei.xml` or `kousei<17-digit timestamp>.xml` and signed issued cover XML
(`DOC`). It also handles bulk ZIPs with one level of nested ZIPs. Detached
references identify sibling entries by exact filename in the same archive.
The report lists files covered by fully matching signatures. It also shows
each digest check, so a matching cover XML signature can be distinguished from
an attachment mismatch. A successful exit requires matching signatures and
coverage of a detached file or the body of an issued cover XML. With
`--trust-anchor`, all reported signatures must additionally pass the requested
certificate checks.

XML reports include any supported XAdES `SignatureTimeStamp` checks. The
`--tsa-trust-anchor`, `--tsa-intermediate`, `--tsa-crl`, and `--tsa-ocsp` flags
configure a separate TSA trust policy. Supplying a TSA anchor requires a trusted
timestamp per signature for a successful CLI exit. Historical signer validation
requires a signed certificate binding and applicable offline revocation evidence
for both the TSA and the document signer. The supported timestamp profile uses
DER CMS, SHA-2 imprints and ESSCertIDv2. XML signing-time metadata does not
determine the validation clock.

PDF verification reads unencrypted PDFs and follows AcroForm signature fields
to indirect signature dictionaries. It checks the two signed byte ranges against
the signed revision, including that the excluded bytes are exactly the hex
string containing that dictionary's `Contents`. Supported subfilters are
`ETSI.CAdES.detached`, `adbe.pkcs7.detached`, and `ETSI.RFC3161`. The report
shows whether each signature covers the current file or an earlier revision.
CLI success requires a document signature covering the current file. Separate
document timestamps are reported as time evidence for their own revision.
PDF modification permissions and validation material from DSS are outside this
verification profile.

## Standalone Local Viewer

From a soraneMark source checkout, build a single HTML file for local XML,
e-Gov application and issued-document ZIP, and PDF inspection and signature verification.

```sh
rustup run 1.96.0 bash crates/sorane-gov-xml/wasm/viewer/build.sh
```

Open `target/local-document-viewer.html` in your browser. See the
[viewer guide](../../docs/gov-xml-guide.md#standalone-local-document-viewer) for
trust inputs and the browser smoke test.

## WebAssembly (`@sorane/gov-xml`)

Build both `full` (inspection, XMLDSig verification, XSLT 1.0, ZIP) and `compact` (inspection only) variants.

```sh
crates/sorane-gov-xml/wasm/build.sh target/gov-xml-wasm
```

```js
import {
  inspectXmlJson,
  inspectXmlPrintableHtml,
  verifyXmlSignaturesJson,
  inspectXmlWithViewsJson,
  listFormatsJson,
  validateViewJson,
  matchViewsJson,
  renderXmlWithXslJson,
  renderXmlWithXslWithViewsJson,
  renderPackageJson,
  renderPackageWithViewsJson,
} from "@sorane/gov-xml";

const summary = JSON.parse(await inspectXmlJson(xmlBytes));
const printHtml = await inspectXmlPrintableHtml(xmlBytes);
const signatures = JSON.parse(await verifyXmlSignaturesJson(xmlBytes));
const trusted = JSON.parse(await verifyXmlSignaturesJson(xmlBytes, {
  trust: { trustAnchors: [rootDer], intermediates: [issuingCaDer] },
}));
const custom = JSON.parse(await inspectXmlWithViewsJson(xmlBytes, viewDef));
const formats = JSON.parse(await listFormatsJson({ views: [viewDef] }));
const valid = JSON.parse(await validateViewJson(viewDef));
const match = JSON.parse(await matchViewsJson(xmlBytes, [viewDef]));
const rendered = JSON.parse(await renderXmlWithXslJson(xmlBytes, xslBytes));
const renderedWithView = JSON.parse(await renderXmlWithXslWithViewsJson(xmlBytes, xslBytes, [viewDef]));
const pkg = JSON.parse(await renderPackageJson(zipBytes));
const pkgWithView = JSON.parse(await renderPackageWithViewsJson(zipBytes, [viewDef]));
```

## License

Licensed under either the [MIT license](https://github.com/sorane-dev/mark/blob/main/LICENSE-MIT) or the [Apache License, Version 2.0](https://github.com/sorane-dev/mark/blob/main/LICENSE-APACHE), at your option.
