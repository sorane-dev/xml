---
title: XML, XSLT 1.0, and Japanese Official Document Guide (sorane-xml)
description: Architecture, XML security auditing, Content Disarm & Reconstruction (CDR), supported formats, FormatRegistry, xml_view v2, bounded XML parsing, pure-Rust XSLT 1.0 rendering, typed geospatial/business IRs, CLI, WebMCP offline viewer, and @sorane/xml WebAssembly reference.
lang: en
section: Guides
---

# XML, XSLT 1.0, and Japanese Official Document Guide (`sorane-xml`)

Back to [README](../README.md) · [sorane-xml crate README](../crates/sorane-xml/README.md) · [Runnable Showcase](../examples/gov-xml-showcase.md).

`sorane-xml` is a clean-room XML crate (`MIT OR Apache-2.0`, `#![forbid(unsafe_code)]`) providing static document security auditing, Content Disarm & Reconstruction (`disarm_xml`/`disarm_svg`/`disarm_zip`), a unified one-shot pipeline (`process_document`), international XML readers (ISO 20022, UBL/Peppol, FHIR, XBRL/iXBRL, CycloneDX/SPDX/SCAP, SAML/XACML, LandXML, KML/GPX, JATS/EPUB/TEI, RSS/Atom, OOXML/ODF), Japanese public-document formats & bundled CA trust anchors (`jp-gov`, `jp-trust-anchors`), pure-Rust XSLT 1.0 form rendering, XMLDSig/XAdES/PAdES verification, and the standalone offline `viewer.html`.

## Design Principles and Feature Flags

- **Optional signature verification**. Bergshamra canonicalization and RustCrypto verification are enabled by `signature-verification`.
- **Zero bloat to `sorane-mark`**: `sorane-mark` does not depend on `sorane-xml`. Host applications opt in by enabling the `sorane-mark` feature on `sorane-xml`.
- **Safe offline defaults**: DTD internal subsets are rejected (`allow_dtd = false`), external-only `<!DOCTYPE ...>` declarations are stripped or rejected based on `DoctypePolicy`, iterative nesting depth (`DEFAULT_MAX_XML_DEPTH = 128`) and strict encoding decoding (`decode_xml_bytes_strict`) are enforced, ZIP readers enforce Zip-Slip, CRC-32, overlapping-LFH, and cumulative decompression-bomb limits, XSLT execution enforces XPath-depth/step/output budgets, and transformed form HTML is sanitized for sandboxed iframe rendering.
- **No-default-features compatibility**: the inspection core builds with `--no-default-features` on both native targets and `wasm32-unknown-unknown`.

| Feature flag | Default | Purpose |
| --- | --- | --- |
| `default` | Enabled | Enables `xslt`, `zip`, `pdf`, `jp-gov`, and `jp-trust-anchors`. |
| `xslt` | Yes | Exposes `XsltEngine`, `PureRustXslt1Engine`, `sanitize_form_html`, `build_sandboxed_iframe_tag`, and `render_xml_with_xsl*`. |
| `zip` | Yes | Enables the bounded Central-Directory ZIP reader (`CP932` filenames, Zip-Slip/CRC-32/bomb guard, nested ZIP expansion), `disarm_zip`, and `render_official_package*`. |
| `pdf` | Yes | Enables pure-Rust PDF inspection (`inspect_pdf`), security auditing (`audit_pdf_security`), CDR (`disarm_pdf`), and SVG page rendering (`render_pdf_page_svg`). |
| `jp-gov` | Yes | Enables Japanese public-document readers (e-Gov, e-Tax/eLTAX, MynaPortal, PMDA, JMA, Law, JPO, MOJ, CALS, GSI, PLATEAU, Borehole, NTA Web-API, GEPS/JACIC, etc.). |
| `jp-trust-anchors` | Yes | Embeds official Japanese CA DER certificates (GPKI, LGPKI, MOJ CRCA, JPKI). |
| `sorane-mark` | No | Exposes `XmlFenceRenderer` / `GovXmlFenceRenderer` implementing `sorane_mark::FenceRenderer` and `SUPPORTED_FENCE_LANGUAGES`. |
| `signature-verification` | No | Enables XMLDSig, XAdES, RFC 3161, and offline certificate validation. |
| `pdf-signature-verification` | No | Enables the PDF / PAdES signature verification API. |
| `experimental-pqc` | No | Opt-in post-quantum signature verification (ML-DSA, SLH-DSA, and Composite ML-DSA for X.509, CMS, PDF, RFC 3161, and draft XMLDSig). |
| `cli` | No | Builds the `sorane-xml` CLI, including `audit`, `inspect`, `verify` (XML, e-Gov ZIP, PDF, batch directories, SARIF), `render`, `validate-view`, and `list-formats`. |
| `wasm` | No | Exposes `wasm-bindgen` entry points for `wasm32-unknown-unknown` (`@sorane/xml`). |

## Supported XML Formats and Dispatch Precedence

`FormatRegistry::builtin()` dispatches handlers in ascending `(priority, registration_order)` order. When a document matches multiple handlers, the lowest priority number wins. Handlers tagged `jp-gov` are enabled by default and can be excluded via `default-features = false`.

| Priority | Handler ID | `DocKind` | Fence languages | Format scope |
| ---: | --- | --- | --- | --- |
| 100 | `eltax` | `Eltax` | `eltax` | Local tax eLTAX electronic filing XML (`jp-gov`) |
| 105 | `tax-cert-poa` | `TaxCertificateOrPoa` | `tax-cert`, `etax-poa` | NTA electronic tax payment certificates (電子納税証明書 その1–その4) and electronic powers of attorney (電子委任状 XML; `jp-gov`) |
| 110 | `tax-deduction-cert` | `TaxDeductionCert` | `tax-deduction`, `kojo-xml` | NTA electronic tax deduction certificates, withholding slips, brokerage reports, and payment reports (`TEG104`–`TEG110`, `TEG200`/`TEG204`, `TEG300`, `TEG407`–`TEG409`, `TEG700`, `TEG800`–`TEG914`, `HSZ361`, `HSZ401`, `HSZ831`, `HSZ841`, `HSZ941`; `jp-gov`) |
| 120 | `etax` | `Etax` | `etax` | NTA e-Tax (`.xtx` / XML) national tax filing XML (with Japanese form-name resolution for major e-Tax/eLTAX forms; `jp-gov`) |
| 125 | `oecd-tax-exchange` | `OecdTaxExchange` | `crs-xml`, `cbcr-xml`, `oecd-tax-xml` | OECD international tax exchange XML (`CRS_OECD`, `CBC_OECD`, `GIR_OECD`, `DPI_OECD`) |
| 200 | `jp-pint-invoice` | `JpPintInvoice` | `jp-pint`, `peppol-ubl`, `ubl-xml` | JP PINT / Peppol BIS / UBL 2.1 trade documents (`Invoice`, `CreditNote`, `Order`, `OrderResponse`, `OrderResponseSimple`, `DespatchAdvice`, `ReceiptAdvice`, `ApplicationResponse` / MLR) |
| 202 | `uncefact-cii` | `UncefactCii` | `cii-xml`, `xrechnung-cii`, `facturx-xml` | UN/CEFACT Cross Industry Invoice (CII) XML (EN 16931 / XRechnung / Factur-X) |
| 204 | `eu-eforms` | `EuEforms` | `eforms-xml`, `ted-eforms` | EU Public Procurement eForms XML (UBL 2.3 `ContractNotice`, `ContractAwardNotice`, `PriorInformationNotice`) |
| 210 | `myna-health-check` | `MynaHealthCheck` | `myna-xml` | MynaPortal HL7 CDA health checkup, referral/discharge sections, and electronic prescription XML (`jp-gov`) |
| 215 | `fhir-document` | `FhirDocument` | `fhir-xml`, `jp-fhir`, `jp-clins` | HL7 FHIR R4 / JP Core / MHLW JP-CLINS (電子カルテ情報共有サービス 2文書6情報) clinical XML (`Bundle`, `Composition`, `Condition`, `AllergyIntolerance`, `MedicationRequest`, `Observation`) |
| 218 | `pmda-packins` | `PmdaPackageInsert` | `pmda-xml`, `packins-xml` | PMDA electronic package insert XML (医療用医薬品・医療機器 電子添文; `<PackIns>`, revision history, product/approval details, clinical/safety sections; `jp-gov`) |
| 219 | `pmda-icsr` | `PmdaIcsr` | `e2b-r3`, `icsr-xml`, `pmda-icsr` | ICH E2B(R3) / PMDA Individual Case Safety Report (ICSR) XML (`MCCI_IN200100UV01`, `PORR_IN049016UV`) |
| 220 | `myna-medical-expense` | `MynaMedicalExpense` | `myna-xml` | MynaPortal medical expense notice XML (`jp-gov`) |
| 225 | `political-funds` | `PoliticalFundsReport` | `seijishikin`, `political-funds` | MIC Political Funds Balance Report & Audit Report XML (政治資金収支報告書・監査報告書, mandatory online filing from Jan 2027; `jp-gov`) |
| 230 | `jma-disaster` | `JmaDisaster` | `jma-xml` | JMA disaster prevention information XML (earthquake, intensity, tsunami, volcano, typhoon/weather) and JMA Atom 1.0 feeds (`jp-gov`) |
| 240 | `l-alert-commons` | `LAlertCommons` | `l-alert`, `cap-xml` | L-Alert / Public Information Commons EDXL XML and OASIS CAP 1.2/1.1 alerts (with polygon area SVG; `jp-gov`) |
| 245 | `egov-law` | `EgovLaw` | `egov-law-xml`, `law-xml` | e-Gov standard Japanese law XML (`<Law>` / `<LawFullText>`; `jp-gov`) |
| 247 | `akoma-ntoso` | `AkomaNtoso` | `akn-xml`, `akoma-ntoso`, `legaldocml` | OASIS Akoma Ntoso (LegalDocML) international legislative and parliamentary XML |
| 250 | `jpo-patent` | `JpoPatent` | `jpo-xml` | JPO / WIPO ST.96 and ST.36 patent XML (`jp-gov`) |
| 252 | `edinet-xbrl` | `EdinetXbrl` | `edinet-xbrl`, `xbrl-xml`, `ixbrl` | FSA EDINET / TDnet XBRL & Inline XBRL (iXBRL XHTML) financial disclosure XML (DEI metadata, unit/context resolution, `scale`/`sign`/`ix:exclude`/`ix:continuation`, concept labels) |
| 255 | `iso20022` | `Iso20022` | `iso20022`, `zengin-xml` | ISO 20022 / Zengin EDI (ZEDI) financial XML (`pain.001`/`002`, `pacs.008`, `camt.052`–`054`) |
| 258 | `boring-log` | `BoringLog` | `boring-xml`, `kunijiban` | MLIT borehole columnar log XML (ボーリング柱状図 XML / KuniJiban; strata, SPT N-values, SVG columnar diagram; `jp-gov`) |
| 260 | `cals-ec` | `CalsEc` | `cals-xml` | MLIT, MAFF, and municipal CALS/EC electronic delivery XML (`jp-gov`) |
| 262 | `landxml` | `LandXml` | `landxml`, `j-landxml` | MLIT i-Construction J-LandXML / LandXML 1.2 3D design data (alignments with clothoid/arc interpolation, vertical `ParaCurve`, cross-sections, TIN surfaces, metric scale bar, North-up SVG plan view) |
| 265 | `gsi-gml` | `GsiGml` | `gsi-gml`, `fgd-gml`, `ksj-gml` | GSI FGD/DKGD/DKGNI GML (incl. DEM stats, `PolyhedralSurface`, mixed `<gml:Ring>` curves & projected CRS metric scale bar) and MLIT KSJ GML with North-up SVG map preview (`jp-gov`) |
| 268 | `vehicle-inspection` | `VehicleInspectionCert` | `shakensho-xml`, `oss-xml` | MLIT Electronic Vehicle Inspection Certificate intake XML (電子車検証記録事項 XML; registration no., VIN, expiry, owner/user, specs; `jp-gov`) |
| 270 | `plateau-citygml` | `PlateauCityGml` | `citygml`, `plateau-gml` | MLIT PLATEAU / CityGML 2.0 & 3.0 3D city models (all `cityObjectMember` kinds, i-UR `uro:`/`urf:` & `BuildingDetailAttribute`, `lod0MultiSurface` & LOD1/LOD2 horizontal ring fallback, height-shaded North-up SVG footprint preview; `jp-gov`) |
| 275 | `kml-gpx` | `GeoXml` | `kml`, `kml-xml`, `gpx-xml` | KML 2.2 / GPX 1.1 geospatial XML with North-up SVG map preview (omits bare `gpx` to avoid shadowing `sorane-mark`) |
| 278 | `estat-sdmx` | `EstatSdmx` | `sdmx-xml`, `estat-xml` | MIC Statistics Bureau e-Stat API XML and SDMX-ML 2.1 / 3.0 statistical datasets |
| 280 | `eegs-env-report` | `EegsEnvReport` | `eegs-xml`, `ontai-xml`, `ghg-xml` | METI/MOE EEGS electronic reporting XML (省エネ法・温対法・フロン法; `jp-gov`) |
| 295 | `moj-cadastral-map` | `MojCadastralMap` | `moj-map`, `chizu-xml` | MOJ cadastral map XML (登記所備付地図 XML; parcel table, shoelace area, North-up SVG boundary preview; `jp-gov`) |
| 300 | `moj-touki` | `MojTouki` | `moj-touki`, `touki-xml` | MOJ Online Registration & Deposit XML (completion certificates, real estate/commercial/corporate/movable/receivables registration, deposit, electronic notarization; `jp-gov`) |
| 310 | `security-advisory-xml` | `SecurityAdvisoryXml` | `cyclonedx-xml`, `spdx-xml`, `jvn-xml`, `scap-xml`, `oval-xml`, `xccdf-xml` | CycloneDX XML, SPDX RDF/XML, JVN iPedia RDF/XML, and OVAL/XCCDF/SCAP security advisory XML |
| 320 | `academic-publication-xml` | `AcademicPublicationXml` | `jats-xml`, `epub-opf`, `tei-xml` | JATS/BITS scholarly articles, EPUB OPF/NCX manifests, and TEI P5 scholarly editions |
| 330 | `bim-ifc-xml` | `BimIfcXml` | `ifc-xml`, `ifcxml` | buildingSMART IFCXML architectural/civil BIM/CIM models |
| 335 | `ndl-dcndl` | `NdlDcndl` | `dcndl`, `dcndl-xml`, `ndl-rdf` | National Diet Library DC-NDL (RDF/XML) bibliographic metadata (`jp-gov`) |
| 340 | `data-catalog-xml` | `DataCatalogXml` | `dcat-xml` | DCAT / open-data catalog RDF/XML |
| 350 | `auth-policy-xml` | `AuthPolicyXml` | `saml-xml`, `xacml-xml` | SAML 2.0 metadata/assertions and XACML authorization policy XML |
| 360 | `office-xml` | `OfficeXml` | `ooxml-xml`, `odf-xml` | OOXML and ODF office document XML |
| 370 | `web-feed-xml` | `WebFeedXml` | `rss-xml`, `atom-xml` | RSS 2.0 / 1.0 RDF and Atom 1.0 syndication feeds |
| 395 | `jp-social-insurance` | `SocialInsuranceNotice` | `nenkin-xml`, `hellowork-xml`, `shaho-xml` | Japan Pension Service & Hello Work structured social/employment insurance notices (標準報酬決定・資格取得/喪失・離職票・納入告知額; `jp-gov`) |
| 400 | `egov-official` | `EgovOfficial` | `egov-xml`, `egov-notice` | e-Gov and Japan Pension Service official notices and applications (`jp-gov`) |
| Fallback | `generic` | `GenericXml` | `gov-xml` | Arbitrary well-formed XML (automatic title, key metadata, compact/era date, and repeating sibling table inference) |

### Embedded XMLDSig X.509 Certificate Metadata Inspection

Embedded `<X509Certificate>` elements inside XMLDSig signatures are parsed in pure Rust via `sorane_xml::x509` with zero extra dependencies. The parser extracts Subject, Issuer, serial number, validity period, signature algorithm, and Japanese certificate authority hints (JPKI, MOJ Legal Affairs Bureau, LGPKI, GPKI, NTA, and JPS).

Algorithm OID resolution (`algorithm_oid_name`) also maps SHA-3 / SHAKE signature OIDs (FIPS 202 / RFC 9688 / RFC 8692) and standard post-quantum OIDs to human-readable names without enabling any cryptographic dependencies: ML-DSA / HashML-DSA (FIPS 204 / RFC 9881), SLH-DSA / HashSLH-DSA (FIPS 205 / RFC 9909), ML-KEM (FIPS 203 / RFC 9935), and Composite ML-DSA (RFC 10073).

The inspection result shows descriptive metadata. Use the original XML bytes for signature verification.

### XMLDSig Verification

Enable `signature-verification` for the Rust API `sorane_xml::verify_xml_signatures`, or use the CLI's `verify` command or the full Wasm bundle. The verifier checks RSA-SHA256/384/512, RSASSA-PSS (`sha{256,384,512}-rsa-MGF1`), and ECDSA-SHA256/384/512 with embedded X.509 certificates and SHA-256 / SHA-384 / SHA-512 as well as RFC 9231 SHA3-256 / SHA3-384 / SHA3-512 reference digests (and XAdES `SigningCertificateV2` certificate digests) for same-document references. It handles empty URIs, local ID fragments (including percent-encoded Japanese IDs), canonical XML 1.0 and 1.1, exclusive canonicalization, and the enveloped-signature transform. The original document encoding is decoded without replacing invalid bytes.

Each signature report gives the `signature_value` check and each reference's `digest` check, with its resolved target and any exclusion of the containing signature. `match`, `mismatch`, `unsupported`, and `unavailable` describe these checks. `xades_signer_certificate` reports the SHA-2 or SHA-3 digest binding in a verified `SigningCertificateV2` property when present. Standalone XML accepts same-document references. e-Gov ZIP verification also accepts sibling file references within the supplied archive.

The CLI prints the reports as a JSON array in document order. Its exit code is zero when at least one signature is present and all signature values and all direct reference digests match. Check the reported targets to tell whether the data you need were covered.

#### Experimental Post-Quantum Verification (`experimental-pqc`)

Enable the opt-in `experimental-pqc` feature on `sorane-xml` to turn on post-quantum verification via `certval/pqc`. It is disabled by default and is not included in the standard `@sorane/xml` Wasm bundle.

- **X.509, CMS, PDF (PAdES), and RFC 3161**: Verifies ML-DSA (RFC 9881 / RFC 9882), SLH-DSA (RFC 9909 / RFC 9814), and Composite ML-DSA (RFC 10073 / RFC 10082) chains and signatures, enforcing signing-only `KeyUsage` bits, absent algorithm parameters, matching SPKI OIDs, and digest strength minimums across SHA-2 (`SHA-256`/`384`/`512`), SHA-3 (`SHA3-256`/`384`/`512`), and RFC 8702 XOFs (`SHAKE128`/`SHAKE256`).
- **Draft XMLDSig**: Supports `http://www.w3.org/2026/08/xmldsig-more#ml-dsa-{44,65,87}` and all 12 SLH-DSA URIs `http://www.w3.org/2026/08/xmldsig-more#slh-dsa-{sha2,shake}-{128,192,256}{s,f}` from `draft-eastlake-rfc9231bis-xmlsec-uris`, verifying the canonicalized `<SignedInfo>` bytes directly. Because those URIs are still draft-stage, keep this feature opt-in.

#### Certificate path and revocation

Use one or more `--trust-anchor` files to request path validation. Embedded certificates and files passed with `--intermediate` are untrusted intermediate candidates. The CLI reads DER or PEM and uses current UTC time unless you provide `--at` as RFC 3339 or Unix seconds. Rust callers create a `CertificateValidator` with explicit DER anchors and a verification time, then pass it to `verify_xml_signatures_with_trust`. Wasm callers pass DER bytes in `options.trust` to `verifyXmlSignaturesJson`.

The validator checks paths to the supplied anchors, validity windows, usage constraints, and the signatures on the certificate chain. RSA keys must be at least 2048 bits. An EKU extension, when present, must permit document signing (RFC 9336). A signed and verified XAdES signer certificate digest can distinguish certificates that share a signing key. If several embedded certificates still match, the signer identity is reported as indeterminate.

Pass issuer CRLs with `--crl` or OCSP responses with `--ocsp`. Supplying either requests revocation checks for every certificate below the anchor. Use `--require-revocation` to require evidence even when no files are available. The report distinguishes `good`, `revoked`, `unknown`, and `not_checked`. With trust options the CLI also requires satisfactory path and requested revocation results for a zero exit code. Trust inputs are local and neither the system root store nor certificate-provided URLs are consulted.

#### e-Gov application and issued-document ZIPs

`verify application.zip` checks application signatures in `kousei.xml` and
`kousei<17-digit timestamp>.xml`. It also recognizes the signed `DOC` cover XML
in issued official documents, including bulk downloads with one level of
nested ZIPs. Each detached reference is resolved by exact filename in the
same archive and directory as its source XML, then checked against the
original entry bytes. For issued cover XML, an ID fragment must resolve to
one element even when unrelated fields repeat the same attribute value.

The report includes `covered_entries` and `uncovered_entries` along with
the per-reference digest results. A cover signature value and body digest can
match while a referenced attachment fails its digest check. The Rust entry
points are `signature::egov::verify_egov_zip` and
`verify_egov_zip_with_policy`.

#### ETSI ASiC-E / ASiC-S Containers (`.asice` / `.asics`)

`classify_zip_package` classifies ETSI EN 319 162 containers (`application/vnd.etsi.asic-e+zip` or `application/vnd.etsi.asic-s+zip` in `mimetype`, or `META-INF/*signatures*.xml` / `META-INF/*ASiCManifest*.xml` / `META-INF/*signature*.p7s` / `META-INF/*timestamp*.tst`) as `ZipPackageKind::Asic` without misclassifying them as ODF/EPUB `ExcludedContainer`. `verify container.asice` (and the Rust entry points `verify_asic_zip` / `verify_asic_zip_with_policy` / `verify_asic_zip_with_trust_pool` as well as Wasm `verify_asic_zip_json` / `verify_local_document_json`) verifies detached `META-INF/*signatures*.xml` XAdES signatures, detached `META-INF/*signature*.p7s` CAdES CMS signatures (delegated to `sorane_trust::cades::verify_cades_detached`, reporting `CadesLevel`, `CadesSignedAttributes`, embedded LTV counts, and CAdES-T `id-aa-signatureTimeStampToken`), detached `META-INF/*timestamp*.tst` RFC 3161 timestamps, and `META-INF/*ASiCManifest*.xml` / `ASiCArchiveManifest` `<DataObjectReference>` digests against raw ZIP entry bytes, rejecting path traversal URIs and crediting manifest entries only when the manifest itself is covered by a matching signature or timestamp. When a verified `TrustListPool` is passed via `verify_asic_zip_with_trust_pool` (or `verify_xml_signatures_with_trust_pool` for standalone XML), both XAdES and CAdES signatures produce structured `ETSI EN 319 102-1` / eIDAS qualification reports (`EidasValidationReport`).

#### Verified ETSI TS 119 612 TSL / LOTL Dynamic Trust-Anchor Pipeline

Per ADR-002, `parse_etsi_trust_list` parses ETSI TS 119 612 TSL/LOTL XML (including `<ServiceInformationExtensions>` / `<Qualifications>` and `<ServiceHistory>`) and converts it to the XML-agnostic `sorane_trust::TrustListSnapshot` via `EtsiTrustList::to_trust_list_snapshot`. `verify_tsl_and_extract_trust` (and Wasm `verify_tsl_and_extract_trust_json`) binds XML parsing with mandatory Enveloped XMLDSig/XAdES verification against caller-supplied LOTL trust anchors (`TslVerificationOptions`, supporting both CA chains and direct end-entity signer-certificate pinning via `allow_end_entity_trust_anchors`) and RFC 3339 `NextUpdate` freshness validation. For 2-stage **LOTL → national TSL** chains, `verify_lotl_and_child_tsl` / `verify_lotl_and_child_tsls` (and Wasm `verify_lotl_and_child_tsl_json`) verifies the LOTL first, matches each child TSL's `<SchemeTerritory>` strictly against the LOTL's `<OtherTSLPointer>` signer certificates, and promotes trusted lists into `VerifiedTrustList` / `TrustListPool` (`to_trust_list_pool`, `build_verify_options`). Downstream granted CA/TSA DER anchors (`ca_anchor_ders`, `tsa_anchor_ders`, `build_ca_validator`, `build_tsa_validator`) are extracted **only** when signature integrity, root-document coverage, PKI path/revocation checks, and `NextUpdate` checks all pass (fail-closed); `withdrawn` / inactive services are excluded. In the CLI, pass `--tsl <tsl.xml> --lotl-anchor <cert>` (or `--lotl <lotl.xml> --tsl <tsl.xml> --lotl-anchor <cert>` for 2-stage LOTL → national TSL verification, plus optional `--allow-expired-tsl`) to `sorane-xml verify` to dynamically load up to 4,096 granted CA/TSA anchors and verify target XML, ASiC, ZIP, JAdES, or PDF files in one command.

#### ETSI TS 119 602 JSON LoTE & Compact JAdES (`ETSI TS 119 182-1`)

`sorane-xml` integrates `sorane-trust 0.2.0`'s Sans-IO JSON LoTE (`lote`) and Compact JAdES (`jades`) verification across Rust, CLI, and Wasm:
- **CLI**: pass `--lote <lote.jws> --lote-anchor <cert>` to `sorane-xml verify` to verify a Compact JAdES-signed JSON LoTE (via `x5c` PKI path validation or direct end-entity signer pinning), load its active CA/TSA/service anchors into the `TrustListPool`, and verify downstream documents. Standalone `.jws` / `.jades` / `.jose` Compact JAdES files can also be passed directly to `sorane-xml verify`.
- **Wasm**: `parse_lote_json_str`, `verify_jades_json`, `verify_lote_jades_json`, and `verify_local_document_json(..., "jades", ...)`.

#### ETSI TS 119 102-2 XML `<ValidationReport>` Output

`etsi_report::render_etsi_validation_report_xml` (and `render_etsi_validation_report_xml_from_json`, Wasm `render_etsi_validation_report_xml_json` / `verify_xml_to_etsi_report_xml`) serializes one or more `EidasValidationReport` records into a deterministic, strictly XML-escaped **ETSI TS 119 102-2** `<vr:ValidationReport xmlns:vr="http://uri.etsi.org/19102/v1.2.1#">` document with normative `MainIndication`, `SubIndication`, `SignatureQualityInformation`, `ValidationTimeInfo`, and `AssociatedValidationReportData` elements. In the CLI, pass `--format etsi-xml` to `sorane-xml verify` (across XML, ASiC XAdES/CAdES, Compact JAdES, and PDF inputs) to emit a standards-compliant XML validation report directly to stdout.

#### RFC 3161 and PDF verification

The verifier checks the RFC 3161 imprint over the canonicalized XML
`SignatureValue`, or over the CMS signature value for PDF. The CLI accepts
separate trust material for timestamp authorities via `--tsa-trust-anchor`,
`--tsa-intermediate`, `--tsa-crl` and `--tsa-ocsp`. When TSA anchors are
supplied, a successful exit requires a trusted timestamp for each signature.
Past-time signer validation uses a signed certificate binding and requires
applicable revocation evidence for both signing chains. The Rust
`SignatureValidation` policy accepts independent document and TSA validators.

`verify signed.pdf` checks detached CMS or document timestamps found through
AcroForm signature fields. The report shows the checked byte range and whether
it covers the current file or an earlier revision. A successful exit requires a
valid approval signature covering the current file. Document timestamps supply
time evidence for their own revision. PDF modification permissions, DSS
validation material and XAdES archival profiles remain outside the supported
profile. The Rust entry point is `signature::pdf::verify_pdf_signatures`.
The PDF parser (`pdf` feature) is enabled by default, and the full `@sorane/xml` WebAssembly variant ships with `pdf-signature-verification` enabled (while the `compact` variant uses `--no-default-features --features wasm`).

## Public Sniffing, Character Encodings, and Bounded XML Parsing

The crate root re-exports lightweight sniffing and bounded parsing helpers that work under `--no-default-features`:

- **`looks_like_xml(data)`**: detects optional UTF-8/UTF-16 BOMs, BOM-less UTF-16LE/BE `<?` declarations, and leading ASCII whitespace followed by `<`.
- **`sniff_head(data, max_bytes)`**: decodes a bounded prefix for fast format classification without decoding the entire payload.
- **`decode_xml_bytes(data)`**: honors UTF-8/UTF-16 BOMs and `<?xml ... encoding="..."?>` declarations covering UTF-8, UTF-16LE/BE, Shift_JIS, CP932, MS932, Windows-31J, EUC-JP, and ISO-2022-JP.
- **`decode_xml_bytes_strict(data)`**: rejects conflicting BOM vs declared encodings, UTF-7 payloads, and malformed byte sequences without lossy replacement.
- **`DoctypePolicy`**:
  - `DoctypePolicy::StripExternal` (default): strips external-only `<!DOCTYPE ...>` declarations while rejecting any declaration containing an internal DTD subset (`[`).
  - `DoctypePolicy::RejectAll`: rejects every `<!DOCTYPE ...>` declaration, including external-only declarations.
  - Both policies keep `roxmltree::ParsingOptions::allow_dtd` set to `false`.
- **`XmlParseOptions`**, **`XmlParseOptions::strict()`**, **`parse_xml_with_options`**, and **`PreparedXml::{from_bytes_with_options, parse_with_options}`**: enforce input size, node count, iterative nesting depth, strict encoding mode, and DOCTYPE policy in a single DOM parse pass.

| Constant | Default value | Meaning |
| --- | ---: | --- |
| `DEFAULT_MAX_XML_BYTES` | 16 MiB | Maximum raw XML input size accepted by inspection and parsing. |
| `DEFAULT_MAX_XML_NODES` | 65,536 | Maximum XML node count passed to `roxmltree`. |
| `DEFAULT_MAX_XML_DEPTH` | 128 | Maximum XML element nesting depth enforced iteratively after parsing. |
| `DEFAULT_MAX_FIELDS` | 500 | Maximum flattened leaf fields collected into a `GovDocument`. |

```rust
use sorane_xml::{DoctypePolicy, PreparedXml, XmlParseOptions, looks_like_xml, sniff_head};

fn parse_strict(bytes: &[u8]) -> Result<PreparedXml, sorane_xml::GovXmlError> {
    assert!(looks_like_xml(bytes));
    let _prefix = sniff_head(bytes, 512);
    let opts = XmlParseOptions::strict()
        .with_max_bytes(2 * 1024 * 1024)
        .with_max_nodes(16_384)
        .with_max_depth(64)
        .with_doctype_policy(DoctypePolicy::RejectAll);
    PreparedXml::from_bytes_with_options(bytes, opts)
}
```

## Extending Formats with `FormatRegistry` and Declarative `xml_view` v2

Built-in readers, custom Rust `XmlFormatHandler` implementations, and declarative JSON `xml_view` definitions share the same priority-ordered `FormatRegistry`. Single-pass `PreparedXml` / `ParsedXml` reuse avoids re-parsing the XML DOM across matchers and inspectors.

### Declarative `xml_view` v2 Definitions

`xml_view` accepts JSON definitions validated against [schemas/xml-view.schema.json](../schemas/xml-view.schema.json) (`version: 1` or `2`):

- **Root matchers**: match by `name` or `names`, `namespace`, `namespace_prefix`, `stylesheet_contains`, `any_elements`, `attributes`, or exact `elements` values.
- **Entry kinds**: `field` (key-value metadata or leaf field), `group` (nested container), and `table` (repeating sibling elements mapped to columns).
- **Formatting and labels**: `code_map` translations, `format` (`jp-era-date`, `compact-date`, `jpy`, `comma-int`), `title_path`, `include_unmapped_fields`, and custom `fence_languages`.
- **Canonical source paths**: every view-extracted `FieldEntry` preserves its display label in `path` and populates `source_path` using `canonical_element_path` (expanded namespace names and sibling indices) for host jump-to-source features.
- **Conflict detection**: `match_xml_views`, `match_xml_views_parsed`, `match_xml_views_with_options`, and `FormatRegistry::match_views*` return `XmlViewMatch` (`None`, `Unique`, or `Multiple`) so hosts detect ambiguous custom views cleanly.

```json
{
  "version": 2,
  "id": "municipal-subsidy-notice",
  "title": "自治体補助金交付決定通知書",
  "priority": 40,
  "fence_languages": ["subsidy-xml"],
  "root": {
    "names": ["SubsidyNotice"],
    "any_elements": ["DecisionNo"]
  },
  "title_path": ["Header", "NoticeTitle"],
  "include_unmapped_fields": true,
  "entries": [
    { "kind": "field", "path": ["DecisionNo"], "label": "決定番号", "metadata": true },
    { "kind": "field", "path": ["DecisionDate"], "label": "決定日", "format": "jp-era-date" },
    { "kind": "field", "path": ["GrantAmount"], "label": "交付決定額", "format": "jpy" },
    {
      "kind": "table",
      "path": ["Items", "Item"],
      "title": "対象経費明細",
      "columns": [
        { "path": ["Category"], "label": "区分" },
        { "path": ["Amount"], "label": "金額", "format": "jpy" }
      ]
    }
  ]
}
```

### Registering Custom Views and Rust Handlers

```rust
use std::path::Path;
use sorane_xml::{FormatRegistry, GovXmlFenceRenderer};

let mut registry = FormatRegistry::builtin();
registry.register_views_dir(Path::new("views"))?;

let doc = registry.inspect(xml_bytes)?;
let renderer = GovXmlFenceRenderer::new().with_registry(&registry);
```

Custom Rust `XmlFormatHandler` implementations supply a `config_fingerprint(&self) -> Option<String>` when deterministic caching is safe. Handlers returning `None` (the default for opaque handlers) automatically opt out of fence caching.

## Pure-Rust XSLT 1.0 Form Rendering, Quirks-Mode Sandbox, and ZIP Packages

With the `xslt` feature enabled, `sorane-xml` executes embedded `.xsl` stylesheets without native C libraries or external processes:

- **`PureRustXslt1Engine` and `XsltOptions`**: implements the `XsltEngine` trait with default resource limits (`max_depth: 64`, `max_steps: 200_000`, `max_output_bytes: 8 MiB`, `allow_document_fn: false`).
- **In-stylesheet lookup and RTF node-set extensions**: `document('')` resolves inline lookup tables in the stylesheet itself even with `allow_document_fn: false`. When `allow_document_fn: true`, relative `document(uri)` calls resolve through `ResourceResolver` with `normalize_rel_path` traversal guards and a 32-document cache cap. `exsl:node-set()`, `msxsl:node-set()`, and `xalan:nodeset()` convert result-tree fragments into full XPath-navigable node-sets backed by bounded `OwnedDoc` trees.
- **`ResourceResolver` and `MemoryResourceResolver`**: resolves relative `.xsl` imports/includes inside ZIP packages through `normalize_rel_path` to prevent path traversal.
- **`sanitize_form_html`, `SandboxOptions`, and `build_sandboxed_iframe_tag`**: strips active scripts, event handlers, and unsafe URI schemes while preserving Quirks Mode (without injecting `<!doctype html>`) for legacy Japanese government table layouts. Output is wrapped in a sandboxed base64 `data:text/html` `<iframe>` tag with `sandbox="allow-same-origin allow-modals"` and `data-quirks-mode="true"`.
- **`render_xml_with_xsl_with_registry` and `render_official_package_with_registry`**: route package XML entries through your `FormatRegistry` while expanding nested ZIP archives safely with CP932 filename decoding, Zip-Slip rejection, and decompression ratio caps.

## `sorane-mark` Integration, Fence Caching, and PDF Output

Enable `features = ["sorane-mark"]` on `sorane-xml` to register `GovXmlFenceRenderer` before `sorane-mark`'s built-in fence renderers:

```rust
use sorane_xml::GovXmlFenceRenderer;
use sorane_mark::{RenderExtensions, RenderOptions, render_with_extensions};

let renderer = GovXmlFenceRenderer::new();
let mut ext = RenderExtensions::new().before_builtin(renderer);
let doc = render_with_extensions(markdown, &RenderOptions::default(), &mut ext)?;
```

### Supported Fence Languages and Attributes

`SUPPORTED_FENCE_LANGUAGES` registers 182 language tags covering all 69 `DocKind` domains (including `gov-xml`, `egov-xml`, `etax`, `eltax`, `carf-xml`, `fatca-xml`, `saft-xml`, `myna-xml`, `fhir-xml`, `ihe-xds`, `pmda-xml`, `define-xml`, `pmda-ectd`, `jp-pint`, `ubl-xml`, `jma-xml`, `edxl-have`, `quakeml`, `stationxml`, `egov-law-xml`, `akoma-ntoso`, `legalruleml`, `edinet-xbrl`, `iso20022`, `gleif-lei`, `landxml`, `st-bridge`, `gsi-gml`, `citygml`, `iso19139`, `ogc-capabilities`, `s100-gml`, `datex2-xml`, `netex-xml`, `siri-xml`, `occto-xml`, `iec61850-scl`, `cgmes-cim`, `railml`, `opendrive`, `mic-radio`, `ddi-xml`, `epcis-xml`, `cites-permit`, `moj-map`, `moj-touki`, `etsi-tsl`, `asic-xml`, `cyclonedx-xml`, `spdx-xml`, `oscal-xml`, `jats-xml`, `qti-xml`, `scorm-xml`, `ifcxml`, `bcf-xml`, `mets-xml`, `premis-xml`, `lido-xml`, `saml-xml`, `nta-public-api`, `jp-procurement`, `building-confirmation`, `fixm-xml`, `rouki-xml`, etc.). Query `FormatRegistry::fence_language_infos()` or run `sorane-xml list-formats --markdown` for the complete programmatic catalog.

`egov-law-xml`/`law-xml`, `gpx-xml`, `cyclonedx-xml`, `spdx-xml`, `dcat-xml`, `rss-xml`, and `atom-xml` intentionally use non-colliding tags so `sorane-mark`'s built-in renderers stay unshadowed.

| Attribute | Values | Behavior |
| --- | --- | --- |
| `layout=` | `table` (default), `svg`, `markdown`, `form`, `source` | Selects structured HTML tables, summary/domain SVG figure (including `preview_svg` maps/logs for `moj-cadastral-map`, `gsi-gml`, `plateau-citygml`, `landxml`, `boring-log`, `kml-gpx`, and CAP alerts), rendered Markdown IR, sandboxed XSLT iframe (`xslt` feature required), or escaped XML source. |
| `xsl=` | Relative path | Stylesheet path resolved via `ResourceResolver` when `layout=form` is active (overrides `<?xml-stylesheet href="..."?>`). |
| `source=` | `full` | Appends a collapsed `<details class="sorane-gov-source-disclosure">` block containing the raw XML input. |

### Config-Aware Fence Caching

`GovXmlFenceRenderer` implements `sorane_mark::FenceRenderer::cache_key` using `FormatRegistry::config_fingerprint()` (pure-Rust SHA-256 over registered handler IDs and view definitions):

- Changing a registered `xml_view` JSON definition produces a new cache key automatically, so shared `MemoryFenceCache` / `DiskFenceCache` instances never serve stale XML tables while built-in `sorane-mark` fences continue hitting cache.
- Opaque custom `XmlFormatHandler` implementations returning `config_fingerprint() == None` bypass the cache.
- `layout=form` fences bypass the cache whenever an external `resolver` or `engine` is attached.

### Deterministic XML-to-PDF Output with `sorane-typeset`

`GovDocument::to_printable_html()` wraps `to_html()` (including domain `preview_svg` figures such as MOJ cadastral boundary maps, GSI/KSJ maps, PLATEAU building footprint maps, J-LandXML plan views, borehole columnar logs, and KML/GPX maps) with `DEFAULT_PRINT_CSS` (`@page { size: A4; margin: 18mm; }`). Output from either `to_printable_html()` or `render_official_package()` passes directly into `sorane-typeset` (see [Pure Rust CSS Paged Media Typesetting (`sorane-dev/typeset`)](https://github.com/sorane-dev/typeset)) to generate deterministic, browser-free PDFs.

### Deterministic OOXML-to-PDF/A-3 Archival Pipeline with `sorane-typeset`

Electronic filing attachments (`.docx`, `.xlsx`, `.pptx`) can follow a four-step browser-free print & long-term archival pipeline combining `sorane-ooxml`, `sorane-typeset`, and `sorane-pdf`:

```sh
# 1. Render OOXML to deterministic Strict-CSP HTML5 + CSS Paged Media (@page portrait/landscape/vertical-rl + W3C MathML)
sorane-xml render-ooxml attachment.docx \
  --preset typeset-pdfa \
  --out target/attachment.html \
  --css-out target/attachment.css \
  --envelope-out target/attachment-envelope.json

# 2. Typeset the deterministic HTML5 into a visual PDF via sorane-typeset (pinned font bundle)
sorane-typeset --auto-fonts --page-size A4 -o target/attachment-base.pdf target/attachment.html

# 3. Embed Lane A original OOXML (/Source), Lane C HTML5 (/Alternative), and Mode A RenderEnvelope (/Supplement) into PDF/A-3
sorane-xml embed-ooxml-pdfa3 target/attachment-base.pdf attachment.docx \
  --preset typeset-pdfa \
  --out target/attachment-archive.pdf

# 4. Re-verify the archived PDF/A-3 offline via Mode A deterministic recomputation
sorane-xml verify-ooxml-pdfa3 target/attachment-archive.pdf attachment.docx \
  --preset typeset-pdfa --json
```

## Structured Geospatial & Typed Business IRs

Beyond `GovDocument` summaries, `sorane-xml` expose typed IR parsers with explicit bounded [`XmlParseOptions`] controls:

- **GSI FGD / DKGD / DKGNI / KSJ GML (`GeoDataset`, `FgdGmlOptions`)** (`jp-gov`): `parse_fgd_gml_with_options`, `merge_fgd_gml_files_with_options`, and `parse_fgd_zip_with_options` perform two-pass cross-file `gml:id` / `xlink:href` resolution (supporting `PolyhedralSurface`, mixed inline `<gml:Curve>` + `<gml:OrientableCurve orientation="-">` rings, relative path resolution, and skipping incomplete rings with unresolved `xlink:href` without partial fallback). `GeoDataset` tracks `feature_counts_by_file`, `skipped_features_by_file`, and per-feature `GeoFeature::source_file`; `FgdGmlOptions` supports `with_include_empty_geometry`, `with_allowed_srs_names`, `with_validate_srs`, and `with_include_gml_attributes` (preserving `gml:id`, `srsName`, and wrapped `<gml:timePosition>` children such as `lfSpanFr` / `devDate`).
- **GSI DEM Elevation Grids (`DemGrid`, `DemMergeOptions`)** (`jp-gov`): `parse_dem_tile_with_options`, `merge_dem_tiles`, and `merge_dem_zip` support streaming multi-tile merging (up to `MAX_DEM_TILES`), whitespace-delimited `<gml:tupleList>`, `DemPointKind` classification, `with_max_cells`, `with_allowed_srs_names`, `with_validate_srs`, `with_strict_point_kinds`, and hypsometric SVG output.
- **PLATEAU / CityGML (`PlateauCityModel`)** (`jp-gov`): `parse_plateau_citygml_with_options` extracts `PlateauBuilding` (including `uro:` disaster risk and `yearOfConstruction` descendant fallback), all non-building `cityObjectMember` kinds (`PlateauCityFeature`), and renders pseudo-3D `render_isometric_svg`.
- **LandXML 1.2 / J-LandXML (`LandXmlModel`, `LandXmlOptions`)**: `parse_landxml_with_options` (accepting `LandXmlOptions` or `XmlParseOptions`) and `parse_landxml_parsed(&ParsedXml, ...)` (for zero-double-parse integration with `roxmltree::Node` callers) extract clothoid alignments (8-point Gauss-Legendre), vertical `ParaCurve` profiles, projected cross-sections, and TIN meshes (`LandXmlTinSurface` with `group_name`, `surf_type`, `invalid_points`, `hidden_faces`, `invalid_faces` including 3D collinear/coincident triangle rejection, `with_tin_surfaces_only`, and `with_allow_invalid_point_ids`).
- **Typed Business & Tax IRs**: `parse_etax_typed` (`jp-gov`), `parse_edinet_package_files` / `parse_edinet_zip` (iXBRL/XBRL), and `parse_jp_pint_invoice` / `build_jp_pint_invoice_xml`.

## CLI Reference (`sorane-xml`)

Build and invoke the CLI with `--features cli`:

```sh
# Run the static security audit on XML, XSL, SVG, or ZIP files
cargo run --locked -p sorane-xml --features cli -- audit untrusted.xml --json
cargo run --locked -p sorane-xml --features cli -- audit package.zip

# Inspect XML or ZIP archives as Markdown (default), JSON, HTML, printable HTML, or SVG
cargo run --locked -p sorane-xml --features cli -- inspect notice.xml
cargo run --locked -p sorane-xml --features cli -- inspect notice.xml --json --view views/custom.json
cargo run --locked -p sorane-xml --features cli -- inspect package.zip --html --views-dir views/
cargo run --locked -p sorane-xml --features cli -- inspect map.xml --print-html > map-print.html
cargo run --locked -p sorane-xml --features cli -- inspect map.xml --svg > map.svg

# Verify signature values and reference digests on original XML bytes
cargo run --locked -p sorane-xml --features cli -- verify signed-notice.xml
cargo run --locked -p sorane-xml --features cli -- verify signed-notice.xml --trust-anchor ca.der --at 2026-12-23T00:00:00Z --crl issuing-ca.crl --require-revocation

# Render XML + XSL or ZIP packages to sanitized HTML output
cargo run --locked -p sorane-xml --features cli -- render notice.xml --xsl notice.xsl --out-dir dist/
cargo run --locked -p sorane-xml --features cli -- render package.zip --views-dir views/ --out-dir dist/

# Validate custom xml_view JSON files or directories
cargo run --locked -p sorane-xml --features cli -- validate-view views/

# List all registered handlers and dispatch priorities
cargo run --locked -p sorane-xml --features cli -- list-formats --json --views-dir views/
```

## Content Disarm & Reconstruction (CDR) and Sandbox Hardening

To support zero-trust document sanitization (e.g., LGWAN gateways, public submission portals, and AI ingestion pipelines), `sorane-xml` provide pure-Rust Content Disarm & Reconstruction (`disarm_xml`, `disarm_svg`, `disarm_zip`, `disarm_document`):

- **Structural reconstruction** rebuilds UTF-8 XML and SVG from parsed `roxmltree` trees. The selected profile determines which elements, attributes and processing instructions are retained. Keep the original file for signature verification and use the reconstruction as a separate copy.
- **SVG Strict Allowlist**: `disarm_svg` (and `disarm_xml` when root is `<svg>`) enforces an element/attribute allowlist, stripping `<script>`, `<foreignObject>`, `on*` event handlers, `javascript:` / external URIs, and external CSS `@import` / `url(...)`.
- **ZIP Archive Reconstruction (`zip` feature)**: `disarm_zip` drops duplicate paths and disallowed extensions, recursively disarms XML/SVG (and sanitizes HTML when `xslt` is enabled), optionally disarms 1-level nested ZIPs, and repacks clean entries via pure-Rust deflate without archive comments or extra fields.
- **Profiles & Cryptographic Audit Trail**: Choose `DisarmProfile::GovDocument` (default; preserves safe local relative `<?xml-stylesheet?>` and 1-level nested ZIPs), `DisarmProfile::Strict` (zero-trust; strips all PIs and blocks nested ZIPs), or `DisarmProfile::AiIngest`. Every run returns a `DisarmReport` containing `input_sha256`, `output_sha256`, re-audited `output_safe`, `signature_invalidated` (when `<ds:Signature>` is present), itemized `actions`, and `to_sarif_json()` (SARIF 2.1.0).
- **Hardened HTML Sandbox (`xslt` feature)**: `sanitize_form_html` strips mXSS parser-switching blocks (`<noscript>`, `<template>`, `<foreignObject>`, `<math>`), decodes CSS backslash/hex escapes before URL/import filtering, blocks external form `action`/`formaction`, neutralizes `</style>` breakouts, and supports strict CSP `<meta>` injection via `SandboxOptions::strict()` (`STRICT_SANDBOX_CSP`).

```rust
use sorane_xml::{DisarmOptions, ProcessDocumentOptions, disarm_xml, process_document};

let disarmed = disarm_xml(untrusted_xml, &DisarmOptions::strict())?;
assert!(disarmed.report.output_safe);
let sarif = disarmed.report.to_sarif_json();

// One-shot audit + structured IR/Markdown + CDR for WASM/backend pipelines:
let processed = process_document(untrusted_xml, &ProcessDocumentOptions::strict_cdr());
assert!(processed.security_audit.safe || processed.disarm_report.as_ref().is_some_and(|r| r.output_safe));
```

## Standalone Local Document Viewer & WebMCP Integration

Build a single HTML file with Rust 1.96, Node.js, and `wasm-bindgen` 0.2.131.
The build also uses `wasm-opt` when it is available.

```sh
rustup target add --toolchain 1.96.0 wasm32-unknown-unknown
rustup run 1.96.0 bash crates/sorane-xml/wasm/viewer/build.sh
```

Open `target/viewer.html` in a browser. The 公文書ビューア is also available at [sorane.dev/viewer.html](https://sorane.dev/viewer.html), as a GitHub Release download, and in the `@sorane/xml` npm package. The HTML embeds its WebAssembly engine and runs completely offline inside a dedicated Web Worker (with a 60-second execution timeout guard). Choose or drop an XML, XTX, e-Gov application or issued-document ZIP, or PDF file.

Open **詳細** (highlighted in green when signatures validate, **問題点の表示** in yellow when verification needs attention or static security auditing reports findings, or red only when authenticity/tampering or signature verification fails) to view:

- **Signature Verification & Trust Settings**: Distinguishes digest and signature matches from signer trust, timestamps, and signed coverage. The default preset (`jp-public-documents`) bundles GPKI and LGPKI anchors/intermediates, alongside opt-in MOJ Commercial Registration CA and JPKI presets. [GPKI fingerprints](https://www.gpki.go.jp/selfcert/finger_print.html) · [LGPKI certificates](https://www.lgpki.go.jp/CAInfo/install.htm) · [MOJ Commercial Registration CA](https://crca1.moj.go.jp/toukikan.html) · [JPKI signing CA](https://www.jpki.go.jp/ca/ca_rules3.html)
- **Static Security Audit Card** displays the results of `audit_xml_security_json` for XML and ZIP documents. **JSONを保存** includes `security_audit` and `sha256`.
- **CDR, PII Export & AI (`無害化（CDR）・AI連携`)**: Runs client-side CDR inside a Web Worker across `gov_document`, `strict`, or `ai_ingest` profiles (exporting reconstructed file, CDR JSON manifest, SARIF 2.1.0, and AI-readable Markdown), and provides **PII仮名化エクスポート** to download pseudonymized Markdown (`.md`) and PII finding reports (`.json`).
- **Semantic XML Diff (`XML 差分比較（セマンティック Diff）`)**: Compares the currently opened XML against a second local XML file inside an isolated Web Worker, rendering added/removed/changed rows and exporting JSON/Markdown diff reports.
- **Signed XSL / `xml_view` Catalog Auto-Completion**: When hosted with `--xsl-catalog`, automatically resolves SHA-384 verified stylesheets or declarative `xml_view` definitions for structured XML documents without sending document bytes to the server. Generate manifests deterministically with `node scripts/build-xsl-catalog.mjs <dir> --out manifest.json`.
- **Zero-Upload LTV Request, Bundle Export & Offline Re-Verification**: Generates hash-only RFC 3161 `TimeStampReq` (TSQ) requests (`ltv-request.json`), upgrades to portable LTV evidence bundles via portal `--tsa-proxy` / `--revocation-proxy` endpoints, and re-verifies saved `ltv-evidence-bundle.json` files offline against the original document SHA-256 (also supported via `sorane-xml verify --ltv-bundle <bundle.json>`).

### WebMCP Browser Agent Tools

Both the single-file and hosted viewers leave browser agent integration disabled by default. The viewer still supports manual CDR, printing, and local export. Links to documents in the same ZIP stay in the preview. Opening a web link requires confirmation in the viewer.

Build a separate edition with `--webmcp` only when browser agents should be able to read documents opened in the session. This edition displays a notice before file selection. It exposes `globalThis.soraneViewerTools`, adds declarative tool attributes to the CDR form and registers the following ten tools when the browser supplies `document.modelContext` or `navigator.modelContext`.

```sh
crates/sorane-xml/wasm/viewer/build.sh --webmcp target/viewer-tools.html
crates/sorane-xml/wasm/viewer/build.sh --strict-csp --webmcp target/viewer-tools-strict
```

The hosted bundle records the choice in `manifest.json` as `webmcp`. For ordinary static hosting, build with `--strict-csp` alone. See [deployment settings](egov-adoption-readiness.md) for the document and worker response policies.

| Tool name | Mode | Purpose |
| --- | --- | --- |
| `get_document_overview` | Read-only | File metadata, SHA-256, document list, verification & security audit summary. |
| `get_document_markdown` | Read-only | AI-readable Markdown with `max_chars` truncation, optional `redact_pii` (`none` \| `mask` \| `pseudonymize`), and `trusted_metadata` / `untrusted_content` separation. |
| `query_document_fields` | Read-only | Filtered search over metadata, leaf fields (with canonical `source_path`), and table sections, with optional `redact_pii` (`none` \| `mask` \| `pseudonymize`). |
| `get_security_audit` | Read-only | Full static security report for the current document. |
| `get_signature_verification` | Read-only | XMLDSig / e-Gov ZIP / PDF cryptographic signature report and active trust presets. |
| `select_package_document` | Action | Switch active previewed document in a multi-document ZIP package by index or path. |
| `disarm_current_document` | Action | Execute CDR in the isolated Web Worker and return the before/after SHA-256 manifest. |
| `get_font_coverage` | Read-only | Full-document Unicode/IVS coverage statistics and active Bunsen Mincho font provider mode. |
| `get_ltv_upgrade_request` | Read-only | Generate a zero-upload LTV upgrade request (SHA-256 digests and RFC 3161 `TimeStampReq` DER only; zero plaintext/PII). |
| `export_handoff_bundle` | Read-only | Build a `sorane.handoff.v1` JSON package with verification/audit summary, optional PII-redacted Markdown, and optional disarmed payload for static-server handoff. |

Content-returning tools (`get_document_markdown`, `query_document_fields`) wrap extracted document data with `trust_boundary: "UNTRUSTED_DOCUMENT_CONTENT"` so AI agents keep trusted cryptographic metadata separated from untrusted document prose (Indirect Prompt Injection defense). Passing `redact_pii: "mask"` or `"pseudonymize"` applies client-side redaction via `modules/pii.mjs` before returning content and reports `pii_redacted` and `pii_finding_count` in `trusted_metadata`.

```sh
npm ci --ignore-scripts
npx playwright install chromium firefox webkit
node scripts/test-viewer-assemble.mjs
node scripts/test-viewer-webmcp.mjs
node scripts/test-local-document-viewer.mjs target/viewer.html
node scripts/test-local-document-viewer.mjs target/viewer.html --browser firefox
node scripts/test-local-document-viewer.mjs target/viewer.html --browser webkit
node scripts/test-local-document-viewer.mjs target/viewer-tools.html --webmcp
```

## WebAssembly Reference (`@sorane/xml`) & Client-to-Backend Pattern

Build both WebAssembly variants using the build script.

```sh
crates/sorane-xml/wasm/build.sh target/xml-wasm
```

| Variant | Exports | Included capabilities |
| --- | --- | --- |
| `full` (default) | Compact exports plus `verifyXmlSignaturesJson`, `renderXmlWithXslJson`, `renderXmlWithXslWithViewsJson`, `renderPackageJson`, `renderPackageWithViewsJson`, `./viewer.html`, and `./embed-sdk` | XMLDSig verification, Japanese public-document formats & CA trust anchors (`jp-gov`, `jp-trust-anchors`), pure-Rust XSLT 1.0 engine, HTML sanitizer, ZIP package reader, ZIP CDR, unified full-document Bunsen Mincho font provider, and Embeddable Viewer SDK. |
| `compact` | `auditXmlSecurityJson`, `disarmDocumentJson`, `processDocumentJson`, `inspectXml*`, `inspectXmlWithViews*`, `listFormatsJson`, `validateViewJson`, `matchViewsJson`, `extractFontCoverageXmlJson`, `extractFontCoverageHtmlJson`, `redactDocumentJson`, `diffXmlJson`, `buildLtvUpgradeRequestJson` | Smaller inspection, static auditing, XML/SVG CDR, full-document IVS/font coverage, PII redaction, semantic diff, and zero-upload LTV request bundle without XSLT or ZIP dependencies. |

### Recommended Client-Side Offloading Architecture

The following pattern keeps document processing on the client and simplifies backend ingestion.

1. **Client (Browser Web Worker + WASM)**: Run `verifyXmlSignaturesJson` on the original bytes first (if signed), then call `processDocumentJson(bytes, { pipeline: { profile: "strict", include_disarm_output_base64: true, include_sarif: true } })` to preview sanitized HTML locally and generate the disarmed payload + structured IR + Markdown + SHA-256 manifest.
2. **Backend (Zero-Trust Verification)**: Never trust client assertions alone — run `sorane_xml::audit_xml_security` / `disarm_xml` (or `disarm_zip`) in Rust on the received payload with strict byte/node limits, verify the SHA-256 hash matches the manifest, and store only the reconstructed clean bytes or structured JSON IR.

See [crates/sorane-xml/wasm/README.md](../crates/sorane-xml/wasm/README.md) for complete TypeScript/ES module usage examples.
