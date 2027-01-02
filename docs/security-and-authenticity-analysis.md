---
title: sorane-xml Security, Content Authenticity, and Implementation Authenticity Analysis
description: Evidence-based engineering analysis of sorane-xml's implementation safety, browser-side parsed content authenticity (cryptographic verification vs. WYSIWYS), and end-to-end implementation authenticity boundaries, with a prioritized remediation backlog.
lang: en
section: Security
---

# `sorane-xml` Implementation Safety, Browser-Parsed Content Authenticity, and Implementation Authenticity Analysis

This document provides an evidence-based security and authenticity assessment of `sorane-xml` (Rust crates `sorane-xml` / `sorane-ooxml`, `@sorane/xml` WebAssembly loader, standalone offline `viewer.html`, and Strict-CSP hosted `viewer-strict`). It answers three core engineering questions against the current codebase and CI/release pipeline:

1. **Implementation safety**: How safely does `sorane-xml` parse, transform, audit, and render untrusted XML, XSLT, ZIP, PDF, and OOXML inputs?
2. **Browser-parsed content authenticity**: How does the browser viewer guarantee that parsed and displayed content is authentic, and where do verification and presentation (WYSIWYS) diverge?
3. **Implementation authenticity**: How far is the authenticity of the `sorane-xml` implementation itself guaranteed from source commit to browser execution, and where do fundamental browser trust boundaries and concrete code gaps lie?

Normative references follow the `sorane-dev` hierarchy: `SORANE-SEC-GL`, `SORANE-ARCH`, and `SORANE-CODE` (`CODE-RUST-01`..`04`, `CODE-WEB-01`..`02`, `CODE-CI-02`).

---

## 1. Executive Summary

| Assessment Pillar | Current Posture | Key Strengths | Primary Gaps & Boundaries |
| --- | --- | --- | --- |
| **1. Implementation Safety** | **Strong** | `#![forbid(unsafe_code)]`, zero C/C++ `-sys` crates, capability-less pure-Rust XML/XSLT/ZIP/PDF/OOXML engines, explicit DoS bounds at every layer, zero unsafe DOM write sinks in viewer JS, Strict-CSP & `<iframe sandbox>` isolation. | Fail-open SHA-384 & unvalidated CSS interpolation in `font-provider.mjs` (**S-1**); broken `#print-report` date formatting and Strict-CSP inline `<style>` violation (**S-2**); unsandboxed offline `#pdf-frame` fallback and single-layer `fetch({ integrity })` on `public-trust.json` (**S-3**). |
| **2. Browser-Parsed Content Authenticity** | **Strong Crypto Core / Partial WYSIWYS** | Raw-byte verification, strict `DoctypePolicy::RejectAll` & encoding checks, `CODE-RUST-04` integrity-vs-trust separation, XSW unique-ID & `covers_issued_body` checks, XAdES certificate binding, ZIP `covered_entries` / `uncovered_entries`, PDF Shadow Attack classification, OOXML Mode A `RenderEnvelope`. | PDF `content_modified` (Shadow Attack) downgraded to `"warn"` instead of `"bad"` in `status.mjs` (**C-1**); ASiC-E/ASiC-S `cms_sources` / `timestamp_sources` / `manifests` ignored in viewer UI & status (**C-2**); WYSIWYS disconnect for unsigned XSLT stylesheets, partial-element XML signatures, and uncovered ZIP entries (**C-3**); offline LTV bundle ignores `tsa_responses_base64` (**C-4**); strict vs. lossy parser differential between verification and preview (**C-5**). |
| **3. Implementation Authenticity** | **Strong Build Provenance / Partial Runtime Chain** | Pinned GitHub Actions SHAs, `--locked` + `--remap-path-prefix` builds, isolated SLSA L3 observer on Wasm artifacts, npm `--provenance`, crates.io OIDC Trusted Publishing, dual `fetch({ integrity })` + `SubtleCrypto` SHA-384 check on `.wasm`, `sorane-viewer-signature/1` (Ed25519 / ML-DSA) schema & tooling, out-of-band `prepare.mjs` / `verify.mjs`. | Unverified `sorane_xml.js` glue (`importScripts` / `import()`) and `worker.js` bootstrap under T2 (**A-1**); fail-open Embed Protocol v2 attestation checks in `embed-sdk.mjs` & `embed.mjs` (**A-2**); detached `manifest.json.sig.json` not wired into `release.yml`, `wasm/viewer/build.sh`, `wasm/build.sh`, or cryptographically verified in `prepare.mjs` (**A-3**); unpinned opportunistic `wasm-opt`, non-deterministic tarballs, SLSA L3 limited to `build-wasm`, and no runtime viewer-authenticity badge (**A-4**); fundamental T3 hosting-origin compromise boundary. |

---

## 2. Implementation Safety

### 2.1 Memory Safety, Panic Discipline, and Supply-Chain Footprint

- **Zero `unsafe` in first-party crates (`CODE-RUST-01`)**: `crates/sorane-xml/src/lib.rs`, `crates/sorane-ooxml/src/lib.rs`, and `crates/sorane-gov/src/lib.rs` (along with upstream `sorane-trust` and `sorane-pdf`) enforce `#![forbid(unsafe_code)]` and `#![cfg_attr(not(test), deny(clippy::unwrap_used, clippy::expect_used))]`.
- **Zero C/C++ native dependencies**: Auditing `Cargo.lock` confirms that `js-sys` is the only `*-sys` crate in the entire workspace dependency graph. There are no bindings to `libxml2`, `libxslt`, `OpenSSL`, `zlib`, or `Poppler`/`PDFium`.
- **Transitive crate caveat**: `#![forbid(unsafe_code)]` is crate-local in Rust. First-party memory safety still relies on vetted pure-Rust dependencies (such as `encoding_rs`, `roxmltree`, `miniz_oxide`, `wasm-bindgen`, and RustCrypto crates), some of which use localized `unsafe` internally for SIMD or Wasm ABI bridging. Compilation to `wasm32-unknown-unknown` adds an additional linear-memory sandbox boundary around the entire Rust runtime.

### 2.2 Capability-Less Parsing and Quantitative Resource Bounds (`CODE-RUST-03`)

Rather than disabling hazardous XML/XSLT features via runtime flags (the historical failure mode of Xerces / Xalan-J / `libxml2`), `sorane-xml` omits hazardous capabilities entirely and enforces explicit quantitative caps across every layer:

| Layer | Module / Engine | Security Invariants & Hard Limits |
| --- | --- | --- |
| **Static Security Audit** | `src/security_audit/` (`lexical.rs`, `dom.rs`, `zip.rs`, `pdf.rs`) | Pre-parse lexical and DOM checks for DTD/XXE, `UTF-7` / BOM conflicts, XInclude, dangerous XSLT extension namespaces (`xalan/java`, `msxsl:script`, `exsl:document`, `xsl:result-document`, external `document()`), XMLDSig XSLT `<Transform>`, duplicate IDs, multi-`<Assertion>` / multi-`<BODY>` XSW, Zip-Slip, PDF JS/Launch/XFA/Shadow Attacks. |
| **XML Decoding & Parsing** | `src/xml_util.rs` (`roxmltree` + `encoding_rs`) | `ParsingOptions { allow_dtd: false, nodes_limit }` unconditionally enforced; `DEFAULT_MAX_XML_BYTES = 16 MiB` (PLATEAU streaming: `128 MiB`), `DEFAULT_MAX_XML_NODES = 65,536`, `DEFAULT_MAX_XML_DEPTH = 128`. `decode_xml_bytes_strict` and `decode_signed_xml` reject `UTF-7`, malformed byte sequences, and BOM/declaration conflicts. |
| **XSLT 1.0 / XPath 1.0** | `src/xslt/` (`PureRustXslt1Engine`) | Clean-room pure-Rust engine with no reflection, OS execution, filesystem, or HTTP support. `XsltOptions` defaults: `max_depth = 64`, `max_steps = 200,000`, `max_output_bytes = 8 MiB`, working memory `4 × max_output_bytes`, `allow_document_fn = false`. `normalize_rel_path` rejects URI schemes, leading `/`, `..` root escapes, and control characters; `xsl:include`/`import` resolves strictly from in-memory `MemoryResourceResolver`. |
| **ZIP & Multi-File Drop** | `src/zip.rs` (`miniz_oxide`), `wasm/viewer/modules/zip-drop.mjs` | `MAX_ZIP_ENTRIES = 256`, `MAX_ENTRY_BYTES = 16 MiB`, `MAX_TOTAL_BYTES = 64 MiB`, nested ZIP depth `1`, Zip-Slip (`..`, absolute paths, control chars) and symlinks rejected. Browser folder/multi-file drop caps at `512` files, `64 MiB`, depth `8`. |
| **PDF & OOXML** | `sorane-pdf`, `crates/sorane-ooxml` | Bounded PDF inspection (`32 MiB`), stream inflation (`24 MiB`, `16 MiB` during signature verification), `4,096` pages, `16` signatures, `32` embedded files. OOXML enforces bounded OPC entry/part/total sizes, XML node caps, Excel empty-cell bomb limits (`XFD1048576`), and encrypted CFB detection. |
| **XMLDSig / C14N / PKI** | `src/signature/` (`bergshamra-c14n`, `uppsala`, RustCrypto, `certval`) | XML input `16 MiB`, C14N `32 MiB`/ref and `64 MiB` cumulative, pre-flight namespace inheritance footprint check `MAX_C14N_ESTIMATED_BYTES = 64 MiB` (`check_c14n_namespace_footprint`), max `16` standalone / `99` package signatures, `64` / `256` references, `8` certs per signature, `MAX_CMS_BYTES = 1 MiB`, `MAX_ASN1_DEPTH = 32`, `MAX_ASN1_NODES = 16,384`. |

### 2.3 Output Sanitization and Browser Execution Isolation (`CODE-WEB-01`)

1. **HTML5-aware XSLT output sanitizer (`crates/sorane-xml/src/sandbox.rs`)**:
   - Strips comments (including HTML5 abrupt closing `<!-->` / `<!--->` and `--!>`) and processing instructions (`<?...>`) to close parser differentials.
   - Drops active and mXSS parser-switching container elements together with their contents (`script`, `iframe`, `object`, `applet`, `noscript`, `template`, `foreignobject`, `math`, `svg`, `frame`, `frameset`, `portal`, `animate`, `set`, `handler`, `listener`, `noframes`, `noembed`, `xmp`, `plaintext`, plus empty `embed` / `base`).
   - Escapes `<` and `>` inside RCDATA elements (`<title>`, `<textarea>`), strips `on*` handlers and dangerous URI schemes, sanitizes `<style>` blocks, and rewrites in-package links to `data-sorane-package-href`.
2. **Zero unsafe DOM write sinks in browser JS**:
   - Auditing `crates/sorane-xml/wasm/` shows zero assignments to `innerHTML`, `outerHTML`, `insertAdjacentHTML`, `document.write`, `eval`, or `new Function`. UI elements are constructed exclusively with `document.createElement` / `textContent` (`modules/dom.mjs`).
3. **Web Worker & `<iframe>` isolation (`crates/sorane-xml/wasm/viewer/`)**:
   - All parsing, signature verification, XSLT transformation, PDF rendering, and CDR run inside dedicated Web Workers with a hard `60,000 ms` `worker.terminate()` watchdog (`viewer.mjs`).
   - Rendered documents display inside `<iframe id="preview-frame" sandbox="allow-same-origin allow-modals" referrerpolicy="no-referrer">` (**no `allow-scripts`**).
   - External `<a href>` links inside `#preview-frame` are stripped on `load` (`preparePreviewLink`) and routed through an explicit user confirmation `<dialog id="external-link-dialog">` with `rel="noopener noreferrer"` and `referrerpolicy="no-referrer"`.
   - **Standalone offline `viewer.html`**: enforces `connect-src 'none'`, `script-src '@APP_HASH@' 'wasm-unsafe-eval'`, `worker-src blob:`, `object-src 'none'`, `base-uri 'none'`, `form-action 'none'`.
   - **Hosted `viewer-strict`**: eliminates `'unsafe-inline'` completely (`assemble.mjs` throws if `'unsafe-inline'` appears in `index.html`), extracts preview inline styles into `blob:` stylesheets (`modules/print-fit.mjs`), isolates `'wasm-unsafe-eval'` strictly to `worker.js` via HTTP response CSP (`deployment/viewer/prepare.mjs`), and adds `frame-ancestors 'none'`, `X-Frame-Options: DENY`, `COOP: same-origin`, `CORP: same-origin`, and HSTS.
   - **AI / WebMCP & handoff isolation**: `modules/webmcp.mjs` and `buildHandoffBundle` segregate extracted document text under `trust_boundary: "UNTRUSTED_DOCUMENT_CONTENT"` with explicit prompt-injection separation notices.

### 2.4 Identified Implementation Safety Gaps

- **Gap S-1 (Medium) — Fail-open SHA-384 check & unvalidated CSS interpolation in `font-provider.mjs`**:
  - In `crates/sorane-xml/wasm/viewer/modules/font-provider.mjs`, `verifySha384Integrity` returns `true` whenever `expectedIntegrity` is absent (`if (!expectedIntegrity) return true;`). Unlike `modules/server-bridge.mjs` (which throws on missing `sha384`), omitting `chunk.sha384` in a font manifest silently bypasses integrity checking.
  - Additionally, `manifest.family`, `chunk.unicode_range`, and dynamic proxy `payload.woff2_base64` are interpolated into `@font-face` CSS rules without strict character/syntax validation (e.g., validating base64 characters and CSS `unicode-range` tokens before embedding in CSS).
- **Gap S-2 (Medium) — Broken printable verification report & Strict-CSP style block (`#print-report`)**:
  - In `crates/sorane-xml/wasm/viewer/viewer.mjs` (`#print-report` click handler), `when(Math.floor(Date.now() / 1000))` invokes `when` (`Intl.DateTimeFormat` instance) as a function instead of `when.format(Date.now())`, causing a runtime `TypeError`.
  - Furthermore, `buildPrintableReportHtml` (`modules/report.mjs`) emits an inline `<style>` block with `style-src 'unsafe-inline'` inside a `srcdoc` iframe. Under `viewer-strict`, the parent page's `style-src 'self' blob:` CSP is inherited by `srcdoc` iframes and blocks the inline `<style>`. It should use the same `createStyleUrl` Blob CSS pattern as `modules/print-fit.mjs`.
- **Gap S-3 (Low) — Unsandboxed offline `#pdf-frame` fallback & single-layer `public-trust.json` verification**:
  - `viewer.html` defines `<iframe id="pdf-frame" referrerpolicy="no-referrer" hidden>` without a `sandbox` attribute (used only in non-strict offline mode when pure-Rust SVG rendering fails and `navigator.pdfViewerEnabled` is true). While intentionally disabled in `viewer-strict`, documenting this boundary or preferring download/new-tab avoids browser PDF plugin exposure inside the viewer origin.
  - In `viewer.mjs` (`loadTrustPresets`), `public-trust.json` relies solely on `fetch({ integrity })` rather than performing the same defense-in-depth `SubtleCrypto.digest("SHA-384")` double-verification that `worker.js` applies to `sorane_xml_bg.wasm`.

---

## 3. Authenticity of Browser-Parsed Content

### 3.1 Cryptographic Verification Over Original Raw Bytes

`sorane-xml` guarantees that cryptographic verification operates strictly on unmodified input bytes rather than browser DOM trees or lossily decoded strings:

- **Raw-byte enforcement**: `@sorane/xml` `loader.mjs` (`verifyXmlSignaturesJson`, `verifyPdfSignaturesJson`) throws a `TypeError` if given a `string`; the viewer passes original `File` `ArrayBuffer` bytes into `worker.js` via `Transferable` buffers.
- **Strict decoding & DTD rejection**: `verify_xml_inner_with_signers` (`src/signature/xml.rs`) decodes with `decode_signed_xml` (no lossy replacement, rejects BOM/declaration mismatches) and parses with `DoctypePolicy::RejectAll`, depth `<= 128`, `check_c14n_namespace_footprint`, and QName validation before invoking `uppsala` + `bergshamra-c14n`.
- **Algorithm hygiene**: Accepts RSA-SHA256/384/512, RSASSA-PSS (`sha{256,384,512}-rsa-MGF1`), ECDSA-SHA256/384/512, SHA-256/384/512, RFC 9231 SHA3-256/384/512, and feature-gated `experimental-pqc` (ML-DSA / SLH-DSA). Weak or arbitrary custom transforms (including XMLDSig XSLT/XPath transforms and `<Manifest>` indirection) are rejected as `Unsupported`.

### 3.2 Separation of Cryptographic Integrity, PKI Trust, and Revocation (`CODE-RUST-04`)

`sorane-xml` never collapses signature validity into a single boolean:

- **Integrity (`SignatureCheck`)**: `Match` | `Mismatch` | `Unsupported` | `Unavailable`, evaluated independently for `SignatureValue`, every `<Reference>` digest, and `xades_signer_certificate`.
- **PKI Path Trust (`SignerTrust`)**: `PathValidated` | `Rejected` | `Indeterminate` | `NotEvaluated`, evaluated against explicit DER trust anchors (Japanese public CA presets from `sorane-trust/assets/trust_anchors/public-documents.json`, user-supplied DER/PEM, or verified ETSI TSL/LoTE `TrustListPool`) at an explicit caller-supplied `verification_time_unix_seconds`.
- **Revocation (`RevocationStatus`)**: `Good` | `Revoked` | `Unknown` | `NotChecked`, sourced from offline CRL/OCSP files, embedded XAdES/PAdES LTV artifacts, or the opt-in same-origin revocation proxy (`--revocation-proxy`, which sends only certificate SHA-256 hashes, never document bytes).
- **Trust-anchor integrity**: `assemble.mjs` verifies the SHA-256 of every bundled DER certificate in `public-documents.json` at build time; `viewer-strict` pins `public-trust.json` with SHA-384 SRI (`data-public-trust-integrity`).

### 3.3 XSW, Package Coverage, PDF Shadow Attack, and OOXML Mode A Defenses

- **XML Signature Wrapping (XSW)**:
  - Standalone XML requires globally unique IDs (`XmlDocument::build_default_id_map`); e-Gov issued `<DOC>` files use `IdTargets::for_issued_document`, which marks any duplicated ID value as ambiguous (`Unavailable`) so an attacker cannot shadow a signed ID.
  - `covers_issued_body` verifies whether a matching reference covers the document node or the unique direct `<BODY>` child of `<DOC>`.
  - `xades::bind_signer` (`src/signature/xml/xades.rs`) verifies that the matching signing certificate matches the signed XAdES `<SigningCertificate>` / `<SigningCertificateV2>` digest; mismatch forces `SignerTrust::Rejected`.
  - Static security audit (`src/security_audit/dom.rs`) additionally warns on duplicate IDs, multiple SAML `<Assertion>` elements, and multiple `<DOC>/<BODY>` elements.
- **e-Gov ZIP & ASiC coverage**: `egov.rs` hashes raw sibling ZIP entry bytes before decoding, rejects duplicate ZIP entry names, and explicitly partitions all entries into `covered_entries` and `uncovered_entries`. `asic.rs` verifies detached XAdES, CAdES `.p7s`, RFC 3161 `.tst`, and `ASiCManifest` digests.
- **PDF Shadow Attack defense**: `sorane-pdf` verifies `ByteRange` coverage (`current_revision` vs. `earlier_revision`) and classifies post-signature incremental updates into `none`, `ltv_only`, `content_modified`, or `unknown`.
- **OOXML Mode A deterministic rendering (`sorane-ooxml`)**: Browser-rendered OOXML emits a `RenderEnvelope` binding `input.sha256`, renderer version, canonical options SHA-256, and `output.sha256`, enabling zero-trust servers to deterministically recompute and verify (`sorane-xml verify-render`) rather than trusting browser output.

### 3.4 Verification vs. Presentation Architecture (The WYSIWYS Boundary)

In the browser viewer (`worker.js` lines 334–359), security auditing, cryptographic signature verification, and visual preview rendering execute as **three separate passes** over the raw bytes:

```mermaid
flowchart LR
    Raw["Original File Bytes<br/>(XML / ZIP / PDF / OOXML)"]
    Raw --> Audit["1. audit_*_security_json<br/>(Static findings)"]
    Raw --> Verify["2. verify_local_document_json<br/>(Strict signed parser + C14N + PKI)"]
    Raw --> Preview["3. preview_local_document_json<br/>(Lossy decode + XSLT / Structured HTML / SVG)"]
    Xsl["Unsigned .xsl in ZIP<br/>or --xsl-catalog"] -.-> Preview
    Verify --> Badge["Toolbar Status Badge<br/>(modules/status.mjs)"]
    Audit --> Badge
    Preview --> Frame["#preview-frame<br/>(sandboxed iframe)"]
    Badge -. "No binding check between<br/>signed scope & rendered view!" .- Frame
```

This separation cleanly protects verification from presentation bugs, **but without explicit coverage binding between pass 2 and pass 3, the user can be shown unauthenticated visual output alongside a green "Verified" badge**.

### 3.5 Identified Browser-Parsed Content Authenticity & WYSIWYS Gaps

- **Gap C-1 (High) — PDF Shadow Attack (`content_modified`) is rated `"warn"` instead of `"bad"`**:
  - `modules/report.mjs` correctly tags `post_signature_update: "content_modified"` as `"bad"` ("署名後に文書内容の変更あり（Shadow Attack 注意）"), **but `modules/status.mjs` (`pdfSignatureStatus`) never checks `signature.post_signature_update`**.
  - Consequently, a Shadow Attack PDF where an attacker appended content modifications after signing only triggers `"warn"` (via `coverage !== "current_revision"`) on the toolbar status button, webmcp metadata, and printed report summary instead of red `"bad"` (tampering failure).
- **Gap C-2 (High) — ETSI ASiC-E / ASiC-S ZIP verification results are silently ignored by the viewer UI and status evaluator**:
  - `wasm_api.rs` (`verify_local_document_json`) dispatches `"zip" if is_asic_zip(bytes)` to `verify_asic_zip_with_policy`, which returns `AsicZipVerification` containing `cms_sources` (CAdES `.p7s`), `timestamp_sources` (RFC 3161 `.tst`), and `manifests` (`ASiCManifest`), in addition to `sources`.
  - However, `modules/status.mjs` (`verificationStatus`) and `viewer.mjs` (`showReport`) only inspect `report.sources` and `report.pdf_sources`. For ASiC containers signed via CAdES `.p7s` or `.tst`, the viewer displays *"no signatures found"* (`""` status), and a tampered `ASiCManifest` digest mismatch is not flagged as `"bad"`.
- **Gap C-3 (High) — WYSIWYS presentation-to-signature disconnect (unsigned XSLT, partial-element XML signatures, uncovered ZIP entries)**:
  - **Unsigned XSLT stylesheets**: In e-Gov ZIPs, `.xsl` stylesheets are typically listed in `uncovered_entries` (not covered by XMLDSig). An attacker who modifies an unsigned `.xsl` inside a ZIP (or drops a malicious `.xsl` alongside a signed `.xml`) can completely alter rendered figures, text, or layout in `#preview-frame` while the XML signature verifies as green `"ok"`. The viewer does not indicate whether the stylesheet rendering the active preview is covered by a signature or verified catalog, nor does it provide a one-click toggle to inspect the signed raw XML / structured view alongside the XSLT preview.
  - **Partial-element XML signatures**: `xmlSignatureStatus` in `modules/status.mjs` returns `"ok"` whenever `signature_value` and all `references` match and `signer_trust === "path_validated"` — even if the signature only covers a single sub-element (`target.kind === "element"`) or fails `covers_issued_body` on an issued `<DOC>`, leaving arbitrary unsigned sibling elements displayed in the preview.
  - **Active ZIP entry coverage**: When viewing a multi-file ZIP, the global toolbar badge remains `"ok"` even when the user switches `#preview-select` to an entry in `uncovered_entries` (an unsigned XML, PDF, image, or OOXML attachment).
- **Gap C-4 (Medium) — Browser clock reliance and ignored `tsa_responses_base64` in offline LTV bundles**:
  - Unless a validated RFC 3161 timestamp anchors historical evaluation, certificate validity defaults to `Date.now()` (the local OS/browser clock, which is not tamper-evident).
  - When loading a saved LTV evidence bundle via `#ltv-bundle-file` (`viewer.mjs` lines 2388–2426), the viewer verifies `bundle.document_sha256` and extracts `crls_base64`, `ocsp_responses_base64`, and `intermediates_base64`, **but ignores `bundle.tsa_responses_base64`** (only showing its count in status text rather than cryptographically verifying the detached RFC 3161 `TimeStampResp` against the document hash and TSA trust anchors).
- **Gap C-5 (Low/Medium) — Strict vs. lossy XML decoding differential between verification and preview**:
  - `verify_xml_inner_with_signers` uses strict `decode_signed_xml` + `DoctypePolicy::RejectAll` + `uppsala`, whereas `package.rs` / `inspect()` uses lossy `decode_xml_bytes` (with UTF-8 lossy replacement and Shift_JIS fallback) + `roxmltree`. While a malformed signed XML properly fails verification, preview rendering can still display lossily decoded bytes without flagging the encoding anomaly alongside the preview.

---

## 4. Implementation Authenticity (How Far the Implementation Itself Is Guaranteed)

### 4.1 End-to-End Supply-Chain and Runtime Verification Flow

```mermaid
flowchart TD
    Git["1. Git Commit & Tag<br/>(Verified CI on main)"] --> CI["2. GitHub Actions release.yml<br/>(SHA-pinned actions, Rust 1.96.0,<br/>--locked, --remap-path-prefix)"]
    CI --> SLSA["3a. SLSA L3 Observer<br/>(build-wasm only)<br/>+ actions/attest-build-provenance<br/>+ CycloneDX 1.6 SBOM"]
    CI --> Reg["3b. Distribution<br/>GitHub Release + npm (--provenance)<br/>+ crates.io (OIDC Trusted Publishing)"]
    Reg --> Off["4a. Offline viewer.html<br/>(Local sha384sum + gh attestation verify;<br/>CSP @APP_HASH@, connect-src 'none')"]
    Reg --> Host["4b. Hosted viewer-strict<br/>(prepare.mjs + verify.mjs +<br/>sorane verify-viewer out-of-band)"]
    Host --> Browser["5. Browser Runtime<br/>index.html SRI -> viewer.css / viewer.mjs<br/>data-*-integrity -> public-trust.json / .wasm<br/>(GAP: worker.js & sorane_xml.js unpinned at runtime)"]
```

### 4.2 Layer-by-Layer Authenticity Matrix

| Stage / Target | Mechanism Currently Implemented | Verified Extent | Residual Gap / Boundary |
| --- | --- | --- | --- |
| **CI Build & Dependencies** | SHA-pinned Actions, Rust `1.96.0`, `wasm-bindgen-cli 0.2.132`, `--locked`, `--remap-path-prefix`, `check-binary-paths.sh`, Security CI Triad (`sorane-security.yml`), Dependabot cooldown. | Strong protection against unpinned toolchain/action drift and host-path leakage. | Opportunistic unpinned `wasm-opt` in `wasm/build.sh` & `wasm/viewer/build.sh`; tar archives lack deterministic `--mtime`/`--sort=name`/`--numeric-owner` (**A-4**). |
| **Release Provenance & Registries** | Isolated SLSA L3 observer (`slsa-framework/actions`) on `wasm-package`; `actions/attest-build-provenance` on `SHA256SUMS.txt` / `SHA384SUMS.txt`; `actions/attest-sbom` on CycloneDX 1.6 SBOM; npm `--provenance`; crates.io OIDC Trusted Publishing. | Cryptographically links published Wasm tarballs, `viewer.html`, npm tarball, and checksum files to `sorane-dev/xml` workflow runs. | Isolated SLSA L3 observer watches `build-wasm` only, not `build-binaries` (**A-4**); official releases do not yet emit detached `manifest.json.sig.json` (**A-3**). |
| **Manifest & Detached Signing** | `emit-manifest.mjs` and `assemble.mjs --strict-csp` emit `sorane-viewer-manifest/1` (`manifest.json`), `SHA256SUMS.txt`, and optional `sorane-viewer-signature/1` (`manifest.json.sig.json`, Ed25519 / ML-DSA-65 / ML-DSA-87). | Well-designed hybrid classical+PQC manifest signature format compatible with `sorane verify-viewer`. | Not invoked in `release.yml`; `wasm/viewer/build.sh` omits `--sign-key*` passthrough; `wasm/build.sh` omits `manifest.json.sig.json` from `package.json` `files`; `deployment/viewer/prepare.mjs` does not cryptographically verify `sigEnv.signatures` (**A-3**). |
| **`@sorane/xml` Loader Runtime** | `loader.mjs` stamps `BUILTIN_WASM_INTEGRITY` (SHA-384), fails closed without digest, verifies `.wasm` via `fetch({ integrity, redirect: "error" })` + `SubtleCrypto.digest("SHA-384")` + `WebAssembly.compile(bytes)`. | Strongly protects `sorane_xml_bg.wasm` against T1/T2 tampering. | `await import(moduleTarget)` loads `sorane_xml.js` glue without checking its SHA-384 entry in `manifest.json` (**A-1**). |
| **`viewer-strict` Browser Runtime** | `index.html` pins `viewer.css` & `viewer.mjs` via HTML SRI, `public-trust.json` via `data-public-trust-integrity`, and `sorane_xml_bg.wasm` via `data-wasm-integrity` (verified in `worker.js` via `fetch({ integrity })` + `SubtleCrypto` + `WebAssembly.compile` across all worker paths). | Strongly protects `.css`, `viewer.mjs`, `public-trust.json`, and `.wasm` against T2 asset tampering when `index.html` is trusted. | `worker.js` (`new Worker("./worker.js")`) and `sorane_xml.js` (`importScripts("./sorane_xml.js")`) have **no runtime integrity verification** (**A-1**); no user-visible viewer authenticity / manifest hash badge (**A-4**). |
| **Embed Protocol v2 (`embed-sdk.mjs` / `embed.mjs`)** | Dedicated `MessageChannel`, `sessionNonce`, `expected_wasm_sha384`, `input_sha384`, and `viewer_attestation`. | Detects accidental version/input mismatch in cooperative same-origin embeddings. | Fail-open when `viewer_attestation`, `wasm_sha384`, or `input_sha384` is omitted/`null` (**A-2**); fundamentally self-reported by iframe JS (cannot defeat compromised viewer origin, T5). |
| **Out-of-Band Operator & Offline Verification** | `deployment/viewer/prepare.mjs` + `verify.mjs` check every deployed file byte-for-byte and strict HTTP headers against `APPROVED_SUMS_SHA256`; offline `viewer.html` can be verified locally against `SHA384SUMS.txt` + SLSA attestation. | **Highest achievable assurance**, defeating T3 (compromised hosting origin). | `prepare.mjs` / `verify.mjs` check `APPROVED_SUMS_SHA256` (symmetric operator pin) but do not yet verify asymmetric `manifest.json.sig.json` public keys (**A-3**). |

### 4.3 Fundamental Browser Trust Boundaries (Threat Model T1–T5)

Consistent with the ecosystem model documented in `sorane-dev/sites` (`viewer-authenticity`), browser-internal checks have hard theoretical limits that must be stated explicitly:

- **T1 (Build / Dependency Tampering)**: Mitigated by `--locked`, pinned Actions, SLSA L3 provenance, `APPROVED_SUMS_SHA256`, and detached manifest signatures.
- **T2 (CDN / Partial Asset Tampering while `index.html` is intact)**: Mitigated by HTML SRI and `SubtleCrypto` verification — **provided every executable asset in the chain (`viewer.mjs`, `worker.js`, `sorane_xml.js`, `sorane_xml_bg.wasm`, `public-trust.json`) is covered**. Currently broken by **A-1** (`worker.js` and `sorane_xml.js`).
- **T3 (Compromised Hosting Origin serving modified `index.html`)**: **Cannot be prevented by in-page JavaScript or HTML SRI alone**, because an attacker controlling the origin can rewrite `index.html` and all `integrity` / `data-*-integrity` attributes consistently. Defending against T3 requires either:
  1. **Standalone offline `viewer.html`** verified locally (`sha384sum` + `gh attestation verify`) and opened from local disk (`connect-src 'none'`), or
  2. **Continuous independent external auditing** (`deployment/viewer/verify.mjs` or `sorane verify-viewer` with pinned Ed25519 / ML-DSA public keys and strict CSP header assertions).
- **T4 (Unverified Blob Handoff / Input Confusion)**: Mitigated by Pre-handoff Gates, `MessageChannel`, and fail-closed `input_sha384` binding (requires fixing **A-2**).
- **T5 (Compromised Cross-Origin Iframe Self-Reporting)**: An embedded viewer's `viewer_attestation` is self-reported by its own JS. It provides drift detection, never cryptographic proof of remote execution; zero-trust servers must independently verify outputs (e.g., `sorane-xml verify-render` / Mode A `RenderEnvelope` or server-side re-verification of original signed documents).

### 4.4 Identified Implementation-Authenticity Gaps

- **Gap A-1 (High) — Unverified `sorane_xml.js` wasm-bindgen glue & `worker.js` bootstrap (T2 gap)**:
  - In `crates/sorane-xml/wasm/viewer/worker.js` line 73, `importScripts("./sorane_xml.js")` executes the wasm-bindgen glue script with **zero integrity check**. If a CDN or partial deployment tampers with `sorane_xml.js`, malicious glue JS can forge `"signature_value": { "status": "match" }` JSON without invoking the SHA-384-verified `.wasm`.
  - **Clean fix for `viewer-strict`**: Inline `sorane_xml.js` into `worker.js` during `assemble.mjs --strict-csp` (matching how `bundleViewerScript` bundles `viewer.mjs`), or pre-verify `sorane_xml.js` via `fetch({ integrity })` + `SubtleCrypto` before execution. Even better, bundling `sorane_xml.js` into `worker.js` removes an entire unverified network fetch and simplifies the worker CSP to `script-src 'self' 'wasm-unsafe-eval'`. Additionally, `viewer.mjs` can pre-flight verify `worker.js` via `fetch("./worker.js", { integrity: pinnedWorkerIntegrity })` + `SubtleCrypto` before constructing `new Worker("./worker.js")` (noting residual cache-revalidation TOCTOU under strict `worker-src 'self'`, while eliminating CDN/static tampering in practice).
  - **Clean fix for `@sorane/xml` `loader.mjs`**: Record and verify `full/sorane_xml.js` / `compact/sorane_xml.js` SHA-384 (already emitted in `manifest.json` by `emit-manifest.mjs`) before importing, or stamp glue hashes into `BUILTIN_WASM_INTEGRITY` alongside `.wasm` hashes.
- **Gap A-2 (High) — Fail-open Embed Protocol v2 attestation checks (`embed-sdk.mjs` & `embed.mjs`)**:
  - In `crates/sorane-xml/wasm/viewer/sdk/embed-sdk.mjs`:
    - `verifyAttestation` returns `null` (pass) if `payload.viewer_attestation` is missing, or if `att.wasm_sha384`, `att.input_sha384`, or `att.session_nonce` is `null`/omitted, even when the host pinned `expectedWasmSha384`, sent `input_sha384`, or negotiated Protocol v2 `sessionNonce`.
    - `connectChannel` line 250 (`if (expected && res.wasm_sha384 && res.wasm_sha384 !== expected)`) passes if `res.wasm_sha384` is `null` or empty.
  - In `crates/sorane-xml/wasm/viewer/modules/embed.mjs`:
    - Lines 111 and 161 (`if (expectedWasm && wasmSha384 && ...)`) pass when `wasmSha384` is missing from `<html data-wasm-integrity>`.
    - Line 175 (`if (expectedInputSha384 && actualInputSha384 && ...)`) passes if `SubtleCrypto` is unavailable (`actualInputSha384 === null`).
  - All four checks must **fail closed** whenever an expectation is specified.
- **Gap A-3 (Medium/High) — Disconnected `sorane-viewer-signature/1` signing and verification**:
  - `deployment/viewer/prepare.mjs` lines 31–38 validate only schema fields and `manifest_sha384` equality, without cryptographically verifying `sigEnv.signatures` against caller-pinned Ed25519 / ML-DSA public keys (`--public-key` / `--pqc-public-key`).
  - `crates/sorane-xml/wasm/viewer/build.sh` does not accept/forward `--sign-key`, `--sign-key-id`, or `--sign-alg` to `assemble.mjs`.
  - `crates/sorane-xml/wasm/build.sh` omits optional `manifest.json.sig.json` from the generated `package.json` `files` array.
  - `.github/workflows/release.yml` does not yet wire release signing keys (e.g., KMS/HSM or repo secret / Sigstore keyless alignment) to emit `manifest.json.sig.json` for official strict-viewer and `@sorane/xml` releases.
- **Gap A-4 (Medium) — Reproducibility, SLSA L3 binary coverage, and viewer authenticity UX**:
  - `release.yml` runs the isolated SLSA L3 observer (`slsa-l3-provenance`) on `build-wasm` only; `build-binaries` should also be covered or documented explicitly.
  - `wasm/build.sh` and `wasm/viewer/build.sh` invoke `wasm-opt` opportunistically without version pinning, creating build-hash drift across environments.
  - `tar -czf` in `release.yml` should pass deterministic flags (`--sort=name --mtime="@${SOURCE_DATE_EPOCH}" --owner=0 --group=0 --numeric-owner`, `GZIP=-n`).
  - `viewer-strict` should expose a read-only **Viewer Authenticity / Build Integrity** section in `#details-panel` displaying the verified `sorane_xml_bg.wasm` SHA-384 and `public-trust.json` SHA-384 (and linking to the out-of-band verification procedure), matching `sorane-sites` Layer 4 guidance.

---

## 5. Prioritized Remediation Backlog (Tracked GitHub Issues)

| Priority | Issue | Covered Gaps | Scope & Verification |
| --- | --- | --- | --- |
| **P0 (Security / Correctness)** | **#71** — Fix viewer status & verification regressions: PDF Shadow Attack severity (`content_modified` -> `bad`), ETSI ASiC report rendering/status, and `#print-report` crash + Strict-CSP styles | **C-1**, **C-2**, **S-2** | Update `modules/status.mjs`, `modules/report.mjs`, `viewer.mjs`; add unit & Playwright E2E regression tests for Shadow Attack PDFs, ASiC-E/S CAdES/timestamp/manifest mismatches, and Strict-CSP printable reports. |
| **P0 (Fail-Closed Integrity)** | **#72** — Make Embed Protocol v2 attestation (`embed-sdk.mjs` / `embed.mjs`) and `font-provider.mjs` SHA-384 + CSS validation fail closed | **A-2**, **S-1** | Fail closed on missing/null attestation fields and missing `chunk.sha384`; validate `family`, `unicode_range`, and `woff2_base64` before CSS interpolation; add security unit tests. |
| **P1 (Runtime Authenticity — T2)** | **#73** — Close T2 runtime integrity gap for `sorane_xml.js` glue, `worker.js`, and `public-trust.json` double-verification | **A-1**, **S-3** | Bundle `sorane_xml.js` into `worker.js` in `assemble.mjs --strict-csp`, pin `data-worker-integrity` with pre-flight `fetch({ integrity })` + `SubtleCrypto`, verify `sorane_xml.js` SHA-384 in `@sorane/xml` `loader.mjs` (via `sync-wasm-loaders.mjs`), and add `SubtleCrypto` double-check for `public-trust.json`. |
| **P1 (Content Authenticity — WYSIWYS)** | **#74** — Surface signature-to-presentation (WYSIWYS) coverage warnings for unsigned XSLT stylesheets, partial-element XMLDSig, and uncovered ZIP entries | **C-3**, **C-5** | Emit explicit viewer warnings when rendering with an unsigned `.xsl`, viewing an entry in `uncovered_entries`, or when XMLDSig does not cover the full document / `<DOC>/<BODY>`; add one-click switch to structured/raw verified view. |
| **P2 (Supply-Chain Authenticity)** | **#75** — Complete `sorane-viewer-signature/1` end-to-end signing & verification in `prepare.mjs` / `verify.mjs` / `build.sh` / `release.yml` | **A-3** | Add cryptographic Ed25519 / ML-DSA public-key verification to `deployment/viewer/prepare.mjs` & `verify.mjs`, forward `--sign-key*` in `wasm/viewer/build.sh`, include `manifest.json.sig.json` in `wasm/build.sh` `package.json`, and wire optional release signing in `release.yml`. |
| **P2 (LTV & Build Reproducibility)** | **#76** — Verify detached `tsa_responses_base64` in offline LTV bundles, expand SLSA L3 / deterministic packaging, and add Viewer Integrity panel | **C-4**, **A-4** | Wire `tsa_responses_base64` verification into `worker.js` / `wasm_api.rs`, pin or gate `wasm-opt`, use deterministic `tar` flags and SLSA L3 coverage for native binaries, and display verified Wasm/trust SHA-384 digests in `viewer-strict`. |

---

## 6. Related Documents

- [Architecture & Security Design (`docs/architecture-and-security-design.md`)](architecture-and-security-design.md)
- [Security Policy & Supply-Chain Governance (`SECURITY.md`)](../SECURITY.md)
- [v1.0 Stability & SemVer Policy (`docs/v1-stability-policy.md`)](v1-stability-policy.md)
- [ADR-003: OOXML Attachment Handling & Mode A `RenderEnvelope` (`docs/adr-003-ooxml-attachment-handling.md`)](adr-003-ooxml-attachment-handling.md)
- [Standalone Viewer Deployment & Verification (`deployment/viewer/README.md`)](../deployment/viewer/README.md)
