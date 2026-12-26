# @sorane/xml

Clean-room, permissive-licensed (`MIT OR Apache-2.0`) XML security auditor, format reader (international & Japanese public documents), pure-Rust XSLT 1.0 renderer, XMLDSig/PAdES verifier, and standalone offline `viewer.html` compiled to WebAssembly.

## Variants

| Variant | Exports | Included Features |
| --- | --- | --- |
| `full` (default) | Compact exports plus `verifyXmlSignaturesJson`, `renderXmlWithXslJson`, `renderXmlWithXslWithViewsJson`, `renderPackageJson`, `renderPackageWithViewsJson`, `./viewer.html`, and `./viewer/sdk/embed-sdk.mjs` | XMLDSig/XAdES verification, Japanese public-document formats & CA trust anchors (`jp-gov`, `jp-trust-anchors`), pure-Rust XSLT 1.0 engine, HTML sanitizer, ZIP package reader, ZIP CDR, unified full-document Bunsen Mincho font provider, and Embeddable Viewer SDK |
| `compact` | `auditXmlSecurityJson`, `disarmDocumentJson`, `processDocumentJson`, `inspectXml*`, `inspectXmlWithViews*`, `listFormatsJson`, `validateViewJson`, `matchViewsJson`, `extractFontCoverageXmlJson`, `extractFontCoverageHtmlJson`, `redactDocumentJson`, `diffXmlJson`, `buildLtvUpgradeRequestJson` | Minimal general-purpose XML security audit (XXE/XInclude/XSLT/XSW), XML/SVG CDR, one-shot pipeline, full-document IVS/font coverage extraction, client-side PII redaction, semantic XML diff, zero-upload LTV request builder, and international XML inspection |

## Usage

```js
import {
  auditXmlSecurityJson,
  disarmDocumentJson,
  processDocumentJson,
  inspectXmlJson,
  verifyXmlSignaturesJson,
  renderXmlWithXslJson,
  extractFontCoverageXmlJson,
  redactDocumentJson,
  diffXmlJson,
  buildLtvUpgradeRequestJson,
} from "@sorane/xml";

const audit = JSON.parse(await auditXmlSecurityJson(xmlBytes));
const disarmed = JSON.parse(await disarmDocumentJson(xmlBytes, { disarm: { profile: "strict" } }));
const processed = JSON.parse(await processDocumentJson(xmlBytes, { pipeline: { profile: "ai_ingest" } }));
const doc = JSON.parse(await inspectXmlJson(xmlBytes));
const sigs = JSON.parse(await verifyXmlSignaturesJson(xmlBytes));
const rendered = JSON.parse(await renderXmlWithXslJson(xmlBytes, xslBytes));
const coverage = JSON.parse(await extractFontCoverageXmlJson(xmlBytes));
const redacted = JSON.parse(await redactDocumentJson(xmlBytes, { mode: "pseudonymize" }));
const diff = JSON.parse(await diffXmlJson(beforeXmlBytes, afterXmlBytes));
const ltvReq = JSON.parse(await buildLtvUpgradeRequestJson(xmlBytes));
```

## License

Licensed under either the [MIT license](./LICENSE-MIT) or the [Apache License, Version 2.0](./LICENSE-APACHE), at your option.
