# @sorane/xml

Clean-room, permissive-licensed (`MIT OR Apache-2.0`) XML security auditor, format reader (international & Japanese public documents), pure-Rust XSLT 1.0 renderer, XMLDSig/PAdES verifier, and standalone offline `viewer.html` compiled to WebAssembly.

## Variants

| Variant | Exports | Included Features |
| --- | --- | --- |
| `full` (default) | Compact exports plus `verifyXmlSignaturesJson`, `renderXmlWithXslJson`, `renderXmlWithXslWithViewsJson`, `renderPackageJson`, `renderPackageWithViewsJson`, and `./viewer.html` | XMLDSig/XAdES verification, Japanese public-document formats & CA trust anchors (`jp-gov`, `jp-trust-anchors`), pure-Rust XSLT 1.0 engine, HTML sanitizer, ZIP package reader, and ZIP CDR |
| `compact` | `auditXmlSecurityJson`, `disarmDocumentJson`, `processDocumentJson`, `inspectXml*`, `inspectXmlWithViews*`, `listFormatsJson`, `validateViewJson`, `matchViewsJson` | Minimal general-purpose XML security audit (XXE/XInclude/XSLT/XSW), XML/SVG CDR, one-shot pipeline, and international XML inspection (excludes XSLT, ZIP, `jp-gov`, and JP CA DERs) |

## Usage

```js
import {
  auditXmlSecurityJson,
  disarmDocumentJson,
  processDocumentJson,
  inspectXmlJson,
  verifyXmlSignaturesJson,
  renderXmlWithXslJson,
} from "@sorane/xml";

const audit = JSON.parse(await auditXmlSecurityJson(xmlBytes));
const disarmed = JSON.parse(await disarmDocumentJson(xmlBytes, { disarm: { profile: "strict" } }));
const processed = JSON.parse(await processDocumentJson(xmlBytes, { pipeline: { profile: "ai_ingest" } }));
const doc = JSON.parse(await inspectXmlJson(xmlBytes));
const sigs = JSON.parse(await verifyXmlSignaturesJson(xmlBytes));
const rendered = JSON.parse(await renderXmlWithXslJson(xmlBytes, xslBytes));
```

## License

Licensed under either the [MIT license](./LICENSE-MIT) or the [Apache License, Version 2.0](./LICENSE-APACHE), at your option.
