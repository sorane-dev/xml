# @sorane/xml

Clean-room, permissive-licensed (`MIT OR Apache-2.0`) general-purpose XML security auditor, format reader, pure-Rust XSLT 1.0 renderer, and XMLDSig verifier compiled to WebAssembly.

This bundle does **not** include Japanese agency format handlers or bundled Japanese CA DER trust anchors. For Japanese public-document support and the standalone `viewer.html`, use `@sorane/gov-xml`.

## Variants

| Variant | Exports | Included Features |
| --- | --- | --- |
| `full` (default) | Compact exports plus `verifyXmlSignaturesJson`, `renderXmlWithXslJson`, `renderXmlWithXslWithViewsJson`, `renderPackageJson`, `renderPackageWithViewsJson` | XMLDSig verification, pure-Rust XSLT 1.0 engine, HTML sanitizer, ZIP package reader, and ZIP CDR |
| `compact` | `auditXmlSecurityJson`, `disarmDocumentJson`, `processDocumentJson`, `inspectXml*`, `inspectXmlWithViews*`, `listFormatsJson`, `validateViewJson`, `matchViewsJson` | XML security audit (XXE/XInclude/XSLT/XSW), XML/SVG CDR, one-shot pipeline, and XML inspection (incl. custom `xml_view` v1/v2 JSON views) |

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
