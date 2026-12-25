# @sorane/gov-xml

Clean-room, permissive-licensed (`MIT OR Apache-2.0`) Japanese official XML reader and pure-Rust XSLT 1.0 form renderer compiled to WebAssembly.

## Standalone public document viewer

Open the bundled `viewer.html` (公文書ビューア) in a browser to preview XML, GML, LandXML, KML, XTX, XBRL/iXBRL, e-Gov ZIP, and PDF files, audit security risks, run client-side Content Disarm & Reconstruction (CDR), export AI-readable Markdown, and inspect signatures. The viewer also registers 7 WebMCP browser-agent tools (`document.modelContext ?? navigator.modelContext` plus `globalThis.soraneViewerTools`). All document processing runs in the browser (XML previews support up to 16 MiB; XML signature verification runs up to 4 MiB). The same file is available from [GitHub Releases](https://github.com/sorane-dev/mark/releases) and [sorane.dev](https://sorane.dev/viewer.html). Use the `@sorane/gov-xml/viewer.html` export to copy it into a static site.

## Variants

| Variant | Exports | Included Features |
| --- | --- | --- |
| `full` (default) | Compact exports plus `verifyXmlSignaturesJson`, `renderXmlWithXslJson`, `renderXmlWithXslWithViewsJson`, `renderPackageJson`, `renderPackageWithViewsJson` | XMLDSig verification, pure-Rust XSLT 1.0 engine, HTML sanitizer, ZIP package reader, and ZIP CDR |
| `compact` | `auditXmlSecurityJson`, `disarmDocumentJson`, `processDocumentJson`, `inspectXml*`, `inspectXmlWithViews*`, `listFormatsJson`, `validateViewJson`, `matchViewsJson` | XML security audit (XXE/XInclude/XSLT/XSW), XML/SVG CDR, one-shot pipeline, and XML inspection (incl. custom `xml_view` v1/v2 JSON views, format listing, validation, and multi-match inspection) only (smaller bundle without XSLT or ZIP) |

## Usage

```js
import {
  auditXmlSecurityJson,
  disarmDocumentJson,
  processDocumentJson,
  inspectXmlJson,
  inspectXmlMarkdown,
  inspectXmlHtml,
  inspectXmlPrintableHtml,
  inspectXmlSvg,
  verifyXmlSignaturesJson,
  inspectXmlWithViewsJson,
  inspectXmlWithViewsMarkdown,
  inspectXmlWithViewsHtml,
  inspectXmlWithViewsPrintableHtml,
  listFormatsJson,
  validateViewJson,
  matchViewsJson,
  renderXmlWithXslJson,
  renderXmlWithXslWithViewsJson,
  renderPackageJson,
  renderPackageWithViewsJson,
} from "@sorane/gov-xml";

// Statically audit untrusted XML, XSL, SVG, or ZIP bytes for XXE/XInclude/XSLT/XSW risks
const auditReport = JSON.parse(await auditXmlSecurityJson(xmlBytes));

// Disarm & reconstruct XML, SVG, or ZIP (CDR) with before/after SHA-256 and SARIF 2.1.0
const disarmed = JSON.parse(await disarmDocumentJson(xmlBytes, { disarm: { profile: "strict" } }));

// One-shot security audit + structured IR/Markdown + CDR pipeline
const processed = JSON.parse(await processDocumentJson(xmlBytes, {
  pipeline: { profile: "ai_ingest", include_markdown: true, include_disarm_output_base64: true },
}));

// Inspect e-Gov, e-Tax, MynaPortal, PMDA, JP PINT/UBL, JMA/Atom/CAP, JPO, CALS, MOJ/Map,
// EDINET XBRL/iXBRL, Law, FHIR, ISO 20022 (incl. pacs.008), J-LandXML, Borehole Log, GSI/KSJ GML, PLATEAU CityGML, or KML/GPX
const summaryJson = await inspectXmlJson(xmlBytes);
const markdown = await inspectXmlMarkdown(xmlBytes);
const html = await inspectXmlHtml(xmlBytes);
const printHtml = await inspectXmlPrintableHtml(xmlBytes);
const svg = await inspectXmlSvg(xmlBytes);

// Check original file bytes with the full variant.
const signatures = JSON.parse(await verifyXmlSignaturesJson(xmlBytes));

// Check the signer against explicit DER trust anchors and offline revocation evidence.
const checked = JSON.parse(await verifyXmlSignaturesJson(xmlBytes, {
  trust: {
    trustAnchors: [rootDer],
    intermediates: [issuingCaDer],
    crls: [issuerCrlDer],
    ocspResponses: [signerOcspDer],
    verificationTimeUnixSeconds: 1797984000,
    requireRevocation: true,
  },
}));

// Inspect with custom xml_view v1/v2 JSON definitions (object, array, or JSON string)
const customJson = await inspectXmlWithViewsJson(xmlBytes, viewDef);
const customMd = await inspectXmlWithViewsMarkdown(xmlBytes, [viewDef]);
const customHtml = await inspectXmlWithViewsHtml(xmlBytes, viewDef);
const customPrintHtml = await inspectXmlWithViewsPrintableHtml(xmlBytes, viewDef);

// List registered formats, validate view definitions, and detect multi-match conflicts
const formats = JSON.parse(await listFormatsJson({ views: [viewDef] }));
const validation = JSON.parse(await validateViewJson(viewDef));
const matchOutcome = JSON.parse(await matchViewsJson(xmlBytes, [viewDef]));

// Transform XML or ZIP packages with XSL and optional custom views (full variant)
const renderedJson = await renderXmlWithXslJson(xmlBytes, xslBytes);
const renderedWithView = await renderXmlWithXslWithViewsJson(xmlBytes, xslBytes, [viewDef]);
const packageJson = await renderPackageJson(zipBytes);
const packageWithView = await renderPackageWithViewsJson(zipBytes, [viewDef]);

// Use the smaller inspection-only bundle
const compactJson = await inspectXmlJson(xmlBytes, { variant: "compact" });
```

## License

Licensed under either the [MIT license](./LICENSE-MIT) or the [Apache License, Version 2.0](./LICENSE-APACHE), at your option.
