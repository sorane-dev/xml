# `@sorane/pdf`

Clean-room, `#![forbid(unsafe_code)]`, pure-Rust PDF stack compiled to WebAssembly (`wasm32-unknown-unknown`):

- **Inspect**: PDF metadata, XMP, text extraction, and embedded file discovery (`inspectPdf`).
- **Render**: Strict-CSP-safe PDF-to-SVG & HTML rendering (CFF 1.0 glyphs, CCITT Group 4 fax, Adobe-Japan1 CMap, vertical writing, Axial/Radial Shading gradients, indexed raster images, and `/AP` annotations) (`renderPdfPageSvg`, `renderPdfPagesSvg`, `renderPdfPagesHtml`).
- **Audit & CDR**: Static security audit for `/JavaScript`, active actions, `/XFA`, external URIs, embedded files, and PDF Shadow Attacks (`auditPdfSecurity`), plus Content Disarm & Reconstruction (`disarmPdfJson`, `disarmPdfBytes`).
- **PDF/A-3 Hybrid**: Incremental `/AF` Associated Files and uncompressed `/Metadata` XMP embedding (`embedPdfAttachment`, `embedPdfXmp`, `embedPdfA3Hybrid`).
- **PAdES B-B / B-T / B-LT / B-LTA (`full` variant)**:
  - Offline signature, ByteRange, CMS/CAdES, RFC 3161 DocTimeStamp, and certificate path verification (`verifyPdfSignatures`, `trustPresets`).
  - Two-phase Sans-IO signing for browser **WebCrypto**, HSM, or Cloud KMS (`preparePadesSignature`, `signPdfPadesWebCrypto`, `ecdsaP1363ToDer`).
  - Incremental `/DSS` embedding (`appendPdfDss`) and `ETSI.RFC3161` Document TimeStamp preparation (`preparePdfDocTimestamp`).

## Variants

- **`full` (default)**: Includes PAdES verification & signing (`pades`) and bundled Japanese public-document CA trust presets (`jp-trust-anchors`).
- **`compact`**: Inspect, Strict-CSP SVG/HTML rendering, security audit, CDR, and PDF/A-3 embedding without crypto/X.509 dependencies.

## Quick Example (Browser WebCrypto PAdES Signing)

```js
import {
  renderPdfPageSvg,
  signPdfPadesWebCrypto,
  verifyPdfSignatures,
} from "@sorane/pdf";

// Sign a PDF using a non-extractable WebCrypto ECDSA P-256 key
const signedPdf = await signPdfPadesWebCrypto(pdfBytes, {
  privateKey,
  signerCertDer,
  signOptions: {
    signer_name: "Alice Example",
    reason: "Contract Approval",
    location: "Tokyo, JP",
    visible_signature: {
      page_number: 1,
      rect: [36, 36, 250, 108],
      title: "Digitally Signed",
    },
  },
});

const [verification] = await verifyPdfSignatures(signedPdf);
console.log(verification.check.status, verification.pades_ltv?.profile);

// Render page 1 (including the visible signature stamp) as Strict-CSP-safe SVG
const svg = await renderPdfPageSvg(signedPdf, 1);
```
