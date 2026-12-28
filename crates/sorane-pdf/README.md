# sorane-pdf

Clean-room, `#![forbid(unsafe_code)]`, permissive-licensed (`MIT OR Apache-2.0`) pure-Rust PDF stack for:

- Bounded PDF metadata, XMP, and embedded file extraction (including Factur-X / ZUGFeRD / hybrid PDF/A-3 XML)
- Strict-CSP-safe pure-Rust PDF-to-SVG rendering (CFF 1.0 glyph outlines, CCITT Group 4 fax decoding, Adobe-Japan1 Identity-H/V CMap, vertical writing, Axial/Radial `/Shading` SVG gradients, `/Indexed` palette raster images, and annotation `/AP /N` appearance streams)
- Static PDF security auditing (JavaScript, active actions, XFA, external URIs, embedded files, encryption, and post-signature Shadow Attack detection)
- Pure-Rust PDF Content Disarm & Reconstruction (CDR)
- PDF/A-3 Associated Files (`/AF` + `/Names /EmbeddedFiles`) and uncompressed XMP metadata incremental embedding (`embed_pdf_attachments`, `embed_pdf_xmp`, `embed_pdf_a3_hybrid`)
- Offline PAdES signature & RFC 3161 document timestamp verification (`pades` feature, built on `sorane-trust`)
- Sans-IO incremental PAdES signing with optional visible `/AP /N` signature stamps (`sign_pdf_pades`, `prepare_pades_signature`, `PdfVisibleSignature`), `/DSS` PAdES-B-LT embedding (`append_pdf_dss`), and `ETSI.RFC3161` Document TimeStamp PAdES-B-LTA upgrades (`prepare_pdf_doc_timestamp`)
- Standalone WebAssembly package (`@sorane/pdf` via `crates/sorane-pdf/wasm/build.sh`) with `full` and `compact` variants and two-phase browser WebCrypto PAdES signing (`signPdfPadesWebCrypto`, `preparePadesSignature`, `ecdsaP1363ToDer`)
- Standalone CLI (`sorane-pdf`, enabled via `--features cli`)

Zero dependency on XML parsers or browser PDF plugins.

## CLI Quick Start

```sh
cargo run --locked -p sorane-pdf --features cli -- inspect document.pdf --json
cargo run --locked -p sorane-pdf --features cli -- render document.pdf --format html --out preview.html
cargo run --locked -p sorane-pdf --features cli -- audit untrusted.pdf --json
cargo run --locked -p sorane-pdf --features cli -- disarm untrusted.pdf --strict --out clean.pdf
cargo run --locked -p sorane-pdf --features cli -- verify signed.pdf --jp-public-preset --json
cargo run --locked -p sorane-pdf --features cli -- embed invoice.pdf --attach jp-pint.xml --relationship alternative --out hybrid.pdf
```

## WebAssembly (`@sorane/pdf`)

```sh
crates/sorane-pdf/wasm/build.sh ./dist/sorane-pdf-wasm
```

See [wasm/README.md](wasm/README.md) for browser and Node.js usage examples, including WebCrypto PAdES signing.

## License

Licensed under either the [MIT license](../../LICENSE-MIT) or the [Apache License, Version 2.0](../../LICENSE-APACHE), at your option.
