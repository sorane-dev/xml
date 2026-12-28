# sorane-pdf

Clean-room, `#![forbid(unsafe_code)]`, permissive-licensed (`MIT OR Apache-2.0`) pure-Rust PDF stack for:

- Bounded PDF metadata, XMP, and embedded file extraction (including Factur-X / ZUGFeRD / hybrid PDF/A-3 XML)
- Strict-CSP-safe pure-Rust PDF-to-SVG rendering (CFF 1.0 glyph outlines, CCITT Group 4 fax decoding, Adobe-Japan1 Identity-H/V CMap, vertical writing)
- Static PDF security auditing (JavaScript, active actions, XFA, external URIs, embedded files, encryption, and post-signature Shadow Attack detection)
- Pure-Rust PDF Content Disarm & Reconstruction (CDR)
- Offline PAdES signature & RFC 3161 document timestamp verification (`pades` feature, built on `sorane-trust`)

Zero dependency on XML parsers or browser PDF plugins.

## License

Licensed under either the [MIT license](../../LICENSE-MIT) or the [Apache License, Version 2.0](../../LICENSE-APACHE), at your option.
