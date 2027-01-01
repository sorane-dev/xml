# sorane-ooxml

Clean-room, `#![forbid(unsafe_code)]`, Sans-IO, `MIT OR Apache-2.0` Rust library for OOXML (`.docx` / `.xlsx` / `.pptx`) electronic filing attachment security auditing, bounded OPC structural inspection, deterministic Strict-CSP HTML5 / SVG / IR rendering, and browser-to-server `RenderEnvelope` verification. Runs identically on native targets and `wasm32-unknown-unknown` with zero network or filesystem I/O inside the crate.

## Guarantees

- **Memory safety & panic-free library code**: `#![forbid(unsafe_code)]` and `#![cfg_attr(not(test), deny(clippy::unwrap_used, clippy::expect_used))]`.
- **Bounded parsing**: Explicit limits on ZIP entry counts, per-entry and cumulative inflated sizes, XML node budgets, OMML nesting depth, and Excel worksheet dimensions (mitigating ZIP bombs, billion-laughs / XXE, and `XFD1048576` empty-cell bombs).
- **Strict-CSP safe output**: Zero `<script>`, zero inline `style="..."` attributes, zero event handlers, and zero external network fetches (only magic-byte-verified PNG/JPEG/GIF/WebP embedded as bounded `data:` URIs).
- **Deterministic Mode A verification**: Sorted traversal with no clocks or RNGs so browser Wasm output and server-side recomputation match bit-for-bit, with explicit integrity vs. trust state separation (`RenderTrustState`).

## Modules

- **`opc`**: Bounded Open Packaging Conventions (OPC) ZIP reader (`miniz_oxide`), Zip Slip / shadowed duplicate entry detection, `[Content_Types].xml` and `.rels` parsing, CFB / encrypted OOXML detection, and magic-byte media sniffing.
- **`audit`**: Static OOXML security and e-filing disclosure auditor detecting VBA macros, active external relationships / remote templates, DDE fields, embedded OLE / ActiveX, XXE / DTD / XInclude, encrypted packages, track changes, comments, hidden sheets/rows/columns/slides, legacy EMF/WMF/VML metafiles, and extension mismatches.
- **`inspect`**: Bounded structural inspector for DOCX, XLSX, and PPTX metadata, paragraphs, tables, sheet summaries, slide summaries, media assets, and deterministic `ir-json` rendering (`render_ooxml_ir_json`).
- **`render`**: Deterministic Strict-CSP HTML5 + CSS Paged Media (`@page`) renderer for DOCX (headings, lists, merged/styled tables, vertical-rl sections & cells, `<ruby>`, tate-chu-yoko, distribute alignment, indents, page breaks, safe/unresolved Word fields, track changes, footnotes, endnotes, comments, OMML HTML5 / W3C MathML via `OoxmlRenderOptions::for_typeset_pdfa()`, DrawingML charts, safe images) and XLSX (number/currency/Wareki date formatting, cell styles, `@page ooxml-landscape`, drawings/charts/images, cell comments).
- **`pptx_svg`**: Deterministic Strict-CSP SVG 1.1 slide renderer for PPTX (shapes, tables, OMML, DrawingML charts, safe images, hidden slide badges).
- **`omml`**: Pure-Rust Office Math Markup Language (OMML) converter producing Strict-CSP HTML5, W3C MathML, or plain text with explicit recursion bounds.
- **`chart_svg`**: Pure-Rust DrawingML chart (`c:barChart`, `c:lineChart`, `c:pieChart`) parser and Strict-CSP SVG generator.
- **`envelope`**: `RenderEnvelope` (`render-envelope.schema.json` Draft 2020-12) builder and Mode A deterministic verifier (`verify_render_envelope_deterministic`).

## Usage

```rust,no_run
use sorane_ooxml::{
    OoxmlRenderOptions, RenderTrustState, audit_ooxml, render_ooxml_html,
    verify_ooxml_html_envelope,
};

fn handle_attachment(bytes: &[u8]) -> Result<(), sorane_ooxml::OoxmlError> {
    // 1. Static security & disclosure audit
    let report = audit_ooxml(bytes);
    if !report.safe {
        return Ok(());
    }

    // 2. Deterministic Strict-CSP HTML5 rendering + RenderEnvelope
    let rendered = render_ooxml_html(bytes)?;

    // 3. Server-side Mode A verification against the original OOXML bytes
    let verified = verify_ooxml_html_envelope(
        bytes,
        &rendered.envelope,
        rendered.document_html.as_bytes(),
        &OoxmlRenderOptions::default(),
    )?;
    assert_eq!(verified.resulting_trust_state, RenderTrustState::ServerVerified);
    Ok(())
}
```

## Documentation & Schemas

- Architecture Decision Record: [ADR-003](https://github.com/sorane-dev/xml/blob/main/docs/adr-003-ooxml-attachment-handling.md)
- JSON Schema: [`schemas/render-envelope.schema.json`](https://github.com/sorane-dev/xml/blob/main/schemas/render-envelope.schema.json) (`https://sorane.dev/schemas/render-envelope.schema.json`)

## License

Dual-licensed under either the [MIT license](https://github.com/sorane-dev/xml/blob/main/LICENSE-MIT) or the [Apache License, Version 2.0](https://github.com/sorane-dev/xml/blob/main/LICENSE-APACHE), at your option.
