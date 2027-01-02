// SPDX-License-Identifier: MIT OR Apache-2.0

//! Clean-room, `#![forbid(unsafe_code)]`, Sans-IO OOXML (`.docx` / `.xlsx` / `.pptx`)
//! security auditor, bounded OPC structural inspector, and deterministic browser-to-server
//! render envelope (`RenderEnvelope`) for electronic filing attachment handling (ADR-003).
//!
//! # Guarantees
//!
//! - Zero `unsafe` code and zero `unwrap()`/`expect()` in library code.
//! - Sans-IO and `wasm32-unknown-unknown` compatible (no filesystem or network I/O).
//! - Explicit bounds on ZIP entries, uncompressed part sizes, XML node counts, and Excel
//!   worksheet dimensions (mitigating ZIP bombs and `XFD1048576` empty-cell bombs).
//! - Cryptographic integrity and trust state separation (`CODE-RUST-04`) in [`RenderEnvelope`].

#![forbid(unsafe_code)]
#![cfg_attr(not(test), deny(clippy::unwrap_used, clippy::expect_used))]

pub mod audit;
pub mod chart_svg;
pub mod envelope;
pub mod error;
pub mod inspect;
pub mod omml;
pub mod opc;
pub mod pptx_svg;
pub mod render;

pub use audit::{
    OoxmlAuditOptions, OoxmlAuditReport, OoxmlFinding, OoxmlFindingCode, OoxmlSeverity,
    audit_ooxml, audit_ooxml_with_options,
};
pub use chart_svg::{
    ChartData, ChartKind, ChartSeries, MAX_CHART_POINTS, MAX_CHART_SERIES, parse_drawingml_chart,
    render_chart_html_figure, render_chart_standalone_svg, render_chart_svg_group,
};
pub use envelope::{
    RENDER_ENVELOPE_SCHEMA_VERSION, RenderAuditSummary, RenderEnvelope, RenderOutputFormat,
    RenderOutputInfo, RenderRendererInfo, RenderTrustState, RenderVerificationResult,
    UnrenderedObjectNotice, build_render_envelope, canonical_options_sha256,
    verify_render_envelope_deterministic,
};
pub use error::OoxmlError;
pub use inspect::{
    OoxmlAppProperties, OoxmlCoreProperties, OoxmlInspectOptions, OoxmlInspection, OoxmlMediaAsset,
    OoxmlParagraph, OoxmlSheetSummary, OoxmlSlideSummary, RenderedOoxmlIr, inspect_ooxml,
    inspect_ooxml_with_options, render_ooxml_ir_json, render_ooxml_ir_json_with_options,
    verify_ooxml_ir_json_envelope,
};
pub use omml::{MAX_OMML_DEPTH, render_omml_html, render_omml_mathml, render_omml_plain_text};
pub use opc::{
    ContentTypes, MAX_OPC_COMPRESSION_RATIO, MAX_OPC_ENTRIES, MAX_OPC_ENTRY_BYTES,
    MAX_OPC_TOTAL_BYTES, MAX_OPC_XML_DEPTH, MAX_OPC_XML_NODES, OoxmlKind, OpcEntryInfo, OpcLimits,
    OpcPackage, OpcRelationship, is_cfb_container, is_cfb_encrypted_ooxml, is_ooxml_bytes,
    rels_path_for_part, sha256_hex, sniff_media_mime,
};
pub use pptx_svg::{
    PptxSvgOptions, RenderedPptx, RenderedPptxSlide, render_pptx_slides_svg,
    render_pptx_slides_svg_with_options, verify_pptx_svg_envelope,
};
pub use render::{
    OOXML_PRINT_CSS, OoxmlRenderOptions, RenderedOoxml, render_ooxml_html,
    render_ooxml_html_with_options, verify_ooxml_html_envelope,
};
