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
pub mod envelope;
pub mod error;
pub mod inspect;
pub mod opc;
pub mod pptx_svg;
pub mod render;

pub use audit::{
    OoxmlAuditOptions, OoxmlAuditReport, OoxmlFinding, OoxmlFindingCode, OoxmlSeverity,
    audit_ooxml, audit_ooxml_with_options,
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
    OoxmlParagraph, OoxmlSheetSummary, OoxmlSlideSummary, inspect_ooxml,
    inspect_ooxml_with_options,
};
pub use opc::{
    ContentTypes, MAX_OPC_ENTRIES, MAX_OPC_ENTRY_BYTES, MAX_OPC_TOTAL_BYTES, MAX_OPC_XML_NODES,
    OoxmlKind, OpcEntryInfo, OpcLimits, OpcPackage, OpcRelationship, is_cfb_container,
    is_cfb_encrypted_ooxml, is_ooxml_bytes, rels_path_for_part, sha256_hex, sniff_media_mime,
};
pub use pptx_svg::{
    PptxSvgOptions, RenderedPptx, RenderedPptxSlide, render_pptx_slides_svg,
    render_pptx_slides_svg_with_options, verify_pptx_svg_envelope,
};
pub use render::{
    OOXML_PRINT_CSS, OoxmlRenderOptions, RenderedOoxml, render_ooxml_html,
    render_ooxml_html_with_options, verify_ooxml_html_envelope,
};
