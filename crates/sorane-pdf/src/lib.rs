// SPDX-License-Identifier: MIT OR Apache-2.0

//! Clean-room, `#![forbid(unsafe_code)]`, pure-Rust PDF stack:
//! bounded metadata & embedded file inspection, Strict-CSP-safe PDF-to-SVG rendering
//! (CFF 1.0 glyphs, CCITT Group 4 fax, Adobe-Japan1 CMap, vertical writing),
//! static PDF security auditing, PDF Content Disarm & Reconstruction (CDR),
//! and optional PAdES signature & RFC 3161 document timestamp verification (`pades` feature).

#![forbid(unsafe_code)]
#![cfg_attr(not(test), deny(clippy::unwrap_used, clippy::expect_used))]

pub mod audit;
mod ccitt;
mod cff;
mod cmap;
pub mod disarm;
pub mod embed;
pub mod error;
mod incremental;
pub mod inspect;
#[cfg(feature = "pades")]
pub mod pades;
#[cfg(feature = "pades")]
pub mod pades_sign;
pub mod render;
mod text;
mod util;
#[cfg(all(feature = "wasm", target_arch = "wasm32"))]
pub mod wasm;
#[doc(hidden)]
pub mod wasm_bridge;

pub use audit::{
    PdfAuditOptions, PdfAuditSeverity, PdfFindingCode, PdfSecurityAuditReport, PdfSecurityFinding,
    PdfXmlPayload, PdfXmlPayloadKind, PostUpdateKind, audit_pdf_security,
    audit_pdf_security_with_options, classify_post_signature_bytes, is_pdf_bytes,
};
pub use disarm::{
    DisarmedPdf, PdfDisarmAction, PdfDisarmActionKind, PdfDisarmOptions, PdfDisarmReport,
    disarm_pdf,
};
pub use embed::{
    PdfAfRelationship, PdfAttachmentSpec, embed_pdf_a3_hybrid, embed_pdf_attachments, embed_pdf_xmp,
};
pub use error::PdfError;
pub use inspect::{
    PdfEmbeddedFile, PdfInspection, inspect_and_render_first_page, inspect_pdf,
    render_pdf_page_svg, render_pdf_pages_html, render_pdf_pages_svg,
};
#[cfg(feature = "pades")]
pub use pades::{
    MAX_PDF_SIGNATURE_INPUT_BYTES, PdfCoverage, PdfLtvInfo, PdfRevisionPostUpdate,
    PdfSignatureVerification, verify_pdf_signatures,
};
#[cfg(feature = "pades")]
pub use pades_sign::{
    PadesSignOptions, PdfDocTimestampOptions, PdfDssData, PdfVisibleSignature, PdfVriEntry,
    PreparedPadesSignature, PreparedPdfDocTimestamp, append_pdf_dss, prepare_pades_signature,
    prepare_pdf_doc_timestamp, sign_pdf_pades,
};
pub use render::PdfRenderedPage;
