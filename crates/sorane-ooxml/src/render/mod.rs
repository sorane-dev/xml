// SPDX-License-Identifier: MIT OR Apache-2.0

//! Deterministic Strict-CSP HTML5 + CSS Paged Media (`@page`) renderer for OOXML
//! e-filing attachments (DOCX, XLSX, and PPTX).
//!
//! # Security & Determinism Guarantees (ADR-003)
//!
//! - **Strict-CSP safe (`CODE-WEB-01`)**: Zero `<script>`, zero inline `style="..."`
//!   attributes, zero event handlers, zero external network fetches (`<img>` only embeds
//!   magic-byte-verified PNG/JPEG/GIF/WebP as bounded `data:` URIs).
//! - **Deterministic (Mode A)**: Uses `BTreeMap` and sorted OPC traversal with no clocks
//!   or RNGs so client Wasm output and server re-verification output match bit-for-bit.
//! - **No silent omission**: Unrendered objects (EMF/WMF/VML/OLE/Charts/SmartArt/uncached
//!   Excel formulas/truncated ranges) emit explicit reviewer notices in both the HTML and
//!   [`RenderEnvelope::unrendered_objects`].

mod docx;
mod xlsx;

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;

use serde::{Deserialize, Serialize};

use crate::{
    audit::{OoxmlAuditOptions, audit_ooxml_with_options},
    envelope::{
        RenderEnvelope, RenderOutputFormat, RenderTrustState, RenderVerificationResult,
        UnrenderedObjectNotice, build_render_envelope, canonical_options_sha256,
        verify_render_envelope_deterministic,
    },
    error::OoxmlError,
    inspect::parse_a1_ref,
    opc::{
        OoxmlKind, OpcLimits, OpcPackage, decode_xml_strict, parse_roxml_bounded,
        rels_path_for_part, scan_xml_lexical_risks, sniff_media_mime,
    },
};

/// Default static CSS Paged Media stylesheet for Strict-CSP preview and `sorane-typeset` PDF/A export.
pub const OOXML_PRINT_CSS: &str = r#"@page { size: A4; margin: 16mm; }
@page ooxml-landscape { size: A4 landscape; margin: 12mm; }
@page ooxml-vertical { size: A4; margin: 16mm; }
body { font-family: "Bunsen Mincho", "BIZ UDPGothic", "Hiragino Sans", "Yu Gothic UI", "Noto Sans CJK JP", system-ui, sans-serif; font-size: 9.5pt; line-height: 1.55; color: #0f172a; margin: 0; background: #ffffff; }
.ooxml-doc { max-width: 100%; }
.ooxml-section-landscape { page: ooxml-landscape; }
.ooxml-vertical-rl { page: ooxml-vertical; writing-mode: vertical-rl; text-orientation: mixed; line-height: 1.75; }
.ooxml-cell-vertical-rl { writing-mode: vertical-rl; text-orientation: mixed; }
.ooxml-cell-vertical-lr { writing-mode: vertical-lr; text-orientation: mixed; }
.ooxml-banner { border: 1pt solid #94a3b8; background: #f8fafc; padding: 6pt 10pt; margin: 0 0 10pt 0; font-size: 8.5pt; }
.ooxml-banner-warn { border-color: #d97706; background: #fffbeb; color: #78350f; }
.ooxml-header, .ooxml-footer { font-size: 8.5pt; color: #475569; border-bottom: 0.5pt solid #cbd5e1; padding: 4pt 0; margin: 6pt 0; }
.ooxml-footer { border-bottom: none; border-top: 0.5pt solid #cbd5e1; margin-top: 12pt; }
.ooxml-doc h1 { font-size: 15pt; margin: 12pt 0 6pt 0; border-bottom: 1pt solid #cbd5e1; padding-bottom: 3pt; }
.ooxml-doc h2 { font-size: 13pt; margin: 10pt 0 5pt 0; }
.ooxml-doc h3 { font-size: 11pt; margin: 8pt 0 4pt 0; }
.ooxml-doc h4, .ooxml-doc h5, .ooxml-doc h6 { font-size: 10pt; margin: 6pt 0 3pt 0; }
.ooxml-doc p { margin: 0 0 5pt 0; }
.ooxml-align-left { text-align: left; }
.ooxml-align-center { text-align: center; }
.ooxml-align-right { text-align: right; }
.ooxml-align-justify { text-align: justify; }
.ooxml-align-distribute { text-align: justify; text-align-last: justify; text-justify: inter-character; }
.ooxml-indent-1 { text-indent: 1em; }
.ooxml-indent-2 { text-indent: 2em; }
.ooxml-hanging-1 { padding-left: 1em; text-indent: -1em; }
.ooxml-hanging-2 { padding-left: 2em; text-indent: -2em; }
.ooxml-pad-1 { padding-left: 1em; }
.ooxml-pad-2 { padding-left: 2em; }
.ooxml-pad-3 { padding-left: 3em; }
.ooxml-pad-4 { padding-left: 4em; }
.ooxml-page-break { display: block; page-break-before: always; break-before: page; height: 0; margin: 0; border: none; }
.ooxml-ruby { ruby-position: over; ruby-align: center; }
.ooxml-ruby rt { font-size: 0.55em; }
.ooxml-tcy { text-combine-upright: all; }
.ooxml-field { display: inline-block; padding: 0 3pt; border-bottom: 0.75pt dotted #475569; background: #f8fafc; }
.ooxml-field-unresolved { border-color: #d97706; background: #fffbeb; color: #78350f; font-size: 8.5pt; }
.ooxml-doc ul, .ooxml-doc ol { margin: 4pt 0 6pt 0; padding-left: 18pt; }
.ooxml-doc table { border-collapse: collapse; width: 100%; margin: 6pt 0 10pt 0; font-size: 8.5pt; table-layout: auto; }
.ooxml-doc thead { display: table-header-group; }
.ooxml-doc tr { page-break-inside: avoid; break-inside: avoid; }
.ooxml-doc th, .ooxml-doc td { border: 0.5pt solid #94a3b8; padding: 3pt 5pt; text-align: left; vertical-align: top; word-break: break-word; }
.ooxml-doc th { background: #e2e8f0; font-weight: bold; }
.ooxml-valign-middle { vertical-align: middle; }
.ooxml-valign-bottom { vertical-align: bottom; }
.ooxml-cell-noborder { border: none; }
.ooxml-num { text-align: right; font-variant-numeric: tabular-nums; white-space: nowrap; }
.ooxml-cell-bold { font-weight: bold; }
.ooxml-cell-italic { font-style: italic; }
.ooxml-cell-shaded { background: #f1f5f9; }
.ooxml-comment-ref { color: #b45309; font-weight: bold; margin-left: 2pt; }
.ooxml-img { max-width: 100%; height: auto; display: inline-block; margin: 4pt 0; }
.ooxml-sheet-image { margin: 8pt 0; }
.ooxml-ins { background: #dcfce7; text-decoration: underline; }
.ooxml-del { background: #fee2e2; text-decoration: line-through; color: #991b1b; }
.ooxml-uncached { display: inline-block; font-size: 7.5pt; color: #92400e; background: #fef3c7; padding: 0.5pt 4pt; border-radius: 2pt; }
.ooxml-unrendered { border: 0.75pt dashed #b45309; background: #fffbeb; color: #78350f; padding: 4pt 8pt; margin: 4pt 0; font-size: 8.5pt; }
.ooxml-sheet { margin-bottom: 14pt; }
.ooxml-sheet-break { page-break-before: always; break-before: page; }
.ooxml-sheet-landscape { page: ooxml-landscape; }
.ooxml-sheet-title { font-size: 11.5pt; margin: 0 0 6pt 0; border-left: 3pt solid #1d4ed8; padding-left: 6pt; }
.ooxml-badge-hidden, .ooxml-badge-landscape { display: inline-block; font-size: 7.5pt; background: #e2e8f0; color: #334155; padding: 1pt 5pt; border-radius: 3pt; margin-left: 6pt; }
.ooxml-footnotes, .ooxml-endnotes, .ooxml-comments { border-top: 0.75pt solid #94a3b8; margin-top: 14pt; padding-top: 6pt; font-size: 8.5pt; }
.ooxml-comments { border-color: #d97706; background: #fffbeb; padding: 6pt 10pt; }
.ooxml-comment-meta { font-weight: bold; color: #78350f; margin-right: 4pt; }
.ooxml-math { font-family: "Cambria Math", "STIX Two Math", "Bunsen Mincho", serif; font-style: italic; }
.ooxml-math-block { display: block; text-align: center; margin: 8pt 0; font-family: "Cambria Math", "STIX Two Math", "Bunsen Mincho", serif; font-size: 10.5pt; }
.ooxml-frac { display: inline-flex; flex-direction: column; align-items: center; vertical-align: middle; margin: 0 2pt; line-height: 1.15; }
.ooxml-frac-num { border-bottom: 0.75pt solid currentColor; padding: 0 3pt; }
.ooxml-frac-sep { display: none; }
.ooxml-frac-den { padding: 0 3pt; }
.ooxml-rad-body { border-top: 0.75pt solid currentColor; padding: 0 2pt; }
.ooxml-bar-top { text-decoration: overline; }
.ooxml-bar-bot { text-decoration: underline; }
.ooxml-matrix { display: inline-table; width: auto; vertical-align: middle; border-left: 1pt solid #0f172a; border-right: 1pt solid #0f172a; margin: 0 3pt; }
.ooxml-matrix td { border: none; padding: 1pt 4pt; text-align: center; }
.ooxml-chart { margin: 8pt 0 10pt 0; border: 0.5pt solid #cbd5e1; padding: 6pt 8pt; background: #f8fafc; }
.ooxml-chart-caption { font-weight: bold; font-size: 9pt; margin-bottom: 4pt; color: #0f172a; }
.ooxml-unrendered-summary { margin-top: 12pt; border-top: 1pt solid #cbd5e1; padding-top: 6pt; font-size: 8.5pt; }
"#;

/// Configuration options for [`render_ooxml_html_with_options`].
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OoxmlRenderOptions {
    /// Bounded OPC archive and XML node limits.
    pub limits: OpcLimits,
    /// Render Word tracked changes visibly (`<ins>` / `<del>`) instead of clean accepted view.
    pub show_track_changes: bool,
    /// Render hidden Excel worksheets (`state="hidden"` / `veryHidden`) with a disclosure badge.
    pub include_hidden_sheets: bool,
    /// Embed magic-byte-verified safe web images (PNG/JPEG/GIF/WebP) as `data:` URIs.
    pub embed_safe_images: bool,
    /// Emit W3C MathML (`<math>`) instead of CSS HTML5 spans for OMML equations (ideal for `sorane-typeset` 2D math).
    #[serde(default)]
    pub prefer_mathml: bool,
    /// Maximum single embedded image byte size (default 2 MiB).
    pub max_embedded_image_bytes: usize,
    /// Maximum cumulative embedded image byte size across the document (default 8 MiB).
    pub max_total_embedded_image_bytes: usize,
    /// Maximum DOCX body blocks (paragraphs + tables) rendered.
    pub max_blocks: usize,
    /// Maximum Excel rows rendered per worksheet.
    pub max_rows_per_sheet: usize,
    /// Maximum Excel columns rendered per worksheet.
    pub max_cols_per_sheet: usize,
    /// Maximum total Excel cells rendered across all sheets.
    pub max_cells_total: usize,
    /// Maximum HTML output size budget in bytes (default 16 MiB).
    pub max_output_bytes: usize,
}

impl Default for OoxmlRenderOptions {
    fn default() -> Self {
        Self {
            limits: OpcLimits::default(),
            show_track_changes: false,
            include_hidden_sheets: false,
            embed_safe_images: true,
            prefer_mathml: false,
            max_embedded_image_bytes: 2 * 1024 * 1024,
            max_total_embedded_image_bytes: 8 * 1024 * 1024,
            max_blocks: 10_000,
            max_rows_per_sheet: 2_000,
            max_cols_per_sheet: 64,
            max_cells_total: 50_000,
            max_output_bytes: 16 * 1024 * 1024,
        }
    }
}

impl OoxmlRenderOptions {
    /// Preset tuned for deterministic `sorane-typeset` CSS Paged Media → PDF/A-2b / PDF/A-3 export:
    /// enables W3C 2D MathML for OMML equations alongside `@page` portrait/landscape/vertical-rl rules.
    pub fn for_typeset_pdfa() -> Self {
        Self {
            prefer_mathml: true,
            ..Self::default()
        }
    }
}

/// Deterministic Strict-CSP HTML5 + CSS Paged Media rendering result and its [`RenderEnvelope`].
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RenderedOoxml {
    /// Classified OOXML document kind.
    pub kind: OoxmlKind,
    /// Extracted or fallback document title.
    pub title: String,
    /// Pure semantic HTML fragment (zero `<style>`, zero inline `style="..."`, zero `<script>`).
    pub body_html: String,
    /// Static CSS Paged Media stylesheet accompanying `body_html`.
    pub stylesheet: String,
    /// Standalone Strict-CSP HTML5 document (`<!DOCTYPE html>...`) suitable for `sorane-typeset`
    /// and Mode A byte-for-byte verification.
    pub document_html: String,
    /// Explicit inventory of objects that were not rendered and require original inspection.
    pub unrendered_objects: Vec<UnrenderedObjectNotice>,
    /// Non-fatal rendering diagnostics.
    pub diagnostics: Vec<String>,
    /// Deterministic Mode A envelope binding `document_html` to the original input bytes.
    pub envelope: RenderEnvelope,
}

/// Render an OOXML attachment (DOCX / XLSX) to Strict-CSP HTML5 + CSS Paged Media using defaults.
pub fn render_ooxml_html(bytes: &[u8]) -> Result<RenderedOoxml, OoxmlError> {
    render_ooxml_html_with_options(bytes, &OoxmlRenderOptions::default())
}

/// Render an OOXML attachment to Strict-CSP HTML5 + CSS Paged Media with explicit options.
pub fn render_ooxml_html_with_options(
    bytes: &[u8],
    options: &OoxmlRenderOptions,
) -> Result<RenderedOoxml, OoxmlError> {
    let audit_opts = OoxmlAuditOptions {
        limits: options.limits.clone(),
        ..OoxmlAuditOptions::default()
    };
    let audit_report = audit_ooxml_with_options(bytes, &audit_opts);

    let pkg = OpcPackage::open(bytes, &options.limits)?;
    if !pkg.has_part("[Content_Types].xml") {
        return Err(OoxmlError::InvalidPackage(
            "missing required OPC [Content_Types].xml part".into(),
        ));
    }

    let mut remaining_budget = options.limits.max_total_bytes;
    let content_types = pkg.parse_content_types(&mut remaining_budget)?;
    let root_rels = pkg.parse_rels("_rels/.rels", &mut remaining_budget)?;
    let (kind, main_part) = pkg.classify(&content_types, &root_rels);

    let title = extract_core_title(&pkg, &options.limits, &mut remaining_budget)
        .unwrap_or_else(|| kind.label().to_owned());

    let mut unrendered_objects = collect_package_unrendered_notices(&pkg);
    let mut diagnostics = Vec::new();
    let mut body_html = String::new();

    body_html.push_str("<article class=\"ooxml-doc\">\n");

    // E-filing security / disclosure header banners.
    if !audit_report.safe {
        body_html.push_str(
            "<div class=\"ooxml-banner ooxml-banner-warn\" role=\"alert\"><strong>セキュリティ監査警告:</strong> この添付ファイルには高リスク要素が検出されました。原本の取り扱いには注意してください。</div>\n",
        );
    }
    if audit_report.has_track_changes && !options.show_track_changes {
        body_html.push_str(
            "<div class=\"ooxml-banner\">変更履歴（Track Changes）が含まれています（既定では承諾後の本文を表示）。</div>\n",
        );
    }
    if audit_report.has_comments {
        body_html.push_str(
            "<div class=\"ooxml-banner\">コメント（注釈）パートが含まれています。必要に応じて原本を確認してください。</div>\n",
        );
    }

    match kind {
        OoxmlKind::Docx => {
            let doc_path = main_part
                .as_deref()
                .unwrap_or("word/document.xml")
                .to_owned();
            if !pkg.has_part(&doc_path) {
                return Err(OoxmlError::InvalidPackage(format!(
                    "missing WordprocessingML main part '{doc_path}'"
                )));
            }
            render_docx_body(
                &pkg,
                &doc_path,
                options,
                &mut remaining_budget,
                &mut body_html,
                &mut unrendered_objects,
                &mut diagnostics,
            )?;
        }
        OoxmlKind::Xlsx => {
            let wb_path = main_part.as_deref().unwrap_or("xl/workbook.xml").to_owned();
            if !pkg.has_part(&wb_path) {
                return Err(OoxmlError::InvalidPackage(format!(
                    "missing SpreadsheetML workbook part '{wb_path}'"
                )));
            }
            render_xlsx_body(
                &pkg,
                &wb_path,
                options,
                &mut remaining_budget,
                &mut body_html,
                &mut unrendered_objects,
                &mut diagnostics,
            )?;
        }
        OoxmlKind::Pptx => {
            let pptx_opts = crate::pptx_svg::PptxSvgOptions {
                limits: options.limits.clone(),
                include_hidden_slides: options.include_hidden_sheets,
                embed_safe_images: options.embed_safe_images,
                max_embedded_image_bytes: options.max_embedded_image_bytes,
                max_total_embedded_image_bytes: options.max_total_embedded_image_bytes,
                max_output_bytes: options.max_output_bytes,
                ..crate::pptx_svg::PptxSvgOptions::default()
            };
            let deck = crate::pptx_svg::render_pptx_slides_svg_with_options(bytes, &pptx_opts)?;
            if deck.hidden_slide_count > 0 && !options.include_hidden_sheets {
                let _ = writeln!(
                    body_html,
                    "<div class=\"ooxml-banner ooxml-banner-warn\">非表示スライドが {} 枚含まれています（既定では非表示）。</div>",
                    deck.hidden_slide_count
                );
            }
            for (i, slide) in deck.slides.iter().enumerate() {
                let section_cls = if i > 0 {
                    "ooxml-sheet ooxml-sheet-break"
                } else {
                    "ooxml-sheet"
                };
                let _ = writeln!(body_html, "<section class=\"{section_cls}\">");
                let slide_heading = slide
                    .title
                    .as_deref()
                    .map(|t| format!("スライド {}: {t}", slide.index))
                    .unwrap_or_else(|| format!("スライド {}", slide.index));
                if slide.hidden {
                    let _ = writeln!(
                        body_html,
                        "<h2 class=\"ooxml-sheet-title\">{}<span class=\"ooxml-badge-hidden\">非表示スライド</span></h2>",
                        escape_html(&slide_heading)
                    );
                } else {
                    let _ = writeln!(
                        body_html,
                        "<h2 class=\"ooxml-sheet-title\">{}</h2>",
                        escape_html(&slide_heading)
                    );
                }
                body_html.push_str("<div class=\"ooxml-slide-svg\">\n");
                body_html.push_str(&slide.svg);
                body_html.push_str("</div>\n");
                if let Some(ref notes) = slide.notes_text {
                    let _ = writeln!(
                        body_html,
                        "<aside class=\"ooxml-footnotes\"><h4>発表者ノート</h4><p>{}</p></aside>",
                        escape_html(notes)
                    );
                }
                body_html.push_str("</section>\n");
            }
            unrendered_objects = deck.unrendered_objects;
            diagnostics.extend(deck.diagnostics);
        }
        OoxmlKind::UnknownOpc => {
            return Err(OoxmlError::Unsupported(
                "unsupported OPC package kind for HTML rendering".into(),
            ));
        }
    }

    // Deduplicate unrendered_objects deterministically while preserving order.
    dedup_unrendered(&mut unrendered_objects);

    if !unrendered_objects.is_empty() {
        body_html.push_str("<section class=\"ooxml-unrendered-summary\">\n");
        body_html.push_str("<h4>未描画オブジェクト一覧（原本確認要）</h4>\n<ul>\n");
        for item in &unrendered_objects {
            let _ = writeln!(
                body_html,
                "<li><code>{}</code> [<code>{}</code>]: {}</li>",
                escape_html(&item.part),
                escape_html(&item.kind),
                escape_html(&item.reason)
            );
        }
        body_html.push_str("</ul>\n</section>\n");
    }

    body_html.push_str("</article>\n");

    if body_html.len() > options.max_output_bytes {
        return Err(OoxmlError::SizeLimit(format!(
            "rendered HTML exceeded {} bytes limit",
            options.max_output_bytes
        )));
    }

    let document_html = wrap_standalone_html(&title, OOXML_PRINT_CSS, &body_html);
    if document_html.len() > options.max_output_bytes {
        return Err(OoxmlError::SizeLimit(format!(
            "standalone rendered HTML document exceeded {} bytes limit",
            options.max_output_bytes
        )));
    }

    let options_sha256 = canonical_options_sha256(options)?;
    let envelope = build_render_envelope(
        bytes,
        kind,
        options_sha256,
        RenderOutputFormat::StrictCspHtml,
        document_html.as_bytes(),
        true,
        RenderTrustState::ClientSupplied,
        &audit_report,
        unrendered_objects.clone(),
    );

    Ok(RenderedOoxml {
        kind,
        title,
        body_html,
        stylesheet: OOXML_PRINT_CSS.to_owned(),
        document_html,
        unrendered_objects,
        diagnostics,
        envelope,
    })
}

/// Mode A server-side re-verification helper specifically for [`render_ooxml_html_with_options`].
///
/// Independently verifies:
/// 1. `envelope.renderer.options_sha256` matches `options`,
/// 2. `envelope.input_sha256` matches `original_bytes`,
/// 3. `envelope.output.sha256` matches `supplied_html`,
/// 4. Server-side recomputed `render_ooxml_html_with_options(original_bytes, options)` matches
///    `supplied_html` bit-for-bit.
pub fn verify_ooxml_html_envelope(
    original_bytes: &[u8],
    envelope: &RenderEnvelope,
    supplied_html: &[u8],
    options: &OoxmlRenderOptions,
) -> Result<RenderVerificationResult, OoxmlError> {
    let expected_opts_sha = canonical_options_sha256(options)?;
    let mut res =
        verify_render_envelope_deterministic(original_bytes, envelope, supplied_html, |orig| {
            Ok(render_ooxml_html_with_options(orig, options)?
                .document_html
                .into_bytes())
        })?;
    if !expected_opts_sha.eq_ignore_ascii_case(&envelope.renderer.options_sha256) {
        res.diagnostics.push(format!(
            "renderer options SHA-256 mismatch: envelope declared {}, server options hash is {expected_opts_sha}",
            envelope.renderer.options_sha256
        ));
        res.resulting_trust_state = RenderTrustState::VerificationMismatch;
    }
    Ok(res)
}

use docx::*;
use xlsx::*;

// ---------------------------------------------------------------------------
// Shared utilities
// ---------------------------------------------------------------------------

pub(super) fn read_safe_xml(
    pkg: &OpcPackage<'_>,
    path: &str,
    max_nodes: usize,
    remaining_budget: &mut usize,
) -> Result<String, OoxmlError> {
    let bytes = pkg.read_part_with_budget(path, remaining_budget)?;
    let text = decode_xml_strict(&bytes)?;
    let risks = scan_xml_lexical_risks(&text);
    if let Some(first) = risks.first() {
        return Err(OoxmlError::XmlParse(format!(
            "rejected unsafe XML part '{path}': {}",
            first.detail
        )));
    }
    let _ = parse_roxml_bounded(&text, max_nodes)?;
    Ok(text)
}

pub(super) fn extract_core_title(
    pkg: &OpcPackage<'_>,
    limits: &OpcLimits,
    remaining_budget: &mut usize,
) -> Option<String> {
    if !pkg.has_part("docProps/core.xml") {
        return None;
    }
    let xml = read_safe_xml(
        pkg,
        "docProps/core.xml",
        limits.max_xml_nodes,
        remaining_budget,
    )
    .ok()?;
    let doc = parse_roxml_bounded(&xml, limits.max_xml_nodes).ok()?;
    doc.descendants()
        .find(|n| n.is_element() && n.tag_name().name() == "title")
        .and_then(|n| n.text())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
}

pub(super) fn collect_package_unrendered_notices(
    pkg: &OpcPackage<'_>,
) -> Vec<UnrenderedObjectNotice> {
    let mut out = Vec::new();
    for path in pkg.part_paths_sorted() {
        let low = path.to_ascii_lowercase();
        if low.ends_with(".emf") {
            out.push(UnrenderedObjectNotice {
                part: path,
                kind: "emf".into(),
                reason: "legacy EMF vector metafile cannot be rendered directly in Strict-CSP HTML"
                    .into(),
            });
        } else if low.ends_with(".wmf") {
            out.push(UnrenderedObjectNotice {
                part: path,
                kind: "wmf".into(),
                reason: "legacy WMF vector metafile cannot be rendered directly in Strict-CSP HTML"
                    .into(),
            });
        } else if low.contains("/embeddings/") || low.starts_with("embeddings/") {
            out.push(UnrenderedObjectNotice {
                part: path,
                kind: "ole".into(),
                reason: "embedded OLE object requires original file inspection".into(),
            });
        } else if low.contains("/activex/") || low.starts_with("activex/") {
            out.push(UnrenderedObjectNotice {
                part: path,
                kind: "activex".into(),
                reason: "ActiveX control is never rendered for security".into(),
            });
        } else if low.contains("/charts/") && low.ends_with(".xml") {
            out.push(UnrenderedObjectNotice {
                part: path,
                kind: "chart".into(),
                reason: "DrawingML chart is not rendered in Phase 2 HTML output".into(),
            });
        } else if low.contains("/diagrams/") && low.ends_with(".xml") {
            out.push(UnrenderedObjectNotice {
                part: path,
                kind: "smartart".into(),
                reason: "SmartArt diagram requires original file inspection".into(),
            });
        } else if low.ends_with(".vml") {
            out.push(UnrenderedObjectNotice {
                part: path,
                kind: "vml".into(),
                reason: "legacy VML drawing is omitted in Strict-CSP mode".into(),
            });
        }
    }
    out
}

pub(super) fn dedup_unrendered(items: &mut Vec<UnrenderedObjectNotice>) {
    let mut seen = BTreeSet::new();
    items.retain(|item| seen.insert((item.part.clone(), item.kind.clone())));
}

pub(super) fn word_attr<'a>(node: roxmltree::Node<'a, '_>, local_name: &str) -> Option<&'a str> {
    node.attributes()
        .find(|a| a.name() == local_name)
        .map(|a| a.value())
}

pub(super) fn is_safe_href(url: &str) -> bool {
    let low = url.trim().to_ascii_lowercase();
    low.starts_with("https://") || low.starts_with("http://") || low.starts_with("mailto:")
}

pub(super) fn wrap_standalone_html(title: &str, css: &str, body_html: &str) -> String {
    format!(
        "<!DOCTYPE html>\n<html lang=\"ja\">\n<head>\n<meta charset=\"utf-8\">\n<title>{}</title>\n<style>\n{css}</style>\n</head>\n<body>\n{body_html}</body>\n</html>\n",
        escape_html(title)
    )
}

pub(crate) fn escape_html(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            other => out.push(other),
        }
    }
    out
}

/// Pure-Rust standard RFC 4648 Base64 encoder (zero extra dependencies, `#![forbid(unsafe_code)]`).
pub(crate) fn encode_base64(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = u32::from(chunk[0]);
        let b1 = if chunk.len() > 1 {
            u32::from(chunk[1])
        } else {
            0
        };
        let b2 = if chunk.len() > 2 {
            u32::from(chunk[2])
        } else {
            0
        };
        let n = (b0 << 16) | (b1 << 8) | b2;
        out.push(char::from(TABLE[((n >> 18) & 0x3F) as usize]));
        out.push(char::from(TABLE[((n >> 12) & 0x3F) as usize]));
        if chunk.len() > 1 {
            out.push(char::from(TABLE[((n >> 6) & 0x3F) as usize]));
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(char::from(TABLE[(n & 0x3F) as usize]));
        } else {
            out.push('=');
        }
    }
    out
}
