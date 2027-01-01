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

// ---------------------------------------------------------------------------
// DOCX renderer
// ---------------------------------------------------------------------------

struct DocxContext<'a> {
    pkg: &'a OpcPackage<'a>,
    options: &'a OoxmlRenderOptions,
    /// Style ID -> heading level (1..=6).
    heading_levels: BTreeMap<String, u8>,
    /// `numId` -> `(ordered: bool)` for list classification.
    list_ordered: BTreeMap<String, bool>,
    /// Relationship `rId` -> `(target, is_external, rel_type)`.
    rels: BTreeMap<String, (String, bool, String)>,
    /// Cumulative embedded image bytes written so far.
    embedded_image_bytes: usize,
    /// Remaining OPC decompression budget.
    remaining_budget: &'a mut usize,
    unrendered: &'a mut Vec<UnrenderedObjectNotice>,
    rendered_charts: &'a mut BTreeSet<String>,
    diagnostics: &'a mut Vec<String>,
}

#[allow(clippy::too_many_arguments)]
fn render_docx_body(
    pkg: &OpcPackage<'_>,
    doc_path: &str,
    options: &OoxmlRenderOptions,
    remaining_budget: &mut usize,
    out: &mut String,
    unrendered: &mut Vec<UnrenderedObjectNotice>,
    diagnostics: &mut Vec<String>,
) -> Result<(), OoxmlError> {
    let doc_xml = read_safe_xml(
        pkg,
        doc_path,
        options.limits.max_xml_nodes,
        remaining_budget,
    )?;
    let doc = parse_roxml_bounded(&doc_xml, options.limits.max_xml_nodes)?;

    let doc_rels = pkg
        .parse_rels(&rels_path_for_part(doc_path), remaining_budget)
        .unwrap_or_default();
    let mut rels_map = BTreeMap::new();
    let mut header_paths = Vec::new();
    let mut footer_paths = Vec::new();
    let mut footnote_path = None;
    let mut endnote_path = None;
    let mut comments_path = None;
    for r in doc_rels {
        let target = if r.target_mode_external {
            r.target.clone()
        } else {
            r.resolved_target
                .clone()
                .unwrap_or_else(|| r.target.clone())
        };
        if !r.target_mode_external {
            if r.rel_type.ends_with("/header") {
                header_paths.push(target.clone());
            } else if r.rel_type.ends_with("/footer") {
                footer_paths.push(target.clone());
            } else if r.rel_type.ends_with("/footnotes") {
                footnote_path = Some(target.clone());
            } else if r.rel_type.ends_with("/endnotes") {
                endnote_path = Some(target.clone());
            } else if r.rel_type.ends_with("/comments") {
                comments_path = Some(target.clone());
            }
        }
        rels_map.insert(r.id, (target, r.target_mode_external, r.rel_type));
    }
    header_paths.sort();
    header_paths.dedup();
    footer_paths.sort();
    footer_paths.dedup();

    let heading_levels = parse_docx_heading_styles(pkg, options, remaining_budget);
    let list_ordered = parse_docx_numbering(pkg, options, remaining_budget);
    let mut rendered_charts = BTreeSet::new();

    let mut ctx = DocxContext {
        pkg,
        options,
        heading_levels,
        list_ordered,
        rels: rels_map,
        embedded_image_bytes: 0,
        remaining_budget,
        unrendered,
        rendered_charts: &mut rendered_charts,
        diagnostics,
    };

    // Optional headers (text-only summary band at top).
    for hp in &header_paths {
        if let Ok(hxml) = read_safe_xml(
            ctx.pkg,
            hp,
            ctx.options.limits.max_xml_nodes,
            ctx.remaining_budget,
        ) && let Ok(hdoc) = parse_roxml_bounded(&hxml, ctx.options.limits.max_xml_nodes)
        {
            let mut hbuf = String::new();
            render_docx_block_children(hdoc.root_element(), &mut ctx, &mut hbuf, 64);
            if !hbuf.trim().is_empty() {
                out.push_str("<header class=\"ooxml-header\">\n");
                out.push_str(&hbuf);
                out.push_str("</header>\n");
            }
        }
    }

    if let Some(body) = doc
        .root_element()
        .children()
        .find(|n| n.is_element() && n.tag_name().name() == "body")
    {
        render_docx_body_sections(body, &mut ctx, out, options.max_blocks);
    }

    // Optional footnotes.
    if let Some(fp) = footnote_path
        && let Ok(fxml) = read_safe_xml(
            ctx.pkg,
            &fp,
            ctx.options.limits.max_xml_nodes,
            ctx.remaining_budget,
        )
        && let Ok(fdoc) = parse_roxml_bounded(&fxml, ctx.options.limits.max_xml_nodes)
    {
        let mut notes = Vec::new();
        for fn_node in fdoc
            .descendants()
            .filter(|n| n.is_element() && n.tag_name().name() == "footnote")
        {
            let fn_type = fn_node
                .attributes()
                .find(|a| a.name() == "type")
                .map(|a| a.value())
                .unwrap_or("normal");
            if matches!(fn_type, "separator" | "continuationSeparator") {
                continue;
            }
            let id = fn_node
                .attributes()
                .find(|a| a.name() == "id")
                .map(|a| a.value())
                .unwrap_or("");
            let mut nbuf = String::new();
            render_docx_block_children(fn_node, &mut ctx, &mut nbuf, 64);
            if !nbuf.trim().is_empty() {
                notes.push((id.to_owned(), nbuf));
            }
        }
        if !notes.is_empty() {
            out.push_str("<aside class=\"ooxml-footnotes\">\n<h4>脚注</h4>\n<ol>\n");
            for (id, html) in notes {
                let _ = writeln!(
                    out,
                    "<li data-footnote-id=\"{}\">{html}</li>",
                    escape_html(&id)
                );
            }
            out.push_str("</ol>\n</aside>\n");
        }
    }

    // Optional endnotes.
    if let Some(ep) = endnote_path
        && let Ok(exml) = read_safe_xml(
            ctx.pkg,
            &ep,
            ctx.options.limits.max_xml_nodes,
            ctx.remaining_budget,
        )
        && let Ok(edoc) = parse_roxml_bounded(&exml, ctx.options.limits.max_xml_nodes)
    {
        let mut notes = Vec::new();
        for en_node in edoc
            .descendants()
            .filter(|n| n.is_element() && n.tag_name().name() == "endnote")
        {
            let en_type = en_node
                .attributes()
                .find(|a| a.name() == "type")
                .map(|a| a.value())
                .unwrap_or("normal");
            if matches!(en_type, "separator" | "continuationSeparator") {
                continue;
            }
            let id = en_node
                .attributes()
                .find(|a| a.name() == "id")
                .map(|a| a.value())
                .unwrap_or("");
            let mut nbuf = String::new();
            render_docx_block_children(en_node, &mut ctx, &mut nbuf, 64);
            if !nbuf.trim().is_empty() {
                notes.push((id.to_owned(), nbuf));
            }
        }
        if !notes.is_empty() {
            out.push_str("<aside class=\"ooxml-endnotes\">\n<h4>文末脚注</h4>\n<ol>\n");
            for (id, html) in notes {
                let _ = writeln!(
                    out,
                    "<li data-endnote-id=\"{}\">{html}</li>",
                    escape_html(&id)
                );
            }
            out.push_str("</ol>\n</aside>\n");
        }
    }

    // Optional comments disclosure (reviewer visibility in electronic filing).
    if let Some(cp) = comments_path
        && let Ok(cxml) = read_safe_xml(
            ctx.pkg,
            &cp,
            ctx.options.limits.max_xml_nodes,
            ctx.remaining_budget,
        )
        && let Ok(cdoc) = parse_roxml_bounded(&cxml, ctx.options.limits.max_xml_nodes)
    {
        let mut comments = Vec::new();
        for cnode in cdoc
            .descendants()
            .filter(|n| n.is_element() && n.tag_name().name() == "comment")
            .take(128)
        {
            let id = cnode
                .attributes()
                .find(|a| a.name() == "id")
                .map(|a| a.value())
                .unwrap_or("");
            let author = cnode
                .attributes()
                .find(|a| a.name() == "author")
                .map(|a| a.value())
                .unwrap_or("不明");
            let date = cnode
                .attributes()
                .find(|a| a.name() == "date")
                .map(|a| a.value())
                .unwrap_or("");
            let mut cbuf = String::new();
            render_docx_block_children(cnode, &mut ctx, &mut cbuf, 32);
            if !cbuf.trim().is_empty() {
                comments.push((id.to_owned(), author.to_owned(), date.to_owned(), cbuf));
            }
        }
        if !comments.is_empty() {
            out.push_str(
                "<aside class=\"ooxml-comments\">\n<h4>文書内コメント（審査確認用開示）</h4>\n<ul>\n",
            );
            for (id, author, date, html) in comments {
                let meta = if date.is_empty() {
                    format!("[#{} {}]", id, author)
                } else {
                    format!("[#{} {} / {}]", id, author, date)
                };
                let _ = writeln!(
                    out,
                    "<li><span class=\"ooxml-comment-meta\">{}</span>{html}</li>",
                    escape_html(&meta)
                );
            }
            out.push_str("</ul>\n</aside>\n");
        }
    }

    // Optional footers.
    for fp in &footer_paths {
        if let Ok(fxml) = read_safe_xml(
            ctx.pkg,
            fp,
            ctx.options.limits.max_xml_nodes,
            ctx.remaining_budget,
        ) && let Ok(fdoc) = parse_roxml_bounded(&fxml, ctx.options.limits.max_xml_nodes)
        {
            let mut fbuf = String::new();
            render_docx_block_children(fdoc.root_element(), &mut ctx, &mut fbuf, 64);
            if !fbuf.trim().is_empty() {
                out.push_str("<footer class=\"ooxml-footer\">\n");
                out.push_str(&fbuf);
                out.push_str("</footer>\n");
            }
        }
    }

    if !ctx.rendered_charts.is_empty() {
        let rendered = ctx.rendered_charts.clone();
        ctx.unrendered
            .retain(|item| !(item.kind == "chart" && rendered.contains(&item.part)));
    }

    Ok(())
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
struct DocxSectionStyle {
    vertical_rl: bool,
    landscape: bool,
}

fn parse_docx_sect_pr(sect_pr: roxmltree::Node<'_, '_>) -> DocxSectionStyle {
    let mut style = DocxSectionStyle::default();
    for child in sect_pr.children().filter(|n| n.is_element()) {
        match child.tag_name().name() {
            "textDirection" => {
                if let Some(val) = word_attr(child, "val")
                    && matches!(val, "tbRl" | "tbRlV")
                {
                    style.vertical_rl = true;
                }
            }
            "pgSz" => {
                if let Some(orient) = word_attr(child, "orient")
                    && orient.eq_ignore_ascii_case("landscape")
                {
                    style.landscape = true;
                }
            }
            _ => {}
        }
    }
    style
}

fn paragraph_sect_pr<'a, 'input>(
    p: roxmltree::Node<'a, 'input>,
) -> Option<roxmltree::Node<'a, 'input>> {
    p.children()
        .find(|n| n.is_element() && n.tag_name().name() == "pPr")
        .and_then(|ppr| {
            ppr.children()
                .find(|n| n.is_element() && n.tag_name().name() == "sectPr")
        })
}

fn render_docx_body_sections(
    body: roxmltree::Node<'_, '_>,
    ctx: &mut DocxContext<'_>,
    out: &mut String,
    max_blocks: usize,
) {
    let mut sections: Vec<(Vec<roxmltree::Node<'_, '_>>, DocxSectionStyle)> = Vec::new();
    let mut current: Vec<roxmltree::Node<'_, '_>> = Vec::new();
    let mut final_style = DocxSectionStyle::default();

    for child in body.children().filter(|n| n.is_element()) {
        if child.tag_name().name() == "sectPr" {
            final_style = parse_docx_sect_pr(child);
            continue;
        }
        let para_sect = if child.tag_name().name() == "p" {
            paragraph_sect_pr(child).map(parse_docx_sect_pr)
        } else {
            None
        };
        current.push(child);
        if let Some(st) = para_sect {
            sections.push((std::mem::take(&mut current), st));
        }
    }
    if !current.is_empty() || sections.is_empty() {
        sections.push((current, final_style));
    }

    let needs_wrapper = sections.len() > 1
        || sections
            .first()
            .is_some_and(|(_, st)| st.vertical_rl || st.landscape);
    let mut remaining_blocks = max_blocks;

    for (idx, (nodes, style)) in sections.into_iter().enumerate() {
        if remaining_blocks == 0 || out.len() >= ctx.options.max_output_bytes {
            break;
        }
        if needs_wrapper {
            let mut classes: Vec<&'static str> = vec!["ooxml-section"];
            if idx > 0 {
                classes.push("ooxml-sheet-break");
            }
            if style.vertical_rl {
                classes.push("ooxml-vertical-rl");
            }
            if style.landscape {
                classes.push("ooxml-section-landscape");
            }
            if style.vertical_rl {
                let _ = writeln!(
                    out,
                    "<section class=\"{}\" data-writing-mode=\"vertical-rl\">",
                    classes.join(" ")
                );
            } else {
                let _ = writeln!(out, "<section class=\"{}\">", classes.join(" "));
            }
            let rendered = render_docx_block_nodes(&nodes, ctx, out, remaining_blocks);
            remaining_blocks = remaining_blocks.saturating_sub(rendered);
            out.push_str("</section>\n");
        } else {
            let rendered = render_docx_block_nodes(&nodes, ctx, out, remaining_blocks);
            remaining_blocks = remaining_blocks.saturating_sub(rendered);
        }
    }
}

fn render_docx_block_children(
    container: roxmltree::Node<'_, '_>,
    ctx: &mut DocxContext<'_>,
    out: &mut String,
    max_blocks: usize,
) {
    let nodes: Vec<roxmltree::Node<'_, '_>> =
        container.children().filter(|n| n.is_element()).collect();
    let _ = render_docx_block_nodes(&nodes, ctx, out, max_blocks);
}

fn render_docx_block_nodes(
    nodes: &[roxmltree::Node<'_, '_>],
    ctx: &mut DocxContext<'_>,
    out: &mut String,
    max_blocks: usize,
) -> usize {
    let mut blocks_rendered = 0usize;
    let mut open_list: Option<(String, bool)> = None; // (numId, ordered)

    for &child in nodes {
        if blocks_rendered >= max_blocks {
            close_open_list(&mut open_list, out);
            ctx.diagnostics
                .push(format!("DOCX rendering truncated at {max_blocks} blocks"));
            out.push_str("<div class=\"ooxml-banner ooxml-banner-warn\">文書ブロック数上限に達したため残りを省略しました（原本確認要）。</div>\n");
            break;
        }
        if out.len() >= ctx.options.max_output_bytes {
            close_open_list(&mut open_list, out);
            break;
        }

        match child.tag_name().name() {
            "p" => {
                blocks_rendered += 1;
                let ppr = inspect_docx_ppr(child, ctx);
                if ppr.page_break_before {
                    close_open_list(&mut open_list, out);
                    out.push_str("<div class=\"ooxml-page-break\" role=\"separator\"></div>\n");
                }
                if let Some((num_id, ordered)) = ppr.list_info {
                    let same_list = open_list.as_ref().is_some_and(|(id, _)| id == &num_id);
                    if !same_list {
                        close_open_list(&mut open_list, out);
                        out.push_str(if ordered { "<ol>\n" } else { "<ul>\n" });
                        open_list = Some((num_id, ordered));
                    }
                    let mut inner = String::new();
                    render_docx_inline_children(child, ctx, &mut inner);
                    if !inner.is_empty() {
                        if !ppr.classes.is_empty() {
                            let _ = writeln!(
                                out,
                                "<li class=\"{}\">{inner}</li>",
                                ppr.classes.join(" ")
                            );
                        } else {
                            let _ = writeln!(out, "<li>{inner}</li>");
                        }
                    }
                } else {
                    close_open_list(&mut open_list, out);
                    let mut inner = String::new();
                    render_docx_inline_children(child, ctx, &mut inner);
                    if inner.is_empty() {
                        continue;
                    }
                    let heading = ppr
                        .style_id
                        .as_deref()
                        .and_then(|s| resolve_heading_level(s, &ctx.heading_levels));
                    let tag = match heading {
                        Some(1) => "h1",
                        Some(2) => "h2",
                        Some(3) => "h3",
                        Some(4) => "h4",
                        Some(5) => "h5",
                        Some(6) => "h6",
                        _ => "p",
                    };
                    if !ppr.classes.is_empty() {
                        let _ = writeln!(
                            out,
                            "<{tag} class=\"{}\">{inner}</{tag}>",
                            ppr.classes.join(" ")
                        );
                    } else {
                        let _ = writeln!(out, "<{tag}>{inner}</{tag}>");
                    }
                }
            }
            "tbl" => {
                close_open_list(&mut open_list, out);
                blocks_rendered += 1;
                render_docx_table(child, ctx, out);
            }
            "sdt" => {
                if let Some(content) = child
                    .children()
                    .find(|n| n.is_element() && n.tag_name().name() == "sdtContent")
                {
                    close_open_list(&mut open_list, out);
                    render_docx_block_children(
                        content,
                        ctx,
                        out,
                        max_blocks.saturating_sub(blocks_rendered),
                    );
                }
            }
            "oMathPara" | "oMath" => {
                close_open_list(&mut open_list, out);
                blocks_rendered += 1;
                let html = if ctx.options.prefer_mathml {
                    crate::omml::render_omml_mathml(child, true)
                } else {
                    crate::omml::render_omml_html(child, true)
                };
                if !html.is_empty() {
                    out.push_str(&html);
                    out.push('\n');
                }
            }
            _ => {}
        }
    }

    close_open_list(&mut open_list, out);
    blocks_rendered
}

fn close_open_list(open_list: &mut Option<(String, bool)>, out: &mut String) {
    if let Some((_, ordered)) = open_list.take() {
        out.push_str(if ordered { "</ol>\n" } else { "</ul>\n" });
    }
}

struct DocxPprInfo {
    style_id: Option<String>,
    classes: Vec<&'static str>,
    list_info: Option<(String, bool)>,
    page_break_before: bool,
}

fn inspect_docx_ppr(p: roxmltree::Node<'_, '_>, ctx: &DocxContext<'_>) -> DocxPprInfo {
    let Some(ppr) = p
        .children()
        .find(|n| n.is_element() && n.tag_name().name() == "pPr")
    else {
        return DocxPprInfo {
            style_id: None,
            classes: Vec::new(),
            list_info: None,
            page_break_before: false,
        };
    };
    let style_id = ppr
        .children()
        .find(|n| n.is_element() && n.tag_name().name() == "pStyle")
        .and_then(|st| word_attr(st, "val"))
        .map(str::to_owned);

    let mut classes: Vec<&'static str> = Vec::new();
    if let Some(align) = ppr
        .children()
        .find(|n| n.is_element() && n.tag_name().name() == "jc")
        .and_then(|jc| word_attr(jc, "val"))
        .and_then(|v| match v {
            "center" => Some("ooxml-align-center"),
            "right" | "end" => Some("ooxml-align-right"),
            "both" => Some("ooxml-align-justify"),
            "distribute" | "thaiDistribute" => Some("ooxml-align-distribute"),
            "left" | "start" => Some("ooxml-align-left"),
            _ => None,
        })
    {
        classes.push(align);
    }

    if let Some(ind) = ppr
        .children()
        .find(|n| n.is_element() && n.tag_name().name() == "ind")
    {
        let first_chars = word_attr(ind, "firstLineChars")
            .and_then(|v| v.parse::<i32>().ok())
            .filter(|&v| v > 0);
        let first_twips = word_attr(ind, "firstLine")
            .and_then(|v| v.parse::<i32>().ok())
            .filter(|&v| v > 0);
        let hang_chars = word_attr(ind, "hangingChars")
            .and_then(|v| v.parse::<i32>().ok())
            .filter(|&v| v > 0);
        let hang_twips = word_attr(ind, "hanging")
            .and_then(|v| v.parse::<i32>().ok())
            .filter(|&v| v > 0);
        let left_chars = word_attr(ind, "leftChars")
            .or_else(|| word_attr(ind, "startChars"))
            .and_then(|v| v.parse::<i32>().ok())
            .filter(|&v| v > 0);
        let left_twips = word_attr(ind, "left")
            .or_else(|| word_attr(ind, "start"))
            .and_then(|v| v.parse::<i32>().ok())
            .filter(|&v| v > 0);

        if let Some(hc) = hang_chars {
            classes.push(if hc >= 150 {
                "ooxml-hanging-2"
            } else {
                "ooxml-hanging-1"
            });
        } else if let Some(ht) = hang_twips {
            classes.push(if ht >= 300 {
                "ooxml-hanging-2"
            } else {
                "ooxml-hanging-1"
            });
        } else if let Some(fc) = first_chars {
            classes.push(if fc >= 150 {
                "ooxml-indent-2"
            } else {
                "ooxml-indent-1"
            });
        } else if let Some(ft) = first_twips {
            classes.push(if ft >= 300 {
                "ooxml-indent-2"
            } else {
                "ooxml-indent-1"
            });
        }

        let pad_em = left_chars
            .map(|c| (c + 50) / 100)
            .or_else(|| left_twips.map(|t| (t + 100) / 200))
            .unwrap_or(0);
        if hang_chars.is_none() && hang_twips.is_none() {
            match pad_em {
                1 => classes.push("ooxml-pad-1"),
                2 => classes.push("ooxml-pad-2"),
                3 => classes.push("ooxml-pad-3"),
                n if n >= 4 => classes.push("ooxml-pad-4"),
                _ => {}
            }
        }
    }

    let page_break_before = ppr
        .children()
        .find(|n| n.is_element() && n.tag_name().name() == "pageBreakBefore")
        .is_some_and(|pb| !matches!(word_attr(pb, "val"), Some("0" | "false")));

    let list_info = ppr
        .children()
        .find(|n| n.is_element() && n.tag_name().name() == "numPr")
        .and_then(|num_pr| {
            num_pr
                .children()
                .find(|n| n.is_element() && n.tag_name().name() == "numId")
                .and_then(|nid| word_attr(nid, "val"))
        })
        .filter(|id| *id != "0")
        .map(|num_id| {
            let ordered = ctx.list_ordered.get(num_id).copied().unwrap_or(false);
            (num_id.to_owned(), ordered)
        });
    DocxPprInfo {
        style_id,
        classes,
        list_info,
        page_break_before,
    }
}

enum ComplexFieldState {
    None,
    CollectingInstr(String),
    CollectingResult { instr: String, display_html: String },
}

fn render_docx_inline_children(
    node: roxmltree::Node<'_, '_>,
    ctx: &mut DocxContext<'_>,
    out: &mut String,
) {
    let mut field_state = ComplexFieldState::None;

    for child in node.children().filter(|n| n.is_element()) {
        match child.tag_name().name() {
            "r" => {
                // Check for complex field boundaries (<w:fldChar>) or instruction text (<w:instrText>).
                let fld_char = child
                    .children()
                    .find(|n| n.is_element() && n.tag_name().name() == "fldChar")
                    .and_then(|fc| word_attr(fc, "fldCharType"));
                match fld_char {
                    Some("begin") => {
                        field_state = ComplexFieldState::CollectingInstr(String::new());
                        continue;
                    }
                    Some("separate") => {
                        if let ComplexFieldState::CollectingInstr(instr) =
                            std::mem::replace(&mut field_state, ComplexFieldState::None)
                        {
                            field_state = ComplexFieldState::CollectingResult {
                                instr,
                                display_html: String::new(),
                            };
                        }
                        continue;
                    }
                    Some("end") => {
                        match std::mem::replace(&mut field_state, ComplexFieldState::None) {
                            ComplexFieldState::CollectingInstr(instr) => {
                                emit_docx_field(&instr, "", ctx, out);
                            }
                            ComplexFieldState::CollectingResult {
                                instr,
                                display_html,
                            } => {
                                emit_docx_field(&instr, &display_html, ctx, out);
                            }
                            ComplexFieldState::None => {}
                        }
                        continue;
                    }
                    _ => {}
                }

                match &mut field_state {
                    ComplexFieldState::CollectingInstr(instr) => {
                        for it in child
                            .children()
                            .filter(|n| n.is_element() && n.tag_name().name() == "instrText")
                        {
                            if let Some(t) = it.text()
                                && instr.len() < 4096
                            {
                                instr.push_str(t);
                            }
                        }
                    }
                    ComplexFieldState::CollectingResult { display_html, .. } => {
                        render_docx_run(child, ctx, display_html);
                    }
                    ComplexFieldState::None => {
                        render_docx_run(child, ctx, out);
                    }
                }
            }
            "fldSimple" => {
                let instr = word_attr(child, "instr").unwrap_or("");
                let mut inner = String::new();
                render_docx_inline_children(child, ctx, &mut inner);
                emit_docx_field(instr, &inner, ctx, out);
            }
            "hyperlink" => {
                let mut inner = String::new();
                render_docx_inline_children(child, ctx, &mut inner);
                if inner.is_empty() {
                    continue;
                }
                let rid = child
                    .attributes()
                    .find(|a| a.name() == "id")
                    .map(|a| a.value());
                let href = rid
                    .and_then(|id| ctx.rels.get(id))
                    .filter(|(target, is_ext, _)| *is_ext && is_safe_href(target))
                    .map(|(target, _, _)| target.as_str());
                let target_buf = match &mut field_state {
                    ComplexFieldState::CollectingResult { display_html, .. } => display_html,
                    _ => out,
                };
                if let Some(url) = href {
                    let _ = write!(
                        target_buf,
                        "<a href=\"{}\" rel=\"noopener noreferrer\">{inner}</a>",
                        escape_html(url)
                    );
                } else {
                    target_buf.push_str(&inner);
                }
            }
            "ins" => {
                let mut inner = String::new();
                render_docx_inline_children(child, ctx, &mut inner);
                if !inner.is_empty() {
                    if ctx.options.show_track_changes {
                        let _ = write!(out, "<ins class=\"ooxml-ins\">{inner}</ins>");
                    } else {
                        out.push_str(&inner);
                    }
                }
            }
            "del" => {
                if ctx.options.show_track_changes {
                    let mut inner = String::new();
                    for desc in child.descendants().filter(|n| n.is_element()) {
                        if matches!(desc.tag_name().name(), "delText" | "t")
                            && let Some(t) = desc.text()
                        {
                            inner.push_str(&escape_html(t));
                        }
                    }
                    if !inner.is_empty() {
                        let _ = write!(out, "<del class=\"ooxml-del\">{inner}</del>");
                    }
                }
            }
            "sdt" => {
                if let Some(content) = child
                    .children()
                    .find(|n| n.is_element() && n.tag_name().name() == "sdtContent")
                {
                    render_docx_inline_children(content, ctx, out);
                }
            }
            "oMath" | "oMathPara" => {
                let is_display = child.tag_name().name() == "oMathPara";
                let html = if ctx.options.prefer_mathml {
                    crate::omml::render_omml_mathml(child, is_display)
                } else {
                    crate::omml::render_omml_html(child, is_display)
                };
                if !html.is_empty() {
                    out.push_str(&html);
                }
            }
            _ => {}
        }
    }

    // Flush any unclosed complex field safely without dropping text.
    if let ComplexFieldState::CollectingResult {
        instr,
        display_html,
    } = field_state
    {
        emit_docx_field(&instr, &display_html, ctx, out);
    }
}

fn emit_docx_field(instr: &str, display_html: &str, ctx: &mut DocxContext<'_>, out: &mut String) {
    let trimmed = instr.trim();
    let mut tokens = trimmed.split_whitespace();
    let keyword = tokens.next().unwrap_or("FIELD").to_ascii_uppercase();

    if matches!(
        keyword.as_str(),
        "DDE" | "DDEAUTO" | "INCLUDETEXT" | "INCLUDEPICTURE" | "LINK" | "IMPORT"
    ) {
        let _ = write!(
            out,
            "<span class=\"ooxml-unrendered\">[遮断フィールド ({}): 原本確認要]</span>",
            escape_html(&keyword)
        );
        ctx.unrendered.push(UnrenderedObjectNotice {
            part: "word/document.xml".into(),
            kind: "blocked_field".into(),
            reason: format!(
                "active/external Word field '{keyword}' is never executed in Strict-CSP mode"
            ),
        });
        return;
    }

    let display_trimmed = display_html.trim();

    if keyword == "HYPERLINK" {
        let raw_url = tokens
            .next()
            .unwrap_or("")
            .trim_matches('"')
            .trim_matches('\'');
        if is_safe_href(raw_url) && !display_trimmed.is_empty() {
            let _ = write!(
                out,
                "<a href=\"{}\" rel=\"noopener noreferrer\">{display_trimmed}</a>",
                escape_html(raw_url)
            );
            return;
        }
        if !display_trimmed.is_empty() {
            out.push_str(display_trimmed);
            return;
        }
    }

    if keyword == "MERGEFIELD" {
        let field_name = tokens
            .next()
            .unwrap_or("項目")
            .trim_matches('"')
            .trim_matches('\'');
        let looks_placeholder = display_trimmed.is_empty()
            || (display_trimmed.starts_with('«') && display_trimmed.ends_with('»'));
        if !looks_placeholder {
            let _ = write!(
                out,
                "<span class=\"ooxml-field\" data-field-type=\"MERGEFIELD\">{display_trimmed}</span>"
            );
        } else {
            let _ = write!(
                out,
                "<span class=\"ooxml-field ooxml-field-unresolved\" data-field-type=\"MERGEFIELD\">[差込項目: {}]</span>",
                escape_html(field_name)
            );
            ctx.unrendered.push(UnrenderedObjectNotice {
                part: "word/document.xml".into(),
                kind: "merge_field".into(),
                reason: format!(
                    "unresolved Word MERGEFIELD '{field_name}' has no cached value; inspect original"
                ),
            });
        }
        return;
    }

    if !display_trimmed.is_empty() {
        let _ = write!(
            out,
            "<span class=\"ooxml-field\" data-field-type=\"{}\">{display_trimmed}</span>",
            escape_html(&keyword)
        );
    } else if !trimmed.is_empty() {
        let _ = write!(
            out,
            "<span class=\"ooxml-field ooxml-field-unresolved\" data-field-type=\"{}\">[未評価フィールド: {}]</span>",
            escape_html(&keyword),
            escape_html(&keyword)
        );
        ctx.unrendered.push(UnrenderedObjectNotice {
            part: "word/document.xml".into(),
            kind: "uncached_field".into(),
            reason: format!(
                "Word field '{keyword}' has no cached display value and is not dynamically evaluated"
            ),
        });
    }
}

fn render_docx_ruby(ruby: roxmltree::Node<'_, '_>, ctx: &mut DocxContext<'_>, out: &mut String) {
    let mut base_html = String::new();
    let mut rt_html = String::new();
    for child in ruby.children().filter(|n| n.is_element()) {
        match child.tag_name().name() {
            "rubyBase" => render_docx_inline_children(child, ctx, &mut base_html),
            "rt" => render_docx_inline_children(child, ctx, &mut rt_html),
            _ => {}
        }
    }
    if base_html.is_empty() && rt_html.is_empty() {
        return;
    }
    if rt_html.is_empty() {
        out.push_str(&base_html);
    } else {
        let _ = write!(
            out,
            "<ruby class=\"ooxml-ruby\"><rb>{base_html}</rb><rp>(</rp><rt>{rt_html}</rt><rp>)</rp></ruby>"
        );
    }
}

fn render_docx_run(run: roxmltree::Node<'_, '_>, ctx: &mut DocxContext<'_>, out: &mut String) {
    let mut bold = false;
    let mut italic = false;
    let mut underline = false;
    let mut strike = false;
    let mut tcy = false;
    let mut vert_align: Option<&str> = None;

    if let Some(rpr) = run
        .children()
        .find(|n| n.is_element() && n.tag_name().name() == "rPr")
    {
        for prop in rpr.children().filter(|n| n.is_element()) {
            let disabled = matches!(word_attr(prop, "val"), Some("0" | "false" | "none"));
            match prop.tag_name().name() {
                "b" | "bCs" if !disabled => bold = true,
                "i" | "iCs" if !disabled => italic = true,
                "u" if !disabled => underline = true,
                "strike" | "dstrike" if !disabled => strike = true,
                "vertAlign" => vert_align = word_attr(prop, "val"),
                "eastAsianLayout" => {
                    let combine = matches!(word_attr(prop, "combine"), Some("1" | "true"));
                    let vert = matches!(word_attr(prop, "vert"), Some("1" | "true"));
                    if combine || vert {
                        tcy = true;
                    }
                }
                _ => {}
            }
        }
    }

    let mut content = String::new();
    for child in run.children().filter(|n| n.is_element()) {
        match child.tag_name().name() {
            "t" => {
                if let Some(t) = child.text() {
                    content.push_str(&escape_html(t));
                }
            }
            "tab" => content.push_str("&#9;"),
            "br" => {
                if word_attr(child, "type") == Some("page") {
                    content.push_str("<span class=\"ooxml-page-break\" role=\"separator\"></span>");
                } else {
                    content.push_str("<br>");
                }
            }
            "cr" => content.push_str("<br>"),
            "ruby" => render_docx_ruby(child, ctx, &mut content),
            "footnoteReference" => {
                if let Some(id) = word_attr(child, "id") {
                    let _ = write!(out, "<sup>[{}]</sup>", escape_html(id));
                }
            }
            "endnoteReference" => {
                if let Some(id) = word_attr(child, "id") {
                    let _ = write!(out, "<sup>[E{}]</sup>", escape_html(id));
                }
            }
            "drawing" => render_docx_drawing(child, ctx, &mut content),
            "pict" | "object" => {
                content.push_str(
                    "<span class=\"ooxml-unrendered\">[未描画レガシー図形/OLEオブジェクト: 原本確認要]</span>",
                );
                ctx.unrendered.push(UnrenderedObjectNotice {
                    part: "word/document.xml".into(),
                    kind: "vml_or_ole".into(),
                    reason: "legacy VML picture or embedded OLE object omitted in Strict-CSP HTML"
                        .into(),
                });
            }
            _ => {}
        }
    }

    if content.is_empty() {
        return;
    }

    let mut wrapped = content;
    if tcy {
        wrapped = format!("<span class=\"ooxml-tcy\">{wrapped}</span>");
    }
    if strike {
        wrapped = format!("<s>{wrapped}</s>");
    }
    if underline {
        wrapped = format!("<u>{wrapped}</u>");
    }
    if italic {
        wrapped = format!("<em>{wrapped}</em>");
    }
    if bold {
        wrapped = format!("<strong>{wrapped}</strong>");
    }
    match vert_align {
        Some("superscript") => wrapped = format!("<sup>{wrapped}</sup>"),
        Some("subscript") => wrapped = format!("<sub>{wrapped}</sub>"),
        _ => {}
    }
    out.push_str(&wrapped);
}

fn render_docx_drawing(
    drawing: roxmltree::Node<'_, '_>,
    ctx: &mut DocxContext<'_>,
    out: &mut String,
) {
    let alt = drawing
        .descendants()
        .find(|n| n.is_element() && n.tag_name().name() == "docPr")
        .and_then(|n| n.attribute("descr").or_else(|| n.attribute("name")))
        .unwrap_or("埋込画像");

    let mut found_blip = false;
    for blip in drawing
        .descendants()
        .filter(|n| n.is_element() && n.tag_name().name() == "blip")
    {
        if let Some(rid) = blip
            .attributes()
            .find(|a| a.name() == "embed")
            .map(|a| a.value())
            && let Some((target, is_ext, _)) = ctx.rels.get(rid).cloned()
        {
            found_blip = true;
            if is_ext {
                out.push_str(
                    "<span class=\"ooxml-unrendered\">[外部参照画像を遮断しました]</span>",
                );
                continue;
            }
            if !ctx.options.embed_safe_images {
                let _ = write!(
                    out,
                    "<span class=\"ooxml-unrendered\">[画像: {}]</span>",
                    escape_html(&target)
                );
                continue;
            }
            match ctx.pkg.read_part_with_budget(&target, ctx.remaining_budget) {
                Ok(img_bytes) => {
                    let (mime, is_safe) = sniff_media_mime(&img_bytes);
                    let within_limits = img_bytes.len() <= ctx.options.max_embedded_image_bytes
                        && ctx.embedded_image_bytes.saturating_add(img_bytes.len())
                            <= ctx.options.max_total_embedded_image_bytes;
                    if is_safe && within_limits {
                        ctx.embedded_image_bytes += img_bytes.len();
                        let b64 = encode_base64(&img_bytes);
                        let _ = write!(
                            out,
                            "<img class=\"ooxml-img\" src=\"data:{mime};base64,{b64}\" alt=\"{}\">",
                            escape_html(alt)
                        );
                    } else {
                        let reason = if !is_safe {
                            format!(
                                "non-web media asset ({mime}) omitted in Strict-CSP HTML; inspect original"
                            )
                        } else {
                            "embedded image exceeded configured byte budget".into()
                        };
                        let _ = write!(
                            out,
                            "<span class=\"ooxml-unrendered\">[未描画画像 ({mime}): {}]</span>",
                            escape_html(&target)
                        );
                        ctx.unrendered.push(UnrenderedObjectNotice {
                            part: target,
                            kind: mime.to_owned(),
                            reason,
                        });
                    }
                }
                Err(err) => {
                    ctx.diagnostics
                        .push(format!("failed to read embedded image '{target}': {err}"));
                }
            }
        }
    }

    if !found_blip {
        if let Some(chart_ref) = drawing
            .descendants()
            .find(|n| n.is_element() && n.tag_name().name() == "chart")
            && let Some(rid) = chart_ref
                .attributes()
                .find(|a| a.name() == "id")
                .map(|a| a.value())
            && let Some((target, is_ext, _)) = ctx.rels.get(rid).cloned()
            && !is_ext
            && ctx.pkg.has_part(&target)
        {
            match ctx.pkg.read_part_with_budget(&target, ctx.remaining_budget) {
                Ok(chart_bytes) => {
                    match crate::chart_svg::parse_drawingml_chart(&chart_bytes, &ctx.options.limits)
                    {
                        Ok(Some(chart_data)) => {
                            out.push_str(&crate::chart_svg::render_chart_html_figure(&chart_data));
                            ctx.rendered_charts.insert(target);
                            return;
                        }
                        Ok(None) => {}
                        Err(err) => {
                            ctx.diagnostics
                                .push(format!("failed to parse DOCX chart '{target}': {err}"));
                        }
                    }
                }
                Err(err) => {
                    ctx.diagnostics
                        .push(format!("failed to read DOCX chart '{target}': {err}"));
                }
            }
        }
        // DrawingML chart, SmartArt, or vector shape without raster blip.
        let mut shape_text = String::new();
        for t in drawing
            .descendants()
            .filter(|n| n.is_element() && n.tag_name().name() == "t")
        {
            if let Some(txt) = t.text() {
                shape_text.push_str(txt);
            }
        }
        let cleaned = shape_text.trim();
        if !cleaned.is_empty() {
            let _ = write!(
                out,
                "<span class=\"ooxml-unrendered\">[図形テキスト: {}]</span>",
                escape_html(cleaned)
            );
        } else {
            out.push_str(
                "<span class=\"ooxml-unrendered\">[未描画図形/グラフ/SmartArt: 原本確認要]</span>",
            );
        }
    }
}

struct DocxCellData {
    html: String,
    colspan: usize,
    rowspan: usize,
    is_header: bool,
    covered: bool,
    classes: Vec<&'static str>,
}

fn inspect_docx_tc_pr_classes(tc_pr: roxmltree::Node<'_, '_>) -> Vec<&'static str> {
    let mut classes: Vec<&'static str> = Vec::new();
    for child in tc_pr.children().filter(|n| n.is_element()) {
        match child.tag_name().name() {
            "textDirection" => match word_attr(child, "val") {
                Some("tbRl" | "tbRlV") => classes.push("ooxml-cell-vertical-rl"),
                Some("btLr") => classes.push("ooxml-cell-vertical-lr"),
                _ => {}
            },
            "shd" => {
                if let Some(fill) = word_attr(child, "fill") {
                    let norm = fill.trim();
                    if !norm.is_empty()
                        && !norm.eq_ignore_ascii_case("auto")
                        && !norm.eq_ignore_ascii_case("ffffff")
                    {
                        classes.push("ooxml-cell-shaded");
                    }
                }
            }
            "vAlign" => match word_attr(child, "val") {
                Some("center") => classes.push("ooxml-valign-middle"),
                Some("bottom") => classes.push("ooxml-valign-bottom"),
                _ => {}
            },
            "tcBorders" => {
                let mut sides_checked = 0u8;
                let mut all_none = true;
                for side in child.children().filter(|n| n.is_element()) {
                    if matches!(
                        side.tag_name().name(),
                        "top" | "bottom" | "left" | "right" | "start" | "end"
                    ) {
                        sides_checked += 1;
                        if !matches!(word_attr(side, "val"), Some("none" | "nil")) {
                            all_none = false;
                        }
                    }
                }
                if sides_checked >= 4 && all_none {
                    classes.push("ooxml-cell-noborder");
                }
            }
            _ => {}
        }
    }
    classes
}

fn render_docx_table(tbl: roxmltree::Node<'_, '_>, ctx: &mut DocxContext<'_>, out: &mut String) {
    let mut grid: Vec<Vec<DocxCellData>> = Vec::new();
    let mut vmerge_anchors: BTreeMap<usize, (usize, usize)> = BTreeMap::new(); // logical_col -> (row_idx, cell_idx)

    for tr in tbl
        .children()
        .filter(|n| n.is_element() && n.tag_name().name() == "tr")
    {
        let is_header_row = tr
            .children()
            .find(|n| n.is_element() && n.tag_name().name() == "trPr")
            .is_some_and(|pr| {
                pr.children()
                    .any(|n| n.is_element() && n.tag_name().name() == "tblHeader")
            });

        let row_idx = grid.len();
        let mut row_cells = Vec::new();
        let mut logical_col = 0usize;

        for tc in tr
            .children()
            .filter(|n| n.is_element() && n.tag_name().name() == "tc")
        {
            let tc_pr = tc
                .children()
                .find(|n| n.is_element() && n.tag_name().name() == "tcPr");
            let colspan = tc_pr
                .and_then(|pr| {
                    pr.children()
                        .find(|n| n.is_element() && n.tag_name().name() == "gridSpan")
                })
                .and_then(|gs| word_attr(gs, "val"))
                .and_then(|v| v.parse::<usize>().ok())
                .filter(|n| (1..=64).contains(n))
                .unwrap_or(1);
            let vmerge = tc_pr
                .and_then(|pr| {
                    pr.children()
                        .find(|n| n.is_element() && n.tag_name().name() == "vMerge")
                })
                .map(|vm| word_attr(vm, "val").unwrap_or("continue"));
            let cell_classes = tc_pr.map(inspect_docx_tc_pr_classes).unwrap_or_default();

            let mut cell_html = String::new();
            render_docx_block_children(tc, ctx, &mut cell_html, 128);

            let mut covered = false;
            match vmerge {
                Some("restart") => {
                    let cell_idx = row_cells.len();
                    for c in logical_col..logical_col + colspan {
                        vmerge_anchors.insert(c, (row_idx, cell_idx));
                    }
                }
                Some(_) => {
                    if let Some(&(anchor_row, anchor_cell)) = vmerge_anchors.get(&logical_col)
                        && let Some(r) = grid.get_mut(anchor_row)
                        && let Some(c) = r.get_mut(anchor_cell)
                    {
                        c.rowspan += 1;
                        covered = true;
                    }
                }
                None => {
                    for c in logical_col..logical_col + colspan {
                        vmerge_anchors.remove(&c);
                    }
                }
            }

            row_cells.push(DocxCellData {
                html: cell_html,
                colspan,
                rowspan: 1,
                is_header: is_header_row,
                covered,
                classes: cell_classes,
            });
            logical_col += colspan;
        }
        grid.push(row_cells);
    }

    if grid.is_empty() {
        return;
    }

    out.push_str("<table>\n<tbody>\n");
    for row in grid {
        out.push_str("<tr>");
        for cell in row {
            if cell.covered {
                continue;
            }
            let tag = if cell.is_header { "th" } else { "td" };
            let _ = write!(out, "<{tag}");
            if !cell.classes.is_empty() {
                let _ = write!(out, " class=\"{}\"", cell.classes.join(" "));
            }
            if cell.colspan > 1 {
                let _ = write!(out, " colspan=\"{}\"", cell.colspan);
            }
            if cell.rowspan > 1 {
                let _ = write!(out, " rowspan=\"{}\"", cell.rowspan);
            }
            let _ = write!(out, ">{}</{tag}>", cell.html.trim());
        }
        out.push_str("</tr>\n");
    }
    out.push_str("</tbody>\n</table>\n");
}

fn parse_docx_heading_styles(
    pkg: &OpcPackage<'_>,
    options: &OoxmlRenderOptions,
    remaining_budget: &mut usize,
) -> BTreeMap<String, u8> {
    let mut map = BTreeMap::new();
    if !pkg.has_part("word/styles.xml") {
        return map;
    }
    let Ok(xml) = read_safe_xml(
        pkg,
        "word/styles.xml",
        options.limits.max_xml_nodes,
        remaining_budget,
    ) else {
        return map;
    };
    let Ok(doc) = parse_roxml_bounded(&xml, options.limits.max_xml_nodes) else {
        return map;
    };
    for style in doc
        .descendants()
        .filter(|n| n.is_element() && n.tag_name().name() == "style")
    {
        let Some(style_id) = word_attr(style, "styleId") else {
            continue;
        };
        let outline = style
            .descendants()
            .find(|n| n.is_element() && n.tag_name().name() == "outlineLvl")
            .and_then(|n| word_attr(n, "val"))
            .and_then(|v| v.parse::<u8>().ok())
            .map(|lvl| (lvl + 1).min(6));
        if let Some(level) = outline {
            map.insert(style_id.to_owned(), level);
            continue;
        }
        let style_name = style
            .children()
            .find(|n| n.is_element() && n.tag_name().name() == "name")
            .and_then(|n| word_attr(n, "val"))
            .unwrap_or("");
        if let Some(level) = heading_level_from_name(style_name) {
            map.insert(style_id.to_owned(), level);
        }
    }
    map
}

fn resolve_heading_level(style_id: &str, styles_map: &BTreeMap<String, u8>) -> Option<u8> {
    if let Some(&lvl) = styles_map.get(style_id) {
        return Some(lvl);
    }
    heading_level_from_name(style_id)
}

fn heading_level_from_name(name: &str) -> Option<u8> {
    let low = name.trim().to_ascii_lowercase();
    if low == "title" || low == "表題" {
        return Some(1);
    }
    if low == "subtitle" || low == "副題" {
        return Some(2);
    }
    for prefix in ["heading ", "heading", "見出し ", "見出し"] {
        if let Some(rest) = low.strip_prefix(prefix)
            && let Ok(n) = rest.trim().parse::<u8>()
            && (1..=6).contains(&n)
        {
            return Some(n);
        }
    }
    None
}

fn parse_docx_numbering(
    pkg: &OpcPackage<'_>,
    options: &OoxmlRenderOptions,
    remaining_budget: &mut usize,
) -> BTreeMap<String, bool> {
    let mut result = BTreeMap::new();
    if !pkg.has_part("word/numbering.xml") {
        return result;
    }
    let Ok(xml) = read_safe_xml(
        pkg,
        "word/numbering.xml",
        options.limits.max_xml_nodes,
        remaining_budget,
    ) else {
        return result;
    };
    let Ok(doc) = parse_roxml_bounded(&xml, options.limits.max_xml_nodes) else {
        return result;
    };

    let mut abstract_ordered: BTreeMap<String, bool> = BTreeMap::new();
    for abs in doc
        .descendants()
        .filter(|n| n.is_element() && n.tag_name().name() == "abstractNum")
    {
        let Some(abs_id) = word_attr(abs, "abstractNumId") else {
            continue;
        };
        let ordered = abs
            .descendants()
            .find(|n| n.is_element() && n.tag_name().name() == "numFmt")
            .and_then(|n| word_attr(n, "val"))
            .is_some_and(|fmt| fmt != "bullet" && fmt != "none");
        abstract_ordered.insert(abs_id.to_owned(), ordered);
    }

    for num in doc
        .descendants()
        .filter(|n| n.is_element() && n.tag_name().name() == "num")
    {
        let Some(num_id) = word_attr(num, "numId") else {
            continue;
        };
        let abs_id = num
            .children()
            .find(|n| n.is_element() && n.tag_name().name() == "abstractNumId")
            .and_then(|n| word_attr(n, "val"));
        if let Some(aid) = abs_id
            && let Some(&ordered) = abstract_ordered.get(aid)
        {
            result.insert(num_id.to_owned(), ordered);
        }
    }
    result
}

// ---------------------------------------------------------------------------
// XLSX renderer
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
enum XlsxNumKind {
    #[default]
    General,
    GroupedInt,
    GroupedDecimal,
    CurrencyJpy,
    CurrencyYenSuffix,
    CurrencyUsd,
    Date,
    DateTime,
    WarekiDate,
    Percent,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
struct XlsxCellStyle {
    num_kind: XlsxNumKind,
    bold: bool,
    italic: bool,
    shaded: bool,
    align: Option<&'static str>,
}

struct XlsxCellEntry {
    text: String,
    is_num: bool,
    uncached: bool,
    style: XlsxCellStyle,
}

struct XlsxCommentItem {
    cell_ref: String,
    author: String,
    text: String,
}

#[allow(clippy::too_many_arguments)]
fn render_xlsx_body(
    pkg: &OpcPackage<'_>,
    wb_path: &str,
    options: &OoxmlRenderOptions,
    remaining_budget: &mut usize,
    out: &mut String,
    unrendered: &mut Vec<UnrenderedObjectNotice>,
    diagnostics: &mut Vec<String>,
) -> Result<(), OoxmlError> {
    let wb_xml = read_safe_xml(pkg, wb_path, options.limits.max_xml_nodes, remaining_budget)?;
    let wb_doc = parse_roxml_bounded(&wb_xml, options.limits.max_xml_nodes)?;
    let wb_rels = pkg
        .parse_rels(&rels_path_for_part(wb_path), remaining_budget)
        .unwrap_or_default();
    let rel_map: BTreeMap<String, String> = wb_rels
        .into_iter()
        .filter_map(|r| {
            if r.target_mode_external {
                None
            } else {
                r.resolved_target.map(|t| (r.id, t))
            }
        })
        .collect();

    let date_1904 = wb_doc
        .descendants()
        .find(|n| n.is_element() && n.tag_name().name() == "workbookPr")
        .is_some_and(|n| matches!(n.attribute("date1904"), Some("1" | "true")));

    let shared_strings = load_xlsx_shared_strings(pkg, options, remaining_budget, diagnostics);
    let cell_styles = load_xlsx_cell_styles(pkg, options, remaining_budget);

    let mut hidden_sheet_names = Vec::new();
    let mut rendered_sheet_count = 0usize;
    let mut total_cells_rendered = 0usize;
    let mut embedded_image_bytes = 0usize;
    let mut rendered_charts: BTreeSet<String> = BTreeSet::new();

    let sheets: Vec<(String, String, Option<String>)> = wb_doc
        .descendants()
        .filter(|n| n.is_element() && n.tag_name().name() == "sheet")
        .map(|s| {
            let name = s.attribute("name").unwrap_or("(unnamed)").to_owned();
            let state = s.attribute("state").unwrap_or("visible").to_owned();
            let path = s
                .attributes()
                .find(|a| a.name() == "id")
                .and_then(|a| rel_map.get(a.value()))
                .cloned();
            (name, state, path)
        })
        .collect();

    for (name, state, _) in &sheets {
        if state != "visible" {
            hidden_sheet_names.push(format!("{name} ({state})"));
        }
    }

    if !hidden_sheet_names.is_empty() && !options.include_hidden_sheets {
        let _ = writeln!(
            out,
            "<div class=\"ooxml-banner ooxml-banner-warn\">非表示シートが {} 件含まれています（既定では非表示）: {}</div>",
            hidden_sheet_names.len(),
            escape_html(&hidden_sheet_names.join(", "))
        );
    }

    for (name, state, path_opt) in sheets {
        let is_hidden = state != "visible";
        if is_hidden && !options.include_hidden_sheets {
            continue;
        }
        let Some(spath) = path_opt else {
            continue;
        };
        if !pkg.has_part(&spath) {
            diagnostics.push(format!("missing worksheet part '{spath}'"));
            continue;
        }
        let sheet_xml = read_safe_xml(pkg, &spath, options.limits.max_xml_nodes, remaining_budget)?;
        let sheet_doc = parse_roxml_bounded(&sheet_xml, options.limits.max_xml_nodes)?;

        let is_landscape = sheet_doc
            .descendants()
            .find(|n| n.is_element() && n.tag_name().name() == "pageSetup")
            .is_some_and(|n| n.attribute("orientation") == Some("landscape"));

        let sheet_rels = pkg
            .parse_rels(&rels_path_for_part(&spath), remaining_budget)
            .unwrap_or_default();
        let mut drawing_paths: Vec<String> = Vec::new();
        let mut comment_paths: Vec<String> = Vec::new();
        for r in sheet_rels {
            if r.target_mode_external {
                continue;
            }
            let target = r.resolved_target.unwrap_or(r.target);
            if r.rel_type.ends_with("/drawing") {
                drawing_paths.push(target);
            } else if r.rel_type.ends_with("/comments") {
                comment_paths.push(target);
            }
        }
        drawing_paths.sort();
        drawing_paths.dedup();
        comment_paths.sort();
        comment_paths.dedup();

        let mut comments: Vec<XlsxCommentItem> = Vec::new();
        let mut commented_cells: BTreeSet<(usize, usize)> = BTreeSet::new();
        for cpath in &comment_paths {
            let loaded = load_xlsx_comments(pkg, cpath, options, remaining_budget);
            for item in loaded {
                if let Some(rc) = parse_a1_ref(&item.cell_ref) {
                    commented_cells.insert(rc);
                }
                comments.push(item);
            }
        }

        let mut section_cls = String::from("ooxml-sheet");
        if rendered_sheet_count > 0 {
            section_cls.push_str(" ooxml-sheet-break");
        }
        if is_landscape {
            section_cls.push_str(" ooxml-sheet-landscape");
        }
        rendered_sheet_count += 1;

        let _ = writeln!(out, "<section class=\"{section_cls}\">");
        out.push_str("<h2 class=\"ooxml-sheet-title\">");
        out.push_str(&escape_html(&name));
        if is_hidden {
            let _ = write!(
                out,
                "<span class=\"ooxml-badge-hidden\">非表示シート ({})</span>",
                escape_html(&state)
            );
        }
        if is_landscape {
            out.push_str("<span class=\"ooxml-badge-landscape\">横向き印刷</span>");
        }
        out.push_str("</h2>\n");

        render_xlsx_sheet_table(
            &sheet_doc,
            &name,
            &spath,
            &shared_strings,
            &cell_styles,
            &commented_cells,
            date_1904,
            options,
            &mut total_cells_rendered,
            out,
            unrendered,
            diagnostics,
        );

        for dpath in &drawing_paths {
            render_xlsx_drawing(
                pkg,
                dpath,
                options,
                &mut embedded_image_bytes,
                remaining_budget,
                out,
                unrendered,
                &mut rendered_charts,
                diagnostics,
            );
        }

        if !comments.is_empty() {
            out.push_str(
                "<aside class=\"ooxml-comments\">\n<h4>セルコメント（審査確認用開示）</h4>\n<ul>\n",
            );
            for item in comments {
                let meta = if item.author.is_empty() {
                    format!("[{}]", item.cell_ref)
                } else {
                    format!("[{} / {}]", item.cell_ref, item.author)
                };
                let _ = writeln!(
                    out,
                    "<li><span class=\"ooxml-comment-meta\">{}</span>{}</li>",
                    escape_html(&meta),
                    escape_html(&item.text)
                );
            }
            out.push_str("</ul>\n</aside>\n");
        }

        out.push_str("</section>\n");
        if out.len() >= options.max_output_bytes {
            break;
        }
    }

    if !rendered_charts.is_empty() {
        unrendered.retain(|item| !(item.kind == "chart" && rendered_charts.contains(&item.part)));
    }

    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn render_xlsx_drawing(
    pkg: &OpcPackage<'_>,
    drawing_path: &str,
    options: &OoxmlRenderOptions,
    embedded_image_bytes: &mut usize,
    remaining_budget: &mut usize,
    out: &mut String,
    unrendered: &mut Vec<UnrenderedObjectNotice>,
    rendered_charts: &mut BTreeSet<String>,
    diagnostics: &mut Vec<String>,
) {
    if !pkg.has_part(drawing_path) {
        return;
    }
    let Ok(dxml) = read_safe_xml(
        pkg,
        drawing_path,
        options.limits.max_xml_nodes,
        remaining_budget,
    ) else {
        diagnostics.push(format!("failed to read XLSX drawing '{drawing_path}'"));
        return;
    };
    let Ok(ddoc) = parse_roxml_bounded(&dxml, options.limits.max_xml_nodes) else {
        return;
    };
    let drels = pkg
        .parse_rels(&rels_path_for_part(drawing_path), remaining_budget)
        .unwrap_or_default();
    let mut rel_map: BTreeMap<String, (String, bool)> = BTreeMap::new();
    for r in drels {
        let target = if r.target_mode_external {
            r.target
        } else {
            r.resolved_target.unwrap_or(r.target)
        };
        rel_map.insert(r.id, (target, r.target_mode_external));
    }

    // 1. Render embedded DrawingML charts.
    for chart_ref in ddoc
        .descendants()
        .filter(|n| n.is_element() && n.tag_name().name() == "chart")
        .take(32)
    {
        if let Some(rid) = chart_ref
            .attributes()
            .find(|a| a.name() == "id")
            .map(|a| a.value())
            && let Some((target, is_ext)) = rel_map.get(rid)
        {
            if *is_ext {
                out.push_str(
                    "<div class=\"ooxml-unrendered\">[外部参照グラフを遮断しました]</div>\n",
                );
                continue;
            }
            if pkg.has_part(target) {
                match pkg.read_part_with_budget(target, remaining_budget) {
                    Ok(chart_bytes) => {
                        match crate::chart_svg::parse_drawingml_chart(&chart_bytes, &options.limits)
                        {
                            Ok(Some(chart_data)) => {
                                out.push_str(&crate::chart_svg::render_chart_html_figure(
                                    &chart_data,
                                ));
                                out.push('\n');
                                rendered_charts.insert(target.clone());
                            }
                            Ok(None) => {
                                out.push_str("<div class=\"ooxml-unrendered\">[未対応形式のグラフ: 原本確認要]</div>\n");
                            }
                            Err(err) => {
                                diagnostics
                                    .push(format!("failed to parse XLSX chart '{target}': {err}"));
                            }
                        }
                    }
                    Err(err) => {
                        diagnostics.push(format!("failed to read XLSX chart '{target}': {err}"));
                    }
                }
            }
        }
    }

    // 2. Render embedded safe web images.
    for pic in ddoc
        .descendants()
        .filter(|n| n.is_element() && n.tag_name().name() == "pic")
        .take(64)
    {
        let alt = pic
            .descendants()
            .find(|n| n.is_element() && n.tag_name().name() == "cNvPr")
            .and_then(|n| n.attribute("descr").or_else(|| n.attribute("name")))
            .unwrap_or("シート埋込画像");
        for blip in pic
            .descendants()
            .filter(|n| n.is_element() && n.tag_name().name() == "blip")
        {
            if let Some(rid) = blip
                .attributes()
                .find(|a| a.name() == "embed")
                .map(|a| a.value())
                && let Some((target, is_ext)) = rel_map.get(rid)
            {
                if *is_ext {
                    out.push_str(
                        "<div class=\"ooxml-unrendered\">[外部参照画像を遮断しました]</div>\n",
                    );
                    continue;
                }
                if !options.embed_safe_images {
                    let _ = writeln!(
                        out,
                        "<div class=\"ooxml-unrendered\">[画像: {}]</div>",
                        escape_html(target)
                    );
                    continue;
                }
                match pkg.read_part_with_budget(target, remaining_budget) {
                    Ok(img_bytes) => {
                        let (mime, is_safe) = sniff_media_mime(&img_bytes);
                        let within_limits = img_bytes.len() <= options.max_embedded_image_bytes
                            && embedded_image_bytes.saturating_add(img_bytes.len())
                                <= options.max_total_embedded_image_bytes;
                        if is_safe && within_limits {
                            *embedded_image_bytes += img_bytes.len();
                            let b64 = encode_base64(&img_bytes);
                            let _ = writeln!(
                                out,
                                "<figure class=\"ooxml-sheet-image\"><img class=\"ooxml-img\" src=\"data:{mime};base64,{b64}\" alt=\"{}\"></figure>",
                                escape_html(alt)
                            );
                        } else {
                            let reason = if !is_safe {
                                format!(
                                    "non-web media asset ({mime}) omitted in Strict-CSP HTML; inspect original"
                                )
                            } else {
                                "embedded sheet image exceeded configured byte budget".into()
                            };
                            let _ = writeln!(
                                out,
                                "<div class=\"ooxml-unrendered\">[未描画画像 ({mime}): {}]</div>",
                                escape_html(target)
                            );
                            unrendered.push(UnrenderedObjectNotice {
                                part: target.clone(),
                                kind: mime.to_owned(),
                                reason,
                            });
                        }
                    }
                    Err(err) => {
                        diagnostics
                            .push(format!("failed to read XLSX sheet image '{target}': {err}"));
                    }
                }
            }
        }
    }
}

fn load_xlsx_comments(
    pkg: &OpcPackage<'_>,
    comment_path: &str,
    options: &OoxmlRenderOptions,
    remaining_budget: &mut usize,
) -> Vec<XlsxCommentItem> {
    if !pkg.has_part(comment_path) {
        return Vec::new();
    }
    let Ok(xml) = read_safe_xml(
        pkg,
        comment_path,
        options.limits.max_xml_nodes,
        remaining_budget,
    ) else {
        return Vec::new();
    };
    let Ok(doc) = parse_roxml_bounded(&xml, options.limits.max_xml_nodes) else {
        return Vec::new();
    };

    let authors: Vec<String> = doc
        .descendants()
        .filter(|n| n.is_element() && n.tag_name().name() == "author")
        .map(|n| n.text().unwrap_or("").trim().to_owned())
        .collect();

    let mut out = Vec::new();
    for cnode in doc
        .descendants()
        .filter(|n| n.is_element() && n.tag_name().name() == "comment")
        .take(256)
    {
        let cell_ref = cnode.attribute("ref").unwrap_or("").trim().to_owned();
        let author = cnode
            .attribute("authorId")
            .and_then(|s| s.parse::<usize>().ok())
            .and_then(|i| authors.get(i))
            .cloned()
            .unwrap_or_default();
        let mut text = String::new();
        for t in cnode
            .descendants()
            .filter(|n| n.is_element() && n.tag_name().name() == "t")
        {
            if let Some(s) = t.text() {
                text.push_str(s);
            }
        }
        let cleaned = text.trim();
        if !cleaned.is_empty() {
            out.push(XlsxCommentItem {
                cell_ref,
                author,
                text: cleaned.to_owned(),
            });
        }
    }
    out
}

#[allow(clippy::too_many_arguments)]
fn render_xlsx_sheet_table(
    doc: &roxmltree::Document<'_>,
    sheet_name: &str,
    sheet_path: &str,
    shared_strings: &[String],
    cell_styles: &[XlsxCellStyle],
    commented_cells: &BTreeSet<(usize, usize)>,
    date_1904: bool,
    options: &OoxmlRenderOptions,
    total_cells_rendered: &mut usize,
    out: &mut String,
    unrendered: &mut Vec<UnrenderedObjectNotice>,
    diagnostics: &mut Vec<String>,
) {
    // Parse `<mergeCells><mergeCell ref="A1:C2"/></mergeCells>`.
    let mut merge_spans: BTreeMap<(usize, usize), (usize, usize)> = BTreeMap::new(); // (r, c) -> (rowspan, colspan)
    let mut merge_covered: BTreeSet<(usize, usize)> = BTreeSet::new();
    for mc in doc
        .descendants()
        .filter(|n| n.is_element() && n.tag_name().name() == "mergeCell")
    {
        if let Some(ref_attr) = mc.attribute("ref")
            && let Some((start_ref, end_ref)) = ref_attr.split_once(':')
            && let (Some((r1, c1)), Some((r2, c2))) =
                (parse_a1_ref(start_ref), parse_a1_ref(end_ref))
            && r2 >= r1
            && c2 >= c1
            && r2 - r1 < 500
            && c2 - c1 < 64
        {
            merge_spans.insert((r1, c1), (r2 - r1 + 1, c2 - c1 + 1));
            for r in r1..=r2 {
                for c in c1..=c2 {
                    if (r, c) != (r1, c1) {
                        merge_covered.insert((r, c));
                    }
                }
            }
        }
    }

    // Collect non-empty cells bounded by limits (neutralizes `XFD1048576` empty-cell bombs).
    let mut cells: BTreeMap<(usize, usize), XlsxCellEntry> = BTreeMap::new();
    let mut max_row = 0usize;
    let mut max_col = 0usize;
    let mut uncached_formulas = 0usize;
    let mut truncated = false;
    let mut rows_seen = 0usize;

    for row in doc
        .descendants()
        .filter(|n| n.is_element() && n.tag_name().name() == "row")
    {
        rows_seen += 1;
        if rows_seen > options.max_rows_per_sheet {
            truncated = true;
            break;
        }
        let declared_r = row
            .attribute("r")
            .and_then(|v| v.parse::<usize>().ok())
            .unwrap_or(rows_seen);
        let mut col_seq = 0usize;
        for cell in row
            .children()
            .filter(|n| n.is_element() && n.tag_name().name() == "c")
        {
            col_seq += 1;
            let (r_idx, c_idx) = cell
                .attribute("r")
                .and_then(parse_a1_ref)
                .unwrap_or((declared_r, col_seq));

            let cell_type = cell.attribute("t").unwrap_or("");
            let style_idx = cell.attribute("s").and_then(|s| s.parse::<usize>().ok());
            let style = style_idx
                .and_then(|idx| cell_styles.get(idx).copied())
                .unwrap_or_default();
            let has_formula = cell
                .children()
                .any(|n| n.is_element() && n.tag_name().name() == "f");
            let raw_val = cell
                .children()
                .find(|n| n.is_element() && n.tag_name().name() == "v")
                .and_then(|n| n.text())
                .map(str::trim);

            let mut is_num = false;
            let display = match cell_type {
                "s" => raw_val
                    .and_then(|v| v.parse::<usize>().ok())
                    .and_then(|i| shared_strings.get(i))
                    .cloned()
                    .unwrap_or_default(),
                "inlineStr" => {
                    let mut s = String::new();
                    for t in cell
                        .descendants()
                        .filter(|n| n.is_element() && n.tag_name().name() == "t")
                    {
                        if let Some(txt) = t.text() {
                            s.push_str(txt);
                        }
                    }
                    s
                }
                "b" => match raw_val {
                    Some("1") => "TRUE".into(),
                    Some("0") => "FALSE".into(),
                    _ => String::new(),
                },
                "str" | "e" => raw_val.unwrap_or("").to_owned(),
                _ => {
                    if let Some(v) = raw_val
                        && !v.is_empty()
                    {
                        is_num = matches!(
                            style.num_kind,
                            XlsxNumKind::General
                                | XlsxNumKind::GroupedInt
                                | XlsxNumKind::GroupedDecimal
                                | XlsxNumKind::CurrencyJpy
                                | XlsxNumKind::CurrencyYenSuffix
                                | XlsxNumKind::CurrencyUsd
                                | XlsxNumKind::Percent
                        );
                        format_xlsx_number(v, style.num_kind, date_1904)
                    } else {
                        String::new()
                    }
                }
            };

            let uncached = has_formula && raw_val.is_none_or(str::is_empty);
            if uncached {
                uncached_formulas += 1;
            }
            if display.trim().is_empty() && !uncached && !commented_cells.contains(&(r_idx, c_idx))
            {
                continue;
            }

            if r_idx > options.max_rows_per_sheet || c_idx > options.max_cols_per_sheet {
                truncated = true;
                continue;
            }
            if *total_cells_rendered >= options.max_cells_total {
                truncated = true;
                break;
            }
            *total_cells_rendered += 1;
            max_row = max_row.max(r_idx);
            max_col = max_col.max(c_idx);
            cells.insert(
                (r_idx, c_idx),
                XlsxCellEntry {
                    text: display,
                    is_num,
                    uncached,
                    style,
                },
            );
        }
        if truncated && *total_cells_rendered >= options.max_cells_total {
            break;
        }
    }

    if uncached_formulas > 0 {
        unrendered.push(UnrenderedObjectNotice {
            part: sheet_path.to_owned(),
            kind: "uncached_formula".into(),
            reason: format!(
                "{uncached_formulas} formula cell(s) in sheet '{sheet_name}' lack cached values"
            ),
        });
    }

    if max_row == 0 || max_col == 0 {
        out.push_str("<p>（空のシート）</p>\n");
        return;
    }

    out.push_str("<table>\n<tbody>\n");
    for r in 1..=max_row {
        out.push_str("<tr>");
        for c in 1..=max_col {
            if merge_covered.contains(&(r, c)) {
                continue;
            }
            let span = merge_spans.get(&(r, c)).copied();
            let entry = cells.get(&(r, c));
            let mut classes: Vec<&str> = Vec::new();
            if let Some(cell) = entry {
                if cell.is_num {
                    classes.push("ooxml-num");
                }
                if cell.style.bold {
                    classes.push("ooxml-cell-bold");
                }
                if cell.style.italic {
                    classes.push("ooxml-cell-italic");
                }
                if cell.style.shaded {
                    classes.push("ooxml-cell-shaded");
                }
                if let Some(align_cls) = cell.style.align {
                    classes.push(align_cls);
                }
            }
            out.push_str("<td");
            if !classes.is_empty() {
                let _ = write!(out, " class=\"{}\"", classes.join(" "));
            }
            if let Some((rs, cs)) = span {
                if cs > 1 {
                    let _ = write!(out, " colspan=\"{cs}\"");
                }
                if rs > 1 {
                    let _ = write!(out, " rowspan=\"{rs}\"");
                }
            }
            out.push('>');
            if let Some(cell) = entry {
                if cell.uncached {
                    out.push_str("<span class=\"ooxml-uncached\">[未評価数式]</span>");
                } else {
                    out.push_str(&escape_html(&cell.text));
                }
            }
            if commented_cells.contains(&(r, c)) {
                out.push_str("<sup class=\"ooxml-comment-ref\">[注]</sup>");
            }
            out.push_str("</td>");
        }
        out.push_str("</tr>\n");
    }
    out.push_str("</tbody>\n</table>\n");

    if truncated {
        diagnostics.push(format!(
            "Excel worksheet '{sheet_name}' output truncated by bounded limits"
        ));
        out.push_str(
            "<div class=\"ooxml-banner ooxml-banner-warn\">シートの一部が上限により省略されました（原本確認要）。</div>\n",
        );
    }
}

fn load_xlsx_shared_strings(
    pkg: &OpcPackage<'_>,
    options: &OoxmlRenderOptions,
    remaining_budget: &mut usize,
    diagnostics: &mut Vec<String>,
) -> Vec<String> {
    if !pkg.has_part("xl/sharedStrings.xml") {
        return Vec::new();
    }
    let Ok(xml) = read_safe_xml(
        pkg,
        "xl/sharedStrings.xml",
        options.limits.max_xml_nodes,
        remaining_budget,
    ) else {
        diagnostics.push("failed to parse xl/sharedStrings.xml during render".into());
        return Vec::new();
    };
    let Ok(doc) = parse_roxml_bounded(&xml, options.limits.max_xml_nodes) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for si in doc
        .descendants()
        .filter(|n| n.is_element() && n.tag_name().name() == "si")
        .take(200_000)
    {
        let mut s = String::new();
        for t in si
            .descendants()
            .filter(|n| n.is_element() && n.tag_name().name() == "t")
        {
            if let Some(txt) = t.text() {
                s.push_str(txt);
            }
        }
        out.push(s);
    }
    out
}

fn load_xlsx_cell_styles(
    pkg: &OpcPackage<'_>,
    options: &OoxmlRenderOptions,
    remaining_budget: &mut usize,
) -> Vec<XlsxCellStyle> {
    if !pkg.has_part("xl/styles.xml") {
        return Vec::new();
    }
    let Ok(xml) = read_safe_xml(
        pkg,
        "xl/styles.xml",
        options.limits.max_xml_nodes,
        remaining_budget,
    ) else {
        return Vec::new();
    };
    let Ok(doc) = parse_roxml_bounded(&xml, options.limits.max_xml_nodes) else {
        return Vec::new();
    };

    let mut custom_fmts: BTreeMap<u32, String> = BTreeMap::new();
    for nf in doc
        .descendants()
        .filter(|n| n.is_element() && n.tag_name().name() == "numFmt")
    {
        if let (Some(id_s), Some(code)) = (nf.attribute("numFmtId"), nf.attribute("formatCode"))
            && let Ok(id) = id_s.parse::<u32>()
        {
            custom_fmts.insert(id, code.to_owned());
        }
    }

    // Parse fonts (bold, italic)
    let mut fonts: Vec<(bool, bool)> = Vec::new();
    if let Some(fonts_node) = doc
        .descendants()
        .find(|n| n.is_element() && n.tag_name().name() == "fonts")
    {
        for f in fonts_node
            .children()
            .filter(|n| n.is_element() && n.tag_name().name() == "font")
        {
            let bold = f
                .children()
                .find(|n| n.is_element() && n.tag_name().name() == "b")
                .is_some_and(|b| !matches!(b.attribute("val"), Some("0" | "false")));
            let italic = f
                .children()
                .find(|n| n.is_element() && n.tag_name().name() == "i")
                .is_some_and(|i| !matches!(i.attribute("val"), Some("0" | "false")));
            fonts.push((bold, italic));
        }
    }

    // Parse fills (whether non-white solid fill is applied)
    let mut fills_shaded: Vec<bool> = Vec::new();
    if let Some(fills_node) = doc
        .descendants()
        .find(|n| n.is_element() && n.tag_name().name() == "fills")
    {
        for fill in fills_node
            .children()
            .filter(|n| n.is_element() && n.tag_name().name() == "fill")
        {
            let shaded = fill
                .children()
                .find(|n| n.is_element() && n.tag_name().name() == "patternFill")
                .is_some_and(|pf| {
                    let pt = pf.attribute("patternType").unwrap_or("none");
                    if pt != "solid" {
                        return false;
                    }
                    let fg = pf
                        .children()
                        .find(|n| n.is_element() && n.tag_name().name() == "fgColor");
                    match fg.and_then(|c| c.attribute("rgb")) {
                        Some(rgb) => {
                            !rgb.eq_ignore_ascii_case("FFFFFFFF")
                                && !rgb.eq_ignore_ascii_case("00FFFFFF")
                        }
                        None => fg.is_some(),
                    }
                });
            fills_shaded.push(shaded);
        }
    }

    let mut out = Vec::new();
    if let Some(cell_xfs) = doc
        .descendants()
        .find(|n| n.is_element() && n.tag_name().name() == "cellXfs")
    {
        for xf in cell_xfs
            .children()
            .filter(|n| n.is_element() && n.tag_name().name() == "xf")
        {
            let id = xf
                .attribute("numFmtId")
                .and_then(|s| s.parse::<u32>().ok())
                .unwrap_or(0);
            let num_kind = classify_xlsx_num_fmt(id, custom_fmts.get(&id).map(String::as_str));
            let font_id = xf.attribute("fontId").and_then(|s| s.parse::<usize>().ok());
            let (bold, italic) = font_id
                .and_then(|i| fonts.get(i).copied())
                .unwrap_or((false, false));
            let fill_id = xf.attribute("fillId").and_then(|s| s.parse::<usize>().ok());
            let shaded = fill_id
                .and_then(|i| fills_shaded.get(i).copied())
                .unwrap_or(false);
            let align = xf
                .children()
                .find(|n| n.is_element() && n.tag_name().name() == "alignment")
                .and_then(|a| a.attribute("horizontal"))
                .and_then(|h| match h {
                    "center" | "centerContinuous" => Some("ooxml-align-center"),
                    "right" => Some("ooxml-align-right"),
                    "left" => Some("ooxml-align-left"),
                    "justify" => Some("ooxml-align-justify"),
                    _ => None,
                });
            out.push(XlsxCellStyle {
                num_kind,
                bold,
                italic,
                shaded,
                align,
            });
        }
    }
    out
}

fn classify_xlsx_num_fmt(id: u32, custom_code: Option<&str>) -> XlsxNumKind {
    if let Some(code) = custom_code {
        let low = code.to_ascii_lowercase();
        if low.contains('%') {
            return XlsxNumKind::Percent;
        }
        if low.contains("ggg") || (low.contains("ge") && (low.contains('m') || low.contains('年')))
        {
            return XlsxNumKind::WarekiDate;
        }
        if code.contains('¥') || code.contains('￥') || low.contains("\\¥") {
            return XlsxNumKind::CurrencyJpy;
        }
        if code.contains('円') && (code.contains('#') || code.contains('0')) {
            return XlsxNumKind::CurrencyYenSuffix;
        }
        if code.contains('$') && !low.contains("[$-") && (code.contains('#') || code.contains('0'))
        {
            return XlsxNumKind::CurrencyUsd;
        }
        let has_date = low.contains('y') || low.contains('d') || code.contains('年');
        let has_time = low.contains('h') || low.contains(":mm") || low.contains("ss");
        if has_date && has_time {
            return XlsxNumKind::DateTime;
        }
        if has_date {
            return XlsxNumKind::Date;
        }
        if code.contains("#,##0.0") {
            return XlsxNumKind::GroupedDecimal;
        }
        if code.contains("#,##0") {
            return XlsxNumKind::GroupedInt;
        }
    }
    match id {
        3 | 37 | 38 => XlsxNumKind::GroupedInt,
        4 | 39 | 40 => XlsxNumKind::GroupedDecimal,
        9 | 10 => XlsxNumKind::Percent,
        27..=31 | 36 | 50..=58 => XlsxNumKind::WarekiDate,
        14..=17 | 32..=35 => XlsxNumKind::Date,
        18..=22 | 45..=47 => XlsxNumKind::DateTime,
        _ => XlsxNumKind::General,
    }
}

fn format_xlsx_number(raw: &str, kind: XlsxNumKind, date_1904: bool) -> String {
    let Ok(val) = raw.parse::<f64>() else {
        return raw.to_owned();
    };
    if !val.is_finite() {
        return raw.to_owned();
    }
    match kind {
        XlsxNumKind::Percent => format!("{:.1}%", val * 100.0),
        XlsxNumKind::GroupedInt => format_grouped_int(val.round() as i64),
        XlsxNumKind::GroupedDecimal => format_grouped_decimal(val),
        XlsxNumKind::CurrencyJpy => {
            if val < 0.0 {
                format!("-¥{}", format_grouped_int((-val).round() as i64))
            } else {
                format!("¥{}", format_grouped_int(val.round() as i64))
            }
        }
        XlsxNumKind::CurrencyYenSuffix => {
            format!("{}円", format_grouped_int(val.round() as i64))
        }
        XlsxNumKind::CurrencyUsd => {
            if val < 0.0 {
                format!("-${}", format_grouped_decimal(-val))
            } else {
                format!("${}", format_grouped_decimal(val))
            }
        }
        XlsxNumKind::Date => {
            excel_serial_to_iso(val, date_1904, false).unwrap_or_else(|| raw.to_owned())
        }
        XlsxNumKind::DateTime => {
            excel_serial_to_iso(val, date_1904, true).unwrap_or_else(|| raw.to_owned())
        }
        XlsxNumKind::WarekiDate => {
            excel_serial_to_wareki(val, date_1904).unwrap_or_else(|| raw.to_owned())
        }
        XlsxNumKind::General => raw.to_owned(),
    }
}

fn format_grouped_int(n: i64) -> String {
    let neg = n < 0;
    let digits = n.unsigned_abs().to_string();
    let mut out = String::with_capacity(digits.len() + digits.len() / 3 + 1);
    if neg {
        out.push('-');
    }
    let len = digits.len();
    for (i, ch) in digits.chars().enumerate() {
        if i > 0 && (len - i).is_multiple_of(3) {
            out.push(',');
        }
        out.push(ch);
    }
    out
}

fn format_grouped_decimal(val: f64) -> String {
    let neg = val < 0.0;
    let fixed = format!("{:.2}", val.abs());
    let (int_part, frac_part) = fixed.split_once('.').unwrap_or((&fixed, "00"));
    let grouped = if let Ok(n) = int_part.parse::<i64>() {
        format_grouped_int(n)
    } else {
        int_part.to_owned()
    };
    if neg {
        format!("-{grouped}.{frac_part}")
    } else {
        format!("{grouped}.{frac_part}")
    }
}

fn excel_serial_to_ymd(serial: f64, date_1904: bool) -> Option<(i64, u32, u32, f64)> {
    if !(0.0..=2_958_465.0).contains(&serial) {
        return None;
    }
    let whole_days = serial.floor() as i64;
    let frac = serial - serial.floor();

    // Days since 1970-01-01 (Unix epoch):
    // 1900 system: serial 1 = 1900-01-01, with Lotus 1-2-3 fake 1900-02-29 at serial 60.
    // Offset from 1899-12-30 to 1970-01-01 is 25_569 days.
    // 1904 system: serial 0 = 1904-01-01 -> offset to 1970-01-01 is 24_107 days.
    let days_since_unix = if date_1904 {
        whole_days - 24_107
    } else if whole_days >= 60 {
        whole_days - 25_569
    } else {
        whole_days - 25_568
    };

    let (y, m, d) = civil_from_days(days_since_unix);
    Some((y, m, d, frac))
}

/// Convert an Excel serial date number into `YYYY-MM-DD` (or `YYYY-MM-DD HH:MM`).
fn excel_serial_to_iso(serial: f64, date_1904: bool, with_time: bool) -> Option<String> {
    let (y, m, d, frac) = excel_serial_to_ymd(serial, date_1904)?;
    if with_time {
        let total_minutes = (frac * 1440.0).round() as u32;
        let hh = (total_minutes / 60) % 24;
        let mm = total_minutes % 60;
        Some(format!("{y:04}-{m:02}-{d:02} {hh:02}:{mm:02}"))
    } else {
        Some(format!("{y:04}-{m:02}-{d:02}"))
    }
}

/// Convert an Excel serial date number into Japanese Wareki (`令和8年12月31日`, etc.).
fn excel_serial_to_wareki(serial: f64, date_1904: bool) -> Option<String> {
    let (y, m, d, _) = excel_serial_to_ymd(serial, date_1904)?;
    let key = (y, m, d);
    let era = if key >= (2019, 5, 1) {
        Some(("令和", y - 2018))
    } else if key >= (1989, 1, 8) {
        Some(("平成", y - 1988))
    } else if key >= (1926, 12, 25) {
        Some(("昭和", y - 1925))
    } else if key >= (1912, 7, 30) {
        Some(("大正", y - 1911))
    } else if key >= (1868, 1, 25) {
        Some(("明治", y - 1867))
    } else {
        None
    };
    match era {
        Some((name, 1)) => Some(format!("{name}元年{m}月{d}日")),
        Some((name, ey)) => Some(format!("{name}{ey}年{m}月{d}日")),
        None => Some(format!("{y:04}-{m:02}-{d:02}")),
    }
}

/// Howard Hinnant's civil-from-days algorithm (pure arithmetic, no external date crate needed).
fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = y + i64::from(m <= 2);
    (y, m as u32, d as u32)
}

// ---------------------------------------------------------------------------
// Shared utilities
// ---------------------------------------------------------------------------

fn read_safe_xml(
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

fn extract_core_title(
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

fn collect_package_unrendered_notices(pkg: &OpcPackage<'_>) -> Vec<UnrenderedObjectNotice> {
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

fn dedup_unrendered(items: &mut Vec<UnrenderedObjectNotice>) {
    let mut seen = BTreeSet::new();
    items.retain(|item| seen.insert((item.part.clone(), item.kind.clone())));
}

fn word_attr<'a>(node: roxmltree::Node<'a, '_>, local_name: &str) -> Option<&'a str> {
    node.attributes()
        .find(|a| a.name() == local_name)
        .map(|a| a.value())
}

fn is_safe_href(url: &str) -> bool {
    let low = url.trim().to_ascii_lowercase();
    low.starts_with("https://") || low.starts_with("http://") || low.starts_with("mailto:")
}

fn wrap_standalone_html(title: &str, css: &str, body_html: &str) -> String {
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
