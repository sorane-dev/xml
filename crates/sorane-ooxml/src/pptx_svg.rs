// SPDX-License-Identifier: MIT OR Apache-2.0

//! Deterministic Strict-CSP SVG renderer for PresentationML (`.pptx`) attachments (Phase 3 / ADR-003).
//!
//! # Guarantees
//!
//! - **Strict-CSP safe (`CODE-WEB-01`)**: Emits pure SVG presentation attributes only — zero inline
//!   `style="..."`, zero `<script>`, zero event handlers, zero external `<image>` fetches.
//! - **Deterministic (Mode A)**: Fixed logical coordinate scaling (`960px` slide width), `BTreeMap`
//!   lookups, and zero OS/font-metric dependencies so browser Wasm and server recomputation produce
//!   identical SHA-256 digests.
//! - **No silent omission**: Charts, SmartArt, EMF/WMF media, and blocked external images render as
//!   visible amber placeholders in the SVG and are recorded in [`RenderEnvelope::unrendered_objects`].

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
    opc::{
        OoxmlKind, OpcLimits, OpcPackage, decode_xml_strict, parse_roxml_bounded,
        rels_path_for_part, scan_xml_lexical_risks, sniff_media_mime,
    },
    render::{encode_base64, escape_html},
};

const TARGET_SLIDE_WIDTH: f64 = 960.0;
const DEFAULT_SLIDE_CX_EMU: f64 = 12_192_000.0; // 16:9 widescreen (13.333 in)
const DEFAULT_SLIDE_CY_EMU: f64 = 6_858_000.0; // 16:9 widescreen (7.5 in)
const SLIDE_STACK_GAP: u32 = 24;

/// Configuration options for [`render_pptx_slides_svg_with_options`].
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PptxSvgOptions {
    /// Bounded OPC archive and XML node limits.
    pub limits: OpcLimits,
    /// Render hidden slides (`show="0"`) with a disclosure badge instead of skipping them.
    pub include_hidden_slides: bool,
    /// Embed magic-byte-verified safe web images (PNG/JPEG/GIF/WebP) as `data:` URIs.
    pub embed_safe_images: bool,
    /// Maximum number of slides rendered per presentation.
    pub max_slides: usize,
    /// Maximum shapes / frames rendered per slide.
    pub max_shapes_per_slide: usize,
    /// Maximum single embedded image byte size (default 2 MiB).
    pub max_embedded_image_bytes: usize,
    /// Maximum cumulative embedded image byte size across the deck (default 8 MiB).
    pub max_total_embedded_image_bytes: usize,
    /// Maximum combined SVG output byte budget (default 16 MiB).
    pub max_output_bytes: usize,
}

impl Default for PptxSvgOptions {
    fn default() -> Self {
        Self {
            limits: OpcLimits::default(),
            include_hidden_slides: false,
            embed_safe_images: true,
            max_slides: 200,
            max_shapes_per_slide: 500,
            max_embedded_image_bytes: 2 * 1024 * 1024,
            max_total_embedded_image_bytes: 8 * 1024 * 1024,
            max_output_bytes: 16 * 1024 * 1024,
        }
    }
}

/// A single PresentationML slide rendered as a standalone Strict-CSP SVG.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RenderedPptxSlide {
    /// 1-based slide index in presentation order.
    pub index: usize,
    /// OPC part path (e.g. `ppt/slides/slide1.xml`).
    pub path: String,
    /// Detected slide title (from title placeholder or first text line).
    pub title: Option<String>,
    /// Whether the slide was marked hidden (`show="0"`).
    pub hidden: bool,
    /// Logical SVG `viewBox` width.
    pub width: u32,
    /// Logical SVG `viewBox` height.
    pub height: u32,
    /// Standalone Strict-CSP SVG document for this slide.
    pub svg: String,
    /// Extracted speaker notes text, if present.
    pub notes_text: Option<String>,
}

/// Complete deterministic Strict-CSP SVG rendering result for a PPTX attachment.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RenderedPptx {
    /// Presentation title from `docProps/core.xml` or fallback label.
    pub title: String,
    /// Rendered slides in presentation order.
    pub slides: Vec<RenderedPptxSlide>,
    /// Number of hidden slides detected in the deck.
    pub hidden_slide_count: usize,
    /// Deterministic stacked Strict-CSP SVG containing all rendered slides (hashed by `envelope`).
    pub combined_svg: String,
    /// Explicit inventory of objects that could not be faithfully rendered.
    pub unrendered_objects: Vec<UnrenderedObjectNotice>,
    /// Non-fatal diagnostics.
    pub diagnostics: Vec<String>,
    /// Mode A deterministic [`RenderEnvelope`] binding `combined_svg` to the original PPTX bytes.
    pub envelope: RenderEnvelope,
}

/// Render a PPTX attachment into Strict-CSP SVGs using default [`PptxSvgOptions`].
pub fn render_pptx_slides_svg(bytes: &[u8]) -> Result<RenderedPptx, OoxmlError> {
    render_pptx_slides_svg_with_options(bytes, &PptxSvgOptions::default())
}

/// Render a PPTX attachment into Strict-CSP SVGs with explicit [`PptxSvgOptions`].
pub fn render_pptx_slides_svg_with_options(
    bytes: &[u8],
    options: &PptxSvgOptions,
) -> Result<RenderedPptx, OoxmlError> {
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
    if kind != OoxmlKind::Pptx {
        return Err(OoxmlError::Unsupported(format!(
            "render_pptx_slides_svg requires a PPTX package, got '{}'",
            kind.as_str()
        )));
    }

    let pres_path = main_part
        .as_deref()
        .unwrap_or("ppt/presentation.xml")
        .to_owned();
    if !pkg.has_part(&pres_path) {
        return Err(OoxmlError::InvalidPackage(format!(
            "missing PresentationML main part '{pres_path}'"
        )));
    }

    let title = extract_core_title(&pkg, &options.limits, &mut remaining_budget)
        .unwrap_or_else(|| kind.label().to_owned());
    let theme_colors = load_theme_colors(&pkg, &options.limits, &mut remaining_budget);

    let pres_xml = read_safe_xml(
        &pkg,
        &pres_path,
        options.limits.max_xml_nodes,
        &mut remaining_budget,
    )?;
    let pres_doc = parse_roxml_bounded(&pres_xml, options.limits.max_xml_nodes)?;
    let pres_rels = pkg
        .parse_rels(&rels_path_for_part(&pres_path), &mut remaining_budget)
        .unwrap_or_default();
    let rel_map: BTreeMap<String, String> = pres_rels
        .into_iter()
        .filter_map(|r| {
            if r.target_mode_external {
                None
            } else {
                r.resolved_target.map(|t| (r.id, t))
            }
        })
        .collect();

    let (slide_cx_emu, slide_cy_emu) = pres_doc
        .descendants()
        .find(|n| n.is_element() && n.tag_name().name() == "sldSz")
        .and_then(|n| {
            let cx = n.attribute("cx")?.parse::<f64>().ok()?;
            let cy = n.attribute("cy")?.parse::<f64>().ok()?;
            if cx > 0.0 && cy > 0.0 {
                Some((cx, cy))
            } else {
                None
            }
        })
        .unwrap_or((DEFAULT_SLIDE_CX_EMU, DEFAULT_SLIDE_CY_EMU));

    let scale = TARGET_SLIDE_WIDTH / slide_cx_emu;
    let slide_w = TARGET_SLIDE_WIDTH.round() as u32;
    let slide_h = (slide_cy_emu * scale).round().clamp(180.0, 2000.0) as u32;

    let mut slide_paths = Vec::new();
    for sld_id in pres_doc
        .descendants()
        .filter(|n| n.is_element() && n.tag_name().name() == "sldId")
    {
        if let Some(rid) = sld_id
            .attributes()
            .find(|a| a.name() == "id" && a.namespace().is_some())
            .map(|a| a.value())
            && let Some(target) = rel_map.get(rid)
        {
            slide_paths.push(target.clone());
        }
    }

    let mut unrendered_objects = collect_pptx_package_unrendered(&pkg);
    let mut rendered_charts: BTreeSet<String> = BTreeSet::new();
    let mut diagnostics = Vec::new();
    let mut slides = Vec::new();
    let mut hidden_slide_count = 0usize;
    let mut embedded_image_bytes = 0usize;

    for (idx, spath) in slide_paths.into_iter().enumerate() {
        if slides.len() >= options.max_slides {
            diagnostics.push(format!(
                "PPTX slide rendering truncated at {} slides",
                options.max_slides
            ));
            break;
        }
        if !pkg.has_part(&spath) {
            diagnostics.push(format!("missing PPTX slide part '{spath}'"));
            continue;
        }
        let slide_xml = match read_safe_xml(
            &pkg,
            &spath,
            options.limits.max_xml_nodes,
            &mut remaining_budget,
        ) {
            Ok(xml) => xml,
            Err(err) => {
                diagnostics.push(format!("failed to parse slide '{spath}': {err}"));
                continue;
            }
        };
        let slide_doc = parse_roxml_bounded(&slide_xml, options.limits.max_xml_nodes)?;
        let hidden = matches!(
            slide_doc.root_element().attribute("show"),
            Some("0" | "false")
        );
        if hidden {
            hidden_slide_count += 1;
            if !options.include_hidden_slides {
                continue;
            }
        }

        let slide_rels = pkg
            .parse_rels(&rels_path_for_part(&spath), &mut remaining_budget)
            .unwrap_or_default();
        let mut slide_rel_map: BTreeMap<String, (String, bool, String)> = BTreeMap::new();
        let mut notes_path = None;
        for r in slide_rels {
            let tgt = if r.target_mode_external {
                r.target.clone()
            } else {
                r.resolved_target
                    .clone()
                    .unwrap_or_else(|| r.target.clone())
            };
            if !r.target_mode_external && r.rel_type.ends_with("/notesSlide") {
                notes_path = Some(tgt.clone());
            }
            slide_rel_map.insert(r.id, (tgt, r.target_mode_external, r.rel_type));
        }

        let notes_text = notes_path.and_then(|np| {
            let nxml = read_safe_xml(
                &pkg,
                &np,
                options.limits.max_xml_nodes,
                &mut remaining_budget,
            )
            .ok()?;
            let ndoc = parse_roxml_bounded(&nxml, options.limits.max_xml_nodes).ok()?;
            let lines = collect_all_drawingml_lines(&ndoc);
            if lines.is_empty() {
                None
            } else {
                Some(lines.join("\n"))
            }
        });

        let mut sctx = SlideRenderContext {
            pkg: &pkg,
            slide_path: &spath,
            options,
            theme_colors: &theme_colors,
            slide_rels: &slide_rel_map,
            scale,
            slide_w,
            slide_h,
            embedded_image_bytes: &mut embedded_image_bytes,
            remaining_budget: &mut remaining_budget,
            unrendered: &mut unrendered_objects,
            rendered_charts: &mut rendered_charts,
            diagnostics: &mut diagnostics,
        };

        let (slide_title, inner_svg) = render_slide_inner_svg(&slide_doc, hidden, &mut sctx);
        let standalone_svg = format!(
            "<svg xmlns=\"http://www.w3.org/2000/svg\" viewBox=\"0 0 {slide_w} {slide_h}\" width=\"{slide_w}\" height=\"{slide_h}\" role=\"img\" aria-label=\"Slide {}\">\n{inner_svg}</svg>\n",
            idx + 1
        );

        slides.push(RenderedPptxSlide {
            index: idx + 1,
            path: spath,
            title: slide_title,
            hidden,
            width: slide_w,
            height: slide_h,
            svg: standalone_svg,
            notes_text,
        });
    }

    if !rendered_charts.is_empty() {
        unrendered_objects
            .retain(|item| !(item.kind == "chart" && rendered_charts.contains(&item.part)));
    }
    dedup_unrendered(&mut unrendered_objects);

    let combined_svg = build_stacked_deck_svg(&slides, slide_w, slide_h);
    if combined_svg.len() > options.max_output_bytes {
        return Err(OoxmlError::SizeLimit(format!(
            "rendered PPTX SVG exceeded {} bytes limit",
            options.max_output_bytes
        )));
    }

    let options_sha256 = canonical_options_sha256(options)?;
    let envelope = build_render_envelope(
        bytes,
        OoxmlKind::Pptx,
        options_sha256,
        RenderOutputFormat::StrictCspSvg,
        combined_svg.as_bytes(),
        true,
        RenderTrustState::ClientSupplied,
        &audit_report,
        unrendered_objects.clone(),
    );

    Ok(RenderedPptx {
        title,
        slides,
        hidden_slide_count,
        combined_svg,
        unrendered_objects,
        diagnostics,
        envelope,
    })
}

/// Mode A server-side re-verification helper specifically for [`render_pptx_slides_svg_with_options`].
pub fn verify_pptx_svg_envelope(
    original_bytes: &[u8],
    envelope: &RenderEnvelope,
    supplied_svg: &[u8],
    options: &PptxSvgOptions,
) -> Result<RenderVerificationResult, OoxmlError> {
    let expected_opts_sha = canonical_options_sha256(options)?;
    let mut res =
        verify_render_envelope_deterministic(original_bytes, envelope, supplied_svg, |orig| {
            Ok(render_pptx_slides_svg_with_options(orig, options)?
                .combined_svg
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
// Slide SVG rendering internals
// ---------------------------------------------------------------------------

struct SlideRenderContext<'a> {
    pkg: &'a OpcPackage<'a>,
    slide_path: &'a str,
    options: &'a PptxSvgOptions,
    theme_colors: &'a BTreeMap<String, String>,
    slide_rels: &'a BTreeMap<String, (String, bool, String)>,
    scale: f64,
    slide_w: u32,
    slide_h: u32,
    embedded_image_bytes: &'a mut usize,
    remaining_budget: &'a mut usize,
    unrendered: &'a mut Vec<UnrenderedObjectNotice>,
    rendered_charts: &'a mut BTreeSet<String>,
    diagnostics: &'a mut Vec<String>,
}

fn render_slide_inner_svg(
    slide_doc: &roxmltree::Document<'_>,
    hidden: bool,
    ctx: &mut SlideRenderContext<'_>,
) -> (Option<String>, String) {
    let mut svg = String::new();
    let mut detected_title: Option<String> = None;

    // Slide background color.
    let bg_color = slide_doc
        .descendants()
        .find(|n| n.is_element() && n.tag_name().name() == "bg")
        .and_then(|bg| extract_solid_fill(bg, ctx.theme_colors))
        .unwrap_or_else(|| "#ffffff".into());

    let _ = writeln!(
        svg,
        "  <rect x=\"0\" y=\"0\" width=\"{}\" height=\"{}\" fill=\"{bg_color}\" stroke=\"#cbd5e1\" stroke-width=\"1\"/>",
        ctx.slide_w, ctx.slide_h
    );

    if let Some(sp_tree) = slide_doc
        .descendants()
        .find(|n| n.is_element() && n.tag_name().name() == "spTree")
    {
        let mut count = 0usize;
        for child in sp_tree.children().filter(|n| n.is_element()) {
            if count >= ctx.options.max_shapes_per_slide {
                ctx.diagnostics.push(format!(
                    "PPTX slide '{}' truncated at {} shapes",
                    ctx.slide_path, ctx.options.max_shapes_per_slide
                ));
                break;
            }
            match child.tag_name().name() {
                "sp" => {
                    count += 1;
                    if let Some(t) = render_sp(child, ctx, &mut svg)
                        && detected_title.is_none()
                    {
                        detected_title = Some(t);
                    }
                }
                "pic" => {
                    count += 1;
                    render_pic(child, ctx, &mut svg);
                }
                "graphicFrame" => {
                    count += 1;
                    render_graphic_frame(child, ctx, &mut svg);
                }
                "cxnSp" => {
                    count += 1;
                    render_connector(child, ctx, &mut svg);
                }
                "grpSp" => {
                    count += 1;
                    for sub in child.children().filter(|n| n.is_element()) {
                        match sub.tag_name().name() {
                            "sp" => {
                                if let Some(t) = render_sp(sub, ctx, &mut svg)
                                    && detected_title.is_none()
                                {
                                    detected_title = Some(t);
                                }
                            }
                            "pic" => render_pic(sub, ctx, &mut svg),
                            "cxnSp" => render_connector(sub, ctx, &mut svg),
                            _ => {}
                        }
                    }
                }
                _ => {}
            }
        }
    }

    if hidden {
        let _ = writeln!(
            svg,
            "  <rect x=\"12\" y=\"12\" width=\"118\" height=\"24\" rx=\"4\" fill=\"#e2e8f0\" stroke=\"#64748b\" stroke-width=\"1\"/>"
        );
        let _ = writeln!(
            svg,
            "  <text x=\"22\" y=\"28\" font-size=\"12\" font-family=\"sans-serif\" fill=\"#334155\">非表示スライド</text>"
        );
    }

    (detected_title, svg)
}

fn render_sp(
    sp: roxmltree::Node<'_, '_>,
    ctx: &SlideRenderContext<'_>,
    svg: &mut String,
) -> Option<String> {
    let ph_type = sp
        .descendants()
        .find(|n| n.is_element() && n.tag_name().name() == "ph")
        .and_then(|n| n.attribute("type"));
    let is_title_ph = matches!(ph_type, Some("title" | "ctrTitle"));

    let (x, y, w, h, rot_deg) = sp
        .children()
        .find(|n| n.is_element() && n.tag_name().name() == "spPr")
        .and_then(|sp_pr| extract_xfrm(sp_pr, ctx.scale))
        .unwrap_or_else(|| default_placeholder_box(ph_type, ctx.slide_w, ctx.slide_h));

    let sp_pr = sp
        .children()
        .find(|n| n.is_element() && n.tag_name().name() == "spPr");
    let prst = sp_pr
        .and_then(|p| {
            p.descendants()
                .find(|n| n.is_element() && n.tag_name().name() == "prstGeom")
        })
        .and_then(|g| g.attribute("prst"))
        .unwrap_or("rect");

    let fill = sp_pr
        .and_then(|p| extract_direct_solid_fill(p, ctx.theme_colors))
        .unwrap_or_else(|| "none".into());
    let (stroke, stroke_w) = sp_pr
        .and_then(|p| extract_line_stroke(p, ctx.theme_colors, ctx.scale))
        .unwrap_or_else(|| ("none".into(), 0.0));

    let has_rot = rot_deg.abs() > 0.01;
    if has_rot {
        let cx = x + w * 0.5;
        let cy = y + h * 0.5;
        let _ = writeln!(
            svg,
            "  <g transform=\"rotate({rot_deg:.2} {cx:.1} {cy:.1})\">"
        );
    }

    if fill != "none" || stroke != "none" {
        emit_preset_geometry(svg, prst, x, y, w, h, &fill, &stroke, stroke_w);
    }

    let mut first_line = None;
    if let Some(tx_body) = sp
        .children()
        .find(|n| n.is_element() && n.tag_name().name() == "txBody")
    {
        let default_font_px = if is_title_ph { 28.0 } else { 16.0 };
        first_line = render_tx_body_svg(
            tx_body,
            x + 8.0,
            y + 8.0,
            (w - 16.0).max(40.0),
            (h - 16.0).max(20.0),
            default_font_px,
            ctx.theme_colors,
            svg,
        );
    }

    if has_rot {
        svg.push_str("  </g>\n");
    }

    first_line
}

#[allow(clippy::too_many_arguments)]
fn emit_preset_geometry(
    svg: &mut String,
    prst: &str,
    x: f64,
    y: f64,
    w: f64,
    h: f64,
    fill: &str,
    stroke: &str,
    stroke_w: f64,
) {
    let sw = if stroke == "none" {
        0.0
    } else {
        stroke_w.max(1.0)
    };
    match prst {
        "roundRect" => {
            let r = (w.min(h) * 0.12).clamp(4.0, 18.0);
            let _ = writeln!(
                svg,
                "  <rect x=\"{x:.1}\" y=\"{y:.1}\" width=\"{w:.1}\" height=\"{h:.1}\" rx=\"{r:.1}\" ry=\"{r:.1}\" fill=\"{fill}\" stroke=\"{stroke}\" stroke-width=\"{sw:.1}\"/>"
            );
        }
        "ellipse" => {
            let cx = x + w * 0.5;
            let cy = y + h * 0.5;
            let rx = w * 0.5;
            let ry = h * 0.5;
            let _ = writeln!(
                svg,
                "  <ellipse cx=\"{cx:.1}\" cy=\"{cy:.1}\" rx=\"{rx:.1}\" ry=\"{ry:.1}\" fill=\"{fill}\" stroke=\"{stroke}\" stroke-width=\"{sw:.1}\"/>"
            );
        }
        "triangle" => {
            let top_x = x + w * 0.5;
            let right = x + w;
            let bottom = y + h;
            let _ = writeln!(
                svg,
                "  <polygon points=\"{top_x:.1},{y:.1} {right:.1},{bottom:.1} {x:.1},{bottom:.1}\" fill=\"{fill}\" stroke=\"{stroke}\" stroke-width=\"{sw:.1}\"/>"
            );
        }
        "rightArrow" => {
            let shaft_y1 = y + h * 0.25;
            let shaft_y2 = y + h * 0.75;
            let head_x = x + w * 0.65;
            let right = x + w;
            let mid_y = y + h * 0.5;
            let bottom = y + h;
            let _ = writeln!(
                svg,
                "  <polygon points=\"{x:.1},{shaft_y1:.1} {head_x:.1},{shaft_y1:.1} {head_x:.1},{y:.1} {right:.1},{mid_y:.1} {head_x:.1},{bottom:.1} {head_x:.1},{shaft_y2:.1} {x:.1},{shaft_y2:.1}\" fill=\"{fill}\" stroke=\"{stroke}\" stroke-width=\"{sw:.1}\"/>"
            );
        }
        "line" | "straightConnector1" => {
            let x2 = x + w;
            let y2 = y + h;
            let _ = writeln!(
                svg,
                "  <line x1=\"{x:.1}\" y1=\"{y:.1}\" x2=\"{x2:.1}\" y2=\"{y2:.1}\" stroke=\"{stroke}\" stroke-width=\"{sw:.1}\"/>"
            );
        }
        _ => {
            let _ = writeln!(
                svg,
                "  <rect x=\"{x:.1}\" y=\"{y:.1}\" width=\"{w:.1}\" height=\"{h:.1}\" fill=\"{fill}\" stroke=\"{stroke}\" stroke-width=\"{sw:.1}\"/>"
            );
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn render_tx_body_svg(
    tx_body: roxmltree::Node<'_, '_>,
    x: f64,
    y: f64,
    w: f64,
    h: f64,
    default_font_px: f64,
    theme_colors: &BTreeMap<String, String>,
    svg: &mut String,
) -> Option<String> {
    let mut cursor_y = y;
    let max_y = y + h + 8.0;
    let mut first_line: Option<String> = None;

    for p in tx_body
        .children()
        .filter(|n| n.is_element() && n.tag_name().name() == "p")
    {
        let mut text = String::new();
        let mut font_px = default_font_px;
        let mut bold = false;
        let mut text_fill = "#0f172a".to_owned();

        let align = p
            .children()
            .find(|n| n.is_element() && n.tag_name().name() == "pPr")
            .and_then(|ppr| ppr.attribute("algn"))
            .unwrap_or("l");

        for child in p.children().filter(|n| n.is_element()) {
            match child.tag_name().name() {
                "r" | "fld" => {
                    if let Some(rpr) = child
                        .children()
                        .find(|n| n.is_element() && n.tag_name().name() == "rPr")
                    {
                        if let Some(sz) = rpr.attribute("sz").and_then(|v| v.parse::<f64>().ok()) {
                            // OOXML sz is in hundredths of a point; 1pt ≈ 1.333px at 96dpi
                            font_px = (sz / 100.0 * 1.25).clamp(10.0, 56.0);
                        }
                        if matches!(rpr.attribute("b"), Some("1" | "true")) {
                            bold = true;
                        }
                        if let Some(c) = extract_direct_solid_fill(rpr, theme_colors) {
                            text_fill = c;
                        }
                    }
                    for t in child
                        .children()
                        .filter(|n| n.is_element() && n.tag_name().name() == "t")
                    {
                        if let Some(txt) = t.text() {
                            text.push_str(txt);
                        }
                    }
                }
                "oMath" | "oMathPara" => {
                    let math_txt = crate::omml::render_omml_plain_text(child);
                    if !math_txt.is_empty() {
                        text.push_str(&math_txt);
                    }
                }
                "m" => {
                    if let Some(omath) = child.descendants().find(|n| {
                        n.is_element() && matches!(n.tag_name().name(), "oMathPara" | "oMath")
                    }) {
                        let math_txt = crate::omml::render_omml_plain_text(omath);
                        if !math_txt.is_empty() {
                            text.push_str(&math_txt);
                        }
                    }
                }
                _ => {}
            }
        }

        let cleaned = text.trim();
        if cleaned.is_empty() {
            continue;
        }
        if first_line.is_none() {
            first_line = Some(cleaned.to_owned());
        }

        let wrapped = wrap_text_deterministic(cleaned, w, font_px);
        let line_height = font_px * 1.32;
        let (anchor, tx) = match align {
            "ctr" => ("middle", x + w * 0.5),
            "r" => ("end", x + w),
            _ => ("start", x),
        };
        let weight = if bold { "bold" } else { "normal" };

        for line in wrapped {
            cursor_y += line_height;
            if cursor_y > max_y {
                break;
            }
            let _ = writeln!(
                svg,
                "  <text x=\"{tx:.1}\" y=\"{cursor_y:.1}\" text-anchor=\"{anchor}\" font-size=\"{font_px:.1}\" font-weight=\"{weight}\" font-family=\"sans-serif\" fill=\"{text_fill}\">{}</text>",
                escape_html(&line)
            );
        }
    }

    first_line
}

fn render_pic(pic: roxmltree::Node<'_, '_>, ctx: &mut SlideRenderContext<'_>, svg: &mut String) {
    let (x, y, w, h, _) = pic
        .children()
        .find(|n| n.is_element() && n.tag_name().name() == "spPr")
        .and_then(|sp_pr| extract_xfrm(sp_pr, ctx.scale))
        .unwrap_or((40.0, 40.0, 240.0, 160.0, 0.0));

    let embed_rid = pic
        .descendants()
        .find(|n| n.is_element() && n.tag_name().name() == "blip")
        .and_then(|blip| {
            blip.attributes()
                .find(|a| a.name() == "embed")
                .map(|a| a.value())
        });

    let Some(rid) = embed_rid else {
        emit_placeholder_box(svg, x, y, w, h, "[未描画画像]");
        return;
    };

    let Some((target, is_ext, _)) = ctx.slide_rels.get(rid).cloned() else {
        emit_placeholder_box(svg, x, y, w, h, "[画像リレーション未解決]");
        return;
    };

    if is_ext {
        emit_placeholder_box(svg, x, y, w, h, "[外部参照画像を遮断]");
        return;
    }

    if !ctx.options.embed_safe_images {
        emit_placeholder_box(svg, x, y, w, h, &format!("[画像: {target}]"));
        return;
    }

    match ctx.pkg.read_part_with_budget(&target, ctx.remaining_budget) {
        Ok(raw) => {
            let (mime, is_safe) = sniff_media_mime(&raw);
            let within = raw.len() <= ctx.options.max_embedded_image_bytes
                && ctx.embedded_image_bytes.saturating_add(raw.len())
                    <= ctx.options.max_total_embedded_image_bytes;
            if is_safe && within {
                *ctx.embedded_image_bytes += raw.len();
                let b64 = encode_base64(&raw);
                let _ = writeln!(
                    svg,
                    "  <image x=\"{x:.1}\" y=\"{y:.1}\" width=\"{w:.1}\" height=\"{h:.1}\" preserveAspectRatio=\"xMidYMid meet\" href=\"data:{mime};base64,{b64}\"/>"
                );
            } else {
                emit_placeholder_box(svg, x, y, w, h, &format!("[未描画画像 ({mime})]"));
                ctx.unrendered.push(UnrenderedObjectNotice {
                    part: target,
                    kind: mime.to_owned(),
                    reason: if !is_safe {
                        format!("non-web media asset ({mime}) omitted in Strict-CSP PPTX SVG")
                    } else {
                        "embedded PPTX image exceeded configured byte budget".into()
                    },
                });
            }
        }
        Err(err) => {
            ctx.diagnostics
                .push(format!("failed to read PPTX image '{target}': {err}"));
            emit_placeholder_box(svg, x, y, w, h, "[画像読込エラー]");
        }
    }
}

fn render_graphic_frame(
    frame: roxmltree::Node<'_, '_>,
    ctx: &mut SlideRenderContext<'_>,
    svg: &mut String,
) {
    let (x, y, w, h, _) =
        extract_xfrm(frame, ctx.scale).unwrap_or((48.0, 110.0, 864.0, 340.0, 0.0));

    if let Some(tbl) = frame
        .descendants()
        .find(|n| n.is_element() && n.tag_name().name() == "tbl")
    {
        render_drawingml_table_svg(tbl, x, y, w, h, svg);
        return;
    }

    if let Some(chart_ref) = frame
        .descendants()
        .find(|n| n.is_element() && n.tag_name().name() == "chart")
    {
        if let Some(rid) = chart_ref
            .attributes()
            .find(|a| a.name() == "id")
            .map(|a| a.value())
            && let Some((target, is_ext, _)) = ctx.slide_rels.get(rid)
            && !*is_ext
            && ctx.pkg.has_part(target)
        {
            match ctx.pkg.read_part_with_budget(target, ctx.remaining_budget) {
                Ok(chart_bytes) => {
                    match crate::chart_svg::parse_drawingml_chart(&chart_bytes, &ctx.options.limits)
                    {
                        Ok(Some(chart_data)) => {
                            svg.push_str(&crate::chart_svg::render_chart_svg_group(
                                &chart_data,
                                x,
                                y,
                                w,
                                h,
                            ));
                            svg.push('\n');
                            ctx.rendered_charts.insert(target.clone());
                            return;
                        }
                        Ok(None) => {}
                        Err(err) => {
                            ctx.diagnostics
                                .push(format!("failed to parse PPTX chart '{target}': {err}"));
                        }
                    }
                }
                Err(err) => {
                    ctx.diagnostics
                        .push(format!("failed to read PPTX chart '{target}': {err}"));
                }
            }
        }
        emit_placeholder_box(svg, x, y, w, h, "[未描画グラフ: 原本確認要]");
        ctx.unrendered.push(UnrenderedObjectNotice {
            part: ctx.slide_path.to_owned(),
            kind: "chart".into(),
            reason: "DrawingML chart inside PPTX slide requires original file inspection".into(),
        });
        return;
    }

    let has_diagram = frame
        .descendants()
        .any(|n| n.is_element() && n.tag_name().name() == "relIds");

    let (kind, label) = if has_diagram {
        ("smartart", "[未描画 SmartArt: 原本確認要]")
    } else {
        ("graphic_frame", "[未描画オブジェクト: 原本確認要]")
    };

    emit_placeholder_box(svg, x, y, w, h, label);
    ctx.unrendered.push(UnrenderedObjectNotice {
        part: ctx.slide_path.to_owned(),
        kind: kind.into(),
        reason: format!("DrawingML {kind} inside PPTX slide requires original file inspection"),
    });
}

fn render_drawingml_table_svg(
    tbl: roxmltree::Node<'_, '_>,
    x: f64,
    y: f64,
    w: f64,
    h: f64,
    svg: &mut String,
) {
    let rows: Vec<roxmltree::Node<'_, '_>> = tbl
        .children()
        .filter(|n| n.is_element() && n.tag_name().name() == "tr")
        .take(40)
        .collect();
    if rows.is_empty() {
        return;
    }
    let col_weights: Vec<f64> = tbl
        .descendants()
        .filter(|n| n.is_element() && n.tag_name().name() == "gridCol")
        .filter_map(|c| c.attribute("w").and_then(|v| v.parse::<f64>().ok()))
        .filter(|&v| v > 0.0)
        .collect();

    let max_cols = col_weights.len().max(
        rows.iter()
            .map(|r| {
                r.children()
                    .filter(|n| n.is_element() && n.tag_name().name() == "tc")
                    .count()
            })
            .max()
            .unwrap_or(1),
    );
    if max_cols == 0 {
        return;
    }

    let col_widths: Vec<f64> = if col_weights.len() == max_cols {
        let sum: f64 = col_weights.iter().sum();
        col_weights.iter().map(|cw| w * (cw / sum)).collect()
    } else {
        vec![w / (max_cols as f64); max_cols]
    };

    let row_h = (h / (rows.len() as f64)).clamp(22.0, 56.0);
    for (r_idx, tr) in rows.iter().enumerate() {
        let ry = y + (r_idx as f64) * row_h;
        let fill = if r_idx == 0 { "#e2e8f0" } else { "#ffffff" };
        let mut cx = x;
        for (c_idx, tc) in tr
            .children()
            .filter(|n| n.is_element() && n.tag_name().name() == "tc")
            .enumerate()
        {
            let cw = col_widths
                .get(c_idx)
                .copied()
                .unwrap_or(w / (max_cols as f64));
            let _ = writeln!(
                svg,
                "  <rect x=\"{cx:.1}\" y=\"{ry:.1}\" width=\"{cw:.1}\" height=\"{row_h:.1}\" fill=\"{fill}\" stroke=\"#94a3b8\" stroke-width=\"1\"/>"
            );
            let mut text = String::new();
            for t in tc
                .descendants()
                .filter(|n| n.is_element() && n.tag_name().name() == "t")
            {
                if let Some(txt) = t.text() {
                    if !text.is_empty() {
                        text.push(' ');
                    }
                    text.push_str(txt.trim());
                }
            }
            if !text.is_empty() {
                let weight = if r_idx == 0 { "bold" } else { "normal" };
                let tx = cx + 6.0;
                let ty = ry + row_h * 0.62;
                let _ = writeln!(
                    svg,
                    "  <text x=\"{tx:.1}\" y=\"{ty:.1}\" font-size=\"12\" font-weight=\"{weight}\" font-family=\"sans-serif\" fill=\"#0f172a\">{}</text>",
                    escape_html(text.trim())
                );
            }
            cx += cw;
        }
    }
}

fn render_connector(cxn: roxmltree::Node<'_, '_>, ctx: &SlideRenderContext<'_>, svg: &mut String) {
    let Some(sp_pr) = cxn
        .children()
        .find(|n| n.is_element() && n.tag_name().name() == "spPr")
    else {
        return;
    };
    let Some((x, y, w, h, _)) = extract_xfrm(sp_pr, ctx.scale) else {
        return;
    };
    let (stroke, sw) = extract_line_stroke(sp_pr, ctx.theme_colors, ctx.scale)
        .unwrap_or_else(|| ("#475569".into(), 1.5));
    let x2 = x + w;
    let y2 = y + h;
    let _ = writeln!(
        svg,
        "  <line x1=\"{x:.1}\" y1=\"{y:.1}\" x2=\"{x2:.1}\" y2=\"{y2:.1}\" stroke=\"{stroke}\" stroke-width=\"{:.1}\"/>",
        sw.max(1.0)
    );
}

fn emit_placeholder_box(svg: &mut String, x: f64, y: f64, w: f64, h: f64, label: &str) {
    let pw = w.max(140.0);
    let ph = h.max(36.0);
    let tx = x + pw * 0.5;
    let ty = y + ph * 0.5 + 4.0;
    let _ = writeln!(
        svg,
        "  <rect x=\"{x:.1}\" y=\"{y:.1}\" width=\"{pw:.1}\" height=\"{ph:.1}\" fill=\"#fffbeb\" stroke=\"#d97706\" stroke-width=\"1.5\" stroke-dasharray=\"6 4\"/>"
    );
    let _ = writeln!(
        svg,
        "  <text x=\"{tx:.1}\" y=\"{ty:.1}\" text-anchor=\"middle\" font-size=\"12\" font-family=\"sans-serif\" fill=\"#92400e\">{}</text>",
        escape_html(label)
    );
}

fn build_stacked_deck_svg(slides: &[RenderedPptxSlide], slide_w: u32, slide_h: u32) -> String {
    if slides.is_empty() {
        return format!(
            "<svg xmlns=\"http://www.w3.org/2000/svg\" viewBox=\"0 0 {slide_w} 120\" width=\"{slide_w}\" height=\"120\">\n  <rect x=\"0\" y=\"0\" width=\"{slide_w}\" height=\"120\" fill=\"#f8fafc\"/>\n  <text x=\"24\" y=\"66\" font-size=\"16\" font-family=\"sans-serif\" fill=\"#475569\">表示対象のスライドがありません。</text>\n</svg>\n"
        );
    }
    let total_h = (slides.len() as u32)
        .saturating_mul(slide_h)
        .saturating_add((slides.len().saturating_sub(1) as u32).saturating_mul(SLIDE_STACK_GAP));
    let mut out = format!(
        "<svg xmlns=\"http://www.w3.org/2000/svg\" viewBox=\"0 0 {slide_w} {total_h}\" width=\"{slide_w}\" height=\"{total_h}\">\n"
    );
    for (i, slide) in slides.iter().enumerate() {
        let offset_y = (i as u32).saturating_mul(slide_h + SLIDE_STACK_GAP);
        // Strip outer <svg ...> and </svg> to nest cleanly inside <g transform="translate(0, y)">.
        let inner = strip_outer_svg_tags(&slide.svg);
        let _ = writeln!(
            out,
            "<g transform=\"translate(0 {offset_y})\">\n{inner}</g>"
        );
    }
    out.push_str("</svg>\n");
    out
}

fn strip_outer_svg_tags(svg: &str) -> &str {
    let start = svg.find('>').map(|i| i + 1).unwrap_or(0);
    let end = svg.rfind("</svg>").unwrap_or(svg.len());
    if start <= end { &svg[start..end] } else { svg }
}

// ---------------------------------------------------------------------------
// DrawingML geometry, color, and text wrapping helpers
// ---------------------------------------------------------------------------

fn extract_xfrm(node: roxmltree::Node<'_, '_>, scale: f64) -> Option<(f64, f64, f64, f64, f64)> {
    let xfrm = node
        .descendants()
        .find(|n| n.is_element() && n.tag_name().name() == "xfrm")?;
    let off = xfrm
        .children()
        .find(|n| n.is_element() && n.tag_name().name() == "off")?;
    let ext = xfrm
        .children()
        .find(|n| n.is_element() && n.tag_name().name() == "ext")?;
    let x = off.attribute("x")?.parse::<f64>().ok()? * scale;
    let y = off.attribute("y")?.parse::<f64>().ok()? * scale;
    let w = ext.attribute("cx")?.parse::<f64>().ok()? * scale;
    let h = ext.attribute("cy")?.parse::<f64>().ok()? * scale;
    let rot_deg = xfrm
        .attribute("rot")
        .and_then(|v| v.parse::<f64>().ok())
        .map(|r| r / 60_000.0)
        .unwrap_or(0.0);
    Some((x, y, w.max(1.0), h.max(1.0), rot_deg))
}

fn default_placeholder_box(
    ph_type: Option<&str>,
    slide_w: u32,
    slide_h: u32,
) -> (f64, f64, f64, f64, f64) {
    let sw = f64::from(slide_w);
    let sh = f64::from(slide_h);
    match ph_type {
        Some("title" | "ctrTitle") => (48.0, 36.0, sw - 96.0, 72.0, 0.0),
        Some("subTitle") => (64.0, 130.0, sw - 128.0, 60.0, 0.0),
        Some("ftr" | "dt" | "sldNum") => (48.0, sh - 44.0, sw - 96.0, 28.0, 0.0),
        _ => (48.0, 120.0, sw - 96.0, (sh - 168.0).max(120.0), 0.0),
    }
}

fn load_theme_colors(
    pkg: &OpcPackage<'_>,
    limits: &OpcLimits,
    remaining_budget: &mut usize,
) -> BTreeMap<String, String> {
    let mut map = BTreeMap::new();
    // Standard Office fallback palette.
    for (k, v) in [
        ("dk1", "#0f172a"),
        ("lt1", "#ffffff"),
        ("dk2", "#334155"),
        ("lt2", "#f1f5f9"),
        ("accent1", "#2563eb"),
        ("accent2", "#dc2626"),
        ("accent3", "#16a34a"),
        ("accent4", "#7c3aed"),
        ("accent5", "#0891b2"),
        ("accent6", "#ea580c"),
        ("hlink", "#1d4ed8"),
        ("folHlink", "#6d28d9"),
    ] {
        map.insert(k.to_owned(), v.to_owned());
    }

    if !pkg.has_part("ppt/theme/theme1.xml") {
        return map;
    }
    let Ok(xml) = read_safe_xml(
        pkg,
        "ppt/theme/theme1.xml",
        limits.max_xml_nodes,
        remaining_budget,
    ) else {
        return map;
    };
    let Ok(doc) = parse_roxml_bounded(&xml, limits.max_xml_nodes) else {
        return map;
    };
    if let Some(scheme) = doc
        .descendants()
        .find(|n| n.is_element() && n.tag_name().name() == "clrScheme")
    {
        for child in scheme.children().filter(|n| n.is_element()) {
            let name = child.tag_name().name();
            if let Some(hex) = child.children().filter(|n| n.is_element()).find_map(|c| {
                match c.tag_name().name() {
                    "srgbClr" => c.attribute("val").and_then(sanitize_hex_color),
                    "sysClr" => c.attribute("lastClr").and_then(sanitize_hex_color),
                    _ => None,
                }
            }) {
                map.insert(name.to_owned(), hex);
            }
        }
    }
    map
}

fn extract_solid_fill(
    node: roxmltree::Node<'_, '_>,
    theme: &BTreeMap<String, String>,
) -> Option<String> {
    let sf = node
        .descendants()
        .find(|n| n.is_element() && n.tag_name().name() == "solidFill")?;
    resolve_color_child(sf, theme)
}

fn extract_direct_solid_fill(
    node: roxmltree::Node<'_, '_>,
    theme: &BTreeMap<String, String>,
) -> Option<String> {
    let sf = node
        .children()
        .find(|n| n.is_element() && n.tag_name().name() == "solidFill")?;
    resolve_color_child(sf, theme)
}

fn extract_line_stroke(
    sp_pr: roxmltree::Node<'_, '_>,
    theme: &BTreeMap<String, String>,
    scale: f64,
) -> Option<(String, f64)> {
    let ln = sp_pr
        .children()
        .find(|n| n.is_element() && n.tag_name().name() == "ln")?;
    let color = extract_direct_solid_fill(ln, theme)?;
    let width_px = ln
        .attribute("w")
        .and_then(|v| v.parse::<f64>().ok())
        .map(|emu| (emu * scale).clamp(0.75, 12.0))
        .unwrap_or(1.2);
    Some((color, width_px))
}

fn resolve_color_child(
    fill_node: roxmltree::Node<'_, '_>,
    theme: &BTreeMap<String, String>,
) -> Option<String> {
    for child in fill_node.children().filter(|n| n.is_element()) {
        match child.tag_name().name() {
            "srgbClr" => return child.attribute("val").and_then(sanitize_hex_color),
            "schemeClr" => {
                let raw = child.attribute("val")?;
                let key = match raw {
                    "tx1" => "dk1",
                    "bg1" => "lt1",
                    "tx2" => "dk2",
                    "bg2" => "lt2",
                    other => other,
                };
                return theme.get(key).cloned();
            }
            _ => {}
        }
    }
    None
}

fn sanitize_hex_color(raw: &str) -> Option<String> {
    let trimmed = raw.trim().trim_start_matches('#');
    if trimmed.len() == 6 && trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
        Some(format!("#{}", trimmed.to_ascii_lowercase()))
    } else {
        None
    }
}

/// Deterministic character-width-approximate line wrapper (CJK fullwidth = 1.0em, ASCII = 0.56em).
fn wrap_text_deterministic(text: &str, max_width_px: f64, font_px: f64) -> Vec<String> {
    let mut lines = Vec::new();
    let mut current = String::new();
    let mut cur_w = 0.0f64;
    let limit = max_width_px.max(font_px * 2.0);

    for ch in text.chars() {
        if ch == '\n' {
            lines.push(std::mem::take(&mut current));
            cur_w = 0.0;
            continue;
        }
        let ch_w = if ch.is_ascii() {
            font_px * 0.56
        } else {
            font_px * 1.02
        };
        if !current.is_empty() && cur_w + ch_w > limit {
            lines.push(std::mem::take(&mut current));
            cur_w = 0.0;
        }
        current.push(ch);
        cur_w += ch_w;
    }
    if !current.is_empty() {
        lines.push(current);
    }
    lines
}

fn collect_all_drawingml_lines(doc: &roxmltree::Document<'_>) -> Vec<String> {
    let mut lines = Vec::new();
    for p in doc
        .descendants()
        .filter(|n| n.is_element() && n.tag_name().name() == "p")
    {
        let mut s = String::new();
        for t in p
            .descendants()
            .filter(|n| n.is_element() && n.tag_name().name() == "t")
        {
            if let Some(txt) = t.text() {
                s.push_str(txt);
            }
        }
        let trimmed = s.trim();
        if !trimmed.is_empty() {
            lines.push(trimmed.to_owned());
        }
    }
    lines
}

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

fn collect_pptx_package_unrendered(pkg: &OpcPackage<'_>) -> Vec<UnrenderedObjectNotice> {
    let mut out = Vec::new();
    for path in pkg.part_paths_sorted() {
        let low = path.to_ascii_lowercase();
        if low.ends_with(".emf") {
            out.push(UnrenderedObjectNotice {
                part: path,
                kind: "emf".into(),
                reason: "legacy EMF metafile cannot be rendered directly in Strict-CSP SVG".into(),
            });
        } else if low.ends_with(".wmf") {
            out.push(UnrenderedObjectNotice {
                part: path,
                kind: "wmf".into(),
                reason: "legacy WMF metafile cannot be rendered directly in Strict-CSP SVG".into(),
            });
        } else if low.contains("/embeddings/") || low.starts_with("embeddings/") {
            out.push(UnrenderedObjectNotice {
                part: path,
                kind: "ole".into(),
                reason: "embedded OLE object requires original file inspection".into(),
            });
        } else if low.contains("/charts/") && low.ends_with(".xml") {
            out.push(UnrenderedObjectNotice {
                part: path,
                kind: "chart".into(),
                reason: "DrawingML chart requires original file inspection".into(),
            });
        } else if low.contains("/diagrams/") && low.ends_with(".xml") {
            out.push(UnrenderedObjectNotice {
                part: path,
                kind: "smartart".into(),
                reason: "SmartArt diagram requires original file inspection".into(),
            });
        }
    }
    out
}

fn dedup_unrendered(items: &mut Vec<UnrenderedObjectNotice>) {
    let mut seen = BTreeSet::new();
    items.retain(|item| seen.insert((item.part.clone(), item.kind.clone())));
}
