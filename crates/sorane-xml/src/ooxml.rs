// SPDX-License-Identifier: MIT OR Apache-2.0

//! Pure-Rust OOXML (`.docx` / `.xlsx` / `.pptx`) security auditing, OPC inspection,
//! deterministic [`RenderEnvelope`] verification, and [`GovDocument`] integration
//! backed by [`sorane_ooxml`] (ADR-003).

pub use sorane_ooxml::{
    ChartData, ChartKind, ChartSeries, OOXML_PRINT_CSS, OoxmlAppProperties, OoxmlAuditOptions,
    OoxmlAuditReport, OoxmlCoreProperties, OoxmlFinding, OoxmlFindingCode, OoxmlInspectOptions,
    OoxmlInspection, OoxmlKind, OoxmlMediaAsset, OoxmlParagraph, OoxmlRenderOptions, OoxmlSeverity,
    OoxmlSheetSummary, OoxmlSlideSummary, OpcLimits, PptxSvgOptions,
    RENDER_ENVELOPE_SCHEMA_VERSION, RenderAuditSummary, RenderEnvelope, RenderOutputFormat,
    RenderOutputInfo, RenderRendererInfo, RenderTrustState, RenderVerificationResult,
    RenderedOoxml, RenderedOoxmlIr, RenderedPptx, RenderedPptxSlide, UnrenderedObjectNotice,
    audit_ooxml, audit_ooxml_with_options, build_render_envelope, canonical_options_sha256,
    is_cfb_encrypted_ooxml, is_ooxml_bytes, parse_drawingml_chart, render_chart_html_figure,
    render_chart_standalone_svg, render_chart_svg_group, render_omml_html, render_omml_mathml,
    render_omml_plain_text, verify_render_envelope_deterministic,
};

use crate::{
    error::GovXmlError,
    ir::{DocKind, GovDocument, KeyValue, TableSection},
};

/// Inspect an OOXML package using default [`OoxmlInspectOptions`].
pub fn inspect_ooxml(bytes: &[u8]) -> Result<OoxmlInspection, GovXmlError> {
    Ok(sorane_ooxml::inspect_ooxml(bytes)?)
}

/// Inspect an OOXML package using caller-supplied [`OoxmlInspectOptions`].
pub fn inspect_ooxml_with_options(
    bytes: &[u8],
    options: &OoxmlInspectOptions,
) -> Result<OoxmlInspection, GovXmlError> {
    Ok(sorane_ooxml::inspect_ooxml_with_options(bytes, options)?)
}

/// Inspect an OOXML package and emit deterministic Lane C IR JSON with a Mode A [`RenderEnvelope`].
pub fn render_ooxml_ir_json(bytes: &[u8]) -> Result<RenderedOoxmlIr, GovXmlError> {
    Ok(sorane_ooxml::render_ooxml_ir_json(bytes)?)
}

/// Inspect an OOXML package with options and emit deterministic Lane C IR JSON with a Mode A [`RenderEnvelope`].
pub fn render_ooxml_ir_json_with_options(
    bytes: &[u8],
    options: &OoxmlInspectOptions,
) -> Result<RenderedOoxmlIr, GovXmlError> {
    Ok(sorane_ooxml::render_ooxml_ir_json_with_options(
        bytes, options,
    )?)
}

/// Verify a client-supplied OOXML IR JSON payload and [`RenderEnvelope`] against Lane A original bytes (Mode A).
pub fn verify_ooxml_ir_json_envelope(
    original_bytes: &[u8],
    envelope: &RenderEnvelope,
    supplied_ir_json: &[u8],
    options: &OoxmlInspectOptions,
) -> Result<RenderVerificationResult, GovXmlError> {
    Ok(sorane_ooxml::verify_ooxml_ir_json_envelope(
        original_bytes,
        envelope,
        supplied_ir_json,
        options,
    )?)
}

/// Render an OOXML attachment (DOCX / XLSX / PPTX) to deterministic Strict-CSP HTML5 + CSS Paged Media.
pub fn render_ooxml_html(bytes: &[u8]) -> Result<RenderedOoxml, GovXmlError> {
    Ok(sorane_ooxml::render_ooxml_html(bytes)?)
}

/// Render an OOXML attachment to deterministic Strict-CSP HTML5 + CSS Paged Media with options.
pub fn render_ooxml_html_with_options(
    bytes: &[u8],
    options: &OoxmlRenderOptions,
) -> Result<RenderedOoxml, GovXmlError> {
    Ok(sorane_ooxml::render_ooxml_html_with_options(
        bytes, options,
    )?)
}

/// Verify a client-supplied HTML rendering payload and [`RenderEnvelope`] against Lane A original bytes (Mode A).
pub fn verify_ooxml_html_envelope(
    original_bytes: &[u8],
    envelope: &RenderEnvelope,
    supplied_html: &[u8],
    options: &OoxmlRenderOptions,
) -> Result<RenderVerificationResult, GovXmlError> {
    Ok(sorane_ooxml::verify_ooxml_html_envelope(
        original_bytes,
        envelope,
        supplied_html,
        options,
    )?)
}

/// Render a PPTX attachment into standalone and stacked Strict-CSP SVGs.
pub fn render_pptx_slides_svg(bytes: &[u8]) -> Result<RenderedPptx, GovXmlError> {
    Ok(sorane_ooxml::render_pptx_slides_svg(bytes)?)
}

/// Render a PPTX attachment into Strict-CSP SVGs using explicit [`PptxSvgOptions`].
pub fn render_pptx_slides_svg_with_options(
    bytes: &[u8],
    options: &PptxSvgOptions,
) -> Result<RenderedPptx, GovXmlError> {
    Ok(sorane_ooxml::render_pptx_slides_svg_with_options(
        bytes, options,
    )?)
}

/// Verify a client-supplied PPTX stacked SVG and [`RenderEnvelope`] against Lane A original bytes (Mode A).
pub fn verify_pptx_svg_envelope(
    original_bytes: &[u8],
    envelope: &RenderEnvelope,
    supplied_svg: &[u8],
    options: &PptxSvgOptions,
) -> Result<RenderVerificationResult, GovXmlError> {
    Ok(sorane_ooxml::verify_pptx_svg_envelope(
        original_bytes,
        envelope,
        supplied_svg,
        options,
    )?)
}

/// Canonical OOXML MIME type for an [`OoxmlKind`].
pub const fn ooxml_mime_type(kind: OoxmlKind) -> &'static str {
    match kind {
        OoxmlKind::Docx => {
            "application/vnd.openxmlformats-officedocument.wordprocessingml.document"
        }
        OoxmlKind::Xlsx => "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
        OoxmlKind::Pptx => {
            "application/vnd.openxmlformats-officedocument.presentationml.presentation"
        }
        OoxmlKind::UnknownOpc | _ => "application/octet-stream",
    }
}

/// Archive an OOXML original attachment (Lane A, ISO 19005-3 `/AFRelationship /Source`),
/// its deterministic Strict-CSP HTML5 rendering (`/AFRelationship /Alternative`), and its
/// Mode A [`RenderEnvelope`] JSON (`/AFRelationship /Supplement`) into an existing PDF as a
/// self-contained PDF/A-3 hybrid document via [`sorane_pdf::embed_pdf_attachments`].
///
/// The resulting PDF/A-3 can later be inspected in `viewer-strict` (which previews both the PDF
/// pages and the embedded OOXML attachment) and cryptographically re-verified via
/// [`verify_ooxml_archive_in_pdf_a3`].
#[cfg(feature = "pdf")]
pub fn embed_ooxml_archive_in_pdf_a3(
    base_pdf: &[u8],
    source_filename: &str,
    ooxml_bytes: &[u8],
    render_options: &OoxmlRenderOptions,
) -> Result<(Vec<u8>, RenderedOoxml), GovXmlError> {
    let rendered = render_ooxml_html_with_options(ooxml_bytes, render_options)?;
    let stem = source_filename
        .rsplit_once('.')
        .map(|(s, _)| s)
        .filter(|s| !s.is_empty())
        .unwrap_or("attachment");
    let html_name = format!("{stem}-rendered.html");
    let env_name = format!("{stem}-render-envelope.json");
    let env_json = serde_json::to_vec_pretty(&rendered.envelope)
        .map_err(|e| GovXmlError::InvalidDefinition(format!("envelope serialize error: {e}")))?;

    let mut source_spec = sorane_pdf::PdfAttachmentSpec::new(
        source_filename,
        ooxml_mime_type(rendered.kind),
        ooxml_bytes.to_vec(),
    );
    source_spec.relationship = sorane_pdf::PdfAfRelationship::Source;
    source_spec.description = Some("Lane A original OOXML attachment".into());

    let mut html_spec = sorane_pdf::PdfAttachmentSpec::new(
        html_name,
        "text/html",
        rendered.document_html.as_bytes().to_vec(),
    );
    html_spec.relationship = sorane_pdf::PdfAfRelationship::Alternative;
    html_spec.description = Some("Lane C deterministic Strict-CSP HTML5 rendering".into());

    let mut env_spec = sorane_pdf::PdfAttachmentSpec::new(env_name, "application/json", env_json);
    env_spec.relationship = sorane_pdf::PdfAfRelationship::Supplement;
    env_spec.description = Some("ADR-003 Mode A RenderEnvelope JSON".into());

    let archived_pdf =
        sorane_pdf::embed_pdf_attachments(base_pdf, &[source_spec, html_spec, env_spec])?;
    Ok((archived_pdf, rendered))
}

/// Extract an archived OOXML source attachment, its Strict-CSP HTML rendering, and its
/// [`RenderEnvelope`] from a PDF/A-3 hybrid document created by
/// [`embed_ooxml_archive_in_pdf_a3`], then run Mode A deterministic re-verification.
#[cfg(feature = "pdf")]
pub fn verify_ooxml_archive_in_pdf_a3(
    pdf_a3_bytes: &[u8],
    source_filename: &str,
    render_options: &OoxmlRenderOptions,
) -> Result<RenderVerificationResult, GovXmlError> {
    let info = crate::pdf::inspect_pdf(pdf_a3_bytes)?;
    let stem = source_filename
        .rsplit_once('.')
        .map(|(s, _)| s)
        .filter(|s| !s.is_empty())
        .unwrap_or("attachment");
    let html_name = format!("{stem}-rendered.html");
    let env_name = format!("{stem}-render-envelope.json");

    let find = |name: &str| -> Result<&[u8], GovXmlError> {
        info.embedded_files
            .iter()
            .find(|ef| ef.name == name)
            .map(|ef| ef.bytes.as_slice())
            .ok_or_else(|| {
                GovXmlError::InvalidDefinition(format!(
                    "PDF/A-3 archive missing expected embedded file '{name}'"
                ))
            })
    };

    let orig_bytes = find(source_filename)?;
    let html_bytes = find(&html_name)?;
    let env_bytes = find(&env_name)?;
    let envelope: RenderEnvelope = serde_json::from_slice(env_bytes).map_err(|e| {
        GovXmlError::InvalidDefinition(format!("invalid embedded RenderEnvelope JSON: {e}"))
    })?;

    verify_ooxml_html_envelope(orig_bytes, &envelope, html_bytes, render_options)
}

/// Inspect an OOXML package and convert it into a unified [`GovDocument`] (`DocKind::OfficeXml`)
/// compatible with `to_html()`, `to_printable_html()`, `to_markdown()`, and PII scanning.
pub fn inspect_ooxml_document(bytes: &[u8]) -> Result<GovDocument, GovXmlError> {
    let inspected = inspect_ooxml(bytes)?;
    Ok(gov_document_from_ooxml(&inspected))
}

/// Convert an [`OoxmlInspection`] into a structured [`GovDocument`].
pub fn gov_document_from_ooxml(info: &OoxmlInspection) -> GovDocument {
    let title = info
        .core_properties
        .title
        .clone()
        .unwrap_or_else(|| info.kind.label().to_owned());
    let mut doc = GovDocument::new(DocKind::OfficeXml, title, info.kind.as_str());
    doc.format_id = Some(info.kind.as_str().to_owned());

    doc.metadata.push(KeyValue {
        label: "文書種別".into(),
        value: info.kind.label().into(),
    });
    doc.metadata.push(KeyValue {
        label: "SHA-256".into(),
        value: info.input_sha256.clone(),
    });
    doc.metadata.push(KeyValue {
        label: "OPC パート数".into(),
        value: format!("{} 件", info.part_paths.len()),
    });
    if let Some(ref v) = info.core_properties.creator {
        doc.metadata.push(KeyValue {
            label: "作成者".into(),
            value: v.clone(),
        });
    }
    if let Some(ref v) = info.core_properties.last_modified_by {
        doc.metadata.push(KeyValue {
            label: "最終更新者".into(),
            value: v.clone(),
        });
    }
    if let Some(ref v) = info.core_properties.subject {
        doc.metadata.push(KeyValue {
            label: "件名".into(),
            value: v.clone(),
        });
    }
    if let Some(ref v) = info.core_properties.modified {
        doc.metadata.push(KeyValue {
            label: "更新日時".into(),
            value: v.clone(),
        });
    }
    if let Some(ref v) = info.app_properties.application {
        doc.metadata.push(KeyValue {
            label: "作成アプリ".into(),
            value: v.clone(),
        });
    }

    if !info.paragraphs.is_empty() {
        let rows: Vec<Vec<String>> = info
            .paragraphs
            .iter()
            .take(200)
            .enumerate()
            .map(|(i, p)| {
                vec![
                    (i + 1).to_string(),
                    p.style_id.clone().unwrap_or_else(|| "-".into()),
                    p.text.clone(),
                ]
            })
            .collect();
        doc.sections.push(TableSection {
            title: "本文抜粋 (WordprocessingML)".into(),
            headers: vec!["No.".into(), "スタイル".into(), "本文".into()],
            rows,
        });
    }

    if !info.sheets.is_empty() {
        let rows: Vec<Vec<String>> = info
            .sheets
            .iter()
            .map(|s| {
                vec![
                    s.name.clone(),
                    s.state.clone(),
                    format!("{}行 × {}列", s.used_rows, s.used_cols),
                    s.non_empty_cells.to_string(),
                    s.uncached_formula_count.to_string(),
                ]
            })
            .collect();
        doc.sections.push(TableSection {
            title: "ワークシート一覧 (SpreadsheetML)".into(),
            headers: vec![
                "シート名".into(),
                "表示状態".into(),
                "使用範囲".into(),
                "有効セル数".into(),
                "未評価数式".into(),
            ],
            rows,
        });
    }

    if !info.slides.is_empty() {
        let rows: Vec<Vec<String>> = info
            .slides
            .iter()
            .map(|s| {
                vec![
                    s.index.to_string(),
                    if s.hidden { "非表示" } else { "表示" }.into(),
                    s.title.clone().unwrap_or_else(|| "-".into()),
                    s.notes_text.clone().unwrap_or_else(|| "-".into()),
                ]
            })
            .collect();
        doc.sections.push(TableSection {
            title: "スライド一覧 (PresentationML)".into(),
            headers: vec![
                "順序".into(),
                "状態".into(),
                "タイトル / 先頭テキスト".into(),
                "発表者ノート".into(),
            ],
            rows,
        });
    }

    if !info.media_assets.is_empty() {
        let rows: Vec<Vec<String>> = info
            .media_assets
            .iter()
            .map(|m| {
                vec![
                    m.path.clone(),
                    m.sniffed_mime.clone(),
                    if m.is_safe_web_image {
                        "安全"
                    } else {
                        "要確認"
                    }
                    .into(),
                    format!("{} B", m.byte_len),
                ]
            })
            .collect();
        doc.sections.push(TableSection {
            title: "埋込メディア一覧".into(),
            headers: vec![
                "パートパス".into(),
                "実体 MIME".into(),
                "Web 安全画像".into(),
                "サイズ".into(),
            ],
            rows,
        });
    }

    if !info.unrendered_objects.is_empty() {
        let rows: Vec<Vec<String>> = info
            .unrendered_objects
            .iter()
            .map(|u| vec![u.part.clone(), u.kind.clone(), u.reason.clone()])
            .collect();
        doc.sections.push(TableSection {
            title: "未描画オブジェクト一覧（原本確認要）".into(),
            headers: vec!["パート".into(), "種別".into(), "理由".into()],
            rows,
        });
    }

    doc.diagnostics.extend(info.diagnostics.iter().cloned());
    doc
}
