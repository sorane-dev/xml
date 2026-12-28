// SPDX-License-Identifier: MIT OR Apache-2.0

//! Pure-Rust PDF inspection, Strict-CSP-safe SVG page rendering, and [`GovDocument`] integration
//! backed by [`sorane_pdf`].

pub use sorane_pdf::{PdfEmbeddedFile, PdfInspection, PdfRenderedPage, render_pdf_pages_html};

use crate::{
    error::GovXmlError,
    ir::{DocKind, FieldEntry, GovDocument, KeyValue, TableSection},
};

/// Inspect a PDF document's structure, Info dictionary, XMP XML, page sizes, extracted text,
/// and embedded files (e.g. Factur-X / ZUGFeRD / hybrid PDF/A-3 XML).
pub fn inspect_pdf(bytes: &[u8]) -> Result<PdfInspection, GovXmlError> {
    Ok(sorane_pdf::inspect_pdf(bytes)?)
}

/// Render up to `max_pages` (capped at 64) of a PDF document into standalone Strict-CSP-safe SVGs.
pub fn render_pdf_pages_svg(
    bytes: &[u8],
    max_pages: usize,
) -> Result<Vec<PdfRenderedPage>, GovXmlError> {
    Ok(sorane_pdf::render_pdf_pages_svg(bytes, max_pages)?)
}

/// Render a single 1-based PDF page into a standalone Strict-CSP-safe SVG.
pub fn render_pdf_page_svg(bytes: &[u8], page_number: u32) -> Result<PdfRenderedPage, GovXmlError> {
    Ok(sorane_pdf::render_pdf_page_svg(bytes, page_number)?)
}

/// Inspect a PDF and render its first page from a single parsed/decrypted document.
pub(crate) fn inspect_and_render_first_page(
    bytes: &[u8],
) -> Result<(PdfInspection, GovDocument, Vec<PdfRenderedPage>), GovXmlError> {
    let (info, rendered) = sorane_pdf::inspect_and_render_first_page(bytes)?;
    let summary_doc = gov_document_from_pdf(&info, rendered.first());
    Ok((info, summary_doc, rendered))
}

/// Inspect a PDF and produce a unified [`GovDocument`] (`DocKind::PdfDocument`) containing
/// metadata, page summary, XMP fields, embedded files, extracted text, and first-page SVG preview.
pub fn inspect_pdf_document(bytes: &[u8]) -> Result<GovDocument, GovXmlError> {
    let (_, summary_doc, _) = inspect_and_render_first_page(bytes)?;
    Ok(summary_doc)
}

pub(crate) fn gov_document_from_pdf(
    info: &PdfInspection,
    first_page: Option<&PdfRenderedPage>,
) -> GovDocument {
    let title = info
        .title
        .clone()
        .unwrap_or_else(|| format!("PDF 文書（全{}ページ）", info.page_count));
    let mut doc = GovDocument::new(DocKind::PdfDocument, title, "PDF");

    doc.metadata.push(KeyValue {
        label: "PDF バージョン".into(),
        value: format!("PDF {}", info.version),
    });
    doc.metadata.push(KeyValue {
        label: "ページ数".into(),
        value: format!("{} ページ", info.page_count),
    });
    if let Some(&(w, h)) = info.page_sizes_mm.first() {
        doc.metadata.push(KeyValue {
            label: "用紙サイズ (1ページ目)".into(),
            value: format!("{w:.1} × {h:.1} mm"),
        });
    }
    if let Some(ref v) = info.author {
        doc.metadata.push(KeyValue {
            label: "作成者".into(),
            value: v.clone(),
        });
    }
    if let Some(ref v) = info.subject {
        doc.metadata.push(KeyValue {
            label: "件名".into(),
            value: v.clone(),
        });
    }
    if let Some(ref v) = info.creator {
        doc.metadata.push(KeyValue {
            label: "作成アプリケーション".into(),
            value: v.clone(),
        });
    }
    if let Some(ref v) = info.producer {
        doc.metadata.push(KeyValue {
            label: "PDF 変換元".into(),
            value: v.clone(),
        });
    }
    if let Some(ref v) = info.creation_date {
        doc.metadata.push(KeyValue {
            label: "作成日時".into(),
            value: v.clone(),
        });
    }
    if let Some(ref v) = info.mod_date {
        doc.metadata.push(KeyValue {
            label: "更新日時".into(),
            value: v.clone(),
        });
    }
    if info.signature_field_count > 0 {
        doc.metadata.push(KeyValue {
            label: "電子署名フィールド".into(),
            value: format!(
                "{} 件{}",
                info.signature_field_count,
                if info.has_dss {
                    "（PAdES /DSS あり）"
                } else {
                    ""
                }
            ),
        });
    }
    if !info.embedded_files.is_empty() {
        let xml_count = info.embedded_files.iter().filter(|f| f.is_xml).count();
        doc.metadata.push(KeyValue {
            label: "埋め込みファイル".into(),
            value: format!(
                "{} 件（うち XML {} 件）",
                info.embedded_files.len(),
                xml_count
            ),
        });
    }

    if !info.embedded_files.is_empty() {
        let rows = info
            .embedded_files
            .iter()
            .map(|f| {
                let kind_label = f
                    .artifact_kind
                    .clone()
                    .unwrap_or_else(|| if f.is_xml { "xml".into() } else { "-".into() });
                let sha_short = if f.sha256.len() >= 16 {
                    format!("{}…", &f.sha256[..16])
                } else if f.sha256.is_empty() {
                    "-".into()
                } else {
                    f.sha256.clone()
                };
                vec![
                    f.name.clone(),
                    kind_label,
                    f.mime_type.clone().unwrap_or_else(|| {
                        if f.is_xml {
                            "application/xml".into()
                        } else {
                            "application/octet-stream".into()
                        }
                    }),
                    format!("{} B", f.size_bytes),
                    sha_short,
                    f.description.clone().unwrap_or_else(|| "-".into()),
                ]
            })
            .collect();
        doc.sections.push(TableSection {
            title: "埋め込みファイル一覧（ハイブリッド PDF/A-3・添付）".into(),
            headers: vec![
                "ファイル名".into(),
                "種別".into(),
                "MIME".into(),
                "サイズ".into(),
                "SHA-256".into(),
                "説明".into(),
            ],
            rows,
        });
    }

    if !info.page_sizes_mm.is_empty() {
        let rows = info
            .page_sizes_mm
            .iter()
            .enumerate()
            .map(|(i, &(w, h))| {
                let text_len = info.page_texts.get(i).map_or(0, |t| t.chars().count());
                vec![
                    format!("P.{}", i + 1),
                    format!("{w:.1} × {h:.1} mm"),
                    format!("{text_len} 文字"),
                ]
            })
            .collect();
        doc.sections.push(TableSection {
            title: "ページ構成".into(),
            headers: vec!["ページ".into(), "寸法".into(), "抽出テキスト量".into()],
            rows,
        });
    }

    if let Some(ref xmp) = info.xmp_metadata_xml
        && let Ok(xmp_doc) = crate::formats::generic::inspect(xmp.as_bytes())
    {
        for f in xmp_doc.fields.into_iter().take(40) {
            doc.fields
                .push(FieldEntry::new(format!("XMP/{}", f.path), f.value));
        }
    }

    for (idx, text) in info.page_texts.iter().enumerate() {
        if !text.trim().is_empty() {
            doc.fields
                .push(FieldEntry::new(format!("Page {}", idx + 1), text.clone()));
        }
    }

    if let Some(page) = first_page {
        doc.preview_svg = Some(page.svg.clone());
    }
    doc.diagnostics = info.diagnostics.clone();
    doc
}
