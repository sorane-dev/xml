// SPDX-License-Identifier: MIT OR Apache-2.0

//! Pure-Rust PDF document inspection, XMP & embedded file extraction (Factur-X / ZUGFeRD /
//! hybrid PDF/A-3), bounded text extraction, and Strict-CSP-safe SVG/HTML page rendering.

use std::fmt::Write as _;

use lopdf::{Document, LoadOptions, Object};
use serde::{Deserialize, Serialize};

use crate::{
    audit::is_pdf_bytes,
    error::PdfError,
    render::{self, PdfRenderedPage},
    text,
    util::{escape_xml, looks_like_xml, truncate_chars},
};

const MAX_PDF_INSPECT_BYTES: usize = 32 * 1024 * 1024;
const MAX_PDF_STREAM_BYTES: usize = 24 * 1024 * 1024;
const MAX_EMBEDDED_FILES: usize = 32;
const MAX_TEXT_PAGES: usize = 64;
const MAX_TOTAL_TEXT_CHARS: usize = 262_144;
const PT_TO_MM: f64 = 25.4 / 72.0;

/// Embedded file attachment extracted from a PDF (`/Names /EmbeddedFiles` or `/Filespec`).
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PdfEmbeddedFile {
    /// Embedded file name (`/UF` or `/F`).
    pub name: String,
    /// Optional MIME subtype (e.g. `"text/xml"`, `"application/xml"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mime_type: Option<String>,
    /// Optional description (`/Desc`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    /// Uncompressed file size in bytes.
    pub size_bytes: usize,
    /// `true` when the embedded payload appears to be XML (e.g. Factur-X / ZUGFeRD / JP PINT).
    pub is_xml: bool,
    /// Lowercase SHA-256 hex digest of the uncompressed embedded payload.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub sha256: String,
    /// Optional semantic artifact kind (e.g. `"json-schema"`, `"spec-ir"`, `"cyclonedx-sbom"`,
    /// `"spdx-sbom"`, `"abnf-grammar"`, `"cddl-schema"`, `"facturx-xml"`, `"xml"`, `"json"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub artifact_kind: Option<String>,
    /// Raw decompressed bytes (omitted from JSON serialization).
    #[serde(skip)]
    pub bytes: Vec<u8>,
}

/// Structured inspection summary for a PDF document.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PdfInspection {
    /// PDF specification version (e.g. `"1.7"`, `"2.0"`).
    pub version: String,
    /// Total page count.
    pub page_count: usize,
    /// Whether an `/Encrypt` dictionary is present.
    pub encrypted: bool,
    /// Document title from `/Info /Title`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
    /// Document author from `/Info /Author`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub author: Option<String>,
    /// Document subject from `/Info /Subject`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub subject: Option<String>,
    /// Creating application from `/Info /Creator`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub creator: Option<String>,
    /// PDF producer from `/Info /Producer`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub producer: Option<String>,
    /// Creation date from `/Info /CreationDate`, formatted for display.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub creation_date: Option<String>,
    /// Modification date from `/Info /ModDate`, formatted for display.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mod_date: Option<String>,
    /// Raw XMP metadata XML extracted from `/Catalog /Metadata`, if present.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub xmp_metadata_xml: Option<String>,
    /// Page dimensions `(width_mm, height_mm)` for each page.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub page_sizes_mm: Vec<(f64, f64)>,
    /// Extracted text per page (bounded).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub page_texts: Vec<String>,
    /// Embedded files extracted from the PDF (including Factur-X / ZUGFeRD / hybrid XML).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub embedded_files: Vec<PdfEmbeddedFile>,
    /// Count of AcroForm fields.
    pub form_field_count: usize,
    /// Count of signature fields (`/FT /Sig` or `/ByteRange`).
    pub signature_field_count: usize,
    /// Whether a PAdES Document Security Store (`/DSS`) is present.
    pub has_dss: bool,
    /// Non-fatal diagnostics.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub diagnostics: Vec<String>,
}

fn load_pdf_bounded(bytes: &[u8]) -> Result<Document, PdfError> {
    if bytes.len() > MAX_PDF_INSPECT_BYTES {
        return Err(PdfError::SizeLimit(format!(
            "PDF input ({} bytes) exceeds inspection limit ({MAX_PDF_INSPECT_BYTES} bytes)",
            bytes.len()
        )));
    }
    if !is_pdf_bytes(bytes) {
        return Err(PdfError::InvalidPdf(
            "input does not carry a valid %PDF- header".into(),
        ));
    }
    let load = |strict| {
        Document::load_mem_with_options(
            bytes,
            LoadOptions {
                strict,
                max_decompressed_size: Some(MAX_PDF_STREAM_BYTES),
                ..LoadOptions::default()
            },
        )
    };
    load(true)
        .or_else(|_| load(false))
        .map_err(|e| PdfError::InvalidPdf(format!("failed to parse PDF: {e}")))
}

/// Inspect a PDF document's structure, Info dictionary, XMP XML, page sizes, extracted text,
/// and embedded files (e.g. Factur-X / ZUGFeRD / hybrid PDF/A-3 XML).
pub fn inspect_pdf(bytes: &[u8]) -> Result<PdfInspection, PdfError> {
    let doc = load_pdf_bounded(bytes)?;
    Ok(inspect_loaded_pdf(&doc))
}

/// Inspect a PDF and render its first page from a single parsed/decrypted `lopdf::Document`.
pub fn inspect_and_render_first_page(
    bytes: &[u8],
) -> Result<(PdfInspection, Vec<PdfRenderedPage>), PdfError> {
    let doc = load_pdf_bounded(bytes)?;
    let info = inspect_loaded_pdf(&doc);
    let rendered = render::render_document_pages_svg(&doc, 1);
    Ok((info, rendered))
}

fn inspect_loaded_pdf(doc: &Document) -> PdfInspection {
    let encrypted = doc.is_encrypted() || doc.trailer.has(b"Encrypt");
    let mut diagnostics = Vec::new();
    if encrypted {
        diagnostics.push("PDF に暗号化辞書 (/Encrypt) が設定されています。".into());
    }

    let info_dict = doc
        .trailer
        .get_deref(b"Info", doc)
        .and_then(Object::as_dict)
        .ok();
    let info_str = |key: &[u8]| -> Option<String> {
        info_dict
            .and_then(|d| d.get_deref(key, doc).ok())
            .and_then(|o| lopdf::decode_text_string(o).ok())
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty())
    };

    let catalog = doc.catalog().ok();
    let has_dss = catalog.is_some_and(|c| c.has(b"DSS"));

    // Extract XMP metadata XML
    let xmp_metadata_xml = catalog
        .and_then(|c| c.get_deref(b"Metadata", doc).ok())
        .and_then(|o| o.as_stream().ok())
        .and_then(|s| s.decompressed_content_with_limit(2 * 1024 * 1024).ok())
        .and_then(|raw| String::from_utf8(raw).ok())
        .filter(|s| s.contains('<'));

    // Pages: sizes + bounded text extraction
    let pages = doc.get_pages();
    let page_count = pages.len();
    let mut page_sizes_mm = Vec::with_capacity(page_count.min(256));
    let mut page_texts = Vec::with_capacity(page_count.min(MAX_TEXT_PAGES));
    let mut total_chars = 0usize;

    for &page_id in pages.values() {
        if page_sizes_mm.len() < 256
            && let Some((x0, y0, x1, y1)) = render::page_media_box(doc, page_id)
        {
            let w_mm = (((x1 - x0).abs() * PT_TO_MM) * 10.0).round() / 10.0;
            let h_mm = (((y1 - y0).abs() * PT_TO_MM) * 10.0).round() / 10.0;
            page_sizes_mm.push((w_mm, h_mm));
        }
        if page_texts.len() < MAX_TEXT_PAGES && total_chars < MAX_TOTAL_TEXT_CHARS {
            let remaining = MAX_TOTAL_TEXT_CHARS.saturating_sub(total_chars);
            let text = text::extract_page_text(doc, page_id, remaining);
            let cleaned = normalize_extracted_text(&text);
            let bounded = truncate_chars(&cleaned, remaining);
            total_chars += bounded.chars().count();
            page_texts.push(bounded);
        }
    }

    // Count form & signature fields
    let mut form_field_count = 0usize;
    let mut signature_field_count = 0usize;
    for obj in doc.objects.values() {
        let dict = match obj {
            Object::Dictionary(d) => d,
            Object::Stream(s) => &s.dict,
            _ => continue,
        };
        if dict.has(b"FT") {
            form_field_count += 1;
        }
        if dict.has(b"ByteRange")
            || dict
                .get(b"FT")
                .and_then(Object::as_name)
                .is_ok_and(|n| n == b"Sig")
        {
            signature_field_count += 1;
        }
    }

    // Extract embedded files (Factur-X / ZUGFeRD / hybrid XML / attachments)
    let embedded_files = extract_embedded_files(doc);

    PdfInspection {
        version: doc.version.clone(),
        page_count,
        encrypted,
        title: info_str(b"Title"),
        author: info_str(b"Author"),
        subject: info_str(b"Subject"),
        creator: info_str(b"Creator"),
        producer: info_str(b"Producer"),
        creation_date: info_str(b"CreationDate").map(|s| format_pdf_date(&s)),
        mod_date: info_str(b"ModDate").map(|s| format_pdf_date(&s)),
        xmp_metadata_xml,
        page_sizes_mm,
        page_texts,
        embedded_files,
        form_field_count,
        signature_field_count,
        has_dss,
        diagnostics,
    }
}

/// Render up to `max_pages` (capped at 64) of a PDF document into standalone Strict-CSP-safe SVGs.
pub fn render_pdf_pages_svg(
    bytes: &[u8],
    max_pages: usize,
) -> Result<Vec<PdfRenderedPage>, PdfError> {
    let doc = load_pdf_bounded(bytes)?;
    Ok(render::render_document_pages_svg(&doc, max_pages))
}

/// Render a single 1-based PDF page into a standalone Strict-CSP-safe SVG.
pub fn render_pdf_page_svg(bytes: &[u8], page_number: u32) -> Result<PdfRenderedPage, PdfError> {
    let doc = load_pdf_bounded(bytes)?;
    let pages = doc.get_pages();
    let Some(&page_id) = pages.get(&page_number) else {
        return Err(PdfError::InvalidPdf(format!(
            "PDF page {page_number} not found (document has {} page(s))",
            pages.len()
        )));
    };
    render::render_single_page(&doc, page_number, page_id)
        .ok_or_else(|| PdfError::InvalidPdf(format!("failed to render PDF page {page_number}")))
}

/// Render a standalone Strict-CSP-safe HTML document containing all pure-Rust SVG pages
/// followed by structured metadata and extracted text (works on 100% of browsers regardless
/// of native PDF plugin support).
pub fn render_pdf_pages_html(info: &PdfInspection, pages: &[PdfRenderedPage]) -> String {
    let title = info
        .title
        .as_deref()
        .unwrap_or("PDF 文書（純 Rust ページ描画）");
    let mut html = String::with_capacity(pages.iter().map(|p| p.svg.len()).sum::<usize>() + 2048);
    let _ = writeln!(
        html,
        r#"<!doctype html><html lang="ja"><head><meta charset="utf-8"><title>{}</title><style>
body{{margin:0;padding:18px;background:#e2e8f0;color:#0f172a;font-family:"Bunsen Mincho","Hiragino Sans","Yu Gothic",sans-serif;}}
.pdf-toolbar{{max-width:900px;margin:0 auto 14px;padding:10px 14px;background:#fff;border:1px solid #cbd5e1;border-radius:8px;font-size:13px;display:flex;flex-wrap:wrap;gap:10px;justify-content:space-between;align-items:center;}}
.pdf-page-sheet{{max-width:900px;margin:0 auto 18px;background:#fff;border:1px solid #cbd5e1;border-radius:6px;box-shadow:0 2px 8px rgba(15,23,42,.08);overflow:hidden;}}
.pdf-page-cap{{padding:6px 12px;background:#f8fafc;border-bottom:1px solid #e2e8f0;font-size:12px;color:#475569;display:flex;justify-content:space-between;}}
.pdf-page-svg svg{{display:block;width:100%;height:auto;}}
.pdf-meta{{max-width:900px;margin:0 auto 18px;background:#fff;border:1px solid #cbd5e1;border-radius:8px;padding:14px 16px;font-size:13px;}}
.pdf-meta h2{{margin:0 0 8px;font-size:15px;}}
.pdf-meta pre{{white-space:pre-wrap;word-break:break-word;background:#f8fafc;padding:10px;border-radius:6px;border:1px solid #e2e8f0;max-height:240px;overflow:auto;font-size:12px;}}
@media print{{body{{background:#fff;padding:0;}}.pdf-toolbar,.pdf-page-cap,.pdf-meta{{display:none;}}.pdf-page-sheet{{box-shadow:none;border:none;margin:0;page-break-after:always;}}}}
</style></head><body>"#,
        escape_xml(title)
    );
    let _ = writeln!(
        html,
        r#"<div class="pdf-toolbar"><strong>{}</strong><span>PDF {} · 全 {} ページ（純 Rust ベクター/SVG 描画{}）</span></div>"#,
        escape_xml(title),
        escape_xml(&info.version),
        info.page_count,
        if info.page_count > pages.len() {
            if pages.len() == 1 {
                format!(
                    " · ページ {} / {} 表示",
                    pages[0].page_number, info.page_count
                )
            } else {
                format!(" · 先頭 {} ページ表示", pages.len())
            }
        } else {
            String::new()
        }
    );

    for page in pages {
        let w_mm = page.width_pt * PT_TO_MM;
        let h_mm = page.height_pt * PT_TO_MM;
        let diag_note = if page.diagnostics.is_empty() {
            String::new()
        } else {
            format!(" · {}", escape_xml(&page.diagnostics.join(" / ")))
        };
        let _ = writeln!(
            html,
            r#"<section class="pdf-page-sheet"><div class="pdf-page-cap"><span>ページ {} / {}</span><span>{w_mm:.0}×{h_mm:.0} mm{diag_note}</span></div><div class="pdf-page-svg">{}</div></section>"#,
            page.page_number, info.page_count, page.svg
        );
    }

    // Append extracted text summary section for accessibility, search, and fallback reading
    let non_empty_texts: Vec<(usize, &str)> = info
        .page_texts
        .iter()
        .enumerate()
        .filter_map(|(i, t)| {
            let tr = t.trim();
            (!tr.is_empty()).then_some((i + 1, tr))
        })
        .collect();
    if !non_empty_texts.is_empty() {
        html.push_str(r#"<section class="pdf-meta"><h2>抽出テキスト（検索・コピー用）</h2>"#);
        for (pnum, text) in non_empty_texts {
            let _ = writeln!(
                html,
                r#"<details><summary>ページ {pnum}（{} 文字）</summary><pre>{}</pre></details>"#,
                text.chars().count(),
                escape_xml(text)
            );
        }
        html.push_str("</section>");
    }

    html.push_str("</body></html>");
    html
}

fn extract_embedded_files(doc: &Document) -> Vec<PdfEmbeddedFile> {
    let mut out = Vec::new();
    let mut seen_names = std::collections::BTreeSet::new();
    for obj in doc.objects.values() {
        if out.len() >= MAX_EMBEDDED_FILES {
            break;
        }
        let dict = match obj {
            Object::Dictionary(d) => d,
            _ => continue,
        };
        if !dict.has(b"EF") {
            continue;
        }
        let Ok(ef_dict) = dict.get_deref(b"EF", doc).and_then(Object::as_dict) else {
            continue;
        };
        let Ok(stream) = ef_dict
            .get_deref(b"UF", doc)
            .or_else(|_| ef_dict.get_deref(b"F", doc))
            .and_then(Object::as_stream)
        else {
            continue;
        };
        let name = dict
            .get_deref(b"UF", doc)
            .or_else(|_| dict.get_deref(b"F", doc))
            .ok()
            .and_then(|o| lopdf::decode_text_string(o).ok())
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| format!("embedded-{}.bin", out.len() + 1));
        if !seen_names.insert(name.clone()) {
            continue;
        }
        let description = dict
            .get_deref(b"Desc", doc)
            .ok()
            .and_then(|o| lopdf::decode_text_string(o).ok())
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty());
        let mime_type = stream
            .dict
            .get_deref(b"Subtype", doc)
            .and_then(Object::as_name)
            .ok()
            .map(|n| {
                String::from_utf8_lossy(n)
                    .replace("#2F", "/")
                    .replace("#2f", "/")
            });
        let Ok(raw) = stream.decompressed_content_with_limit(MAX_PDF_STREAM_BYTES) else {
            continue;
        };
        let is_xml = name.to_ascii_lowercase().ends_with(".xml")
            || mime_type
                .as_deref()
                .is_some_and(|m| m.to_ascii_lowercase().contains("xml"))
            || looks_like_xml(&raw);
        let size_bytes = raw.len();
        let sha256 = sorane_trust::sha256_hex(&raw);
        let artifact_kind = classify_embedded_artifact(&name, mime_type.as_deref(), is_xml, &raw)
            .map(str::to_owned);
        out.push(PdfEmbeddedFile {
            name,
            mime_type,
            description,
            size_bytes,
            is_xml,
            sha256,
            artifact_kind,
            bytes: raw,
        });
    }
    out
}

fn classify_embedded_artifact(
    name: &str,
    mime_type: Option<&str>,
    is_xml: bool,
    raw: &[u8],
) -> Option<&'static str> {
    let lower_name = name.trim().to_ascii_lowercase();
    let lower_mime = mime_type.map(|m| m.trim().to_ascii_lowercase());
    let head = std::str::from_utf8(&raw[..raw.len().min(4096)]).unwrap_or("");

    if lower_name.ends_with(".abnf") || lower_mime.as_deref() == Some("text/abnf") {
        return Some("abnf-grammar");
    }
    if lower_name.ends_with(".cddl") || lower_mime.as_deref() == Some("text/cddl") {
        return Some("cddl-schema");
    }
    if lower_name.ends_with(".ebnf") {
        return Some("ebnf-grammar");
    }
    if lower_name.ends_with(".cdx.json")
        || lower_name.contains("cyclonedx")
        || head.contains("\"bomFormat\"") && head.contains("CycloneDX")
    {
        return Some("cyclonedx-sbom");
    }
    if lower_name.ends_with(".spdx.json")
        || lower_name.contains("spdx")
        || head.contains("\"spdxVersion\"")
    {
        return Some("spdx-sbom");
    }
    if lower_name.ends_with(".schema.json")
        || lower_mime.as_deref() == Some("application/schema+json")
        || (head.contains("\"$schema\"") && head.contains("json-schema.org"))
    {
        return Some("json-schema");
    }
    if lower_name.ends_with(".specs.json") || head.contains("\"sorane-mark/specs/") {
        return Some("spec-ir");
    }
    if lower_name.ends_with(".json") || lower_mime.as_deref().is_some_and(|m| m.contains("json")) {
        return Some("json");
    }
    if lower_name.ends_with(".yaml") || lower_name.ends_with(".yml") {
        return Some("yaml");
    }
    if is_xml {
        if lower_name.contains("factur-x")
            || lower_name.contains("zugferd")
            || head.contains("CrossIndustryInvoice")
        {
            return Some("facturx-xml");
        }
        return Some("xml");
    }
    None
}

fn normalize_extracted_text(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut prev_blank = false;
    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            if !prev_blank && !out.is_empty() {
                out.push('\n');
                prev_blank = true;
            }
        } else {
            if !out.is_empty() {
                out.push('\n');
            }
            out.push_str(trimmed);
            prev_blank = false;
        }
    }
    out
}

fn format_pdf_date(raw: &str) -> String {
    let trimmed = raw.trim();
    let body = trimmed.strip_prefix("D:").unwrap_or(trimmed);
    if body.len() >= 14 && body[..14].chars().all(|c| c.is_ascii_digit()) {
        let base = format!(
            "{}-{}-{} {}:{}:{}",
            &body[0..4],
            &body[4..6],
            &body[6..8],
            &body[8..10],
            &body[10..12],
            &body[12..14]
        );
        let tz = body[14..].trim();
        if tz.is_empty() {
            return base;
        }
        if tz == "Z" {
            return format!("{base}Z");
        }
        let clean_tz = tz.replace('\'', "");
        if clean_tz.len() >= 5 && matches!(clean_tz.as_bytes()[0], b'+' | b'-') {
            return format!("{base} {}:{}", &clean_tz[0..3], &clean_tz[3..5]);
        }
        return format!("{base} {clean_tz}");
    }
    trimmed.to_owned()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classifies_spec_and_sbom_embedded_artifacts() {
        assert_eq!(
            classify_embedded_artifact(
                "options.schema.json",
                Some("application/schema+json"),
                false,
                br#"{"$schema":"https://json-schema.org/draft/2020-12/schema"}"#,
            ),
            Some("json-schema")
        );
        assert_eq!(
            classify_embedded_artifact(
                "spec.specs.json",
                Some("application/json"),
                false,
                br#"{"schema_version":"sorane-mark/specs/v1","specs":[]}"#,
            ),
            Some("spec-ir")
        );
        assert_eq!(
            classify_embedded_artifact(
                "bom.cdx.json",
                Some("application/vnd.cyclonedx+json"),
                false,
                br#"{"bomFormat":"CycloneDX","specVersion":"1.6"}"#,
            ),
            Some("cyclonedx-sbom")
        );
        assert_eq!(
            classify_embedded_artifact("grammar.abnf", Some("text/plain"), false, b"rule = %x41"),
            Some("abnf-grammar")
        );
        assert_eq!(
            classify_embedded_artifact("types.cddl", None, false, b"root = { id: tstr }"),
            Some("cddl-schema")
        );
        assert_eq!(
            classify_embedded_artifact(
                "factur-x.xml",
                Some("text/xml"),
                true,
                b"<rsm:CrossIndustryInvoice/>",
            ),
            Some("facturx-xml")
        );
    }
}
