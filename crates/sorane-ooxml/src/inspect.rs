// SPDX-License-Identifier: MIT OR Apache-2.0

//! Bounded OPC structural inspection, metadata/text/media extraction, and unrendered-object
//! inventory for OOXML (`.docx`, `.xlsx`, `.pptx`) e-filing attachments.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::{
    envelope::UnrenderedObjectNotice,
    error::OoxmlError,
    opc::{
        OoxmlKind, OpcLimits, OpcPackage, parse_roxml_bounded, read_safe_xml_text,
        rels_path_for_part, sha256_hex, sniff_media_mime,
    },
};

/// Bounded options controlling [`inspect_ooxml_with_options`].
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OoxmlInspectOptions {
    /// OPC ZIP & XML limits.
    pub limits: OpcLimits,
    /// Maximum characters accumulated in `extracted_text`.
    pub max_extracted_chars: usize,
    /// Maximum DOCX paragraphs retained in `paragraphs`.
    pub max_paragraphs: usize,
    /// Maximum Excel rows scanned per worksheet (guards against `XFD1048576` empty-row bombs).
    pub max_rows_per_sheet: usize,
    /// Maximum Excel columns scanned per worksheet.
    pub max_cols_per_sheet: usize,
    /// Maximum total non-empty cells processed across all worksheets.
    pub max_cells_total: usize,
    /// Maximum preview rows retained per worksheet in `sample_rows`.
    pub max_preview_rows_per_sheet: usize,
    /// Maximum shared strings retained from `xl/sharedStrings.xml`.
    pub max_shared_strings: usize,
}

impl Default for OoxmlInspectOptions {
    fn default() -> Self {
        Self {
            limits: OpcLimits::default(),
            max_extracted_chars: 512_000,
            max_paragraphs: 10_000,
            max_rows_per_sheet: 5_000,
            max_cols_per_sheet: 128,
            max_cells_total: 100_000,
            max_preview_rows_per_sheet: 100,
            max_shared_strings: 200_000,
        }
    }
}

/// Dublin Core / OPC core properties extracted from `docProps/core.xml`.
#[non_exhaustive]
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct OoxmlCoreProperties {
    pub title: Option<String>,
    pub subject: Option<String>,
    pub creator: Option<String>,
    pub last_modified_by: Option<String>,
    pub created: Option<String>,
    pub modified: Option<String>,
    pub keywords: Option<String>,
    pub description: Option<String>,
}

/// Extended application properties extracted from `docProps/app.xml`.
#[non_exhaustive]
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct OoxmlAppProperties {
    pub application: Option<String>,
    pub pages: Option<u32>,
    pub words: Option<u32>,
    pub slides: Option<u32>,
}

/// Media asset inventory entry extracted from `*/media/*`.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OoxmlMediaAsset {
    /// OPC part path (e.g. `word/media/image1.png`).
    pub path: String,
    /// Declared MIME type from `[Content_Types].xml`, if present.
    pub declared_content_type: Option<String>,
    /// Magic-byte sniffed MIME type.
    pub sniffed_mime: String,
    /// Whether the asset is directly safe for web display (PNG / JPEG / GIF / WebP).
    pub is_safe_web_image: bool,
    /// Byte length of the media asset.
    pub byte_len: usize,
    /// Lowercase hex SHA-256 of the media asset bytes.
    pub sha256: String,
}

/// Extracted WordprocessingML paragraph entry.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OoxmlParagraph {
    /// Optional `w:pStyle/@w:val` style identifier (e.g. `Heading1`).
    pub style_id: Option<String>,
    /// Extracted normalized paragraph text.
    pub text: String,
}

/// Extracted SpreadsheetML worksheet summary.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OoxmlSheetSummary {
    /// Display name of the worksheet.
    pub name: String,
    /// Workbook `sheetId` attribute.
    pub sheet_id: String,
    /// Resolved OPC worksheet part path (e.g. `xl/worksheets/sheet1.xml`).
    pub path: Option<String>,
    /// Visibility state (`"visible"`, `"hidden"`, `"veryHidden"`).
    pub state: String,
    /// Maximum 1-based row index containing a non-empty value or formula.
    pub used_rows: usize,
    /// Maximum 1-based column index containing a non-empty value or formula.
    pub used_cols: usize,
    /// Total number of non-empty cells encountered (within configured bounds).
    pub non_empty_cells: usize,
    /// Number of hidden `<row>` elements declared in the sheet.
    pub hidden_rows: usize,
    /// Number of hidden `<col>` definitions declared in the sheet.
    pub hidden_cols: usize,
    /// Count of formula cells lacking a cached `<v>` value (reviewer attention needed).
    pub uncached_formula_count: usize,
    /// `true` if scanning stopped early due to row/col/cell safety bounds.
    pub truncated: bool,
    /// Bounded preview rows (up to `max_preview_rows_per_sheet`).
    pub sample_rows: Vec<Vec<String>>,
}

/// Extracted PresentationML slide summary.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OoxmlSlideSummary {
    /// 1-based slide index in presentation order.
    pub index: usize,
    /// OPC slide part path (e.g. `ppt/slides/slide1.xml`).
    pub path: String,
    /// Slide title if detected.
    pub title: Option<String>,
    /// Whether the slide is marked hidden (`show="0"`).
    pub hidden: bool,
    /// Extracted text blocks from shapes/tables on the slide.
    pub text_blocks: Vec<String>,
    /// Extracted speaker notes text from companion `notesSlide*.xml`, if present.
    pub notes_text: Option<String>,
}

/// Deterministic structural inspection output for an OOXML package.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OoxmlInspection {
    /// Classified OOXML package kind.
    pub kind: OoxmlKind,
    /// Lowercase hex SHA-256 of the raw OOXML input bytes.
    pub input_sha256: String,
    /// Byte length of the raw OOXML input.
    pub input_bytes: usize,
    /// Resolved primary Office document part path (e.g. `word/document.xml`).
    pub main_part: Option<String>,
    /// Core document properties (`docProps/core.xml`).
    pub core_properties: OoxmlCoreProperties,
    /// Extended app properties (`docProps/app.xml`).
    pub app_properties: OoxmlAppProperties,
    /// Sorted list of all non-directory OPC part paths.
    pub part_paths: Vec<String>,
    /// Inventory of embedded media assets.
    pub media_assets: Vec<OoxmlMediaAsset>,
    /// Extracted paragraphs (DOCX).
    pub paragraphs: Vec<OoxmlParagraph>,
    /// Number of `<w:tbl>` tables detected (DOCX).
    pub table_count: usize,
    /// Worksheet summaries in workbook order (XLSX).
    pub sheets: Vec<OoxmlSheetSummary>,
    /// Slide summaries in presentation order (PPTX).
    pub slides: Vec<OoxmlSlideSummary>,
    /// Explicit inventory of objects that cannot be faithfully rendered without original inspection.
    pub unrendered_objects: Vec<UnrenderedObjectNotice>,
    /// Bounded concatenated plain text suitable for PII scanning or search indexing.
    pub extracted_text: String,
    /// Non-fatal inspection diagnostics (e.g. truncation notices).
    pub diagnostics: Vec<String>,
}

/// Inspect an OOXML package using default [`OoxmlInspectOptions`].
pub fn inspect_ooxml(bytes: &[u8]) -> Result<OoxmlInspection, OoxmlError> {
    inspect_ooxml_with_options(bytes, &OoxmlInspectOptions::default())
}

/// Inspect an OOXML package using caller-supplied [`OoxmlInspectOptions`].
pub fn inspect_ooxml_with_options(
    bytes: &[u8],
    options: &OoxmlInspectOptions,
) -> Result<OoxmlInspection, OoxmlError> {
    let input_sha256 = sha256_hex(bytes);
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
    let part_paths = pkg.part_paths_sorted();

    let mut diagnostics = Vec::new();
    let mut unrendered_objects = Vec::new();

    if !pkg.duplicate_paths().is_empty() {
        diagnostics.push(format!(
            "duplicate OPC entry paths detected: {}",
            pkg.duplicate_paths().join(", ")
        ));
    }

    let core_properties = parse_core_properties(&pkg, &options.limits, &mut remaining_budget);
    let app_properties = parse_app_properties(&pkg, &options.limits, &mut remaining_budget);

    // Inventory media assets and flag non-web / complex parts deterministically.
    let mut media_assets = Vec::new();
    for path in &part_paths {
        let lower = path.to_ascii_lowercase();
        if lower.contains("/media/") || lower.starts_with("media/") {
            match pkg.read_part_with_budget(path, &mut remaining_budget) {
                Ok(raw) => {
                    let (sniffed, is_safe) = sniff_media_mime(&raw);
                    if matches!(sniffed, "image/x-emf" | "image/x-wmf") {
                        unrendered_objects.push(UnrenderedObjectNotice {
                            part: path.clone(),
                            kind: if sniffed == "image/x-emf" {
                                "emf".into()
                            } else {
                                "wmf".into()
                            },
                            reason: "legacy Windows vector metafile cannot be rendered directly in Strict-CSP HTML/SVG".into(),
                        });
                    }
                    media_assets.push(OoxmlMediaAsset {
                        path: path.clone(),
                        declared_content_type: content_types
                            .content_type_for(path)
                            .map(str::to_owned),
                        sniffed_mime: sniffed.to_owned(),
                        is_safe_web_image: is_safe,
                        byte_len: raw.len(),
                        sha256: sha256_hex(&raw),
                    });
                }
                Err(err) => diagnostics.push(format!("skipped media part '{path}': {err}")),
            }
        } else if lower.contains("/embeddings/") || lower.starts_with("embeddings/") {
            unrendered_objects.push(UnrenderedObjectNotice {
                part: path.clone(),
                kind: "ole".into(),
                reason: "embedded OLE object requires original file inspection".into(),
            });
        } else if lower.contains("/activex/") || lower.starts_with("activex/") {
            unrendered_objects.push(UnrenderedObjectNotice {
                part: path.clone(),
                kind: "activex".into(),
                reason: "ActiveX control is not rendered for security".into(),
            });
        } else if lower.contains("/charts/") && lower.ends_with(".xml") {
            unrendered_objects.push(UnrenderedObjectNotice {
                part: path.clone(),
                kind: "chart".into(),
                reason: "DrawingML chart is not yet rendered in Phase 1".into(),
            });
        } else if lower.contains("/diagrams/") && lower.ends_with(".xml") {
            unrendered_objects.push(UnrenderedObjectNotice {
                part: path.clone(),
                kind: "smartart".into(),
                reason: "SmartArt diagram requires original file inspection".into(),
            });
        } else if lower.ends_with(".vml") {
            unrendered_objects.push(UnrenderedObjectNotice {
                part: path.clone(),
                kind: "vml".into(),
                reason: "legacy VML drawing is not rendered in Strict-CSP mode".into(),
            });
        }
    }

    let mut paragraphs = Vec::new();
    let mut table_count = 0usize;
    let mut sheets = Vec::new();
    let mut slides = Vec::new();
    let mut extracted_text = BoundedText::new(options.max_extracted_chars);

    match kind {
        OoxmlKind::Docx => {
            let doc_path = main_part
                .as_deref()
                .unwrap_or("word/document.xml")
                .to_owned();
            if pkg.has_part(&doc_path) {
                extract_docx(
                    &pkg,
                    &doc_path,
                    options,
                    &mut remaining_budget,
                    &mut paragraphs,
                    &mut table_count,
                    &mut extracted_text,
                    &mut diagnostics,
                )?;
            }
        }
        OoxmlKind::Xlsx => {
            let wb_path = main_part.as_deref().unwrap_or("xl/workbook.xml").to_owned();
            if pkg.has_part(&wb_path) {
                extract_xlsx(
                    &pkg,
                    &wb_path,
                    options,
                    &mut remaining_budget,
                    &mut sheets,
                    &mut unrendered_objects,
                    &mut extracted_text,
                    &mut diagnostics,
                )?;
            }
        }
        OoxmlKind::Pptx => {
            let pres_path = main_part
                .as_deref()
                .unwrap_or("ppt/presentation.xml")
                .to_owned();
            if pkg.has_part(&pres_path) {
                extract_pptx(
                    &pkg,
                    &pres_path,
                    options,
                    &mut remaining_budget,
                    &mut slides,
                    &mut extracted_text,
                    &mut diagnostics,
                )?;
            }
        }
        OoxmlKind::UnknownOpc => {
            diagnostics
                .push("OPC package did not match Word, Excel, or PowerPoint main part".into());
        }
    }

    Ok(OoxmlInspection {
        kind,
        input_sha256,
        input_bytes: bytes.len(),
        main_part,
        core_properties,
        app_properties,
        part_paths,
        media_assets,
        paragraphs,
        table_count,
        sheets,
        slides,
        unrendered_objects,
        extracted_text: extracted_text.into_string(),
        diagnostics,
    })
}

fn parse_core_properties(
    pkg: &OpcPackage<'_>,
    limits: &OpcLimits,
    remaining_budget: &mut usize,
) -> OoxmlCoreProperties {
    let mut props = OoxmlCoreProperties::default();
    if !pkg.has_part("docProps/core.xml") {
        return props;
    }
    let Ok(text) = read_safe_xml_text(pkg, "docProps/core.xml", remaining_budget) else {
        return props;
    };
    let Ok(doc) = parse_roxml_bounded(&text, limits.max_xml_nodes) else {
        return props;
    };
    for node in doc.descendants().filter(|n| n.is_element()) {
        let val = node
            .text()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned);
        if val.is_none() {
            continue;
        }
        match node.tag_name().name() {
            "title" => props.title = val,
            "subject" => props.subject = val,
            "creator" => props.creator = val,
            "lastModifiedBy" => props.last_modified_by = val,
            "created" => props.created = val,
            "modified" => props.modified = val,
            "keywords" => props.keywords = val,
            "description" => props.description = val,
            _ => {}
        }
    }
    props
}

fn parse_app_properties(
    pkg: &OpcPackage<'_>,
    limits: &OpcLimits,
    remaining_budget: &mut usize,
) -> OoxmlAppProperties {
    let mut props = OoxmlAppProperties::default();
    if !pkg.has_part("docProps/app.xml") {
        return props;
    }
    let Ok(text) = read_safe_xml_text(pkg, "docProps/app.xml", remaining_budget) else {
        return props;
    };
    let Ok(doc) = parse_roxml_bounded(&text, limits.max_xml_nodes) else {
        return props;
    };
    for node in doc.descendants().filter(|n| n.is_element()) {
        let Some(raw) = node.text().map(str::trim).filter(|s| !s.is_empty()) else {
            continue;
        };
        match node.tag_name().name() {
            "Application" => props.application = Some(raw.to_owned()),
            "Pages" => props.pages = raw.parse().ok(),
            "Words" => props.words = raw.parse().ok(),
            "Slides" => props.slides = raw.parse().ok(),
            _ => {}
        }
    }
    props
}

#[allow(clippy::too_many_arguments)]
fn extract_docx(
    pkg: &OpcPackage<'_>,
    doc_path: &str,
    options: &OoxmlInspectOptions,
    remaining_budget: &mut usize,
    paragraphs: &mut Vec<OoxmlParagraph>,
    table_count: &mut usize,
    extracted_text: &mut BoundedText,
    diagnostics: &mut Vec<String>,
) -> Result<(), OoxmlError> {
    let text = read_safe_xml_text(pkg, doc_path, remaining_budget)?;
    let doc = parse_roxml_bounded(&text, options.limits.max_xml_nodes)?;

    for node in doc.descendants().filter(|n| n.is_element()) {
        match node.tag_name().name() {
            "tbl" => *table_count += 1,
            "p" => {
                if paragraphs.len() >= options.max_paragraphs {
                    diagnostics.push(format!(
                        "DOCX paragraph extraction truncated at {} paragraphs",
                        options.max_paragraphs
                    ));
                    break;
                }
                let style_id = node
                    .children()
                    .find(|n| n.is_element() && n.tag_name().name() == "pPr")
                    .and_then(|ppr| {
                        ppr.children()
                            .find(|n| n.is_element() && n.tag_name().name() == "pStyle")
                    })
                    .and_then(|st| st.attributes().find(|a| a.name() == "val"))
                    .map(|a| a.value().to_owned());
                let p_text = collect_word_paragraph_text(node);
                if !p_text.is_empty() {
                    extracted_text.push_line(&p_text);
                    paragraphs.push(OoxmlParagraph {
                        style_id,
                        text: p_text,
                    });
                }
            }
            _ => {}
        }
    }
    Ok(())
}

fn collect_word_paragraph_text(p: roxmltree::Node<'_, '_>) -> String {
    let mut out = String::new();
    collect_word_inline_text(p, &mut out, 0);
    collapse_line_ws(&out)
}

fn collect_word_inline_text(node: roxmltree::Node<'_, '_>, out: &mut String, depth: usize) {
    if depth > 64 {
        return;
    }
    for child in node.children().filter(|n| n.is_element()) {
        match child.tag_name().name() {
            "pPr" | "rPr" | "del" | "instrText" | "delInstrText" | "fldData" => {}
            "t" => {
                if let Some(t) = child.text() {
                    out.push_str(t);
                }
            }
            "tab" => out.push('\t'),
            "br" | "cr" => out.push('\n'),
            "ruby" => {
                let mut base = String::new();
                let mut rt = String::new();
                for rc in child.children().filter(|n| n.is_element()) {
                    match rc.tag_name().name() {
                        "rubyBase" => collect_word_inline_text(rc, &mut base, depth + 1),
                        "rt" => collect_word_inline_text(rc, &mut rt, depth + 1),
                        _ => {}
                    }
                }
                let base_t = base.trim();
                let rt_t = rt.trim();
                out.push_str(base_t);
                if !rt_t.is_empty() {
                    out.push('（');
                    out.push_str(rt_t);
                    out.push('）');
                }
            }
            _ => collect_word_inline_text(child, out, depth + 1),
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn extract_xlsx(
    pkg: &OpcPackage<'_>,
    wb_path: &str,
    options: &OoxmlInspectOptions,
    remaining_budget: &mut usize,
    sheets: &mut Vec<OoxmlSheetSummary>,
    unrendered_objects: &mut Vec<UnrenderedObjectNotice>,
    extracted_text: &mut BoundedText,
    diagnostics: &mut Vec<String>,
) -> Result<(), OoxmlError> {
    let wb_text = read_safe_xml_text(pkg, wb_path, remaining_budget)?;
    let wb_doc = parse_roxml_bounded(&wb_text, options.limits.max_xml_nodes)?;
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

    let shared_strings = load_xlsx_shared_strings(pkg, options, remaining_budget, diagnostics);

    let mut total_cells_seen = 0usize;

    for sheet_node in wb_doc
        .descendants()
        .filter(|n| n.is_element() && n.tag_name().name() == "sheet")
    {
        let name = sheet_node
            .attribute("name")
            .unwrap_or("(unnamed)")
            .to_owned();
        let sheet_id = sheet_node.attribute("sheetId").unwrap_or("-").to_owned();
        let state = sheet_node
            .attribute("state")
            .unwrap_or("visible")
            .to_owned();
        let rid = sheet_node
            .attributes()
            .find(|a| a.name() == "id")
            .map(|a| a.value());
        let resolved_path = rid.and_then(|id| rel_map.get(id)).cloned();

        let mut summary = OoxmlSheetSummary {
            name: name.clone(),
            sheet_id,
            path: resolved_path.clone(),
            state,
            used_rows: 0,
            used_cols: 0,
            non_empty_cells: 0,
            hidden_rows: 0,
            hidden_cols: 0,
            uncached_formula_count: 0,
            truncated: false,
            sample_rows: Vec::new(),
        };

        if let Some(ref spath) = resolved_path
            && pkg.has_part(spath)
        {
            match read_safe_xml_text(pkg, spath, remaining_budget) {
                Ok(sheet_xml) => {
                    match parse_roxml_bounded(&sheet_xml, options.limits.max_xml_nodes) {
                        Ok(sheet_doc) => {
                            scan_xlsx_sheet(
                                &sheet_doc,
                                &shared_strings,
                                options,
                                &mut total_cells_seen,
                                &mut summary,
                                extracted_text,
                            );
                            if summary.uncached_formula_count > 0 {
                                unrendered_objects.push(UnrenderedObjectNotice {
                                part: spath.clone(),
                                kind: "uncached_formula".into(),
                                reason: format!(
                                    "{} formula cell(s) in sheet '{}' lack cached values; formula recalculation is not performed",
                                    summary.uncached_formula_count, summary.name
                                ),
                            });
                            }
                            if summary.truncated {
                                diagnostics.push(format!(
                                "Excel worksheet '{}' truncated by bounded row/column/cell limits",
                                summary.name
                            ));
                            }
                        }
                        Err(err) => {
                            diagnostics
                                .push(format!("failed to inspect worksheet '{spath}': {err}"));
                        }
                    }
                }
                Err(err) => {
                    diagnostics.push(format!("failed to inspect worksheet '{spath}': {err}"));
                }
            }
        }

        sheets.push(summary);
    }

    Ok(())
}

fn load_xlsx_shared_strings(
    pkg: &OpcPackage<'_>,
    options: &OoxmlInspectOptions,
    remaining_budget: &mut usize,
    diagnostics: &mut Vec<String>,
) -> Vec<String> {
    if !pkg.has_part("xl/sharedStrings.xml") {
        return Vec::new();
    }
    let Ok(text) = read_safe_xml_text(pkg, "xl/sharedStrings.xml", remaining_budget) else {
        diagnostics.push("failed to parse xl/sharedStrings.xml".into());
        return Vec::new();
    };
    let Ok(doc) = parse_roxml_bounded(&text, options.limits.max_xml_nodes) else {
        diagnostics.push("failed to parse xl/sharedStrings.xml".into());
        return Vec::new();
    };

    let mut out = Vec::new();
    for si in doc
        .descendants()
        .filter(|n| n.is_element() && n.tag_name().name() == "si")
    {
        if out.len() >= options.max_shared_strings {
            diagnostics.push(format!(
                "xl/sharedStrings.xml truncated at {} entries",
                options.max_shared_strings
            ));
            break;
        }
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

fn scan_xlsx_sheet(
    doc: &roxmltree::Document<'_>,
    shared_strings: &[String],
    options: &OoxmlInspectOptions,
    total_cells_seen: &mut usize,
    summary: &mut OoxmlSheetSummary,
    extracted_text: &mut BoundedText,
) {
    for col in doc
        .descendants()
        .filter(|n| n.is_element() && n.tag_name().name() == "col")
    {
        if matches!(col.attribute("hidden"), Some("1" | "true")) {
            summary.hidden_cols += 1;
        }
    }

    let max_sample_bytes = options
        .max_extracted_chars
        .saturating_mul(4)
        .max(256 * 1024);
    let mut sample_bytes = 0usize;
    let mut rows_processed = 0usize;
    for row in doc
        .descendants()
        .filter(|n| n.is_element() && n.tag_name().name() == "row")
    {
        if matches!(row.attribute("hidden"), Some("1" | "true")) {
            summary.hidden_rows += 1;
        }
        rows_processed += 1;
        if rows_processed > options.max_rows_per_sheet {
            summary.truncated = true;
            break;
        }

        let declared_row_idx = row
            .attribute("r")
            .and_then(|v| v.parse::<usize>().ok())
            .unwrap_or(rows_processed);
        let mut row_cells: BTreeMap<usize, String> = BTreeMap::new();
        let mut col_seq = 0usize;

        for cell in row
            .children()
            .filter(|n| n.is_element() && n.tag_name().name() == "c")
        {
            col_seq += 1;
            let (row_idx, col_idx) = cell
                .attribute("r")
                .and_then(parse_a1_ref)
                .unwrap_or((declared_row_idx, col_seq));
            if col_idx > options.max_cols_per_sheet {
                summary.truncated = true;
                continue;
            }

            let cell_type = cell.attribute("t").unwrap_or("");
            let has_formula = cell
                .children()
                .any(|n| n.is_element() && n.tag_name().name() == "f");
            let raw_val = cell
                .children()
                .find(|n| n.is_element() && n.tag_name().name() == "v")
                .and_then(|n| n.text())
                .map(str::trim);

            let display = match cell_type {
                "s" => {
                    let s_ref = raw_val
                        .and_then(|v| v.parse::<usize>().ok())
                        .and_then(|idx| shared_strings.get(idx))
                        .map(String::as_str)
                        .unwrap_or("");
                    let cap = max_sample_bytes.saturating_sub(sample_bytes);
                    if s_ref.len() > cap {
                        summary.truncated = true;
                        s_ref.chars().take(cap.min(4096)).collect()
                    } else {
                        s_ref.to_owned()
                    }
                }
                "inlineStr" => {
                    let mut s = String::new();
                    for t in cell
                        .descendants()
                        .filter(|n| n.is_element() && n.tag_name().name() == "t")
                    {
                        if let Some(txt) = t.text() {
                            if sample_bytes
                                .saturating_add(s.len())
                                .saturating_add(txt.len())
                                > max_sample_bytes
                            {
                                summary.truncated = true;
                                break;
                            }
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
                _ => raw_val.unwrap_or("").to_owned(),
            };

            if has_formula && raw_val.is_none_or(str::is_empty) {
                summary.uncached_formula_count += 1;
            }

            let trimmed = collapse_line_ws(&display);
            if trimmed.is_empty() && !has_formula {
                // Ignore empty styled cells (mitigates `XFD1048576` empty-cell bombs).
                continue;
            }

            if *total_cells_seen >= options.max_cells_total {
                summary.truncated = true;
                break;
            }
            *total_cells_seen += 1;
            summary.non_empty_cells += 1;
            summary.used_rows = summary.used_rows.max(row_idx);
            summary.used_cols = summary.used_cols.max(col_idx);

            let cell_text = if trimmed.is_empty() && has_formula {
                "[未評価数式]".to_owned()
            } else {
                trimmed
            };
            sample_bytes = sample_bytes.saturating_add(cell_text.len());
            if sample_bytes > max_sample_bytes {
                summary.truncated = true;
                break;
            }
            row_cells.insert(col_idx, cell_text);
        }

        if !row_cells.is_empty() {
            let mut line = String::new();
            for (idx, val) in row_cells.values().enumerate() {
                if idx > 0 {
                    line.push('\t');
                }
                line.push_str(val);
            }
            extracted_text.push_line(&line);

            if summary.sample_rows.len() < options.max_preview_rows_per_sheet {
                let max_c = row_cells.keys().copied().max().unwrap_or(0).min(32);
                let mut dense = vec![String::new(); max_c];
                for (c_idx, val) in row_cells {
                    if c_idx >= 1 && c_idx <= max_c {
                        dense[c_idx - 1] = val;
                    }
                }
                summary.sample_rows.push(dense);
            }
        }

        if summary.truncated
            && (*total_cells_seen >= options.max_cells_total || sample_bytes > max_sample_bytes)
        {
            break;
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn extract_pptx(
    pkg: &OpcPackage<'_>,
    pres_path: &str,
    options: &OoxmlInspectOptions,
    remaining_budget: &mut usize,
    slides: &mut Vec<OoxmlSlideSummary>,
    extracted_text: &mut BoundedText,
    diagnostics: &mut Vec<String>,
) -> Result<(), OoxmlError> {
    let pres_text = read_safe_xml_text(pkg, pres_path, remaining_budget)?;
    let pres_doc = parse_roxml_bounded(&pres_text, options.limits.max_xml_nodes)?;
    let pres_rels = pkg
        .parse_rels(&rels_path_for_part(pres_path), remaining_budget)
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

    let mut slide_paths: Vec<String> = Vec::new();
    for sld in pres_doc
        .descendants()
        .filter(|n| n.is_element() && n.tag_name().name() == "sldId")
    {
        if let Some(rid) = sld
            .attributes()
            .find(|a| a.name() == "id" && a.namespace().is_some())
            .map(|a| a.value())
            && let Some(target) = rel_map.get(rid)
        {
            slide_paths.push(target.clone());
        }
    }

    for (idx, spath) in slide_paths.into_iter().enumerate() {
        if !pkg.has_part(&spath) {
            diagnostics.push(format!("missing PPTX slide part '{spath}'"));
            continue;
        }
        let Ok(slide_xml) = read_safe_xml_text(pkg, &spath, remaining_budget) else {
            diagnostics.push(format!("failed to parse PPTX slide '{spath}'"));
            continue;
        };
        let Ok(slide_doc) = parse_roxml_bounded(&slide_xml, options.limits.max_xml_nodes) else {
            diagnostics.push(format!("failed to parse PPTX slide '{spath}'"));
            continue;
        };
        let hidden = matches!(
            slide_doc.root_element().attribute("show"),
            Some("0" | "false")
        );
        let text_blocks = collect_drawingml_text_blocks(&slide_doc);
        let title = text_blocks.first().cloned();

        for block in &text_blocks {
            extracted_text.push_line(block);
        }

        // Resolve optional companion speaker notes slide.
        let notes_text = pkg
            .parse_rels(&rels_path_for_part(&spath), remaining_budget)
            .ok()
            .and_then(|rels| {
                rels.into_iter()
                    .find(|r| !r.target_mode_external && r.rel_type.ends_with("/notesSlide"))
                    .and_then(|r| r.resolved_target)
            })
            .and_then(|notes_path| {
                let xml = read_safe_xml_text(pkg, &notes_path, remaining_budget).ok()?;
                let ndoc = parse_roxml_bounded(&xml, options.limits.max_xml_nodes).ok()?;
                let blocks = collect_drawingml_text_blocks(&ndoc);
                if blocks.is_empty() {
                    None
                } else {
                    let joined = blocks.join("\n");
                    extracted_text.push_line(&joined);
                    Some(joined)
                }
            });

        slides.push(OoxmlSlideSummary {
            index: idx + 1,
            path: spath,
            title,
            hidden,
            text_blocks,
            notes_text,
        });
    }

    Ok(())
}

fn collect_drawingml_text_blocks(doc: &roxmltree::Document<'_>) -> Vec<String> {
    let mut blocks = Vec::new();
    for p in doc
        .descendants()
        .filter(|n| n.is_element() && n.tag_name().name() == "p")
    {
        let mut line = String::new();
        for t in p
            .descendants()
            .filter(|n| n.is_element() && n.tag_name().name() == "t")
        {
            if let Some(txt) = t.text() {
                line.push_str(txt);
            }
        }
        let cleaned = collapse_line_ws(&line);
        if !cleaned.is_empty() {
            blocks.push(cleaned);
        }
    }
    blocks
}

/// Parse an Excel A1 cell coordinate (e.g. `"C12"`) into 1-based `(row, col)`.
pub(crate) fn parse_a1_ref(r: &str) -> Option<(usize, usize)> {
    let mut col = 0usize;
    let mut row_start = 0usize;
    for (idx, b) in r.bytes().enumerate() {
        if b.is_ascii_alphabetic() {
            let val = usize::from(b.to_ascii_uppercase() - b'A' + 1);
            col = col.checked_mul(26)?.checked_add(val)?;
            row_start = idx + 1;
        } else {
            break;
        }
    }
    if col == 0 || row_start >= r.len() {
        return None;
    }
    let row = r[row_start..].parse::<usize>().ok()?;
    if row == 0 {
        return None;
    }
    Some((row, col))
}

fn collapse_line_ws(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for word in s.split_whitespace() {
        if !out.is_empty() {
            out.push(' ');
        }
        out.push_str(word);
    }
    out
}

struct BoundedText {
    buf: String,
    remaining_chars: usize,
}

impl BoundedText {
    fn new(max_chars: usize) -> Self {
        Self {
            buf: String::new(),
            remaining_chars: max_chars,
        }
    }

    fn push_line(&mut self, line: &str) {
        if line.is_empty() || self.remaining_chars == 0 {
            return;
        }
        if !self.buf.is_empty() && self.remaining_chars > 1 {
            self.buf.push('\n');
            self.remaining_chars -= 1;
        }
        for ch in line.chars().take(self.remaining_chars) {
            self.buf.push(ch);
            self.remaining_chars -= 1;
        }
    }

    fn into_string(self) -> String {
        self.buf
    }
}

/// Deterministic structured IR JSON output (`RenderOutputFormat::IrJson`) and its Mode A
/// [`crate::envelope::RenderEnvelope`].
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RenderedOoxmlIr {
    /// Classified OOXML document kind.
    pub kind: OoxmlKind,
    /// Canonical deterministic JSON serialization of `inspection`.
    pub ir_json: String,
    /// Structured OPC / document inspection model.
    pub inspection: OoxmlInspection,
    /// Cryptographic envelope binding `ir_json` to the Lane A original attachment bytes.
    pub envelope: crate::envelope::RenderEnvelope,
}

/// Inspect an OOXML attachment and emit deterministic Lane C IR JSON + [`crate::envelope::RenderEnvelope`].
pub fn render_ooxml_ir_json(bytes: &[u8]) -> Result<RenderedOoxmlIr, OoxmlError> {
    render_ooxml_ir_json_with_options(bytes, &OoxmlInspectOptions::default())
}

/// Inspect an OOXML attachment with explicit options and emit deterministic Lane C IR JSON +
/// [`crate::envelope::RenderEnvelope`].
pub fn render_ooxml_ir_json_with_options(
    bytes: &[u8],
    options: &OoxmlInspectOptions,
) -> Result<RenderedOoxmlIr, OoxmlError> {
    let audit_opts = crate::audit::OoxmlAuditOptions {
        limits: options.limits.clone(),
        filename: None,
    };
    let audit_report = crate::audit::audit_ooxml_with_options(bytes, &audit_opts);
    let inspection = inspect_ooxml_with_options(bytes, options)?;
    let ir_json = serde_json::to_string(&inspection).map_err(|e| {
        OoxmlError::InvalidPackage(format!("failed to serialize OoxmlInspection JSON: {e}"))
    })?;
    let options_sha256 = crate::envelope::canonical_options_sha256(options)?;
    let envelope = crate::envelope::build_render_envelope(
        bytes,
        inspection.kind,
        options_sha256,
        crate::envelope::RenderOutputFormat::IrJson,
        ir_json.as_bytes(),
        true,
        crate::envelope::RenderTrustState::ClientSupplied,
        &audit_report,
        inspection.unrendered_objects.clone(),
    );
    Ok(RenderedOoxmlIr {
        kind: inspection.kind,
        ir_json,
        inspection,
        envelope,
    })
}

/// Mode A server-side deterministic re-verification for a client-supplied OOXML IR JSON payload.
pub fn verify_ooxml_ir_json_envelope(
    original_bytes: &[u8],
    claimed_envelope: &crate::envelope::RenderEnvelope,
    claimed_ir_bytes: &[u8],
    options: &OoxmlInspectOptions,
) -> Result<crate::envelope::RenderVerificationResult, OoxmlError> {
    let mut recomputed_envelope: Option<crate::envelope::RenderEnvelope> = None;
    let mut res = crate::envelope::verify_render_envelope_deterministic(
        original_bytes,
        claimed_envelope,
        claimed_ir_bytes,
        |orig| {
            let rendered = render_ooxml_ir_json_with_options(orig, options)?;
            recomputed_envelope = Some(rendered.envelope);
            Ok(rendered.ir_json.into_bytes())
        },
    )?;
    if let Some(ref recomputed) = recomputed_envelope {
        crate::envelope::enforce_envelope_metadata_match(recomputed, claimed_envelope, &mut res);
    } else {
        if claimed_envelope.output.format != crate::envelope::RenderOutputFormat::IrJson {
            res.diagnostics.push(format!(
                "expected ir-json envelope format, got {}",
                claimed_envelope.output.format.as_str()
            ));
            res.resulting_trust_state = crate::envelope::RenderTrustState::VerificationMismatch;
        }
        let expected_options_sha256 = crate::envelope::canonical_options_sha256(options)?;
        if !claimed_envelope
            .renderer
            .options_sha256
            .eq_ignore_ascii_case(&expected_options_sha256)
        {
            res.diagnostics
                .push("renderer.options_sha256 does not match server inspection options".into());
            res.resulting_trust_state = crate::envelope::RenderTrustState::VerificationMismatch;
        }
    }
    Ok(res)
}
