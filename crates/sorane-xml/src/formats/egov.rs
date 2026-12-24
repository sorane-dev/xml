// SPDX-License-Identifier: MIT OR Apache-2.0

//! Reader for Japanese e-Gov electronic filing XMLs, Japan Pension Service notices,
//! and official document ZIP packages (`XML + XSL`).

use roxmltree::Node;

use crate::{
    error::GovXmlError,
    ir::{DocKind, FieldEntry, GovDocument, KeyValue},
    xml_util::{DEFAULT_MAX_FIELDS, ParsedXml, PreparedXml, looks_like_xml, sniff_head},
};

#[cfg(feature = "zip")]
use crate::{
    ir::{PackageEntry, TableSection},
    zip::ZipArchive,
};

const EGOV_MARKERS: &[&str] = &[
    "e-gov.go.jp",
    "nenkin.go.jp",
    "<申請書様式名称",
    "<申請データ",
    "<様式情報",
    "<到達番号",
    "<受付番号",
    "<公文書",
    "<通知書",
    "<事業所整理記号",
    "<被保険者整理番号",
    "<手続名称",
    "<提出先行政機関",
    "<電子公文書",
];

const HIGHLIGHT_KEYS: &[&str] = &[
    "通知書名称",
    "手続名称",
    "申請書様式名称",
    "件名",
    "発行機関",
    "提出先行政機関",
    "到達番号",
    "受付番号",
    "到達日時",
    "作成日",
    "宛名",
    "事業所名称",
    "事業所整理記号",
];

/// Return true if bytes appear to be an e-Gov or Japan Pension Service XML document.
pub fn is_egov_xml(data: &[u8]) -> bool {
    if !looks_like_xml(data) {
        return false;
    }
    let head = sniff_head(data, 4096);
    if EGOV_MARKERS.iter().any(|m| head.contains(m)) {
        return true;
    }
    head.contains("xml-stylesheet")
        && (head.contains(".xsl") || head.contains("text/xsl"))
        && (head.contains("様式")
            || head.contains("申請")
            || head.contains("通知")
            || head.contains("届出")
            || head.contains("機構"))
}

/// Return true if bytes are an e-Gov official document ZIP (`XML + XSL` or containing e-Gov XML).
#[cfg(feature = "zip")]
pub fn is_egov_zip(data: &[u8]) -> bool {
    let Ok(archive) = ZipArchive::open(data) else {
        return false;
    };
    let Ok(expanded) = archive.expand_nested_zips(1) else {
        return false;
    };
    let mut has_xml = false;
    let mut has_xsl = false;
    for (name, bytes) in &expanded {
        let lower = name.to_ascii_lowercase();
        if lower.ends_with(".xml") {
            has_xml = true;
            #[cfg(feature = "jp-gov")]
            let is_known_jp_xml = is_egov_xml(bytes)
                || crate::formats::moj_touki::is_moj_touki_xml(bytes)
                || crate::formats::deduction_cert::is_deduction_cert_xml(bytes);
            #[cfg(not(feature = "jp-gov"))]
            let is_known_jp_xml = is_egov_xml(bytes);
            if is_known_jp_xml {
                return true;
            }
        } else if lower.ends_with(".xsl") || lower.ends_with(".xslt") {
            has_xsl = true;
        }
    }
    has_xml && has_xsl
}

/// Inspect a standalone e-Gov XML document into a [`GovDocument`].
pub fn inspect_xml(data: &[u8]) -> Result<GovDocument, GovXmlError> {
    let prepared = PreparedXml::from_bytes(data)?;
    let parsed = prepared.parse(data)?;
    inspect_xml_parsed(&parsed)
}

/// Inspect a pre-parsed standalone e-Gov XML document.
pub(crate) fn inspect_xml_parsed(parsed: &ParsedXml<'_>) -> Result<GovDocument, GovXmlError> {
    let stylesheet_href = parsed.stylesheet_href.map(str::to_owned);
    let root = parsed.root();

    let mut fields = Vec::new();
    for child in root.children().filter(Node::is_element) {
        collect_fields(child, "", &mut fields);
    }
    let signatures = parsed.signatures();

    let mut metadata = Vec::new();
    for &key in HIGHLIGHT_KEYS {
        if let Some(found) = fields
            .iter()
            .find(|f| f.path.rsplit('/').next().unwrap_or(&f.path) == key)
        {
            metadata.push(KeyValue {
                label: key.to_owned(),
                value: found.value.clone(),
            });
        }
    }

    let title = metadata
        .iter()
        .find(|kv| {
            matches!(
                kv.label.as_str(),
                "通知書名称" | "手続名称" | "申請書様式名称" | "件名"
            )
        })
        .map(|kv| kv.value.clone())
        .unwrap_or_else(|| root.tag_name().name().to_owned());

    let mut diagnostics = Vec::new();
    if let Some(ref href) = stylesheet_href {
        diagnostics.push(format!(
            "参照スタイルシート '{href}' は inspect では適用されません（帳票再現には XSLT レンダラを使用してください）。"
        ));
    }

    Ok(GovDocument {
        kind: DocKind::EgovOfficial,
        format_id: Some("egov-official".into()),
        title,
        root_element: root.tag_name().name().to_owned(),
        namespace: root.default_namespace().map(str::to_owned),
        stylesheet_href,
        metadata,
        sections: Vec::new(),
        fields,
        signatures,
        package_entries: Vec::new(),
        preview_svg: None,
        diagnostics,
    })
}

/// Inspect an e-Gov official document ZIP package (including 1 level of nested ZIPs)
/// using the default built-in [`crate::FormatRegistry`].
#[cfg(feature = "zip")]
pub fn inspect_zip(data: &[u8]) -> Result<GovDocument, GovXmlError> {
    inspect_zip_with_registry(data, crate::registry::FormatRegistry::default_builtin())
}

/// Inspect an official document ZIP package (including 1 level of nested ZIPs),
/// dispatching each XML entry through `registry`.
#[cfg(feature = "zip")]
pub fn inspect_zip_with_registry(
    data: &[u8],
    registry: &crate::registry::FormatRegistry,
) -> Result<GovDocument, GovXmlError> {
    inspect_zip_with_registry_and_options(
        data,
        registry,
        crate::xml_util::XmlParseOptions::default(),
    )
}

/// Inspect an official document ZIP package with explicit parse options and optional
/// cryptographic signature verification embedded into [`GovDocument::signatures`].
#[cfg(feature = "zip")]
pub fn inspect_zip_with_inspect_options(
    data: &[u8],
    registry: &crate::registry::FormatRegistry,
    options: &crate::formats::InspectOptions,
) -> Result<GovDocument, GovXmlError> {
    #[cfg_attr(not(feature = "signature-verification"), allow(unused_mut))]
    let mut doc = inspect_zip_with_registry_and_options(data, registry, options.parse)?;
    #[cfg(feature = "signature-verification")]
    if let Some(ref verify) = options.verify {
        crate::signature::apply_zip_verifications(&mut doc, data, verify)?;
    }
    Ok(doc)
}

/// Inspect an official document ZIP package (including 1 level of nested ZIPs),
/// dispatching each XML entry through `registry` with explicit [`crate::xml_util::XmlParseOptions`].
#[cfg(feature = "zip")]
pub fn inspect_zip_with_registry_and_options(
    data: &[u8],
    registry: &crate::registry::FormatRegistry,
    options: crate::xml_util::XmlParseOptions,
) -> Result<GovDocument, GovXmlError> {
    let archive = ZipArchive::open(data)?;
    let expanded = archive.expand_nested_zips(1)?;

    let mut package_entries = Vec::new();
    let mut xsl_rows = Vec::new();
    let mut doc_rows = Vec::new();
    let mut combined_fields = Vec::new();
    let mut combined_signatures = Vec::new();
    let mut combined_meta = Vec::new();
    let mut first_title = None;
    let mut first_stylesheet = None;
    let mut first_preview_svg = None;
    let mut xml_count = 0usize;
    let mut diagnostics = Vec::new();

    for (path, bytes) in &expanded {
        let lower = path.to_ascii_lowercase();
        let is_xml = is_inspectable_xml_entry(&lower, bytes);
        let kind_hint = if is_xml {
            "xml"
        } else {
            classify_entry_kind(&lower)
        };
        package_entries.push(PackageEntry {
            path: path.clone(),
            size_bytes: bytes.len(),
            kind_hint: kind_hint.to_owned(),
        });

        if kind_hint == "xsl" {
            let (ver, tpl_count) = inspect_xsl_summary(bytes);
            xsl_rows.push(vec![
                path.clone(),
                ver.unwrap_or_else(|| "-".into()),
                tpl_count.to_string(),
            ]);
        } else if kind_hint == "xml" {
            xml_count += 1;
            match registry.inspect_with_options(bytes, options) {
                Ok(doc) => {
                    if first_title.is_none() {
                        first_title = Some(doc.title.clone());
                    }
                    if first_stylesheet.is_none() {
                        first_stylesheet = doc.stylesheet_href.clone();
                    }
                    if first_preview_svg.is_none() && doc.preview_svg.is_some() {
                        first_preview_svg = doc.preview_svg;
                    }
                    doc_rows.push(vec![
                        path.clone(),
                        doc.title.clone(),
                        doc.stylesheet_href.clone().unwrap_or_else(|| "-".into()),
                        doc.signatures.len().to_string(),
                    ]);
                    for kv in doc.metadata {
                        if !combined_meta.iter().any(|m: &KeyValue| m.label == kv.label) {
                            combined_meta.push(kv);
                        }
                    }
                    for field in doc.fields {
                        if combined_fields.len() < DEFAULT_MAX_FIELDS {
                            combined_fields.push(FieldEntry {
                                path: format!("{path}:{}", field.path),
                                value: field.value,
                                source_path: field.source_path,
                            });
                        }
                    }
                    combined_signatures.extend(doc.signatures);
                }
                Err(err) => {
                    diagnostics.push(format!("'{path}' の解析に失敗しました: {err}"));
                }
            }
        }
    }

    if xml_count == 0 {
        return Err(GovXmlError::Zip(
            "ZIP package contains no XML documents".into(),
        ));
    }

    let mut sections = Vec::new();
    if !doc_rows.is_empty() {
        sections.push(TableSection {
            title: "同梱 XML 文書".into(),
            headers: vec![
                "パス".into(),
                "名称".into(),
                "参照XSL".into(),
                "署名数".into(),
            ],
            rows: doc_rows,
        });
    }
    if !xsl_rows.is_empty() {
        sections.push(TableSection {
            title: "同梱スタイルシート (XSL)".into(),
            headers: vec!["パス".into(), "XSLT版".into(), "テンプレート数".into()],
            rows: xsl_rows,
        });
    }

    let title = first_title.unwrap_or_else(|| "e-Gov 電子公文書パッケージ".into());

    Ok(GovDocument {
        kind: DocKind::EgovPackage,
        format_id: Some("egov-package".into()),
        title,
        root_element: "package".into(),
        namespace: None,
        stylesheet_href: first_stylesheet,
        metadata: combined_meta,
        sections,
        fields: combined_fields,
        signatures: combined_signatures,
        package_entries,
        preview_svg: first_preview_svg,
        diagnostics,
    })
}

#[cfg(feature = "zip")]
pub(crate) fn classify_entry_kind(lower_path: &str) -> &'static str {
    if lower_path.ends_with(".xml")
        || lower_path.ends_with(".xtx")
        || lower_path.ends_with(".xbrl")
        || lower_path.ends_with(".gml")
        || lower_path.ends_with(".landxml")
        || lower_path.ends_with(".kml")
    {
        "xml"
    } else if lower_path.ends_with(".xsl") || lower_path.ends_with(".xslt") {
        "xsl"
    } else if lower_path.ends_with(".pdf") {
        "pdf"
    } else if lower_path.ends_with(".csv") {
        "csv"
    } else {
        "other"
    }
}

#[cfg(feature = "zip")]
pub(crate) fn is_inspectable_xml_entry(lower_path: &str, bytes: &[u8]) -> bool {
    if classify_entry_kind(lower_path) == "xml" {
        return true;
    }
    (lower_path.ends_with(".xhtml")
        || lower_path.ends_with(".htm")
        || lower_path.ends_with(".html"))
        && crate::formats::edinet_xbrl::is_edinet_xbrl_xml(bytes)
}

#[cfg(feature = "zip")]
fn inspect_xsl_summary(bytes: &[u8]) -> (Option<String>, usize) {
    let Ok(prepared) = PreparedXml::from_bytes(bytes) else {
        return (None, 0);
    };
    let Ok(parsed) = prepared.parse(bytes) else {
        return (None, 0);
    };
    let version = parsed.root().attribute("version").map(str::to_owned);
    let templates = parsed
        .doc
        .descendants()
        .filter(|n| n.is_element() && n.tag_name().name() == "template")
        .count();
    (version, templates)
}

fn collect_fields(node: Node<'_, '_>, prefix: &str, out: &mut Vec<FieldEntry>) {
    if out.len() >= DEFAULT_MAX_FIELDS {
        return;
    }
    let name = node.tag_name().name();
    if matches!(name, "Signature" | "QualifyingProperties") {
        return;
    }
    let path = if prefix.is_empty() {
        name.to_owned()
    } else {
        format!("{prefix}/{name}")
    };
    let mut has_child_elem = false;
    for child in node.children().filter(Node::is_element) {
        has_child_elem = true;
        collect_fields(child, &path, out);
    }
    if !has_child_elem && let Some(val) = node.text().map(str::trim).filter(|s| !s.is_empty()) {
        out.push(FieldEntry::new(path, val));
    }
}
