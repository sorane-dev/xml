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

/// Return true if bytes appear to be an e-Gov issued cover XML document (`<DOC>`).
pub fn is_egov_issued_xml(data: &[u8]) -> bool {
    if !looks_like_xml(data) {
        return false;
    }
    let head = sniff_head(data, 8192);
    head.match_indices("<DOC").any(|(i, _)| {
        head.as_bytes()
            .get(i + 4)
            .is_some_and(|byte| byte.is_ascii_whitespace() || matches!(byte, b'>' | b'/'))
    })
}

/// Return true if a filename or path matches an e-Gov application configuration XML
/// (`kousei.xml` or `kouseiYYYYMMDDHHMMSSmmm.xml`).
pub fn is_configuration_xml(name: &str) -> bool {
    let basename = name.rsplit(['/', '\\']).next().unwrap_or(name);
    let lower = basename.to_ascii_lowercase();
    lower
        .strip_prefix("kousei")
        .and_then(|suffix| suffix.strip_suffix(".xml"))
        .is_some_and(|stamp| {
            stamp.is_empty() || (stamp.len() == 17 && stamp.bytes().all(|b| b.is_ascii_digit()))
        })
}

/// Classification of a ZIP archive for official document / XML package detection.
#[cfg(feature = "zip")]
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ZipPackageKind {
    /// Known non-official container (OOXML/XPS/VSDX/MDBX, ODF/EPUB/HWPX/IDML,
    /// OFD, EDINET XBRL, or broken OOXML missing `[Content_Types].xml`).
    ExcludedContainer,
    /// Recognized e-Gov / Japanese official document XML package (`XML + XSL`,
    /// `kousei*.xml` configuration XML, `<DOC>` issued cover XML, or known
    /// `jp-gov` XML/XTX payload).
    EgovOfficial,
    /// Recognized ETSI EN 319 162 ASiC-E / ASiC-S signed ZIP container
    /// (`.asice` / `.asics`, identified by `application/vnd.etsi.asic-e+zip` or
    /// `application/vnd.etsi.asic-s+zip` in `mimetype`, or `META-INF/*signatures*.xml`
    /// / `META-INF/*ASiCManifest*.xml`).
    Asic,
    /// Non-excluded ZIP containing at least one inspectable XML payload
    /// (`.xml`, `.xtx`, `.xbrl`, `.gml`, `.landxml`, `.kml`, or iXBRL
    /// `.xhtml`/`.htm`/`.html`) that did not match [`Self::EgovOfficial`].
    GenericXmlPackage,
    /// Valid non-excluded ZIP containing no inspectable XML entries.
    NonXmlZip,
}

#[cfg(feature = "zip")]
impl ZipPackageKind {
    /// Return `true` if the archive was classified as an e-Gov / official XML package.
    pub fn is_egov_official(self) -> bool {
        matches!(self, Self::EgovOfficial)
    }

    /// Return `true` if the archive was classified as an ETSI ASiC-E / ASiC-S container.
    pub fn is_asic(self) -> bool {
        matches!(self, Self::Asic)
    }

    /// Return `true` if the archive is a non-excluded ZIP carrying inspectable XML.
    pub fn is_xml_package(self) -> bool {
        matches!(
            self,
            Self::EgovOfficial | Self::Asic | Self::GenericXmlPackage
        )
    }

    /// Return `true` if the archive was excluded as a known non-official container format.
    pub fn is_excluded_container(self) -> bool {
        matches!(self, Self::ExcludedContainer)
    }
}

#[cfg(feature = "zip")]
fn normalize_container_check_path(path: &str) -> String {
    let lower = path.replace('\\', "/").to_ascii_lowercase();
    let mut trimmed = lower.as_str();
    loop {
        if let Some(rest) = trimmed.strip_prefix('/') {
            trimmed = rest;
        } else if let Some(rest) = trimmed.strip_prefix("./") {
            trimmed = rest;
        } else {
            break;
        }
    }
    trimmed.to_owned()
}

#[cfg(feature = "zip")]
fn is_non_mimetype_excluded_entry(path: &str) -> bool {
    let trimmed = normalize_container_check_path(path);
    matches!(
        trimmed.as_str(),
        "[content_types].xml"
            | "ofd.xml"
            | "meta-inf/container.xml"
            | "_rels/.rels"
            | "word/document.xml"
            | "xl/workbook.xml"
            | "ppt/presentation.xml"
            | "xbrl/publicdoc/manifest_publicdoc.xml"
    )
}

#[cfg(feature = "zip")]
fn is_asic_mimetype_bytes(bytes: &[u8]) -> bool {
    let Ok(text) = std::str::from_utf8(bytes) else {
        return false;
    };
    let trimmed = text.trim();
    trimmed.eq_ignore_ascii_case("application/vnd.etsi.asic-e+zip")
        || trimmed.eq_ignore_ascii_case("application/vnd.etsi.asic-s+zip")
}

#[cfg(feature = "zip")]
fn is_asic_meta_inf_xml_path(path: &str) -> bool {
    let normalized = normalize_container_check_path(path);
    let Some(rest) = normalized.strip_prefix("meta-inf/") else {
        return false;
    };
    if rest.contains('/') || !rest.ends_with(".xml") {
        return false;
    }
    rest.contains("signatures")
        || rest.contains("asicmanifest")
        || rest.contains("asicarchivemanifest")
}

#[cfg(feature = "zip")]
fn is_asic_meta_inf_cms_or_tst_path(path: &str) -> bool {
    let normalized = normalize_container_check_path(path);
    let Some(rest) = normalized.strip_prefix("meta-inf/") else {
        return false;
    };
    if rest.contains('/') {
        return false;
    }
    (rest.ends_with(".p7s") && rest.contains("signature"))
        || (rest.ends_with(".tst") && rest.contains("timestamp"))
}

/// Return `true` if a ZIP entry path identifies a known non-official container
/// (OOXML/XPS/VSDX/MDBX, ODF/EPUB/HWPX/IDML, OFD, EDINET XBRL, or broken OOXML
/// missing `[Content_Types].xml`).
#[cfg(feature = "zip")]
pub fn is_excluded_container_entry(path: &str) -> bool {
    let trimmed = normalize_container_check_path(path);
    trimmed == "mimetype" || is_non_mimetype_excluded_entry(path)
}

#[cfg(feature = "zip")]
fn is_egov_package_xml(bytes: &[u8]) -> bool {
    let base = is_egov_xml(bytes) || is_egov_issued_xml(bytes);
    #[cfg(feature = "jp-gov")]
    {
        base || crate::formats::moj_touki::is_moj_touki_xml(bytes)
            || crate::formats::deduction_cert::is_deduction_cert_xml(bytes)
            || crate::formats::etax::is_etax_xml(bytes)
            || crate::formats::etax::is_eltax_xml(bytes)
            || crate::formats::myna::is_medical_expense_xml(bytes)
            || crate::formats::jpo::is_jpo_xml(bytes)
            || crate::formats::pmda_packins::is_pmda_packins_xml(bytes)
            || crate::formats::egov_law::is_egov_law_xml(bytes)
            || crate::formats::cals::is_cals_xml(bytes)
            || crate::formats::boring_xml::is_boring_log_xml(bytes)
            || crate::formats::jma::is_jma_xml(bytes)
            || crate::formats::jma::is_l_alert_xml(bytes)
    }
    #[cfg(not(feature = "jp-gov"))]
    {
        base
    }
}

/// Classify a ZIP archive for official document / XML package routing while preserving
/// bounded-ZIP limit and unsupported-feature errors for non-excluded archives.
///
/// Known non-official containers (such as OOXML, ODF, EPUB, OFD, and EDINET XBRL
/// archives) return `Ok(ZipPackageKind::ExcludedContainer)` even when their entry count,
/// entry size, or archive size exceeds `sorane-xml`'s ZIP bounds.
#[cfg(feature = "zip")]
pub fn classify_zip_package(data: &[u8]) -> Result<ZipPackageKind, GovXmlError> {
    if data.len() > crate::zip::MAX_TOTAL_BYTES {
        if crate::zip::cd_has_entry(data, is_excluded_container_entry) {
            return Ok(ZipPackageKind::ExcludedContainer);
        }
        if crate::zip::is_zip_bytes(data) {
            return Err(GovXmlError::SizeLimit(format!(
                "ZIP archive exceeds {} bytes",
                crate::zip::MAX_TOTAL_BYTES
            )));
        }
        return Err(GovXmlError::Zip("missing ZIP magic bytes".into()));
    }

    let archive = match ZipArchive::open(data) {
        Ok(archive) => archive,
        Err(err) => {
            if matches!(err, GovXmlError::SizeLimit(_) | GovXmlError::Unsupported(_))
                && crate::zip::cd_has_entry(data, is_excluded_container_entry)
            {
                return Ok(ZipPackageKind::ExcludedContainer);
            }
            return Err(err);
        }
    };

    if archive
        .entries()
        .any(|entry| is_non_mimetype_excluded_entry(&entry.name))
    {
        return Ok(ZipPackageKind::ExcludedContainer);
    }

    if let Some(mimetype_entry) = archive
        .entries()
        .find(|entry| normalize_container_check_path(&entry.name) == "mimetype")
    {
        if mimetype_entry.uncompressed_size <= 256
            && let Ok(Some(bytes)) = archive.read_entry(&mimetype_entry.name)
            && is_asic_mimetype_bytes(&bytes)
        {
            return Ok(ZipPackageKind::Asic);
        }
        return Ok(ZipPackageKind::ExcludedContainer);
    }

    for entry in archive.entries() {
        if is_asic_meta_inf_cms_or_tst_path(&entry.name) {
            return Ok(ZipPackageKind::Asic);
        }
        if is_asic_meta_inf_xml_path(&entry.name)
            && let Ok(Some(bytes)) = archive.read_entry(&entry.name)
            && crate::formats::etsi_trust::is_etsi_trust_xml(&bytes)
        {
            return Ok(ZipPackageKind::Asic);
        }
    }

    let expanded = archive.expand_nested_zips(1)?;
    let mut has_xml = false;
    let mut has_xsl = false;
    let mut has_inspectable_xml = false;

    for (path, bytes) in &expanded {
        let lower = path.to_ascii_lowercase();
        if lower.ends_with(".xsl") || lower.ends_with(".xslt") {
            has_xsl = true;
            continue;
        }

        let basename = path.rsplit('/').next().unwrap_or(path.as_str());
        if is_configuration_xml(basename) && looks_like_xml(bytes) {
            return Ok(ZipPackageKind::EgovOfficial);
        }

        if (lower.ends_with(".xml") || lower.ends_with(".xtx")) && looks_like_xml(bytes) {
            has_xml = true;
            has_inspectable_xml = true;
            if is_egov_package_xml(bytes) {
                return Ok(ZipPackageKind::EgovOfficial);
            }
            continue;
        }

        if is_inspectable_xml_entry(&lower, bytes) && looks_like_xml(bytes) {
            has_inspectable_xml = true;
        }
    }

    if has_xml && has_xsl {
        Ok(ZipPackageKind::EgovOfficial)
    } else if has_inspectable_xml {
        Ok(ZipPackageKind::GenericXmlPackage)
    } else {
        Ok(ZipPackageKind::NonXmlZip)
    }
}

/// Return true if bytes are an e-Gov official document ZIP (`XML + XSL`, `kousei*.xml`,
/// `<DOC>` issued cover XML, or a non-excluded ZIP containing known official XML/XTX),
/// expanding up to 1 level of nested ZIPs.
///
/// Use [`classify_zip_package`] to distinguish non-matching archives from ZIP size-limit
/// or unsupported-encryption errors.
#[cfg(feature = "zip")]
pub fn is_egov_zip(data: &[u8]) -> bool {
    classify_zip_package(data).is_ok_and(ZipPackageKind::is_egov_official)
}

/// Return true if bytes are an ETSI EN 319 162 ASiC-E / ASiC-S ZIP container.
#[cfg(feature = "zip")]
pub fn is_asic_zip(data: &[u8]) -> bool {
    classify_zip_package(data).is_ok_and(ZipPackageKind::is_asic)
}

/// Return true if bytes are a non-excluded ZIP archive containing at least one inspectable
/// XML payload (matching [`inspect_zip`] and `render_official_package` scope).
#[cfg(feature = "zip")]
pub fn is_official_xml_package_zip(data: &[u8]) -> bool {
    classify_zip_package(data).is_ok_and(ZipPackageKind::is_xml_package)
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

    let is_issued_doc = root.tag_name().namespace().is_none()
        && root.has_tag_name("DOC")
        && root
            .children()
            .any(|c| c.is_element() && c.tag_name().name() == "BODY");

    let mut metadata = Vec::new();
    for &key in HIGHLIGHT_KEYS {
        let leaf_matches = |f: &&FieldEntry| f.path.rsplit('/').next().unwrap_or(&f.path) == key;
        let found = if is_issued_doc {
            fields
                .iter()
                .find(|f| f.path.starts_with("BODY/") && leaf_matches(f))
                .or_else(|| fields.iter().find(leaf_matches))
        } else {
            fields.iter().find(leaf_matches)
        };
        if let Some(found) = found {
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
