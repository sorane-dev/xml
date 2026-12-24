// SPDX-License-Identifier: MIT OR Apache-2.0

//! Reader for MOJ Online Registration & Deposit XML (法務省 登記・供託オンライン申請システム).
//!
//! Covers 登記完了証, 登記識別情報通知, 登記事項証明書 / 要約書, 不動産登記,
//! 商業登記, 法人登記, 動産譲渡登記, 債権譲渡登記, 成年後見登記, 供託, and 電子公証.

use roxmltree::Node;

use crate::{
    error::GovXmlError,
    ir::{DocKind, FieldEntry, GovDocument, KeyValue, TableSection},
    xml_util::{DEFAULT_MAX_FIELDS, ParsedXml, PreparedXml, looks_like_xml, sniff_head},
};

const MOJ_NS_MARKERS: &[&str] = &[
    "touki-kyoutaku-online.moj.go.jp",
    "moj.go.jp/MINJI",
    "moj.go.jp/",
];

const MOJ_TAG_MARKERS: &[&str] = &[
    "登記完了証",
    "登記識別情報",
    "登記事項証明",
    "登記事項要約",
    "不動産登記",
    "商業登記",
    "法人登記",
    "動産譲渡登記",
    "債権譲渡登記",
    "成年後見登記",
    "電子公証",
    "登記の目的",
    "不動産の表示",
    "管轄登記所",
    "申請受付番号",
];

const MOJ_SUBTYPES: &[(&str, &str)] = &[
    ("登記完了証", "登記完了証"),
    ("登記識別情報", "登記識別情報通知"),
    ("登記事項証明", "登記事項証明書"),
    ("登記事項要約", "登記事項要約書"),
    ("動産譲渡登記", "動産譲渡登記 XML"),
    ("債権譲渡登記", "債権譲渡登記 XML"),
    ("成年後見登記", "成年後見登記 XML"),
    ("電子公証", "電子公証 XML"),
    ("供託", "供託オンライン申請 XML"),
    ("商業登記", "商業登記 XML"),
    ("法人登記", "法人登記 XML"),
    ("不動産登記", "不動産登記 XML"),
];

const METADATA_KEYS: &[&str] = &[
    "登記完了証名称",
    "手続名称",
    "登記の目的",
    "受付年月日",
    "申請受付年月日",
    "申請受付番号",
    "受付番号",
    "管轄登記所",
    "登記所名",
    "会社法人等番号",
    "商号",
    "法人名称",
    "本店",
    "主たる事務所",
    "不動産番号",
    "供託番号",
    "事件番号",
    "発行年月日",
    "作成年月日",
    "登記年月日",
];

const MAX_SECTION_ROWS: usize = 128;

/// Return true if bytes represent an MOJ Online Registration & Deposit XML document.
pub fn is_moj_touki_xml(data: &[u8]) -> bool {
    if !looks_like_xml(data) {
        return false;
    }
    let head = sniff_head(data, 4096);
    if MOJ_NS_MARKERS.iter().any(|m| head.contains(m)) {
        return true;
    }
    if MOJ_TAG_MARKERS.iter().any(|m| head.contains(m)) {
        return true;
    }
    head.contains("構成管理情報")
        && (head.contains("登記") || head.contains("供託") || head.contains("法務"))
}

/// Inspect an MOJ Online Registration & Deposit XML document into a [`GovDocument`].
pub fn inspect(data: &[u8]) -> Result<GovDocument, GovXmlError> {
    let prepared = PreparedXml::from_bytes(data)?;
    let parsed = prepared.parse(data)?;
    inspect_parsed(&parsed)
}

/// Inspect a pre-parsed MOJ Online Registration & Deposit XML document.
pub(crate) fn inspect_parsed(parsed: &ParsedXml<'_>) -> Result<GovDocument, GovXmlError> {
    let doc = &parsed.doc;
    let stylesheet_href = parsed.stylesheet_href.map(str::to_owned);
    let root = parsed.root();
    let ns = root
        .default_namespace()
        .or_else(|| root.tag_name().namespace());

    let mut fields = Vec::new();
    for child in root.children().filter(Node::is_element) {
        collect_fields(child, "", &mut fields);
    }

    let signatures = parsed.signatures();

    let mut metadata = Vec::new();
    for &key in METADATA_KEYS {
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

    if !metadata
        .iter()
        .any(|kv| kv.label == "管轄登記所" || kv.label == "登記所名")
        && let Some(cert) = signatures.first().and_then(|s| s.x509_cert.as_ref())
        && let Some(cn) = cert.subject_cn.as_deref()
    {
        metadata.push(KeyValue {
            label: "署名者 (証明書 CN)".into(),
            value: cn.to_owned(),
        });
    }

    let title = detect_title(doc, &root, &fields);

    let mut sections = Vec::new();
    if let Some(s) = extract_property_section(root) {
        sections.push(s);
    }
    if let Some(s) = extract_parties_section(root) {
        sections.push(s);
    }
    if let Some(s) = extract_attachments_section(root) {
        sections.push(s);
    }

    let mut diagnostics = Vec::new();
    if let Some(href) = stylesheet_href.as_deref() {
        diagnostics.push(format!(
            "参照スタイルシート `{href}` が指定されています（XSL本体を同梱して `layout=form` で再現できます）。"
        ));
    }

    Ok(GovDocument {
        kind: DocKind::MojTouki,
        format_id: Some("moj-touki".into()),
        title,
        root_element: root.tag_name().name().to_owned(),
        namespace: ns.filter(|s| !s.is_empty()).map(str::to_owned),
        stylesheet_href,
        metadata,
        sections,
        fields,
        signatures,
        package_entries: Vec::new(),
        preview_svg: None,
        diagnostics,
    })
}

fn detect_title(
    doc: &roxmltree::Document<'_>,
    root: &Node<'_, '_>,
    fields: &[FieldEntry],
) -> String {
    for key in ["登記完了証名称", "手続名称", "表題", "文書名称"] {
        if let Some(f) = fields
            .iter()
            .find(|f| f.path.rsplit('/').next().unwrap_or(&f.path) == key)
        {
            return f.value.clone();
        }
    }
    for el in doc.descendants().filter(Node::is_element).take(48) {
        let name = el.tag_name().name();
        for &(needle, label) in MOJ_SUBTYPES {
            if name.contains(needle) {
                return label.to_owned();
            }
        }
    }
    format!("法務省 登記・供託 XML ({})", root.tag_name().name())
}

fn collect_fields(node: Node<'_, '_>, prefix: &str, out: &mut Vec<FieldEntry>) {
    if out.len() >= DEFAULT_MAX_FIELDS {
        return;
    }
    let name = node.tag_name().name();
    if name == "Signature" {
        return;
    }
    let path = if prefix.is_empty() {
        name.to_owned()
    } else {
        format!("{prefix}/{name}")
    };
    let mut has_child = false;
    for child in node.children().filter(Node::is_element) {
        has_child = true;
        collect_fields(child, &path, out);
    }
    if !has_child && let Some(val) = node.text().map(str::trim).filter(|s| !s.is_empty()) {
        out.push(FieldEntry::new(path, val));
    }
}

fn is_in_signature(node: Node<'_, '_>) -> bool {
    node.ancestors()
        .any(|a| a.is_element() && a.tag_name().name() == "Signature")
}

fn first_child_or_desc_text(node: Node<'_, '_>, names: &[&str]) -> Option<String> {
    node.descendants()
        .find(|n| n.is_element() && names.contains(&n.tag_name().name()))
        .and_then(|n| n.text())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
}

fn extract_property_section(root: Node<'_, '_>) -> Option<TableSection> {
    let mut rows = Vec::new();
    for node in root.descendants().filter(Node::is_element) {
        if is_in_signature(node) {
            continue;
        }
        let name = node.tag_name().name();
        if !matches!(name, "不動産" | "不動産の表示" | "土地" | "建物") {
            continue;
        }
        // Skip outer container if it wraps child 不動産 elements.
        if name == "不動産の表示"
            && node.children().any(|c| {
                c.is_element() && matches!(c.tag_name().name(), "不動産" | "土地" | "建物")
            })
        {
            continue;
        }
        let kind = first_child_or_desc_text(node, &["種別", "不動産種別", "区分"])
            .unwrap_or_else(|| name.to_owned());
        let number = first_child_or_desc_text(node, &["不動産番号"]).unwrap_or_else(|| "-".into());
        let location =
            first_child_or_desc_text(node, &["所在", "所在地"]).unwrap_or_else(|| "-".into());
        let lot =
            first_child_or_desc_text(node, &["地番", "家屋番号"]).unwrap_or_else(|| "-".into());
        let detail = first_child_or_desc_text(node, &["地目", "種類", "構造", "地積", "床面積"])
            .unwrap_or_else(|| "-".into());

        if number != "-" || location != "-" || lot != "-" || detail != "-" {
            rows.push(vec![kind, number, location, lot, detail]);
            if rows.len() >= MAX_SECTION_ROWS {
                break;
            }
        }
    }

    (!rows.is_empty()).then(|| TableSection {
        title: "不動産の表示".into(),
        headers: vec![
            "種別".into(),
            "不動産番号".into(),
            "所在".into(),
            "地番・家屋番号".into(),
            "地目・種類等".into(),
        ],
        rows,
    })
}

fn extract_parties_section(root: Node<'_, '_>) -> Option<TableSection> {
    let mut rows = Vec::new();
    for node in root.descendants().filter(Node::is_element) {
        if is_in_signature(node) {
            continue;
        }
        let name = node.tag_name().name();
        if !matches!(
            name,
            "申請人"
                | "当事者"
                | "登記権利者"
                | "登記義務者"
                | "役員"
                | "代表者"
                | "代理人"
                | "供託者"
                | "被供託者"
        ) {
            continue;
        }
        let role = first_child_or_desc_text(node, &["資格", "役職", "区分"])
            .unwrap_or_else(|| name.to_owned());
        let party_name = first_child_or_desc_text(node, &["氏名", "名称", "商号", "氏名又は名称"])
            .unwrap_or_else(|| "-".into());
        let address = first_child_or_desc_text(node, &["住所", "本店", "所在地"])
            .unwrap_or_else(|| "-".into());

        if party_name != "-" || address != "-" {
            rows.push(vec![role, party_name, address]);
            if rows.len() >= MAX_SECTION_ROWS {
                break;
            }
        }
    }

    (!rows.is_empty()).then(|| TableSection {
        title: "当事者・申請人・役員".into(),
        headers: vec![
            "区分・役職".into(),
            "氏名・名称".into(),
            "住所・本店".into(),
        ],
        rows,
    })
}

fn extract_attachments_section(root: Node<'_, '_>) -> Option<TableSection> {
    let mut rows = Vec::new();
    for node in root.descendants().filter(Node::is_element) {
        if is_in_signature(node) {
            continue;
        }
        let name = node.tag_name().name();
        if !matches!(
            name,
            "添付情報" | "構成ファイル" | "添付ファイル" | "添付書類"
        ) {
            continue;
        }
        let file = first_child_or_desc_text(node, &["ファイル名", "ファイル名称", "name"])
            .unwrap_or_else(|| "-".into());
        let kind =
            first_child_or_desc_text(node, &["添付情報種別", "種別", "書類名称", "様式名称"])
                .unwrap_or_else(|| name.to_owned());
        let note = first_child_or_desc_text(node, &["備考", "ハッシュ値", "説明"])
            .unwrap_or_else(|| "-".into());

        if file != "-" || kind != name || note != "-" {
            rows.push(vec![kind, file, note]);
            if rows.len() >= MAX_SECTION_ROWS {
                break;
            }
        }
    }

    (!rows.is_empty()).then(|| TableSection {
        title: "添付情報・構成ファイル".into(),
        headers: vec!["種別・書類名".into(), "ファイル名".into(), "備考".into()],
        rows,
    })
}
