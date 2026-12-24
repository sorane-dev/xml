// SPDX-License-Identifier: MIT OR Apache-2.0

//! Reader for NTA electronic tax deduction certificates (電子的控除証明書等).
//!
//! Covers standard e-Tax deduction certificate and MynaPortal-linked payment report XML forms
//! (`TEG104`–`TEG109`, `TEG200`, `TEG204`, `TEG300`, `TEG407`–`TEG408`, `TEG700`,
//! `TEG800`–`TEG860`, `TEG900`, `TEG910`–`TEG913`, `HSZ361`, `HSZ401`, `HSZ831`, `HSZ841`,
//! and `HSZ941`) using the `http://xml.e-tax.nta.go.jp/XSD/kyotsu` namespace or matching form root tags.

use std::collections::BTreeMap;

use roxmltree::Node;

use crate::{
    error::GovXmlError,
    ir::{DocKind, FieldEntry, GovDocument, KeyValue, TableSection},
    xml_util::{
        DEFAULT_MAX_FIELDS, ParsedXml, PreparedXml, format_jp_date_node, format_yen_if_integer,
        looks_like_xml, sniff_head,
    },
};

/// Known NTA electronic deduction certificate form codes and human-readable titles.
const FORM_LABELS: &[(&str, &str)] = &[
    ("TEG104", "給与所得の源泉徴収票"),
    ("TEG105", "給与所得の源泉徴収票"),
    ("TEG106", "給与所得の源泉徴収票"),
    ("TEG107", "給与所得の源泉徴収票"),
    ("TEG108", "給与所得の源泉徴収票"),
    ("TEG109", "給与所得の源泉徴収票"),
    ("TEG110", "給与所得の源泉徴収票"),
    ("TEG200", "特定口座年間取引報告書"),
    ("TEG204", "特定口座年間取引報告書"),
    ("TEG300", "退職所得の源泉徴収票・特別徴収票"),
    ("TEG407", "公的年金等の源泉徴収票"),
    ("TEG408", "公的年金等の源泉徴収票"),
    ("TEG409", "公的年金等の源泉徴収票"),
    ("TEG700", "医療費通知"),
    ("TEG800", "生命保険料控除証明書"),
    ("TEG810", "地震保険料控除証明書"),
    ("TEG820", "寄附金受領証明書"),
    ("TEG821", "寄附金受領証明書（複数寄附対応用）"),
    ("TEG822", "寄附金受領証明書（複数寄附対応用）"),
    ("TEG823", "寄附金受領証明書（複数寄附対応用）"),
    ("TEG830", "寄附金控除に関する証明書"),
    ("TEG840", "社会保険料控除証明書"),
    ("TEG841", "社会保険料控除証明書"),
    ("TEG850", "小規模企業共済等掛金控除証明書"),
    ("TEG860", "国民年金保険料控除証明書"),
    ("TEG900", "住宅取得資金に係る借入金の年末残高等証明書"),
    ("TEG910", "年末調整のための住宅借入金等特別控除証明書"),
    ("TEG911", "年末調整のための住宅借入金等特別控除証明書"),
    ("TEG912", "年末調整のための住宅借入金等特別控除証明書"),
    ("TEG913", "年末調整のための住宅借入金等特別控除証明書"),
    ("TEG914", "年末調整のための住宅借入金等特別控除証明書"),
    ("HSZ361", "生命保険契約等の一時金の支払調書"),
    ("HSZ401", "損害保険契約等の満期返戻金等の支払調書"),
    ("HSZ831", "生命保険契約等の年金の支払調書"),
    ("HSZ841", "損害保険契約等の年金の支払調書"),
    ("HSZ941", "住宅取得資金に係る借入金等の年末残高等調書"),
];

const METADATA_KEYS: &[(&[&str], &str)] = &[
    (
        &[
            "syomeisyoNo",
            "shoumeisyoNo",
            "shomeishoNo",
            "証明番号",
            "証明書番号",
            "受領番号",
        ],
        "証明書番号",
    ),
    (
        &[
            "koufuDate",
            "issueDate",
            "hakkoDate",
            "交付年月日",
            "発行年月日",
            "作成日",
        ],
        "発行日",
    ),
    (&["保険金等支払日", "寄附年月日"], "支払日・寄附日"),
    (
        &["nensho", "nenbun", "taishoNen", "対象年分", "証明年分"],
        "対象年分",
    ),
    (
        &[
            "shimei",
            "name",
            "契約者氏名",
            "寄附者氏名",
            "支払者氏名",
            "受取人氏名",
            "受給者氏名",
            "退職者氏名",
            "口座開設者氏名",
            "氏名",
            "納税者氏名",
        ],
        "氏名・契約者",
    ),
    (&["jusho", "address", "住所"], "住所"),
    (
        &[
            "kikanNM",
            "hakkoNM",
            "issuerNM",
            "保険会社名",
            "寄附先名称",
            "自治体名",
            "発行機関",
            "金融機関名称",
        ],
        "発行機関",
    ),
    (&["支払者名称"], "支払者"),
    (
        &[
            "koujoGaku",
            "totalGaku",
            "shinkokuGaku",
            "控除対象額",
            "証明金額",
            "合計金額",
            "支払金額",
            "払込保険料等",
            "年末残高",
        ],
        "証明金額・控除額",
    ),
    (&["給与所得控除後の金額"], "給与所得控除後の金額"),
    (&["所得控除の額の合計額"], "所得控除の額の合計額"),
    (&["社会保険料等の金額"], "社会保険料等の金額"),
    (&["譲渡損益の額"], "譲渡損益の額"),
    (&["配当等の額"], "配当等の額"),
    (&["源泉徴収税額", "gensenZeigaku"], "源泉徴収税額"),
];

const AMOUNT_HINT_KEYS: &[&str] = &[
    "gaku",
    "kin",
    "zandaka",
    "amount",
    "total",
    "金額",
    "控除",
    "残高",
    "保険料",
    "掛金",
    "寄附金",
    "所得",
    "譲渡",
    "配当",
    "税額",
];

const MAX_DETAIL_ROWS: usize = 128;
const MAX_DETAIL_COLS: usize = 10;

/// Return true if bytes represent an NTA electronic tax deduction certificate XML.
pub fn is_deduction_cert_xml(data: &[u8]) -> bool {
    if !looks_like_xml(data) {
        return false;
    }
    let head = sniff_head(data, 4096);
    has_form_root_or_marker(&head)
}

fn has_form_root_or_marker(head: &str) -> bool {
    for &(code, _) in FORM_LABELS {
        // Match `<TEG800`, `<kyo:TEG800`, `CMTEG800`, or `TEG800-`
        let open_plain = format!("<{code}");
        if let Some(pos) = head.find(&open_plain)
            && is_tag_boundary(head.as_bytes().get(pos + open_plain.len()).copied())
        {
            return true;
        }
        let open_prefixed = format!(":{code}");
        if let Some(pos) = head.find(&open_prefixed)
            && is_tag_boundary(head.as_bytes().get(pos + open_prefixed.len()).copied())
        {
            return true;
        }
        let xsl_marker = format!("CM{code}");
        if head.contains(&xsl_marker) {
            return true;
        }
        let form_dash = format!("{code}-");
        if head.contains(&form_dash) && head.contains("xml.e-tax.nta.go.jp/") {
            return true;
        }
    }
    false
}

fn is_tag_boundary(next: Option<u8>) -> bool {
    matches!(next, Some(b' ' | b'\t' | b'\r' | b'\n' | b'>' | b'/'))
}

fn lookup_form_label(code: &str) -> Option<&'static str> {
    let upper = code.to_ascii_uppercase();
    FORM_LABELS
        .iter()
        .find(|&&(c, _)| upper == c || upper.starts_with(c))
        .map(|&(_, label)| label)
}

fn detect_form_code<'a>(doc: &'a roxmltree::Document<'a>) -> Option<&'static str> {
    let root_name = doc.root_element().tag_name().name();
    for &(code, _) in FORM_LABELS {
        if root_name.eq_ignore_ascii_case(code)
            || root_name
                .to_ascii_uppercase()
                .starts_with(&format!("{code}_"))
        {
            return Some(code);
        }
    }
    for el in doc.descendants().filter(Node::is_element).take(64) {
        let name = el.tag_name().name();
        if name == "Signature" {
            continue;
        }
        for &(code, _) in FORM_LABELS {
            if name.eq_ignore_ascii_case(code) {
                return Some(code);
            }
        }
        if let Some(id) = el.attribute("id").or_else(|| el.attribute("ID")) {
            let upper = id.to_ascii_uppercase();
            for &(code, _) in FORM_LABELS {
                if upper == code || upper.starts_with(&format!("{code}-")) {
                    return Some(code);
                }
            }
        }
    }
    None
}

/// Inspect an NTA electronic tax deduction certificate XML into a [`GovDocument`].
pub fn inspect(data: &[u8]) -> Result<GovDocument, GovXmlError> {
    let prepared = PreparedXml::from_bytes(data)?;
    let parsed = prepared.parse(data)?;
    inspect_parsed(&parsed)
}

/// Inspect a pre-parsed NTA electronic tax deduction certificate XML.
pub(crate) fn inspect_parsed(parsed: &ParsedXml<'_>) -> Result<GovDocument, GovXmlError> {
    let doc = &parsed.doc;
    let stylesheet_href = parsed.stylesheet_href.map(str::to_owned);
    let root = parsed.root();
    let ns = root
        .default_namespace()
        .or_else(|| root.tag_name().namespace());

    let form_code = detect_form_code(doc);
    let title = match form_code.and_then(lookup_form_label) {
        Some(label) => {
            if let Some(code) = form_code {
                format!("{label} ({code})")
            } else {
                label.to_owned()
            }
        }
        None => format!("電子的控除証明書 ({})", root.tag_name().name()),
    };

    let signatures = parsed.signatures();

    let mut fields = Vec::new();
    for child in root.children().filter(Node::is_element) {
        collect_fields(child, "", &mut fields);
    }

    let mut metadata = Vec::new();
    if let Some(code) = form_code {
        metadata.push(KeyValue {
            label: "様式コード".into(),
            value: code.to_owned(),
        });
    }
    for (attr, label) in [
        ("VR", "様式バージョン (VR)"),
        ("softNM", "作成ソフト"),
        ("sakuseiNM", "作成者"),
        ("sakuseiDay", "作成日"),
    ] {
        if let Some(val) = root
            .attribute(attr)
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            metadata.push(KeyValue {
                label: label.into(),
                value: val.to_owned(),
            });
        }
    }

    for &(keys, label) in METADATA_KEYS {
        if metadata.iter().any(|kv| kv.label == label) {
            continue;
        }
        if let Some(found) = fields.iter().find(|f| {
            let leaf = f.path.rsplit('/').next().unwrap_or(&f.path);
            keys.iter()
                .any(|k| leaf.eq_ignore_ascii_case(k) || leaf == *k)
        }) {
            let leaf = found.path.rsplit('/').next().unwrap_or(&found.path);
            let value = if label == "証明金額・控除額" || is_amount_key(leaf) {
                format_yen_if_integer(&found.value)
            } else {
                found.value.clone()
            };
            metadata.push(KeyValue {
                label: label.into(),
                value,
            });
        }
    }

    if !metadata.iter().any(|kv| kv.label == "発行機関")
        && let Some(cert) = signatures.first().and_then(|s| s.x509_cert.as_ref())
        && let Some(issuer) = cert
            .subject_cn
            .as_deref()
            .or(cert.subject_org.as_deref())
            .or(cert.authority_hint.as_deref())
    {
        metadata.push(KeyValue {
            label: "発行機関 (署名証明書より推定)".into(),
            value: issuer.to_owned(),
        });
    }

    let mut sections = Vec::new();
    if let Some(detail_section) = extract_repeating_detail_section(root) {
        sections.push(detail_section);
    }

    let mut diagnostics = Vec::new();
    if let Some(href) = stylesheet_href.as_deref() {
        diagnostics.push(format!(
            "参照スタイルシート `{href}` が指定されています（XSL本体を同梱して `layout=form` で再現できます）。"
        ));
    }

    Ok(GovDocument {
        kind: DocKind::TaxDeductionCert,
        format_id: Some("tax-deduction-cert".into()),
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

fn is_amount_key(key: &str) -> bool {
    let lower = key.to_ascii_lowercase();
    AMOUNT_HINT_KEYS
        .iter()
        .any(|hint| lower.contains(&hint.to_ascii_lowercase()) || key.contains(hint))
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
    if let Some(date) = format_jp_date_node(node) {
        out.push(FieldEntry::new(path, date));
        return;
    }
    let mut has_child = false;
    for child in node.children().filter(Node::is_element) {
        has_child = true;
        collect_fields(child, &path, out);
    }
    if !has_child && let Some(val) = node.text().map(str::trim).filter(|s| !s.is_empty()) {
        let value = if is_amount_key(name) {
            format_yen_if_integer(val)
        } else {
            val.to_owned()
        };
        out.push(FieldEntry::new(path, value));
    }
}

fn extract_repeating_detail_section(root: Node<'_, '_>) -> Option<TableSection> {
    let mut best_group: Option<Vec<Node<'_, '_>>> = None;

    for parent in root.descendants().filter(Node::is_element) {
        if parent.tag_name().name() == "Signature"
            || parent
                .ancestors()
                .any(|a| a.is_element() && a.tag_name().name() == "Signature")
        {
            continue;
        }
        let mut by_tag: BTreeMap<&str, Vec<Node<'_, '_>>> = BTreeMap::new();
        for child in parent.children().filter(Node::is_element) {
            let tag = child.tag_name().name();
            if tag == "Signature" {
                continue;
            }
            if child.children().any(|n| n.is_element()) && format_jp_date_node(child).is_none() {
                by_tag.entry(tag).or_default().push(child);
            }
        }
        for nodes in by_tag.into_values() {
            if nodes.len() < 2 {
                continue;
            }
            let current_best = best_group.as_ref().map_or(0, Vec::len);
            if nodes.len() > current_best {
                best_group = Some(nodes);
            }
        }
    }

    let nodes = best_group?;
    let mut headers: Vec<String> = Vec::new();
    let mut parsed_rows: Vec<BTreeMap<String, String>> = Vec::new();

    for node in nodes.into_iter().take(MAX_DETAIL_ROWS) {
        let mut row_map = BTreeMap::new();
        collect_row_kv(node, "", &mut row_map);
        if row_map.is_empty() {
            continue;
        }
        for k in row_map.keys() {
            if headers.len() < MAX_DETAIL_COLS && !headers.contains(k) {
                headers.push(k.clone());
            }
        }
        parsed_rows.push(row_map);
    }

    if headers.is_empty() || parsed_rows.is_empty() {
        return None;
    }

    let rows = parsed_rows
        .into_iter()
        .map(|map| {
            headers
                .iter()
                .map(|h| map.get(h).cloned().unwrap_or_else(|| "-".into()))
                .collect()
        })
        .collect();

    Some(TableSection {
        title: "控除証明明細".into(),
        headers,
        rows,
    })
}

fn collect_row_kv(node: Node<'_, '_>, prefix: &str, out: &mut BTreeMap<String, String>) {
    for child in node.children().filter(Node::is_element) {
        let name = child.tag_name().name();
        if name == "Signature" {
            continue;
        }
        let key = if prefix.is_empty() {
            name.to_owned()
        } else {
            format!("{prefix}/{name}")
        };
        if let Some(date) = format_jp_date_node(child) {
            out.entry(key).or_insert(date);
            continue;
        }
        if child.children().any(|n| n.is_element()) {
            collect_row_kv(child, &key, out);
        } else if let Some(val) = child.text().map(str::trim).filter(|s| !s.is_empty()) {
            let value = if is_amount_key(name) {
                format_yen_if_integer(val)
            } else {
                val.to_owned()
            };
            out.entry(key).or_insert(value);
        }
    }
}
