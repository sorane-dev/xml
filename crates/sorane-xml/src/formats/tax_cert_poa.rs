// SPDX-License-Identifier: MIT OR Apache-2.0

//! Reader for NTA electronic tax payment certificates (電子納税証明書 XML その1〜その4)
//! and electronic powers of attorney (電子委任状 XML).

use roxmltree::Node;

use crate::{
    error::GovXmlError,
    ir::{DocKind, FieldEntry, GovDocument, KeyValue, TableSection},
    xml_util::{
        DEFAULT_MAX_FIELDS, ParsedXml, PreparedXml, child_text, collect_text,
        first_descendant_text, format_jp_date_node, format_yen_if_integer, looks_like_xml,
        sniff_head,
    },
};

const TAX_CERT_MARKERS: &[&str] = &[
    "xml.e-tax.nta.go.jp/XSD/nozei",
    "<NOZEI_SHOMEISHO",
    "<NozeiShomeisho",
    "<電子納税証明書",
    "<納税証明書",
    "<NSH010",
    "<NSH020",
    "<NSH030",
    "<NSH040",
    "<RNS010",
];

const POA_MARKERS: &[&str] = &[
    "xml.e-tax.nta.go.jp/XSD/inin",
    "<電子委任状",
    "<ININJYO",
    "<ININJO",
    "<PowerOfAttorney",
    "<ZIN010",
    "<ZIN020",
    "<ZIN030",
    "<KZI010",
];

const TAX_CERT_KIND_MAP: &[(&str, &str)] = &[
    ("1", "その1（納税額等証明）"),
    ("2", "その2（所得金額証明）"),
    ("3", "その3（未納の税額がないことの証明）"),
    (
        "3-2",
        "その3の2（申告所得税及復興特別所得税・消費税及地方消費税の未納なし）",
    ),
    ("3-3", "その3の3（法人税・消費税及地方消費税の未納なし）"),
    ("4", "その4（滞納処分を受けたことがないことの証明）"),
    ("NSH010", "その1（納税額等証明）"),
    ("NSH020", "その2（所得金額証明）"),
    ("NSH030", "その3（未納の税額がないことの証明）"),
    ("NSH040", "その4（滞納処分を受けたことがないことの証明）"),
];

/// Return true if bytes look like an NTA electronic tax payment certificate or electronic POA XML.
pub fn is_tax_cert_or_poa_xml(data: &[u8]) -> bool {
    if !looks_like_xml(data) {
        return false;
    }
    let head = sniff_head(data, 4096);
    if TAX_CERT_MARKERS.iter().any(|m| head.contains(m))
        || POA_MARKERS.iter().any(|m| head.contains(m))
    {
        return true;
    }
    (head.contains("委任状") && head.contains("委任者") && head.contains("受任者"))
        || (head.contains("納税証明") && (head.contains("税務署") || head.contains("証明番号")))
}

/// Inspect an electronic tax payment certificate or electronic POA XML into a [`GovDocument`].
pub fn inspect(data: &[u8]) -> Result<GovDocument, GovXmlError> {
    let prepared = PreparedXml::from_bytes(data)?;
    let parsed = prepared.parse(data)?;
    inspect_parsed(&parsed)
}

/// Inspect a pre-parsed electronic tax payment certificate or electronic POA XML.
pub(crate) fn inspect_parsed(parsed: &ParsedXml<'_>) -> Result<GovDocument, GovXmlError> {
    let root = parsed.root();
    let stylesheet_href = parsed.stylesheet_href.map(str::to_owned);
    let signatures = parsed.signatures();

    let head = sniff_head(parsed.bytes, 4096);
    let is_poa = POA_MARKERS.iter().any(|m| head.contains(m))
        || (head.contains("委任状") && head.contains("委任者"));

    if is_poa {
        Ok(inspect_poa(root, stylesheet_href, signatures))
    } else {
        Ok(inspect_tax_cert(root, stylesheet_href, signatures))
    }
}

fn find_date_or_text(root: Node<'_, '_>, tags: &[&str]) -> Option<String> {
    for &tag in tags {
        if let Some(node) = root
            .descendants()
            .find(|n| n.is_element() && n.tag_name().name() == tag)
        {
            if let Some(d) = format_jp_date_node(node) {
                return Some(d);
            }
            let text = collect_text(node);
            let trimmed = text.trim();
            if !trimmed.is_empty() {
                return Some(trimmed.to_owned());
            }
        }
    }
    None
}

fn inspect_tax_cert(
    root: Node<'_, '_>,
    stylesheet_href: Option<String>,
    signatures: Vec<crate::ir::SignatureSummary>,
) -> GovDocument {
    let cert_kind_raw = first_descendant_text(
        root,
        &[
            "証明の種類",
            "証明書種類",
            "shomeiKind",
            "CertType",
            "様式ID",
        ],
    )
    .or_else(|| root.attribute("id").map(str::to_owned));

    let cert_kind_label = cert_kind_raw.as_deref().map(|raw| {
        let trimmed = raw.trim();
        TAX_CERT_KIND_MAP
            .iter()
            .find(|&&(k, _)| k.eq_ignore_ascii_case(trimmed))
            .map(|&(_, v)| v.to_owned())
            .unwrap_or_else(|| trimmed.to_owned())
    });

    let title = match cert_kind_label.as_deref() {
        Some(label) if !label.is_empty() => format!("電子納税証明書 — {label}"),
        _ => "電子納税証明書".to_owned(),
    };

    let mut metadata = Vec::new();
    if let Some(label) = cert_kind_label {
        metadata.push(KeyValue {
            label: "証明の種類".into(),
            value: label,
        });
    }
    for (tags, label) in [
        (
            &["証明書番号", "証明番号", "shomeiNo", "CertNumber"][..],
            "証明書番号",
        ),
        (
            &["税務署名", "発行税務署", "zeimushoNM", "TaxOffice"][..],
            "発行税務署",
        ),
        (
            &[
                "納税者氏名",
                "氏名又は名称",
                "法人名称",
                "nozeishaNM",
                "TaxpayerName",
            ][..],
            "納税者氏名・名称",
        ),
        (
            &["法人番号", "hojinBango", "CorporateNumber"][..],
            "法人番号",
        ),
        (&["納税地", "住所", "nozeichi", "Address"][..], "納税地"),
        (&["証明事項", "未納の有無", "Statement"][..], "証明内容"),
    ] {
        if let Some(val) = first_descendant_text(root, tags) {
            metadata.push(KeyValue {
                label: label.into(),
                value: val,
            });
        }
    }
    if let Some(date) = find_date_or_text(
        root,
        &["交付年月日", "発行年月日", "koufuDate", "IssueDate"],
    ) {
        metadata.push(KeyValue {
            label: "交付年月日".into(),
            value: date,
        });
    }

    let mut sections = Vec::new();
    let mut item_rows = Vec::new();
    for item in root.descendants().filter(|n| {
        n.is_element()
            && matches!(
                n.tag_name().name(),
                "税目明細" | "課税明細" | "TaxItem" | "ZeimokuMeisai" | "明細"
            )
    }) {
        if item_rows.len() >= 128 {
            break;
        }
        let tax_type = child_text(item, "税目")
            .or_else(|| child_text(item, "TaxType"))
            .or_else(|| child_text(item, "zeimoku"))
            .unwrap_or("")
            .to_owned();
        let period = child_text(item, "年度")
            .or_else(|| child_text(item, "課税期間"))
            .or_else(|| child_text(item, "Period"))
            .or_else(|| child_text(item, "nendo"))
            .unwrap_or("")
            .to_owned();
        let assessed = child_text(item, "納付すべき税額")
            .or_else(|| child_text(item, "所得金額"))
            .or_else(|| child_text(item, "AssessedAmount"))
            .map(format_yen_if_integer)
            .unwrap_or_default();
        let paid = child_text(item, "納付済額")
            .or_else(|| child_text(item, "PaidAmount"))
            .map(format_yen_if_integer)
            .unwrap_or_default();
        let unpaid = child_text(item, "未納税額")
            .or_else(|| child_text(item, "UnpaidAmount"))
            .map(format_yen_if_integer)
            .unwrap_or_default();
        if !tax_type.is_empty() || !period.is_empty() || !assessed.is_empty() {
            item_rows.push(vec![tax_type, period, assessed, paid, unpaid]);
        }
    }
    if !item_rows.is_empty() {
        sections.push(TableSection {
            title: "税目別証明明細".into(),
            headers: vec![
                "税目".into(),
                "年度・課税期間".into(),
                "納付すべき税額 / 所得金額".into(),
                "納付済額".into(),
                "未納税額".into(),
            ],
            rows: item_rows,
        });
    }

    let fields = collect_leaf_fields(root, DEFAULT_MAX_FIELDS);
    GovDocument {
        kind: DocKind::TaxCertificateOrPoa,
        format_id: Some("tax-cert-poa".into()),
        title,
        root_element: root.tag_name().name().to_owned(),
        namespace: root.default_namespace().map(str::to_owned),
        stylesheet_href,
        metadata,
        sections,
        fields,
        package_entries: Vec::new(),
        signatures,
        preview_svg: None,
        diagnostics: Vec::new(),
    }
}

fn inspect_poa(
    root: Node<'_, '_>,
    stylesheet_href: Option<String>,
    signatures: Vec<crate::ir::SignatureSummary>,
) -> GovDocument {
    let title = first_descendant_text(root, &["委任状名称", "手続名称", "表題", "Title"])
        .unwrap_or_else(|| "電子委任状".into());

    let mut metadata = Vec::new();
    for (tags, label) in [
        (
            &["委任状番号", "識別番号", "PoaId", "ininjyoNo"][..],
            "委任状番号",
        ),
        (
            &[
                "委任者名称",
                "委任者氏名",
                "委任者法人名称",
                "PrincipalName",
            ][..],
            "委任者",
        ),
        (
            &["委任者法人番号", "法人番号", "PrincipalCorporateNumber"][..],
            "委任者法人番号",
        ),
        (
            &["委任者代表者", "代表者氏名", "PrincipalRepresentative"][..],
            "委任者代表者",
        ),
        (
            &["受任者氏名", "代理人氏名", "受任者名称", "AgentName"][..],
            "受任者・代理人",
        ),
        (
            &["受任者資格", "代理人資格", "AgentQualification"][..],
            "受任者資格",
        ),
        (
            &["委任事項", "委任内容", "対象手続", "Scope"][..],
            "委任事項・権限範囲",
        ),
        (&["提出先", "提出先行政機関", "Recipient"][..], "提出先"),
    ] {
        if let Some(val) = first_descendant_text(root, tags) {
            metadata.push(KeyValue {
                label: label.into(),
                value: val,
            });
        }
    }
    if let Some(created) = find_date_or_text(root, &["作成年月日", "委任年月日", "IssueDate"])
    {
        metadata.push(KeyValue {
            label: "作成・委任年月日".into(),
            value: created,
        });
    }
    let valid_from = find_date_or_text(root, &["有効期間開始日", "委任開始日", "ValidFrom"]);
    let valid_to = find_date_or_text(
        root,
        &["有効期間終了日", "委任終了日", "有効期限", "ValidTo"],
    );
    match (valid_from, valid_to) {
        (Some(f), Some(t)) => metadata.push(KeyValue {
            label: "有効期間".into(),
            value: format!("{f} 〜 {t}"),
        }),
        (Some(f), None) => metadata.push(KeyValue {
            label: "有効期間開始日".into(),
            value: f,
        }),
        (None, Some(t)) => metadata.push(KeyValue {
            label: "有効期限".into(),
            value: t,
        }),
        (None, None) => {}
    }

    let mut sections = Vec::new();
    let mut scope_rows = Vec::new();
    for item in root.descendants().filter(|n| {
        n.is_element()
            && matches!(
                n.tag_name().name(),
                "委任手続" | "代理権項目" | "DelegatedAuthority" | "Procedure"
            )
    }) {
        if scope_rows.len() >= 128 {
            break;
        }
        let code = child_text(item, "手続コード")
            .or_else(|| child_text(item, "Code"))
            .or_else(|| item.attribute("code"))
            .unwrap_or("")
            .to_owned();
        let name = child_text(item, "手続名称")
            .or_else(|| child_text(item, "項目名"))
            .or_else(|| child_text(item, "Name"))
            .map(str::to_owned)
            .unwrap_or_else(|| collect_text(item).trim().to_owned());
        let limit = child_text(item, "制限事項")
            .or_else(|| child_text(item, "備考"))
            .or_else(|| child_text(item, "Constraint"))
            .unwrap_or("")
            .to_owned();
        if !code.is_empty() || !name.is_empty() {
            scope_rows.push(vec![code, name, limit]);
        }
    }
    if !scope_rows.is_empty() {
        sections.push(TableSection {
            title: "委任対象手続・代理権一覧".into(),
            headers: vec![
                "コード".into(),
                "対象手続・権限".into(),
                "制限・備考".into(),
            ],
            rows: scope_rows,
        });
    }

    let fields = collect_leaf_fields(root, DEFAULT_MAX_FIELDS);
    GovDocument {
        kind: DocKind::TaxCertificateOrPoa,
        format_id: Some("tax-cert-poa".into()),
        title,
        root_element: root.tag_name().name().to_owned(),
        namespace: root.default_namespace().map(str::to_owned),
        stylesheet_href,
        metadata,
        sections,
        fields,
        package_entries: Vec::new(),
        signatures,
        preview_svg: None,
        diagnostics: Vec::new(),
    }
}

fn collect_leaf_fields(root: Node<'_, '_>, max_fields: usize) -> Vec<FieldEntry> {
    let mut fields = Vec::new();
    let mut stack: Vec<(Node<'_, '_>, String)> = vec![(root, String::new())];
    while let Some((node, prefix)) = stack.pop() {
        if fields.len() >= max_fields {
            break;
        }
        let mut children: Vec<Node<'_, '_>> = node.children().filter(|c| c.is_element()).collect();
        children.reverse();
        for child in children {
            let name = child.tag_name().name();
            if name == "Signature" {
                continue;
            }
            let path = if prefix.is_empty() {
                name.to_owned()
            } else {
                format!("{prefix}/{name}")
            };
            let has_elem_child = child.children().any(|c| c.is_element());
            if has_elem_child {
                stack.push((child, path));
            } else if let Some(text) = child.text().map(str::trim).filter(|s| !s.is_empty()) {
                fields.push(FieldEntry {
                    path,
                    source_path: None,
                    value: text.to_owned(),
                });
                if fields.len() >= max_fields {
                    break;
                }
            }
        }
    }
    fields
}
