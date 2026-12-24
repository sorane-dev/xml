// SPDX-License-Identifier: MIT OR Apache-2.0

//! Reader for MynaPortal HL7 CDA 特定健診・電子処方箋 and 医療費通知 XML documents.

use roxmltree::Node;

use crate::{
    error::GovXmlError,
    ir::{DocKind, FieldEntry, GovDocument, KeyValue, TableSection},
    xml_util::{
        DEFAULT_MAX_FIELDS, ParsedXml, PreparedXml, child_by_local, child_text, collect_text,
        first_descendant_text, looks_like_xml, sniff_head,
    },
};

/// Return true if bytes look like an HL7 CDA 特定健診 or 電子処方箋 XML document.
pub fn is_health_check_xml(data: &[u8]) -> bool {
    if !looks_like_xml(data) {
        return false;
    }
    let head = sniff_head(data, 4096);
    head.contains("<ClinicalDocument") && head.contains("urn:hl7-org:v3")
}

/// Return true if bytes look like a MynaPortal 医療費通知 XML document.
pub fn is_medical_expense_xml(data: &[u8]) -> bool {
    if !looks_like_xml(data) {
        return false;
    }
    let head = sniff_head(data, 4096);
    head.contains("<医療費通知")
        || head.contains("<iryouhi")
        || (head.contains("医療費")
            && (head.contains("支払金額") || head.contains("支払った医療費の額")))
}

/// Inspect a MynaPortal health check CDA or medical expense notice XML.
pub fn inspect(data: &[u8]) -> Result<GovDocument, GovXmlError> {
    let prepared = PreparedXml::from_bytes(data)?;
    let parsed = prepared.parse(data)?;
    inspect_parsed(&parsed)
}

/// Inspect a pre-parsed MynaPortal health check CDA or medical expense notice XML.
pub(crate) fn inspect_parsed(parsed: &ParsedXml<'_>) -> Result<GovDocument, GovXmlError> {
    let root = parsed.root();
    let signatures = parsed.signatures();
    let stylesheet_href = parsed.stylesheet_href.map(str::to_owned);

    if is_health_check_xml(parsed.bytes) {
        Ok(inspect_cda(root, stylesheet_href, signatures))
    } else {
        Ok(inspect_medical(root, signatures))
    }
}

fn first_nested_text(root: Node<'_, '_>, container: &str, path: &[&str]) -> Option<String> {
    let mut current = root
        .descendants()
        .find(|n| n.is_element() && n.tag_name().name() == container)?;
    for &step in path {
        current = current
            .descendants()
            .find(|n| n.is_element() && n.tag_name().name() == step)?;
    }
    let text = collect_text(current);
    let trimmed = text.trim();
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed.to_owned())
    }
}

fn inspect_cda(
    root: Node<'_, '_>,
    stylesheet_href: Option<String>,
    signatures: Vec<crate::ir::SignatureSummary>,
) -> GovDocument {
    let title =
        first_descendant_text(root, &["title"]).unwrap_or_else(|| "特定健康診査結果".into());
    let mut metadata = Vec::new();
    if let Some(doc_type) = child_by_local(root, "code").and_then(|c| c.attribute("displayName"))
        && !doc_type.trim().is_empty()
    {
        metadata.push(KeyValue {
            label: "文書種別".into(),
            value: doc_type.trim().to_owned(),
        });
    }
    if let Some(dt) = child_by_local(root, "effectiveTime").and_then(|n| n.attribute("value")) {
        metadata.push(KeyValue {
            label: "実施日".into(),
            value: dt.to_owned(),
        });
    }
    if let Some(id) = root
        .descendants()
        .find(|n| n.is_element() && n.tag_name().name() == "id" && n.attribute("root").is_some())
        .and_then(|n| n.attribute("extension"))
    {
        metadata.push(KeyValue {
            label: "受診券・識別番号".into(),
            value: id.to_owned(),
        });
    }
    if let Some(patient) = first_nested_text(root, "recordTarget", &["patient", "name"]) {
        metadata.push(KeyValue {
            label: "患者氏名".into(),
            value: patient,
        });
    }
    if let Some(org) = first_nested_text(root, "author", &["representedOrganization", "name"]) {
        metadata.push(KeyValue {
            label: "作成機関".into(),
            value: org,
        });
    }
    if let Some(recipient) = first_nested_text(
        root,
        "informationRecipient",
        &["receivedOrganization", "name"],
    )
    .or_else(|| {
        first_nested_text(
            root,
            "informationRecipient",
            &["informationRecipient", "name"],
        )
    }) {
        metadata.push(KeyValue {
            label: "紹介先機関・宛先".into(),
            value: recipient,
        });
    }
    if let Some(enc_time) = root
        .descendants()
        .find(|n| n.is_element() && n.tag_name().name() == "encompassingEncounter")
        .and_then(|e| child_by_local(e, "effectiveTime"))
    {
        let low = enc_time
            .attribute("low")
            .or_else(|| child_by_local(enc_time, "low").and_then(|n| n.attribute("value")));
        let high = enc_time
            .attribute("high")
            .or_else(|| child_by_local(enc_time, "high").and_then(|n| n.attribute("value")));
        let period = match (low, high) {
            (Some(l), Some(h)) => Some(format!("{l} 〜 {h}")),
            (Some(l), None) => Some(l.to_owned()),
            (None, Some(h)) => Some(h.to_owned()),
            (None, None) => enc_time.attribute("value").map(str::to_owned),
        };
        if let Some(p) = period.filter(|s| !s.trim().is_empty()) {
            metadata.push(KeyValue {
                label: "入院・受診期間".into(),
                value: p,
            });
        }
    }

    let mut obs_rows = Vec::new();
    for obs in root
        .descendants()
        .filter(|n| n.is_element() && n.tag_name().name() == "observation")
    {
        if obs_rows.len() >= DEFAULT_MAX_FIELDS {
            break;
        }
        let code_node = child_by_local(obs, "code");
        let name = code_node
            .and_then(|c| c.attribute("displayName"))
            .unwrap_or("-");
        let code = code_node.and_then(|c| c.attribute("code")).unwrap_or("-");
        let val_node = child_by_local(obs, "value");
        let val = val_node
            .and_then(|v| {
                v.attribute("value").map(|num| match v.attribute("unit") {
                    Some(u) if !u.is_empty() => format!("{num} {u}"),
                    _ => num.to_owned(),
                })
            })
            .or_else(|| {
                val_node
                    .and_then(|v| v.attribute("displayName"))
                    .map(str::to_owned)
            })
            .unwrap_or_else(|| "-".into());
        obs_rows.push(vec![code.to_owned(), name.to_owned(), val]);
    }

    let mut med_rows = Vec::new();
    for sa in root
        .descendants()
        .filter(|n| n.is_element() && n.tag_name().name() == "substanceAdministration")
    {
        if med_rows.len() >= DEFAULT_MAX_FIELDS {
            break;
        }
        let material = child_by_local(sa, "consumable").and_then(|c| {
            c.descendants()
                .find(|n| n.is_element() && n.tag_name().name() == "manufacturedMaterial")
        });
        let mat_code = material.and_then(|m| child_by_local(m, "code"));
        let code = mat_code.and_then(|c| c.attribute("code")).unwrap_or("-");
        let drug_name = mat_code
            .and_then(|c| c.attribute("displayName"))
            .map(str::to_owned)
            .or_else(|| {
                material
                    .and_then(|m| child_by_local(m, "name"))
                    .map(collect_text)
                    .filter(|s| !s.trim().is_empty())
            })
            .unwrap_or_else(|| "-".into());

        let mut dosage_parts = Vec::new();
        if let Some(dose) = child_by_local(sa, "doseQuantity")
            && let Some(val) = dose.attribute("value")
        {
            match dose.attribute("unit") {
                Some(u) if !u.is_empty() => dosage_parts.push(format!("{val} {u}")),
                _ => dosage_parts.push(val.to_owned()),
            }
        }
        if let Some(route) =
            child_by_local(sa, "routeCode").and_then(|r| r.attribute("displayName"))
            && !route.trim().is_empty()
        {
            dosage_parts.push(route.trim().to_owned());
        }
        if let Some(text) = child_by_local(sa, "text")
            .map(collect_text)
            .filter(|s| !s.trim().is_empty())
        {
            dosage_parts.push(text.trim().to_owned());
        }
        let dosage = if dosage_parts.is_empty() {
            "-".into()
        } else {
            dosage_parts.join(" / ")
        };
        med_rows.push(vec![code.to_owned(), drug_name.trim().to_owned(), dosage]);
    }

    let mut narrative_rows = Vec::new();
    if let Some(sb) = root
        .descendants()
        .find(|n| n.is_element() && n.tag_name().name() == "structuredBody")
    {
        for sec in sb
            .descendants()
            .filter(|n| n.is_element() && n.tag_name().name() == "section")
        {
            if narrative_rows.len() >= DEFAULT_MAX_FIELDS {
                break;
            }
            let sec_title = child_by_local(sec, "title")
                .map(collect_text)
                .map(|s| collapse_ws(&s))
                .unwrap_or_default();
            let sec_code = child_by_local(sec, "code")
                .and_then(|c| c.attribute("code").or_else(|| c.attribute("displayName")))
                .unwrap_or("-")
                .to_owned();
            let sec_text = child_by_local(sec, "text")
                .map(collect_text)
                .map(|s| collapse_ws(&s))
                .unwrap_or_default();
            if sec_title.is_empty() && sec_text.is_empty() {
                continue;
            }
            narrative_rows.push(vec![
                if sec_title.is_empty() {
                    "-".into()
                } else {
                    sec_title
                },
                sec_code,
                if sec_text.is_empty() {
                    "-".into()
                } else {
                    crate::xml_util::truncate_chars(&sec_text, 240)
                },
            ]);
        }
    }

    let mut sections = Vec::new();
    if !obs_rows.is_empty() {
        sections.push(TableSection {
            title: "検査結果 (observation)".into(),
            headers: vec!["コード".into(), "項目名".into(), "測定値".into()],
            rows: obs_rows,
        });
    }
    if !med_rows.is_empty() {
        sections.push(TableSection {
            title: "処方・投薬 (substanceAdministration)".into(),
            headers: vec!["コード".into(), "薬品名".into(), "用量・用法".into()],
            rows: med_rows,
        });
    }
    if !narrative_rows.is_empty() {
        sections.push(TableSection {
            title: "診療記載セクション (CDA Section)".into(),
            headers: vec!["セクション".into(), "コード".into(), "記載内容".into()],
            rows: narrative_rows,
        });
    }

    GovDocument {
        kind: DocKind::MynaHealthCheck,
        format_id: Some("myna-health-check".into()),
        title,
        root_element: root.tag_name().name().to_owned(),
        namespace: root.default_namespace().map(str::to_owned),
        stylesheet_href,
        metadata,
        sections,
        fields: Vec::new(),
        signatures,
        package_entries: Vec::new(),
        preview_svg: None,
        diagnostics: Vec::new(),
    }
}

fn inspect_medical(
    root: Node<'_, '_>,
    signatures: Vec<crate::ir::SignatureSummary>,
) -> GovDocument {
    let title = first_descendant_text(root, &["タイトル", "title", "通知書名称"])
        .unwrap_or_else(|| "医療費通知".into());
    let mut rows = Vec::new();
    let mut total_amount: i64 = 0;
    let mut parsed_amount_count: usize = 0;
    for item in root.descendants().filter(|n| {
        n.is_element()
            && matches!(
                n.tag_name().name(),
                "医療費明細" | "医療費通知明細" | "明細" | "iryouhiMeisai" | "record"
            )
    }) {
        if rows.len() >= DEFAULT_MAX_FIELDS {
            break;
        }
        let ym = child_text(item, "診療年月")
            .or_else(|| child_text(item, "受診年月"))
            .or_else(|| child_text(item, "ym"))
            .unwrap_or("-");
        let name = child_text(item, "受診者氏名")
            .or_else(|| child_text(item, "被保険者氏名"))
            .or_else(|| child_text(item, "patient"))
            .unwrap_or("-");
        let hospital = child_text(item, "医療機関名称")
            .or_else(|| child_text(item, "医療機関名"))
            .or_else(|| child_text(item, "医療機関等名称"))
            .or_else(|| child_text(item, "institution"))
            .unwrap_or("-");
        let amount = child_text(item, "支払金額")
            .or_else(|| child_text(item, "支払った医療費の額"))
            .or_else(|| child_text(item, "自己負担額"))
            .or_else(|| child_text(item, "amount"))
            .unwrap_or("-");
        if let Some(yen) = parse_yen_amount(amount) {
            total_amount = total_amount.saturating_add(yen);
            parsed_amount_count += 1;
        }
        rows.push(vec![
            ym.to_owned(),
            name.to_owned(),
            hospital.to_owned(),
            amount.to_owned(),
        ]);
    }

    let mut metadata = Vec::new();
    if !rows.is_empty() {
        metadata.push(KeyValue {
            label: "明細件数".into(),
            value: format!("{} 件", rows.len()),
        });
    }
    if parsed_amount_count > 0 {
        metadata.push(KeyValue {
            label: "合計支払医療費".into(),
            value: format!("{total_amount} 円"),
        });
    } else if let Some(explicit_total) =
        first_descendant_text(root, &["合計支払医療費", "支払医療費合計", "支払金額合計"])
        && let Some(yen) = parse_yen_amount(&explicit_total)
    {
        metadata.push(KeyValue {
            label: "合計支払医療費".into(),
            value: format!("{yen} 円"),
        });
    }

    let mut fields = Vec::new();
    if rows.is_empty() {
        for child in root.children().filter(Node::is_element) {
            collect_leaves(child, "", &mut fields);
        }
    }

    let mut sections = Vec::new();
    if !rows.is_empty() {
        sections.push(TableSection {
            title: "医療費明細".into(),
            headers: vec![
                "診療年月".into(),
                "受診者".into(),
                "医療機関".into(),
                "支払金額".into(),
            ],
            rows,
        });
    }

    GovDocument {
        kind: DocKind::MynaMedicalExpense,
        format_id: Some("myna-medical-expense".into()),
        title,
        root_element: root.tag_name().name().to_owned(),
        namespace: root.default_namespace().map(str::to_owned),
        stylesheet_href: None,
        metadata,
        sections,
        fields,
        signatures,
        package_entries: Vec::new(),
        preview_svg: None,
        diagnostics: Vec::new(),
    }
}

fn parse_yen_amount(raw: &str) -> Option<i64> {
    let mut digits = String::with_capacity(raw.len());
    for ch in raw.chars() {
        match ch {
            '0'..='9' | '-' => digits.push(ch),
            '０'..='９' => {
                if let Some(d) = char::from_u32(ch as u32 - '０' as u32 + '0' as u32) {
                    digits.push(d);
                }
            }
            'ー' | '－' => digits.push('-'),
            ',' | '，' | '円' | '¥' | '￥' | ' ' | '\t' | '\u{3000}' | '\r' | '\n' => {}
            _ => return None,
        }
    }
    if digits.is_empty() || digits == "-" {
        return None;
    }
    digits.parse::<i64>().ok()
}

fn collect_leaves(node: Node<'_, '_>, prefix: &str, out: &mut Vec<FieldEntry>) {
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
        collect_leaves(child, &path, out);
    }
    if !has_child && let Some(val) = node.text().map(str::trim).filter(|s| !s.is_empty()) {
        out.push(FieldEntry::new(path, val));
    }
}

fn collapse_ws(s: &str) -> String {
    s.split_whitespace().collect::<Vec<_>>().join(" ")
}
