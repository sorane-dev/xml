// SPDX-License-Identifier: MIT OR Apache-2.0

//! Reader for PMDA electronic package insert XMLs (医療用医薬品・医療機器 電子添文).

use roxmltree::Node;

use crate::{
    error::GovXmlError,
    ir::{DocKind, FieldEntry, GovDocument, KeyValue, TableSection},
    xml_util::{
        DEFAULT_MAX_FIELDS, ParsedXml, PreparedXml, looks_like_xml, sniff_head, truncate_chars,
    },
};

const MAX_SECTION_TEXT_CHARS: usize = 240;
const MAX_BRAND_NAMES: usize = 4;
const MAX_DETAIL_ROWS: usize = 40;

const PACKINS_SIGNAL_TAGS: &[&str] = &[
    "PackageInsertNo",
    "DetailBrandName",
    "ApprovalBrandName",
    "ContraIndications",
    "IndicationsOrEfficacy",
    "InfoDoseAdmin",
    "PrimaryGeneralName",
    "JMDNCode",
    "ApprovalAndLicenseNo",
];

const DRUG_SECTION_LABELS: &[(&str, &str)] = &[
    ("SpeciallyDescribedItems", "特殊記載項目"),
    ("Warnings", "1. 警告"),
    ("ContraIndications", "2. 禁忌"),
    ("CompositionAndProperty", "3. 組成・性状"),
    ("IndicationsOrEfficacy", "4. 効能又は効果"),
    (
        "EfficacyRelatedPrecautions",
        "5. 効能又は効果に関連する注意",
    ),
    ("InfoDoseAdmin", "6. 用法及び用量"),
    ("InfoPrecautionsDosage", "7. 用法及び用量に関連する注意"),
    ("ImportantPrecautions", "8. 重要な基本的注意"),
    (
        "UseInSpecificPopulations",
        "9. 特定の背景を有する患者に関する注意",
    ),
    ("Interactions", "10. 相互作用"),
    ("AdverseEvents", "11. 副作用"),
    (
        "InfluenceOnLaboratoryValues",
        "12. 臨床検査結果に及ぼす影響",
    ),
    ("OverDosage", "13. 過量投与"),
    ("PrecautionsForApplication", "14. 適用上の注意"),
    ("OtherPrecautions", "15. その他の注意"),
    ("Pharmacokinetics", "16. 薬物動態"),
    ("ResultsOfClinicalTrials", "17. 臨床成績"),
    ("EfficacyPharmacology", "18. 薬効薬理"),
    (
        "PhyschemOfActIngredients",
        "19. 有効成分に関する理化学的知見",
    ),
    ("PrecautionsForHandling", "20. 取扱い上の注意"),
    ("ConditionsOfApproval", "21. 承認条件"),
    ("Package", "22. 包装"),
];

const DEVICE_SECTION_LABELS: &[(&str, &str)] = &[
    ("ShapeStructure", "形状・構造及び原理等"),
    ("ShapeAndStructure", "形状・構造及び原理等"),
    ("IntendedUse", "使用目的又は効果"),
    ("PurposeOfUse", "使用目的又は効果"),
    ("MethodOfUse", "使用方法等"),
    ("UsageMethod", "使用方法等"),
    ("PrecautionsForUse", "使用上の注意"),
    ("StorageAndShelfLife", "保管方法及び有効期間等"),
    ("MaintenanceAndInspection", "保守・点検に係る事項"),
];

/// Return true if raw bytes appear to be a PMDA electronic package insert XML document.
pub fn is_pmda_packins_xml(data: &[u8]) -> bool {
    if !looks_like_xml(data) {
        return false;
    }
    let head = sniff_head(data, 4096);
    if head.contains("info.pmda.go.jp/namespace/") {
        return true;
    }
    let has_packins_root = head.contains("<PackIns") || head.contains(":PackIns");
    has_packins_root && PACKINS_SIGNAL_TAGS.iter().any(|tag| head.contains(tag))
}

/// Inspect a standalone PMDA electronic package insert XML document.
pub fn inspect(data: &[u8]) -> Result<GovDocument, GovXmlError> {
    let prepared = PreparedXml::from_bytes(data)?;
    let parsed = prepared.parse(data)?;
    inspect_parsed(&parsed)
}

/// Inspect a pre-parsed PMDA electronic package insert XML document.
pub(crate) fn inspect_parsed(parsed: &ParsedXml<'_>) -> Result<GovDocument, GovXmlError> {
    let root = parsed.root();
    let root_ns = root.tag_name().namespace();
    let is_device = root_ns.is_some_and(|ns| ns.contains("medical_devices"))
        || root.descendants().any(|n| {
            n.is_element()
                && matches!(
                    n.tag_name().name(),
                    "JMDNCode" | "PrimaryGeneralName" | "ClassName"
                )
        });

    let subtype = if is_device {
        "医療機器"
    } else {
        "医療用医薬品"
    };

    let brand_names =
        collect_unique_texts(root, &["ApprovalBrandName", "BrandName"], MAX_BRAND_NAMES);
    let generic_name = if is_device {
        first_collapsed_text(root, &["PrimaryGeneralName", "GenericName"])
    } else {
        first_collapsed_text(root, &["GenericName", "PrimaryGeneralName"])
    };
    let therapeutic_class = first_collapsed_text(root, &["TherapeuticClassification"]);
    let jmdn_code = first_collapsed_text(root, &["JMDNCode"]);
    let packins_no = first_collapsed_text(root, &["PackageInsertNo"]);
    let company_id = first_collapsed_text(root, &["CompanyIdentifier"]);
    let approval_no = extract_approval_no(root);
    let sccj_no = first_collapsed_text(root, &["SccjNo"]);
    let reg_class = extract_regulatory_classification(root);
    let storage_method = first_collapsed_text(root, &["StorageMethod"]);
    let shelf_life = first_collapsed_text(root, &["ShelfLife"]);
    let manufacturer =
        first_collapsed_text(root, &["NameAddressManufact"]).map(|s| truncate_chars(&s, 140));

    let mut metadata = vec![KeyValue {
        label: "区分".into(),
        value: subtype.into(),
    }];
    if !brand_names.is_empty() {
        metadata.push(KeyValue {
            label: "販売名".into(),
            value: brand_names.join(" / "),
        });
    }
    if let Some(val) = &generic_name {
        metadata.push(KeyValue {
            label: "一般的名称".into(),
            value: val.clone(),
        });
    }
    if let Some(val) = &therapeutic_class {
        metadata.push(KeyValue {
            label: "薬効分類名".into(),
            value: val.clone(),
        });
    }
    if let Some(val) = &jmdn_code {
        metadata.push(KeyValue {
            label: "JMDNコード".into(),
            value: val.clone(),
        });
    }
    if let Some(val) = &packins_no {
        metadata.push(KeyValue {
            label: "添付文書番号".into(),
            value: val.clone(),
        });
    }
    if let Some(val) = &company_id {
        metadata.push(KeyValue {
            label: "企業コード".into(),
            value: val.clone(),
        });
    }
    if let Some(val) = &approval_no {
        metadata.push(KeyValue {
            label: "承認番号".into(),
            value: val.clone(),
        });
    }
    if let Some(val) = &sccj_no {
        metadata.push(KeyValue {
            label: "日本標準商品分類番号".into(),
            value: val.clone(),
        });
    }
    if let Some(val) = &reg_class {
        metadata.push(KeyValue {
            label: "規制区分".into(),
            value: val.clone(),
        });
    }
    match (storage_method.as_deref(), shelf_life.as_deref()) {
        (Some(st), Some(sh)) => metadata.push(KeyValue {
            label: "貯法・有効期間".into(),
            value: format!("{st} / {sh}"),
        }),
        (Some(st), None) => metadata.push(KeyValue {
            label: "貯法・有効期間".into(),
            value: st.to_owned(),
        }),
        (None, Some(sh)) => metadata.push(KeyValue {
            label: "貯法・有効期間".into(),
            value: sh.to_owned(),
        }),
        (None, None) => {}
    }
    if let Some(val) = &manufacturer {
        metadata.push(KeyValue {
            label: "製造販売業者等".into(),
            value: val.clone(),
        });
    }

    let title = if let Some(first_brand) = brand_names.first() {
        format!("{first_brand}（PMDA 電子添文）")
    } else if let Some(generic) = &generic_name {
        format!("{generic}（PMDA 電子添文）")
    } else {
        "PMDA 電子添文 XML".into()
    };

    let mut sections = Vec::new();

    // 1. 改訂履歴
    let mut rev_rows = Vec::new();
    for node in root
        .descendants()
        .filter(|n| n.is_element() && n.tag_name().name() == "PreparationOrRevision")
        .take(20)
    {
        let ym = first_collapsed_text(node, &["YearMonth"]).unwrap_or_default();
        let ver = first_collapsed_text(node, &["Version"]).unwrap_or_default();
        let reason = first_collapsed_text(node, &["ReasonForRevision"])
            .map(|s| truncate_chars(&s, 140))
            .unwrap_or_default();
        if !ym.is_empty() || !ver.is_empty() || !reason.is_empty() {
            rev_rows.push(vec![ym, ver, reason]);
        }
    }
    if !rev_rows.is_empty() {
        sections.push(TableSection {
            title: "改訂履歴".into(),
            headers: vec!["年月".into(), "版数".into(), "改訂理由".into()],
            rows: rev_rows,
        });
    }

    // 2. 品目・承認情報
    let mut detail_rows = Vec::new();
    for node in root
        .descendants()
        .filter(|n| n.is_element() && n.tag_name().name() == "DetailBrandName")
        .take(MAX_DETAIL_ROWS)
    {
        let name =
            first_collapsed_text(node, &["ApprovalBrandName", "BrandName"]).unwrap_or_default();
        let code = first_collapsed_text(node, &["YJCode", "JMDNCode"]).unwrap_or_default();
        let appr = extract_approval_no(node).unwrap_or_default();
        let start = first_collapsed_text(node, &["StartingDateOfMarketing"]).unwrap_or_default();
        if !name.is_empty() || !code.is_empty() || !appr.is_empty() || !start.is_empty() {
            detail_rows.push(vec![name, code, appr, start]);
        }
    }
    if detail_rows.is_empty() && (jmdn_code.is_some() || approval_no.is_some()) {
        detail_rows.push(vec![
            brand_names
                .first()
                .cloned()
                .or_else(|| generic_name.clone())
                .unwrap_or_default(),
            jmdn_code.clone().unwrap_or_default(),
            approval_no.clone().unwrap_or_default(),
            first_collapsed_text(root, &["StartingDateOfMarketing"]).unwrap_or_default(),
        ]);
    }
    if !detail_rows.is_empty() {
        sections.push(TableSection {
            title: "品目・承認情報".into(),
            headers: vec![
                "販売名".into(),
                "YJコード / JMDN".into(),
                "承認・許可番号".into(),
                "販売開始年月".into(),
            ],
            rows: detail_rows,
        });
    }

    // 3. 主要添付文書項目 (prefer direct root children; fall back to descendants, deduplicating labels)
    let mut clinical_rows = Vec::new();
    let mut seen_labels: Vec<&'static str> = Vec::new();
    let collect_sections =
        |nodes: &[Node<'_, '_>], rows: &mut Vec<Vec<String>>, seen: &mut Vec<&'static str>| {
            for &child in nodes {
                if !child.is_element() {
                    continue;
                }
                let local = child.tag_name().name();
                let matched = DRUG_SECTION_LABELS
                    .iter()
                    .find(|&&(tag, _)| tag == local)
                    .or_else(|| DEVICE_SECTION_LABELS.iter().find(|&&(tag, _)| tag == local));
                if let Some(&(_, label)) = matched
                    && !seen.contains(&label)
                {
                    let text = collapsed_node_text(child);
                    if !text.is_empty() {
                        seen.push(label);
                        rows.push(vec![
                            label.to_owned(),
                            truncate_chars(&text, MAX_SECTION_TEXT_CHARS),
                        ]);
                    }
                }
                if rows.len() >= 40 {
                    break;
                }
            }
        };
    let direct_children: Vec<Node<'_, '_>> = root.children().filter(Node::is_element).collect();
    collect_sections(&direct_children, &mut clinical_rows, &mut seen_labels);
    if clinical_rows.is_empty() {
        let all_descendants: Vec<Node<'_, '_>> =
            root.descendants().filter(Node::is_element).collect();
        collect_sections(&all_descendants, &mut clinical_rows, &mut seen_labels);
    }
    if !clinical_rows.is_empty() {
        sections.push(TableSection {
            title: "主要添付文書項目".into(),
            headers: vec!["項番・区分".into(), "概要".into()],
            rows: clinical_rows,
        });
    }

    let mut fields = Vec::new();
    for child in root.children().filter(Node::is_element) {
        collect_fields(child, "", &mut fields);
    }

    Ok(GovDocument {
        kind: DocKind::PmdaPackageInsert,
        format_id: Some("pmda-packins".into()),
        title,
        root_element: root.tag_name().name().into(),
        namespace: root_ns.map(str::to_owned),
        stylesheet_href: parsed.stylesheet_href.map(str::to_owned),
        metadata,
        sections,
        fields,
        signatures: parsed.signatures(),
        package_entries: Vec::new(),
        preview_svg: None,
        diagnostics: Vec::new(),
    })
}

fn extract_approval_no(scope: Node<'_, '_>) -> Option<String> {
    if let Some(val) = first_collapsed_text(scope, &["ApprovalNo", "LicenseNo"]) {
        return Some(val);
    }
    scope
        .descendants()
        .find(|n| n.is_element() && n.tag_name().name() == "ApprovalAndLicenseNo")
        .map(collapsed_node_text)
        .filter(|s| !s.is_empty())
}

fn extract_regulatory_classification(root: Node<'_, '_>) -> Option<String> {
    let mut labels = Vec::new();
    for node in root.descendants().filter(Node::is_element) {
        match node.tag_name().name() {
            "RegulatoryClassificationCode" => {
                let code = collapsed_node_text(node);
                if !code.is_empty() {
                    let mapped = regulatory_code_label(&code);
                    if !labels.contains(&mapped) {
                        labels.push(mapped);
                    }
                }
            }
            "OtherRegulatoryClassification" => {
                let text = collapsed_node_text(node);
                if !text.is_empty() && !labels.contains(&text) {
                    labels.push(text);
                }
            }
            _ => {}
        }
        if labels.len() >= 10 {
            break;
        }
    }
    if labels.is_empty() {
        None
    } else {
        Some(labels.join(" / "))
    }
}

fn regulatory_code_label(code: &str) -> String {
    match code.trim() {
        "1" => "毒薬".into(),
        "2" => "劇薬".into(),
        "3" => "麻薬".into(),
        "4" => "向精神薬(第一種)".into(),
        "5" => "向精神薬(第二種)".into(),
        "6" => "向精神薬(第三種)".into(),
        "7" => "覚醒剤".into(),
        "8" => "覚醒剤原料".into(),
        "9" => "習慣性医薬品".into(),
        "10" => "特例承認医薬品".into(),
        "11" => "処方箋医薬品（医師）".into(),
        "12" => "処方箋医薬品（医師等）".into(),
        "13" => "生物由来製品".into(),
        "14" => "特定生物由来製品".into(),
        "15" => "緊急承認医薬品".into(),
        "16" => "条件付き承認品目".into(),
        "17" => "（一部）条件付き承認品目".into(),
        "18" => "条件付き早期承認品目".into(),
        "19" => "（一部）条件付き早期承認品目".into(),
        other => format!("コード {other}"),
    }
}

fn collect_unique_texts(root: Node<'_, '_>, tags: &[&str], limit: usize) -> Vec<String> {
    let mut out = Vec::new();
    for node in root.descendants().filter(Node::is_element) {
        if tags.contains(&node.tag_name().name()) {
            let text = collapsed_node_text(node);
            if !text.is_empty() && !out.contains(&text) {
                out.push(text);
                if out.len() >= limit {
                    break;
                }
            }
        }
    }
    out
}

fn first_collapsed_text(root: Node<'_, '_>, tags: &[&str]) -> Option<String> {
    for node in root.descendants().filter(Node::is_element) {
        if tags.contains(&node.tag_name().name()) {
            let text = collapsed_node_text(node);
            if !text.is_empty() {
                return Some(text);
            }
        }
    }
    None
}

fn collapsed_node_text(node: Node<'_, '_>) -> String {
    let mut out = String::new();
    for text_node in node.descendants().filter(|n| n.is_text()) {
        if let Some(t) = text_node.text() {
            for word in t.split_whitespace() {
                if !out.is_empty() {
                    out.push(' ');
                }
                out.push_str(word);
                if out.len() >= 1024 {
                    return out;
                }
            }
        }
    }
    out
}

fn collect_fields(node: Node<'_, '_>, prefix: &str, out: &mut Vec<FieldEntry>) {
    if out.len() >= DEFAULT_MAX_FIELDS {
        return;
    }
    let name = node.tag_name().name();
    if matches!(name, "Signature" | "QualifyingProperties" | "GraphicBody") {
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
