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

const MYNA_PERSONAL_MARKERS: &[&str] = &[
    "<自己情報取得結果",
    "<わたしの情報",
    "<MynaPersonalRecord",
    "<予防接種情報",
    "<母子保健情報",
    "<妊婦健診情報",
    "<乳幼児健診情報",
    "<薬剤情報",
    "<所得・個人住民税情報",
    "<地方税情報",
    "<年金記録情報",
    "<児童手当情報",
    "myna.go.jp",
];

/// Return true if bytes look like a MynaPortal self-service personal record XML
/// (予防接種・母子保健・薬剤情報・税/所得・年金記録・児童手当).
pub fn is_personal_record_xml(data: &[u8]) -> bool {
    if !looks_like_xml(data) || is_health_check_xml(data) || is_medical_expense_xml(data) {
        return false;
    }
    let head = sniff_head(data, 4096);
    MYNA_PERSONAL_MARKERS.iter().any(|m| head.contains(m))
}

/// Inspect a MynaPortal health check CDA, medical expense notice, or personal record XML.
pub fn inspect(data: &[u8]) -> Result<GovDocument, GovXmlError> {
    let prepared = PreparedXml::from_bytes(data)?;
    let parsed = prepared.parse(data)?;
    inspect_parsed(&parsed)
}

/// Inspect a pre-parsed MynaPortal XML document.
pub(crate) fn inspect_parsed(parsed: &ParsedXml<'_>) -> Result<GovDocument, GovXmlError> {
    let root = parsed.root();
    let signatures = parsed.signatures();
    let stylesheet_href = parsed.stylesheet_href.map(str::to_owned);

    if is_health_check_xml(parsed.bytes) {
        Ok(inspect_cda(root, stylesheet_href, signatures))
    } else if is_medical_expense_xml(parsed.bytes) {
        Ok(inspect_medical(root, signatures))
    } else {
        Ok(inspect_personal_record(root, stylesheet_href, signatures))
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

fn inspect_personal_record(
    root: Node<'_, '_>,
    stylesheet_href: Option<String>,
    signatures: Vec<crate::ir::SignatureSummary>,
) -> GovDocument {
    let category = detect_personal_category(root);
    let holder = first_descendant_text(
        root,
        &[
            "氏名",
            "本人氏名",
            "受診者氏名",
            "被保険者氏名",
            "対象者氏名",
            "HolderName",
        ],
    );
    let issued_at = first_descendant_text(
        root,
        &["取得日時", "照会日時", "作成年月日", "発行日", "IssuedAt"],
    );
    let municipality = first_descendant_text(
        root,
        &[
            "自治体名",
            "市区町村名",
            "提供機関名",
            "実施機関",
            "Municipality",
        ],
    );
    let fiscal_year = first_descendant_text(root, &["年度", "対象年度", "年分", "FiscalYear"]);

    let title = match holder.as_deref() {
        Some(name) => format!("マイナポータル {category}（{name}）"),
        None => format!("マイナポータル {category}"),
    };

    let mut metadata = vec![KeyValue {
        label: "情報区分".into(),
        value: category.into(),
    }];
    if let Some(v) = holder {
        metadata.push(KeyValue {
            label: "対象者氏名".into(),
            value: v,
        });
    }
    if let Some(v) = municipality {
        metadata.push(KeyValue {
            label: "提供機関・自治体".into(),
            value: v,
        });
    }
    if let Some(v) = fiscal_year {
        metadata.push(KeyValue {
            label: "対象年度".into(),
            value: v,
        });
    }
    if let Some(v) = issued_at {
        metadata.push(KeyValue {
            label: "取得・作成日時".into(),
            value: v,
        });
    }

    let mut sections = Vec::new();

    // 1. Vaccinations (予防接種)
    let mut vac_rows = Vec::new();
    for node in root.descendants().filter(|n| {
        n.is_element()
            && matches!(
                n.tag_name().name(),
                "予防接種" | "接種記録" | "Vaccination" | "VaccinationRecord"
            )
    }) {
        let vaccine = first_descendant_text(
            node,
            &["ワクチン名", "接種種別", "予防接種名", "VaccineName"],
        )
        .unwrap_or_default();
        let date = first_descendant_text(node, &["接種年月日", "接種日", "実施日", "Date"])
            .unwrap_or_default();
        let dose =
            first_descendant_text(node, &["接種回数", "回数", "DoseNumber"]).unwrap_or_default();
        let lot = first_descendant_text(node, &["ロット番号", "製造番号", "LotNumber"])
            .unwrap_or_default();
        let org =
            first_descendant_text(node, &["接種機関", "実施自治体", "医療機関名", "Provider"])
                .unwrap_or_default();
        if !vaccine.is_empty() || !date.is_empty() {
            vac_rows.push(vec![date, vaccine, dose, lot, org]);
        }
    }
    if !vac_rows.is_empty() {
        sections.push(TableSection {
            title: "予防接種履歴".into(),
            headers: vec![
                "接種日".into(),
                "ワクチン・種別".into(),
                "回数".into(),
                "ロット番号".into(),
                "接種機関・自治体".into(),
            ],
            rows: vac_rows,
        });
    }

    // 2. Maternal & child health checkups (母子保健・妊婦/乳幼児健診)
    let mut mch_rows = Vec::new();
    for node in root.descendants().filter(|n| {
        n.is_element()
            && matches!(
                n.tag_name().name(),
                "健診記録" | "妊婦健診" | "乳幼児健診" | "CheckupRecord"
            )
    }) {
        let dt = first_descendant_text(node, &["受診年月日", "健診日", "実施日", "Date"])
            .unwrap_or_default();
        let kind = first_descendant_text(
            node,
            &["健診区分", "種別", "月齢", "妊娠週数", "CheckupType"],
        )
        .unwrap_or_default();
        let metrics = [
            first_descendant_text(node, &["身長", "Height"]).map(|v| format!("身長:{v}")),
            first_descendant_text(node, &["体重", "Weight"]).map(|v| format!("体重:{v}")),
            first_descendant_text(node, &["血圧", "BloodPressure"]).map(|v| format!("血圧:{v}")),
        ]
        .into_iter()
        .flatten()
        .collect::<Vec<_>>()
        .join(" / ");
        let finding =
            first_descendant_text(node, &["所見", "判定", "結果", "Finding"]).unwrap_or_default();
        if !dt.is_empty() || !kind.is_empty() || !metrics.is_empty() {
            mch_rows.push(vec![dt, kind, metrics, finding]);
        }
    }
    if !mch_rows.is_empty() {
        sections.push(TableSection {
            title: "母子保健・健診記録".into(),
            headers: vec![
                "受診日".into(),
                "健診区分・時期".into(),
                "計測値".into(),
                "所見・判定".into(),
            ],
            rows: mch_rows,
        });
    }

    // 3. Medications (薬剤情報)
    let mut med_rows = Vec::new();
    for node in root.descendants().filter(|n| {
        n.is_element()
            && matches!(
                n.tag_name().name(),
                "薬剤" | "処方薬" | "調剤情報" | "Medication" | "DrugRecord"
            )
    }) {
        let dt = first_descendant_text(node, &["調剤年月日", "処方年月日", "診療年月", "Date"])
            .unwrap_or_default();
        let drug = first_descendant_text(node, &["医薬品名", "薬剤名", "薬品名", "DrugName"])
            .unwrap_or_default();
        let dosage = first_descendant_text(node, &["用量", "用法用量", "数量", "Dosage"])
            .unwrap_or_default();
        let days = first_descendant_text(node, &["日数", "処方日数", "Days"]).unwrap_or_default();
        let inst =
            first_descendant_text(node, &["薬局名", "医療機関名", "Pharmacy"]).unwrap_or_default();
        if !drug.is_empty() {
            med_rows.push(vec![dt, drug, dosage, days, inst]);
        }
    }
    if !med_rows.is_empty() {
        sections.push(TableSection {
            title: "薬剤・調剤情報".into(),
            headers: vec![
                "調剤・診療日".into(),
                "医薬品名".into(),
                "用法・用量".into(),
                "日数".into(),
                "薬局・医療機関".into(),
            ],
            rows: med_rows,
        });
    }

    // 4. Tax/Income, Pension, or Child Allowance items
    let mut generic_rows = Vec::new();
    for node in root.descendants().filter(|n| {
        n.is_element()
            && matches!(
                n.tag_name().name(),
                "所得明細" | "税額明細" | "年金加入記録" | "支給記録" | "Record" | "Item"
            )
    }) {
        let period = first_descendant_text(node, &["年度", "年月", "期間", "支給月", "Period"])
            .unwrap_or_default();
        let label = first_descendant_text(node, &["区分", "種別", "項目", "制度区分", "Category"])
            .unwrap_or_default();
        let val = first_descendant_text(
            node,
            &["金額", "所得金額", "税額", "支給額", "加入月数", "Value"],
        )
        .unwrap_or_default();
        let note =
            first_descendant_text(node, &["摘要", "備考", "事業所名", "Note"]).unwrap_or_default();
        if !label.is_empty() || !val.is_empty() {
            generic_rows.push(vec![period, label, val, note]);
        }
    }
    if !generic_rows.is_empty() {
        sections.push(TableSection {
            title: "明細一覧".into(),
            headers: vec![
                "対象期間".into(),
                "区分・項目".into(),
                "金額・値".into(),
                "備考".into(),
            ],
            rows: generic_rows,
        });
    }

    let mut fields = Vec::new();
    for child in root.children().filter(Node::is_element) {
        collect_leaves(child, "", &mut fields);
    }

    GovDocument {
        kind: DocKind::MynaPersonalRecord,
        format_id: Some("myna-personal-record".into()),
        title,
        root_element: root.tag_name().name().to_owned(),
        namespace: root.default_namespace().map(str::to_owned),
        stylesheet_href,
        metadata,
        sections,
        fields,
        signatures,
        package_entries: Vec::new(),
        preview_svg: None,
        diagnostics: Vec::new(),
    }
}

fn detect_personal_category(root: Node<'_, '_>) -> &'static str {
    let name = root.tag_name().name();
    if name.contains("予防接種")
        || root.descendants().any(|n| {
            n.is_element()
                && matches!(
                    n.tag_name().name(),
                    "予防接種" | "ワクチン名" | "Vaccination"
                )
        })
    {
        return "予防接種履歴情報";
    }
    if name.contains("母子")
        || name.contains("妊婦")
        || name.contains("乳幼児")
        || root.descendants().any(|n| {
            n.is_element() && matches!(n.tag_name().name(), "妊婦健診" | "乳幼児健診" | "健診記録")
        })
    {
        return "母子保健・健診情報";
    }
    if name.contains("薬剤")
        || root.descendants().any(|n| {
            n.is_element() && matches!(n.tag_name().name(), "薬剤" | "医薬品名" | "Medication")
        })
    {
        return "薬剤情報";
    }
    if name.contains("所得") || name.contains("地方税") || name.contains("税") {
        return "税・所得情報";
    }
    if name.contains("年金") {
        return "年金記録情報";
    }
    if name.contains("児童手当") {
        return "児童手当情報";
    }
    "自己情報取得データ"
}
