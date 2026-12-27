// SPDX-License-Identifier: MIT OR Apache-2.0

//! Reader for National Tax Agency (国税庁) public Web-API XML formats:
//! - Corporate Number System Web-API (法人番号システム Web-API: `<corporations>` / `<corporation>`)
//! - Qualified Invoice Issuer Registry Web-API (適格請求書発行事業者公表システム Web-API: `<announcement>`)

use roxmltree::Node;

use crate::{
    error::GovXmlError,
    ir::{DocKind, GovDocument, KeyValue, TableSection},
    xml_util::{
        DEFAULT_MAX_FIELDS, ParsedXml, PreparedXml, child_text, collect_leaf_fields,
        first_descendant_text, looks_like_xml, sniff_head,
    },
};

/// Return true if bytes represent an NTA Corporate Number or Qualified Invoice Issuer Web-API XML.
pub fn is_nta_public_api_xml(data: &[u8]) -> bool {
    if !looks_like_xml(data) {
        return false;
    }
    let head = sniff_head(data, 4096);
    if head.contains("houjin-bangou.nta.go.jp") || head.contains("invoice-kohyo.nta.go.jp") {
        return true;
    }
    let is_houjin = head.contains("<corporations")
        && (head.contains("<corporation")
            || head.contains("<corporateNumber")
            || head.contains("<lastUpdateDate"));
    let is_invoice = head.contains("<announcement")
        && (head.contains("<registratedNumber")
            || head.contains("<registrationNumber")
            || head.contains("<lastUpdateDate")
            || head.contains("<issuer"));
    is_houjin || is_invoice
}

/// Validate a 13-digit Japanese Corporate Number (法人番号) using the official NTA mod-9 check digit.
///
/// Official algorithm: let `d_1..d_12` be the trailing 12 digits from right (`i = 1`) to left (`i = 12`).
/// `P = sum_{i odd} d_i`, `Q = sum_{i even} d_i`, check digit = `9 - ((P + 2 * Q) mod 9)`.
pub fn verify_corporate_number(raw: &str) -> bool {
    let digits: Vec<u32> = raw.chars().filter_map(|c| c.to_digit(10)).collect();
    if digits.len() != 13 || raw.trim().len() != 13 {
        return false;
    }
    let check = digits[0];
    let mut sum = 0u32;
    for (idx, &d) in digits[1..].iter().rev().enumerate() {
        let weight = if idx % 2 == 0 { 1 } else { 2 };
        sum += d * weight;
    }
    let expected = 9 - (sum % 9);
    check == expected
}

/// Validate a Japanese Qualified Invoice Issuer Registration Number (`T` + 13 digits).
///
/// For corporate issuers (`kind == "1"`), the 13 trailing digits are a corporate number;
/// for sole proprietors (`kind == "2"`), the 13 digits are randomly assigned without the mod-9 check.
pub fn verify_invoice_registration_number(raw: &str, issuer_kind: Option<&str>) -> bool {
    let trimmed = raw.trim();
    let Some(rest) = trimmed.strip_prefix('T') else {
        return false;
    };
    if rest.len() != 13 || !rest.bytes().all(|b| b.is_ascii_digit()) {
        return false;
    }
    match issuer_kind {
        Some("1") => verify_corporate_number(rest),
        _ => true,
    }
}

/// Inspect an NTA public Web-API XML document into a [`GovDocument`].
pub fn inspect(data: &[u8]) -> Result<GovDocument, GovXmlError> {
    let prepared = PreparedXml::from_bytes(data)?;
    let parsed = prepared.parse(data)?;
    inspect_parsed(&parsed)
}

/// Inspect a pre-parsed NTA public Web-API XML document.
pub(crate) fn inspect_parsed(parsed: &ParsedXml<'_>) -> Result<GovDocument, GovXmlError> {
    let root = parsed.root();
    let stylesheet_href = parsed.stylesheet_href.map(str::to_owned);
    let signatures = parsed.signatures();

    let is_invoice = root.tag_name().name() == "announcement"
        || root.descendants().any(|n| {
            n.is_element()
                && matches!(
                    n.tag_name().name(),
                    "registratedNumber" | "registrationNumber"
                )
        });

    if is_invoice {
        Ok(inspect_invoice_api(root, stylesheet_href, signatures))
    } else {
        Ok(inspect_corporate_number_api(
            root,
            stylesheet_href,
            signatures,
        ))
    }
}

fn inspect_corporate_number_api(
    root: Node<'_, '_>,
    stylesheet_href: Option<String>,
    signatures: Vec<crate::ir::SignatureSummary>,
) -> GovDocument {
    let last_update = first_descendant_text(root, &["lastUpdateDate"]);
    let count = first_descendant_text(root, &["count"]);
    let divide_number = first_descendant_text(root, &["divideNumber"]);
    let divide_size = first_descendant_text(root, &["divideSize"]);

    let mut rows = Vec::new();
    let mut diagnostics = Vec::new();
    let mut first_name: Option<String> = None;

    for node in root
        .descendants()
        .filter(|n| n.is_element() && n.tag_name().name() == "corporation")
    {
        let number = child_text(node, "corporateNumber").unwrap_or("");
        let name = child_text(node, "name").unwrap_or("");
        if first_name.is_none() && !name.is_empty() {
            first_name = Some(name.to_owned());
        }
        let kind_code = child_text(node, "kind").unwrap_or("");
        let kind_label = decode_corp_kind(kind_code);
        let process_code = child_text(node, "process").unwrap_or("");
        let process_label = decode_corp_process(process_code);
        let pref = child_text(node, "prefectureName").unwrap_or("");
        let city = child_text(node, "cityName").unwrap_or("");
        let street = child_text(node, "streetNumber").unwrap_or("");
        let address = format!("{pref}{city}{street}");
        let update_date = child_text(node, "updateDate")
            .or_else(|| child_text(node, "assignmentDate"))
            .unwrap_or("");

        let valid = if number.is_empty() {
            "未記載"
        } else if verify_corporate_number(number) {
            "正常"
        } else {
            diagnostics.push(format!("法人番号チェックディジット不一致: {number}"));
            "検証失敗"
        };

        rows.push(vec![
            number.to_owned(),
            name.to_owned(),
            kind_label,
            process_label,
            address,
            update_date.to_owned(),
            valid.to_owned(),
        ]);
    }

    let title = match (first_name.as_deref(), rows.len()) {
        (Some(name), 1) => format!("国税庁 法人番号公表情報（{name}）"),
        (Some(name), n) => format!("国税庁 法人番号公表情報（{name} ほか全 {n} 件）"),
        (None, _) => "国税庁 法人番号公表情報 XML".into(),
    };

    let mut metadata = vec![KeyValue {
        label: "公表システム".into(),
        value: "国税庁 法人番号システム Web-API".into(),
    }];
    if let Some(d) = last_update {
        metadata.push(KeyValue {
            label: "最終更新年月日".into(),
            value: d,
        });
    }
    if let Some(c) = count {
        metadata.push(KeyValue {
            label: "総件数".into(),
            value: c,
        });
    }
    if let (Some(num), Some(size)) = (divide_number, divide_size) {
        metadata.push(KeyValue {
            label: "分割番号".into(),
            value: format!("{num} / {size}"),
        });
    }
    metadata.push(KeyValue {
        label: "収録レコード数".into(),
        value: format!("{} 件", rows.len()),
    });

    let mut sections = Vec::new();
    if !rows.is_empty() {
        sections.push(TableSection {
            title: "法人情報一覧".into(),
            headers: vec![
                "法人番号".into(),
                "商号又は名称".into(),
                "法人種別".into(),
                "処理区分".into(),
                "本店所在地".into(),
                "更新日".into(),
                "番号検証".into(),
            ],
            rows,
        });
    }

    let fields = collect_leaf_fields(root, DEFAULT_MAX_FIELDS, false);
    GovDocument {
        kind: DocKind::NtaPublicApi,
        format_id: Some("nta-public-api".into()),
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
        diagnostics,
    }
}

fn inspect_invoice_api(
    root: Node<'_, '_>,
    stylesheet_href: Option<String>,
    signatures: Vec<crate::ir::SignatureSummary>,
) -> GovDocument {
    let last_update = first_descendant_text(root, &["lastUpdateDate"]);
    let count = first_descendant_text(root, &["count"]);

    let mut rows = Vec::new();
    let mut diagnostics = Vec::new();
    let mut first_name: Option<String> = None;

    // NTA Invoice Web-API emits either `<announcement>` child elements under root `<announcements>`
    // or direct child `<announcement>` elements under root `<announcement>`.
    let mut items: Vec<Node<'_, '_>> = root
        .children()
        .filter(|n| n.is_element() && matches!(n.tag_name().name(), "announcement" | "issuer"))
        .collect();
    if items.is_empty()
        && (child_text(root, "registratedNumber").is_some()
            || child_text(root, "registrationNumber").is_some())
    {
        items.push(root);
    }

    for node in items {
        let reg_no = child_text(node, "registratedNumber")
            .or_else(|| child_text(node, "registrationNumber"))
            .unwrap_or("");
        let name = child_text(node, "name")
            .or_else(|| child_text(node, "tradeName"))
            .unwrap_or("");
        if first_name.is_none() && !name.is_empty() {
            first_name = Some(name.to_owned());
        }
        let kind_code = child_text(node, "kind");
        let kind_label = decode_invoice_kind(kind_code.unwrap_or(""));
        let process_code = child_text(node, "process").unwrap_or("");
        let process_label = decode_invoice_process(process_code);
        let reg_date = child_text(node, "registrationDate").unwrap_or("");
        let expire_date = child_text(node, "expireDate")
            .or_else(|| child_text(node, "disposalDate"))
            .unwrap_or("");
        let address = child_text(node, "address").unwrap_or("");

        let valid = if reg_no.is_empty() {
            "未記載"
        } else if verify_invoice_registration_number(reg_no, kind_code) {
            "正常"
        } else {
            diagnostics.push(format!("登録番号形式・チェックディジット不一致: {reg_no}"));
            "検証失敗"
        };

        rows.push(vec![
            reg_no.to_owned(),
            name.to_owned(),
            kind_label,
            process_label,
            reg_date.to_owned(),
            expire_date.to_owned(),
            address.to_owned(),
            valid.to_owned(),
        ]);
    }

    let title = match (first_name.as_deref(), rows.len()) {
        (Some(name), 1) => format!("適格請求書発行事業者公表情報（{name}）"),
        (Some(name), n) => format!("適格請求書発行事業者公表情報（{name} ほか全 {n} 件）"),
        (None, _) => "国税庁 適格請求書発行事業者公表情報 XML".into(),
    };

    let mut metadata = vec![KeyValue {
        label: "公表システム".into(),
        value: "国税庁 適格請求書発行事業者公表システム Web-API".into(),
    }];
    if let Some(d) = last_update {
        metadata.push(KeyValue {
            label: "最終更新年月日".into(),
            value: d,
        });
    }
    if let Some(c) = count {
        metadata.push(KeyValue {
            label: "総件数".into(),
            value: c,
        });
    }
    metadata.push(KeyValue {
        label: "収録事業者数".into(),
        value: format!("{} 件", rows.len()),
    });

    let mut sections = Vec::new();
    if !rows.is_empty() {
        sections.push(TableSection {
            title: "適格請求書発行事業者一覧".into(),
            headers: vec![
                "登録番号".into(),
                "氏名又は名称".into(),
                "人格区分".into(),
                "処理区分".into(),
                "登録年月日".into(),
                "失効・取消日".into(),
                "所在地".into(),
                "番号検証".into(),
            ],
            rows,
        });
    }

    let fields = collect_leaf_fields(root, DEFAULT_MAX_FIELDS, false);
    GovDocument {
        kind: DocKind::NtaPublicApi,
        format_id: Some("nta-public-api".into()),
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
        diagnostics,
    }
}

fn decode_corp_kind(code: &str) -> String {
    match code.trim() {
        "101" => "国の機関 (101)".into(),
        "201" => "地方公共団体 (201)".into(),
        "301" => "株式会社 (301)".into(),
        "302" => "有限会社 (302)".into(),
        "303" => "合名会社 (303)".into(),
        "304" => "合資会社 (304)".into(),
        "305" => "合同会社 (305)".into(),
        "399" => "その他の設立登記法人 (399)".into(),
        "401" => "外国会社等 (401)".into(),
        "499" => "その他 (499)".into(),
        "" => String::new(),
        other => other.to_owned(),
    }
}

fn decode_corp_process(code: &str) -> String {
    match code.trim() {
        "01" => "新規 (01)".into(),
        "11" => "商号又は名称の変更 (11)".into(),
        "12" => "国内所在地の変更 (12)".into(),
        "13" => "国外所在地の変更 (13)".into(),
        "21" => "登記記録の閉鎖等 (21)".into(),
        "22" => "登記記録の復活等 (22)".into(),
        "71" => "吸収合併 (71)".into(),
        "72" => "吸収合併無効 (72)".into(),
        "81" => "商号の登記の抹消 (81)".into(),
        "99" => "削除 (99)".into(),
        "" => String::new(),
        other => other.to_owned(),
    }
}

fn decode_invoice_kind(code: &str) -> String {
    match code.trim() {
        "1" => "法人 (1)".into(),
        "2" => "個人事業者 (2)".into(),
        "3" => "人格のない社団等 (3)".into(),
        "" => String::new(),
        other => other.to_owned(),
    }
}

fn decode_invoice_process(code: &str) -> String {
    match code.trim() {
        "01" => "新規 (01)".into(),
        "02" => "変更 (02)".into(),
        "03" => "取消 (03)".into(),
        "04" => "失効 (04)".into(),
        "99" => "削除 (99)".into(),
        "" => String::new(),
        other => other.to_owned(),
    }
}
