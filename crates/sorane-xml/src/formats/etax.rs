// SPDX-License-Identifier: MIT OR Apache-2.0

//! Reader for NTA e-Tax (`.xtx` / XML) and local tax eLTAX XML filings.

use roxmltree::Node;

use crate::{
    error::GovXmlError,
    ir::{DocKind, FieldEntry, GovDocument, KeyValue, TableSection},
    xml_util::{
        DEFAULT_MAX_FIELDS, ParsedXml, PreparedXml, format_jp_date_node, looks_like_xml,
        sniff_head, sniff_root_tag_and_ns,
    },
};

/// Return true if bytes represent an NTA e-Tax XML document (strict root-namespace check).
pub fn is_etax_xml(data: &[u8]) -> bool {
    if !looks_like_xml(data) {
        return false;
    }
    let head = sniff_head(data, 8192);
    matches!(
        sniff_root_tag_and_ns(&head),
        Some((_, Some(ref ns))) if ns.contains("xml.e-tax.nta.go.jp/")
    )
}

/// Return true if bytes represent a local tax eLTAX XML document (strict root-namespace check).
pub fn is_eltax_xml(data: &[u8]) -> bool {
    if !looks_like_xml(data) {
        return false;
    }
    let head = sniff_head(data, 8192);
    matches!(
        sniff_root_tag_and_ns(&head),
        Some((_, Some(ref ns))) if ns.contains("www.eltax.jp/") || ns.contains("://eltax.jp/")
    )
}

/// Inspect an e-Tax or eLTAX XML document into a [`GovDocument`].
pub fn inspect(data: &[u8]) -> Result<GovDocument, GovXmlError> {
    let prepared = PreparedXml::from_bytes(data)?;
    let parsed = prepared.parse(data)?;
    inspect_parsed(&parsed)
}

/// Inspect a pre-parsed e-Tax or eLTAX XML document without re-decoding or re-parsing.
pub(crate) fn inspect_parsed(parsed: &ParsedXml<'_>) -> Result<GovDocument, GovXmlError> {
    let root = parsed.root();
    let ns = root
        .tag_name()
        .namespace()
        .or_else(|| root.default_namespace())
        .unwrap_or("");
    let kind = if ns.contains("eltax.jp") {
        DocKind::Eltax
    } else {
        DocKind::Etax
    };

    let mut metadata = Vec::new();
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

    let mut form_rows = Vec::new();
    for child in root.children().filter(Node::is_element) {
        let tag = child.tag_name().name();
        if tag == "Signature" {
            continue;
        }
        if let Some(vr) = child.attribute("VR") {
            let label = etax_form_label(tag).unwrap_or("-");
            form_rows.push(vec![tag.to_owned(), label.to_owned(), vr.to_owned()]);
        } else if tag == "IT" {
            form_rows.push(vec!["IT".into(), "基本情報".into(), "-".into()]);
        }
    }

    let mut sections = Vec::new();
    if !form_rows.is_empty() {
        sections.push(TableSection {
            title: "収録帳票一覧".into(),
            headers: vec!["帳票コード".into(), "帳票名".into(), "VR".into()],
            rows: form_rows,
        });
    }

    let mut fields = Vec::new();
    for child in root.children().filter(Node::is_element) {
        collect_fields(child, "", &mut fields);
    }

    let signatures = parsed.signatures();
    let title = if kind == DocKind::Eltax {
        format!("eLTAX 申告データ ({})", root.tag_name().name())
    } else {
        format!("e-Tax 申告データ ({})", root.tag_name().name())
    };

    let format_id = Some(kind.as_str().to_owned());

    Ok(GovDocument {
        kind,
        format_id,
        title,
        root_element: root.tag_name().name().to_owned(),
        namespace: (!ns.is_empty()).then(|| ns.to_owned()),
        stylesheet_href: None,
        metadata,
        sections,
        fields,
        signatures,
        package_entries: Vec::new(),
        preview_svg: None,
        diagnostics: Vec::new(),
    })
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
        out.push(FieldEntry::new(path, val));
    }
}

fn etax_form_label(code: &str) -> Option<&'static str> {
    Some(match code {
        "IT" => "基本情報",
        "KOA010" => "所得税及び復興特別所得税の確定申告書（第一表）",
        "KOA020" => "所得税及び復興特別所得税の確定申告書（第二表）",
        "KOB010" => "所得税の確定申告書（第三表・分離課税用）",
        "KOC010" => "所得税青色申告決算書（一般用）",
        "KOC020" => "所得税青色申告決算書（不動産所得用）",
        "KOC030" => "所得税青色申告決算書（農業所得用）",
        "KOD010" => "収支内訳書（一般用）",
        "KOD020" => "収支内訳書（不動産所得用）",
        "KOD030" => "収支内訳書（農業所得用）",
        "HOF010" | "HOA110" => "法人税申告書（別表一）",
        "HOA112" => "法人税申告書（別表一・次葉）",
        "HOA141" => "法人税申告書（別表二・同族会社等の判定に関する明細書）",
        "HOA201" => "法人税申告書（別表四・所得の金額の計算に関する明細書）",
        "HOA511" => {
            "法人税申告書（別表五（一）・利益積立金額及び資本金等の額の計算に関する明細書）"
        }
        "HOA520" => "法人税申告書（別表五（二）・租税公課の納付状況等に関する明細書）",
        "HOF020" => "法人税申告書（別表二）",
        "HOF040" => "法人税申告書（別表四）",
        "HOF051" => "法人税申告書（別表五（一））",
        "HOF052" => "法人税申告書（別表五（二））",
        "SHB010" | "SHB020" => "消費税及び地方消費税の申告書",
        "SHB015" => "消費税及び地方消費税の申告書（一般用・付表）",
        "SHB030" => "付表1-3 税率別消費税額計算表",
        "SHB040" => "付表2-3 課税売上割合・控除対象仕入税額等の計算表",
        "SHB050" => "付表4-3 税率別消費税額計算表（簡易課税用）",
        "SHB060" => "付表5-3 控除対象仕入税額等の計算表（簡易課税用）",
        "KSH010" => "適格請求書発行事業者の登録申請書",
        "KSH020" => "適格請求書発行事業者の登録の取消しを求める旨の届出書",
        "ZOA010" => "贈与税の申告書",
        "SYA010" => "相続税の申告書",
        "R0102AA010" => "法人都道府県民税・事業税申告書",
        "R0102AA020" => "法人都道府県民税・事業税申告書（第六号様式別表）",
        "R0504AA010" => "法人市町村民税申告書",
        "R0504AA020" => "法人市町村民税申告書（第二十号様式別表）",
        "R0513AA010" => "給与支払報告書（総括表）",
        "R0514AA010" => "給与支払報告書（個人別明細書）",
        "R0521AA010" => "償却資産申告書",
        "R0531AA010" => "事業所税申告書",
        _ => return None,
    })
}

// ---------------------------------------------------------------------------
// Typed e-Tax / Deduction Certificate IR
// ---------------------------------------------------------------------------

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

/// Form reference inside an e-Tax / eLTAX filing package.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EtaxFormRef {
    pub code: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
}

/// Typed structured summary for e-Tax/eLTAX filings and NTA electronic deduction certificates.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EtaxTypedDocument {
    pub is_eltax: bool,
    pub root_element: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub namespace: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub form_code: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub form_label: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub form_version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub deduction_category: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tax_year: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub amount_yen: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub issuer: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub taxpayer_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub certificate_number: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub issue_date: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub forms: Vec<EtaxFormRef>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub fields: BTreeMap<String, String>,
}

/// Parse an e-Tax, eLTAX, or NTA electronic tax deduction certificate XML into [`EtaxTypedDocument`].
pub fn parse_etax_typed(data: &[u8]) -> Result<EtaxTypedDocument, GovXmlError> {
    let prepared = PreparedXml::from_bytes(data)?;
    let parsed = prepared.parse(data)?;
    let root = parsed.root();
    let root_name = root.tag_name().name().to_owned();
    let ns = root
        .tag_name()
        .namespace()
        .or_else(|| root.default_namespace())
        .map(str::to_owned);
    let is_eltax = ns.as_deref().is_some_and(|u| u.contains("eltax.jp"));

    let mut form_code = root
        .attribute("id")
        .or_else(|| root.attribute("formCode"))
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .or_else(|| {
            let upper = root_name.to_ascii_uppercase();
            (upper.starts_with("TEG") || upper.starts_with("HSZ")).then_some(upper)
        });
    let form_version = root
        .attribute("VR")
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned);

    let mut forms = Vec::new();
    for child in root.children().filter(Node::is_element) {
        let tag = child.tag_name().name();
        if tag == "Signature" {
            continue;
        }
        let vr = child
            .attribute("VR")
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned);
        if vr.is_some() || tag == "IT" {
            if form_code.is_none() && tag != "IT" {
                form_code = Some(tag.to_owned());
            }
            forms.push(EtaxFormRef {
                code: tag.to_owned(),
                name: etax_form_label(tag)
                    .or_else(|| deduction_form_label(tag))
                    .map(str::to_owned),
                version: vr,
            });
        }
    }

    let mut raw_entries = Vec::new();
    collect_fields(root, "", &mut raw_entries);
    let mut fields = BTreeMap::new();
    for e in raw_entries {
        fields.entry(e.path).or_insert(e.value);
    }

    let find_first = |keys: &[&str]| -> Option<String> {
        for key in keys {
            for node in root.descendants().filter(Node::is_element) {
                if node.tag_name().name() == *key {
                    if let Some(d) = format_jp_date_node(node) {
                        return Some(d);
                    }
                    if let Some(v) = node.text().map(str::trim).filter(|s| !s.is_empty()) {
                        return Some(v.to_owned());
                    }
                }
            }
        }
        None
    };

    let form_label = form_code
        .as_deref()
        .and_then(|c| etax_form_label(c).or_else(|| deduction_form_label(c)))
        .map(str::to_owned);

    let deduction_category =
        find_first(&["koujoKbn", "控除区分", "shurui", "保険種類"]).or_else(|| {
            form_code
                .as_deref()
                .and_then(deduction_category_from_code)
                .map(str::to_owned)
        });

    let tax_year = find_first(&["nensho", "nenbun", "taishoNen", "対象年分", "証明年分"]);
    let issuer = find_first(&[
        "kikanNM",
        "hakkoNM",
        "issuerNM",
        "保険会社名",
        "寄附先名称",
        "自治体名",
        "発行機関",
        "金融機関名称",
        "支払者名称",
        "ZEIMUSHO",
    ]);
    let taxpayer_name = find_first(&[
        "shimei",
        "name",
        "NOZEISYA_NM",
        "契約者氏名",
        "寄附者氏名",
        "支払者氏名",
        "受取人氏名",
        "受給者氏名",
        "氏名",
        "納税者氏名",
    ]);
    let certificate_number = find_first(&[
        "syomeisyoNo",
        "shoumeisyoNo",
        "shomeishoNo",
        "証明番号",
        "証明書番号",
        "受領番号",
    ]);
    let issue_date = find_first(&[
        "koufuDate",
        "issueDate",
        "hakkoDate",
        "交付年月日",
        "発行年月日",
        "作成日",
    ])
    .or_else(|| {
        root.attribute("sakuseiDay")
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned)
    });

    let amount_yen = find_first(&[
        "koujoGaku",
        "totalGaku",
        "shiharaiGaku",
        "shinkokuGaku",
        "支払金額",
        "証明額",
        "控除対象額",
        "寄附金額",
        "年末残高",
        "納付金額",
        "合計金額",
        "NOZEI_GAKU",
    ])
    .and_then(|s| parse_yen_i64(&s));

    Ok(EtaxTypedDocument {
        is_eltax,
        root_element: root_name,
        namespace: ns,
        form_code,
        form_label,
        form_version,
        deduction_category,
        tax_year,
        amount_yen,
        issuer,
        taxpayer_name,
        certificate_number,
        issue_date,
        forms,
        fields,
    })
}

fn parse_yen_i64(raw: &str) -> Option<i64> {
    let cleaned: String = raw
        .chars()
        .filter(|c| c.is_ascii_digit() || *c == '-')
        .collect();
    if cleaned.is_empty() || cleaned == "-" {
        None
    } else {
        cleaned.parse::<i64>().ok()
    }
}

fn deduction_form_label(code: &str) -> Option<&'static str> {
    Some(match code.to_ascii_uppercase().as_str() {
        "TEG104" | "TEG105" | "TEG106" | "TEG107" | "TEG108" | "TEG109" => "給与所得の源泉徴収票",
        "TEG200" | "TEG204" => "特定口座年間取引報告書",
        "TEG300" => "退職所得の源泉徴収票・特別徴収票",
        "TEG407" | "TEG408" => "公的年金等の源泉徴収票",
        "TEG700" => "医療費通知",
        "TEG800" => "生命保険料控除証明書",
        "TEG810" => "地震保険料控除証明書",
        "TEG820" | "TEG821" | "TEG822" => "寄附金受領証明書",
        "TEG830" => "寄附金控除に関する証明書",
        "TEG840" => "社会保険料控除証明書",
        "TEG850" => "小規模企業共済等掛金控除証明書",
        "TEG860" => "国民年金保険料控除証明書",
        "TEG900" => "住宅取得資金に係る借入金の年末残高等証明書",
        "TEG910" | "TEG911" | "TEG912" | "TEG913" => "年末調整のための住宅借入金等特別控除証明書",
        "HSZ941" => "住宅取得資金に係る借入金等の年末残高等調書",
        _ => return None,
    })
}

fn deduction_category_from_code(code: &str) -> Option<&'static str> {
    Some(match code.to_ascii_uppercase().as_str() {
        "TEG800" => "生命保険料控除",
        "TEG810" => "地震保険料控除",
        "TEG820" | "TEG821" | "TEG822" | "TEG830" => "寄附金控除",
        "TEG840" | "TEG860" => "社会保険料控除",
        "TEG850" => "小規模企業共済等掛金控除",
        "TEG900" | "TEG910" | "TEG911" | "TEG912" | "TEG913" | "HSZ941" => "住宅借入金等特別控除",
        "TEG700" => "医療費控除",
        "TEG104" | "TEG105" | "TEG106" | "TEG107" | "TEG108" | "TEG109" => "給与所得",
        "TEG407" | "TEG408" => "公的年金等",
        _ => return None,
    })
}
