// SPDX-License-Identifier: MIT OR Apache-2.0

//! Reader for FSA EDINET / XBRL financial disclosure instance XML documents.

use std::collections::BTreeMap;

use roxmltree::Node;

use crate::{
    error::GovXmlError,
    ir::{DocKind, GovDocument, KeyValue, TableSection},
    xml_util::{ParsedXml, PreparedXml, looks_like_xml, sniff_head},
};

const XSI_NS: &str = "http://www.w3.org/2001/XMLSchema-instance";
const MAX_FACT_ROWS: usize = 300;
const MAX_CONTEXT_ROWS: usize = 200;

struct XbrlContext {
    id: String,
    entity_id: String,
    period: String,
    dimensions: String,
}

/// Return true if bytes appear to be an EDINET / XBRL instance XML document.
pub fn is_edinet_xbrl_xml(data: &[u8]) -> bool {
    if !looks_like_xml(data) {
        return false;
    }
    let head = sniff_head(data, 4096);
    if head.contains("http://www.xbrl.org/2003/instance") {
        return true;
    }
    (head.contains("<xbrl") || head.contains("<xbrli:xbrl"))
        && (head.contains("contextRef")
            || head.contains("jpdei_cor")
            || head.contains("jppfs_cor")
            || head.contains("<context")
            || head.contains("<xbrli:context"))
}

/// Inspect a standalone EDINET / XBRL instance XML document into a [`GovDocument`].
pub fn inspect(data: &[u8]) -> Result<GovDocument, GovXmlError> {
    let prepared = PreparedXml::from_bytes(data)?;
    let parsed = prepared.parse(data)?;
    inspect_parsed(&parsed)
}

pub(crate) fn inspect_parsed(parsed: &ParsedXml<'_>) -> Result<GovDocument, GovXmlError> {
    let root = parsed.root();

    // 1. Parse <context> elements
    let mut contexts: BTreeMap<String, XbrlContext> = BTreeMap::new();
    let mut context_order: Vec<String> = Vec::new();
    for child in root.children().filter(Node::is_element) {
        if child.tag_name().name() != "context" {
            continue;
        }
        let Some(id) = child.attribute("id").map(str::to_owned) else {
            continue;
        };
        let entity_id = child
            .descendants()
            .find(|n| n.is_element() && n.tag_name().name() == "identifier")
            .and_then(|n| n.text())
            .map(|s| s.trim().to_owned())
            .unwrap_or_default();
        let period = extract_period(child);
        let dimensions = child
            .descendants()
            .filter(|n| n.is_element() && n.tag_name().name() == "explicitMember")
            .filter_map(|n| n.text())
            .map(|t| short_qname_local(t.trim()).to_owned())
            .collect::<Vec<_>>()
            .join(", ");

        context_order.push(id.clone());
        contexts.insert(
            id.clone(),
            XbrlContext {
                id,
                entity_id,
                period,
                dimensions,
            },
        );
    }

    // 2. Parse <unit> elements
    let mut units: BTreeMap<String, String> = BTreeMap::new();
    for child in root.children().filter(Node::is_element) {
        if child.tag_name().name() != "unit" {
            continue;
        }
        let Some(id) = child.attribute("id") else {
            continue;
        };
        let label = extract_unit_label(child);
        units.insert(id.to_owned(), label);
    }

    // 3. Walk direct fact children
    let mut metadata: Vec<KeyValue> = Vec::new();
    let mut fact_rows: Vec<Vec<String>> = Vec::new();
    let mut filer_name = String::new();
    let mut doc_type = String::new();

    for child in root.children().filter(Node::is_element) {
        let local = child.tag_name().name();
        if matches!(
            local,
            "schemaRef"
                | "linkbaseRef"
                | "roleRef"
                | "arcroleRef"
                | "context"
                | "unit"
                | "footnoteLink"
                | "Signature"
        ) {
            continue;
        }

        let ns = child.tag_name().namespace().unwrap_or("");
        let is_dei = local.ends_with("DEI") || ns.contains("jpdei_cor");
        let is_nil = child
            .attribute((XSI_NS, "nil"))
            .is_some_and(|v| v.trim() == "true");
        let raw_text = child.text().map(str::trim).unwrap_or("");
        let is_negative = child.attribute("sign").is_some_and(|v| v.trim() == "-");

        if is_dei {
            if raw_text.is_empty() && !is_nil {
                continue;
            }
            let val = if is_nil {
                "(nil)".to_owned()
            } else {
                raw_text.to_owned()
            };
            if local == "FilerNameInJapaneseDEI" && !is_nil {
                filer_name = val.clone();
            } else if local == "DocumentTypeDEI" && !is_nil {
                doc_type = val.clone();
            }
            let label = dei_label(local).unwrap_or(local);
            if !metadata.iter().any(|kv| kv.label == label) {
                metadata.push(KeyValue {
                    label: label.to_owned(),
                    value: val,
                });
            }
            continue;
        }

        let Some(ctx_ref) = child.attribute("contextRef") else {
            continue;
        };
        if fact_rows.len() >= MAX_FACT_ROWS {
            continue;
        }
        if raw_text.is_empty() && !is_nil {
            continue;
        }

        let unit_label = child
            .attribute("unitRef")
            .and_then(|u| units.get(u))
            .map(String::as_str)
            .unwrap_or("-");

        let value_display = if is_nil {
            "(nil)".to_owned()
        } else {
            format_fact_value(raw_text, is_negative, unit_label)
        };

        let ctx_display = if let Some(ctx) = contexts.get(ctx_ref) {
            if ctx.dimensions.is_empty() {
                if ctx.period.is_empty() {
                    ctx.id.clone()
                } else {
                    format!("{} ({})", ctx.period, ctx.id)
                }
            } else {
                format!("{} / {} ({})", ctx.period, ctx.dimensions, ctx.id)
            }
        } else {
            ctx_ref.to_owned()
        };

        let concept = concept_label(local).unwrap_or(local);
        fact_rows.push(vec![
            concept.to_owned(),
            value_display,
            unit_label.to_owned(),
            ctx_display,
        ]);
    }

    let mut sections = Vec::new();
    if !fact_rows.is_empty() {
        sections.push(TableSection {
            title: "財務・開示項目一覧".to_owned(),
            headers: vec![
                "項目".to_owned(),
                "値".to_owned(),
                "単位".to_owned(),
                "期間・コンテキスト".to_owned(),
            ],
            rows: fact_rows,
        });
    }

    if !context_order.is_empty() {
        let mut ctx_rows = Vec::new();
        for id in context_order.iter().take(MAX_CONTEXT_ROWS) {
            let ctx = &contexts[id];
            ctx_rows.push(vec![
                ctx.id.clone(),
                if ctx.entity_id.is_empty() {
                    "-".to_owned()
                } else {
                    ctx.entity_id.clone()
                },
                if ctx.period.is_empty() {
                    "-".to_owned()
                } else {
                    ctx.period.clone()
                },
                if ctx.dimensions.is_empty() {
                    "-".to_owned()
                } else {
                    ctx.dimensions.clone()
                },
            ]);
        }
        sections.push(TableSection {
            title: "コンテキスト一覧".to_owned(),
            headers: vec![
                "コンテキストID".to_owned(),
                "提出者識別子".to_owned(),
                "期間".to_owned(),
                "ディメンション".to_owned(),
            ],
            rows: ctx_rows,
        });
    }

    let title = match (filer_name.is_empty(), doc_type.is_empty()) {
        (false, false) => format!("{filer_name} — {doc_type}"),
        (false, true) => filer_name,
        (true, false) => doc_type,
        (true, true) => "EDINET / XBRL 財務報告".to_owned(),
    };

    let signatures = parsed.signatures();

    Ok(GovDocument {
        kind: DocKind::EdinetXbrl,
        format_id: Some("edinet-xbrl".into()),
        title,
        root_element: root.tag_name().name().to_owned(),
        namespace: root.default_namespace().map(str::to_owned),
        stylesheet_href: parsed.stylesheet_href.map(str::to_owned),
        metadata,
        sections,
        fields: Vec::new(),
        signatures,
        package_entries: Vec::new(),
        preview_svg: None,
        diagnostics: Vec::new(),
    })
}

fn extract_period(ctx_node: Node<'_, '_>) -> String {
    let Some(period) = ctx_node
        .children()
        .find(|n| n.is_element() && n.tag_name().name() == "period")
    else {
        return String::new();
    };
    if let Some(inst) = period
        .children()
        .find(|n| n.is_element() && n.tag_name().name() == "instant")
        && let Some(t) = inst.text()
    {
        return t.trim().to_owned();
    }
    let start = period
        .children()
        .find(|n| n.is_element() && n.tag_name().name() == "startDate")
        .and_then(|n| n.text())
        .map(str::trim);
    let end = period
        .children()
        .find(|n| n.is_element() && n.tag_name().name() == "endDate")
        .and_then(|n| n.text())
        .map(str::trim);
    if let (Some(s), Some(e)) = (start, end) {
        return format!("{s} 〜 {e}");
    }
    if period
        .children()
        .any(|n| n.is_element() && n.tag_name().name() == "forever")
    {
        return "無期限 (forever)".to_owned();
    }
    String::new()
}

fn extract_unit_label(unit_node: Node<'_, '_>) -> String {
    if let Some(div) = unit_node
        .children()
        .find(|n| n.is_element() && n.tag_name().name() == "divide")
    {
        let num = div
            .children()
            .find(|n| n.is_element() && n.tag_name().name() == "unitNumerator")
            .and_then(|n| {
                n.descendants()
                    .find(|m| m.is_element() && m.tag_name().name() == "measure")
            })
            .and_then(|m| m.text())
            .map(|t| normalize_measure(t.trim()))
            .unwrap_or("?");
        let den = div
            .children()
            .find(|n| n.is_element() && n.tag_name().name() == "unitDenominator")
            .and_then(|n| {
                n.descendants()
                    .find(|m| m.is_element() && m.tag_name().name() == "measure")
            })
            .and_then(|m| m.text())
            .map(|t| normalize_measure(t.trim()))
            .unwrap_or("?");
        if num == "JPY" && den == "株" {
            return "円/株".to_owned();
        }
        return format!("{num}/{den}");
    }
    unit_node
        .children()
        .find(|n| n.is_element() && n.tag_name().name() == "measure")
        .and_then(|m| m.text())
        .map(|t| normalize_measure(t.trim()).to_owned())
        .unwrap_or_else(|| "-".to_owned())
}

fn normalize_measure(raw: &str) -> &str {
    match short_qname_local(raw) {
        "JPY" => "JPY",
        "USD" => "USD",
        "EUR" => "EUR",
        "shares" => "株",
        "pure" => "比率",
        other => other,
    }
}

fn short_qname_local(qname: &str) -> &str {
    qname.rsplit(':').next().unwrap_or(qname)
}

fn format_fact_value(raw: &str, is_negative: bool, unit: &str) -> String {
    let trimmed = raw.trim();
    let effective = if is_negative && !trimmed.starts_with('-') {
        format!("-{trimmed}")
    } else {
        trimmed.to_owned()
    };

    if unit == "JPY" {
        if let Some(formatted) = format_numeric_with_commas(&effective) {
            return format!("{formatted}円");
        }
    } else if matches!(unit, "株" | "円/株" | "比率")
        && let Some(formatted) = format_numeric_with_commas(&effective)
    {
        return formatted;
    } else if effective.len() <= 24
        && effective
            .bytes()
            .all(|b| b.is_ascii_digit() || b == b'-' || b == b'.')
        && let Some(formatted) = format_numeric_with_commas(&effective)
    {
        return formatted;
    }

    effective
}

fn format_numeric_with_commas(s: &str) -> Option<String> {
    let (sign, rest) = match s.strip_prefix('-') {
        Some(r) => ("-", r),
        None => ("", s),
    };
    if rest.is_empty() {
        return None;
    }
    let (int_part, frac_part) = match rest.split_once('.') {
        Some((i, f)) => (i, Some(f)),
        None => (rest, None),
    };
    if int_part.is_empty() || !int_part.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    if let Some(f) = frac_part
        && (f.is_empty() || !f.bytes().all(|b| b.is_ascii_digit()))
    {
        return None;
    }
    let grouped = format_comma_int(int_part);
    match frac_part {
        Some(f) => Some(format!("{sign}{grouped}.{f}")),
        None => Some(format!("{sign}{grouped}")),
    }
}

fn format_comma_int(digits: &str) -> String {
    let bytes = digits.as_bytes();
    let mut out = String::with_capacity(bytes.len() + bytes.len() / 3);
    for (i, &b) in bytes.iter().enumerate() {
        if i > 0 && (bytes.len() - i).is_multiple_of(3) {
            out.push(',');
        }
        out.push(b as char);
    }
    out
}

fn dei_label(local: &str) -> Option<&'static str> {
    Some(match local {
        "DocumentTypeDEI" => "書類種別",
        "EDINETCodeDEI" => "EDINETコード",
        "FilerNameInJapaneseDEI" => "提出者名",
        "FilerNameInEnglishDEI" => "提出者名 (英字)",
        "SecurityCodeDEI" => "証券コード",
        "AccountingStandardsDEI" => "会計基準",
        "CurrentFiscalYearStartDateDEI" => "当事業年度開始日",
        "CurrentFiscalYearEndDateDEI" => "当事業年度終了日",
        "CurrentPeriodEndDateDEI" => "当期間終了日",
        "TypeOfCurrentPeriodDEI" => "会計期間区分",
        "ConsolidatedOrNonConsolidatedDEI" => "連結/個別区分",
        "AmendmentFlagDEI" => "訂正フラグ",
        _ => return None,
    })
}

fn concept_label(local: &str) -> Option<&'static str> {
    Some(match local {
        "NetSales" => "売上高",
        "Revenue" => "売上収益",
        "OperatingIncome" => "営業利益",
        "OrdinaryIncome" => "経常利益",
        "ProfitLoss" => "当期純利益",
        "ProfitLossAttributableToOwnersOfParent" => "親会社株主に帰属する当期純利益",
        "TotalAssets" | "Assets" => "総資産",
        "NetAssets" => "純資産",
        "Equity" => "資本合計",
        "BasicEarningsLossPerShareSummaryOfBusinessResults" => "1株当たり当期純利益",
        "CashAndCashEquivalents" => "現金及び現金同等物",
        "NumberOfEmployees" => "従業員数",
        _ => return None,
    })
}
