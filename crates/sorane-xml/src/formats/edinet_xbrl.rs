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
const IXBRL_NS_2013: &str = "http://www.xbrl.org/2013/inlineXBRL";
const IXBRL_NS_2008: &str = "http://www.xbrl.org/2008/inlineXBRL";
const MAX_FACT_ROWS: usize = 300;
const MAX_CONTEXT_ROWS: usize = 200;
const MAX_IX_CONTINUATION_DEPTH: usize = 32;
const MAX_IX_TEXT_CHARS: usize = 2048;
const MAX_IX_DISPLAY_CHARS: usize = 160;

struct XbrlContext {
    id: String,
    entity_id: String,
    period: String,
    dimensions: String,
}

/// Return true if bytes appear to be an EDINET / XBRL instance or Inline XBRL (iXBRL) document.
pub fn is_edinet_xbrl_xml(data: &[u8]) -> bool {
    if !looks_like_xml(data) {
        return false;
    }
    let head = sniff_head(data, 8192);
    if head.contains("http://www.xbrl.org/2003/instance")
        || head.contains(IXBRL_NS_2013)
        || head.contains(IXBRL_NS_2008)
    {
        return true;
    }
    if (head.contains("<html") || head.contains("<xhtml"))
        && (head.contains("ix:nonFraction")
            || head.contains("ix:nonNumeric")
            || head.contains("ix:header")
            || head.contains("ix:resources"))
    {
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

    let is_ixbrl = root.tag_name().name() != "xbrl"
        && root.descendants().any(|n| {
            n.is_element()
                && (is_ixbrl_ns(n.tag_name().namespace())
                    || (n.tag_name().namespace().is_none()
                        && matches!(n.tag_name().name(), "nonFraction" | "nonNumeric")
                        && n.attribute("name").is_some()
                        && n.attribute("contextRef").is_some()))
        });

    // 1. Parse <context> elements
    let mut contexts: BTreeMap<String, XbrlContext> = BTreeMap::new();
    let mut context_order: Vec<String> = Vec::new();
    let ctx_iter: Vec<Node<'_, '_>> = if is_ixbrl {
        root.descendants()
            .filter(|n| n.is_element() && n.tag_name().name() == "context")
            .collect()
    } else {
        root.children()
            .filter(|n| n.is_element() && n.tag_name().name() == "context")
            .collect()
    };
    for child in ctx_iter {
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

        if !contexts.contains_key(&id) {
            context_order.push(id.clone());
        }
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
    let unit_iter: Vec<Node<'_, '_>> = if is_ixbrl {
        root.descendants()
            .filter(|n| n.is_element() && n.tag_name().name() == "unit")
            .collect()
    } else {
        root.children()
            .filter(|n| n.is_element() && n.tag_name().name() == "unit")
            .collect()
    };
    for child in unit_iter {
        let Some(id) = child.attribute("id") else {
            continue;
        };
        let label = extract_unit_label(child);
        units.insert(id.to_owned(), label);
    }

    // 3. Walk facts
    let mut metadata: Vec<KeyValue> = Vec::new();
    let mut fact_rows: Vec<Vec<String>> = Vec::new();
    let mut filer_name = String::new();
    let mut doc_type = String::new();

    if is_ixbrl {
        metadata.push(KeyValue {
            label: "形式".into(),
            value: "Inline XBRL (iXBRL)".into(),
        });

        let mut continuations: BTreeMap<&str, Node<'_, '_>> = BTreeMap::new();
        for node in root.descendants().filter(Node::is_element) {
            if is_ixbrl_ns(node.tag_name().namespace())
                && node.tag_name().name() == "continuation"
                && let Some(id) = node.attribute("id").filter(|s| !s.is_empty())
            {
                continuations.insert(id, node);
            }
        }

        for node in root.descendants().filter(Node::is_element) {
            let local_tag = node.tag_name().name();
            let in_ix_ns = is_ixbrl_ns(node.tag_name().namespace());
            let is_fact_tag = (in_ix_ns && matches!(local_tag, "nonFraction" | "nonNumeric"))
                || (!in_ix_ns
                    && node.tag_name().namespace().is_none()
                    && matches!(local_tag, "nonFraction" | "nonNumeric")
                    && node.attribute("name").is_some()
                    && node.attribute("contextRef").is_some());
            if !is_fact_tag {
                continue;
            }
            let Some(qname) = node
                .attribute("name")
                .map(str::trim)
                .filter(|s| !s.is_empty())
            else {
                continue;
            };
            let local = short_qname_local(qname);
            let is_dei = local.ends_with("DEI")
                || qname.starts_with("jpdei_cor:")
                || (qname.starts_with("tse-ed-t:") && dei_label(local).is_some());
            let is_nil = node
                .attribute((XSI_NS, "nil"))
                .is_some_and(|v| v.trim() == "true");
            let is_negative_attr = node.attribute("sign").is_some_and(|v| v.trim() == "-");
            let format_attr = node.attribute("format");
            let raw_text = collect_ix_text(node, &continuations);
            let formatted_special = format_attr.and_then(apply_ix_format);

            let (effective_raw, is_negative) = if local_tag == "nonFraction" {
                if let Some(special) = formatted_special {
                    (special.to_owned(), is_negative_attr)
                } else {
                    let (norm, neg_from_text) = normalize_ix_number(&raw_text);
                    let neg = is_negative_attr || neg_from_text;
                    let scaled = match node
                        .attribute("scale")
                        .and_then(|s| s.trim().parse::<i32>().ok())
                    {
                        Some(scale) => {
                            let clamped = scale.clamp(-12, 12);
                            apply_decimal_scale(&norm, clamped).unwrap_or(norm)
                        }
                        None => norm,
                    };
                    (scaled, neg)
                }
            } else {
                let text = formatted_special.map(str::to_owned).unwrap_or(raw_text);
                (text, is_negative_attr)
            };

            if is_dei {
                if effective_raw.is_empty() && !is_nil {
                    continue;
                }
                let val = if is_nil {
                    "(nil)".to_owned()
                } else {
                    effective_raw
                };
                if matches!(local, "FilerNameInJapaneseDEI" | "CompanyName") && !is_nil {
                    filer_name = val.clone();
                } else if matches!(local, "DocumentTypeDEI" | "DocumentName") && !is_nil {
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

            let Some(ctx_ref) = node.attribute("contextRef") else {
                continue;
            };
            if fact_rows.len() >= MAX_FACT_ROWS {
                continue;
            }
            if effective_raw.is_empty() && !is_nil {
                continue;
            }

            let unit_label = node
                .attribute("unitRef")
                .and_then(|u| units.get(u))
                .map(String::as_str)
                .unwrap_or("-");

            let value_display = if is_nil {
                "(nil)".to_owned()
            } else if local_tag == "nonFraction" {
                format_fact_value(&effective_raw, is_negative, unit_label)
            } else {
                crate::xml_util::truncate_chars(&effective_raw, MAX_IX_DISPLAY_CHARS)
            };

            let ctx_display = format_context_display(contexts.get(ctx_ref), ctx_ref);
            let concept = concept_label(local).unwrap_or(local);
            let mut attrs = vec![format!("contextRef={ctx_ref}")];
            for attr_name in [
                "unitRef",
                "decimals",
                "scale",
                "sign",
                "format",
                "continuedAt",
            ] {
                if let Some(val) = node
                    .attribute(attr_name)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                {
                    attrs.push(format!("{attr_name}={val}"));
                }
            }
            let attrs_display = if attrs.is_empty() {
                "-".to_owned()
            } else {
                attrs.join("; ")
            };
            fact_rows.push(vec![
                concept.to_owned(),
                value_display,
                unit_label.to_owned(),
                ctx_display,
                qname.to_owned(),
                attrs_display,
            ]);
        }
    } else {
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

            let ctx_display = format_context_display(contexts.get(ctx_ref), ctx_ref);
            let concept = concept_label(local).unwrap_or(local);
            let qname = if !ns.is_empty()
                && let Some(prefix) = child.lookup_prefix(ns)
                && !prefix.is_empty()
            {
                format!("{prefix}:{local}")
            } else {
                local.to_owned()
            };
            let mut attrs = vec![format!("contextRef={ctx_ref}")];
            for attr_name in ["unitRef", "decimals", "precision", "sign"] {
                if let Some(val) = child
                    .attribute(attr_name)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                {
                    attrs.push(format!("{attr_name}={val}"));
                }
            }
            let attrs_display = if attrs.is_empty() {
                "-".to_owned()
            } else {
                attrs.join("; ")
            };
            fact_rows.push(vec![
                concept.to_owned(),
                value_display,
                unit_label.to_owned(),
                ctx_display,
                qname,
                attrs_display,
            ]);
        }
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
                "要素名 (QName)".to_owned(),
                "XBRL属性".to_owned(),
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
    crate::xml_util::group_integer_digits(digits)
}

fn is_ixbrl_ns(ns: Option<&str>) -> bool {
    matches!(ns, Some(IXBRL_NS_2013 | IXBRL_NS_2008))
}

fn format_context_display(ctx: Option<&XbrlContext>, ctx_ref: &str) -> String {
    if let Some(ctx) = ctx {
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
    }
}

fn collect_ix_text(node: Node<'_, '_>, continuations: &BTreeMap<&str, Node<'_, '_>>) -> String {
    let mut raw = String::new();
    let mut visited: Vec<&str> = Vec::new();
    let mut remaining_chars = MAX_IX_TEXT_CHARS;
    append_ix_node_text(
        node,
        continuations,
        0,
        &mut visited,
        &mut raw,
        &mut remaining_chars,
    );
    crate::xml_util::collapse_ws(&raw)
}

fn append_ix_node_text<'a>(
    node: Node<'a, '_>,
    continuations: &BTreeMap<&'a str, Node<'a, '_>>,
    depth: usize,
    visited: &mut Vec<&'a str>,
    out: &mut String,
    remaining_chars: &mut usize,
) {
    if depth > MAX_IX_CONTINUATION_DEPTH || *remaining_chars == 0 {
        return;
    }
    for child in node.children() {
        if *remaining_chars == 0 {
            return;
        }
        if child.is_text() {
            if let Some(text) = child.text() {
                out.push_str(text);
                *remaining_chars = remaining_chars.saturating_sub(text.chars().count());
            }
        } else if child.is_element() {
            if is_ixbrl_ns(child.tag_name().namespace()) && child.tag_name().name() == "exclude" {
                continue;
            }
            append_ix_node_text(
                child,
                continuations,
                depth + 1,
                visited,
                out,
                remaining_chars,
            );
        }
    }
    if let Some(next_id) = node.attribute("continuedAt").filter(|s| !s.is_empty())
        && !visited.contains(&next_id)
        && let Some(&cont_node) = continuations.get(next_id)
    {
        visited.push(next_id);
        append_ix_node_text(
            cont_node,
            continuations,
            depth + 1,
            visited,
            out,
            remaining_chars,
        );
    }
}

fn apply_ix_format(format: &str) -> Option<&'static str> {
    let local = short_qname_local(format.trim()).to_ascii_lowercase();
    match local.as_str() {
        "zerodash" | "numdash" | "fixedzero" => Some("0"),
        "booleantrue" | "fixedtrue" => Some("true"),
        "booleanfalse" | "fixedfalse" => Some("false"),
        _ => None,
    }
}

fn normalize_ix_number(raw: &str) -> (String, bool) {
    let mut cleaned = String::with_capacity(raw.len());
    let mut is_negative = false;
    for ch in raw.chars() {
        match ch {
            ',' | '，' | ' ' | '\u{3000}' | '\t' | '\r' | '\n' => continue,
            '－' | '−' | '△' | '▲' => {
                if cleaned.is_empty() {
                    is_negative = true;
                }
            }
            '-' => {
                if cleaned.is_empty() {
                    is_negative = true;
                }
            }
            '０'..='９' => {
                let digit = (ch as u32) - ('０' as u32) + ('0' as u32);
                if let Some(c) = char::from_u32(digit) {
                    cleaned.push(c);
                }
            }
            '．' => cleaned.push('.'),
            other => cleaned.push(other),
        }
    }
    (cleaned, is_negative)
}

fn apply_decimal_scale(digits: &str, scale: i32) -> Option<String> {
    if scale == 0 {
        return Some(digits.to_owned());
    }
    let (int_part, frac_part) = match digits.split_once('.') {
        Some((i, f)) => (i, f),
        None => (digits, ""),
    };
    if (int_part.is_empty() && frac_part.is_empty())
        || !int_part.bytes().all(|b| b.is_ascii_digit())
        || !frac_part.bytes().all(|b| b.is_ascii_digit())
    {
        return None;
    }
    let mut combined = String::with_capacity(int_part.len() + frac_part.len());
    combined.push_str(int_part);
    combined.push_str(frac_part);

    let orig_point = int_part.len() as isize;
    let new_point = orig_point + scale as isize;

    let mut result = if new_point <= 0 {
        let zeros = (-new_point) as usize;
        let mut s = String::with_capacity(2 + zeros + combined.len());
        s.push_str("0.");
        for _ in 0..zeros {
            s.push('0');
        }
        s.push_str(&combined);
        s
    } else if (new_point as usize) >= combined.len() {
        let zeros = (new_point as usize) - combined.len();
        let mut s = String::with_capacity(combined.len() + zeros);
        s.push_str(&combined);
        for _ in 0..zeros {
            s.push('0');
        }
        s
    } else {
        let idx = new_point as usize;
        let mut s = String::with_capacity(combined.len() + 1);
        s.push_str(&combined[..idx]);
        s.push('.');
        s.push_str(&combined[idx..]);
        s
    };

    // Trim redundant leading zeros on integer part (keep single 0).
    let (int_out, frac_out) = match result.split_once('.') {
        Some((i, f)) => (i, Some(f)),
        None => (result.as_str(), None),
    };
    let trimmed_int = int_out.trim_start_matches('0');
    let norm_int = if trimmed_int.is_empty() {
        "0"
    } else {
        trimmed_int
    };
    result = match frac_out {
        Some(f) => {
            let trimmed_frac = f.trim_end_matches('0');
            if trimmed_frac.is_empty() {
                norm_int.to_owned()
            } else {
                format!("{norm_int}.{trimmed_frac}")
            }
        }
        None => norm_int.to_owned(),
    };
    Some(result)
}

fn dei_label(local: &str) -> Option<&'static str> {
    Some(match local {
        "DocumentTypeDEI" | "DocumentName" => "書類種別",
        "EDINETCodeDEI" => "EDINETコード",
        "FilerNameInJapaneseDEI" | "CompanyName" => "提出者名",
        "FilerNameInEnglishDEI" | "CompanyNameInEnglish" => "提出者名 (英字)",
        "SecurityCodeDEI" | "SecuritiesCode" => "証券コード",
        "AccountingStandardsDEI" | "AccountingStandard" => "会計基準",
        "CurrentFiscalYearStartDateDEI" => "当事業年度開始日",
        "CurrentFiscalYearEndDateDEI" | "FiscalYearEnd" => "当事業年度終了日",
        "CurrentPeriodEndDateDEI" => "当期間終了日",
        "TypeOfCurrentPeriodDEI" | "QuarterlyPeriod" => "会計期間区分",
        "ConsolidatedOrNonConsolidatedDEI" => "連結/個別区分",
        "AmendmentFlagDEI" => "訂正フラグ",
        "FilingDate" => "提出日",
        _ => return None,
    })
}

fn concept_label(local: &str) -> Option<&'static str> {
    Some(match local {
        "NetSales" => "売上高",
        "Revenue" => "売上収益",
        "OperatingIncome" | "OperatingProfit" => "営業利益",
        "OrdinaryIncome" | "OrdinaryProfit" => "経常利益",
        "ProfitLoss" | "Profit" => "当期純利益",
        "ProfitLossAttributableToOwnersOfParent" | "ProfitAttributableToOwnersOfParent" => {
            "親会社株主に帰属する当期純利益"
        }
        "TotalAssets" | "Assets" => "総資産",
        "NetAssets" => "純資産",
        "Equity" | "TotalEquity" => "資本合計",
        "TotalLiabilities" | "Liabilities" => "負債合計",
        "CapitalToAssetRatio" => "自己資本比率",
        "BasicEarningsLossPerShareSummaryOfBusinessResults" | "NetIncomePerShare" => {
            "1株当たり当期純利益"
        }
        "DividendPerShare" => "1株当たり配当額",
        "CashAndCashEquivalents" => "現金及び現金同等物",
        "OperatingCashFlows" => "営業活動によるキャッシュ・フロー",
        "NumberOfEmployees" => "従業員数",
        _ => return None,
    })
}

// ---------------------------------------------------------------------------
// EDINET manifest_PublicDoc.xml Inline Merge + Presentation Linkbase IR
// ---------------------------------------------------------------------------

use serde::{Deserialize, Serialize};

/// Single normalized XBRL / iXBRL fact preserving original QName and numeric attributes.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct EdinetFact {
    pub qname: String,
    pub label: String,
    pub value: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub numeric_value: Option<f64>,
    pub context_ref: String,
    pub period: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unit_ref: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub decimals: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scale: Option<i32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sign: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_file: Option<String>,
}

/// Ordered row inside a presentation-linkbase financial statement table.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct EdinetStatementRow {
    pub qname: String,
    pub label: String,
    pub depth: usize,
    pub order: f64,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub values_by_period: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub numeric_by_period: BTreeMap<String, f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unit: Option<String>,
}

/// Presentation-linkbase ordered financial statement (suitable for workbook generation).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct EdinetStatement {
    pub role_uri: String,
    pub title: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub periods: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub rows: Vec<EdinetStatementRow>,
}

/// Merged EDINET disclosure package including manifest order, statements, and all facts.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct EdinetFinancialPackage {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub filer_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub edinet_code: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub doc_type: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub manifest_files: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub statements: Vec<EdinetStatement>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub facts: Vec<EdinetFact>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub diagnostics: Vec<String>,
}

/// Merge an EDINET PublicDoc file set following `manifest_PublicDoc.xml` order and
/// ordering financial statement rows from presentation (`*_pre*.xml`) & label (`*_lab*.xml`) linkbases.
pub fn parse_edinet_package_files(
    files: &[(&str, &[u8])],
) -> Result<EdinetFinancialPackage, GovXmlError> {
    if files.is_empty() {
        return Err(GovXmlError::XmlParse("no EDINET files provided".into()));
    }

    let mut manifest_files: Vec<String> = Vec::new();
    let mut diagnostics: Vec<String> = Vec::new();

    // 1. Parse manifest_PublicDoc.xml if present
    for &(name, bytes) in files {
        let base = name.rsplit('/').next().unwrap_or(name).to_ascii_lowercase();
        if base.contains("manifest")
            && base.ends_with(".xml")
            && let Ok(prepared) = PreparedXml::from_bytes(bytes)
            && let Ok(parsed) = prepared.parse(bytes)
        {
            for node in parsed.root().descendants().filter(Node::is_element) {
                if matches!(node.tag_name().name(), "ixbrl" | "instance")
                    && let Some(t) = node.text().map(str::trim).filter(|s| !s.is_empty())
                {
                    manifest_files.push(t.to_owned());
                }
            }
        }
    }

    // 2. Parse label linkbases (*_lab*.xml), preferring Japanese (xml:lang="ja")
    let mut labels: BTreeMap<String, String> = BTreeMap::new();
    let mut labels_is_ja: BTreeMap<String, bool> = BTreeMap::new();
    for &(name, bytes) in files {
        let lower = name.to_ascii_lowercase();
        if lower.contains("_lab") && lower.ends_with(".xml") {
            parse_label_linkbase(bytes, &mut labels, &mut labels_is_ja);
        }
    }

    // 3. Determine ordered inline/instance files
    let mut ordered_indices: Vec<usize> = Vec::new();
    if !manifest_files.is_empty() {
        for mf in &manifest_files {
            let mf_base = mf.rsplit('/').next().unwrap_or(mf);
            if let Some((idx, _)) = files.iter().enumerate().find(|(_, (n, _))| {
                let nb = n.rsplit('/').next().unwrap_or(n);
                nb.eq_ignore_ascii_case(mf_base) || n.ends_with(mf)
            }) {
                if !ordered_indices.contains(&idx) {
                    ordered_indices.push(idx);
                }
            } else {
                diagnostics.push(format!("manifest file not found in package: {mf}"));
            }
        }
    }
    if ordered_indices.is_empty() {
        for (idx, (name, _)) in files.iter().enumerate() {
            let lower = name.to_ascii_lowercase();
            if lower.ends_with(".htm")
                || lower.ends_with(".html")
                || lower.ends_with(".xhtml")
                || lower.ends_with(".xbrl")
            {
                ordered_indices.push(idx);
            }
        }
    }

    // 4. Parse facts in manifest order
    let mut all_facts: Vec<EdinetFact> = Vec::new();
    let mut filer_name: Option<String> = None;
    let mut edinet_code: Option<String> = None;
    let mut doc_type: Option<String> = None;

    for idx in ordered_indices {
        let (fname, bytes) = files[idx];
        let Ok(prepared) = PreparedXml::from_bytes(bytes) else {
            diagnostics.push(format!("failed to decode EDINET file: {fname}"));
            continue;
        };
        let Ok(parsed) = prepared.parse(bytes) else {
            diagnostics.push(format!("failed to parse EDINET file: {fname}"));
            continue;
        };
        let root = parsed.root();

        let mut ctx_periods: BTreeMap<String, String> = BTreeMap::new();
        for c in root
            .descendants()
            .filter(|n| n.is_element() && n.tag_name().name() == "context")
        {
            if let Some(id) = c.attribute("id") {
                ctx_periods.insert(id.to_owned(), extract_period(c));
            }
        }

        let mut unit_labels: BTreeMap<String, String> = BTreeMap::new();
        for u in root
            .descendants()
            .filter(|n| n.is_element() && n.tag_name().name() == "unit")
        {
            if let Some(id) = u.attribute("id") {
                unit_labels.insert(id.to_owned(), extract_unit_label(u));
            }
        }

        for node in root.descendants().filter(Node::is_element) {
            let local = node.tag_name().name();
            let is_ix = is_ixbrl_ns(node.tag_name().namespace())
                || (matches!(local, "nonFraction" | "nonNumeric")
                    && node.attribute("name").is_some()
                    && node.attribute("contextRef").is_some());
            if is_ix && matches!(local, "nonFraction" | "nonNumeric") {
                let Some(qname) = node.attribute("name").map(str::trim) else {
                    continue;
                };
                let ctx_ref = node.attribute("contextRef").unwrap_or("").trim();
                let period = ctx_periods
                    .get(ctx_ref)
                    .cloned()
                    .unwrap_or_else(|| ctx_ref.to_owned());
                let unit_ref = node.attribute("unitRef").map(str::to_owned);
                let decimals = node.attribute("decimals").map(str::to_owned);
                let scale = node
                    .attribute("scale")
                    .and_then(|s| s.trim().parse::<i32>().ok());
                let sign = node.attribute("sign").map(str::to_owned);
                let raw_val = node
                    .descendants()
                    .filter(|n| n.is_text())
                    .filter_map(|n| n.text())
                    .collect::<Vec<_>>()
                    .join("")
                    .trim()
                    .to_owned();
                let numeric_value = if local == "nonFraction" {
                    parse_scaled_number(&raw_val, scale, sign.as_deref())
                } else {
                    None
                };
                let short = short_qname_local(qname);
                if filer_name.is_none()
                    && matches!(short, "FilerNameInJapaneseDEI" | "CompanyName")
                    && !raw_val.is_empty()
                {
                    filer_name = Some(raw_val.clone());
                }
                if edinet_code.is_none() && short == "EDINETCodeDEI" && !raw_val.is_empty() {
                    edinet_code = Some(raw_val.clone());
                }
                if doc_type.is_none()
                    && matches!(short, "DocumentTypeDEI" | "DocumentName")
                    && !raw_val.is_empty()
                {
                    doc_type = Some(raw_val.clone());
                }
                let label = resolve_fact_label(qname, &labels);
                all_facts.push(EdinetFact {
                    qname: qname.to_owned(),
                    label,
                    value: raw_val,
                    numeric_value,
                    context_ref: ctx_ref.to_owned(),
                    period,
                    unit_ref: unit_ref.and_then(|u| unit_labels.get(&u).cloned().or(Some(u))),
                    decimals,
                    scale,
                    sign,
                    source_file: Some(fname.to_owned()),
                });
            }
        }
    }

    // 5. Build ordered statements from presentation linkbases (*_pre*.xml)
    let mut statements = Vec::new();
    for &(name, bytes) in files {
        let lower = name.to_ascii_lowercase();
        if lower.contains("_pre") && lower.ends_with(".xml") {
            statements.extend(parse_presentation_linkbase(bytes, &all_facts, &labels));
        }
    }

    Ok(EdinetFinancialPackage {
        filer_name,
        edinet_code,
        doc_type,
        manifest_files,
        statements,
        facts: all_facts,
        diagnostics,
    })
}

/// Extract and merge an EDINET disclosure package from a ZIP archive.
#[cfg(feature = "zip")]
pub fn parse_edinet_zip(zip_bytes: &[u8]) -> Result<EdinetFinancialPackage, GovXmlError> {
    let archive = crate::zip::ZipArchive::open(zip_bytes)?;
    let mut owned: Vec<(String, Vec<u8>)> = Vec::new();
    for entry in archive.entries() {
        if entry.name.ends_with('/') {
            continue;
        }
        let lower = entry.name.to_ascii_lowercase();
        if (lower.ends_with(".xml")
            || lower.ends_with(".htm")
            || lower.ends_with(".html")
            || lower.ends_with(".xhtml")
            || lower.ends_with(".xbrl"))
            && let Ok(Some(bytes)) = archive.read_entry(&entry.name)
        {
            owned.push((entry.name.clone(), bytes));
        }
    }
    let refs: Vec<(&str, &[u8])> = owned
        .iter()
        .map(|(n, b)| (n.as_str(), b.as_slice()))
        .collect();
    parse_edinet_package_files(&refs)
}

fn parse_scaled_number(raw: &str, scale: Option<i32>, sign: Option<&str>) -> Option<f64> {
    let cleaned: String = raw
        .chars()
        .filter(|c| c.is_ascii_digit() || *c == '.' || *c == '-')
        .collect();
    let mut v = cleaned.parse::<f64>().ok()?;
    if let Some(sc) = scale {
        v *= 10.0_f64.powi(sc);
    }
    if sign == Some("-") && v > 0.0 {
        v = -v;
    }
    v.is_finite().then_some(v)
}

fn resolve_fact_label(qname: &str, labels: &BTreeMap<String, String>) -> String {
    let normalized = qname.replace(':', "_");
    let local = short_qname_local(qname);
    labels
        .get(&normalized)
        .or_else(|| labels.get(qname))
        .or_else(|| labels.get(local))
        .cloned()
        .or_else(|| {
            dei_label(local)
                .or_else(|| concept_label(local))
                .map(str::to_owned)
        })
        .unwrap_or_else(|| local.to_owned())
}

fn parse_label_linkbase(
    bytes: &[u8],
    labels: &mut BTreeMap<String, String>,
    is_ja: &mut BTreeMap<String, bool>,
) {
    let Ok(prepared) = PreparedXml::from_bytes(bytes) else {
        return;
    };
    let Ok(parsed) = prepared.parse(bytes) else {
        return;
    };
    let root = parsed.root();

    for link in root
        .descendants()
        .filter(|n| n.is_element() && n.tag_name().name() == "labelLink")
    {
        let mut loc_to_concept: BTreeMap<String, String> = BTreeMap::new();
        let mut label_text: BTreeMap<String, (String, bool)> = BTreeMap::new();
        let mut arcs: Vec<(String, String)> = Vec::new();

        for child in link.children().filter(Node::is_element) {
            match child.tag_name().name() {
                "loc" => {
                    if let (Some(lbl), Some(href)) =
                        (attr_local(child, "label"), attr_local(child, "href"))
                    {
                        let concept = href.rsplit('#').next().unwrap_or(href).to_owned();
                        loc_to_concept.insert(lbl.to_owned(), concept);
                    }
                }
                "label" => {
                    if let Some(lbl) = attr_local(child, "label")
                        && let Some(text) = child.text().map(str::trim).filter(|s| !s.is_empty())
                    {
                        let ja = child
                            .attributes()
                            .find(|a| a.name() == "lang")
                            .is_some_and(|a| a.value().to_ascii_lowercase().starts_with("ja"));
                        label_text.insert(lbl.to_owned(), (text.to_owned(), ja));
                    }
                }
                "labelArc" => {
                    if let (Some(from), Some(to)) =
                        (attr_local(child, "from"), attr_local(child, "to"))
                    {
                        arcs.push((from.to_owned(), to.to_owned()));
                    }
                }
                _ => {}
            }
        }

        for (from, to) in arcs {
            if let (Some(concept), Some((text, ja))) =
                (loc_to_concept.get(&from), label_text.get(&to))
            {
                let already_ja = is_ja.get(concept).copied().unwrap_or(false);
                if !labels.contains_key(concept) || (*ja && !already_ja) {
                    labels.insert(concept.clone(), text.clone());
                    is_ja.insert(concept.clone(), *ja);
                }
            }
        }
    }
}

fn parse_presentation_linkbase(
    bytes: &[u8],
    facts: &[EdinetFact],
    labels: &BTreeMap<String, String>,
) -> Vec<EdinetStatement> {
    let Ok(prepared) = PreparedXml::from_bytes(bytes) else {
        return Vec::new();
    };
    let Ok(parsed) = prepared.parse(bytes) else {
        return Vec::new();
    };
    let root = parsed.root();

    let mut out = Vec::new();
    for link in root
        .descendants()
        .filter(|n| n.is_element() && n.tag_name().name() == "presentationLink")
    {
        let role_uri = attr_local(link, "role").unwrap_or("").to_owned();
        let mut loc_to_concept: BTreeMap<String, String> = BTreeMap::new();
        let mut children_map: BTreeMap<String, Vec<(f64, String)>> = BTreeMap::new();
        let mut targets: std::collections::BTreeSet<String> = std::collections::BTreeSet::new();

        for child in link.children().filter(Node::is_element) {
            match child.tag_name().name() {
                "loc" => {
                    if let (Some(lbl), Some(href)) =
                        (attr_local(child, "label"), attr_local(child, "href"))
                    {
                        let concept = href.rsplit('#').next().unwrap_or(href).to_owned();
                        loc_to_concept.insert(lbl.to_owned(), concept);
                    }
                }
                "presentationArc" => {
                    if let (Some(from), Some(to)) =
                        (attr_local(child, "from"), attr_local(child, "to"))
                    {
                        let order = child
                            .attribute("order")
                            .and_then(|s| s.parse::<f64>().ok())
                            .unwrap_or(0.0);
                        children_map
                            .entry(from.to_owned())
                            .or_default()
                            .push((order, to.to_owned()));
                        targets.insert(to.to_owned());
                    }
                }
                _ => {}
            }
        }

        let mut roots: Vec<String> = loc_to_concept
            .keys()
            .filter(|k| !targets.contains(*k))
            .cloned()
            .collect();
        roots.sort();

        for list in children_map.values_mut() {
            list.sort_by(|a, b| a.0.partial_cmp(&b.0).unwrap_or(std::cmp::Ordering::Equal));
        }

        let mut rows: Vec<EdinetStatementRow> = Vec::new();
        let mut period_set: std::collections::BTreeSet<String> = std::collections::BTreeSet::new();

        #[allow(clippy::too_many_arguments)]
        fn walk(
            node_lbl: &str,
            depth: usize,
            order: f64,
            loc_to_concept: &BTreeMap<String, String>,
            children_map: &BTreeMap<String, Vec<(f64, String)>>,
            facts: &[EdinetFact],
            labels: &BTreeMap<String, String>,
            rows: &mut Vec<EdinetStatementRow>,
            period_set: &mut std::collections::BTreeSet<String>,
        ) {
            if depth > 16 {
                return;
            }
            if let Some(concept) = loc_to_concept.get(node_lbl) {
                let mut values_by_period = BTreeMap::new();
                let mut numeric_by_period = BTreeMap::new();
                let mut unit = None;
                for f in facts {
                    let f_norm = f.qname.replace(':', "_");
                    if f_norm == *concept || f.qname == *concept {
                        period_set.insert(f.period.clone());
                        values_by_period
                            .entry(f.period.clone())
                            .or_insert_with(|| f.value.clone());
                        if let Some(nv) = f.numeric_value {
                            numeric_by_period.entry(f.period.clone()).or_insert(nv);
                        }
                        if unit.is_none() {
                            unit = f.unit_ref.clone();
                        }
                    }
                }
                let matched_qname = facts
                    .iter()
                    .find(|f| f.qname.replace(':', "_") == *concept || f.qname == *concept)
                    .map(|f| f.qname.clone());
                let qname_display = matched_qname.unwrap_or_else(|| {
                    if let Some((pfx, rest)) = concept.rsplit_once('_') {
                        format!("{pfx}:{rest}")
                    } else {
                        concept.clone()
                    }
                });
                let label = resolve_fact_label(concept, labels);
                rows.push(EdinetStatementRow {
                    qname: qname_display,
                    label,
                    depth,
                    order,
                    values_by_period,
                    numeric_by_period,
                    unit,
                });
            }
            if let Some(children) = children_map.get(node_lbl) {
                for (ord, child_lbl) in children {
                    walk(
                        child_lbl,
                        depth + 1,
                        *ord,
                        loc_to_concept,
                        children_map,
                        facts,
                        labels,
                        rows,
                        period_set,
                    );
                }
            }
        }

        for r in roots {
            walk(
                &r,
                0,
                0.0,
                &loc_to_concept,
                &children_map,
                facts,
                labels,
                &mut rows,
                &mut period_set,
            );
        }

        let title = role_uri
            .rsplit('/')
            .next()
            .filter(|s| !s.is_empty())
            .unwrap_or("Statement")
            .to_owned();
        if !rows.is_empty() {
            out.push(EdinetStatement {
                role_uri,
                title,
                periods: period_set.into_iter().collect(),
                rows,
            });
        }
    }
    out
}

fn attr_local<'a>(node: Node<'a, '_>, local: &str) -> Option<&'a str> {
    node.attributes()
        .find(|a| a.name() == local)
        .map(|a| a.value().trim())
        .filter(|s| !s.is_empty())
}
