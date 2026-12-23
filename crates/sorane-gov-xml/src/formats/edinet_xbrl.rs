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
    append_ix_node_text(node, continuations, 0, &mut visited, &mut raw);
    raw.split_whitespace().collect::<Vec<_>>().join(" ")
}

fn append_ix_node_text<'a>(
    node: Node<'a, '_>,
    continuations: &BTreeMap<&'a str, Node<'a, '_>>,
    depth: usize,
    visited: &mut Vec<&'a str>,
    out: &mut String,
) {
    if depth > MAX_IX_CONTINUATION_DEPTH || out.chars().count() >= MAX_IX_TEXT_CHARS {
        return;
    }
    for child in node.children() {
        if out.chars().count() >= MAX_IX_TEXT_CHARS {
            return;
        }
        if child.is_text() {
            if let Some(text) = child.text() {
                out.push_str(text);
            }
        } else if child.is_element() {
            if is_ixbrl_ns(child.tag_name().namespace()) && child.tag_name().name() == "exclude" {
                continue;
            }
            append_ix_node_text(child, continuations, depth + 1, visited, out);
        }
    }
    if let Some(next_id) = node.attribute("continuedAt").filter(|s| !s.is_empty())
        && !visited.contains(&next_id)
        && let Some(&cont_node) = continuations.get(next_id)
    {
        visited.push(next_id);
        append_ix_node_text(cont_node, continuations, depth + 1, visited, out);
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
