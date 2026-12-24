// SPDX-License-Identifier: MIT OR Apache-2.0

//! Reader for e-Gov standard Japanese law XML (`<Law>` and `<LawFullText><Law>`).

use roxmltree::Node;

use crate::{
    error::GovXmlError,
    ir::{DocKind, FieldEntry, GovDocument, KeyValue, TableSection},
    xml_util::{
        DEFAULT_MAX_FIELDS, ParsedXml, PreparedXml, child_by_local, child_text, collect_text,
        first_descendant_text, looks_like_xml, sniff_head, truncate_chars,
    },
};

const MAX_BODY_CHARS: usize = 240;

fn contains_tag_at_boundary(haystack: &str, tag: &str) -> bool {
    let mut start = 0;
    while let Some(rel) = haystack[start..].find(tag) {
        let end = start + rel + tag.len();
        if matches!(
            haystack.as_bytes().get(end),
            Some(b' ' | b'\t' | b'\r' | b'\n' | b'>' | b'/')
        ) {
            return true;
        }
        start = end;
    }
    false
}

/// Return true if bytes look like an e-Gov standard Japanese law XML document.
pub fn is_egov_law_xml(data: &[u8]) -> bool {
    if !looks_like_xml(data) {
        return false;
    }
    let head = sniff_head(data, 4096);
    contains_tag_at_boundary(&head, "<Law")
        && (head.contains("<LawBody") || head.contains("<LawNum") || head.contains("LawType="))
}

/// Inspect an e-Gov standard Japanese law XML document into a [`GovDocument`].
pub fn inspect(data: &[u8]) -> Result<GovDocument, GovXmlError> {
    let prepared = PreparedXml::from_bytes(data)?;
    let parsed = prepared.parse(data)?;
    inspect_parsed(&parsed)
}

/// Inspect a pre-parsed e-Gov standard Japanese law XML document.
pub(crate) fn inspect_parsed(parsed: &ParsedXml<'_>) -> Result<GovDocument, GovXmlError> {
    let root = parsed.root();
    let stylesheet_href = parsed.stylesheet_href.map(str::to_owned);
    let signatures = parsed.signatures();

    let law_node = if root.tag_name().name() == "Law" {
        root
    } else {
        root.descendants()
            .find(|n| n.is_element() && n.tag_name().name() == "Law")
            .unwrap_or(root)
    };

    let law_body = child_by_local(law_node, "LawBody");
    let title = law_body
        .and_then(|b| child_text(b, "LawTitle"))
        .map(str::to_owned)
        .or_else(|| first_descendant_text(law_node, &["LawTitle"]))
        .unwrap_or_else(|| "e-Gov 法令文書".into());

    let mut metadata = Vec::new();
    if let Some(law_num) = child_text(law_node, "LawNum")
        .map(str::to_owned)
        .or_else(|| first_descendant_text(law_node, &["LawNum"]))
    {
        metadata.push(KeyValue {
            label: "法令番号".into(),
            value: law_num,
        });
    }
    if let Some(law_type) = law_node.attribute("LawType") {
        let label = match law_type {
            "Constitution" => "憲法",
            "Act" => "法律",
            "CabinetOrder" => "政令",
            "ImperialOrder" => "勅令",
            "MinisterialOrdinance" => "府省令",
            "Rule" => "規則",
            "Misc" => "その他",
            other => other,
        };
        metadata.push(KeyValue {
            label: "法令種別".into(),
            value: label.to_owned(),
        });
    }
    if let Some(promulgate) = format_promulgate_date(law_node) {
        metadata.push(KeyValue {
            label: "公布日".into(),
            value: promulgate,
        });
    }

    let mut fields = Vec::new();
    if let Some(body) = law_body {
        for (tag, label) in [("EnactStatement", "制定文"), ("Preamble", "前文")] {
            for el in body
                .children()
                .filter(|n| n.is_element() && n.tag_name().name() == tag)
            {
                let text = normalize_whitespace(&collect_text(el));
                if !text.is_empty() {
                    fields.push(FieldEntry::new(
                        label,
                        truncate_chars(&text, MAX_BODY_CHARS),
                    ));
                }
            }
        }
    }

    let mut sections = Vec::new();
    if let Some(body) = law_body {
        if let Some(main) = child_by_local(body, "MainProvision") {
            let rows = extract_provision_rows(main);
            if !rows.is_empty() {
                sections.push(TableSection {
                    title: "本則".into(),
                    headers: vec!["条".into(), "見出し".into(), "本文".into()],
                    rows,
                });
            }
        }

        let mut suppl_rows = Vec::new();
        for suppl in body
            .children()
            .filter(|n| n.is_element() && n.tag_name().name() == "SupplProvision")
        {
            if suppl_rows.len() >= DEFAULT_MAX_FIELDS {
                break;
            }
            let remaining = DEFAULT_MAX_FIELDS - suppl_rows.len();
            let mut rows = extract_provision_rows(suppl);
            rows.truncate(remaining);
            suppl_rows.extend(rows);
        }
        if !suppl_rows.is_empty() {
            sections.push(TableSection {
                title: "附則".into(),
                headers: vec!["条".into(), "見出し".into(), "本文".into()],
                rows: suppl_rows,
            });
        }
    }

    Ok(GovDocument {
        kind: DocKind::EgovLaw,
        format_id: Some("egov-law".into()),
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
    })
}

fn format_promulgate_date(law_node: Node<'_, '_>) -> Option<String> {
    let era = law_node.attribute("Era").map(|e| match e {
        "Meiji" => "明治",
        "Taisho" => "大正",
        "Showa" => "昭和",
        "Heisei" => "平成",
        "Reiwa" => "令和",
        other => other,
    });
    let year = law_node.attribute("Year").filter(|s| !s.is_empty());
    let month = law_node
        .attribute("PromulgateMonth")
        .filter(|s| !s.is_empty());
    let day = law_node
        .attribute("PromulgateDay")
        .filter(|s| !s.is_empty());

    let mut out = String::new();
    if let Some(e) = era {
        out.push_str(e);
    }
    if let Some(y) = year {
        if y == "1" && era.is_some() {
            out.push_str("元年");
        } else {
            out.push_str(y);
            out.push('年');
        }
    }
    if let Some(m) = month {
        out.push_str(m);
        out.push('月');
    }
    if let Some(d) = day {
        out.push_str(d);
        out.push('日');
    }
    if out.is_empty() { None } else { Some(out) }
}

fn extract_provision_rows(container: Node<'_, '_>) -> Vec<Vec<String>> {
    let mut rows = Vec::new();
    for article in container
        .descendants()
        .filter(|n| n.is_element() && n.tag_name().name() == "Article")
    {
        if rows.len() >= DEFAULT_MAX_FIELDS {
            break;
        }
        let num = child_text(article, "ArticleTitle")
            .or_else(|| article.attribute("Num"))
            .unwrap_or("-");
        let caption = child_text(article, "ArticleCaption").unwrap_or("-");
        let body = collect_article_body(article);
        rows.push(vec![
            num.to_owned(),
            caption.to_owned(),
            if body.is_empty() {
                "-".into()
            } else {
                truncate_chars(&body, MAX_BODY_CHARS)
            },
        ]);
    }

    if !rows.is_empty() {
        return rows;
    }

    // Fallback for provisions containing direct Paragraph nodes without Article wrappers.
    for para in container
        .children()
        .filter(|n| n.is_element() && n.tag_name().name() == "Paragraph")
    {
        if rows.len() >= DEFAULT_MAX_FIELDS {
            break;
        }
        let num = child_text(para, "ParagraphNum")
            .or_else(|| para.attribute("Num"))
            .unwrap_or("-");
        let body = collect_paragraph_body(para);
        rows.push(vec![
            num.to_owned(),
            "-".into(),
            if body.is_empty() {
                "-".into()
            } else {
                truncate_chars(&body, MAX_BODY_CHARS)
            },
        ]);
    }
    rows
}

fn collect_article_body(article: Node<'_, '_>) -> String {
    let mut parts = Vec::new();
    for para in article
        .children()
        .filter(|n| n.is_element() && n.tag_name().name() == "Paragraph")
    {
        let text = collect_paragraph_body(para);
        if !text.is_empty() {
            parts.push(text);
        }
    }
    parts.join(" ")
}

fn collect_paragraph_body(para: Node<'_, '_>) -> String {
    let mut parts = Vec::new();
    if let Some(sent) = child_by_local(para, "ParagraphSentence") {
        let t = normalize_whitespace(&collect_text(sent));
        if !t.is_empty() {
            parts.push(t);
        }
    }
    for item in para
        .children()
        .filter(|n| n.is_element() && n.tag_name().name() == "Item")
    {
        let t = normalize_whitespace(&collect_text(item));
        if !t.is_empty() {
            parts.push(t);
        }
    }
    parts.join(" ")
}

fn normalize_whitespace(s: &str) -> String {
    s.split_whitespace().collect::<Vec<_>>().join(" ")
}
