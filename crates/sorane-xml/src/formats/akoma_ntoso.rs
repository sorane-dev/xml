// SPDX-License-Identifier: MIT OR Apache-2.0

//! Reader for OASIS Akoma Ntoso (LegalDocML) XML
//! (法令・議会・判例文書 国際標準 XML / AKN 3.0 / 2.0).

use roxmltree::Node;

use crate::{
    error::GovXmlError,
    ir::{DocKind, FieldEntry, GovDocument, KeyValue, TableSection},
    xml_util::{
        DEFAULT_MAX_FIELDS, ParsedXml, PreparedXml, collect_text, first_descendant_text,
        looks_like_xml, sniff_head,
    },
};

/// Return true if bytes represent an OASIS Akoma Ntoso (LegalDocML) or LegalRuleML XML document.
pub fn is_akoma_ntoso_xml(data: &[u8]) -> bool {
    if !looks_like_xml(data) {
        return false;
    }
    let head = sniff_head(data, 4096);
    head.contains("<akomaNtoso")
        || head.contains("docs.oasis-open.org/legaldocml/ns/akn/")
        || head.contains("<LegalRuleML")
        || head.contains(":LegalRuleML")
        || head.contains("docs.oasis-open.org/legalruleml/ns/")
}

/// Inspect an Akoma Ntoso or LegalRuleML XML document into a [`GovDocument`].
pub fn inspect(data: &[u8]) -> Result<GovDocument, GovXmlError> {
    let prepared = PreparedXml::from_bytes(data)?;
    let parsed = prepared.parse(data)?;
    inspect_parsed(&parsed)
}

/// Inspect a pre-parsed Akoma Ntoso or LegalRuleML XML document.
pub(crate) fn inspect_parsed(parsed: &ParsedXml<'_>) -> Result<GovDocument, GovXmlError> {
    let root = parsed.root();
    let stylesheet_href = parsed.stylesheet_href.map(str::to_owned);
    let signatures = parsed.signatures();

    if root.tag_name().name() == "LegalRuleML"
        || root
            .tag_name()
            .namespace()
            .is_some_and(|ns| ns.contains("legalruleml"))
    {
        return Ok(inspect_legalruleml(root, stylesheet_href, signatures));
    }

    let doc_elem = root
        .children()
        .find(|n| n.is_element() && n.tag_name().name() != "Signature");
    let doc_type = doc_elem.map(|n| n.tag_name().name()).unwrap_or("act");

    let doc_title = first_descendant_text(root, &["docTitle", "shortTitle"]).or_else(|| {
        root.descendants()
            .find(|n| n.is_element() && n.tag_name().name() == "FRBRalias")
            .and_then(|n| n.attribute("value").map(str::to_owned))
    });
    let doc_num = first_descendant_text(root, &["docNumber"]);
    let doc_date = root
        .descendants()
        .find(|n| n.is_element() && n.tag_name().name() == "FRBRdate")
        .and_then(|n| n.attribute("date").map(str::to_owned));
    let country = root
        .descendants()
        .find(|n| n.is_element() && n.tag_name().name() == "FRBRcountry")
        .and_then(|n| n.attribute("value").map(str::to_owned));
    let work_uri = root
        .descendants()
        .find(|n| n.is_element() && n.tag_name().name() == "FRBRWork")
        .and_then(|w| {
            w.children()
                .find(|c| c.is_element() && c.tag_name().name() == "FRBRthis")
                .and_then(|t| t.attribute("value").map(str::to_owned))
        });

    let type_label = match doc_type {
        "act" => "法令 (Act)",
        "bill" => "法案 (Bill)",
        "debate" | "debateReport" => "議事録 (Debate)",
        "judgment" => "判例 (Judgment)",
        "doc" => "公文書 (Doc)",
        other => other,
    };

    let title = match doc_title.as_deref() {
        Some(t) => format!("Akoma Ntoso {type_label} — {t}"),
        None => format!("Akoma Ntoso {type_label}"),
    };

    let mut metadata = Vec::new();
    metadata.push(KeyValue {
        label: "文書種別".into(),
        value: type_label.into(),
    });
    if let Some(n) = doc_num {
        metadata.push(KeyValue {
            label: "文書番号".into(),
            value: n,
        });
    }
    if let Some(d) = doc_date {
        metadata.push(KeyValue {
            label: "制定・公表日".into(),
            value: d,
        });
    }
    if let Some(c) = country {
        metadata.push(KeyValue {
            label: "国・管轄".into(),
            value: c,
        });
    }
    if let Some(u) = work_uri {
        metadata.push(KeyValue {
            label: "FRBR Work URI".into(),
            value: u,
        });
    }

    let mut sections = Vec::new();
    let mut article_rows = Vec::new();
    for art in root
        .descendants()
        .filter(|n| n.is_element() && n.tag_name().name() == "article")
    {
        let e_id = art.attribute("eId").unwrap_or_default().to_owned();
        let num = art
            .children()
            .find(|c| c.is_element() && c.tag_name().name() == "num")
            .map(collect_text)
            .unwrap_or_default();
        let heading = art
            .children()
            .find(|c| c.is_element() && c.tag_name().name() == "heading")
            .map(collect_text)
            .unwrap_or_default();
        if !num.is_empty() || !heading.is_empty() || !e_id.is_empty() {
            article_rows.push(vec![e_id, num, heading]);
        }
    }
    if !article_rows.is_empty() {
        sections.push(TableSection {
            title: "条文一覧 (article)".into(),
            headers: vec!["eId".into(), "条番号".into(), "見出し".into()],
            rows: article_rows,
        });
    }

    let mut fields = Vec::new();
    collect_leaf_fields(root, "", &mut fields, DEFAULT_MAX_FIELDS);

    Ok(GovDocument {
        kind: DocKind::AkomaNtoso,
        format_id: Some("akoma-ntoso".into()),
        title,
        root_element: root.tag_name().name().to_owned(),
        namespace: root.tag_name().namespace().map(str::to_owned),
        stylesheet_href,
        metadata,
        sections,
        fields,
        package_entries: Vec::new(),
        signatures,
        preview_svg: None,
        diagnostics: Vec::new(),
    })
}

fn collect_leaf_fields(
    node: Node<'_, '_>,
    prefix: &str,
    fields: &mut Vec<FieldEntry>,
    max_fields: usize,
) {
    if fields.len() >= max_fields {
        return;
    }
    for child in node.children().filter(|n| n.is_element()) {
        if fields.len() >= max_fields {
            break;
        }
        let name = child.tag_name().name();
        if name == "Signature" {
            continue;
        }
        let path = if prefix.is_empty() {
            name.to_owned()
        } else {
            format!("{prefix}/{name}")
        };
        let has_elem_children = child.children().any(|c| c.is_element());
        if has_elem_children {
            collect_leaf_fields(child, &path, fields, max_fields);
        } else {
            let val = collect_text(child);
            if !val.is_empty() {
                fields.push(FieldEntry::new(path, val));
            }
        }
    }
}

fn inspect_legalruleml(
    root: Node<'_, '_>,
    stylesheet_href: Option<String>,
    signatures: Vec<crate::ir::SignatureSummary>,
) -> GovDocument {
    let mut metadata = vec![KeyValue {
        label: "文書種別".into(),
        value: "OASIS LegalRuleML 法令論理ルール XML".into(),
    }];
    let source_count = root
        .descendants()
        .filter(|n| n.is_element() && n.tag_name().name() == "LegalSource")
        .count();
    let stmt_count = root
        .descendants()
        .filter(|n| {
            n.is_element()
                && matches!(
                    n.tag_name().name(),
                    "PrescriptiveStatement"
                        | "ConstitutiveStatement"
                        | "PenaltyStatement"
                        | "ReparationStatement"
                )
        })
        .count();
    if source_count > 0 {
        metadata.push(KeyValue {
            label: "参照法源数 (LegalSource)".into(),
            value: source_count.to_string(),
        });
    }
    if stmt_count > 0 {
        metadata.push(KeyValue {
            label: "規範文数 (Statements)".into(),
            value: stmt_count.to_string(),
        });
    }

    let mut sections = Vec::new();
    let mut src_rows = Vec::new();
    for src in root
        .descendants()
        .filter(|n| n.is_element() && n.tag_name().name() == "LegalSource")
        .take(200)
    {
        let key = src.attribute("key").unwrap_or("-").to_owned();
        let same_as = src.attribute("sameAs").unwrap_or("-").to_owned();
        src_rows.push(vec![key, same_as]);
    }
    if !src_rows.is_empty() {
        sections.push(TableSection {
            title: "参照法源一覧 (LegalSources)".into(),
            headers: vec!["キー (key)".into(), "参照 URI (sameAs)".into()],
            rows: src_rows,
        });
    }

    let mut rule_rows = Vec::new();
    for stmt in root
        .descendants()
        .filter(|n| {
            n.is_element()
                && matches!(
                    n.tag_name().name(),
                    "PrescriptiveStatement"
                        | "ConstitutiveStatement"
                        | "PenaltyStatement"
                        | "ReparationStatement"
                )
        })
        .take(200)
    {
        let kind = stmt.tag_name().name().to_owned();
        let key = stmt.attribute("key").unwrap_or("-").to_owned();
        let rel = first_descendant_text(stmt, &["Rel", "Atom"]).unwrap_or_else(|| "-".into());
        rule_rows.push(vec![kind, key, rel]);
    }
    if !rule_rows.is_empty() {
        sections.push(TableSection {
            title: "法令ルール規範文一覧 (Statements)".into(),
            headers: vec!["種別".into(), "キー (key)".into(), "述語・内容".into()],
            rows: rule_rows,
        });
    }

    let mut fields = Vec::new();
    collect_leaf_fields(root, "", &mut fields, DEFAULT_MAX_FIELDS);

    GovDocument {
        kind: DocKind::AkomaNtoso,
        format_id: Some("akoma-ntoso".into()),
        title: "OASIS LegalRuleML 法令論理ルール XML".into(),
        root_element: root.tag_name().name().to_owned(),
        namespace: root.tag_name().namespace().map(str::to_owned),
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_and_inspects_akoma_ntoso_act() {
        let xml = br##"<?xml version="1.0" encoding="UTF-8"?>
<akomaNtoso xmlns="http://docs.oasis-open.org/legaldocml/ns/akn/3.0">
  <act name="act">
    <meta>
      <identification source="#source">
        <FRBRWork>
          <FRBRthis value="/akn/eu/act/2026/100/!main"/>
          <FRBRdate date="2026-06-01" name="Generation"/>
          <FRBRcountry value="eu"/>
        </FRBRWork>
      </identification>
    </meta>
    <preface>
      <p><docTitle>Digital Public Infrastructure Regulation</docTitle></p>
      <p><docNumber>2026/100</docNumber></p>
    </preface>
    <body>
      <article eId="art_1">
        <num>Article 1</num>
        <heading>Subject matter and scope</heading>
        <paragraph eId="art_1__para_1"><content><p>This Regulation lays down rules for XML interoperability.</p></content></paragraph>
      </article>
    </body>
  </act>
</akomaNtoso>"##;

        assert!(is_akoma_ntoso_xml(xml));
        let doc = inspect(xml).expect("inspect akoma ntoso");
        assert_eq!(doc.kind, DocKind::AkomaNtoso);
        assert!(
            doc.title
                .contains("Digital Public Infrastructure Regulation")
        );
        assert_eq!(doc.sections.len(), 1);
        assert_eq!(doc.sections[0].rows[0][1], "Article 1");
    }
}
