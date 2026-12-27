// SPDX-License-Identifier: MIT OR Apache-2.0

//! Reader for National Diet Library DC-NDL (RDF/XML) metadata
//! (国立国会図書館ダブリンコアメタデータ記述 DC-NDL ver. 2.0 / 3.0).

use roxmltree::Node;

use crate::{
    error::GovXmlError,
    ir::{DocKind, FieldEntry, GovDocument, KeyValue, TableSection},
    xml_util::{
        DEFAULT_MAX_FIELDS, ParsedXml, PreparedXml, collect_text, first_descendant_text,
        looks_like_xml, sniff_head,
    },
};

const DCNDL_NS: &str = "http://ndl.go.jp/dcndl/terms/";

/// Return true if bytes represent a National Diet Library DC-NDL RDF/XML document.
pub fn is_ndl_dcndl_xml(data: &[u8]) -> bool {
    if !looks_like_xml(data) {
        return false;
    }
    let head = sniff_head(data, 4096);
    head.contains(DCNDL_NS)
        || head.contains("dcndl:BibResource")
        || head.contains("dcndl:BibAdminResource")
}

/// Inspect a DC-NDL RDF/XML document into a [`GovDocument`].
pub fn inspect(data: &[u8]) -> Result<GovDocument, GovXmlError> {
    let prepared = PreparedXml::from_bytes(data)?;
    let parsed = prepared.parse(data)?;
    inspect_parsed(&parsed)
}

/// Inspect a pre-parsed DC-NDL RDF/XML document.
pub(crate) fn inspect_parsed(parsed: &ParsedXml<'_>) -> Result<GovDocument, GovXmlError> {
    let root = parsed.root();
    let stylesheet_href = parsed.stylesheet_href.map(str::to_owned);
    let signatures = parsed.signatures();

    let bib_title =
        first_descendant_text(root, &["title"]).or_else(|| first_descendant_text(root, &["value"]));
    let creator = first_descendant_text(root, &["creator"]);
    let publisher = first_descendant_text(root, &["publisher", "name"]);
    let issued = first_descendant_text(root, &["issued", "date"]);
    let bib_type = first_descendant_text(root, &["materialType"]);
    let call_number = first_descendant_text(root, &["callNumber"]);
    let bib_count = root
        .descendants()
        .filter(|n| n.is_element() && n.tag_name().name() == "BibResource")
        .count();

    let title = match bib_title.as_deref() {
        Some(t) => format!("国立国会図書館 DC-NDL メタデータ — {t}"),
        None => "国立国会図書館 DC-NDL (RDF/XML) メタデータ".to_owned(),
    };

    let mut metadata = Vec::new();
    if let Some(t) = bib_title {
        metadata.push(KeyValue {
            label: "タイトル".into(),
            value: t,
        });
    }
    if let Some(c) = creator {
        metadata.push(KeyValue {
            label: "著者・作成者".into(),
            value: c,
        });
    }
    if let Some(p) = publisher {
        metadata.push(KeyValue {
            label: "出版者".into(),
            value: p,
        });
    }
    if let Some(i) = issued {
        metadata.push(KeyValue {
            label: "出版年・発行日".into(),
            value: i,
        });
    }
    if let Some(bt) = bib_type {
        metadata.push(KeyValue {
            label: "資料種別".into(),
            value: bt,
        });
    }
    if let Some(cn) = call_number {
        metadata.push(KeyValue {
            label: "請求記号".into(),
            value: cn,
        });
    }
    metadata.push(KeyValue {
        label: "書誌リソース数".into(),
        value: bib_count.to_string(),
    });

    let mut sections = Vec::new();
    let mut rows = Vec::new();
    for bib in root
        .descendants()
        .filter(|n| n.is_element() && n.tag_name().name() == "BibResource")
    {
        let about = bib
            .attributes()
            .find(|a| a.name() == "about")
            .map(|a| a.value().to_owned())
            .unwrap_or_default();
        let t = first_descendant_text(bib, &["title"]).unwrap_or_default();
        let c = first_descendant_text(bib, &["creator"]).unwrap_or_default();
        let i = first_descendant_text(bib, &["issued"]).unwrap_or_default();
        if !t.is_empty() || !about.is_empty() {
            rows.push(vec![t, c, i, about]);
        }
    }
    if !rows.is_empty() {
        sections.push(TableSection {
            title: "書誌リソース一覧 (dcndl:BibResource)".into(),
            headers: vec![
                "タイトル".into(),
                "著者・作成者".into(),
                "出版年".into(),
                "リソース URI".into(),
            ],
            rows,
        });
    }

    let mut fields = Vec::new();
    collect_leaf_fields(root, "", &mut fields, DEFAULT_MAX_FIELDS);

    Ok(GovDocument {
        kind: DocKind::NdlDcndl,
        format_id: Some("ndl-dcndl".into()),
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
            } else if let Some(res) = child.attributes().find(|a| a.name() == "resource") {
                fields.push(FieldEntry::new(path, res.value()));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_and_inspects_ndl_dcndl_rdf() {
        let xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<rdf:RDF xmlns:rdf="http://www.w3.org/1999/02/22-rdf-syntax-ns#"
         xmlns:dc="http://purl.org/dc/elements/1.1/"
         xmlns:dcterms="http://purl.org/dc/terms/"
         xmlns:dcndl="http://ndl.go.jp/dcndl/terms/"
         xmlns:foaf="http://xmlns.com/foaf/0.1/">
  <dcndl:BibAdminResource rdf:about="https://ndlsearch.ndl.go.jp/books/R100000002-I000012345">
    <dcndl:catalogingStatus>C7</dcndl:catalogingStatus>
  </dcndl:BibAdminResource>
  <dcndl:BibResource rdf:about="https://ndlsearch.ndl.go.jp/books/R100000002-I000012345#material">
    <dcterms:title>行政文書XML標準化ガイド</dcterms:title>
    <dc:creator>国立国会図書館 編</dc:creator>
    <dcterms:issued>2026</dcterms:issued>
    <dcndl:callNumber>UL41-M10</dcndl:callNumber>
  </dcndl:BibResource>
</rdf:RDF>"#
            .as_bytes();

        assert!(is_ndl_dcndl_xml(xml));
        let doc = inspect(xml).expect("inspect dcndl");
        assert_eq!(doc.kind, DocKind::NdlDcndl);
        assert!(doc.title.contains("行政文書XML標準化ガイド"));
        assert_eq!(doc.sections.len(), 1);
        assert_eq!(doc.sections[0].rows[0][0], "行政文書XML標準化ガイド");
    }
}
