// SPDX-License-Identifier: MIT OR Apache-2.0

//! Reader for Japan Patent Office (JPO) and WIPO ST.96 / ST.36 patent XML documents.

use crate::{
    error::GovXmlError,
    ir::{DocKind, GovDocument, KeyValue, TableSection},
    xml_util::{
        ParsedXml, PreparedXml, collect_text, first_descendant_text, looks_like_xml, sniff_head,
    },
};

/// Return true if bytes represent a JPO / WIPO ST.96 or ST.36 patent XML document.
pub fn is_jpo_xml(data: &[u8]) -> bool {
    if !looks_like_xml(data) {
        return false;
    }
    let head = sniff_head(data, 4096);
    head.contains("www.wipo.int/standards/XMLSchema/ST96")
        || head.contains("www.jpo.go.jp/standards/XMLSchema/ST96")
        || head.contains("<jp-official-gazette")
        || head.contains("RegisteredPatentPublication")
        || head.contains("UnexaminedPatentPublication")
        || (head.contains("<invention-title") && head.contains("<claims"))
}

/// Inspect a JPO / WIPO ST.96 or ST.36 XML document into a [`GovDocument`].
pub fn inspect(data: &[u8]) -> Result<GovDocument, GovXmlError> {
    let prepared = PreparedXml::from_bytes(data)?;
    let parsed = prepared.parse(data)?;
    inspect_parsed(&parsed)
}

/// Inspect a pre-parsed JPO / WIPO ST.96 or ST.36 XML document.
pub(crate) fn inspect_parsed(parsed: &ParsedXml<'_>) -> Result<GovDocument, GovXmlError> {
    let root = parsed.root();
    let signatures = parsed.signatures();

    let title = first_descendant_text(root, &["InventionTitle", "invention-title"])
        .unwrap_or_else(|| "特許・実用新案 XML 文書".into());

    let mut metadata = Vec::new();
    for (tags, label) in [
        (
            &["DocumentNumber", "doc-number", "PublicationNumber"][..],
            "公報番号",
        ),
        (
            &["ApplicationNumberText", "ApplicationNumber"][..],
            "出願番号",
        ),
        (&["FilingDate", "date"][..], "出願日"),
        (&["PublicationDate", "date-publ"][..], "発行日"),
    ] {
        if let Some(val) = first_descendant_text(root, tags) {
            metadata.push(KeyValue {
                label: label.into(),
                value: val,
            });
        }
    }

    let mut applicants = Vec::new();
    for app in root
        .descendants()
        .filter(|n| n.is_element() && matches!(n.tag_name().name(), "Applicant" | "applicant"))
    {
        let name = first_descendant_text(
            app,
            &[
                "OrganizationStandardName",
                "PersonFullName",
                "name",
                "last-name",
            ],
        )
        .unwrap_or_else(|| collect_text(app));
        if !name.is_empty() && !applicants.contains(&name) {
            applicants.push(name);
        }
        if applicants.len() >= 10 {
            break;
        }
    }
    if !applicants.is_empty() {
        metadata.push(KeyValue {
            label: "出願人".into(),
            value: applicants.join(" / "),
        });
    }

    let mut claim_rows = Vec::new();
    for (idx, claim) in root
        .descendants()
        .filter(|n| n.is_element() && matches!(n.tag_name().name(), "Claim" | "claim"))
        .take(20)
        .enumerate()
    {
        let num = claim
            .attribute("num")
            .map(str::to_owned)
            .unwrap_or_else(|| (idx + 1).to_string());
        let body = collect_text(claim);
        if !body.is_empty() {
            claim_rows.push(vec![num, body]);
        }
    }

    let mut sections = Vec::new();
    if !claim_rows.is_empty() {
        sections.push(TableSection {
            title: "特許請求の範囲 (抜粋)".into(),
            headers: vec!["請求項".into(), "内容".into()],
            rows: claim_rows,
        });
    }

    Ok(GovDocument {
        kind: DocKind::JpoPatent,
        format_id: Some("jpo-patent".into()),
        title,
        root_element: root.tag_name().name().to_owned(),
        namespace: root.default_namespace().map(str::to_owned),
        stylesheet_href: None,
        metadata,
        sections,
        fields: Vec::new(),
        signatures,
        package_entries: Vec::new(),
        preview_svg: None,
        diagnostics: Vec::new(),
    })
}
