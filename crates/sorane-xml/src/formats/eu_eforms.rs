// SPDX-License-Identifier: MIT OR Apache-2.0

//! Reader for EU Public Procurement eForms XML
//! (UBL 2.3 ContractNotice / ContractAwardNotice / PriorInformationNotice).

use roxmltree::Node;

use crate::{
    error::GovXmlError,
    ir::{DocKind, FieldEntry, GovDocument, KeyValue, TableSection},
    xml_util::{
        DEFAULT_MAX_FIELDS, ParsedXml, PreparedXml, child_text, collect_text,
        first_descendant_text, looks_like_xml, sniff_head,
    },
};

const EFORMS_ROOT_NAMES: &[&str] = &[
    "ContractNotice",
    "ContractAwardNotice",
    "PriorInformationNotice",
];

/// Return true if bytes represent an EU eForms / UBL 2.3 public procurement notice XML.
pub fn is_eu_eforms_xml(data: &[u8]) -> bool {
    if !looks_like_xml(data) {
        return false;
    }
    let head = sniff_head(data, 4096);
    let has_eforms_root = EFORMS_ROOT_NAMES
        .iter()
        .any(|r| head.contains(&format!("<{r}")) || head.contains(&format!(":{r}")));
    if !has_eforms_root {
        return false;
    }
    head.contains("urn:oasis:names:specification:ubl:schema:xsd:")
        || head.contains("data.europa.eu/p27/eforms")
        || head.contains("EformsExtension")
}

/// Inspect an EU eForms XML document into a [`GovDocument`].
pub fn inspect(data: &[u8]) -> Result<GovDocument, GovXmlError> {
    let prepared = PreparedXml::from_bytes(data)?;
    let parsed = prepared.parse(data)?;
    inspect_parsed(&parsed)
}

/// Inspect a pre-parsed EU eForms XML document.
pub(crate) fn inspect_parsed(parsed: &ParsedXml<'_>) -> Result<GovDocument, GovXmlError> {
    let root = parsed.root();
    let root_name = root.tag_name().name();
    let stylesheet_href = parsed.stylesheet_href.map(str::to_owned);
    let signatures = parsed.signatures();

    let notice_kind = match root_name {
        "ContractNotice" => "EU eForms 入札公告 (ContractNotice)",
        "ContractAwardNotice" => "EU eForms 落札公告 (ContractAwardNotice)",
        "PriorInformationNotice" => "EU eForms 事前情報公告 (PriorInformationNotice)",
        _ => "EU eForms 公共調達公告",
    };

    let notice_id = child_text(root, "ID").map(str::to_owned);
    let issue_date = child_text(root, "IssueDate").map(str::to_owned);
    let notice_type_code = child_text(root, "NoticeTypeCode").map(str::to_owned);
    let procedure_code = child_text(root, "ProcedureCode").map(str::to_owned);
    let buyer_name = find_buyer_name(root);
    let project_title = find_project_title(root);

    let title = match project_title.as_deref().or(notice_id.as_deref()) {
        Some(t) => format!("{notice_kind} — {t}"),
        None => notice_kind.to_owned(),
    };

    let mut metadata = Vec::new();
    if let Some(id) = notice_id {
        metadata.push(KeyValue {
            label: "公告 ID (BT-701)".into(),
            value: id,
        });
    }
    if let Some(d) = issue_date {
        metadata.push(KeyValue {
            label: "発行日 (BT-05)".into(),
            value: d,
        });
    }
    if let Some(nt) = notice_type_code {
        metadata.push(KeyValue {
            label: "公告種別コード (BT-02)".into(),
            value: nt,
        });
    }
    if let Some(pc) = procedure_code {
        metadata.push(KeyValue {
            label: "調達手続 (BT-105)".into(),
            value: pc,
        });
    }
    if let Some(buyer) = buyer_name {
        metadata.push(KeyValue {
            label: "発注機関 (Buyer)".into(),
            value: buyer,
        });
    }

    let mut sections = Vec::new();
    let mut lot_rows = Vec::new();
    for lot in root
        .descendants()
        .filter(|n| n.is_element() && n.tag_name().name() == "ProcurementProjectLot")
    {
        let lot_id = child_text(lot, "ID").unwrap_or_default().to_owned();
        let lot_name = lot
            .descendants()
            .find(|n| n.is_element() && n.tag_name().name() == "Name")
            .map(collect_text)
            .unwrap_or_default();
        let cpv = lot
            .descendants()
            .find(|n| n.is_element() && n.tag_name().name() == "ItemClassificationCode")
            .map(collect_text)
            .unwrap_or_default();
        let amount_node = lot
            .descendants()
            .find(|n| n.is_element() && n.tag_name().name() == "EstimatedOverallContractAmount");
        let amount = amount_node.map(collect_text).unwrap_or_default();
        let currency = amount_node
            .and_then(|n| n.attribute("currencyID"))
            .unwrap_or_default()
            .to_owned();
        if !lot_id.is_empty() || !lot_name.is_empty() {
            lot_rows.push(vec![lot_id, lot_name, cpv, amount, currency]);
        }
    }
    if !lot_rows.is_empty() {
        sections.push(TableSection {
            title: "調達ロット一覧 (ProcurementProjectLot)".into(),
            headers: vec![
                "Lot ID".into(),
                "件名".into(),
                "CPV 分類".into(),
                "予定価格".into(),
                "通貨".into(),
            ],
            rows: lot_rows,
        });
    }

    let mut fields = Vec::new();
    collect_leaf_fields(root, "", &mut fields, DEFAULT_MAX_FIELDS);

    Ok(GovDocument {
        kind: DocKind::EuEforms,
        format_id: Some("eu-eforms".into()),
        title,
        root_element: root_name.to_owned(),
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

fn find_buyer_name(root: Node<'_, '_>) -> Option<String> {
    let contracting_party = root
        .descendants()
        .find(|n| n.is_element() && n.tag_name().name() == "ContractingParty")?;
    first_descendant_text(contracting_party, &["Name", "CompanyName"])
}

fn find_project_title(root: Node<'_, '_>) -> Option<String> {
    let project = root
        .descendants()
        .find(|n| n.is_element() && n.tag_name().name() == "ProcurementProject")?;
    first_descendant_text(project, &["Name"])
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_and_inspects_eu_eforms_contract_notice() {
        let xml = br#"<?xml version="1.0" encoding="UTF-8"?>
<ContractNotice xmlns="urn:oasis:names:specification:ubl:schema:xsd:ContractNotice-2"
                xmlns:cac="urn:oasis:names:specification:ubl:schema:xsd:CommonAggregateComponents-2"
                xmlns:cbc="urn:oasis:names:specification:ubl:schema:xsd:CommonBasicComponents-2">
  <cbc:ID>eforms-2026-0001</cbc:ID>
  <cbc:IssueDate>2026-12-01</cbc:IssueDate>
  <cbc:NoticeTypeCode>cn-standard</cbc:NoticeTypeCode>
  <cac:ContractingParty>
    <cac:Party>
      <cac:PartyName><cbc:Name>European Digital Agency</cbc:Name></cac:PartyName>
    </cac:Party>
  </cac:ContractingParty>
  <cac:ProcurementProject>
    <cbc:Name>Cloud Security Audit Platform</cbc:Name>
  </cac:ProcurementProject>
  <cac:ProcurementProjectLot>
    <cbc:ID>LOT-0001</cbc:ID>
    <cac:ProcurementProject>
      <cbc:Name>WASM XML Auditor Module</cbc:Name>
      <cac:MainCommodityClassification>
        <cbc:ItemClassificationCode>72200000</cbc:ItemClassificationCode>
      </cac:MainCommodityClassification>
      <cac:RequestedTenderTotal>
        <cbc:EstimatedOverallContractAmount currencyID="EUR">250000</cbc:EstimatedOverallContractAmount>
      </cac:RequestedTenderTotal>
    </cac:ProcurementProject>
  </cac:ProcurementProjectLot>
</ContractNotice>"#;

        assert!(is_eu_eforms_xml(xml));
        let doc = inspect(xml).expect("inspect eforms");
        assert_eq!(doc.kind, DocKind::EuEforms);
        assert!(doc.title.contains("Cloud Security Audit Platform"));
        assert_eq!(doc.sections.len(), 1);
        assert_eq!(doc.sections[0].rows[0][0], "LOT-0001");
        assert_eq!(doc.sections[0].rows[0][4], "EUR");
    }
}
