// SPDX-License-Identifier: MIT OR Apache-2.0

//! Reader for UN/CEFACT Cross Industry Invoice (CII) XML
//! (EN 16931 / XRechnung / Factur-X / ZUGFeRD 構文).

use roxmltree::Node;

use crate::{
    error::GovXmlError,
    ir::{DocKind, FieldEntry, GovDocument, KeyValue, TableSection},
    xml_util::{
        DEFAULT_MAX_FIELDS, ParsedXml, PreparedXml, child_text, collect_text,
        first_descendant_text, looks_like_xml, sniff_head,
    },
};

const CII_NS: &str = "urn:un:unece:uncefact:data:standard:CrossIndustryInvoice:100";

/// Return true if bytes represent a UN/CEFACT Cross Industry Invoice (CII) XML document.
pub fn is_uncefact_cii_xml(data: &[u8]) -> bool {
    if !looks_like_xml(data) {
        return false;
    }
    let head = sniff_head(data, 4096);
    head.contains(CII_NS)
        || (head.contains("CrossIndustryInvoice") && head.contains("ExchangedDocument"))
}

/// Inspect a UN/CEFACT CII XML document into a [`GovDocument`].
pub fn inspect(data: &[u8]) -> Result<GovDocument, GovXmlError> {
    let prepared = PreparedXml::from_bytes(data)?;
    let parsed = prepared.parse(data)?;
    inspect_parsed(&parsed)
}

/// Inspect a pre-parsed UN/CEFACT CII XML document.
pub(crate) fn inspect_parsed(parsed: &ParsedXml<'_>) -> Result<GovDocument, GovXmlError> {
    let root = parsed.root();
    let stylesheet_href = parsed.stylesheet_href.map(str::to_owned);
    let signatures = parsed.signatures();

    let exchanged_doc = root
        .children()
        .find(|n| n.is_element() && n.tag_name().name() == "ExchangedDocument");
    let doc_id = exchanged_doc
        .and_then(|n| child_text(n, "ID"))
        .map(str::to_owned);
    let type_code = exchanged_doc
        .and_then(|n| child_text(n, "TypeCode"))
        .map(str::to_owned);
    let issue_date = exchanged_doc.and_then(|n| first_descendant_text(n, &["DateTimeString"]));
    let spec_id = first_descendant_text(root, &["GuidelineSpecifiedDocumentContextParameter"])
        .or_else(|| {
            root.descendants()
                .find(|n| {
                    n.is_element()
                        && n.tag_name().name() == "GuidelineSpecifiedDocumentContextParameter"
                })
                .and_then(|n| child_text(n, "ID").map(str::to_owned))
        });

    let seller_name = root
        .descendants()
        .find(|n| n.is_element() && n.tag_name().name() == "SellerTradeParty")
        .and_then(|n| child_text(n, "Name"))
        .map(str::to_owned);
    let buyer_name = root
        .descendants()
        .find(|n| n.is_element() && n.tag_name().name() == "BuyerTradeParty")
        .and_then(|n| child_text(n, "Name"))
        .map(str::to_owned);
    let currency = root
        .descendants()
        .find(|n| n.is_element() && n.tag_name().name() == "ApplicableHeaderTradeSettlement")
        .and_then(|n| child_text(n, "InvoiceCurrencyCode"))
        .map(str::to_owned);
    let grand_total = first_descendant_text(root, &["GrandTotalAmount"]);

    let doc_kind_label = match type_code.as_deref() {
        Some("381" | "396" | "261" | "262") => "UN/CEFACT CII クレジットノート",
        _ => "UN/CEFACT CII 電子インボイス",
    };
    let title = match (doc_id.as_deref(), seller_name.as_deref()) {
        (Some(id), Some(seller)) => format!("{doc_kind_label} {id}（{seller}）"),
        (Some(id), None) => format!("{doc_kind_label} {id}"),
        (None, Some(seller)) => format!("{doc_kind_label}（{seller}）"),
        (None, None) => doc_kind_label.to_owned(),
    };

    let mut metadata = Vec::new();
    if let Some(id) = doc_id {
        metadata.push(KeyValue {
            label: "請求書番号 (BT-1)".into(),
            value: id,
        });
    }
    if let Some(tc) = type_code {
        metadata.push(KeyValue {
            label: "文書種別コード (BT-3)".into(),
            value: tc,
        });
    }
    if let Some(d) = issue_date {
        metadata.push(KeyValue {
            label: "発行日 (BT-2)".into(),
            value: d,
        });
    }
    if let Some(s) = seller_name {
        metadata.push(KeyValue {
            label: "売り手 (Seller)".into(),
            value: s,
        });
    }
    if let Some(b) = buyer_name {
        metadata.push(KeyValue {
            label: "買い手 (Buyer)".into(),
            value: b,
        });
    }
    if let Some(total) = grand_total {
        let val = match currency.as_deref() {
            Some(c) => format!("{total} {c}"),
            None => total,
        };
        metadata.push(KeyValue {
            label: "税込合計金額 (BT-112)".into(),
            value: val,
        });
    }
    if let Some(spec) = spec_id {
        metadata.push(KeyValue {
            label: "プロファイル (BT-24)".into(),
            value: spec,
        });
    }

    let mut sections = Vec::new();
    let mut line_rows = Vec::new();
    for item in root
        .descendants()
        .filter(|n| n.is_element() && n.tag_name().name() == "IncludedSupplyChainTradeLineItem")
    {
        let line_id = first_descendant_text(item, &["LineID"]).unwrap_or_default();
        let name = first_descendant_text(item, &["Name"]).unwrap_or_default();
        let qty = first_descendant_text(item, &["BilledQuantity"]).unwrap_or_default();
        let net = first_descendant_text(item, &["LineTotalAmount"]).unwrap_or_default();
        if !line_id.is_empty() || !name.is_empty() {
            line_rows.push(vec![line_id, name, qty, net]);
        }
    }
    if !line_rows.is_empty() {
        sections.push(TableSection {
            title: "明細行 (IncludedSupplyChainTradeLineItem)".into(),
            headers: vec![
                "行番号".into(),
                "品目名".into(),
                "数量".into(),
                "税抜金額".into(),
            ],
            rows: line_rows,
        });
    }

    let mut fields = Vec::new();
    collect_leaf_fields(root, "", &mut fields, DEFAULT_MAX_FIELDS);

    Ok(GovDocument {
        kind: DocKind::UncefactCii,
        format_id: Some("uncefact-cii".into()),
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_and_inspects_uncefact_cii_invoice() {
        let xml = br#"<?xml version="1.0" encoding="UTF-8"?>
<rsm:CrossIndustryInvoice xmlns:rsm="urn:un:unece:uncefact:data:standard:CrossIndustryInvoice:100"
                          xmlns:ram="urn:un:unece:uncefact:data:standard:ReusableAggregateBusinessInformationEntity:100"
                          xmlns:udt="urn:un:unece:uncefact:data:standard:UnqualifiedDataType:100">
  <rsm:ExchangedDocument>
    <ram:ID>INV-2026-042</ram:ID>
    <ram:TypeCode>380</ram:TypeCode>
    <ram:IssueDateTime><udt:DateTimeString format="102">20261215</udt:DateTimeString></ram:IssueDateTime>
  </rsm:ExchangedDocument>
  <rsm:SupplyChainTradeTransaction>
    <ram:IncludedSupplyChainTradeLineItem>
      <ram:AssociatedDocumentLineDocument><ram:LineID>1</ram:LineID></ram:AssociatedDocumentLineDocument>
      <ram:SpecifiedTradeProduct><ram:Name>XML Compliance Audit</ram:Name></ram:SpecifiedTradeProduct>
      <ram:SpecifiedLineTradeDelivery><ram:BilledQuantity unitCode="C62">1</ram:BilledQuantity></ram:SpecifiedLineTradeDelivery>
      <ram:SpecifiedLineTradeSettlement>
        <ram:SpecifiedTradeSettlementLineMonetarySummation><ram:LineTotalAmount>1000.00</ram:LineTotalAmount></ram:SpecifiedTradeSettlementLineMonetarySummation>
      </ram:SpecifiedLineTradeSettlement>
    </ram:IncludedSupplyChainTradeLineItem>
    <ram:ApplicableHeaderTradeAgreement>
      <ram:SellerTradeParty><ram:Name>Sorane GmbH</ram:Name></ram:SellerTradeParty>
      <ram:BuyerTradeParty><ram:Name>Bundesamt</ram:Name></ram:BuyerTradeParty>
    </ram:ApplicableHeaderTradeAgreement>
    <ram:ApplicableHeaderTradeSettlement>
      <ram:InvoiceCurrencyCode>EUR</ram:InvoiceCurrencyCode>
      <ram:SpecifiedTradeSettlementHeaderMonetarySummation>
        <ram:GrandTotalAmount>1190.00</ram:GrandTotalAmount>
      </ram:SpecifiedTradeSettlementHeaderMonetarySummation>
    </ram:ApplicableHeaderTradeSettlement>
  </rsm:SupplyChainTradeTransaction>
</rsm:CrossIndustryInvoice>"#;

        assert!(is_uncefact_cii_xml(xml));
        let doc = inspect(xml).expect("inspect cii");
        assert_eq!(doc.kind, DocKind::UncefactCii);
        assert!(doc.title.contains("INV-2026-042"));
        assert!(doc.title.contains("Sorane GmbH"));
        assert_eq!(doc.sections.len(), 1);
        assert_eq!(doc.sections[0].rows[0][1], "XML Compliance Audit");
    }
}
