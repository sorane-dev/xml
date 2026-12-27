// SPDX-License-Identifier: MIT OR Apache-2.0

//! Reader for OECD International Tax Information Exchange XML
//! (CRS_OECD / CBC_OECD / GIR_OECD / DPI_OECD — 共通報告基準・国別報告書・グローバルミニマム課税).

use roxmltree::Node;

use crate::{
    error::GovXmlError,
    ir::{DocKind, FieldEntry, GovDocument, KeyValue, TableSection},
    xml_util::{
        DEFAULT_MAX_FIELDS, ParsedXml, PreparedXml, child_text, collect_text,
        first_descendant_text, looks_like_xml, sniff_head,
    },
};

/// Return true if bytes represent an OECD CRS, CbCR, GIR (Pillar Two), or DPI XML document.
pub fn is_oecd_tax_xml(data: &[u8]) -> bool {
    if !looks_like_xml(data) {
        return false;
    }
    let head = sniff_head(data, 4096);
    head.contains("urn:oecd:ties:")
        || head.contains("CRS_OECD")
        || head.contains("CBC_OECD")
        || head.contains("GIR_OECD")
        || head.contains("DPI_OECD")
}

/// Inspect an OECD international tax XML document into a [`GovDocument`].
pub fn inspect(data: &[u8]) -> Result<GovDocument, GovXmlError> {
    let prepared = PreparedXml::from_bytes(data)?;
    let parsed = prepared.parse(data)?;
    inspect_parsed(&parsed)
}

/// Inspect a pre-parsed OECD international tax XML document.
pub(crate) fn inspect_parsed(parsed: &ParsedXml<'_>) -> Result<GovDocument, GovXmlError> {
    let root = parsed.root();
    let root_name = root.tag_name().name();
    let namespace = root.tag_name().namespace().map(str::to_owned);
    let stylesheet_href = parsed.stylesheet_href.map(str::to_owned);
    let signatures = parsed.signatures();

    let schema_label = match root_name {
        "CRS_OECD" => "OECD CRS (共通報告基準) 報告 XML",
        "CBC_OECD" => "OECD CbCR (国別報告書) XML",
        "GIR_OECD" => "OECD Pillar Two (GloBE 情報申告) XML",
        "DPI_OECD" => "OECD DPI (デジタルプラットフォーム報告) XML",
        _ => "OECD 国際税務情報交換 XML",
    };

    let version = root.attribute("version").map(str::to_owned);
    let sending_company_in = first_descendant_text(root, &["SendingCompanyIN", "SendingEntityIN"]);
    let transmitting_country = first_descendant_text(root, &["TransmittingCountry"]);
    let receiving_country = first_descendant_text(root, &["ReceivingCountry"]);
    let message_type = first_descendant_text(root, &["MessageType"]);
    let message_ref_id = first_descendant_text(root, &["MessageRefId"]);
    let message_type_indic = first_descendant_text(root, &["MessageTypeIndic"]);
    let reporting_period = first_descendant_text(root, &["ReportingPeriod"]);

    let title = match (reporting_period.as_deref(), message_ref_id.as_deref()) {
        (Some(period), Some(id)) => format!("{schema_label}（{period} / {id}）"),
        (Some(period), None) => format!("{schema_label}（{period}）"),
        (None, Some(id)) => format!("{schema_label}（{id}）"),
        (None, None) => schema_label.to_owned(),
    };

    let mut metadata = Vec::new();
    if let Some(v) = version {
        metadata.push(KeyValue {
            label: "スキーマバージョン".into(),
            value: v,
        });
    }
    if let Some(sc) = sending_company_in {
        metadata.push(KeyValue {
            label: "送信者識別番号".into(),
            value: sc,
        });
    }
    if let Some(tc) = transmitting_country {
        metadata.push(KeyValue {
            label: "送信国".into(),
            value: tc,
        });
    }
    if let Some(rc) = receiving_country {
        metadata.push(KeyValue {
            label: "受信国".into(),
            value: rc,
        });
    }
    if let Some(mt) = message_type {
        metadata.push(KeyValue {
            label: "メッセージ種別".into(),
            value: mt,
        });
    }
    if let Some(mti) = message_type_indic {
        metadata.push(KeyValue {
            label: "メッセージ区分".into(),
            value: mti,
        });
    }
    if let Some(rp) = reporting_period {
        metadata.push(KeyValue {
            label: "報告対象期間".into(),
            value: rp,
        });
    }
    if let Some(mrid) = message_ref_id {
        metadata.push(KeyValue {
            label: "MessageRefId".into(),
            value: mrid,
        });
    }

    let mut sections = Vec::new();
    collect_crs_accounts_table(root, &mut sections);
    collect_cbc_reports_table(root, &mut sections);

    let mut fields = Vec::new();
    collect_leaf_fields(root, "", &mut fields, DEFAULT_MAX_FIELDS);

    Ok(GovDocument {
        kind: DocKind::OecdTaxExchange,
        format_id: Some("oecd-tax-exchange".into()),
        title,
        root_element: root_name.to_owned(),
        namespace,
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

fn collect_crs_accounts_table(root: Node<'_, '_>, sections: &mut Vec<TableSection>) {
    let mut rows = Vec::new();
    for acct in root
        .descendants()
        .filter(|n| n.is_element() && n.tag_name().name() == "AccountReport")
    {
        let acct_num = acct
            .descendants()
            .find(|n| n.is_element() && n.tag_name().name() == "AccountNumber")
            .map(collect_text)
            .unwrap_or_default();
        let res_country = acct
            .descendants()
            .find(|n| n.is_element() && n.tag_name().name() == "ResCountryCode")
            .map(collect_text)
            .unwrap_or_default();
        let balance_node = acct
            .descendants()
            .find(|n| n.is_element() && n.tag_name().name() == "AccountBalance");
        let balance = balance_node.map(collect_text).unwrap_or_default();
        let currency = balance_node
            .and_then(|n| n.attribute("currCode"))
            .unwrap_or_default()
            .to_owned();
        let doc_ref = acct
            .descendants()
            .find(|n| n.is_element() && n.tag_name().name() == "DocRefId")
            .map(collect_text)
            .unwrap_or_default();

        if !acct_num.is_empty() || !balance.is_empty() || !doc_ref.is_empty() {
            rows.push(vec![acct_num, res_country, balance, currency, doc_ref]);
        }
    }
    if !rows.is_empty() {
        sections.push(TableSection {
            title: "CRS 口座報告一覧 (AccountReport)".into(),
            headers: vec![
                "口座番号".into(),
                "居住地国".into(),
                "口座残高".into(),
                "通貨".into(),
                "DocRefId".into(),
            ],
            rows,
        });
    }
}

fn collect_cbc_reports_table(root: Node<'_, '_>, sections: &mut Vec<TableSection>) {
    let mut rows = Vec::new();
    for rep in root
        .descendants()
        .filter(|n| n.is_element() && n.tag_name().name() == "CbcReports")
    {
        let res_country = child_text(rep, "ResCountryCode")
            .unwrap_or_default()
            .to_owned();
        let summary = rep
            .children()
            .find(|n| n.is_element() && n.tag_name().name() == "Summary");
        let revenues = summary
            .and_then(|s| {
                s.descendants()
                    .find(|n| n.is_element() && n.tag_name().name() == "Total")
            })
            .map(collect_text)
            .unwrap_or_default();
        let profit = summary
            .and_then(|s| child_text(s, "ProfitOrLoss"))
            .unwrap_or_default()
            .to_owned();
        let tax_paid = summary
            .and_then(|s| child_text(s, "TaxPaid"))
            .unwrap_or_default()
            .to_owned();
        let employees = summary
            .and_then(|s| child_text(s, "NbEmployees"))
            .unwrap_or_default()
            .to_owned();

        if !res_country.is_empty() || !revenues.is_empty() || !profit.is_empty() {
            rows.push(vec![res_country, revenues, profit, tax_paid, employees]);
        }
    }
    if !rows.is_empty() {
        sections.push(TableSection {
            title: "CbCR 国別サマリ (CbcReports)".into(),
            headers: vec![
                "税務管轄国".into(),
                "総収入金額".into(),
                "税引前利益".into(),
                "納付税額".into(),
                "従業員数".into(),
            ],
            rows,
        });
    }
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
    fn detects_and_inspects_crs_oecd_xml() {
        let xml = br#"<?xml version="1.0" encoding="UTF-8"?>
<crs:CRS_OECD xmlns:crs="urn:oecd:ties:crs:v3" xmlns:cfc="urn:oecd:ties:commontypesfatcacrs:v2" xmlns:stf="urn:oecd:ties:crsstf:v5" version="3.0">
  <crs:MessageSpec>
    <crs:SendingCompanyIN>1234567890123</crs:SendingCompanyIN>
    <crs:TransmittingCountry>JP</crs:TransmittingCountry>
    <crs:ReceivingCountry>JP</crs:ReceivingCountry>
    <crs:MessageType>CRS</crs:MessageType>
    <crs:MessageRefId>JP2026JP0001</crs:MessageRefId>
    <crs:MessageTypeIndic>CRS701</crs:MessageTypeIndic>
    <crs:ReportingPeriod>2025-12-31</crs:ReportingPeriod>
  </crs:MessageSpec>
  <crs:CrsBody>
    <crs:ReportingGroup>
      <crs:AccountReport>
        <crs:DocSpec>
          <stf:DocTypeIndic>OECD1</stf:DocTypeIndic>
          <stf:DocRefId>JP2025-ACCT-001</stf:DocRefId>
        </crs:DocSpec>
        <crs:AccountNumber>ACC-998877</crs:AccountNumber>
        <crs:AccountHolder>
          <crs:Individual>
            <crs:ResCountryCode>US</crs:ResCountryCode>
          </crs:Individual>
        </crs:AccountHolder>
        <crs:AccountBalance currCode="JPY">5000000</crs:AccountBalance>
      </crs:AccountReport>
    </crs:ReportingGroup>
  </crs:CrsBody>
</crs:CRS_OECD>"#;

        assert!(is_oecd_tax_xml(xml));
        let doc = inspect(xml).expect("inspect crs");
        assert_eq!(doc.kind, DocKind::OecdTaxExchange);
        assert!(doc.title.contains("CRS"));
        assert_eq!(doc.sections.len(), 1);
        assert_eq!(doc.sections[0].rows[0][0], "ACC-998877");
        assert_eq!(doc.sections[0].rows[0][3], "JPY");
    }
}
