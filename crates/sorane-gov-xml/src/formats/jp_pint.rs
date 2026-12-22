// SPDX-License-Identifier: MIT OR Apache-2.0

//! Reader for JP PINT / UBL 2.1 Invoice and CreditNote XML documents.

use crate::{
    error::GovXmlError,
    ir::{DocKind, GovDocument, KeyValue, TableSection},
    xml_util::{
        DEFAULT_MAX_FIELDS, ParsedXml, PreparedXml, child_by_local, child_text,
        first_descendant_text, looks_like_xml, sniff_head,
    },
};

const UBL_INVOICE_NS: &str = "urn:oasis:names:specification:ubl:schema:xsd:Invoice-2";
const UBL_CREDIT_NOTE_NS: &str = "urn:oasis:names:specification:ubl:schema:xsd:CreditNote-2";

/// Return true if bytes represent a UBL 2.1 Invoice or CreditNote (including JP PINT).
pub fn is_jp_pint_xml(data: &[u8]) -> bool {
    if !looks_like_xml(data) {
        return false;
    }
    let head = sniff_head(data, 4096);
    head.contains(UBL_INVOICE_NS) || head.contains(UBL_CREDIT_NOTE_NS)
}

/// Inspect a JP PINT / UBL 2.1 Invoice or CreditNote XML into a [`GovDocument`].
pub fn inspect(data: &[u8]) -> Result<GovDocument, GovXmlError> {
    let prepared = PreparedXml::from_bytes(data)?;
    let parsed = prepared.parse(data)?;
    inspect_parsed(&parsed)
}

/// Inspect a pre-parsed JP PINT / UBL 2.1 Invoice or CreditNote XML.
pub(crate) fn inspect_parsed(parsed: &ParsedXml<'_>) -> Result<GovDocument, GovXmlError> {
    let root = parsed.root();
    let signatures = parsed.signatures();

    let currency = child_text(root, "DocumentCurrencyCode").unwrap_or("JPY");
    let inv_id = child_text(root, "ID").unwrap_or("-");
    let customization = child_text(root, "CustomizationID").unwrap_or("");
    let is_jp_pint = customization.to_ascii_lowercase().contains("jp");
    let title = if is_jp_pint {
        format!("JP PINT インボイス {inv_id}")
    } else {
        format!("UBL {} {inv_id}", root.tag_name().name())
    };

    let mut metadata = Vec::new();
    for (tag, label) in [
        ("ID", "請求書番号"),
        ("IssueDate", "発行日"),
        ("DueDate", "支払期日"),
        ("DocumentCurrencyCode", "通貨"),
        ("CustomizationID", "仕様ID"),
    ] {
        if let Some(val) = child_text(root, tag) {
            metadata.push(KeyValue {
                label: label.into(),
                value: val.to_owned(),
            });
        }
    }

    if let Some(party) = child_by_local(root, "AccountingSupplierParty")
        && let Some(name) = first_descendant_text(party, &["Name", "RegistrationName"])
    {
        metadata.push(KeyValue {
            label: "発行者 (Supplier)".into(),
            value: name,
        });
    }
    if let Some(party) = child_by_local(root, "AccountingCustomerParty")
        && let Some(name) = first_descendant_text(party, &["Name", "RegistrationName"])
    {
        metadata.push(KeyValue {
            label: "受領者 (Customer)".into(),
            value: name,
        });
    }
    if let Some(total) = child_by_local(root, "LegalMonetaryTotal")
        && let Some(payable) = child_text(total, "PayableAmount")
    {
        metadata.push(KeyValue {
            label: "請求合計金額".into(),
            value: format!("{payable} {currency}"),
        });
    }

    let mut line_rows = Vec::new();
    for line in root.children().filter(|n| {
        n.is_element() && matches!(n.tag_name().name(), "InvoiceLine" | "CreditNoteLine")
    }) {
        if line_rows.len() >= DEFAULT_MAX_FIELDS {
            break;
        }
        let id = child_text(line, "ID").unwrap_or("-");
        let item_name = child_by_local(line, "Item")
            .and_then(|it| child_text(it, "Name"))
            .unwrap_or("-");
        let qty = child_text(line, "InvoicedQuantity")
            .or_else(|| child_text(line, "CreditedQuantity"))
            .unwrap_or("-");
        let price = child_by_local(line, "Price")
            .and_then(|p| child_text(p, "PriceAmount"))
            .unwrap_or("-");
        let amount = child_text(line, "LineExtensionAmount").unwrap_or("-");
        line_rows.push(vec![
            id.to_owned(),
            item_name.to_owned(),
            qty.to_owned(),
            price.to_owned(),
            format!("{amount} {currency}"),
        ]);
    }

    let mut tax_rows = Vec::new();
    for sub in root
        .descendants()
        .filter(|n| n.is_element() && n.tag_name().name() == "TaxSubtotal")
    {
        let taxable = child_text(sub, "TaxableAmount").unwrap_or("-");
        let tax_amt = child_text(sub, "TaxAmount").unwrap_or("-");
        let percent = child_by_local(sub, "TaxCategory")
            .and_then(|c| child_text(c, "Percent"))
            .unwrap_or("-");
        tax_rows.push(vec![
            format!("{percent}%"),
            format!("{taxable} {currency}"),
            format!("{tax_amt} {currency}"),
        ]);
    }

    let mut sections = Vec::new();
    if !line_rows.is_empty() {
        sections.push(TableSection {
            title: "明細行".into(),
            headers: vec![
                "ID".into(),
                "品目".into(),
                "数量".into(),
                "単価".into(),
                "金額".into(),
            ],
            rows: line_rows,
        });
    }
    if !tax_rows.is_empty() {
        sections.push(TableSection {
            title: "税額内訳".into(),
            headers: vec!["税率".into(), "課税対象額".into(), "税額".into()],
            rows: tax_rows,
        });
    }

    Ok(GovDocument {
        kind: DocKind::JpPintInvoice,
        format_id: Some("jp-pint-invoice".into()),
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
