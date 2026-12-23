// SPDX-License-Identifier: MIT OR Apache-2.0

//! Reader for JP PINT / Peppol BIS / UBL 2.1 trade documents (`Invoice`, `CreditNote`,
//! `Order`, `OrderResponse`, `OrderResponseSimple`, `DespatchAdvice`, `ReceiptAdvice`,
//! and `ApplicationResponse` including Invoice Response / MLR).

use roxmltree::Node;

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
const UBL_ORDER_NS: &str = "urn:oasis:names:specification:ubl:schema:xsd:Order-2";
const UBL_ORDER_RESPONSE_NS: &str = "urn:oasis:names:specification:ubl:schema:xsd:OrderResponse-2";
const UBL_ORDER_RESPONSE_SIMPLE_NS: &str =
    "urn:oasis:names:specification:ubl:schema:xsd:OrderResponseSimple-2";
const UBL_DESPATCH_ADVICE_NS: &str =
    "urn:oasis:names:specification:ubl:schema:xsd:DespatchAdvice-2";
const UBL_RECEIPT_ADVICE_NS: &str = "urn:oasis:names:specification:ubl:schema:xsd:ReceiptAdvice-2";
const UBL_APPLICATION_RESPONSE_NS: &str =
    "urn:oasis:names:specification:ubl:schema:xsd:ApplicationResponse-2";

const UBL_NAMESPACES: &[&str] = &[
    UBL_INVOICE_NS,
    UBL_CREDIT_NOTE_NS,
    UBL_ORDER_NS,
    UBL_ORDER_RESPONSE_NS,
    UBL_ORDER_RESPONSE_SIMPLE_NS,
    UBL_DESPATCH_ADVICE_NS,
    UBL_RECEIPT_ADVICE_NS,
    UBL_APPLICATION_RESPONSE_NS,
];

/// Return true if bytes represent a supported JP PINT / Peppol BIS / UBL 2.1 trade document.
pub fn is_jp_pint_xml(data: &[u8]) -> bool {
    if !looks_like_xml(data) {
        return false;
    }
    let head = sniff_head(data, 4096);
    UBL_NAMESPACES.iter().any(|ns| head.contains(ns))
}

/// Inspect a JP PINT / Peppol BIS / UBL 2.1 XML document into a [`GovDocument`].
pub fn inspect(data: &[u8]) -> Result<GovDocument, GovXmlError> {
    let prepared = PreparedXml::from_bytes(data)?;
    let parsed = prepared.parse(data)?;
    inspect_parsed(&parsed)
}

/// Inspect a pre-parsed JP PINT / Peppol BIS / UBL 2.1 XML document.
pub(crate) fn inspect_parsed(parsed: &ParsedXml<'_>) -> Result<GovDocument, GovXmlError> {
    let root = parsed.root();
    let signatures = parsed.signatures();
    let root_name = root.tag_name().name();

    let (title, metadata, sections) = match root_name {
        "Order" | "OrderResponse" | "OrderResponseSimple" => inspect_order(root),
        "DespatchAdvice" | "ReceiptAdvice" => inspect_logistics_advice(root),
        "ApplicationResponse" => inspect_application_response(root),
        _ => inspect_invoice_or_credit_note(root),
    };

    Ok(GovDocument {
        kind: DocKind::JpPintInvoice,
        format_id: Some("jp-pint-invoice".into()),
        title,
        root_element: root_name.to_owned(),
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

fn inspect_invoice_or_credit_note(
    root: Node<'_, '_>,
) -> (String, Vec<KeyValue>, Vec<TableSection>) {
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
        push_child_meta(&mut metadata, root, tag, label);
    }

    if let Some(party) = child_by_local(root, "AccountingSupplierParty") {
        if let Some(name) = first_descendant_text(party, &["Name", "RegistrationName"]) {
            metadata.push(KeyValue {
                label: "発行者 (Supplier)".into(),
                value: name,
            });
        }
        if let Some(reg_no) = find_jp_invoice_reg_no(party) {
            metadata.push(KeyValue {
                label: "適格請求書発行事業者登録番号".into(),
                value: reg_no,
            });
        }
    }
    if let Some(party) = child_by_local(root, "AccountingCustomerParty")
        && let Some(name) = first_descendant_text(party, &["Name", "RegistrationName"])
    {
        metadata.push(KeyValue {
            label: "受領者 (Customer)".into(),
            value: name,
        });
    }
    if let Some(tax_total) = child_by_local(root, "TaxTotal")
        && let Some(tax_amount) = child_text(tax_total, "TaxAmount")
    {
        metadata.push(KeyValue {
            label: "消費税合計".into(),
            value: format!("{tax_amount} {currency}"),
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
    if let Some(tax_section) = collect_tax_subtotals(root, currency) {
        sections.push(tax_section);
    }

    (title, metadata, sections)
}

fn inspect_order(root: Node<'_, '_>) -> (String, Vec<KeyValue>, Vec<TableSection>) {
    let root_name = root.tag_name().name();
    let currency = child_text(root, "DocumentCurrencyCode").unwrap_or("JPY");
    let doc_id = child_text(root, "ID").unwrap_or("-");
    let customization = child_text(root, "CustomizationID").unwrap_or("");
    let prefix = trade_doc_prefix(customization);
    let jp_kind = match root_name {
        "Order" => "発注書",
        "OrderResponse" => "注文請書",
        "OrderResponseSimple" => "簡易注文請書",
        _ => root_name,
    };
    let title = format!("{prefix} {jp_kind} {doc_id}");

    let mut metadata = Vec::new();
    push_child_meta(&mut metadata, root, "ID", "文書番号");
    push_child_meta(&mut metadata, root, "IssueDate", "発行日");
    push_child_meta(&mut metadata, root, "DocumentCurrencyCode", "通貨");
    if let Some(order_ref) =
        child_by_local(root, "OrderReference").and_then(|n| child_text(n, "ID"))
    {
        metadata.push(KeyValue {
            label: "参照注文番号".into(),
            value: order_ref.to_owned(),
        });
    }
    if let Some(accepted) = child_text(root, "AcceptedIndicator") {
        let label_val = match accepted.to_ascii_lowercase().as_str() {
            "true" => "承諾",
            "false" => "拒否",
            _ => accepted,
        };
        metadata.push(KeyValue {
            label: "受注可否".into(),
            value: label_val.to_owned(),
        });
    } else if let Some(code) = child_text(root, "OrderResponseCode") {
        metadata.push(KeyValue {
            label: "受注応答コード".into(),
            value: code.to_owned(),
        });
    }
    push_child_meta(&mut metadata, root, "CustomizationID", "仕様ID");

    if let Some(party) = child_by_local(root, "BuyerCustomerParty")
        && let Some(name) = first_descendant_text(party, &["Name", "RegistrationName"])
    {
        metadata.push(KeyValue {
            label: "発注者".into(),
            value: name,
        });
    }
    if let Some(party) = child_by_local(root, "SellerSupplierParty")
        && let Some(name) = first_descendant_text(party, &["Name", "RegistrationName"])
    {
        metadata.push(KeyValue {
            label: "受注者".into(),
            value: name,
        });
    }
    if let Some(total) = child_by_local(root, "AnticipatedMonetaryTotal")
        .or_else(|| child_by_local(root, "LegalMonetaryTotal"))
        && let Some(payable) = child_text(total, "PayableAmount")
    {
        metadata.push(KeyValue {
            label: "合計金額".into(),
            value: format!("{payable} {currency}"),
        });
    }

    let mut line_rows = Vec::new();
    for line in root
        .children()
        .filter(|n| n.is_element() && n.tag_name().name() == "OrderLine")
    {
        if line_rows.len() >= DEFAULT_MAX_FIELDS {
            break;
        }
        let item_node = child_by_local(line, "LineItem").unwrap_or(line);
        let id = child_text(item_node, "ID").unwrap_or("-");
        let item_name = child_by_local(item_node, "Item")
            .and_then(|it| child_text(it, "Name"))
            .unwrap_or("-");
        let qty = format_qty_with_unit(item_node, "Quantity");
        let price = child_by_local(item_node, "Price")
            .and_then(|p| child_text(p, "PriceAmount"))
            .unwrap_or("-");
        let amount = child_text(item_node, "LineExtensionAmount").unwrap_or("-");
        line_rows.push(vec![
            id.to_owned(),
            item_name.to_owned(),
            qty,
            price.to_owned(),
            format!("{amount} {currency}"),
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
    if let Some(tax_section) = collect_tax_subtotals(root, currency) {
        sections.push(tax_section);
    }

    (title, metadata, sections)
}

fn inspect_logistics_advice(root: Node<'_, '_>) -> (String, Vec<KeyValue>, Vec<TableSection>) {
    let root_name = root.tag_name().name();
    let is_despatch = root_name == "DespatchAdvice";
    let doc_id = child_text(root, "ID").unwrap_or("-");
    let customization = child_text(root, "CustomizationID").unwrap_or("");
    let prefix = trade_doc_prefix(customization);
    let title = if is_despatch {
        format!("{prefix} 出荷通知書 {doc_id}")
    } else {
        format!("{prefix} 受領通知書 {doc_id}")
    };

    let mut metadata = Vec::new();
    push_child_meta(&mut metadata, root, "ID", "通知番号");
    push_child_meta(&mut metadata, root, "IssueDate", "発行日");
    if let Some(order_ref) =
        child_by_local(root, "OrderReference").and_then(|n| child_text(n, "ID"))
    {
        metadata.push(KeyValue {
            label: "参照注文番号".into(),
            value: order_ref.to_owned(),
        });
    }
    if let Some(party) = child_by_local(root, "DespatchSupplierParty")
        && let Some(name) = first_descendant_text(party, &["Name", "RegistrationName"])
    {
        metadata.push(KeyValue {
            label: "出荷元".into(),
            value: name,
        });
    }
    if let Some(party) = child_by_local(root, "DeliveryCustomerParty")
        && let Some(name) = first_descendant_text(party, &["Name", "RegistrationName"])
    {
        metadata.push(KeyValue {
            label: "受領先".into(),
            value: name,
        });
    }
    if let Some(shipment) = child_by_local(root, "Shipment")
        && let Some(date) = first_descendant_text(shipment, &["ActualDeliveryDate", "StartDate"])
    {
        metadata.push(KeyValue {
            label: "配送日".into(),
            value: date,
        });
    }
    push_child_meta(&mut metadata, root, "CustomizationID", "仕様ID");

    let mut sections = Vec::new();
    if is_despatch {
        let mut rows = Vec::new();
        for line in root
            .children()
            .filter(|n| n.is_element() && n.tag_name().name() == "DespatchLine")
        {
            if rows.len() >= DEFAULT_MAX_FIELDS {
                break;
            }
            let id = child_text(line, "ID").unwrap_or("-");
            let item_name = child_by_local(line, "Item")
                .and_then(|it| child_text(it, "Name"))
                .unwrap_or("-");
            let delivered = format_qty_with_unit(line, "DeliveredQuantity");
            let backorder = format_qty_with_unit(line, "BackorderQuantity");
            let note = child_text(line, "Note").unwrap_or("-");
            rows.push(vec![
                id.to_owned(),
                item_name.to_owned(),
                delivered,
                backorder,
                note.to_owned(),
            ]);
        }
        if !rows.is_empty() {
            sections.push(TableSection {
                title: "出荷明細".into(),
                headers: vec![
                    "ID".into(),
                    "品目".into(),
                    "出荷数量".into(),
                    "残数量".into(),
                    "備考".into(),
                ],
                rows,
            });
        }
    } else {
        let mut rows = Vec::new();
        for line in root
            .children()
            .filter(|n| n.is_element() && n.tag_name().name() == "ReceiptLine")
        {
            if rows.len() >= DEFAULT_MAX_FIELDS {
                break;
            }
            let id = child_text(line, "ID").unwrap_or("-");
            let item_name = child_by_local(line, "Item")
                .and_then(|it| child_text(it, "Name"))
                .unwrap_or("-");
            let received = format_qty_with_unit(line, "ReceivedQuantity");
            let short = format_qty_with_unit(line, "ShortQuantity");
            let rejected = format_qty_with_unit(line, "RejectedQuantity");
            rows.push(vec![
                id.to_owned(),
                item_name.to_owned(),
                received,
                short,
                rejected,
            ]);
        }
        if !rows.is_empty() {
            sections.push(TableSection {
                title: "受領明細".into(),
                headers: vec![
                    "ID".into(),
                    "品目".into(),
                    "受領数量".into(),
                    "不足数量".into(),
                    "拒否数量".into(),
                ],
                rows,
            });
        }
    }

    (title, metadata, sections)
}

fn inspect_application_response(root: Node<'_, '_>) -> (String, Vec<KeyValue>, Vec<TableSection>) {
    let doc_id = child_text(root, "ID").unwrap_or("-");
    let customization = child_text(root, "CustomizationID").unwrap_or("");
    let lower_custom = customization.to_ascii_lowercase();
    let title = if lower_custom.contains("invoice_response") {
        format!("Peppol インボイス応答 {doc_id}")
    } else if lower_custom.contains("mlr") {
        format!("Peppol メッセージ応答 (MLR) {doc_id}")
    } else {
        let prefix = trade_doc_prefix(customization);
        format!("{prefix} 業務応答 {doc_id}")
    };

    let mut metadata = Vec::new();
    push_child_meta(&mut metadata, root, "ID", "応答番号");
    push_child_meta(&mut metadata, root, "IssueDate", "発行日");
    push_child_meta(&mut metadata, root, "IssueTime", "発行時刻");
    if let Some(party) = child_by_local(root, "SenderParty")
        && let Some(name) =
            first_descendant_text(party, &["Name", "RegistrationName", "EndpointID"])
    {
        metadata.push(KeyValue {
            label: "送信者".into(),
            value: name,
        });
    }
    if let Some(party) = child_by_local(root, "ReceiverParty")
        && let Some(name) =
            first_descendant_text(party, &["Name", "RegistrationName", "EndpointID"])
    {
        metadata.push(KeyValue {
            label: "受信者".into(),
            value: name,
        });
    }
    push_child_meta(&mut metadata, root, "CustomizationID", "仕様ID");

    let mut rows = Vec::new();
    for doc_resp in root
        .children()
        .filter(|n| n.is_element() && n.tag_name().name() == "DocumentResponse")
    {
        if rows.len() >= DEFAULT_MAX_FIELDS {
            break;
        }
        let doc_ref = child_by_local(doc_resp, "DocumentReference");
        let target_id = doc_ref.and_then(|n| child_text(n, "ID")).unwrap_or("-");
        let doc_type = doc_ref
            .and_then(|n| child_text(n, "DocumentTypeCode"))
            .unwrap_or("-");
        let resp = child_by_local(doc_resp, "Response");
        let code = resp
            .and_then(|n| child_text(n, "ResponseCode"))
            .unwrap_or("-");

        let mut details = Vec::new();
        if let Some(r) = resp {
            if let Some(desc) = child_text(r, "Description") {
                details.push(desc.to_owned());
            }
            for status in r
                .children()
                .filter(|n| n.is_element() && n.tag_name().name() == "Status")
            {
                if let Some(reason) = child_text(status, "StatusReason") {
                    details.push(reason.to_owned());
                }
            }
        }
        for line_resp in doc_resp
            .children()
            .filter(|n| n.is_element() && n.tag_name().name() == "LineResponse")
        {
            if let Some(lr) = child_by_local(line_resp, "Response")
                && let Some(desc) = child_text(lr, "Description")
            {
                details.push(desc.to_owned());
            }
        }
        let detail_text = if details.is_empty() {
            "-".to_owned()
        } else {
            details.join(" / ")
        };

        rows.push(vec![
            target_id.to_owned(),
            doc_type.to_owned(),
            code.to_owned(),
            detail_text,
        ]);
    }

    let mut sections = Vec::new();
    if !rows.is_empty() {
        sections.push(TableSection {
            title: "応答明細".into(),
            headers: vec![
                "対象文書ID".into(),
                "文書種別".into(),
                "応答コード".into(),
                "理由・説明".into(),
            ],
            rows,
        });
    }

    (title, metadata, sections)
}

fn trade_doc_prefix(customization: &str) -> &'static str {
    let lower = customization.to_ascii_lowercase();
    if lower.contains("peppol") || lower.contains("jp") {
        "Peppol"
    } else {
        "UBL"
    }
}

fn push_child_meta(metadata: &mut Vec<KeyValue>, root: Node<'_, '_>, tag: &str, label: &str) {
    if let Some(val) = child_text(root, tag) {
        metadata.push(KeyValue {
            label: label.into(),
            value: val.to_owned(),
        });
    }
}

fn format_qty_with_unit(node: Node<'_, '_>, tag: &str) -> String {
    let Some(el) = child_by_local(node, tag) else {
        return "-".to_owned();
    };
    let Some(val) = el.text().map(str::trim).filter(|s| !s.is_empty()) else {
        return "-".to_owned();
    };
    if let Some(unit) = el
        .attribute("unitCode")
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        format!("{val} {unit}")
    } else {
        val.to_owned()
    }
}

fn find_jp_invoice_reg_no(party: Node<'_, '_>) -> Option<String> {
    for node in party
        .descendants()
        .filter(|n| n.is_element() && n.tag_name().name() == "CompanyID")
    {
        let Some(val) = node.text().map(str::trim) else {
            continue;
        };
        if val.len() == 14 && val.starts_with('T') && val[1..].bytes().all(|b| b.is_ascii_digit()) {
            return Some(val.to_owned());
        }
    }
    None
}

fn collect_tax_subtotals(root: Node<'_, '_>, currency: &str) -> Option<TableSection> {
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
    if tax_rows.is_empty() {
        None
    } else {
        Some(TableSection {
            title: "税額内訳".into(),
            headers: vec!["税率".into(), "課税対象額".into(), "税額".into()],
            rows: tax_rows,
        })
    }
}
