// SPDX-License-Identifier: MIT OR Apache-2.0

//! Reader for Trade, Customs, and Quarantine XML formats:
//! - NACCS / WCO Data Model Customs Declaration XML (財務省税関・NACCS 輸出入申告 / 特定原産地証明)
//! - UN/CEFACT ePhyto SPS Certificate XML (農林水産省植物防疫所 電子植物検疫証明書)

use roxmltree::Node;

use crate::{
    error::GovXmlError,
    ir::{DocKind, GovDocument, KeyValue, TableSection},
    xml_util::{
        DEFAULT_MAX_FIELDS, ParsedXml, PreparedXml, collect_leaf_fields, first_descendant_text,
        looks_like_xml, sniff_head,
    },
};

/// Return true if bytes represent a NACCS/WCO customs declaration, UN/CEFACT ePhyto SPS,
/// GS1 EPCIS traceability, or CITES ePermits XML document.
pub fn is_jp_trade_customs_xml(data: &[u8]) -> bool {
    if !looks_like_xml(data) {
        return false;
    }
    let head = sniff_head(data, 4096);
    is_ephyto_head(&head)
        || is_epcis_head(&head)
        || is_cites_head(&head)
        || is_naccs_wco_head(&head)
}

fn is_ephyto_head(head: &str) -> bool {
    head.contains("<SPSCertificate")
        || head.contains("urn:un:unece:uncefact:data:standard:SPSCertificate")
        || head.contains("SPSExchangedDocument")
}

fn is_epcis_head(head: &str) -> bool {
    head.contains("urn:epcglobal:epcis:xsd:")
        || head.contains("<EPCISDocument")
        || head.contains(":EPCISDocument")
}

fn is_cites_head(head: &str) -> bool {
    head.contains("urn:un:unece:uncefact:data:standard:CITES")
        || head.contains("cites.org/")
        || head.contains("<CITESPermit")
        || head.contains(":CITESPermit")
}

fn is_naccs_wco_head(head: &str) -> bool {
    head.contains("urn:wco:datamodel")
        || head.contains("naccs.jp")
        || head.contains("<NACCS")
        || head.contains("<輸出申告")
        || head.contains("<輸入申告")
        || head.contains("<特定原産地証明書")
        || (head.contains("<Declaration")
            && (head.contains("<FunctionCode")
                || head.contains("<DeclarationOfficeID")
                || head.contains("<GoodsShipment")
                || head.contains("<BorderTransportMeans")))
}

/// Inspect a NACCS/WCO customs, ePhyto SPS, GS1 EPCIS, or CITES ePermits XML into a [`GovDocument`].
pub fn inspect(data: &[u8]) -> Result<GovDocument, GovXmlError> {
    let prepared = PreparedXml::from_bytes(data)?;
    let parsed = prepared.parse(data)?;
    inspect_parsed(&parsed)
}

/// Inspect a pre-parsed trade, customs, traceability, or permit XML document.
pub(crate) fn inspect_parsed(parsed: &ParsedXml<'_>) -> Result<GovDocument, GovXmlError> {
    let root = parsed.root();
    let stylesheet_href = parsed.stylesheet_href.map(str::to_owned);
    let signatures = parsed.signatures();
    let head = sniff_head(parsed.bytes, 4096);

    if is_ephyto_head(&head) {
        Ok(inspect_ephyto(root, stylesheet_href, signatures))
    } else if is_epcis_head(&head) {
        Ok(inspect_epcis(root, stylesheet_href, signatures))
    } else if is_cites_head(&head) {
        Ok(inspect_cites(root, stylesheet_href, signatures))
    } else {
        Ok(inspect_naccs_wco(root, stylesheet_href, signatures))
    }
}

fn inspect_naccs_wco(
    root: Node<'_, '_>,
    stylesheet_href: Option<String>,
    signatures: Vec<crate::ir::SignatureSummary>,
) -> GovDocument {
    let decl_id = first_descendant_text(
        root,
        &[
            "FunctionalReferenceID",
            "DeclarationID",
            "ID",
            "申告番号",
            "証明書番号",
        ],
    );
    let type_code = first_descendant_text(root, &["TypeCode", "申告種別"]);
    let office = first_descendant_text(
        root,
        &[
            "DeclarationOfficeID",
            "CustomsOffice",
            "税関官署",
            "申告先税関",
        ],
    );
    let issue_date = first_descendant_text(
        root,
        &[
            "IssueDateTime",
            "AcceptanceDateTime",
            "申告年月日",
            "発行日",
        ],
    );
    let exporter = root
        .descendants()
        .find(|n| n.is_element() && matches!(n.tag_name().name(), "Exporter" | "輸出者"))
        .and_then(|n| first_descendant_text(n, &["Name", "名称", "氏名又は名称"]));
    let importer = root
        .descendants()
        .find(|n| n.is_element() && matches!(n.tag_name().name(), "Importer" | "輸入者"))
        .and_then(|n| first_descendant_text(n, &["Name", "名称", "氏名又は名称"]));
    let invoice_amount = first_descendant_text(
        root,
        &[
            "InvoiceAmount",
            "TotalInvoiceAmount",
            "CustomsValueAmount",
            "インボイス価格",
            "申告価格合計",
        ],
    );
    let bl_no = first_descendant_text(
        root,
        &[
            "TransportContractDocumentID",
            "BillOfLadingNumber",
            "BL番号",
            "AWB番号",
        ],
    );

    let decl_label = match root.tag_name().name() {
        "輸出申告" => "NACCS 輸出申告 XML",
        "輸入申告" => "NACCS 輸入申告 XML",
        "特定原産地証明書" => "EPA/RCEP 特定原産地証明書 XML",
        _ => match type_code.as_deref() {
            Some("EX" | "EXA") => "NACCS / WCO 輸出申告 XML",
            Some("IM" | "IMA") => "NACCS / WCO 輸入申告 XML",
            _ => "NACCS / WCO Data Model 税関申告 XML",
        },
    };
    let title = match decl_id.as_deref() {
        Some(id) => format!("{decl_label}（{id}）"),
        None => decl_label.to_owned(),
    };

    let mut metadata = vec![KeyValue {
        label: "申告・文書種別".into(),
        value: decl_label.into(),
    }];
    if let Some(v) = decl_id {
        metadata.push(KeyValue {
            label: "申告・参照番号".into(),
            value: v,
        });
    }
    if let Some(v) = office {
        metadata.push(KeyValue {
            label: "税関官署".into(),
            value: v,
        });
    }
    if let Some(v) = issue_date {
        metadata.push(KeyValue {
            label: "申告・発行日時".into(),
            value: v,
        });
    }
    if let Some(v) = exporter {
        metadata.push(KeyValue {
            label: "輸出者".into(),
            value: v,
        });
    }
    if let Some(v) = importer {
        metadata.push(KeyValue {
            label: "輸入者".into(),
            value: v,
        });
    }
    if let Some(v) = bl_no {
        metadata.push(KeyValue {
            label: "B/L・AWB 番号".into(),
            value: v,
        });
    }
    if let Some(v) = invoice_amount {
        metadata.push(KeyValue {
            label: "申告・インボイス価格".into(),
            value: v,
        });
    }

    let mut rows = Vec::new();
    for item in root.descendants().filter(|n| {
        n.is_element()
            && matches!(
                n.tag_name().name(),
                "GovernmentAgencyGoodsItem" | "GoodsItem" | "貨物明細" | "品目"
            )
    }) {
        let seq = first_descendant_text(item, &["SequenceNumeric", "欄番号"]).unwrap_or_default();
        let hs = first_descendant_text(
            item,
            &["ClassificationID", "HSCode", "統計品目番号", "HSコード"],
        )
        .unwrap_or_default();
        let desc = first_descendant_text(item, &["Description", "品名"]).unwrap_or_default();
        let qty = first_descendant_text(item, &["TariffQuantity", "GrossMassMeasure", "数量"])
            .unwrap_or_default();
        let val = first_descendant_text(
            item,
            &["StatisticalValueAmount", "CustomsValueAmount", "申告価格"],
        )
        .unwrap_or_default();
        let origin = first_descendant_text(item, &["CountryCode", "OriginCountry", "原産国"])
            .unwrap_or_default();
        if !hs.is_empty() || !desc.is_empty() {
            rows.push(vec![seq, hs, desc, qty, val, origin]);
        }
    }

    let mut sections = Vec::new();
    if !rows.is_empty() {
        sections.push(TableSection {
            title: "申告貨物・HS 品目一覧".into(),
            headers: vec![
                "欄".into(),
                "HS / 統計品目番号".into(),
                "品名".into(),
                "数量・重量".into(),
                "申告価格".into(),
                "原産国".into(),
            ],
            rows,
        });
    }

    let fields = collect_leaf_fields(root, DEFAULT_MAX_FIELDS, false);
    GovDocument {
        kind: DocKind::JpTradeCustoms,
        format_id: Some("jp-trade-customs".into()),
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
    }
}

fn inspect_ephyto(
    root: Node<'_, '_>,
    stylesheet_href: Option<String>,
    signatures: Vec<crate::ir::SignatureSummary>,
) -> GovDocument {
    let cert_id = first_descendant_text(root, &["ID"]);
    let name = first_descendant_text(root, &["Name"]);
    let issue_date = first_descendant_text(root, &["DateTimeString", "IssueDateTime"]);
    let status = first_descendant_text(root, &["StatusCode"]);
    let issuer = root
        .descendants()
        .find(|n| n.is_element() && n.tag_name().name() == "IssuerSPSParty")
        .and_then(|n| first_descendant_text(n, &["Name"]));
    let consigner = root
        .descendants()
        .find(|n| n.is_element() && n.tag_name().name() == "ConsignorSPSParty")
        .and_then(|n| first_descendant_text(n, &["Name"]));
    let consignee = root
        .descendants()
        .find(|n| n.is_element() && n.tag_name().name() == "ConsigneeSPSParty")
        .and_then(|n| first_descendant_text(n, &["Name"]));
    let export_country = root
        .descendants()
        .find(|n| n.is_element() && n.tag_name().name() == "ExportSPSCountry")
        .and_then(|n| first_descendant_text(n, &["Name", "ID"]));
    let import_country = root
        .descendants()
        .find(|n| n.is_element() && n.tag_name().name() == "ImportSPSCountry")
        .and_then(|n| first_descendant_text(n, &["Name", "ID"]));

    let title = match cert_id.as_deref() {
        Some(id) => format!("電子植物検疫証明書 ePhyto（{id}）"),
        None => "UN/CEFACT ePhyto 電子植物検疫証明書 XML".into(),
    };

    let mut metadata = vec![KeyValue {
        label: "証明書規格".into(),
        value: name.unwrap_or_else(|| "UN/CEFACT ePhyto SPS Certificate".into()),
    }];
    if let Some(v) = cert_id {
        metadata.push(KeyValue {
            label: "証明書番号".into(),
            value: v,
        });
    }
    if let Some(v) = status {
        metadata.push(KeyValue {
            label: "ステータス".into(),
            value: v,
        });
    }
    if let Some(v) = issue_date {
        metadata.push(KeyValue {
            label: "発行日時".into(),
            value: v,
        });
    }
    if let Some(v) = issuer {
        metadata.push(KeyValue {
            label: "発行機関 (NPPO)".into(),
            value: v,
        });
    }
    if let Some(v) = consigner {
        metadata.push(KeyValue {
            label: "輸出者".into(),
            value: v,
        });
    }
    if let Some(v) = consignee {
        metadata.push(KeyValue {
            label: "輸入者".into(),
            value: v,
        });
    }
    if export_country.is_some() || import_country.is_some() {
        metadata.push(KeyValue {
            label: "輸出国 → 輸入国".into(),
            value: format!(
                "{} → {}",
                export_country.as_deref().unwrap_or("-"),
                import_country.as_deref().unwrap_or("-")
            ),
        });
    }

    let mut rows = Vec::new();
    for item in root
        .descendants()
        .filter(|n| n.is_element() && n.tag_name().name() == "IncludedSPSTradeLineItem")
    {
        let seq = first_descendant_text(item, &["SequenceNumeric"]).unwrap_or_default();
        let common =
            first_descendant_text(item, &["CommonName", "Description"]).unwrap_or_default();
        let sci = first_descendant_text(item, &["ScientificName"]).unwrap_or_default();
        let weight = first_descendant_text(item, &["NetWeightMeasure", "GrossWeightMeasure"])
            .unwrap_or_default();
        let origin = first_descendant_text(item, &["OriginSPSCountry", "Name"]).unwrap_or_default();
        if !common.is_empty() || !sci.is_empty() {
            rows.push(vec![seq, common, sci, weight, origin]);
        }
    }

    let mut sections = Vec::new();
    if !rows.is_empty() {
        sections.push(TableSection {
            title: "検疫対象品目一覧".into(),
            headers: vec![
                "行".into(),
                "一般名称・品目".into(),
                "学名 (Scientific Name)".into(),
                "重量・数量".into(),
                "原産地".into(),
            ],
            rows,
        });
    }

    let fields = collect_leaf_fields(root, DEFAULT_MAX_FIELDS, false);
    GovDocument {
        kind: DocKind::JpTradeCustoms,
        format_id: Some("jp-trade-customs".into()),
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
    }
}

fn inspect_epcis(
    root: Node<'_, '_>,
    stylesheet_href: Option<String>,
    signatures: Vec<crate::ir::SignatureSummary>,
) -> GovDocument {
    let schema_ver = root.attribute("schemaVersion").map(str::to_owned);
    let created = root.attribute("creationDate").map(str::to_owned);
    let title = match schema_ver.as_deref() {
        Some(v) => format!("GS1 EPCIS サプライチェーン・トレーサビリティ XML（v{v}）"),
        None => "GS1 EPCIS サプライチェーン・トレーサビリティ XML".to_owned(),
    };
    let mut metadata = vec![KeyValue {
        label: "規格".into(),
        value: "GS1 EPCIS (Electronic Product Code Information Services)".into(),
    }];
    if let Some(v) = schema_ver {
        metadata.push(KeyValue {
            label: "スキーマバージョン".into(),
            value: v,
        });
    }
    if let Some(v) = created {
        metadata.push(KeyValue {
            label: "作成日時".into(),
            value: v,
        });
    }

    let mut rows = Vec::new();
    for ev in root
        .descendants()
        .filter(|n| {
            n.is_element()
                && matches!(
                    n.tag_name().name(),
                    "ObjectEvent"
                        | "AggregationEvent"
                        | "TransactionEvent"
                        | "TransformationEvent"
                        | "AssociationEvent"
                )
        })
        .take(200)
    {
        let ev_type = ev.tag_name().name().to_owned();
        let ev_time = first_descendant_text(ev, &["eventTime"]).unwrap_or_else(|| "-".into());
        let action = first_descendant_text(ev, &["action"]).unwrap_or_else(|| "-".into());
        let step = first_descendant_text(ev, &["bizStep"]).unwrap_or_else(|| "-".into());
        let epc = first_descendant_text(ev, &["epc", "parentID"]).unwrap_or_else(|| "-".into());
        rows.push(vec![ev_type, ev_time, action, step, epc]);
    }
    let mut sections = Vec::new();
    if !rows.is_empty() {
        sections.push(TableSection {
            title: "EPCIS トレーサビリティイベント一覧".into(),
            headers: vec![
                "イベント種別".into(),
                "発生日時".into(),
                "Action".into(),
                "BizStep".into(),
                "EPC / 識別子".into(),
            ],
            rows,
        });
    }

    let fields = collect_leaf_fields(root, DEFAULT_MAX_FIELDS, false);
    GovDocument {
        kind: DocKind::JpTradeCustoms,
        format_id: Some("jp-trade-customs".into()),
        title,
        root_element: root.tag_name().name().to_owned(),
        namespace: root.tag_name().namespace().map(str::to_owned),
        stylesheet_href,
        metadata,
        sections,
        fields,
        signatures,
        package_entries: Vec::new(),
        preview_svg: None,
        diagnostics: Vec::new(),
    }
}

fn inspect_cites(
    root: Node<'_, '_>,
    stylesheet_href: Option<String>,
    signatures: Vec<crate::ir::SignatureSummary>,
) -> GovDocument {
    let permit_id = first_descendant_text(root, &["ID", "PermitNumber"]);
    let title = match permit_id.as_deref() {
        Some(id) => format!("CITES ワシントン条約電子許可証 XML（{id}）"),
        None => "CITES ワシントン条約電子許可証 XML (ePermits)".to_owned(),
    };
    let mut metadata = vec![KeyValue {
        label: "規格".into(),
        value: "CITES ePermits / UN/CEFACT XML".into(),
    }];
    for (tags, label) in [
        (&["ID", "PermitNumber"][..], "許可証番号"),
        (
            &["TypeCode", "PermitType"][..],
            "許可種別 (輸出/輸入/再輸出)",
        ),
        (&["IssueDateTime", "IssueDate"][..], "発行日"),
        (&["EffectiveSpecifiedPeriod", "ValidUntil"][..], "有効期限"),
        (&["IssuerParty", "ManagementAuthority"][..], "管理当局"),
    ] {
        if let Some(v) = first_descendant_text(root, tags) {
            metadata.push(KeyValue {
                label: label.into(),
                value: v,
            });
        }
    }

    let mut rows = Vec::new();
    for item in root
        .descendants()
        .filter(|n| {
            n.is_element()
                && matches!(
                    n.tag_name().name(),
                    "IncludedSupplyChainTradeLineItem" | "Specimen" | "TradeLineItem"
                )
        })
        .take(200)
    {
        let sci = first_descendant_text(item, &["ScientificName", "TaxonName"])
            .unwrap_or_else(|| "-".into());
        let app = first_descendant_text(item, &["AppendixCode", "Appendix"])
            .unwrap_or_else(|| "-".into());
        let qty = first_descendant_text(item, &["BilledQuantity", "Quantity"])
            .unwrap_or_else(|| "-".into());
        let src = first_descendant_text(item, &["SourceCode", "OriginCountry"])
            .unwrap_or_else(|| "-".into());
        rows.push(vec![sci, app, qty, src]);
    }
    let mut sections = Vec::new();
    if !rows.is_empty() {
        sections.push(TableSection {
            title: "CITES 対象種・標本一覧".into(),
            headers: vec![
                "学名 (Scientific Name)".into(),
                "附属書 (Appendix)".into(),
                "数量".into(),
                "入手源 / 原産国".into(),
            ],
            rows,
        });
    }

    let fields = collect_leaf_fields(root, DEFAULT_MAX_FIELDS, false);
    GovDocument {
        kind: DocKind::JpTradeCustoms,
        format_id: Some("jp-trade-customs".into()),
        title,
        root_element: root.tag_name().name().to_owned(),
        namespace: root.tag_name().namespace().map(str::to_owned),
        stylesheet_href,
        metadata,
        sections,
        fields,
        signatures,
        package_entries: Vec::new(),
        preview_svg: None,
        diagnostics: Vec::new(),
    }
}
