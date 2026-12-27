// SPDX-License-Identifier: MIT OR Apache-2.0

//! Reader for Japanese Environmental, Waste Manifest, and Radiation Monitoring XML formats:
//! - PRTR Pollutant Release and Transfer Register (化管法 PRTR 届出 XML)
//! - JWNET Electronic Industrial Waste Manifest (産業廃棄物電子マニフェスト JWNET XML)
//! - NRA Radiation Monitoring Information (原子力規制委員会 空間放射線量率モニタリング XML)

use roxmltree::Node;

use crate::{
    error::GovXmlError,
    ir::{DocKind, GovDocument, KeyValue, TableSection},
    xml_util::{
        DEFAULT_MAX_FIELDS, ParsedXml, PreparedXml, child_text, collect_leaf_fields,
        first_descendant_text, looks_like_xml, sniff_head,
    },
};

/// Return true if bytes represent a PRTR, JWNET waste manifest, or NRA radiation monitoring XML.
pub fn is_jp_env_monitoring_xml(data: &[u8]) -> bool {
    if !looks_like_xml(data) {
        return false;
    }
    let head = sniff_head(data, 4096);
    is_prtr_head(&head) || is_jwnet_head(&head) || is_radiation_head(&head)
}

fn is_prtr_head(head: &str) -> bool {
    head.contains("prtr.nite.go.jp")
        || head.contains("<PRTR")
        || head.contains("<排出量等届出書")
        || head.contains("<第一種指定化学物質")
        || (head.contains("化管法") && head.contains("移動量"))
}

fn is_jwnet_head(head: &str) -> bool {
    head.contains("jwnet.or.jp")
        || head.contains("<JWNET")
        || head.contains("<電子マニフェスト")
        || head.contains("<マニフェスト情報")
        || (head.contains("排出事業者")
            && (head.contains("収集運搬業者") || head.contains("産業廃棄物")))
}

fn is_radiation_head(head: &str) -> bool {
    head.contains("radioactivity.nsr.go.jp")
        || head.contains("erms.nsr.go.jp")
        || head.contains("<RadiationMonitoring")
        || head.contains("<空間放射線量率")
        || head.contains("<モニタリングポスト")
}

/// Inspect a PRTR, JWNET, or NRA radiation monitoring XML into a [`GovDocument`].
pub fn inspect(data: &[u8]) -> Result<GovDocument, GovXmlError> {
    let prepared = PreparedXml::from_bytes(data)?;
    let parsed = prepared.parse(data)?;
    inspect_parsed(&parsed)
}

/// Inspect a pre-parsed PRTR, JWNET, or NRA radiation monitoring XML.
pub(crate) fn inspect_parsed(parsed: &ParsedXml<'_>) -> Result<GovDocument, GovXmlError> {
    let root = parsed.root();
    let stylesheet_href = parsed.stylesheet_href.map(str::to_owned);
    let signatures = parsed.signatures();
    let head = sniff_head(parsed.bytes, 4096);

    if is_prtr_head(&head) {
        Ok(inspect_prtr(root, stylesheet_href, signatures))
    } else if is_jwnet_head(&head) {
        Ok(inspect_jwnet(root, stylesheet_href, signatures))
    } else {
        Ok(inspect_radiation(root, stylesheet_href, signatures))
    }
}

fn inspect_prtr(
    root: Node<'_, '_>,
    stylesheet_href: Option<String>,
    signatures: Vec<crate::ir::SignatureSummary>,
) -> GovDocument {
    let site = first_descendant_text(root, &["事業所名称", "事業所名", "FacilityName"]);
    let company = first_descendant_text(root, &["事業者名称", "事業者名", "CompanyName"]);
    let year = first_descendant_text(root, &["対象年度", "届出年度", "FiscalYear"]);
    let pref = first_descendant_text(root, &["都道府県名", "都道府県", "Prefecture"]);

    let title = match (site.as_deref().or(company.as_deref()), year.as_deref()) {
        (Some(name), Some(y)) => format!("化管法 PRTR 届出（{y}・{name}）"),
        (Some(name), None) => format!("化管法 PRTR 届出（{name}）"),
        _ => "化管法 PRTR 排出量・移動量届出 XML".into(),
    };

    let mut metadata = vec![KeyValue {
        label: "報告制度".into(),
        value: "化管法 PRTR（第一種指定化学物質排出量等届出）".into(),
    }];
    if let Some(v) = year {
        metadata.push(KeyValue {
            label: "対象年度".into(),
            value: v,
        });
    }
    if let Some(v) = company {
        metadata.push(KeyValue {
            label: "事業者名".into(),
            value: v,
        });
    }
    if let Some(v) = site {
        metadata.push(KeyValue {
            label: "事業所名".into(),
            value: v,
        });
    }
    if let Some(v) = pref {
        metadata.push(KeyValue {
            label: "所在地・都道府県".into(),
            value: v,
        });
    }

    let mut rows = Vec::new();
    for item in root.descendants().filter(|n| {
        n.is_element()
            && matches!(
                n.tag_name().name(),
                "第一種指定化学物質" | "物質" | "Substance" | "ChemicalRelease"
            )
    }) {
        let code = first_descendant_text(item, &["政令番号", "管理番号", "SubstanceCode"])
            .unwrap_or_default();
        let name = first_descendant_text(item, &["物質名称", "物質名", "SubstanceName"])
            .unwrap_or_default();
        let air = first_descendant_text(item, &["大気排出量", "AirRelease"]).unwrap_or_default();
        let water =
            first_descendant_text(item, &["公共用水域排出量", "水域排出量", "WaterRelease"])
                .unwrap_or_default();
        let soil = first_descendant_text(item, &["土壌排出量", "SoilRelease"]).unwrap_or_default();
        let transfer =
            first_descendant_text(item, &["廃棄物移動量", "事業所外移動量", "OffSiteTransfer"])
                .unwrap_or_default();
        if !name.is_empty() || !code.is_empty() {
            rows.push(vec![code, name, air, water, soil, transfer]);
        }
    }

    let mut sections = Vec::new();
    if !rows.is_empty() {
        sections.push(TableSection {
            title: "指定化学物質別 排出量・移動量".into(),
            headers: vec![
                "政令/管理番号".into(),
                "物質名".into(),
                "大気排出量".into(),
                "水域排出量".into(),
                "土壌排出量".into(),
                "事業所外移動量".into(),
            ],
            rows,
        });
    }

    let fields = collect_leaf_fields(root, DEFAULT_MAX_FIELDS, false);
    GovDocument {
        kind: DocKind::JpEnvMonitoring,
        format_id: Some("jp-env-monitoring".into()),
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

fn inspect_jwnet(
    root: Node<'_, '_>,
    stylesheet_href: Option<String>,
    signatures: Vec<crate::ir::SignatureSummary>,
) -> GovDocument {
    let manifest_no =
        first_descendant_text(root, &["マニフェスト番号", "登録番号", "ManifestNumber"]);
    let generator = first_descendant_text(root, &["排出事業者名称", "排出事業者", "GeneratorName"]);
    let collector =
        first_descendant_text(root, &["収集運搬業者名称", "収集運搬業者", "CollectorName"]);
    let disposer = first_descendant_text(root, &["処分業者名称", "処分業者", "DisposerName"]);
    let delivery_date = first_descendant_text(root, &["引渡年月日", "交付年月日", "DeliveryDate"]);

    let title = match manifest_no.as_deref() {
        Some(no) => format!("JWNET 産業廃棄物電子マニフェスト（{no}）"),
        None => "JWNET 産業廃棄物電子マニフェスト XML".into(),
    };

    let mut metadata = vec![KeyValue {
        label: "制度".into(),
        value: "JWNET 産業廃棄物電子マニフェスト".into(),
    }];
    if let Some(v) = manifest_no {
        metadata.push(KeyValue {
            label: "マニフェスト番号".into(),
            value: v,
        });
    }
    if let Some(v) = delivery_date {
        metadata.push(KeyValue {
            label: "引渡・交付日".into(),
            value: v,
        });
    }
    if let Some(v) = generator {
        metadata.push(KeyValue {
            label: "排出事業者".into(),
            value: v,
        });
    }
    if let Some(v) = collector {
        metadata.push(KeyValue {
            label: "収集運搬業者".into(),
            value: v,
        });
    }
    if let Some(v) = disposer {
        metadata.push(KeyValue {
            label: "処分業者".into(),
            value: v,
        });
    }

    let mut rows = Vec::new();
    for item in root.descendants().filter(|n| {
        n.is_element()
            && matches!(
                n.tag_name().name(),
                "産業廃棄物" | "廃棄物明細" | "マニフェスト" | "WasteItem" | "Manifest"
            )
    }) {
        let no = child_text(item, "マニフェスト番号")
            .or_else(|| child_text(item, "ManifestNumber"))
            .unwrap_or("");
        let kind = first_descendant_text(item, &["産業廃棄物の種類", "廃棄物種類", "WasteType"])
            .unwrap_or_default();
        let qty = first_descendant_text(item, &["数量", "Quantity"]).unwrap_or_default();
        let unit = first_descendant_text(item, &["単位", "Unit"]).unwrap_or_default();
        let haul_done =
            first_descendant_text(item, &["運搬終了年月日", "運搬完了日", "HaulCompleteDate"])
                .unwrap_or_default();
        let disp_done = first_descendant_text(
            item,
            &["処分終了年月日", "処分完了日", "DisposalCompleteDate"],
        )
        .unwrap_or_default();
        if !kind.is_empty() || !no.is_empty() {
            rows.push(vec![
                no.to_owned(),
                kind,
                if unit.is_empty() {
                    qty
                } else {
                    format!("{qty} {unit}")
                },
                haul_done,
                disp_done,
            ]);
        }
    }

    let mut sections = Vec::new();
    if !rows.is_empty() {
        sections.push(TableSection {
            title: "廃棄物・処理完了明細".into(),
            headers: vec![
                "マニフェスト番号".into(),
                "廃棄物種類".into(),
                "数量".into(),
                "運搬終了日".into(),
                "処分終了日".into(),
            ],
            rows,
        });
    }

    let fields = collect_leaf_fields(root, DEFAULT_MAX_FIELDS, false);
    GovDocument {
        kind: DocKind::JpEnvMonitoring,
        format_id: Some("jp-env-monitoring".into()),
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

fn inspect_radiation(
    root: Node<'_, '_>,
    stylesheet_href: Option<String>,
    signatures: Vec<crate::ir::SignatureSummary>,
) -> GovDocument {
    let pref = first_descendant_text(root, &["都道府県名", "都道府県", "Prefecture"]);
    let measured_at =
        first_descendant_text(root, &["測定日時", "観測日時", "MeasuredAt", "Timestamp"]);
    let agency = first_descendant_text(root, &["発表機関", "測定機関", "Agency"]);

    let title = match pref.as_deref() {
        Some(p) => format!("原子力規制委員会 放射線モニタリング情報（{p}）"),
        None => "原子力規制委員会 放射線モニタリング情報 XML".into(),
    };

    let mut metadata = vec![KeyValue {
        label: "データ種別".into(),
        value: "空間放射線量率モニタリング情報".into(),
    }];
    if let Some(v) = agency {
        metadata.push(KeyValue {
            label: "測定・発表機関".into(),
            value: v,
        });
    }
    if let Some(v) = pref {
        metadata.push(KeyValue {
            label: "都道府県".into(),
            value: v,
        });
    }
    if let Some(v) = measured_at {
        metadata.push(KeyValue {
            label: "測定日時".into(),
            value: v,
        });
    }

    let mut rows = Vec::new();
    for post in root.descendants().filter(|n| {
        n.is_element()
            && matches!(
                n.tag_name().name(),
                "モニタリングポスト" | "測定局" | "観測点" | "MonitoringPost" | "Station"
            )
    }) {
        let name =
            first_descendant_text(post, &["測定局名", "局名", "名称", "StationName", "Name"])
                .unwrap_or_default();
        let dose = first_descendant_text(
            post,
            &["空間放射線量率", "線量率", "測定値", "DoseRate", "Value"],
        )
        .unwrap_or_default();
        let unit = first_descendant_text(post, &["単位", "Unit"]).unwrap_or_else(|| "µSv/h".into());
        let dt = first_descendant_text(post, &["測定日時", "MeasuredAt"]).unwrap_or_default();
        let status = first_descendant_text(post, &["状態", "Status"]).unwrap_or_default();
        if !name.is_empty() || !dose.is_empty() {
            rows.push(vec![
                name,
                if dose.is_empty() {
                    String::new()
                } else {
                    format!("{dose} {unit}")
                },
                dt,
                status,
            ]);
        }
    }

    let mut sections = Vec::new();
    if !rows.is_empty() {
        sections.push(TableSection {
            title: "モニタリングポスト測定値一覧".into(),
            headers: vec![
                "測定局".into(),
                "空間放射線量率".into(),
                "測定日時".into(),
                "状態".into(),
            ],
            rows,
        });
    }

    let fields = collect_leaf_fields(root, DEFAULT_MAX_FIELDS, false);
    GovDocument {
        kind: DocKind::JpEnvMonitoring,
        format_id: Some("jp-env-monitoring".into()),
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
