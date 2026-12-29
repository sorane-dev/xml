// SPDX-License-Identifier: MIT OR Apache-2.0

//! Reader for Public Transit & Intelligent Transport Systems (ITS) XML formats:
//! - DATEX II Road Traffic & Incident Information XML (`<d2LogicalModel>`, `<payloadPublication>`)
//! - NeTEx Public Transport Network Timetable Exchange XML (`<PublicationDelivery>`)
//! - SIRI Service Interface for Real-time Information XML (`<Siri>`)

use roxmltree::Node;

use crate::{
    error::GovXmlError,
    ir::{DocKind, GovDocument, KeyValue, TableSection},
    xml_util::{
        DEFAULT_MAX_FIELDS, ParsedXml, PreparedXml, collect_leaf_fields, first_descendant_text,
        looks_like_xml, sniff_head, truncate_chars,
    },
};

const MAX_ROWS: usize = 200;

/// Return true if bytes represent a DATEX II, NeTEx, or SIRI XML document.
pub fn is_transit_its_xml(data: &[u8]) -> bool {
    if !looks_like_xml(data) {
        return false;
    }
    let head = sniff_head(data, 4096);
    is_datex2_head(&head) || is_netex_head(&head) || is_siri_head(&head)
}

fn is_datex2_head(head: &str) -> bool {
    head.contains("datex2.eu/schema")
        || head.contains("<d2LogicalModel")
        || head.contains(":d2LogicalModel")
        || head.contains("<payloadPublication")
}

fn is_netex_head(head: &str) -> bool {
    head.contains("netex.org.uk/netex")
        || (head.contains("<PublicationDelivery") && head.contains("netex"))
}

fn is_siri_head(head: &str) -> bool {
    head.contains("siri.org.uk/siri") || head.contains("<Siri") || head.contains(":Siri")
}

/// Inspect a DATEX II, NeTEx, or SIRI XML document into a [`GovDocument`].
pub fn inspect(data: &[u8]) -> Result<GovDocument, GovXmlError> {
    let prepared = PreparedXml::from_bytes(data)?;
    let parsed = prepared.parse(data)?;
    inspect_parsed(&parsed)
}

/// Inspect a pre-parsed transit / ITS XML document.
pub(crate) fn inspect_parsed(parsed: &ParsedXml<'_>) -> Result<GovDocument, GovXmlError> {
    let root = parsed.root();
    let root_name = root.tag_name().name();
    let namespace = root.tag_name().namespace().map(str::to_owned);
    let stylesheet_href = parsed.stylesheet_href.map(str::to_owned);
    let signatures = parsed.signatures();
    let head = sniff_head(parsed.bytes, 4096);

    let (title, metadata, sections) = if is_datex2_head(&head) {
        inspect_datex2(root)
    } else if is_netex_head(&head) {
        inspect_netex(root)
    } else {
        inspect_siri(root)
    };

    let fields = collect_leaf_fields(root, DEFAULT_MAX_FIELDS, false);

    Ok(GovDocument {
        kind: DocKind::TransitItsXml,
        format_id: Some("transit-its-xml".into()),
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

fn inspect_datex2(root: Node<'_, '_>) -> (String, Vec<KeyValue>, Vec<TableSection>) {
    let country = first_descendant_text(root, &["country"]);
    let national_id = first_descendant_text(root, &["nationalIdentifier"]);
    let pub_time = first_descendant_text(root, &["publicationTime"]);
    let title = match (country.as_deref(), national_id.as_deref()) {
        (Some(c), Some(id)) => format!("DATEX II 道路交通・規制情報 XML（{c} / {id}）"),
        (Some(c), None) => format!("DATEX II 道路交通・規制情報 XML（{c}）"),
        _ => "DATEX II 道路交通・規制情報 XML".to_owned(),
    };
    let mut metadata = vec![KeyValue {
        label: "規格".into(),
        value: "DATEX II (CEN/TS 16157)".into(),
    }];
    push_kv(
        &mut metadata,
        "モデルバージョン",
        root.attribute("modelBaseVersion").map(str::to_owned),
    );
    push_kv(&mut metadata, "発行国", country);
    push_kv(&mut metadata, "発行機関ID", national_id);
    push_kv(&mut metadata, "配信日時", pub_time);

    let mut rows = Vec::new();
    for rec in root
        .descendants()
        .filter(|n| n.is_element() && n.tag_name().name() == "situationRecord")
        .take(MAX_ROWS)
    {
        let id = rec.attribute("id").unwrap_or("-").to_owned();
        let rec_type = rec
            .attributes()
            .find(|a| a.name() == "type")
            .map(|a| a.value().to_owned())
            .unwrap_or_else(|| "-".into());
        let severity = first_descendant_text(rec, &["severity", "overallSeverity"])
            .unwrap_or_else(|| "-".into());
        let start =
            first_descendant_text(rec, &["overallStartTime", "situationRecordCreationTime"])
                .unwrap_or_else(|| "-".into());
        let comment = first_descendant_text(rec, &["value", "roadName", "roadNumber"])
            .unwrap_or_else(|| "-".into());
        rows.push(vec![
            id,
            rec_type,
            severity,
            start,
            truncate_chars(&comment, 80),
        ]);
    }
    let mut sections = Vec::new();
    if !rows.is_empty() {
        sections.push(TableSection {
            title: "道路事象・交通規制一覧 (situationRecord)".into(),
            headers: vec![
                "ID".into(),
                "事象種別".into(),
                "重大度".into(),
                "開始日時".into(),
                "内容・路線".into(),
            ],
            rows,
        });
    }
    (title, metadata, sections)
}

fn inspect_netex(root: Node<'_, '_>) -> (String, Vec<KeyValue>, Vec<TableSection>) {
    let desc = first_descendant_text(root, &["Description", "Name"]);
    let title = match desc.as_deref() {
        Some(d) => format!(
            "NeTEx 公共交通ネットワーク・時刻表 XML（{}）",
            truncate_chars(d, 50)
        ),
        None => "NeTEx 公共交通ネットワーク・時刻表 XML".to_owned(),
    };
    let mut metadata = vec![KeyValue {
        label: "規格".into(),
        value: "NeTEx (Network Timetable Exchange)".into(),
    }];
    push_kv(
        &mut metadata,
        "配信日時",
        first_descendant_text(root, &["PublicationTimestamp"]),
    );
    push_kv(
        &mut metadata,
        "事業者・配信元",
        first_descendant_text(root, &["ParticipantRef"]),
    );
    push_kv(&mut metadata, "説明", desc.map(|s| truncate_chars(&s, 140)));

    let mut sections = Vec::new();
    let mut line_rows = Vec::new();
    for line in root
        .descendants()
        .filter(|n| n.is_element() && n.tag_name().name() == "Line")
        .take(MAX_ROWS)
    {
        let id = line.attribute("id").unwrap_or("-").to_owned();
        let name = first_descendant_text(line, &["Name"]).unwrap_or_else(|| "-".into());
        let mode = first_descendant_text(line, &["TransportMode"]).unwrap_or_else(|| "-".into());
        let code = first_descendant_text(line, &["PublicCode"]).unwrap_or_else(|| "-".into());
        line_rows.push(vec![id, code, name, mode]);
    }
    if !line_rows.is_empty() {
        sections.push(TableSection {
            title: "路線一覧 (Line)".into(),
            headers: vec![
                "ID".into(),
                "路線コード".into(),
                "路線名".into(),
                "輸送モード".into(),
            ],
            rows: line_rows,
        });
    }

    let mut stop_rows = Vec::new();
    for stop in root
        .descendants()
        .filter(|n| n.is_element() && n.tag_name().name() == "StopPlace")
        .take(MAX_ROWS)
    {
        let id = stop.attribute("id").unwrap_or("-").to_owned();
        let name = first_descendant_text(stop, &["Name"]).unwrap_or_else(|| "-".into());
        let mode = first_descendant_text(stop, &["TransportMode"]).unwrap_or_else(|| "-".into());
        stop_rows.push(vec![id, name, mode]);
    }
    if !stop_rows.is_empty() {
        sections.push(TableSection {
            title: "駅・停留所一覧 (StopPlace)".into(),
            headers: vec!["ID".into(), "名称".into(), "輸送モード".into()],
            rows: stop_rows,
        });
    }

    (title, metadata, sections)
}

fn inspect_siri(root: Node<'_, '_>) -> (String, Vec<KeyValue>, Vec<TableSection>) {
    let producer = first_descendant_text(root, &["ProducerRef"]);
    let title = match producer.as_deref() {
        Some(p) => format!("SIRI リアルタイム公共交通運行情報 XML（{p}）"),
        None => "SIRI リアルタイム公共交通運行情報 XML".to_owned(),
    };
    let mut metadata = vec![KeyValue {
        label: "規格".into(),
        value: "SIRI (Service Interface for Real-time Information)".into(),
    }];
    push_kv(
        &mut metadata,
        "バージョン",
        root.attribute("version").map(str::to_owned),
    );
    push_kv(&mut metadata, "配信元 (ProducerRef)", producer);
    push_kv(
        &mut metadata,
        "応答日時",
        first_descendant_text(root, &["ResponseTimestamp"]),
    );

    let mut rows = Vec::new();
    for mvj in root
        .descendants()
        .filter(|n| n.is_element() && n.tag_name().name() == "MonitoredVehicleJourney")
        .take(MAX_ROWS)
    {
        let line = first_descendant_text(mvj, &["PublishedLineName", "LineRef"])
            .unwrap_or_else(|| "-".into());
        let dest = first_descendant_text(mvj, &["DestinationName", "DestinationRef"])
            .unwrap_or_else(|| "-".into());
        let stop = first_descendant_text(mvj, &["StopPointName", "StopPointRef"])
            .unwrap_or_else(|| "-".into());
        let expected = first_descendant_text(
            mvj,
            &[
                "ExpectedArrivalTime",
                "ExpectedDepartureTime",
                "AimedArrivalTime",
            ],
        )
        .unwrap_or_else(|| "-".into());
        let delay = first_descendant_text(mvj, &["Delay", "DepartureStatus", "ArrivalStatus"])
            .unwrap_or_else(|| "-".into());
        rows.push(vec![line, dest, stop, expected, delay]);
    }
    let mut sections = Vec::new();
    if !rows.is_empty() {
        sections.push(TableSection {
            title: "リアルタイム運行・接近情報 (MonitoredVehicleJourney)".into(),
            headers: vec![
                "路線".into(),
                "行先".into(),
                "駅・停留所".into(),
                "到着・発車予測".into(),
                "遅延・状況".into(),
            ],
            rows,
        });
    }
    (title, metadata, sections)
}

fn push_kv(meta: &mut Vec<KeyValue>, label: &str, value: Option<String>) {
    if let Some(v) = value {
        let trimmed = v.trim();
        if !trimmed.is_empty() {
            meta.push(KeyValue {
                label: label.into(),
                value: trimmed.to_owned(),
            });
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_and_inspects_datex2_and_siri() {
        let datex = r#"<?xml version="1.0" encoding="UTF-8"?>
<d2LogicalModel xmlns="http://datex2.eu/schema/2/2_0" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" modelBaseVersion="2">
  <payloadPublication xsi:type="SituationPublication">
    <publicationTime>2026-12-28T09:00:00Z</publicationTime>
    <publicationCreator><country>jp</country><nationalIdentifier>JARTIC</nationalIdentifier></publicationCreator>
    <situation id="SIT-001">
      <situationRecord id="REC-001" xsi:type="RoadOrCarriagewayOrLaneManagement">
        <severity>high</severity>
        <validity><validityTimeSpecification><overallStartTime>2026-12-28T08:30:00Z</overallStartTime></validityTimeSpecification></validity>
        <generalPublicComment><comment><values><value lang="ja">首都高都心環状線 通行止</value></values></comment></generalPublicComment>
      </situationRecord>
    </situation>
  </payloadPublication>
</d2LogicalModel>"#.as_bytes();
        assert!(is_transit_its_xml(datex));
        let doc = inspect(datex).expect("inspect datex2");
        assert_eq!(doc.kind, DocKind::TransitItsXml);
        assert!(doc.title.contains("JARTIC"));
        assert_eq!(doc.sections[0].rows[0][0], "REC-001");
    }
}
