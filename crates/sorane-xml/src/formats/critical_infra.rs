// SPDX-License-Identifier: MIT OR Apache-2.0

//! Reader for Critical Infrastructure, Power Grid Control, Railway, and Autonomous HD-Map XML:
//! - IEC 61850 SCL (Substation Configuration Language: `.scd` / `.cid` / `.icd`, `<SCL>`)
//! - IEC 61970 CGMES / CIM RDF/XML (Power Grid Topology Model)
//! - railML 2.x / 3.x (Railway Infrastructure, Timetable & Rollingstock XML)
//! - ASAM OpenDRIVE (`.xodr`, Autonomous Driving HD Road Network XML with 2D SVG plan preview)

use std::{collections::BTreeMap, fmt::Write as _};

use roxmltree::Node;

use crate::{
    error::GovXmlError,
    ir::{DocKind, GovDocument, KeyValue, TableSection},
    xml_util::{
        DEFAULT_MAX_FIELDS, ParsedXml, PreparedXml, collect_leaf_fields, first_descendant_text,
        looks_like_xml, sniff_head,
    },
};

const MAX_ROWS: usize = 200;

/// Return true if bytes represent IEC 61850 SCL, IEC 61970 CGMES/CIM, railML, or ASAM OpenDRIVE.
pub fn is_critical_infra_xml(data: &[u8]) -> bool {
    if !looks_like_xml(data) {
        return false;
    }
    let head = sniff_head(data, 4096);
    is_scl_head(&head) || is_cim_head(&head) || is_railml_head(&head) || is_opendrive_head(&head)
}

fn is_scl_head(head: &str) -> bool {
    head.contains("http://www.iec.ch/61850/2003/SCL")
        || (head.contains("<SCL") && (head.contains("<Header") || head.contains("<IED")))
}

fn is_cim_head(head: &str) -> bool {
    head.contains("iec.ch/TC57/") && (head.contains("<rdf:RDF") || head.contains("<RDF"))
}

fn is_railml_head(head: &str) -> bool {
    head.contains("railml.org/schemas/") || head.contains("<railml") || head.contains("<railML")
}

fn is_opendrive_head(head: &str) -> bool {
    head.contains("<OpenDRIVE")
}

/// Inspect a critical infrastructure XML document into a [`GovDocument`].
pub fn inspect(data: &[u8]) -> Result<GovDocument, GovXmlError> {
    let prepared = PreparedXml::from_bytes(data)?;
    let parsed = prepared.parse(data)?;
    inspect_parsed(&parsed)
}

/// Inspect a pre-parsed critical infrastructure XML document.
pub(crate) fn inspect_parsed(parsed: &ParsedXml<'_>) -> Result<GovDocument, GovXmlError> {
    let root = parsed.root();
    let root_name = root.tag_name().name();
    let namespace = root.tag_name().namespace().map(str::to_owned);
    let stylesheet_href = parsed.stylesheet_href.map(str::to_owned);
    let signatures = parsed.signatures();
    let head = sniff_head(parsed.bytes, 4096);

    let (title, metadata, sections, preview_svg) = if is_scl_head(&head) {
        inspect_scl(root)
    } else if is_cim_head(&head) {
        inspect_cim(root)
    } else if is_railml_head(&head) {
        inspect_railml(root)
    } else {
        inspect_opendrive(root)
    };

    let fields = collect_leaf_fields(root, DEFAULT_MAX_FIELDS, false);

    Ok(GovDocument {
        kind: DocKind::CriticalInfraXml,
        format_id: Some("critical-infra-xml".into()),
        title,
        root_element: root_name.to_owned(),
        namespace,
        stylesheet_href,
        metadata,
        sections,
        fields,
        package_entries: Vec::new(),
        signatures,
        preview_svg,
        diagnostics: Vec::new(),
    })
}

fn inspect_scl(root: Node<'_, '_>) -> (String, Vec<KeyValue>, Vec<TableSection>, Option<String>) {
    let header = root
        .children()
        .find(|n| n.is_element() && n.tag_name().name() == "Header");
    let hdr_id = header.and_then(|h| h.attribute("id")).map(str::to_owned);
    let title = match hdr_id.as_deref() {
        Some(id) => format!("IEC 61850 SCL 変電所構成 XML（{id}）"),
        None => "IEC 61850 SCL 変電所構成 XML".to_owned(),
    };
    let mut metadata = vec![KeyValue {
        label: "規格".into(),
        value: "IEC 61850 SCL (Substation Configuration Language)".into(),
    }];
    push_kv(
        &mut metadata,
        "SCL バージョン",
        root.attribute("version").map(str::to_owned),
    );
    push_kv(
        &mut metadata,
        "SCL リビジョン",
        root.attribute("revision").map(str::to_owned),
    );
    if let Some(h) = header {
        push_kv(&mut metadata, "ファイルID", hdr_id);
        push_kv(
            &mut metadata,
            "作成ツール (toolID)",
            h.attribute("toolID").map(str::to_owned),
        );
    }

    let mut sections = Vec::new();
    let mut ied_rows = Vec::new();
    for ied in root
        .descendants()
        .filter(|n| n.is_element() && n.tag_name().name() == "IED")
        .take(MAX_ROWS)
    {
        let name = ied.attribute("name").unwrap_or("-").to_owned();
        let mfr = ied.attribute("manufacturer").unwrap_or("-").to_owned();
        let kind = ied.attribute("type").unwrap_or("-").to_owned();
        let cfg = ied.attribute("configVersion").unwrap_or("-").to_owned();
        let ldev_count = ied
            .descendants()
            .filter(|n| n.is_element() && n.tag_name().name() == "LDevice")
            .count();
        ied_rows.push(vec![name, mfr, kind, cfg, ldev_count.to_string()]);
    }
    if !ied_rows.is_empty() {
        sections.push(TableSection {
            title: "保護・制御装置一覧 (IED)".into(),
            headers: vec![
                "IED 名".into(),
                "メーカ".into(),
                "機種 (type)".into(),
                "構成版".into(),
                "LDevice 数".into(),
            ],
            rows: ied_rows,
        });
    }

    let mut sub_rows = Vec::new();
    for sub in root
        .descendants()
        .filter(|n| n.is_element() && n.tag_name().name() == "Substation")
        .take(MAX_ROWS)
    {
        let name = sub.attribute("name").unwrap_or("-").to_owned();
        let desc = sub.attribute("desc").unwrap_or("-").to_owned();
        let vlevels = sub
            .children()
            .filter(|c| c.is_element() && c.tag_name().name() == "VoltageLevel")
            .count();
        sub_rows.push(vec![name, desc, vlevels.to_string()]);
    }
    if !sub_rows.is_empty() {
        sections.push(TableSection {
            title: "変電所構成一覧 (Substation)".into(),
            headers: vec!["変電所名".into(), "説明".into(), "電圧階級数".into()],
            rows: sub_rows,
        });
    }

    (title, metadata, sections, None)
}

fn inspect_cim(root: Node<'_, '_>) -> (String, Vec<KeyValue>, Vec<TableSection>, Option<String>) {
    let model_desc = first_descendant_text(root, &["Model.description", "IdentifiedObject.name"]);
    let title = match model_desc.as_deref() {
        Some(d) => format!("IEC 61970 CGMES / CIM 電力系統モデル RDF/XML（{d}）"),
        None => "IEC 61970 CGMES / CIM 電力系統モデル RDF/XML".to_owned(),
    };
    let mut metadata = vec![KeyValue {
        label: "規格".into(),
        value: "IEC 61970 / CGMES CIM RDF/XML".into(),
    }];
    push_kv(&mut metadata, "モデル名・説明", model_desc);
    push_kv(
        &mut metadata,
        "シナリオ時刻",
        first_descendant_text(root, &["Model.scenarioTime"]),
    );
    push_kv(
        &mut metadata,
        "作成日時",
        first_descendant_text(root, &["Model.created"]),
    );

    let mut counts: BTreeMap<&str, usize> = BTreeMap::new();
    let mut equip_rows = Vec::new();
    for el in root.children().filter(Node::is_element) {
        let local = el.tag_name().name();
        if local == "FullModel" {
            continue;
        }
        *counts.entry(local).or_insert(0) += 1;
        if equip_rows.len() < MAX_ROWS {
            let id = el
                .attributes()
                .find(|a| a.name() == "ID" || a.name() == "about")
                .map(|a| a.value().to_owned())
                .unwrap_or_else(|| "-".into());
            let name = first_descendant_text(el, &["IdentifiedObject.name", "name"])
                .unwrap_or_else(|| "-".into());
            equip_rows.push(vec![local.to_owned(), id, name]);
        }
    }

    let mut sections = Vec::new();
    if !counts.is_empty() {
        let rows = counts
            .into_iter()
            .map(|(k, v)| vec![k.to_owned(), v.to_string()])
            .collect();
        sections.push(TableSection {
            title: "CIM 電力系統オブジェクト構成".into(),
            headers: vec!["CIM クラス".into(), "件数".into()],
            rows,
        });
    }
    if !equip_rows.is_empty() {
        sections.push(TableSection {
            title: "主要系統設備一覧".into(),
            headers: vec!["クラス".into(), "rdf:ID".into(), "設備名".into()],
            rows: equip_rows,
        });
    }
    (title, metadata, sections, None)
}

fn inspect_railml(
    root: Node<'_, '_>,
) -> (String, Vec<KeyValue>, Vec<TableSection>, Option<String>) {
    let ver = root.attribute("version").map(str::to_owned);
    let doc_title = first_descendant_text(root, &["title", "name"]);
    let title = match doc_title.as_deref() {
        Some(t) => format!("railML 鉄道データ XML（{t}）"),
        None => "railML 鉄道インフラ・ダイヤ XML".to_owned(),
    };
    let mut metadata = vec![KeyValue {
        label: "規格".into(),
        value: "railML (Railway Markup Language)".into(),
    }];
    push_kv(&mut metadata, "railML バージョン", ver);
    push_kv(&mut metadata, "タイトル", doc_title);
    push_kv(
        &mut metadata,
        "作成者・機関",
        first_descendant_text(root, &["creator", "organizationalUnit"]),
    );

    let mut sections = Vec::new();
    let mut ocp_rows = Vec::new();
    for ocp in root
        .descendants()
        .filter(|n| {
            n.is_element()
                && matches!(
                    n.tag_name().name(),
                    "ocp" | "operationalPoint" | "track" | "netElement"
                )
        })
        .take(MAX_ROWS)
    {
        let id = ocp.attribute("id").unwrap_or("-").to_owned();
        let code = ocp.attribute("code").unwrap_or("-").to_owned();
        let name = ocp
            .attribute("name")
            .map(str::to_owned)
            .or_else(|| first_descendant_text(ocp, &["name"]))
            .unwrap_or_else(|| "-".into());
        ocp_rows.push(vec![ocp.tag_name().name().to_owned(), id, code, name]);
    }
    if !ocp_rows.is_empty() {
        sections.push(TableSection {
            title: "駅・運転取扱点・軌道要素一覧".into(),
            headers: vec![
                "要素種別".into(),
                "ID".into(),
                "コード".into(),
                "名称".into(),
            ],
            rows: ocp_rows,
        });
    }

    let mut train_rows = Vec::new();
    for tr in root
        .descendants()
        .filter(|n| {
            n.is_element()
                && matches!(
                    n.tag_name().name(),
                    "train" | "trainPart" | "commercialTrain"
                )
        })
        .take(MAX_ROWS)
    {
        let id = tr.attribute("id").unwrap_or("-").to_owned();
        let num = tr
            .attribute("trainNumber")
            .or_else(|| tr.attribute("code"))
            .unwrap_or("-")
            .to_owned();
        let name = tr.attribute("name").unwrap_or("-").to_owned();
        train_rows.push(vec![tr.tag_name().name().to_owned(), id, num, name]);
    }
    if !train_rows.is_empty() {
        sections.push(TableSection {
            title: "列車・ダイヤ一覧 (timetable)".into(),
            headers: vec![
                "種別".into(),
                "ID".into(),
                "列車番号".into(),
                "列車名".into(),
            ],
            rows: train_rows,
        });
    }
    (title, metadata, sections, None)
}

fn inspect_opendrive(
    root: Node<'_, '_>,
) -> (String, Vec<KeyValue>, Vec<TableSection>, Option<String>) {
    let hdr = root
        .children()
        .find(|n| n.is_element() && n.tag_name().name() == "header");
    let map_name = hdr
        .and_then(|h| h.attribute("name"))
        .filter(|s| !s.is_empty())
        .map(str::to_owned);
    let title = match map_name.as_deref() {
        Some(n) => format!("ASAM OpenDRIVE 自動運転 HD 道路地図 XML（{n}）"),
        None => "ASAM OpenDRIVE 自動運転 HD 道路地図 XML".to_owned(),
    };
    let mut metadata = vec![KeyValue {
        label: "規格".into(),
        value: "ASAM OpenDRIVE (.xodr)".into(),
    }];
    if let Some(h) = hdr {
        let rev = match (h.attribute("revMajor"), h.attribute("revMinor")) {
            (Some(maj), Some(min)) => Some(format!("{maj}.{min}")),
            _ => None,
        };
        push_kv(&mut metadata, "OpenDRIVE リビジョン", rev);
        push_kv(&mut metadata, "マップ名", map_name);
        push_kv(
            &mut metadata,
            "作成日",
            h.attribute("date").map(str::to_owned),
        );
        push_kv(
            &mut metadata,
            "ベンダー",
            h.attribute("vendor").map(str::to_owned),
        );
        push_kv(
            &mut metadata,
            "測地参照 (geoReference)",
            first_descendant_text(h, &["geoReference"]),
        );
    }

    let mut road_rows = Vec::new();
    let mut polylines: Vec<Vec<(f64, f64)>> = Vec::new();
    for road in root
        .children()
        .filter(|n| n.is_element() && n.tag_name().name() == "road")
        .take(MAX_ROWS)
    {
        let id = road.attribute("id").unwrap_or("-").to_owned();
        let name = road.attribute("name").unwrap_or("-").to_owned();
        let len = road.attribute("length").unwrap_or("-").to_owned();
        let junc = road.attribute("junction").unwrap_or("-1").to_owned();
        let lanes = road
            .descendants()
            .filter(|n| {
                n.is_element() && n.tag_name().name() == "lane" && n.attribute("id") != Some("0")
            })
            .count();
        road_rows.push(vec![id, name, len, junc, lanes.to_string()]);

        let mut pts = Vec::new();
        for geom in road
            .descendants()
            .filter(|n| n.is_element() && n.tag_name().name() == "geometry")
        {
            if let (Some(x), Some(y), Some(hdg), Some(g_len)) = (
                geom.attribute("x").and_then(|s| s.parse::<f64>().ok()),
                geom.attribute("y").and_then(|s| s.parse::<f64>().ok()),
                geom.attribute("hdg").and_then(|s| s.parse::<f64>().ok()),
                geom.attribute("length").and_then(|s| s.parse::<f64>().ok()),
            ) && x.is_finite()
                && y.is_finite()
                && hdg.is_finite()
                && g_len.is_finite()
            {
                pts.push((x, y));
                pts.push((x + g_len * hdg.cos(), y + g_len * hdg.sin()));
            }
        }
        if pts.len() >= 2 {
            polylines.push(pts);
        }
    }

    let mut sections = Vec::new();
    if !road_rows.is_empty() {
        push_kv(
            &mut metadata,
            "道路区間数 (road)",
            Some(road_rows.len().to_string()),
        );
        sections.push(TableSection {
            title: "道路ネットワーク区間一覧 (road)".into(),
            headers: vec![
                "道路ID".into(),
                "名称".into(),
                "延長 (m)".into(),
                "交差点ID".into(),
                "車線数".into(),
            ],
            rows: road_rows,
        });
    }

    let preview_svg = render_opendrive_svg(&polylines);
    (title, metadata, sections, preview_svg)
}

fn render_opendrive_svg(polylines: &[Vec<(f64, f64)>]) -> Option<String> {
    if polylines.is_empty() {
        return None;
    }
    let mut min_x = f64::INFINITY;
    let mut max_x = f64::NEG_INFINITY;
    let mut min_y = f64::INFINITY;
    let mut max_y = f64::NEG_INFINITY;
    for pl in polylines {
        for &(x, y) in pl {
            min_x = min_x.min(x);
            max_x = max_x.max(x);
            min_y = min_y.min(y);
            max_y = max_y.max(y);
        }
    }
    let span = (max_x - min_x).max(max_y - min_y).max(1.0);
    let w = 360.0_f64;
    let h = 220.0_f64;
    let pad = 24.0_f64;
    let scale = ((w - pad * 2.0) / span).min((h - pad * 2.0) / span);

    let mut svg = String::from(
        r##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 360 220" width="360" height="220" role="img" aria-label="OpenDRIVE Road Plan View">
  <rect x="0" y="0" width="360" height="220" fill="#f8fafc" stroke="#cbd5e1"/>
  <text x="336" y="20" font-size="11" font-weight="bold" fill="#334155">N ↑</text>
"##,
    );
    for pl in polylines.iter().take(120) {
        let mut d = String::new();
        for (i, &(x, y)) in pl.iter().enumerate() {
            let sx = pad + (x - min_x) * scale;
            let sy = h - pad - (y - min_y) * scale;
            let cmd = if i == 0 { 'M' } else { 'L' };
            let _ = write!(d, "{cmd}{sx:.1},{sy:.1} ");
        }
        let _ = writeln!(
            svg,
            r##"  <path d="{}" fill="none" stroke="#0f766e" stroke-width="2.2" stroke-linecap="round"/>"##,
            d.trim()
        );
    }
    svg.push_str("</svg>");
    Some(svg)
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
    fn detects_and_inspects_scl_and_opendrive() {
        let scl = r#"<?xml version="1.0" encoding="UTF-8"?>
<SCL xmlns="http://www.iec.ch/61850/2003/SCL" version="2007" revision="B">
  <Header id="SUB-TOKYO-01" toolID="SoraneSCL"/>
  <Substation name="S1" desc="千代田変電所"><VoltageLevel name="66kV"/></Substation>
  <IED name="RELAY_01" manufacturer="SoraneGrid" type="Protection" configVersion="1.0">
    <AccessPoint name="AP1"><Server><LDevice inst="PROT"/></Server></AccessPoint>
  </IED>
</SCL>"#
            .as_bytes();
        assert!(is_critical_infra_xml(scl));
        let sdoc = inspect(scl).expect("inspect scl");
        assert_eq!(sdoc.kind, DocKind::CriticalInfraXml);
        assert!(sdoc.title.contains("SUB-TOKYO-01"));

        let xodr = r#"<?xml version="1.0" encoding="UTF-8"?>
<OpenDRIVE>
  <header revMajor="1" revMinor="7" name="Shuto-Expwy-C1" date="2026-12-28"/>
  <road name="MainLine" length="120.0" id="1" junction="-1">
    <planView><geometry s="0.0" x="0.0" y="0.0" hdg="0.5" length="120.0"><line/></geometry></planView>
    <lanes><laneSection s="0.0"><right><lane id="-1" type="driving"/><lane id="-2" type="driving"/></right></laneSection></lanes>
  </road>
</OpenDRIVE>"#
            .as_bytes();
        assert!(is_critical_infra_xml(xodr));
        let odoc = inspect(xodr).expect("inspect opendrive");
        assert!(odoc.title.contains("Shuto-Expwy-C1"));
        assert!(
            odoc.preview_svg
                .as_deref()
                .is_some_and(|s| s.contains("<svg"))
        );
    }
}
