// SPDX-License-Identifier: MIT OR Apache-2.0

//! Reader for Geospatial Metadata, OGC Service Capabilities / SensorML, Maritime Hydrography,
//! and Japanese Public Survey / Cadastral Survey XML:
//! - ISO 19115 / ISO 19139 / GSI JMP 2.0 Geospatial Metadata (`<MD_Metadata>`) with bounding-box SVG preview
//! - OGC WFS / WMS / WMTS / WCS `GetCapabilities`, SensorML, and O&M (`OM_Observation`)
//! - IHO S-100 / S-101 / S-124 Navigational Warnings GML & IMO FAL Port Call XML
//! - Japanese Public Survey Product Specifications & Cadastral Survey XML (公共測量成果・地籍調査)

use roxmltree::Node;

use crate::{
    error::GovXmlError,
    ir::{DocKind, GovDocument, KeyValue, TableSection},
    xml_util::{
        DEFAULT_MAX_FIELDS, ParsedXml, PreparedXml, collect_leaf_fields, collect_text, escape_xml,
        first_descendant_text, looks_like_xml, sniff_head, truncate_chars,
    },
};

const MAX_ROWS: usize = 200;

/// Return true if bytes represent ISO 19115/19139 (JMP 2.0), OGC Capabilities / SensorML / O&M,
/// IHO S-100 / IMO FAL, or Japanese public/cadastral survey XML.
pub fn is_geo_metadata_ogc_xml(data: &[u8]) -> bool {
    if !looks_like_xml(data) {
        return false;
    }
    let head = sniff_head(data, 4096);
    is_iso19115_head(&head)
        || is_ogc_service_head(&head)
        || is_maritime_head(&head)
        || is_jp_survey_head(&head)
}

fn is_iso19115_head(head: &str) -> bool {
    head.contains("http://www.isotc211.org/2005/gmd")
        || head.contains("http://standards.iso.org/iso/19115/-3/")
        || head.contains("zgate.gsi.go.jp/ch/jmp")
        || head.contains("<MD_Metadata")
        || head.contains(":MD_Metadata")
}

fn is_ogc_service_head(head: &str) -> bool {
    head.contains("<WFS_Capabilities")
        || head.contains(":WFS_Capabilities")
        || head.contains("<WMS_Capabilities")
        || head.contains(":WMS_Capabilities")
        || head.contains("<WMT_MS_Capabilities")
        || (head.contains("<Capabilities") && head.contains("opengis.net/"))
        || head.contains("opengis.net/sensorml")
        || head.contains("opengis.net/om/")
        || head.contains("<OM_Observation")
        || head.contains(":OM_Observation")
}

fn is_maritime_head(head: &str) -> bool {
    head.contains("http://www.iho.int/S100")
        || head.contains("http://www.iho.int/S124")
        || head.contains("http://www.iho.int/S101")
        || head.contains("<S124:Dataset")
        || head.contains("<S100:Dataset")
        || head.contains("<NavigationalWarning")
        || head.contains("imo.org/fal")
        || head.contains("<FALReport")
}

fn is_jp_survey_head(head: &str) -> bool {
    head.contains("<地籍調査")
        || head.contains("<公共測量")
        || head.contains("<製品仕様書")
        || head.contains("<数値地形図")
        || head.contains("<CadastralSurvey")
}

/// Inspect a geospatial metadata, OGC service/sensor, maritime, or survey XML into a [`GovDocument`].
pub fn inspect(data: &[u8]) -> Result<GovDocument, GovXmlError> {
    let prepared = PreparedXml::from_bytes(data)?;
    let parsed = prepared.parse(data)?;
    inspect_parsed(&parsed)
}

/// Inspect a pre-parsed geospatial metadata / OGC / maritime XML document.
pub(crate) fn inspect_parsed(parsed: &ParsedXml<'_>) -> Result<GovDocument, GovXmlError> {
    let root = parsed.root();
    let root_name = root.tag_name().name();
    let namespace = root.tag_name().namespace().map(str::to_owned);
    let stylesheet_href = parsed.stylesheet_href.map(str::to_owned);
    let signatures = parsed.signatures();
    let head = sniff_head(parsed.bytes, 4096);

    let (title, metadata, sections, preview_svg) = if is_iso19115_head(&head) {
        inspect_iso19115(root)
    } else if is_ogc_service_head(&head) {
        inspect_ogc_service(root)
    } else if is_maritime_head(&head) {
        inspect_maritime(root)
    } else {
        inspect_jp_survey(root)
    };

    let fields = collect_leaf_fields(root, DEFAULT_MAX_FIELDS, false);

    Ok(GovDocument {
        kind: DocKind::GeoMetadataOgc,
        format_id: Some("geo-metadata-ogc".into()),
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

fn inspect_iso19115(
    root: Node<'_, '_>,
) -> (String, Vec<KeyValue>, Vec<TableSection>, Option<String>) {
    let is_jmp = root
        .namespaces()
        .any(|ns| ns.uri().contains("gsi.go.jp/ch/jmp"))
        || first_descendant_text(root, &["metadataStandardName"])
            .is_some_and(|s| s.contains("JMP"));
    let ds_title = root
        .descendants()
        .find(|n| n.is_element() && n.tag_name().name() == "title")
        .and_then(|t| {
            first_descendant_text(t, &["CharacterString"]).or_else(|| Some(collect_text(t)))
        })
        .filter(|s| !s.is_empty());
    let base = if is_jmp {
        "国土地理院 JMP 2.0 地理空間情報メタデータ XML"
    } else {
        "ISO 19115 / ISO 19139 地理空間情報メタデータ XML"
    };
    let title = match ds_title.as_deref() {
        Some(t) => format!("{base}（{}）", truncate_chars(t, 60)),
        None => base.to_owned(),
    };

    let mut metadata = Vec::new();
    push_kv(&mut metadata, "データセット名", ds_title);
    push_kv(
        &mut metadata,
        "ファイル識別子",
        extract_gmd_string(root, "fileIdentifier"),
    );
    push_kv(
        &mut metadata,
        "メタデータ標準",
        extract_gmd_string(root, "metadataStandardName"),
    );
    push_kv(
        &mut metadata,
        "作成・更新日",
        first_descendant_text(root, &["Date", "DateTime", "dateStamp"]),
    );
    push_kv(
        &mut metadata,
        "作成機関",
        extract_gmd_string(root, "organisationName"),
    );
    push_kv(
        &mut metadata,
        "参照座標系 (CRS)",
        extract_gmd_string(root, "code"),
    );
    push_kv(
        &mut metadata,
        "要約",
        extract_gmd_string(root, "abstract").map(|s| truncate_chars(&s, 200)),
    );

    let west = extract_decimal(root, "westBoundLongitude");
    let east = extract_decimal(root, "eastBoundLongitude");
    let south = extract_decimal(root, "southBoundLatitude");
    let north = extract_decimal(root, "northBoundLatitude");
    let preview_svg = if let (Some(w), Some(e), Some(s), Some(n)) = (west, east, south, north) {
        push_kv(
            &mut metadata,
            "地理的範囲 (BBOX)",
            Some(format!("東経 {w:.4}〜{e:.4} / 北緯 {s:.4}〜{n:.4}")),
        );
        Some(render_bbox_svg(w, e, s, n))
    } else {
        None
    };

    let mut sections = Vec::new();
    let mut online_rows = Vec::new();
    for res in root
        .descendants()
        .filter(|n| n.is_element() && n.tag_name().name() == "CI_OnlineResource")
        .take(MAX_ROWS)
    {
        let url =
            first_descendant_text(res, &["URL", "CharacterString"]).unwrap_or_else(|| "-".into());
        let name = extract_gmd_string(res, "name").unwrap_or_else(|| "-".into());
        let proto = extract_gmd_string(res, "protocol").unwrap_or_else(|| "-".into());
        online_rows.push(vec![name, proto, url]);
    }
    if !online_rows.is_empty() {
        sections.push(TableSection {
            title: "配信・オンラインリソース一覧 (CI_OnlineResource)".into(),
            headers: vec!["名称".into(), "プロトコル".into(), "URL".into()],
            rows: online_rows,
        });
    }

    (title, metadata, sections, preview_svg)
}

fn inspect_ogc_service(
    root: Node<'_, '_>,
) -> (String, Vec<KeyValue>, Vec<TableSection>, Option<String>) {
    let root_name = root.tag_name().name();
    let svc_title = first_descendant_text(root, &["Title", "name"]);
    let kind_label = match root_name {
        "WFS_Capabilities" => "OGC WFS サービス定義 (GetCapabilities)",
        "WMS_Capabilities" | "WMT_MS_Capabilities" => "OGC WMS 地図配信定義 (GetCapabilities)",
        "OM_Observation" => "OGC O&M 観測データ XML (OM_Observation)",
        n if n.contains("Sensor") || n.contains("PhysicalSystem") => {
            "OGC SensorML センサー定義 XML"
        }
        _ => "OGC 地理空間サービス定義 (Capabilities)",
    };
    let title = match svc_title.as_deref() {
        Some(t) => format!("{kind_label}（{}）", truncate_chars(t, 60)),
        None => kind_label.to_owned(),
    };

    let mut metadata = Vec::new();
    push_kv(&mut metadata, "サービス名", svc_title);
    push_kv(
        &mut metadata,
        "バージョン",
        root.attribute("version").map(str::to_owned),
    );
    push_kv(
        &mut metadata,
        "提供機関",
        first_descendant_text(root, &["ProviderName", "ContactOrganization"]),
    );
    push_kv(
        &mut metadata,
        "サービス種別",
        first_descendant_text(root, &["ServiceType"]),
    );
    push_kv(
        &mut metadata,
        "概要",
        first_descendant_text(root, &["Abstract", "description"]).map(|s| truncate_chars(&s, 200)),
    );

    let mut sections = Vec::new();
    let mut layer_rows = Vec::new();
    for item in root
        .descendants()
        .filter(|n| {
            n.is_element()
                && matches!(
                    n.tag_name().name(),
                    "FeatureType" | "Layer" | "CoverageSummary" | "OM_Observation"
                )
        })
        .take(MAX_ROWS)
    {
        let name = first_descendant_text(item, &["Name", "Identifier", "identifier"])
            .unwrap_or_else(|| "-".into());
        let ltitle = first_descendant_text(item, &["Title", "observedProperty"])
            .unwrap_or_else(|| "-".into());
        let crs =
            first_descendant_text(item, &["DefaultCRS", "DefaultSRS", "CRS", "SRS", "result"])
                .unwrap_or_else(|| "-".into());
        if name != "-" || ltitle != "-" {
            layer_rows.push(vec![name, truncate_chars(&ltitle, 60), crs]);
        }
    }
    if !layer_rows.is_empty() {
        sections.push(TableSection {
            title: "レイヤ・地物型・観測一覧".into(),
            headers: vec![
                "識別子 / Name".into(),
                "タイトル / 項目".into(),
                "CRS / 値".into(),
            ],
            rows: layer_rows,
        });
    }

    (title, metadata, sections, None)
}

fn inspect_maritime(
    root: Node<'_, '_>,
) -> (String, Vec<KeyValue>, Vec<TableSection>, Option<String>) {
    let is_fal = root.tag_name().name().contains("FAL")
        || root.namespaces().any(|ns| ns.uri().contains("imo.org/fal"));
    let ds_title = first_descendant_text(
        root,
        &[
            "datasetTitle",
            "warningIdentifier",
            "VesselName",
            "ShipName",
        ],
    );
    let base = if is_fal {
        "IMO FAL 港湾入出港手続 XML"
    } else {
        "IHO S-100 / S-124 電子海図・航行警報 GML"
    };
    let title = match ds_title.as_deref() {
        Some(t) => format!("{base}（{t}）"),
        None => base.to_owned(),
    };

    let mut metadata = Vec::new();
    push_kv(&mut metadata, "タイトル・識別子", ds_title);
    push_kv(
        &mut metadata,
        "製品仕様",
        first_descendant_text(root, &["productSpecification", "datasetFileIdentifier"]),
    );
    push_kv(
        &mut metadata,
        "発行機関",
        first_descendant_text(root, &["producingAgency", "agencyResponsibleForProduction"]),
    );
    push_kv(
        &mut metadata,
        "発行日時",
        first_descendant_text(
            root,
            &["datasetReferenceDate", "publicationTime", "IssueDateTime"],
        ),
    );
    push_kv(
        &mut metadata,
        "IMO 番号",
        first_descendant_text(root, &["IMONumber", "IMO"]),
    );

    let mut sections = Vec::new();
    let mut rows = Vec::new();
    for item in root
        .descendants()
        .filter(|n| {
            n.is_element()
                && matches!(
                    n.tag_name().name(),
                    "NavigationalWarningFeaturePart"
                        | "NavigationalWarning"
                        | "NavwarnPreamble"
                        | "PortCall"
                        | "member"
                )
        })
        .take(MAX_ROWS)
    {
        let id = item
            .attributes()
            .find(|a| a.name() == "id")
            .map(|a| a.value().to_owned())
            .or_else(|| first_descendant_text(item, &["warningNumber", "PortCode"]))
            .unwrap_or_else(|| "-".into());
        let kind =
            first_descendant_text(item, &["warningType", "navwarnTypeGeneral", "CallPurpose"])
                .unwrap_or_else(|| item.tag_name().name().to_owned());
        let text = first_descendant_text(item, &["text", "warningInformation", "PortName"])
            .unwrap_or_else(|| "-".into());
        rows.push(vec![id, kind, truncate_chars(&text, 100)]);
    }
    if !rows.is_empty() {
        sections.push(TableSection {
            title: if is_fal {
                "港湾・船舶申告明細"
            } else {
                "航行警報・海図地物一覧"
            }
            .into(),
            headers: vec!["ID / 番号".into(), "区分".into(), "内容".into()],
            rows,
        });
    }

    (title, metadata, sections, None)
}

fn inspect_jp_survey(
    root: Node<'_, '_>,
) -> (String, Vec<KeyValue>, Vec<TableSection>, Option<String>) {
    let root_name = root.tag_name().name();
    let area = first_descendant_text(
        root,
        &["地区名", "調査地区名", "測量地域", "事業名", "図葉名"],
    );
    let base = if root_name.contains("地籍") || root_name.contains("Cadastral") {
        "地籍調査成果 XML"
    } else {
        "公共測量成果・JPGIS 製品仕様書 XML"
    };
    let title = match area.as_deref() {
        Some(a) => format!("{base}（{a}）"),
        None => base.to_owned(),
    };

    let mut metadata = Vec::new();
    for (tags, label) in [
        (
            &["調査地区名", "地区名", "測量地域", "事業名"][..],
            "調査・測量地区",
        ),
        (&["実施主体", "計画機関", "測量機関"][..], "実施・計画機関"),
        (&["測地系", "座標系番号", "座標系"][..], "測地系・座標系"),
        (&["縮尺", "地図情報レベル"][..], "縮尺・地図情報レベル"),
        (
            &["認証年月日", "成果年月日", "作成年月日"][..],
            "作成・認証年月日",
        ),
    ] {
        push_kv(&mut metadata, label, first_descendant_text(root, tags));
    }

    let mut sections = Vec::new();
    let mut rows = Vec::new();
    for pt in root
        .descendants()
        .filter(|n| {
            n.is_element()
                && matches!(
                    n.tag_name().name(),
                    "筆界点" | "基準点" | "地番" | "筆情報" | "図郭"
                )
        })
        .take(MAX_ROWS)
    {
        let id = first_descendant_text(pt, &["点番号", "点名", "地番", "図葉番号"])
            .unwrap_or_else(|| "-".into());
        let x = first_descendant_text(pt, &["X座標", "X", "地目"]).unwrap_or_else(|| "-".into());
        let y = first_descendant_text(pt, &["Y座標", "Y", "地積"]).unwrap_or_else(|| "-".into());
        let note =
            first_descendant_text(pt, &["精度区分", "等級", "備考"]).unwrap_or_else(|| "-".into());
        rows.push(vec![pt.tag_name().name().to_owned(), id, x, y, note]);
    }
    if !rows.is_empty() {
        sections.push(TableSection {
            title: "測量点・筆情報一覧".into(),
            headers: vec![
                "種別".into(),
                "点名 / 地番".into(),
                "X座標 / 地目".into(),
                "Y座標 / 地積".into(),
                "等級・備考".into(),
            ],
            rows,
        });
    }

    (title, metadata, sections, None)
}

fn extract_gmd_string(root: Node<'_, '_>, container: &str) -> Option<String> {
    root.descendants()
        .find(|n| n.is_element() && n.tag_name().name() == container)
        .and_then(|node| {
            first_descendant_text(node, &["CharacterString", "Anchor"]).or_else(|| {
                let t = collect_text(node);
                (!t.is_empty()).then_some(t)
            })
        })
}

fn extract_decimal(root: Node<'_, '_>, container: &str) -> Option<f64> {
    root.descendants()
        .find(|n| n.is_element() && n.tag_name().name() == container)
        .and_then(|node| {
            first_descendant_text(node, &["Decimal"]).or_else(|| Some(collect_text(node)))
        })
        .and_then(|s| s.trim().parse::<f64>().ok())
        .filter(|v| v.is_finite())
}

fn render_bbox_svg(west: f64, east: f64, south: f64, north: f64) -> String {
    let label_nw = escape_xml(&format!("N {north:.3}°, E {west:.3}°"));
    let label_se = escape_xml(&format!("N {south:.3}°, E {east:.3}°"));
    format!(
        r##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 360 200" width="360" height="200" role="img" aria-label="Geographic Bounding Box">
  <rect x="0" y="0" width="360" height="200" fill="#f8fafc" stroke="#cbd5e1"/>
  <rect x="70" y="45" width="220" height="110" fill="#dbeafe" fill-opacity="0.7" stroke="#2563eb" stroke-width="2"/>
  <text x="72" y="38" font-size="11" fill="#1e293b">{label_nw}</text>
  <text x="290" y="172" font-size="11" text-anchor="end" fill="#1e293b">{label_se}</text>
  <text x="336" y="24" font-size="11" font-weight="bold" fill="#334155">N ↑</text>
</svg>"##
    )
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
    fn detects_and_inspects_iso19139_jmp_metadata_with_bbox_svg() {
        let xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<MD_Metadata xmlns="http://www.isotc211.org/2005/gmd" xmlns:gco="http://www.isotc211.org/2005/gco">
  <fileIdentifier><gco:CharacterString>GSI-JMP-2026-0001</gco:CharacterString></fileIdentifier>
  <metadataStandardName><gco:CharacterString>JMP 2.0</gco:CharacterString></metadataStandardName>
  <identificationInfo>
    <MD_DataIdentification>
      <citation><CI_Citation><title><gco:CharacterString>千代田区基盤地図情報メタデータ</gco:CharacterString></title></CI_Citation></citation>
      <extent><EX_Extent><geographicElement><EX_GeographicBoundingBox>
        <westBoundLongitude><gco:Decimal>139.730</gco:Decimal></westBoundLongitude>
        <eastBoundLongitude><gco:Decimal>139.780</gco:Decimal></eastBoundLongitude>
        <southBoundLatitude><gco:Decimal>35.670</gco:Decimal></southBoundLatitude>
        <northBoundLatitude><gco:Decimal>35.705</gco:Decimal></northBoundLatitude>
      </EX_GeographicBoundingBox></geographicElement></EX_Extent></extent>
    </MD_DataIdentification>
  </identificationInfo>
</MD_Metadata>"#.as_bytes();

        assert!(is_geo_metadata_ogc_xml(xml));
        let doc = inspect(xml).expect("inspect iso19139");
        assert_eq!(doc.kind, DocKind::GeoMetadataOgc);
        assert!(doc.title.contains("JMP 2.0"));
        assert!(
            doc.preview_svg
                .as_deref()
                .is_some_and(|s| s.contains("<svg"))
        );
    }

    #[test]
    fn detects_and_inspects_ogc_wfs_capabilities() {
        let xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<wfs:WFS_Capabilities version="2.0.0" xmlns:wfs="http://www.opengis.net/wfs/2.0" xmlns:ows="http://www.opengis.net/ows/1.1">
  <ows:ServiceIdentification>
    <ows:Title>国土地理院テストWFS</ows:Title>
    <ows:ServiceType>WFS</ows:ServiceType>
  </ows:ServiceIdentification>
  <wfs:FeatureTypeList>
    <wfs:FeatureType>
      <wfs:Name>gsi:BldA</wfs:Name>
      <wfs:Title>建築物の外周線</wfs:Title>
      <wfs:DefaultCRS>urn:ogc:def:crs:EPSG::6668</wfs:DefaultCRS>
    </wfs:FeatureType>
  </wfs:FeatureTypeList>
</wfs:WFS_Capabilities>"#.as_bytes();
        assert!(is_geo_metadata_ogc_xml(xml));
        let doc = inspect(xml).expect("inspect wfs");
        assert_eq!(doc.sections[0].rows[0][0], "gsi:BldA");
    }
}
