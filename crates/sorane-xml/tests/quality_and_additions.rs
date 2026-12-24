// SPDX-License-Identifier: MIT OR Apache-2.0

#![cfg(feature = "jp-gov")]

use sorane_xml::{
    DocKind, FormatRegistry, XmlParseOptions, detect_kind, inspect, inspect_with_options,
};

#[test]
fn cals_does_not_steal_landxml_or_gml_containing_drawing_or_photo() {
    let landxml = r#"<?xml version="1.0" encoding="UTF-8"?>
<LandXML xmlns="http://www.landxml.org/schema/LandXML-1.2" version="1.2">
  <Project name="ROAD_DRAWING_PHOTO_TEST"/>
  <Units><Metric linearUnit="meter"/></Units>
</LandXML>"#;
    assert_eq!(detect_kind(landxml.as_bytes()), Some(DocKind::LandXml));

    let gml = r#"<?xml version="1.0" encoding="UTF-8"?>
<!-- PHOTO & DRAWING reference -->
<Dataset xmlns="http://fgd.gsi.go.jp/spec/2008/FGD_GMLSchema" xmlns:gml="http://www.opengis.net/gml/3.2">
  <ElevPt gml:id="E1"><alti>10</alti><pos><gml:Point><gml:pos>35.68 139.76</gml:pos></gml:Point></pos></ElevPt>
</Dataset>"#;
    assert_eq!(detect_kind(gml.as_bytes()), Some(DocKind::GsiGml));
}

#[test]
fn gsi_projected_crs_and_sister_schemas_dkgd_dkgni() {
    let projected = r#"<?xml version="1.0" encoding="UTF-8"?>
<Dataset xmlns="http://dkgd.gsi.go.jp/spec/2012/DKGD_GMLSchema" xmlns:gml="http://www.opengis.net/gml/3.2">
  <BldA gml:id="B1">
    <area>
      <gml:Surface srsName="EPSG:6677"><gml:patches><gml:PolygonPatch><gml:exterior><gml:LinearRing>
        <gml:posList>-35000.0 -10000.0 -35000.0 -9900.0 -34900.0 -9900.0 -34900.0 -10000.0 -35000.0 -10000.0</gml:posList>
      </gml:LinearRing></gml:exterior></gml:PolygonPatch></gml:patches></gml:Surface>
    </area>
  </BldA>
</Dataset>"#;
    let doc = inspect(projected.as_bytes()).expect("inspect DKGD projected");
    assert_eq!(doc.kind, DocKind::GsiGml);
    assert!(doc.title.contains("数値地図（国土基本情報）"));
    let svg = doc.preview_svg.as_deref().expect("projected SVG");
    assert!(
        svg.contains(" m</text>"),
        "expected metric scale bar in SVG: {svg}"
    );

    let dkgni = r#"<?xml version="1.0" encoding="UTF-8"?>
<Dataset xmlns="http://gi.gsi.go.jp/spec/2012/DKGNI_GMLSchema" xmlns:gml="http://www.opengis.net/gml/3.2">
  <CommPt gml:id="C1"><name>霞が関</name><pos><gml:Point><gml:pos>35.675 139.752</gml:pos></gml:Point></pos></CommPt>
</Dataset>"#;
    let doc2 = inspect(dkgni.as_bytes()).expect("inspect DKGNI");
    assert_eq!(doc2.kind, DocKind::GsiGml);
    assert!(doc2.title.contains("地名情報"));
}

#[test]
fn plateau_lod1_picks_horizontal_ring_and_building_detail_attribute() {
    let xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<core:CityModel xmlns:core="http://www.opengis.net/citygml/3.0"
                xmlns:bldg="http://www.opengis.net/citygml/building/3.0"
                xmlns:gml="http://www.opengis.net/gml/3.2"
                xmlns:uro="https://www.geospatial.jp/iur/uro/3.0">
  <core:cityObjectMember>
    <bldg:Building gml:id="b1">
      <bldg:measuredHeight>25.0</bldg:measuredHeight>
      <bldg:lod1Solid>
        <!-- Vertical wall first (zero 2D area) -->
        <gml:posList>35.680 139.760 0.0 35.680 139.760 25.0 35.681 139.760 25.0 35.681 139.760 0.0 35.680 139.760 0.0</gml:posList>
        <!-- Horizontal base polygon second -->
        <gml:posList>35.680 139.760 0.0 35.680 139.762 0.0 35.682 139.762 0.0 35.682 139.760 0.0 35.680 139.760 0.0</gml:posList>
      </bldg:lod1Solid>
      <uro:bldgDetailAttribute>
        <uro:BuildingDetailAttribute>
          <uro:totalFloorArea>1234.5</uro:totalFloorArea>
          <uro:buildingStructureType>鉄筋コンクリート造</uro:buildingStructureType>
        </uro:BuildingDetailAttribute>
      </uro:bldgDetailAttribute>
    </bldg:Building>
  </core:cityObjectMember>
</core:CityModel>"#;
    let doc = inspect(xml.as_bytes()).expect("inspect citygml lod1");
    assert_eq!(doc.kind, DocKind::PlateauCityGml);
    let bldgs = doc
        .sections
        .iter()
        .find(|s| s.title == "建築物一覧")
        .unwrap();
    assert!(bldgs.rows[0][5].contains("1234.5㎡"));
    assert!(bldgs.rows[0][5].contains("鉄筋コンクリート造"));
    assert!(doc.preview_svg.as_deref().unwrap().contains("<polygon"));
}

#[test]
fn pmda_deduplicates_nested_section_tags() {
    let xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<PackIns xmlns="http://info.pmda.go.jp/namespace/prescription_drugs/package_insert">
  <ApprovalBrandName>重複テスト薬</ApprovalBrandName>
  <Warnings><Detail>警告本文</Detail><Warnings><Detail>ネスト重複</Detail></Warnings></Warnings>
  <ContraIndications><Detail>禁忌本文</Detail></ContraIndications>
</PackIns>"#;
    let doc = inspect(xml.as_bytes()).expect("inspect pmda dedup");
    let sec = doc
        .sections
        .iter()
        .find(|s| s.title == "主要添付文書項目")
        .unwrap();
    let warning_count = sec.rows.iter().filter(|r| r[0] == "1. 警告").count();
    assert_eq!(warning_count, 1);
}

#[test]
fn landxml_interpolates_center_arc_and_scales_millimeters() {
    let xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<LandXML xmlns="http://www.landxml.org/schema/LandXML-1.2" version="1.2">
  <Units><Metric linearUnit="millimeter"/></Units>
  <Alignments>
    <Alignment name="ArcLine" length="15700">
      <CoordGeom>
        <Curve rot="cw" radius="10000">
          <Start>10000 0</Start>
          <Center>0 0</Center>
          <End>0 10000</End>
        </Curve>
      </CoordGeom>
    </Alignment>
  </Alignments>
</LandXML>"#;
    let doc = inspect(xml.as_bytes()).expect("inspect landxml arc");
    let svg = doc.preview_svg.as_deref().expect("landxml svg");
    let pts_line = svg.lines().find(|l| l.contains("<polyline")).unwrap();
    let coord_count = pts_line
        .split("points=\"")
        .nth(1)
        .unwrap()
        .split('"')
        .next()
        .unwrap()
        .split_whitespace()
        .count();
    assert!(
        coord_count >= 10,
        "expected interpolated arc points, got {coord_count}"
    );
    assert!(svg.contains(" m</text>"));
}

#[test]
fn inspect_with_options_enforces_limit_and_handles_nan_coords() {
    let tiny_xml = br#"<LandXML xmlns="http://www.landxml.org/schema/LandXML-1.2"><Units><Metric/></Units></LandXML>"#;
    let opts = XmlParseOptions::default().with_max_bytes(16);
    assert!(inspect_with_options(tiny_xml, opts).is_err());

    let bad_coords = r#"<?xml version="1.0" encoding="UTF-8"?>
<Dataset xmlns="http://fgd.gsi.go.jp/spec/2008/FGD_GMLSchema" xmlns:gml="http://www.opengis.net/gml/3.2">
  <BldA gml:id="B1"><gml:posList>NaN Infinity 35.68 139.76</gml:posList></BldA>
</Dataset>"#;
    let doc = inspect(bad_coords.as_bytes()).expect("must not panic on NaN/Infinity");
    assert_eq!(doc.kind, DocKind::GsiGml);
}

#[test]
fn cap_12_and_jma_atom_feed() {
    let cap = r#"<?xml version="1.0" encoding="UTF-8"?>
<alert xmlns="urn:oasis:names:tc:emergency:cap:1.2">
  <identifier>CAP-2026-001</identifier>
  <sender>bosai@example.lg.jp</sender>
  <sent>2026-12-23T09:00:00+09:00</sent>
  <status>Actual</status>
  <msgType>Alert</msgType>
  <info>
    <event>土砂災害警戒情報</event>
    <severity>Severe</severity>
    <urgency>Immediate</urgency>
    <certainty>Observed</certainty>
    <headline>避難指示テスト</headline>
    <description>対象区域で直ちに避難してください。</description>
    <area>
      <areaDesc>テスト市北区</areaDesc>
      <polygon>35.68,139.75 35.68,139.77 35.70,139.77 35.70,139.75 35.68,139.75</polygon>
    </area>
  </info>
</alert>"#;
    let doc = inspect(cap.as_bytes()).expect("inspect CAP 1.2");
    assert_eq!(doc.kind, DocKind::LAlertCommons);
    assert!(doc.sections.iter().any(|s| s.title.contains("CAP")));
    assert!(doc.preview_svg.as_deref().unwrap().contains("<polygon"));

    let atom = r#"<?xml version="1.0" encoding="UTF-8"?>
<feed xmlns="http://www.w3.org/2005/Atom">
  <title>高頻度（随時）</title>
  <id>https://www.data.jma.go.jp/developer/xml/feed/extra.xml</id>
  <updated>2026-12-23T00:00:00Z</updated>
  <entry>
    <title>気象特別警報・警報・注意報</title>
    <id>urn:jma:1</id>
    <updated>2026-12-23T00:00:00Z</updated>
    <author><name>気象庁</name></author>
    <content>東京都の警報・注意報</content>
  </entry>
</feed>"#;
    let atom_doc = inspect(atom.as_bytes()).expect("inspect JMA Atom");
    assert_eq!(atom_doc.kind, DocKind::JmaDisaster);
    assert!(
        atom_doc
            .sections
            .iter()
            .any(|s| s.title == "防災電文フィード一覧")
    );
}

#[test]
fn iso20022_pacs008_credit_transfer() {
    let xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<Document xmlns="urn:iso:std:iso:20022:tech:xsd:pacs.008.001.08">
  <FIToFICstmrCdtTrf>
    <GrpHdr><MsgId>PACS-001</MsgId><NbOfTxs>1</NbOfTxs></GrpHdr>
    <CdtTrfTxInf>
      <PmtId><EndToEndId>E2E-123</EndToEndId></PmtId>
      <IntrBkSttlmAmt Ccy="JPY">500000</IntrBkSttlmAmt>
      <IntrBkSttlmDt>2026-12-23</IntrBkSttlmDt>
      <Dbtr><Nm>送金元株式会社</Nm></Dbtr>
      <Cdtr><Nm>受取先株式会社</Nm></Cdtr>
      <RmtInf><Ustrd>請求書#99</Ustrd></RmtInf>
    </CdtTrfTxInf>
  </FIToFICstmrCdtTrf>
</Document>"#;
    let doc = inspect(xml.as_bytes()).expect("inspect pacs.008");
    assert_eq!(doc.kind, DocKind::Iso20022);
    assert!(doc.title.contains("pacs.008"));
    let tx = doc
        .sections
        .iter()
        .find(|s| s.title.contains("CdtTrfTxInf"))
        .unwrap();
    assert_eq!(tx.rows[0][0], "E2E-123");
    assert!(tx.rows[0][1].contains("受取先株式会社"));
    assert_eq!(tx.rows[0][2], "500,000円");
}

#[test]
fn kml_and_gpx_inspection_and_no_bare_gpx_shadow() {
    assert!(!FormatRegistry::default_builtin().supports_fence_language("gpx"));
    assert!(FormatRegistry::default_builtin().supports_fence_language("kml"));
    assert!(FormatRegistry::default_builtin().supports_fence_language("gpx-xml"));

    let kml = r#"<?xml version="1.0" encoding="UTF-8"?>
<kml xmlns="http://www.opengis.net/kml/2.2">
  <Document>
    <name>ハザードマップテスト</name>
    <Placemark>
      <name>避難所A</name>
      <Point><coordinates>139.7671,35.6812,10</coordinates></Point>
    </Placemark>
    <Placemark>
      <name>避難経路</name>
      <LineString><coordinates>139.7600,35.6800 139.7671,35.6812</coordinates></LineString>
    </Placemark>
  </Document>
</kml>"#;
    let kdoc = inspect(kml.as_bytes()).expect("inspect KML");
    assert_eq!(kdoc.kind, DocKind::GeoXml);
    // Ensure lon,lat was flipped into (lat, lon)
    assert_eq!(kdoc.fields[0].value, "35.681200, 139.767100");
    assert!(kdoc.preview_svg.as_deref().unwrap().contains("<circle"));
    assert!(kdoc.preview_svg.as_deref().unwrap().contains("<polyline"));

    let gpx = r#"<?xml version="1.0" encoding="UTF-8"?>
<gpx xmlns="http://www.topografix.com/GPX/1/1" version="1.1">
  <metadata><name>点検ルート</name></metadata>
  <wpt lat="35.68" lon="139.76"><name>起点</name></wpt>
  <trk><name>巡回</name><trkseg>
    <trkpt lat="35.68" lon="139.76"/>
    <trkpt lat="35.69" lon="139.77"/>
  </trkseg></trk>
</gpx>"#;
    let gdoc = inspect(gpx.as_bytes()).expect("inspect GPX");
    assert_eq!(gdoc.kind, DocKind::GeoXml);
    assert!(gdoc.preview_svg.as_deref().unwrap().contains("<polyline"));
}

#[test]
fn mlit_boring_log_xml_and_svg_columnar_diagram() {
    let xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<ボーリング情報>
  <標題情報>
    <調査名>東京港地質調査</調査名>
    <ボーリング名>No.1</ボーリング名>
    <緯度>35.6500</緯度>
    <経度>139.7600</経度>
    <孔口標高>3.50</孔口標高>
    <総掘進長>20.00</総掘進長>
    <孔内水位>1.80</孔内水位>
  </標題情報>
  <柱状図情報>
    <工学的地質区分名>
      <上端深度>0.00</上端深度><下端深度>3.00</下端深度>
      <工学的地質区分名_地質名>盛土</工学的地質区分名_地質名><色調>褐</色調>
    </工学的地質区分名>
    <工学的地質区分名>
      <上端深度>3.00</上端深度><下端深度>12.00</下端深度>
      <工学的地質区分名_地質名>砂質シルト</工学的地質区分名_地質名><色調>暗灰</色調>
    </工学的地質区分名>
    <工学的地質区分名>
      <上端深度>12.00</上端深度><下端深度>20.00</下端深度>
      <工学的地質区分名_地質名>細砂</工学的地質区分名_地質名><色調>黄褐</色調>
    </工学的地質区分名>
    <標準貫入試験><開始深度>2.0</開始深度><合計打撃回数>5</合計打撃回数><合計貫入量>30</合計貫入量></標準貫入試験>
    <標準貫入試験><開始深度>8.0</開始深度><合計打撃回数>14</合計打撃回数><合計貫入量>30</合計貫入量></標準貫入試験>
    <標準貫入試験><開始深度>15.0</開始深度><合計打撃回数>38</合計打撃回数><合計貫入量>30</合計貫入量></標準貫入試験>
  </柱状図情報>
</ボーリング情報>"#;

    let doc = inspect(xml.as_bytes()).expect("inspect boring log");
    assert_eq!(doc.kind, DocKind::BoringLog);
    assert_eq!(doc.format_id.as_deref(), Some("boring-log"));
    assert!(doc.title.contains("東京港地質調査"));
    assert!(doc.sections.iter().any(|s| s.title == "土質・地層区分"));
    assert!(doc.sections.iter().any(|s| s.title == "標準貫入試験 (N値)"));
    let svg = doc.preview_svg.as_deref().expect("boring columnar SVG");
    assert!(svg.contains("<svg") && svg.contains("砂質シルト") && svg.contains("<polyline"));
}

#[cfg(feature = "zip")]
#[test]
fn zip_propagates_first_preview_svg() {
    let gml = r#"<?xml version="1.0" encoding="UTF-8"?>
<Dataset xmlns="http://fgd.gsi.go.jp/spec/2008/FGD_GMLSchema" xmlns:gml="http://www.opengis.net/gml/3.2">
  <ElevPt gml:id="E1"><alti>5.2</alti><pos><gml:Point><gml:pos>35.68 139.76</gml:pos></gml:Point></pos></ElevPt>
</Dataset>"#;
    let buf = stored_zip_single("FG-GML-5339-35-ElevPt.gml", gml.as_bytes());
    let doc = inspect(&buf).expect("inspect ZIP via crate-root inspect");
    assert_eq!(doc.kind, DocKind::EgovPackage);
    assert!(
        doc.preview_svg
            .as_deref()
            .is_some_and(|s| s.contains("<circle"))
    );
}

#[cfg(feature = "zip")]
fn stored_zip_single(name: &str, body: &[u8]) -> Vec<u8> {
    fn crc32(data: &[u8]) -> u32 {
        let mut crc = 0xFFFF_FFFFu32;
        for &b in data {
            crc ^= u32::from(b);
            for _ in 0..8 {
                let mask = (crc & 1).wrapping_neg();
                crc = (crc >> 1) ^ (0xEDB8_8320 & mask);
            }
        }
        !crc
    }
    let mut out = Vec::new();
    let name_b = name.as_bytes();
    let crc = crc32(body);
    let len = body.len() as u32;
    let name_len = name_b.len() as u16;
    out.extend_from_slice(&0x0403_4b50u32.to_le_bytes());
    out.extend_from_slice(&20u16.to_le_bytes());
    out.extend_from_slice(&0x0800u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&crc.to_le_bytes());
    out.extend_from_slice(&len.to_le_bytes());
    out.extend_from_slice(&len.to_le_bytes());
    out.extend_from_slice(&name_len.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(name_b);
    out.extend_from_slice(body);
    let cd_offset = out.len() as u32;
    out.extend_from_slice(&0x0201_4b50u32.to_le_bytes());
    out.extend_from_slice(&20u16.to_le_bytes());
    out.extend_from_slice(&20u16.to_le_bytes());
    out.extend_from_slice(&0x0800u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&crc.to_le_bytes());
    out.extend_from_slice(&len.to_le_bytes());
    out.extend_from_slice(&len.to_le_bytes());
    out.extend_from_slice(&name_len.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend_from_slice(name_b);
    let cd_size = out.len() as u32 - cd_offset;
    out.extend_from_slice(&0x0605_4b50u32.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&1u16.to_le_bytes());
    out.extend_from_slice(&1u16.to_le_bytes());
    out.extend_from_slice(&cd_size.to_le_bytes());
    out.extend_from_slice(&cd_offset.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out
}
