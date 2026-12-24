// SPDX-License-Identifier: MIT OR Apache-2.0

#![cfg(feature = "jp-gov")]

use sorane_xml::{DocKind, detect_kind, inspect};

fn meta_value<'a>(doc: &'a sorane_xml::GovDocument, label: &str) -> Option<&'a str> {
    doc.metadata
        .iter()
        .find(|kv| kv.label == label)
        .map(|kv| kv.value.as_str())
}

#[test]
fn pmda_prescription_drug_packins_inspection() {
    let xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<PackIns xmlns="http://info.pmda.go.jp/namespace/prescription_drugs/package_insert">
  <PackageInsertNo>1234567890_1_01</PackageInsertNo>
  <CompanyIdentifier>999999</CompanyIdentifier>
  <DateOfPreparationOrRevision>
    <PreparationOrRevision>
      <YearMonth>2026-04</YearMonth>
      <Version>第2版</Version>
      <ReasonForRevision>重大な副作用の項の改訂</ReasonForRevision>
    </PreparationOrRevision>
  </DateOfPreparationOrRevision>
  <Sccj><SccjNo>871141</SccjNo></Sccj>
  <TherapeuticClassification><Detail>解熱鎮痛消炎剤</Detail></TherapeuticClassification>
  <ApprovalEtc>
    <DetailBrandName>
      <ApprovalBrandName>ソラネ錠100mg</ApprovalBrandName>
      <BrandCode><YJCode>1141007F1234</YJCode></BrandCode>
      <ApprovalAndLicenseNo><ApprovalNo>30500AMX00123000</ApprovalNo></ApprovalAndLicenseNo>
      <StartingDateOfMarketing>2023-06</StartingDateOfMarketing>
      <Storage>
        <StorageMethod>室温保存</StorageMethod>
        <ShelfLife>3年</ShelfLife>
      </Storage>
      <RegulatoryClassification>
        <RegulatoryClassificationCodeAndNote>
          <RegulatoryClassificationCode>2</RegulatoryClassificationCode>
        </RegulatoryClassificationCodeAndNote>
        <RegulatoryClassificationCodeAndNote>
          <RegulatoryClassificationCode>11</RegulatoryClassificationCode>
        </RegulatoryClassificationCodeAndNote>
      </RegulatoryClassification>
    </DetailBrandName>
  </ApprovalEtc>
  <GenericName><Detail>ソラネプロフェン</Detail></GenericName>
  <Warnings><Detail>重篤な肝障害があらわれることがある。</Detail></Warnings>
  <ContraIndications><Detail>本剤の成分に対し過敏症の既往歴のある患者</Detail></ContraIndications>
  <IndicationsOrEfficacy><Detail>関節リウマチ、変形性関節症の消炎・鎮痛</Detail></IndicationsOrEfficacy>
  <InfoDoseAdmin><Detail>通常、成人には1日1回100mgを経口投与する。</Detail></InfoDoseAdmin>
  <AdverseEvents><Detail>肝機能障害、発疹、消化性潰瘍</Detail></AdverseEvents>
  <Package><Detail>100錠（PTP）</Detail></Package>
  <NameAddressManufact><Detail>ソラネ製薬株式会社 東京都千代田区</Detail></NameAddressManufact>
</PackIns>"#;

    let bytes = xml.as_bytes();
    assert_eq!(detect_kind(bytes), Some(DocKind::PmdaPackageInsert));

    let doc = inspect(bytes).expect("inspect pmda drug xml");
    assert_eq!(doc.kind, DocKind::PmdaPackageInsert);
    assert_eq!(doc.format_id.as_deref(), Some("pmda-packins"));
    assert!(doc.title.contains("ソラネ錠100mg"));
    assert_eq!(meta_value(&doc, "区分"), Some("医療用医薬品"));
    assert_eq!(meta_value(&doc, "一般的名称"), Some("ソラネプロフェン"));
    assert_eq!(meta_value(&doc, "添付文書番号"), Some("1234567890_1_01"));
    assert_eq!(meta_value(&doc, "承認番号"), Some("30500AMX00123000"));
    assert_eq!(meta_value(&doc, "貯法・有効期間"), Some("室温保存 / 3年"));
    let reg = meta_value(&doc, "規制区分").expect("regulatory class");
    assert!(reg.contains("劇薬") && reg.contains("処方箋医薬品"));

    let rev = doc.sections.iter().find(|s| s.title == "改訂履歴").unwrap();
    assert_eq!(rev.rows[0][0], "2026-04");
    assert_eq!(rev.rows[0][1], "第2版");

    let info = doc
        .sections
        .iter()
        .find(|s| s.title == "品目・承認情報")
        .unwrap();
    assert_eq!(info.rows[0][1], "1141007F1234");

    let clinical = doc
        .sections
        .iter()
        .find(|s| s.title == "主要添付文書項目")
        .unwrap();
    assert!(clinical.rows.iter().any(|r| r[0] == "1. 警告"));
    assert!(clinical.rows.iter().any(|r| r[0] == "2. 禁忌"));
    assert!(clinical.rows.iter().any(|r| r[0] == "4. 効能又は効果"));
    assert!(clinical.rows.iter().any(|r| r[0] == "6. 用法及び用量"));
    assert!(clinical.rows.iter().any(|r| r[0] == "11. 副作用"));
    assert!(clinical.rows.iter().any(|r| r[0] == "22. 包装"));

    let md = doc.to_markdown();
    assert!(md.contains("PMDA 電子添文 XML"));
    let html = doc.to_printable_html();
    assert!(html.contains("@page") && html.contains("ソラネ錠100mg"));
}

#[test]
fn pmda_medical_device_packins_inspection() {
    let xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<PackIns xmlns="http://info.pmda.go.jp/namespace/medical_devices/package_insert">
  <PackageInsertNo>99Z9Z999990001</PackageInsertNo>
  <ApprovalAndLicenseNo>23000BZX00123000</ApprovalAndLicenseNo>
  <PrimaryGeneralName>パルスオキシメータ</PrimaryGeneralName>
  <JMDNCode>17148010</JMDNCode>
  <BrandName>ソラネパルス SP-10</BrandName>
  <Warnings><Detail>MRI環境下で使用しないこと。</Detail></Warnings>
  <ContraIndications><Detail>該当なし</Detail></ContraIndications>
  <IntendedUse><Detail>動脈血酸素飽和度の経皮的測定</Detail></IntendedUse>
</PackIns>"#;

    let doc = inspect(xml.as_bytes()).expect("inspect pmda medical device");
    assert_eq!(doc.kind, DocKind::PmdaPackageInsert);
    assert_eq!(meta_value(&doc, "区分"), Some("医療機器"));
    assert_eq!(meta_value(&doc, "一般的名称"), Some("パルスオキシメータ"));
    assert_eq!(meta_value(&doc, "JMDNコード"), Some("17148010"));
    assert_eq!(meta_value(&doc, "承認番号"), Some("23000BZX00123000"));
    assert!(
        doc.sections
            .iter()
            .find(|s| s.title == "主要添付文書項目")
            .unwrap()
            .rows
            .iter()
            .any(|r| r[0] == "使用目的又は効果")
    );
}

#[test]
fn non_pmda_xml_does_not_false_positive() {
    let xml = r#"<?xml version="1.0" encoding="UTF-8"?><PackIns><Memo>unrelated</Memo></PackIns>"#;
    assert_ne!(
        detect_kind(xml.as_bytes()),
        Some(DocKind::PmdaPackageInsert)
    );
}

#[test]
fn gsi_fgd_vector_gml_and_svg() {
    let xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<Dataset xmlns="http://fgd.gsi.go.jp/spec/2008/FGD_GMLSchema" xmlns:gml="http://www.opengis.net/gml/3.2" gml:id="Dataset1">
  <gml:description>基盤地図情報テスト</gml:description>
  <gml:name>FG-GML-5339-35</gml:name>
  <BldA gml:id="B1">
    <fid>1001</fid>
    <type>普通建物</type>
    <area>
      <gml:Surface srsName="fguuid:jgd2011.bl">
        <gml:patches><gml:PolygonPatch><gml:exterior><gml:LinearRing>
          <gml:posList>35.6800 139.7600 35.6800 139.7610 35.6808 139.7610 35.6808 139.7600 35.6800 139.7600</gml:posList>
        </gml:LinearRing></gml:exterior></gml:PolygonPatch></gml:patches>
      </gml:Surface>
    </area>
  </BldA>
  <RdEdg gml:id="R1">
    <type>真幅道路</type>
    <loc>
      <gml:Curve srsName="fguuid:jgd2011.bl">
        <gml:segments><gml:LineStringSegment>
          <gml:posList>35.6795 139.7595 35.6812 139.7615</gml:posList>
        </gml:LineStringSegment></gml:segments>
      </gml:Curve>
    </loc>
  </RdEdg>
  <ElevPt gml:id="E1">
    <alti>12.5</alti>
    <pos>
      <gml:Point srsName="fguuid:jgd2011.bl">
        <gml:pos>35.6805 139.7605</gml:pos>
      </gml:Point>
    </pos>
  </ElevPt>
</Dataset>"#;

    let doc = inspect(xml.as_bytes()).expect("inspect gsi fgd gml");
    assert_eq!(doc.kind, DocKind::GsiGml);
    assert_eq!(doc.format_id.as_deref(), Some("gsi-gml"));
    assert_eq!(
        meta_value(&doc, "データ種別"),
        Some("基盤地図情報 (GSI FGD GML)")
    );
    assert!(
        meta_value(&doc, "測地系 / CRS")
            .unwrap()
            .contains("JGD2011")
    );
    assert_eq!(meta_value(&doc, "地物総数"), Some("3 件"));

    let svg = doc.preview_svg.as_deref().expect("gsi preview svg");
    assert!(svg.contains("<svg"));
    assert!(svg.contains("<polygon"));
    assert!(svg.contains("<polyline"));
    assert!(svg.contains("<circle"));
    assert!(svg.contains(">N</text>"));
}

#[test]
fn gsi_fgd_dem_excludes_nodata() {
    let xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<Dataset xmlns="http://fgd.gsi.go.jp/spec/2008/FGD_GMLSchema" xmlns:gml="http://www.opengis.net/gml/3.2">
  <DEM gml:id="DEM1">
    <type>5mメッシュ（標高）</type>
    <mesh>53393599</mesh>
    <coverage>
      <gml:boundedBy>
        <gml:Envelope srsName="fguuid:jgd2011.bl">
          <gml:lowerCorner>35.65 139.70</gml:lowerCorner>
          <gml:upperCorner>35.66 139.71</gml:upperCorner>
        </gml:Envelope>
      </gml:boundedBy>
      <gml:gridDomain>
        <gml:Grid dimension="2">
          <gml:limits><gml:GridEnvelope><gml:low>0 0</gml:low><gml:high>1 1</gml:high></gml:GridEnvelope></gml:limits>
        </gml:Grid>
      </gml:gridDomain>
      <gml:rangeSet>
        <gml:DataBlock>
          <gml:tupleList>
            データなし,-9999.00
            地表面,12.34
            地表面,25.67
            地表面,18.90
          </gml:tupleList>
        </gml:DataBlock>
      </gml:rangeSet>
    </coverage>
  </DEM>
</Dataset>"#;

    let doc = inspect(xml.as_bytes()).expect("inspect gsi dem");
    assert_eq!(doc.kind, DocKind::GsiGml);
    assert_eq!(meta_value(&doc, "メッシュコード"), Some("53393599"));
    assert_eq!(meta_value(&doc, "グリッドサイズ"), Some("2 x 2"));
    let elev = meta_value(&doc, "標高範囲 (m)").expect("elev range");
    assert!(elev.contains("12.34") && elev.contains("25.67") && !elev.contains("-9999"));
    assert!(elev.contains("有効 3 点"));
    assert!(doc.preview_svg.as_deref().unwrap().contains("DEM 標高"));
}

#[test]
fn mlit_ksj_gml_resolves_xlink_href() {
    let xml = r##"<?xml version="1.0" encoding="UTF-8"?>
<ksj:Dataset xmlns:ksj="http://nlftp.mlit.go.jp/ksj/schemas/ksj-app"
             xmlns:gml="http://www.opengis.net/gml/3.2"
             xmlns:xlink="http://www.w3.org/1999/xlink">
  <gml:description>鉄道データ</gml:description>
  <gml:Point gml:id="pt1"><gml:pos>35.6812 139.7671</gml:pos></gml:Point>
  <gml:Curve gml:id="cv1">
    <gml:segments><gml:LineStringSegment>
      <gml:posList>35.6812 139.7671 35.6916 139.7709</gml:posList>
    </gml:LineStringSegment></gml:segments>
  </gml:Curve>
  <ksj:Station gml:id="st1">
    <ksj:stationName>東京</ksj:stationName>
    <ksj:location xlink:href="#pt1"/>
  </ksj:Station>
  <ksj:RailroadSection gml:id="rr1">
    <ksj:location xlink:href="#cv1"/>
  </ksj:RailroadSection>
</ksj:Dataset>"##;

    let doc = inspect(xml.as_bytes()).expect("inspect ksj gml");
    assert_eq!(doc.kind, DocKind::GsiGml);
    assert_eq!(
        meta_value(&doc, "データ種別"),
        Some("国土数値情報 (MLIT KSJ GML)")
    );
    let svg = doc.preview_svg.as_deref().expect("ksj svg");
    assert!(svg.contains("<circle") && svg.contains("<polyline"));
}

#[test]
fn plateau_citygml_2_and_iur_inspection() {
    let xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<core:CityModel xmlns:core="http://www.opengis.net/citygml/2.0"
                xmlns:bldg="http://www.opengis.net/citygml/building/2.0"
                xmlns:gml="http://www.opengis.net/gml"
                xmlns:uro="https://www.geospatial.jp/iur/uro/3.0">
  <gml:name>東京都千代田区テストモデル</gml:name>
  <gml:boundedBy>
    <gml:Envelope srsName="http://www.opengis.net/def/crs/EPSG/0/6697" srsDimension="3">
      <gml:lowerCorner>35.680 139.760 0.0</gml:lowerCorner>
      <gml:upperCorner>35.685 139.765 150.0</gml:upperCorner>
    </gml:Envelope>
  </gml:boundedBy>
  <core:cityObjectMember>
    <bldg:Building gml:id="bldg_001">
      <gml:name>丸の内ビルディングサンプル</gml:name>
      <bldg:usage>401</bldg:usage>
      <bldg:measuredHeight uom="m">72.5</bldg:measuredHeight>
      <bldg:storeysAboveGround>15</bldg:storeysAboveGround>
      <bldg:yearOfConstruction>2020</bldg:yearOfConstruction>
      <bldg:lod0FootPrint>
        <gml:MultiSurface><gml:surfaceMember><gml:Polygon><gml:exterior><gml:LinearRing>
          <gml:posList>35.6810 139.7610 10.0 35.6810 139.7620 10.0 35.6818 139.7620 10.0 35.6818 139.7610 10.0 35.6810 139.7610 10.0</gml:posList>
        </gml:LinearRing></gml:exterior></gml:Polygon></gml:surfaceMember></gml:MultiSurface>
      </bldg:lod0FootPrint>
      <uro:bldgDisasterRiskAttribute>
        <uro:buildingDisasterRiskAttribute>
          <uro:description>洪水浸水想定</uro:description>
          <uro:depth>1.5</uro:depth>
        </uro:buildingDisasterRiskAttribute>
      </uro:bldgDisasterRiskAttribute>
    </bldg:Building>
  </core:cityObjectMember>
  <core:cityObjectMember>
    <bldg:Building gml:id="bldg_002">
      <bldg:usage>411</bldg:usage>
      <bldg:measuredHeight uom="m">9.5</bldg:measuredHeight>
      <bldg:lod0RoofEdge>
        <gml:MultiSurface><gml:surfaceMember><gml:Polygon><gml:exterior><gml:LinearRing>
          <gml:posList>35.6822 139.7625 5.0 35.6822 139.7630 5.0 35.6826 139.7630 5.0 35.6826 139.7625 5.0 35.6822 139.7625 5.0</gml:posList>
        </gml:LinearRing></gml:exterior></gml:Polygon></gml:surfaceMember></gml:MultiSurface>
      </bldg:lod0RoofEdge>
    </bldg:Building>
  </core:cityObjectMember>
</core:CityModel>"#;

    let doc = inspect(xml.as_bytes()).expect("inspect plateau citygml");
    assert_eq!(doc.kind, DocKind::PlateauCityGml);
    assert_eq!(doc.format_id.as_deref(), Some("plateau-citygml"));
    assert_eq!(meta_value(&doc, "CityGML バージョン"), Some("2.0"));
    assert!(
        meta_value(&doc, "PLATEAU i-UR 拡張")
            .unwrap()
            .contains("uro")
    );
    assert!(
        meta_value(&doc, "空間参照系 (SRS)")
            .unwrap()
            .contains("JGD2011 経緯度+標高")
    );
    let stats = meta_value(&doc, "計測高さ統計").unwrap();
    assert!(stats.contains("9.5") && stats.contains("72.5"));

    let bldgs = doc
        .sections
        .iter()
        .find(|s| s.title == "建築物一覧")
        .unwrap();
    assert_eq!(bldgs.rows.len(), 2);
    assert!(bldgs.rows[0][1].contains("業務施設 (401)"));
    assert_eq!(bldgs.rows[0][2], "72.5");
    assert!(bldgs.rows[0][5].contains("浸水深 1.5m"));

    let svg = doc.preview_svg.as_deref().expect("plateau svg");
    assert!(svg.contains("<polygon") && svg.contains("#1e3a8a") && svg.contains("#cbd5e1"));
}

#[test]
fn plateau_citygml_3_version_detected() {
    let xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<CityModel xmlns="http://www.opengis.net/citygml/3.0" xmlns:gml="http://www.opengis.net/gml/3.2">
  <gml:name>CityGML 3.0 Sample</gml:name>
  <cityObjectMember/>
</CityModel>"#;
    let doc = inspect(xml.as_bytes()).expect("inspect citygml 3");
    assert_eq!(doc.kind, DocKind::PlateauCityGml);
    assert_eq!(meta_value(&doc, "CityGML バージョン"), Some("3.0"));
}

#[test]
fn jlandxml_alignment_tin_and_svg() {
    let xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<LandXML xmlns="http://www.landxml.org/schema/LandXML-1.2" version="1.2" date="2026-12-01" time="10:30:00">
  <Units>
    <Metric linearUnit="meter" areaUnit="squareMeter" volumeUnit="cubicMeter" angularUnit="decimal degrees"/>
  </Units>
  <CoordinateSystem horizontalDatum="JGD2011" verticalDatum="T.P." epsgCode="6677"/>
  <Project name="国道1号バイパス改良工事" desc="ICT土工モデル"/>
  <Application name="CivilCAD" version="3.0" manufacturer="Sorane"/>
  <Alignments>
    <Alignment name="本線中心線" length="150.00" staStart="0.00">
      <CoordGeom>
        <Line length="80.00">
          <Start>1000.0 2000.0</Start>
          <End>1080.0 2000.0</End>
        </Line>
        <Curve length="70.00" radius="100.00" rot="cw">
          <Start>1080.0 2000.0</Start>
          <PI>1120.0 2000.0</PI>
          <End>1130.0 2050.0</End>
        </Curve>
      </CoordGeom>
      <Profile name="縦断計画"/>
    </Alignment>
  </Alignments>
  <Surfaces>
    <Surface name="計画盛土面">
      <Definition surfType="TIN">
        <Pnts>
          <P id="1">1000.0 1980.0 10.5</P>
          <P id="2">1000.0 2020.0 11.2</P>
          <P id="3">1080.0 2020.0 14.8</P>
          <P id="4">1080.0 1980.0 12.0</P>
        </Pnts>
        <Faces>
          <F>1 2 3</F>
          <F>1 3 4</F>
        </Faces>
      </Definition>
    </Surface>
  </Surfaces>
  <Feature code="J-LandXML">
    <Property label="工種" value="土工"/>
  </Feature>
</LandXML>"#;

    let doc = inspect(xml.as_bytes()).expect("inspect landxml");
    assert_eq!(doc.kind, DocKind::LandXml);
    assert_eq!(doc.format_id.as_deref(), Some("landxml"));
    assert!(
        meta_value(&doc, "規格 / バージョン")
            .unwrap()
            .contains("J-LandXML")
    );
    assert!(meta_value(&doc, "座標系").unwrap().contains("EPSG:6677"));
    assert_eq!(meta_value(&doc, "線形数 / サーフェス数"), Some("1 / 1"));

    let aligns = doc
        .sections
        .iter()
        .find(|s| s.title == "線形 (Alignments) 一覧")
        .unwrap();
    assert_eq!(aligns.rows[0][0], "本線中心線");
    assert_eq!(aligns.rows[0][3], "1 / 1 / 0");
    assert_eq!(aligns.rows[0][4], "縦断");

    let surfs = doc
        .sections
        .iter()
        .find(|s| s.title == "地形・設計面 (Surfaces / TIN) 一覧")
        .unwrap();
    assert_eq!(surfs.rows[0][2], "4");
    assert_eq!(surfs.rows[0][3], "2");
    assert_eq!(surfs.rows[0][4], "10.50 〜 14.80");

    let svg = doc.preview_svg.as_deref().expect("landxml svg");
    assert!(svg.contains("<polygon") && svg.contains("<polyline") && svg.contains(" m</text>"));
}

#[cfg(feature = "zip")]
#[test]
fn zip_archive_with_gml_entry_is_inspected() {
    let gml = r#"<?xml version="1.0" encoding="UTF-8"?>
<Dataset xmlns="http://fgd.gsi.go.jp/spec/2008/FGD_GMLSchema" xmlns:gml="http://www.opengis.net/gml/3.2">
  <ElevPt gml:id="E1"><alti>5.2</alti><pos><gml:Point><gml:pos>35.68 139.76</gml:pos></gml:Point></pos></ElevPt>
</Dataset>"#;

    let mut buf = Vec::new();
    {
        let mut zw = zip_writer_stored(&mut buf);
        zw("FG-GML-5339-35-ElevPt.gml", gml.as_bytes());
    }
    let pkg = sorane_xml::formats::egov::inspect_zip(&buf).expect("inspect gml zip");
    assert_eq!(pkg.package_entries[0].kind_hint, "xml");
    assert!(pkg.sections.iter().flat_map(|s| &s.rows).any(|row| {
        row.first()
            .is_some_and(|c| c == "FG-GML-5339-35-ElevPt.gml")
            && row.get(1).is_some_and(|t| t.contains("基盤地図情報"))
    }));
}

#[cfg(feature = "zip")]
fn zip_writer_stored(out: &mut Vec<u8>) -> impl FnMut(&str, &[u8]) + '_ {
    // Minimal single-entry stored ZIP writer (no external crate required).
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

    move |name: &str, body: &[u8]| {
        let name_b = name.as_bytes();
        let crc = crc32(body);
        let len = body.len() as u32;
        let name_len = name_b.len() as u16;
        let local_offset = out.len() as u32;

        // Local file header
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
        // Central directory header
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
        out.extend_from_slice(&local_offset.to_le_bytes());
        out.extend_from_slice(name_b);
        let cd_size = out.len() as u32 - cd_offset;

        // End of central directory
        out.extend_from_slice(&0x0605_4b50u32.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&1u16.to_le_bytes());
        out.extend_from_slice(&1u16.to_le_bytes());
        out.extend_from_slice(&cd_size.to_le_bytes());
        out.extend_from_slice(&cd_offset.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
    }
}

#[cfg(feature = "sorane-mark")]
#[test]
fn sorane_mark_fences_for_wave2_formats() {
    use sorane_mark::{RenderExtensions, RenderOptions, render_with_extensions};
    use sorane_xml::GovXmlFenceRenderer;

    let md = r#"
```pmda-xml
<PackIns xmlns="http://info.pmda.go.jp/namespace/prescription_drugs/package_insert">
  <ApprovalBrandName>フェンス薬</ApprovalBrandName>
</PackIns>
```

```gsi-gml layout=svg
<Dataset xmlns="http://fgd.gsi.go.jp/spec/2008/FGD_GMLSchema" xmlns:gml="http://www.opengis.net/gml/3.2">
  <ElevPt gml:id="E1"><alti>10</alti><pos><gml:Point><gml:pos>35.68 139.76</gml:pos></gml:Point></pos></ElevPt>
</Dataset>
```

```citygml layout=svg
<core:CityModel xmlns:core="http://www.opengis.net/citygml/2.0" xmlns:bldg="http://www.opengis.net/citygml/building/2.0" xmlns:gml="http://www.opengis.net/gml">
  <core:cityObjectMember>
    <bldg:Building gml:id="B1">
      <bldg:measuredHeight>20</bldg:measuredHeight>
      <bldg:lod0FootPrint><gml:posList>35.680 139.760 0 35.680 139.761 0 35.681 139.761 0 35.680 139.760 0</gml:posList></bldg:lod0FootPrint>
    </bldg:Building>
  </core:cityObjectMember>
</core:CityModel>
```

```landxml layout=svg
<LandXML xmlns="http://www.landxml.org/schema/LandXML-1.2" version="1.2">
  <Units><Metric linearUnit="meter"/></Units>
  <Alignments><Alignment name="A1" length="10"><CoordGeom><Line><Start>0 0</Start><End>10 0</End></Line></CoordGeom></Alignment></Alignments>
</LandXML>
```
"#;

    let mut ext = RenderExtensions::new().before_builtin(GovXmlFenceRenderer::new());
    let rendered = render_with_extensions(md, &RenderOptions::default(), &mut ext)
        .expect("render wave2 fences");
    let html = rendered.html;
    assert!(html.contains("フェンス薬"));
    assert!(html.contains("基盤地図情報"));
    assert!(html.contains("PLATEAU / CityGML"));
    assert!(html.contains("J-LandXML"));
    assert!(html.contains("<svg"));
}
