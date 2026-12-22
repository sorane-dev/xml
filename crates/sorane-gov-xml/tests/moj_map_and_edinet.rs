// SPDX-License-Identifier: MIT OR Apache-2.0

use sorane_gov_xml::{DEFAULT_PRINT_CSS, DocKind, FormatRegistry, detect_kind, inspect};

const SAMPLE_MOJ_MAP_XML: &str = r#"<?xml version="1.0" encoding="UTF-8"?>
<地図 xmlns="http://www.moj.go.jp/MINJI/tizu/v1">
  <地図名>千代田区霞が関一丁目</地図名>
  <市区町村コード>13101</市区町村コード>
  <市区町村名>千代田区</市区町村名>
  <座標系>公共座標9系</座標系>
  <測地系判別>変換</測地系判別>
  <縮尺分母>500</縮尺分母>
  <空間属性>
    <GM_Point id="P1"><GM_Point.position><DirectPosition><X>100.0</X><Y>200.0</Y></DirectPosition></GM_Point.position></GM_Point>
    <GM_Point id="P2"><GM_Point.position><DirectPosition><X>100.0</X><Y>220.0</Y></DirectPosition></GM_Point.position></GM_Point>
    <GM_Point id="P3"><GM_Point.position><DirectPosition><X>110.0</X><Y>220.0</Y></DirectPosition></GM_Point.position></GM_Point>
    <GM_Point id="P4"><GM_Point.position><DirectPosition><X>110.0</X><Y>200.0</Y></DirectPosition></GM_Point.position></GM_Point>
    <GM_Curve id="C1"><GM_Curve.segment><GM_LineStringSegment><GM_LineStringSegment.interpolation>linear</GM_LineStringSegment.interpolation><GM_LineStringSegment.controlPoint><GM_PointArray.column><GM_Position.indirect><GM_PointRef idref="P1"/></GM_Position.indirect></GM_PointArray.column><GM_PointArray.column><GM_Position.indirect><GM_PointRef idref="P2"/></GM_Position.indirect></GM_PointArray.column></GM_LineStringSegment.controlPoint></GM_LineStringSegment></GM_Curve.segment></GM_Curve>
    <GM_Curve id="C2"><GM_Curve.segment><GM_LineStringSegment><GM_LineStringSegment.controlPoint><GM_PointArray.column><GM_Position.indirect><GM_PointRef idref="P3"/></GM_Position.indirect></GM_PointArray.column><GM_PointArray.column><GM_Position.indirect><GM_PointRef idref="P2"/></GM_Position.indirect></GM_PointArray.column></GM_LineStringSegment.controlPoint></GM_LineStringSegment></GM_Curve.segment></GM_Curve>
    <GM_Curve id="C3"><GM_Curve.segment><GM_LineStringSegment><GM_LineStringSegment.controlPoint><GM_PointArray.column><GM_Position.indirect><GM_PointRef idref="P3"/></GM_Position.indirect></GM_PointArray.column><GM_PointArray.column><GM_Position.direct><X>110.0</X><Y>200.0</Y></GM_Position.direct></GM_PointArray.column></GM_LineStringSegment.controlPoint></GM_LineStringSegment></GM_Curve.segment></GM_Curve>
    <GM_Curve id="C4"><GM_Curve.segment><GM_LineStringSegment><GM_LineStringSegment.controlPoint><GM_PointArray.column><GM_Position.indirect><GM_PointRef idref="P4"/></GM_Position.indirect></GM_PointArray.column><GM_PointArray.column><GM_Position.indirect><GM_PointRef idref="P1"/></GM_Position.indirect></GM_PointArray.column></GM_LineStringSegment.controlPoint></GM_LineStringSegment></GM_Curve.segment></GM_Curve>
    <GM_Surface id="S1">
      <GM_Surface.patch><GM_Polygon><GM_Polygon.boundary><GM_SurfaceBoundary><GM_SurfaceBoundary.exterior><GM_Ring><GM_CompositeCurve.generator idref="C1"/><GM_CompositeCurve.generator idref="C2"/><GM_CompositeCurve.generator idref="C3"/><GM_CompositeCurve.generator idref="C4"/></GM_Ring></GM_SurfaceBoundary.exterior></GM_SurfaceBoundary></GM_Polygon.boundary></GM_Polygon></GM_Surface.patch>
    </GM_Surface>
    <GM_Point id="P5"><GM_Point.position><DirectPosition><X>100.0</X><Y>235.0</Y></DirectPosition></GM_Point.position></GM_Point>
    <GM_Point id="P6"><GM_Point.position><DirectPosition><X>110.0</X><Y>235.0</Y></DirectPosition></GM_Point.position></GM_Point>
    <GM_Curve id="C5"><GM_Curve.segment><GM_LineStringSegment><GM_LineStringSegment.controlPoint><GM_PointArray.column><GM_Position.indirect><GM_PointRef idref="P2"/></GM_Position.indirect></GM_PointArray.column><GM_PointArray.column><GM_Position.indirect><GM_PointRef idref="P5"/></GM_Position.indirect></GM_PointArray.column><GM_PointArray.column><GM_Position.indirect><GM_PointRef idref="P6"/></GM_Position.indirect></GM_PointArray.column><GM_PointArray.column><GM_Position.indirect><GM_PointRef idref="P3"/></GM_Position.indirect></GM_PointArray.column><GM_PointArray.column><GM_Position.indirect><GM_PointRef idref="P2"/></GM_Position.indirect></GM_PointArray.column></GM_LineStringSegment.controlPoint></GM_LineStringSegment></GM_Curve.segment></GM_Curve>
    <GM_Surface id="S2">
      <GM_Surface.patch><GM_Polygon><GM_Polygon.boundary><GM_SurfaceBoundary><GM_SurfaceBoundary.exterior><GM_Ring><GM_CompositeCurve.generator idref="C5"/></GM_Ring></GM_SurfaceBoundary.exterior></GM_SurfaceBoundary></GM_Polygon.boundary></GM_Polygon></GM_Surface.patch>
    </GM_Surface>
  </空間属性>
  <主題属性>
    <筆 id="H1">
      <大字名>霞が関</大字名>
      <丁目名>一丁目</丁目名>
      <地番>1-1</地番>
      <精度区分>甲一</精度区分>
      <座標値種別>図上測定</座標値種別>
      <形状 idref="S1"/>
    </筆>
    <筆 id="H2">
      <大字名>霞が関</大字名>
      <丁目名>一丁目</丁目名>
      <地番>1-2</地番>
      <精度区分>甲一</精度区分>
      <座標値種別>図上測定</座標値種別>
      <形状 idref="S2"/>
    </筆>
  </主題属性>
</地図>"#;

const SAMPLE_EDINET_XBRL: &str = r#"<?xml version="1.0" encoding="UTF-8"?>
<xbrli:xbrl
  xmlns:xbrli="http://www.xbrl.org/2003/instance"
  xmlns:xbrldi="http://xbrl.org/2006/xbrldi"
  xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance"
  xmlns:iso4217="http://www.xbrl.org/2003/iso4217"
  xmlns:jpdei_cor="http://disclosure.edinet-fsa.go.jp/taxonomy/jpdei/2023-11-01/jpdei_cor"
  xmlns:jppfs_cor="http://disclosure.edinet-fsa.go.jp/taxonomy/jppfs/2023-11-01/jppfs_cor"
  xmlns:jpcrp_cor="http://disclosure.edinet-fsa.go.jp/taxonomy/jpcrp/2023-11-01/jpcrp_cor">
  <xbrli:context id="CurrentYearDuration">
    <xbrli:entity><xbrli:identifier scheme="http://disclosure.edinet-fsa.go.jp">E99999-000</xbrli:identifier></xbrli:entity>
    <xbrli:period><xbrli:startDate>2025-04-01</xbrli:startDate><xbrli:endDate>2026-03-31</xbrli:endDate></xbrli:period>
  </xbrli:context>
  <xbrli:context id="CurrentYearInstant">
    <xbrli:entity><xbrli:identifier scheme="http://disclosure.edinet-fsa.go.jp">E99999-000</xbrli:identifier></xbrli:entity>
    <xbrli:period><xbrli:instant>2026-03-31</xbrli:instant></xbrli:period>
    <xbrli:scenario><xbrldi:explicitMember dimension="jpcrp_cor:ConsolidatedOrNonConsolidatedAxis">jpcrp_cor:ConsolidatedMember</xbrldi:explicitMember></xbrli:scenario>
  </xbrli:context>
  <xbrli:unit id="JPY"><xbrli:measure>iso4217:JPY</xbrli:measure></xbrli:unit>
  <xbrli:unit id="Shares"><xbrli:measure>xbrli:shares</xbrli:measure></xbrli:unit>
  <xbrli:unit id="JPYPerShare">
    <xbrli:divide>
      <xbrli:unitNumerator><xbrli:measure>iso4217:JPY</xbrli:measure></xbrli:unitNumerator>
      <xbrli:unitDenominator><xbrli:measure>xbrli:shares</xbrli:measure></xbrli:unitDenominator>
    </xbrli:divide>
  </xbrli:unit>
  <jpdei_cor:DocumentTypeDEI contextRef="FilingDateInstant">有価証券報告書</jpdei_cor:DocumentTypeDEI>
  <jpdei_cor:EDINETCodeDEI contextRef="FilingDateInstant">E99999</jpdei_cor:EDINETCodeDEI>
  <jpdei_cor:FilerNameInJapaneseDEI contextRef="FilingDateInstant">株式会社そらねホールディングス</jpdei_cor:FilerNameInJapaneseDEI>
  <jpdei_cor:SecurityCodeDEI contextRef="FilingDateInstant">99990</jpdei_cor:SecurityCodeDEI>
  <jppfs_cor:NetSales contextRef="CurrentYearDuration" unitRef="JPY">1250000000</jppfs_cor:NetSales>
  <jppfs_cor:OperatingIncome contextRef="CurrentYearDuration" unitRef="JPY" sign="-">45000000</jppfs_cor:OperatingIncome>
  <jppfs_cor:TotalAssets contextRef="CurrentYearInstant" unitRef="JPY">3800000000</jppfs_cor:TotalAssets>
  <jppfs_cor:NetAssets contextRef="CurrentYearInstant" unitRef="JPY" xsi:nil="true"/>
  <jpcrp_cor:BasicEarningsLossPerShareSummaryOfBusinessResults contextRef="CurrentYearDuration" unitRef="JPYPerShare">142.50</jpcrp_cor:BasicEarningsLossPerShareSummaryOfBusinessResults>
  <jpcrp_cor:NumberOfEmployees contextRef="CurrentYearInstant" unitRef="Shares">320</jpcrp_cor:NumberOfEmployees>
</xbrli:xbrl>"#;

#[test]
fn moj_cadastral_map_extracts_parcels_areas_and_north_up_svg() {
    let bytes = SAMPLE_MOJ_MAP_XML.as_bytes();
    assert_eq!(detect_kind(bytes), Some(DocKind::MojCadastralMap));

    let doc = inspect(bytes).expect("inspect MOJ cadastral map XML");
    assert_eq!(doc.kind, DocKind::MojCadastralMap);
    assert_eq!(doc.format_id.as_deref(), Some("moj-cadastral-map"));
    assert_eq!(doc.title, "千代田区霞が関一丁目");
    assert!(
        doc.metadata
            .iter()
            .any(|kv| kv.label == "座標系" && kv.value == "公共座標9系")
    );

    let parcels = doc
        .sections
        .iter()
        .find(|s| s.title == "筆一覧")
        .expect("筆一覧 section");
    assert_eq!(parcels.rows.len(), 2);
    // H1: 20m (East-West) x 10m (North-South) = 200.00 sqm (even with reversed C2 & direct P4!)
    assert_eq!(parcels.rows[0][2], "1-1");
    assert_eq!(parcels.rows[0][6], "200.00");
    // H2: 15m x 10m = 150.00 sqm
    assert_eq!(parcels.rows[1][2], "1-2");
    assert_eq!(parcels.rows[1][6], "150.00");

    let svg = doc.preview_svg.as_deref().expect("preview_svg populated");
    assert!(svg.contains("<svg ") && svg.contains("<polygon "));
    assert!(svg.contains("1-1") && svg.contains("1-2"));
    assert!(svg.contains(">N</text>"));
    assert_eq!(doc.to_summary_svg(), svg);

    let html = doc.to_html();
    assert!(html.contains(r#"<figure class="sorane-gov-preview-svg"><svg "#));

    let printable = doc.to_printable_html();
    assert!(printable.starts_with("<!doctype html>"));
    assert!(printable.contains("@page { size: A4; margin: 18mm; }"));
    assert!(printable.contains(DEFAULT_PRINT_CSS));
    assert!(printable.contains("<polygon "));

    // Verify FormatRegistry lists the new built-in format
    assert!(
        FormatRegistry::default_builtin()
            .handlers()
            .any(|h| h.id() == "moj-cadastral-map")
    );
}

#[test]
fn moj_cadastral_map_arbitrary_coord_and_missing_geometry_handled() {
    let xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<地図 xmlns="http://www.moj.go.jp/MINJI/tizu/v1">
  <地図名>任意座標サンプル</地図名>
  <座標系>任意座標系</座標系>
  <主題属性><筆 id="H1"><地番>9-9</地番></筆></主題属性>
</地図>"#;
    let doc = inspect(xml.as_bytes()).expect("inspect arbitrary MOJ map");
    assert_eq!(doc.kind, DocKind::MojCadastralMap);
    assert!(doc.preview_svg.is_none());
    assert!(doc.diagnostics.iter().any(|d| d.contains("任意座標系")));
}

#[test]
fn edinet_xbrl_extracts_dei_facts_units_and_contexts() {
    let bytes = SAMPLE_EDINET_XBRL.as_bytes();
    assert_eq!(detect_kind(bytes), Some(DocKind::EdinetXbrl));

    let doc = inspect(bytes).expect("inspect EDINET XBRL");
    assert_eq!(doc.kind, DocKind::EdinetXbrl);
    assert_eq!(doc.format_id.as_deref(), Some("edinet-xbrl"));
    assert_eq!(doc.title, "株式会社そらねホールディングス — 有価証券報告書");
    assert!(
        doc.metadata
            .iter()
            .any(|kv| kv.label == "EDINETコード" && kv.value == "E99999")
    );

    let facts = doc
        .sections
        .iter()
        .find(|s| s.title == "財務・開示項目一覧")
        .expect("facts table");
    assert!(
        facts
            .rows
            .iter()
            .any(|r| r[0] == "売上高" && r[1] == "1,250,000,000円" && r[2] == "JPY")
    );
    assert!(
        facts
            .rows
            .iter()
            .any(|r| r[0] == "営業利益" && r[1] == "-45,000,000円")
    );
    assert!(
        facts
            .rows
            .iter()
            .any(|r| r[0] == "純資産" && r[1] == "(nil)")
    );
    assert!(
        facts
            .rows
            .iter()
            .any(|r| r[0] == "1株当たり当期純利益" && r[1] == "142.50" && r[2] == "円/株")
    );

    let ctx_table = doc
        .sections
        .iter()
        .find(|s| s.title == "コンテキスト一覧")
        .expect("context table");
    assert_eq!(ctx_table.rows.len(), 2);
    assert!(ctx_table.rows[0][2].contains("2025-04-01 〜 2026-03-31"));
    assert!(ctx_table.rows[1][3].contains("ConsolidatedMember"));

    let printable = doc.to_printable_html();
    assert!(printable.contains("1,250,000,000円"));
    assert!(printable.contains("@page { size: A4; margin: 18mm; }"));
}

#[cfg(feature = "sorane-mark")]
#[test]
fn sorane_mark_adapter_renders_moj_map_and_edinet_xbrl_fences() {
    use sorane_gov_xml::GovXmlFenceRenderer;
    use sorane_mark::{RenderExtensions, RenderOptions, render_with_extensions};

    let md = format!(
        "```moj-map layout=svg\n{SAMPLE_MOJ_MAP_XML}\n```\n\n```edinet-xbrl\n{SAMPLE_EDINET_XBRL}\n```\n"
    );
    let mut ext = RenderExtensions::new().before_builtin(GovXmlFenceRenderer::new());
    let doc = render_with_extensions(&md, &RenderOptions::default(), &mut ext)
        .expect("render moj-map and edinet-xbrl");

    assert!(doc.diagnostics.is_empty(), "{:?}", doc.diagnostics);
    assert!(doc.html.contains(r#"<figure class="sorane-gov-svg"><svg "#));
    assert!(doc.html.contains("<polygon "));
    assert!(doc.html.contains(r#"data-gov-kind="edinet-xbrl""#));
    assert!(doc.html.contains("1,250,000,000円"));
}
