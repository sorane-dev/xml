// SPDX-License-Identifier: MIT OR Apache-2.0

#[cfg(feature = "zip")]
mod common;

#[cfg(feature = "jp-gov")]
use sorane_xml::{DEFAULT_PRINT_CSS, FormatRegistry};
use sorane_xml::{DocKind, detect_kind, inspect};

#[cfg(feature = "jp-gov")]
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

#[cfg(feature = "jp-gov")]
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

#[cfg(feature = "jp-gov")]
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

#[cfg(all(feature = "sorane-mark", feature = "jp-gov"))]
#[test]
fn sorane_mark_adapter_renders_moj_map_and_edinet_xbrl_fences() {
    use sorane_mark::{RenderExtensions, RenderOptions, render_with_extensions};
    use sorane_xml::GovXmlFenceRenderer;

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

#[test]
fn edinet_and_tdnet_ixbrl_extract_dei_scale_sign_exclude_continuation_and_format() {
    let ixbrl = r#"<?xml version="1.0" encoding="UTF-8"?>
<html xmlns="http://www.w3.org/1999/xhtml"
      xmlns:ix="http://www.xbrl.org/2013/inlineXBRL"
      xmlns:ixt="http://www.xbrl.org/inlineXBRL/transformation/2020-02-12"
      xmlns:xbrli="http://www.xbrl.org/2003/instance"
      xmlns:iso4217="http://www.xbrl.org/2003/iso4217"
      xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance"
      xmlns:jpdei_cor="http://disclosure.edinet-fsa.go.jp/taxonomy/jpdei/2024-02-01/jpdei_cor"
      xmlns:jppfs_cor="http://disclosure.edinet-fsa.go.jp/taxonomy/jppfs/2024-02-01/jppfs_cor">
  <head><title>有価証券報告書</title></head>
  <body>
    <ix:header>
      <ix:hidden>
        <ix:nonNumeric name="jpdei_cor:FilerNameInJapaneseDEI" contextRef="FilingDateInstant">株式会社そらねiXBRL</ix:nonNumeric>
        <ix:nonNumeric name="jpdei_cor:DocumentTypeDEI" contextRef="FilingDateInstant">有価証券報告書</ix:nonNumeric>
        <ix:nonNumeric name="jpdei_cor:EDINETCodeDEI" contextRef="FilingDateInstant">E88888</ix:nonNumeric>
      </ix:hidden>
      <ix:resources>
        <xbrli:context id="CurrentYearDuration">
          <xbrli:entity><xbrli:identifier scheme="http://disclosure.edinet-fsa.go.jp">E88888-000</xbrli:identifier></xbrli:entity>
          <xbrli:period><xbrli:startDate>2025-04-01</xbrli:startDate><xbrli:endDate>2026-03-31</xbrli:endDate></xbrli:period>
        </xbrli:context>
        <xbrli:unit id="JPY"><xbrli:measure>iso4217:JPY</xbrli:measure></xbrli:unit>
      </ix:resources>
    </ix:header>
    <p>売上高：<ix:nonFraction name="jppfs_cor:NetSales" contextRef="CurrentYearDuration" unitRef="JPY" scale="6">1,250</ix:nonFraction>百万円</p>
    <p>営業利益：<ix:nonFraction name="jppfs_cor:OperatingIncome" contextRef="CurrentYearDuration" unitRef="JPY" scale="6" sign="-">45</ix:nonFraction>百万円</p>
    <p>経常利益：<ix:nonFraction name="jppfs_cor:OrdinaryIncome" contextRef="CurrentYearDuration" unitRef="JPY" format="ixt:zerodash">―</ix:nonFraction>円</p>
    <p>純資産：<ix:nonFraction name="jppfs_cor:NetAssets" contextRef="CurrentYearDuration" unitRef="JPY" xsi:nil="true"/></p>
    <p>配当：<ix:nonFraction name="jppfs_cor:DividendPerShare" contextRef="CurrentYearDuration" unitRef="JPY" scale="-2">1250</ix:nonFraction>円</p>
    <ix:nonNumeric name="jppfs_cor:AccountingPolicyTextBlock" contextRef="CurrentYearDuration" continuedAt="cont-1">会計方針<ix:exclude>注記番号</ix:exclude>の概要</ix:nonNumeric>
    <ix:continuation id="cont-1" continuedAt="cont-2">および継続開示</ix:continuation>
    <ix:continuation id="cont-2">事項。</ix:continuation>
  </body>
</html>"#;

    let bytes = ixbrl.as_bytes();
    assert_eq!(detect_kind(bytes), Some(DocKind::EdinetXbrl));

    let doc = inspect(bytes).expect("inspect iXBRL");
    assert_eq!(doc.kind, DocKind::EdinetXbrl);
    assert_eq!(doc.title, "株式会社そらねiXBRL — 有価証券報告書");
    assert!(
        doc.metadata
            .iter()
            .any(|kv| kv.label == "形式" && kv.value == "Inline XBRL (iXBRL)")
    );
    assert!(
        doc.metadata
            .iter()
            .any(|kv| kv.label == "EDINETコード" && kv.value == "E88888")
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
            .any(|r| r[0] == "売上高" && r[1] == "1,250,000,000円" && r[2] == "JPY"),
        "rows: {:?}",
        facts.rows
    );
    assert!(
        facts
            .rows
            .iter()
            .any(|r| r[0] == "営業利益" && r[1] == "-45,000,000円"),
        "rows: {:?}",
        facts.rows
    );
    assert!(
        facts
            .rows
            .iter()
            .any(|r| r[0] == "経常利益" && r[1] == "0円"),
        "rows: {:?}",
        facts.rows
    );
    assert!(
        facts
            .rows
            .iter()
            .any(|r| r[0] == "純資産" && r[1] == "(nil)"),
        "rows: {:?}",
        facts.rows
    );
    assert!(
        facts
            .rows
            .iter()
            .any(|r| r[0] == "1株当たり配当額" && r[1] == "12.5円"),
        "rows: {:?}",
        facts.rows
    );
    let policy_row = facts
        .rows
        .iter()
        .find(|r| r[0] == "AccountingPolicyTextBlock")
        .expect("continuation fact");
    assert!(
        !policy_row[1].contains("注記番号"),
        "ix:exclude leaked: {}",
        policy_row[1]
    );
    assert!(
        policy_row[1].contains("および継続開示") && policy_row[1].contains("事項。"),
        "continuation missing: {}",
        policy_row[1]
    );
}

#[test]
fn tdnet_ixbrl_extracts_company_name_and_profit() {
    let tdnet = r#"<?xml version="1.0" encoding="UTF-8"?>
<html xmlns="http://www.w3.org/1999/xhtml"
      xmlns:ix="http://www.xbrl.org/2013/inlineXBRL"
      xmlns:xbrli="http://www.xbrl.org/2003/instance"
      xmlns:iso4217="http://www.xbrl.org/2003/iso4217"
      xmlns:tse-ed-t="http://www.xbrl.tdnet.info/taxonomy/jp/tse/tdnet/ed/t/2014-01-12">
  <body>
    <ix:header>
      <ix:hidden>
        <ix:nonNumeric name="tse-ed-t:CompanyName" contextRef="FilingDateInstant">東証テスト株式会社</ix:nonNumeric>
        <ix:nonNumeric name="tse-ed-t:DocumentName" contextRef="FilingDateInstant">決算短信〔日本基準〕</ix:nonNumeric>
        <ix:nonNumeric name="tse-ed-t:SecuritiesCode" contextRef="FilingDateInstant">99990</ix:nonNumeric>
      </ix:hidden>
      <ix:resources>
        <xbrli:context id="FY"><xbrli:entity><xbrli:identifier scheme="http://www.xbrl.tdnet.info">99990</xbrli:identifier></xbrli:entity><xbrli:period><xbrli:startDate>2025-04-01</xbrli:startDate><xbrli:endDate>2026-03-31</xbrli:endDate></xbrli:period></xbrli:context>
        <xbrli:unit id="JPY"><xbrli:measure>iso4217:JPY</xbrli:measure></xbrli:unit>
      </ix:resources>
    </ix:header>
    <ix:nonFraction name="tse-ed-t:OperatingProfit" contextRef="FY" unitRef="JPY" scale="6">320</ix:nonFraction>
  </body>
</html>"#;

    let doc = inspect(tdnet.as_bytes()).expect("inspect TDnet iXBRL");
    assert_eq!(doc.kind, DocKind::EdinetXbrl);
    assert_eq!(doc.title, "東証テスト株式会社 — 決算短信〔日本基準〕");
    assert!(
        doc.metadata
            .iter()
            .any(|kv| kv.label == "証券コード" && kv.value == "99990")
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
            .any(|r| r[0] == "営業利益" && r[1] == "320,000,000円"),
        "rows: {:?}",
        facts.rows
    );
}

#[cfg(all(feature = "xslt", feature = "zip"))]
#[test]
fn edinet_zip_inspects_ixbrl_htm_and_ignores_plain_html() {
    use sorane_xml::{PureRustXslt1Engine, SandboxOptions, XsltOptions, render_official_package};

    let ixbrl = r#"<?xml version="1.0" encoding="UTF-8"?>
<html xmlns="http://www.w3.org/1999/xhtml"
      xmlns:ix="http://www.xbrl.org/2013/inlineXBRL"
      xmlns:jpdei_cor="http://disclosure.edinet-fsa.go.jp/taxonomy/jpdei/2024-02-01/jpdei_cor">
  <body>
    <ix:header><ix:hidden>
      <ix:nonNumeric name="jpdei_cor:FilerNameInJapaneseDEI" contextRef="c1">ZIPテスト社</ix:nonNumeric>
    </ix:hidden></ix:header>
  </body>
</html>"#
        .as_bytes();
    let plain_html = b"<!doctype html><html><body><br>not xml</body></html>";
    let zip = common::build_zip(&[
        (b"PublicDoc/0101010_ixbrl.htm", false, ixbrl),
        (b"AuditDoc/readme.html", false, plain_html),
    ]);

    let doc = inspect(&zip).expect("inspect EDINET ZIP");
    assert_eq!(doc.kind, DocKind::EgovPackage);
    assert_eq!(doc.title, "ZIPテスト社");
    assert!(doc.diagnostics.is_empty(), "{:?}", doc.diagnostics);
    assert!(
        doc.package_entries
            .iter()
            .any(|e| e.path == "PublicDoc/0101010_ixbrl.htm" && e.kind_hint == "xml")
    );
    assert!(
        doc.package_entries
            .iter()
            .any(|e| e.path == "AuditDoc/readme.html" && e.kind_hint == "other")
    );

    let pkg = render_official_package(
        &zip,
        &PureRustXslt1Engine::new(),
        &XsltOptions::default(),
        &SandboxOptions::default(),
    )
    .expect("render EDINET ZIP");
    assert_eq!(pkg.documents.len(), 1);
    assert_eq!(pkg.documents[0].doc_kind, DocKind::EdinetXbrl);
    assert!(pkg.diagnostics.is_empty(), "{:?}", pkg.diagnostics);
}

#[cfg(feature = "sorane-mark")]
#[test]
fn sorane_mark_adapter_renders_ixbrl_fence() {
    use sorane_mark::{RenderExtensions, RenderOptions, render_with_extensions};
    use sorane_xml::GovXmlFenceRenderer;

    let md = concat!(
        "```ixbrl\n",
        r#"<?xml version="1.0" encoding="UTF-8"?>"#,
        "\n",
        r#"<html xmlns="http://www.w3.org/1999/xhtml" xmlns:ix="http://www.xbrl.org/2013/inlineXBRL" xmlns:jpdei_cor="http://disclosure.edinet-fsa.go.jp/taxonomy/jpdei/2024-02-01/jpdei_cor"><body><ix:nonNumeric name="jpdei_cor:FilerNameInJapaneseDEI" contextRef="c1">フェンス社</ix:nonNumeric></body></html>"#,
        "\n```\n",
    );
    let mut ext = RenderExtensions::new().before_builtin(GovXmlFenceRenderer::new());
    let doc = render_with_extensions(md, &RenderOptions::default(), &mut ext)
        .expect("render ixbrl fence");
    assert!(doc.diagnostics.is_empty(), "{:?}", doc.diagnostics);
    assert!(doc.html.contains(r#"data-gov-kind="edinet-xbrl""#));
    assert!(doc.html.contains("フェンス社"));
}
