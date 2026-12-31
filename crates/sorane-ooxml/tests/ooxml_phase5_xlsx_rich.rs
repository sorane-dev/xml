// SPDX-License-Identifier: MIT OR Apache-2.0

//! Phase 5 tests for `sorane-ooxml`:
//! Rich electronic-filing Excel (`.xlsx`) rendering — currency (`¥#,##0` / `#,##0"円"`),
//! Japanese Wareki dates (`令和元年5月1日`, `令和8年12月31日`), bold/shaded/aligned cell styles,
//! landscape `@page` sheet orientation, embedded DrawingML charts & safe PNG images via
//! `xl/drawings/drawing*.xml`, and `xl/comments*.xml` reviewer disclosures.

use sorane_ooxml::{
    OoxmlRenderOptions, RenderTrustState, render_ooxml_html, verify_ooxml_html_envelope,
};

fn crc32(bytes: &[u8]) -> u32 {
    let mut crc: u32 = 0xFFFF_FFFF;
    for &b in bytes {
        crc ^= u32::from(b);
        for _ in 0..8 {
            if (crc & 1) != 0 {
                crc = (crc >> 1) ^ 0xEDB8_8320;
            } else {
                crc >>= 1;
            }
        }
    }
    !crc
}

fn build_stored_zip(entries: &[(&str, &[u8])]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut central = Vec::new();
    for &(name, data) in entries {
        let local_offset = out.len() as u32;
        let nb = name.as_bytes();
        let checksum = crc32(data);
        let len = data.len() as u32;

        out.extend_from_slice(&[0x50, 0x4B, 0x03, 0x04]);
        out.extend_from_slice(&20u16.to_le_bytes());
        out.extend_from_slice(&0x0800u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&checksum.to_le_bytes());
        out.extend_from_slice(&len.to_le_bytes());
        out.extend_from_slice(&len.to_le_bytes());
        out.extend_from_slice(&(nb.len() as u16).to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(nb);
        out.extend_from_slice(data);

        central.extend_from_slice(&[0x50, 0x4B, 0x01, 0x02]);
        central.extend_from_slice(&20u16.to_le_bytes());
        central.extend_from_slice(&20u16.to_le_bytes());
        central.extend_from_slice(&0x0800u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&checksum.to_le_bytes());
        central.extend_from_slice(&len.to_le_bytes());
        central.extend_from_slice(&len.to_le_bytes());
        central.extend_from_slice(&(nb.len() as u16).to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u32.to_le_bytes());
        central.extend_from_slice(&local_offset.to_le_bytes());
        central.extend_from_slice(nb);
    }
    let cd_offset = out.len() as u32;
    let cd_size = central.len() as u32;
    out.extend_from_slice(&central);
    let count = entries.len() as u16;
    out.extend_from_slice(&[0x50, 0x4B, 0x05, 0x06]);
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&count.to_le_bytes());
    out.extend_from_slice(&count.to_le_bytes());
    out.extend_from_slice(&cd_size.to_le_bytes());
    out.extend_from_slice(&cd_offset.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out
}

/// Minimal valid PNG header + IHDR bytes (enough for magic-byte sniffing and base64 embedding).
const TINY_PNG: &[u8] = &[
    0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A, 0x00, 0x00, 0x00, 0x0D, b'I', b'H', b'D', b'R',
    0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01, 0x08, 0x02, 0x00, 0x00, 0x00, 0x90, 0x77, 0x53,
    0xDE,
];

#[test]
fn xlsx_renders_currency_wareki_styles_landscape_drawings_charts_and_comments() {
    let ct = br#"<?xml version="1.0" encoding="UTF-8"?>
<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">
  <Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>
  <Default Extension="xml" ContentType="application/xml"/>
  <Default Extension="png" ContentType="image/png"/>
  <Override PartName="/xl/workbook.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml"/>
  <Override PartName="/xl/worksheets/sheet1.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/>
  <Override PartName="/xl/styles.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.styles+xml"/>
  <Override PartName="/xl/charts/chart1.xml" ContentType="application/vnd.openxmlformats-officedocument.drawingml.chart+xml"/>
</Types>"#;

    let root_rels = br#"<?xml version="1.0" encoding="UTF-8"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
  <Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="xl/workbook.xml"/>
</Relationships>"#;

    let wb = r#"<?xml version="1.0" encoding="UTF-8"?>
<workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"
          xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships">
  <sheets>
    <sheet name="収支予算書" sheetId="1" r:id="rId1"/>
  </sheets>
</workbook>"#
        .as_bytes();

    let wb_rels = br#"<?xml version="1.0" encoding="UTF-8"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
  <Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet1.xml"/>
</Relationships>"#;

    let styles = r##"<?xml version="1.0" encoding="UTF-8"?>
<styleSheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">
  <numFmts count="4">
    <numFmt numFmtId="164" formatCode="¥#,##0"/>
    <numFmt numFmtId="165" formatCode="#,##0&quot;円&quot;"/>
    <numFmt numFmtId="166" formatCode="ggge&quot;年&quot;m&quot;月&quot;d&quot;日&quot;"/>
    <numFmt numFmtId="167" formatCode="#,##0"/>
  </numFmts>
  <fonts count="2">
    <font><name val="BIZ UDPGothic"/></font>
    <font><b/><name val="BIZ UDPGothic"/></font>
  </fonts>
  <fills count="3">
    <fill><patternFill patternType="none"/></fill>
    <fill><patternFill patternType="gray125"/></fill>
    <fill><patternFill patternType="solid"><fgColor rgb="FFE2E8F0"/></patternFill></fill>
  </fills>
  <cellXfs count="6">
    <xf numFmtId="0" fontId="0" fillId="0"/>
    <xf numFmtId="0" fontId="1" fillId="2"><alignment horizontal="center"/></xf>
    <xf numFmtId="164" fontId="1" fillId="0"/>
    <xf numFmtId="165" fontId="0" fillId="0"/>
    <xf numFmtId="166" fontId="0" fillId="0"/>
    <xf numFmtId="167" fontId="0" fillId="0"/>
  </cellXfs>
</styleSheet>"##
        .as_bytes();

    // Excel serial 43586 = 2019-05-01 (令和元年5月1日), 46387 = 2026-12-31 (令和8年12月31日)
    let sheet1 = r#"<?xml version="1.0" encoding="UTF-8"?>
<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"
           xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships">
  <sheetData>
    <row r="1">
      <c r="A1" t="inlineStr" s="1"><is><t>費目</t></is></c>
      <c r="B1" t="inlineStr" s="1"><is><t>予算額</t></is></c>
      <c r="C1" t="inlineStr" s="1"><is><t>補助対象</t></is></c>
      <c r="D1" t="inlineStr" s="1"><is><t>基準日</t></is></c>
    </row>
    <row r="2">
      <c r="A2" t="inlineStr"><is><t>システム構築費</t></is></c>
      <c r="B2" s="2"><v>1250000</v></c>
      <c r="C2" s="3"><v>350000</v></c>
      <c r="D2" s="4"><v>43586</v></c>
    </row>
    <row r="3">
      <c r="A3" t="inlineStr"><is><t>保守運用費</t></is></c>
      <c r="B3" s="5"><v>12345</v></c>
      <c r="C3" s="2"><v>-50000</v></c>
      <c r="D3" s="4"><v>46387</v></c>
    </row>
  </sheetData>
  <pageSetup orientation="landscape"/>
  <drawing r:id="rIdDraw"/>
</worksheet>"#
        .as_bytes();

    let sheet1_rels = br#"<?xml version="1.0" encoding="UTF-8"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
  <Relationship Id="rIdDraw" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/drawing" Target="../drawings/drawing1.xml"/>
  <Relationship Id="rIdCom" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/comments" Target="../comments1.xml"/>
</Relationships>"#;

    let drawing1 = r#"<?xml version="1.0" encoding="UTF-8"?>
<xdr:wsDr xmlns:xdr="http://schemas.openxmlformats.org/drawingml/2006/spreadsheetDrawing"
          xmlns:a="http://schemas.openxmlformats.org/drawingml/2006/main"
          xmlns:c="http://schemas.openxmlformats.org/drawingml/2006/chart"
          xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships">
  <xdr:twoCellAnchor>
    <xdr:graphicFrame><a:graphic><a:graphicData><c:chart r:id="rIdChart1"/></a:graphicData></a:graphic></xdr:graphicFrame>
  </xdr:twoCellAnchor>
  <xdr:twoCellAnchor>
    <xdr:pic>
      <xdr:nvPicPr><xdr:cNvPr id="2" name="組織図" descr="申請事業体制図"/></xdr:nvPicPr>
      <xdr:blipFill><a:blip r:embed="rIdImg1"/></xdr:blipFill>
    </xdr:pic>
  </xdr:twoCellAnchor>
</xdr:wsDr>"#
        .as_bytes();

    let drawing1_rels = br#"<?xml version="1.0" encoding="UTF-8"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
  <Relationship Id="rIdChart1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/chart" Target="../charts/chart1.xml"/>
  <Relationship Id="rIdImg1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/image" Target="../media/image1.png"/>
</Relationships>"#;

    let chart1 = r#"<?xml version="1.0" encoding="UTF-8"?>
<c:chartSpace xmlns:c="http://schemas.openxmlformats.org/drawingml/2006/chart" xmlns:a="http://schemas.openxmlformats.org/drawingml/2006/main">
  <c:chart>
    <c:title><c:tx><c:rich><a:p><a:r><a:t>費目別予算構成</a:t></a:r></a:p></c:rich></c:tx></c:title>
    <c:plotArea>
      <c:barChart>
        <c:barDir val="col"/>
        <c:ser>
          <c:tx><c:strRef><c:strCache><c:pt idx="0"><c:v>予算額</c:v></c:pt></c:strCache></c:strRef></c:tx>
          <c:cat><c:strRef><c:strCache><c:pt idx="0"><c:v>構築費</c:v></c:pt><c:pt idx="1"><c:v>保守費</c:v></c:pt></c:strCache></c:strRef></c:cat>
          <c:val><c:numRef><c:numCache><c:pt idx="0"><c:v>1250000</c:v></c:pt><c:pt idx="1"><c:v>12345</c:v></c:pt></c:numCache></c:numRef></c:val>
        </c:ser>
      </c:barChart>
    </c:plotArea>
  </c:chart>
</c:chartSpace>"#
        .as_bytes();

    let comments1 = r#"<?xml version="1.0" encoding="UTF-8"?>
<comments xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">
  <authors><author>経理担当</author></authors>
  <commentList>
    <comment ref="B2" authorId="0">
      <text><r><t>相見積書3社分の最安値を計上済み</t></r></text>
    </comment>
  </commentList>
</comments>"#
        .as_bytes();

    let xlsx = build_stored_zip(&[
        ("[Content_Types].xml", ct),
        ("_rels/.rels", root_rels),
        ("xl/workbook.xml", wb),
        ("xl/_rels/workbook.xml.rels", wb_rels),
        ("xl/styles.xml", styles),
        ("xl/worksheets/sheet1.xml", sheet1),
        ("xl/worksheets/_rels/sheet1.xml.rels", sheet1_rels),
        ("xl/drawings/drawing1.xml", drawing1),
        ("xl/drawings/_rels/drawing1.xml.rels", drawing1_rels),
        ("xl/charts/chart1.xml", chart1),
        ("xl/media/image1.png", TINY_PNG),
        ("xl/comments1.xml", comments1),
    ]);

    let rendered = render_ooxml_html(&xlsx).expect("render rich xlsx");

    // Landscape orientation + @page rule
    assert!(rendered.stylesheet.contains("@page ooxml-landscape"));
    assert!(rendered.body_html.contains("ooxml-sheet-landscape"));
    assert!(rendered.body_html.contains("横向き印刷"));

    // Header cell styles (bold + shaded + centered)
    assert!(rendered.body_html.contains("ooxml-cell-bold"));
    assert!(rendered.body_html.contains("ooxml-cell-shaded"));
    assert!(rendered.body_html.contains("ooxml-align-center"));

    // Currency, grouped integer, and Japanese Wareki dates
    assert!(rendered.body_html.contains("¥1,250,000"));
    assert!(rendered.body_html.contains("350,000円"));
    assert!(rendered.body_html.contains("12,345"));
    assert!(rendered.body_html.contains("-¥50,000"));
    assert!(rendered.body_html.contains("令和元年5月1日"));
    assert!(rendered.body_html.contains("令和8年12月31日"));

    // Sheet DrawingML chart and embedded safe PNG image
    assert!(rendered.body_html.contains("ooxml-chart"));
    assert!(rendered.body_html.contains("費目別予算構成"));
    assert!(rendered.body_html.contains("ooxml-sheet-image"));
    assert!(rendered.body_html.contains("data:image/png;base64,"));
    assert!(rendered.body_html.contains("申請事業体制図"));
    assert!(
        !rendered
            .unrendered_objects
            .iter()
            .any(|u| u.kind == "chart"),
        "rendered XLSX chart must not be reported as unrendered: {:?}",
        rendered.unrendered_objects
    );

    // Cell comments disclosure + inline marker
    assert!(rendered.body_html.contains("ooxml-comment-ref"));
    assert!(
        rendered
            .body_html
            .contains("セルコメント（審査確認用開示）")
    );
    assert!(rendered.body_html.contains("[B2 / 経理担当]"));
    assert!(
        rendered
            .body_html
            .contains("相見積書3社分の最安値を計上済み")
    );

    // Strict-CSP invariant: zero inline style=""
    assert!(!rendered.body_html.contains("style=\""));

    // Mode A deterministic re-verification
    let verified = verify_ooxml_html_envelope(
        &xlsx,
        &rendered.envelope,
        rendered.document_html.as_bytes(),
        &OoxmlRenderOptions::default(),
    )
    .expect("verify_ooxml_html_envelope on rich xlsx");
    assert_eq!(
        verified.resulting_trust_state,
        RenderTrustState::ServerVerified
    );
}
