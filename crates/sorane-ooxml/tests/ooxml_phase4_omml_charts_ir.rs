// SPDX-License-Identifier: MIT OR Apache-2.0

//! Phase 4 tests for `sorane-ooxml`:
//! - OMML (`m:oMath` / `m:oMathPara`) -> Strict-CSP HTML5, W3C MathML, linear text, and depth bounds
//! - DrawingML charts (Column / Bar / Line / Pie) -> Strict-CSP SVG & DOCX HTML figure + fallback on unsupported chart types
//! - DOCX endnotes and comments disclosure
//! - Lane C `ir-json` deterministic render and Mode A verification

use sorane_ooxml::{
    ChartKind, OoxmlInspectOptions, OoxmlRenderOptions, OpcLimits, RenderOutputFormat,
    RenderTrustState, parse_drawingml_chart, render_chart_standalone_svg, render_omml_html,
    render_omml_mathml, render_omml_plain_text, render_ooxml_html, render_ooxml_ir_json,
    render_pptx_slides_svg, verify_ooxml_html_envelope, verify_ooxml_ir_json_envelope,
    verify_pptx_svg_envelope,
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

#[test]
fn omml_converts_fractions_scripts_radicals_and_matrices_to_html_mathml_and_text() {
    let xml = r#"<m:oMath xmlns:m="http://schemas.openxmlformats.org/officeDocument/2006/math">
      <m:f>
        <m:num><m:sSup><m:e><m:r><m:t>x</m:t></m:r></m:e><m:sup><m:r><m:t>2</m:t></m:r></m:sup></m:sSup></m:num>
        <m:den><m:rad><m:e><m:r><m:t>y</m:t></m:r></m:e></m:rad></m:den>
      </m:f>
      <m:r><m:t>=</m:t></m:r>
      <m:m>
        <m:mr><m:e><m:r><m:t>1</m:t></m:r></m:e><m:e><m:r><m:t>0</m:t></m:r></m:e></m:mr>
        <m:mr><m:e><m:r><m:t>0</m:t></m:r></m:e><m:e><m:r><m:t>1</m:t></m:r></m:e></m:mr>
      </m:m>
    </m:oMath>"#;
    let doc = roxmltree::Document::parse(xml).expect("parse omml");
    let root = doc.root_element();

    let html = render_omml_html(root, true);
    assert!(html.contains("ooxml-math-block"));
    assert!(html.contains("ooxml-frac"));
    assert!(html.contains("<sup>2</sup>"));
    assert!(html.contains("ooxml-rad"));
    assert!(html.contains("ooxml-matrix"));
    assert!(!html.contains("style=\""));

    let mathml = render_omml_mathml(root, true);
    assert!(mathml.contains("<mfrac>"));
    assert!(mathml.contains("<msup>"));
    assert!(mathml.contains("<msqrt>"));
    assert!(mathml.contains("<mtable>"));

    let plain = render_omml_plain_text(root);
    assert!(plain.contains("(x^2)/(√(y))"));
    assert!(plain.contains("[1, 0; 0, 1]"));
}

#[test]
fn docx_renders_omml_chart_endnotes_and_comments_without_false_unrendered_chart() {
    let ct = br#"<?xml version="1.0" encoding="UTF-8"?>
<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">
  <Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>
  <Default Extension="xml" ContentType="application/xml"/>
  <Override PartName="/word/document.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"/>
  <Override PartName="/word/charts/chart1.xml" ContentType="application/vnd.openxmlformats-officedocument.drawingml.chart+xml"/>
</Types>"#;
    let root_rels = br#"<?xml version="1.0" encoding="UTF-8"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
  <Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="word/document.xml"/>
</Relationships>"#;
    let doc_rels = br#"<?xml version="1.0" encoding="UTF-8"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
  <Relationship Id="rIdChart" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/chart" Target="charts/chart1.xml"/>
  <Relationship Id="rIdEnd" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/endnotes" Target="endnotes.xml"/>
  <Relationship Id="rIdCom" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/comments" Target="comments.xml"/>
</Relationships>"#;
    let docx_xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"
            xmlns:m="http://schemas.openxmlformats.org/officeDocument/2006/math"
            xmlns:c="http://schemas.openxmlformats.org/drawingml/2006/chart"
            xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships">
  <w:body>
    <w:p>
      <w:r><w:t>補助率の算定式:</w:t></w:r>
      <m:oMath><m:f><m:num><m:r><m:t>A</m:t></m:r></m:num><m:den><m:r><m:t>B</m:t></m:r></m:den></m:f></m:oMath>
      <w:r><w:endnoteReference w:id="1"/></w:r>
    </w:p>
    <w:p>
      <w:r><w:drawing><c:chart r:id="rIdChart"/></w:drawing></w:r>
    </w:p>
  </w:body>
</w:document>"#
        .as_bytes();
    let chart_xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<c:chartSpace xmlns:c="http://schemas.openxmlformats.org/drawingml/2006/chart" xmlns:a="http://schemas.openxmlformats.org/drawingml/2006/main">
  <c:chart>
    <c:title><c:tx><c:rich><a:p><a:r><a:t>年度別申請件数</a:t></a:r></a:p></c:rich></c:tx></c:title>
    <c:plotArea>
      <c:barChart>
        <c:barDir val="col"/>
        <c:ser>
          <c:tx><c:strRef><c:strCache><c:pt idx="0"><c:v>電子申請</c:v></c:pt></c:strCache></c:strRef></c:tx>
          <c:cat><c:strRef><c:strCache><c:pt idx="0"><c:v>2025</c:v></c:pt><c:pt idx="1"><c:v>2026</c:v></c:pt></c:strCache></c:strRef></c:cat>
          <c:val><c:numRef><c:numCache><c:pt idx="0"><c:v>120</c:v></c:pt><c:pt idx="1"><c:v>245</c:v></c:pt></c:numCache></c:numRef></c:val>
        </c:ser>
      </c:barChart>
    </c:plotArea>
  </c:chart>
</c:chartSpace>"#
        .as_bytes();
    let endnotes_xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<w:endnotes xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">
  <w:endnote w:id="1"><w:p><w:r><w:t>文末注記: 端数は千円未満切捨て。</w:t></w:r></w:p></w:endnote>
</w:endnotes>"#
        .as_bytes();
    let comments_xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<w:comments xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">
  <w:comment w:id="10" w:author="審査担当A" w:date="2026-12-30T10:00:00Z">
    <w:p><w:r><w:t>添付見積書との突合を確認してください。</w:t></w:r></w:p>
  </w:comment>
</w:comments>"#
        .as_bytes();

    let docx = build_stored_zip(&[
        ("[Content_Types].xml", ct),
        ("_rels/.rels", root_rels),
        ("word/_rels/document.xml.rels", doc_rels),
        ("word/document.xml", docx_xml),
        ("word/charts/chart1.xml", chart_xml),
        ("word/endnotes.xml", endnotes_xml),
        ("word/comments.xml", comments_xml),
    ]);

    let rendered = render_ooxml_html(&docx).expect("render_ooxml_html");
    assert!(rendered.body_html.contains("ooxml-frac"));
    assert!(rendered.body_html.contains("ooxml-chart"));
    assert!(rendered.body_html.contains("年度別申請件数"));
    assert!(rendered.body_html.contains("245"));
    assert!(rendered.body_html.contains("<sup>[E1]</sup>"));
    assert!(rendered.body_html.contains("ooxml-endnotes"));
    assert!(rendered.body_html.contains("端数は千円未満切捨て"));
    assert!(rendered.body_html.contains("ooxml-comments"));
    assert!(rendered.body_html.contains("審査担当A"));
    assert!(!rendered.body_html.contains("style=\""));
    assert!(
        !rendered
            .unrendered_objects
            .iter()
            .any(|u| u.kind == "chart"),
        "rendered chart must not be reported as unrendered: {:?}",
        rendered.unrendered_objects
    );

    let verified = verify_ooxml_html_envelope(
        &docx,
        &rendered.envelope,
        rendered.document_html.as_bytes(),
        &OoxmlRenderOptions::default(),
    )
    .expect("verify_ooxml_html_envelope");
    assert_eq!(
        verified.resulting_trust_state,
        RenderTrustState::ServerVerified
    );
}

#[test]
fn pptx_renders_column_line_pie_charts_as_strict_svg_and_flags_unsupported_chart() {
    let ct = br#"<?xml version="1.0" encoding="UTF-8"?>
<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">
  <Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>
  <Default Extension="xml" ContentType="application/xml"/>
  <Override PartName="/ppt/presentation.xml" ContentType="application/vnd.openxmlformats-officedocument.presentationml.presentation.main+xml"/>
</Types>"#;
    let root_rels = br#"<?xml version="1.0" encoding="UTF-8"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
  <Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="ppt/presentation.xml"/>
</Relationships>"#;
    let pres = br#"<?xml version="1.0" encoding="UTF-8"?>
<p:presentation xmlns:p="http://schemas.openxmlformats.org/presentationml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships">
  <p:sldIdLst>
    <p:sldId id="256" r:id="rId1"/>
    <p:sldId id="257" r:id="rId2"/>
  </p:sldIdLst>
</p:presentation>"#;
    let pres_rels = br#"<?xml version="1.0" encoding="UTF-8"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
  <Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/slide" Target="slides/slide1.xml"/>
  <Relationship Id="rId2" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/slide" Target="slides/slide2.xml"/>
</Relationships>"#;
    let slide1_rels = br#"<?xml version="1.0" encoding="UTF-8"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
  <Relationship Id="rIdC1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/chart" Target="../charts/chart1.xml"/>
  <Relationship Id="rIdC2" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/chart" Target="../charts/chart2.xml"/>
</Relationships>"#;
    let slide2_rels = br#"<?xml version="1.0" encoding="UTF-8"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
  <Relationship Id="rIdC3" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/chart" Target="../charts/chart3.xml"/>
</Relationships>"#;

    let slide1 = r#"<?xml version="1.0" encoding="UTF-8"?>
<p:sld xmlns:p="http://schemas.openxmlformats.org/presentationml/2006/main"
       xmlns:a="http://schemas.openxmlformats.org/drawingml/2006/main"
       xmlns:c="http://schemas.openxmlformats.org/drawingml/2006/chart"
       xmlns:m="http://schemas.openxmlformats.org/officeDocument/2006/math"
       xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships">
  <p:cSld><p:spTree>
    <p:sp>
      <p:spPr><a:xfrm><a:off x="400000" y="200000"/><a:ext cx="8000000" cy="600000"/></a:xfrm></p:spPr>
      <p:txBody><a:p><a:r><a:t>推移式: </a:t></a:r><m:oMath><m:sSup><m:e><m:r><m:t>n</m:t></m:r></m:e><m:sup><m:r><m:t>2</m:t></m:r></m:sup></m:sSup></m:oMath></a:p></p:txBody>
    </p:sp>
    <p:graphicFrame>
      <p:xfrm><a:off x="400000" y="1000000"/><a:ext cx="4200000" cy="3400000"/></p:xfrm>
      <a:graphic><a:graphicData><c:chart r:id="rIdC1"/></a:graphicData></a:graphic>
    </p:graphicFrame>
    <p:graphicFrame>
      <p:xfrm><a:off x="4800000" y="1000000"/><a:ext cx="4200000" cy="3400000"/></p:xfrm>
      <a:graphic><a:graphicData><c:chart r:id="rIdC2"/></a:graphicData></a:graphic>
    </p:graphicFrame>
  </p:spTree></p:cSld>
</p:sld>"#
        .as_bytes();

    let slide2 = br#"<?xml version="1.0" encoding="UTF-8"?>
<p:sld xmlns:p="http://schemas.openxmlformats.org/presentationml/2006/main"
       xmlns:a="http://schemas.openxmlformats.org/drawingml/2006/main"
       xmlns:c="http://schemas.openxmlformats.org/drawingml/2006/chart"
       xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships">
  <p:cSld><p:spTree>
    <p:graphicFrame>
      <p:xfrm><a:off x="400000" y="600000"/><a:ext cx="6000000" cy="3600000"/></p:xfrm>
      <a:graphic><a:graphicData><c:chart r:id="rIdC3"/></a:graphicData></a:graphic>
    </p:graphicFrame>
  </p:spTree></p:cSld>
</p:sld>"#;

    let line_chart = r#"<?xml version="1.0" encoding="UTF-8"?>
<c:chartSpace xmlns:c="http://schemas.openxmlformats.org/drawingml/2006/chart" xmlns:a="http://schemas.openxmlformats.org/drawingml/2006/main">
  <c:chart>
    <c:title><c:tx><c:rich><a:p><a:r><a:t>月次推移</a:t></a:r></a:p></c:rich></c:tx></c:title>
    <c:plotArea>
      <c:lineChart>
        <c:ser>
          <c:tx><c:strRef><c:strCache><c:pt idx="0"><c:v>実績</c:v></c:pt></c:strCache></c:strRef></c:tx>
          <c:cat><c:strRef><c:strCache><c:pt idx="0"><c:v>4月</c:v></c:pt><c:pt idx="1"><c:v>5月</c:v></c:pt><c:pt idx="2"><c:v>6月</c:v></c:pt></c:strCache></c:strRef></c:cat>
          <c:val><c:numRef><c:numCache><c:pt idx="0"><c:v>10</c:v></c:pt><c:pt idx="1"><c:v>25</c:v></c:pt><c:pt idx="2"><c:v>40</c:v></c:pt></c:numCache></c:numRef></c:val>
        </c:ser>
      </c:lineChart>
    </c:plotArea>
  </c:chart>
</c:chartSpace>"#
        .as_bytes();

    let pie_chart = r#"<?xml version="1.0" encoding="UTF-8"?>
<c:chartSpace xmlns:c="http://schemas.openxmlformats.org/drawingml/2006/chart" xmlns:a="http://schemas.openxmlformats.org/drawingml/2006/main">
  <c:chart>
    <c:title><c:tx><c:rich><a:p><a:r><a:t>構成比</a:t></a:r></a:p></c:rich></c:tx></c:title>
    <c:plotArea>
      <c:pieChart>
        <c:ser>
          <c:cat><c:strRef><c:strCache><c:pt idx="0"><c:v>A</c:v></c:pt><c:pt idx="1"><c:v>B</c:v></c:pt></c:strCache></c:strRef></c:cat>
          <c:val><c:numRef><c:numCache><c:pt idx="0"><c:v>70</c:v></c:pt><c:pt idx="1"><c:v>30</c:v></c:pt></c:numCache></c:numRef></c:val>
        </c:ser>
      </c:pieChart>
    </c:plotArea>
  </c:chart>
</c:chartSpace>"#
        .as_bytes();

    let radar_chart = br#"<?xml version="1.0" encoding="UTF-8"?>
<c:chartSpace xmlns:c="http://schemas.openxmlformats.org/drawingml/2006/chart">
  <c:chart><c:plotArea><c:radarChart/></c:plotArea></c:chart>
</c:chartSpace>"#;

    // Also test direct parse_drawingml_chart + standalone SVG helper.
    let parsed_pie = parse_drawingml_chart(pie_chart, &OpcLimits::default())
        .expect("parse pie chart")
        .expect("pie chart supported");
    assert_eq!(parsed_pie.kind, ChartKind::Pie);
    let standalone = render_chart_standalone_svg(&parsed_pie, 400, 300);
    assert!(standalone.contains("<path d=\"M "));
    assert!(!standalone.contains("style=\""));

    let pptx = build_stored_zip(&[
        ("[Content_Types].xml", ct),
        ("_rels/.rels", root_rels),
        ("ppt/presentation.xml", pres),
        ("ppt/_rels/presentation.xml.rels", pres_rels),
        ("ppt/slides/_rels/slide1.xml.rels", slide1_rels),
        ("ppt/slides/_rels/slide2.xml.rels", slide2_rels),
        ("ppt/slides/slide1.xml", slide1),
        ("ppt/slides/slide2.xml", slide2),
        ("ppt/charts/chart1.xml", line_chart),
        ("ppt/charts/chart2.xml", pie_chart),
        ("ppt/charts/chart3.xml", radar_chart),
    ]);

    let deck = render_pptx_slides_svg(&pptx).expect("render_pptx_slides_svg");
    assert_eq!(deck.slides.len(), 2);
    assert!(deck.slides[0].svg.contains("n^2"));
    assert!(deck.slides[0].svg.contains("<polyline "));
    assert!(deck.slides[0].svg.contains("<path d=\"M "));
    assert!(deck.slides[0].svg.contains("月次推移"));
    assert!(deck.slides[0].svg.contains("構成比"));
    assert!(!deck.slides[0].svg.contains("style=\""));

    // Slide 2's unsupported radarChart must emit explicit fallback placeholder + notice.
    assert!(deck.slides[1].svg.contains("未描画グラフ"));
    assert!(
        deck.unrendered_objects
            .iter()
            .any(|u| u.kind == "chart" && (u.part.contains("chart3") || u.part.contains("slide2")))
    );
    assert!(
        !deck
            .unrendered_objects
            .iter()
            .any(|u| u.part.contains("chart1") || u.part.contains("chart2")),
        "rendered charts chart1/chart2 must not be listed as unrendered: {:?}",
        deck.unrendered_objects
    );

    let verified = verify_pptx_svg_envelope(
        &pptx,
        &deck.envelope,
        deck.combined_svg.as_bytes(),
        &sorane_ooxml::PptxSvgOptions::default(),
    )
    .expect("verify_pptx_svg_envelope");
    assert_eq!(
        verified.resulting_trust_state,
        RenderTrustState::ServerVerified
    );
}

#[test]
fn lane_c_ir_json_is_deterministic_and_blocks_tampering() {
    let ct = br#"<?xml version="1.0" encoding="UTF-8"?>
<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">
  <Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>
  <Default Extension="xml" ContentType="application/xml"/>
  <Override PartName="/word/document.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"/>
</Types>"#;
    let root_rels = br#"<?xml version="1.0" encoding="UTF-8"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
  <Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="word/document.xml"/>
</Relationships>"#;
    let docx_xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">
  <w:body><w:p><w:r><w:t>IR JSON 決定論的検証</w:t></w:r></w:p></w:body>
</w:document>"#
        .as_bytes();
    let docx = build_stored_zip(&[
        ("[Content_Types].xml", ct),
        ("_rels/.rels", root_rels),
        ("word/document.xml", docx_xml),
    ]);

    let ir1 = render_ooxml_ir_json(&docx).expect("render_ooxml_ir_json #1");
    let ir2 = render_ooxml_ir_json(&docx).expect("render_ooxml_ir_json #2");
    assert_eq!(ir1.ir_json, ir2.ir_json);
    assert_eq!(ir1.envelope.output.format, RenderOutputFormat::IrJson);
    assert!(ir1.envelope.output.deterministic);

    let ok = verify_ooxml_ir_json_envelope(
        &docx,
        &ir1.envelope,
        ir1.ir_json.as_bytes(),
        &OoxmlInspectOptions::default(),
    )
    .expect("verify_ooxml_ir_json_envelope honest");
    assert_eq!(ok.resulting_trust_state, RenderTrustState::ServerVerified);

    let tampered = ir1
        .ir_json
        .replace("IR JSON 決定論的検証", "改ざんテキスト");
    let bad = verify_ooxml_ir_json_envelope(
        &docx,
        &ir1.envelope,
        tampered.as_bytes(),
        &OoxmlInspectOptions::default(),
    )
    .expect("verify_ooxml_ir_json_envelope tampered");
    assert_eq!(
        bad.resulting_trust_state,
        RenderTrustState::VerificationMismatch
    );
}
