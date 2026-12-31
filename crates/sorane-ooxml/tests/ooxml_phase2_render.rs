// SPDX-License-Identifier: MIT OR Apache-2.0

//! Synthetic Phase 2 test suite for `sorane-ooxml`:
//! DOCX and XLSX Strict-CSP HTML5 + CSS Paged Media rendering and Mode A verification.

use miniz_oxide::deflate::compress_to_vec;
use sorane_ooxml::{
    OoxmlKind, OoxmlRenderOptions, RenderOutputFormat, RenderTrustState, render_ooxml_html,
    render_ooxml_html_with_options, verify_ooxml_html_envelope,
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

fn build_zip(entries: &[(&str, &[u8])]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut central = Vec::new();
    for &(name, data) in entries {
        let local_offset = out.len() as u32;
        let nb = name.as_bytes();
        let checksum = crc32(data);
        let payload = compress_to_vec(data, 6);
        let comp_len = payload.len() as u32;
        let uncomp_len = data.len() as u32;

        out.extend_from_slice(&[0x50, 0x4B, 0x03, 0x04]);
        out.extend_from_slice(&20u16.to_le_bytes());
        out.extend_from_slice(&0x0800u16.to_le_bytes());
        out.extend_from_slice(&8u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&checksum.to_le_bytes());
        out.extend_from_slice(&comp_len.to_le_bytes());
        out.extend_from_slice(&uncomp_len.to_le_bytes());
        out.extend_from_slice(&(nb.len() as u16).to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(nb);
        out.extend_from_slice(&payload);

        central.extend_from_slice(&[0x50, 0x4B, 0x01, 0x02]);
        central.extend_from_slice(&20u16.to_le_bytes());
        central.extend_from_slice(&20u16.to_le_bytes());
        central.extend_from_slice(&0x0800u16.to_le_bytes());
        central.extend_from_slice(&8u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&checksum.to_le_bytes());
        central.extend_from_slice(&comp_len.to_le_bytes());
        central.extend_from_slice(&uncomp_len.to_le_bytes());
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

fn rich_docx_fixture() -> Vec<u8> {
    let ct = br#"<?xml version="1.0" encoding="UTF-8"?>
<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">
  <Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>
  <Default Extension="xml" ContentType="application/xml"/>
  <Default Extension="png" ContentType="image/png"/>
  <Default Extension="emf" ContentType="image/x-emf"/>
  <Override PartName="/word/document.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"/>
</Types>"#;
    let root_rels = br#"<?xml version="1.0" encoding="UTF-8"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
  <Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="word/document.xml"/>
</Relationships>"#;
    let core = r#"<?xml version="1.0" encoding="UTF-8"?>
<cp:coreProperties xmlns:cp="http://schemas.openxmlformats.org/package/2006/metadata/core-properties" xmlns:dc="http://purl.org/dc/elements/1.1/">
  <dc:title>補助金事業計画書</dc:title>
</cp:coreProperties>"#
        .as_bytes();
    let styles = r#"<?xml version="1.0" encoding="UTF-8"?>
<w:styles xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">
  <w:style w:type="paragraph" w:styleId="CustomH1">
    <w:name w:val="見出し 1"/>
    <w:pPr><w:outlineLvl w:val="0"/></w:pPr>
  </w:style>
</w:styles>"#
        .as_bytes();
    let numbering = br#"<?xml version="1.0" encoding="UTF-8"?>
<w:numbering xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">
  <w:abstractNum w:abstractNumId="1"><w:lvl w:ilvl="0"><w:numFmt w:val="decimal"/></w:lvl></w:abstractNum>
  <w:abstractNum w:abstractNumId="2"><w:lvl w:ilvl="0"><w:numFmt w:val="bullet"/></w:lvl></w:abstractNum>
  <w:num w:numId="1"><w:abstractNumId w:val="1"/></w:num>
  <w:num w:numId="2"><w:abstractNumId w:val="2"/></w:num>
</w:numbering>"#;
    let doc_rels = br#"<?xml version="1.0" encoding="UTF-8"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
  <Relationship Id="rIdImg1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/image" Target="media/logo.png"/>
  <Relationship Id="rIdEmf1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/image" Target="media/legacy.emf"/>
  <Relationship Id="rIdLinkOk" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/hyperlink" Target="https://sorane.dev/docs" TargetMode="External"/>
  <Relationship Id="rIdLinkBad" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/hyperlink" Target="javascript:alert(1)" TargetMode="External"/>
  <Relationship Id="rIdHdr" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/header" Target="header1.xml"/>
  <Relationship Id="rIdFn" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/footnotes" Target="footnotes.xml"/>
</Relationships>"#;
    let header1 = r#"<?xml version="1.0" encoding="UTF-8"?>
<w:hdr xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">
  <w:p><w:r><w:t>別紙様式1（申請用）</w:t></w:r></w:p>
</w:hdr>"#
        .as_bytes();
    let footnotes = r#"<?xml version="1.0" encoding="UTF-8"?>
<w:footnotes xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">
  <w:footnote w:type="separator" w:id="-1"><w:p><w:r><w:t>---</w:t></w:r></w:p></w:footnote>
  <w:footnote w:id="1"><w:p><w:r><w:t>税込金額を記載してください。</w:t></w:r></w:p></w:footnote>
</w:footnotes>"#
        .as_bytes();
    let doc = r#"<?xml version="1.0" encoding="UTF-8"?>
<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"
            xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"
            xmlns:a="http://schemas.openxmlformats.org/drawingml/2006/main"
            xmlns:wp="http://schemas.openxmlformats.org/drawingml/2006/wordprocessingDrawing">
  <w:body>
    <w:p>
      <w:pPr><w:pStyle w:val="CustomH1"/><w:jc w:val="center"/></w:pPr>
      <w:r><w:t>第1章 実施計画</w:t></w:r>
    </w:p>
    <w:p>
      <w:r><w:rPr><w:b/></w:rPr><w:t>重要事項</w:t></w:r>
      <w:r><w:t>: </w:t></w:r>
      <w:hyperlink r:id="rIdLinkOk"><w:r><w:t>公式ガイド</w:t></w:r></w:hyperlink>
      <w:r><w:t> / </w:t></w:r>
      <w:hyperlink r:id="rIdLinkBad"><w:r><w:t>危険リンク文字列</w:t></w:r></w:hyperlink>
      <w:r><w:footnoteReference w:id="1"/></w:r>
    </w:p>
    <w:p>
      <w:pPr><w:numPr><w:ilvl w:val="0"/><w:numId w:val="1"/></w:numPr></w:pPr>
      <w:r><w:t>要件確認</w:t></w:r>
    </w:p>
    <w:p>
      <w:pPr><w:numPr><w:ilvl w:val="0"/><w:numId w:val="1"/></w:numPr></w:pPr>
      <w:r><w:t>提出処理</w:t></w:r>
    </w:p>
    <w:p>
      <w:ins w:id="1"><w:r><w:t>追加文言</w:t></w:r></w:ins>
      <w:del w:id="2"><w:r><w:delText>削除文言</w:delText></w:r></w:del>
    </w:p>
    <w:p>
      <w:r>
        <w:drawing>
          <wp:docPr id="1" name="logo" descr="申請ロゴ"/>
          <a:blip r:embed="rIdImg1"/>
        </w:drawing>
      </w:r>
      <w:r>
        <w:drawing>
          <wp:docPr id="2" name="legacy"/>
          <a:blip r:embed="rIdEmf1"/>
        </w:drawing>
      </w:r>
    </w:p>
    <w:tbl>
      <w:tr>
        <w:trPr><w:tblHeader/></w:trPr>
        <w:tc><w:tcPr><w:gridSpan w:val="2"/></w:tcPr><w:p><w:r><w:t>予算内訳</w:t></w:r></w:p></w:tc>
      </w:tr>
      <w:tr>
        <w:tc><w:tcPr><w:vMerge w:val="restart"/></w:tcPr><w:p><w:r><w:t>システム費</w:t></w:r></w:p></w:tc>
        <w:tc><w:p><w:r><w:t>100,000円</w:t></w:r></w:p></w:tc>
      </w:tr>
      <w:tr>
        <w:tc><w:tcPr><w:vMerge/></w:tcPr><w:p/></w:tc>
        <w:tc><w:p><w:r><w:t>200,000円</w:t></w:r></w:p></w:tc>
      </w:tr>
    </w:tbl>
  </w:body>
</w:document>"#
        .as_bytes();
    let png_sig: &[u8] = &[0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A, 1, 2, 3, 4];
    let mut emf = vec![0u8; 48];
    emf[0] = 0x01;
    emf[40..44].copy_from_slice(b" EMF");

    build_zip(&[
        ("[Content_Types].xml", ct),
        ("_rels/.rels", root_rels),
        ("docProps/core.xml", core),
        ("word/styles.xml", styles),
        ("word/numbering.xml", numbering),
        ("word/_rels/document.xml.rels", doc_rels),
        ("word/header1.xml", header1),
        ("word/footnotes.xml", footnotes),
        ("word/document.xml", doc),
        ("word/media/logo.png", png_sig),
        ("word/media/legacy.emf", &emf),
    ])
}

#[test]
fn docx_renders_strict_csp_html_with_tables_lists_images_and_track_changes() {
    let bytes = rich_docx_fixture();
    let rendered = render_ooxml_html(&bytes).expect("render docx");

    assert_eq!(rendered.kind, OoxmlKind::Docx);
    assert_eq!(rendered.title, "補助金事業計画書");
    assert_eq!(
        rendered.envelope.output.format,
        RenderOutputFormat::StrictCspHtml
    );
    assert!(rendered.envelope.output.deterministic);
    assert_eq!(
        rendered.envelope.trust_state,
        RenderTrustState::ClientSupplied
    );

    // Strict-CSP purity: zero inline style="..." and zero <script>
    assert!(!rendered.body_html.contains("style=\""));
    assert!(!rendered.body_html.contains("<script"));
    assert!(!rendered.body_html.contains("javascript:"));
    assert!(rendered.document_html.contains("@page { size: A4;"));

    // Structural fidelity checks
    assert!(
        rendered
            .body_html
            .contains("<h1 class=\"ooxml-align-center\">第1章 実施計画</h1>")
    );
    assert!(rendered.body_html.contains("<strong>重要事項</strong>"));
    assert!(rendered.body_html.contains(
        "<a href=\"https://sorane.dev/docs\" rel=\"noopener noreferrer\">公式ガイド</a>"
    ));
    assert!(rendered.body_html.contains("危険リンク文字列"));
    assert!(
        rendered
            .body_html
            .contains("<ol>\n<li>要件確認</li>\n<li>提出処理</li>\n</ol>")
    );
    assert!(rendered.body_html.contains("colspan=\"2\""));
    assert!(rendered.body_html.contains("rowspan=\"2\""));
    assert!(rendered.body_html.contains("<th colspan=\"2\">"));
    assert!(rendered.body_html.contains("src=\"data:image/png;base64,"));
    assert!(rendered.body_html.contains("別紙様式1（申請用）"));
    assert!(rendered.body_html.contains("税込金額を記載してください。"));

    // Default clean track changes view: accepted text shown, deleted text hidden, banner shown
    assert!(rendered.body_html.contains("追加文言"));
    assert!(!rendered.body_html.contains("削除文言"));
    assert!(
        rendered
            .body_html
            .contains("変更履歴（Track Changes）が含まれています")
    );

    // EMF explicitly reported in both HTML and unrendered_objects
    assert!(rendered.unrendered_objects.iter().any(|u| u.kind == "emf"));
    assert!(rendered.body_html.contains("未描画オブジェクト一覧"));

    // Track changes review mode
    let mut rev_opts = OoxmlRenderOptions::default();
    rev_opts.show_track_changes = true;
    let rev = render_ooxml_html_with_options(&bytes, &rev_opts).expect("render review mode");
    assert!(
        rev.body_html
            .contains("<ins class=\"ooxml-ins\">追加文言</ins>")
    );
    assert!(
        rev.body_html
            .contains("<del class=\"ooxml-del\">削除文言</del>")
    );
}

#[test]
fn xlsx_renders_merged_cells_dates_percentages_and_hidden_sheets() {
    let ct = br#"<?xml version="1.0" encoding="UTF-8"?>
<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">
  <Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>
  <Default Extension="xml" ContentType="application/xml"/>
  <Override PartName="/xl/workbook.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml"/>
</Types>"#;
    let root_rels = br#"<?xml version="1.0" encoding="UTF-8"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
  <Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="xl/workbook.xml"/>
</Relationships>"#;
    let wb = r#"<?xml version="1.0" encoding="UTF-8"?>
<workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships">
  <sheets>
    <sheet name="見積内訳" sheetId="1" r:id="rId1"/>
    <sheet name="検算用" sheetId="2" state="hidden" r:id="rId2"/>
  </sheets>
</workbook>"#
        .as_bytes();
    let wb_rels = br#"<?xml version="1.0" encoding="UTF-8"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
  <Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet1.xml"/>
  <Relationship Id="rId2" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet2.xml"/>
</Relationships>"#;
    let styles = br#"<?xml version="1.0" encoding="UTF-8"?>
<styleSheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">
  <cellXfs count="3">
    <xf numFmtId="0"/>
    <xf numFmtId="14"/>
    <xf numFmtId="10"/>
  </cellXfs>
</styleSheet>"#;
    let sst = r#"<?xml version="1.0" encoding="UTF-8"?>
<sst xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" count="2" uniqueCount="2">
  <si><t>見積ヘッダ</t></si>
  <si><t>税率</t></si>
</sst>"#
        .as_bytes();
    let sheet1 = br#"<?xml version="1.0" encoding="UTF-8"?>
<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">
  <sheetData>
    <row r="1">
      <c r="A1" t="s"><v>0</v></c>
    </row>
    <row r="2">
      <c r="A2" s="1"><v>45658</v></c>
      <c r="B2" s="2"><v>0.1</v></c>
    </row>
    <row r="3">
      <c r="A3" t="s"><v>1</v></c>
      <c r="B3"><f>SUM(B2:B2)</f></c>
    </row>
    <row r="1048576">
      <c r="XFD1048576" s="0"/>
    </row>
  </sheetData>
  <mergeCells count="1"><mergeCell ref="A1:B1"/></mergeCells>
</worksheet>"#;
    let sheet2 = r#"<?xml version="1.0" encoding="UTF-8"?>
<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">
  <sheetData><row r="1"><c r="A1" t="inlineStr"><is><t>非表示データ</t></is></c></row></sheetData>
</worksheet>"#
        .as_bytes();

    let bytes = build_zip(&[
        ("[Content_Types].xml", ct),
        ("_rels/.rels", root_rels),
        ("xl/workbook.xml", wb),
        ("xl/_rels/workbook.xml.rels", wb_rels),
        ("xl/styles.xml", styles),
        ("xl/sharedStrings.xml", sst),
        ("xl/worksheets/sheet1.xml", sheet1),
        ("xl/worksheets/sheet2.xml", sheet2),
    ]);

    let rendered = render_ooxml_html(&bytes).expect("render xlsx");
    assert_eq!(rendered.kind, OoxmlKind::Xlsx);
    assert!(!rendered.body_html.contains("style=\""));
    assert!(rendered.body_html.contains("colspan=\"2\">見積ヘッダ</td>"));
    assert!(rendered.body_html.contains("2025-01-01")); // Excel serial 45658
    assert!(
        rendered
            .body_html
            .contains("class=\"ooxml-num\">10.0%</td>")
    );
    assert!(rendered.body_html.contains("[未評価数式]"));
    assert!(
        rendered
            .body_html
            .contains("非表示シートが 1 件含まれています")
    );
    assert!(!rendered.body_html.contains("非表示データ"));
    assert!(
        rendered
            .unrendered_objects
            .iter()
            .any(|u| u.kind == "uncached_formula")
    );

    // Opt-in hidden sheet rendering
    let mut show_hidden = OoxmlRenderOptions::default();
    show_hidden.include_hidden_sheets = true;
    let with_hidden =
        render_ooxml_html_with_options(&bytes, &show_hidden).expect("render with hidden");
    assert!(with_hidden.body_html.contains("ooxml-sheet-break"));
    assert!(with_hidden.body_html.contains("非表示シート (hidden)"));
    assert!(with_hidden.body_html.contains("非表示データ"));
}

#[test]
fn mode_a_html_envelope_is_deterministic_and_detects_tampering_or_option_drift() {
    let bytes = rich_docx_fixture();
    let opts = OoxmlRenderOptions::default();

    let first = render_ooxml_html_with_options(&bytes, &opts).expect("first render");
    let second = render_ooxml_html_with_options(&bytes, &opts).expect("second render");
    assert_eq!(first.document_html, second.document_html);
    assert_eq!(first.envelope.output.sha256, second.envelope.output.sha256);

    // Honest Mode A server re-verification -> ServerVerified
    let ok = verify_ooxml_html_envelope(
        &bytes,
        &first.envelope,
        first.document_html.as_bytes(),
        &opts,
    )
    .expect("verify honest html");
    assert!(ok.input_sha256_matches);
    assert!(ok.output_sha256_matches);
    assert!(ok.recomputed_output_matches);
    assert_eq!(ok.resulting_trust_state, RenderTrustState::ServerVerified);

    // Tampered HTML -> VerificationMismatch
    let tampered = first.document_html.replace("100,000円", "999,999円");
    let bad = verify_ooxml_html_envelope(&bytes, &first.envelope, tampered.as_bytes(), &opts)
        .expect("verify tampered html");
    assert_eq!(
        bad.resulting_trust_state,
        RenderTrustState::VerificationMismatch
    );

    // Server configured with different render options -> VerificationMismatch
    let mut different_opts = OoxmlRenderOptions::default();
    different_opts.show_track_changes = true;
    let drift = verify_ooxml_html_envelope(
        &bytes,
        &first.envelope,
        first.document_html.as_bytes(),
        &different_opts,
    )
    .expect("verify option drift");
    assert_eq!(
        drift.resulting_trust_state,
        RenderTrustState::VerificationMismatch
    );
}
