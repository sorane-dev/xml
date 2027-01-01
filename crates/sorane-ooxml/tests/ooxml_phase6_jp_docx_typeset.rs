// SPDX-License-Identifier: MIT OR Apache-2.0

use sorane_ooxml::{
    OoxmlRenderOptions, RenderTrustState, inspect_ooxml, render_ooxml_html,
    render_ooxml_html_with_options, verify_ooxml_html_envelope,
};

fn build_stored_zip(entries: &[(&str, &[u8])]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut central = Vec::new();

    for (name, data) in entries {
        let name_bytes = name.as_bytes();
        let offset = out.len() as u32;
        let crc = crc32(data);
        let len = data.len() as u32;

        out.extend_from_slice(&0x0403_4b50u32.to_le_bytes());
        out.extend_from_slice(&20u16.to_le_bytes());
        out.extend_from_slice(&0x0800u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&crc.to_le_bytes());
        out.extend_from_slice(&len.to_le_bytes());
        out.extend_from_slice(&len.to_le_bytes());
        out.extend_from_slice(&(name_bytes.len() as u16).to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(name_bytes);
        out.extend_from_slice(data);

        central.extend_from_slice(&0x0201_4b50u32.to_le_bytes());
        central.extend_from_slice(&20u16.to_le_bytes());
        central.extend_from_slice(&20u16.to_le_bytes());
        central.extend_from_slice(&0x0800u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&crc.to_le_bytes());
        central.extend_from_slice(&len.to_le_bytes());
        central.extend_from_slice(&len.to_le_bytes());
        central.extend_from_slice(&(name_bytes.len() as u16).to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u32.to_le_bytes());
        central.extend_from_slice(&offset.to_le_bytes());
        central.extend_from_slice(name_bytes);
    }

    let cd_offset = out.len() as u32;
    let cd_size = central.len() as u32;
    out.extend_from_slice(&central);

    out.extend_from_slice(&0x0605_4b50u32.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&(entries.len() as u16).to_le_bytes());
    out.extend_from_slice(&(entries.len() as u16).to_le_bytes());
    out.extend_from_slice(&cd_size.to_le_bytes());
    out.extend_from_slice(&cd_offset.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out
}

fn crc32(bytes: &[u8]) -> u32 {
    let mut crc = 0xFFFF_FFFFu32;
    for &b in bytes {
        crc ^= u32::from(b);
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0xEDB8_8320u32 & mask);
        }
    }
    !crc
}

fn build_jp_official_docx() -> Vec<u8> {
    let content_types = r#"<?xml version="1.0" encoding="UTF-8"?>
<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">
  <Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>
  <Default Extension="xml" ContentType="application/xml"/>
  <Override PartName="/word/document.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"/>
</Types>"#;
    let root_rels = r#"<?xml version="1.0" encoding="UTF-8"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
  <Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="word/document.xml"/>
</Relationships>"#;
    let document_xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"
            xmlns:m="http://schemas.openxmlformats.org/officeDocument/2006/math">
  <w:body>
    <w:p>
      <w:pPr>
        <w:jc w:val="distribute"/>
        <w:ind w:firstLineChars="100" w:leftChars="200"/>
      </w:pPr>
      <w:r>
        <w:ruby>
          <w:rt><w:r><w:t>ぎょうせい</w:t></w:r></w:rt>
          <w:rubyBase><w:r><w:t>行政</w:t></w:r></w:rubyBase>
        </w:ruby>
      </w:r>
      <w:r><w:t>手続法 令和</w:t></w:r>
      <w:r><w:rPr><w:eastAsianLayout w:combine="true"/></w:rPr><w:t>8</w:t></w:r>
      <w:r><w:t>年</w:t></w:r>
    </w:p>
    <w:p>
      <w:pPr>
        <w:ind w:hangingChars="200"/>
        <w:pageBreakBefore/>
      </w:pPr>
      <w:fldSimple w:instr="DATE \@ yyyy年M月d日"><w:r><w:t>2026年12月31日</w:t></w:r></w:fldSimple>
      <w:r><w:t> 申請者: </w:t></w:r>
      <w:r><w:fldChar w:fldCharType="begin"/></w:r>
      <w:r><w:instrText> MERGEFIELD 申請者氏名 </w:instrText></w:r>
      <w:r><w:fldChar w:fldCharType="separate"/></w:r>
      <w:r><w:t>«申請者氏名»</w:t></w:r>
      <w:r><w:fldChar w:fldCharType="end"/></w:r>
      <w:r><w:t> / 番号: </w:t></w:r>
      <w:r><w:fldChar w:fldCharType="begin"/></w:r>
      <w:r><w:instrText> MERGEFIELD 受付番号 </w:instrText></w:r>
      <w:r><w:fldChar w:fldCharType="separate"/></w:r>
      <w:r><w:t>R08-00123</w:t></w:r>
      <w:r><w:fldChar w:fldCharType="end"/></w:r>
      <w:r><w:fldChar w:fldCharType="begin"/></w:r>
      <w:r><w:instrText> PAGE </w:instrText></w:r>
      <w:r><w:fldChar w:fldCharType="end"/></w:r>
    </w:p>
    <w:p>
      <w:pPr>
        <w:sectPr>
          <w:textDirection w:val="tbRl"/>
        </w:sectPr>
      </w:pPr>
      <w:r><w:t>縦書きセクション末尾</w:t><w:br w:type="page"/></w:r>
    </w:p>
    <w:tbl>
      <w:tr>
        <w:tc>
          <w:tcPr>
            <w:textDirection w:val="tbRl"/>
            <w:shd w:val="clear" w:fill="E2E8F0"/>
            <w:vAlign w:val="center"/>
          </w:tcPr>
          <w:p><w:r><w:t>項目区分</w:t></w:r></w:p>
        </w:tc>
        <w:tc>
          <w:tcPr>
            <w:tcBorders>
              <w:top w:val="none"/>
              <w:bottom w:val="none"/>
              <w:left w:val="none"/>
              <w:right w:val="none"/>
            </w:tcBorders>
          </w:tcPr>
          <w:p>
            <m:oMath>
              <m:f>
                <m:num><m:r><m:t>税額</m:t></m:r></m:num>
                <m:den><m:r><m:t>100</m:t></m:r></m:den>
              </m:f>
            </m:oMath>
          </w:p>
        </w:tc>
      </w:tr>
    </w:tbl>
    <w:sectPr>
      <w:pgSz w:w="16838" w:h="11906" w:orient="landscape"/>
    </w:sectPr>
  </w:body>
</w:document>"#;

    build_stored_zip(&[
        ("[Content_Types].xml", content_types.as_bytes()),
        ("_rels/.rels", root_rels.as_bytes()),
        ("word/document.xml", document_xml.as_bytes()),
    ])
}

#[test]
fn jp_official_docx_renders_vertical_ruby_tcy_distribute_indents_fields_and_cells() {
    let docx = build_jp_official_docx();

    // Inspection extracts ruby in base（rt） order without instruction-text leakage.
    let inspected = inspect_ooxml(&docx).expect("inspect_ooxml");
    assert!(
        inspected
            .extracted_text
            .contains("行政（ぎょうせい）手続法"),
        "expected ruby formatted cleanly in extracted_text: {}",
        inspected.extracted_text
    );
    assert!(
        !inspected.extracted_text.contains("MERGEFIELD"),
        "w:instrText must not leak into extracted_text"
    );

    // Default HTML5 Strict-CSP rendering
    let rendered = render_ooxml_html(&docx).expect("render_ooxml_html");
    let html = &rendered.document_html;

    assert!(html.contains("data-writing-mode=\"vertical-rl\""));
    assert!(html.contains("ooxml-vertical-rl"));
    assert!(html.contains("ooxml-section-landscape"));
    assert!(html.contains(
        "<ruby class=\"ooxml-ruby\"><rb>行政</rb><rp>(</rp><rt>ぎょうせい</rt><rp>)</rp></ruby>"
    ));
    assert!(html.contains("<span class=\"ooxml-tcy\">8</span>"));
    assert!(html.contains("ooxml-align-distribute"));
    assert!(html.contains("ooxml-indent-1"));
    assert!(html.contains("ooxml-pad-2"));
    assert!(html.contains("ooxml-hanging-2"));
    assert!(html.contains("ooxml-page-break"));
    assert!(html.contains("data-field-type=\"DATE\">2026年12月31日</span>"));
    assert!(html.contains("data-field-type=\"MERGEFIELD\">R08-00123</span>"));
    assert!(html.contains("[差込項目: 申請者氏名]"));
    assert!(html.contains("[未評価フィールド: PAGE]"));
    assert!(html.contains("ooxml-cell-vertical-rl"));
    assert!(html.contains("ooxml-cell-shaded"));
    assert!(html.contains("ooxml-valign-middle"));
    assert!(html.contains("ooxml-cell-noborder"));

    // Unresolved merge_field and uncached_field notices must be recorded (no silent omission).
    assert!(
        rendered
            .unrendered_objects
            .iter()
            .any(|u| u.kind == "merge_field")
    );
    assert!(
        rendered
            .unrendered_objects
            .iter()
            .any(|u| u.kind == "uncached_field")
    );

    // Strict-CSP invariants: zero <script>, zero inline style="
    assert!(!html.contains("<script"));
    assert!(!html.contains("style=\""));

    // Mode A deterministic verification succeeds.
    let verified = verify_ooxml_html_envelope(
        &docx,
        &rendered.envelope,
        html.as_bytes(),
        &OoxmlRenderOptions::default(),
    )
    .expect("verify_ooxml_html_envelope");
    assert_eq!(
        verified.resulting_trust_state,
        RenderTrustState::ServerVerified
    );
}

#[test]
fn typeset_pdfa_preset_emits_mathml_and_enforces_mode_a_option_binding() {
    let docx = build_jp_official_docx();
    let typeset_opts = OoxmlRenderOptions::for_typeset_pdfa();
    assert!(typeset_opts.prefer_mathml);

    let rendered =
        render_ooxml_html_with_options(&docx, &typeset_opts).expect("typeset preset render");
    assert!(
        rendered
            .document_html
            .contains("<math xmlns=\"http://www.w3.org/1998/Math/MathML\""),
        "for_typeset_pdfa() should emit W3C MathML for OMML equations"
    );
    assert!(rendered.document_html.contains("<mfrac>"));

    // Matching preset verifies as ServerVerified.
    let ok = verify_ooxml_html_envelope(
        &docx,
        &rendered.envelope,
        rendered.document_html.as_bytes(),
        &typeset_opts,
    )
    .expect("verify with typeset preset");
    assert_eq!(ok.resulting_trust_state, RenderTrustState::ServerVerified);

    // Mismatched default options must be rejected as VerificationMismatch.
    let drift = verify_ooxml_html_envelope(
        &docx,
        &rendered.envelope,
        rendered.document_html.as_bytes(),
        &OoxmlRenderOptions::default(),
    )
    .expect("verify with mismatched default options");
    assert_eq!(
        drift.resulting_trust_state,
        RenderTrustState::VerificationMismatch
    );
}
