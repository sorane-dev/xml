// SPDX-License-Identifier: MIT OR Apache-2.0

//! Synthetic Phase 3 test suite for `sorane-ooxml`:
//! PPTX Strict-CSP SVG rendering (shapes, theme colors, DrawingML tables, safe images,
//! chart/EMF placeholders, hidden slides, speaker notes), HTML integration, and Mode A SVG verification.

use miniz_oxide::deflate::compress_to_vec;
use sorane_ooxml::{
    OoxmlKind, PptxSvgOptions, RenderOutputFormat, RenderTrustState, render_ooxml_html,
    render_pptx_slides_svg, render_pptx_slides_svg_with_options, verify_pptx_svg_envelope,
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

fn rich_pptx_fixture() -> Vec<u8> {
    let ct = br#"<?xml version="1.0" encoding="UTF-8"?>
<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">
  <Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>
  <Default Extension="xml" ContentType="application/xml"/>
  <Default Extension="png" ContentType="image/png"/>
  <Default Extension="emf" ContentType="image/x-emf"/>
  <Override PartName="/ppt/presentation.xml" ContentType="application/vnd.openxmlformats-officedocument.presentationml.presentation.main+xml"/>
</Types>"#;
    let root_rels = br#"<?xml version="1.0" encoding="UTF-8"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
  <Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="ppt/presentation.xml"/>
</Relationships>"#;
    let core = r#"<?xml version="1.0" encoding="UTF-8"?>
<cp:coreProperties xmlns:cp="http://schemas.openxmlformats.org/package/2006/metadata/core-properties" xmlns:dc="http://purl.org/dc/elements/1.1/">
  <dc:title>補助金プレゼン資料</dc:title>
</cp:coreProperties>"#
        .as_bytes();
    let theme = br#"<?xml version="1.0" encoding="UTF-8"?>
<a:theme xmlns:a="http://schemas.openxmlformats.org/drawingml/2006/main">
  <a:themeElements>
    <a:clrScheme name="Gov">
      <a:dk1><a:srgbClr val="112233"/></a:dk1>
      <a:lt1><a:srgbClr val="FFFFFF"/></a:lt1>
      <a:accent1><a:srgbClr val="1D4ED8"/></a:accent1>
    </a:clrScheme>
  </a:themeElements>
</a:theme>"#;
    let pres = br#"<?xml version="1.0" encoding="UTF-8"?>
<p:presentation xmlns:p="http://schemas.openxmlformats.org/presentationml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships">
  <p:sldIdLst>
    <p:sldId id="256" r:id="rId1"/>
    <p:sldId id="257" r:id="rId2"/>
  </p:sldIdLst>
  <p:sldSz cx="12192000" cy="6858000"/>
</p:presentation>"#;
    let pres_rels = br#"<?xml version="1.0" encoding="UTF-8"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
  <Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/slide" Target="slides/slide1.xml"/>
  <Relationship Id="rId2" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/slide" Target="slides/slide2.xml"/>
</Relationships>"#;
    let slide1 = r#"<?xml version="1.0" encoding="UTF-8"?>
<p:sld xmlns:p="http://schemas.openxmlformats.org/presentationml/2006/main"
       xmlns:a="http://schemas.openxmlformats.org/drawingml/2006/main"
       xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"
       xmlns:c="http://schemas.openxmlformats.org/drawingml/2006/chart">
  <p:cSld>
    <p:spTree>
      <p:sp>
        <p:nvSpPr><p:cNvPr id="2" name="Title"/><p:nvPr><p:ph type="title"/></p:nvPr></p:nvSpPr>
        <p:spPr>
          <a:xfrm><a:off x="609600" y="381000"/><a:ext cx="10972800" cy="914400"/></a:xfrm>
          <a:prstGeom prst="roundRect"/>
          <a:solidFill><a:schemeClr val="accent1"/></a:solidFill>
        </p:spPr>
        <p:txBody>
          <a:p><a:pPr algn="ctr"/><a:r><a:rPr sz="2400" b="1"><a:solidFill><a:srgbClr val="FFFFFF"/></a:solidFill></a:rPr><a:t>電子申請システム導入計画</a:t></a:r></a:p>
        </p:txBody>
      </p:sp>
      <p:pic>
        <p:blipFill><a:blip r:embed="rIdImg"/></p:blipFill>
        <p:spPr><a:xfrm><a:off x="609600" y="1524000"/><a:ext cx="2438400" cy="1828800"/></a:xfrm></p:spPr>
      </p:pic>
      <p:pic>
        <p:blipFill><a:blip r:embed="rIdEmf"/></p:blipFill>
        <p:spPr><a:xfrm><a:off x="3352800" y="1524000"/><a:ext cx="2438400" cy="1828800"/></a:xfrm></p:spPr>
      </p:pic>
      <p:graphicFrame>
        <p:xfrm><a:off x="609600" y="3657600"/><a:ext cx="5181600" cy="1524000"/></p:xfrm>
        <a:graphic><a:graphicData>
          <a:tbl>
            <a:tblGrid><a:gridCol w="2590800"/><a:gridCol w="2590800"/></a:tblGrid>
            <a:tr h="762000">
              <a:tc><a:txBody><a:p><a:r><a:t>工程</a:t></a:r></a:p></a:txBody></a:tc>
              <a:tc><a:txBody><a:p><a:r><a:t>時期</a:t></a:r></a:p></a:txBody></a:tc>
            </a:tr>
            <a:tr h="762000">
              <a:tc><a:txBody><a:p><a:r><a:t>PoC検証</a:t></a:r></a:p></a:txBody></a:tc>
              <a:tc><a:txBody><a:p><a:r><a:t>2026 Q4</a:t></a:r></a:p></a:txBody></a:tc>
            </a:tr>
          </a:tbl>
        </a:graphicData></a:graphic>
      </p:graphicFrame>
      <p:graphicFrame>
        <p:xfrm><a:off x="6096000" y="1524000"/><a:ext cx="5486400" cy="3657600"/></p:xfrm>
        <a:graphic><a:graphicData><c:chart r:id="rIdChart"/></a:graphicData></a:graphic>
      </p:graphicFrame>
    </p:spTree>
  </p:cSld>
</p:sld>"#
        .as_bytes();
    let slide1_rels = br#"<?xml version="1.0" encoding="UTF-8"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
  <Relationship Id="rIdImg" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/image" Target="../media/arch.png"/>
  <Relationship Id="rIdEmf" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/image" Target="../media/legacy.emf"/>
  <Relationship Id="rIdNotes" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/notesSlide" Target="../notesSlides/notesSlide1.xml"/>
</Relationships>"#;
    let notes1 = r#"<?xml version="1.0" encoding="UTF-8"?>
<p:notes xmlns:p="http://schemas.openxmlformats.org/presentationml/2006/main" xmlns:a="http://schemas.openxmlformats.org/drawingml/2006/main">
  <p:cSld><p:spTree><p:sp><p:txBody><a:p><a:r><a:t>補足：ゼロトラスト構成で運用します。</a:t></a:r></a:p></p:txBody></p:sp></p:spTree></p:cSld>
</p:notes>"#
        .as_bytes();
    let slide2 = r#"<?xml version="1.0" encoding="UTF-8"?>
<p:sld xmlns:p="http://schemas.openxmlformats.org/presentationml/2006/main" xmlns:a="http://schemas.openxmlformats.org/drawingml/2006/main" show="0">
  <p:cSld><p:spTree><p:sp><p:txBody><a:p><a:r><a:t>予備スライド（非表示）</a:t></a:r></a:p></p:txBody></p:sp></p:spTree></p:cSld>
</p:sld>"#
        .as_bytes();

    let png_sig: &[u8] = &[0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A, 1, 2, 3, 4];
    let mut emf = vec![0u8; 48];
    emf[0] = 0x01;
    emf[40..44].copy_from_slice(b" EMF");

    build_zip(&[
        ("[Content_Types].xml", ct),
        ("_rels/.rels", root_rels),
        ("docProps/core.xml", core),
        ("ppt/theme/theme1.xml", theme),
        ("ppt/presentation.xml", pres),
        ("ppt/_rels/presentation.xml.rels", pres_rels),
        ("ppt/slides/slide1.xml", slide1),
        ("ppt/slides/_rels/slide1.xml.rels", slide1_rels),
        ("ppt/notesSlides/notesSlide1.xml", notes1),
        ("ppt/slides/slide2.xml", slide2),
        ("ppt/media/arch.png", png_sig),
        ("ppt/media/legacy.emf", &emf),
    ])
}

#[test]
fn pptx_renders_strict_csp_svg_with_theme_table_images_placeholders_and_hidden_slides() {
    let bytes = rich_pptx_fixture();
    let deck = render_pptx_slides_svg(&bytes).expect("render pptx svg");

    assert_eq!(deck.title, "補助金プレゼン資料");
    assert_eq!(deck.hidden_slide_count, 1);
    assert_eq!(deck.slides.len(), 1); // hidden slide skipped by default
    assert_eq!(
        deck.envelope.output.format,
        RenderOutputFormat::StrictCspSvg
    );
    assert!(deck.envelope.output.deterministic);

    let s1 = &deck.slides[0];
    assert_eq!(s1.width, 960);
    assert_eq!(s1.height, 540);
    assert_eq!(s1.title.as_deref(), Some("電子申請システム導入計画"));
    assert_eq!(
        s1.notes_text.as_deref(),
        Some("補足：ゼロトラスト構成で運用します。")
    );

    // Strict-CSP SVG purity checks
    assert!(!s1.svg.contains("style=\""));
    assert!(!s1.svg.contains("<script"));
    assert!(!deck.combined_svg.contains("style=\""));
    assert!(s1.svg.contains("fill=\"#1d4ed8\"")); // theme accent1 resolved
    assert!(s1.svg.contains("href=\"data:image/png;base64,"));
    assert!(s1.svg.contains("PoC検証")); // DrawingML table rendered
    assert!(s1.svg.contains("未描画グラフ")); // chart placeholder
    assert!(s1.svg.contains("未描画画像 (image/x-emf)")); // EMF placeholder

    assert!(deck.unrendered_objects.iter().any(|u| u.kind == "chart"));
    assert!(deck.unrendered_objects.iter().any(|u| u.kind == "emf"));

    // Opt-in hidden slides
    let mut with_hidden_opts = PptxSvgOptions::default();
    with_hidden_opts.include_hidden_slides = true;
    let deck_all =
        render_pptx_slides_svg_with_options(&bytes, &with_hidden_opts).expect("with hidden");
    assert_eq!(deck_all.slides.len(), 2);
    assert!(deck_all.slides[1].hidden);
    assert!(deck_all.slides[1].svg.contains("非表示スライド"));
    assert!(deck_all.slides[1].svg.contains("予備スライド（非表示）"));
}

#[test]
fn render_ooxml_html_also_supports_pptx_with_embedded_svg_and_notes() {
    let bytes = rich_pptx_fixture();
    let html_out = render_ooxml_html(&bytes).expect("render pptx via render_ooxml_html");
    assert_eq!(html_out.kind, OoxmlKind::Pptx);
    assert!(html_out.document_html.contains("@page"));
    assert!(
        html_out
            .body_html
            .contains("<svg xmlns=\"http://www.w3.org/2000/svg\"")
    );
    assert!(
        html_out
            .body_html
            .contains("補足：ゼロトラスト構成で運用します。")
    );
    assert!(
        html_out
            .body_html
            .contains("非表示スライドが 1 枚含まれています")
    );
}

#[test]
fn mode_a_pptx_svg_envelope_is_deterministic_and_blocks_tampering() {
    let bytes = rich_pptx_fixture();
    let opts = PptxSvgOptions::default();

    let first = render_pptx_slides_svg_with_options(&bytes, &opts).expect("first");
    let second = render_pptx_slides_svg_with_options(&bytes, &opts).expect("second");
    assert_eq!(first.combined_svg, second.combined_svg);
    assert_eq!(first.envelope.output.sha256, second.envelope.output.sha256);

    let ok = verify_pptx_svg_envelope(
        &bytes,
        &first.envelope,
        first.combined_svg.as_bytes(),
        &opts,
    )
    .expect("verify honest");
    assert_eq!(ok.resulting_trust_state, RenderTrustState::ServerVerified);

    let tampered = first.combined_svg.replace("PoC検証", "改ざん工程");
    let bad = verify_pptx_svg_envelope(&bytes, &first.envelope, tampered.as_bytes(), &opts)
        .expect("verify tampered");
    assert_eq!(
        bad.resulting_trust_state,
        RenderTrustState::VerificationMismatch
    );
}
