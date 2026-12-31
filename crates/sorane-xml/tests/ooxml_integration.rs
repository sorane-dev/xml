// SPDX-License-Identifier: MIT OR Apache-2.0

//! Integration test verifying `sorane-xml`'s optional `ooxml` feature:
//! `GovDocument` IR conversion, `to_printable_html()`, and PII detection on OOXML attachments.

#![cfg(feature = "ooxml")]

use sorane_xml::{
    DocKind, OoxmlRenderOptions, RenderTrustState, audit_ooxml, detect_pii_in_document,
    inspect_ooxml_document, render_ooxml_html, verify_ooxml_html_envelope,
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
fn ooxml_attachment_converts_to_gov_document_printable_html_and_scans_pii() {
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
  <w:body>
    <w:p><w:r><w:t>連絡先メール: applicant@example.go.jp</w:t></w:r></w:p>
  </w:body>
</w:document>"#
        .as_bytes();

    let bytes = build_stored_zip(&[
        ("[Content_Types].xml", ct),
        ("_rels/.rels", root_rels),
        ("word/document.xml", docx_xml),
    ]);

    let audit = audit_ooxml(&bytes);
    assert!(audit.safe);

    let doc = inspect_ooxml_document(&bytes).expect("inspect_ooxml_document");
    assert_eq!(doc.kind, DocKind::OfficeXml);
    assert_eq!(doc.format_id.as_deref(), Some("ooxml-docx"));

    let html = doc.to_printable_html();
    assert!(html.contains("@page"));
    assert!(html.contains("applicant@example.go.jp"));

    let pii = detect_pii_in_document(&doc);
    assert!(
        !pii.findings.is_empty(),
        "expected email PII finding in extracted DOCX GovDocument"
    );

    let rendered = render_ooxml_html(&bytes).expect("render_ooxml_html");
    assert!(rendered.document_html.contains("@page"));
    assert!(rendered.body_html.contains("applicant@example.go.jp"));
    assert!(!rendered.body_html.contains("style=\""));

    let verified = verify_ooxml_html_envelope(
        &bytes,
        &rendered.envelope,
        rendered.document_html.as_bytes(),
        &OoxmlRenderOptions::default(),
    )
    .expect("verify_ooxml_html_envelope");
    assert_eq!(
        verified.resulting_trust_state,
        RenderTrustState::ServerVerified
    );

    #[cfg(feature = "xslt")]
    {
        let sanitized = sorane_xml::sandbox::sanitize_form_html(
            &rendered.body_html,
            &sorane_xml::sandbox::SandboxOptions::strict(),
        );
        assert_eq!(
            sanitized.stripped_elements, 0,
            "Strict-CSP OOXML body_html must not contain any elements stripped by strict sandbox"
        );
        assert_eq!(
            sanitized.stripped_attributes, 0,
            "Strict-CSP OOXML body_html must not contain any attributes stripped by strict sandbox"
        );
    }
}

#[test]
fn pptx_svg_passes_sorane_xml_strict_svg_disarm() {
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
  <p:sldIdLst><p:sldId id="256" r:id="rId1"/></p:sldIdLst>
</p:presentation>"#;
    let pres_rels = br#"<?xml version="1.0" encoding="UTF-8"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
  <Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/slide" Target="slides/slide1.xml"/>
</Relationships>"#;
    let slide1 = r#"<?xml version="1.0" encoding="UTF-8"?>
<p:sld xmlns:p="http://schemas.openxmlformats.org/presentationml/2006/main" xmlns:a="http://schemas.openxmlformats.org/drawingml/2006/main">
  <p:cSld><p:spTree><p:sp>
    <p:spPr><a:xfrm><a:off x="609600" y="381000"/><a:ext cx="9000000" cy="900000"/></a:xfrm><a:prstGeom prst="rect"/><a:solidFill><a:srgbClr val="E2E8F0"/></a:solidFill></p:spPr>
    <p:txBody><a:p><a:r><a:t>電子申請スライドSVG検証</a:t></a:r></a:p></p:txBody>
  </p:sp></p:spTree></p:cSld>
</p:sld>"#
        .as_bytes();

    let bytes = build_stored_zip(&[
        ("[Content_Types].xml", ct),
        ("_rels/.rels", root_rels),
        ("ppt/presentation.xml", pres),
        ("ppt/_rels/presentation.xml.rels", pres_rels),
        ("ppt/slides/slide1.xml", slide1),
    ]);

    let deck = sorane_xml::render_pptx_slides_svg(&bytes).expect("render_pptx_slides_svg");
    assert_eq!(deck.slides.len(), 1);
    let disarmed = sorane_xml::disarm_svg(
        deck.slides[0].svg.as_bytes(),
        &sorane_xml::DisarmOptions::strict(),
    )
    .expect("disarm_svg on PPTX slide");
    assert!(disarmed.report.output_safe);
    assert!(
        disarmed.report.actions.is_empty(),
        "Strict-CSP PPTX SVG must not trigger any CDR stripping actions: {:?}",
        disarmed.report.actions
    );
}
