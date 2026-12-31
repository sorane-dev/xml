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

#[cfg(feature = "local-viewer")]
#[test]
fn preview_local_document_json_string_renders_ooxml_and_handles_encrypted_cfb() {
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
    <w:p><w:r><w:t>ビューアプレビュー確認用本文</w:t></w:r></w:p>
  </w:body>
</w:document>"#
        .as_bytes();
    let docx = build_stored_zip(&[
        ("[Content_Types].xml", ct),
        ("_rels/.rels", root_rels),
        ("word/document.xml", docx_xml),
    ]);

    let preview_json = sorane_xml::pipeline::preview_local_document_json_string(&docx, "ooxml")
        .expect("preview_local_document_json_string for DOCX");
    let preview: serde_json::Value =
        serde_json::from_str(&preview_json).expect("valid preview JSON");
    assert_eq!(preview["ooxml_info"]["kind"], "ooxml-docx");
    assert_eq!(preview["ooxml_envelope"]["schema_version"], "1.0");
    assert_eq!(preview["ooxml_envelope"]["input_kind"], "ooxml-docx");
    let docs = preview["documents"].as_array().expect("documents array");
    assert_eq!(docs.len(), 2);
    assert!(
        docs[0]["html"]
            .as_str()
            .unwrap_or("")
            .contains("ビューアプレビュー確認用本文")
    );

    // CFB encrypted OOXML (OLE2 directory stores stream names in UTF-16LE) returns graceful diagnostic preview.
    let mut cfb = vec![0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1];
    for ch in "EncryptedPackage".encode_utf16() {
        cfb.extend_from_slice(&ch.to_le_bytes());
    }
    let enc_json = sorane_xml::pipeline::preview_local_document_json_string(&cfb, "ooxml")
        .expect("preview_local_document_json_string for encrypted CFB");
    let enc: serde_json::Value =
        serde_json::from_str(&enc_json).expect("valid encrypted preview JSON");
    assert_eq!(enc["security_audit"]["is_encrypted"], true);
    assert_eq!(enc["security_audit"]["safe"], false);
    assert_eq!(enc["documents"][0]["path"], "ooxml-encrypted.html");
    assert!(enc["ooxml_envelope"].is_null());
}

#[cfg(feature = "cli")]
#[test]
fn cli_ooxml_audit_inspect_render_and_verify_render() {
    use std::process::Command;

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
    <w:p><w:r><w:t>CLI往復検証テスト本文</w:t></w:r></w:p>
  </w:body>
</w:document>"#
        .as_bytes();
    let docx = build_stored_zip(&[
        ("[Content_Types].xml", ct),
        ("_rels/.rels", root_rels),
        ("word/document.xml", docx_xml),
    ]);

    let tmp_dir =
        std::env::temp_dir().join(format!("sorane-xml-cli-ooxml-test-{}", std::process::id()));
    std::fs::create_dir_all(&tmp_dir).expect("create temp dir");
    let docx_path = tmp_dir.join("attachment.docx");
    let html_path = tmp_dir.join("rendered.html");
    let env_path = tmp_dir.join("envelope.json");
    let tampered_path = tmp_dir.join("tampered.html");
    std::fs::write(&docx_path, &docx).expect("write docx");

    let bin = env!("CARGO_BIN_EXE_sorane-xml");

    // 1. audit --json
    let audit_out = Command::new(bin)
        .args(["audit", "--json"])
        .arg(&docx_path)
        .output()
        .expect("run sorane-xml audit");
    assert!(
        audit_out.status.success(),
        "audit failed: {}",
        String::from_utf8_lossy(&audit_out.stderr)
    );
    let audit_val: serde_json::Value =
        serde_json::from_slice(&audit_out.stdout).expect("parse audit JSON");
    assert_eq!(audit_val["safe"], true);
    assert_eq!(audit_val["kind"], "docx");

    // 2. inspect --json
    let inspect_out = Command::new(bin)
        .args(["inspect", "--json"])
        .arg(&docx_path)
        .output()
        .expect("run sorane-xml inspect");
    assert!(
        inspect_out.status.success(),
        "inspect failed: {}",
        String::from_utf8_lossy(&inspect_out.stderr)
    );
    let inspect_val: serde_json::Value =
        serde_json::from_slice(&inspect_out.stdout).expect("parse inspect JSON");
    assert_eq!(inspect_val["format_id"], "ooxml-docx");

    // 3. render-ooxml --out ... --envelope-out ...
    let render_out = Command::new(bin)
        .args(["render-ooxml", "--format", "html", "--out"])
        .arg(&html_path)
        .arg("--envelope-out")
        .arg(&env_path)
        .arg(&docx_path)
        .output()
        .expect("run sorane-xml render-ooxml");
    assert!(
        render_out.status.success(),
        "render-ooxml failed: {}",
        String::from_utf8_lossy(&render_out.stderr)
    );
    let rendered_html = std::fs::read_to_string(&html_path).expect("read rendered html");
    assert!(rendered_html.contains("CLI往復検証テスト本文"));

    // 4. verify-render (honest -> PASS)
    let verify_ok = Command::new(bin)
        .args(["verify-render", "--json"])
        .arg(&docx_path)
        .arg(&env_path)
        .arg(&html_path)
        .output()
        .expect("run sorane-xml verify-render");
    assert!(
        verify_ok.status.success(),
        "verify-render honest failed: {}",
        String::from_utf8_lossy(&verify_ok.stderr)
    );
    let verify_val: serde_json::Value =
        serde_json::from_slice(&verify_ok.stdout).expect("parse verify-render JSON");
    assert_eq!(verify_val["resulting_trust_state"], "server_verified");

    // 5. verify-render (tampered -> FAIL with non-zero exit code)
    let tampered_html = rendered_html.replace("CLI往復検証テスト本文", "改ざんされた本文");
    std::fs::write(&tampered_path, tampered_html).expect("write tampered html");
    let verify_bad = Command::new(bin)
        .args(["verify-render", "--json"])
        .arg(&docx_path)
        .arg(&env_path)
        .arg(&tampered_path)
        .output()
        .expect("run sorane-xml verify-render tampered");
    assert!(
        !verify_bad.status.success(),
        "verify-render must reject tampered HTML"
    );
    let bad_val: serde_json::Value =
        serde_json::from_slice(&verify_bad.stdout).expect("parse tampered verify-render JSON");
    assert_eq!(bad_val["resulting_trust_state"], "verification_mismatch");

    let _ = std::fs::remove_dir_all(&tmp_dir);
}
