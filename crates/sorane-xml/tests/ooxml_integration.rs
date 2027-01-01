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

    // 6. render-ooxml --format ir-json + verify-render (honest -> PASS)
    let ir_path = tmp_dir.join("ir.json");
    let ir_env_path = tmp_dir.join("ir-envelope.json");
    let render_ir = Command::new(bin)
        .args(["render-ooxml", "--format", "ir-json", "--out"])
        .arg(&ir_path)
        .arg("--envelope-out")
        .arg(&ir_env_path)
        .arg(&docx_path)
        .output()
        .expect("run sorane-xml render-ooxml --format ir-json");
    assert!(
        render_ir.status.success(),
        "render-ooxml ir-json failed: {}",
        String::from_utf8_lossy(&render_ir.stderr)
    );
    let verify_ir = Command::new(bin)
        .args(["verify-render", "--json"])
        .arg(&docx_path)
        .arg(&ir_env_path)
        .arg(&ir_path)
        .output()
        .expect("run sorane-xml verify-render ir-json");
    assert!(
        verify_ir.status.success(),
        "verify-render ir-json failed: {}",
        String::from_utf8_lossy(&verify_ir.stderr)
    );
    let ir_val: serde_json::Value =
        serde_json::from_slice(&verify_ir.stdout).expect("parse ir verify-render JSON");
    assert_eq!(ir_val["resulting_trust_state"], "server_verified");

    let _ = std::fs::remove_dir_all(&tmp_dir);
}

#[cfg(feature = "local-viewer")]
#[test]
fn zip_package_classifies_and_previews_embedded_ooxml_attachments() {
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
  <w:body><w:p><w:r><w:t>電子申請ZIP内のWord添付資料</w:t></w:r></w:p></w:body>
</w:document>"#
        .as_bytes();
    let docx_bytes = build_stored_zip(&[
        ("[Content_Types].xml", ct),
        ("_rels/.rels", root_rels),
        ("word/document.xml", docx_xml),
    ]);

    let app_xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<Application><Title>電子申請テスト</Title></Application>"#
        .as_bytes();

    let filing_zip = build_stored_zip(&[
        ("application.xml", app_xml),
        ("attachments/proposal.docx", &docx_bytes),
    ]);

    let zip_preview_json =
        sorane_xml::pipeline::preview_local_document_json_string(&filing_zip, "zip")
            .expect("preview_local_document_json_string for filing ZIP");
    let zip_preview: serde_json::Value =
        serde_json::from_str(&zip_preview_json).expect("valid ZIP preview JSON");
    let attachments = zip_preview["attachments"]
        .as_array()
        .expect("attachments array");
    let docx_att = attachments
        .iter()
        .find(|a| a["path"] == "attachments/proposal.docx")
        .expect("proposal.docx listed in attachments");
    assert_eq!(docx_att["kind"], "ooxml");
    assert_eq!(
        docx_att["mime_type"],
        "application/vnd.openxmlformats-officedocument.wordprocessingml.document"
    );

    let extracted =
        sorane_xml::extract_local_zip_entry_bytes(&filing_zip, "attachments/proposal.docx")
            .expect("extract embedded docx from filing ZIP");
    let ooxml_preview_json =
        sorane_xml::pipeline::preview_local_document_json_string(&extracted, "ooxml")
            .expect("preview extracted docx");
    assert!(ooxml_preview_json.contains("電子申請ZIP内のWord添付資料"));
}

#[test]
fn docx_omml_and_chart_pass_strict_html_sandbox_and_pptx_chart_passes_strict_svg_disarm() {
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
    let doc_rels = br#"<?xml version="1.0" encoding="UTF-8"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
  <Relationship Id="rIdC" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/chart" Target="charts/chart1.xml"/>
</Relationships>"#;
    let docx_xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"
            xmlns:m="http://schemas.openxmlformats.org/officeDocument/2006/math"
            xmlns:c="http://schemas.openxmlformats.org/drawingml/2006/chart"
            xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships">
  <w:body>
    <w:p><m:oMath><m:f><m:num><m:r><m:t>1</m:t></m:r></m:num><m:den><m:r><m:t>2</m:t></m:r></m:den></m:f></m:oMath></w:p>
    <w:p><w:r><w:drawing><c:chart r:id="rIdC"/></w:drawing></w:r></w:p>
  </w:body>
</w:document>"#
        .as_bytes();
    let chart_xml = br#"<?xml version="1.0" encoding="UTF-8"?>
<c:chartSpace xmlns:c="http://schemas.openxmlformats.org/drawingml/2006/chart">
  <c:chart><c:plotArea><c:barChart><c:barDir val="col"/><c:ser>
    <c:cat><c:strRef><c:strCache><c:pt idx="0"><c:v>Q1</c:v></c:pt></c:strCache></c:strRef></c:cat>
    <c:val><c:numRef><c:numCache><c:pt idx="0"><c:v>100</c:v></c:pt></c:numCache></c:numRef></c:val>
  </c:ser></c:barChart></c:plotArea></c:chart>
</c:chartSpace>"#;
    let docx = build_stored_zip(&[
        ("[Content_Types].xml", ct),
        ("_rels/.rels", root_rels),
        ("word/_rels/document.xml.rels", doc_rels),
        ("word/document.xml", docx_xml),
        ("word/charts/chart1.xml", chart_xml),
    ]);

    let rendered = render_ooxml_html(&docx).expect("render docx with omml + chart");
    #[cfg(feature = "xslt")]
    {
        let sanitized = sorane_xml::sandbox::sanitize_form_html(
            &rendered.body_html,
            &sorane_xml::sandbox::SandboxOptions::strict(),
        );
        assert_eq!(sanitized.stripped_elements, 0);
        assert_eq!(sanitized.stripped_attributes, 0);
    }

    let chart_data = sorane_xml::ooxml::parse_drawingml_chart(
        chart_xml,
        &sorane_xml::ooxml::OpcLimits::default(),
    )
    .expect("parse chart")
    .expect("supported chart");
    let chart_svg = sorane_xml::ooxml::render_chart_standalone_svg(&chart_data, 480, 320);
    let disarmed =
        sorane_xml::disarm_svg(chart_svg.as_bytes(), &sorane_xml::DisarmOptions::strict())
            .expect("disarm_svg on chart svg");
    assert!(disarmed.report.output_safe);
    assert!(
        disarmed.report.actions.is_empty(),
        "Chart SVG must not trigger CDR stripping actions: {:?}",
        disarmed.report.actions
    );
}

#[cfg(feature = "xslt")]
#[test]
fn rich_xlsx_with_styles_chart_and_comments_passes_strict_html_sandbox() {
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
  <sheets><sheet name="見積明細" sheetId="1" r:id="rId1"/></sheets>
</workbook>"#
        .as_bytes();
    let wb_rels = br#"<?xml version="1.0" encoding="UTF-8"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
  <Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet1.xml"/>
</Relationships>"#;
    let styles = r#"<?xml version="1.0" encoding="UTF-8"?>
<styleSheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">
  <numFmts count="1"><numFmt numFmtId="164" formatCode="¥#,##0"/></numFmts>
  <fonts count="2"><font/><font><b/></font></fonts>
  <fills count="3"><fill><patternFill patternType="none"/></fill><fill><patternFill patternType="gray125"/></fill><fill><patternFill patternType="solid"><fgColor rgb="FFE2E8F0"/></patternFill></fill></fills>
  <cellXfs count="2"><xf numFmtId="0" fontId="0" fillId="0"/><xf numFmtId="164" fontId="1" fillId="2"/></cellXfs>
</styleSheet>"#
        .as_bytes();
    let sheet1 = br#"<?xml version="1.0" encoding="UTF-8"?>
<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">
  <sheetData><row r="1"><c r="A1" s="1"><v>500000</v></c></row></sheetData>
  <pageSetup orientation="landscape"/>
</worksheet>"#;
    let sheet1_rels = br#"<?xml version="1.0" encoding="UTF-8"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
  <Relationship Id="rIdCom" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/comments" Target="../comments1.xml"/>
</Relationships>"#;
    let comments1 = r#"<?xml version="1.0" encoding="UTF-8"?>
<comments xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">
  <authors><author>担当者</author></authors>
  <commentList><comment ref="A1" authorId="0"><text><t>税込金額</t></text></comment></commentList>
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
        ("xl/comments1.xml", comments1),
    ]);

    let rendered = render_ooxml_html(&xlsx).expect("render rich xlsx");
    assert!(rendered.body_html.contains("¥500,000"));
    assert!(rendered.body_html.contains("税込金額"));
    let sanitized = sorane_xml::sandbox::sanitize_form_html(
        &rendered.body_html,
        &sorane_xml::sandbox::SandboxOptions::strict(),
    );
    assert_eq!(sanitized.stripped_elements, 0);
    assert_eq!(sanitized.stripped_attributes, 0);
}

#[cfg(all(feature = "pdf", feature = "local-viewer"))]
#[test]
fn pdf_a3_embeds_ooxml_source_html_and_envelope_for_archival_preview_and_mode_a_verify() {
    // Build a minimal valid 1-page PDF 1.4 document with proper xref offsets.
    fn build_minimal_pdf() -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(b"%PDF-1.4\n");
        let mut offsets = vec![0usize];
        let objs: &[&[u8]] = &[
            b"1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n",
            b"2 0 obj\n<< /Type /Pages /Kids [3 0 R] /Count 1 >>\nendobj\n",
            b"3 0 obj\n<< /Type /Page /Parent 2 0 R /MediaBox [0 0 595 842] /Contents 4 0 R >>\nendobj\n",
            b"4 0 obj\n<< /Length 0 >>\nstream\n\nendstream\nendobj\n",
        ];
        for obj in objs {
            offsets.push(out.len());
            out.extend_from_slice(obj);
        }
        let xref_pos = out.len();
        out.extend_from_slice(
            format!("xref\n0 {}\n0000000000 65535 f \n", objs.len() + 1).as_bytes(),
        );
        for off in &offsets[1..] {
            out.extend_from_slice(format!("{off:010} 00000 n \n").as_bytes());
        }
        out.extend_from_slice(
            format!(
                "trailer\n<< /Size {} /Root 1 0 R >>\nstartxref\n{xref_pos}\n%%EOF\n",
                objs.len() + 1
            )
            .as_bytes(),
        );
        out
    }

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
  <sheets><sheet name="長期保存予算" sheetId="1" r:id="rId1"/></sheets>
</workbook>"#
        .as_bytes();
    let wb_rels = br#"<?xml version="1.0" encoding="UTF-8"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
  <Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet1.xml"/>
</Relationships>"#;
    let sheet1 = r#"<?xml version="1.0" encoding="UTF-8"?>
<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">
  <sheetData><row r="1"><c r="A1" t="inlineStr"><is><t>PDF/A-3 長期保存原本テスト</t></is></c></row></sheetData>
</worksheet>"#
        .as_bytes();

    let xlsx = build_stored_zip(&[
        ("[Content_Types].xml", ct),
        ("_rels/.rels", root_rels),
        ("xl/workbook.xml", wb),
        ("xl/_rels/workbook.xml.rels", wb_rels),
        ("xl/worksheets/sheet1.xml", sheet1),
    ]);

    let base_pdf = build_minimal_pdf();
    let (archived_pdf, rendered) = sorane_xml::embed_ooxml_archive_in_pdf_a3(
        &base_pdf,
        "budget.xlsx",
        &xlsx,
        &OoxmlRenderOptions::default(),
    )
    .expect("embed_ooxml_archive_in_pdf_a3");
    assert!(archived_pdf.len() > base_pdf.len());
    assert!(rendered.body_html.contains("PDF/A-3 長期保存原本テスト"));

    // 1. Viewer preview of the PDF/A-3 classifies embedded `budget.xlsx` as `kind: "ooxml"` (`source: "pdf"`).
    let pdf_preview_json =
        sorane_xml::pipeline::preview_local_document_json_string(&archived_pdf, "pdf")
            .expect("preview PDF/A-3 with embedded OOXML");
    let pdf_preview: serde_json::Value =
        serde_json::from_str(&pdf_preview_json).expect("valid PDF preview JSON");
    let atts = pdf_preview["attachments"]
        .as_array()
        .expect("attachments array");
    let xlsx_att = atts
        .iter()
        .find(|a| a["path"] == "budget.xlsx")
        .expect("budget.xlsx listed in PDF attachments");
    assert_eq!(xlsx_att["kind"], "ooxml");
    assert_eq!(xlsx_att["source"], "pdf");

    // 2. Extracting `budget.xlsx` from PDF/A-3 and previewing as OOXML recovers the exact content.
    let extracted_xlsx = sorane_xml::extract_local_pdf_embedded_bytes(&archived_pdf, "budget.xlsx")
        .expect("extract budget.xlsx from PDF/A-3");
    assert_eq!(extracted_xlsx, xlsx);
    let ooxml_preview =
        sorane_xml::pipeline::preview_local_document_json_string(&extracted_xlsx, "ooxml")
            .expect("preview extracted xlsx");
    assert!(ooxml_preview.contains("PDF/A-3 長期保存原本テスト"));

    // 3. Mode A verification over the PDF/A-3 embedded trio (Source + Alternative HTML + Supplement Envelope).
    let verified = sorane_xml::verify_ooxml_archive_in_pdf_a3(
        &archived_pdf,
        "budget.xlsx",
        &OoxmlRenderOptions::default(),
    )
    .expect("verify_ooxml_archive_in_pdf_a3");
    assert_eq!(
        verified.resulting_trust_state,
        RenderTrustState::ServerVerified
    );
    assert!(verified.input_sha256_matches);
    assert!(verified.output_sha256_matches);
    assert!(verified.recomputed_output_matches);
}

#[cfg(all(feature = "cli", feature = "pdf"))]
#[test]
fn cli_ooxml_typeset_pdfa3_embed_and_verify_roundtrip() {
    use std::process::Command;

    let bin = env!("CARGO_BIN_EXE_sorane-xml");
    let dir = std::env::temp_dir().join(format!(
        "sorane_xml_cli_pdfa3_ooxml_test_{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("create temp dir");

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
    let doc_xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"
            xmlns:m="http://schemas.openxmlformats.org/officeDocument/2006/math">
  <w:body>
    <w:p><w:r><w:t>縦書き・数式付きPDF/A-3検証テスト</w:t></w:r></w:p>
    <w:p><m:oMath><m:f><m:num><m:r><m:t>1</m:t></m:r></m:num><m:den><m:r><m:t>2</m:t></m:r></m:den></m:f></m:oMath></w:p>
    <w:sectPr><w:textDirection w:val="tbRl"/></w:sectPr>
  </w:body>
</w:document>"#
        .as_bytes();
    let docx_bytes = build_stored_zip(&[
        ("[Content_Types].xml", ct),
        ("_rels/.rels", root_rels),
        ("word/document.xml", doc_xml),
    ]);

    let mut base_pdf_bytes = Vec::new();
    base_pdf_bytes.extend_from_slice(b"%PDF-1.4\n");
    let mut offsets = vec![0usize];
    let objs: &[&[u8]] = &[
        b"1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n",
        b"2 0 obj\n<< /Type /Pages /Kids [3 0 R] /Count 1 >>\nendobj\n",
        b"3 0 obj\n<< /Type /Page /Parent 2 0 R /MediaBox [0 0 595 842] /Contents 4 0 R >>\nendobj\n",
        b"4 0 obj\n<< /Length 0 >>\nstream\n\nendstream\nendobj\n",
    ];
    for obj in objs {
        offsets.push(base_pdf_bytes.len());
        base_pdf_bytes.extend_from_slice(obj);
    }
    let xref_pos = base_pdf_bytes.len();
    base_pdf_bytes
        .extend_from_slice(format!("xref\n0 {}\n0000000000 65535 f \n", objs.len() + 1).as_bytes());
    for off in &offsets[1..] {
        base_pdf_bytes.extend_from_slice(format!("{off:010} 00000 n \n").as_bytes());
    }
    base_pdf_bytes.extend_from_slice(
        format!(
            "trailer\n<< /Size {} /Root 1 0 R >>\nstartxref\n{xref_pos}\n%%EOF\n",
            objs.len() + 1
        )
        .as_bytes(),
    );

    let docx_path = dir.join("application.docx");
    let base_pdf_path = dir.join("base.pdf");
    let html_path = dir.join("rendered.html");
    let css_path = dir.join("print.css");
    let env_path = dir.join("envelope.json");
    let archive_pdf_path = dir.join("archive.pdf");

    std::fs::write(&docx_path, &docx_bytes).expect("write docx");
    std::fs::write(&base_pdf_path, &base_pdf_bytes).expect("write base pdf");

    // 1. render-ooxml --preset typeset-pdfa --css-out --envelope-out
    let render_out = Command::new(bin)
        .args([
            "render-ooxml",
            docx_path.to_str().expect("utf8"),
            "--preset",
            "typeset-pdfa",
            "--out",
            html_path.to_str().expect("utf8"),
            "--css-out",
            css_path.to_str().expect("utf8"),
            "--envelope-out",
            env_path.to_str().expect("utf8"),
        ])
        .output()
        .expect("run render-ooxml");
    assert!(
        render_out.status.success(),
        "render-ooxml failed: {}",
        String::from_utf8_lossy(&render_out.stderr)
    );
    assert!(
        std::fs::read_to_string(&css_path)
            .expect("read css")
            .contains("@page ooxml-vertical")
    );

    // 2. verify-render --preset typeset-pdfa succeeds; default preset fails due to option drift
    let verify_ok = Command::new(bin)
        .args([
            "verify-render",
            docx_path.to_str().expect("utf8"),
            env_path.to_str().expect("utf8"),
            html_path.to_str().expect("utf8"),
            "--preset",
            "typeset-pdfa",
            "--json",
        ])
        .output()
        .expect("run verify-render");
    assert!(
        verify_ok.status.success(),
        "verify-render failed: {}",
        String::from_utf8_lossy(&verify_ok.stderr)
    );
    let verify_drift = Command::new(bin)
        .args([
            "verify-render",
            docx_path.to_str().expect("utf8"),
            env_path.to_str().expect("utf8"),
            html_path.to_str().expect("utf8"),
        ])
        .output()
        .expect("run verify-render drift");
    assert!(
        !verify_drift.status.success(),
        "verify-render without --preset typeset-pdfa must reject option drift"
    );

    // 3. embed-ooxml-pdfa3 + verify-ooxml-pdfa3 roundtrip
    let embed_out = Command::new(bin)
        .args([
            "embed-ooxml-pdfa3",
            base_pdf_path.to_str().expect("utf8"),
            docx_path.to_str().expect("utf8"),
            "--preset",
            "typeset-pdfa",
            "--out",
            archive_pdf_path.to_str().expect("utf8"),
        ])
        .output()
        .expect("run embed-ooxml-pdfa3");
    assert!(
        embed_out.status.success(),
        "embed-ooxml-pdfa3 failed: {}",
        String::from_utf8_lossy(&embed_out.stderr)
    );

    let pdfa_verify = Command::new(bin)
        .args([
            "verify-ooxml-pdfa3",
            archive_pdf_path.to_str().expect("utf8"),
            "application.docx",
            "--preset",
            "typeset-pdfa",
            "--json",
        ])
        .output()
        .expect("run verify-ooxml-pdfa3");
    assert!(
        pdfa_verify.status.success(),
        "verify-ooxml-pdfa3 failed: {}",
        String::from_utf8_lossy(&pdfa_verify.stderr)
    );
    let parsed: serde_json::Value =
        serde_json::from_slice(&pdfa_verify.stdout).expect("verify-ooxml-pdfa3 json");
    assert_eq!(parsed["resulting_trust_state"], "server_verified");

    let _ = std::fs::remove_dir_all(&dir);
}
