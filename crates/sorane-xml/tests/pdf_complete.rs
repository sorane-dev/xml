// SPDX-License-Identifier: MIT OR Apache-2.0
#![cfg(feature = "pdf")]

use sorane_xml::{
    DisarmOptions, DisarmProfile, DocKind, ProcessDocumentOptions, SecurityFindingCode,
    audit_pdf_security, detect_kind, disarm_document, disarm_pdf, extract_local_pdf_embedded_bytes,
    inspect, inspect_pdf, inspect_pdf_document, is_pdf_bytes, process_document,
    render_pdf_page_svg, render_pdf_pages_html, render_pdf_pages_svg, sha256_hex,
};

fn build_pdf(objects: &[Vec<u8>], info_obj_num: Option<usize>) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(b"%PDF-1.7\n%\xe2\xe3\xcf\xd3\n");
    let mut offsets = Vec::with_capacity(objects.len() + 1);
    offsets.push(0usize);
    for (idx, body) in objects.iter().enumerate() {
        offsets.push(out.len());
        out.extend_from_slice(format!("{} 0 obj\n", idx + 1).as_bytes());
        out.extend_from_slice(body);
        out.extend_from_slice(b"\nendobj\n");
    }
    let xref_offset = out.len();
    out.extend_from_slice(format!("xref\n0 {}\n", objects.len() + 1).as_bytes());
    out.extend_from_slice(b"0000000000 65535 f \n");
    for off in &offsets[1..] {
        out.extend_from_slice(format!("{off:010} 00000 n \n").as_bytes());
    }
    let info_entry = info_obj_num
        .map(|n| format!(" /Info {n} 0 R"))
        .unwrap_or_default();
    out.extend_from_slice(
        format!(
            "trailer\n<< /Size {} /Root 1 0 R{info_entry} >>\nstartxref\n{xref_offset}\n%%EOF\n",
            objects.len() + 1
        )
        .as_bytes(),
    );
    out
}

fn stream_obj(dict_extra: &str, data: &[u8]) -> Vec<u8> {
    let mut buf = format!("<< {dict_extra} /Length {} >>\nstream\n", data.len()).into_bytes();
    buf.extend_from_slice(data);
    buf.extend_from_slice(b"\nendstream");
    buf
}

fn sample_hybrid_pdf_with_image() -> Vec<u8> {
    let jp_pint = br#"<?xml version="1.0" encoding="UTF-8"?>
<Invoice xmlns="urn:oasis:names:specification:ubl:schema:xsd:Invoice-2"
  xmlns:cac="urn:oasis:names:specification:ubl:schema:xsd:CommonAggregateComponents-2"
  xmlns:cbc="urn:oasis:names:specification:ubl:schema:xsd:CommonBasicComponents-2">
  <cbc:CustomizationID>urn:peppol:pint:billing-1@jp-1</cbc:CustomizationID>
  <cbc:ID>INV-2026-PDF-001</cbc:ID>
  <cbc:IssueDate>2026-12-27</cbc:IssueDate>
  <cbc:DocumentCurrencyCode>JPY</cbc:DocumentCurrencyCode>
  <cac:AccountingSupplierParty><cac:Party><cac:PartyName><cbc:Name>Sorane Corp</cbc:Name></cac:PartyName></cac:Party></cac:AccountingSupplierParty>
  <cac:AccountingCustomerParty><cac:Party><cac:PartyName><cbc:Name>Kioicho Office</cbc:Name></cac:PartyName></cac:Party></cac:AccountingCustomerParty>
  <cac:LegalMonetaryTotal><cbc:PayableAmount currencyID="JPY">110000</cbc:PayableAmount></cac:LegalMonetaryTotal>
</Invoice>"#;

    let xmp = br#"<?xpacket begin="" id="W5M0MpCehiHzreSzNTczkc9d"?>
<x:xmpmeta xmlns:x="adobe:ns:meta/"><rdf:RDF xmlns:rdf="http://www.w3.org/1999/02/22-rdf-syntax-ns#"><rdf:Description rdf:about=""/></rdf:RDF></x:xmpmeta>
<?xpacket end="w"?>"#;

    // 2x2 uncompressed RGB raster image (12 bytes)
    let rgb_pixels: [u8; 12] = [
        255, 0, 0, // red
        0, 255, 0, // green
        0, 0, 255, // blue
        255, 255, 0, // yellow
    ];

    let content = b"0.0 0.2 0.8 rg\n40 760 515 44 re f\n1 1 1 rg\nBT /F1 18 Tf 54 776 Td (Invoice INV-2026-PDF-001) Tj ET\n0 0 0 rg\nBT /F1 12 Tf 54 720 Td [(Total:) -400 (JPY 110,000)] TJ ET\nq 64 0 0 64 460 660 cm /Im1 Do Q\n";

    let objs = vec![
        b"<< /Type /Catalog /Pages 2 0 R /Metadata 7 0 R /Names 10 0 R >>".to_vec(),
        b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>".to_vec(),
        b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 595 842] /Resources << /Font << /F1 4 0 R >> /XObject << /Im1 6 0 R >> >> /Contents 5 0 R >>".to_vec(),
        b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold >>".to_vec(),
        stream_obj("", content),
        stream_obj(
            "/Type /XObject /Subtype /Image /Width 2 /Height 2 /ColorSpace /DeviceRGB /BitsPerComponent 8",
            &rgb_pixels,
        ),
        stream_obj("/Type /Metadata /Subtype /XML", xmp),
        stream_obj("/Type /EmbeddedFile /Subtype /text#2Fxml", jp_pint),
        b"<< /Type /Filespec /F (jp-pint-invoice.xml) /UF (jp-pint-invoice.xml) /Desc (JP PINT Invoice) /EF << /F 8 0 R /UF 8 0 R >> >>".to_vec(),
        b"<< /EmbeddedFiles << /Names [(jp-pint-invoice.xml) 9 0 R] >> >>".to_vec(),
        b"<< /Title (Hybrid Invoice PDF) /Author (Sorane Corp) /Subject (JP PINT) /Creator (sorane-xml test) >>".to_vec(),
    ];
    build_pdf(&objs, Some(11))
}

fn sample_malicious_pdf() -> Vec<u8> {
    let xxe_xml = br#"<?xml version="1.0"?>
<!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]>
<Invoice>&xxe;</Invoice>"#;
    let content = b"BT /F1 12 Tf 72 720 Td (Hostile PDF payload) Tj ET";
    let objs = vec![
        b"<< /Type /Catalog /Pages 2 0 R /OpenAction 5 0 R /Names 8 0 R /AcroForm << /XFA 9 0 R >> >>".to_vec(),
        b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>".to_vec(),
        b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 595 842] /Resources << /Font << /F1 4 0 R >> >> /Contents 6 0 R /AA << /O 5 0 R >> /Annots [7 0 R] >>".to_vec(),
        b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>".to_vec(),
        b"<< /Type /Action /S /JavaScript /JS (app.alert('xss')) >>".to_vec(),
        stream_obj("", content),
        b"<< /Type /Annot /Subtype /Link /Rect [50 700 200 730] /A << /S /URI /URI (https://evil.example/steal) >> >>".to_vec(),
        b"<< /EmbeddedFiles << /Names [(evil.xml) 11 0 R] >> >>".to_vec(),
        stream_obj("", b"<xdp:xdp xmlns:xdp=\"http://ns.adobe.com/xdp/\"/>"),
        stream_obj("/Type /EmbeddedFile /Subtype /text#2Fxml", xxe_xml),
        b"<< /Type /Filespec /F (evil.xml) /UF (evil.xml) /EF << /F 10 0 R /UF 10 0 R >> >>".to_vec(),
    ];
    build_pdf(&objs, None)
}

#[test]
fn pdf_detection_inspection_and_svg_rendering_work_end_to_end() {
    let pdf = sample_hybrid_pdf_with_image();
    assert!(is_pdf_bytes(&pdf));
    assert_eq!(detect_kind(&pdf), Some(DocKind::PdfDocument));

    let audit = audit_pdf_security(&pdf);
    assert!(
        audit.safe,
        "clean hybrid PDF should be safe: {:?}",
        audit.findings
    );

    let info = inspect_pdf(&pdf).expect("inspect_pdf");
    assert_eq!(info.version, "1.7");
    assert_eq!(info.page_count, 1);
    assert!(!info.encrypted);
    assert_eq!(info.title.as_deref(), Some("Hybrid Invoice PDF"));
    assert_eq!(info.author.as_deref(), Some("Sorane Corp"));
    assert!(
        info.xmp_metadata_xml
            .as_deref()
            .is_some_and(|x| x.contains("xmpmeta"))
    );
    assert_eq!(info.embedded_files.len(), 1);
    assert_eq!(info.embedded_files[0].name, "jp-pint-invoice.xml");
    assert!(info.embedded_files[0].is_xml);

    let extracted = extract_local_pdf_embedded_bytes(&pdf, "jp-pint-invoice.xml")
        .expect("extract embedded xml");
    assert!(
        std::str::from_utf8(&extracted)
            .unwrap()
            .contains("INV-2026-PDF-001")
    );

    let doc = inspect(&pdf).expect("unified inspect(pdf)");
    assert_eq!(doc.kind, DocKind::PdfDocument);
    assert_eq!(doc.title, "Hybrid Invoice PDF");
    assert!(doc.to_markdown().contains("Hybrid Invoice PDF"));

    let doc2 = inspect_pdf_document(&pdf).expect("inspect_pdf_document");
    assert_eq!(doc2.kind, DocKind::PdfDocument);

    // Pure-Rust SVG page renderer (vector rect + text + wide TJ kerning + RGB PNG image!)
    let page1 = render_pdf_page_svg(&pdf, 1).expect("render page 1");
    assert_eq!(page1.page_number, 1);
    assert!((page1.width_pt - 595.0).abs() < 0.5);
    assert!((page1.height_pt - 842.0).abs() < 0.5);
    assert!(page1.svg.contains("<svg "));
    assert!(page1.svg.contains("<path "));
    assert!(page1.svg.contains("Invoice INV-2026-PDF-001"));
    assert!(page1.svg.contains("Total:"));
    assert!(page1.svg.contains("JPY 110,000"));
    assert!(
        page1.svg.contains("data:image/png;base64,"),
        "RGB raster XObject must be encoded as pure-Rust PNG data URI"
    );

    let pages = render_pdf_pages_svg(&pdf, 8).expect("render pages");
    assert_eq!(pages.len(), 1);
    let html = render_pdf_pages_html(&info, &pages);
    assert!(html.contains("<svg "));
    assert!(html.contains("Hybrid Invoice PDF"));
}

#[test]
fn pdf_security_audit_and_cdr_disarm_neutralize_active_threats() {
    let hostile = sample_malicious_pdf();
    let audit = audit_pdf_security(&hostile);
    assert!(!audit.safe);
    let codes: Vec<SecurityFindingCode> = audit.findings.iter().map(|f| f.code).collect();
    assert!(codes.contains(&SecurityFindingCode::PdfJavaScript));
    assert!(codes.contains(&SecurityFindingCode::PdfActiveAction));
    assert!(codes.contains(&SecurityFindingCode::PdfXfaForm));
    assert!(codes.contains(&SecurityFindingCode::PdfExternalUri));
    assert!(codes.contains(&SecurityFindingCode::PdfEmbeddedFile));
    assert!(codes.contains(&SecurityFindingCode::ExternalEntityDeclaration));

    // Disarm with Strict profile strips JS, OpenAction, AA, XFA, URI, and EmbeddedFiles
    let strict_out = disarm_pdf(&hostile, &DisarmOptions::for_profile(DisarmProfile::Strict))
        .expect("disarm strict");
    assert_eq!(strict_out.report.input_sha256, sha256_hex(&hostile));
    assert_eq!(
        strict_out.report.output_sha256,
        sha256_hex(&strict_out.bytes)
    );
    assert_ne!(
        strict_out.report.input_sha256,
        strict_out.report.output_sha256
    );
    assert!(strict_out.report.output_safe);
    assert!(!strict_out.report.actions.is_empty());

    let reaudit = audit_pdf_security(&strict_out.bytes);
    assert!(
        reaudit.safe,
        "strict disarmed PDF must re-audit safe: {:?}",
        reaudit.findings
    );
    let reaudit_codes: Vec<SecurityFindingCode> = reaudit.findings.iter().map(|f| f.code).collect();
    assert!(!reaudit_codes.contains(&SecurityFindingCode::PdfJavaScript));
    assert!(!reaudit_codes.contains(&SecurityFindingCode::PdfActiveAction));
    assert!(!reaudit_codes.contains(&SecurityFindingCode::PdfXfaForm));
    assert!(!reaudit_codes.contains(&SecurityFindingCode::PdfExternalUri));
    assert!(!reaudit_codes.contains(&SecurityFindingCode::PdfEmbeddedFile));

    // Unified disarm_document & process_document handle PDF automatically
    let unified_disarm =
        disarm_document(&hostile, &DisarmOptions::for_profile(DisarmProfile::Strict))
            .expect("disarm_document pdf");
    assert_eq!(unified_disarm.kind, "pdf");
    assert_eq!(unified_disarm.mime_type, "application/pdf");
    assert_eq!(unified_disarm.extension, "pdf");
    assert!(unified_disarm.report.output_safe);

    let processed = process_document(&hostile, &ProcessDocumentOptions::strict_cdr());
    assert_eq!(processed.kind, "pdf");
    assert!(!processed.security_audit.safe);
    assert!(processed.document.is_some());
    assert!(processed.markdown.is_some());
    assert!(
        processed
            .disarm_report
            .as_ref()
            .is_some_and(|r| r.output_safe)
    );
    assert!(processed.disarm_output_base64.is_some());
}

#[test]
fn pdf_shadow_attack_incremental_update_is_flagged_by_audit() {
    let mut base = sample_hybrid_pdf_with_image();
    // Simulate a PDF containing a ByteRange ending at the original file length, followed
    // by a rogue incremental update modifying page /Contents.
    let marker = format!(
        "<< /Type /Sig /ByteRange [0 10 20 {}] >>",
        base.len().saturating_sub(20)
    );
    base.extend_from_slice(b"\n% Fake sig object marker\n");
    let sig_obj = format!("12 0 obj\n{marker}\nendobj\n");
    // Build a real PDF with a ByteRange dictionary first, then append a rogue incremental update
    let sig_pdf_objs = vec![
        b"<< /Type /Catalog /Pages 2 0 R >>".to_vec(),
        b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>".to_vec(),
        b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 595 842] >>".to_vec(),
        b"<< /Type /Sig /SubFilter /ETSI.CAdES.detached /ByteRange [0 100 110 200] >>".to_vec(),
    ];
    let mut signed_like = build_pdf(&sig_pdf_objs, None);
    signed_like
        .extend_from_slice(b"\n3 0 obj\n<< /Type /Page /Contents 99 0 R >>\nendobj\n%%EOF\n");
    let _ = sig_obj;

    let report = audit_pdf_security(&signed_like);
    assert!(!report.safe);
    assert!(
        report
            .findings
            .iter()
            .any(|f| f.code == SecurityFindingCode::PdfShadowUpdateRisk),
        "expected PdfShadowUpdateRisk finding, got: {:?}",
        report.findings
    );
}

#[cfg(all(feature = "xslt", feature = "zip"))]
#[test]
fn local_viewer_preview_renders_pdf_svg_metadata_and_embedded_xml() {
    let pdf = sample_hybrid_pdf_with_image();
    let json = sorane_xml::preview_local_document_json_string(&pdf, "pdf")
        .expect("preview_local_document_json_string pdf");
    let parsed: serde_json::Value = serde_json::from_str(&json).expect("valid preview JSON");
    assert_eq!(parsed["security_audit"]["safe"], true);
    assert_eq!(parsed["rendered_page_count"], 1);
    let docs = parsed["documents"].as_array().expect("documents array");
    assert_eq!(
        docs.len(),
        3,
        "expected SVG page view + metadata + embedded JP PINT XML"
    );
    assert_eq!(docs[0]["path"], "pdf-pages.svg");
    assert_eq!(docs[0]["doc_kind"], "pdf-document");
    assert!(docs[0]["html"].as_str().unwrap().contains("<svg "));
    assert_eq!(docs[1]["path"], "pdf-metadata");
    assert_eq!(docs[2]["path"], "jp-pint-invoice.xml");
    assert_eq!(docs[2]["doc_kind"], "jp-pint-invoice");
}
