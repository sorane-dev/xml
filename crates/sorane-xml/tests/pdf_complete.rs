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

#[test]
fn pdf_cff_cidfont_and_ccitt_group4_render_without_placeholders() {
    // Minimal valid CFF 1.0 CIDFontType0C with 2 glyphs (.notdef + CID 1 square outline)
    let mut cff = Vec::new();
    // Header: major=1, minor=0, hdrSize=4, offSize=1
    cff.extend_from_slice(&[1, 0, 4, 1]);
    // Name INDEX: 1 entry "TestCID" (7 bytes)
    cff.extend_from_slice(&[0, 1, 1, 1, 8]);
    cff.extend_from_slice(b"TestCID");
    // Top DICT INDEX placeholder — compute offsets after building sections:
    // Top DICT contents:
    //   ROS: 391 392 0 (12 30)  [use standard SIDs 0 0 0 -> 139 139 139 12 30]
    //   charset: offset (15)
    //   CharStrings: offset (17)
    //   FDArray: offset (12 36)
    //   FDSelect: offset (12 37)
    // Build a minimal non-CID Type1C CFF instead (simpler offsets) AND test CID charset in CFF:
    cff.clear();
    cff.extend_from_slice(&[1, 0, 4, 1]); // header (4)
    cff.extend_from_slice(&[0, 1, 1, 1, 2, b'F']); // Name INDEX (6) -> pos 10
    // Top DICT: CharStrings=17 at fixed offset, Private=(size, off)
    // Let's build with 2-byte ints (op 28) for deterministic length:
    // 28 hi lo 17 (4 bytes: CharStrings) + 139 139 139 12 30 (5 bytes: ROS) + 28 hi lo 15 (4 bytes: charset)
    // Total Top DICT = 13 bytes -> Top DICT INDEX = 2+1+2+13 = 18 bytes -> pos 28
    // String INDEX empty = 2 bytes -> pos 30
    // Global Subrs INDEX empty = 2 bytes -> pos 32
    // charset (format 0, 1 glyph CID=1): [0, 0, 1] = 3 bytes -> pos 35
    // CharStrings INDEX (2 glyphs: .notdef=[14], CID1=[100(239) 100(239) 21(rmoveto) 200(247,92) 6(hlineto) 200(247,92) 7(vlineto) 14(endchar)])
    let cs_start: u16 = 35;
    let charset_start: u16 = 32;
    let mut top_dict = Vec::new();
    top_dict.extend_from_slice(&[139, 139, 139, 12, 30]); // ROS (0, 0, 0)
    top_dict.push(28);
    top_dict.extend_from_slice(&charset_start.to_be_bytes());
    top_dict.push(15); // charset
    top_dict.push(28);
    top_dict.extend_from_slice(&cs_start.to_be_bytes());
    top_dict.push(17); // CharStrings
    assert_eq!(top_dict.len(), 13);
    cff.extend_from_slice(&[0, 1, 1, 1, 14]);
    cff.extend_from_slice(&top_dict);
    assert_eq!(cff.len(), 28);
    cff.extend_from_slice(&[0, 0]); // String INDEX (empty) -> 30
    cff.extend_from_slice(&[0, 0]); // Global Subrs INDEX (empty) -> 32
    cff.extend_from_slice(&[0, 0, 1]); // charset fmt 0: GID 1 => CID 1 -> 35
    assert_eq!(cff.len(), usize::from(cs_start));
    let g0 = [14u8]; // endchar
    let g1 = [239u8, 239, 21, 247, 92, 6, 247, 92, 7, 14]; // rmoveto(100,100) hlineto(200) vlineto(200) endchar
    cff.extend_from_slice(&[0, 2, 1, 1, 2, (2 + g1.len()) as u8]);
    cff.extend_from_slice(&g0);
    cff.extend_from_slice(&g1);

    // Minimal CCITT Group 4 (K=-1) 8x2 image: 2 all-white lines (each line is V(0) = bit 1) + EOFB
    // Bit stream: 1 (row 0 V0), 1 (row 1 V0), 000000000001 000000000001 (EOFB)
    let ccitt_bytes: [u8; 4] = [0b1100_0000, 0b0000_0100, 0b0000_0000, 0b0100_0000];

    let content = b"q 40 0 0 20 50 700 cm /ImFax Do Q BT /F1 12 Tf 1 0 0 1 100 700 Tm <0001> Tj ET";
    let objs = vec![
        b"<< /Type /Catalog /Pages 2 0 R >>".to_vec(),
        b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>".to_vec(),
        b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 595 842] /Resources << /Font << /F1 4 0 R >> /XObject << /ImFax 8 0 R >> >> /Contents 9 0 R >>".to_vec(),
        b"<< /Type /Font /Subtype /Type0 /BaseFont /TestCID-Identity-V /Encoding /Identity-V /DescendantFonts [5 0 R] >>".to_vec(),
        b"<< /Type /Font /Subtype /CIDFontType0 /BaseFont /TestCID /CIDSystemInfo << /Registry (Adobe) /Ordering (Japan1) /Supplement 6 >> /DW 1000 /FontDescriptor 6 0 R >>".to_vec(),
        b"<< /Type /FontDescriptor /FontName /TestCID /FontFile3 7 0 R >>".to_vec(),
        [
            format!("<< /Subtype /CIDFontType0C /Length {} >>\nstream\n", cff.len()).into_bytes(),
            cff,
            b"\nendstream".to_vec(),
        ]
        .concat(),
        [
            format!(
                "<< /Type /XObject /Subtype /Image /Width 8 /Height 2 /BitsPerComponent 1 /ColorSpace /DeviceGray /Filter /CCITTFaxDecode /DecodeParms << /Columns 8 /K -1 >> /Length {} >>\nstream\n",
                ccitt_bytes.len()
            )
            .into_bytes(),
            ccitt_bytes.to_vec(),
            b"\nendstream".to_vec(),
        ]
        .concat(),
        [
            format!("<< /Length {} >>\nstream\n", content.len()).into_bytes(),
            content.to_vec(),
            b"\nendstream".to_vec(),
        ]
        .concat(),
    ];
    let pdf = build_pdf(&objs, None);
    let page = render_pdf_page_svg(&pdf, 1).expect("render CFF + CCITT G4 page");
    assert!(
        page.svg.contains("<path id=\"g0\""),
        "expected CFF glyph outline in <defs>: {}",
        page.svg
    );
    assert!(
        page.svg.contains("<use href=\"#g0\""),
        "expected CFF glyph <use> instance: {}",
        page.svg
    );
    assert!(
        page.svg.contains("data:image/png;base64,"),
        "expected decoded CCITT G4 image as PNG data URI: {}",
        page.svg
    );
    assert!(
        page.diagnostics.is_empty(),
        "expected zero placeholder diagnostics, got: {:?}",
        page.diagnostics
    );
}

#[test]
fn pdf_pades_lta_doctimestamp_incremental_update_is_not_flagged_as_shadow_attack() {
    let placeholder_br = b"/ByteRange [0 00100 00110 00000]";
    let sig_pdf_objs = vec![
        b"<< /Type /Catalog /Pages 2 0 R >>".to_vec(),
        b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>".to_vec(),
        b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 595 842] >>".to_vec(),
        [
            b"<< /Type /Sig /SubFilter /ETSI.CAdES.detached ".as_slice(),
            placeholder_br.as_slice(),
            b" /Contents <00> >>".as_slice(),
        ]
        .concat(),
    ];
    let mut pdf = build_pdf(&sig_pdf_objs, None);
    let base_len = pdf.len();
    let base_xref = String::from_utf8_lossy(&pdf)
        .rsplit_once("startxref\n")
        .and_then(|(_, rest)| rest.lines().next())
        .and_then(|s| s.parse::<usize>().ok())
        .expect("base startxref");
    let br_pos = pdf
        .windows(placeholder_br.len())
        .position(|w| w == placeholder_br)
        .expect("ByteRange placeholder");
    let actual_br = format!("/ByteRange [0 00100 00110 {:05}]", base_len - 110);
    assert_eq!(actual_br.len(), placeholder_br.len());
    pdf[br_pos..br_pos + actual_br.len()].copy_from_slice(actual_br.as_bytes());

    // Append a structurally valid PAdES-LTA DocTimeStamp incremental update.
    let off1 = pdf.len();
    pdf.extend_from_slice(b"1 0 obj\n<< /Type /Catalog /Pages 2 0 R /AcroForm 5 0 R >>\nendobj\n");
    let off5 = pdf.len();
    pdf.extend_from_slice(b"5 0 obj\n<< /Fields [6 0 R] /SigFlags 3 >>\nendobj\n");
    let off6 = pdf.len();
    pdf.extend_from_slice(
        b"6 0 obj\n<< /Type /Annot /Subtype /Widget /FT /Sig /Rect [0 0 0 0] /F 132 /V 7 0 R >>\nendobj\n",
    );
    let off7 = pdf.len();
    pdf.extend_from_slice(
        b"7 0 obj\n<< /Type /DocTimeStamp /SubFilter /ETSI.RFC3161 /ByteRange [0 300 350 100] /Contents <30820100> >>\nendobj\n",
    );
    let inc_xref = pdf.len();
    pdf.extend_from_slice(
        format!(
            "xref\n1 1\n{off1:010} 00000 n \n5 3\n{off5:010} 00000 n \n{off6:010} 00000 n \n{off7:010} 00000 n \n\
trailer\n<< /Size 8 /Root 1 0 R /Prev {base_xref} >>\nstartxref\n{inc_xref}\n%%EOF\n"
        )
        .as_bytes(),
    );
    let report = audit_pdf_security(&pdf);
    assert!(
        report.safe,
        "legitimate PAdES-LTA DocTimeStamp update must not trigger shadow attack finding: {:?}",
        report.findings
    );
}

#[test]
fn kanpo_adobe_japan1_identity_without_tounicode_extracts_clean_japanese() {
    // Reproduces National Printing Bureau (Kanpo / 官報) PDFs generated by Acrobat Distiller:
    // - /C0_0: Type0 Identity-H, DescendantFont Adobe-Japan1-6, NO /ToUnicode
    // - /C0_1: Type0 Identity-V, DescendantFont Adobe-Japan1-6, NO /ToUnicode
    // - /C0_2: Type0 Identity-H, DFHSMinchoRPro6N-W3 with /ToUnicode mapping vertical digits to PUA U+E88B..U+E892
    // - /C0_3: Type0 Identity-V, Adobe-Npb1-6 (MFHSLine-W3 decorative rule), NO /ToUnicode -> must be skipped, not mojibake
    let pua_tounicode = br#"/CIDInit /ProcSet findresource begin 12 dict begin begincmap
/CIDSystemInfo << /Registry (Adobe) /Ordering (Identity) /Supplement 6 >> def
/CMapName /CIDFT0UV def
/CMapType 2 def
1 begincodespacerange <63e6> <63ef> endcodespacerange
1 beginbfrange
<63e6> <63ef> <E88A>
endbfrange
endcmap CMapName currentdict /CMap defineresource pop end end"#;

    // <0D43 07E6> = 発行, <0CBA 05B3 0DCE> = 内閣府, <02A2> = （, <02A3> = ）
    // <076A 07D8 085E 0A52> = 原稿作成, <0803 0F71 04B9 086E 06C1> = 国立印刷局
    // <0293> = 〇, <63ee> = 8, <63e7 63e8> = 12, <63e8 63eb> = 25
    // <5A23> on /C0_3 (MFHSLine-W3) -> must be skipped rather than emitting "Z#"
    let content = b"BT\n\
        /C0_0 1 Tf 9 0 0 9 477 622 Tm [<0D4307E6> -500 <0CBA05B30DCE>] TJ\n\
        /C0_0 1 Tf 7 0 0 7 471 614 Tm <02A2> Tj [<076A07D8085E0A52> -500 <08030F7104B9086E06C1>] TJ <02A3> Tj\n\
        /C0_1 1 Tf 10 0 0 10 569 540 Tm <0293> Tj\n\
        /C0_2 1 Tf 9 0 0 9 500 500 Tm <63ee63e763e863e863eb> Tj\n\
        /C0_3 1 Tf 9 0 0 9 400 500 Tm <5A23> Tj\n\
        ET\n";

    let objs = vec![
        b"<< /Type /Catalog /Pages 2 0 R >>".to_vec(),
        b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>".to_vec(),
        b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 595 842] /Resources << /Font << /C0_0 4 0 R /C0_1 6 0 R /C0_2 7 0 R /C0_3 9 0 R >> >> /Contents 11 0 R >>".to_vec(),
        // 4: C0_0 Identity-H Adobe-Japan1-6 (no ToUnicode)
        b"<< /Type /Font /Subtype /Type0 /BaseFont /DFHSGothicRPro6N-W5-Identity-H /Encoding /Identity-H /DescendantFonts [5 0 R] >>".to_vec(),
        // 5: DescendantFont Adobe-Japan1-6
        b"<< /Type /Font /Subtype /CIDFontType0 /BaseFont /FCPOJA+DFHSGothicRPro6N-W5 /CIDSystemInfo << /Registry (Adobe) /Ordering (Japan1) /Supplement 6 >> >>".to_vec(),
        // 6: C0_1 Identity-V Adobe-Japan1-6 (no ToUnicode)
        b"<< /Type /Font /Subtype /Type0 /BaseFont /DFHSMinchoRPro6N-W3-Identity-V /Encoding /Identity-V /DescendantFonts [5 0 R] >>".to_vec(),
        // 7: C0_2 Identity-H DFHSMinchoRPro6N-W3 with PUA digit ToUnicode
        b"<< /Type /Font /Subtype /Type0 /BaseFont /DFHSMinchoRPro6N-W3-Identity-H /Encoding /Identity-H /ToUnicode 8 0 R /DescendantFonts [5 0 R] >>".to_vec(),
        // 8: ToUnicode CMap stream
        stream_obj("", pua_tounicode),
        // 9: C0_3 Identity-V MFHSLine-W3 (Adobe-Npb1-6, no ToUnicode)
        b"<< /Type /Font /Subtype /Type0 /BaseFont /MFHSLine-W3-Identity-V /Encoding /Identity-V /DescendantFonts [10 0 R] >>".to_vec(),
        // 10: DescendantFont Adobe-Npb1-6
        b"<< /Type /Font /Subtype /CIDFontType0 /BaseFont /FCPOLA+MFHSLine-W3 /CIDSystemInfo << /Registry (Adobe) /Ordering (Npb1) /Supplement 6 >> >>".to_vec(),
        // 11: Page content stream
        stream_obj("", content),
    ];

    let pdf = build_pdf(&objs, None);
    let info = inspect_pdf(&pdf).expect("inspect Kanpo-style PDF");
    assert_eq!(info.page_texts.len(), 1);
    let text = &info.page_texts[0];
    assert!(
        text.contains("発行 内閣府"),
        "expected 発行 内閣府, got: {text:?}"
    );
    assert!(
        text.contains("（原稿作成 国立印刷局）"),
        "expected （原稿作成 国立印刷局）, got: {text:?}"
    );
    assert!(text.contains('〇'), "expected 〇, got: {text:?}");
    assert!(
        text.contains("81225"),
        "expected normalized DFHS PUA digits 81225, got: {text:?}"
    );
    assert!(
        !text.contains("Z#") && !text.contains("j^R"),
        "unmapped CID font must not fall back to StandardEncoding mojibake: {text:?}"
    );

    // Unified GovDocument & Markdown (used by AI handoff) carry the clean Japanese text
    let doc = inspect_pdf_document(&pdf).expect("inspect_pdf_document");
    let md = doc.to_markdown();
    assert!(
        md.contains("発行 内閣府"),
        "markdown missing clean Kanpo text: {md}"
    );
    assert!(
        md.contains("国立印刷局"),
        "markdown missing 国立印刷局: {md}"
    );

    // Rendered HTML includes the clean extracted text section
    let pages = render_pdf_pages_svg(&pdf, 1).expect("render SVG");
    let html = render_pdf_pages_html(&info, &pages);
    assert!(html.contains("抽出テキスト（検索・コピー用）"));
    assert!(html.contains("発行 内閣府"));
    // Non-CFF SVG text fallback also decodes Adobe-Japan1 CIDs cleanly
    assert!(
        pages[0].svg.contains("発行"),
        "SVG fallback text must decode Adobe-Japan1 CIDs cleanly"
    );
}
