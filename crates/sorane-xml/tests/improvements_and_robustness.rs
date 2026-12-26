// SPDX-License-Identifier: MIT OR Apache-2.0

mod common;

use sorane_xml::{DisarmOptions, DisarmProfile, audit_xml_security, disarm_xml};

#[cfg(feature = "xslt")]
use sorane_xml::{PureRustXslt1Engine, XsltEngine, XsltOptions};

#[cfg(feature = "zip")]
use common::build_zip;

// ---------------------------------------------------------------------------
// Phase 1: ZIP-embedded signed PDF verification & attachment extraction
// ---------------------------------------------------------------------------

#[cfg(all(feature = "pdf-signature-verification", feature = "zip"))]
#[test]
fn egov_zip_verifies_embedded_signed_pdf_and_detects_tampering() {
    use sorane_xml::signature::{SignatureCheck, egov::verify_egov_zip};

    const SIGNED_PDF: &[u8] = include_bytes!("signature-fixtures/timestamp/signed.pdf");

    // 1. Top-level and 1-level nested ZIP embedded PDFs both verify cleanly.
    let nested_zip = build_zip(&[(b"nested_doc.pdf", true, SIGNED_PDF)]);
    let archive = build_zip(&[
        (b"documents/notice.pdf", true, SIGNED_PDF),
        (b"documents/bundle.zip", true, &nested_zip),
        (b"documents/readme.txt", true, b"hello"),
    ]);
    let report = verify_egov_zip(&archive, None).unwrap();
    assert!(report.integrity_matches(), "{report:?}");
    assert_eq!(report.pdf_sources.len(), 2);
    for pdf_src in &report.pdf_sources {
        assert!(pdf_src.error.is_none(), "{pdf_src:?}");
        assert_eq!(pdf_src.signatures.len(), 1);
        assert_eq!(pdf_src.signatures[0].check, SignatureCheck::Match);
    }

    // 2. Tampering a byte in the embedded PDF flips integrity_matches() to false.
    let mut tampered_pdf = SIGNED_PDF.to_vec();
    let needle = b"Example";
    let pos = tampered_pdf
        .windows(needle.len())
        .position(|w| w == needle)
        .unwrap();
    tampered_pdf[pos..pos + needle.len()].copy_from_slice(b"Tamperd");

    let tampered_archive = build_zip(&[(b"documents/notice.pdf", true, &tampered_pdf)]);
    let tampered_report = verify_egov_zip(&tampered_archive, None).unwrap();
    assert!(!tampered_report.integrity_matches());
    assert_eq!(tampered_report.pdf_sources.len(), 1);
    assert_eq!(
        tampered_report.pdf_sources[0].signatures[0].check,
        SignatureCheck::Mismatch
    );
}

#[cfg(all(feature = "xslt", feature = "zip"))]
#[test]
fn preview_local_document_lists_attachments_and_extracts_entries_safely() {
    use sorane_xml::{extract_local_zip_entry_bytes, preview_local_document_json_string};

    let pdf_bytes = b"%PDF-1.7\n1 0 obj<<>>endobj\n%%EOF\n";
    let png_bytes = b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR";
    let csv_bytes = b"col1,col2\n1,2\n";
    let xml_bytes =
        b"<?xml version=\"1.0\" encoding=\"UTF-8\"?><Notice><Title>Test</Title></Notice>";

    let archive = build_zip(&[
        (b"notice.xml", true, xml_bytes),
        (b"attachments/receipt.pdf", true, pdf_bytes),
        (b"attachments/seal.png", true, png_bytes),
        (b"attachments/table.csv", true, csv_bytes),
    ]);

    let preview_json = preview_local_document_json_string(&archive, "zip").unwrap();
    let preview: serde_json::Value = serde_json::from_str(&preview_json).unwrap();
    let attachments = preview["attachments"].as_array().unwrap();
    assert_eq!(attachments.len(), 3);
    assert!(attachments.iter().any(|a| {
        a["path"] == "attachments/receipt.pdf"
            && a["kind"] == "pdf"
            && a["mime_type"] == "application/pdf"
    }));
    assert!(attachments.iter().any(|a| {
        a["path"] == "attachments/seal.png" && a["kind"] == "image" && a["mime_type"] == "image/png"
    }));
    assert!(attachments.iter().any(|a| {
        a["path"] == "attachments/table.csv"
            && a["kind"] == "text"
            && a["mime_type"] == "text/csv;charset=utf-8"
    }));

    let extracted_pdf = extract_local_zip_entry_bytes(&archive, "attachments/receipt.pdf").unwrap();
    assert_eq!(extracted_pdf, pdf_bytes);
    let extracted_png = extract_local_zip_entry_bytes(&archive, "attachments/seal.png").unwrap();
    assert_eq!(extracted_png, png_bytes);

    // Path traversal or missing entries must error cleanly.
    assert!(extract_local_zip_entry_bytes(&archive, "../etc/passwd").is_err());
    assert!(extract_local_zip_entry_bytes(&archive, "attachments/missing.pdf").is_err());
}

// ---------------------------------------------------------------------------
// Phase 2: PDF signature metadata (/Name, /Reason, /Location, /M, /DocMDP)
// ---------------------------------------------------------------------------

#[cfg(feature = "pdf-signature-verification")]
#[test]
fn pdf_signature_extracts_metadata_fields_and_doc_mdp() {
    use sorane_xml::signature::{SignatureValidation, pdf::verify_pdf_signatures};

    // Minimal valid PDF with a signature dictionary carrying /Name, UTF-16BE /Reason,
    // /Location, /M, and a /DocMDP /P 2 transform reference.
    let mut pdf = Vec::new();
    pdf.extend_from_slice(b"%PDF-1.7\n");
    let off1 = pdf.len();
    pdf.extend_from_slice(
        b"1 0 obj\n<< /Type /Catalog /Pages 2 0 R /AcroForm << /Fields [4 0 R] >> >>\nendobj\n",
    );
    let off2 = pdf.len();
    pdf.extend_from_slice(b"2 0 obj\n<< /Type /Pages /Kids [3 0 R] /Count 1 >>\nendobj\n");
    let off3 = pdf.len();
    pdf.extend_from_slice(b"3 0 obj\n<< /Type /Page /Parent 2 0 R /MediaBox [0 0 200 200] /Annots [4 0 R] >>\nendobj\n");
    let off4 = pdf.len();
    pdf.extend_from_slice(b"4 0 obj\n<< /Type /Annot /Subtype /Widget /FT /Sig /T (Sig1) /V 5 0 R /Rect [0 0 0 0] >>\nendobj\n");
    let off5 = pdf.len();
    // UTF-16BE BOM + "承認" (U+627F U+8A8D)
    pdf.extend_from_slice(
        b"5 0 obj\n<< /Type /Sig /Filter /Adobe.PPKLite /SubFilter /ETSI.CAdES.detached \
          /Name (Taro Yamada) \
          /Reason <FEFF627F8A8D> \
          /Location (Tokyo, JP) \
          /M (D:20261225123456+09'00') \
          /Reference [ << /Type /SigRef /TransformMethod /DocMDP /TransformParams << /Type /TransformParams /P 2 /V /1.2 >> >> ] \
          /ByteRange [0 10 20 10] /Contents <3000> >>\nendobj\n",
    );
    let xref_off = pdf.len();
    pdf.extend_from_slice(b"xref\n0 6\n0000000000 65535 f \n");
    for off in [off1, off2, off3, off4, off5] {
        pdf.extend_from_slice(format!("{off:010} 00000 n \n").as_bytes());
    }
    pdf.extend_from_slice(
        format!("trailer\n<< /Size 6 /Root 1 0 R >>\nstartxref\n{xref_off}\n%%EOF\n").as_bytes(),
    );

    let reports = verify_pdf_signatures(&pdf, SignatureValidation::default()).unwrap();
    let [report] = reports.as_slice() else {
        panic!("expected 1 signature report, got {reports:?}");
    };
    assert_eq!(report.signer_name.as_deref(), Some("Taro Yamada"));
    assert_eq!(report.reason.as_deref(), Some("承認"));
    assert_eq!(report.location.as_deref(), Some("Tokyo, JP"));
    assert_eq!(
        report.signing_time.as_deref(),
        Some("2026-12-25 12:34:56+09:00")
    );
    assert_eq!(report.doc_mdp_permission, Some(2));
}

// ---------------------------------------------------------------------------
// Phase 4: CLI batch verification (--format json|sarif|summary)
// ---------------------------------------------------------------------------

#[cfg(feature = "cli")]
#[test]
fn cli_batch_verify_directory_and_formats() {
    use std::fs;

    const SIGNED_PDF: &[u8] = include_bytes!("signature-fixtures/timestamp/signed.pdf");
    const SIGNED_XML: &[u8] = include_bytes!("signature-fixtures/inclusive-enveloped.xml");

    let dir = std::env::temp_dir().join(format!(
        "sorane-batch-verify-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let sub = dir.join("nested");
    fs::create_dir_all(&sub).unwrap();
    fs::write(dir.join("01_valid.pdf"), SIGNED_PDF).unwrap();
    fs::write(sub.join("02_valid.xml"), SIGNED_XML).unwrap();
    fs::write(sub.join("ignored.txt"), b"not verified").unwrap();

    // All-valid directory -> exit 0, JSON batch summary
    let ok_out = std::process::Command::new(env!("CARGO_BIN_EXE_sorane-xml"))
        .args(["verify", "--format", "json"])
        .arg(&dir)
        .output()
        .unwrap();
    assert!(ok_out.status.success(), "{ok_out:?}");
    let ok_json: serde_json::Value = serde_json::from_slice(&ok_out.stdout).unwrap();
    assert_eq!(ok_json["summary"]["total"], 2);
    assert_eq!(ok_json["summary"]["passed"], 2);
    assert_eq!(ok_json["summary"]["failed"], 0);

    // Add an unsigned XML file -> exit non-zero, verify summary & SARIF output
    fs::write(
        dir.join("03_unsigned.xml"),
        b"<Notice><Title>Unsigned</Title></Notice>",
    )
    .unwrap();

    let summary_out = std::process::Command::new(env!("CARGO_BIN_EXE_sorane-xml"))
        .args(["verify", "--format", "summary"])
        .arg(&dir)
        .output()
        .unwrap();
    assert!(!summary_out.status.success());
    let summary_text = String::from_utf8(summary_out.stdout).unwrap();
    assert!(summary_text.contains("PASS [pdf]"), "{summary_text}");
    assert!(summary_text.contains("PASS [xml]"), "{summary_text}");
    assert!(summary_text.contains("FAIL [xml]"), "{summary_text}");
    assert!(
        summary_text.contains("Summary: 2/3 passed, 1 failed"),
        "{summary_text}"
    );

    let sarif_out = std::process::Command::new(env!("CARGO_BIN_EXE_sorane-xml"))
        .args(["verify", "--format", "sarif"])
        .arg(&dir)
        .output()
        .unwrap();
    assert!(!sarif_out.status.success());
    let sarif: serde_json::Value = serde_json::from_slice(&sarif_out.stdout).unwrap();
    assert_eq!(sarif["version"], "2.1.0");
    let results = sarif["runs"][0]["results"].as_array().unwrap();
    assert_eq!(results.len(), 1);
    assert_eq!(results[0]["ruleId"], "SORANE-SIG-003");
    assert!(
        results[0]["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]
            .as_str()
            .unwrap()
            .ends_with("03_unsigned.xml")
    );

    let _ = fs::remove_dir_all(&dir);
}

// ---------------------------------------------------------------------------
// Phase 4: XSLT 1.0 / XPath 1.0 gap fills
// ---------------------------------------------------------------------------

#[cfg(feature = "xslt")]
#[test]
fn xslt1_new_features_pi_message_sort_avt_and_japanese_numbering() {
    let engine = PureRustXslt1Engine::new();
    let opts = XsltOptions::default();

    // 1. xsl:processing-instruction, xsl:message (non-terminating), element-available,
    //    unparsed-entity-uri, xsl:sort AVTs + case-order, and Japanese xsl:number formats.
    let xml = r#"<Doc dir="ascending" fmt="一">
        <Item>b</Item>
        <Item>B</Item>
        <Item>a</Item>
        <Item>A</Item>
    </Doc>"#;
    let xsl = r#"<xsl:stylesheet version="1.0" xmlns:xsl="http://www.w3.org/1999/XSL/Transform">
        <xsl:output method="xml"/>
        <xsl:template match="/Doc">
            <xsl:processing-instruction name="xml-stylesheet">type="text/xsl" href="form.xsl"</xsl:processing-instruction>
            <xsl:message>audit note from stylesheet</xsl:message>
            <Out pi-avail="{element-available('xsl:processing-instruction')}"
                 ueu-avail="{function-available('unparsed-entity-uri')}"
                 ueu-val="{unparsed-entity-uri('missing')}">
                <SortedUpper>
                    <xsl:for-each select="Item">
                        <xsl:sort select="." order="{/Doc/@dir}" case-order="upper-first"/>
                        <V><xsl:value-of select="."/></V>
                    </xsl:for-each>
                </SortedUpper>
                <SortedLower>
                    <xsl:for-each select="Item">
                        <xsl:sort select="." order="ascending" case-order="lower-first"/>
                        <V><xsl:value-of select="."/></V>
                    </xsl:for-each>
                </SortedLower>
                <Nums>
                    <N k="gojuon"><xsl:number value="3" format="あ"/></N>
                    <N k="katakana"><xsl:number value="5" format="ア"/></N>
                    <N k="iroha"><xsl:number value="2" format="い"/></N>
                    <N k="iroha-k"><xsl:number value="3" format="イ"/></N>
                    <N k="kanji"><xsl:number value="23" format="{/Doc/@fmt}"/></N>
                    <N k="circled"><xsl:number value="4" format="①"/></N>
                    <N k="fullwidth"><xsl:number value="7" format="０１"/></N>
                </Nums>
            </Out>
        </xsl:template>
    </xsl:stylesheet>"#;

    let out = engine.transform(xml, xsl, None, &opts).unwrap();
    assert!(
        out.content
            .contains(r#"<?xml-stylesheet type="text/xsl" href="form.xsl"?>"#),
        "{}",
        out.content
    );
    assert!(
        out.content
            .contains(r#"pi-avail="true" ueu-avail="true" ueu-val="""#),
        "{}",
        out.content
    );
    assert!(
        out.content
            .contains("<SortedUpper><V>A</V><V>a</V><V>B</V><V>b</V></SortedUpper>"),
        "{}",
        out.content
    );
    assert!(
        out.content
            .contains("<SortedLower><V>a</V><V>A</V><V>b</V><V>B</V></SortedLower>"),
        "{}",
        out.content
    );
    assert!(
        out.content.contains("<N k=\"gojuon\">う</N>"),
        "{}",
        out.content
    );
    assert!(
        out.content.contains("<N k=\"katakana\">オ</N>"),
        "{}",
        out.content
    );
    assert!(
        out.content.contains("<N k=\"iroha\">ろ</N>"),
        "{}",
        out.content
    );
    assert!(
        out.content.contains("<N k=\"iroha-k\">ハ</N>"),
        "{}",
        out.content
    );
    assert!(
        out.content.contains("<N k=\"kanji\">二十三</N>"),
        "{}",
        out.content
    );
    assert!(
        out.content.contains("<N k=\"circled\">④</N>"),
        "{}",
        out.content
    );
    assert!(
        out.content.contains("<N k=\"fullwidth\">０７</N>"),
        "{}",
        out.content
    );
    assert!(
        out.warnings
            .iter()
            .any(|w| w.contains("audit note from stylesheet")),
        "{:?}",
        out.warnings
    );

    // 2. xsl:message terminate="yes" aborts transformation cleanly.
    let abort_xsl = r#"<xsl:stylesheet version="1.0" xmlns:xsl="http://www.w3.org/1999/XSL/Transform">
        <xsl:template match="/"><xsl:message terminate="yes">fatal validation error</xsl:message></xsl:template>
    </xsl:stylesheet>"#;
    let err = engine
        .transform("<Doc/>", abort_xsl, None, &opts)
        .unwrap_err();
    assert!(err.to_string().contains("fatal validation error"), "{err}");

    // 3. Invalid PI target "xml" is rejected.
    let bad_pi_xsl = r#"<xsl:stylesheet version="1.0" xmlns:xsl="http://www.w3.org/1999/XSL/Transform">
        <xsl:template match="/"><xsl:processing-instruction name="XML">bad</xsl:processing-instruction></xsl:template>
    </xsl:stylesheet>"#;
    assert!(engine.transform("<Doc/>", bad_pi_xsl, None, &opts).is_err());
}

// ---------------------------------------------------------------------------
// Phase 5: Deterministic fuzz / property robustness stress tests
// ---------------------------------------------------------------------------

struct XorShift64(u64);

impl XorShift64 {
    fn next(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }

    fn mutate(&mut self, seed: &[u8]) -> Vec<u8> {
        let mut buf = seed.to_vec();
        if buf.is_empty() {
            return buf;
        }
        let ops = (self.next() % 6) + 1;
        for _ in 0..ops {
            match self.next() % 5 {
                0 => {
                    let idx = (self.next() as usize) % buf.len();
                    buf[idx] ^= 1u8 << (self.next() % 8);
                }
                1 => {
                    let idx = (self.next() as usize) % buf.len();
                    buf[idx] = (self.next() & 0xff) as u8;
                }
                2 if buf.len() > 8 => {
                    let cut = (self.next() as usize) % buf.len();
                    buf.truncate(cut);
                }
                3 if buf.len() < 32_768 => {
                    let idx = (self.next() as usize) % buf.len();
                    let b = (self.next() & 0xff) as u8;
                    buf.insert(idx, b);
                }
                4 if buf.len() > 4 => {
                    let a = (self.next() as usize) % buf.len();
                    let b = (self.next() as usize) % buf.len();
                    buf.swap(a, b);
                }
                _ => {}
            }
        }
        buf
    }
}

#[test]
fn fuzz_stress_parsers_and_verifiers_never_panic() {
    let mut rng = XorShift64(0x504F_5241_4E45_2026);
    let xml_seed = include_bytes!("signature-fixtures/inclusive-enveloped.xml");
    let xsl_seed = br#"<xsl:stylesheet version="1.0" xmlns:xsl="http://www.w3.org/1999/XSL/Transform"><xsl:template match="/"><out><xsl:value-of select="."/></out></xsl:template></xsl:stylesheet>"#;

    // 1. XML security auditor, CDR disarm, XMLDSig verifier, and XSLT engine mutations
    #[cfg(feature = "xslt")]
    let engine = PureRustXslt1Engine::new();
    #[cfg(feature = "xslt")]
    let xslt_opts = XsltOptions {
        max_steps: 2_000,
        max_depth: 16,
        max_output_bytes: 64 * 1024,
        ..XsltOptions::default()
    };
    let disarm_opts = DisarmOptions::for_profile(DisarmProfile::Strict);
    for _ in 0..80 {
        let mutated_xml = rng.mutate(xml_seed);
        let _ = audit_xml_security(&mutated_xml);
        let _ = disarm_xml(&mutated_xml, &disarm_opts);
        #[cfg(feature = "signature-verification")]
        {
            let _ = sorane_xml::verify_xml_signatures(&mutated_xml);
        }
        #[cfg(feature = "xslt")]
        {
            let mutated_xsl = rng.mutate(xsl_seed);
            if let (Ok(xs), Ok(ss)) = (
                std::str::from_utf8(&mutated_xml),
                std::str::from_utf8(&mutated_xsl),
            ) {
                let _ = engine.transform(xs, ss, None, &xslt_opts);
            }
        }
        #[cfg(not(feature = "xslt"))]
        let _ = xsl_seed;
    }

    // 2. PDF signature verifier & BER-indefinite CMS stress (including pathological nested BER)
    #[cfg(feature = "pdf-signature-verification")]
    {
        use sorane_xml::signature::{SignatureValidation, pdf::verify_pdf_signatures};

        let pdf_seed = include_bytes!("signature-fixtures/timestamp/signed.pdf");
        for _ in 0..60 {
            let mutated_pdf = rng.mutate(pdf_seed);
            let _ = verify_pdf_signatures(&mutated_pdf, SignatureValidation::default());
        }

        // Deeply nested indefinite-length ASN.1 BER inside /Contents must reject cleanly without stack overflow.
        let mut deep_ber = Vec::new();
        for _ in 0..256 {
            deep_ber.extend_from_slice(&[0x30, 0x80]);
        }
        for _ in 0..256 {
            deep_ber.extend_from_slice(&[0x00, 0x00]);
        }
        let hex_ber = hex::encode(&deep_ber);
        let crafted_pdf = format!(
            "%PDF-1.7\n1 0 obj<< /Type /Catalog /Pages 2 0 R /AcroForm << /Fields [3 0 R] >> >>endobj\n\
             2 0 obj<< /Type /Pages /Kids [] /Count 0 >>endobj\n\
             3 0 obj<< /Type /Annot /Subtype /Widget /FT /Sig /V 4 0 R >>endobj\n\
             4 0 obj<< /Type /Sig /SubFilter /adbe.pkcs7.detached /ByteRange [0 10 20 10] /Contents <{hex_ber}> >>endobj\n\
             trailer<< /Root 1 0 R >>\n%%EOF\n"
        );
        let _ = verify_pdf_signatures(crafted_pdf.as_bytes(), SignatureValidation::default());
    }

    // 3. ZIP security auditor & e-Gov ZIP verifier mutations
    #[cfg(feature = "zip")]
    {
        let zip_seed = build_zip(&[
            (b"kousei.xml", true, xml_seed),
            (b"doc.pdf", true, b"%PDF-1.7\n%%EOF\n"),
        ]);
        for _ in 0..60 {
            let mutated_zip = rng.mutate(&zip_seed);
            let _ = sorane_xml::audit_zip_security(&mutated_zip);
            #[cfg(feature = "signature-verification")]
            {
                let _ = sorane_xml::signature::egov::verify_egov_zip(&mutated_zip, None);
            }
        }
    }
}
