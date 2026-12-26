// SPDX-License-Identifier: MIT OR Apache-2.0

use sorane_xml::{
    DiffChangeKind, LtvEvidenceBundle, PiiKind, RedactionMode, SpecialCharKind, analyze_ivs_text,
    build_ltv_upgrade_request, diff_xml, extract_font_coverage_html, extract_font_coverage_xml,
    inspect, is_valid_corporate_number, is_valid_my_number, redact_document, redact_html,
    redact_text,
};

#[test]
fn ivs_and_full_document_font_coverage_extracts_all_chars_and_ivs() {
    // 「渡邊󠄁」(U+8FBA + U+E0101) and CJK Extension B 「𠮷」(U+20BB7)
    let xml = "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\
<通知書><宛名>渡邊\u{E0101} 𠮷田</宛名><本文>通知書です</本文></通知書>";

    let cov = extract_font_coverage_xml(xml.as_bytes()).expect("coverage xml");
    assert!(cov.ivs_analysis.has_special_chars());
    assert_eq!(cov.ivs_analysis.total_occurrences, 2);
    assert!(
        cov.unique_variation_sequences
            .contains(&"908A-E0101".to_owned())
    );
    assert!(cov.unique_codepoints_hex.contains(&"6E21".to_owned())); // 渡
    assert!(cov.unique_codepoints_hex.contains(&"908A".to_owned())); // 邊
    assert!(cov.unique_codepoints_hex.contains(&"20BB7".to_owned())); // 𠮷
    assert!(cov.unique_codepoints_hex.contains(&"901A".to_owned())); // 通
    assert!(cov.unique_text.contains("邊\u{E0101}"));
    assert!(cov.unique_text.contains('𠮷'));
    assert!(cov.unique_text.contains('通'));

    // HTML extraction decodes numeric entities and ignores <style>
    let html = "<style>.foo { color: red; }</style><p>渡&#x908A;&#xE0101; 通知</p>";
    let hcov = extract_font_coverage_html(html);
    assert!(
        hcov.unique_variation_sequences
            .contains(&"908A-E0101".to_owned())
    );
    assert!(!hcov.unique_codepoints_hex.contains(&"0066".to_owned())); // 'f' from .foo in <style> excluded

    let ivs_only = analyze_ivs_text("渡邊\u{E0101} 𠮷");
    assert_eq!(ivs_only.sequences[0].kind, SpecialCharKind::CjkExtension);
    assert_eq!(
        ivs_only.sequences[1].kind,
        SpecialCharKind::IdeographicVariationSequence
    );
}

#[test]
fn pii_detection_validates_my_number_check_digit_and_redacts_cleanly() {
    // Compute a valid 12-digit My Number for testing:
    // Digits: 1 2 3 4 5 6 7 8 9 0 1 -> let's find valid check digit dynamically
    let prefix = "12345678901";
    let valid_my_num = (0..=9)
        .map(|d| format!("{prefix}{d}"))
        .find(|cand| is_valid_my_number(cand))
        .expect("a valid check digit must exist");
    let invalid_my_num = (0..=9)
        .map(|d| format!("{prefix}{d}"))
        .find(|cand| !is_valid_my_number(cand))
        .expect("an invalid check digit must exist");

    assert!(is_valid_my_number(&valid_my_num));
    assert!(!is_valid_my_number(&invalid_my_num));
    assert!(!is_valid_my_number("000000000000"));
    assert!(is_valid_corporate_number("7000012050002")); // NTA example format check

    let sample = format!(
        "個人番号: {valid_my_num}, 無効番号: {invalid_my_num}, 基礎年金番号: 1234-567890, 連絡先: user@example.jp / 03-1234-5678"
    );
    let (masked, report) = redact_text(&sample, RedactionMode::Mask);
    assert!(!masked.contains(&valid_my_num));
    assert!(masked.contains(&invalid_my_num)); // invalid check digit not falsely masked
    assert!(!masked.contains("1234-567890"));
    assert!(!masked.contains("user@example.jp"));
    assert!(!masked.contains("03-1234-5678"));
    assert_eq!(report.counts_by_kind.get(&PiiKind::MyNumber), Some(&1));
    assert_eq!(
        report.counts_by_kind.get(&PiiKind::BasicPensionNumber),
        Some(&1)
    );
    assert_eq!(report.counts_by_kind.get(&PiiKind::Email), Some(&1));
    assert_eq!(report.counts_by_kind.get(&PiiKind::PhoneNumber), Some(&1));

    // Pseudonymization is deterministic across repeated occurrences
    let dup = format!("A={valid_my_num} B={valid_my_num}");
    let (pseudo, _) = redact_text(&dup, RedactionMode::Pseudonymize);
    assert_eq!(pseudo, "A=[MYNUMBER_1] B=[MYNUMBER_1]");

    // HTML redaction leaves CSS/tags untouched
    let (redacted_html, _) = redact_html(
        &format!("<style>body{{color:#123456}}</style><p>{valid_my_num}</p>"),
        RedactionMode::Pseudonymize,
    );
    assert!(redacted_html.contains("color:#123456"));
    assert!(redacted_html.contains("<p>[MYNUMBER_1]</p>"));

    // Document-level redaction masks labeled personal fields too
    let xml = format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\
         <NOZEI_SHOMEISHO xmlns=\"http://xml.e-tax.nta.go.jp/XSD/nozei\">\
           <納税者氏名>山田太郎</納税者氏名>\
           <個人番号>{valid_my_num}</個人番号>\
         </NOZEI_SHOMEISHO>"
    );
    let doc = inspect(xml.as_bytes()).expect("inspect");
    let (redacted_doc, doc_report) = redact_document(&doc, RedactionMode::Pseudonymize);
    assert!(doc_report.total_findings >= 2);
    assert!(!redacted_doc.to_markdown().contains("山田太郎"));
    assert!(!redacted_doc.to_markdown().contains(&valid_my_num));
}

#[test]
fn semantic_xml_diff_reports_added_removed_and_changed_paths() {
    let before = r#"<?xml version="1.0" encoding="UTF-8"?>
<SYUSHI_HOUKOKUSYO xmlns="https://kyoudou.soumu.go.jp/schema/seijishikin">
  <報告年分>令和7年分</報告年分>
  <政治団体の名称>未来政策研究会</政治団体の名称>
  <収入総額>10000000</収入総額>
  <旧備考>削除予定</旧備考>
</SYUSHI_HOUKOKUSYO>"#
        .as_bytes();

    let after = r#"<?xml version="1.0" encoding="UTF-8"?>
<SYUSHI_HOUKOKUSYO xmlns="https://kyoudou.soumu.go.jp/schema/seijishikin">
  <報告年分>令和8年分</報告年分>
  <政治団体の名称>未来政策研究会</政治団体の名称>
  <収入総額>15000000</収入総額>
  <新備考>追記項目</新備考>
</SYUSHI_HOUKOKUSYO>"#
        .as_bytes();

    let report = diff_xml(before, after).expect("diff xml");
    assert!(!report.is_identical());
    assert_eq!(report.added_count, 1);
    assert_eq!(report.removed_count, 1);
    assert_eq!(report.changed_count, 2);
    assert!(report.element_changes.iter().any(|e| {
        e.kind == DiffChangeKind::Changed
            && e.before.as_deref() == Some("10000000")
            && e.after.as_deref() == Some("15000000")
    }));
    let md = report.to_markdown();
    assert!(md.contains("10000000"));
    assert!(md.contains("15000000"));
    assert!(report.to_html().contains("sorane-xml-diff"));
}

#[test]
fn ltv_upgrade_request_builds_valid_hash_only_timestamp_req_and_binds_bundle() {
    let xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<Notice>
  <Body>Confidential content that must NEVER leave the client</Body>
  <Signature xmlns="http://www.w3.org/2000/09/xmldsig#">
    <SignatureValue>QUJDREVGRw==</SignatureValue>
    <KeyInfo><X509Data><X509Certificate>MIIBIjAN</X509Certificate></X509Data></KeyInfo>
  </Signature>
</Notice>"#
        .as_bytes();

    let req = build_ltv_upgrade_request(xml).expect("build ltv req");
    assert_eq!(req.document_sha256.len(), 64);
    assert_eq!(req.certificate_sha256s.len(), 1);
    assert_eq!(req.signature_value_sha256s.len(), 1);
    assert!(!req.document_tsq_der_base64.is_empty());

    let serialized = serde_json::to_string(&req).unwrap();
    assert!(!serialized.contains("Confidential content"));

    let bundle = LtvEvidenceBundle {
        version: 1,
        document_sha256: req.document_sha256.clone(),
        assembled_at_unix: 1_798_243_200,
        tsa_id: Some("demo-tsa".into()),
        tsa_responses_base64: vec![],
        crls_base64: vec![],
        ocsp_responses_base64: vec![],
        intermediates_base64: vec![],
    };
    assert!(bundle.verify_document_binding(xml));
    assert!(!bundle.verify_document_binding(b"<Notice><Body>Tampered</Body></Notice>"));

    // Parse and decode valid bundle JSON
    let populated_json = serde_json::json!({
        "version": 1,
        "document_sha256": req.document_sha256,
        "assembled_at_unix": 1_798_243_200,
        "tsa_id": "demo-tsa",
        "tsa_responses_base64": ["MAw="],
        "crls_base64": ["AQID"],
        "ocsp_responses_base64": ["BAUG"],
        "intermediates_base64": ["BwgJ"],
    });
    let parsed = LtvEvidenceBundle::from_json_bytes(&serde_json::to_vec(&populated_json).unwrap())
        .expect("parse valid bundle");
    assert_eq!(
        parsed.decoded_tsa_responses().unwrap(),
        vec![vec![0x30, 0x0c]]
    );
    assert_eq!(parsed.decoded_crls().unwrap(), vec![vec![1, 2, 3]]);
    assert_eq!(
        parsed.decoded_ocsp_responses().unwrap(),
        vec![vec![4, 5, 6]]
    );
    assert_eq!(parsed.decoded_intermediates().unwrap(), vec![vec![7, 8, 9]]);

    // Reject unsupported version and malformed Base64
    let bad_ver = serde_json::json!({
        "version": 2,
        "document_sha256": req.document_sha256,
        "assembled_at_unix": 0,
        "tsa_id": null,
        "tsa_responses_base64": [],
        "crls_base64": [],
        "ocsp_responses_base64": [],
        "intermediates_base64": [],
    });
    assert!(LtvEvidenceBundle::from_json_bytes(&serde_json::to_vec(&bad_ver).unwrap()).is_err());

    let bad_b64 = LtvEvidenceBundle {
        version: 1,
        document_sha256: req.document_sha256,
        assembled_at_unix: 0,
        tsa_id: None,
        tsa_responses_base64: vec![],
        crls_base64: vec!["not!base64".into()],
        ocsp_responses_base64: vec![],
        intermediates_base64: vec![],
    };
    assert!(bad_b64.decoded_crls().is_err());
}

#[cfg(feature = "cli")]
#[test]
fn cli_verify_ltv_bundle_checks_document_binding() {
    use std::process::Command;

    let xml = include_bytes!("signature-fixtures/exclusive-id-fragment.xml");
    let req = build_ltv_upgrade_request(xml).expect("ltv request");
    let tmp = std::env::temp_dir().join(format!("sorane-xml-ltv-test-{}", std::process::id()));
    std::fs::create_dir_all(&tmp).expect("create temp dir");
    let xml_path = tmp.join("signed.xml");
    let other_xml_path = tmp.join("other.xml");
    let bundle_path = tmp.join("bundle.json");
    std::fs::write(&xml_path, xml).expect("write signed.xml");
    std::fs::write(&other_xml_path, b"<Other/>").expect("write other.xml");
    let bundle = LtvEvidenceBundle {
        version: 1,
        document_sha256: req.document_sha256,
        assembled_at_unix: 1_798_243_200,
        tsa_id: Some("demo-tsa".into()),
        tsa_responses_base64: vec![],
        crls_base64: vec![],
        ocsp_responses_base64: vec![],
        intermediates_base64: vec![],
    };
    std::fs::write(&bundle_path, serde_json::to_vec(&bundle).unwrap()).expect("write bundle");

    let bin = env!("CARGO_BIN_EXE_sorane-xml");
    let mismatch = Command::new(bin)
        .args([
            "verify",
            other_xml_path.to_str().unwrap(),
            "--ltv-bundle",
            bundle_path.to_str().unwrap(),
        ])
        .output()
        .expect("run verify mismatch");
    assert!(!mismatch.status.success());
    let stderr = String::from_utf8_lossy(&mismatch.stderr);
    assert!(
        stderr.contains("does not match"),
        "expected SHA-256 mismatch error, got: {stderr}"
    );

    let matched = Command::new(bin)
        .args([
            "verify",
            xml_path.to_str().unwrap(),
            "--ltv-bundle",
            bundle_path.to_str().unwrap(),
        ])
        .output()
        .expect("run verify match");
    assert!(
        matched.status.success(),
        "expected matching bundle verify to succeed, stderr: {}",
        String::from_utf8_lossy(&matched.stderr)
    );

    let _ = std::fs::remove_dir_all(&tmp);
}
