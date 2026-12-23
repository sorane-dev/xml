// SPDX-License-Identifier: MIT OR Apache-2.0

#![cfg(all(feature = "signature-verification", feature = "zip"))]

mod common;

use common::build_zip;
use sorane_gov_xml::signature::{SignatureCheck, egov::verify_egov_zip};

const CONFIGURATION: &[u8] = include_bytes!("signature-fixtures/egov-configuration.xml");
const APPLICATION: &[u8] = b"<Application>Example</Application>\r\n";
const ATTACHMENT: &[u8] = b"Attachment\r\n";

#[test]
fn verifies_configuration_and_detached_files_by_exact_name_and_bytes() {
    let archive = build_zip(&[
        (b"filing/kousei20261223120500000.xml", true, CONFIGURATION),
        (b"filing/application.xml", true, APPLICATION),
        ("filing/添付.txt".as_bytes(), true, ATTACHMENT),
        (b"filing/form.xsl", true, b"unsigned"),
    ]);
    let report = verify_egov_zip(&archive, None).unwrap();
    assert!(report.integrity_matches(), "{report:?}");
    assert_eq!(
        report.covered_entries,
        ["filing/application.xml", "filing/添付.txt"]
    );
    assert_eq!(
        report.uncovered_entries,
        ["filing/form.xsl", "filing/kousei20261223120500000.xml"]
    );
}

#[test]
fn reports_missing_and_modified_files_without_crediting_coverage() {
    let archive = build_zip(&[
        (b"filing/kousei.xml", true, CONFIGURATION),
        (b"filing/application.xml", true, b"modified"),
        ("添付.txt".as_bytes(), true, ATTACHMENT),
    ]);
    let report = verify_egov_zip(&archive, None).unwrap();
    let sig = &report.sources[0].signatures[0];
    assert_eq!(sig.signature_value, SignatureCheck::Match);
    assert_eq!(sig.references[0].digest, SignatureCheck::Match);
    assert_eq!(sig.references[1].digest, SignatureCheck::Mismatch);
    assert!(matches!(
        sig.references[2].digest,
        SignatureCheck::Unavailable(_)
    ));
    assert!(report.covered_entries.is_empty());
    assert!(!report.integrity_matches());
}

#[test]
fn rejects_ambiguous_entry_names() {
    let archive = build_zip(&[
        (b"kousei.xml", true, CONFIGURATION),
        (b"./kousei.xml", true, CONFIGURATION),
    ]);
    assert!(verify_egov_zip(&archive, None).is_err());
}

#[cfg(feature = "cli")]
#[test]
fn cli_verifies_zip_and_returns_failure_for_missing_attachment() {
    for (attach, success) in [(Some(ATTACHMENT), true), (None, false)] {
        let mut entries = vec![
            (b"kousei.xml".as_slice(), true, CONFIGURATION),
            (b"application.xml".as_slice(), true, APPLICATION),
        ];
        if let Some(bytes) = attach {
            entries.push(("添付.txt".as_bytes(), true, bytes));
        }
        use std::io::Write;
        let path = std::env::temp_dir().join(format!(
            "sorane-egov-verify-{}-{}.zip",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let mut file = std::fs::File::create_new(&path).unwrap();
        file.write_all(&build_zip(&entries)).unwrap();
        drop(file);
        let output = std::process::Command::new(env!("CARGO_BIN_EXE_sorane-gov-xml"))
            .arg("verify")
            .arg(&path)
            .output();
        std::fs::remove_file(&path).unwrap();
        let output = output.unwrap();
        assert_eq!(output.status.success(), success, "{output:?}");
        let result: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
        assert!(result["covered_entries"].is_array());
    }
}

const ISSUED: &str = include_str!("signature-fixtures/egov-issued-cover.xml");
const ISSUED_ATTACHMENT: &[u8] = b"Example issued attachment\r\n";

#[test]
fn verifies_issued_cover_and_attachment_in_a_bulk_download() {
    let issued = build_zip(&[
        (b"documents/notice.xml", true, ISSUED.as_bytes()),
        ("documents/添付.txt".as_bytes(), true, ISSUED_ATTACHMENT),
    ]);
    let archive = build_zip(&[(b"bulk/notice.ZiP", true, &issued)]);
    let report = verify_egov_zip(&archive, None).unwrap();
    assert!(report.integrity_matches(), "{report:?}");
    let [source] = report.sources.as_slice() else {
        panic!("expected the issued cover XML");
    };
    assert!(source.issued_document);
    assert_eq!(source.name, "bulk/notice/documents/notice.xml");
    assert!(source.signatures[0].covers_issued_body);
    assert_eq!(report.covered_entries, ["bulk/notice/documents/添付.txt"]);
}

#[test]
fn separates_a_matching_cover_signature_from_a_mismatched_attachment() {
    let archive = build_zip(&[
        (b"notice.xml", true, ISSUED.as_bytes()),
        ("添付.txt".as_bytes(), true, b"different attachment"),
    ]);
    let report = verify_egov_zip(&archive, None).unwrap();
    let signature = &report.sources[0].signatures[0];
    assert_eq!(signature.signature_value, SignatureCheck::Match);
    assert!(signature.covers_issued_body);
    assert_eq!(signature.references[1].digest, SignatureCheck::Mismatch);
    assert!(!report.integrity_matches());
    assert!(report.covered_entries.is_empty());
}

#[test]
fn a_repeated_id_cannot_resolve_a_reference_to_an_issued_cover_fragment() {
    let xml = ISSUED.replacen("registry.example", "official-body", 1);
    let archive = build_zip(&[
        (b"notice.xml", true, xml.as_bytes()),
        ("添付.txt".as_bytes(), true, ISSUED_ATTACHMENT),
    ]);
    let report = verify_egov_zip(&archive, None).unwrap();
    let signature = &report.sources[0].signatures[0];
    assert_eq!(signature.signature_value, SignatureCheck::Match);
    assert!(!signature.covers_issued_body);
    assert!(matches!(
        signature.references[0].digest,
        SignatureCheck::Unavailable(_)
    ));
    assert!(!report.integrity_matches());
}

#[test]
fn a_nested_archive_cannot_resolve_a_reference_from_the_outer_archive() {
    let issued = build_zip(&[(b"notice.xml", true, ISSUED.as_bytes())]);
    let archive = build_zip(&[
        (b"bulk.zip", true, &issued),
        ("添付.txt".as_bytes(), true, ISSUED_ATTACHMENT),
    ]);
    let report = verify_egov_zip(&archive, None).unwrap();
    assert!(matches!(
        report.sources[0].signatures[0].references[1].digest,
        SignatureCheck::Unavailable(_)
    ));
    assert!(!report.integrity_matches());
}
