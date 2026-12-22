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
