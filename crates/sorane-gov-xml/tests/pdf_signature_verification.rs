// SPDX-License-Identifier: MIT OR Apache-2.0

#![cfg(feature = "pdf-signature-verification")]

use sorane_gov_xml::signature::{
    SignatureCheck, SignatureValidation, SignerTrust,
    pdf::{PdfCoverage, verify_pdf_signatures},
    pki::{
        CertificateValidationOptions, CertificateValidator, RevocationStatus, TimestampValidator,
    },
};

const PDF: &[u8] = include_bytes!("signature-fixtures/timestamp/signed.pdf");
const INCREMENT: &[u8] = include_bytes!("signature-fixtures/timestamp/signed-pdf-increment.bin");
const ROOT: &[u8] = include_bytes!("signature-fixtures/timestamp/root.der");
const CRL: &[u8] = include_bytes!("signature-fixtures/timestamp/root.crl");

fn trust() -> CertificateValidationOptions {
    let time = include_str!("signature-fixtures/timestamp/timestamp-time.txt")
        .trim()
        .parse()
        .unwrap();
    let mut trust = CertificateValidationOptions::new(time, vec![ROOT.to_vec()]);
    trust.crls.push(CRL.to_vec());
    trust
}

#[test]
fn checks_pades_cms_and_signer_using_its_signature_timestamp() {
    let trust = trust();
    let signer = CertificateValidator::new(&trust).unwrap();
    let tsa = TimestampValidator::new(&trust).unwrap();
    let reports = verify_pdf_signatures(
        PDF,
        SignatureValidation {
            signer: Some(&signer),
            tsa: Some(&tsa),
        },
    )
    .unwrap();
    let [report] = reports.as_slice() else {
        panic!("expected one PDF signature");
    };
    assert_eq!(report.coverage, PdfCoverage::CurrentRevision);
    assert_eq!(report.signed_revision_end, Some(PDF.len()));
    assert_eq!(report.check, SignatureCheck::Match);
    assert_eq!(report.signer_trust, SignerTrust::PathValidated);
    let (_, latest) = report
        .timestamp
        .as_ref()
        .unwrap()
        .trusted_interval()
        .unwrap();
    let path = report.certificate_path.as_ref().unwrap();
    assert_eq!(path.verification_time_unix_seconds, latest);
    assert_eq!(path.revocation, RevocationStatus::Good);
}

#[test]
fn distinguishes_the_original_signature_from_a_later_document_timestamp() {
    let updated = [PDF, INCREMENT].concat();
    let tsa = TimestampValidator::new(&trust()).unwrap();
    let reports = verify_pdf_signatures(
        &updated,
        SignatureValidation {
            signer: None,
            tsa: Some(&tsa),
        },
    )
    .unwrap();
    let [earlier, latest] = reports.as_slice() else {
        panic!("expected two PDF signatures");
    };
    assert_eq!(earlier.check, SignatureCheck::Match);
    assert_eq!(earlier.coverage, PdfCoverage::EarlierRevision);
    assert_eq!(earlier.signed_revision_end, Some(PDF.len()));
    assert!(!earlier.document_timestamp);
    assert_eq!(latest.check, SignatureCheck::Match);
    assert_eq!(latest.coverage, PdfCoverage::CurrentRevision);
    assert_eq!(latest.signed_revision_end, Some(updated.len()));
    assert!(latest.document_timestamp);
    assert!(
        latest
            .timestamp
            .as_ref()
            .unwrap()
            .trusted_interval()
            .is_some()
    );
}

#[test]
fn reports_changes_to_signed_bytes_and_incorrect_contents_ranges() {
    let mut changed = PDF.to_vec();
    let text = b"Example";
    let position = changed
        .windows(text.len())
        .position(|part| part == text)
        .unwrap();
    changed[position..position + text.len()].copy_from_slice(b"Changed");
    let reports = verify_pdf_signatures(&changed, SignatureValidation::default()).unwrap();
    assert_eq!(reports[0].coverage, PdfCoverage::CurrentRevision);
    assert_eq!(reports[0].check, SignatureCheck::Mismatch);

    let mut changed = PDF.to_vec();
    let keyword = b"/ByteRange [";
    let position = changed
        .windows(keyword.len())
        .position(|part| part == keyword)
        .unwrap()
        + keyword.len()
        + 11;
    changed[position] = b'1';
    let reports = verify_pdf_signatures(&changed, SignatureValidation::default()).unwrap();
    assert_eq!(reports[0].coverage, PdfCoverage::Unverified);
    assert!(matches!(reports[0].check, SignatureCheck::Unavailable(_)));
}

#[cfg(feature = "cli")]
#[test]
fn cli_checks_pdf_via_the_verify_command() {
    let signed = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/signature-fixtures/timestamp/signed.pdf");
    let output = std::process::Command::new(env!("CARGO_BIN_EXE_sorane-gov-xml"))
        .arg("verify")
        .arg(signed)
        .output()
        .unwrap();
    assert!(output.status.success(), "{output:?}");
    let result: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(result[0]["coverage"], "current_revision");
}
