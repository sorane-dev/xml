// SPDX-License-Identifier: MIT OR Apache-2.0

#![cfg(feature = "signature-verification")]

use sorane_gov_xml::signature::{
    SignatureCheck, SignatureValidation, SignerTrust,
    pki::{
        CertificateValidationOptions, CertificateValidator, RevocationStatus, TimestampValidator,
    },
    xml::verify_xml_signatures_with_policy,
};

const XML: &[u8] = include_bytes!("signature-fixtures/timestamp/signed.xml");
const WRONG: &[u8] = include_bytes!("signature-fixtures/timestamp/wrong-imprint.xml");
const ROOT: &[u8] = include_bytes!("signature-fixtures/timestamp/root.der");
const CRL: &[u8] = include_bytes!("signature-fixtures/timestamp/root.crl");

fn options() -> CertificateValidationOptions {
    let now = include_str!("signature-fixtures/timestamp/timestamp-time.txt")
        .trim()
        .parse()
        .unwrap();
    CertificateValidationOptions::new(now, vec![ROOT.to_vec()])
}

#[test]
fn uses_trusted_timestamp_and_revocation_for_expired_document_signer() {
    let mut trust = options();
    trust.crls.push(CRL.to_vec());
    let signer = CertificateValidator::new(&trust).unwrap();
    let tsa = TimestampValidator::new(&trust).unwrap();
    let reports = verify_xml_signatures_with_policy(
        XML,
        SignatureValidation {
            signer: Some(&signer),
            tsa: Some(&tsa),
        },
    )
    .unwrap();
    let report = &reports[0];
    assert!(report.integrity_matches());
    assert_eq!(report.signer_trust, SignerTrust::PathValidated);
    let (earliest, latest) = report.timestamps[0].trusted_interval().unwrap();
    assert!(earliest < latest && latest < trust.verification_time_unix_seconds);
    let path = report.historical_certificate_path.as_ref().unwrap();
    assert_eq!(path.verification_time_unix_seconds, latest);
    assert_eq!(path.revocation, RevocationStatus::Good);
    assert_eq!(report.certificate_path.as_ref(), Some(path));
}

#[test]
fn a_matching_imprint_requires_trusted_revocation_evidence_to_supply_time() {
    let trust = options();
    let signer = CertificateValidator::new(&trust).unwrap();
    let tsa = TimestampValidator::new(&trust).unwrap();
    let reports = verify_xml_signatures_with_policy(
        XML,
        SignatureValidation {
            signer: Some(&signer),
            tsa: Some(&tsa),
        },
    )
    .unwrap();
    let report = &reports[0];
    assert!(report.integrity_matches());
    assert_eq!(report.timestamps[0].check, SignatureCheck::Match);
    assert_eq!(report.timestamps[0].trusted_interval(), None);
    assert!(report.historical_certificate_path.is_none());
    assert_eq!(
        report
            .certificate_path
            .as_ref()
            .unwrap()
            .verification_time_unix_seconds,
        trust.verification_time_unix_seconds
    );
    assert_eq!(report.signer_trust, SignerTrust::Rejected);
}

#[test]
fn independently_reports_a_tsa_signed_imprint_for_different_bytes() {
    let reports = verify_xml_signatures_with_policy(WRONG, SignatureValidation::default()).unwrap();
    assert!(reports[0].integrity_matches());
    assert_eq!(reports[0].timestamps[0].check, SignatureCheck::Mismatch);
    assert_eq!(reports[0].timestamps[0].trusted_interval(), None);
}
