// SPDX-License-Identifier: MIT OR Apache-2.0

#![cfg(feature = "signature-verification")]

use base64::{Engine, engine::general_purpose::STANDARD};
use sha2::{Digest, Sha256};
use sorane_gov_xml::{
    signature::{
        SignatureCheck, SignerTrust,
        pki::{
            CertificatePathStatus, CertificateValidationOptions, CertificateValidator,
            RevocationStatus,
        },
    },
    verify_xml_signatures, verify_xml_signatures_with_trust,
};

const ROOT: &[u8] = include_bytes!("signature-fixtures/pki/root.der");
const UNRELATED_ROOT: &[u8] = include_bytes!("signature-fixtures/pki/unrelated-root.der");
const INTERMEDIATE: &[u8] = include_bytes!("signature-fixtures/pki/intermediate.der");
const LEAF: &[u8] = include_bytes!("signature-fixtures/pki/signer.der");
const TLS_ONLY: &[u8] = include_bytes!("signature-fixtures/pki/tls-only.der");
const ROOT_CRL: &[u8] = include_bytes!("signature-fixtures/pki/root.crl");
const GOOD_CRL: &[u8] = include_bytes!("signature-fixtures/pki/good.crl");
const REVOKED_CRL: &[u8] = include_bytes!("signature-fixtures/pki/revoked.crl");
const GOOD_OCSP: &[u8] = include_bytes!("signature-fixtures/pki/good.ocsp");
const REVOKED_OCSP: &[u8] = include_bytes!("signature-fixtures/pki/revoked.ocsp");
const XML: &str = include_str!("signature-fixtures/pki/signed.xml");
const XADES_BOUND: &[u8] = include_bytes!("signature-fixtures/pki/xades-bound.xml");
const XADES_MISMATCH: &[u8] = include_bytes!("signature-fixtures/pki/xades-mismatch.xml");

fn options() -> CertificateValidationOptions {
    let at = include_str!("signature-fixtures/pki/time.txt")
        .trim()
        .parse()
        .unwrap();
    CertificateValidationOptions::new(at, vec![ROOT.to_vec()])
}

#[test]
fn builds_a_path_with_a_signer_and_untrusted_intermediate() {
    let [report] = verify_xml_signatures_with_trust(
        XML.as_bytes(),
        &CertificateValidator::new(&options()).unwrap(),
    )
    .unwrap()
    .try_into()
    .unwrap();
    assert!(report.integrity_matches(), "{report:?}");
    assert_eq!(
        report.signer_trust,
        SignerTrust::PathValidated,
        "{report:?}"
    );
    let path = report.certificate_path.unwrap();
    assert_eq!(path.status, CertificatePathStatus::Validated);
    assert_eq!(path.revocation, RevocationStatus::NotChecked);
    assert_eq!(
        path.chain
            .iter()
            .map(|entry| entry.sha256.clone())
            .collect::<Vec<_>>(),
        [LEAF, INTERMEDIATE, ROOT].map(|cert| hex::encode(Sha256::digest(cert))),
    );
    let [report] = verify_xml_signatures(XML.as_bytes())
        .unwrap()
        .try_into()
        .unwrap();
    assert_eq!(report.signer_trust, SignerTrust::NotEvaluated);
    assert_eq!(report.certificate_path, None);
}

#[test]
fn requires_an_explicit_anchor_and_a_suitable_certificate_for_the_time() {
    let missing_intermediate = CertificateValidator::new(&options())
        .unwrap()
        .validate_signer(LEAF, &[]);
    assert_eq!(
        missing_intermediate.status,
        CertificatePathStatus::Indeterminate
    );
    assert!(missing_intermediate.chain.is_empty());

    let invalid_eku = CertificateValidator::new(&options())
        .unwrap()
        .validate_signer(TLS_ONLY, &[INTERMEDIATE.to_vec()]);
    assert_eq!(invalid_eku.status, CertificatePathStatus::Rejected);
    assert!(invalid_eku.reason.unwrap().contains("EKU"));

    let mut settings = options();
    settings.trust_anchors = vec![LEAF.to_vec()];
    assert!(CertificateValidator::new(&settings).is_err());

    let mut settings = options();
    settings.trust_anchors = vec![UNRELATED_ROOT.to_vec()];
    let untrusted = CertificateValidator::new(&settings)
        .unwrap()
        .validate_signer(LEAF, &[INTERMEDIATE.to_vec(), ROOT.to_vec()]);
    assert_eq!(untrusted.status, CertificatePathStatus::Indeterminate);
    assert!(untrusted.chain.is_empty());

    let mut settings = options();
    settings.verification_time_unix_seconds += 400 * 24 * 60 * 60;
    let expired = CertificateValidator::new(&settings)
        .unwrap()
        .validate_signer(LEAF, &[INTERMEDIATE.to_vec()]);
    assert_eq!(
        expired.status,
        CertificatePathStatus::Rejected,
        "{expired:?}"
    );

    let mut settings = options();
    settings.verification_time_unix_seconds = 0;
    assert!(CertificateValidator::new(&settings).is_err());
}

#[test]
fn leaves_revocation_unknown_without_current_evidence_for_the_entire_path() {
    let mut settings = options();
    settings.require_revocation = true;
    let path = CertificateValidator::new(&settings)
        .unwrap()
        .validate_signer(LEAF, &[INTERMEDIATE.to_vec()]);
    assert_eq!(path.status, CertificatePathStatus::Validated);
    assert_eq!(path.revocation, RevocationStatus::Unknown);
    assert!(!path.meets_trust_requirements());

    settings.crls = vec![GOOD_CRL.to_vec()];
    let path = CertificateValidator::new(&settings)
        .unwrap()
        .validate_signer(LEAF, &[INTERMEDIATE.to_vec()]);
    assert_eq!(path.revocation, RevocationStatus::Unknown);

    settings.crls.push(ROOT_CRL.to_vec());
    settings.verification_time_unix_seconds += 8 * 24 * 60 * 60;
    let path = CertificateValidator::new(&settings)
        .unwrap()
        .validate_signer(LEAF, &[INTERMEDIATE.to_vec()]);
    assert_eq!(path.revocation, RevocationStatus::Unknown);
}

#[test]
fn validates_crls_and_ocsp_responses_and_preserves_a_revoked_result() {
    for (crls, ocsp, expected) in [
        (vec![ROOT_CRL, GOOD_CRL], vec![], RevocationStatus::Good),
        (
            vec![ROOT_CRL, REVOKED_CRL],
            vec![],
            RevocationStatus::Revoked,
        ),
        (vec![ROOT_CRL], vec![GOOD_OCSP], RevocationStatus::Good),
        (
            vec![ROOT_CRL],
            vec![GOOD_OCSP, GOOD_OCSP],
            RevocationStatus::Good,
        ),
        (
            vec![ROOT_CRL],
            vec![REVOKED_OCSP],
            RevocationStatus::Revoked,
        ),
        (
            vec![ROOT_CRL, REVOKED_CRL],
            vec![GOOD_OCSP],
            RevocationStatus::Revoked,
        ),
        (
            vec![ROOT_CRL],
            vec![GOOD_OCSP, REVOKED_OCSP],
            RevocationStatus::Unknown,
        ),
    ] {
        let mut settings = options();
        settings.crls = crls.into_iter().map(<[u8]>::to_vec).collect();
        settings.ocsp_responses = ocsp.into_iter().map(<[u8]>::to_vec).collect();
        let report = CertificateValidator::new(&settings)
            .unwrap()
            .validate_signer(LEAF, &[INTERMEDIATE.to_vec()]);
        assert_eq!(report.status, CertificatePathStatus::Validated);
        assert_eq!(report.revocation, expected, "{report:?}");
    }
}

#[test]
fn keeps_content_integrity_and_ambiguous_signer_identity_separate() {
    let validator = CertificateValidator::new(&options()).unwrap();
    let changed = XML.replace("</Title>", "updated</Title>");
    let reports = verify_xml_signatures_with_trust(changed.as_bytes(), &validator).unwrap();
    assert_eq!(reports[0].signer_trust, SignerTrust::PathValidated);
    assert_eq!(reports[0].references[0].digest, SignatureCheck::Mismatch);
    assert!(!reports[0].integrity_matches());

    let additional = format!(
        "<X509Certificate>{}</X509Certificate></X509Data>",
        STANDARD.encode(TLS_ONLY)
    );
    let ambiguous = XML.replace("</X509Data>", &additional);
    let report = &verify_xml_signatures_with_trust(ambiguous.as_bytes(), &validator).unwrap()[0];
    assert!(report.integrity_matches());
    assert!(report.matching_certificate_sha256.is_none());
    assert_eq!(report.signer_trust, SignerTrust::Indeterminate);
}

#[test]
fn binds_the_signer_certificate_from_verified_xades_properties() {
    let validator = CertificateValidator::new(&options()).unwrap();
    let reports = verify_xml_signatures_with_trust(XADES_BOUND, &validator).unwrap();
    let report = &reports[0];
    assert!(report.integrity_matches(), "{report:?}");
    assert_eq!(report.xades_signer_certificate, Some(SignatureCheck::Match));
    assert_eq!(report.signer_trust, SignerTrust::PathValidated);
    assert_eq!(
        report.matching_certificate_sha256,
        Some(hex::encode(Sha256::digest(LEAF)))
    );

    let reports = verify_xml_signatures_with_trust(XADES_MISMATCH, &validator).unwrap();
    let report = &reports[0];
    assert!(report.integrity_matches(), "{report:?}");
    assert_eq!(
        report.xades_signer_certificate,
        Some(SignatureCheck::Mismatch)
    );
    assert_eq!(report.signer_trust, SignerTrust::Rejected);
}
