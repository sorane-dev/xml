// SPDX-License-Identifier: MIT OR Apache-2.0

#![cfg(feature = "signature-verification")]

use sorane_gov_xml::{
    GovXmlError,
    signature::{SignatureCheck, SignerTrust, xml::XmlReferenceTarget},
    verify_xml_signatures,
};

const ENVELOPED: &str = include_str!("signature-fixtures/inclusive-enveloped.xml");
const FRAGMENT: &str = include_str!("signature-fixtures/exclusive-id-fragment.xml");

#[test]
fn verifies_enveloped_signature_and_reports_payload_changes_separately() {
    let reports = verify_xml_signatures(ENVELOPED.as_bytes()).unwrap();
    let [report] = reports.as_slice() else {
        panic!("expected one signature");
    };
    assert!(report.integrity_matches(), "{report:?}");
    assert_eq!(report.signer_trust, SignerTrust::NotEvaluated);
    assert_eq!(
        report.matching_certificate_sha256.as_ref().unwrap().len(),
        64
    );
    assert_eq!(
        report.references[0].target,
        Some(XmlReferenceTarget::Document)
    );
    assert!(report.references[0].excludes_containing_signature);

    let end = ENVELOPED.find("</Title>").unwrap();
    let mut changed = ENVELOPED.to_owned();
    changed.insert_str(end, "changed");
    let reports = verify_xml_signatures(changed.as_bytes()).unwrap();
    assert_eq!(reports[0].signature_value, SignatureCheck::Match);
    assert_eq!(reports[0].references[0].digest, SignatureCheck::Mismatch);
    assert!(!reports[0].integrity_matches());
}

#[test]
fn resolves_a_percent_encoded_japanese_id_and_reports_partial_coverage() {
    let xml = FRAGMENT.replace("対象外", "署名されていない項目");
    let reports = verify_xml_signatures(xml.as_bytes()).unwrap();
    let report = &reports[0];
    assert!(report.integrity_matches(), "{report:?}");
    let reference = &report.references[0];
    assert_eq!(
        reference.target,
        Some(XmlReferenceTarget::Element {
            id: "構成情報".into(),
            local_name: "構成情報".into(),
            namespace: Some("urn:example:notice".into()),
        }),
    );
    assert!(!reference.excludes_containing_signature);
}

#[test]
fn reports_each_signature_independently_in_document_order() {
    let xml = FRAGMENT.replace("</Notice>", "<ds:Signature Id=\"second\"/></Notice>");
    let reports = verify_xml_signatures(xml.as_bytes()).unwrap();
    assert_eq!(reports.len(), 2);
    assert_eq!(reports[0].id.as_deref(), Some("signature"));
    assert!(reports[0].integrity_matches());
    assert_eq!(reports[1].id.as_deref(), Some("second"));
    assert!(matches!(
        reports[1].signature_value,
        SignatureCheck::Unavailable(_)
    ));
}

#[test]
fn verifies_the_same_xml_in_utf16_and_shift_jis() {
    let xml = FRAGMENT.replace("encoding='UTF-8'", "encoding='UTF-16'");
    let bytes: Vec<_> = [0xff, 0xfe]
        .into_iter()
        .chain(xml.encode_utf16().flat_map(u16::to_le_bytes))
        .collect();
    assert!(verify_xml_signatures(&bytes).unwrap()[0].integrity_matches());

    let xml = FRAGMENT.replace("encoding='UTF-8'", "encoding='Shift_JIS'");
    let (bytes, _, had_errors) = encoding_rs::SHIFT_JIS.encode(&xml);
    assert!(!had_errors);
    assert!(verify_xml_signatures(&bytes).unwrap()[0].integrity_matches());
}

#[test]
fn reports_input_outside_the_supported_verification_profile() {
    let xml = FRAGMENT.replace("#%E6%A7%8B%E6%88%90%E6%83%85%E5%A0%B1", "attachment.xml");
    let reports = verify_xml_signatures(xml.as_bytes()).unwrap();
    assert!(matches!(
        reports[0].references[0].digest,
        SignatureCheck::Unsupported(_)
    ));
    assert!(!reports[0].integrity_matches());

    let xml = ENVELOPED.replace("enveloped-signature", "unsupported-transform");
    let reports = verify_xml_signatures(xml.as_bytes()).unwrap();
    assert!(matches!(
        reports[0].references[0].digest,
        SignatureCheck::Unsupported(_)
    ));

    assert!(
        verify_xml_signatures(b"<Notice><Signature/></Notice>")
            .unwrap()
            .is_empty()
    );
    assert!(matches!(
        verify_xml_signatures(b"<!DOCTYPE Notice SYSTEM 'notice.dtd'><Notice/>"),
        Err(GovXmlError::XmlParse(_))
    ));
    assert!(matches!(
        verify_xml_signatures(b"<?xml version='1.0' encoding='Shift_JIS'?><Notice>\x81</Notice>"),
        Err(GovXmlError::Encoding(_))
    ));
}
