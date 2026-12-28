// SPDX-License-Identifier: MIT OR Apache-2.0

//! End-to-end PAdES-B-B, multi-signature, PAdES-B-LT (`/DSS`), and PAdES-B-LTA (`DocTimeStamp`)
//! signing & verification round-trip tests for `sorane-pdf`.

#![cfg(feature = "pades")]

use lopdf::{Dictionary, Document, Object, Stream, content::Content, content::Operation};
use p256::ecdsa::{DerSignature, SigningKey, signature::Signer};
use sorane_pdf::{
    PadesSignOptions, PdfCoverage, PdfDocTimestampOptions, PdfDssData, PdfRevisionPostUpdate,
    append_pdf_dss, audit_pdf_security, inspect_pdf, prepare_pades_signature,
    prepare_pdf_doc_timestamp, render_pdf_page_svg, sign_pdf_pades, verify_pdf_signatures,
};
use sorane_trust::{
    CmsSignOptions, CmsSigner, DigestAlgorithm, SignatureAlgorithm, SignatureCheck,
    SignatureValidation, SignerTrust, TrustError,
    pki::{CertificateValidationOptions, CertificateValidator, TimestampValidator},
};

struct EcdsaP256Signer {
    key: SigningKey,
    cert_der: Vec<u8>,
    chain: Vec<Vec<u8>>,
}

impl CmsSigner for EcdsaP256Signer {
    fn certificate_der(&self) -> &[u8] {
        &self.cert_der
    }

    fn certificate_chain_der(&self) -> &[Vec<u8>] {
        &self.chain
    }

    fn digest_algorithm(&self) -> DigestAlgorithm {
        DigestAlgorithm::Sha256
    }

    fn signature_algorithm(&self) -> SignatureAlgorithm {
        SignatureAlgorithm::EcdsaSha256
    }

    fn sign_signed_attrs(&self, signed_attrs_der: &[u8]) -> Result<Vec<u8>, TrustError> {
        let sig: DerSignature = self.key.sign(signed_attrs_der);
        Ok(sig.as_bytes().to_vec())
    }
}

fn build_clean_pdf() -> Vec<u8> {
    let mut doc = Document::with_version("1.7");
    let pages_id = doc.new_object_id();
    let font_id = doc.add_object(Dictionary::from_iter([
        ("Type", Object::Name(b"Font".to_vec())),
        ("Subtype", Object::Name(b"Type1".to_vec())),
        ("BaseFont", Object::Name(b"Helvetica".to_vec())),
    ]));
    let resources_id = doc.add_object(Dictionary::from_iter([(
        "Font",
        Object::Dictionary(Dictionary::from_iter([("F1", Object::Reference(font_id))])),
    )]));
    let content = Content {
        operations: vec![
            Operation::new("BT", vec![]),
            Operation::new("Tf", vec![Object::Name(b"F1".to_vec()), 14.into()]),
            Operation::new("Td", vec![72.into(), 720.into()]),
            Operation::new(
                "Tj",
                vec![Object::string_literal("Sorane PAdES Signing Test")],
            ),
            Operation::new("ET", vec![]),
        ],
    };
    let content_id = doc.add_object(Stream::new(Dictionary::new(), content.encode().unwrap()));
    let page_id = doc.add_object(Dictionary::from_iter([
        ("Type", Object::Name(b"Page".to_vec())),
        ("Parent", Object::Reference(pages_id)),
        ("Resources", Object::Reference(resources_id)),
        (
            "MediaBox",
            Object::Array(vec![0.into(), 0.into(), 595.into(), 842.into()]),
        ),
        ("Contents", Object::Reference(content_id)),
    ]));
    doc.objects.insert(
        pages_id,
        Object::Dictionary(Dictionary::from_iter([
            ("Type", Object::Name(b"Pages".to_vec())),
            ("Kids", Object::Array(vec![Object::Reference(page_id)])),
            ("Count", Object::Integer(1)),
        ])),
    );
    let catalog_id = doc.add_object(Dictionary::from_iter([
        ("Type", Object::Name(b"Catalog".to_vec())),
        ("Pages", Object::Reference(pages_id)),
    ]));
    let info_id = doc.add_object(Dictionary::from_iter([(
        "Title",
        Object::string_literal("Sorane PAdES Test Document"),
    )]));
    doc.trailer.set("Root", Object::Reference(catalog_id));
    doc.trailer.set("Info", Object::Reference(info_id));

    let mut out = Vec::new();
    doc.save_to(&mut out).expect("save PDF");
    out
}

// Minimal DER helpers for generating real X.509 v3 P-256 test certificates, CRL, and RFC 3161 TST.
fn der_tlv(tag: u8, body: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(4 + body.len());
    out.push(tag);
    let len = body.len();
    if len < 0x80 {
        out.push(len as u8);
    } else if len <= 0xFF {
        out.push(0x81);
        out.push(len as u8);
    } else {
        out.push(0x82);
        out.extend_from_slice(&(len as u16).to_be_bytes());
    }
    out.extend_from_slice(body);
    out
}

fn der_seq(items: &[Vec<u8>]) -> Vec<u8> {
    let mut body = Vec::new();
    for item in items {
        body.extend_from_slice(item);
    }
    der_tlv(0x30, &body)
}

fn der_set(items: &[Vec<u8>]) -> Vec<u8> {
    let mut sorted: Vec<&[u8]> = items.iter().map(Vec::as_slice).collect();
    sorted.sort_unstable();
    let mut body = Vec::new();
    for item in sorted {
        body.extend_from_slice(item);
    }
    der_tlv(0x31, &body)
}

fn der_oid(content: &[u8]) -> Vec<u8> {
    der_tlv(0x06, content)
}

fn der_bit_string(bytes: &[u8]) -> Vec<u8> {
    let mut body = Vec::with_capacity(1 + bytes.len());
    body.push(0);
    body.extend_from_slice(bytes);
    der_tlv(0x03, &body)
}

fn der_name(cn: &str) -> Vec<u8> {
    let rdn = der_set(&[der_seq(&[
        der_oid(&[0x55, 0x04, 0x03]),
        der_tlv(0x0C, cn.as_bytes()),
    ])]);
    der_seq(&[rdn])
}

fn issue_p256_cert(
    serial: u8,
    issuer_cn: &str,
    subject_cn: &str,
    subject_key: &SigningKey,
    issuer_key: &SigningKey,
    is_ca: bool,
    eku: Option<(&[u8], bool)>,
) -> Vec<u8> {
    let sig_alg = der_seq(&[der_oid(&[0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x04, 0x03, 0x02])]);
    let ec_alg = der_seq(&[
        der_oid(&[0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x02, 0x01]),
        der_oid(&[0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07]),
    ]);
    let pub_point = subject_key.verifying_key().to_sec1_point(false);
    let spki = der_seq(&[ec_alg, der_bit_string(pub_point.as_bytes())]);

    let bc_val = if is_ca {
        der_seq(&[der_tlv(0x01, &[0xFF])])
    } else {
        der_seq(&[])
    };
    let ext_bc = der_seq(&[
        der_oid(&[0x55, 0x1D, 0x13]),
        der_tlv(0x01, &[0xFF]),
        der_tlv(0x04, &bc_val),
    ]);
    let ku_bits = if is_ca {
        vec![0x01, 0x06]
    } else {
        vec![0x06, 0xC0]
    };
    let ext_ku = der_seq(&[
        der_oid(&[0x55, 0x1D, 0x0F]),
        der_tlv(0x01, &[0xFF]),
        der_tlv(0x04, &der_tlv(0x03, &ku_bits)),
    ]);

    let mut exts = vec![ext_bc, ext_ku];
    if let Some((eku_oid, critical)) = eku {
        let mut items = vec![der_oid(&[0x55, 0x1D, 0x25])];
        if critical {
            items.push(der_tlv(0x01, &[0xFF]));
        }
        items.push(der_tlv(0x04, &der_seq(&[der_oid(eku_oid)])));
        exts.push(der_seq(&items));
    }

    let tbs = der_seq(&[
        der_tlv(0xA0, &der_tlv(0x02, &[2])),
        der_tlv(0x02, &[serial]),
        sig_alg.clone(),
        der_name(issuer_cn),
        der_seq(&[
            der_tlv(0x17, b"250101000000Z"),
            der_tlv(0x17, b"301231235959Z"),
        ]),
        der_name(subject_cn),
        spki,
        der_tlv(0xA3, &der_seq(&exts)),
    ]);
    let sig: DerSignature = issuer_key.sign(&tbs);
    der_seq(&[tbs, sig_alg, der_bit_string(sig.as_bytes())])
}

fn issue_empty_crl(issuer_cn: &str, issuer_key: &SigningKey) -> Vec<u8> {
    let sig_alg = der_seq(&[der_oid(&[0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x04, 0x03, 0x02])]);
    let ext_num = der_seq(&[
        der_oid(&[0x55, 0x1D, 0x14]),
        der_tlv(0x04, &der_tlv(0x02, &[1])),
    ]);
    let tbs = der_seq(&[
        der_tlv(0x02, &[1]), // v2
        sig_alg.clone(),
        der_name(issuer_cn),
        der_tlv(0x17, b"260101000000Z"),
        der_tlv(0x17, b"270101000000Z"),
        der_tlv(0xA0, &der_seq(&[ext_num])),
    ]);
    let sig: DerSignature = issuer_key.sign(&tbs);
    der_seq(&[tbs, sig_alg, der_bit_string(sig.as_bytes())])
}

fn issue_rfc3161_timestamp_token(
    stamped_parts: &[&[u8]],
    tsa_key: &SigningKey,
    tsa_cert_der: &[u8],
    tsa_issuer_cn: &str,
    tsa_serial: u8,
) -> Vec<u8> {
    let hash = DigestAlgorithm::Sha256.digest_slices(stamped_parts);
    let sha256_alg = der_seq(&[
        der_oid(&[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01]),
        vec![0x05, 0x00],
    ]);
    let message_imprint = der_seq(&[sha256_alg.clone(), der_tlv(0x04, &hash)]);
    // TSTInfo ::= SEQUENCE { version(1), policy, messageImprint, serialNumber, genTime }
    let tst_info = der_seq(&[
        der_tlv(0x02, &[1]),
        der_oid(&[
            0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x09, 0x10, 0x02, 0x01,
        ]),
        message_imprint,
        der_tlv(0x02, &[0x42]),
        der_tlv(0x18, b"20260601120000Z"),
    ]);

    let tst_info_oid = &[
        0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x09, 0x10, 0x01, 0x04,
    ];
    let tst_digest = DigestAlgorithm::Sha256.digest(&tst_info);
    let cert_hash = DigestAlgorithm::Sha256.digest(tsa_cert_der);
    let ess_cert_v2 = der_seq(&[der_tlv(0x04, &cert_hash)]);
    let signing_cert_v2 = der_seq(&[der_seq(&[ess_cert_v2])]);

    let signed_attrs_set = der_set(&[
        der_seq(&[
            der_oid(&[0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x09, 0x03]),
            der_set(&[der_oid(tst_info_oid)]),
        ]),
        der_seq(&[
            der_oid(&[0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x09, 0x04]),
            der_set(&[der_tlv(0x04, &tst_digest)]),
        ]),
        der_seq(&[
            der_oid(&[
                0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x09, 0x10, 0x02, 0x2F,
            ]),
            der_set(&[signing_cert_v2]),
        ]),
    ]);
    let sig: DerSignature = tsa_key.sign(&signed_attrs_set);
    let mut signed_attrs_implicit = signed_attrs_set;
    signed_attrs_implicit[0] = 0xA0;

    let ecdsa_sha256_alg = der_seq(&[der_oid(&[0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x04, 0x03, 0x02])]);
    let sid = der_seq(&[der_name(tsa_issuer_cn), der_tlv(0x02, &[tsa_serial])]);
    let signer_info = der_seq(&[
        der_tlv(0x02, &[1]),
        sid,
        sha256_alg.clone(),
        signed_attrs_implicit,
        ecdsa_sha256_alg,
        der_tlv(0x04, sig.as_bytes()),
    ]);
    let encap = der_seq(&[
        der_oid(tst_info_oid),
        der_tlv(0xA0, &der_tlv(0x04, &tst_info)),
    ]);
    let signed_data = der_seq(&[
        der_tlv(0x02, &[3]),
        der_set(&[sha256_alg]),
        encap,
        der_tlv(0xA0, tsa_cert_der),
        der_set(&[signer_info]),
    ]);
    der_seq(&[
        der_oid(&[0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x07, 0x02]),
        der_tlv(0xA0, &signed_data),
    ])
}

#[test]
fn pades_full_lifecycle_bb_lt_lta_and_tamper_detection() {
    let base_pdf = build_clean_pdf();

    let ca_key = SigningKey::from_bytes(&[0x41u8; 32].into()).expect("ca key");
    let leaf_key = SigningKey::from_bytes(&[0x42u8; 32].into()).expect("leaf key");
    let tsa_key = SigningKey::from_bytes(&[0x43u8; 32].into()).expect("tsa key");

    let ca_cert = issue_p256_cert(
        1,
        "Sorane Test CA",
        "Sorane Test CA",
        &ca_key,
        &ca_key,
        true,
        None,
    );
    let leaf_cert = issue_p256_cert(
        2,
        "Sorane Test CA",
        "Sorane Official Signer",
        &leaf_key,
        &ca_key,
        false,
        Some((&[0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x24], false)), // Document Signing
    );
    let tsa_cert = issue_p256_cert(
        3,
        "Sorane Test CA",
        "Sorane Test TSA",
        &tsa_key,
        &ca_key,
        false,
        Some((&[0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x08], true)), // Time Stamping (critical)
    );
    let crl = issue_empty_crl("Sorane Test CA", &ca_key);

    // 1. PAdES-B-B signing via synchronous CmsSigner
    let signer = EcdsaP256Signer {
        key: leaf_key,
        cert_der: leaf_cert.clone(),
        chain: vec![ca_cert.clone()],
    };
    let mut sign_opts = PadesSignOptions::new(CmsSignOptions::new(
        DigestAlgorithm::Sha256,
        SignatureAlgorithm::EcdsaSha256,
    ));
    sign_opts.signer_name = Some("Sorane Official Signer".into());
    sign_opts.reason = Some("Approved for official publication".into());
    sign_opts.location = Some("Tokyo, JP".into());
    sign_opts.signing_time_unix_seconds = Some(1_780_315_200); // 2026-06-01T12:00:00Z
    sign_opts.doc_mdp_permission = Some(2);

    let signed_bb = sign_pdf_pades(&base_pdf, &signer, &sign_opts, None).expect("sign PAdES-B-B");
    assert!(audit_pdf_security(&signed_bb).safe);

    let eval_time = 1_780_315_200; // 2026-06-01T12:00:00Z
    let signer_validator = CertificateValidator::new(&CertificateValidationOptions::new(
        eval_time,
        vec![ca_cert.clone()],
    ))
    .expect("signer validator");
    let tsa_validator = TimestampValidator::new(&CertificateValidationOptions::new(
        eval_time,
        vec![ca_cert.clone()],
    ))
    .expect("tsa validator");
    let policy = SignatureValidation {
        signer: Some(&signer_validator),
        tsa: Some(&tsa_validator),
    };

    let reports_bb = verify_pdf_signatures(&signed_bb, policy).expect("verify B-B");
    assert_eq!(reports_bb.len(), 1);
    let r = &reports_bb[0];
    assert_eq!(r.check, SignatureCheck::Match);
    assert_eq!(r.coverage, PdfCoverage::CurrentRevision);
    assert_eq!(r.signer_trust, SignerTrust::PathValidated);
    assert_eq!(r.signer_name.as_deref(), Some("Sorane Official Signer"));
    assert_eq!(
        r.reason.as_deref(),
        Some("Approved for official publication")
    );
    assert_eq!(r.location.as_deref(), Some("Tokyo, JP"));
    assert_eq!(r.doc_mdp_permission, Some(2));
    assert_eq!(
        r.pades_ltv.as_ref().map(|l| l.profile.as_str()),
        Some("PAdES-B")
    );

    // Page text & SVG rendering still work cleanly after incremental signing.
    let info = inspect_pdf(&signed_bb).expect("inspect signed PDF");
    assert!(info.signature_field_count >= 1);
    assert!(info.page_texts[0].contains("Sorane PAdES Signing Test"));
    let svg = render_pdf_page_svg(&signed_bb, 1).expect("render signed PDF");
    assert!(svg.svg.contains("Sorane PAdES Signing Test"));

    // Tampering with signed content bytes breaks signature verification.
    let mut tampered = signed_bb.clone();
    let idx = tampered
        .windows(6)
        .position(|w| w == b"Sorane")
        .expect("find text");
    tampered[idx] = b'X';
    let tampered_reports = verify_pdf_signatures(&tampered, SignatureValidation::default())
        .expect("verify tampered PDF");
    assert_eq!(tampered_reports[0].check, SignatureCheck::Mismatch);

    // 2. Upgrade PAdES-B-B -> PAdES-B-LT by appending /DSS (certs + CRL)
    let dss_data = PdfDssData {
        certs: vec![leaf_cert.clone(), tsa_cert.clone(), ca_cert.clone()],
        crls: vec![crl],
        ocsps: Vec::new(),
        vri_entries: Vec::new(),
    };
    let signed_lt = append_pdf_dss(&signed_bb, &dss_data).expect("append /DSS");
    assert!(audit_pdf_security(&signed_lt).safe);

    let mut req_rev_opts = CertificateValidationOptions::new(eval_time, vec![ca_cert.clone()]);
    req_rev_opts.require_revocation = true;
    let rev_validator = CertificateValidator::new(&req_rev_opts).expect("rev validator");
    let reports_lt = verify_pdf_signatures(
        &signed_lt,
        SignatureValidation {
            signer: Some(&rev_validator),
            tsa: Some(&tsa_validator),
        },
    )
    .expect("verify B-LT");
    assert_eq!(reports_lt.len(), 1);
    assert_eq!(reports_lt[0].check, SignatureCheck::Match);
    assert_eq!(reports_lt[0].signer_trust, SignerTrust::PathValidated);
    assert_eq!(
        reports_lt[0].post_signature_update,
        Some(PdfRevisionPostUpdate::LtvOnly)
    );
    let ltv_info = reports_lt[0]
        .pades_ltv
        .as_ref()
        .expect("PAdES LTV metadata");
    assert_eq!(ltv_info.profile, "PAdES-LT");
    assert!(ltv_info.dss_certs_count >= 3);
    assert_eq!(ltv_info.dss_crls_count, 1);

    // 3. Upgrade PAdES-B-LT -> PAdES-B-LTA by appending ETSI.RFC3161 Document TimeStamp
    let prepared_ts = prepare_pdf_doc_timestamp(&signed_lt, &PdfDocTimestampOptions::default())
        .expect("prepare DocTimeStamp");
    let tsq = prepared_ts
        .timestamp_req_der(DigestAlgorithm::Sha256)
        .expect("build TSQ");
    assert_eq!(tsq[0], 0x30);

    let (s1, s2) = prepared_ts.covered_slices();
    let tst_der =
        issue_rfc3161_timestamp_token(&[s1, s2], &tsa_key, &tsa_cert, "Sorane Test CA", 3);
    let signed_lta = prepared_ts.finalize(&tst_der).expect("finalize PAdES-LTA");
    assert!(audit_pdf_security(&signed_lta).safe);

    let mut req_tsa_opts = CertificateValidationOptions::new(eval_time, vec![ca_cert]);
    req_tsa_opts.require_revocation = true;
    let tsa_rev_validator = TimestampValidator::new(&req_tsa_opts).expect("tsa rev validator");

    let reports_lta = verify_pdf_signatures(
        &signed_lta,
        SignatureValidation {
            signer: Some(&rev_validator),
            tsa: Some(&tsa_rev_validator),
        },
    )
    .expect("verify B-LTA");
    assert_eq!(reports_lta.len(), 2);

    let doc_sig = reports_lta
        .iter()
        .find(|r| !r.document_timestamp)
        .expect("document signature");
    let doc_ts = reports_lta
        .iter()
        .find(|r| r.document_timestamp)
        .expect("document timestamp");

    assert_eq!(doc_sig.check, SignatureCheck::Match);
    assert_eq!(doc_sig.signer_trust, SignerTrust::PathValidated);
    assert_eq!(
        doc_sig.post_signature_update,
        Some(PdfRevisionPostUpdate::LtvOnly)
    );
    let lta_info = doc_sig.pades_ltv.as_ref().expect("PAdES-LTA info");
    assert_eq!(lta_info.profile, "PAdES-LTA");
    assert!(lta_info.has_document_timestamp);

    assert_eq!(doc_ts.check, SignatureCheck::Match);
    assert_eq!(doc_ts.coverage, PdfCoverage::CurrentRevision);
    let ts_evidence = doc_ts.timestamp.as_ref().expect("DocTimeStamp evidence");
    assert_eq!(ts_evidence.check, SignatureCheck::Match);
    let ts_path = ts_evidence
        .certificate_path
        .as_ref()
        .expect("TSA certificate path");
    assert_eq!(
        ts_path.status,
        sorane_trust::pki::CertificatePathStatus::Validated
    );
    assert_eq!(
        ts_path.revocation,
        sorane_trust::pki::RevocationStatus::Good
    );
}

#[test]
fn two_phase_and_multi_signature_incremental_updates_preserve_earlier_signatures() {
    let base_pdf = build_clean_pdf();
    let key1 = SigningKey::from_bytes(&[0x51u8; 32].into()).expect("k1");
    let key2 = SigningKey::from_bytes(&[0x52u8; 32].into()).expect("k2");
    let cert1 = issue_p256_cert(10, "Signer One", "Signer One", &key1, &key1, false, None);
    let cert2 = issue_p256_cert(11, "Signer Two", "Signer Two", &key2, &key2, false, None);

    let opts = PadesSignOptions::new(CmsSignOptions::new(
        DigestAlgorithm::Sha256,
        SignatureAlgorithm::EcdsaSha256,
    ));

    // First signature (two-phase)
    let prep1 = prepare_pades_signature(&base_pdf, &cert1, &[], &opts).expect("prep1");
    let sig1: DerSignature = key1.sign(prep1.signed_attrs_der());
    let pdf1 = prep1.finalize(sig1.as_bytes(), None).expect("fin1");

    // Second countersignature appended on top of pdf1
    let prep2 = prepare_pades_signature(&pdf1, &cert2, &[], &opts).expect("prep2");
    let sig2: DerSignature = key2.sign(prep2.signed_attrs_der());
    let pdf2 = prep2.finalize(sig2.as_bytes(), None).expect("fin2");

    let reports = verify_pdf_signatures(&pdf2, SignatureValidation::default())
        .expect("verify countersigned PDF");
    assert_eq!(reports.len(), 2);
    assert!(reports.iter().all(|r| r.check == SignatureCheck::Match));
    assert!(
        reports
            .iter()
            .any(|r| r.coverage == PdfCoverage::EarlierRevision)
    );
    assert!(
        reports
            .iter()
            .any(|r| r.coverage == PdfCoverage::CurrentRevision)
    );
}

#[test]
fn hybrid_pdf_a3_with_visible_pades_signature_renders_stamp_and_verifies() {
    use sorane_pdf::{PdfAttachmentSpec, PdfVisibleSignature, embed_pdf_attachments};

    let base_pdf = build_clean_pdf();
    let xml_att = PdfAttachmentSpec::xml(
        "factur-x.xml",
        br#"<?xml version="1.0" encoding="UTF-8"?><CrossIndustryInvoice/>"#.to_vec(),
    );
    let hybrid_pdf = embed_pdf_attachments(&base_pdf, &[xml_att]).expect("embed XML");

    let ca_key = SigningKey::from_bytes(&[0x61u8; 32].into()).expect("ca key");
    let leaf_key = SigningKey::from_bytes(&[0x62u8; 32].into()).expect("leaf key");
    let ca_cert = issue_p256_cert(
        20,
        "Visible Test CA",
        "Visible Test CA",
        &ca_key,
        &ca_key,
        true,
        None,
    );
    let leaf_cert = issue_p256_cert(
        21,
        "Visible Test CA",
        "Visible Stamp Signer",
        &leaf_key,
        &ca_key,
        false,
        Some((&[0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x24], false)),
    );
    let signer = EcdsaP256Signer {
        key: leaf_key,
        cert_der: leaf_cert,
        chain: vec![ca_cert.clone()],
    };

    let mut vis = PdfVisibleSignature::new(1, [340.0, 680.0, 560.0, 760.0]);
    vis.title = Some("Sorane Verified Signature".into());
    let mut opts = PadesSignOptions::new(CmsSignOptions::new(
        DigestAlgorithm::Sha256,
        SignatureAlgorithm::EcdsaSha256,
    ));
    opts.signer_name = Some("Visible Stamp Signer".into());
    opts.reason = Some("Factur-X Hybrid Approval".into());
    opts.signing_time_unix_seconds = Some(1_780_315_200);
    opts.visible_signature = Some(vis);

    let signed_hybrid = sign_pdf_pades(&hybrid_pdf, &signer, &opts, None).expect("sign hybrid PDF");

    let info = inspect_pdf(&signed_hybrid).expect("inspect signed hybrid");
    assert_eq!(info.embedded_files.len(), 1);
    assert_eq!(info.embedded_files[0].name, "factur-x.xml");

    let rendered = render_pdf_page_svg(&signed_hybrid, 1).expect("render page with visible stamp");
    assert!(rendered.svg.contains("Sorane Verified Signature"));
    assert!(rendered.svg.contains("Visible Stamp Signer"));
    assert!(rendered.svg.contains("Factur-X Hybrid Approval"));

    let validator = CertificateValidator::new(&CertificateValidationOptions::new(
        1_780_315_200,
        vec![ca_cert],
    ))
    .expect("validator");
    let reports = verify_pdf_signatures(
        &signed_hybrid,
        SignatureValidation {
            signer: Some(&validator),
            tsa: None,
        },
    )
    .expect("verify signed hybrid");
    assert_eq!(reports.len(), 1);
    assert_eq!(reports[0].check, SignatureCheck::Match);
    assert_eq!(reports[0].signer_trust, SignerTrust::PathValidated);
    assert_eq!(reports[0].coverage, PdfCoverage::CurrentRevision);
}
