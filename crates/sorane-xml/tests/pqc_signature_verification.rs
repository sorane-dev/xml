// SPDX-License-Identifier: MIT OR Apache-2.0

//! End-to-end experimental PQC verification tests covering:
//! - Zero-dependency X.509 PQC OID resolution (`sorane_xml::x509`)
//! - RFC 9881 X.509 ML-DSA-65 certificate path validation and KeyUsage checks
//! - RFC 9882 CMS ML-DSA-65 verification for RFC 3161 timestamps and PDF (PAdES)
//! - RFC 9909 / RFC 9814 SLH-DSA-SHA2-128f X.509 and RFC 3161 timestamp verification
//! - RFC 10073 Composite ML-DSA-65 + ECDSA-P256-SHA512 X.509 and RFC 3161 timestamp verification
//! - Experimental draft XMLDSig ML-DSA-65 verification

use sorane_xml::x509::algorithm_oid_name;

#[test]
fn resolves_standard_pqc_algorithm_oids() {
    assert_eq!(
        algorithm_oid_name("2.16.840.1.101.3.4.3.17"),
        Some("ML-DSA-44")
    );
    assert_eq!(
        algorithm_oid_name("2.16.840.1.101.3.4.3.18"),
        Some("ML-DSA-65")
    );
    assert_eq!(
        algorithm_oid_name("2.16.840.1.101.3.4.3.19"),
        Some("ML-DSA-87")
    );
    assert_eq!(
        algorithm_oid_name("2.16.840.1.101.3.4.3.20"),
        Some("SLH-DSA-SHA2-128s")
    );
    assert_eq!(
        algorithm_oid_name("2.16.840.1.101.3.4.4.2"),
        Some("ML-KEM-768")
    );
    assert_eq!(
        algorithm_oid_name("1.3.6.1.5.5.7.6.45"),
        Some("MLDSA65-ECDSA-P256-SHA512")
    );
}

#[cfg(feature = "experimental-pqc")]
mod pqc_crypto {
    use base64::{Engine, engine::general_purpose::STANDARD};
    use ml_dsa::{B32, Keypair, MlDsa65, SigningKey};
    use p256::ecdsa::{
        Signature as P256Signature, SigningKey as P256SigningKey, signature::Signer as _,
    };
    use sha2::{Digest, Sha256, Sha512};
    use slh_dsa::{Sha2_128f, SigningKey as SlhSigningKey};
    use sorane_xml::{
        signature::{
            SignatureCheck, SignerTrust,
            pki::{
                CertificatePathStatus, CertificateValidationOptions, CertificateValidator,
                TimestampValidator,
            },
            timestamp::verify_timestamp_token,
            xml::verify_xml_signatures_with_trust,
        },
        x509::parse_x509_der,
    };

    // DER encoding helpers for deterministic RFC 9881 / RFC 9882 / RFC 9814 / RFC 9909 / RFC 10073 / RFC 3161 test artifacts.
    const OID_CN: &[u8] = &[0x55, 0x04, 0x03];
    const OID_O: &[u8] = &[0x55, 0x04, 0x0A];
    const OID_C: &[u8] = &[0x55, 0x04, 0x06];
    const OID_ML_DSA_65: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x12]; // 2.16.840.1.101.3.4.3.18
    const OID_SLH_DSA_SHA2_128F: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x15]; // 2.16.840.1.101.3.4.3.21
    const OID_COMPOSITE_MLDSA65_ECDSA_P256_SHA512: &[u8] =
        &[0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x06, 0x2D]; // 1.3.6.1.5.5.7.6.45
    const OID_SHA256: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01]; // 2.16.840.1.101.3.4.2.1
    const OID_SHA512: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x03]; // 2.16.840.1.101.3.4.2.3
    const OID_BASIC_CONSTRAINTS: &[u8] = &[0x55, 0x1D, 0x13];
    const OID_KEY_USAGE: &[u8] = &[0x55, 0x1D, 0x0F];
    const OID_EXT_KEY_USAGE: &[u8] = &[0x55, 0x1D, 0x25];
    const OID_SKI: &[u8] = &[0x55, 0x1D, 0x0E];
    const OID_AKI: &[u8] = &[0x55, 0x1D, 0x23];
    const OID_EKU_DOC_SIGNING: &[u8] = &[0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x24]; // 1.3.6.1.5.5.7.3.36
    const OID_EKU_TIMESTAMPING: &[u8] = &[0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x08]; // 1.3.6.1.5.5.7.3.8
    const OID_SIGNED_DATA: &[u8] = &[0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x07, 0x02];
    const OID_DATA: &[u8] = &[0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x07, 0x01];
    const OID_TST_INFO: &[u8] = &[
        0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x09, 0x10, 0x01, 0x04,
    ];
    const OID_CONTENT_TYPE: &[u8] = &[0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x09, 0x03];
    const OID_MESSAGE_DIGEST: &[u8] = &[0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x09, 0x04];
    const OID_SIGNING_CERT_V2: &[u8] = &[
        0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x09, 0x10, 0x02, 0x2F,
    ];
    const OID_POLICY_TEST: &[u8] = &[0x2A, 0x03, 0x04]; // 1.2.3.4

    // Fixed verification timestamp: 2026-06-01T00:00:00Z
    const VERIFY_TIME_UNIX: u64 = 1_780_272_000;

    fn der_len(len: usize) -> Vec<u8> {
        if len < 0x80 {
            vec![len as u8]
        } else if len <= 0xFF {
            vec![0x81, len as u8]
        } else if len <= 0xFFFF {
            let b = (len as u16).to_be_bytes();
            vec![0x82, b[0], b[1]]
        } else {
            let b = (len as u32).to_be_bytes();
            vec![0x83, b[1], b[2], b[3]]
        }
    }

    fn der_tlv(tag: u8, value: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(1 + 4 + value.len());
        out.push(tag);
        out.extend_from_slice(&der_len(value.len()));
        out.extend_from_slice(value);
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
        let mut sorted = items.to_vec();
        sorted.sort();
        let mut body = Vec::new();
        for item in &sorted {
            body.extend_from_slice(item);
        }
        der_tlv(0x31, &body)
    }

    fn der_oid(encoded: &[u8]) -> Vec<u8> {
        der_tlv(0x06, encoded)
    }

    fn der_int(bytes: &[u8]) -> Vec<u8> {
        der_tlv(0x02, bytes)
    }

    fn der_octet(bytes: &[u8]) -> Vec<u8> {
        der_tlv(0x04, bytes)
    }

    fn der_bit_string(bytes: &[u8]) -> Vec<u8> {
        let mut val = Vec::with_capacity(1 + bytes.len());
        val.push(0x00);
        val.extend_from_slice(bytes);
        der_tlv(0x03, &val)
    }

    fn der_alg_no_params(oid: &[u8]) -> Vec<u8> {
        der_seq(&[der_oid(oid)])
    }

    fn der_name(cn: &str) -> Vec<u8> {
        let c = der_set(&[der_seq(&[der_oid(OID_C), der_tlv(0x13, b"JP")])]);
        let o = der_set(&[der_seq(&[
            der_oid(OID_O),
            der_tlv(0x0C, b"Sorane PQC Test"),
        ])]);
        let cn = der_set(&[der_seq(&[der_oid(OID_CN), der_tlv(0x0C, cn.as_bytes())])]);
        der_seq(&[c, o, cn])
    }

    fn der_ext(oid: &[u8], critical: bool, value: Vec<u8>) -> Vec<u8> {
        let mut items = vec![der_oid(oid)];
        if critical {
            items.push(der_tlv(0x01, &[0xFF]));
        }
        items.push(der_octet(&value));
        der_seq(&items)
    }

    fn key_id(pubkey: &[u8]) -> Vec<u8> {
        Sha256::digest(pubkey)[..20].to_vec()
    }

    fn keypair_from_byte(seed_byte: u8) -> SigningKey<MlDsa65> {
        let seed: B32 = [seed_byte; 32].into();
        SigningKey::<MlDsa65>::from_seed(&seed)
    }

    fn sign_mldsa65(sk: &SigningKey<MlDsa65>, msg: &[u8]) -> Vec<u8> {
        sk.expanded_key()
            .sign_deterministic(msg, &[])
            .expect("deterministic ML-DSA-65 signing")
            .encode()
            .as_slice()
            .to_vec()
    }

    struct CertSpec<'a> {
        serial: &'a [u8],
        issuer_cn: &'a str,
        subject_cn: &'a str,
        subject_pk: &'a [u8],
        issuer_pk: &'a [u8],
        issuer_sk: &'a SigningKey<MlDsa65>,
        is_ca: bool,
        key_usage: (u8, u8), // (unused_bits, byte)
        eku: Option<(&'a [u8], bool)>,
    }

    fn issue_mldsa65_cert(spec: &CertSpec<'_>) -> Vec<u8> {
        let version = der_tlv(0xA0, &der_int(&[2])); // v3
        let serial = der_int(spec.serial);
        let sig_alg = der_alg_no_params(OID_ML_DSA_65);
        let issuer = der_name(spec.issuer_cn);
        let validity = der_seq(&[
            der_tlv(0x17, b"260101000000Z"),
            der_tlv(0x17, b"271231235959Z"),
        ]);
        let subject = der_name(spec.subject_cn);
        let spki = der_seq(&[
            der_alg_no_params(OID_ML_DSA_65),
            der_bit_string(spec.subject_pk),
        ]);

        let bc = if spec.is_ca {
            der_seq(&[der_tlv(0x01, &[0xFF])])
        } else {
            der_seq(&[])
        };
        let ku = der_tlv(0x03, &[spec.key_usage.0, spec.key_usage.1]);
        let ski = der_octet(&key_id(spec.subject_pk));
        let aki = der_seq(&[der_tlv(0x80, &key_id(spec.issuer_pk))]);

        let mut exts = vec![
            der_ext(OID_BASIC_CONSTRAINTS, true, bc),
            der_ext(OID_KEY_USAGE, true, ku),
            der_ext(OID_SKI, false, ski),
            der_ext(OID_AKI, false, aki),
        ];
        if let Some((eku_oid, critical)) = spec.eku {
            exts.push(der_ext(
                OID_EXT_KEY_USAGE,
                critical,
                der_seq(&[der_oid(eku_oid)]),
            ));
        }
        let ext_wrapper = der_tlv(0xA3, &der_seq(&exts));

        let tbs = der_seq(&[
            version,
            serial,
            sig_alg.clone(),
            issuer,
            validity,
            subject,
            spki,
            ext_wrapper,
        ]);
        let sig = sign_mldsa65(spec.issuer_sk, &tbs);
        der_seq(&[tbs, sig_alg, der_bit_string(&sig)])
    }

    struct PqcPki {
        root_der: Vec<u8>,
        signer_sk: SigningKey<MlDsa65>,
        signer_der: Vec<u8>,
        tsa_sk: SigningKey<MlDsa65>,
        tsa_der: Vec<u8>,
    }

    fn build_pqc_pki() -> PqcPki {
        let root_sk = keypair_from_byte(0x11);
        let root_pk = root_sk.verifying_key().encode().as_slice().to_vec();
        let root_der = issue_mldsa65_cert(&CertSpec {
            serial: &[0x01],
            issuer_cn: "Sorane PQC Root CA",
            subject_cn: "Sorane PQC Root CA",
            subject_pk: &root_pk,
            issuer_pk: &root_pk,
            issuer_sk: &root_sk,
            is_ca: true,
            // keyCertSign (bit 5 -> 0x04) | cRLSign (bit 6 -> 0x02) => 0x06, 1 unused bit
            key_usage: (1, 0x06),
            eku: None,
        });

        let signer_sk = keypair_from_byte(0x22);
        let signer_pk = signer_sk.verifying_key().encode().as_slice().to_vec();
        let signer_der = issue_mldsa65_cert(&CertSpec {
            serial: &[0x02],
            issuer_cn: "Sorane PQC Root CA",
            subject_cn: "Sorane ML-DSA-65 Document Signer",
            subject_pk: &signer_pk,
            issuer_pk: &root_pk,
            issuer_sk: &root_sk,
            is_ca: false,
            // digitalSignature (bit 0 -> 0x80), 7 unused bits
            key_usage: (7, 0x80),
            eku: Some((OID_EKU_DOC_SIGNING, false)),
        });

        let tsa_sk = keypair_from_byte(0x33);
        let tsa_pk = tsa_sk.verifying_key().encode().as_slice().to_vec();
        let tsa_der = issue_mldsa65_cert(&CertSpec {
            serial: &[0x03],
            issuer_cn: "Sorane PQC Root CA",
            subject_cn: "Sorane ML-DSA-65 TSA",
            subject_pk: &tsa_pk,
            issuer_pk: &root_pk,
            issuer_sk: &root_sk,
            is_ca: false,
            key_usage: (7, 0x80),
            eku: Some((OID_EKU_TIMESTAMPING, true)),
        });

        PqcPki {
            root_der,
            signer_sk,
            signer_der,
            tsa_sk,
            tsa_der,
        }
    }

    struct CmsSpec<'a> {
        content_type_oid: &'a [u8],
        encap_content: Option<&'a [u8]>,
        signed_bytes: &'a [u8],
        digest_oid: &'a [u8],
        signer_cert_der: &'a [u8],
        signer_serial: &'a [u8],
        issuer_cn: &'a str,
        signer_sk: &'a SigningKey<MlDsa65>,
        include_signing_cert_v2: bool,
    }

    fn build_cms_signed_data(spec: &CmsSpec<'_>) -> Vec<u8> {
        let digest = if spec.digest_oid == OID_SHA512 {
            Sha512::digest(spec.signed_bytes).to_vec()
        } else {
            Sha256::digest(spec.signed_bytes).to_vec()
        };
        let digest_alg = der_alg_no_params(spec.digest_oid);

        let mut attr_list = vec![
            der_seq(&[
                der_oid(OID_CONTENT_TYPE),
                der_set(&[der_oid(spec.content_type_oid)]),
            ]),
            der_seq(&[der_oid(OID_MESSAGE_DIGEST), der_set(&[der_octet(&digest)])]),
        ];
        if spec.include_signing_cert_v2 {
            let cert_hash = Sha256::digest(spec.signer_cert_der).to_vec();
            let ess_cert_id_v2 = der_seq(&[der_octet(&cert_hash)]);
            let signing_cert_v2 = der_seq(&[der_seq(&[ess_cert_id_v2])]);
            attr_list.push(der_seq(&[
                der_oid(OID_SIGNING_CERT_V2),
                der_set(&[signing_cert_v2]),
            ]));
        }

        // Canonical DER SET OF for signature calculation
        let signed_attrs_set = der_set(&attr_list);
        let signature = sign_mldsa65(spec.signer_sk, &signed_attrs_set);
        // IMPLICIT [0] replaces tag 0x31 with 0xA0 while preserving the exact sorted content
        let mut signed_attrs_implicit = signed_attrs_set;
        signed_attrs_implicit[0] = 0xA0;

        let sid = der_seq(&[der_name(spec.issuer_cn), der_int(spec.signer_serial)]);
        let signer_info = der_seq(&[
            der_int(&[1]), // CMSVersion v1
            sid,
            digest_alg.clone(),
            signed_attrs_implicit,
            der_alg_no_params(OID_ML_DSA_65),
            der_octet(&signature),
        ]);

        let mut eci_items = vec![der_oid(spec.content_type_oid)];
        if let Some(content) = spec.encap_content {
            eci_items.push(der_tlv(0xA0, &der_octet(content)));
        }
        let encap_content_info = der_seq(&eci_items);

        let certs = der_tlv(0xA0, spec.signer_cert_der);
        let cms_version = if spec.encap_content.is_some() { 3 } else { 1 };
        let signed_data = der_seq(&[
            der_int(&[cms_version]),
            der_set(&[digest_alg]),
            encap_content_info,
            certs,
            der_set(&[signer_info]),
        ]);
        der_seq(&[der_oid(OID_SIGNED_DATA), der_tlv(0xA0, &signed_data)])
    }

    #[test]
    fn validates_mldsa65_x509_chain_and_enforces_rfc9881_key_usage() {
        let pki = build_pqc_pki();

        let summary = parse_x509_der(&pki.signer_der).expect("parse ML-DSA-65 cert summary");
        assert_eq!(summary.signature_algorithm.as_deref(), Some("ML-DSA-65"));
        assert_eq!(
            summary.subject_cn.as_deref(),
            Some("Sorane ML-DSA-65 Document Signer")
        );

        let opts = CertificateValidationOptions::new(VERIFY_TIME_UNIX, vec![pki.root_der.clone()]);
        let validator = CertificateValidator::new(&opts).expect("build ML-DSA-65 validator");

        let report = validator.validate_signer(&pki.signer_der, &[]);
        assert_eq!(
            report.status,
            CertificatePathStatus::Validated,
            "expected valid ML-DSA-65 path, got {report:?}"
        );
        assert_eq!(report.chain.len(), 2);

        // Tamper with the certificate signature -> must be rejected
        let mut tampered = pki.signer_der.clone();
        let last = tampered.len() - 1;
        tampered[last] ^= 0x01;
        let bad = validator.validate_signer(&tampered, &[]);
        assert_eq!(bad.status, CertificatePathStatus::Rejected, "{bad:?}");

        // RFC 9881: ML-DSA certificate asserting keyEncipherment must be rejected
        let root_sk = keypair_from_byte(0x11);
        let root_pk = root_sk.verifying_key().encode().as_slice().to_vec();
        let bad_ku_cert = issue_mldsa65_cert(&CertSpec {
            serial: &[0x09],
            issuer_cn: "Sorane PQC Root CA",
            subject_cn: "Invalid KU ML-DSA Signer",
            subject_pk: pki.signer_sk.verifying_key().encode().as_slice(),
            issuer_pk: &root_pk,
            issuer_sk: &root_sk,
            is_ca: false,
            // digitalSignature (0x80) | keyEncipherment (0x20) = 0xA0
            key_usage: (5, 0xA0),
            eku: Some((OID_EKU_DOC_SIGNING, false)),
        });
        let rejected_ku = validator.validate_signer(&bad_ku_cert, &[]);
        assert_eq!(
            rejected_ku.status,
            CertificatePathStatus::Rejected,
            "{rejected_ku:?}"
        );
        assert!(
            rejected_ku
                .reason
                .as_deref()
                .is_some_and(|r| r.contains("KeyUsage")),
            "{rejected_ku:?}"
        );
    }

    #[test]
    fn verifies_mldsa65_rfc3161_timestamp_token_and_rejects_weak_digest() {
        let pki = build_pqc_pki();
        let stamped = b"Sorane PQC RFC 3161 test payload";
        let imprint_hash = Sha512::digest(stamped).to_vec();
        let tst_info = der_seq(&[
            der_int(&[1]), // version v1
            der_oid(OID_POLICY_TEST),
            der_seq(&[der_alg_no_params(OID_SHA512), der_octet(&imprint_hash)]),
            der_int(&[0x42]),
            der_tlv(0x18, b"20260501120000Z"),
        ]);

        let token = build_cms_signed_data(&CmsSpec {
            content_type_oid: OID_TST_INFO,
            encap_content: Some(&tst_info),
            signed_bytes: &tst_info,
            digest_oid: OID_SHA512,
            signer_cert_der: &pki.tsa_der,
            signer_serial: &[0x03],
            issuer_cn: "Sorane PQC Root CA",
            signer_sk: &pki.tsa_sk,
            include_signing_cert_v2: true,
        });

        let tsa_opts =
            CertificateValidationOptions::new(VERIFY_TIME_UNIX, vec![pki.root_der.clone()]);
        let tsa_validator = TimestampValidator::new(&tsa_opts).expect("build TSA validator");

        let evidence = verify_timestamp_token(&token, stamped, Some(&tsa_validator));
        assert_eq!(evidence.check, SignatureCheck::Match, "{evidence:?}");
        assert_eq!(
            evidence.certificate_path.as_ref().map(|p| p.status),
            Some(CertificatePathStatus::Validated),
            "{evidence:?}"
        );
        assert!(evidence.generation_time_unix_seconds.is_some());

        let tampered = verify_timestamp_token(&token, b"tampered payload", Some(&tsa_validator));
        assert_eq!(tampered.check, SignatureCheck::Mismatch);

        // RFC 9882 digest strength policy: SHA-256 must be rejected for ML-DSA-65
        let weak_token = build_cms_signed_data(&CmsSpec {
            content_type_oid: OID_TST_INFO,
            encap_content: Some(&tst_info),
            signed_bytes: &tst_info,
            digest_oid: OID_SHA256,
            signer_cert_der: &pki.tsa_der,
            signer_serial: &[0x03],
            issuer_cn: "Sorane PQC Root CA",
            signer_sk: &pki.tsa_sk,
            include_signing_cert_v2: true,
        });
        let weak = verify_timestamp_token(&weak_token, stamped, None);
        assert!(
            matches!(weak.check, SignatureCheck::Unsupported(_)),
            "expected Unsupported for SHA-256 with ML-DSA-65, got {weak:?}"
        );
    }

    #[test]
    fn verifies_experimental_mldsa65_xmldsig_and_trust_path() {
        let pki = build_pqc_pki();
        let doc_body = r#"<Document Id="doc1"><Title>PQC Experimental XML</Title></Document>"#;
        let body_digest = STANDARD.encode(Sha256::digest(doc_body.as_bytes()));

        // Canonicalized SignedInfo (exact inclusive C14N with inherited xmldsig namespace)
        let signed_info_c14n = format!(
            concat!(
                r#"<SignedInfo xmlns="http://www.w3.org/2000/09/xmldsig#">"#,
                r#"<CanonicalizationMethod Algorithm="http://www.w3.org/TR/2001/REC-xml-c14n-20010315"></CanonicalizationMethod>"#,
                r#"<SignatureMethod Algorithm="http://www.w3.org/2026/08/xmldsig-more#ml-dsa-65"></SignatureMethod>"#,
                r##"<Reference URI="#doc1">"##,
                r#"<DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"></DigestMethod>"#,
                r#"<DigestValue>{digest}</DigestValue>"#,
                r#"</Reference>"#,
                r#"</SignedInfo>"#
            ),
            digest = body_digest
        );
        let sig_b64 = STANDARD.encode(sign_mldsa65(&pki.signer_sk, signed_info_c14n.as_bytes()));
        let cert_b64 = STANDARD.encode(&pki.signer_der);

        let xml = format!(
            r##"<Envelope>{doc_body}<Signature xmlns="http://www.w3.org/2000/09/xmldsig#"><SignedInfo><CanonicalizationMethod Algorithm="http://www.w3.org/TR/2001/REC-xml-c14n-20010315"/><SignatureMethod Algorithm="http://www.w3.org/2026/08/xmldsig-more#ml-dsa-65"/><Reference URI="#doc1"><DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"/><DigestValue>{body_digest}</DigestValue></Reference></SignedInfo><SignatureValue>{sig_b64}</SignatureValue><KeyInfo><X509Data><X509Certificate>{cert_b64}</X509Certificate></X509Data></KeyInfo></Signature></Envelope>"##
        );

        let opts = CertificateValidationOptions::new(VERIFY_TIME_UNIX, vec![pki.root_der.clone()]);
        let validator = CertificateValidator::new(&opts).expect("build validator");
        let [report] = verify_xml_signatures_with_trust(xml.as_bytes(), &validator)
            .expect("verify XML")
            .try_into()
            .expect("one signature");
        assert!(report.integrity_matches(), "{report:?}");
        assert_eq!(
            report.signer_trust,
            SignerTrust::PathValidated,
            "{report:?}"
        );
        assert_eq!(
            report.embedded_certificates[0]
                .identity
                .signature_algorithm
                .as_deref(),
            Some("ML-DSA-65")
        );

        // Tamper document body -> reference digest must mismatch
        let tampered_body = xml.replace("PQC Experimental XML", "Tampered XML");
        let [bad_body] = verify_xml_signatures_with_trust(tampered_body.as_bytes(), &validator)
            .expect("verify tampered body")
            .try_into()
            .expect("one signature");
        assert_eq!(bad_body.signature_value, SignatureCheck::Match);
        assert_eq!(bad_body.references[0].digest, SignatureCheck::Mismatch);
        assert!(!bad_body.integrity_matches());

        // Tamper signature value -> signature check must mismatch
        let mut flipped_sig = sign_mldsa65(&pki.signer_sk, signed_info_c14n.as_bytes());
        flipped_sig[0] ^= 0xFF;
        let bad_sig_xml = xml.replace(&sig_b64, &STANDARD.encode(&flipped_sig));
        let [bad_sig] = verify_xml_signatures_with_trust(bad_sig_xml.as_bytes(), &validator)
            .expect("verify bad sig")
            .try_into()
            .expect("one signature");
        assert_eq!(bad_sig.signature_value, SignatureCheck::Mismatch);
    }

    #[cfg(feature = "pdf-signature-verification")]
    #[test]
    fn verifies_mldsa65_pades_pdf_signature() {
        use sorane_xml::signature::{
            SignatureValidation,
            pdf::{PdfCoverage, verify_pdf_signatures},
        };

        let pki = build_pqc_pki();

        // Build a minimal strict PDF with an AcroForm signature field and fixed-width ByteRange/Contents slots.
        let contents_hex_capacity = 24_576usize; // 12,288 raw bytes (> ML-DSA-65 CMS SignedData ~9.3 KiB)
        let placeholder_range = "/ByteRange [0000000000 0000000000 0000000000 0000000000]";
        let placeholder_contents = format!("/Contents <{}>", "0".repeat(contents_hex_capacity));

        let mut pdf = Vec::new();
        pdf.extend_from_slice(b"%PDF-1.7\n");
        let mut offsets = Vec::new();

        // 1 0 obj: Catalog
        offsets.push(pdf.len());
        pdf.extend_from_slice(
            b"1 0 obj\n<< /Type /Catalog /Pages 2 0 R /AcroForm << /Fields [4 0 R] /SigFlags 3 >> >>\nendobj\n",
        );
        // 2 0 obj: Pages
        offsets.push(pdf.len());
        pdf.extend_from_slice(b"2 0 obj\n<< /Type /Pages /Kids [3 0 R] /Count 1 >>\nendobj\n");
        // 3 0 obj: Page
        offsets.push(pdf.len());
        pdf.extend_from_slice(
            b"3 0 obj\n<< /Type /Page /Parent 2 0 R /MediaBox [0 0 200 200] /Annots [4 0 R] >>\nendobj\n",
        );
        // 4 0 obj: Signature Field + Widget
        offsets.push(pdf.len());
        pdf.extend_from_slice(
            b"4 0 obj\n<< /Type /Annot /Subtype /Widget /FT /Sig /T (PqcSig) /Rect [0 0 0 0] /P 3 0 R /V 5 0 R >>\nendobj\n",
        );
        // 5 0 obj: Signature Dictionary
        offsets.push(pdf.len());
        let obj5_prefix =
            b"5 0 obj\n<< /Type /Sig /Filter /Adobe.PPKLite /SubFilter /ETSI.CAdES.detached ";
        pdf.extend_from_slice(obj5_prefix);
        let br_pos = pdf.len();
        pdf.extend_from_slice(placeholder_range.as_bytes());
        pdf.push(b' ');
        let contents_key_pos = pdf.len();
        pdf.extend_from_slice(placeholder_contents.as_bytes());
        pdf.extend_from_slice(b" >>\nendobj\n");

        let xref_offset = pdf.len();
        pdf.extend_from_slice(format!("xref\n0 {}\n", offsets.len() + 1).as_bytes());
        pdf.extend_from_slice(b"0000000000 65535 f \n");
        for off in &offsets {
            pdf.extend_from_slice(format!("{off:010} 00000 n \n").as_bytes());
        }
        pdf.extend_from_slice(
            format!(
                "trailer\n<< /Size {} /Root 1 0 R >>\nstartxref\n{xref_offset}\n%%EOF\n",
                offsets.len() + 1
            )
            .as_bytes(),
        );

        let gap_start = contents_key_pos + "/Contents ".len();
        let gap_end = gap_start + 1 + contents_hex_capacity + 1; // '<' + hex + '>'
        let tail_len = pdf.len() - gap_end;
        let actual_br = format!("/ByteRange [0 {gap_start} {gap_end} {tail_len}]");
        assert!(actual_br.len() <= placeholder_range.len());
        let padded_br = format!("{actual_br:<width$}", width = placeholder_range.len());
        pdf[br_pos..br_pos + placeholder_range.len()].copy_from_slice(padded_br.as_bytes());

        let mut signed_bytes = Vec::with_capacity(gap_start + tail_len);
        signed_bytes.extend_from_slice(&pdf[..gap_start]);
        signed_bytes.extend_from_slice(&pdf[gap_end..]);

        let cms = build_cms_signed_data(&CmsSpec {
            content_type_oid: OID_DATA,
            encap_content: None,
            signed_bytes: &signed_bytes,
            digest_oid: OID_SHA512,
            signer_cert_der: &pki.signer_der,
            signer_serial: &[0x02],
            issuer_cn: "Sorane PQC Root CA",
            signer_sk: &pki.signer_sk,
            include_signing_cert_v2: true,
        });
        let cms_hex = hex::encode(&cms);
        assert!(
            cms_hex.len() <= contents_hex_capacity,
            "CMS hex {} > {}",
            cms_hex.len(),
            contents_hex_capacity
        );
        let hex_start = gap_start + 1;
        pdf[hex_start..hex_start + cms_hex.len()].copy_from_slice(cms_hex.as_bytes());

        let opts = CertificateValidationOptions::new(VERIFY_TIME_UNIX, vec![pki.root_der.clone()]);
        let validator = CertificateValidator::new(&opts).expect("build validator");
        let [report] = verify_pdf_signatures(
            &pdf,
            SignatureValidation {
                signer: Some(&validator),
                tsa: None,
            },
        )
        .expect("verify PDF")
        .try_into()
        .expect("one PDF signature");

        assert_eq!(report.coverage, PdfCoverage::CurrentRevision);
        assert_eq!(report.check, SignatureCheck::Match, "{report:?}");
        assert_eq!(
            report.signer_trust,
            SignerTrust::PathValidated,
            "{report:?}"
        );

        // Tamper a byte inside signed PDF content without breaking strict PDF syntax -> Mismatch
        let mut tampered_pdf = pdf.clone();
        let pos = tampered_pdf
            .windows(6)
            .position(|w| w == b"PqcSig")
            .expect("field title present");
        tampered_pdf[pos..pos + 6].copy_from_slice(b"Tamper");
        let [bad] = verify_pdf_signatures(&tampered_pdf, SignatureValidation::default())
            .expect("verify tampered PDF")
            .try_into()
            .expect("one PDF signature");
        assert_eq!(bad.check, SignatureCheck::Mismatch);
    }

    struct GenericCertSpec<'a> {
        alg_oid: &'a [u8],
        serial: &'a [u8],
        issuer_cn: &'a str,
        subject_cn: &'a str,
        subject_pk: &'a [u8],
        issuer_pk: &'a [u8],
        is_ca: bool,
        key_usage: (u8, u8),
        eku: Option<(&'a [u8], bool)>,
    }

    fn issue_generic_pqc_cert(
        spec: &GenericCertSpec<'_>,
        sign: impl FnOnce(&[u8]) -> Vec<u8>,
    ) -> Vec<u8> {
        let version = der_tlv(0xA0, &der_int(&[2]));
        let serial = der_int(spec.serial);
        let sig_alg = der_alg_no_params(spec.alg_oid);
        let issuer = der_name(spec.issuer_cn);
        let validity = der_seq(&[
            der_tlv(0x17, b"260101000000Z"),
            der_tlv(0x17, b"271231235959Z"),
        ]);
        let subject = der_name(spec.subject_cn);
        let spki = der_seq(&[
            der_alg_no_params(spec.alg_oid),
            der_bit_string(spec.subject_pk),
        ]);
        let bc = if spec.is_ca {
            der_seq(&[der_tlv(0x01, &[0xFF])])
        } else {
            der_seq(&[])
        };
        let ku = der_tlv(0x03, &[spec.key_usage.0, spec.key_usage.1]);
        let ski = der_octet(&key_id(spec.subject_pk));
        let aki = der_seq(&[der_tlv(0x80, &key_id(spec.issuer_pk))]);
        let mut exts = vec![
            der_ext(OID_BASIC_CONSTRAINTS, true, bc),
            der_ext(OID_KEY_USAGE, true, ku),
            der_ext(OID_SKI, false, ski),
            der_ext(OID_AKI, false, aki),
        ];
        if let Some((eku_oid, critical)) = spec.eku {
            exts.push(der_ext(
                OID_EXT_KEY_USAGE,
                critical,
                der_seq(&[der_oid(eku_oid)]),
            ));
        }
        let ext_wrapper = der_tlv(0xA3, &der_seq(&exts));
        let tbs = der_seq(&[
            version,
            serial,
            sig_alg.clone(),
            issuer,
            validity,
            subject,
            spki,
            ext_wrapper,
        ]);
        let sig = sign(&tbs);
        der_seq(&[tbs, sig_alg, der_bit_string(&sig)])
    }

    struct GenericCmsSpec<'a> {
        sig_alg_oid: &'a [u8],
        content_type_oid: &'a [u8],
        encap_content: Option<&'a [u8]>,
        signed_bytes: &'a [u8],
        digest_oid: &'a [u8],
        signer_cert_der: &'a [u8],
        signer_serial: &'a [u8],
        issuer_cn: &'a str,
    }

    fn build_generic_pqc_cms(
        spec: &GenericCmsSpec<'_>,
        sign: impl FnOnce(&[u8]) -> Vec<u8>,
    ) -> Vec<u8> {
        let digest = if spec.digest_oid == OID_SHA512 {
            Sha512::digest(spec.signed_bytes).to_vec()
        } else {
            Sha256::digest(spec.signed_bytes).to_vec()
        };
        let digest_alg = der_alg_no_params(spec.digest_oid);
        let cert_hash = Sha256::digest(spec.signer_cert_der).to_vec();
        let ess_cert_id_v2 = der_seq(&[der_octet(&cert_hash)]);
        let signing_cert_v2 = der_seq(&[der_seq(&[ess_cert_id_v2])]);
        let attr_list = vec![
            der_seq(&[
                der_oid(OID_CONTENT_TYPE),
                der_set(&[der_oid(spec.content_type_oid)]),
            ]),
            der_seq(&[der_oid(OID_MESSAGE_DIGEST), der_set(&[der_octet(&digest)])]),
            der_seq(&[der_oid(OID_SIGNING_CERT_V2), der_set(&[signing_cert_v2])]),
        ];
        let signed_attrs_set = der_set(&attr_list);
        let signature = sign(&signed_attrs_set);
        let mut signed_attrs_implicit = signed_attrs_set;
        signed_attrs_implicit[0] = 0xA0;

        let sid = der_seq(&[der_name(spec.issuer_cn), der_int(spec.signer_serial)]);
        let signer_info = der_seq(&[
            der_int(&[1]),
            sid,
            digest_alg.clone(),
            signed_attrs_implicit,
            der_alg_no_params(spec.sig_alg_oid),
            der_octet(&signature),
        ]);
        let mut eci_items = vec![der_oid(spec.content_type_oid)];
        if let Some(content) = spec.encap_content {
            eci_items.push(der_tlv(0xA0, &der_octet(content)));
        }
        let encap_content_info = der_seq(&eci_items);
        let certs = der_tlv(0xA0, spec.signer_cert_der);
        let cms_version = if spec.encap_content.is_some() { 3 } else { 1 };
        let signed_data = der_seq(&[
            der_int(&[cms_version]),
            der_set(&[digest_alg]),
            encap_content_info,
            certs,
            der_set(&[signer_info]),
        ]);
        der_seq(&[der_oid(OID_SIGNED_DATA), der_tlv(0xA0, &signed_data)])
    }

    fn sign_slhdsa_128f(sk: &SlhSigningKey<Sha2_128f>, msg: &[u8]) -> Vec<u8> {
        sk.try_sign_with_context(msg, &[], None)
            .expect("SLH-DSA-SHA2-128f signing")
            .to_bytes()
            .as_slice()
            .to_vec()
    }

    fn sign_composite_mldsa65_p256(
        mldsa_sk: &SigningKey<MlDsa65>,
        p256_sk: &P256SigningKey,
        msg: &[u8],
    ) -> Vec<u8> {
        const PREFIX: &[u8; 32] = b"CompositeAlgorithmSignatures2025";
        const LABEL: &[u8; 33] = b"COMPSIG-MLDSA65-ECDSA-P256-SHA512";
        let hash = Sha512::digest(msg);
        let mut message_rep = Vec::with_capacity(PREFIX.len() + LABEL.len() + 1 + hash.len());
        message_rep.extend_from_slice(PREFIX);
        message_rep.extend_from_slice(LABEL);
        message_rep.push(0x00);
        message_rep.extend_from_slice(&hash);

        let pqc_sig = mldsa_sk
            .expanded_key()
            .sign_deterministic(&message_rep, LABEL)
            .expect("composite ML-DSA-65 signing")
            .encode();
        let trad_sig: P256Signature = p256_sk.sign(&message_rep);
        let trad_der = trad_sig.to_der();

        let mut combined = Vec::with_capacity(pqc_sig.len() + trad_der.as_bytes().len());
        combined.extend_from_slice(pqc_sig.as_slice());
        combined.extend_from_slice(trad_der.as_bytes());
        combined
    }

    #[test]
    fn verifies_slhdsa_sha2_128f_x509_chain_and_rfc3161_timestamp() {
        let root_sk =
            SlhSigningKey::<Sha2_128f>::slh_keygen_internal(&[0x41; 16], &[0x42; 16], &[0x43; 16]);
        let root_pk = root_sk.as_ref().to_bytes().as_slice().to_vec();
        let root_der = issue_generic_pqc_cert(
            &GenericCertSpec {
                alg_oid: OID_SLH_DSA_SHA2_128F,
                serial: &[0x01],
                issuer_cn: "Sorane SLH-DSA Root CA",
                subject_cn: "Sorane SLH-DSA Root CA",
                subject_pk: &root_pk,
                issuer_pk: &root_pk,
                is_ca: true,
                key_usage: (1, 0x06),
                eku: None,
            },
            |tbs| sign_slhdsa_128f(&root_sk, tbs),
        );

        let tsa_sk =
            SlhSigningKey::<Sha2_128f>::slh_keygen_internal(&[0x51; 16], &[0x52; 16], &[0x53; 16]);
        let tsa_pk = tsa_sk.as_ref().to_bytes().as_slice().to_vec();
        let tsa_der = issue_generic_pqc_cert(
            &GenericCertSpec {
                alg_oid: OID_SLH_DSA_SHA2_128F,
                serial: &[0x02],
                issuer_cn: "Sorane SLH-DSA Root CA",
                subject_cn: "Sorane SLH-DSA TSA",
                subject_pk: &tsa_pk,
                issuer_pk: &root_pk,
                is_ca: false,
                key_usage: (7, 0x80),
                eku: Some((OID_EKU_TIMESTAMPING, true)),
            },
            |tbs| sign_slhdsa_128f(&root_sk, tbs),
        );

        let summary = parse_x509_der(&tsa_der).expect("parse SLH-DSA-SHA2-128f cert summary");
        assert_eq!(
            summary.signature_algorithm.as_deref(),
            Some("SLH-DSA-SHA2-128f")
        );

        let stamped = b"Sorane SLH-DSA RFC 3161 payload";
        let imprint_hash = Sha256::digest(stamped).to_vec();
        let tst_info = der_seq(&[
            der_int(&[1]),
            der_oid(OID_POLICY_TEST),
            der_seq(&[der_alg_no_params(OID_SHA256), der_octet(&imprint_hash)]),
            der_int(&[0x77]),
            der_tlv(0x18, b"20260501120000Z"),
        ]);

        // RFC 9814 permits SHA-256 with 128-bit SLH-DSA parameter sets.
        let token = build_generic_pqc_cms(
            &GenericCmsSpec {
                sig_alg_oid: OID_SLH_DSA_SHA2_128F,
                content_type_oid: OID_TST_INFO,
                encap_content: Some(&tst_info),
                signed_bytes: &tst_info,
                digest_oid: OID_SHA256,
                signer_cert_der: &tsa_der,
                signer_serial: &[0x02],
                issuer_cn: "Sorane SLH-DSA Root CA",
            },
            |attrs| sign_slhdsa_128f(&tsa_sk, attrs),
        );

        let tsa_opts = CertificateValidationOptions::new(VERIFY_TIME_UNIX, vec![root_der]);
        let tsa_validator =
            TimestampValidator::new(&tsa_opts).expect("build SLH-DSA TSA validator");

        let evidence = verify_timestamp_token(&token, stamped, Some(&tsa_validator));
        assert_eq!(evidence.check, SignatureCheck::Match, "{evidence:?}");
        assert_eq!(
            evidence.certificate_path.as_ref().map(|p| p.status),
            Some(CertificatePathStatus::Validated),
            "{evidence:?}"
        );

        let tampered = verify_timestamp_token(&token, b"tampered payload", Some(&tsa_validator));
        assert_eq!(tampered.check, SignatureCheck::Mismatch);
    }

    #[test]
    fn verifies_composite_mldsa65_ecdsa_p256_x509_chain_and_rfc3161_timestamp() {
        let root_mldsa_sk = keypair_from_byte(0x61);
        let root_p256_sk = P256SigningKey::from_bytes(&[0x62; 32].into()).unwrap();
        let mut root_pk = root_mldsa_sk.verifying_key().encode().as_slice().to_vec();
        root_pk.extend_from_slice(root_p256_sk.verifying_key().to_sec1_point(false).as_bytes());

        let root_der = issue_generic_pqc_cert(
            &GenericCertSpec {
                alg_oid: OID_COMPOSITE_MLDSA65_ECDSA_P256_SHA512,
                serial: &[0x01],
                issuer_cn: "Sorane Composite Root CA",
                subject_cn: "Sorane Composite Root CA",
                subject_pk: &root_pk,
                issuer_pk: &root_pk,
                is_ca: true,
                key_usage: (1, 0x06),
                eku: None,
            },
            |tbs| sign_composite_mldsa65_p256(&root_mldsa_sk, &root_p256_sk, tbs),
        );

        let tsa_mldsa_sk = keypair_from_byte(0x71);
        let tsa_p256_sk = P256SigningKey::from_bytes(&[0x72; 32].into()).unwrap();
        let mut tsa_pk = tsa_mldsa_sk.verifying_key().encode().as_slice().to_vec();
        tsa_pk.extend_from_slice(tsa_p256_sk.verifying_key().to_sec1_point(false).as_bytes());

        let tsa_der = issue_generic_pqc_cert(
            &GenericCertSpec {
                alg_oid: OID_COMPOSITE_MLDSA65_ECDSA_P256_SHA512,
                serial: &[0x02],
                issuer_cn: "Sorane Composite Root CA",
                subject_cn: "Sorane Composite TSA",
                subject_pk: &tsa_pk,
                issuer_pk: &root_pk,
                is_ca: false,
                key_usage: (7, 0x80),
                eku: Some((OID_EKU_TIMESTAMPING, true)),
            },
            |tbs| sign_composite_mldsa65_p256(&root_mldsa_sk, &root_p256_sk, tbs),
        );

        let summary = parse_x509_der(&tsa_der).expect("parse Composite cert summary");
        assert_eq!(
            summary.signature_algorithm.as_deref(),
            Some("MLDSA65-ECDSA-P256-SHA512")
        );

        let stamped = b"Sorane Composite ML-DSA-65 + ECDSA-P256 RFC 3161 payload";
        let imprint_hash = Sha512::digest(stamped).to_vec();
        let tst_info = der_seq(&[
            der_int(&[1]),
            der_oid(OID_POLICY_TEST),
            der_seq(&[der_alg_no_params(OID_SHA512), der_octet(&imprint_hash)]),
            der_int(&[0x00, 0x88]),
            der_tlv(0x18, b"20260501120000Z"),
        ]);

        let token = build_generic_pqc_cms(
            &GenericCmsSpec {
                sig_alg_oid: OID_COMPOSITE_MLDSA65_ECDSA_P256_SHA512,
                content_type_oid: OID_TST_INFO,
                encap_content: Some(&tst_info),
                signed_bytes: &tst_info,
                digest_oid: OID_SHA512,
                signer_cert_der: &tsa_der,
                signer_serial: &[0x02],
                issuer_cn: "Sorane Composite Root CA",
            },
            |attrs| sign_composite_mldsa65_p256(&tsa_mldsa_sk, &tsa_p256_sk, attrs),
        );

        let tsa_opts = CertificateValidationOptions::new(VERIFY_TIME_UNIX, vec![root_der]);
        let tsa_validator =
            TimestampValidator::new(&tsa_opts).expect("build Composite TSA validator");

        let evidence = verify_timestamp_token(&token, stamped, Some(&tsa_validator));
        assert_eq!(evidence.check, SignatureCheck::Match, "{evidence:?}");
        assert_eq!(
            evidence.certificate_path.as_ref().map(|p| p.status),
            Some(CertificatePathStatus::Validated),
            "{evidence:?}"
        );

        // Locate the final OCTET STRING carrying the composite signature (3309 B ML-DSA-65 || DER ECDSA).
        let valid_sig = sign_composite_mldsa65_p256(
            &tsa_mldsa_sk,
            &tsa_p256_sk,
            &der_set(&[
                der_seq(&[der_oid(OID_CONTENT_TYPE), der_set(&[der_oid(OID_TST_INFO)])]),
                der_seq(&[
                    der_oid(OID_MESSAGE_DIGEST),
                    der_set(&[der_octet(&Sha512::digest(&tst_info))]),
                ]),
                der_seq(&[
                    der_oid(OID_SIGNING_CERT_V2),
                    der_set(&[der_seq(&[der_seq(&[der_seq(&[der_octet(
                        &Sha256::digest(&tsa_der),
                    )])])])]),
                ]),
            ]),
        );
        let sig_offset = token
            .windows(valid_sig.len())
            .rposition(|w| w == valid_sig.as_slice())
            .expect("composite signature present in CMS");

        // Flip a byte in the ML-DSA-65 half -> must fail
        let mut bad_pqc = token.clone();
        bad_pqc[sig_offset] ^= 0x01;
        assert_eq!(
            verify_timestamp_token(&bad_pqc, stamped, Some(&tsa_validator)).check,
            SignatureCheck::Mismatch
        );

        // Flip a byte in the ECDSA-P256 half (last byte of DER signature) -> must also fail
        let mut bad_trad = token;
        bad_trad[sig_offset + valid_sig.len() - 1] ^= 0x01;
        assert_eq!(
            verify_timestamp_token(&bad_trad, stamped, Some(&tsa_validator)).check,
            SignatureCheck::Mismatch
        );
    }
}
