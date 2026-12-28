// SPDX-License-Identifier: MIT OR Apache-2.0

//! End-to-end experimental PQC verification tests covering:
//! - Zero-dependency X.509 SHA-3 / SHAKE / PQC OID resolution (`sorane_xml::x509`)
//! - RFC 9881 X.509 ML-DSA-65 certificate path validation and KeyUsage checks
//! - RFC 9882 CMS ML-DSA-65 verification for RFC 3161 timestamps and PDF (PAdES),
//!   including SHA-2, SHA-3 (`SHA3-384`/`SHA3-512`), and RFC 8702 `SHAKE256`
//! - RFC 9909 / RFC 9814 SLH-DSA (`SHA2-128f`, `SHAKE-128f`, `SHA2-256f`) X.509 and
//!   RFC 3161 timestamp verification with `SHA-256` / `SHAKE128` / `SHAKE256`
//! - RFC 10073 / RFC 10082 Composite ML-DSA-65 + ECDSA-P256-SHA512 verification
//! - Experimental draft XMLDSig ML-DSA-65 and SLH-DSA verification with RFC 9231
//!   SHA-3 reference digests and XAdES `SigningCertificateV2`

use sorane_xml::x509::algorithm_oid_name;

#[test]
fn resolves_standard_pqc_algorithm_oids() {
    assert_eq!(
        algorithm_oid_name("2.16.840.1.101.3.4.3.10"),
        Some("ecdsa-with-SHA3-256")
    );
    assert_eq!(
        algorithm_oid_name("2.16.840.1.101.3.4.3.12"),
        Some("ecdsa-with-SHA3-512")
    );
    assert_eq!(
        algorithm_oid_name("2.16.840.1.101.3.4.3.15"),
        Some("rsassa-pkcs1-v1_5-with-SHA3-384")
    );
    assert_eq!(
        algorithm_oid_name("1.3.6.1.5.5.7.6.30"),
        Some("RSASSA-PSS-SHAKE128")
    );
    assert_eq!(
        algorithm_oid_name("1.3.6.1.5.5.7.6.31"),
        Some("RSASSA-PSS-SHAKE256")
    );
    assert_eq!(
        algorithm_oid_name("1.3.6.1.5.5.7.6.32"),
        Some("ecdsa-with-SHAKE128")
    );
    assert_eq!(
        algorithm_oid_name("1.3.6.1.5.5.7.6.33"),
        Some("ecdsa-with-SHAKE256")
    );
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
    use sha3::{
        Sha3_256, Sha3_384, Sha3_512, Shake128, Shake256,
        digest::{ExtendableOutput, Update},
    };
    use slh_dsa::{Sha2_128f, Sha2_256f, Shake128f, SigningKey as SlhSigningKey};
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
    const OID_SLH_DSA_SHA2_256F: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x19]; // 2.16.840.1.101.3.4.3.25
    const OID_SLH_DSA_SHAKE_128F: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x1B]; // 2.16.840.1.101.3.4.3.27
    const OID_COMPOSITE_MLDSA65_ECDSA_P256_SHA512: &[u8] =
        &[0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x06, 0x2D]; // 1.3.6.1.5.5.7.6.45
    const OID_SHA256: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01]; // 2.16.840.1.101.3.4.2.1
    const OID_SHA512: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x03]; // 2.16.840.1.101.3.4.2.3
    const OID_SHA3_256: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x08]; // 2.16.840.1.101.3.4.2.8
    const OID_SHA3_384: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x09]; // 2.16.840.1.101.3.4.2.9
    const OID_SHA3_512: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x0A]; // 2.16.840.1.101.3.4.2.10
    const OID_SHAKE128: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x0B]; // 2.16.840.1.101.3.4.2.11
    const OID_SHAKE256: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x0C]; // 2.16.840.1.101.3.4.2.12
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

    fn compute_test_digest(oid: &[u8], data: &[u8]) -> Vec<u8> {
        if oid == OID_SHA512 {
            Sha512::digest(data).to_vec()
        } else if oid == OID_SHA3_256 {
            Sha3_256::digest(data).to_vec()
        } else if oid == OID_SHA3_384 {
            Sha3_384::digest(data).to_vec()
        } else if oid == OID_SHA3_512 {
            Sha3_512::digest(data).to_vec()
        } else if oid == OID_SHAKE128 {
            let mut h = Shake128::default();
            h.update(data);
            let mut out = vec![0u8; 32];
            h.finalize_xof_into(&mut out);
            out
        } else if oid == OID_SHAKE256 {
            let mut h = Shake256::default();
            h.update(data);
            let mut out = vec![0u8; 64];
            h.finalize_xof_into(&mut out);
            out
        } else {
            Sha256::digest(data).to_vec()
        }
    }

    fn build_cms_signed_data(spec: &CmsSpec<'_>) -> Vec<u8> {
        let digest = compute_test_digest(spec.digest_oid, spec.signed_bytes);
        let digest_alg = der_alg_no_params(spec.digest_oid);

        let mut attr_list = vec![
            der_seq(&[
                der_oid(OID_CONTENT_TYPE),
                der_set(&[der_oid(spec.content_type_oid)]),
            ]),
            der_seq(&[der_oid(OID_MESSAGE_DIGEST), der_set(&[der_octet(&digest)])]),
        ];
        if spec.include_signing_cert_v2 {
            let cert_hash = compute_test_digest(spec.digest_oid, spec.signer_cert_der);
            let ess_cert_id_v2 = if spec.digest_oid == OID_SHA256 {
                der_seq(&[der_octet(&cert_hash)])
            } else {
                der_seq(&[digest_alg.clone(), der_octet(&cert_hash)])
            };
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
        let digest = compute_test_digest(spec.digest_oid, spec.signed_bytes);
        let digest_alg = der_alg_no_params(spec.digest_oid);
        let cert_hash = compute_test_digest(spec.digest_oid, spec.signer_cert_der);
        let ess_cert_id_v2 = if spec.digest_oid == OID_SHA256 {
            der_seq(&[der_octet(&cert_hash)])
        } else {
            der_seq(&[digest_alg.clone(), der_octet(&cert_hash)])
        };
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
                    der_set(&[der_seq(&[der_seq(&[der_seq(&[
                        der_alg_no_params(OID_SHA512),
                        der_octet(&Sha512::digest(&tsa_der)),
                    ])])])]),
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

    #[test]
    fn verifies_mldsa65_rfc3161_timestamp_with_sha3_and_shake256_and_enforces_policies() {
        let pki = build_pqc_pki();
        let stamped = b"Sorane ML-DSA-65 SHA-3 & SHAKE256 RFC 3161 payload";
        let tsa_opts =
            CertificateValidationOptions::new(VERIFY_TIME_UNIX, vec![pki.root_der.clone()]);
        let tsa_validator = TimestampValidator::new(&tsa_opts).expect("build TSA validator");

        // All >= 384-bit SHA-3 and SHAKE256 digests must verify end-to-end (imprint + CMS + SigningCertificateV2)
        for digest_oid in [OID_SHA3_384, OID_SHA3_512, OID_SHAKE256] {
            let imprint_hash = compute_test_digest(digest_oid, stamped);
            let tst_info = der_seq(&[
                der_int(&[1]),
                der_oid(OID_POLICY_TEST),
                der_seq(&[der_alg_no_params(digest_oid), der_octet(&imprint_hash)]),
                der_int(&[0x55]),
                der_tlv(0x18, b"20260501120000Z"),
            ]);
            let token = build_cms_signed_data(&CmsSpec {
                content_type_oid: OID_TST_INFO,
                encap_content: Some(&tst_info),
                signed_bytes: &tst_info,
                digest_oid,
                signer_cert_der: &pki.tsa_der,
                signer_serial: &[0x03],
                issuer_cn: "Sorane PQC Root CA",
                signer_sk: &pki.tsa_sk,
                include_signing_cert_v2: true,
            });
            let evidence = verify_timestamp_token(&token, stamped, Some(&tsa_validator));
            assert_eq!(evidence.check, SignatureCheck::Match, "{evidence:?}");
            assert_eq!(
                evidence.certificate_path.as_ref().map(|p| p.status),
                Some(CertificatePathStatus::Validated),
                "{evidence:?}"
            );
            assert_eq!(
                verify_timestamp_token(&token, b"tampered", Some(&tsa_validator)).check,
                SignatureCheck::Mismatch
            );
        }

        // SHA3-256 and SHAKE128 (256-bit) must be rejected as too weak for ML-DSA-65 (>= 384-bit)
        for weak_oid in [OID_SHA3_256, OID_SHAKE128] {
            let imprint_hash = compute_test_digest(weak_oid, stamped);
            let tst_info = der_seq(&[
                der_int(&[1]),
                der_oid(OID_POLICY_TEST),
                der_seq(&[der_alg_no_params(weak_oid), der_octet(&imprint_hash)]),
                der_int(&[0x56]),
                der_tlv(0x18, b"20260501120000Z"),
            ]);
            let token = build_cms_signed_data(&CmsSpec {
                content_type_oid: OID_TST_INFO,
                encap_content: Some(&tst_info),
                signed_bytes: &tst_info,
                digest_oid: weak_oid,
                signer_cert_der: &pki.tsa_der,
                signer_serial: &[0x03],
                issuer_cn: "Sorane PQC Root CA",
                signer_sk: &pki.tsa_sk,
                include_signing_cert_v2: true,
            });
            let evidence = verify_timestamp_token(&token, stamped, None);
            assert!(
                matches!(evidence.check, SignatureCheck::Unsupported(_)),
                "expected Unsupported for weak digest with ML-DSA-65, got {evidence:?}"
            );
        }

        // RFC 8702 Section 2: id-shake256 with ASN.1 NULL parameters must be rejected as malformed
        let imprint_hash = compute_test_digest(OID_SHAKE256, stamped);
        let shake256_with_null = der_seq(&[der_oid(OID_SHAKE256), der_tlv(0x05, &[])]);
        let bad_tst_info = der_seq(&[
            der_int(&[1]),
            der_oid(OID_POLICY_TEST),
            der_seq(&[shake256_with_null, der_octet(&imprint_hash)]),
            der_int(&[0x57]),
            der_tlv(0x18, b"20260501120000Z"),
        ]);
        let bad_token = build_cms_signed_data(&CmsSpec {
            content_type_oid: OID_TST_INFO,
            encap_content: Some(&bad_tst_info),
            signed_bytes: &bad_tst_info,
            digest_oid: OID_SHAKE256,
            signer_cert_der: &pki.tsa_der,
            signer_serial: &[0x03],
            issuer_cn: "Sorane PQC Root CA",
            signer_sk: &pki.tsa_sk,
            include_signing_cert_v2: true,
        });
        let bad_evidence = verify_timestamp_token(&bad_token, stamped, None);
        assert!(
            matches!(bad_evidence.check, SignatureCheck::Unavailable(_)),
            "expected Unavailable for SHAKE256 with NULL params, got {bad_evidence:?}"
        );
    }

    #[test]
    fn verifies_slhdsa_shake_128f_cms_and_xmldsig_with_rfc9814_shake_digests() {
        // Cross-algorithm PKI: fast ML-DSA-65 Root CA issuing SLH-DSA-SHAKE-128f leaf certificates.
        let root_sk = keypair_from_byte(0x81);
        let root_pk = root_sk.verifying_key().encode().as_slice().to_vec();
        let root_der = issue_mldsa65_cert(&CertSpec {
            serial: &[0x01],
            issuer_cn: "Sorane Hybrid PQC Root CA",
            subject_cn: "Sorane Hybrid PQC Root CA",
            subject_pk: &root_pk,
            issuer_pk: &root_pk,
            issuer_sk: &root_sk,
            is_ca: true,
            key_usage: (1, 0x06),
            eku: None,
        });

        let issue_mldsa_signed_leaf =
            |serial: &[u8], cn: &str, spki_oid: &[u8], subject_pk: &[u8], eku: (&[u8], bool)| {
                let version = der_tlv(0xA0, &der_int(&[2]));
                let sig_alg = der_alg_no_params(OID_ML_DSA_65);
                let validity = der_seq(&[
                    der_tlv(0x17, b"260101000000Z"),
                    der_tlv(0x17, b"271231235959Z"),
                ]);
                let spki = der_seq(&[der_alg_no_params(spki_oid), der_bit_string(subject_pk)]);
                let exts = vec![
                    der_ext(OID_BASIC_CONSTRAINTS, true, der_seq(&[])),
                    der_ext(OID_KEY_USAGE, true, der_tlv(0x03, &[7, 0x80])),
                    der_ext(OID_SKI, false, der_octet(&key_id(subject_pk))),
                    der_ext(OID_AKI, false, der_seq(&[der_tlv(0x80, &key_id(&root_pk))])),
                    der_ext(OID_EXT_KEY_USAGE, eku.1, der_seq(&[der_oid(eku.0)])),
                ];
                let tbs = der_seq(&[
                    version,
                    der_int(serial),
                    sig_alg.clone(),
                    der_name("Sorane Hybrid PQC Root CA"),
                    validity,
                    der_name(cn),
                    spki,
                    der_tlv(0xA3, &der_seq(&exts)),
                ]);
                let sig = sign_mldsa65(&root_sk, &tbs);
                der_seq(&[tbs, sig_alg, der_bit_string(&sig)])
            };

        let leaf_sk =
            SlhSigningKey::<Shake128f>::slh_keygen_internal(&[0x84; 16], &[0x85; 16], &[0x86; 16]);
        let leaf_pk = leaf_sk.as_ref().to_bytes().as_slice().to_vec();
        let tsa_der = issue_mldsa_signed_leaf(
            &[0x02],
            "Sorane SLH-DSA-SHAKE-128f TSA",
            OID_SLH_DSA_SHAKE_128F,
            &leaf_pk,
            (OID_EKU_TIMESTAMPING, true),
        );
        let doc_der = issue_mldsa_signed_leaf(
            &[0x03],
            "Sorane SLH-DSA-SHAKE-128f XML Signer",
            OID_SLH_DSA_SHAKE_128F,
            &leaf_pk,
            (OID_EKU_DOC_SIGNING, false),
        );

        // 1. RFC 9814 CMS / RFC 3161 with id-shake128 (32-byte XOF digest)
        let stamped = b"Sorane SLH-DSA-SHAKE-128f SHAKE128 payload";
        let tst_info = der_seq(&[
            der_int(&[1]),
            der_oid(OID_POLICY_TEST),
            der_seq(&[
                der_alg_no_params(OID_SHAKE128),
                der_octet(&compute_test_digest(OID_SHAKE128, stamped)),
            ]),
            der_int(&[0x11]),
            der_tlv(0x18, b"20260501120000Z"),
        ]);
        let token = build_generic_pqc_cms(
            &GenericCmsSpec {
                sig_alg_oid: OID_SLH_DSA_SHAKE_128F,
                content_type_oid: OID_TST_INFO,
                encap_content: Some(&tst_info),
                signed_bytes: &tst_info,
                digest_oid: OID_SHAKE128,
                signer_cert_der: &tsa_der,
                signer_serial: &[0x02],
                issuer_cn: "Sorane Hybrid PQC Root CA",
            },
            |attrs| {
                leaf_sk
                    .try_sign_with_context(attrs, &[], None)
                    .expect("SLH-DSA-SHAKE-128f cms sign")
                    .to_bytes()
                    .as_slice()
                    .to_vec()
            },
        );
        let tsa_validator = TimestampValidator::new(&CertificateValidationOptions::new(
            VERIFY_TIME_UNIX,
            vec![root_der.clone()],
        ))
        .expect("validator 128");
        let ev = verify_timestamp_token(&token, stamped, Some(&tsa_validator));
        assert_eq!(ev.check, SignatureCheck::Match, "{ev:?}");
        assert_eq!(
            ev.certificate_path.as_ref().map(|p| p.status),
            Some(CertificatePathStatus::Validated),
            "{ev:?}"
        );
        assert_eq!(
            verify_timestamp_token(&token, b"tampered", Some(&tsa_validator)).check,
            SignatureCheck::Mismatch
        );

        // 2. Draft XMLDSig with slh-dsa-shake-128f + SHA3-256 reference digest
        let doc_body = r#"<Document Id="doc1"><Title>SLH-DSA-SHAKE-128f XML</Title></Document>"#;
        let body_digest = STANDARD.encode(Sha3_256::digest(doc_body.as_bytes()));
        let signed_info_c14n = format!(
            concat!(
                r#"<SignedInfo xmlns="http://www.w3.org/2000/09/xmldsig#">"#,
                r#"<CanonicalizationMethod Algorithm="http://www.w3.org/TR/2001/REC-xml-c14n-20010315"></CanonicalizationMethod>"#,
                r#"<SignatureMethod Algorithm="http://www.w3.org/2026/08/xmldsig-more#slh-dsa-shake-128f"></SignatureMethod>"#,
                r##"<Reference URI="#doc1">"##,
                r#"<DigestMethod Algorithm="http://www.w3.org/2007/05/xmldsig-more#sha3-256"></DigestMethod>"#,
                r#"<DigestValue>{digest}</DigestValue>"#,
                r#"</Reference>"#,
                r#"</SignedInfo>"#
            ),
            digest = body_digest
        );
        let xml_sig = leaf_sk
            .try_sign_with_context(signed_info_c14n.as_bytes(), &[], None)
            .expect("SLH-DSA-SHAKE-128f xml sign")
            .to_bytes()
            .as_slice()
            .to_vec();
        let xml = format!(
            r##"<Envelope>{doc_body}<Signature xmlns="http://www.w3.org/2000/09/xmldsig#"><SignedInfo><CanonicalizationMethod Algorithm="http://www.w3.org/TR/2001/REC-xml-c14n-20010315"/><SignatureMethod Algorithm="http://www.w3.org/2026/08/xmldsig-more#slh-dsa-shake-128f"/><Reference URI="#doc1"><DigestMethod Algorithm="http://www.w3.org/2007/05/xmldsig-more#sha3-256"/><DigestValue>{body_digest}</DigestValue></Reference></SignedInfo><SignatureValue>{sig}</SignatureValue><KeyInfo><X509Data><X509Certificate>{cert}</X509Certificate></X509Data></KeyInfo></Signature></Envelope>"##,
            sig = STANDARD.encode(&xml_sig),
            cert = STANDARD.encode(&doc_der),
        );
        let doc_validator = CertificateValidator::new(&CertificateValidationOptions::new(
            VERIFY_TIME_UNIX,
            vec![root_der],
        ))
        .expect("doc validator");
        let [report] = verify_xml_signatures_with_trust(xml.as_bytes(), &doc_validator)
            .expect("verify SLH-DSA-SHAKE-128f XML")
            .try_into()
            .expect("one signature");
        assert!(report.integrity_matches(), "{report:?}");
        assert_eq!(
            report.signer_trust,
            SignerTrust::PathValidated,
            "{report:?}"
        );
    }

    #[test]
    fn verifies_experimental_slhdsa_xmldsig_with_sha3_and_xades() {
        let root_sk =
            SlhSigningKey::<Sha2_128f>::slh_keygen_internal(&[0xA1; 16], &[0xA2; 16], &[0xA3; 16]);
        let root_pk = root_sk.as_ref().to_bytes().as_slice().to_vec();
        let root_der = issue_generic_pqc_cert(
            &GenericCertSpec {
                alg_oid: OID_SLH_DSA_SHA2_128F,
                serial: &[0x01],
                issuer_cn: "Sorane SLH-DSA XML Root CA",
                subject_cn: "Sorane SLH-DSA XML Root CA",
                subject_pk: &root_pk,
                issuer_pk: &root_pk,
                is_ca: true,
                key_usage: (1, 0x06),
                eku: None,
            },
            |tbs| sign_slhdsa_128f(&root_sk, tbs),
        );
        let signer_sk =
            SlhSigningKey::<Sha2_128f>::slh_keygen_internal(&[0xA4; 16], &[0xA5; 16], &[0xA6; 16]);
        let signer_pk = signer_sk.as_ref().to_bytes().as_slice().to_vec();
        let signer_der = issue_generic_pqc_cert(
            &GenericCertSpec {
                alg_oid: OID_SLH_DSA_SHA2_128F,
                serial: &[0x02],
                issuer_cn: "Sorane SLH-DSA XML Root CA",
                subject_cn: "Sorane SLH-DSA XML Signer",
                subject_pk: &signer_pk,
                issuer_pk: &root_pk,
                is_ca: false,
                key_usage: (7, 0x80),
                eku: Some((OID_EKU_DOC_SIGNING, false)),
            },
            |tbs| sign_slhdsa_128f(&root_sk, tbs),
        );

        let doc_body = r#"<Document Id="doc1"><Title>SLH-DSA + SHA-3 XMLDSig</Title></Document>"#;
        let body_digest = STANDARD.encode(Sha3_512::digest(doc_body.as_bytes()));
        let cert_digest_sha3_384 = STANDARD.encode(Sha3_384::digest(&signer_der));

        let signed_props_c14n = format!(
            concat!(
                r#"<xades:SignedProperties xmlns="http://www.w3.org/2000/09/xmldsig#" xmlns:xades="http://uri.etsi.org/01903/v1.3.2#" Id="sp1">"#,
                r#"<xades:SignedSignatureProperties>"#,
                r#"<xades:SigningCertificateV2><xades:Cert><xades:CertDigest>"#,
                r#"<DigestMethod Algorithm="http://www.w3.org/2007/05/xmldsig-more#sha3-384"></DigestMethod>"#,
                r#"<DigestValue>{cert_digest}</DigestValue>"#,
                r#"</xades:CertDigest></xades:Cert></xades:SigningCertificateV2>"#,
                r#"</xades:SignedSignatureProperties>"#,
                r#"</xades:SignedProperties>"#
            ),
            cert_digest = cert_digest_sha3_384
        );
        let sp_digest = STANDARD.encode(Sha3_384::digest(signed_props_c14n.as_bytes()));

        let signed_info_c14n = format!(
            concat!(
                r#"<SignedInfo xmlns="http://www.w3.org/2000/09/xmldsig#">"#,
                r#"<CanonicalizationMethod Algorithm="http://www.w3.org/TR/2001/REC-xml-c14n-20010315"></CanonicalizationMethod>"#,
                r#"<SignatureMethod Algorithm="http://www.w3.org/2026/08/xmldsig-more#slh-dsa-sha2-128f"></SignatureMethod>"#,
                r##"<Reference URI="#doc1">"##,
                r#"<DigestMethod Algorithm="http://www.w3.org/2007/05/xmldsig-more#sha3-512"></DigestMethod>"#,
                r#"<DigestValue>{body_digest}</DigestValue>"#,
                r#"</Reference>"#,
                r##"<Reference Type="http://uri.etsi.org/01903#SignedProperties" URI="#sp1">"##,
                r#"<DigestMethod Algorithm="http://www.w3.org/2007/05/xmldsig-more#sha3-384"></DigestMethod>"#,
                r#"<DigestValue>{sp_digest}</DigestValue>"#,
                r#"</Reference>"#,
                r#"</SignedInfo>"#
            ),
            body_digest = body_digest,
            sp_digest = sp_digest
        );
        let sig_bytes = sign_slhdsa_128f(&signer_sk, signed_info_c14n.as_bytes());
        assert_eq!(sig_bytes.len(), 17_088);
        let sig_b64 = STANDARD.encode(&sig_bytes);
        let cert_b64 = STANDARD.encode(&signer_der);

        let xml = format!(
            r##"<Envelope>{doc_body}<Signature Id="sig1" xmlns="http://www.w3.org/2000/09/xmldsig#"><SignedInfo><CanonicalizationMethod Algorithm="http://www.w3.org/TR/2001/REC-xml-c14n-20010315"/><SignatureMethod Algorithm="http://www.w3.org/2026/08/xmldsig-more#slh-dsa-sha2-128f"/><Reference URI="#doc1"><DigestMethod Algorithm="http://www.w3.org/2007/05/xmldsig-more#sha3-512"/><DigestValue>{body_digest}</DigestValue></Reference><Reference Type="http://uri.etsi.org/01903#SignedProperties" URI="#sp1"><DigestMethod Algorithm="http://www.w3.org/2007/05/xmldsig-more#sha3-384"/><DigestValue>{sp_digest}</DigestValue></Reference></SignedInfo><SignatureValue>{sig_b64}</SignatureValue><KeyInfo><X509Data><X509Certificate>{cert_b64}</X509Certificate></X509Data></KeyInfo><Object><xades:QualifyingProperties xmlns:xades="http://uri.etsi.org/01903/v1.3.2#" Target="#sig1"><xades:SignedProperties Id="sp1"><xades:SignedSignatureProperties><xades:SigningCertificateV2><xades:Cert><xades:CertDigest><DigestMethod Algorithm="http://www.w3.org/2007/05/xmldsig-more#sha3-384"/><DigestValue>{cert_digest_sha3_384}</DigestValue></xades:CertDigest></xades:Cert></xades:SigningCertificateV2></xades:SignedSignatureProperties></xades:SignedProperties></xades:QualifyingProperties></Object></Signature></Envelope>"##
        );

        let opts = CertificateValidationOptions::new(VERIFY_TIME_UNIX, vec![root_der]);
        let validator = CertificateValidator::new(&opts).expect("build SLH-DSA XML validator");
        let [report] = verify_xml_signatures_with_trust(xml.as_bytes(), &validator)
            .expect("verify SLH-DSA XML")
            .try_into()
            .expect("one signature");
        assert!(report.integrity_matches(), "{report:?}");
        assert_eq!(
            report.xades_signer_certificate,
            Some(SignatureCheck::Match),
            "{report:?}"
        );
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
            Some("SLH-DSA-SHA2-128f")
        );

        // Tamper body -> SHA3-512 reference digest mismatch
        let tampered_body = xml.replace("SLH-DSA + SHA-3 XMLDSig", "Tampered XML");
        let [bad_body] = verify_xml_signatures_with_trust(tampered_body.as_bytes(), &validator)
            .expect("verify tampered SLH-DSA XML")
            .try_into()
            .expect("one signature");
        assert_eq!(bad_body.signature_value, SignatureCheck::Match);
        assert_eq!(bad_body.references[0].digest, SignatureCheck::Mismatch);
        assert!(!bad_body.integrity_matches());

        // Tamper SLH-DSA signature -> signature mismatch
        let mut flipped_sig = sig_bytes;
        flipped_sig[0] ^= 0x01;
        let bad_sig_xml = xml.replace(&sig_b64, &STANDARD.encode(&flipped_sig));
        let [bad_sig] = verify_xml_signatures_with_trust(bad_sig_xml.as_bytes(), &validator)
            .expect("verify bad SLH-DSA sig")
            .try_into()
            .expect("one signature");
        assert_eq!(bad_sig.signature_value, SignatureCheck::Mismatch);
    }

    #[test]
    fn verifies_experimental_slhdsa_sha2_256f_max_size_xmldsig_and_policy() {
        // Exercises the largest FIPS 205 signature (49,856 B, ~66.5 KiB Base64) and >50 KiB X.509 cert
        let root_sk =
            SlhSigningKey::<Sha2_256f>::slh_keygen_internal(&[0xB1; 32], &[0xB2; 32], &[0xB3; 32]);
        let root_pk = root_sk.as_ref().to_bytes().as_slice().to_vec();
        let root_der = issue_generic_pqc_cert(
            &GenericCertSpec {
                alg_oid: OID_SLH_DSA_SHA2_256F,
                serial: &[0x01],
                issuer_cn: "Sorane SLH-DSA-256f XML Root CA",
                subject_cn: "Sorane SLH-DSA-256f XML Root CA",
                subject_pk: &root_pk,
                issuer_pk: &root_pk,
                is_ca: true,
                key_usage: (1, 0x06),
                eku: None,
            },
            |tbs| {
                root_sk
                    .try_sign_with_context(tbs, &[], None)
                    .expect("root sign")
                    .to_bytes()
                    .as_slice()
                    .to_vec()
            },
        );
        let signer_sk =
            SlhSigningKey::<Sha2_256f>::slh_keygen_internal(&[0xB4; 32], &[0xB5; 32], &[0xB6; 32]);
        let signer_pk = signer_sk.as_ref().to_bytes().as_slice().to_vec();
        let signer_der = issue_generic_pqc_cert(
            &GenericCertSpec {
                alg_oid: OID_SLH_DSA_SHA2_256F,
                serial: &[0x02],
                issuer_cn: "Sorane SLH-DSA-256f XML Root CA",
                subject_cn: "Sorane SLH-DSA-256f XML Signer",
                subject_pk: &signer_pk,
                issuer_pk: &root_pk,
                is_ca: false,
                key_usage: (7, 0x80),
                eku: Some((OID_EKU_DOC_SIGNING, false)),
            },
            |tbs| {
                root_sk
                    .try_sign_with_context(tbs, &[], None)
                    .expect("signer cert sign")
                    .to_bytes()
                    .as_slice()
                    .to_vec()
            },
        );
        assert!(signer_der.len() > 50_000);

        let doc_body =
            r#"<Document Id="doc1"><Title>Max-Size SLH-DSA-SHA2-256f</Title></Document>"#;
        let body_digest = STANDARD.encode(Sha3_512::digest(doc_body.as_bytes()));
        let signed_info_c14n = format!(
            concat!(
                r#"<SignedInfo xmlns="http://www.w3.org/2000/09/xmldsig#">"#,
                r#"<CanonicalizationMethod Algorithm="http://www.w3.org/TR/2001/REC-xml-c14n-20010315"></CanonicalizationMethod>"#,
                r#"<SignatureMethod Algorithm="http://www.w3.org/2026/08/xmldsig-more#slh-dsa-sha2-256f"></SignatureMethod>"#,
                r##"<Reference URI="#doc1">"##,
                r#"<DigestMethod Algorithm="http://www.w3.org/2007/05/xmldsig-more#sha3-512"></DigestMethod>"#,
                r#"<DigestValue>{digest}</DigestValue>"#,
                r#"</Reference>"#,
                r#"</SignedInfo>"#
            ),
            digest = body_digest
        );
        let sig_bytes = signer_sk
            .try_sign_with_context(signed_info_c14n.as_bytes(), &[], None)
            .expect("SLH-DSA-SHA2-256f sign")
            .to_bytes()
            .as_slice()
            .to_vec();
        assert_eq!(sig_bytes.len(), 49_856);
        let sig_b64 = STANDARD.encode(&sig_bytes);
        let cert_b64 = STANDARD.encode(&signer_der);

        let xml = format!(
            r##"<Envelope>{doc_body}<Signature xmlns="http://www.w3.org/2000/09/xmldsig#"><SignedInfo><CanonicalizationMethod Algorithm="http://www.w3.org/TR/2001/REC-xml-c14n-20010315"/><SignatureMethod Algorithm="http://www.w3.org/2026/08/xmldsig-more#slh-dsa-sha2-256f"/><Reference URI="#doc1"><DigestMethod Algorithm="http://www.w3.org/2007/05/xmldsig-more#sha3-512"/><DigestValue>{body_digest}</DigestValue></Reference></SignedInfo><SignatureValue>{sig_b64}</SignatureValue><KeyInfo><X509Data><X509Certificate>{cert_b64}</X509Certificate></X509Data></KeyInfo></Signature></Envelope>"##
        );

        let opts = CertificateValidationOptions::new(VERIFY_TIME_UNIX, vec![root_der]);
        let validator = CertificateValidator::new(&opts).expect("build 256f validator");
        let [report] = verify_xml_signatures_with_trust(xml.as_bytes(), &validator)
            .expect("verify SLH-DSA-SHA2-256f XML")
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
            Some("SLH-DSA-SHA2-256f")
        );

        // RFC 9814 policy: SHA3-384 (< 512-bit) must be rejected for 256f before signature check
        let stamped = b"Sorane 256f weak digest policy check";
        let tst_info = der_seq(&[
            der_int(&[1]),
            der_oid(OID_POLICY_TEST),
            der_seq(&[
                der_alg_no_params(OID_SHA3_384),
                der_octet(&compute_test_digest(OID_SHA3_384, stamped)),
            ]),
            der_int(&[0x22]),
            der_tlv(0x18, b"20260501120000Z"),
        ]);
        let weak_token = build_generic_pqc_cms(
            &GenericCmsSpec {
                sig_alg_oid: OID_SLH_DSA_SHA2_256F,
                content_type_oid: OID_TST_INFO,
                encap_content: Some(&tst_info),
                signed_bytes: &tst_info,
                digest_oid: OID_SHA3_384,
                signer_cert_der: &signer_der,
                signer_serial: &[0x02],
                issuer_cn: "Sorane SLH-DSA-256f XML Root CA",
            },
            |_| vec![0u8; 49_856],
        );
        let weak = verify_timestamp_token(&weak_token, stamped, None);
        assert!(
            matches!(weak.check, SignatureCheck::Unsupported(_)),
            "expected Unsupported for SHA3-384 with SLH-DSA-SHA2-256f, got {weak:?}"
        );
    }

    #[cfg(feature = "pdf-signature-verification")]
    fn flip_one_pdf_cms_hex_nibble(pdf: &[u8]) -> Vec<u8> {
        let marker = b"/Contents";
        let mut pos = 0;
        let (hex_start, hex_end) = loop {
            let rel = pdf[pos..]
                .windows(marker.len())
                .position(|w| w == marker)
                .expect("missing /Contents");
            let mut cursor = pos + rel + marker.len();
            while cursor < pdf.len() && pdf[cursor].is_ascii_whitespace() {
                cursor += 1;
            }
            if pdf.get(cursor) == Some(&b'<') {
                let start = cursor + 1;
                let end = start + pdf[start..].iter().position(|&b| b == b'>').unwrap();
                break (start, end);
            }
            pos = cursor;
        };
        let raw_cms = hex::decode(&pdf[hex_start..hex_end]).expect("valid hex CMS");
        // Parse outer DER TLV length so we mutate inside the actual CMS signature value, not zero padding.
        assert_eq!(raw_cms[0], 0x30);
        let len_byte = raw_cms[1];
        let der_len = if len_byte < 0x80 {
            2 + len_byte as usize
        } else {
            let count = (len_byte & 0x7f) as usize;
            let mut val = 0usize;
            for &b in &raw_cms[2..2 + count] {
                val = (val << 8) | (b as usize);
            }
            2 + count + val
        };
        let mut tampered = pdf.to_vec();
        let target = hex_start + 2 * (der_len - 5);
        tampered[target] = if tampered[target] == b'0' { b'1' } else { b'0' };
        tampered
    }

    /// Cross-implementation interoperability test against independently generated
    /// .NET 10 / OpenSSL 3.5+ ML-DSA-65 PDF fixtures from io7/FreePDF (MIT).
    #[cfg(feature = "pdf-signature-verification")]
    #[test]
    fn verifies_freepdf_interop_mldsa65_pades_lt_and_document_timestamp() {
        use sorane_xml::security_audit::{SecurityFindingCode, audit_pdf_security};
        use sorane_xml::signature::SignatureValidation;
        use sorane_xml::signature::pdf::{
            PdfCoverage, PdfRevisionPostUpdate, verify_pdf_signatures,
        };
        use sorane_xml::signature::pki::{CertificatePathStatus, RevocationStatus};

        const MLDSA_PDF: &[u8] = include_bytes!("signature-fixtures/pqc-interop/mldsa65.pdf");
        const MLDSA_TS_PDF: &[u8] =
            include_bytes!("signature-fixtures/pqc-interop/mldsa65-document-timestamp.pdf");
        const MLDSA_ROOT: &[u8] = include_bytes!("signature-fixtures/pqc-interop/mldsa65-root.cer");
        // 2026-12-15T12:00:00Z (inside fixture validity window 2026-12-04..2036-12-01)
        const INTEROP_TIME_UNIX: u64 = 1_797_336_000;

        let mut opts =
            CertificateValidationOptions::new(INTEROP_TIME_UNIX, vec![MLDSA_ROOT.to_vec()]);
        opts.require_revocation = true;
        let signer = CertificateValidator::new(&opts).expect("ML-DSA-65 validator");

        let [report] = verify_pdf_signatures(
            MLDSA_PDF,
            SignatureValidation {
                signer: Some(&signer),
                tsa: None,
            },
        )
        .expect("verify FreePDF ML-DSA-65 PDF")
        .try_into()
        .expect("one PDF signature");

        assert_eq!(report.sub_filter, "ETSI.CAdES.detached");
        assert!(!report.document_timestamp);
        assert_eq!(report.check, SignatureCheck::Match, "{report:?}");
        assert_eq!(report.coverage, PdfCoverage::EarlierRevision);
        assert_eq!(
            report.post_signature_update,
            Some(PdfRevisionPostUpdate::LtvOnly),
            "{report:?}"
        );
        assert_eq!(
            report.signer_trust,
            SignerTrust::PathValidated,
            "{report:?}"
        );
        let path = report
            .certificate_path
            .as_ref()
            .expect("validated ML-DSA-65 path");
        assert_eq!(path.status, CertificatePathStatus::Validated);
        assert_eq!(path.revocation, RevocationStatus::Good);
        assert_eq!(path.chain.len(), 3);
        let pades = report.pades_ltv.as_ref().expect("PAdES-LT metadata");
        assert_eq!(pades.profile, "PAdES-LT");
        assert_eq!(pades.dss_certs_count, 2);
        assert_eq!(pades.dss_crls_count, 2);
        assert_eq!(
            report.embedded_certificates[0]
                .identity
                .signature_algorithm
                .as_deref(),
            Some("ML-DSA-65")
        );

        // Security audit must treat the pure /DSS incremental update as safe (no shadow attack FP).
        let audit = audit_pdf_security(MLDSA_PDF);
        assert!(
            audit.safe,
            "unexpected audit findings: {:?}",
            audit.findings
        );
        assert!(
            !audit
                .findings
                .iter()
                .any(|f| f.code == SecurityFindingCode::PdfShadowUpdateRisk)
        );

        // Mutating one nibble of the CMS signature value must fail verification.
        let tampered_sig = flip_one_pdf_cms_hex_nibble(MLDSA_PDF);
        let [bad_sig] = verify_pdf_signatures(&tampered_sig, SignatureValidation::default())
            .expect("verify tampered ML-DSA-65 PDF")
            .try_into()
            .expect("one signature");
        assert_eq!(bad_sig.check, SignatureCheck::Mismatch);

        // Document timestamp PDF (ETSI.RFC3161) signed with ML-DSA-65.
        let tsa_opts =
            CertificateValidationOptions::new(INTEROP_TIME_UNIX, vec![MLDSA_ROOT.to_vec()]);
        let tsa = TimestampValidator::new(&tsa_opts).expect("ML-DSA-65 TSA validator");
        let [ts_report] = verify_pdf_signatures(
            MLDSA_TS_PDF,
            SignatureValidation {
                signer: None,
                tsa: Some(&tsa),
            },
        )
        .expect("verify FreePDF ML-DSA-65 DocTimeStamp PDF")
        .try_into()
        .expect("one DocTimeStamp");
        assert!(ts_report.document_timestamp);
        assert_eq!(ts_report.sub_filter, "ETSI.RFC3161");
        assert_eq!(ts_report.check, SignatureCheck::Match, "{ts_report:?}");
        assert_eq!(
            ts_report.post_signature_update,
            Some(PdfRevisionPostUpdate::LtvOnly)
        );
        let stamp = ts_report.timestamp.as_ref().expect("DocTimeStamp evidence");
        assert_eq!(stamp.check, SignatureCheck::Match);
        assert!(stamp.generation_time_unix_seconds.is_some());
        let ts_path = stamp
            .certificate_path
            .as_ref()
            .expect("validated TSA certificate path");
        assert_eq!(ts_path.status, CertificatePathStatus::Validated);
        assert_eq!(ts_path.chain.len(), 3);
        assert_eq!(
            ts_path.chain[0].subject,
            "CN=FreePDF test time-stamp authority"
        );
        // FreePDF DocTimeStamp fixtures embed /DSS/Certs only (no CRLs), so revocation is Unknown
        // and trusted_interval() conservatively remains None.
        assert_eq!(ts_path.revocation, RevocationStatus::Unknown);
        assert!(stamp.trusted_interval().is_none());
        assert!(audit_pdf_security(MLDSA_TS_PDF).safe);

        // Appending a page-tree rewrite after a PAdES-LT /DSS update must still be flagged as a shadow attack.
        let mut shadowed = MLDSA_PDF.to_vec();
        shadowed.extend_from_slice(
            b"\n3 0 obj\n<< /Type /Pages /Kids [99 0 R] /Count 1 >>\nendobj\n%%EOF\n",
        );
        let shadow_audit = audit_pdf_security(&shadowed);
        assert!(!shadow_audit.safe);
        assert!(
            shadow_audit
                .findings
                .iter()
                .any(|f| f.code == SecurityFindingCode::PdfShadowUpdateRisk)
        );
    }

    /// Cross-implementation interoperability test against independently generated
    /// .NET 10 / OpenSSL 3.5+ SLH-DSA-SHA2-128s PDF fixtures from io7/FreePDF (MIT).
    #[cfg(feature = "pdf-signature-verification")]
    #[test]
    fn verifies_freepdf_interop_slhdsa_sha2_128s_pades_lt_and_document_timestamp() {
        use sorane_xml::security_audit::{SecurityFindingCode, audit_pdf_security};
        use sorane_xml::signature::SignatureValidation;
        use sorane_xml::signature::pdf::{
            PdfCoverage, PdfRevisionPostUpdate, verify_pdf_signatures,
        };
        use sorane_xml::signature::pki::{CertificatePathStatus, RevocationStatus};

        const SLHDSA_PDF: &[u8] =
            include_bytes!("signature-fixtures/pqc-interop/slhdsa-sha2-128s.pdf");
        const SLHDSA_TS_PDF: &[u8] = include_bytes!(
            "signature-fixtures/pqc-interop/slhdsa-sha2-128s-document-timestamp.pdf"
        );
        const SLHDSA_ROOT: &[u8] =
            include_bytes!("signature-fixtures/pqc-interop/slhdsa-sha2-128s-root.cer");
        const INTEROP_TIME_UNIX: u64 = 1_797_336_000;

        let mut opts =
            CertificateValidationOptions::new(INTEROP_TIME_UNIX, vec![SLHDSA_ROOT.to_vec()]);
        opts.require_revocation = true;
        let signer = CertificateValidator::new(&opts).expect("SLH-DSA-SHA2-128s validator");

        let [report] = verify_pdf_signatures(
            SLHDSA_PDF,
            SignatureValidation {
                signer: Some(&signer),
                tsa: None,
            },
        )
        .expect("verify FreePDF SLH-DSA-SHA2-128s PDF")
        .try_into()
        .expect("one PDF signature");

        assert_eq!(report.sub_filter, "ETSI.CAdES.detached");
        assert!(!report.document_timestamp);
        assert_eq!(report.check, SignatureCheck::Match, "{report:?}");
        assert_eq!(report.coverage, PdfCoverage::EarlierRevision);
        assert_eq!(
            report.post_signature_update,
            Some(PdfRevisionPostUpdate::LtvOnly),
            "{report:?}"
        );
        assert_eq!(
            report.signer_trust,
            SignerTrust::PathValidated,
            "{report:?}"
        );
        let path = report
            .certificate_path
            .as_ref()
            .expect("validated SLH-DSA path");
        assert_eq!(path.status, CertificatePathStatus::Validated);
        assert_eq!(path.revocation, RevocationStatus::Good);
        assert_eq!(path.chain.len(), 3);
        let pades = report.pades_ltv.as_ref().expect("PAdES-LT metadata");
        assert_eq!(pades.profile, "PAdES-LT");
        assert_eq!(pades.dss_certs_count, 2);
        assert_eq!(pades.dss_crls_count, 2);
        assert_eq!(
            report.embedded_certificates[0]
                .identity
                .signature_algorithm
                .as_deref(),
            Some("SLH-DSA-SHA2-128s")
        );

        let audit = audit_pdf_security(SLHDSA_PDF);
        assert!(
            audit.safe,
            "unexpected audit findings: {:?}",
            audit.findings
        );
        assert!(
            !audit
                .findings
                .iter()
                .any(|f| f.code == SecurityFindingCode::PdfShadowUpdateRisk)
        );

        let tampered_sig = flip_one_pdf_cms_hex_nibble(SLHDSA_PDF);
        let [bad_sig] = verify_pdf_signatures(&tampered_sig, SignatureValidation::default())
            .expect("verify tampered SLH-DSA PDF")
            .try_into()
            .expect("one signature");
        assert_eq!(bad_sig.check, SignatureCheck::Mismatch);

        // Document timestamp PDF (ETSI.RFC3161) signed with SLH-DSA-SHA2-128s.
        let tsa_opts =
            CertificateValidationOptions::new(INTEROP_TIME_UNIX, vec![SLHDSA_ROOT.to_vec()]);
        let tsa = TimestampValidator::new(&tsa_opts).expect("SLH-DSA TSA validator");
        let [ts_report] = verify_pdf_signatures(
            SLHDSA_TS_PDF,
            SignatureValidation {
                signer: None,
                tsa: Some(&tsa),
            },
        )
        .expect("verify FreePDF SLH-DSA-SHA2-128s DocTimeStamp PDF")
        .try_into()
        .expect("one DocTimeStamp");
        assert!(ts_report.document_timestamp);
        assert_eq!(ts_report.sub_filter, "ETSI.RFC3161");
        assert_eq!(ts_report.check, SignatureCheck::Match, "{ts_report:?}");
        assert_eq!(
            ts_report.post_signature_update,
            Some(PdfRevisionPostUpdate::LtvOnly)
        );
        let stamp = ts_report.timestamp.as_ref().expect("DocTimeStamp evidence");
        assert_eq!(stamp.check, SignatureCheck::Match);
        assert!(stamp.generation_time_unix_seconds.is_some());
        let ts_path = stamp
            .certificate_path
            .as_ref()
            .expect("validated TSA certificate path");
        assert_eq!(ts_path.status, CertificatePathStatus::Validated);
        assert_eq!(ts_path.chain.len(), 3);
        assert_eq!(
            ts_path.chain[0].subject,
            "CN=FreePDF test time-stamp authority"
        );
        assert_eq!(ts_path.revocation, RevocationStatus::Unknown);
        assert!(stamp.trusted_interval().is_none());
        assert!(audit_pdf_security(SLHDSA_TS_PDF).safe);
    }

    #[cfg(all(feature = "pdf-signature-verification", feature = "cli"))]
    #[test]
    fn cli_verifies_freepdf_pqc_pades_lt_fixtures() {
        let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/signature-fixtures/pqc-interop");
        for (pdf, root) in [
            ("mldsa65.pdf", "mldsa65-root.cer"),
            ("slhdsa-sha2-128s.pdf", "slhdsa-sha2-128s-root.cer"),
        ] {
            let output = std::process::Command::new(env!("CARGO_BIN_EXE_sorane-xml"))
                .args([
                    "verify",
                    dir.join(pdf).to_str().unwrap(),
                    "--trust-anchor",
                    dir.join(root).to_str().unwrap(),
                    "--require-revocation",
                    "--at",
                    "1797336000",
                    "--format",
                    "summary",
                ])
                .output()
                .expect("run sorane-xml verify");
            assert!(
                output.status.success(),
                "{pdf} failed: stdout={} stderr={}",
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            );
            let stdout = String::from_utf8_lossy(&output.stdout);
            assert!(stdout.contains("PASS [pdf]"), "{stdout}");
        }
    }

    #[cfg(feature = "pdf-signature-verification")]
    #[test]
    fn verifies_generated_pqc_demo_pdfs() {
        use sorane_xml::security_audit::audit_pdf_security;
        use sorane_xml::signature::SignatureValidation;
        use sorane_xml::signature::pdf::{PdfCoverage, verify_pdf_signatures};
        use sorane_xml::signature::pki::{CertificatePathStatus, RevocationStatus};

        let demo_dir =
            std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../examples/pqc-pdf-demo");
        if !demo_dir.exists() {
            return;
        }
        // 2026-12-28T06:00:00Z (inside 2026-01-01..2036-01-01 demo PKI validity window)
        const DEMO_VERIFY_TIME: u64 = 1_798_437_600;

        // 1. ML-DSA-65 PAdES-T + ML-DSA-65 CRL + ML-DSA-65 RFC 3161 SHA3-512 timestamp
        let mldsa_pdf = std::fs::read(demo_dir.join("mldsa65-pades-t.pdf")).unwrap();
        let mldsa_root = std::fs::read(demo_dir.join("mldsa65-root.der")).unwrap();
        let mldsa_crl = std::fs::read(demo_dir.join("mldsa65-root.crl")).unwrap();
        let mut mldsa_opts = CertificateValidationOptions::new(DEMO_VERIFY_TIME, vec![mldsa_root]);
        mldsa_opts.crls.push(mldsa_crl);
        mldsa_opts.require_revocation = true;
        let signer = CertificateValidator::new(&mldsa_opts).unwrap();
        let tsa = TimestampValidator::new(&mldsa_opts).unwrap();
        let [report] = verify_pdf_signatures(
            &mldsa_pdf,
            SignatureValidation {
                signer: Some(&signer),
                tsa: Some(&tsa),
            },
        )
        .unwrap()
        .try_into()
        .unwrap();
        assert_eq!(report.coverage, PdfCoverage::CurrentRevision);
        assert_eq!(report.check, SignatureCheck::Match);
        assert_eq!(report.signer_trust, SignerTrust::PathValidated);
        assert_eq!(
            report.certificate_path.as_ref().map(|p| p.revocation),
            Some(RevocationStatus::Good)
        );
        assert!(
            report
                .timestamp
                .as_ref()
                .and_then(|t| t.trusted_interval())
                .is_some()
        );
        assert_eq!(
            report.pades_ltv.as_ref().map(|l| l.profile.as_str()),
            Some("PAdES-T")
        );
        assert!(audit_pdf_security(&mldsa_pdf).safe);

        // Tampering signed PDF body bytes must break the ML-DSA-65 document signature.
        let mut tampered_body = mldsa_pdf.clone();
        let marker = b"SORANE";
        let pos = tampered_body
            .windows(marker.len())
            .position(|w| w == marker)
            .expect("banner title present");
        tampered_body[pos..pos + marker.len()].copy_from_slice(b"TAMPER");
        let [bad_body] = verify_pdf_signatures(&tampered_body, SignatureValidation::default())
            .unwrap()
            .try_into()
            .unwrap();
        assert_eq!(bad_body.check, SignatureCheck::Mismatch);

        // Tampering 1 nibble near the end of the CMS mutates the unsignedAttrs RFC 3161 timestamp.
        let tampered_ts = flip_one_pdf_cms_hex_nibble(&mldsa_pdf);
        let [bad_ts] = verify_pdf_signatures(&tampered_ts, SignatureValidation::default())
            .unwrap()
            .try_into()
            .unwrap();
        assert_eq!(
            bad_ts.timestamp.as_ref().map(|t| &t.check),
            Some(&SignatureCheck::Mismatch)
        );

        // 2. SLH-DSA-SHA2-128f + SHA3-256 PAdES-B
        let slh_pdf = std::fs::read(demo_dir.join("slhdsa-sha2-128f-pades-b.pdf")).unwrap();
        let slh_root = std::fs::read(demo_dir.join("slhdsa-sha2-128f-root.der")).unwrap();
        let slh_opts = CertificateValidationOptions::new(DEMO_VERIFY_TIME, vec![slh_root]);
        let slh_val = CertificateValidator::new(&slh_opts).unwrap();
        let [slh_report] = verify_pdf_signatures(
            &slh_pdf,
            SignatureValidation {
                signer: Some(&slh_val),
                tsa: None,
            },
        )
        .unwrap()
        .try_into()
        .unwrap();
        assert_eq!(slh_report.coverage, PdfCoverage::CurrentRevision);
        assert_eq!(slh_report.check, SignatureCheck::Match);
        assert_eq!(slh_report.signer_trust, SignerTrust::PathValidated);
        assert_eq!(
            slh_report.certificate_path.as_ref().map(|p| p.status),
            Some(CertificatePathStatus::Validated)
        );
        assert!(audit_pdf_security(&slh_pdf).safe);

        // 3. Composite ML-DSA-65 + ECDSA-P256-SHA512 PAdES-B
        let comp_pdf =
            std::fs::read(demo_dir.join("composite-mldsa65-ecdsa-p256-pades-b.pdf")).unwrap();
        let comp_root =
            std::fs::read(demo_dir.join("composite-mldsa65-ecdsa-p256-root.der")).unwrap();
        let comp_opts = CertificateValidationOptions::new(DEMO_VERIFY_TIME, vec![comp_root]);
        let comp_val = CertificateValidator::new(&comp_opts).unwrap();
        let [comp_report] = verify_pdf_signatures(
            &comp_pdf,
            SignatureValidation {
                signer: Some(&comp_val),
                tsa: None,
            },
        )
        .unwrap()
        .try_into()
        .unwrap();
        assert_eq!(comp_report.coverage, PdfCoverage::CurrentRevision);
        assert_eq!(comp_report.check, SignatureCheck::Match);
        assert_eq!(comp_report.signer_trust, SignerTrust::PathValidated);
        assert!(audit_pdf_security(&comp_pdf).safe);
    }
}
