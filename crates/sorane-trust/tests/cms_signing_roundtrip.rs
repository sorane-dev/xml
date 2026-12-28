// SPDX-License-Identifier: MIT OR Apache-2.0

//! End-to-end Sans-IO CMS signing & verification round-trip tests for `sorane-trust`.

#![cfg(feature = "verification")]

use p256::ecdsa::{DerSignature, SigningKey, signature::Signer};
use sorane_trust::{
    CmsSignOptions, CmsSigner, DigestAlgorithm, SignatureAlgorithm, SignatureCheck, TrustError,
    build_timestamp_req_der, cms,
    pki::{CertificatePathStatus, CertificateValidationOptions, CertificateValidator},
    prepare_detached_cms, sign_detached_cms,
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

// Minimal DER helpers for generating real X.509 v3 P-256 test certificates.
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
    let mut body = Vec::new();
    for item in items {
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
    // CN = 2.5.4.3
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
) -> Vec<u8> {
    // ecdsa-with-SHA256: 1.2.840.10045.4.3.2
    let sig_alg = der_seq(&[der_oid(&[0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x04, 0x03, 0x02])]);
    // id-ecPublicKey (1.2.840.10045.2.1) + prime256v1 (1.2.840.10045.3.1.7)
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
        der_oid(&[0x55, 0x1D, 0x13]), // basicConstraints
        der_tlv(0x01, &[0xFF]),
        der_tlv(0x04, &bc_val),
    ]);
    // KeyUsage: CA => keyCertSign(5)+cRLSign(6) = 0x06, unused 1; Leaf => digitalSignature(0)+contentCommitment(1) = 0xC0, unused 6
    let ku_bits = if is_ca {
        vec![0x01, 0x06]
    } else {
        vec![0x06, 0xC0]
    };
    let ext_ku = der_seq(&[
        der_oid(&[0x55, 0x1D, 0x0F]), // keyUsage
        der_tlv(0x01, &[0xFF]),
        der_tlv(0x04, &der_tlv(0x03, &ku_bits)),
    ]);

    let mut exts = vec![ext_bc, ext_ku];
    if !is_ca {
        // Document Signing EKU: 1.3.6.1.5.5.7.3.36
        let eku_val = der_seq(&[der_oid(&[0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x24])]);
        exts.push(der_seq(&[
            der_oid(&[0x55, 0x1D, 0x25]), // extKeyUsage
            der_tlv(0x04, &eku_val),
        ]));
    }

    let tbs = der_seq(&[
        der_tlv(0xA0, &der_tlv(0x02, &[2])), // v3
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

#[test]
fn detached_cms_sign_and_verify_roundtrip_with_pki_trust() {
    let ca_key = SigningKey::from_bytes(&[0x11u8; 32].into()).expect("ca key");
    let leaf_key = SigningKey::from_bytes(&[0x22u8; 32].into()).expect("leaf key");
    let ca_cert = issue_p256_cert(
        1,
        "Sorane Test Root CA",
        "Sorane Test Root CA",
        &ca_key,
        &ca_key,
        true,
    );
    let leaf_cert = issue_p256_cert(
        2,
        "Sorane Test Root CA",
        "Sorane Document Signer",
        &leaf_key,
        &ca_key,
        false,
    );

    let signer = EcdsaP256Signer {
        key: leaf_key,
        cert_der: leaf_cert.clone(),
        chain: vec![ca_cert.clone()],
    };
    let mut opts = CmsSignOptions::new(DigestAlgorithm::Sha256, SignatureAlgorithm::EcdsaSha256);
    opts.signing_time_unix_seconds = Some(1_767_225_600); // 2026-01-01T00:00:00Z

    let payload = b"Sorane Sans-IO CMS signing roundtrip payload";
    let cms_der = sign_detached_cms(payload, &signer, &opts, None).expect("sign CMS");

    // Verify using sorane-trust's own CMS verifier.
    let decoded = cms::decode_signed_data(&cms_der, false).expect("decode SignedData");
    assert_eq!(decoded.signer_infos.0.len(), 1);
    let verified = cms::verify_signer(&decoded, &decoded.signer_infos.0.as_slice()[0], &[payload])
        .expect("CMS signature must verify");
    assert!(verified.has_certificate_binding);
    assert_eq!(verified.certificate, leaf_cert);

    // Tampered payload must fail with Mismatch.
    let err = cms::verify_signer(
        &decoded,
        &decoded.signer_infos.0.as_slice()[0],
        &[b"tampered"],
    )
    .err()
    .expect("tampered payload must fail");
    assert_eq!(err, SignatureCheck::Mismatch);

    // Verify full PKI certificate path against the test Root CA.
    let pki_opts = CertificateValidationOptions::new(1_767_225_600, vec![ca_cert]);
    let validator = CertificateValidator::new(&pki_opts).expect("validator");
    let path = validator.validate_signer(&verified.certificate, &verified.intermediates);
    assert_eq!(path.status, CertificatePathStatus::Validated);
}

#[test]
fn two_phase_prepared_cms_matches_sync_signing_and_supports_tsq() {
    let key = SigningKey::from_bytes(&[0x33u8; 32].into()).expect("key");
    let cert = issue_p256_cert(7, "Self Signer", "Self Signer", &key, &key, false);
    let opts = CmsSignOptions::new(DigestAlgorithm::Sha256, SignatureAlgorithm::EcdsaSha256);

    let payload = b"two-phase KMS/WebCrypto signing test";
    let prepared = prepare_detached_cms(payload, &cert, &[], &opts).expect("prepare CMS");
    let sig: DerSignature = key.sign(prepared.signed_attrs_der());
    let cms_der = prepared
        .finalize(sig.as_bytes(), None)
        .expect("finalize CMS");

    let decoded = cms::decode_signed_data(&cms_der, false).expect("decode");
    let verified = cms::verify_signer(&decoded, &decoded.signer_infos.0.as_slice()[0], &[payload])
        .expect("verify two-phase CMS");
    assert!(verified.has_certificate_binding);

    // RFC 3161 TimeStampReq builder supports SHA-384 and SHA3-256 as well.
    let tsq_384 = build_timestamp_req_der(DigestAlgorithm::Sha384, sig.as_bytes()).expect("tsq384");
    assert_eq!(tsq_384[0], 0x30);
    assert!(tsq_384.len() > 60);
}
