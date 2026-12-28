// SPDX-License-Identifier: MIT OR Apache-2.0

//! Generates reproducible, self-verified Post-Quantum Cryptography (PQC) demo PDFs
//! under `examples/pqc-pdf-demo/` (or a custom output directory passed as `argv[1]`):
//!
//! 1. `mldsa65-pades-t.pdf` (+ `mldsa65-root.der`, `mldsa65-root.crl`):
//!    ML-DSA-65 (FIPS 204 / RFC 9881 / RFC 9882) PAdES-T (`ETSI.CAdES.detached`) with
//!    SHA-512 CMS digest, RFC 6211 `CMSAlgorithmProtection`, ESS `SigningCertificateV2`,
//!    and an embedded ML-DSA-65 RFC 3161 signature timestamp (`SHA3-512` MessageImprint).
//! 2. `slhdsa-sha2-128f-pades-b.pdf` (+ `slhdsa-sha2-128f-root.der`):
//!    SLH-DSA-SHA2-128f (FIPS 205 / RFC 9909 / RFC 9814) PAdES-B with SHA3-256 CMS digest.
//! 3. `composite-mldsa65-ecdsa-p256-pades-b.pdf` (+ `composite-mldsa65-ecdsa-p256-root.der`):
//!    Composite ML-DSA-65 + ECDSA-P256-SHA512 (RFC 10073 / RFC 10082) PAdES-B with SHA-512.
//!
//! Run with:
//!   cargo run --package sorane-xml --example generate_pqc_demo_pdfs \
//!     --features experimental-pqc,pdf-signature-verification -- examples/pqc-pdf-demo

use std::env;
use std::fs;
use std::path::{Path, PathBuf};

use ml_dsa::{B32, Keypair, MlDsa65, SigningKey as MlDsaSigningKey};
use p256::ecdsa::{
    Signature as P256Signature, SigningKey as P256SigningKey, signature::Signer as _,
};
use sha2::{Digest, Sha256, Sha512};
use sha3::{Sha3_256, Sha3_512};
use slh_dsa::{Sha2_128f, SigningKey as SlhSigningKey};
use sorane_xml::security_audit::audit_pdf_security;
use sorane_xml::signature::{
    SignatureCheck, SignatureValidation, SignerTrust,
    pdf::{PdfCoverage, verify_pdf_signatures},
    pki::{
        CertificatePathStatus, CertificateValidationOptions, CertificateValidator,
        RevocationStatus, TimestampValidator,
    },
};

// Standard OID DER content bytes
const OID_CN: &[u8] = &[0x55, 0x04, 0x03];
const OID_ORG: &[u8] = &[0x55, 0x04, 0x0A];
const OID_KEY_USAGE: &[u8] = &[0x55, 0x1D, 0x0F];
const OID_BASIC_CONSTRAINTS: &[u8] = &[0x55, 0x1D, 0x13];
const OID_SKI: &[u8] = &[0x55, 0x1D, 0x0E];
const OID_AKI: &[u8] = &[0x55, 0x1D, 0x23];
const OID_CRL_NUMBER: &[u8] = &[0x55, 0x1D, 0x14];
const OID_EXT_KEY_USAGE: &[u8] = &[0x55, 0x1D, 0x25];
const OID_EKU_TIMESTAMPING: &[u8] = &[0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x08];

const OID_ML_DSA_65: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x12];
const OID_SLH_DSA_SHA2_128F: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x15];
const OID_COMPOSITE_MLDSA65_ECDSA_P256_SHA512: &[u8] =
    &[0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x06, 0x2D];

const OID_SHA512: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x03];
const OID_SHA3_256: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x08];
const OID_SHA3_512: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x0A];

const OID_DATA: &[u8] = &[0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x07, 0x01];
const OID_SIGNED_DATA: &[u8] = &[0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x07, 0x02];
const OID_CONTENT_TYPE: &[u8] = &[0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x09, 0x03];
const OID_MESSAGE_DIGEST: &[u8] = &[0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x09, 0x04];
const OID_ALGORITHM_PROTECTION: &[u8] = &[0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x09, 0x34];
const OID_SIG_TIMESTAMP_TOKEN: &[u8] = &[
    0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x09, 0x10, 0x02, 0x0E,
];
const OID_SIGNING_CERT_V2: &[u8] = &[
    0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x09, 0x10, 0x02, 0x2F,
];
const OID_TST_INFO: &[u8] = &[
    0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x09, 0x10, 0x01, 0x04,
];
const OID_POLICY_DEMO: &[u8] = &[0x2A, 0x03, 0x04, 0x01, 0x02]; // 1.2.3.4.1.2

// Fixed demo validity window: 2026-01-01T00:00:00Z .. 2036-01-01T00:00:00Z
const NOT_BEFORE_UTC: &[u8] = b"260101000000Z";
const NOT_AFTER_UTC: &[u8] = b"360101000000Z";
const TSA_GEN_TIME: &[u8] = b"20261228060000Z";
const VERIFY_TIME_UNIX: u64 = 1_798_437_600; // 2026-12-28T06:00:00Z

fn der_len(len: usize) -> Vec<u8> {
    if len < 0x80 {
        vec![len as u8]
    } else if len < 0x100 {
        vec![0x81, len as u8]
    } else if len < 0x10000 {
        vec![0x82, (len >> 8) as u8, (len & 0xff) as u8]
    } else {
        vec![
            0x83,
            ((len >> 16) & 0xff) as u8,
            ((len >> 8) & 0xff) as u8,
            (len & 0xff) as u8,
        ]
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

fn der_oid(content: &[u8]) -> Vec<u8> {
    der_tlv(0x06, content)
}

fn der_int(bytes: &[u8]) -> Vec<u8> {
    der_tlv(0x02, bytes)
}

fn der_octet(bytes: &[u8]) -> Vec<u8> {
    der_tlv(0x04, bytes)
}

fn der_bit_string(bytes: &[u8]) -> Vec<u8> {
    let mut body = Vec::with_capacity(1 + bytes.len());
    body.push(0);
    body.extend_from_slice(bytes);
    der_tlv(0x03, &body)
}

fn der_alg_no_params(oid: &[u8]) -> Vec<u8> {
    der_seq(&[der_oid(oid)])
}

fn der_name(cn: &str, org: &str) -> Vec<u8> {
    let rdn_org = der_set(&[der_seq(&[der_oid(OID_ORG), der_tlv(0x0C, org.as_bytes())])]);
    let rdn_cn = der_set(&[der_seq(&[der_oid(OID_CN), der_tlv(0x0C, cn.as_bytes())])]);
    der_seq(&[rdn_org, rdn_cn])
}

fn compute_digest(oid: &[u8], data: &[u8]) -> Vec<u8> {
    if oid == OID_SHA512 {
        Sha512::digest(data).to_vec()
    } else if oid == OID_SHA3_256 {
        Sha3_256::digest(data).to_vec()
    } else if oid == OID_SHA3_512 {
        Sha3_512::digest(data).to_vec()
    } else {
        panic!("unsupported digest OID");
    }
}

struct CertSpec<'a> {
    alg_oid: &'a [u8],
    serial: &'a [u8],
    issuer_cn: &'a str,
    subject_cn: &'a str,
    org: &'a str,
    subject_pk: &'a [u8],
    issuer_pk: &'a [u8],
    is_ca: bool,
    key_usage: (u8, u8),
    eku: Option<(&'a [u8], bool)>,
}

fn issue_cert(spec: &CertSpec<'_>, sign: impl FnOnce(&[u8]) -> Vec<u8>) -> Vec<u8> {
    let version = der_tlv(0xA0, &der_int(&[2]));
    let serial = der_int(spec.serial);
    let sig_alg = der_alg_no_params(spec.alg_oid);
    let issuer = der_name(spec.issuer_cn, spec.org);
    let validity = der_seq(&[der_tlv(0x17, NOT_BEFORE_UTC), der_tlv(0x17, NOT_AFTER_UTC)]);
    let subject = der_name(spec.subject_cn, spec.org);
    let spki = der_seq(&[
        der_alg_no_params(spec.alg_oid),
        der_bit_string(spec.subject_pk),
    ]);

    let bc = if spec.is_ca {
        der_seq(&[der_tlv(0x01, &[0xFF])])
    } else {
        der_seq(&[])
    };
    let ext_bc = der_seq(&[
        der_oid(OID_BASIC_CONSTRAINTS),
        der_tlv(0x01, &[0xFF]),
        der_octet(&bc),
    ]);
    let ext_ku = der_seq(&[
        der_oid(OID_KEY_USAGE),
        der_tlv(0x01, &[0xFF]),
        der_octet(&der_tlv(0x03, &[spec.key_usage.0, spec.key_usage.1])),
    ]);
    let ski_hash = Sha256::digest(spec.subject_pk);
    let aki_hash = Sha256::digest(spec.issuer_pk);
    let ext_ski = der_seq(&[der_oid(OID_SKI), der_octet(&der_octet(&ski_hash[..20]))]);
    let ext_aki = der_seq(&[
        der_oid(OID_AKI),
        der_octet(&der_seq(&[der_tlv(0x80, &aki_hash[..20])])),
    ]);
    let mut exts = vec![ext_bc, ext_ku, ext_ski, ext_aki];
    if let Some((eku_oid, critical)) = spec.eku {
        let mut items = vec![der_oid(OID_EXT_KEY_USAGE)];
        if critical {
            items.push(der_tlv(0x01, &[0xFF]));
        }
        items.push(der_octet(&der_seq(&[der_oid(eku_oid)])));
        exts.push(der_seq(&items));
    }
    let extensions = der_tlv(0xA3, &der_seq(&exts));
    let tbs = der_seq(&[
        version, serial, sig_alg, issuer, validity, subject, spki, extensions,
    ]);
    let signature = sign(&tbs);
    der_seq(&[
        tbs,
        der_alg_no_params(spec.alg_oid),
        der_bit_string(&signature),
    ])
}

fn issue_empty_crl(
    alg_oid: &[u8],
    issuer_cn: &str,
    org: &str,
    issuer_pk: &[u8],
    sign: impl FnOnce(&[u8]) -> Vec<u8>,
) -> Vec<u8> {
    let aki_hash = Sha256::digest(issuer_pk);
    let ext_aki = der_seq(&[
        der_oid(OID_AKI),
        der_octet(&der_seq(&[der_tlv(0x80, &aki_hash[..20])])),
    ]);
    let ext_crl_num = der_seq(&[der_oid(OID_CRL_NUMBER), der_octet(&der_int(&[0x01]))]);
    let tbs = der_seq(&[
        der_int(&[1]), // v2
        der_alg_no_params(alg_oid),
        der_name(issuer_cn, org),
        der_tlv(0x17, NOT_BEFORE_UTC),
        der_tlv(0x17, NOT_AFTER_UTC),
        der_tlv(0xA0, &der_seq(&[ext_aki, ext_crl_num])),
    ]);
    let signature = sign(&tbs);
    der_seq(&[tbs, der_alg_no_params(alg_oid), der_bit_string(&signature)])
}

struct CmsSpec<'a> {
    sig_alg_oid: &'a [u8],
    content_type_oid: &'a [u8],
    encap_content: Option<&'a [u8]>,
    signed_bytes: &'a [u8],
    digest_oid: &'a [u8],
    signer_cert_der: &'a [u8],
    signer_serial: &'a [u8],
    issuer_cn: &'a str,
    org: &'a str,
}

/// Builds a DER CMS `ContentInfo(SignedData)` with ESS `SigningCertificateV2`,
/// RFC 6211 `CMSAlgorithmProtection`, and optional `unsignedAttrs` (e.g. RFC 3161
/// signature timestamp). Returns `(cms_der, raw_signature_value)`.
fn build_cms(
    spec: &CmsSpec<'_>,
    sign: impl FnOnce(&[u8]) -> Vec<u8>,
    make_unsigned_attrs: impl FnOnce(&[u8]) -> Vec<Vec<u8>>,
) -> Vec<u8> {
    let digest = compute_digest(spec.digest_oid, spec.signed_bytes);
    let digest_alg = der_alg_no_params(spec.digest_oid);
    let sig_alg = der_alg_no_params(spec.sig_alg_oid);

    // ESS SigningCertificateV2 (RFC 5035)
    let cert_hash = compute_digest(spec.digest_oid, spec.signer_cert_der);
    let ess_cert_v2 = der_seq(&[digest_alg.clone(), der_octet(&cert_hash)]);
    let signing_cert_v2 = der_seq(&[der_seq(&[ess_cert_v2])]);

    // RFC 6211 CMSAlgorithmProtection: SEQUENCE { digestAlgorithm, [1] IMPLICIT signatureAlgorithm }
    let mut sig_alg_implicit = sig_alg.clone();
    sig_alg_implicit[0] = 0xA1;
    let alg_protection = der_seq(&[digest_alg.clone(), sig_alg_implicit]);

    let attr_list = vec![
        der_seq(&[
            der_oid(OID_CONTENT_TYPE),
            der_set(&[der_oid(spec.content_type_oid)]),
        ]),
        der_seq(&[der_oid(OID_MESSAGE_DIGEST), der_set(&[der_octet(&digest)])]),
        der_seq(&[der_oid(OID_SIGNING_CERT_V2), der_set(&[signing_cert_v2])]),
        der_seq(&[
            der_oid(OID_ALGORITHM_PROTECTION),
            der_set(&[alg_protection]),
        ]),
    ];
    let signed_attrs_set = der_set(&attr_list);
    let signature = sign(&signed_attrs_set);

    let mut signed_attrs_implicit = signed_attrs_set;
    signed_attrs_implicit[0] = 0xA0;

    let sid = der_seq(&[
        der_name(spec.issuer_cn, spec.org),
        der_int(spec.signer_serial),
    ]);
    let mut signer_info_fields = vec![
        der_int(&[1]),
        sid,
        digest_alg.clone(),
        signed_attrs_implicit,
        sig_alg,
        der_octet(&signature),
    ];

    let unsigned_attrs = make_unsigned_attrs(&signature);
    if !unsigned_attrs.is_empty() {
        let mut unsigned_set = der_set(&unsigned_attrs);
        unsigned_set[0] = 0xA1;
        signer_info_fields.push(unsigned_set);
    }

    let signer_info = der_seq(&signer_info_fields);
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

fn pdf_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '(' => out.push_str("\\("),
            ')' => out.push_str("\\)"),
            _ => out.push(ch),
        }
    }
    out
}

struct DemoPageSpec<'a> {
    title: &'a str,
    subtitle: &'a str,
    rows: &'a [(&'a str, &'a str)],
    cli_command: &'a str,
    sig_field_name: &'a str,
    signer_name: &'a str,
    reason: &'a str,
    location: &'a str,
}

fn build_demo_page_stream(spec: &DemoPageSpec<'_>) -> Vec<u8> {
    let mut s = String::new();
    // Top navy banner
    s.push_str("q\n0.06 0.16 0.26 rg\n0 742 595 100 re f\n");
    s.push_str("1 1 1 rg\nBT /F2 19 Tf 48 796 Td (");
    s.push_str(&pdf_escape(spec.title));
    s.push_str(") Tj ET\n");
    s.push_str("0.78 0.86 0.94 rg\nBT /F1 11 Tf 48 770 Td (");
    s.push_str(&pdf_escape(spec.subtitle));
    s.push_str(") Tj ET\nQ\n");

    // Intro note
    s.push_str("q\n0.15 0.18 0.22 rg\n");
    s.push_str("BT /F1 10.5 Tf 48 708 Td (This PDF carries a real, offline-verifiable Post-Quantum PAdES detached CMS signature.) Tj ET\n");
    s.push_str("BT /F1 10.5 Tf 48 691 Td (Generated with sorane-xml for cross-implementation verification and live demonstrations.) Tj ET\n");

    // Metadata table card
    let card_top = 664;
    let row_h = 26;
    let card_h = (spec.rows.len() as i32) * row_h + 24;
    let card_bottom = card_top - card_h;
    s.push_str(&format!(
        "0.96 0.97 0.99 rg\n0.80 0.84 0.89 RG\n0.75 w\n48 {card_bottom} 499 {card_h} re B\n"
    ));

    let mut y = card_top - 24;
    for (i, (label, value)) in spec.rows.iter().enumerate() {
        if i > 0 {
            s.push_str(&format!(
                "0.86 0.89 0.93 RG\n0.5 w\n62 {} m 533 {} l S\n",
                y + 16,
                y + 16
            ));
        }
        s.push_str(&format!(
            "0.25 0.32 0.40 rg\nBT /F2 9.5 Tf 64 {y} Td ({}) Tj ET\n",
            pdf_escape(label)
        ));
        s.push_str(&format!(
            "0.08 0.10 0.14 rg\nBT /F3 9.2 Tf 205 {y} Td ({}) Tj ET\n",
            pdf_escape(value)
        ));
        y -= row_h;
    }

    // Verification CLI snippet box
    let cmd_top = card_bottom - 26;
    let cmd_bottom = cmd_top - 72;
    s.push_str(&format!("0.09 0.11 0.15 rg\n48 {cmd_bottom} 499 72 re f\n"));
    s.push_str(&format!(
        "0.58 0.78 0.96 rg\nBT /F2 9 Tf 62 {} Td (OFFLINE VERIFICATION COMMAND) Tj ET\n",
        cmd_top - 20
    ));
    // Wrap command across 2 lines if long
    let (line1, line2) = if spec.cli_command.len() > 74 {
        let split = spec.cli_command[..74].rfind(' ').unwrap_or(74);
        (
            &spec.cli_command[..split],
            spec.cli_command[split + 1..].trim(),
        )
    } else {
        (spec.cli_command, "")
    };
    s.push_str(&format!(
        "0.92 0.95 0.98 rg\nBT /F3 8.5 Tf 62 {} Td ({}) Tj ET\n",
        cmd_top - 39,
        pdf_escape(line1)
    ));
    if !line2.is_empty() {
        s.push_str(&format!(
            "0.92 0.95 0.98 rg\nBT /F3 8.5 Tf 62 {} Td (  {}) Tj ET\n",
            cmd_top - 54,
            pdf_escape(line2)
        ));
    }

    // Visual signature seal box
    let seal_top = cmd_bottom - 28;
    let seal_bottom = seal_top - 92;
    s.push_str(&format!(
        "0.94 0.98 0.95 rg\n0.18 0.52 0.34 RG\n1.2 w\n48 {seal_bottom} 499 92 re B\n"
    ));
    s.push_str(&format!(
        "0.10 0.38 0.22 rg\nBT /F2 11 Tf 64 {} Td (DIGITALLY SIGNED \\(POST-QUANTUM PAdES\\)) Tj ET\n",
        seal_top - 24
    ));
    s.push_str(&format!(
        "0.16 0.22 0.18 rg\nBT /F1 9.5 Tf 64 {} Td (Signer: {}) Tj ET\n",
        seal_top - 44,
        pdf_escape(spec.signer_name)
    ));
    s.push_str(&format!(
        "BT /F1 9.5 Tf 64 {} Td (Reason: {}  |  Location: {}) Tj ET\n",
        seal_top - 60,
        pdf_escape(spec.reason),
        pdf_escape(spec.location)
    ));
    s.push_str(&format!(
        "0.35 0.42 0.38 rg\nBT /F1 8.5 Tf 64 {} Td (Note: Self-issued demo PKI for testing/interoperability only; not a legally binding trust anchor.) Tj ET\n",
        seal_top - 78
    ));

    // Footer
    s.push_str("0.45 0.50 0.56 rg\nBT /F1 8.5 Tf 48 44 Td (sorane-xml PQC PDF Demo  |  https://github.com/sorane-dev/xml  |  Validity: 2026-01-01 to 2036-01-01) Tj ET\nQ\n");
    s.into_bytes()
}

fn build_signed_pdf(
    page_spec: &DemoPageSpec<'_>,
    contents_hex_capacity: usize,
    build_cms_for_bytes: impl FnOnce(&[u8]) -> Vec<u8>,
) -> Vec<u8> {
    let content_stream = build_demo_page_stream(page_spec);
    let placeholder_range = "/ByteRange [0 0000000000 0000000000 0000000000]";
    let placeholder_contents = format!("/Contents <{}>", "0".repeat(contents_hex_capacity));

    let mut pdf = Vec::new();
    pdf.extend_from_slice(b"%PDF-2.0\n%\xE2\xE3\xCF\xD3\n");

    let mut offsets = Vec::new();

    // 1 0 obj: Catalog
    offsets.push(pdf.len());
    pdf.extend_from_slice(b"1 0 obj\n<< /Type /Catalog /Pages 2 0 R /AcroForm 4 0 R >>\nendobj\n");

    // 2 0 obj: Pages
    offsets.push(pdf.len());
    pdf.extend_from_slice(b"2 0 obj\n<< /Type /Pages /Kids [3 0 R] /Count 1 >>\nendobj\n");

    // 3 0 obj: Page
    offsets.push(pdf.len());
    pdf.extend_from_slice(
        b"3 0 obj\n<< /Type /Page /Parent 2 0 R /MediaBox [0 0 595 842] /Resources << /Font << /F1 7 0 R /F2 8 0 R /F3 9 0 R >> >> /Contents 6 0 R /Annots [5 0 R] >>\nendobj\n",
    );

    // 4 0 obj: AcroForm
    offsets.push(pdf.len());
    pdf.extend_from_slice(b"4 0 obj\n<< /Fields [5 0 R] /SigFlags 3 >>\nendobj\n");

    // 5 0 obj: Signature Widget Annotation
    offsets.push(pdf.len());
    pdf.extend_from_slice(
        format!(
            "5 0 obj\n<< /Type /Annot /Subtype /Widget /FT /Sig /T ({}) /Rect [0 0 0 0] /P 3 0 R /V 10 0 R >>\nendobj\n",
            pdf_escape(page_spec.sig_field_name)
        )
        .as_bytes(),
    );

    // 6 0 obj: Page Content Stream
    offsets.push(pdf.len());
    pdf.extend_from_slice(
        format!("6 0 obj\n<< /Length {} >>\nstream\n", content_stream.len()).as_bytes(),
    );
    pdf.extend_from_slice(&content_stream);
    pdf.extend_from_slice(b"\nendstream\nendobj\n");

    // 7, 8, 9 0 obj: Standard PDF Type1 fonts (zero external font dependency)
    offsets.push(pdf.len());
    pdf.extend_from_slice(
        b"7 0 obj\n<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>\nendobj\n",
    );
    offsets.push(pdf.len());
    pdf.extend_from_slice(
        b"8 0 obj\n<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold >>\nendobj\n",
    );
    offsets.push(pdf.len());
    pdf.extend_from_slice(
        b"9 0 obj\n<< /Type /Font /Subtype /Type1 /BaseFont /Courier >>\nendobj\n",
    );

    // 10 0 obj: Signature Dictionary
    offsets.push(pdf.len());
    let sig_prefix = format!(
        "10 0 obj\n<< /Type /Sig /Filter /Adobe.PPKLite /SubFilter /ETSI.CAdES.detached /Name ({}) /Reason ({}) /Location ({}) /M (D:20261228060000Z) ",
        pdf_escape(page_spec.signer_name),
        pdf_escape(page_spec.reason),
        pdf_escape(page_spec.location),
    );
    pdf.extend_from_slice(sig_prefix.as_bytes());
    let br_pos = pdf.len();
    pdf.extend_from_slice(placeholder_range.as_bytes());
    pdf.push(b' ');
    let contents_key_pos = pdf.len();
    pdf.extend_from_slice(placeholder_contents.as_bytes());
    pdf.extend_from_slice(b" >>\nendobj\n");

    // 11 0 obj: Info Dictionary
    offsets.push(pdf.len());
    pdf.extend_from_slice(
        format!(
            "11 0 obj\n<< /Title ({}) /Producer (sorane-xml PQC PDF Demo Generator) /CreationDate (D:20261228060000Z) >>\nendobj\n",
            pdf_escape(page_spec.title)
        )
        .as_bytes(),
    );

    let xref_offset = pdf.len();
    pdf.extend_from_slice(format!("xref\n0 {}\n", offsets.len() + 1).as_bytes());
    pdf.extend_from_slice(b"0000000000 65535 f \n");
    for off in &offsets {
        pdf.extend_from_slice(format!("{off:010} 00000 n \n").as_bytes());
    }
    pdf.extend_from_slice(
        format!(
            "trailer\n<< /Size {} /Root 1 0 R /Info 11 0 R >>\nstartxref\n{xref_offset}\n%%EOF\n",
            offsets.len() + 1
        )
        .as_bytes(),
    );

    let gap_start = contents_key_pos + "/Contents ".len();
    let gap_end = gap_start + 1 + contents_hex_capacity + 1;
    let tail_len = pdf.len() - gap_end;
    let actual_br = format!("/ByteRange [0 {gap_start} {gap_end} {tail_len}]");
    assert!(actual_br.len() <= placeholder_range.len());
    let padded_br = format!("{actual_br:<width$}", width = placeholder_range.len());
    pdf[br_pos..br_pos + placeholder_range.len()].copy_from_slice(padded_br.as_bytes());

    let mut signed_bytes = Vec::with_capacity(gap_start + tail_len);
    signed_bytes.extend_from_slice(&pdf[..gap_start]);
    signed_bytes.extend_from_slice(&pdf[gap_end..]);

    let cms = build_cms_for_bytes(&signed_bytes);
    let cms_hex = hex::encode(&cms);
    assert!(
        cms_hex.len() <= contents_hex_capacity,
        "CMS hex length {} exceeds reserved capacity {}",
        cms_hex.len(),
        contents_hex_capacity
    );
    let hex_start = gap_start + 1;
    pdf[hex_start..hex_start + cms_hex.len()].copy_from_slice(cms_hex.as_bytes());
    pdf
}

fn mldsa65_from_seed(seed_bytes: &[u8; 32]) -> MlDsaSigningKey<MlDsa65> {
    let seed: B32 = (*seed_bytes).into();
    MlDsaSigningKey::<MlDsa65>::from_seed(&seed)
}

fn sign_mldsa65(sk: &MlDsaSigningKey<MlDsa65>, msg: &[u8]) -> Vec<u8> {
    sk.expanded_key()
        .sign_deterministic(msg, &[])
        .expect("ML-DSA-65 signing")
        .encode()
        .as_slice()
        .to_vec()
}

fn sign_slhdsa_128f(sk: &SlhSigningKey<Sha2_128f>, msg: &[u8]) -> Vec<u8> {
    sk.try_sign_with_context(msg, &[], None)
        .expect("SLH-DSA-SHA2-128f signing")
        .to_bytes()
        .as_slice()
        .to_vec()
}

fn sign_composite_mldsa65_p256(
    mldsa_sk: &MlDsaSigningKey<MlDsa65>,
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
        .expect("Composite ML-DSA-65 signing")
        .encode();
    let trad_sig: P256Signature = p256_sk.sign(&message_rep);
    let trad_der = trad_sig.to_der();

    let mut combined = Vec::with_capacity(pqc_sig.len() + trad_der.as_bytes().len());
    combined.extend_from_slice(pqc_sig.as_slice());
    combined.extend_from_slice(trad_der.as_bytes());
    combined
}

fn generate_mldsa65_pades_t(out_dir: &Path) {
    let org = "Sorane PQC Demo";
    let root_cn = "Sorane PQC Demo Root CA (ML-DSA-65)";
    let signer_cn = "Sorane PQC Demo Signer (ML-DSA-65)";
    let tsa_cn = "Sorane PQC Demo TSA (ML-DSA-65)";

    let root_sk = mldsa65_from_seed(&[0xA1; 32]);
    let root_pk = root_sk.verifying_key().encode().as_slice().to_vec();
    let root_der = issue_cert(
        &CertSpec {
            alg_oid: OID_ML_DSA_65,
            serial: &[0x01],
            issuer_cn: root_cn,
            subject_cn: root_cn,
            org,
            subject_pk: &root_pk,
            issuer_pk: &root_pk,
            is_ca: true,
            key_usage: (1, 0x06),
            eku: None,
        },
        |tbs| sign_mldsa65(&root_sk, tbs),
    );

    let signer_sk = mldsa65_from_seed(&[0xA2; 32]);
    let signer_pk = signer_sk.verifying_key().encode().as_slice().to_vec();
    let signer_der = issue_cert(
        &CertSpec {
            alg_oid: OID_ML_DSA_65,
            serial: &[0x02],
            issuer_cn: root_cn,
            subject_cn: signer_cn,
            org,
            subject_pk: &signer_pk,
            issuer_pk: &root_pk,
            is_ca: false,
            key_usage: (6, 0xC0), // digitalSignature + nonRepudiation
            eku: None,
        },
        |tbs| sign_mldsa65(&root_sk, tbs),
    );

    let tsa_sk = mldsa65_from_seed(&[0xA3; 32]);
    let tsa_pk = tsa_sk.verifying_key().encode().as_slice().to_vec();
    let tsa_der = issue_cert(
        &CertSpec {
            alg_oid: OID_ML_DSA_65,
            serial: &[0x03],
            issuer_cn: root_cn,
            subject_cn: tsa_cn,
            org,
            subject_pk: &tsa_pk,
            issuer_pk: &root_pk,
            is_ca: false,
            key_usage: (7, 0x80),
            eku: Some((OID_EKU_TIMESTAMPING, true)),
        },
        |tbs| sign_mldsa65(&root_sk, tbs),
    );

    let crl_der = issue_empty_crl(OID_ML_DSA_65, root_cn, org, &root_pk, |tbs| {
        sign_mldsa65(&root_sk, tbs)
    });

    let page_spec = DemoPageSpec {
        title: "SORANE POST-QUANTUM PDF SIGNATURE DEMO",
        subtitle: "ML-DSA-65 (FIPS 204) PAdES-T with SHA3-512 RFC 3161 Timestamp",
        rows: &[
            ("Signature Algorithm", "ML-DSA-65 (2.16.840.1.101.3.4.3.18)"),
            ("Standards", "FIPS 204 / RFC 9881 / RFC 9882 / RFC 6211"),
            ("CMS Digest", "SHA-512 (2.16.840.1.101.3.4.2.3)"),
            (
                "Timestamp Token",
                "RFC 3161 ML-DSA-65 + SHA3-512 MessageImprint",
            ),
            (
                "PDF SubFilter",
                "ETSI.CAdES.detached (PAdES-T, CurrentRevision)",
            ),
            ("Signer Certificate", signer_cn),
            ("Trust Anchor / CRL", "mldsa65-root.der / mldsa65-root.crl"),
        ],
        cli_command: "sorane-xml verify mldsa65-pades-t.pdf --trust-anchor mldsa65-root.der --crl mldsa65-root.crl --tsa-trust-anchor mldsa65-root.der --tsa-crl mldsa65-root.crl --require-revocation",
        sig_field_name: "SoraneMlDsa65Sig",
        signer_name: signer_cn,
        reason: "Post-Quantum ML-DSA-65 PAdES-T Demonstration",
        location: "Tokyo, Japan",
    };

    let pdf = build_signed_pdf(&page_spec, 48_000, |signed_bytes| {
        build_cms(
            &CmsSpec {
                sig_alg_oid: OID_ML_DSA_65,
                content_type_oid: OID_DATA,
                encap_content: None,
                signed_bytes,
                digest_oid: OID_SHA512,
                signer_cert_der: &signer_der,
                signer_serial: &[0x02],
                issuer_cn: root_cn,
                org,
            },
            |attrs| sign_mldsa65(&signer_sk, attrs),
            |sig_value| {
                // RFC 3161 signature timestamp over the ML-DSA-65 signature value using SHA3-512
                let imprint = Sha3_512::digest(sig_value).to_vec();
                let tst_info = der_seq(&[
                    der_int(&[1]),
                    der_oid(OID_POLICY_DEMO),
                    der_seq(&[der_alg_no_params(OID_SHA3_512), der_octet(&imprint)]),
                    der_int(&[0x01, 0x01]),
                    der_tlv(0x18, TSA_GEN_TIME),
                ]);
                let ts_token = build_cms(
                    &CmsSpec {
                        sig_alg_oid: OID_ML_DSA_65,
                        content_type_oid: OID_TST_INFO,
                        encap_content: Some(&tst_info),
                        signed_bytes: &tst_info,
                        digest_oid: OID_SHA3_512,
                        signer_cert_der: &tsa_der,
                        signer_serial: &[0x03],
                        issuer_cn: root_cn,
                        org,
                    },
                    |attrs| sign_mldsa65(&tsa_sk, attrs),
                    |_| Vec::new(),
                );
                vec![der_seq(&[
                    der_oid(OID_SIG_TIMESTAMP_TOKEN),
                    der_set(&[ts_token]),
                ])]
            },
        )
    });

    // Self-verify full path + CRL revocation + RFC 3161 timestamp + security audit
    let mut trust = CertificateValidationOptions::new(VERIFY_TIME_UNIX, vec![root_der.clone()]);
    trust.crls.push(crl_der.clone());
    trust.require_revocation = true;
    let signer_val = CertificateValidator::new(&trust).expect("ML-DSA-65 signer validator");
    let tsa_val = TimestampValidator::new(&trust).expect("ML-DSA-65 TSA validator");
    let [report] = verify_pdf_signatures(
        &pdf,
        SignatureValidation {
            signer: Some(&signer_val),
            tsa: Some(&tsa_val),
        },
    )
    .expect("verify generated ML-DSA-65 PDF")
    .try_into()
    .expect("one signature");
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
            .is_some(),
        "expected trusted RFC 3161 interval: {report:?}"
    );
    assert!(audit_pdf_security(&pdf).safe);

    fs::write(out_dir.join("mldsa65-pades-t.pdf"), &pdf).expect("write mldsa65-pades-t.pdf");
    fs::write(out_dir.join("mldsa65-root.der"), &root_der).expect("write mldsa65-root.der");
    fs::write(out_dir.join("mldsa65-root.crl"), &crl_der).expect("write mldsa65-root.crl");
    println!(
        "generated mldsa65-pades-t.pdf ({} bytes), mldsa65-root.der ({} bytes), mldsa65-root.crl ({} bytes)",
        pdf.len(),
        root_der.len(),
        crl_der.len()
    );
}

fn generate_slhdsa_128f_pades_b(out_dir: &Path) {
    let org = "Sorane PQC Demo";
    let root_cn = "Sorane PQC Demo Root CA (SLH-DSA-SHA2-128f)";
    let signer_cn = "Sorane PQC Demo Signer (SLH-DSA-SHA2-128f)";

    let root_sk =
        SlhSigningKey::<Sha2_128f>::slh_keygen_internal(&[0xB1; 16], &[0xB2; 16], &[0xB3; 16]);
    let root_pk = root_sk.as_ref().to_bytes().as_slice().to_vec();
    let root_der = issue_cert(
        &CertSpec {
            alg_oid: OID_SLH_DSA_SHA2_128F,
            serial: &[0x01],
            issuer_cn: root_cn,
            subject_cn: root_cn,
            org,
            subject_pk: &root_pk,
            issuer_pk: &root_pk,
            is_ca: true,
            key_usage: (1, 0x06),
            eku: None,
        },
        |tbs| sign_slhdsa_128f(&root_sk, tbs),
    );

    let signer_sk =
        SlhSigningKey::<Sha2_128f>::slh_keygen_internal(&[0xB4; 16], &[0xB5; 16], &[0xB6; 16]);
    let signer_pk = signer_sk.as_ref().to_bytes().as_slice().to_vec();
    let signer_der = issue_cert(
        &CertSpec {
            alg_oid: OID_SLH_DSA_SHA2_128F,
            serial: &[0x02],
            issuer_cn: root_cn,
            subject_cn: signer_cn,
            org,
            subject_pk: &signer_pk,
            issuer_pk: &root_pk,
            is_ca: false,
            key_usage: (6, 0xC0),
            eku: None,
        },
        |tbs| sign_slhdsa_128f(&root_sk, tbs),
    );

    let page_spec = DemoPageSpec {
        title: "SORANE POST-QUANTUM PDF SIGNATURE DEMO",
        subtitle: "SLH-DSA-SHA2-128f (FIPS 205) PAdES-B with SHA3-256 Digest",
        rows: &[
            (
                "Signature Algorithm",
                "SLH-DSA-SHA2-128f (2.16.840.1.101.3.4.3.21)",
            ),
            ("Standards", "FIPS 205 / RFC 9909 / RFC 9814 / RFC 6211"),
            ("CMS Digest", "SHA3-256 (2.16.840.1.101.3.4.2.8)"),
            (
                "Security Basis",
                "Stateless Hash-Based (no lattice assumption)",
            ),
            (
                "PDF SubFilter",
                "ETSI.CAdES.detached (PAdES-B, CurrentRevision)",
            ),
            ("Signer Certificate", signer_cn),
            ("Trust Anchor", "slhdsa-sha2-128f-root.der"),
        ],
        cli_command: "sorane-xml verify slhdsa-sha2-128f-pades-b.pdf --trust-anchor slhdsa-sha2-128f-root.der",
        sig_field_name: "SoraneSlhDsa128fSig",
        signer_name: signer_cn,
        reason: "Post-Quantum SLH-DSA-SHA2-128f + SHA3-256 Demonstration",
        location: "Tokyo, Japan",
    };

    let pdf = build_signed_pdf(&page_spec, 80_000, |signed_bytes| {
        build_cms(
            &CmsSpec {
                sig_alg_oid: OID_SLH_DSA_SHA2_128F,
                content_type_oid: OID_DATA,
                encap_content: None,
                signed_bytes,
                digest_oid: OID_SHA3_256,
                signer_cert_der: &signer_der,
                signer_serial: &[0x02],
                issuer_cn: root_cn,
                org,
            },
            |attrs| sign_slhdsa_128f(&signer_sk, attrs),
            |_| Vec::new(),
        )
    });

    let trust = CertificateValidationOptions::new(VERIFY_TIME_UNIX, vec![root_der.clone()]);
    let signer_val = CertificateValidator::new(&trust).expect("SLH-DSA validator");
    let [report] = verify_pdf_signatures(
        &pdf,
        SignatureValidation {
            signer: Some(&signer_val),
            tsa: None,
        },
    )
    .expect("verify generated SLH-DSA PDF")
    .try_into()
    .expect("one signature");
    assert_eq!(report.coverage, PdfCoverage::CurrentRevision);
    assert_eq!(report.check, SignatureCheck::Match);
    assert_eq!(report.signer_trust, SignerTrust::PathValidated);
    assert_eq!(
        report.certificate_path.as_ref().map(|p| p.status),
        Some(CertificatePathStatus::Validated)
    );
    assert!(audit_pdf_security(&pdf).safe);

    fs::write(out_dir.join("slhdsa-sha2-128f-pades-b.pdf"), &pdf)
        .expect("write slhdsa-sha2-128f-pades-b.pdf");
    fs::write(out_dir.join("slhdsa-sha2-128f-root.der"), &root_der)
        .expect("write slhdsa-sha2-128f-root.der");
    println!(
        "generated slhdsa-sha2-128f-pades-b.pdf ({} bytes), slhdsa-sha2-128f-root.der ({} bytes)",
        pdf.len(),
        root_der.len()
    );
}

fn generate_composite_mldsa65_p256_pades_b(out_dir: &Path) {
    let org = "Sorane PQC Demo";
    let root_cn = "Sorane PQC Demo Root CA (Composite ML-DSA-65 + P-256)";
    let signer_cn = "Sorane PQC Demo Signer (Composite ML-DSA-65 + P-256)";

    let root_mldsa = mldsa65_from_seed(&[0xC1; 32]);
    let root_p256 = P256SigningKey::from_bytes(&[0xC2; 32].into()).unwrap();
    let mut root_pk = root_mldsa.verifying_key().encode().as_slice().to_vec();
    root_pk.extend_from_slice(root_p256.verifying_key().to_sec1_point(false).as_bytes());
    let root_der = issue_cert(
        &CertSpec {
            alg_oid: OID_COMPOSITE_MLDSA65_ECDSA_P256_SHA512,
            serial: &[0x01],
            issuer_cn: root_cn,
            subject_cn: root_cn,
            org,
            subject_pk: &root_pk,
            issuer_pk: &root_pk,
            is_ca: true,
            key_usage: (1, 0x06),
            eku: None,
        },
        |tbs| sign_composite_mldsa65_p256(&root_mldsa, &root_p256, tbs),
    );

    let signer_mldsa = mldsa65_from_seed(&[0xC3; 32]);
    let signer_p256 = P256SigningKey::from_bytes(&[0xC4; 32].into()).unwrap();
    let mut signer_pk = signer_mldsa.verifying_key().encode().as_slice().to_vec();
    signer_pk.extend_from_slice(signer_p256.verifying_key().to_sec1_point(false).as_bytes());
    let signer_der = issue_cert(
        &CertSpec {
            alg_oid: OID_COMPOSITE_MLDSA65_ECDSA_P256_SHA512,
            serial: &[0x02],
            issuer_cn: root_cn,
            subject_cn: signer_cn,
            org,
            subject_pk: &signer_pk,
            issuer_pk: &root_pk,
            is_ca: false,
            key_usage: (6, 0xC0),
            eku: None,
        },
        |tbs| sign_composite_mldsa65_p256(&root_mldsa, &root_p256, tbs),
    );

    let page_spec = DemoPageSpec {
        title: "SORANE POST-QUANTUM PDF SIGNATURE DEMO",
        subtitle: "Composite ML-DSA-65 + ECDSA-P256-SHA512 (Hybrid PQC/Classical)",
        rows: &[
            (
                "Signature Algorithm",
                "MLDSA65-ECDSA-P256-SHA512 (1.3.6.1.5.5.7.6.45)",
            ),
            ("Standards", "RFC 10073 / RFC 10082 / RFC 6211"),
            ("CMS Digest", "SHA-512 (2.16.840.1.101.3.4.2.3)"),
            (
                "Security Model",
                "Hybrid AND-combiner (both ML-DSA-65 & ECDSA)",
            ),
            (
                "PDF SubFilter",
                "ETSI.CAdES.detached (PAdES-B, CurrentRevision)",
            ),
            ("Signer Certificate", signer_cn),
            ("Trust Anchor", "composite-mldsa65-ecdsa-p256-root.der"),
        ],
        cli_command: "sorane-xml verify composite-mldsa65-ecdsa-p256-pades-b.pdf --trust-anchor composite-mldsa65-ecdsa-p256-root.der",
        sig_field_name: "SoraneCompositeSig",
        signer_name: signer_cn,
        reason: "Hybrid Post-Quantum Composite ML-DSA-65 + ECDSA P-256 Demo",
        location: "Tokyo, Japan",
    };

    let pdf = build_signed_pdf(&page_spec, 32_000, |signed_bytes| {
        build_cms(
            &CmsSpec {
                sig_alg_oid: OID_COMPOSITE_MLDSA65_ECDSA_P256_SHA512,
                content_type_oid: OID_DATA,
                encap_content: None,
                signed_bytes,
                digest_oid: OID_SHA512,
                signer_cert_der: &signer_der,
                signer_serial: &[0x02],
                issuer_cn: root_cn,
                org,
            },
            |attrs| sign_composite_mldsa65_p256(&signer_mldsa, &signer_p256, attrs),
            |_| Vec::new(),
        )
    });

    let trust = CertificateValidationOptions::new(VERIFY_TIME_UNIX, vec![root_der.clone()]);
    let signer_val = CertificateValidator::new(&trust).expect("Composite validator");
    let [report] = verify_pdf_signatures(
        &pdf,
        SignatureValidation {
            signer: Some(&signer_val),
            tsa: None,
        },
    )
    .expect("verify generated Composite PDF")
    .try_into()
    .expect("one signature");
    assert_eq!(report.coverage, PdfCoverage::CurrentRevision);
    assert_eq!(report.check, SignatureCheck::Match);
    assert_eq!(report.signer_trust, SignerTrust::PathValidated);
    assert!(audit_pdf_security(&pdf).safe);

    fs::write(
        out_dir.join("composite-mldsa65-ecdsa-p256-pades-b.pdf"),
        &pdf,
    )
    .expect("write composite PDF");
    fs::write(
        out_dir.join("composite-mldsa65-ecdsa-p256-root.der"),
        &root_der,
    )
    .expect("write composite root");
    println!(
        "generated composite-mldsa65-ecdsa-p256-pades-b.pdf ({} bytes), composite-mldsa65-ecdsa-p256-root.der ({} bytes)",
        pdf.len(),
        root_der.len()
    );
}

fn main() {
    let out_dir = env::args()
        .nth(1)
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("examples/pqc-pdf-demo"));
    fs::create_dir_all(&out_dir).expect("create output directory");

    generate_mldsa65_pades_t(&out_dir);
    generate_slhdsa_128f_pades_b(&out_dir);
    generate_composite_mldsa65_p256_pades_b(&out_dir);
    println!(
        "All PQC demo PDFs generated and self-verified in {}",
        out_dir.display()
    );
}
