// SPDX-License-Identifier: MIT OR Apache-2.0

//! Standalone integration tests for `sorane-trust` (independent of `sorane-xml` and `sorane-pdf`).

#[cfg(feature = "jp-trust-anchors")]
use std::{fs, path::Path};

#[cfg(feature = "jp-trust-anchors")]
use sorane_trust::parse_x509_der;
use sorane_trust::{
    LtvEvidenceBundle, LtvUpgradeRequest, TrustError, X509CertSummary,
    build_ltv_upgrade_request_bytes, build_sha256_timestamp_req_der, sha256_bytes, sha256_hex,
};

fn assert_send_sync<T: Send + Sync>() {}

#[test]
fn core_trust_types_are_send_and_sync() {
    assert_send_sync::<TrustError>();
    assert_send_sync::<X509CertSummary>();
    assert_send_sync::<LtvEvidenceBundle>();
    assert_send_sync::<LtvUpgradeRequest>();
}

#[cfg(feature = "jp-trust-anchors")]
#[test]
fn bundled_trust_anchor_manifest_matches_sha256_and_parses_x509() {
    let anchors_dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("assets/trust_anchors");
    let manifest_text = fs::read_to_string(anchors_dir.join("public-documents.json"))
        .expect("read public-documents.json");
    let manifest: serde_json::Value =
        serde_json::from_str(&manifest_text).expect("parse public-documents.json");

    let mut checked = 0usize;
    let mut check_list = |arr: &[serde_json::Value]| {
        for entry in arr {
            let file = entry["file"].as_str().expect("file field");
            let expected_sha = entry["sha256"].as_str().expect("sha256 field");
            let der = fs::read(anchors_dir.join(file)).expect("read bundled DER");
            assert_eq!(
                sha256_hex(&der),
                expected_sha,
                "SHA-256 mismatch for {file}"
            );
            let summary = parse_x509_der(&der).expect("parse bundled X.509 DER");
            assert!(
                summary.subject.is_some(),
                "expected parsed subject for {file}"
            );
            checked += 1;
        }
    };

    for key in ["anchors", "intermediates"] {
        if let Some(arr) = manifest[key].as_array() {
            check_list(arr);
        }
    }
    for group in ["optional_presets", "tsa_presets"] {
        if let Some(presets) = manifest[group].as_array() {
            for preset in presets {
                for key in ["anchors", "intermediates"] {
                    if let Some(arr) = preset[key].as_array() {
                        check_list(arr);
                    }
                }
            }
        }
    }
    assert!(checked >= 10, "expected >=10 bundled trust anchors");

    // Verify Rust presets match the bundled DER blobs.
    let presets = sorane_trust::all_trust_presets();
    assert!(!presets.is_empty());
    for preset in presets {
        for anchor in preset.anchors.iter().chain(preset.intermediates.iter()) {
            assert_eq!(
                sha256_hex(anchor.der),
                anchor.sha256,
                "preset anchor {} hash mismatch",
                anchor.id
            );
            assert!(
                parse_x509_der(anchor.der).is_some(),
                "preset anchor {} must parse",
                anchor.id
            );
        }
    }
}

#[test]
fn ltv_bundle_validation_and_timestamp_req_builder() {
    let payload = b"sorane-trust standalone LTV test payload";
    let req = build_ltv_upgrade_request_bytes(payload);
    assert_eq!(req.document_sha256, sha256_hex(payload));
    assert!(req.certificate_sha256s.is_empty());
    assert!(!req.document_tsq_der_base64.is_empty());

    let digest = sha256_bytes(payload);
    let tsq = build_sha256_timestamp_req_der(&digest);
    // SEQUENCE tag + version 1 + SHA-256 OID + 32-byte digest + certReq TRUE
    assert_eq!(tsq[0], 0x30);
    assert!(tsq.windows(32).any(|w| w == digest));

    let bundle_json = serde_json::json!({
        "version": 1,
        "document_sha256": req.document_sha256,
        "assembled_at_unix": 1_750_000_000u64,
        "tsa_id": "demo-tsa",
        "tsa_responses_base64": ["AQID"],
        "crls_base64": [],
        "ocsp_responses_base64": [],
        "intermediates_base64": []
    });
    let bundle = LtvEvidenceBundle::from_json_bytes(
        &serde_json::to_vec(&bundle_json).expect("serialize bundle"),
    )
    .expect("parse valid LTV bundle");
    assert!(bundle.verify_document_binding(payload));
    assert!(!bundle.verify_document_binding(b"tampered"));
    assert_eq!(
        bundle.decoded_tsa_responses().expect("decode TSA"),
        vec![vec![1, 2, 3]]
    );

    let bad_ver = serde_json::json!({
        "version": 2,
        "document_sha256": req.document_sha256,
        "assembled_at_unix": 1_750_000_000u64,
        "tsa_id": null,
        "tsa_responses_base64": [],
        "crls_base64": [],
        "ocsp_responses_base64": [],
        "intermediates_base64": []
    });
    assert!(matches!(
        LtvEvidenceBundle::from_json_bytes(&serde_json::to_vec(&bad_ver).expect("serialize")),
        Err(TrustError::CertificateValidation(_))
    ));
}
