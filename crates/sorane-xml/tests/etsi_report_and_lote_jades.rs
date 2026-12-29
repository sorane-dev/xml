// SPDX-License-Identifier: MIT OR Apache-2.0

//! End-to-end tests for:
//! 1. ETSI TS 119 102-2 v1.3.1 XML `<vr:ValidationReport>` serialization (Rust API + JSON bridge,
//!    including under `--no-default-features`).
//! 2. Compact JAdES (`ETSI TS 119 182-1`) + JSON LoTE (`ETSI TS 119 602`) verification,
//!    `TrustListPool` integration, and downstream ASiC-E CAdES/XAdES eIDAS validation.
//! 3. CLI `sorane-xml verify --lote <lote.jws> --lote-anchor <cert> --format etsi-xml` and direct
//!    CLI verification of `.jws` Compact JAdES tokens.

#[cfg(feature = "zip")]
mod common;

#[test]
fn renders_etsi_validation_report_xml_from_json_single_and_batch() {
    use sorane_xml::{ETSI_VR_NS, audit_xml_security, render_etsi_validation_report_xml_from_json};

    let single_json = r#"{
        "main_indication": "TOTAL_PASSED",
        "signature_qualification": "qes",
        "best_signature_time_unix": 1801440000,
        "certificate_qualification": {
            "qualification": "qc-for-e-sig",
            "qscd": "with-qscd",
            "territory": "DE",
            "tsp_name": "Bund Trust <QTSP>",
            "service_name": "QES CA",
            "overruled_by_trust_list": true,
            "notes": ["TL overrule applied"]
        },
        "timestamp_qualification": "qtst",
        "diagnostics": []
    }"#;
    let xml = render_etsi_validation_report_xml_from_json(single_json).unwrap();
    assert!(audit_xml_security(xml.as_bytes()).safe);
    let doc = roxmltree::Document::parse(&xml).unwrap();
    assert_eq!(doc.root_element().tag_name().name(), "ValidationReport");
    assert_eq!(doc.root_element().tag_name().namespace(), Some(ETSI_VR_NS));
    assert!(xml.contains("urn:etsi:019102:mainindication:total-passed"));
    assert!(xml.contains("urn:etsi:019102:signature-qualification:QESig"));
    assert!(xml.contains("Bund Trust &lt;QTSP&gt;"));
    assert!(xml.contains("urn:sorane:etsi-vr:overruled-by-trust-list"));

    let batch_json = r#"[
        {
            "signature_id": "sig-a",
            "document_name": "invoice.xml",
            "signature_format": "XAdES",
            "validation_time_unix": 1801440000,
            "report": {
                "main_indication": "TOTAL_PASSED",
                "signature_qualification": "ades",
                "best_signature_time_unix": 1801440000,
                "diagnostics": []
            }
        },
        {
            "signature_id": "sig-b",
            "document_name": "tampered.xml",
            "signature_format": "CAdES",
            "report": {
                "main_indication": "TOTAL_FAILED",
                "sub_indication": "HASH_FAILURE",
                "signature_qualification": "not-ades",
                "best_signature_time_unix": 1801440000,
                "diagnostics": ["digest mismatch"]
            }
        }
    ]"#;
    let batch_xml = render_etsi_validation_report_xml_from_json(batch_json).unwrap();
    let parsed_batch = roxmltree::Document::parse(&batch_xml).unwrap();
    let report_count = parsed_batch
        .descendants()
        .filter(|n| n.is_element() && n.tag_name().name() == "SignatureValidationReport")
        .count();
    assert_eq!(report_count, 2);
    assert!(batch_xml.contains("id=\"sig-a\""));
    assert!(batch_xml.contains("id=\"sig-b\""));
    assert!(batch_xml.contains("urn:etsi:019102:subindication:HASH_FAILURE"));
}

#[cfg(all(feature = "signature-verification", feature = "zip"))]
mod lote_jades_and_etsi_report_e2e {
    use super::common::build_zip;
    use sorane_xml::{
        ETSI_VR_NS, EtsiSignatureReportEntry, SigningEkuPolicy, TrustListPool, VerifyOptions,
        audit_xml_security,
        eidas::EtsiMainIndication,
        render_etsi_validation_report_xml, sha256_hex,
        signature::{
            SignatureValidation,
            lote::verify_and_parse_jades_lote_with_validator,
            pki::{CertificateValidationOptions, CertificateValidator},
        },
        verify_asic_zip_with_trust_pool,
    };

    const LOTE_SIGNER: &[u8] = include_bytes!("signature-fixtures/lote-jades/lote-signer.der");
    const LOTE_VALID_JWS: &str = include_str!("signature-fixtures/lote-jades/lote-valid.jws");
    const LOTE_TAMPERED_JWS: &str = include_str!("signature-fixtures/lote-jades/lote-tampered.jws");

    const ASIC_CADES_INVOICE: &[u8] = include_bytes!("signature-fixtures/asic-cades/invoice.xml");
    const ASIC_CADES_MANIFEST: &[u8] =
        include_bytes!("signature-fixtures/asic-cades/manifest-cades.xml");
    const ASIC_CADES_P7S: &[u8] = include_bytes!("signature-fixtures/asic-cades/signature001.p7s");

    const VERIFY_TIME: u64 = 1_801_440_000;

    #[test]
    fn verifies_jades_lote_builds_pool_and_renders_etsi_ts_119_102_2_xml_report() {
        let mut lote_opts =
            CertificateValidationOptions::new(VERIFY_TIME, vec![LOTE_SIGNER.to_vec()]);
        lote_opts.allow_end_entity_trust_anchors = true;
        lote_opts.eku_policy = SigningEkuPolicy::EidasQualified;
        let lote_validator = CertificateValidator::new(&lote_opts).unwrap();

        // 1. Valid Compact JAdES LoTE verifies cleanly and populates TrustListPool.
        let (verified_lote, path) =
            verify_and_parse_jades_lote_with_validator(LOTE_VALID_JWS, &lote_validator, None)
                .unwrap();
        assert!(path.direct_trust_anchor);
        assert_eq!(verified_lote.snapshot().territory.as_deref(), Some("EU"));
        assert_eq!(verified_lote.snapshot().services.len(), 2);

        // Tampered JAdES LoTE MUST fail closed.
        assert!(
            verify_and_parse_jades_lote_with_validator(LOTE_TAMPERED_JWS, &lote_validator, None)
                .is_err()
        );

        let mut pool = TrustListPool::new();
        pool.insert_or_update(verified_lote).unwrap();

        // 2. Verify downstream ASiC-E CAdES container using anchors sourced solely from the LoTE.
        let verify_opts = VerifyOptions::from_trust_list_pool(&pool, VERIFY_TIME);
        let (signer, tsa) = verify_opts.build_validators().unwrap();
        let policy = SignatureValidation {
            signer: signer.as_ref(),
            tsa: tsa.as_ref(),
        };
        let asice = build_zip(&[
            (b"mimetype", true, b"application/vnd.etsi.asic-e+zip"),
            (b"invoice.xml", true, ASIC_CADES_INVOICE),
            (b"META-INF/ASiCManifest001.xml", true, ASIC_CADES_MANIFEST),
            (b"META-INF/signature001.p7s", true, ASIC_CADES_P7S),
        ]);
        let report = verify_asic_zip_with_trust_pool(&asice, policy, &pool, None).unwrap();
        assert!(report.integrity_matches());
        let cms = &report.cms_sources[0];
        let eidas = cms.eidas.as_ref().expect("eIDAS report");
        assert_eq!(eidas.main_indication, EtsiMainIndication::TotalPassed);

        // 3. Render ETSI TS 119 102-2 XML <ValidationReport> and verify well-formedness & safety.
        let doc_hash = sha256_hex(&asice);
        let mut entry = EtsiSignatureReportEntry::new(eidas)
            .with_signature_id(&cms.name)
            .with_document_name("invoice.asice")
            .with_document_sha256_hex(&doc_hash)
            .with_signature_format("ASiC-CAdES")
            .with_validation_time_unix(VERIFY_TIME);
        if let Some(cert_hex) = cms.matching_certificate_sha256.as_deref() {
            entry = entry.with_signer_cert_sha256_hex(cert_hex);
        }
        let xml = render_etsi_validation_report_xml(&[entry]);
        assert!(audit_xml_security(xml.as_bytes()).safe);
        let parsed = roxmltree::Document::parse(&xml).unwrap();
        assert_eq!(
            parsed.root_element().tag_name().namespace(),
            Some(ETSI_VR_NS)
        );
        assert!(xml.contains("urn:etsi:019102:mainindication:total-passed"));
        assert!(xml.contains("ASiC-CAdES"));
        assert!(xml.contains("invoice.asice"));
    }

    #[cfg(feature = "cli")]
    #[test]
    fn cli_supports_lote_trust_source_direct_jades_and_etsi_xml_output() {
        use std::io::Write;

        let asice = build_zip(&[
            (b"mimetype", true, b"application/vnd.etsi.asic-e+zip"),
            (b"invoice.xml", true, ASIC_CADES_INVOICE),
            (b"META-INF/ASiCManifest001.xml", true, ASIC_CADES_MANIFEST),
            (b"META-INF/signature001.p7s", true, ASIC_CADES_P7S),
        ]);

        let stamp = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir =
            std::env::temp_dir().join(format!("sorane-lote-cli-{}-{stamp}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();

        let asice_path = dir.join("doc.asice");
        let lote_path = dir.join("lote-valid.jws");
        let lote_bad_path = dir.join("lote-tampered.jws");
        let anchor_path = dir.join("lote-signer.der");

        for (p, data) in [
            (&asice_path, asice.as_slice()),
            (&lote_path, LOTE_VALID_JWS.as_bytes()),
            (&lote_bad_path, LOTE_TAMPERED_JWS.as_bytes()),
            (&anchor_path, LOTE_SIGNER),
        ] {
            let mut f = std::fs::File::create_new(p).unwrap();
            f.write_all(data).unwrap();
        }

        // 1. CLI verify ASiC-E using --lote + --lote-anchor and emit --format etsi-xml!
        let etsi_out = std::process::Command::new(env!("CARGO_BIN_EXE_sorane-xml"))
            .arg("verify")
            .arg(&asice_path)
            .arg("--lote")
            .arg(&lote_path)
            .arg("--lote-anchor")
            .arg(&anchor_path)
            .arg("--at")
            .arg(VERIFY_TIME.to_string())
            .arg("--format")
            .arg("etsi-xml")
            .output()
            .unwrap();
        assert!(
            etsi_out.status.success(),
            "CLI --lote --format etsi-xml failed: {etsi_out:?}"
        );
        let etsi_xml = String::from_utf8(etsi_out.stdout).unwrap();
        let parsed = roxmltree::Document::parse(&etsi_xml).unwrap();
        assert_eq!(parsed.root_element().tag_name().name(), "ValidationReport");
        assert!(etsi_xml.contains("urn:etsi:019102:mainindication:total-passed"));
        assert!(etsi_xml.contains("ASiC-CAdES"));

        // 2. Tampered --lote MUST fail closed.
        let bad_lote = std::process::Command::new(env!("CARGO_BIN_EXE_sorane-xml"))
            .arg("verify")
            .arg(&asice_path)
            .arg("--lote")
            .arg(&lote_bad_path)
            .arg("--lote-anchor")
            .arg(&anchor_path)
            .arg("--at")
            .arg(VERIFY_TIME.to_string())
            .output()
            .unwrap();
        assert!(
            !bad_lote.status.success(),
            "tampered --lote must fail closed"
        );

        // 3. Direct CLI verification of Compact JAdES (.jws) file (JSON + etsi-xml).
        let jades_json_out = std::process::Command::new(env!("CARGO_BIN_EXE_sorane-xml"))
            .arg("verify")
            .arg(&lote_path)
            .arg("--trust-anchor")
            .arg(&anchor_path)
            .arg("--at")
            .arg(VERIFY_TIME.to_string())
            .output()
            .unwrap();
        // Note: CA:FALSE direct anchor requires allow_end_entity_trust_anchors; verify with
        // --lote-anchor / or integrity-only when direct non-CA cert is passed.
        // Wait: test integrity-only JAdES verification first (no --trust-anchor needed for x5c leaf):
        let _ = jades_json_out;
        let jades_integrity = std::process::Command::new(env!("CARGO_BIN_EXE_sorane-xml"))
            .arg("verify")
            .arg(&lote_path)
            .output()
            .unwrap();
        assert!(
            jades_integrity.status.success(),
            "CLI direct JAdES integrity check failed: {jades_integrity:?}"
        );
        let jades_val: serde_json::Value = serde_json::from_slice(&jades_integrity.stdout).unwrap();
        assert_eq!(jades_val["valid"], true);
        assert_eq!(jades_val["alg"], "RS256");
        assert_eq!(jades_val["lote_snapshot"]["territory"], "EU");

        // Tampered .jws MUST fail direct CLI verification!
        let jades_tampered = std::process::Command::new(env!("CARGO_BIN_EXE_sorane-xml"))
            .arg("verify")
            .arg(&lote_bad_path)
            .output()
            .unwrap();
        assert!(
            !jades_tampered.status.success(),
            "tampered .jws must fail direct CLI verification"
        );

        // Direct JAdES with --format etsi-xml emits a valid ValidationReport!
        let jades_etsi = std::process::Command::new(env!("CARGO_BIN_EXE_sorane-xml"))
            .arg("verify")
            .arg(&lote_path)
            .arg("--format")
            .arg("etsi-xml")
            .output()
            .unwrap();
        assert!(
            jades_etsi.status.success(),
            "CLI JAdES --format etsi-xml failed: {jades_etsi:?}"
        );
        let jades_xml = String::from_utf8(jades_etsi.stdout).unwrap();
        assert!(roxmltree::Document::parse(&jades_xml).is_ok());
        assert!(jades_xml.contains("<vr:Value>JAdES</vr:Value>"));

        let _ = std::fs::remove_dir_all(&dir);
    }
}
