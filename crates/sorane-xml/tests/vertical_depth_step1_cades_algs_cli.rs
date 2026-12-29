// SPDX-License-Identifier: MIT OR Apache-2.0

//! End-to-end tests for Step 1 vertical depth:
//! 1. ETSI ASiC-E / ASiC-S CAdES (`.p7s`) and RFC 3161 timestamp (`.tst`) verification.
//! 2. Extended XMLDSig signature algorithms: RSA-SHA384, RSA-SHA512, RSASSA-PSS (RFC 6931),
//!    ECDSA-SHA256 (P-256), and ECDSA-SHA384 (P-384).
//! 3. CLI `verify --tsl <tsl.xml> --lotl-anchor <cert>` dynamic TSL trust validation and
//!    `.asice` CAdES verification.
//! 4. Zero-upload `build_ltv_upgrade_request` across ZIP/ASiC (XML + `.p7s`) and signed PDFs.

#[cfg(feature = "zip")]
mod common;

#[cfg(all(feature = "signature-verification", feature = "zip"))]
mod asic_cades_and_tst {
    use super::common::build_zip;
    use sorane_xml::{
        AsicContainerKind, ZipPackageKind, build_ltv_upgrade_request, classify_zip_package,
        signature::{
            SignatureCheck, SignatureValidation, SignerTrust,
            pki::{CertificateValidationOptions, CertificateValidator, TimestampValidator},
        },
        verify_asic_zip, verify_asic_zip_with_policy,
    };

    const CA_ROOT: &[u8] = include_bytes!("signature-fixtures/asic-cades/ca-root.der");
    const CA_CRL: &[u8] = include_bytes!("signature-fixtures/asic-cades/ca.crl");
    const INVOICE: &[u8] = include_bytes!("signature-fixtures/asic-cades/invoice.xml");
    const MANIFEST_CADES: &[u8] =
        include_bytes!("signature-fixtures/asic-cades/manifest-cades.xml");
    const SIG_ASICE_P7S: &[u8] = include_bytes!("signature-fixtures/asic-cades/signature001.p7s");
    const SIG_ASICS_P7S: &[u8] =
        include_bytes!("signature-fixtures/asic-cades/signature-asics.p7s");
    const ARCHIVE_MANIFEST: &[u8] =
        include_bytes!("signature-fixtures/asic-cades/archive-manifest.xml");
    const TST_ASICE: &[u8] = include_bytes!("signature-fixtures/asic-cades/timestamp001.tst");
    const TST_ASICS: &[u8] = include_bytes!("signature-fixtures/asic-cades/timestamp-asics.tst");

    fn verify_time() -> u64 {
        include_str!("signature-fixtures/tsl/time.txt")
            .trim()
            .parse()
            .unwrap()
    }

    fn ca_validator() -> CertificateValidator {
        let opts = CertificateValidationOptions::new(verify_time(), vec![CA_ROOT.to_vec()]);
        CertificateValidator::new(&opts).unwrap()
    }

    fn tsa_validator() -> TimestampValidator {
        let mut opts = CertificateValidationOptions::new(verify_time(), vec![CA_ROOT.to_vec()]);
        opts.crls = vec![CA_CRL.to_vec()];
        TimestampValidator::new(&opts).unwrap()
    }

    #[test]
    fn verifies_asice_cades_p7s_manifest_and_detects_tampering() {
        let asice = build_zip(&[
            (b"mimetype", true, b"application/vnd.etsi.asic-e+zip"),
            (b"invoice.xml", true, INVOICE),
            (b"META-INF/ASiCManifest001.xml", true, MANIFEST_CADES),
            (b"META-INF/signature001.p7s", true, SIG_ASICE_P7S),
        ]);

        assert_eq!(classify_zip_package(&asice), Ok(ZipPackageKind::Asic));
        let validator = ca_validator();
        let report = verify_asic_zip(&asice, Some(&validator)).unwrap();
        assert_eq!(report.container_kind, AsicContainerKind::AsicE);
        assert!(report.integrity_matches(), "{report:?}");
        assert_eq!(report.cms_sources.len(), 1);
        let cms = &report.cms_sources[0];
        assert_eq!(cms.name, "META-INF/signature001.p7s");
        assert_eq!(
            cms.target_entry.as_deref(),
            Some("META-INF/ASiCManifest001.xml")
        );
        assert_eq!(cms.check, SignatureCheck::Match);
        assert!(cms.has_certificate_binding);
        assert_eq!(cms.signer_trust, SignerTrust::PathValidated);
        assert!(report.manifests[0].covered_by_signature);
        assert_eq!(
            report.covered_entries,
            vec!["META-INF/ASiCManifest001.xml", "invoice.xml"]
        );

        // LTV upgrade request extracts `.p7s` certificate and signature digests without upload.
        let ltv_req = build_ltv_upgrade_request(&asice).unwrap();
        assert!(
            !ltv_req.certificate_sha256s.is_empty(),
            "expected CMS certificate hash in LTV request: {ltv_req:?}"
        );
        assert!(
            !ltv_req.signature_value_sha256s.is_empty(),
            "expected CMS signature hash in LTV request: {ltv_req:?}"
        );

        // Tampering payload fails manifest digest and revokes payload coverage.
        let tampered_invoice = String::from_utf8_lossy(INVOICE).replace("001", "999");
        let tampered_zip = build_zip(&[
            (b"mimetype", true, b"application/vnd.etsi.asic-e+zip"),
            (b"invoice.xml", true, tampered_invoice.as_bytes()),
            (b"META-INF/ASiCManifest001.xml", true, MANIFEST_CADES),
            (b"META-INF/signature001.p7s", true, SIG_ASICE_P7S),
        ]);
        let bad_payload = verify_asic_zip(&tampered_zip, Some(&validator)).unwrap();
        assert!(!bad_payload.integrity_matches());
        assert_eq!(bad_payload.cms_sources[0].check, SignatureCheck::Match);
        assert_eq!(
            bad_payload.manifests[0].entries[0].digest,
            SignatureCheck::Mismatch
        );

        // Tampering manifest breaks detached CMS digest check.
        let tampered_manifest =
            String::from_utf8_lossy(MANIFEST_CADES).replace("application/xml", "text/xml");
        let bad_manifest_zip = build_zip(&[
            (b"mimetype", true, b"application/vnd.etsi.asic-e+zip"),
            (b"invoice.xml", true, INVOICE),
            (
                b"META-INF/ASiCManifest001.xml",
                true,
                tampered_manifest.as_bytes(),
            ),
            (b"META-INF/signature001.p7s", true, SIG_ASICE_P7S),
        ]);
        let bad_manifest = verify_asic_zip(&bad_manifest_zip, Some(&validator)).unwrap();
        assert!(!bad_manifest.integrity_matches());
        assert_eq!(bad_manifest.cms_sources[0].check, SignatureCheck::Mismatch);
        assert!(!bad_manifest.manifests[0].covered_by_signature);
    }

    #[test]
    fn verifies_asics_cades_and_rejects_ambiguous_root_payloads() {
        // Without `mimetype`, META-INF/signature.p7s still classifies as ASiC.
        let asics = build_zip(&[
            (b"invoice.xml", true, INVOICE),
            (b"META-INF/signature.p7s", true, SIG_ASICS_P7S),
        ]);
        assert_eq!(classify_zip_package(&asics), Ok(ZipPackageKind::Asic));
        let validator = ca_validator();
        let report = verify_asic_zip(&asics, Some(&validator)).unwrap();
        assert_eq!(report.container_kind, AsicContainerKind::AsicS);
        assert!(report.integrity_matches(), "{report:?}");
        assert_eq!(
            report.cms_sources[0].signer_trust,
            SignerTrust::PathValidated
        );
        assert_eq!(report.covered_entries, vec!["invoice.xml"]);

        // Two root payloads in ASiC-S must fail closed (Unavailable).
        let ambiguous = build_zip(&[
            (b"mimetype", true, b"application/vnd.etsi.asic-s+zip"),
            (b"invoice.xml", true, INVOICE),
            (b"extra.txt", true, b"unexpected second root file"),
            (b"META-INF/signature.p7s", true, SIG_ASICS_P7S),
        ]);
        let amb_report = verify_asic_zip(&ambiguous, Some(&validator)).unwrap();
        assert!(!amb_report.integrity_matches());
        assert!(matches!(
            amb_report.cms_sources[0].check,
            SignatureCheck::Unavailable(_)
        ));
    }

    #[test]
    fn verifies_asice_archive_manifest_tst_and_asics_tst() {
        let tsa = tsa_validator();
        let policy = SignatureValidation {
            signer: None,
            tsa: Some(&tsa),
        };

        let asice_tst = build_zip(&[
            (b"mimetype", true, b"application/vnd.etsi.asic-e+zip"),
            (b"invoice.xml", true, INVOICE),
            (
                b"META-INF/ASiCArchiveManifest001.xml",
                true,
                ARCHIVE_MANIFEST,
            ),
            (b"META-INF/timestamp001.tst", true, TST_ASICE),
        ]);
        assert_eq!(classify_zip_package(&asice_tst), Ok(ZipPackageKind::Asic));
        let report = verify_asic_zip_with_policy(&asice_tst, policy).unwrap();
        assert!(report.integrity_matches(), "{report:?}");
        assert_eq!(report.timestamp_sources.len(), 1);
        assert_eq!(
            report.timestamp_sources[0].evidence.check,
            SignatureCheck::Match
        );
        assert!(
            report.timestamp_sources[0]
                .evidence
                .trusted_interval()
                .is_some()
        );
        assert!(report.manifests[0].covered_by_signature);
        assert_eq!(
            report.covered_entries,
            vec!["META-INF/ASiCArchiveManifest001.xml", "invoice.xml"]
        );

        let asics_tst = build_zip(&[
            (b"mimetype", true, b"application/vnd.etsi.asic-s+zip"),
            (b"invoice.xml", true, INVOICE),
            (b"META-INF/timestamp.tst", true, TST_ASICS),
        ]);
        let s_report = verify_asic_zip_with_policy(&asics_tst, policy).unwrap();
        assert_eq!(s_report.container_kind, AsicContainerKind::AsicS);
        assert!(s_report.integrity_matches(), "{s_report:?}");
        assert!(
            s_report.timestamp_sources[0]
                .evidence
                .trusted_interval()
                .is_some()
        );
        assert_eq!(s_report.covered_entries, vec!["invoice.xml"]);
    }
}

#[cfg(feature = "signature-verification")]
mod extended_xmldsig_algorithms {
    use sorane_xml::{
        signature::{
            SignatureCheck, SignerTrust,
            pki::{CertificateValidationOptions, CertificateValidator},
        },
        verify_xml_signatures_with_trust,
    };

    const RSA_CA: &[u8] = include_bytes!("signature-fixtures/xmldsig-algs/rsa-ca.der");
    const EC256_CA: &[u8] = include_bytes!("signature-fixtures/xmldsig-algs/ec256-ca.der");
    const EC384_CA: &[u8] = include_bytes!("signature-fixtures/xmldsig-algs/ec384-ca.der");

    const RSA_SHA384_XML: &[u8] = include_bytes!("signature-fixtures/xmldsig-algs/rsa-sha384.xml");
    const RSA_SHA512_XML: &[u8] = include_bytes!("signature-fixtures/xmldsig-algs/rsa-sha512.xml");
    const RSA_PSS_XML: &[u8] = include_bytes!("signature-fixtures/xmldsig-algs/rsa-pss-sha256.xml");
    const ECDSA_SHA256_XML: &[u8] =
        include_bytes!("signature-fixtures/xmldsig-algs/ecdsa-sha256.xml");
    const ECDSA_SHA384_XML: &[u8] =
        include_bytes!("signature-fixtures/xmldsig-algs/ecdsa-sha384.xml");

    fn verify_time() -> u64 {
        include_str!("signature-fixtures/tsl/time.txt")
            .trim()
            .parse()
            .unwrap()
    }

    #[test]
    fn verifies_rsa_sha384_sha512_pss_and_ecdsa_p256_p384_with_pki_trust() {
        let cases: &[(&str, &[u8], &[u8])] = &[
            ("rsa-sha384", RSA_SHA384_XML, RSA_CA),
            ("rsa-sha512", RSA_SHA512_XML, RSA_CA),
            ("rsa-pss-sha256", RSA_PSS_XML, RSA_CA),
            ("ecdsa-sha256", ECDSA_SHA256_XML, EC256_CA),
            ("ecdsa-sha384", ECDSA_SHA384_XML, EC384_CA),
        ];

        for (label, xml, ca_der) in cases {
            let opts = CertificateValidationOptions::new(verify_time(), vec![ca_der.to_vec()]);
            let validator = CertificateValidator::new(&opts).unwrap();
            let reports = verify_xml_signatures_with_trust(xml, &validator).unwrap();
            assert_eq!(reports.len(), 1, "{label}");
            assert!(reports[0].integrity_matches(), "{label}: {:?}", reports[0]);
            assert_eq!(
                reports[0].signer_trust,
                SignerTrust::PathValidated,
                "{label}: {:?}",
                reports[0]
            );

            // Tampering document content fails Reference digest while SignatureValue stays Match.
            let tampered = String::from_utf8_lossy(xml).replace("Extended", "Tampered");
            let bad_ref =
                verify_xml_signatures_with_trust(tampered.as_bytes(), &validator).unwrap();
            assert!(!bad_ref[0].integrity_matches(), "{label} tampered");
            assert_eq!(bad_ref[0].signature_value, SignatureCheck::Match, "{label}");
            assert_eq!(
                bad_ref[0].references[0].digest,
                SignatureCheck::Mismatch,
                "{label}"
            );

            // Corrupting SignedInfo fails SignatureValue cryptographically.
            let bad_si_str = String::from_utf8_lossy(xml).replace(
                "Algorithm=\"http://www.w3.org/2001/04/xmlenc#sha256\"",
                "Algorithm=\"http://www.w3.org/2001/04/xmldsig-more#sha384\"",
            );
            let bad_si =
                verify_xml_signatures_with_trust(bad_si_str.as_bytes(), &validator).unwrap();
            assert_eq!(
                bad_si[0].signature_value,
                SignatureCheck::Mismatch,
                "{label}: {:?}",
                bad_si[0]
            );
        }
    }
}

#[cfg(feature = "cli")]
mod cli_tsl_and_cades {
    use super::common::build_zip;
    use std::io::Write;

    const LOTL_ROOT: &[u8] = include_bytes!("signature-fixtures/tsl/lotl-root.der");
    const TSL_VALID: &[u8] = include_bytes!("signature-fixtures/tsl/tsl-valid.xml");
    const DOWNSTREAM_SIGNED_XML: &[u8] = include_bytes!("signature-fixtures/pki/signed.xml");

    const CADES_CA: &[u8] = include_bytes!("signature-fixtures/asic-cades/ca-root.der");
    const INVOICE: &[u8] = include_bytes!("signature-fixtures/asic-cades/invoice.xml");
    const MANIFEST_CADES: &[u8] =
        include_bytes!("signature-fixtures/asic-cades/manifest-cades.xml");
    const SIG_ASICE_P7S: &[u8] = include_bytes!("signature-fixtures/asic-cades/signature001.p7s");

    fn verify_time() -> u64 {
        include_str!("signature-fixtures/tsl/time.txt")
            .trim()
            .parse()
            .unwrap()
    }

    #[test]
    fn cli_verify_accepts_tsl_and_lotl_anchor_to_validate_downstream_xml() {
        let stamp = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir =
            std::env::temp_dir().join(format!("sorane-cli-tsl-{}-{stamp}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();

        let lotl_path = dir.join("lotl-root.der");
        let tsl_path = dir.join("tsl-valid.xml");
        let doc_path = dir.join("signed.xml");
        std::fs::write(&lotl_path, LOTL_ROOT).unwrap();
        std::fs::write(&tsl_path, TSL_VALID).unwrap();
        std::fs::write(&doc_path, DOWNSTREAM_SIGNED_XML).unwrap();

        // 1. Valid TSL + LOTL anchor dynamically trusts pki/root.der and validates signed.xml.
        let ok_out = std::process::Command::new(env!("CARGO_BIN_EXE_sorane-xml"))
            .arg("verify")
            .arg(&doc_path)
            .arg("--tsl")
            .arg(&tsl_path)
            .arg("--lotl-anchor")
            .arg(&lotl_path)
            .arg("--at")
            .arg(verify_time().to_string())
            .output()
            .unwrap();
        assert!(ok_out.status.success(), "{ok_out:?}");
        let reports: serde_json::Value = serde_json::from_slice(&ok_out.stdout).unwrap();
        assert_eq!(reports[0]["signer_trust"], "path_validated");

        // 2. Expired NextUpdate fails closed without --allow-expired-tsl.
        let exp_out = std::process::Command::new(env!("CARGO_BIN_EXE_sorane-xml"))
            .arg("verify")
            .arg(&doc_path)
            .arg("--tsl")
            .arg(&tsl_path)
            .arg("--lotl-anchor")
            .arg(&lotl_path)
            .arg("--at")
            .arg("1815000000")
            .output()
            .unwrap();
        assert!(!exp_out.status.success(), "{exp_out:?}");

        // 3. With --allow-expired-tsl, the valid signature succeeds at 2027-07-08.
        let allow_out = std::process::Command::new(env!("CARGO_BIN_EXE_sorane-xml"))
            .arg("verify")
            .arg(&doc_path)
            .arg("--tsl")
            .arg(&tsl_path)
            .arg("--lotl-anchor")
            .arg(&lotl_path)
            .arg("--at")
            .arg("1815000000")
            .arg("--allow-expired-tsl")
            .output()
            .unwrap();
        assert!(allow_out.status.success(), "{allow_out:?}");

        // 4. ASiC-E CAdES (.p7s) verified cleanly through CLI verify.
        let asice = build_zip(&[
            (b"mimetype", true, b"application/vnd.etsi.asic-e+zip"),
            (b"invoice.xml", true, INVOICE),
            (b"META-INF/ASiCManifest001.xml", true, MANIFEST_CADES),
            (b"META-INF/signature001.p7s", true, SIG_ASICE_P7S),
        ]);
        let ca_path = dir.join("cades-ca.der");
        let asice_path = dir.join("cades.asice");
        std::fs::write(&ca_path, CADES_CA).unwrap();
        let mut f = std::fs::File::create(&asice_path).unwrap();
        f.write_all(&asice).unwrap();
        drop(f);

        let cades_out = std::process::Command::new(env!("CARGO_BIN_EXE_sorane-xml"))
            .arg("verify")
            .arg(&asice_path)
            .arg("--trust-anchor")
            .arg(&ca_path)
            .arg("--at")
            .arg(verify_time().to_string())
            .output()
            .unwrap();
        assert!(cades_out.status.success(), "{cades_out:?}");
        let cades_json: serde_json::Value = serde_json::from_slice(&cades_out.stdout).unwrap();
        assert_eq!(
            cades_json["cms_sources"][0]["signer_trust"],
            "path_validated"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }
}

#[cfg(feature = "pdf-signature-verification")]
mod ltv_pdf_check {
    use sorane_xml::build_ltv_upgrade_request;

    const SIGNED_PDF: &[u8] = include_bytes!("signature-fixtures/timestamp/signed.pdf");

    #[test]
    fn builds_ltv_upgrade_request_from_signed_pdf() {
        let req = build_ltv_upgrade_request(SIGNED_PDF).unwrap();
        assert!(
            !req.certificate_sha256s.is_empty(),
            "expected PDF signer cert fingerprint in LTV request: {req:?}"
        );
    }
}
