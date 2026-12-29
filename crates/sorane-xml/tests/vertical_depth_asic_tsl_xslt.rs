// SPDX-License-Identifier: MIT OR Apache-2.0

//! End-to-end vertical-depth tests covering:
//! 1. ETSI EN 319 162 ASiC-E / ASiC-S ZIP classification, cryptographic verification,
//!    manifest integrity, traversal rejection, `inspect_zip_with_inspect_options`, and CLI `verify`.
//! 2. ETSI TS 119 612 TSL verified dynamic trust-anchor pipeline: LOTL -> signed TSL ->
//!    extracted granted CA -> downstream XML signature validation, plus fail-closed checks
//!    for withdrawn CAs, tampered TSLs, untrusted LOTL anchors, and expired `NextUpdate`.
//! 3. Real-world CDISC Define-XML 2.1 + XSLT 1.0 stylesheet rendering via `render_xml_with_xsl`.

#[cfg(feature = "zip")]
mod common;

#[cfg(all(feature = "signature-verification", feature = "zip"))]
mod asic_e2e {
    use super::common::build_zip;
    use sorane_xml::{
        AsicContainerKind, InspectOptions, ZipPackageKind, classify_zip_package,
        inspect_zip_with_inspect_options, is_asic_zip, is_egov_zip, is_official_xml_package_zip,
        signature::{
            SignatureCheck, SignerTrust, VerifyOptions,
            pki::{CertificateValidationOptions, CertificateValidator},
        },
        verify_asic_zip,
    };

    const CA_ROOT: &[u8] = include_bytes!("signature-fixtures/asic/ca-root.der");
    const INVOICE: &[u8] = include_bytes!("signature-fixtures/asic/invoice.xml");
    const ATTACHMENT: &[u8] = include_bytes!("signature-fixtures/asic/attachment.txt");
    const MANIFEST: &[u8] = include_bytes!("signature-fixtures/asic/manifest.xml");
    const SIG_ASICE: &[u8] = include_bytes!("signature-fixtures/asic/signatures-asice.xml");
    const SIG_ASICS: &[u8] = include_bytes!("signature-fixtures/asic/signatures-asics.xml");

    fn verify_time() -> u64 {
        include_str!("signature-fixtures/tsl/time.txt")
            .trim()
            .parse()
            .unwrap()
    }

    fn asic_validator() -> CertificateValidator {
        let opts = CertificateValidationOptions::new(verify_time(), vec![CA_ROOT.to_vec()]);
        CertificateValidator::new(&opts).unwrap()
    }

    #[test]
    fn verifies_signed_asice_container_and_detects_payload_or_manifest_tampering() {
        let asice = build_zip(&[
            (b"mimetype", true, b"application/vnd.etsi.asic-e+zip"),
            (b"invoice.xml", true, INVOICE),
            (b"docs/attachment.txt", true, ATTACHMENT),
            (b"META-INF/ASiCManifest001.xml", true, MANIFEST),
            (b"META-INF/signatures.xml", true, SIG_ASICE),
        ]);

        // Container classification: ASiC must NOT be excluded as ODF/EPUB despite `mimetype`.
        assert_eq!(classify_zip_package(&asice), Ok(ZipPackageKind::Asic));
        assert!(is_asic_zip(&asice));
        assert!(!is_egov_zip(&asice));
        assert!(is_official_xml_package_zip(&asice));

        // Full cryptographic + PKI trust verification.
        let validator = asic_validator();
        let report = verify_asic_zip(&asice, Some(&validator)).unwrap();
        assert_eq!(report.container_kind, AsicContainerKind::AsicE);
        assert_eq!(
            report.mimetype.as_deref(),
            Some("application/vnd.etsi.asic-e+zip")
        );
        assert!(report.integrity_matches(), "{report:?}");
        assert_eq!(report.sources.len(), 1);
        assert_eq!(
            report.sources[0].signatures[0].signer_trust,
            SignerTrust::PathValidated
        );
        assert_eq!(report.manifests.len(), 1);
        assert!(report.manifests[0].covered_by_signature);
        assert!(report.manifests[0].all_digests_match());
        assert_eq!(
            report.covered_entries,
            vec![
                "META-INF/ASiCManifest001.xml",
                "docs/attachment.txt",
                "invoice.xml",
            ]
        );
        assert_eq!(
            report.uncovered_entries,
            vec!["META-INF/signatures.xml", "mimetype"]
        );

        // inspect_zip_with_inspect_options integrates ASiC verification into GovDocument.
        let mut verify_opts = VerifyOptions::integrity_only();
        verify_opts.verification_time_unix_seconds = Some(verify_time());
        verify_opts.trust_anchors = vec![CA_ROOT.to_vec()];
        let doc = inspect_zip_with_inspect_options(
            &asice,
            &sorane_xml::FormatRegistry::builtin(),
            &InspectOptions::default().with_verify(verify_opts),
        )
        .unwrap();
        assert!(
            doc.signatures.iter().any(|s| s.verified
                && s.verification
                    .as_ref()
                    .is_some_and(|v| v.signer_trust == "path_validated")),
            "expected verified ASiC signature in GovDocument: {:?}",
            doc.signatures
        );

        // Tampering payload (`invoice.xml`) breaks ASiCManifest digest and fails integrity_matches.
        let tampered_invoice = String::from_utf8_lossy(INVOICE).replace("001", "999");
        let tampered_asice = build_zip(&[
            (b"mimetype", true, b"application/vnd.etsi.asic-e+zip"),
            (b"invoice.xml", true, tampered_invoice.as_bytes()),
            (b"docs/attachment.txt", true, ATTACHMENT),
            (b"META-INF/ASiCManifest001.xml", true, MANIFEST),
            (b"META-INF/signatures.xml", true, SIG_ASICE),
        ]);
        let tampered_report = verify_asic_zip(&tampered_asice, Some(&validator)).unwrap();
        assert!(!tampered_report.integrity_matches(), "{tampered_report:?}");
        assert!(tampered_report.manifests[0].covered_by_signature);
        assert_eq!(
            tampered_report.manifests[0].entries[0].digest,
            SignatureCheck::Mismatch
        );
        assert_eq!(
            tampered_report.manifests[0].entries[1].digest,
            SignatureCheck::Match
        );
        assert!(
            !tampered_report
                .covered_entries
                .contains(&"invoice.xml".to_owned())
        );

        // Tampering manifest breaks XAdESSignatures digest and revokes covered_by_signature.
        let tampered_manifest = String::from_utf8_lossy(MANIFEST).replace("text/plain", "text/csv");
        let tampered_manifest_zip = build_zip(&[
            (b"mimetype", true, b"application/vnd.etsi.asic-e+zip"),
            (b"invoice.xml", true, INVOICE),
            (b"docs/attachment.txt", true, ATTACHMENT),
            (
                b"META-INF/ASiCManifest001.xml",
                true,
                tampered_manifest.as_bytes(),
            ),
            (b"META-INF/signatures.xml", true, SIG_ASICE),
        ]);
        let bad_manifest_report =
            verify_asic_zip(&tampered_manifest_zip, Some(&validator)).unwrap();
        assert!(!bad_manifest_report.integrity_matches());
        assert!(!bad_manifest_report.manifests[0].covered_by_signature);
        assert!(bad_manifest_report.covered_entries.is_empty());
    }

    #[test]
    fn verifies_signed_asics_container_and_rejects_manifest_path_traversal() {
        let asics = build_zip(&[
            (b"mimetype", true, b"application/vnd.etsi.asic-s+zip"),
            (b"invoice.xml", true, INVOICE),
            (b"META-INF/signatures.xml", true, SIG_ASICS),
        ]);
        assert_eq!(classify_zip_package(&asics), Ok(ZipPackageKind::Asic));
        let report = verify_asic_zip(&asics, Some(&asic_validator())).unwrap();
        assert_eq!(report.container_kind, AsicContainerKind::AsicS);
        assert!(report.integrity_matches(), "{report:?}");
        assert_eq!(report.covered_entries, vec!["invoice.xml"]);

        // Path traversal in an unsigned manifest must be reported as Unsupported and never covered.
        let evil_manifest = br#"<?xml version="1.0" encoding="UTF-8"?>
<ASiCManifest xmlns="http://uri.etsi.org/02918/v1.2.1#" xmlns:ds="http://www.w3.org/2000/09/xmldsig#">
  <DataObjectReference URI="../etc/passwd">
    <ds:DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"/>
    <ds:DigestValue>AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=</ds:DigestValue>
  </DataObjectReference>
</ASiCManifest>"#;
        let evil_zip = build_zip(&[
            (b"mimetype", true, b"application/vnd.etsi.asic-e+zip"),
            (b"invoice.xml", true, INVOICE),
            (b"META-INF/ASiCManifest001.xml", true, evil_manifest),
            (b"META-INF/signatures.xml", true, SIG_ASICE),
        ]);
        let evil_report = verify_asic_zip(&evil_zip, None).unwrap();
        assert!(!evil_report.integrity_matches());
        assert!(matches!(
            evil_report.manifests[0].entries[0].digest,
            SignatureCheck::Unsupported(_)
        ));
        assert_eq!(evil_report.manifests[0].entries[0].resolved_entry, None);
    }

    #[cfg(feature = "cli")]
    #[test]
    fn cli_verify_supports_asice_containers() {
        use std::io::Write;

        let valid_asice = build_zip(&[
            (b"mimetype", true, b"application/vnd.etsi.asic-e+zip"),
            (b"invoice.xml", true, INVOICE),
            (b"docs/attachment.txt", true, ATTACHMENT),
            (b"META-INF/ASiCManifest001.xml", true, MANIFEST),
            (b"META-INF/signatures.xml", true, SIG_ASICE),
        ]);
        let tampered_asice = build_zip(&[
            (b"mimetype", true, b"application/vnd.etsi.asic-e+zip"),
            (
                b"invoice.xml",
                true,
                b"<Invoice><ID>TAMPERED</ID></Invoice>",
            ),
            (b"docs/attachment.txt", true, ATTACHMENT),
            (b"META-INF/ASiCManifest001.xml", true, MANIFEST),
            (b"META-INF/signatures.xml", true, SIG_ASICE),
        ]);

        let stamp = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let root_path = std::env::temp_dir().join(format!(
            "sorane-asic-root-{}-{stamp}.der",
            std::process::id()
        ));
        std::fs::write(&root_path, CA_ROOT).unwrap();

        for (label, bytes, expected_ok) in [
            ("valid", valid_asice, true),
            ("tampered", tampered_asice, false),
        ] {
            let asice_path = std::env::temp_dir().join(format!(
                "sorane-asic-{label}-{}-{stamp}.asice",
                std::process::id()
            ));
            let mut file = std::fs::File::create_new(&asice_path).unwrap();
            file.write_all(&bytes).unwrap();
            drop(file);

            let output = std::process::Command::new(env!("CARGO_BIN_EXE_sorane-xml"))
                .arg("verify")
                .arg(&asice_path)
                .arg("--trust-anchor")
                .arg(&root_path)
                .arg("--at")
                .arg(verify_time().to_string())
                .output()
                .unwrap();
            let _ = std::fs::remove_file(&asice_path);
            assert_eq!(output.status.success(), expected_ok, "{label}: {output:?}");
            let json: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
            assert_eq!(json["container_kind"], "asic_e");
        }

        let _ = std::fs::remove_file(&root_path);
    }
}

#[cfg(feature = "signature-verification")]
mod tsl_e2e {
    use sorane_xml::{
        TslVerificationOptions, signature::SignerTrust, verify_tsl_and_extract_trust,
        verify_xml_signatures_with_trust,
    };

    const LOTL_ROOT: &[u8] = include_bytes!("signature-fixtures/tsl/lotl-root.der");
    const TSL_VALID: &[u8] = include_bytes!("signature-fixtures/tsl/tsl-valid.xml");
    const PKI_ROOT: &[u8] = include_bytes!("signature-fixtures/pki/root.der");
    const UNRELATED_ROOT: &[u8] = include_bytes!("signature-fixtures/pki/unrelated-root.der");
    const DOWNSTREAM_SIGNED_XML: &[u8] = include_bytes!("signature-fixtures/pki/signed.xml");

    fn verify_time() -> u64 {
        include_str!("signature-fixtures/tsl/time.txt")
            .trim()
            .parse()
            .unwrap()
    }

    #[test]
    fn verifies_signed_tsl_extracts_only_granted_ca_and_validates_downstream_xml() {
        let opts = TslVerificationOptions::new(verify_time(), vec![LOTL_ROOT.to_vec()]);
        let verified = verify_tsl_and_extract_trust(TSL_VALID, &opts).unwrap();

        assert!(verified.is_trusted(), "{verified:?}");
        assert!(!verified.next_update_expired);
        assert_eq!(verified.trust_list.territory.as_deref(), Some("JP"));
        assert_eq!(verified.trust_list.sequence_number, Some(42));
        // Only the `granted` CA (pki/root.der) is extracted; the `withdrawn` CA is excluded!
        assert_eq!(verified.ca_anchor_ders.len(), 1);
        assert_eq!(verified.ca_anchor_ders[0].as_slice(), PKI_ROOT);
        assert!(
            !verified
                .ca_anchor_ders
                .iter()
                .any(|d| d.as_slice() == UNRELATED_ROOT)
        );

        // Build downstream CertificateValidator from the verified TSL anchors and verify real signed XML.
        let downstream_validator = verified
            .build_ca_validator(verify_time())
            .unwrap()
            .expect("trusted TSL must yield a downstream CA validator");
        let downstream_reports =
            verify_xml_signatures_with_trust(DOWNSTREAM_SIGNED_XML, &downstream_validator).unwrap();
        assert_eq!(downstream_reports.len(), 1);
        assert!(downstream_reports[0].integrity_matches());
        assert_eq!(
            downstream_reports[0].signer_trust,
            SignerTrust::PathValidated
        );
    }

    #[test]
    fn fails_closed_on_tampered_tsl_wrong_lotl_anchor_and_expired_next_update() {
        // 1. Tampering TSL payload (e.g. changing withdrawn -> granted) fails signature check.
        let tampered_tsl = String::from_utf8_lossy(TSL_VALID).replace("withdrawn", "granted");
        let opts = TslVerificationOptions::new(verify_time(), vec![LOTL_ROOT.to_vec()]);
        let tampered = verify_tsl_and_extract_trust(tampered_tsl.as_bytes(), &opts).unwrap();
        assert!(!tampered.is_trusted());
        assert!(tampered.ca_anchor_ders.is_empty());
        assert!(
            tampered
                .build_ca_validator(verify_time())
                .unwrap()
                .is_none()
        );

        // 2. Verifying against an unrelated LOTL anchor fails trust and yields zero anchors.
        let wrong_lotl = TslVerificationOptions::new(verify_time(), vec![UNRELATED_ROOT.to_vec()]);
        let untrusted = verify_tsl_and_extract_trust(TSL_VALID, &wrong_lotl).unwrap();
        assert!(!untrusted.is_trusted());
        assert!(untrusted.ca_anchor_ders.is_empty());

        // 3. Expired NextUpdate (TSL NextUpdate is 2027-07-01T00:00:00Z = 1814400000) fails closed.
        let after_next_update = 1_815_000_000;
        let expired_opts = TslVerificationOptions::new(after_next_update, vec![LOTL_ROOT.to_vec()]);
        let expired = verify_tsl_and_extract_trust(TSL_VALID, &expired_opts).unwrap();
        assert!(expired.next_update_expired);
        assert!(!expired.is_trusted());
        assert!(expired.ca_anchor_ders.is_empty());

        // 4. Opting into allow_expired_next_update permits anchor extraction when signature is valid.
        let mut allow_expired = expired_opts;
        allow_expired.allow_expired_next_update = true;
        let allowed = verify_tsl_and_extract_trust(TSL_VALID, &allow_expired).unwrap();
        assert!(allowed.next_update_expired);
        assert!(allowed.is_trusted(), "{allowed:?}");
        assert_eq!(allowed.ca_anchor_ders.len(), 1);
    }
}

#[cfg(feature = "xslt")]
mod cdisc_xslt_e2e {
    use sorane_xml::{
        DocKind, PureRustXslt1Engine, SandboxOptions, XsltOptions, render_xml_with_xsl,
    };

    #[test]
    fn renders_cdisc_define_xml_with_xslt1_stylesheet() {
        let define_xml = br#"<?xml version="1.0" encoding="UTF-8"?>
<ODM xmlns="http://www.cdisc.org/ns/odm/v1.3"
     xmlns:def="http://www.cdisc.org/ns/def/v2.1"
     ODMVersion="1.3.2" FileOID="DEF-STUDY-2027" FileType="Snapshot">
  <Study OID="STUDY.2027.01">
    <GlobalVariables>
      <StudyName>PHASE3-ONCOLOGY-JP</StudyName>
      <StudyDescription>Phase 3 Clinical Trial Submission Package</StudyDescription>
      <ProtocolName>PROTO-2027-JP</ProtocolName>
    </GlobalVariables>
    <MetaDataVersion OID="MDV.1" Name="SDTM IG 3.4" def:DefineVersion="2.1.0">
      <ItemGroupDef OID="IG.DM" Name="DM" Repeating="No" Purpose="Tabulation">
        <Description><TranslatedText xml:lang="en">Demographics</TranslatedText></Description>
        <ItemRef ItemOID="IT.DM.USUBJID" Mandatory="Yes"/>
      </ItemGroupDef>
      <ItemGroupDef OID="IG.AE" Name="AE" Repeating="Yes" Purpose="Tabulation">
        <Description><TranslatedText xml:lang="en">Adverse Events</TranslatedText></Description>
        <ItemRef ItemOID="IT.AE.AETERM" Mandatory="Yes"/>
      </ItemGroupDef>
      <ItemDef OID="IT.DM.USUBJID" Name="USUBJID" DataType="text" Length="40"/>
      <ItemDef OID="IT.AE.AETERM" Name="AETERM" DataType="text" Length="200"/>
    </MetaDataVersion>
  </Study>
</ODM>"#;

        let define_xsl = br#"<?xml version="1.0" encoding="UTF-8"?>
<xsl:stylesheet version="1.0"
  xmlns:xsl="http://www.w3.org/1999/XSL/Transform"
  xmlns:odm="http://www.cdisc.org/ns/odm/v1.3">
  <xsl:output method="html" encoding="UTF-8"/>
  <xsl:template match="/">
    <html>
      <body>
        <h1><xsl:value-of select="/odm:ODM/odm:Study/odm:GlobalVariables/odm:StudyName"/></h1>
        <p><xsl:value-of select="/odm:ODM/odm:Study/odm:GlobalVariables/odm:ProtocolName"/></p>
        <table>
          <thead><tr><th>Dataset</th><th>Purpose</th><th>Description</th></tr></thead>
          <tbody>
            <xsl:for-each select="/odm:ODM/odm:Study/odm:MetaDataVersion/odm:ItemGroupDef">
              <tr>
                <td><xsl:value-of select="@Name"/></td>
                <td><xsl:value-of select="@Purpose"/></td>
                <td><xsl:value-of select="odm:Description/odm:TranslatedText"/></td>
              </tr>
            </xsl:for-each>
          </tbody>
        </table>
      </body>
    </html>
  </xsl:template>
</xsl:stylesheet>"#;

        let engine = PureRustXslt1Engine;
        let rendered = render_xml_with_xsl(
            define_xml,
            define_xsl,
            None,
            &engine,
            &XsltOptions::default(),
            &SandboxOptions::default(),
        )
        .unwrap();

        assert_eq!(rendered.doc_kind, DocKind::CdiscDefineXml);
        assert!(rendered.rendered_via_xslt);
        let html = &rendered.sanitized_html.html;
        assert!(html.contains("PHASE3-ONCOLOGY-JP"), "html={html}");
        assert!(html.contains("PROTO-2027-JP"), "html={html}");
        assert!(html.contains("Demographics"), "html={html}");
        assert!(html.contains("Adverse Events"), "html={html}");
        assert!(html.contains("<table"), "html={html}");
        assert!(!html.contains("<script"));
    }
}
