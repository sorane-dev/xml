// SPDX-License-Identifier: MIT OR Apache-2.0

//! End-to-end integration tests for `sorane-trust 0.2.0` / `sorane-pdf 0.2.0` adoption:
//! 1. `EtsiTrustList` -> `TrustListSnapshot` bridge including `ServiceInformationExtensions`
//!    (`AdditionalServiceInformation`, `Qualifications`, `ExpiredCertsRevocationInfo`, `TakenOverBy`)
//!    and historical `<ServiceHistory>` status timelines (runs even under `--no-default-features`).
//! 2. Direct end-entity (`CA:FALSE`) LOTL/TSL signer certificate pinning (`allow_end_entity_trust_anchors`).
//! 3. 2-stage LOTL -> national TSL verification (`verify_lotl_and_child_tsl`) with territory isolation
//!    and `VerifiedTrustList` / `TrustListPool` construction.
//! 4. Downstream ASiC-E CAdES (`.p7s`) via `sorane_trust::cades::verify_cades_detached` (`CadesLevel`,
//!    `CadesSignedAttributes`, `EidasValidationReport`) and ASiC-E XAdES + standalone XML eIDAS
//!    qualification (`verify_asic_zip_with_trust_pool`, `verify_xml_signatures_with_trust_pool`).
//! 5. CLI `sorane-xml verify --lotl <lotl.xml> --tsl <tsl.xml> --lotl-anchor <cert>`.

#[cfg(feature = "zip")]
mod common;

#[test]
fn etsi_trust_list_converts_extensions_qualifications_and_history_to_snapshot() {
    use sorane_xml::{
        TrustListFreshness, TrustListSnapshot, TrustServiceCategory, TrustServiceState,
        parse_etsi_trust_list,
        trust_list::{AdditionalServiceInfo, CriteriaCombinator, QualificationQualifier},
    };

    let xml = br#"<?xml version="1.0" encoding="UTF-8"?>
<TrustServiceStatusList xmlns="http://uri.etsi.org/02231/v2#" TSLTag="http://uri.etsi.org/19612/TSLTag">
  <SchemeInformation>
    <TSLVersionIdentifier>6</TSLVersionIdentifier>
    <TSLSequenceNumber>101</TSLSequenceNumber>
    <TSLType>http://uri.etsi.org/TrstSvc/TrustedList/TSLType/EUgeneric</TSLType>
    <SchemeOperatorName><Name xml:lang="en">Synthetic National Authority</Name></SchemeOperatorName>
    <SchemeTerritory>DE</SchemeTerritory>
    <ListIssueDateTime>2026-01-01T00:00:00Z</ListIssueDateTime>
    <NextUpdate><dateTime>2030-01-01T00:00:00Z</dateTime></NextUpdate>
  </SchemeInformation>
  <TrustServiceProviderList>
    <TrustServiceProvider>
      <TSPInformation><TSPName><Name xml:lang="en">Example QTSP</Name></TSPName></TSPInformation>
      <TSPServices>
        <TSPService>
          <ServiceInformation>
            <ServiceTypeIdentifier>http://uri.etsi.org/TrstSvc/Svctype/CA/QC</ServiceTypeIdentifier>
            <ServiceName><Name xml:lang="en">Example QES CA</Name></ServiceName>
            <ServiceDigitalIdentity>
              <DigitalId><X509Certificate>MAMB</X509Certificate></DigitalId>
            </ServiceDigitalIdentity>
            <ServiceStatus>http://uri.etsi.org/TrstSvc/TrustedList/Svcstatus/granted</ServiceStatus>
            <StatusStartingTime>2025-01-01T00:00:00Z</StatusStartingTime>
            <ServiceInformationExtensions>
              <Extension Critical="true">
                <AdditionalServiceInformation>
                  <URI>http://uri.etsi.org/TrstSvc/TrustedList/SvcInfoExt/ForeSignatures</URI>
                </AdditionalServiceInformation>
              </Extension>
              <Extension Critical="false">
                <ExpiredCertsRevocationInfo>2035-12-31T23:59:59Z</ExpiredCertsRevocationInfo>
              </Extension>
              <Extension Critical="false">
                <TakenOverBy>
                  <TSPName><Name xml:lang="en">Successor QTSP</Name></TSPName>
                </TakenOverBy>
              </Extension>
              <Extension Critical="true">
                <Qualifications>
                  <QualificationElement>
                    <Qualifiers>
                      <Qualifier uri="http://uri.etsi.org/TrstSvc/TrustedList/SvcInfoExt/QCWithQSCD"/>
                      <Qualifier uri="http://uri.etsi.org/TrstSvc/TrustedList/SvcInfoExt/QCForESig"/>
                    </Qualifiers>
                    <CriteriaList assert="all">
                      <PolicySet>
                        <PolicyIdentifier><Identifier>urn:oid:0.4.0.194112.1.2</Identifier></PolicyIdentifier>
                      </PolicySet>
                      <KeyUsage>
                        <KeyUsageBit name="nonRepudiation">true</KeyUsageBit>
                      </KeyUsage>
                    </CriteriaList>
                  </QualificationElement>
                </Qualifications>
              </Extension>
            </ServiceInformationExtensions>
          </ServiceInformation>
          <ServiceHistory>
            <ServiceHistoryInstance>
              <ServiceTypeIdentifier>http://uri.etsi.org/TrstSvc/Svctype/CA/PKC</ServiceTypeIdentifier>
              <ServiceStatus>http://uri.etsi.org/TrstSvc/TrustedList/Svcstatus/undersupervision</ServiceStatus>
              <StatusStartingTime>2020-01-01T00:00:00Z</StatusStartingTime>
            </ServiceHistoryInstance>
          </ServiceHistory>
        </TSPService>
      </TSPServices>
    </TrustServiceProvider>
  </TrustServiceProviderList>
</TrustServiceStatusList>"#;

    let tsl = parse_etsi_trust_list(xml).unwrap();
    let snap = TrustListSnapshot::from(&tsl);
    assert!(snap.is_tlv6());
    assert!(!snap.is_lotl());
    assert_eq!(snap.territory.as_deref(), Some("DE"));
    assert_eq!(snap.sequence_number, Some(101));
    assert_eq!(snap.freshness_at(1_801_440_000), TrustListFreshness::Fresh);

    assert_eq!(snap.services.len(), 1);
    let svc = &snap.services[0];
    assert_eq!(svc.category, TrustServiceCategory::CaQc);
    assert_eq!(svc.state, TrustServiceState::Granted);
    assert_eq!(
        svc.extensions.additional_service_information,
        vec![AdditionalServiceInfo::ForESignatures]
    );
    assert_eq!(
        svc.extensions.expired_certs_revocation_info.as_deref(),
        Some("2035-12-31T23:59:59Z")
    );
    assert_eq!(
        svc.extensions.taken_over_by.as_deref(),
        Some("Successor QTSP")
    );
    assert_eq!(svc.extensions.qualifications.len(), 1);
    let rule = &svc.extensions.qualifications[0];
    assert_eq!(
        rule.qualifiers,
        vec![
            QualificationQualifier::QcWithQscd,
            QualificationQualifier::QcForESig,
        ]
    );
    assert_eq!(rule.criteria.combinator, CriteriaCombinator::All);
    assert!(rule.criteria.matches_certificate(
        &["0.4.0.194112.1.2".into()],
        &["contentCommitment".into()],
        &[],
        &[],
    ));
    assert!(!rule.criteria.matches_certificate(
        &["0.4.0.194112.1.2".into()],
        &["digitalSignature".into()],
        &[],
        &[],
    ));

    // Historical status_at check (2022-01-01 -> historical CA/PKC underSupervision, 2026 -> CA/QC granted).
    let hist = svc.status_at(1_640_995_200).unwrap();
    assert_eq!(*hist.category, TrustServiceCategory::CaPkc);
    assert_eq!(hist.state, TrustServiceState::UnderSupervision);

    let curr = svc.status_at(1_801_440_000).unwrap();
    assert_eq!(*curr.category, TrustServiceCategory::CaQc);
    assert_eq!(curr.state, TrustServiceState::Granted);
}

#[cfg(all(feature = "signature-verification", feature = "zip"))]
mod lotl_tsl_cades_eidas_e2e {
    use super::common::build_zip;
    use sorane_xml::{
        TslVerificationOptions, VerifyOptions,
        eidas::EtsiMainIndication,
        signature::{
            SignatureCheck, SignatureValidation, SignerTrust, cades::CadesLevel,
            pki::CertificateValidator,
        },
        verify_asic_zip_with_trust_pool, verify_lotl_and_child_tsl, verify_tsl_and_extract_trust,
        verify_xml_signatures_with_trust_pool,
    };

    const LOTL_SIGNER: &[u8] = include_bytes!("signature-fixtures/lotl-chain/lotl-signer.der");
    const LOTL_XML: &[u8] = include_bytes!("signature-fixtures/lotl-chain/lotl.xml");
    const DE_TSL_XML: &[u8] = include_bytes!("signature-fixtures/lotl-chain/de-tsl.xml");
    const FR_FORGED_TSL_XML: &[u8] =
        include_bytes!("signature-fixtures/lotl-chain/fr-forged-tsl.xml");

    const ASIC_CADES_INVOICE: &[u8] = include_bytes!("signature-fixtures/asic-cades/invoice.xml");
    const ASIC_CADES_MANIFEST: &[u8] =
        include_bytes!("signature-fixtures/asic-cades/manifest-cades.xml");
    const ASIC_CADES_P7S: &[u8] = include_bytes!("signature-fixtures/asic-cades/signature001.p7s");

    const ASIC_XADES_INVOICE: &[u8] = include_bytes!("signature-fixtures/asic/invoice.xml");
    const ASIC_XADES_ATTACHMENT: &[u8] = include_bytes!("signature-fixtures/asic/attachment.txt");
    const ASIC_XADES_MANIFEST: &[u8] = include_bytes!("signature-fixtures/asic/manifest.xml");
    const ASIC_XADES_SIG: &[u8] = include_bytes!("signature-fixtures/asic/signatures-asice.xml");

    const VERIFY_TIME: u64 = 1_801_440_000;

    #[test]
    fn direct_end_entity_pinning_verifies_lotl_and_fails_closed_when_disabled() {
        // Default TslVerificationOptions allows direct end-entity signer pinning (CA:FALSE).
        let opts = TslVerificationOptions::new(VERIFY_TIME, vec![LOTL_SIGNER.to_vec()]);
        let verified_lotl = verify_tsl_and_extract_trust(LOTL_XML, &opts).unwrap();
        assert!(verified_lotl.is_trusted(), "{verified_lotl:?}");
        assert!(
            verified_lotl.tsl_signatures[0]
                .certificate_path
                .as_ref()
                .is_some_and(|p| p.direct_trust_anchor),
            "expected direct_trust_anchor == true for CA:FALSE pinned LOTL signer"
        );
        assert_eq!(verified_lotl.trust_list.pointers.len(), 2);

        // Disabling direct end-entity pinning must fail closed on a CA:FALSE pinned cert.
        let strict_opts = opts.with_allow_end_entity_trust_anchors(false);
        let err = verify_tsl_and_extract_trust(LOTL_XML, &strict_opts).expect_err(
            "CA:FALSE anchor must be rejected when allow_end_entity_trust_anchors=false",
        );
        assert!(
            err.to_string().contains("CA certificate"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn two_stage_lotl_to_national_tsl_builds_pool_and_verifies_asice_cades_and_xades_eidas() {
        let lotl_opts = TslVerificationOptions::new(VERIFY_TIME, vec![LOTL_SIGNER.to_vec()]);

        // 1. Valid 2-stage LOTL -> DE TSL (child signed by direct end-entity cert from DE pointer).
        let chain =
            verify_lotl_and_child_tsl(LOTL_XML, DE_TSL_XML, &lotl_opts, Some("DE")).unwrap();
        assert!(chain.is_trusted(), "{chain:?}");
        assert_eq!(chain.child_tsls.len(), 1);
        assert_eq!(chain.child_tsls[0].ca_anchor_ders.len(), 2);

        // Cross-territory forgery (FR TSL signed by DE's authorized signer) MUST be rejected!
        let forged =
            verify_lotl_and_child_tsl(LOTL_XML, FR_FORGED_TSL_XML, &lotl_opts, None).unwrap();
        assert!(
            !forged.is_trusted(),
            "DE signer must never be allowed to sign an FR TSL"
        );
        assert!(forged.to_trust_list_pool().unwrap().is_none());

        // Territory filter mismatch MUST be rejected!
        let wrong_filter =
            verify_lotl_and_child_tsl(LOTL_XML, DE_TSL_XML, &lotl_opts, Some("FR")).unwrap();
        assert!(!wrong_filter.is_trusted());

        // 2. Build TrustListPool and eIDAS VerifyOptions from the verified 2-stage chain.
        let pool = chain
            .to_trust_list_pool()
            .unwrap()
            .expect("trusted chain produces TrustListPool");
        assert_eq!(pool.lists().len(), 2);
        let verify_opts: VerifyOptions = chain
            .build_verify_options(VERIFY_TIME)
            .unwrap()
            .expect("trusted chain produces VerifyOptions");
        let (signer_validator, tsa_validator) = verify_opts.build_validators().unwrap();
        let policy = SignatureValidation {
            signer: signer_validator.as_ref(),
            tsa: tsa_validator.as_ref(),
        };

        // 3. Downstream ASiC-E CAdES (.p7s) verification via sorane-trust::cades + eIDAS report.
        let asice_cades = build_zip(&[
            (b"mimetype", true, b"application/vnd.etsi.asic-e+zip"),
            (b"invoice.xml", true, ASIC_CADES_INVOICE),
            (b"META-INF/ASiCManifest001.xml", true, ASIC_CADES_MANIFEST),
            (b"META-INF/signature001.p7s", true, ASIC_CADES_P7S),
        ]);
        let cades_report =
            verify_asic_zip_with_trust_pool(&asice_cades, policy, &pool, None).unwrap();
        assert!(cades_report.integrity_matches(), "{cades_report:?}");
        assert_eq!(cades_report.cms_sources.len(), 1);
        let cms = &cades_report.cms_sources[0];
        assert_eq!(cms.check, SignatureCheck::Match);
        assert_eq!(cms.signer_trust, SignerTrust::PathValidated);
        assert_eq!(cms.cades_level, Some(CadesLevel::BaselineB));
        assert!(
            cms.cades_signed_attributes
                .as_ref()
                .is_some_and(|a| a.has_signing_certificate_v2)
        );
        let cades_eidas = cms
            .eidas
            .as_ref()
            .expect("eIDAS report populated with TrustListPool");
        assert_eq!(
            cades_eidas.main_indication,
            EtsiMainIndication::TotalPassed,
            "{cades_eidas:?}"
        );

        // 4. Downstream ASiC-E XAdES (signatures.xml) verification + eIDAS report.
        let asice_xades = build_zip(&[
            (b"mimetype", true, b"application/vnd.etsi.asic-e+zip"),
            (b"invoice.xml", true, ASIC_XADES_INVOICE),
            (b"docs/attachment.txt", true, ASIC_XADES_ATTACHMENT),
            (b"META-INF/ASiCManifest001.xml", true, ASIC_XADES_MANIFEST),
            (b"META-INF/signatures.xml", true, ASIC_XADES_SIG),
        ]);
        let xades_report =
            verify_asic_zip_with_trust_pool(&asice_xades, policy, &pool, None).unwrap();
        assert!(xades_report.integrity_matches(), "{xades_report:?}");
        assert_eq!(xades_report.sources[0].eidas_reports.len(), 1);
        assert_eq!(
            xades_report.sources[0].eidas_reports[0].main_indication,
            EtsiMainIndication::TotalPassed,
            "{:?}",
            xades_report.sources[0].eidas_reports[0]
        );

        // 5. Standalone XML eIDAS verification (`verify_xml_signatures_with_trust_pool`).
        let direct_lotl_validator = CertificateValidator::new(
            &sorane_xml::signature::pki::CertificateValidationOptions::new(
                VERIFY_TIME,
                vec![LOTL_SIGNER.to_vec()],
            )
            .with_eidas_defaults(),
        )
        .unwrap();
        let xml_eidas = verify_xml_signatures_with_trust_pool(
            LOTL_XML,
            SignatureValidation {
                signer: Some(&direct_lotl_validator),
                tsa: None,
            },
            &pool,
            None,
        )
        .unwrap();
        assert_eq!(xml_eidas.len(), 1);
        assert_eq!(
            xml_eidas[0].eidas.main_indication,
            EtsiMainIndication::TotalPassed,
            "{:?}",
            xml_eidas[0].eidas
        );

        // Tampering standalone XML yields TotalFailed.
        let tampered_lotl = String::from_utf8_lossy(LOTL_XML).replace("350", "999");
        let tampered_eidas = verify_xml_signatures_with_trust_pool(
            tampered_lotl.as_bytes(),
            SignatureValidation {
                signer: Some(&direct_lotl_validator),
                tsa: None,
            },
            &pool,
            None,
        )
        .unwrap();
        assert_eq!(
            tampered_eidas[0].eidas.main_indication,
            EtsiMainIndication::TotalFailed
        );
    }

    #[cfg(feature = "cli")]
    #[test]
    fn cli_verify_supports_two_stage_lotl_and_child_tsl() {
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
            std::env::temp_dir().join(format!("sorane-lotl-cli-{}-{stamp}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();

        let asice_path = dir.join("doc.asice");
        let lotl_path = dir.join("lotl.xml");
        let de_tsl_path = dir.join("de-tsl.xml");
        let fr_forged_path = dir.join("fr-forged-tsl.xml");
        let lotl_anchor_path = dir.join("lotl-signer.der");

        for (p, data) in [
            (&asice_path, asice.as_slice()),
            (&lotl_path, LOTL_XML),
            (&de_tsl_path, DE_TSL_XML),
            (&fr_forged_path, FR_FORGED_TSL_XML),
            (&lotl_anchor_path, LOTL_SIGNER),
        ] {
            let mut f = std::fs::File::create_new(p).unwrap();
            f.write_all(data).unwrap();
        }

        // Valid 2-stage LOTL -> DE TSL verifies the ASiC-E CAdES container cleanly.
        let ok = std::process::Command::new(env!("CARGO_BIN_EXE_sorane-xml"))
            .arg("verify")
            .arg(&asice_path)
            .arg("--lotl")
            .arg(&lotl_path)
            .arg("--tsl")
            .arg(&de_tsl_path)
            .arg("--lotl-anchor")
            .arg(&lotl_anchor_path)
            .arg("--at")
            .arg(VERIFY_TIME.to_string())
            .output()
            .unwrap();
        assert!(ok.status.success(), "CLI 2-stage LOTL->TSL failed: {ok:?}");
        let json: serde_json::Value = serde_json::from_slice(&ok.stdout).unwrap();
        assert_eq!(json["cms_sources"][0]["cades_level"], "baseline-b");

        // Cross-territory forged FR TSL must fail closed.
        let bad = std::process::Command::new(env!("CARGO_BIN_EXE_sorane-xml"))
            .arg("verify")
            .arg(&asice_path)
            .arg("--lotl")
            .arg(&lotl_path)
            .arg("--tsl")
            .arg(&fr_forged_path)
            .arg("--lotl-anchor")
            .arg(&lotl_anchor_path)
            .arg("--at")
            .arg(VERIFY_TIME.to_string())
            .output()
            .unwrap();
        assert!(
            !bad.status.success(),
            "forged cross-territory TSL must fail CLI verification"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }
}
