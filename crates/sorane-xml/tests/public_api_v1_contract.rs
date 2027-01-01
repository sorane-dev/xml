// SPDX-License-Identifier: MIT OR Apache-2.0

//! SemVer v1.0 public API contract test for `sorane-xml`.
//!
//! Guards against accidental breaking renames, trait regressions (`Send + Sync`),
//! or serde round-trip breaks across feature combinations.

use sorane_xml::{
    DiffChangeKind, DisarmActionKind, DisarmOptions, DisarmProfile, DisarmReport, DocKind,
    DocumentFontCoverage, FormatRegistry, GovDocument, GovXmlError, InspectOptions, IvsAnalysis,
    LtvEvidenceBundle, LtvUpgradeRequest, PiiKind, PiiReport, ProcessDocumentOptions,
    RedactionMode, Scene3d, SecurityFindingCode, SecuritySeverity, SpecialCharKind, Terrain3dScene,
    TerrainColorMode, ValueFormat, XmlDiffReport, XmlDocument, XmlError, XmlSecurityAuditOptions,
    XmlSecurityAuditReport, analyze_ivs_xml, audit_xml_security, build_ltv_upgrade_request,
    detect_pii_in_document, diff_xml, disarm_xml, extract_font_coverage_xml, inspect,
    process_document, redact_document,
};

fn assert_send_sync<T: Send + Sync>() {}

#[test]
fn core_types_are_send_and_sync() {
    assert_send_sync::<GovDocument>();
    assert_send_sync::<XmlDocument>();
    assert_send_sync::<GovXmlError>();
    assert_send_sync::<XmlError>();
    assert_send_sync::<XmlSecurityAuditReport>();
    assert_send_sync::<DisarmReport>();
    assert_send_sync::<XmlDiffReport>();
    assert_send_sync::<PiiReport>();
    assert_send_sync::<IvsAnalysis>();
    assert_send_sync::<DocumentFontCoverage>();
    assert_send_sync::<LtvUpgradeRequest>();
    assert_send_sync::<LtvEvidenceBundle>();
    assert_send_sync::<FormatRegistry>();
    assert_send_sync::<Scene3d>();
    assert_send_sync::<Terrain3dScene>();
    assert_send_sync::<TerrainColorMode>();
}

#[test]
fn type_aliases_and_default_options_remain_stable() {
    let _: XmlSecurityAuditOptions = XmlSecurityAuditOptions::default();
    let _: DisarmOptions = DisarmOptions::default();
    let _: InspectOptions = InspectOptions::default();
    let _: ProcessDocumentOptions = ProcessDocumentOptions::default();

    let xml =
        br#"<?xml version="1.0" encoding="UTF-8"?><Notice><Title>v1 Contract</Title></Notice>"#;
    let doc: XmlDocument = inspect(xml).expect("inspect must succeed");
    let err: Result<XmlDocument, XmlError> = inspect(b"");
    assert!(err.is_err());

    let audit = audit_xml_security(xml);
    assert!(audit.safe);
    let disarmed = disarm_xml(xml, &DisarmOptions::default()).expect("disarm must succeed");
    assert!(disarmed.report.output_safe);
    let diff = diff_xml(xml, xml).expect("diff must succeed");
    assert!(diff.is_identical());
    let ivs = analyze_ivs_xml(xml).expect("analyze_ivs_xml must succeed");
    assert_eq!(ivs.total_occurrences, 0);
    let cov = extract_font_coverage_xml(xml).expect("extract_font_coverage_xml must succeed");
    assert!(cov.total_chars > 0);
    let pii = detect_pii_in_document(&doc);
    assert!(pii.findings.is_empty());
    let _redacted = redact_document(&doc, RedactionMode::Mask);
    let ltv = build_ltv_upgrade_request(xml).expect("ltv request must succeed");
    assert_eq!(ltv.document_sha256.len(), 64);
    let processed = process_document(xml, &ProcessDocumentOptions::default());
    assert_eq!(processed.document.as_ref().unwrap().title, doc.title);
}

#[test]
fn non_exhaustive_enums_require_wildcard_matching_for_downstream_crates() {
    // Compile-time check: downstream callers must handle future variants gracefully.
    let kind = DocKind::GenericXml;
    let _ = match kind {
        DocKind::GenericXml => "generic",
        _ => "other",
    };
    let finding = SecurityFindingCode::MalformedXml;
    let _ = match finding {
        SecurityFindingCode::MalformedXml => "malformed",
        _ => "other",
    };
    let profile = DisarmProfile::Strict;
    let _ = match profile {
        DisarmProfile::Strict => "strict",
        _ => "other",
    };
    let action = DisarmActionKind::Stripped;
    let _ = match action {
        DisarmActionKind::Stripped => "stripped",
        _ => "other",
    };
    let pii = PiiKind::MyNumber;
    let _ = match pii {
        PiiKind::MyNumber => "my_number",
        _ => "other",
    };
    let special = SpecialCharKind::IdeographicVariationSequence;
    let _ = match special {
        SpecialCharKind::IdeographicVariationSequence => "ivs",
        _ => "other",
    };
    let fmt = ValueFormat::Jpy;
    let _ = match fmt {
        ValueFormat::Jpy => "jpy",
        _ => "other",
    };

    // Fixed-domain enums remain exhaustively matchable.
    let sev = SecuritySeverity::High;
    let _ = match sev {
        SecuritySeverity::Low
        | SecuritySeverity::Medium
        | SecuritySeverity::High
        | SecuritySeverity::Critical => true,
    };
    let change = DiffChangeKind::Changed;
    let _ = match change {
        DiffChangeKind::Added | DiffChangeKind::Removed | DiffChangeKind::Changed => true,
    };
}

#[test]
fn core_reports_roundtrip_via_serde_json() {
    let xml = br#"<?xml version="1.0" encoding="UTF-8"?><Notice><Title>Roundtrip</Title><Body>OK</Body></Notice>"#;
    let doc = inspect(xml).unwrap();
    let doc_rt: GovDocument = serde_json::from_str(&serde_json::to_string(&doc).unwrap()).unwrap();
    assert_eq!(doc_rt.title, doc.title);
    assert_eq!(doc_rt.kind, doc.kind);

    let audit = audit_xml_security(xml);
    let audit_rt: XmlSecurityAuditReport =
        serde_json::from_str(&serde_json::to_string(&audit).unwrap()).unwrap();
    assert_eq!(audit_rt.safe, audit.safe);

    let diff = diff_xml(xml, br#"<Notice><Title>Changed</Title></Notice>"#).unwrap();
    let diff_rt: XmlDiffReport =
        serde_json::from_str(&serde_json::to_string(&diff).unwrap()).unwrap();
    assert_eq!(diff_rt.total_changes, diff.total_changes);

    let ltv_req = build_ltv_upgrade_request(xml).unwrap();
    let ltv_rt: LtvUpgradeRequest =
        serde_json::from_str(&serde_json::to_string(&ltv_req).unwrap()).unwrap();
    assert_eq!(ltv_rt.document_sha256, ltv_req.document_sha256);
}

#[cfg(feature = "ooxml")]
#[test]
fn ooxml_default_feature_contract_types_are_send_and_sync() {
    use sorane_xml::{
        OoxmlAuditOptions, OoxmlAuditReport, OoxmlInspectOptions, OoxmlInspection, OoxmlKind,
        OoxmlRenderOptions, PptxSvgOptions, RenderEnvelope, RenderTrustState,
        RenderVerificationResult, RenderedOoxml, RenderedPptx,
    };

    assert_send_sync::<OoxmlAuditOptions>();
    assert_send_sync::<OoxmlAuditReport>();
    assert_send_sync::<OoxmlInspectOptions>();
    assert_send_sync::<OoxmlInspection>();
    assert_send_sync::<OoxmlRenderOptions>();
    assert_send_sync::<RenderedOoxml>();
    assert_send_sync::<PptxSvgOptions>();
    assert_send_sync::<RenderedPptx>();
    assert_send_sync::<RenderEnvelope>();
    assert_send_sync::<RenderVerificationResult>();
    assert_send_sync::<RenderTrustState>();
    assert_send_sync::<OoxmlKind>();

    let preset = OoxmlRenderOptions::for_typeset_pdfa();
    assert!(preset.prefer_mathml);
}
