// SPDX-License-Identifier: MIT OR Apache-2.0

//! Backward-compatibility checks verifying that `sorane-gov-xml` re-exports
//! `sorane-xml` with `jp-gov` and `jp-trust-anchors` enabled.

use sorane_gov_xml::{
    DocKind, FormatRegistry, GovDocument, GovXmlError, all_trust_presets, audit_xml_security,
    inspect, jp_public_document_anchors,
};

#[test]
fn facade_reexports_jp_formats_and_trust_anchors() {
    let xml = br#"<?xml version="1.0" encoding="UTF-8"?>
<DATA xmlns="http://xml.e-tax.nta.go.jp/XSD/shotoku">
  <IT><ZEIMUSHO>Test Tax Office</ZEIMUSHO></IT>
</DATA>"#;

    let doc: GovDocument = inspect(xml).expect("inspect e-Tax XML");
    assert_eq!(doc.kind, DocKind::Etax);
    assert_eq!(doc.format_id.as_deref(), Some("etax"));

    let audit = audit_xml_security(xml);
    assert!(audit.safe);

    assert!(
        !all_trust_presets().is_empty(),
        "sorane-gov-xml must enable jp-trust-anchors"
    );
    assert!(!jp_public_document_anchors().is_empty());

    let reg = FormatRegistry::builtin();
    let _: Result<GovDocument, GovXmlError> = reg.inspect(xml);
}

#[cfg(feature = "xslt")]
#[test]
fn facade_reexports_xslt_api() {
    let xsl = br#"<xsl:stylesheet version="1.0" xmlns:xsl="http://www.w3.org/1999/XSL/Transform">
      <xsl:output method="html"/>
      <xsl:template match="/"><p><xsl:value-of select="/R/A"/></p></xsl:template>
    </xsl:stylesheet>"#;
    let engine = sorane_gov_xml::PureRustXslt1Engine::new();
    let rendered = sorane_gov_xml::render_xml_with_xsl(
        br#"<R><A>ok</A></R>"#,
        xsl,
        None,
        &engine,
        &sorane_gov_xml::XsltOptions::default(),
        &sorane_gov_xml::SandboxOptions::default(),
    )
    .expect("render with xsl");
    assert!(rendered.sanitized_html.html.contains("ok"));
}

#[cfg(feature = "signature-verification")]
#[test]
fn facade_reexports_signature_verification() {
    let err = sorane_gov_xml::verify_xml_signatures(br#"<!DOCTYPE x [<!ENTITY a "b">]><x/>"#);
    assert!(err.is_err());
}

#[cfg(feature = "zip")]
#[test]
fn facade_reexports_zip_package_classification() {
    assert!(sorane_gov_xml::is_excluded_container_entry(
        "[Content_Types].xml"
    ));
    assert!(!sorane_gov_xml::is_egov_zip(b"not a zip"));
    assert!(!sorane_gov_xml::is_official_xml_package_zip(b"not a zip"));
    assert!(sorane_gov_xml::classify_zip_package(b"not a zip").is_err());
    assert!(sorane_gov_xml::ZipPackageKind::EgovOfficial.is_egov_official());
}
