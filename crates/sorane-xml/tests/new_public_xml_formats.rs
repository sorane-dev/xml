// SPDX-License-Identifier: MIT OR Apache-2.0

use sorane_xml::{DocKind, detect_kind, inspect};

#[cfg(feature = "jp-gov")]
#[test]
fn dispatches_eegs_env_report() {
    let xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<温対法報告書 xmlns="https://eegs.env.go.jp/schema/ontai/v1">
  <報告年度>令和7年度</報告年度>
  <特定排出者名称>テスト株式会社</特定排出者名称>
  <温室効果ガス排出量合計>1000</温室効果ガス排出量合計>
</温対法報告書>"#
        .as_bytes();
    assert_eq!(detect_kind(xml), Some(DocKind::EegsEnvReport));
    let doc = inspect(xml).expect("inspect eegs");
    assert_eq!(doc.kind, DocKind::EegsEnvReport);
}

#[test]
fn dispatches_pmda_icsr_without_shadowing_cda() {
    let xml = br#"<?xml version="1.0" encoding="UTF-8"?>
<MCCI_IN200100UV01 xmlns="urn:hl7-org:v3" ITSVersion="XML_1.0">
  <id root="2.16.840.1.113883.3.989.2.1.3.22" extension="B-001"/>
  <PORR_IN049016UV>
    <controlActProcess><subject><investigationEvent>
      <id root="2.16.840.1.113883.3.989.2.1.3.1" extension="JP-CASE-01"/>
    </investigationEvent></subject></controlActProcess>
  </PORR_IN049016UV>
</MCCI_IN200100UV01>"#;
    assert_eq!(detect_kind(xml), Some(DocKind::PmdaIcsr));
    let doc = inspect(xml).expect("inspect pmda icsr");
    assert_eq!(doc.kind, DocKind::PmdaIcsr);
}

#[test]
fn dispatches_oecd_tax_exchange() {
    let xml = br#"<?xml version="1.0" encoding="UTF-8"?>
<crs:CRS_OECD xmlns:crs="urn:oecd:ties:crs:v3" version="3.0">
  <crs:MessageSpec>
    <crs:MessageRefId>JP2026-01</crs:MessageRefId>
    <crs:ReportingPeriod>2025-12-31</crs:ReportingPeriod>
  </crs:MessageSpec>
</crs:CRS_OECD>"#;
    assert_eq!(detect_kind(xml), Some(DocKind::OecdTaxExchange));
    let doc = inspect(xml).expect("inspect crs");
    assert_eq!(doc.kind, DocKind::OecdTaxExchange);
}

#[cfg(feature = "jp-gov")]
#[test]
fn dispatches_ndl_dcndl_before_dcat() {
    let xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<rdf:RDF xmlns:rdf="http://www.w3.org/1999/02/22-rdf-syntax-ns#"
         xmlns:dcterms="http://purl.org/dc/terms/"
         xmlns:dcndl="http://ndl.go.jp/dcndl/terms/">
  <dcndl:BibResource rdf:about="https://ndlsearch.ndl.go.jp/books/R1">
    <dcterms:title>公文書管理法解説</dcterms:title>
  </dcndl:BibResource>
</rdf:RDF>"#
        .as_bytes();
    assert_eq!(detect_kind(xml), Some(DocKind::NdlDcndl));
    let doc = inspect(xml).expect("inspect dcndl");
    assert_eq!(doc.kind, DocKind::NdlDcndl);
}

#[test]
fn dispatches_eu_eforms() {
    let xml = br#"<?xml version="1.0" encoding="UTF-8"?>
<ContractNotice xmlns="urn:oasis:names:specification:ubl:schema:xsd:ContractNotice-2"
                xmlns:cbc="urn:oasis:names:specification:ubl:schema:xsd:CommonBasicComponents-2">
  <cbc:ID>2026-OJS-0001</cbc:ID>
  <cbc:IssueDate>2026-12-01</cbc:IssueDate>
</ContractNotice>"#;
    assert_eq!(detect_kind(xml), Some(DocKind::EuEforms));
    let doc = inspect(xml).expect("inspect eforms");
    assert_eq!(doc.kind, DocKind::EuEforms);
}

#[test]
fn dispatches_uncefact_cii() {
    let xml = br#"<?xml version="1.0" encoding="UTF-8"?>
<rsm:CrossIndustryInvoice xmlns:rsm="urn:un:unece:uncefact:data:standard:CrossIndustryInvoice:100"
                          xmlns:ram="urn:un:unece:uncefact:data:standard:ReusableAggregateBusinessInformationEntity:100">
  <rsm:ExchangedDocument>
    <ram:ID>CII-2026-1</ram:ID>
    <ram:TypeCode>380</ram:TypeCode>
  </rsm:ExchangedDocument>
</rsm:CrossIndustryInvoice>"#;
    assert_eq!(detect_kind(xml), Some(DocKind::UncefactCii));
    let doc = inspect(xml).expect("inspect cii");
    assert_eq!(doc.kind, DocKind::UncefactCii);
}

#[test]
fn dispatches_akoma_ntoso() {
    let xml = br#"<?xml version="1.0" encoding="UTF-8"?>
<akomaNtoso xmlns="http://docs.oasis-open.org/legaldocml/ns/akn/3.0">
  <act name="act">
    <preface><p><docTitle>Open XML Standards Act</docTitle></p></preface>
  </act>
</akomaNtoso>"#;
    assert_eq!(detect_kind(xml), Some(DocKind::AkomaNtoso));
    let doc = inspect(xml).expect("inspect akoma ntoso");
    assert_eq!(doc.kind, DocKind::AkomaNtoso);
}
