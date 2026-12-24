// SPDX-License-Identifier: MIT OR Apache-2.0

#![cfg(feature = "jp-gov")]

#[cfg(feature = "zip")]
mod common;

use encoding_rs::SHIFT_JIS;
use sorane_xml::{DocKind, GovXmlError, detect_kind, formats::xml_view::apply_xml_view, inspect};

#[test]
fn decodes_shift_jis_egov_xml_and_extracts_xmldsig_metadata() {
    let xml = r#"<?xml version="1.0" encoding="Shift_JIS"?>
<?xml-stylesheet type="text/xsl" href="notice.xsl"?>
<公文書>
  <通知書名称>標準報酬月額決定通知書</通知書名称>
  <発行機関>日本年金機構</発行機関>
  <到達番号>2026122100001234</到達番号>
  <事業所名称>そらねテスト株式会社</事業所名称>
  <Signature xmlns="http://www.w3.org/2000/09/xmldsig#" Id="sig-1">
    <SignedInfo>
      <CanonicalizationMethod Algorithm="http://www.w3.org/TR/2001/REC-xml-c14n-20010315"/>
      <SignatureMethod Algorithm="http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"/>
      <Reference URI="">
        <DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"/>
      </Reference>
    </SignedInfo>
    <KeyInfo>
      <X509Data>
        <X509SubjectName>CN=Japan Pension Service Test</X509SubjectName>
        <X509Certificate>MIIBIjAN</X509Certificate>
      </X509Data>
    </KeyInfo>
    <Object>
      <QualifyingProperties xmlns="http://uri.etsi.org/01903/v1.3.2#">
        <SignedProperties>
          <SignedSignatureProperties>
            <SigningTime>2026-12-21T10:00:00Z</SigningTime>
          </SignedSignatureProperties>
        </SignedProperties>
      </QualifyingProperties>
    </Object>
  </Signature>
</公文書>"#;
    let (sjis, _, had_errors) = SHIFT_JIS.encode(xml);
    assert!(!had_errors);

    assert_eq!(detect_kind(&sjis), Some(DocKind::EgovOfficial));
    let doc = inspect(&sjis).unwrap();
    assert_eq!(doc.kind, DocKind::EgovOfficial);
    assert_eq!(doc.title, "標準報酬月額決定通知書");
    assert_eq!(doc.stylesheet_href.as_deref(), Some("notice.xsl"));
    assert_eq!(doc.signatures.len(), 1);
    assert!(!doc.signatures[0].verified);
    assert!(doc.signatures[0].has_x509_certificate);
    assert!(doc.signatures[0].has_xades);
    assert_eq!(
        doc.signatures[0].xades_signing_time.as_deref(),
        Some("2026-12-21T10:00:00Z")
    );

    let md = doc.to_markdown();
    assert!(md.contains("標準報酬月額決定通知書"));
    assert!(md.contains("rsa-sha256"));
    let html = doc.to_html();
    assert!(html.contains("sorane-gov-doc"));
    assert!(html.contains("XML署名 1件（未検証）"));
    let svg = doc.to_summary_svg();
    assert!(svg.starts_with("<svg "));
    assert!(svg.contains("そらねテスト株式会社"));
}

#[cfg(feature = "zip")]
#[test]
fn inspects_egov_double_zip_with_cp932_filenames_and_rejects_bombs() {
    let xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<?xml-stylesheet type="text/xsl" href="様式.xsl"?>
<公文書><通知書名称>資格取得確認通知書</通知書名称><到達番号>777</到達番号></公文書>"#;
    let xsl = r#"<?xml version="1.0" encoding="UTF-8"?>
<xsl:stylesheet version="1.0" xmlns:xsl="http://www.w3.org/1999/XSL/Transform">
  <xsl:template match="/"><html><body>ok</body></html></xsl:template>
</xsl:stylesheet>"#;

    let (xml_name, _, _) = SHIFT_JIS.encode("決定通知書.xml");
    let (xsl_name, _, _) = SHIFT_JIS.encode("様式.xsl");
    let inner = common::build_zip(&[
        (xml_name.as_ref(), false, xml.as_bytes()),
        (xsl_name.as_ref(), false, xsl.as_bytes()),
    ]);
    let outer = common::build_zip(&[(b"batch.zip", true, &inner)]);

    assert_eq!(detect_kind(&outer), Some(DocKind::EgovPackage));
    let doc = inspect(&outer).unwrap();
    assert_eq!(doc.kind, DocKind::EgovPackage);
    assert_eq!(doc.title, "資格取得確認通知書");
    assert!(
        doc.package_entries
            .iter()
            .any(|e| e.path == "batch/決定通知書.xml")
    );
    assert!(
        doc.package_entries
            .iter()
            .any(|e| e.path == "batch/様式.xsl")
    );

    let traversal = common::build_zip(&[(b"../evil.xml", true, b"<a/>")]);
    assert!(matches!(inspect(&traversal), Err(GovXmlError::Zip(_))));

    let bomb = common::build_zip_with_declared_size(b"huge.xml", b"<a/>", 100 * 1024 * 1024);
    assert!(matches!(inspect(&bomb), Err(GovXmlError::SizeLimit(_))));
}

#[test]
fn rejects_internal_dtd_entities_and_strips_external_doctype() {
    let internal_dtd = br#"<!DOCTYPE root [<!ENTITY lol "lol">]><root>&lol;</root>"#;
    assert!(matches!(
        inspect(internal_dtd),
        Err(GovXmlError::XmlParse(_))
    ));

    let external_doctype = r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE INDEX_D SYSTEM "INDEX_D.DTD">
<INDEX_D><基礎情報><業務名>橋梁補修設計</業務名></基礎情報></INDEX_D>"#
        .as_bytes();
    let doc = inspect(external_doctype).unwrap();
    assert_eq!(doc.kind, DocKind::CalsEc);
    assert!(doc.to_markdown().contains("橋梁補修設計"));
}

#[test]
fn inspects_etax_eltax_myna_jp_pint_jma_jpo_and_xml_view() {
    let etax = r#"<?xml version="1.0" encoding="UTF-8"?>
<DATA xmlns="http://xml.e-tax.nta.go.jp/XSD/kyotsu" VR="2.0" softNM="SoraneTest">
  <IT VR="1.0"><TEISYUTSU_DAY><era>5</era><yy>8</yy><mm>3</mm><dd>15</dd></TEISYUTSU_DAY></IT>
</DATA>"#
        .as_bytes();
    let etax_doc = inspect(etax).unwrap();
    assert_eq!(etax_doc.kind, DocKind::Etax);
    assert!(etax_doc.to_markdown().contains("令和8年3月15日"));

    let eltax = r#"<?xml version="1.0" encoding="UTF-8"?>
<ELTAX xmlns="http://www.eltax.jp/schema/v1"><H1>test</H1></ELTAX>"#
        .as_bytes();
    assert_eq!(detect_kind(eltax), Some(DocKind::Eltax));

    let cda = r#"<?xml version="1.0" encoding="UTF-8"?>
<ClinicalDocument xmlns="urn:hl7-org:v3">
  <title>特定健康診査結果</title>
  <effectiveTime value="20261101"/>
  <observation><code code="9N001000000000001" displayName="身長"/><value value="170.5" unit="cm"/></observation>
</ClinicalDocument>"#
        .as_bytes();
    let cda_doc = inspect(cda).unwrap();
    assert_eq!(cda_doc.kind, DocKind::MynaHealthCheck);
    assert!(cda_doc.to_markdown().contains("170.5 cm"));

    let med = r#"<?xml version="1.0" encoding="UTF-8"?>
<医療費通知><医療費明細><診療年月>2026-10</診療年月><受診者氏名>山田太郎</受診者氏名><医療機関名称>そらね医院</医療機関名称><支払金額>3500</支払金額></医療費明細></医療費通知>"#
        .as_bytes();
    let med_doc = inspect(med).unwrap();
    assert_eq!(med_doc.kind, DocKind::MynaMedicalExpense);
    assert!(med_doc.to_markdown().contains("そらね医院"));

    let pint = r#"<?xml version="1.0" encoding="UTF-8"?>
<Invoice xmlns="urn:oasis:names:specification:ubl:schema:xsd:Invoice-2"
         xmlns:cac="urn:oasis:names:specification:ubl:schema:xsd:CommonAggregateComponents-2"
         xmlns:cbc="urn:oasis:names:specification:ubl:schema:xsd:CommonBasicComponents-2">
  <cbc:CustomizationID>urn:peppol:pint:billing-1@jp-1</cbc:CustomizationID>
  <cbc:ID>INV-2026-001</cbc:ID>
  <cbc:IssueDate>2026-12-01</cbc:IssueDate>
  <cbc:DocumentCurrencyCode>JPY</cbc:DocumentCurrencyCode>
  <cac:AccountingSupplierParty><cac:Party><cac:PartyName><cbc:Name>そらね株式会社</cbc:Name></cac:PartyName></cac:Party></cac:AccountingSupplierParty>
  <cac:AccountingCustomerParty><cac:Party><cac:PartyName><cbc:Name>取引先合同会社</cbc:Name></cac:PartyName></cac:Party></cac:AccountingCustomerParty>
  <cac:TaxTotal><cac:TaxSubtotal><cbc:TaxableAmount>10000</cbc:TaxableAmount><cbc:TaxAmount>1000</cbc:TaxAmount><cac:TaxCategory><cbc:Percent>10</cbc:Percent></cac:TaxCategory></cac:TaxSubtotal></cac:TaxTotal>
  <cac:LegalMonetaryTotal><cbc:PayableAmount>11000</cbc:PayableAmount></cac:LegalMonetaryTotal>
  <cac:InvoiceLine><cbc:ID>1</cbc:ID><cbc:InvoicedQuantity>2</cbc:InvoicedQuantity><cbc:LineExtensionAmount>10000</cbc:LineExtensionAmount><cac:Item><cbc:Name>クラウド利用料</cbc:Name></cac:Item><cac:Price><cbc:PriceAmount>5000</cbc:PriceAmount></cac:Price></cac:InvoiceLine>
</Invoice>"#
        .as_bytes();
    let pint_doc = inspect(pint).unwrap();
    assert_eq!(pint_doc.kind, DocKind::JpPintInvoice);
    assert!(pint_doc.to_markdown().contains("11000 JPY"));
    assert!(pint_doc.to_markdown().contains("クラウド利用料"));

    let jma = r#"<?xml version="1.0" encoding="UTF-8"?>
<Report xmlns="http://xml.kishou.go.jp/jmaxml1/">
  <Control><Title>気象特別警報・警報・注意報</Title><DateTime>2026-12-21T03:00:00Z</DateTime><Status>通常</Status><PublishingOffice>気象庁</PublishingOffice></Control>
  <Head><ReportDateTime>2026-12-21T12:00:00+09:00</ReportDateTime><InfoType>発表</InfoType><InfoKind>震源・震度に関する情報</InfoKind><Headline><Text>大雨警報を発表</Text></Headline></Head>
  <Body><Item><Kind><Name>大雨警報</Name></Kind><Area><Name>東京地方</Name></Area></Item></Body>
</Report>"#
        .as_bytes();
    let jma_doc = inspect(jma).unwrap();
    assert_eq!(jma_doc.kind, DocKind::JmaDisaster);
    assert!(
        jma_doc
            .metadata
            .iter()
            .any(|kv| kv.label == "情報形態" && kv.value == "発表")
    );
    assert!(
        jma_doc
            .metadata
            .iter()
            .any(|kv| kv.label == "情報種別" && kv.value == "震源・震度に関する情報")
    );
    let jma_md = jma_doc.to_markdown();
    assert!(jma_md.contains("大雨警報を発表"));
    assert!(jma_md.contains("震源・震度に関する情報"));

    let lalert = r#"<?xml version="1.0" encoding="UTF-8"?>
<EDXLDistribution xmlns="urn:oasis:names:tc:emergency:EDXL:DE:1.0"><distributionID>LA-1</distributionID><senderID>city.example</senderID></EDXLDistribution>"#
        .as_bytes();
    assert_eq!(detect_kind(lalert), Some(DocKind::LAlertCommons));

    let jpo = r#"<?xml version="1.0" encoding="UTF-8"?>
<RegisteredPatentPublication xmlns="http://www.jpo.go.jp/standards/XMLSchema/ST96/JPPatent">
  <InventionTitle>文書レンダリング装置</InventionTitle>
  <DocumentNumber>JP7000001B2</DocumentNumber>
  <Applicant><OrganizationStandardName>そらね技研</OrganizationStandardName></Applicant>
  <Claims><Claim num="1">XMLを変換する装置。</Claim></Claims>
</RegisteredPatentPublication>"#
        .as_bytes();
    let jpo_doc = inspect(jpo).unwrap();
    assert_eq!(jpo_doc.kind, DocKind::JpoPatent);
    assert!(jpo_doc.to_markdown().contains("JP7000001B2"));

    let view_xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<Notice xmlns="urn:example:notice" version="1">
  <Amount>1234567</Amount>
  <Item><Label>基本額</Label></Item>
</Notice>"#
        .as_bytes();
    let view_def = r#"{
      "version": 1,
      "title": "カスタム通知書",
      "root": {
        "namespace": "urn:example:notice",
        "name": "Notice",
        "attributes": { "version": "1" }
      },
      "entries": [
        { "kind": "field", "path": ["Amount"], "label": "金額", "unit": "円", "group_digits": true },
        { "kind": "group", "path": ["Item"], "label": "明細", "entries": [
          { "kind": "field", "path": ["Label"], "label": "項目" }
        ]}
      ]
    }"#
        .as_bytes();
    let view_doc = apply_xml_view(view_xml, view_def).unwrap();
    assert_eq!(view_doc.kind, DocKind::CustomXmlView);
    assert!(view_doc.to_markdown().contains("1,234,567 円"));
}

fn encode_utf16_le(s: &str, bom: bool) -> Vec<u8> {
    let mut out = Vec::with_capacity(s.len() * 2 + 2);
    if bom {
        out.extend_from_slice(&[0xFF, 0xFE]);
    }
    for unit in s.encode_utf16() {
        out.extend_from_slice(&unit.to_le_bytes());
    }
    out
}

fn encode_utf16_be(s: &str, bom: bool) -> Vec<u8> {
    let mut out = Vec::with_capacity(s.len() * 2 + 2);
    if bom {
        out.extend_from_slice(&[0xFE, 0xFF]);
    }
    for unit in s.encode_utf16() {
        out.extend_from_slice(&unit.to_be_bytes());
    }
    out
}

#[test]
fn detects_and_inspects_utf16_eucjp_iso2022jp_and_utf8_boundary_xml() {
    let sample = r#"<?xml version="1.0" encoding="UTF-16"?>
<公文書>
  <通知書名称>標準報酬月額決定通知書</通知書名称>
  <発行機関>日本年金機構</発行機関>
</公文書>"#;

    for bytes in [
        encode_utf16_le(sample, true),
        encode_utf16_be(sample, true),
        encode_utf16_le(sample, false),
        encode_utf16_be(sample, false),
    ] {
        assert_eq!(detect_kind(&bytes), Some(DocKind::EgovOfficial));
        let doc = inspect(&bytes).expect("inspect UTF-16 XML");
        assert_eq!(doc.kind, DocKind::EgovOfficial);
        assert_eq!(doc.title, "標準報酬月額決定通知書");
    }

    assert_eq!(detect_kind(&[0xFF, 0xFE, b'A', 0x00]), None);
    assert_eq!(detect_kind(&[0xFE, 0xFF, 0x00, b'A']), None);

    let euc_xml = r#"<?xml version="1.0" encoding="EUC-JP"?>
<公文書>
  <通知書名称>資格取得確認通知書</通知書名称>
  <発行機関>日本年金機構</発行機関>
</公文書>"#;
    let (euc_bytes, _, had_errors) = encoding_rs::EUC_JP.encode(euc_xml);
    assert!(!had_errors);
    assert_eq!(detect_kind(&euc_bytes), Some(DocKind::EgovOfficial));
    let euc_doc = inspect(&euc_bytes).expect("inspect EUC-JP XML");
    assert_eq!(euc_doc.title, "資格取得確認通知書");

    let iso_declared = r#"<?xml version="1.0" encoding="ISO-2022-JP"?>
<公文書>
  <通知書名称>報酬月額算定通知書</通知書名称>
  <発行機関>日本年金機構</発行機関>
</公文書>"#;
    let (iso_decl_bytes, _, had_errors) = encoding_rs::ISO_2022_JP.encode(iso_declared);
    assert!(!had_errors);
    assert_eq!(detect_kind(&iso_decl_bytes), Some(DocKind::EgovOfficial));
    let iso_decl_doc = inspect(&iso_decl_bytes).expect("inspect declared ISO-2022-JP XML");
    assert_eq!(iso_decl_doc.title, "報酬月額算定通知書");

    let iso_undeclared = r#"<?xml version="1.0"?>
<公文書>
  <通知書名称>賞与支払届受理通知書</通知書名称>
  <発行機関>日本年金機構</発行機関>
</公文書>"#;
    let (iso_raw_bytes, _, had_errors) = encoding_rs::ISO_2022_JP.encode(iso_undeclared);
    assert!(!had_errors);
    assert_eq!(detect_kind(&iso_raw_bytes), Some(DocKind::EgovOfficial));
    let iso_raw_doc = inspect(&iso_raw_bytes).expect("inspect undeclared ISO-2022-JP XML");
    assert_eq!(iso_raw_doc.title, "賞与支払届受理通知書");

    // Place a 3-byte UTF-8 character across byte offset 4096 so sniff_head(data, 4096) splits it.
    let prefix = r#"<?xml version="1.0" encoding="UTF-8"?>
<公文書><通知書名称>境界テスト通知書</通知書名称><備考>"#;
    let mut boundary_xml = String::from(prefix);
    assert!(boundary_xml.len() < 4095);
    boundary_xml.push_str(&"a".repeat(4095 - boundary_xml.len()));
    boundary_xml.push('あ');
    boundary_xml.push_str("</備考></公文書>");
    let boundary_bytes = boundary_xml.as_bytes();
    assert!(std::str::from_utf8(&boundary_bytes[..4096]).is_err());
    assert_eq!(detect_kind(boundary_bytes), Some(DocKind::EgovOfficial));
    let boundary_doc = inspect(boundary_bytes).expect("inspect UTF-8 boundary XML");
    assert_eq!(boundary_doc.title, "境界テスト通知書");
}

#[test]
fn signature_summary_handles_inherited_default_namespace() {
    let etax_signed = br##"<?xml version="1.0" encoding="UTF-8"?>
<DATA xmlns="http://xml.e-tax.nta.go.jp/XSD/hojin">
  <IT><ZEIMUSHO>Kojimachi</ZEIMUSHO></IT>
  <Signature Id="sig-etax-1">
    <SignedInfo>
      <CanonicalizationMethod Algorithm="http://www.w3.org/TR/2001/REC-xml-c14n-20010315"/>
      <SignatureMethod Algorithm="http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"/>
      <Reference URI="#target">
        <Transforms>
          <Transform Algorithm="http://www.w3.org/2000/09/xmldsig#enveloped-signature"/>
        </Transforms>
        <DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"/>
        <DigestValue>AAAA</DigestValue>
      </Reference>
    </SignedInfo>
    <SignatureValue>BBBB</SignatureValue>
    <KeyInfo>
      <X509Data>
        <X509SubjectName>CN=Example Corp</X509SubjectName>
        <X509Certificate>MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8A</X509Certificate>
      </X509Data>
    </KeyInfo>
  </Signature>
</DATA>"##;

    let doc = inspect(etax_signed).expect("inspect e-Tax with inherited-ns Signature");
    assert_eq!(doc.signatures.len(), 1);
    let sig = &doc.signatures[0];
    assert_eq!(sig.id.as_deref(), Some("sig-etax-1"));
    assert_eq!(
        sig.c14n_method.as_deref(),
        Some("http://www.w3.org/TR/2001/REC-xml-c14n-20010315")
    );
    assert_eq!(
        sig.signature_method.as_deref(),
        Some("http://www.w3.org/2001/04/xmldsig-more#rsa-sha256")
    );
    assert_eq!(sig.x509_subject_name.as_deref(), Some("CN=Example Corp"));
    assert!(sig.has_x509_certificate);
    assert_eq!(sig.references.len(), 1);
    assert_eq!(sig.references[0].uri.as_deref(), Some("#target"));
    assert_eq!(
        sig.references[0].digest_method.as_deref(),
        Some("http://www.w3.org/2001/04/xmlenc#sha256")
    );
    assert_eq!(
        sig.references[0].transforms,
        vec!["http://www.w3.org/2000/09/xmldsig#enveloped-signature"]
    );

    let keyinfo_only = br#"<?xml version="1.0" encoding="UTF-8"?>
<DATA xmlns="http://xml.e-tax.nta.go.jp/XSD/hojin">
  <Signature><KeyInfo><X509Data><X509Certificate>MIIB</X509Certificate></X509Data></KeyInfo></Signature>
</DATA>"#;
    let doc2 = inspect(keyinfo_only).expect("inspect keyinfo-only inherited-ns Signature");
    assert_eq!(doc2.signatures.len(), 1);
    assert!(doc2.signatures[0].has_x509_certificate);

    let unrelated = br#"<?xml version="1.0" encoding="UTF-8"?>
<Document xmlns="urn:example:custom">
  <Signature><Author>Alice</Author></Signature>
</Document>"#;
    let doc3 = inspect(unrelated).expect("inspect unrelated Signature element");
    assert!(doc3.signatures.is_empty());
}
