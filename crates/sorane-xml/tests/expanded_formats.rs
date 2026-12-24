// SPDX-License-Identifier: MIT OR Apache-2.0

#[cfg(feature = "jp-gov")]
use sorane_xml::FormatRegistry;
use sorane_xml::{DocKind, detect_kind, inspect};

#[cfg(feature = "jp-gov")]
#[test]
fn nta_housing_loan_and_insurance_payment_reports_route_to_tax_deduction_cert() {
    let cases = [
        ("TEG911", "年末調整のための住宅借入金等特別控除証明書"),
        ("TEG913", "年末調整のための住宅借入金等特別控除証明書"),
        ("HSZ361", "生命保険契約等の一時金の支払調書"),
        ("HSZ401", "損害保険契約等の満期返戻金等の支払調書"),
        ("HSZ831", "生命保険契約等の年金の支払調書"),
        ("HSZ841", "損害保険契約等の年金の支払調書"),
    ];

    for (code, expected_label) in cases {
        let xml = format!(
            r#"<?xml version="1.0" encoding="UTF-8"?>
<{code} xmlns="http://xml.e-tax.nta.go.jp/XSD/kyotsu" VR="1.0">
  <syomeisyoNo>CERT-{code}-001</syomeisyoNo>
  <受取人氏名>そらね 太郎</受取人氏名>
  <支払者名称>架空生命保険株式会社</支払者名称>
  <支払金額>1250000</支払金額>
  <源泉徴収税額>51050</源泉徴収税額>
</{code}>"#
        );
        let bytes = xml.as_bytes();
        assert_eq!(
            detect_kind(bytes),
            Some(DocKind::TaxDeductionCert),
            "detect_kind failed for {code}"
        );
        let doc = inspect(bytes).expect("inspect NTA form");
        assert_eq!(doc.kind, DocKind::TaxDeductionCert);
        assert_eq!(doc.format_id.as_deref(), Some("tax-deduction-cert"));
        assert!(
            doc.title.contains(expected_label) && doc.title.contains(code),
            "unexpected title for {code}: {}",
            doc.title
        );
        assert!(
            doc.metadata
                .iter()
                .any(|kv| kv.label == "様式コード" && kv.value == code)
        );
        assert!(
            doc.metadata
                .iter()
                .any(|kv| kv.label == "証明金額・控除額" && kv.value.contains("1,250,000"))
        );
    }

    let regular_etax = br#"<?xml version="1.0" encoding="UTF-8"?>
<DATA xmlns="http://xml.e-tax.nta.go.jp/XSD/shotoku">
  <IT><ZEIMUSHO>Test Office</ZEIMUSHO></IT>
</DATA>"#;
    assert_eq!(detect_kind(regular_etax), Some(DocKind::Etax));
}

#[cfg(feature = "jp-gov")]
#[test]
fn egov_law_xml_and_law_full_text_wrapper_extract_articles_and_suppl() {
    let law_xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<Law Era="Reiwa" Year="6" Num="001" LawType="Act" PromulgateMonth="4" PromulgateDay="1" Lang="ja">
  <LawNum>令和六年法律第一号</LawNum>
  <LawBody>
    <LawTitle>架空デジタル行政手続法</LawTitle>
    <EnactStatement>ここに架空の法律を制定する。</EnactStatement>
    <MainProvision>
      <Article Num="1">
        <ArticleCaption>（目的）</ArticleCaption>
        <ArticleTitle>第一条</ArticleTitle>
        <Paragraph Num="1">
          <ParagraphSentence>
            <Sentence>この法律は、架空の行政手続の電子化を目的とする。</Sentence>
          </ParagraphSentence>
        </Paragraph>
      </Article>
      <Article Num="2">
        <ArticleCaption>（定義）</ArticleCaption>
        <ArticleTitle>第二条</ArticleTitle>
        <Paragraph Num="1">
          <ParagraphSentence>
            <Sentence>この法律において「公文書」とは、次に掲げるものをいう。</Sentence>
          </ParagraphSentence>
          <Item Num="1">
            <ItemTitle>一</ItemTitle>
            <ItemSentence><Sentence>電子署名付き XML 文書</Sentence></ItemSentence>
          </Item>
        </Paragraph>
      </Article>
    </MainProvision>
    <SupplProvision>
      <Article Num="1">
        <ArticleCaption>（施行期日）</ArticleCaption>
        <ArticleTitle>第一条</ArticleTitle>
        <Paragraph Num="1">
          <ParagraphSentence>
            <Sentence>この法律は、公布の日から施行する。</Sentence>
          </ParagraphSentence>
        </Paragraph>
      </Article>
    </SupplProvision>
  </LawBody>
</Law>"#
        .as_bytes();

    assert_eq!(detect_kind(law_xml), Some(DocKind::EgovLaw));
    let doc = inspect(law_xml).expect("inspect e-Gov Law XML");
    assert_eq!(doc.kind, DocKind::EgovLaw);
    assert_eq!(doc.format_id.as_deref(), Some("egov-law"));
    assert_eq!(doc.title, "架空デジタル行政手続法");
    assert!(
        doc.metadata
            .iter()
            .any(|kv| kv.label == "法令番号" && kv.value == "令和六年法律第一号")
    );
    assert!(
        doc.metadata
            .iter()
            .any(|kv| kv.label == "法令種別" && kv.value == "法律")
    );
    assert!(
        doc.metadata
            .iter()
            .any(|kv| kv.label == "公布日" && kv.value == "令和6年4月1日")
    );
    let main_sec = doc
        .sections
        .iter()
        .find(|s| s.title == "本則")
        .expect("MainProvision section");
    assert_eq!(main_sec.rows.len(), 2);
    assert_eq!(main_sec.rows[0][0], "第一条");
    assert_eq!(main_sec.rows[0][1], "（目的）");
    assert!(main_sec.rows[1][2].contains("電子署名付き XML 文書"));
    let suppl_sec = doc
        .sections
        .iter()
        .find(|s| s.title == "附則")
        .expect("SupplProvision section");
    assert_eq!(suppl_sec.rows.len(), 1);

    let wrapped = format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<LawFullText>{}</LawFullText>"#,
        std::str::from_utf8(law_xml)
            .unwrap()
            .replace(r#"<?xml version="1.0" encoding="UTF-8"?>"#, "")
    );
    assert_eq!(detect_kind(wrapped.as_bytes()), Some(DocKind::EgovLaw));
    let wrapped_doc = inspect(wrapped.as_bytes()).expect("inspect LawFullText");
    assert_eq!(wrapped_doc.title, "架空デジタル行政手続法");
}

#[test]
fn fhir_bundle_prescription_and_observation_extract_structured_tables() {
    let fhir_xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<Bundle xmlns="http://hl7.org/fhir">
  <type value="document"/>
  <timestamp value="2026-12-22T09:00:00+09:00"/>
  <entry>
    <resource>
      <Composition>
        <type>
          <coding>
            <system value="http://loinc.org"/>
            <code value="57833-6"/>
            <display value="処方情報文書"/>
          </coding>
        </type>
        <title value="処方箋（サンプル）"/>
        <section>
          <title value="処方指示"/>
          <code><coding><code value="10160-0"/></coding></code>
          <text><div xmlns="http://www.w3.org/1999/xhtml"><p>内服薬2剤</p></div></text>
        </section>
      </Composition>
    </resource>
  </entry>
  <entry>
    <resource>
      <Patient>
        <name><text value="そらね 花子"/></name>
        <gender value="female"/>
        <birthDate value="1990-05-15"/>
      </Patient>
    </resource>
  </entry>
  <entry>
    <resource>
      <Organization>
        <name value="そらね総合クリニック"/>
      </Organization>
    </resource>
  </entry>
  <entry>
    <resource>
      <MedicationRequest>
        <status value="active"/>
        <medicationCodeableConcept>
          <coding><code value="123456789"/><display value="架空錠 10mg"/></coding>
        </medicationCodeableConcept>
        <dosageInstruction><text value="1日3回 毎食後 7日分"/></dosageInstruction>
      </MedicationRequest>
    </resource>
  </entry>
  <entry>
    <resource>
      <Observation>
        <status value="final"/>
        <code><text value="収縮期血圧"/></code>
        <valueQuantity><value value="118"/><unit value="mmHg"/></valueQuantity>
      </Observation>
    </resource>
  </entry>
</Bundle>"#
        .as_bytes();

    assert_eq!(detect_kind(fhir_xml), Some(DocKind::FhirDocument));
    let doc = inspect(fhir_xml).expect("inspect FHIR Bundle");
    assert_eq!(doc.kind, DocKind::FhirDocument);
    assert_eq!(doc.format_id.as_deref(), Some("fhir-document"));
    assert_eq!(doc.title, "処方箋（サンプル）");
    assert!(
        doc.metadata
            .iter()
            .any(|kv| kv.label == "患者氏名" && kv.value == "そらね 花子")
    );
    assert!(
        doc.metadata
            .iter()
            .any(|kv| kv.label == "医療機関" && kv.value == "そらね総合クリニック")
    );

    let meds = doc
        .sections
        .iter()
        .find(|s| s.title.contains("MedicationRequest"))
        .expect("MedicationRequest section");
    assert_eq!(meds.rows.len(), 1);
    assert_eq!(meds.rows[0][0], "架空錠 10mg (123456789)");
    assert_eq!(meds.rows[0][1], "1日3回 毎食後 7日分");

    let obs = doc
        .sections
        .iter()
        .find(|s| s.title.contains("Observation"))
        .expect("Observation section");
    assert_eq!(obs.rows[0], vec!["収縮期血圧", "118 mmHg", "final"]);
}

#[cfg(feature = "jp-gov")]
#[test]
fn hl7_cda_electronic_prescription_extracts_substance_administration() {
    let cda_xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<?xml-stylesheet type="text/xsl" href="prescription.xsl"?>
<ClinicalDocument xmlns="urn:hl7-org:v3">
  <id root="1.2.392.100495.20.3.11" extension="RX-2026-0001"/>
  <code code="57833-6" displayName="電子処方箋"/>
  <title>電子処方箋（CDAサンプル）</title>
  <effectiveTime value="20261222"/>
  <recordTarget>
    <patientRole>
      <patient><name>そらね 次郎</name></patient>
    </patientRole>
  </recordTarget>
  <author>
    <assignedAuthor>
      <representedOrganization><name>架空駅前医院</name></representedOrganization>
    </assignedAuthor>
  </author>
  <component>
    <structuredBody>
      <component>
        <section>
          <entry>
            <substanceAdministration>
              <text>1日2回 朝夕食後 14日分</text>
              <routeCode displayName="内服"/>
              <doseQuantity value="2" unit="錠"/>
              <consumable>
                <manufacturedProduct>
                  <manufacturedMaterial>
                    <code code="620001234" displayName="サンプルカプセル 50mg"/>
                  </manufacturedMaterial>
                </manufacturedProduct>
              </consumable>
            </substanceAdministration>
          </entry>
        </section>
      </component>
    </structuredBody>
  </component>
</ClinicalDocument>"#
        .as_bytes();

    assert_eq!(detect_kind(cda_xml), Some(DocKind::MynaHealthCheck));
    let doc = inspect(cda_xml).expect("inspect HL7 CDA prescription");
    assert_eq!(doc.stylesheet_href.as_deref(), Some("prescription.xsl"));
    assert!(
        doc.metadata
            .iter()
            .any(|kv| kv.label == "患者氏名" && kv.value == "そらね 次郎")
    );
    assert!(
        doc.metadata
            .iter()
            .any(|kv| kv.label == "作成機関" && kv.value == "架空駅前医院")
    );
    let meds = doc
        .sections
        .iter()
        .find(|s| s.title.contains("substanceAdministration"))
        .expect("substanceAdministration section");
    assert_eq!(meds.rows.len(), 1);
    assert_eq!(meds.rows[0][0], "620001234");
    assert_eq!(meds.rows[0][1], "サンプルカプセル 50mg");
    assert!(meds.rows[0][2].contains("2 錠"));
    assert!(meds.rows[0][2].contains("内服"));
}

#[test]
fn iso20022_pain001_camt053_and_pain002_extract_zengin_transactions() {
    let pain001 = r#"<?xml version="1.0" encoding="UTF-8"?>
<Document xmlns="urn:iso:std:iso:20022:tech:xsd:pain.001.001.09">
  <CstmrCdtTrfInitn>
    <GrpHdr>
      <MsgId>ZEDI-20261222-001</MsgId>
      <CreDtTm>2026-12-22T10:00:00+09:00</CreDtTm>
      <NbOfTxs>1</NbOfTxs>
      <CtrlSum>150000</CtrlSum>
      <InitgPty><Nm>ソラネ カブシキガイシャ</Nm></InitgPty>
    </GrpHdr>
    <PmtInf>
      <ReqdExctnDt><Dt>2026-12-25</Dt></ReqdExctnDt>
      <CdtTrfTxInf>
        <PmtId><EndToEndId>INV-2026-101</EndToEndId></PmtId>
        <Amt><InstdAmt Ccy="JPY">150000</InstdAmt></Amt>
        <Cdtr><Nm>カブシキガイシャ テスト商事</Nm></Cdtr>
        <RmtInf><Ustrd>請求書 INV-2026-101 決済</Ustrd></RmtInf>
      </CdtTrfTxInf>
    </PmtInf>
  </CstmrCdtTrfInitn>
</Document>"#
        .as_bytes();

    assert_eq!(detect_kind(pain001), Some(DocKind::Iso20022));
    let doc1 = inspect(pain001).expect("inspect pain.001");
    assert_eq!(doc1.kind, DocKind::Iso20022);
    assert_eq!(doc1.format_id.as_deref(), Some("iso20022"));
    assert!(doc1.title.contains("pain.001"));
    assert!(
        doc1.metadata
            .iter()
            .any(|kv| kv.label == "電文ID" && kv.value == "ZEDI-20261222-001")
    );
    assert!(
        doc1.metadata
            .iter()
            .any(|kv| kv.label == "合計金額" && kv.value == "150,000")
    );
    let tx_sec = doc1
        .sections
        .iter()
        .find(|s| s.title.contains("CdtTrfTxInf"))
        .expect("CdtTrfTxInf section");
    assert_eq!(
        tx_sec.rows[0],
        vec![
            "INV-2026-101",
            "カブシキガイシャ テスト商事",
            "150,000円",
            "2026-12-25",
            "請求書 INV-2026-101 決済"
        ]
    );

    let camt053 = r#"<?xml version="1.0" encoding="UTF-8"?>
<Document xmlns="urn:iso:std:iso:20022:tech:xsd:camt.053.001.08">
  <BkToCstmrStmt>
    <GrpHdr>
      <MsgId>STMT-20261222</MsgId>
      <CreDtTm>2026-12-22T18:00:00+09:00</CreDtTm>
    </GrpHdr>
    <Stmt>
      <Acct>
        <Id><Othr><Id>1234567</Id></Othr></Id>
        <Ccy>JPY</Ccy>
      </Acct>
      <Bal>
        <Tp><CdOrPrtry><Cd>CLBD</Cd></CdOrPrtry></Tp>
        <Amt Ccy="JPY">980000</Amt>
      </Bal>
      <Ntry>
        <Amt Ccy="JPY">200000</Amt>
        <CdtDbtInd>CRDT</CdtDbtInd>
        <BookgDt><Dt>2026-12-22</Dt></BookgDt>
        <NtryDtls>
          <TxDtls>
            <RltdPties><Dbtr><Nm>カブシキガイシャ トクイサキ</Nm></Dbtr></RltdPties>
            <RmtInf><Ustrd>売掛金入金</Ustrd></RmtInf>
          </TxDtls>
        </NtryDtls>
      </Ntry>
      <Ntry>
        <Amt Ccy="JPY">35000</Amt>
        <CdtDbtInd>DBIT</CdtDbtInd>
        <BookgDt><Dt>2026-12-22</Dt></BookgDt>
        <AddtlNtryInf>振込手数料含む</AddtlNtryInf>
      </Ntry>
    </Stmt>
  </BkToCstmrStmt>
</Document>"#
        .as_bytes();

    assert_eq!(detect_kind(camt053), Some(DocKind::Iso20022));
    let doc2 = inspect(camt053).expect("inspect camt.053");
    assert!(doc2.title.contains("camt.053"));
    assert!(
        doc2.metadata
            .iter()
            .any(|kv| kv.label == "期末・現在残高" && kv.value == "980,000円")
    );
    let ntry_sec = doc2
        .sections
        .iter()
        .find(|s| s.title.contains("Ntry"))
        .expect("Ntry section");
    assert_eq!(ntry_sec.rows.len(), 2);
    assert_eq!(ntry_sec.rows[0][1], "入金");
    assert_eq!(ntry_sec.rows[0][2], "200,000円");
    assert_eq!(ntry_sec.rows[1][1], "出金");
    assert_eq!(ntry_sec.rows[1][4], "振込手数料含む");

    let pain002 = r#"<?xml version="1.0" encoding="UTF-8"?>
<Document xmlns="urn:iso:std:iso:20022:tech:xsd:pain.002.001.10">
  <CstmrPmtStsRpt>
    <GrpHdr><MsgId>PSR-001</MsgId></GrpHdr>
    <OrgnlPmtInfAndSts>
      <TxInfAndSts>
        <OrgnlEndToEndId>INV-2026-101</OrgnlEndToEndId>
        <TxSts>RJCT</TxSts>
        <StsRsnInf><Rsn><Cd>AC04</Cd></Rsn></StsRsnInf>
      </TxInfAndSts>
    </OrgnlPmtInfAndSts>
  </CstmrPmtStsRpt>
</Document>"#
        .as_bytes();

    assert_eq!(detect_kind(pain002), Some(DocKind::Iso20022));
    let doc3 = inspect(pain002).expect("inspect pain.002");
    assert!(doc3.title.contains("pain.002"));
    let st_sec = doc3
        .sections
        .iter()
        .find(|s| s.title.contains("TxInfAndSts"))
        .expect("TxInfAndSts section");
    assert_eq!(st_sec.rows[0], vec!["INV-2026-101", "RJCT", "AC04"]);
}

#[cfg(feature = "jp-gov")]
#[test]
fn registry_does_not_shadow_sorane_mark_builtin_egov_law_fence() {
    let reg = FormatRegistry::default_builtin();
    assert!(!reg.supports_fence_language("egov-law"));
    assert!(reg.supports_fence_language("egov-law-xml"));
    assert!(reg.supports_fence_language("law-xml"));
    assert!(reg.supports_fence_language("fhir-xml"));
    assert!(reg.supports_fence_language("jp-fhir"));
    assert!(reg.supports_fence_language("iso20022"));
    assert!(reg.supports_fence_language("zengin-xml"));
}

#[cfg(feature = "sorane-mark")]
#[test]
fn sorane_mark_adapter_renders_new_format_fences() {
    use sorane_mark::{RenderExtensions, RenderOptions, render_with_extensions};
    use sorane_xml::GovXmlFenceRenderer;

    let md = r#"```egov-law-xml
<?xml version="1.0" encoding="UTF-8"?>
<Law Era="Reiwa" Year="6" LawType="Act"><LawNum>令和六年法律第一号</LawNum><LawBody><LawTitle>テスト法</LawTitle></LawBody></Law>
```

```fhir-xml
<?xml version="1.0" encoding="UTF-8"?>
<Composition xmlns="http://hl7.org/fhir"><title value="FHIRテスト文書"/></Composition>
```

```iso20022
<?xml version="1.0" encoding="UTF-8"?>
<Document xmlns="urn:iso:std:iso:20022:tech:xsd:pain.001.001.09"><CstmrCdtTrfInitn><GrpHdr><MsgId>MSG-1</MsgId></GrpHdr></CstmrCdtTrfInitn></Document>
```
"#;

    let mut ext = RenderExtensions::new().before_builtin(GovXmlFenceRenderer::new());
    let rendered = render_with_extensions(md, &RenderOptions::default(), &mut ext)
        .expect("render new format fences");
    assert!(rendered.html.contains(r#"data-gov-kind="egov-law""#));
    assert!(rendered.html.contains("テスト法"));
    assert!(rendered.html.contains(r#"data-gov-kind="fhir-document""#));
    assert!(rendered.html.contains("FHIRテスト文書"));
    assert!(rendered.html.contains(r#"data-gov-kind="iso20022""#));
    assert!(rendered.html.contains("MSG-1"));
}

#[test]
fn peppol_ubl_trade_documents_and_invoice_reg_no() {
    let invoice_xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<Invoice xmlns="urn:oasis:names:specification:ubl:schema:xsd:Invoice-2"
         xmlns:cac="urn:oasis:names:specification:ubl:schema:xsd:CommonAggregateComponents-2"
         xmlns:cbc="urn:oasis:names:specification:ubl:schema:xsd:CommonBasicComponents-2">
  <cbc:CustomizationID>urn:peppol:pint:billing-1@jp-1</cbc:CustomizationID>
  <cbc:ID>INV-REG-1</cbc:ID>
  <cbc:DocumentCurrencyCode>JPY</cbc:DocumentCurrencyCode>
  <cac:AccountingSupplierParty>
    <cac:Party>
      <cac:PartyName><cbc:Name>株式会社テスト発行者</cbc:Name></cac:PartyName>
      <cac:PartyTaxScheme><cbc:CompanyID>T1234567890123</cbc:CompanyID></cac:PartyTaxScheme>
    </cac:Party>
  </cac:AccountingSupplierParty>
  <cac:TaxTotal><cbc:TaxAmount>1000</cbc:TaxAmount></cac:TaxTotal>
  <cac:LegalMonetaryTotal><cbc:PayableAmount>11000</cbc:PayableAmount></cac:LegalMonetaryTotal>
</Invoice>"#;
    let inv = inspect(invoice_xml.as_bytes()).expect("inspect JP PINT invoice");
    assert_eq!(inv.title, "JP PINT インボイス INV-REG-1");
    assert!(
        inv.metadata
            .iter()
            .any(|kv| kv.label == "適格請求書発行事業者登録番号" && kv.value == "T1234567890123")
    );
    assert!(
        inv.metadata
            .iter()
            .any(|kv| kv.label == "消費税合計" && kv.value == "1000 JPY")
    );

    let order_xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<Order xmlns="urn:oasis:names:specification:ubl:schema:xsd:Order-2"
       xmlns:cac="urn:oasis:names:specification:ubl:schema:xsd:CommonAggregateComponents-2"
       xmlns:cbc="urn:oasis:names:specification:ubl:schema:xsd:CommonBasicComponents-2">
  <cbc:CustomizationID>urn:fdc:peppol.eu:poacc:trns:order:3</cbc:CustomizationID>
  <cbc:ID>PO-2026-001</cbc:ID>
  <cbc:IssueDate>2026-12-20</cbc:IssueDate>
  <cbc:DocumentCurrencyCode>JPY</cbc:DocumentCurrencyCode>
  <cac:BuyerCustomerParty><cac:Party><cac:PartyName><cbc:Name>発注株式会社</cbc:Name></cac:PartyName></cac:Party></cac:BuyerCustomerParty>
  <cac:SellerSupplierParty><cac:Party><cac:PartyName><cbc:Name>受注株式会社</cbc:Name></cac:PartyName></cac:Party></cac:SellerSupplierParty>
  <cac:AnticipatedMonetaryTotal><cbc:PayableAmount>55000</cbc:PayableAmount></cac:AnticipatedMonetaryTotal>
  <cac:OrderLine>
    <cac:LineItem>
      <cbc:ID>1</cbc:ID>
      <cbc:Quantity unitCode="EA">5</cbc:Quantity>
      <cbc:LineExtensionAmount>50000</cbc:LineExtensionAmount>
      <cac:Price><cbc:PriceAmount>10000</cbc:PriceAmount></cac:Price>
      <cac:Item><cbc:Name>センサーモジュール</cbc:Name></cac:Item>
    </cac:LineItem>
  </cac:OrderLine>
</Order>"#;
    assert_eq!(
        detect_kind(order_xml.as_bytes()),
        Some(DocKind::JpPintInvoice)
    );
    let order = inspect(order_xml.as_bytes()).expect("inspect Order");
    assert_eq!(order.title, "Peppol 発注書 PO-2026-001");
    assert_eq!(order.sections[0].title, "明細行");
    assert_eq!(order.sections[0].rows[0][1], "センサーモジュール");
    assert_eq!(order.sections[0].rows[0][2], "5 EA");

    let order_resp_xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<OrderResponse xmlns="urn:oasis:names:specification:ubl:schema:xsd:OrderResponse-2"
               xmlns:cac="urn:oasis:names:specification:ubl:schema:xsd:CommonAggregateComponents-2"
               xmlns:cbc="urn:oasis:names:specification:ubl:schema:xsd:CommonBasicComponents-2">
  <cbc:CustomizationID>urn:fdc:peppol.eu:poacc:trns:order_response:3</cbc:CustomizationID>
  <cbc:ID>OR-2026-001</cbc:ID>
  <cbc:OrderResponseCode>AP</cbc:OrderResponseCode>
  <cac:OrderReference><cbc:ID>PO-2026-001</cbc:ID></cac:OrderReference>
</OrderResponse>"#;
    let or = inspect(order_resp_xml.as_bytes()).expect("inspect OrderResponse");
    assert_eq!(or.title, "Peppol 注文請書 OR-2026-001");
    assert!(
        or.metadata
            .iter()
            .any(|kv| kv.label == "参照注文番号" && kv.value == "PO-2026-001")
    );

    let simple_resp_xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<OrderResponseSimple xmlns="urn:oasis:names:specification:ubl:schema:xsd:OrderResponseSimple-2"
                     xmlns:cbc="urn:oasis:names:specification:ubl:schema:xsd:CommonBasicComponents-2">
  <cbc:ID>ORS-1</cbc:ID>
  <cbc:AcceptedIndicator>true</cbc:AcceptedIndicator>
</OrderResponseSimple>"#;
    let ors = inspect(simple_resp_xml.as_bytes()).expect("inspect OrderResponseSimple");
    assert_eq!(ors.title, "UBL 簡易注文請書 ORS-1");
    assert!(
        ors.metadata
            .iter()
            .any(|kv| kv.label == "受注可否" && kv.value == "承諾")
    );

    let despatch_xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<DespatchAdvice xmlns="urn:oasis:names:specification:ubl:schema:xsd:DespatchAdvice-2"
                xmlns:cac="urn:oasis:names:specification:ubl:schema:xsd:CommonAggregateComponents-2"
                xmlns:cbc="urn:oasis:names:specification:ubl:schema:xsd:CommonBasicComponents-2">
  <cbc:CustomizationID>urn:fdc:peppol.eu:poacc:trns:despatch_advice:3</cbc:CustomizationID>
  <cbc:ID>DA-1</cbc:ID>
  <cac:OrderReference><cbc:ID>PO-2026-001</cbc:ID></cac:OrderReference>
  <cac:DespatchSupplierParty><cac:Party><cac:PartyName><cbc:Name>出荷元株式会社</cbc:Name></cac:PartyName></cac:Party></cac:DespatchSupplierParty>
  <cac:Shipment><cac:Delivery><cac:ActualDeliveryDate>2026-12-22</cac:ActualDeliveryDate></cac:Delivery></cac:Shipment>
  <cac:DespatchLine>
    <cbc:ID>1</cbc:ID>
    <cbc:DeliveredQuantity unitCode="EA">4</cbc:DeliveredQuantity>
    <cbc:BackorderQuantity unitCode="EA">1</cbc:BackorderQuantity>
    <cbc:Note>分納1回目</cbc:Note>
    <cac:Item><cbc:Name>センサーモジュール</cbc:Name></cac:Item>
  </cac:DespatchLine>
</DespatchAdvice>"#;
    let da = inspect(despatch_xml.as_bytes()).expect("inspect DespatchAdvice");
    assert_eq!(da.title, "Peppol 出荷通知書 DA-1");
    assert_eq!(da.sections[0].title, "出荷明細");
    assert_eq!(da.sections[0].rows[0][4], "分納1回目");

    let receipt_xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<ReceiptAdvice xmlns="urn:oasis:names:specification:ubl:schema:xsd:ReceiptAdvice-2"
               xmlns:cac="urn:oasis:names:specification:ubl:schema:xsd:CommonAggregateComponents-2"
               xmlns:cbc="urn:oasis:names:specification:ubl:schema:xsd:CommonBasicComponents-2">
  <cbc:CustomizationID>urn:fdc:peppol.eu:poacc:trns:receipt_advice:3</cbc:CustomizationID>
  <cbc:ID>RA-1</cbc:ID>
  <cac:ReceiptLine>
    <cbc:ID>1</cbc:ID>
    <cbc:ReceivedQuantity unitCode="EA">4</cbc:ReceivedQuantity>
    <cbc:ShortQuantity unitCode="EA">0</cbc:ShortQuantity>
    <cbc:RejectedQuantity unitCode="EA">0</cbc:RejectedQuantity>
    <cac:Item><cbc:Name>センサーモジュール</cbc:Name></cac:Item>
  </cac:ReceiptLine>
</ReceiptAdvice>"#;
    let ra = inspect(receipt_xml.as_bytes()).expect("inspect ReceiptAdvice");
    assert_eq!(ra.title, "Peppol 受領通知書 RA-1");
    assert_eq!(ra.sections[0].title, "受領明細");

    let inv_resp_xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<ApplicationResponse xmlns="urn:oasis:names:specification:ubl:schema:xsd:ApplicationResponse-2"
                     xmlns:cac="urn:oasis:names:specification:ubl:schema:xsd:CommonAggregateComponents-2"
                     xmlns:cbc="urn:oasis:names:specification:ubl:schema:xsd:CommonBasicComponents-2">
  <cbc:CustomizationID>urn:fdc:peppol.eu:poacc:trns:invoice_response:3</cbc:CustomizationID>
  <cbc:ID>IR-1</cbc:ID>
  <cbc:IssueDate>2026-12-23</cbc:IssueDate>
  <cac:SenderParty><cac:PartyName><cbc:Name>買手株式会社</cbc:Name></cac:PartyName></cac:SenderParty>
  <cac:DocumentResponse>
    <cac:Response><cbc:ResponseCode>AP</cbc:ResponseCode><cbc:Description>承認済み</cbc:Description></cac:Response>
    <cac:DocumentReference><cbc:ID>INV-REG-1</cbc:ID><cbc:DocumentTypeCode>380</cbc:DocumentTypeCode></cac:DocumentReference>
  </cac:DocumentResponse>
</ApplicationResponse>"#;
    let ir = inspect(inv_resp_xml.as_bytes()).expect("inspect InvoiceResponse");
    assert_eq!(ir.title, "Peppol インボイス応答 IR-1");
    assert_eq!(ir.sections[0].title, "応答明細");
    assert_eq!(ir.sections[0].rows[0][2], "AP");
    assert_eq!(ir.sections[0].rows[0][3], "承認済み");

    let mlr_xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<ApplicationResponse xmlns="urn:oasis:names:specification:ubl:schema:xsd:ApplicationResponse-2"
                     xmlns:cac="urn:oasis:names:specification:ubl:schema:xsd:CommonAggregateComponents-2"
                     xmlns:cbc="urn:oasis:names:specification:ubl:schema:xsd:CommonBasicComponents-2">
  <cbc:CustomizationID>urn:fdc:peppol.eu:poacc:trns:mlr:3</cbc:CustomizationID>
  <cbc:ID>MLR-1</cbc:ID>
  <cac:DocumentResponse>
    <cac:Response><cbc:ResponseCode>RE</cbc:ResponseCode><cac:Status><cbc:StatusReason>Schema error</cbc:StatusReason></cac:Status></cac:Response>
    <cac:DocumentReference><cbc:ID>DOC-9</cbc:ID></cac:DocumentReference>
  </cac:DocumentResponse>
</ApplicationResponse>"#;
    let mlr = inspect(mlr_xml.as_bytes()).expect("inspect MLR");
    assert_eq!(mlr.title, "Peppol メッセージ応答 (MLR) MLR-1");
    assert_eq!(mlr.sections[0].rows[0][3], "Schema error");
}

#[cfg(feature = "jp-gov")]
#[test]
fn nta_withholding_brokerage_medical_and_etax_form_names() {
    let cases = [
        ("TEG106", "給与所得の源泉徴収票"),
        ("TEG108", "給与所得の源泉徴収票"),
        ("TEG109", "給与所得の源泉徴収票"),
        ("TEG204", "特定口座年間取引報告書"),
        ("TEG300", "退職所得の源泉徴収票・特別徴収票"),
        ("TEG408", "公的年金等の源泉徴収票"),
        ("TEG700", "医療費通知"),
        ("TEG821", "寄附金受領証明書（複数寄附対応用）"),
        ("TEG822", "寄附金受領証明書（複数寄附対応用）"),
    ];
    for (code, label) in cases {
        let xml = format!(
            r#"<?xml version="1.0" encoding="UTF-8"?>
<{code} xmlns="http://xml.e-tax.nta.go.jp/XSD/kyotsu" VR="1.0">
  <受給者氏名>そらね 太郎</受給者氏名>
  <給与所得控除後の金額>4500000</給与所得控除後の金額>
</{code}>"#
        );
        let doc = inspect(xml.as_bytes()).expect("inspect NTA form");
        assert_eq!(doc.kind, DocKind::TaxDeductionCert);
        assert!(
            doc.title.contains(label) && doc.title.contains(code),
            "{}",
            doc.title
        );
        assert!(
            doc.metadata
                .iter()
                .any(|kv| kv.label == "給与所得控除後の金額" && kv.value == "4,500,000円")
        );
    }

    let etax = br#"<?xml version="1.0" encoding="UTF-8"?>
<DATA xmlns="http://xml.e-tax.nta.go.jp/XSD/shotoku">
  <IT/>
  <KOA010 VR="1.0"/>
  <HOF010 VR="2.0"/>
</DATA>"#;
    let etax_doc = inspect(etax).expect("inspect e-Tax");
    let forms = etax_doc
        .sections
        .iter()
        .find(|s| s.title == "収録帳票一覧")
        .expect("forms table");
    assert_eq!(forms.headers, vec!["帳票コード", "帳票名", "VR"]);
    assert!(
        forms
            .rows
            .iter()
            .any(|r| r[0] == "KOA010" && r[1].contains("確定申告書（第一表）") && r[2] == "1.0")
    );
    assert!(
        forms
            .rows
            .iter()
            .any(|r| r[0] == "HOF010" && r[1].contains("法人税申告書（別表一）") && r[2] == "2.0")
    );

    let eltax = br#"<?xml version="1.0" encoding="UTF-8"?>
<DATA xmlns="http://www.eltax.jp/schema/v1">
  <R0102AA010 VR="1.0"/>
</DATA>"#;
    let eltax_doc = inspect(eltax).expect("inspect eLTAX");
    let eltax_forms = eltax_doc
        .sections
        .iter()
        .find(|s| s.title == "収録帳票一覧")
        .expect("eltax forms table");
    assert!(
        eltax_forms
            .rows
            .iter()
            .any(|r| r[0] == "R0102AA010" && r[1] == "法人都道府県民税・事業税申告書")
    );
}

#[cfg(feature = "sorane-mark")]
#[test]
fn sorane_mark_adapter_renders_peppol_ubl_fences() {
    use sorane_mark::{RenderExtensions, RenderOptions, render_with_extensions};
    use sorane_xml::GovXmlFenceRenderer;

    let md = r#"```peppol-ubl
<?xml version="1.0" encoding="UTF-8"?>
<Order xmlns="urn:oasis:names:specification:ubl:schema:xsd:Order-2" xmlns:cbc="urn:oasis:names:specification:ubl:schema:xsd:CommonBasicComponents-2"><cbc:ID>PO-FENCE-1</cbc:ID></Order>
```

```ubl-xml
<?xml version="1.0" encoding="UTF-8"?>
<ReceiptAdvice xmlns="urn:oasis:names:specification:ubl:schema:xsd:ReceiptAdvice-2" xmlns:cbc="urn:oasis:names:specification:ubl:schema:xsd:CommonBasicComponents-2"><cbc:ID>RA-FENCE-1</cbc:ID></ReceiptAdvice>
```
"#;
    let mut ext = RenderExtensions::new().before_builtin(GovXmlFenceRenderer::new());
    let rendered = render_with_extensions(md, &RenderOptions::default(), &mut ext)
        .expect("render peppol/ubl fences");
    assert!(
        rendered.diagnostics.is_empty(),
        "{:?}",
        rendered.diagnostics
    );
    assert!(rendered.html.contains("PO-FENCE-1"));
    assert!(rendered.html.contains("RA-FENCE-1"));
}
