// SPDX-License-Identifier: MIT OR Apache-2.0

//! Integration tests covering Group A & Group B Japanese public XML format readers.

use sorane_xml::{DocKind, FormatRegistry, detect_kind, inspect};

// ---------------------------------------------------------------------------
// Group A: High-priority Japanese public XML formats
// ---------------------------------------------------------------------------

#[cfg(feature = "jp-gov")]
#[test]
fn group_a1_nta_corporate_number_and_invoice_api() {
    use sorane_xml::formats::nta_public_api::{
        verify_corporate_number, verify_invoice_registration_number,
    };
    // NTA official corporate number for 国税庁: 7000012050002 (valid mod-9 check digit)
    assert!(verify_corporate_number("7000012050002"));
    assert!(!verify_corporate_number("8000012050002"));
    assert!(verify_invoice_registration_number(
        "T7000012050002",
        Some("1")
    ));
    assert!(!verify_invoice_registration_number(
        "T8000012050002",
        Some("1")
    ));
    assert!(verify_invoice_registration_number(
        "T1234567890123",
        Some("2")
    ));

    let corp_xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<corporations>
  <lastUpdateDate>2026-12-25</lastUpdateDate>
  <count>1</count>
  <divideNumber>1</divideNumber>
  <divideSize>1</divideSize>
  <corporation>
    <sequenceNumber>1</sequenceNumber>
    <corporateNumber>7000012050002</corporateNumber>
    <process>01</process>
    <name>国税庁</name>
    <kind>101</kind>
    <prefectureName>東京都</prefectureName>
    <cityName>千代田区</cityName>
    <streetNumber>霞が関3丁目1-1</streetNumber>
    <updateDate>2026-04-01</updateDate>
  </corporation>
</corporations>"#
        .as_bytes();

    assert_eq!(detect_kind(corp_xml), Some(DocKind::NtaPublicApi));
    let doc = inspect(corp_xml).expect("corporate number API XML should inspect");
    assert_eq!(doc.kind, DocKind::NtaPublicApi);
    assert_eq!(doc.format_id.as_deref(), Some("nta-public-api"));
    assert!(doc.title.contains("国税庁"));
    assert!(doc.diagnostics.is_empty());
    assert_eq!(doc.sections[0].rows[0][2], "国の機関 (101)");
    assert_eq!(doc.sections[0].rows[0][6], "正常");

    let invoice_xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<announcements>
  <lastUpdateDate>2026-12-25</lastUpdateDate>
  <count>1</count>
  <announcement>
    <sequenceNumber>1</sequenceNumber>
    <registratedNumber>T7000012050002</registratedNumber>
    <process>01</process>
    <kind>1</kind>
    <name>国税庁</name>
    <registrationDate>2023-10-01</registrationDate>
    <address>東京都千代田区霞が関3-1-1</address>
  </announcement>
</announcements>"#
        .as_bytes();

    assert_eq!(detect_kind(invoice_xml), Some(DocKind::NtaPublicApi));
    let idoc = inspect(invoice_xml).expect("invoice registry API XML should inspect");
    assert_eq!(idoc.kind, DocKind::NtaPublicApi);
    assert!(idoc.title.contains("適格請求書発行事業者公表情報"));
    assert_eq!(idoc.sections[0].rows[0][0], "T7000012050002");
    assert_eq!(idoc.sections[0].rows[0][7], "正常");
}

#[cfg(feature = "jp-gov")]
#[test]
fn group_a2_jp_procurement_geps_and_jacic() {
    let geps_xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<AwardResult xmlns="https://p-portal.go.jp/schema/award">
  <ProcurementId>2026-DA-00142</ProcurementId>
  <ProcurementName>ガバメントクラウド標準検証ツール構築業務</ProcurementName>
  <ProcuringEntity>デジタル庁</ProcuringEntity>
  <BiddingMethod>一般競争入札（総合評価落札方式）</BiddingMethod>
  <ContractDate>2026-11-15</ContractDate>
  <WinningBidder>株式会社ソラネ技術</WinningBidder>
  <SupplierCorporateNumber>7000012050002</SupplierCorporateNumber>
  <AwardAmount>48500000</AwardAmount>
</AwardResult>"#
        .as_bytes();

    assert_eq!(detect_kind(geps_xml), Some(DocKind::JpProcurement));
    let doc = inspect(geps_xml).expect("GEPS award XML should inspect");
    assert_eq!(doc.kind, DocKind::JpProcurement);
    assert!(
        doc.title
            .contains("ガバメントクラウド標準検証ツール構築業務")
    );
    assert!(
        doc.metadata
            .iter()
            .any(|kv| kv.value.contains("48,500,000"))
    );

    let jacic_xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<工事費内訳書>
  <工事名>紀尾井坂道路改良工事</工事名>
  <発注機関名>関東地方整備局</発注機関名>
  <提出年月日>2026-12-01</提出年月日>
  <工事価格合計>125000000</工事価格合計>
  <内訳明細>
    <工種名>土工</工種名>
    <規格>掘削・盛土一式</規格>
    <数量>1</数量>
    <単位>式</単位>
    <金額>45000000</金額>
  </内訳明細>
  <内訳明細>
    <工種名>舗装工</工種名>
    <規格>排水性アスファルト舗装</規格>
    <数量>1200</数量>
    <単位>m2</単位>
    <金額>80000000</金額>
  </内訳明細>
</工事費内訳書>"#
        .as_bytes();

    assert_eq!(detect_kind(jacic_xml), Some(DocKind::JpProcurement));
    let jdoc = inspect(jacic_xml).expect("JACIC cost breakdown XML should inspect");
    assert_eq!(jdoc.kind, DocKind::JpProcurement);
    assert_eq!(jdoc.sections[0].rows.len(), 2);
}

#[cfg(feature = "jp-gov")]
#[test]
fn group_a3_myna_personal_record_without_breaking_cda_or_medical_expense() {
    let vac_xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<予防接種情報 xmlns="https://myna.go.jp/schema/vaccination">
  <氏名>山田 太郎</氏名>
  <市区町村名>東京都千代田区</市区町村名>
  <取得日時>2026-12-20T09:30:00+09:00</取得日時>
  <予防接種>
    <接種年月日>2026-10-15</接種年月日>
    <ワクチン名>インフルエンザ予防接種</ワクチン名>
    <接種回数>1回目</接種回数>
    <ロット番号>FL26A01</ロット番号>
    <接種機関>麹町内科クリニック</接種機関>
  </予防接種>
</予防接種情報>"#
        .as_bytes();

    assert_eq!(detect_kind(vac_xml), Some(DocKind::MynaPersonalRecord));
    let doc = inspect(vac_xml).expect("MynaPortal vaccination XML should inspect");
    assert_eq!(doc.kind, DocKind::MynaPersonalRecord);
    assert!(doc.title.contains("予防接種履歴情報"));
    assert_eq!(doc.sections[0].title, "予防接種履歴");
    assert_eq!(doc.sections[0].rows.len(), 1);

    // Ensure existing HL7 CDA and Medical Expense detection remain unaffected
    let cda_xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<ClinicalDocument xmlns="urn:hl7-org:v3"><title>特定健康診査結果</title></ClinicalDocument>"#
        .as_bytes();
    assert_eq!(detect_kind(cda_xml), Some(DocKind::MynaHealthCheck));

    let med_xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<医療費通知><支払った医療費の額>12000</支払った医療費の額></医療費通知>"#
        .as_bytes();
    assert_eq!(detect_kind(med_xml), Some(DocKind::MynaMedicalExpense));
}

#[cfg(feature = "jp-gov")]
#[test]
fn group_a4_building_confirmation_icba() {
    let xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<確認申請書 xmlns="https://www.icba.or.jp/schema/kakunin">
  <申請年月日>2026-12-10</申請年月日>
  <指定確認検査機関>日本建築確認センター</指定確認検査機関>
  <建築主氏名>紀尾井開発株式会社</建築主氏名>
  <設計者氏名>佐藤 設計</設計者氏名>
  <建築士登録番号>一級建築士 第123456号</建築士登録番号>
  <建築物名称>紀尾井町オフィスビル</建築物名称>
  <敷地の地名地番>東京都千代田区紀尾井町1番3</敷地の地名地番>
  <用途地域>商業地域</用途地域>
  <防火地域>防火地域</防火地域>
  <主要用途>事務所</主要用途>
  <構造>鉄骨造</構造>
  <地上階数>8</地上階数>
  <地下階数>1</地下階数>
  <建築物の高さ>34.5</建築物の高さ>
  <敷地面積>850.25</敷地面積>
  <建築面積>612.40</建築面積>
  <延べ面積>4820.10</延べ面積>
  <建蔽率>72.03</建蔽率>
  <容積率>566.90</容積率>
  <階別面積><階名称>1階</階名称><床面積>580.00</床面積><用途>エントランス・店舗</用途></階別面積>
  <階別面積><階名称>2階</階名称><床面積>605.70</床面積><用途>事務所</用途></階別面積>
</確認申請書>"#
        .as_bytes();

    assert_eq!(detect_kind(xml), Some(DocKind::BuildingConfirmation));
    let doc = inspect(xml).expect("ICBA building confirmation XML should inspect");
    assert_eq!(doc.kind, DocKind::BuildingConfirmation);
    assert!(doc.title.contains("紀尾井町オフィスビル"));
    assert_eq!(doc.sections.len(), 2);
    assert_eq!(doc.sections[0].title, "面積・建蔽率・容積率");
    assert_eq!(doc.sections[1].rows.len(), 2);
}

#[test]
fn group_a5_diet_minutes_jpcoar_and_ead() {
    let diet_xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<data>
  <numberOfRecords>2</numberOfRecords>
  <records>
    <record>
      <recordData>
        <speechRecord>
          <session>219</session>
          <nameOfHouse>衆議院</nameOfHouse>
          <nameOfMeeting>内閣委員会</nameOfMeeting>
          <issue>第5号</issue>
          <date>2026-11-20</date>
          <speechOrder>12</speechOrder>
          <speaker>田中 委員</speaker>
          <speakerGroup>自由民主党</speakerGroup>
          <speech>デジタル行政手続における公的XMLの標準化と長期保存について質問いたします。</speech>
        </speechRecord>
      </recordData>
    </record>
  </records>
</data>"#
        .as_bytes();

    assert_eq!(detect_kind(diet_xml), Some(DocKind::JpArchiveDiet));
    let ddoc = inspect(diet_xml).expect("Diet minutes XML should inspect");
    assert_eq!(ddoc.kind, DocKind::JpArchiveDiet);
    assert!(ddoc.title.contains("第219回 衆議院 内閣委員会"));
    assert_eq!(ddoc.sections[0].rows.len(), 1);

    let jpcoar_xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<OAI-PMH xmlns="http://www.openarchives.org/OAI/2.0/">
  <responseDate>2026-12-25T00:00:00Z</responseDate>
  <request verb="GetRecord" metadataPrefix="jpcoar_2.0">https://repo.example.ac.jp/oai</request>
  <GetRecord>
    <record>
      <metadata>
        <jpcoar:jpcoar xmlns:jpcoar="https://github.com/JPCOAR/schema/blob/master/2.0/" xmlns:dc="http://purl.org/dc/elements/1.1/">
          <dc:title>日本公的XMLの長期検証アーキテクチャ</dc:title>
          <jpcoar:creator><jpcoar:creatorName>鈴木 研究</jpcoar:creatorName></jpcoar:creator>
          <dc:type>departmental bulletin paper</dc:type>
          <jpcoar:identifierRegistration>10.12345/example.2026.01</jpcoar:identifierRegistration>
          <jpcoar:accessRights>open access</jpcoar:accessRights>
        </jpcoar:jpcoar>
      </metadata>
    </record>
  </GetRecord>
</OAI-PMH>"#.as_bytes();

    assert_eq!(detect_kind(jpcoar_xml), Some(DocKind::JpArchiveDiet));
    let jdoc = inspect(jpcoar_xml).expect("JPCOAR OAI-PMH XML should inspect");
    assert_eq!(jdoc.kind, DocKind::JpArchiveDiet);
    assert!(jdoc.title.contains("日本公的XMLの長期検証アーキテクチャ"));

    let ead_xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<ead xmlns="urn:isbn:1-931666-22-9">
  <eadheader>
    <eadid>NAJ-1889-001</eadid>
    <filedesc><titlestmt><titleproper>公文類聚目録</titleproper></titlestmt></filedesc>
  </eadheader>
  <archdesc level="fonds">
    <did>
      <repository>国立公文書館</repository>
      <origination>内閣</origination>
      <unitdate>明治15年〜昭和29年</unitdate>
    </did>
    <dsc>
      <c01 level="series">
        <did><unitid>類00001100</unitid><unittitle>政体門</unittitle><unitdate>明治15年</unitdate></did>
      </c01>
    </dsc>
  </archdesc>
</ead>"#.as_bytes();

    assert_eq!(detect_kind(ead_xml), Some(DocKind::JpArchiveDiet));
    let edoc = inspect(ead_xml).expect("EAD archival XML should inspect");
    assert_eq!(edoc.kind, DocKind::JpArchiveDiet);
    assert!(edoc.title.contains("公文類聚目録"));
    assert_eq!(edoc.sections[0].rows.len(), 1);
}

// ---------------------------------------------------------------------------
// Group B: Specialized institutional Japanese public XML formats
// ---------------------------------------------------------------------------

#[test]
fn group_b1_pmda_ectd_v3_and_v4() {
    let ectd_xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<ectd:ectd xmlns:ectd="http://www.ich.org/ectd" xmlns:xlink="http://www.w3.org/1999/xlink" dtd-version="3.2">
  <m1-administrative-information-and-prescribing-information>
    <jp-envelope>
      <applicant>ソラネ製薬株式会社</applicant>
      <brand-name>ソラネ錠10mg</brand-name>
      <application-number>2026-PMDA-0001</application-number>
      <submission-sequence>0000</submission-sequence>
      <submission-type>新有効成分含有医薬品</submission-type>
      <submission-date>2026-12-01</submission-date>
    </jp-envelope>
    <leaf ID="m1-cover" operation="new" checksum="d41d8cd98f00b204e9800998ecf8427e" checksum-type="md5" xlink:href="m1/jp/10-cover/cover.pdf">
      <title>申請書鑑</title>
    </leaf>
  </m1-administrative-information-and-prescribing-information>
  <m2-common-technical-document-summaries>
    <leaf ID="m2-qos" operation="replace" checksum="098f6bcd4621d373cade4e832627b4f6" checksum-type="md5" xlink:href="m2/23-qos/qos.pdf">
      <title>品質に関する概括資料</title>
    </leaf>
  </m2-common-technical-document-summaries>
</ectd:ectd>"#.as_bytes();

    assert_eq!(detect_kind(ectd_xml), Some(DocKind::PmdaEctd));
    let doc = inspect(ectd_xml).expect("eCTD v3.2.2 XML should inspect");
    assert_eq!(doc.kind, DocKind::PmdaEctd);
    assert!(doc.title.contains("ソラネ錠10mg"));
    assert_eq!(doc.sections[0].rows.len(), 2);
    assert_eq!(doc.sections[0].rows[0][0], "M1");
    assert_eq!(doc.sections[0].rows[1][0], "M2");

    let ectd_v4 = r#"<?xml version="1.0" encoding="UTF-8"?>
<PORP_IN000001UV xmlns="urn:hl7-org:v3">
  <submissionUnit>
    <document>
      <id root="2.16.840.1.113883.3.989.2.2.1.1" extension="doc-001"/>
      <title>Module 1 Cover Letter</title>
      <text><reference value="m1/cover.pdf"/><integrityCheck>abc123</integrityCheck></text>
    </document>
  </submissionUnit>
</PORP_IN000001UV>"#
        .as_bytes();

    assert_eq!(detect_kind(ectd_v4), Some(DocKind::PmdaEctd));
    let doc4 = inspect(ectd_v4).expect("eCTD v4.0 RPS XML should inspect");
    assert_eq!(doc4.kind, DocKind::PmdaEctd);
    assert_eq!(doc4.sections[0].rows.len(), 1);
}

#[test]
fn group_b2_naccs_wco_and_ephyto() {
    let wco_xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<Declaration xmlns="urn:wco:datamodel:WCO:DEC-DMS:2">
  <FunctionCode>9</FunctionCode>
  <FunctionalReferenceID>JP-EX-2026-00981</FunctionalReferenceID>
  <TypeCode>EX</TypeCode>
  <DeclarationOfficeID>JPTYO</DeclarationOfficeID>
  <IssueDateTime>2026-12-20T10:00:00+09:00</IssueDateTime>
  <GoodsShipment>
    <Exporter><Name>東京精密輸出株式会社</Name></Exporter>
    <Importer><Name>Euro Instruments GmbH</Name></Importer>
    <InvoiceAmount>15400000</InvoiceAmount>
    <GovernmentAgencyGoodsItem>
      <SequenceNumeric>1</SequenceNumeric>
      <Commodity>
        <Description>光学測定装置</Description>
        <Classification><ClassificationID>9031.49-000</ClassificationID></Classification>
      </Commodity>
      <TariffQuantity>10</TariffQuantity>
      <StatisticalValueAmount>15400000</StatisticalValueAmount>
      <Origin><CountryCode>JP</CountryCode></Origin>
    </GovernmentAgencyGoodsItem>
  </GoodsShipment>
</Declaration>"#
        .as_bytes();

    assert_eq!(detect_kind(wco_xml), Some(DocKind::JpTradeCustoms));
    let wdoc = inspect(wco_xml).expect("WCO/NACCS XML should inspect");
    assert_eq!(wdoc.kind, DocKind::JpTradeCustoms);
    assert!(wdoc.title.contains("輸出申告"));
    assert_eq!(wdoc.sections[0].rows[0][1], "9031.49-000");

    let ephyto_xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<SPSCertificate xmlns="urn:un:unece:uncefact:data:standard:SPSCertificate:17">
  <SPSExchangedDocument>
    <ID>JP-MAFF-2026-77102</ID>
    <Name>Phytosanitary Certificate</Name>
    <StatusCode>70</StatusCode>
    <IssueDateTime><DateTimeString>2026-12-18</DateTimeString></IssueDateTime>
    <IssuerSPSParty><Name>横浜植物防疫所</Name></IssuerSPSParty>
  </SPSExchangedDocument>
  <SPSConsignment>
    <ConsignorSPSParty><Name>青森りんご協同組合</Name></ConsignorSPSParty>
    <ConsigneeSPSParty><Name>Pacific Fresh Import Ltd.</Name></ConsigneeSPSParty>
    <ExportSPSCountry><ID>JP</ID><Name>Japan</Name></ExportSPSCountry>
    <ImportSPSCountry><ID>TW</ID><Name>Taiwan</Name></ImportSPSCountry>
    <IncludedSPSTradeLineItem>
      <SequenceNumeric>1</SequenceNumeric>
      <CommonName>ふじりんご</CommonName>
      <ScientificName>Malus domestica</ScientificName>
      <NetWeightMeasure>5000</NetWeightMeasure>
    </IncludedSPSTradeLineItem>
  </SPSConsignment>
</SPSCertificate>"#
        .as_bytes();

    assert_eq!(detect_kind(ephyto_xml), Some(DocKind::JpTradeCustoms));
    let edoc = inspect(ephyto_xml).expect("ePhyto SPS XML should inspect");
    assert_eq!(edoc.kind, DocKind::JpTradeCustoms);
    assert!(edoc.title.contains("ePhyto"));
    assert_eq!(edoc.sections[0].rows[0][2], "Malus domestica");
}

#[cfg(feature = "jp-gov")]
#[test]
fn group_b3_prtr_jwnet_and_radiation_monitoring() {
    let prtr_xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<排出量等届出書 xmlns="https://prtr.nite.go.jp/schema/prtr">
  <対象年度>2025</対象年度>
  <事業者名称>関東化学工業株式会社</事業者名称>
  <事業所名称>千葉工場</事業所名称>
  <都道府県名>千葉県</都道府県名>
  <第一種指定化学物質>
    <政令番号>300</政令番号>
    <物質名称>トルエン</物質名称>
    <大気排出量>1200 kg</大気排出量>
    <公共用水域排出量>0 kg</公共用水域排出量>
    <土壌排出量>0 kg</土壌排出量>
    <廃棄物移動量>350 kg</廃棄物移動量>
  </第一種指定化学物質>
</排出量等届出書>"#
        .as_bytes();

    assert_eq!(detect_kind(prtr_xml), Some(DocKind::JpEnvMonitoring));
    let pdoc = inspect(prtr_xml).expect("PRTR XML should inspect");
    assert_eq!(pdoc.kind, DocKind::JpEnvMonitoring);
    assert!(pdoc.title.contains("PRTR"));
    assert_eq!(pdoc.sections[0].rows[0][1], "トルエン");

    let jwnet_xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<電子マニフェスト xmlns="https://www.jwnet.or.jp/schema/manifest">
  <マニフェスト番号>26120001234</マニフェスト番号>
  <引渡年月日>2026-12-10</引渡年月日>
  <排出事業者名称>紀尾井建設株式会社</排出事業者名称>
  <収集運搬業者名称>首都圏環境運輸株式会社</収集運搬業者名称>
  <処分業者名称>東京エコリサイクル株式会社</処分業者名称>
  <産業廃棄物>
    <産業廃棄物の種類>廃プラスチック類</産業廃棄物の種類>
    <数量>2.4</数量>
    <単位>t</単位>
    <運搬終了年月日>2026-12-10</運搬終了年月日>
    <処分終了年月日>2026-12-14</処分終了年月日>
  </産業廃棄物>
</電子マニフェスト>"#
        .as_bytes();

    assert_eq!(detect_kind(jwnet_xml), Some(DocKind::JpEnvMonitoring));
    let jdoc = inspect(jwnet_xml).expect("JWNET XML should inspect");
    assert_eq!(jdoc.kind, DocKind::JpEnvMonitoring);
    assert!(jdoc.title.contains("JWNET"));
    assert_eq!(jdoc.sections[0].rows[0][1], "廃プラスチック類");

    let rad_xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<RadiationMonitoring xmlns="https://radioactivity.nsr.go.jp/schema/monitoring">
  <発表機関>原子力規制委員会</発表機関>
  <都道府県名>東京都</都道府県名>
  <測定日時>2026-12-27T12:00:00+09:00</測定日時>
  <モニタリングポスト>
    <測定局名>新宿局</測定局名>
    <空間放射線量率>0.036</空間放射線量率>
    <単位>µSv/h</単位>
    <測定日時>2026-12-27T12:00:00+09:00</測定日時>
    <状態>正常</状態>
  </モニタリングポスト>
</RadiationMonitoring>"#
        .as_bytes();

    assert_eq!(detect_kind(rad_xml), Some(DocKind::JpEnvMonitoring));
    let rdoc = inspect(rad_xml).expect("NRA radiation XML should inspect");
    assert_eq!(rdoc.kind, DocKind::JpEnvMonitoring);
    assert!(rdoc.title.contains("放射線モニタリング"));
    assert_eq!(rdoc.sections[0].rows[0][1], "0.036 µSv/h");
}

#[test]
fn group_b4_bridge_inspection_waterml_and_iwxxm() {
    let bridge_xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<橋梁定期点検調書>
  <橋梁名>弁慶橋</橋梁名>
  <路線名>都道405号外濠環状線</路線名>
  <道路管理者>東京都</道路管理者>
  <点検年月日>2026-09-12</点検年月日>
  <健全性診断区分>II</健全性診断区分>
  <部材評価>
    <部材名>主桁</部材名>
    <損傷種類>塗膜劣化</損傷種類>
    <判定区分>II</判定区分>
    <所見>次期補修計画にて再塗装を推奨</所見>
  </部材評価>
</橋梁定期点検調書>"#
        .as_bytes();

    assert_eq!(detect_kind(bridge_xml), Some(DocKind::JpInfraAviation));
    let bdoc = inspect(bridge_xml).expect("Bridge inspection XML should inspect");
    assert_eq!(bdoc.kind, DocKind::JpInfraAviation);
    assert!(
        bdoc.metadata
            .iter()
            .any(|kv| kv.value == "区分 II（予防保全段階）")
    );

    let waterml_xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<wml2:Collection xmlns:wml2="http://www.opengis.net/waterml/2.0" xmlns:gml="http://www.opengis.net/gml/3.2" xmlns:om="http://www.opengis.net/om/2.0">
  <gml:name>荒川 岩淵水門観測所</gml:name>
  <wml2:observationMember>
    <om:OM_Observation>
      <om:observedProperty title="水位 (Water Level)"/>
      <om:result>
        <wml2:MeasurementTimeseries>
          <wml2:defaultPointMetadata><wml2:DefaultTVPMeasurementMetadata><wml2:uom code="m"/></wml2:DefaultTVPMeasurementMetadata></wml2:defaultPointMetadata>
          <wml2:point><wml2:MeasurementTVP><wml2:time>2026-12-27T11:00:00+09:00</wml2:time><wml2:value>1.42</wml2:value></wml2:MeasurementTVP></wml2:point>
        </wml2:MeasurementTimeseries>
      </om:result>
    </om:OM_Observation>
  </wml2:observationMember>
</wml2:Collection>"#.as_bytes();

    assert_eq!(detect_kind(waterml_xml), Some(DocKind::JpInfraAviation));
    let wdoc = inspect(waterml_xml).expect("WaterML 2.0 XML should inspect");
    assert_eq!(wdoc.kind, DocKind::JpInfraAviation);
    assert_eq!(wdoc.sections[0].rows[0][1], "1.42");

    let iwxxm_xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<iwxxm:METAR xmlns:iwxxm="http://icao.int/iwxxm/2023-1" xmlns:aixm="http://www.aixm.aero/schema/5.1.1" xmlns:gml="http://www.opengis.net/gml/3.2">
  <iwxxm:issueTime><gml:TimeInstant><gml:timePosition>2026-12-27T03:00:00Z</gml:timePosition></gml:TimeInstant></iwxxm:issueTime>
  <iwxxm:aerodrome><aixm:AirportHeliport><aixm:locationIndicatorICAO>RJTT</aixm:locationIndicatorICAO><aixm:name>TOKYO INTL</aixm:name></aixm:AirportHeliport></iwxxm:aerodrome>
  <iwxxm:observation>
    <iwxxm:airTemperature>11</iwxxm:airTemperature>
    <iwxxm:qnh>1018</iwxxm:qnh>
    <iwxxm:meanWindDirection>340</iwxxm:meanWindDirection>
    <iwxxm:meanWindSpeed>12</iwxxm:meanWindSpeed>
    <iwxxm:prevailingVisibility>10000</iwxxm:prevailingVisibility>
  </iwxxm:observation>
</iwxxm:METAR>"#.as_bytes();

    assert_eq!(detect_kind(iwxxm_xml), Some(DocKind::JpInfraAviation));
    let adoc = inspect(iwxxm_xml).expect("IWXXM METAR XML should inspect");
    assert_eq!(adoc.kind, DocKind::JpInfraAviation);
    assert!(adoc.title.contains("RJTT"));
    assert!(adoc.metadata.iter().any(|kv| kv.value == "1018 hPa"));
}

#[cfg(feature = "jp-gov")]
#[test]
fn group_b5_kakenhi_welfare_and_election() {
    let kaken_xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<KakenhiApplication xmlns="https://www.e-rad.go.jp/schema/kakenhi">
  <研究課題番号>26K01234</研究課題番号>
  <研究課題名>自治体標準XMLの検証可能性に関する実証研究</研究課題名>
  <研究種目>基盤研究(B)</研究種目>
  <研究代表者>高橋 教授</研究代表者>
  <所属研究機関>国立情報学研究所</所属研究機関>
  <研究期間>2026年度〜2028年度</研究期間>
  <年度配分>
    <年度>2026</年度>
    <直接経費>3200000</直接経費>
    <間接経費>960000</間接経費>
    <合計>4160000</合計>
  </年度配分>
</KakenhiApplication>"#
        .as_bytes();

    assert_eq!(
        detect_kind(kaken_xml),
        Some(DocKind::JpResearchWelfareElection)
    );
    let kdoc = inspect(kaken_xml).expect("KAKENHI XML should inspect");
    assert_eq!(kdoc.kind, DocKind::JpResearchWelfareElection);
    assert!(kdoc.title.contains("26K01234"));
    assert!(kdoc.sections[0].rows[0][3].contains("4,160,000"));

    let disease_xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<臨床調査個人票>
  <告示番号>97</告示番号>
  <指定難病名>潰瘍性大腸炎</指定難病名>
  <患者氏名>佐藤 花子</患者氏名>
  <重症度分類>中等症</重症度分類>
  <医療機関名>東京大学医学部附属病院</医療機関名>
  <記載年月日>2026-11-30</記載年月日>
  <臨床所見><項目名>排便回数</項目名><評価値>4回/日</評価値><備考>寛解導入中</備考></臨床所見>
</臨床調査個人票>"#
        .as_bytes();

    assert_eq!(
        detect_kind(disease_xml),
        Some(DocKind::JpResearchWelfareElection)
    );
    let wdoc = inspect(disease_xml).expect("Intractable disease XML should inspect");
    assert_eq!(wdoc.kind, DocKind::JpResearchWelfareElection);
    assert!(wdoc.title.contains("潰瘍性大腸炎"));

    let election_xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<開票速報>
  <選挙名>第51回衆議院議員総選挙</選挙名>
  <選挙区>東京都第1区</選挙区>
  <開票率>100.0%</開票率>
  <投票率>58.42%</投票率>
  <発表日時>2026-10-28T01:15:00+09:00</発表日時>
  <候補者>
    <氏名>甲野 一郎</氏名>
    <党派>未来党</党派>
    <得票数>84210</得票数>
    <当落>当選</当落>
  </候補者>
  <候補者>
    <氏名>乙野 次郎</氏名>
    <党派>革新党</党派>
    <得票数>71530</得票数>
    <当落>落選</当落>
  </候補者>
</開票速報>"#
        .as_bytes();

    assert_eq!(
        detect_kind(election_xml),
        Some(DocKind::JpResearchWelfareElection)
    );
    let edoc = inspect(election_xml).expect("Election bulletin XML should inspect");
    assert_eq!(edoc.kind, DocKind::JpResearchWelfareElection);
    assert!(edoc.title.contains("第51回衆議院議員総選挙"));
    assert_eq!(edoc.sections[0].rows.len(), 2);
}

#[test]
fn registry_fences_resolve_all_group_ab_formats() {
    let reg = FormatRegistry::default_builtin();
    let all_fences = reg.all_fence_languages();
    for fence in [
        "diet-xml",
        "jpcoar-xml",
        "ead-xml",
        "ectd-xml",
        "naccs-xml",
        "ephyto-xml",
        "bridge-inspection",
        "waterml-xml",
        "iwxxm-xml",
    ] {
        assert!(
            reg.supports_fence_language(fence),
            "missing built-in fence handler for {fence}"
        );
        assert!(
            all_fences.iter().any(|f| f == fence),
            "fence {fence} missing from all_fence_languages()"
        );
    }

    #[cfg(feature = "jp-gov")]
    for fence in [
        "nta-houjin",
        "nta-invoice-api",
        "geps-xml",
        "jacic-bid",
        "myna-record",
        "icba-xml",
        "prtr-xml",
        "jwnet-xml",
        "radiation-xml",
        "kakenhi-xml",
        "kaigo-life",
        "election-xml",
    ] {
        assert!(
            reg.supports_fence_language(fence),
            "missing built-in jp-gov fence handler for {fence}"
        );
        assert!(
            all_fences.iter().any(|f| f == fence),
            "fence {fence} missing from all_fence_languages()"
        );
    }
}
