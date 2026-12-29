// SPDX-License-Identifier: MIT OR Apache-2.0

//! End-to-end integration tests for the expanded public-sector XML schemas (Tier 1-3):
//! - OECD CARF / FATCA / SAF-T
//! - PMDA / CDISC Define-XML & ODM
//! - ETSI TS 119 612 TSL / LOTL & ASiC-E/S
//! - OCCTO Wide-Area Grid System Plan XML
//! - Digital Archive (METS / PREMIS / LIDO / SRU / MODS / MARCXML)
//! - Geospatial Metadata / OGC / IHO S-100 & IMO FAL / JP Survey + ICAO FIXM
//! - Japanese Labor Standards & Labor Insurance (36協定届 / 労働保険年度更新)
//! - buildingSMART BCF XML
//! - NIST OSCAL XML
//! - Public Transit & ITS (DATEX II / NeTEx / SIRI)
//! - Education (IMS QTI / SCORM imsmanifest.xml)
//! - ISO 20022 Business Application Header (`head.001`), `pacs.009`, `sese`

use sorane_xml::{DocKind, detect_kind, inspect, parse_etsi_trust_list};

#[test]
fn inspects_oecd_carf_fatca_and_saft() {
    let carf = r#"<?xml version="1.0" encoding="UTF-8"?>
<carf:CARF_OECD xmlns:carf="urn:oecd:ties:carf:v1" version="1.0">
  <carf:MessageSpec>
    <carf:SendingEntityIN>7000012050002</carf:SendingEntityIN>
    <carf:TransmittingCountry>JP</carf:TransmittingCountry>
    <carf:ReceivingCountry>US</carf:ReceivingCountry>
    <carf:MessageType>CARF</carf:MessageType>
    <carf:MessageRefId>JP2026JP7000012050002001</carf:MessageRefId>
    <carf:ReportingPeriod>2026-12-31</carf:ReportingPeriod>
  </carf:MessageSpec>
  <carf:CarfBody>
    <carf:ReportingEntity><carf:Name>ソラネ暗号資産交換所</carf:Name></carf:ReportingEntity>
    <carf:CryptoUsers>
      <carf:DocSpec><carf:DocRefId>CARF-DOC-001</carf:DocRefId></carf:DocSpec>
      <carf:ResCountryCode>US</carf:ResCountryCode>
      <carf:CryptoAsset>
        <carf:AssetCode>BTC</carf:AssetCode>
        <carf:TransactionType>CARF401</carf:TransactionType>
        <carf:FairMarketValue currCode="JPY">15000000</carf:FairMarketValue>
        <carf:Units>1.25</carf:Units>
      </carf:CryptoAsset>
    </carf:CryptoUsers>
  </carf:CarfBody>
</carf:CARF_OECD>"#
        .as_bytes();
    assert_eq!(detect_kind(carf), Some(DocKind::OecdTaxExchange));
    let doc = inspect(carf).expect("inspect carf");
    assert!(doc.title.contains("CARF"));
    assert_eq!(doc.sections[0].rows[0][1], "BTC");

    let fatca = r#"<?xml version="1.0" encoding="UTF-8"?>
<ftc:FATCA_OECD xmlns:ftc="urn:oecd:ties:fatca:v2" version="2.0">
  <ftc:MessageSpec>
    <ftc:SendingCompanyIN>000000.00000.LE.392</ftc:SendingCompanyIN>
    <ftc:TransmittingCountry>JP</ftc:TransmittingCountry>
    <ftc:ReceivingCountry>US</ftc:ReceivingCountry>
    <ftc:MessageType>FATCA</ftc:MessageType>
    <ftc:MessageRefId>JP2026-FATCA-001</ftc:MessageRefId>
    <ftc:ReportingPeriod>2025-12-31</ftc:ReportingPeriod>
  </ftc:MessageSpec>
  <ftc:FATCA>
    <ftc:ReportingFI><ftc:Name>テスト銀行株式会社</ftc:Name></ftc:ReportingFI>
    <ftc:ReportingGroup>
      <ftc:AccountReport>
        <ftc:DocSpec><ftc:DocRefId>FATCA-ACC-1</ftc:DocRefId></ftc:DocSpec>
        <ftc:AccountNumber>001-987654</ftc:AccountNumber>
        <ftc:AccountBalance currCode="USD">250000.00</ftc:AccountBalance>
      </ftc:AccountReport>
    </ftc:ReportingGroup>
  </ftc:FATCA>
</ftc:FATCA_OECD>"#
        .as_bytes();
    assert_eq!(detect_kind(fatca), Some(DocKind::OecdTaxExchange));
    let fdoc = inspect(fatca).expect("inspect fatca");
    assert!(fdoc.title.contains("FATCA"));
    assert!(fdoc.sections[0].title.contains("FATCA"));

    let saft = r#"<?xml version="1.0" encoding="UTF-8"?>
<AuditFile xmlns="urn:OECD:StandardAuditFile-Tax:2.00">
  <Header>
    <AuditFileVersion>2.00</AuditFileVersion>
    <AuditFileCountry>NO</AuditFileCountry>
    <Company><CompanyID>999888777</CompanyID><CompanyName>Nordic Public AB</CompanyName></Company>
    <DefaultCurrencyCode>NOK</DefaultCurrencyCode>
    <SelectionCriteria><SelectionStartDate>2026-01-01</SelectionStartDate><SelectionEndDate>2026-12-31</SelectionEndDate></SelectionCriteria>
  </Header>
  <MasterFiles>
    <GeneralLedgerAccounts>
      <Account><AccountID>1920</AccountID><AccountDescription>Bank</AccountDescription><OpeningDebitBalance>100000</OpeningDebitBalance><ClosingDebitBalance>150000</ClosingDebitBalance></Account>
    </GeneralLedgerAccounts>
  </MasterFiles>
  <GeneralLedgerEntries>
    <Journal><Transaction><TransactionID>TX-1</TransactionID><TransactionDate>2026-06-01</TransactionDate><Description>Invoice Payment</Description><Line><DebitAmount><Amount>50000</Amount></DebitAmount></Line></Transaction></Journal>
  </GeneralLedgerEntries>
</AuditFile>"#.as_bytes();
    assert_eq!(detect_kind(saft), Some(DocKind::OecdTaxExchange));
    let sdoc = inspect(saft).expect("inspect saft");
    assert!(sdoc.title.contains("SAF-T"));
    assert_eq!(sdoc.sections.len(), 2);
}

#[test]
fn inspects_cdisc_define_xml_and_etsi_tsl() {
    let define = r#"<?xml version="1.0" encoding="UTF-8"?>
<ODM xmlns="http://www.cdisc.org/ns/odm/v1.3" xmlns:def="http://www.cdisc.org/ns/def/v2.1" ODMVersion="1.3.2">
  <Study OID="S1"><GlobalVariables><StudyName>PMDA-TRIAL-2026</StudyName></GlobalVariables>
    <MetaDataVersion OID="MDV.1" Name="ADaM" def:DefineVersion="2.1.0">
      <ItemGroupDef OID="IG.ADSL" Domain="ADSL" Name="ADSL" Purpose="Analysis"><ItemRef ItemOID="IT.1"/></ItemGroupDef>
    </MetaDataVersion>
  </Study>
</ODM>"#.as_bytes();
    assert_eq!(detect_kind(define), Some(DocKind::CdiscDefineXml));
    let doc = inspect(define).expect("inspect define");
    assert!(doc.title.contains("PMDA-TRIAL-2026"));

    let tsl = r#"<?xml version="1.0" encoding="UTF-8"?>
<TrustServiceStatusList xmlns="http://uri.etsi.org/02231/v2#">
  <SchemeInformation>
    <TSLVersionIdentifier>5</TSLVersionIdentifier>
    <TSLSequenceNumber>10</TSLSequenceNumber>
    <SchemeTerritory>EU</SchemeTerritory>
    <PointersToOtherTSL>
      <OtherTSLPointer>
        <TSLLocation>https://example.invalid/jp-tsl.xml</TSLLocation>
        <AdditionalInformation><OtherInformation><SchemeTerritory>JP</SchemeTerritory></OtherInformation></AdditionalInformation>
      </OtherTSLPointer>
    </PointersToOtherTSL>
  </SchemeInformation>
  <TrustServiceProviderList>
    <TrustServiceProvider>
      <TSPInformation><TSPName><Name xml:lang="en">Example QTSP</Name></TSPName></TSPInformation>
      <TSPServices><TSPService><ServiceInformation>
        <ServiceTypeIdentifier>http://uri.etsi.org/TrstSvc/Svctype/CA/QC</ServiceTypeIdentifier>
        <ServiceName><Name xml:lang="en">Qualified CA</Name></ServiceName>
        <ServiceDigitalIdentity><DigitalId><X509Certificate>MAMB</X509Certificate></DigitalId></ServiceDigitalIdentity>
        <ServiceStatus>http://uri.etsi.org/TrstSvc/TrustedList/Svcstatus/granted</ServiceStatus>
      </ServiceInformation></TSPService></TSPServices>
    </TrustServiceProvider>
  </TrustServiceProviderList>
</TrustServiceStatusList>"#.as_bytes();
    assert_eq!(detect_kind(tsl), Some(DocKind::EtsiTrustList));
    let parsed_tsl = parse_etsi_trust_list(tsl).expect("parse tsl");
    assert_eq!(parsed_tsl.pointers.len(), 1);
    assert_eq!(parsed_tsl.granted_ca_ders().len(), 1);
    let tdoc = inspect(tsl).expect("inspect tsl");
    assert_eq!(tdoc.kind, DocKind::EtsiTrustList);
    assert_eq!(tdoc.sections.len(), 2);
}

#[cfg(feature = "jp-gov")]
#[test]
fn inspects_occto_and_labor_standards_xml() {
    let occto = r#"<?xml version="1.0" encoding="UTF-8"?>
<JuyoChotatsuKeikaku xmlns="http://www.occto.or.jp/schema/v3">
  <情報区分コード>1210</情報区分コード>
  <対象年月日>2026-12-29</対象年月日>
  <時間帯 code="01"><需要計画値>500</需要計画値></時間帯>
</JuyoChotatsuKeikaku>"#
        .as_bytes();
    assert_eq!(detect_kind(occto), Some(DocKind::OcctoPowerPlan));
    let odoc = inspect(occto).expect("inspect occto");
    assert!(odoc.title.contains("需要調達計画"));

    let kyoutei36 = r#"<?xml version="1.0" encoding="UTF-8"?>
<時間外労働休日労働に関する協定届 xmlns="http://mhlw.go.jp/rouki/xml">
  <届出名称>時間外労働・休日労働に関する協定届（特別条項付き）</届出名称>
  <提出先労働基準監督署>中央労働基準監督署</提出先労働基準監督署>
  <労働保険番号>13101123456000</労働保険番号>
  <協定有効期間>2026-04-01〜2027-03-31</協定有効期間>
  <業務明細>
    <業務の種類>システム開発</業務の種類>
    <労働者数>25</労働者数>
    <一日延長時間>4時間</一日延長時間>
    <一箇月延長時間>45時間</一箇月延長時間>
    <一年延長時間>360時間</一年延長時間>
  </業務明細>
</時間外労働休日労働に関する協定届>"#
        .as_bytes();
    assert_eq!(detect_kind(kyoutei36), Some(DocKind::SocialInsuranceNotice));
    let ldoc = inspect(kyoutei36).expect("inspect 36 kyoutei");
    assert!(ldoc.sections.iter().any(|s| s.title.contains("36協定")));
}

#[test]
fn inspects_tier2_and_tier3_international_standards() {
    let lido = r#"<?xml version="1.0" encoding="UTF-8"?>
<lido:lidoWrap xmlns:lido="http://www.lido-schema.org">
  <lido:lido>
    <lido:lidoRecID>JPSEARCH-001</lido:lidoRecID>
    <lido:descriptiveMetadata>
      <lido:objectClassificationWrap><lido:objectWorkTypeWrap><lido:objectWorkType><lido:term>浮世絵</lido:term></lido:objectWorkType></lido:objectWorkTypeWrap></lido:objectClassificationWrap>
      <lido:objectIdentificationWrap><lido:titleWrap><lido:titleSet><lido:appellationValue>富嶽三十六景</lido:appellationValue></lido:titleSet></lido:titleWrap></lido:objectIdentificationWrap>
    </lido:descriptiveMetadata>
  </lido:lido>
</lido:lidoWrap>"#.as_bytes();
    assert_eq!(detect_kind(lido), Some(DocKind::DigitalArchiveXml));
    let doc = inspect(lido).expect("inspect lido");
    assert!(doc.title.contains("富嶽三十六景"));

    let s124 = r#"<?xml version="1.0" encoding="UTF-8"?>
<S124:Dataset xmlns:S124="http://www.iho.int/S124/gml/1.0">
  <datasetTitle>NAVAREA XI Warning 2026-042</datasetTitle>
  <NavigationalWarningFeaturePart id="NW-042">
    <warningNumber>042/26</warningNumber>
    <warningType>NAVAREA</warningType>
    <text>Tokyo Bay dredging operations</text>
  </NavigationalWarningFeaturePart>
</S124:Dataset>"#
        .as_bytes();
    assert_eq!(detect_kind(s124), Some(DocKind::GeoMetadataOgc));
    let gdoc = inspect(s124).expect("inspect s124");
    assert!(gdoc.title.contains("S-100"));

    let fixm = r#"<?xml version="1.0" encoding="UTF-8"?>
<fx:Flight xmlns:fx="http://www.fixm.aero/flight/4.3">
  <fx:flightIdentification><fx:aircraftIdentification>JAL123</fx:aircraftIdentification></fx:flightIdentification>
  <fx:departure><fx:departureAerodrome>RJTT</fx:departureAerodrome></fx:departure>
  <fx:arrival><fx:destinationAerodrome>RJOO</fx:destinationAerodrome></fx:arrival>
</fx:Flight>"#.as_bytes();
    assert_eq!(detect_kind(fixm), Some(DocKind::JpInfraAviation));
    let fdoc = inspect(fixm).expect("inspect fixm");
    assert!(fdoc.title.contains("FIXM"));
    assert!(fdoc.title.contains("JAL123"));

    let bcf = r#"<?xml version="1.0" encoding="UTF-8"?>
<Markup>
  <Topic Guid="1111-2222" TopicType="Clash" TopicStatus="Open">
    <Title>橋脚配筋干渉</Title>
    <Priority>High</Priority>
  </Topic>
  <Comment Guid="3333-4444"><Date>2026-12-28T10:00:00Z</Date><Author>reviewer@mlit.example</Author><Comment>かぶり厚再確認要</Comment></Comment>
</Markup>"#.as_bytes();
    assert_eq!(detect_kind(bcf), Some(DocKind::BimIfcXml));
    let bdoc = inspect(bcf).expect("inspect bcf");
    assert!(bdoc.title.contains("橋脚配筋干渉"));

    let oscal = r#"<?xml version="1.0" encoding="UTF-8"?>
<system-security-plan xmlns="http://csrc.nist.gov/ns/oscal/1.0" uuid="11111111-2222-3333-4444-555555555555">
  <metadata>
    <title>Government Cloud ISMAP SSP</title>
    <version>1.0</version>
    <oscal-version>1.1.2</oscal-version>
  </metadata>
  <control-implementation>
    <implemented-requirement control-id="ac-2"><description>Account Management</description></implemented-requirement>
  </control-implementation>
</system-security-plan>"#.as_bytes();
    assert_eq!(detect_kind(oscal), Some(DocKind::SecurityAdvisoryXml));
    let odoc = inspect(oscal).expect("inspect oscal");
    assert!(odoc.title.contains("OSCAL"));
    assert_eq!(odoc.sections[0].rows[0][1], "ac-2");

    let siri = r#"<?xml version="1.0" encoding="UTF-8"?>
<Siri xmlns="http://www.siri.org.uk/siri" version="2.0">
  <ServiceDelivery>
    <ResponseTimestamp>2026-12-28T12:00:00+09:00</ResponseTimestamp>
    <ProducerRef>TOEI-BUS</ProducerRef>
    <StopMonitoringDelivery>
      <MonitoredStopVisit>
        <MonitoredVehicleJourney>
          <PublishedLineName>都01</PublishedLineName>
          <DestinationName>新橋駅前</DestinationName>
          <StopPointName>渋谷駅前</StopPointName>
          <ExpectedDepartureTime>2026-12-28T12:05:00+09:00</ExpectedDepartureTime>
        </MonitoredVehicleJourney>
      </MonitoredStopVisit>
    </StopMonitoringDelivery>
  </ServiceDelivery>
</Siri>"#
        .as_bytes();
    assert_eq!(detect_kind(siri), Some(DocKind::TransitItsXml));
    let sdoc = inspect(siri).expect("inspect siri");
    assert!(sdoc.title.contains("TOEI-BUS"));

    let scorm = r#"<?xml version="1.0" encoding="UTF-8"?>
<manifest xmlns="http://www.imsglobal.org/xsd/imscp_v1p1" identifier="COURSE-2026">
  <metadata><schema>ADL SCORM</schema><schemaversion>1.2</schemaversion></metadata>
  <organizations default="ORG-1">
    <organization identifier="ORG-1">
      <title>情報セキュリティ公務員研修</title>
      <item identifier="ITEM-1" identifierref="RES-1"><title>第1章 ゼロトラスト基礎</title></item>
    </organization>
  </organizations>
  <resources><resource identifier="RES-1" type="webcontent" href="index.html"><file href="index.html"/></resource></resources>
</manifest>"#.as_bytes();
    assert_eq!(detect_kind(scorm), Some(DocKind::EducationXml));
    let edoc = inspect(scorm).expect("inspect scorm");
    assert!(edoc.title.contains("情報セキュリティ公務員研修"));
    assert_eq!(edoc.sections.len(), 2);

    let iso_bah = r#"<?xml version="1.0" encoding="UTF-8"?>
<BizMsg xmlns="urn:iso:std:iso:20022:tech:xsd:head.001.001.02">
  <AppHdr xmlns="urn:iso:std:iso:20022:tech:xsd:head.001.001.02">
    <Fr><FIId><FinInstnId><BICFI>BOJPJPJTXXX</BICFI></FinInstnId></FIId></Fr>
    <To><FIId><FinInstnId><BICFI>BOTKJPJTXXX</BICFI></FinInstnId></FIId></To>
    <BizMsgIdr>BOJ202612280001</BizMsgIdr>
    <MsgDefIdr>pacs.009.001.08</MsgDefIdr>
  </AppHdr>
  <Document xmlns="urn:iso:std:iso:20022:tech:xsd:pacs.009.001.08">
    <FICdtTrf><GrpHdr><MsgId>MSG-BOJ-01</MsgId><NbOfTxs>1</NbOfTxs></GrpHdr></FICdtTrf>
  </Document>
</BizMsg>"#
        .as_bytes();
    assert_eq!(detect_kind(iso_bah), Some(DocKind::Iso20022));
    let idoc = inspect(iso_bah).expect("inspect iso20022 bah+pacs009");
    assert!(idoc.title.contains("pacs.009"));
    assert!(idoc.metadata.iter().any(|kv| kv.value == "BOJPJPJTXXX"));
}
