// SPDX-License-Identifier: MIT OR Apache-2.0

//! Integration tests covering Group A/B/C public-sector & critical-infrastructure XML formats:
//! - MIC Radio Use Web-API & Radio Station License XML
//! - buildingSMART Japan ST-Bridge structural BIM XML
//! - IHE XDS.b / ebXML RegRep & OASIS EDXL-HAVE / EDXL-SitRep
//! - QuakeML 1.2 & FDSN StationXML
//! - IEC 61850 SCL, IEC 61970 CGMES/CIM, railML, ASAM OpenDRIVE
//! - GLEIF LEI-CDF / RR-CDF (ISO 17442 check digit)
//! - DDI Codebook / Lifecycle, OASIS LegalRuleML, GS1 EPCIS, CITES ePermits

use sorane_xml::{DocKind, detect_kind, inspect, verify_lei_code};

#[cfg(feature = "jp-gov")]
#[test]
fn inspects_group_a_domestic_and_edxl_xml() {
    let radio = r#"<?xml version="1.0" encoding="UTF-8"?>
<無線局情報 xmlns="https://www.denpa.soumu.go.jp/schema">
  <免許人名称>千代田区防災課</免許人名称>
  <呼出符号>JQ1BOSAI</呼出符号>
  <無線局の種別>防災行政無線</無線局の種別>
  <装置情報><装置番号>TX-1</装置番号><電波の型式>F3E</電波の型式><周波数>68.5MHz</周波数><設置場所>東京都千代田区</設置場所></装置情報>
</無線局情報>"#
        .as_bytes();
    assert_eq!(detect_kind(radio), Some(DocKind::MicRadioLicense));
    let rdoc = inspect(radio).expect("inspect mic radio");
    assert!(rdoc.title.contains("JQ1BOSAI"));

    let stb = r#"<?xml version="1.0" encoding="UTF-8"?>
<ST_BRIDGE xmlns="http://www.building-smart.or.jp/dl" version="2.1.0">
  <StbCommon project_name="公立学校耐震診断" app_name="SS7"/>
  <StbModel><StbStories><StbStory id="1" name="1FL" height="0" kind="GENERAL"/></StbStories></StbModel>
</ST_BRIDGE>"#
        .as_bytes();
    assert_eq!(detect_kind(stb), Some(DocKind::StBridgeXml));
    let sdoc = inspect(stb).expect("inspect st-bridge");
    assert!(sdoc.title.contains("公立学校耐震診断"));

    let have = r#"<?xml version="1.0" encoding="UTF-8"?>
<HospitalStatus xmlns="urn:oasis:names:tc:emergency:EDXL:HAVE:1.0">
  <Hospital>
    <Organization><OrganizationInformation><OrganizationName>東京災害拠点病院</OrganizationName></OrganizationInformation></Organization>
    <EmergencyDepartmentStatus><EMSTrafficStatus>Normal</EMSTrafficStatus></EmergencyDepartmentStatus>
    <HospitalBedCapacityStatus><BedCapacity><BedType>AdultICU</BedType><AvailableCount>6</AvailableCount></BedCapacity></HospitalBedCapacityStatus>
  </Hospital>
</HospitalStatus>"#
        .as_bytes();
    assert_eq!(detect_kind(have), Some(DocKind::LAlertCommons));
    let hdoc = inspect(have).expect("inspect edxl-have");
    assert!(hdoc.title.contains("EDXL-HAVE"));
    assert_eq!(hdoc.sections[0].rows[0][0], "東京災害拠点病院");

    let sitrep = r#"<?xml version="1.0" encoding="UTF-8"?>
<SitRep xmlns="urn:oasis:names:tc:emergency:edxl:sitrep:1.0">
  <MessageID>SR-2026-001</MessageID>
  <IncidentID>EQ-TOKYO-2026</IncidentID>
  <ReportTitle>東京都内被害速報第1報</ReportTitle>
  <Severity>Severe</Severity>
</SitRep>"#
        .as_bytes();
    assert_eq!(detect_kind(sitrep), Some(DocKind::LAlertCommons));
    let srdoc = inspect(sitrep).expect("inspect edxl-sitrep");
    assert!(srdoc.title.contains("EQ-TOKYO-2026"));
}

#[test]
fn inspects_group_a_b_c_universal_standards() {
    let xds = r#"<?xml version="1.0" encoding="UTF-8"?>
<rim:RegistryObjectList xmlns:rim="urn:oasis:names:tc:ebxml-regrep:xsd:rim:3.0">
  <rim:ExtrinsicObject id="urn:uuid:doc-1" mimeType="application/pdf">
    <rim:Name><rim:LocalizedString value="退院時サマリー"/></rim:Name>
  </rim:ExtrinsicObject>
</rim:RegistryObjectList>"#
        .as_bytes();
    assert_eq!(detect_kind(xds), Some(DocKind::IheXdsMetadata));
    assert_eq!(
        inspect(xds).expect("xds").sections[0].rows[0][1],
        "退院時サマリー"
    );

    let station = r#"<?xml version="1.0" encoding="UTF-8"?>
<FDSNStationXML xmlns="http://www.fdsn.org/xml/station/1" schemaVersion="1.2">
  <Source>NIED Hi-net</Source>
  <Network code="JP"><Station code="N.CHYD"><Site><Name>千代田観測点</Name></Site><Latitude>35.69</Latitude><Longitude>139.75</Longitude><Elevation>30</Elevation></Station></Network>
</FDSNStationXML>"#
        .as_bytes();
    assert_eq!(detect_kind(station), Some(DocKind::QuakeStationXml));
    let stdoc = inspect(station).expect("inspect stationxml");
    assert!(stdoc.title.contains("NIED Hi-net"));
    assert!(stdoc.preview_svg.is_some());

    let cim = r#"<?xml version="1.0" encoding="UTF-8"?>
<rdf:RDF xmlns:rdf="http://www.w3.org/1999/02/22-rdf-syntax-ns#" xmlns:cim="http://iec.ch/TC57/2013/CIM-schema-cim16#">
  <cim:Substation rdf:ID="_SUB_01"><cim:IdentifiedObject.name>新東京変電所</cim:IdentifiedObject.name></cim:Substation>
  <cim:PowerTransformer rdf:ID="_TR_01"><cim:IdentifiedObject.name>1号変圧器</cim:IdentifiedObject.name></cim:PowerTransformer>
</rdf:RDF>"#
        .as_bytes();
    assert_eq!(detect_kind(cim), Some(DocKind::CriticalInfraXml));
    let cdoc = inspect(cim).expect("inspect cim");
    assert!(cdoc.title.contains("CGMES"));

    let rail = r#"<?xml version="1.0" encoding="UTF-8"?>
<railml xmlns="https://www.railml.org/schemas/2019" version="2.4">
  <infrastructure><operationControlPoints><ocp id="ocp1" code="TYO" name="東京"/></operationControlPoints></infrastructure>
  <timetable><trains><train id="tr1" trainNumber="1A" name="のぞみ1号"/></trains></timetable>
</railml>"#
        .as_bytes();
    assert_eq!(detect_kind(rail), Some(DocKind::CriticalInfraXml));
    let rail_doc = inspect(rail).expect("inspect railml");
    assert!(rail_doc.title.contains("railML"));
    assert_eq!(rail_doc.sections.len(), 2);

    assert!(verify_lei_code("506700GE1G29325QX363"));
    let rr = r#"<?xml version="1.0" encoding="UTF-8"?>
<rr:RelationshipData xmlns:rr="http://www.gleif.org/data/schema/rrdata/2016">
  <rr:Header><rr:ContentDate>2026-12-28T00:00:00Z</rr:ContentDate><rr:RecordCount>1</rr:RecordCount></rr:Header>
  <rr:RelationshipRecords>
    <rr:RelationshipRecord>
      <rr:Relationship>
        <rr:StartNode><rr:NodeID>353800EXAMPLECHILD01</rr:NodeID></rr:StartNode>
        <rr:EndNode><rr:NodeID>506700GE1G29325QX363</rr:NodeID></rr:EndNode>
        <rr:RelationshipType>IS_DIRECTLY_CONSOLIDATED_BY</rr:RelationshipType>
        <rr:RelationshipStatus>ACTIVE</rr:RelationshipStatus>
      </rr:Relationship>
    </rr:RelationshipRecord>
  </rr:RelationshipRecords>
</rr:RelationshipData>"#
        .as_bytes();
    assert_eq!(detect_kind(rr), Some(DocKind::GleifLeiXml));
    assert!(
        inspect(rr)
            .expect("inspect rr-cdf")
            .title
            .contains("RR-CDF")
    );

    let ddi = r#"<?xml version="1.0" encoding="UTF-8"?>
<codeBook xmlns="ddi:codebook:2_5">
  <stdyDscr><citation><titlStmt><titl>令和8年国勢調査個票メタデータ</titl><IDNo>STAT-JP-2026</IDNo></titlStmt></citation></stdyDscr>
  <dataDscr><var ID="V1" name="PREF_CD"><labl>都道府県コード</labl><qstn><qstnLit>お住まいの都道府県を選択してください</qstnLit></qstn></var></dataDscr>
</codeBook>"#
        .as_bytes();
    assert_eq!(detect_kind(ddi), Some(DocKind::EstatSdmx));
    assert!(inspect(ddi).expect("inspect ddi").title.contains("DDI"));

    let lrml = r#"<?xml version="1.0" encoding="UTF-8"?>
<lrml:LegalRuleML xmlns:lrml="http://docs.oasis-open.org/legalruleml/ns/v1.0/">
  <lrml:LegalSources><lrml:LegalSource key="ls1" sameAs="/akn/jp/act/2026/1#art_5"/></lrml:LegalSources>
  <lrml:Statements><lrml:PrescriptiveStatement key="ps1"><Rel>mustSubmitOnline</Rel></lrml:PrescriptiveStatement></lrml:Statements>
</lrml:LegalRuleML>"#
        .as_bytes();
    assert_eq!(detect_kind(lrml), Some(DocKind::AkomaNtoso));
    assert!(
        inspect(lrml)
            .expect("inspect legalruleml")
            .title
            .contains("LegalRuleML")
    );

    let epcis = r#"<?xml version="1.0" encoding="UTF-8"?>
<epcis:EPCISDocument xmlns:epcis="urn:epcglobal:epcis:xsd:1" schemaVersion="1.2" creationDate="2026-12-28T00:00:00Z">
  <EPCISBody><EventList><ObjectEvent>
    <eventTime>2026-12-28T00:00:00Z</eventTime>
    <epcList><epc>urn:epc:id:sgtin:4912345.012345.1001</epc></epcList>
    <action>OBSERVE</action>
    <bizStep>urn:epcglobal:cbv:bizstep:shipping</bizStep>
  </ObjectEvent></EventList></EPCISBody>
</epcis:EPCISDocument>"#
        .as_bytes();
    assert_eq!(detect_kind(epcis), Some(DocKind::JpTradeCustoms));
    assert!(
        inspect(epcis)
            .expect("inspect epcis")
            .title
            .contains("EPCIS")
    );

    let cites = r#"<?xml version="1.0" encoding="UTF-8"?>
<CITESPermit xmlns="urn:un:unece:uncefact:data:standard:CITESPermit:1">
  <ID>JP-26-CITES-0001</ID>
  <TypeCode>EXPORT</TypeCode>
  <IncludedSupplyChainTradeLineItem>
    <ScientificName>Cypripedium macranthos</ScientificName>
    <AppendixCode>II</AppendixCode>
    <BilledQuantity>10</BilledQuantity>
  </IncludedSupplyChainTradeLineItem>
</CITESPermit>"#
        .as_bytes();
    assert_eq!(detect_kind(cites), Some(DocKind::JpTradeCustoms));
    assert!(
        inspect(cites)
            .expect("inspect cites")
            .title
            .contains("CITES")
    );
}
