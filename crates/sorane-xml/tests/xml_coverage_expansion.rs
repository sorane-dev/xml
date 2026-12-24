// SPDX-License-Identifier: MIT OR Apache-2.0

//! Tests for Wave A (existing format depth), Wave B (security, publishing, feeds,
//! BIM/IFC, DCAT, SAML/XACML, OOXML/ODF), and Wave C (`infer_xml_view`).

use sorane_xml::{DocKind, FormatRegistry, infer_xml_view, inspect};

// ---------------------------------------------------------------------------
// Wave A: JMA, Myna HL7 CDA, e-Tax/eLTAX/TEG expanded labels
// ---------------------------------------------------------------------------

#[cfg(feature = "jp-gov")]
#[test]
fn jma_earthquake_and_intensity_extracts_epicenter_and_table() {
    let xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<Report xmlns="http://xml.kishou.go.jp/jmaxml1/">
  <Control>
    <Title>震源・震度に関する情報</Title>
    <DateTime>2026-12-23T10:00:00Z</DateTime>
    <Status>通常</Status>
    <PublishingOffice>気象庁</PublishingOffice>
  </Control>
  <Head xmlns="http://xml.kishou.go.jp/jmaxml1/informationBasis1/">
    <Title>震源・震度情報</Title>
    <ReportDateTime>2026-12-23T19:02:00+09:00</ReportDateTime>
    <InfoType>発表</InfoType>
    <InfoKind>震源・震度に関する情報</InfoKind>
    <Headline><Text>東京湾を震源とする地震がありました。</Text></Headline>
  </Head>
  <Body xmlns="http://xml.kishou.go.jp/jmaxml1/body/seismology1/">
    <Earthquake>
      <OriginTime>2026-12-23T18:59:00+09:00</OriginTime>
      <ArrivalTime>2026-12-23T18:59:12+09:00</ArrivalTime>
      <Hypocenter>
        <Area>
          <Name>東京湾</Name>
          <Coordinate description="北緯35.5度 東経139.9度 深さ40km">+35.5+139.9-40000/</Coordinate>
        </Area>
      </Hypocenter>
      <Magnitude description="M4.8">4.8</Magnitude>
    </Earthquake>
    <Intensity>
      <Observation>
        <MaxInt>3</MaxInt>
        <Pref>
          <Name>東京都</Name>
          <MaxInt>3</MaxInt>
          <Area>
            <Name>東京都２３区</Name>
            <MaxInt>3</MaxInt>
            <City><Name>東京千代田区</Name><MaxInt>3</MaxInt></City>
          </Area>
        </Pref>
      </Observation>
    </Intensity>
  </Body>
</Report>"#;
    let doc = inspect(xml.as_bytes()).expect("inspect JMA earthquake");
    assert_eq!(doc.kind, DocKind::JmaDisaster);
    let md = doc.to_markdown();
    for expected in [
        "震源・震度に関する情報",
        "東京湾",
        "M4.8",
        "最大震度",
        "各地の震度",
        "東京千代田区",
    ] {
        assert!(md.contains(expected), "missing {expected:?} in:\n{md}");
    }
}

#[cfg(feature = "jp-gov")]
#[test]
fn jma_warning_item_extracts_area_name_distinct_from_kind_name() {
    let xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<Report xmlns="http://xml.kishou.go.jp/jmaxml1/">
  <Control>
    <Title>気象特別警報・警報・注意報</Title>
    <DateTime>2026-12-24T01:00:00Z</DateTime>
    <Status>通常</Status>
    <PublishingOffice>気象庁</PublishingOffice>
  </Control>
  <Body xmlns="http://xml.kishou.go.jp/jmaxml1/body/meteorology1/">
    <Warning type="気象警報・注意報（細分区域等）">
      <Item>
        <Kind><Name>大雨警報</Name></Kind>
        <Areas><Area><Name>東京地方</Name></Area></Areas>
      </Item>
      <Item>
        <Kind><Name>暴風警報</Name></Kind>
        <Area><Name>伊豆諸島北部</Name></Area>
      </Item>
      <Item>
        <Kind><Name>雷注意報</Name></Kind>
      </Item>
    </Warning>
  </Body>
</Report>"#;
    let doc = inspect(xml.as_bytes()).expect("inspect JMA warning");
    assert_eq!(doc.kind, DocKind::JmaDisaster);
    let sec = doc
        .sections
        .iter()
        .find(|s| s.title == "対象区域・警報等")
        .expect("warning area section");
    assert_eq!(
        sec.rows,
        vec![
            vec!["東京地方".to_owned(), "大雨警報".to_owned()],
            vec!["伊豆諸島北部".to_owned(), "暴風警報".to_owned()],
            vec!["-".to_owned(), "雷注意報".to_owned()],
        ]
    );
}

#[cfg(feature = "jp-gov")]
#[test]
fn jma_tsunami_volcano_and_typhoon_extract_tables() {
    let tsunami = r#"<?xml version="1.0" encoding="UTF-8"?>
<Report xmlns="http://xml.kishou.go.jp/jmaxml1/">
  <Control><Title>津波警報・注意報・予報a</Title></Control>
  <Body xmlns="http://xml.kishou.go.jp/jmaxml1/body/seismology1/">
    <Tsunami>
      <Forecast>
        <Item>
          <Area><Name>相模湾・三浦半島</Name></Area>
          <Category><Kind><Name>津波注意報</Name></Kind></Category>
          <MaxHeight><TsunamiHeight description="１ｍ" unit="m">1</TsunamiHeight></MaxHeight>
          <FirstHeight><Condition>ただちに津波来襲と予測</Condition></FirstHeight>
        </Item>
      </Forecast>
    </Tsunami>
  </Body>
</Report>"#;
    let doc = inspect(tsunami.as_bytes()).expect("inspect tsunami");
    assert!(doc.sections.iter().any(|s| {
        s.title == "津波情報"
            && s.rows
                .iter()
                .any(|r| r[0] == "相模湾・三浦半島" && r[1] == "津波注意報")
    }));

    let volcano = r#"<?xml version="1.0" encoding="UTF-8"?>
<Report xmlns="http://xml.kishou.go.jp/jmaxml1/">
  <Control><Title>噴火警報・予報</Title></Control>
  <Body xmlns="http://xml.kishou.go.jp/jmaxml1/body/volcanology1/">
    <VolcanoInfo>
      <Item>
        <Kind><Name>噴火警戒レベル３（入山規制）</Name><Condition>引上げ</Condition></Kind>
        <Areas><Area><Name>桜島</Name></Area></Areas>
      </Item>
    </VolcanoInfo>
  </Body>
</Report>"#;
    let vdoc = inspect(volcano.as_bytes()).expect("inspect volcano");
    assert!(vdoc.sections.iter().any(
        |s| s.title == "火山情報" && s.rows.iter().any(|r| r[0] == "桜島" && r[2] == "引上げ")
    ));

    let typhoon = r#"<?xml version="1.0" encoding="UTF-8"?>
<Report xmlns="http://xml.kishou.go.jp/jmaxml1/">
  <Control><Title>台風解析・予報情報</Title></Control>
  <Body xmlns="http://xml.kishou.go.jp/jmaxml1/body/meteorology1/">
    <TyphoonNamePart><Name>テスト台風</Name><Number>2612</Number></TyphoonNamePart>
    <CenterPart><Pressure unit="hPa">965</Pressure></CenterPart>
    <WindPart><WindSpeed unit="m/s">35</WindSpeed></WindPart>
  </Body>
</Report>"#;
    let tdoc = inspect(typhoon.as_bytes()).expect("inspect typhoon");
    let tmd = tdoc.to_markdown();
    for expected in ["台風・気象詳細", "テスト台風", "2612", "965 hPa", "35 m/s"] {
        assert!(tmd.contains(expected), "missing {expected:?} in:\n{tmd}");
    }
}

#[cfg(feature = "jp-gov")]
#[test]
fn myna_cda_extracts_referral_recipient_period_and_narrative_sections() {
    let xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<ClinicalDocument xmlns="urn:hl7-org:v3">
  <code code="57133-1" displayName="診療情報提供書"/>
  <title>診療情報提供書（サンプル）</title>
  <recordTarget><patientRole><patient><name>山田 太郎</name></patient></patientRole></recordTarget>
  <author><assignedAuthor><representedOrganization><name>そらね総合病院</name></representedOrganization></assignedAuthor></author>
  <informationRecipient>
    <intendedRecipient>
      <receivedOrganization><name>かすみがせきクリニック</name></receivedOrganization>
    </intendedRecipient>
  </informationRecipient>
  <componentOf>
    <encompassingEncounter>
      <effectiveTime><low value="20261201"/><high value="20261215"/></effectiveTime>
    </encompassingEncounter>
  </componentOf>
  <component>
    <structuredBody>
      <component>
        <section>
          <code code="10154-3" displayName="主訴"/>
          <title>傷病名・紹介目的</title>
          <text>継続的な外来フォローアップをお願いします。</text>
        </section>
      </component>
    </structuredBody>
  </component>
</ClinicalDocument>"#;
    let doc = inspect(xml.as_bytes()).expect("inspect CDA referral");
    assert_eq!(doc.kind, DocKind::MynaHealthCheck);
    let md = doc.to_markdown();
    for expected in [
        "かすみがせきクリニック",
        "20261201 〜 20261215",
        "診療記載セクション (CDA Section)",
        "傷病名・紹介目的",
        "継続的な外来フォローアップ",
    ] {
        assert!(md.contains(expected), "missing {expected:?} in:\n{md}");
    }
}

#[cfg(feature = "jp-gov")]
#[test]
fn expanded_etax_eltax_and_deduction_cert_labels() {
    let etax = r#"<?xml version="1.0" encoding="UTF-8"?>
<DATA xmlns="http://xml.e-tax.nta.go.jp/XSD/kyotsu" VR="1.0">
  <IT><ZEIMUSHO>東京税務署</ZEIMUSHO></IT>
  <HOA201 VR="10.0"/>
  <KSH010 VR="2.0"/>
</DATA>"#;
    let edoc = inspect(etax.as_bytes()).expect("inspect etax");
    let emd = edoc.to_markdown();
    assert!(emd.contains("別表四"));
    assert!(emd.contains("適格請求書発行事業者の登録申請書"));

    let eltax = r#"<?xml version="1.0" encoding="UTF-8"?>
<DATA xmlns="https://www.eltax.jp/XSD/local" VR="1.0">
  <R0531AA010 VR="1.0"/>
</DATA>"#;
    let ldoc = inspect(eltax.as_bytes()).expect("inspect eltax");
    assert!(ldoc.to_markdown().contains("事業所税申告書"));

    let cert = r#"<?xml version="1.0" encoding="UTF-8"?>
<TEG914 xmlns="http://xml.e-tax.nta.go.jp/XSD/kyotsu">
  <koujoGaku>250000</koujoGaku>
</TEG914>"#;
    let cdoc = inspect(cert.as_bytes()).expect("inspect TEG914");
    assert_eq!(cdoc.kind, DocKind::TaxDeductionCert);
    assert!(cdoc.to_markdown().contains("住宅借入金等特別控除証明書"));
}

// ---------------------------------------------------------------------------
// Wave B: Security, Publishing, Feeds, BIM/IFC, DCAT, SAML/XACML, OOXML/ODF
// ---------------------------------------------------------------------------

#[test]
fn security_xml_formats_cyclonedx_spdx_jvn_and_xccdf() {
    let cdx = r#"<?xml version="1.0" encoding="UTF-8"?>
<bom xmlns="http://cyclonedx.org/schema/bom/1.5" serialNumber="urn:uuid:1234" version="1">
  <metadata>
    <timestamp>2026-12-23T00:00:00Z</timestamp>
    <component type="application"><name>sorane-app</name><version>1.0.0</version></component>
  </metadata>
  <components>
    <component type="library">
      <name>roxmltree</name>
      <version>0.21.0</version>
      <purl>pkg:cargo/roxmltree@0.21.0</purl>
      <licenses><license><id>MIT</id></license></licenses>
    </component>
  </components>
  <vulnerabilities>
    <vulnerability>
      <id>CVE-2026-0001</id>
      <ratings><rating><severity>high</severity></rating></ratings>
      <affects><target><ref>pkg:cargo/roxmltree@0.21.0</ref></target></affects>
      <description>Sample advisory</description>
    </vulnerability>
  </vulnerabilities>
</bom>"#;
    let doc = inspect(cdx.as_bytes()).expect("inspect CycloneDX");
    assert_eq!(doc.kind, DocKind::SecurityAdvisoryXml);
    let md = doc.to_markdown();
    assert!(md.contains("sorane-app 1.0.0"));
    assert!(md.contains("roxmltree"));
    assert!(md.contains("CVE-2026-0001"));

    let spdx = r#"<?xml version="1.0" encoding="UTF-8"?>
<rdf:RDF xmlns:rdf="http://www.w3.org/1999/02/22-rdf-syntax-ns#" xmlns:spdx="http://spdx.org/rdf/terms#">
  <spdx:SpdxDocument>
    <spdx:name>demo-sbom</spdx:name>
    <spdx:specVersion>SPDX-2.3</spdx:specVersion>
  </spdx:SpdxDocument>
  <spdx:Package>
    <spdx:name>serde</spdx:name>
    <spdx:versionInfo>1.0.210</spdx:versionInfo>
    <spdx:licenseDeclared>MIT</spdx:licenseDeclared>
  </spdx:Package>
</rdf:RDF>"#;
    let sdoc = inspect(spdx.as_bytes()).expect("inspect SPDX");
    assert_eq!(sdoc.kind, DocKind::SecurityAdvisoryXml);
    assert!(sdoc.to_markdown().contains("SPDX-2.3"));
    assert!(sdoc.to_markdown().contains("serde"));

    let jvn = r#"<?xml version="1.0" encoding="UTF-8"?>
<rdf:RDF xmlns:rdf="http://www.w3.org/1999/02/22-rdf-syntax-ns#"
         xmlns="http://purl.org/rss/1.0/"
         xmlns:sec="http://jvn.jp/rss/mod_sec/"
         xmlns:dc="http://purl.org/dc/elements/1.1/">
  <channel><title>JVNDB サンプル</title></channel>
  <item>
    <title>サンプル脆弱性</title>
    <sec:identifier>JVNDB-2026-000123</sec:identifier>
    <sec:cvss score="7.5" severity="High"/>
    <dc:date>2026-12-20</dc:date>
    <description>テスト概要</description>
  </item>
</rdf:RDF>"#;
    let jdoc = inspect(jvn.as_bytes()).expect("inspect JVN");
    assert_eq!(jdoc.kind, DocKind::SecurityAdvisoryXml);
    assert!(jdoc.to_markdown().contains("JVNDB-2026-000123"));
    assert!(jdoc.to_markdown().contains("7.5"));

    let xccdf = r#"<?xml version="1.0" encoding="UTF-8"?>
<Benchmark xmlns="http://checklists.nist.gov/xccdf/1.2" id="demo-bench">
  <title>Demo CIS Benchmark</title>
  <version>1.0</version>
  <Rule id="rule-1" severity="medium">
    <title>Enable audit logging</title>
    <description>Audit logs must be enabled.</description>
  </Rule>
</Benchmark>"#;
    let xdoc = inspect(xccdf.as_bytes()).expect("inspect XCCDF");
    assert_eq!(xdoc.kind, DocKind::SecurityAdvisoryXml);
    assert!(xdoc.to_markdown().contains("Demo CIS Benchmark"));
    assert!(xdoc.to_markdown().contains("rule-1"));

    let oval = r#"<?xml version="1.0" encoding="UTF-8"?>
<oval_definitions xmlns="http://oval.mitre.org/XMLSchema/oval-definitions-5">
  <generator><product_name>oval-gen</product_name></generator>
  <definitions>
    <definition id="oval:demo:def:1" class="vulnerability">
      <metadata><title>Sample OVAL Check</title></metadata>
    </definition>
  </definitions>
</oval_definitions>"#;
    let odoc = inspect(oval.as_bytes()).expect("inspect OVAL");
    assert_eq!(odoc.kind, DocKind::SecurityAdvisoryXml);
    assert!(odoc.to_markdown().contains("oval:demo:def:1"));
}

#[cfg(feature = "jp-gov")]
#[test]
fn publishing_and_feed_formats_with_jma_atom_precedence() {
    let jats = r#"<?xml version="1.0" encoding="UTF-8"?>
<article xmlns:xlink="http://www.w3.org/1999/xlink">
  <front>
    <journal-meta><journal-title-group><journal-title>日本情報学会誌</journal-title></journal-title-group></journal-meta>
    <article-meta>
      <article-id pub-id-type="doi">10.1234/demo.2026</article-id>
      <title-group><article-title>日本語XML構造化処理の研究</article-title></title-group>
      <contrib-group><contrib><name><surname>佐藤</surname><given-names>花子</given-names></name></contrib></contrib-group>
      <pub-date><year>2026</year><month>12</month></pub-date>
    </article-meta>
  </front>
  <body><sec id="s1"><title>はじめに</title></sec></body>
  <back><ref-list><ref id="r1"><mixed-citation>参考文献1</mixed-citation></ref></ref-list></back>
</article>"#;
    let jdoc = inspect(jats.as_bytes()).expect("inspect JATS");
    assert_eq!(jdoc.kind, DocKind::AcademicPublicationXml);
    let jmd = jdoc.to_markdown();
    for expected in [
        "日本語XML構造化処理の研究",
        "10.1234/demo.2026",
        "佐藤 花子",
        "はじめに",
        "参考文献1",
    ] {
        assert!(jmd.contains(expected), "missing {expected:?}");
    }

    let opf = r#"<?xml version="1.0" encoding="UTF-8"?>
<package xmlns="http://www.idpf.org/2007/opf" version="3.0">
  <metadata xmlns:dc="http://purl.org/dc/elements/1.1/">
    <dc:title>サンプル電子書籍</dc:title>
    <dc:creator>著者A</dc:creator>
    <dc:language>ja</dc:language>
  </metadata>
  <manifest><item id="ch1" href="ch1.xhtml" media-type="application/xhtml+xml"/></manifest>
  <spine><itemref idref="ch1"/></spine>
</package>"#;
    let odoc = inspect(opf.as_bytes()).expect("inspect OPF");
    assert_eq!(odoc.kind, DocKind::AcademicPublicationXml);
    assert!(odoc.to_markdown().contains("ch1.xhtml"));

    let tei = r#"<?xml version="1.0" encoding="UTF-8"?>
<TEI xmlns="http://www.tei-c.org/ns/1.0">
  <teiHeader><fileDesc><titleStmt><title>古典テキスト校訂版</title></titleStmt></fileDesc></teiHeader>
  <text><body><div type="chapter"><head>第一段</head><p>本文サンプル。</p></div></body></text>
</TEI>"#;
    let tdoc = inspect(tei.as_bytes()).expect("inspect TEI");
    assert_eq!(tdoc.kind, DocKind::AcademicPublicationXml);
    assert!(tdoc.to_markdown().contains("第一段"));

    // Generic Atom 1.0 -> WebFeedXml
    let atom = r#"<?xml version="1.0" encoding="UTF-8"?>
<feed xmlns="http://www.w3.org/2005/Atom">
  <title>Tech Blog Feed</title>
  <updated>2026-12-23T00:00:00Z</updated>
  <entry>
    <title>Release Notes</title>
    <updated>2026-12-22T12:00:00Z</updated>
    <author><name>Editor</name></author>
    <link href="https://example.org/post"/>
  </entry>
</feed>"#;
    let adoc = inspect(atom.as_bytes()).expect("inspect Atom");
    assert_eq!(adoc.kind, DocKind::WebFeedXml);
    assert!(adoc.to_markdown().contains("Release Notes"));

    // JMA Atom MUST still route to JmaDisaster
    let jma_atom = r#"<?xml version="1.0" encoding="UTF-8"?>
<feed xmlns="http://www.w3.org/2005/Atom">
  <title>高頻度（地震火山）</title>
  <id>https://www.data.jma.go.jp/developer/xml/feed/eqvol.xml</id>
  <entry><title>震源・震度に関する情報</title></entry>
</feed>"#;
    let jma_doc = inspect(jma_atom.as_bytes()).expect("inspect JMA Atom");
    assert_eq!(jma_doc.kind, DocKind::JmaDisaster);

    // RSS 2.0 -> WebFeedXml
    let rss2 = r#"<?xml version="1.0" encoding="UTF-8"?>
<rss version="2.0"><channel><title>News RSS</title><item><title>Headline 1</title><link>https://example.org/1</link></item></channel></rss>"#;
    let r2doc = inspect(rss2.as_bytes()).expect("inspect RSS 2.0");
    assert_eq!(r2doc.kind, DocKind::WebFeedXml);
    assert!(r2doc.to_markdown().contains("Headline 1"));

    // RSS 1.0 RDF -> WebFeedXml (NOT SecurityAdvisoryXml)
    let rss1 = r#"<?xml version="1.0" encoding="UTF-8"?>
<rdf:RDF xmlns:rdf="http://www.w3.org/1999/02/22-rdf-syntax-ns#" xmlns="http://purl.org/rss/1.0/">
  <channel><title>RDF Site Summary</title></channel>
  <item><title>RDF Entry</title><link>https://example.org/rdf</link></item>
</rdf:RDF>"#;
    let r1doc = inspect(rss1.as_bytes()).expect("inspect RSS 1.0");
    assert_eq!(r1doc.kind, DocKind::WebFeedXml);
    assert!(r1doc.to_markdown().contains("RDF Entry"));
}

#[test]
fn enterprise_xml_formats_ifc_dcat_saml_xacml_ooxml_odf() {
    let ifc = r#"<?xml version="1.0" encoding="UTF-8"?>
<ifcXML xmlns="http://www.buildingsmart.org/ifcXML/4">
  <header><name>bridge_model.ifc</name><organization>MLIT</organization></header>
  <IfcProject GlobalId="P1" Name="Test Bridge"/>
  <IfcBridge GlobalId="B1" Name="Main Span"/>
</ifcXML>"#;
    let idoc = inspect(ifc.as_bytes()).expect("inspect IFCXML");
    assert_eq!(idoc.kind, DocKind::BimIfcXml);
    assert!(idoc.to_markdown().contains("Main Span"));

    let dcat = r#"<?xml version="1.0" encoding="UTF-8"?>
<rdf:RDF xmlns:rdf="http://www.w3.org/1999/02/22-rdf-syntax-ns#"
         xmlns:dcat="http://www.w3.org/ns/dcat#"
         xmlns:dct="http://purl.org/dc/terms/">
  <dcat:Catalog><dct:title>自治体オープンデータ</dct:title></dcat:Catalog>
  <dcat:Dataset><dct:title>避難所一覧</dct:title><dcat:keyword>防災</dcat:keyword></dcat:Dataset>
  <dcat:Distribution><dcat:mediaType>text/csv</dcat:mediaType><dcat:downloadURL rdf:resource="https://example.jp/shelters.csv"/></dcat:Distribution>
</rdf:RDF>"#;
    let ddoc = inspect(dcat.as_bytes()).expect("inspect DCAT");
    assert_eq!(ddoc.kind, DocKind::DataCatalogXml);
    assert!(ddoc.to_markdown().contains("避難所一覧"));
    assert!(ddoc.to_markdown().contains("shelters.csv"));

    let saml = r#"<?xml version="1.0" encoding="UTF-8"?>
<EntityDescriptor xmlns="urn:oasis:names:tc:SAML:2.0:metadata" entityID="https://idp.example.jp/metadata" validUntil="2028-01-01T00:00:00Z">
  <IDPSSODescriptor>
    <KeyDescriptor use="signing"/>
    <SingleSignOnService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect" Location="https://idp.example.jp/sso"/>
  </IDPSSODescriptor>
</EntityDescriptor>"#;
    let sdoc = inspect(saml.as_bytes()).expect("inspect SAML");
    assert_eq!(sdoc.kind, DocKind::AuthPolicyXml);
    assert!(sdoc.to_markdown().contains("https://idp.example.jp/sso"));

    let xacml = r#"<?xml version="1.0" encoding="UTF-8"?>
<Policy xmlns="urn:oasis:names:tc:xacml:3.0:core:schema:wd-17" PolicyId="pol-1" RuleCombiningAlgId="deny-overrides">
  <Rule RuleId="allow-read" Effect="Permit"><Description>Allow read access</Description></Rule>
</Policy>"#;
    let xdoc = inspect(xacml.as_bytes()).expect("inspect XACML");
    assert_eq!(xdoc.kind, DocKind::AuthPolicyXml);
    assert!(xdoc.to_markdown().contains("allow-read"));

    let ooxml_core = r#"<?xml version="1.0" encoding="UTF-8"?>
<coreProperties xmlns="http://schemas.openxmlformats.org/package/2006/metadata/core-properties"
                xmlns:dc="http://purl.org/dc/elements/1.1/">
  <dc:title>業務報告書</dc:title>
  <dc:creator>総務部</dc:creator>
</coreProperties>"#;
    let cdoc = inspect(ooxml_core.as_bytes()).expect("inspect OOXML coreProperties");
    assert_eq!(cdoc.kind, DocKind::OfficeXml);
    assert!(cdoc.to_markdown().contains("業務報告書"));

    let xlsx_wb = r#"<?xml version="1.0" encoding="UTF-8"?>
<workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"
          xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships">
  <sheets><sheet name="集計表" sheetId="1" r:id="rId1"/></sheets>
</workbook>"#;
    let wdoc = inspect(xlsx_wb.as_bytes()).expect("inspect SpreadsheetML workbook");
    assert_eq!(wdoc.kind, DocKind::OfficeXml);
    assert!(wdoc.to_markdown().contains("集計表"));

    let odf_content = r#"<?xml version="1.0" encoding="UTF-8"?>
<office:document-content xmlns:office="urn:oasis:names:tc:opendocument:xmlns:office:1.0"
                         xmlns:text="urn:oasis:names:tc:opendocument:xmlns:text:1.0">
  <office:body><office:text><text:h>第一章</text:h><text:p>ODF 本文サンプル</text:p></office:text></office:body>
</office:document-content>"#;
    let odfdoc = inspect(odf_content.as_bytes()).expect("inspect ODF content");
    assert_eq!(odfdoc.kind, DocKind::OfficeXml);
    assert!(odfdoc.to_markdown().contains("ODF 本文サンプル"));
}

#[test]
fn new_fence_tags_do_not_shadow_sorane_mark_builtins() {
    let reg = FormatRegistry::default_builtin();
    for bare in ["cyclonedx", "dcat", "gpx", "egov-law"] {
        assert!(
            !reg.supports_fence_language(bare),
            "must not shadow sorane-mark built-in fence {bare:?}"
        );
    }
    for suffixed in [
        "cyclonedx-xml",
        "spdx-xml",
        "jvn-xml",
        "scap-xml",
        "oval-xml",
        "xccdf-xml",
        "jats-xml",
        "epub-opf",
        "tei-xml",
        "ifc-xml",
        "dcat-xml",
        "saml-xml",
        "xacml-xml",
        "ooxml-xml",
        "odf-xml",
        "rss-xml",
        "atom-xml",
    ] {
        assert!(
            reg.supports_fence_language(suffixed),
            "expected registry to claim {suffixed:?}"
        );
    }
}

// ---------------------------------------------------------------------------
// Wave C: infer_xml_view starter generator round-trip
// ---------------------------------------------------------------------------

#[test]
fn infer_xml_view_round_trips_plain_and_namespaced_xml() {
    let plain_xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<SubsidyNotice>
  <IssueDate>20261223</IssueDate>
  <TotalAmount>125000</TotalAmount>
  <NoticeNo>123456</NoticeNo>
  <Items>
    <Item><Name>助成金A</Name><Amount>75000</Amount></Item>
    <Item><Name>助成金B</Name><Amount>50000</Amount></Item>
  </Items>
</SubsidyNotice>"#;

    let def = infer_xml_view(plain_xml.as_bytes(), "subsidy-demo", Some("助成金通知"))
        .expect("infer plain XML view");
    let json = serde_json::to_vec(&def).expect("serialize inferred view");
    let reg = FormatRegistry::builtin()
        .with_view_json(&json)
        .expect("register inferred view");
    let doc = reg
        .inspect(plain_xml.as_bytes())
        .expect("inspect with inferred view");
    assert_eq!(doc.kind, DocKind::CustomXmlView);
    assert_eq!(doc.format_id.as_deref(), Some("subsidy-demo"));
    let md = doc.to_markdown();
    assert!(md.contains("2026-12-23"), "expected compact date in:\n{md}");
    assert!(md.contains("125,000円"), "expected JPY amount in:\n{md}");
    assert!(
        md.contains("123456"),
        "NoticeNo should stay unformatted:\n{md}"
    );
    assert!(
        md.contains("助成金A") && md.contains("75,000円"),
        "table missing:\n{md}"
    );

    // Mixed namespace XML: namespaced root with unnamespaced child elements.
    let mixed_ns = r#"<?xml version="1.0" encoding="UTF-8"?>
<m:CustomOrder xmlns:m="urn:example:order:v1">
  <OrderDate>20261101</OrderDate>
  <Price>4800</Price>
</m:CustomOrder>"#;
    let mdef = infer_xml_view(mixed_ns.as_bytes(), "mixed-order", None)
        .expect("infer mixed namespace XML");
    let mjson = serde_json::to_vec(&mdef).expect("serialize mixed view");
    let mreg = FormatRegistry::builtin()
        .with_view_json(&mjson)
        .expect("register mixed view");
    let mdoc = mreg
        .inspect(mixed_ns.as_bytes())
        .expect("inspect mixed namespace XML");
    assert_eq!(mdoc.kind, DocKind::CustomXmlView);
    assert!(mdoc.to_markdown().contains("2026-11-01"));
    assert!(mdoc.to_markdown().contains("4,800円"));

    // Uniform default namespace XML.
    let uniform_ns = r#"<?xml version="1.0" encoding="UTF-8"?>
<Grant xmlns="urn:example:grant:v2">
  <Issued>20261015</Issued>
  <Amount>98000</Amount>
</Grant>"#;
    let udef = infer_xml_view(uniform_ns.as_bytes(), "uniform-grant", Some("給付通知"))
        .expect("infer uniform ns XML");
    let ujson = serde_json::to_vec(&udef).expect("serialize uniform view");
    let ureg = FormatRegistry::builtin()
        .with_view_json(&ujson)
        .expect("register uniform view");
    let udoc = ureg
        .inspect(uniform_ns.as_bytes())
        .expect("inspect uniform ns XML");
    assert_eq!(udoc.kind, DocKind::CustomXmlView);
    assert!(udoc.to_markdown().contains("2026-10-15"));
    assert!(udoc.to_markdown().contains("98,000円"));
}
