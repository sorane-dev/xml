// SPDX-License-Identifier: MIT OR Apache-2.0

use sorane_xml::{DocKind, FormatRegistry, detect_kind, inspect};

#[cfg(feature = "jp-gov")]
#[test]
fn tax_payment_certificate_xml_inspects_metadata_and_items() {
    let xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<NOZEI_SHOMEISHO xmlns="http://xml.e-tax.nta.go.jp/XSD/nozei" id="NSH010">
  <証明書番号>2026-00123456</証明書番号>
  <証明の種類>1</証明の種類>
  <税務署名>麹町税務署</税務署名>
  <交付年月日>2026-12-20</交付年月日>
  <納税者氏名>株式会社ソラネ</納税者氏名>
  <法人番号>1234567890123</法人番号>
  <納税地>東京都千代田区霞が関1-1-1</納税地>
  <税目明細>
    <税目>法人税</税目>
    <年度>令和7年度</年度>
    <納付すべき税額>1250000</納付すべき税額>
    <納付済額>1250000</納付済額>
    <未納税額>0</未納税額>
  </税目明細>
</NOZEI_SHOMEISHO>"#
        .as_bytes();

    assert_eq!(detect_kind(xml), Some(DocKind::TaxCertificateOrPoa));
    let doc = inspect(xml).expect("inspect tax cert");
    assert_eq!(doc.kind, DocKind::TaxCertificateOrPoa);
    assert_eq!(doc.format_id.as_deref(), Some("tax-cert-poa"));
    assert!(doc.title.contains("電子納税証明書"));
    assert!(doc.title.contains("その1"));
    assert!(
        doc.metadata
            .iter()
            .any(|m| m.label == "発行税務署" && m.value == "麹町税務署")
    );
    assert!(
        doc.metadata
            .iter()
            .any(|m| m.label == "法人番号" && m.value == "1234567890123")
    );
    assert_eq!(doc.sections.len(), 1);
    assert_eq!(doc.sections[0].rows[0][0], "法人税");
    assert_eq!(doc.sections[0].rows[0][2], "1,250,000円");
}

#[cfg(feature = "jp-gov")]
#[test]
fn electronic_poa_xml_inspects_principal_agent_and_scope() {
    let xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<電子委任状 xmlns="http://xml.e-tax.nta.go.jp/XSD/inin">
  <委任状名称>国税関係手続に係る電子委任状</委任状名称>
  <委任状番号>POA-2026-9981</委任状番号>
  <委任者名称>株式会社テスト商事</委任者名称>
  <委任者法人番号>9876543210987</委任者法人番号>
  <委任者代表者>代表取締役 山田太郎</委任者代表者>
  <受任者氏名>鈴木花子</受任者氏名>
  <受任者資格>税理士</受任者資格>
  <作成年月日>2026-12-01</作成年月日>
  <有効期間開始日>2026-12-01</有効期間開始日>
  <有効期間終了日>2027-03-31</有効期間終了日>
  <委任手続>
    <手続コード>RNS010</手続コード>
    <手続名称>電子納税証明書の交付請求及び受領</手続名称>
    <制限事項>その3の3に限る</制限事項>
  </委任手続>
</電子委任状>"#
        .as_bytes();

    assert_eq!(detect_kind(xml), Some(DocKind::TaxCertificateOrPoa));
    let doc = inspect(xml).expect("inspect poa");
    assert_eq!(doc.kind, DocKind::TaxCertificateOrPoa);
    assert_eq!(doc.title, "国税関係手続に係る電子委任状");
    assert!(
        doc.metadata
            .iter()
            .any(|m| m.label == "委任者" && m.value == "株式会社テスト商事")
    );
    assert!(
        doc.metadata
            .iter()
            .any(|m| m.label == "受任者・代理人" && m.value == "鈴木花子")
    );
    assert!(
        doc.metadata
            .iter()
            .any(|m| m.label == "有効期間" && m.value.contains("2027-03-31"))
    );
    assert_eq!(doc.sections.len(), 1);
    assert_eq!(doc.sections[0].rows[0][0], "RNS010");
}

#[cfg(feature = "jp-gov")]
#[test]
fn political_funds_report_xml_inspects_summary_and_ledgers() {
    let xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<SYUSHI_HOUKOKUSYO xmlns="https://kyoudou.soumu.go.jp/schema/seijishikin">
  <報告年分>令和8年分</報告年分>
  <政治団体の名称>未来政策研究会</政治団体の名称>
  <政治団体の区分>国会議員関係政治団体（1号）</政治団体の区分>
  <代表者の氏名>佐藤一郎</代表者の氏名>
  <会計責任者の氏名>高橋二郎</会計責任者の氏名>
  <提出年月日>2027-03-15</提出年月日>
  <収入総額>15000000</収入総額>
  <前年からの繰越額>3000000</前年からの繰越額>
  <本年の収入額>12000000</本年の収入額>
  <支出総額>11000000</支出総額>
  <翌年への繰越額>4000000</翌年への繰越額>
  <寄附明細>
    <項目>個人からの寄附</項目>
    <寄附者氏名>田中三郎</寄附者氏名>
    <金額>100000</金額>
    <年月日>2026-06-10</年月日>
    <住所>東京都港区</住所>
  </寄附明細>
  <支出明細>
    <費目>組織活動費</費目>
    <支出先>霞が関印刷株式会社</支出先>
    <金額>250000</金額>
    <年月日>2026-07-01</年月日>
    <目的>広報資料印刷費</目的>
  </支出明細>
</SYUSHI_HOUKOKUSYO>"#
        .as_bytes();

    assert_eq!(detect_kind(xml), Some(DocKind::PoliticalFundsReport));
    let doc = inspect(xml).expect("inspect political funds");
    assert_eq!(doc.kind, DocKind::PoliticalFundsReport);
    assert!(doc.title.contains("政治資金収支報告書"));
    assert!(doc.title.contains("未来政策研究会"));
    assert_eq!(doc.sections.len(), 3);
    assert_eq!(doc.sections[0].title, "収支の総括");
    assert_eq!(doc.sections[0].rows[0][1], "15,000,000円");
    assert_eq!(doc.sections[1].rows[0][1], "田中三郎");
    assert_eq!(doc.sections[2].rows[0][1], "霞が関印刷株式会社");
}

#[cfg(feature = "jp-gov")]
#[test]
fn electronic_vehicle_inspection_xml_inspects_vehicle_and_specs() {
    let xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<CarInfo xmlns="https://www.denshishakensho-portal.mlit.go.jp/schema">
  <EntryNoCarNo>品川 300 あ 1234</EntryNoCarNo>
  <CarId>ABC123-0045678</CarId>
  <CarName>トヨタ</CarName>
  <Model>6AA-ZVW60</Model>
  <ValidPeriodExpirDateE>令和10年05月31日</ValidPeriodExpirDateE>
  <OwnernameLowLevelChar>株式会社モビリティ</OwnernameLowLevelChar>
  <Length>460</Length>
  <Width>178</Width>
  <Height>143</Height>
  <CarWgt>1420</CarWgt>
  <TakeCap>5</TakeCap>
</CarInfo>"#
        .as_bytes();

    assert_eq!(detect_kind(xml), Some(DocKind::VehicleInspectionCert));
    let doc = inspect(xml).expect("inspect vehicle cert");
    assert_eq!(doc.kind, DocKind::VehicleInspectionCert);
    assert!(doc.title.contains("品川 300 あ 1234"));
    assert!(
        doc.metadata
            .iter()
            .any(|m| m.label == "車台番号" && m.value == "ABC123-0045678")
    );
    assert_eq!(doc.sections.len(), 1);
    assert_eq!(doc.sections[0].title, "車両諸元");
    assert!(
        doc.sections[0]
            .rows
            .iter()
            .any(|r| r[0] == "車両重量" && r[1] == "1420 kg")
    );
}

#[test]
fn estat_and_sdmx_xml_inspect_statistical_tables() {
    let estat = r#"<?xml version="1.0" encoding="UTF-8"?>
<GET_STATS_DATA>
  <STATISTICAL_DATA>
    <TABLE_INF>
      <STAT_NAME>国勢調査</STAT_NAME>
      <GOV_ORG>総務省統計局</GOV_ORG>
      <UPDATED_DATE>2026-10-01</UPDATED_DATE>
    </TABLE_INF>
    <CLASS_INF>
      <CLASS_OBJ id="time"><CLASS code="2025000000" name="2025年"/></CLASS_OBJ>
      <CLASS_OBJ id="area"><CLASS code="13000" name="東京都"/></CLASS_OBJ>
    </CLASS_INF>
    <DATA_INF>
      <VALUE time="2025000000" area="13000" unit="人">14094034</VALUE>
    </DATA_INF>
  </STATISTICAL_DATA>
</GET_STATS_DATA>"#
        .as_bytes();

    assert_eq!(detect_kind(estat), Some(DocKind::EstatSdmx));
    let doc = inspect(estat).expect("inspect estat");
    assert_eq!(doc.kind, DocKind::EstatSdmx);
    assert_eq!(doc.title, "国勢調査");
    assert_eq!(
        doc.sections[0].rows[0],
        vec!["2025年", "東京都", "", "14094034", "人"]
    );

    let sdmx = r#"<?xml version="1.0" encoding="UTF-8"?>
<StructureSpecificData xmlns="http://www.sdmx.org/resources/sdmxml/schemas/v2_1/message">
  <Header>
    <ID>JP_CPI_2026</ID>
    <Prepared>2026-12-01T00:00:00Z</Prepared>
    <Sender id="STAT_JP"><Name>Statistics Bureau of Japan</Name></Sender>
  </Header>
  <DataSet>
    <Series FREQ="M" REF_AREA="JP">
      <Obs TIME_PERIOD="2026-11" OBS_VALUE="109.4" OBS_STATUS="A"/>
    </Series>
  </DataSet>
</StructureSpecificData>"#
        .as_bytes();

    assert_eq!(detect_kind(sdmx), Some(DocKind::EstatSdmx));
    let sdoc = inspect(sdmx).expect("inspect sdmx");
    assert_eq!(sdoc.kind, DocKind::EstatSdmx);
    assert_eq!(sdoc.sections[0].rows[0][1], "2026-11");
    assert_eq!(sdoc.sections[0].rows[0][2], "109.4");
}

#[cfg(feature = "jp-gov")]
#[test]
fn social_insurance_notice_xml_inspects_insured_persons_without_breaking_generic_egov() {
    let xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<標準報酬決定通知書 xmlns="https://www.nenkin.go.jp/xml/shaho">
  <通知書名称>健康保険・厚生年金保険被保険者標準報酬決定通知書</通知書名称>
  <発行機関>日本年金機構 千代田年金事務所</発行機関>
  <事業所整理記号>01-アBC</事業所整理記号>
  <事業所名称>株式会社ソラネ</事業所名称>
  <通知年月日>2026-07-15</通知年月日>
  <被保険者明細>
    <被保険者整理番号>0042</被保険者整理番号>
    <被保険者氏名>山田花子</被保険者氏名>
    <生年月日>1990-04-12</生年月日>
    <改定年月>2026-09</改定年月>
    <標準報酬月額>380000</標準報酬月額>
    <備考>定時決定</備考>
  </被保険者明細>
</標準報酬決定通知書>"#
        .as_bytes();

    assert_eq!(detect_kind(xml), Some(DocKind::SocialInsuranceNotice));
    let doc = inspect(xml).expect("inspect social insurance");
    assert_eq!(doc.kind, DocKind::SocialInsuranceNotice);
    assert_eq!(doc.sections.len(), 1);
    assert_eq!(doc.sections[0].rows[0][1], "山田花子");
    assert_eq!(doc.sections[0].rows[0][4], "380,000円");
}

#[test]
fn fhir_jp_clins_bundle_extracts_profile_conditions_and_allergies() {
    let xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<Bundle xmlns="http://hl7.org/fhir">
  <meta>
    <profile value="http://jpfhir.jp/fhir/clins/StructureDefinition/JP_Bundle_eReferral"/>
  </meta>
  <type value="document"/>
  <entry>
    <resource>
      <Composition>
        <title value="診療情報提供書"/>
        <date value="2026-12-10"/>
      </Composition>
    </resource>
  </entry>
  <entry>
    <resource>
      <Condition>
        <clinicalStatus><coding><display value="active"/></coding></clinicalStatus>
        <code><coding><code value="I10"/><display value="本態性高血圧症"/></coding></code>
        <onsetDateTime value="2024-05-01"/>
      </Condition>
    </resource>
  </entry>
  <entry>
    <resource>
      <AllergyIntolerance>
        <clinicalStatus><coding><display value="active"/></coding></clinicalStatus>
        <category value="medication"/>
        <criticality value="high"/>
        <code><coding><code value="J01CA04"/><display value="アモキシシリン"/></coding></code>
      </AllergyIntolerance>
    </resource>
  </entry>
</Bundle>"#
        .as_bytes();

    let doc = inspect(xml).expect("inspect jp-clins fhir");
    assert_eq!(doc.kind, DocKind::FhirDocument);
    assert!(
        doc.metadata
            .iter()
            .any(|m| m.label == "JP-CLINS プロファイル" && m.value.contains("診療情報提供書"))
    );
    assert!(
        doc.sections
            .iter()
            .any(|s| s.title.contains("傷病名") && s.rows[0][0].contains("本態性高血圧症"))
    );
    assert!(
        doc.sections
            .iter()
            .any(|s| s.title.contains("アレルギー") && s.rows[0][0].contains("アモキシシリン"))
    );
    assert!(FormatRegistry::default_builtin().supports_fence_language("jp-clins"));
}
