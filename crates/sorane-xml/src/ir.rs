// SPDX-License-Identifier: MIT OR Apache-2.0

//! Serializable intermediate representation for inspected Japanese official XML documents.

use serde::{Deserialize, Serialize};

/// Recognized official document category.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum DocKind {
    /// e-Gov / Japan Pension Service official notice or application XML.
    EgovOfficial,
    /// e-Gov official document ZIP package (XML + XSL + optional nested ZIPs).
    EgovPackage,
    /// NTA e-Tax (`.xtx` / XML) tax filing document.
    Etax,
    /// NTA standard electronic tax deduction certificate XML (`TEG800`–`TEG912`, `HSZ941`).
    TaxDeductionCert,
    /// Local tax eLTAX XML filing document.
    Eltax,
    /// MOJ online registration and deposit XML (登記完了証・登記識別情報・不動産/商業登記・供託).
    MojTouki,
    /// MynaPortal HL7 CDA 特定健診 result XML.
    MynaHealthCheck,
    /// MynaPortal 医療費通知 XML.
    MynaMedicalExpense,
    /// JP PINT / UBL 2.1 Invoice or CreditNote XML.
    JpPintInvoice,
    /// Japan Meteorological Agency (JMA) disaster prevention XML.
    JmaDisaster,
    /// L-Alert / Public Information Commons EDXL XML.
    LAlertCommons,
    /// Japan Patent Office (JPO) / WIPO ST.96 or ST.36 XML.
    JpoPatent,
    /// MLIT/MAFF/municipal CALS/EC electronic delivery XML.
    CalsEc,
    /// e-Gov standard Japanese law XML (`<Law>` / `<LawFullText>`).
    EgovLaw,
    /// HL7 FHIR R4 / JP Core clinical XML document (`Bundle`, `Composition`, `MedicationRequest`, etc.).
    FhirDocument,
    /// ISO 20022 / Zengin EDI (ZEDI) financial XML (`pain.001`, `pain.002`, `camt.052`–`054`).
    Iso20022,
    /// MOJ cadastral map XML (登記所備付地図 XML).
    MojCadastralMap,
    /// FSA EDINET / XBRL financial disclosure XML.
    EdinetXbrl,
    /// PMDA electronic package insert XML (医療用医薬品・医療機器 電子添文).
    #[serde(rename = "pmda-packins", alias = "pmda-package-insert")]
    PmdaPackageInsert,
    /// MLIT i-Construction J-LandXML / LandXML 1.2 3D design data.
    #[serde(rename = "landxml", alias = "land-xml")]
    LandXml,
    /// GSI Fundamental Geospatial Data (基盤地図情報) / MLIT KSJ (国土数値情報) GML.
    GsiGml,
    /// MLIT PLATEAU / CityGML 2.0 or 3.0 3D city model XML.
    #[serde(rename = "plateau-citygml", alias = "plateau-city-gml")]
    PlateauCityGml,
    /// MLIT borehole columnar log XML (国交省 ボーリング柱状図 XML / KuniJiban).
    BoringLog,
    /// KML 2.2 / GPX 1.1 geospatial XML document.
    #[serde(rename = "kml-gpx", alias = "geo-xml")]
    GeoXml,
    /// Security SBOM, vulnerability advisory, or compliance XML (CycloneDX, SPDX, JVN iPedia, OVAL, XCCDF, SCAP).
    SecurityAdvisoryXml,
    /// Academic publication, e-book, or TEI XML (JATS/BITS, EPUB OPF/NCX, TEI P5).
    AcademicPublicationXml,
    /// Generic web syndication feed XML (RSS 2.0, Atom 1.0, RSS 1.0 RDF).
    WebFeedXml,
    /// BIM/CIM buildingSMART IFCXML model.
    BimIfcXml,
    /// DCAT / open data catalog RDF/XML.
    DataCatalogXml,
    /// SAML 2.0 metadata or XACML access-control policy XML.
    AuthPolicyXml,
    /// OOXML (WordprocessingML / SpreadsheetML / PresentationML / coreProperties) or ODF XML.
    OfficeXml,
    /// NTA electronic tax payment certificate (電子納税証明書) or electronic POA (電子委任状) XML.
    #[serde(rename = "tax-cert-poa", alias = "tax-certificate-or-poa")]
    TaxCertificateOrPoa,
    /// MIC Political Funds Balance Report or Audit Report XML (政治資金収支報告書・監査報告書).
    #[serde(rename = "political-funds", alias = "political-funds-report")]
    PoliticalFundsReport,
    /// MLIT Electronic Vehicle Inspection Certificate Intake XML (電子車検証記録事項 XML).
    #[serde(rename = "vehicle-inspection", alias = "vehicle-inspection-cert")]
    VehicleInspectionCert,
    /// MIC Statistics Bureau e-Stat API XML or SDMX-ML 2.1/3.0 dataset.
    EstatSdmx,
    /// Japanese Social Insurance / Employment Insurance notice XML (年金機構・ハローワーク主要通知書).
    #[serde(rename = "jp-social-insurance", alias = "social-insurance-notice")]
    SocialInsuranceNotice,
    /// METI/MOE EEGS electronic reporting XML (省エネ法・温対法・フロン法).
    EegsEnvReport,
    /// ICH E2B(R3) / PMDA Individual Case Safety Report (ICSR) XML.
    PmdaIcsr,
    /// OECD international tax exchange XML (CRS_OECD / CBC_OECD / GIR_OECD / DPI_OECD).
    OecdTaxExchange,
    /// National Diet Library DC-NDL (RDF/XML) metadata.
    NdlDcndl,
    /// EU Public Procurement eForms XML (UBL 2.3 ContractNotice / ContractAwardNotice / PriorInformationNotice).
    EuEforms,
    /// UN/CEFACT Cross Industry Invoice (CII) XML.
    UncefactCii,
    /// OASIS Akoma Ntoso (LegalDocML) XML.
    AkomaNtoso,
    /// National Tax Agency public Web-API XML (法人番号システム / 適格請求書発行事業者公表システム).
    NtaPublicApi,
    /// Japanese domestic public procurement & electronic bidding XML (調達ポータル GEPS / JACIC 電子入札).
    JpProcurement,
    /// MynaPortal self-service personal record XML (予防接種・母子保健・薬剤・税/所得・年金・児童手当).
    MynaPersonalRecord,
    /// MLIT / ICBA electronic building confirmation application XML (建築確認申請書・完了検査申請書等).
    BuildingConfirmation,
    /// Diet Minutes API, JPCOAR 2.0 / OAI-PMH, and National Archives EAD / EAC-CPF XML.
    JpArchiveDiet,
    /// PMDA / ICH eCTD v3.2.2 or v4.0 backbone XML.
    PmdaEctd,
    /// NACCS / WCO Data Model customs declaration or UN/CEFACT ePhyto SPS Certificate XML.
    JpTradeCustoms,
    /// PRTR (化管法), JWNET electronic waste manifest, or NRA radiation monitoring XML.
    JpEnvMonitoring,
    /// MLIT bridge/tunnel inspection & DRM-GML, WaterML 2.0 / river survey, or AIXM 5.1 / IWXXM aviation XML.
    JpInfraAviation,
    /// e-Rad / KAKENHI research grants, Care LIFE / intractable disease clinical records, or election results XML.
    JpResearchWelfareElection,
    /// PMDA / CDISC Define-XML (v2.0 / v2.1) or CDISC ODM clinical trial submission XML.
    CdiscDefineXml,
    /// ETSI TS 119 612 Trust Service Status List (TSL / LOTL) or ETSI ASiC-E/S XML manifest.
    EtsiTrustList,
    /// OCCTO (電力広域的運営推進機関) wide-area power grid plan submission XML.
    OcctoPowerPlan,
    /// Digital archive, preservation, cultural heritage, and library search XML (METS / PREMIS / LIDO / SRU / MODS / MARCXML).
    DigitalArchiveXml,
    /// ISO 19115/19139 (JMP 2.0) geospatial metadata, OGC Capabilities / SensorML, IHO S-100 / IMO FAL, or JP survey XML.
    GeoMetadataOgc,
    /// Public transit & ITS XML (DATEX II / NeTEx / SIRI).
    TransitItsXml,
    /// Public education & CBT assessment XML (1EdTech IMS QTI / SCORM imsmanifest.xml).
    EducationXml,
    /// MIC (総務省) Radio Use Web-API and electronic radio station license XML.
    MicRadioLicense,
    /// buildingSMART Japan ST-Bridge structural BIM XML (`.stb`).
    StBridgeXml,
    /// IHE XDS.b / OASIS ebXML RegRep 3.0 clinical document sharing metadata XML.
    IheXdsMetadata,
    /// QuakeML 1.2 earthquake catalog or FDSN StationXML seismological station metadata.
    QuakeStationXml,
    /// Critical infrastructure XML (IEC 61850 SCL, IEC 61970 CGMES/CIM, railML, ASAM OpenDRIVE).
    CriticalInfraXml,
    /// GLEIF LEI-CDF / RR-CDF Legal Entity Identifier XML (ISO 17442).
    GleifLeiXml,
    /// Arbitrary XML mapped through a declarative JSON view definition.
    CustomXmlView,
    /// PDF document (metadata, XMP, extracted text, and embedded XML inspection).
    PdfDocument,
    /// Fallback summary for arbitrary well-formed XML.
    GenericXml,
}

impl DocKind {
    /// Human-readable Japanese label for display badges and headings.
    pub const fn label(self) -> &'static str {
        match self {
            Self::EgovOfficial => "e-Gov 電子公文書 / 申請書",
            Self::EgovPackage => "e-Gov 電子公文書パッケージ (ZIP)",
            Self::Etax => "e-Tax 国税電子申告 XML",
            Self::TaxDeductionCert => "電子的控除証明書 XML (国税庁標準)",
            Self::Eltax => "eLTAX 地方税電子申告 XML",
            Self::MojTouki => "法務省 登記・供託オンライン申請 XML",
            Self::MynaHealthCheck => "特定健康診査結果 (HL7 CDA)",
            Self::MynaMedicalExpense => "医療費通知 XML",
            Self::JpPintInvoice => "JP PINT / UBL インボイス",
            Self::JmaDisaster => "気象庁防災情報 XML",
            Self::LAlertCommons => "Lアラート / 公共情報コモンズ / EDXL-HAVE・SitRep",
            Self::JpoPatent => "特許庁 / WIPO XML 公報・出願",
            Self::CalsEc => "CALS/EC 電子納品 XML",
            Self::EgovLaw => "e-Gov 法令標準 XML",
            Self::FhirDocument => "HL7 FHIR / JP Core 医療文書 XML",
            Self::Iso20022 => "ISO 20022 / 全銀 XML",
            Self::MojCadastralMap => "法務省 登記所備付地図 XML",
            Self::EdinetXbrl => "EDINET / XBRL 財務報告 XML",
            Self::PmdaPackageInsert => "PMDA 電子添文 XML",
            Self::LandXml => "J-LandXML / LandXML 3次元設計データ",
            Self::GsiGml => "国土地理院 基盤地図情報 / 国土数値情報 GML",
            Self::PlateauCityGml => "PLATEAU / CityGML 3D都市モデル",
            Self::BoringLog => "国交省 ボーリング柱状図 XML (KuniJiban)",
            Self::GeoXml => "KML / GPX 地理空間 XML",
            Self::SecurityAdvisoryXml => "セキュリティ・SBOM・脆弱性情報 XML",
            Self::AcademicPublicationXml => "学術論文・出版・書籍 XML (JATS / EPUB / TEI)",
            Self::WebFeedXml => "RSS / Atom 配信フィード XML",
            Self::BimIfcXml => "BIM/CIM IFCXML・BCF 建築・土木モデル",
            Self::DataCatalogXml => "DCAT / オープンデータカタログ RDF/XML",
            Self::AuthPolicyXml => "SAML / XACML 認証・認可ポリシー XML",
            Self::OfficeXml => "OOXML / ODF オフィス文書 XML",
            Self::TaxCertificateOrPoa => "電子納税証明書 / 電子委任状 XML",
            Self::PoliticalFundsReport => "政治資金収支報告書・監査報告書 XML (総務省)",
            Self::VehicleInspectionCert => "電子車検証記録事項 XML (国土交通省)",
            Self::EstatSdmx => "政府統計 e-Stat / SDMX-ML / DDI 統計メタデータ XML",
            Self::SocialInsuranceNotice => "社会保険・雇用保険・労働基準公文書 XML",
            Self::EegsEnvReport => "EEGS 環境・エネルギー電子報告 XML (省エネ法・温対法・フロン法)",
            Self::PmdaIcsr => "PMDA / ICH E2B(R3) 個別症例安全性報告 XML",
            Self::OecdTaxExchange => {
                "OECD 国際税務情報交換・監査 XML (CRS / CbCR / CARF / FATCA / SAF-T)"
            }
            Self::NdlDcndl => "国立国会図書館 DC-NDL (RDF/XML) メタデータ",
            Self::EuEforms => "EU eForms 公共調達公告 XML (UBL 2.3)",
            Self::UncefactCii => "UN/CEFACT CII 電子インボイス XML",
            Self::AkomaNtoso => "OASIS Akoma Ntoso (LegalDocML) / LegalRuleML 法令 XML",
            Self::NtaPublicApi => "国税庁 公表 API XML (法人番号 / 適格請求書発行事業者)",
            Self::JpProcurement => "国内公共調達・電子入札 XML (GEPS / JACIC)",
            Self::MynaPersonalRecord => "マイナポータル 自己情報取得 XML",
            Self::BuildingConfirmation => "建築確認・完了検査電子申請 XML (ICBA / 国土交通省)",
            Self::JpArchiveDiet => "国会会議録・公文書目録・リポジトリ XML (NDL / JPCOAR / EAD)",
            Self::PmdaEctd => "PMDA / ICH eCTD 承認申請バックボーン XML",
            Self::JpTradeCustoms => {
                "貿易・税関・検疫・トレーサビリティ XML (NACCS / WCO / ePhyto / EPCIS / CITES)"
            }
            Self::JpEnvMonitoring => {
                "環境・産廃・放射線モニタリング XML (PRTR / JWNET / 原子力規制委)"
            }
            Self::JpInfraAviation => {
                "インフラ点検・河川水文・航空情報 XML (点検調書 / WaterML / AIXM・IWXXM・FIXM)"
            }
            Self::JpResearchWelfareElection => {
                "研究助成・介護/難病・選挙速報 XML (e-Rad / LIFE・難病 / 開票速報)"
            }
            Self::CdiscDefineXml => "PMDA / CDISC Define-XML・ODM 臨床試験データ定義書",
            Self::EtsiTrustList => "ETSI TS 119 612 トラストリスト (TSL/LOTL) / ASiC XML",
            Self::OcctoPowerPlan => "電力広域的運営推進機関 (OCCTO) 計画提出 XML",
            Self::DigitalArchiveXml => {
                "デジタルアーカイブ長期保存・文化財・図書館 XML (METS / PREMIS / LIDO / SRU / MODS / MARCXML)"
            }
            Self::GeoMetadataOgc => {
                "地理空間メタデータ・OGC・海事・公共測量 XML (ISO 19139・JMP / OGC / S-100 / 地籍調査)"
            }
            Self::TransitItsXml => "公共交通・ITS XML (DATEX II / NeTEx / SIRI)",
            Self::EducationXml => "教育・CBT 評価 XML (IMS QTI / SCORM)",
            Self::MicRadioLicense => "総務省 電波利用 Web-API・無線局免許情報 XML",
            Self::StBridgeXml => "ST-Bridge 建築構造 BIM モデル XML (buildingSMART Japan)",
            Self::IheXdsMetadata => "IHE XDS.b 地域医療連携メタデータ XML (ebXML RegRep)",
            Self::QuakeStationXml => {
                "地震カタログ・観測点メタデータ XML (QuakeML / FDSN StationXML)"
            }
            Self::CriticalInfraXml => {
                "重要インフラ・鉄道・自動運転 XML (IEC 61850 SCL / CGMES・CIM / railML / OpenDRIVE)"
            }
            Self::GleifLeiXml => "GLEIF LEI-CDF / RR-CDF 国際取引主体識別子 XML",
            Self::CustomXmlView => "カスタム XML ビュー",
            Self::PdfDocument => "PDF 文書",
            Self::GenericXml => "XML 文書",
        }
    }

    /// Short ASCII identifier suitable for CSS classes and machine metadata.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::EgovOfficial => "egov-official",
            Self::EgovPackage => "egov-package",
            Self::Etax => "etax",
            Self::TaxDeductionCert => "tax-deduction-cert",
            Self::Eltax => "eltax",
            Self::MojTouki => "moj-touki",
            Self::MynaHealthCheck => "myna-health-check",
            Self::MynaMedicalExpense => "myna-medical-expense",
            Self::JpPintInvoice => "jp-pint-invoice",
            Self::JmaDisaster => "jma-disaster",
            Self::LAlertCommons => "l-alert-commons",
            Self::JpoPatent => "jpo-patent",
            Self::CalsEc => "cals-ec",
            Self::EgovLaw => "egov-law",
            Self::FhirDocument => "fhir-document",
            Self::Iso20022 => "iso20022",
            Self::MojCadastralMap => "moj-cadastral-map",
            Self::EdinetXbrl => "edinet-xbrl",
            Self::PmdaPackageInsert => "pmda-packins",
            Self::LandXml => "landxml",
            Self::GsiGml => "gsi-gml",
            Self::PlateauCityGml => "plateau-citygml",
            Self::BoringLog => "boring-log",
            Self::GeoXml => "kml-gpx",
            Self::SecurityAdvisoryXml => "security-advisory-xml",
            Self::AcademicPublicationXml => "academic-publication-xml",
            Self::WebFeedXml => "web-feed-xml",
            Self::BimIfcXml => "bim-ifc-xml",
            Self::DataCatalogXml => "data-catalog-xml",
            Self::AuthPolicyXml => "auth-policy-xml",
            Self::OfficeXml => "office-xml",
            Self::TaxCertificateOrPoa => "tax-cert-poa",
            Self::PoliticalFundsReport => "political-funds",
            Self::VehicleInspectionCert => "vehicle-inspection",
            Self::EstatSdmx => "estat-sdmx",
            Self::SocialInsuranceNotice => "jp-social-insurance",
            Self::EegsEnvReport => "eegs-env-report",
            Self::PmdaIcsr => "pmda-icsr",
            Self::OecdTaxExchange => "oecd-tax-exchange",
            Self::NdlDcndl => "ndl-dcndl",
            Self::EuEforms => "eu-eforms",
            Self::UncefactCii => "uncefact-cii",
            Self::AkomaNtoso => "akoma-ntoso",
            Self::NtaPublicApi => "nta-public-api",
            Self::JpProcurement => "jp-procurement",
            Self::MynaPersonalRecord => "myna-personal-record",
            Self::BuildingConfirmation => "building-confirmation",
            Self::JpArchiveDiet => "jp-archive-diet",
            Self::PmdaEctd => "pmda-ectd",
            Self::JpTradeCustoms => "jp-trade-customs",
            Self::JpEnvMonitoring => "jp-env-monitoring",
            Self::JpInfraAviation => "jp-infra-aviation",
            Self::JpResearchWelfareElection => "jp-research-welfare-election",
            Self::CdiscDefineXml => "cdisc-define-xml",
            Self::EtsiTrustList => "etsi-trust-list",
            Self::OcctoPowerPlan => "occto-power-plan",
            Self::DigitalArchiveXml => "digital-archive-xml",
            Self::GeoMetadataOgc => "geo-metadata-ogc",
            Self::TransitItsXml => "transit-its-xml",
            Self::EducationXml => "education-xml",
            Self::MicRadioLicense => "mic-radio-license",
            Self::StBridgeXml => "st-bridge-xml",
            Self::IheXdsMetadata => "ihe-xds-metadata",
            Self::QuakeStationXml => "quake-station-xml",
            Self::CriticalInfraXml => "critical-infra-xml",
            Self::GleifLeiXml => "gleif-lei-xml",
            Self::CustomXmlView => "custom-xml-view",
            Self::PdfDocument => "pdf-document",
            Self::GenericXml => "generic-xml",
        }
    }
}

/// Key/value metadata pair.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KeyValue {
    /// Display label.
    pub label: String,
    /// Display value.
    pub value: String,
}

/// Flattened XML element path and value.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FieldEntry {
    /// Slash-delimited path or display label.
    pub path: String,
    /// Trimmed text content.
    pub value: String,
    /// Canonical source element path distinguishing XML namespace URI and 1-based sibling index
    /// (e.g. `/{urn:example}Root[1]/{urn:example}Item[2]`), populated by declarative XML views.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_path: Option<String>,
}

impl FieldEntry {
    /// Create a [`FieldEntry`] without an explicit source element path.
    pub fn new(path: impl Into<String>, value: impl Into<String>) -> Self {
        Self {
            path: path.into(),
            value: value.into(),
            source_path: None,
        }
    }

    /// Create a [`FieldEntry`] carrying both a display label/path and canonical source element path.
    pub fn with_source_path(
        path: impl Into<String>,
        value: impl Into<String>,
        source_path: impl Into<String>,
    ) -> Self {
        Self {
            path: path.into(),
            value: value.into(),
            source_path: Some(source_path.into()),
        }
    }
}

/// Tabular section extracted from repeating XML records.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TableSection {
    /// Section heading.
    pub title: String,
    /// Column headers.
    pub headers: Vec<String>,
    /// Data rows aligned with `headers`.
    pub rows: Vec<Vec<String>>,
}

/// Reference inside an XMLDSig `<Signature>` element.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignatureReference {
    /// Target `URI` attribute, if specified.
    pub uri: Option<String>,
    /// Digest algorithm URI.
    pub digest_method: Option<String>,
    /// Transform algorithm URIs applied prior to digesting.
    pub transforms: Vec<String>,
}

pub use sorane_trust::X509CertSummary;

/// Cryptographic integrity and trust-path summary attached to [`SignatureSummary`]
/// when inspected with [`crate::InspectOptions`] carrying verification options.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignatureVerificationSummary {
    /// Whether the signature value and all references matched cryptographically.
    pub integrity_matches: bool,
    /// Signature value check status (`"match"`, `"mismatch"`, `"unsupported"`, `"unavailable"`).
    pub signature_value_status: String,
    /// Signer trust assessment (`"not_evaluated"`, `"path_validated"`, `"rejected"`, `"indeterminate"`).
    pub signer_trust: String,
    /// Matched bundled Japanese CA preset ID (`"jp-public-documents"`, `"jp-moj-crca"`, `"jp-jpki-sign"`), if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub matched_preset_id: Option<String>,
    /// Matched bundled Japanese CA preset label, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub matched_preset_label: Option<String>,
    /// Certificate path validation status (`"validated"`, `"rejected"`, `"indeterminate"`), if evaluated.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path_status: Option<String>,
    /// Revocation status (`"good"`, `"revoked"`, `"unknown"`, `"not_checked"`), if evaluated.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revocation_status: Option<String>,
    /// Resolved certificate chain subjects (leaf -> intermediate(s) -> anchor).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub certificate_chain: Vec<String>,
    /// Diagnostic reason from signature or certificate-path evaluation, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

/// Metadata summary of an XMLDSig / XAdES signature (optionally enriched with verification results).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignatureSummary {
    /// Optional `Id` attribute on `<Signature>`.
    pub id: Option<String>,
    /// Canonicalization algorithm URI.
    pub c14n_method: Option<String>,
    /// Signature algorithm URI.
    pub signature_method: Option<String>,
    /// Signed references listed in `<SignedInfo>`.
    pub references: Vec<SignatureReference>,
    /// Raw `X509SubjectName` text if embedded.
    pub x509_subject_name: Option<String>,
    /// Whether an `<X509Certificate>` element is present.
    pub has_x509_certificate: bool,
    /// Parsed metadata from the first embedded `<X509Certificate>` DER payload, if valid.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub x509_cert: Option<X509CertSummary>,
    /// Whether XAdES qualifying properties are present.
    pub has_xades: bool,
    /// Declared XAdES `<SigningTime>` value, if present.
    pub xades_signing_time: Option<String>,
    /// Whether XAdES `<SigningCertificate>` is present.
    pub xades_has_signing_certificate: bool,
    /// Whether an XAdES timestamp element is present.
    pub xades_has_timestamp: bool,
    /// `false` unless inspected with `VerifyOptions` and cryptographic integrity matched.
    pub verified: bool,
    /// Cryptographic verification and trust-path summary, populated when inspected with `VerifyOptions`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub verification: Option<SignatureVerificationSummary>,
}

/// Inventory entry for a file inside an official document ZIP package.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PackageEntry {
    /// Normalized virtual archive path.
    pub path: String,
    /// Uncompressed size in bytes.
    pub size_bytes: usize,
    /// Hint describing the role of the file (`xml`, `xsl`, `pdf`, `csv`, `other`).
    pub kind_hint: String,
}

/// Unified structured representation of an inspected official XML document or package.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GovDocument {
    /// Detected document classification.
    pub kind: DocKind,
    /// Stable format handler or declarative view identifier (e.g. `"tax-deduction-cert"`, `"custom-notice"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub format_id: Option<String>,
    /// Document title or procedure name.
    pub title: String,
    /// Root XML element local name (or `package` for ZIP archives).
    pub root_element: String,
    /// Default XML namespace URI of the root element, if any.
    pub namespace: Option<String>,
    /// Declared `<?xml-stylesheet href="..."?>` reference, if any.
    pub stylesheet_href: Option<String>,
    /// Highlighted metadata key/value rows.
    pub metadata: Vec<KeyValue>,
    /// Domain-specific repeating record tables.
    pub sections: Vec<TableSection>,
    /// Bounded flattened leaf field list.
    pub fields: Vec<FieldEntry>,
    /// XMLDSig / XAdES signature metadata summaries.
    pub signatures: Vec<SignatureSummary>,
    /// Files bundled inside a ZIP package (empty for standalone XML).
    pub package_entries: Vec<PackageEntry>,
    /// Optional domain-specific SVG visualization (for example, a cadastral parcel boundary map).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub preview_svg: Option<String>,
    /// Non-fatal warnings or processing notes.
    pub diagnostics: Vec<String>,
}

impl GovDocument {
    /// Construct a minimal [`GovDocument`] with empty collections and no optional fields.
    ///
    /// Preferred by custom [`crate::XmlFormatHandler`] implementations so downstream code
    /// remains compatible when new optional fields are added in minor `1.x` releases.
    pub fn new(kind: DocKind, title: impl Into<String>, root_element: impl Into<String>) -> Self {
        Self {
            kind,
            format_id: Some(kind.as_str().to_owned()),
            title: title.into(),
            root_element: root_element.into(),
            namespace: None,
            stylesheet_href: None,
            metadata: Vec::new(),
            sections: Vec::new(),
            fields: Vec::new(),
            signatures: Vec::new(),
            package_entries: Vec::new(),
            preview_svg: None,
            diagnostics: Vec::new(),
        }
    }
}
