// SPDX-License-Identifier: MIT OR Apache-2.0

//! Trait-based format handler registry uniting built-in readers, custom Rust handlers,
//! and declarative [`XmlViewDefinition`] JSON views under a single priority pipeline.

use std::sync::LazyLock;

use crate::{
    error::GovXmlError,
    formats::{
        self,
        xml_view::{XmlViewDefinition, XmlViewMatch},
    },
    ir::{DocKind, GovDocument},
    xml_util::{DEFAULT_MAX_XML_BYTES, ParsedXml, PreparedXml, XmlParseOptions},
};

/// Unified interface implemented by built-in XML readers, custom Rust handlers,
/// and declarative JSON view definitions ([`XmlViewDefinition`]).
pub trait XmlFormatHandler: Send + Sync {
    /// Stable ASCII identifier (e.g. `"tax-deduction-cert"`, `"moj-touki"`).
    fn id(&self) -> &str;

    /// Human-readable display label.
    fn label(&self) -> &str;

    /// Broad [`DocKind`] classification returned when this handler matches.
    fn doc_kind(&self) -> DocKind;

    /// Dispatch priority (lower numbers run first).
    fn priority(&self) -> u16 {
        50
    }

    /// Markdown code-fence language tags associated with this handler.
    fn fence_languages(&self) -> &[&str] {
        &[]
    }

    /// Return true if this handler claims the given (lowercase) Markdown code-fence language.
    fn matches_fence_language(&self, lang: &str) -> bool {
        self.fence_languages()
            .iter()
            .any(|f| f.eq_ignore_ascii_case(lang))
    }

    /// Return true if matching requires a parsed DOM (`matches_parsed`) rather than byte sniffing.
    fn uses_dom_matcher(&self) -> bool {
        false
    }

    /// Fast byte-prefix match used when `uses_dom_matcher()` is false.
    fn matches_bytes(&self, _bytes: &[u8]) -> bool {
        false
    }

    /// Match against a single-pass parsed XML document.
    fn matches_parsed(&self, parsed: &ParsedXml<'_>) -> bool {
        self.matches_bytes(parsed.bytes)
    }

    /// Return a deterministic fingerprint identifying this handler's rendering configuration.
    ///
    /// Returns `None` by default for opaque custom handlers so caching adapters (such as
    /// `GovXmlFenceRenderer`) avoid serving stale HTML when handler configuration changes.
    fn config_fingerprint(&self) -> Option<String> {
        None
    }

    /// Inspect a matched [`ParsedXml`] document into a [`GovDocument`].
    fn inspect_parsed(&self, parsed: &ParsedXml<'_>) -> Result<GovDocument, GovXmlError>;
}

/// Metadata describing a Markdown code-fence language registered in [`FormatRegistry`].
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize)]
#[non_exhaustive]
pub struct FenceLanguageInfo {
    /// Canonical lowercase Markdown code-fence language identifier (e.g. `"etax"`, `"gov-xml"`).
    pub language: String,
    /// Stable identifier of the handler owning this fence language (or `"gov-xml"` for auto-detect).
    pub handler_id: String,
    /// Human-readable description of the XML format.
    pub label: String,
    /// Associated [`DocKind`] classification (`None` for the auto-detect `"gov-xml"` fence).
    pub doc_kind: Option<DocKind>,
}

impl FenceLanguageInfo {
    fn auto_detect() -> Self {
        Self {
            language: "gov-xml".to_owned(),
            handler_id: "gov-xml".to_owned(),
            label: "公文書・標準 XML（自動判定）".to_owned(),
            doc_kind: None,
        }
    }
}

struct RegisteredHandler {
    order: usize,
    handler: Box<dyn XmlFormatHandler>,
}

/// Priority-ordered registry of [`XmlFormatHandler`] implementations.
pub struct FormatRegistry {
    handlers: Vec<RegisteredHandler>,
    next_order: usize,
    has_dom_matchers: bool,
}

impl Default for FormatRegistry {
    fn default() -> Self {
        Self::builtin()
    }
}

static BUILTIN_REGISTRY: LazyLock<FormatRegistry> = LazyLock::new(FormatRegistry::builtin);

impl FormatRegistry {
    /// Create an empty registry with no handlers.
    pub fn empty() -> Self {
        Self {
            handlers: Vec::new(),
            next_order: 0,
            has_dom_matchers: false,
        }
    }

    /// Build a registry pre-populated with all built-in Japanese official XML handlers
    /// in their canonical precedence order.
    pub fn builtin() -> Self {
        let mut reg = Self::empty();
        #[cfg(feature = "jp-gov")]
        reg.register(BuiltinHandler {
            id: "eltax",
            label: "eLTAX 地方税電子申告 XML",
            kind: DocKind::Eltax,
            priority: 100,
            fences: &["eltax"],
            match_fn: formats::etax::is_eltax_xml,
            inspect_fn: formats::etax::inspect_parsed,
        });
        #[cfg(feature = "jp-gov")]
        reg.register(BuiltinHandler {
            id: "tax-cert-poa",
            label: "電子納税証明書 / 電子委任状 XML",
            kind: DocKind::TaxCertificateOrPoa,
            priority: 105,
            fences: &["tax-cert", "etax-poa"],
            match_fn: formats::tax_cert_poa::is_tax_cert_or_poa_xml,
            inspect_fn: formats::tax_cert_poa::inspect_parsed,
        });
        #[cfg(feature = "jp-gov")]
        reg.register(BuiltinHandler {
            id: "tax-deduction-cert",
            label: "電子的控除証明書 XML (国税庁標準)",
            kind: DocKind::TaxDeductionCert,
            priority: 110,
            fences: &["tax-deduction", "kojo-xml"],
            match_fn: formats::deduction_cert::is_deduction_cert_xml,
            inspect_fn: formats::deduction_cert::inspect_parsed,
        });
        #[cfg(feature = "jp-gov")]
        reg.register(BuiltinHandler {
            id: "etax",
            label: "e-Tax 国税電子申告 XML",
            kind: DocKind::Etax,
            priority: 120,
            fences: &["etax"],
            match_fn: formats::etax::is_etax_xml,
            inspect_fn: formats::etax::inspect_parsed,
        });
        reg.register(BuiltinHandler {
            id: "oecd-tax-exchange",
            label: "OECD 国際税務情報交換・監査 XML (CRS / CbCR / Pillar Two / CARF / FATCA / SAF-T)",
            kind: DocKind::OecdTaxExchange,
            priority: 125,
            fences: &[
                "crs-xml",
                "cbcr-xml",
                "oecd-tax-xml",
                "carf-xml",
                "fatca-xml",
                "saft-xml",
            ],
            match_fn: formats::oecd_tax::is_oecd_tax_xml,
            inspect_fn: formats::oecd_tax::inspect_parsed,
        });
        reg.register(BuiltinHandler {
            id: "jp-pint-invoice",
            label: "JP PINT / Peppol UBL 取引文書",
            kind: DocKind::JpPintInvoice,
            priority: 200,
            fences: &["jp-pint", "peppol-ubl", "ubl-xml"],
            match_fn: formats::jp_pint::is_jp_pint_xml,
            inspect_fn: formats::jp_pint::inspect_parsed,
        });
        reg.register(BuiltinHandler {
            id: "uncefact-cii",
            label: "UN/CEFACT CII 電子インボイス XML",
            kind: DocKind::UncefactCii,
            priority: 202,
            fences: &["cii-xml", "xrechnung-cii", "facturx-xml"],
            match_fn: formats::uncefact_cii::is_uncefact_cii_xml,
            inspect_fn: formats::uncefact_cii::inspect_parsed,
        });
        reg.register(BuiltinHandler {
            id: "eu-eforms",
            label: "EU eForms 公共調達公告 XML (UBL 2.3)",
            kind: DocKind::EuEforms,
            priority: 204,
            fences: &["eforms-xml", "ted-eforms"],
            match_fn: formats::eu_eforms::is_eu_eforms_xml,
            inspect_fn: formats::eu_eforms::inspect_parsed,
        });
        #[cfg(feature = "jp-gov")]
        reg.register(BuiltinHandler {
            id: "myna-health-check",
            label: "特定健康診査結果 (HL7 CDA)",
            kind: DocKind::MynaHealthCheck,
            priority: 210,
            fences: &["myna-xml"],
            match_fn: formats::myna::is_health_check_xml,
            inspect_fn: formats::myna::inspect_parsed,
        });
        reg.register(BuiltinHandler {
            id: "fhir-document",
            label: "HL7 FHIR / JP Core / JP-CLINS 医療文書 XML",
            kind: DocKind::FhirDocument,
            priority: 215,
            fences: &["fhir-xml", "jp-fhir", "jp-clins"],
            match_fn: formats::fhir::is_fhir_xml,
            inspect_fn: formats::fhir::inspect_parsed,
        });
        #[cfg(feature = "jp-gov")]
        reg.register(BuiltinHandler {
            id: "pmda-packins",
            label: "PMDA 電子添文 XML",
            kind: DocKind::PmdaPackageInsert,
            priority: 218,
            fences: &["pmda-xml", "packins-xml"],
            match_fn: formats::pmda_packins::is_pmda_packins_xml,
            inspect_fn: formats::pmda_packins::inspect_parsed,
        });
        reg.register(BuiltinHandler {
            id: "pmda-icsr",
            label: "PMDA / ICH E2B(R3) 個別症例安全性報告 XML",
            kind: DocKind::PmdaIcsr,
            priority: 219,
            fences: &["e2b-r3", "icsr-xml", "pmda-icsr"],
            match_fn: formats::pmda_icsr::is_pmda_icsr_xml,
            inspect_fn: formats::pmda_icsr::inspect_parsed,
        });
        #[cfg(feature = "jp-gov")]
        reg.register(BuiltinHandler {
            id: "myna-medical-expense",
            label: "医療費通知 XML",
            kind: DocKind::MynaMedicalExpense,
            priority: 220,
            fences: &["myna-xml"],
            match_fn: formats::myna::is_medical_expense_xml,
            inspect_fn: formats::myna::inspect_parsed,
        });
        #[cfg(feature = "jp-gov")]
        reg.register(BuiltinHandler {
            id: "political-funds",
            label: "政治資金収支報告書・監査報告書 XML (総務省)",
            kind: DocKind::PoliticalFundsReport,
            priority: 225,
            fences: &["seijishikin", "political-funds"],
            match_fn: formats::political_funds::is_political_funds_xml,
            inspect_fn: formats::political_funds::inspect_parsed,
        });
        #[cfg(feature = "jp-gov")]
        reg.register(BuiltinHandler {
            id: "jma-disaster",
            label: "気象庁防災情報 XML",
            kind: DocKind::JmaDisaster,
            priority: 230,
            fences: &["jma-xml"],
            match_fn: formats::jma::is_jma_xml,
            inspect_fn: formats::jma::inspect_parsed,
        });
        #[cfg(feature = "jp-gov")]
        reg.register(BuiltinHandler {
            id: "l-alert-commons",
            label: "Lアラート / 公共情報コモンズ / CAP / EDXL-HAVE・SitRep",
            kind: DocKind::LAlertCommons,
            priority: 240,
            fences: &["l-alert", "cap-xml", "edxl-have", "edxl-sitrep"],
            match_fn: formats::jma::is_l_alert_xml,
            inspect_fn: formats::jma::inspect_parsed,
        });
        #[cfg(feature = "jp-gov")]
        reg.register(BuiltinHandler {
            id: "egov-law",
            label: "e-Gov 法令標準 XML",
            kind: DocKind::EgovLaw,
            priority: 245,
            // Avoid claiming "egov-law" so sorane-mark's built-in egov-law fence is not shadowed.
            fences: &["egov-law-xml", "law-xml"],
            match_fn: formats::egov_law::is_egov_law_xml,
            inspect_fn: formats::egov_law::inspect_parsed,
        });
        reg.register(BuiltinHandler {
            id: "akoma-ntoso",
            label: "OASIS Akoma Ntoso (LegalDocML) / LegalRuleML 法令 XML",
            kind: DocKind::AkomaNtoso,
            priority: 247,
            fences: &["akn-xml", "akoma-ntoso", "legaldocml", "legalruleml"],
            match_fn: formats::akoma_ntoso::is_akoma_ntoso_xml,
            inspect_fn: formats::akoma_ntoso::inspect_parsed,
        });
        #[cfg(feature = "jp-gov")]
        reg.register(BuiltinHandler {
            id: "jpo-patent",
            label: "特許庁 / WIPO XML 公報・出願",
            kind: DocKind::JpoPatent,
            priority: 250,
            fences: &["jpo-xml"],
            match_fn: formats::jpo::is_jpo_xml,
            inspect_fn: formats::jpo::inspect_parsed,
        });
        reg.register(BuiltinHandler {
            id: "edinet-xbrl",
            label: "EDINET / XBRL・iXBRL 財務報告 XML",
            kind: DocKind::EdinetXbrl,
            priority: 252,
            fences: &["edinet-xbrl", "xbrl-xml", "ixbrl"],
            match_fn: formats::edinet_xbrl::is_edinet_xbrl_xml,
            inspect_fn: formats::edinet_xbrl::inspect_parsed,
        });
        reg.register(BuiltinHandler {
            id: "iso20022",
            label: "ISO 20022 / 全銀 XML",
            kind: DocKind::Iso20022,
            priority: 255,
            fences: &["iso20022", "zengin-xml"],
            match_fn: formats::iso20022::is_iso20022_xml,
            inspect_fn: formats::iso20022::inspect_parsed,
        });
        #[cfg(feature = "jp-gov")]
        reg.register(BuiltinHandler {
            id: "boring-log",
            label: "国交省 ボーリング柱状図 XML (KuniJiban)",
            kind: DocKind::BoringLog,
            priority: 258,
            fences: &["boring-xml", "kunijiban"],
            match_fn: formats::boring_xml::is_boring_log_xml,
            inspect_fn: formats::boring_xml::inspect_parsed,
        });
        #[cfg(feature = "jp-gov")]
        reg.register(BuiltinHandler {
            id: "cals-ec",
            label: "CALS/EC 電子納品 XML",
            kind: DocKind::CalsEc,
            priority: 260,
            fences: &["cals-xml"],
            match_fn: formats::cals::is_cals_xml,
            inspect_fn: formats::cals::inspect_parsed,
        });
        reg.register(BuiltinHandler {
            id: "landxml",
            label: "J-LandXML / LandXML 3次元設計データ",
            kind: DocKind::LandXml,
            priority: 262,
            fences: &["landxml", "j-landxml"],
            match_fn: formats::landxml::is_landxml_xml,
            inspect_fn: formats::landxml::inspect_parsed,
        });
        #[cfg(feature = "jp-gov")]
        reg.register(BuiltinHandler {
            id: "gsi-gml",
            label: "国土地理院 基盤地図情報 / 国土数値情報 GML",
            kind: DocKind::GsiGml,
            priority: 265,
            fences: &["gsi-gml", "fgd-gml", "ksj-gml"],
            match_fn: formats::gsi_gml::is_gsi_gml_xml,
            inspect_fn: formats::gsi_gml::inspect_parsed,
        });
        #[cfg(feature = "jp-gov")]
        reg.register(BuiltinHandler {
            id: "vehicle-inspection",
            label: "電子車検証記録事項 XML (国土交通省)",
            kind: DocKind::VehicleInspectionCert,
            priority: 268,
            fences: &["shakensho-xml", "oss-xml"],
            match_fn: formats::vehicle_inspection::is_vehicle_inspection_xml,
            inspect_fn: formats::vehicle_inspection::inspect_parsed,
        });
        #[cfg(feature = "jp-gov")]
        reg.register(BuiltinHandler {
            id: "plateau-citygml",
            label: "PLATEAU / CityGML 3D都市モデル",
            kind: DocKind::PlateauCityGml,
            priority: 270,
            fences: &["citygml", "plateau-gml"],
            match_fn: formats::plateau_citygml::is_plateau_citygml_xml,
            inspect_fn: formats::plateau_citygml::inspect_parsed,
        });
        reg.register(BuiltinHandler {
            id: "kml-gpx",
            label: "KML / GPX 地理空間 XML",
            kind: DocKind::GeoXml,
            priority: 275,
            // Avoid claiming bare "gpx" so sorane-mark's built-in gpx fence stays unshadowed.
            fences: &["kml", "kml-xml", "gpx-xml"],
            match_fn: formats::kml_gpx::is_kml_gpx_xml,
            inspect_fn: formats::kml_gpx::inspect_parsed,
        });
        reg.register(BuiltinHandler {
            id: "estat-sdmx",
            label: "政府統計 e-Stat / SDMX-ML / DDI 統計メタデータ XML",
            kind: DocKind::EstatSdmx,
            priority: 278,
            fences: &["sdmx-xml", "estat-xml", "ddi-xml", "ddi-codebook"],
            match_fn: formats::estat_sdmx::is_estat_sdmx_xml,
            inspect_fn: formats::estat_sdmx::inspect_parsed,
        });
        #[cfg(feature = "jp-gov")]
        reg.register(BuiltinHandler {
            id: "eegs-env-report",
            label: "EEGS 環境・エネルギー電子報告 XML (省エネ法・温対法・フロン法)",
            kind: DocKind::EegsEnvReport,
            priority: 280,
            fences: &["eegs-xml", "ontai-xml", "ghg-xml"],
            match_fn: formats::eegs::is_eegs_xml,
            inspect_fn: formats::eegs::inspect_parsed,
        });
        #[cfg(feature = "jp-gov")]
        reg.register(BuiltinHandler {
            id: "moj-cadastral-map",
            label: "法務省 登記所備付地図 XML",
            kind: DocKind::MojCadastralMap,
            priority: 295,
            fences: &["moj-map", "chizu-xml"],
            match_fn: formats::moj_map::is_moj_map_xml,
            inspect_fn: formats::moj_map::inspect_parsed,
        });
        #[cfg(feature = "jp-gov")]
        reg.register(BuiltinHandler {
            id: "moj-touki",
            label: "法務省 登記・供託オンライン申請 XML",
            kind: DocKind::MojTouki,
            priority: 300,
            fences: &["moj-touki", "touki-xml"],
            match_fn: formats::moj_touki::is_moj_touki_xml,
            inspect_fn: formats::moj_touki::inspect_parsed,
        });
        reg.register(BuiltinHandler {
            id: "security-advisory-xml",
            label: "セキュリティ・SBOM・脆弱性情報・OSCAL XML",
            kind: DocKind::SecurityAdvisoryXml,
            priority: 310,
            fences: &[
                "cyclonedx-xml",
                "spdx-xml",
                "jvn-xml",
                "scap-xml",
                "oval-xml",
                "xccdf-xml",
                "oscal-xml",
            ],
            match_fn: formats::security_xml::is_security_xml,
            inspect_fn: formats::security_xml::inspect_parsed,
        });
        reg.register(BuiltinHandler {
            id: "academic-publication-xml",
            label: "学術論文・出版・書籍 XML (JATS / EPUB / TEI)",
            kind: DocKind::AcademicPublicationXml,
            priority: 320,
            fences: &["jats-xml", "epub-opf", "tei-xml"],
            match_fn: formats::publishing_xml::is_academic_publication_xml,
            inspect_fn: formats::publishing_xml::inspect_academic_parsed,
        });
        reg.register(BuiltinHandler {
            id: "bim-ifc-xml",
            label: "BIM/CIM IFCXML・BCF 建築・土木モデル",
            kind: DocKind::BimIfcXml,
            priority: 330,
            fences: &["ifc-xml", "ifcxml", "bcf-xml", "bcfxml"],
            match_fn: formats::enterprise_xml::is_bim_ifc_xml,
            inspect_fn: formats::enterprise_xml::inspect_bim_ifc_parsed,
        });
        #[cfg(feature = "jp-gov")]
        reg.register(BuiltinHandler {
            id: "ndl-dcndl",
            label: "国立国会図書館 DC-NDL (RDF/XML) メタデータ",
            kind: DocKind::NdlDcndl,
            priority: 335,
            fences: &["dcndl", "dcndl-xml", "ndl-rdf"],
            match_fn: formats::ndl_dcndl::is_ndl_dcndl_xml,
            inspect_fn: formats::ndl_dcndl::inspect_parsed,
        });
        reg.register(BuiltinHandler {
            id: "data-catalog-xml",
            label: "DCAT / オープンデータカタログ RDF/XML",
            kind: DocKind::DataCatalogXml,
            priority: 340,
            fences: &["dcat-xml"],
            match_fn: formats::enterprise_xml::is_data_catalog_xml,
            inspect_fn: formats::enterprise_xml::inspect_data_catalog_parsed,
        });
        reg.register(BuiltinHandler {
            id: "auth-policy-xml",
            label: "SAML / XACML 認証・認可ポリシー XML",
            kind: DocKind::AuthPolicyXml,
            priority: 350,
            fences: &["saml-xml", "xacml-xml"],
            match_fn: formats::enterprise_xml::is_auth_policy_xml,
            inspect_fn: formats::enterprise_xml::inspect_auth_policy_parsed,
        });
        reg.register(BuiltinHandler {
            id: "office-xml",
            label: "OOXML / ODF オフィス文書 XML",
            kind: DocKind::OfficeXml,
            priority: 360,
            fences: &["ooxml-xml", "odf-xml"],
            match_fn: formats::enterprise_xml::is_office_xml,
            inspect_fn: formats::enterprise_xml::inspect_office_parsed,
        });
        reg.register(BuiltinHandler {
            id: "web-feed-xml",
            label: "RSS / Atom 配信フィード XML",
            kind: DocKind::WebFeedXml,
            priority: 370,
            fences: &["rss-xml", "atom-xml"],
            match_fn: formats::publishing_xml::is_web_feed_xml,
            inspect_fn: formats::publishing_xml::inspect_feed_parsed,
        });
        #[cfg(feature = "jp-gov")]
        reg.register(BuiltinHandler {
            id: "jp-social-insurance",
            label: "社会保険・雇用保険・労働基準公文書 XML",
            kind: DocKind::SocialInsuranceNotice,
            priority: 395,
            fences: &[
                "nenkin-xml",
                "hellowork-xml",
                "shaho-xml",
                "rouki-xml",
                "36kyoutei-xml",
                "rouho-xml",
            ],
            match_fn: formats::social_insurance::is_social_insurance_xml,
            inspect_fn: formats::social_insurance::inspect_parsed,
        });
        #[cfg(feature = "jp-gov")]
        reg.register(BuiltinHandler {
            id: "egov-official",
            label: "e-Gov 電子公文書 / 申請書",
            kind: DocKind::EgovOfficial,
            priority: 400,
            fences: &["egov-xml", "egov-notice"],
            match_fn: formats::egov::is_egov_xml,
            inspect_fn: formats::egov::inspect_xml_parsed,
        });
        #[cfg(feature = "jp-gov")]
        reg.register(BuiltinHandler {
            id: "nta-public-api",
            label: "国税庁 公表 API XML (法人番号 / 適格請求書発行事業者)",
            kind: DocKind::NtaPublicApi,
            priority: 115,
            fences: &["nta-houjin", "nta-invoice-api", "houjin-bango"],
            match_fn: formats::nta_public_api::is_nta_public_api_xml,
            inspect_fn: formats::nta_public_api::inspect_parsed,
        });
        #[cfg(feature = "jp-gov")]
        reg.register(BuiltinHandler {
            id: "jp-procurement",
            label: "国内公共調達・電子入札 XML (GEPS / JACIC)",
            kind: DocKind::JpProcurement,
            priority: 205,
            fences: &["geps-xml", "jacic-bid", "jp-procurement"],
            match_fn: formats::jp_procurement::is_jp_procurement_xml,
            inspect_fn: formats::jp_procurement::inspect_parsed,
        });
        reg.register(BuiltinHandler {
            id: "jp-trade-customs",
            label: "貿易・税関・検疫・トレーサビリティ XML (NACCS / WCO / ePhyto / EPCIS / CITES)",
            kind: DocKind::JpTradeCustoms,
            priority: 206,
            fences: &[
                "naccs-xml",
                "wco-xml",
                "ephyto-xml",
                "epcis-xml",
                "cites-xml",
            ],
            match_fn: formats::jp_trade_customs::is_jp_trade_customs_xml,
            inspect_fn: formats::jp_trade_customs::inspect_parsed,
        });
        reg.register(BuiltinHandler {
            id: "ihe-xds-metadata",
            label: "IHE XDS.b 地域医療連携メタデータ XML (ebXML RegRep)",
            kind: DocKind::IheXdsMetadata,
            priority: 214,
            fences: &["ihe-xds", "xds-xml", "ebxml-rim"],
            match_fn: formats::ihe_xds::is_ihe_xds_xml,
            inspect_fn: formats::ihe_xds::inspect_parsed,
        });
        reg.register(BuiltinHandler {
            id: "cdisc-define-xml",
            label: "PMDA / CDISC Define-XML・ODM 臨床試験データ定義書",
            kind: DocKind::CdiscDefineXml,
            priority: 216,
            fences: &["define-xml", "cdisc-odm", "cdisc-define"],
            match_fn: formats::cdisc_define::is_cdisc_define_xml,
            inspect_fn: formats::cdisc_define::inspect_parsed,
        });
        reg.register(BuiltinHandler {
            id: "pmda-ectd",
            label: "PMDA / ICH eCTD 承認申請バックボーン XML",
            kind: DocKind::PmdaEctd,
            priority: 217,
            fences: &["ectd-xml", "pmda-ectd"],
            match_fn: formats::pmda_ectd::is_pmda_ectd_xml,
            inspect_fn: formats::pmda_ectd::inspect_parsed,
        });
        #[cfg(feature = "jp-gov")]
        reg.register(BuiltinHandler {
            id: "myna-personal-record",
            label: "マイナポータル 自己情報取得 XML",
            kind: DocKind::MynaPersonalRecord,
            priority: 222,
            fences: &["myna-record", "myna-self-info"],
            match_fn: formats::myna::is_personal_record_xml,
            inspect_fn: formats::myna::inspect_parsed,
        });
        #[cfg(feature = "jp-gov")]
        reg.register(BuiltinHandler {
            id: "jp-research-welfare-election",
            label: "研究助成・介護/難病・選挙速報 XML (e-Rad / LIFE・難病 / 開票速報)",
            kind: DocKind::JpResearchWelfareElection,
            priority: 226,
            fences: &["kakenhi-xml", "kaigo-life", "election-xml"],
            match_fn: formats::jp_research_welfare_election::is_jp_research_welfare_election_xml,
            inspect_fn: formats::jp_research_welfare_election::inspect_parsed,
        });
        #[cfg(feature = "jp-gov")]
        reg.register(BuiltinHandler {
            id: "mic-radio-license",
            label: "総務省 電波利用 Web-API・無線局免許情報 XML",
            kind: DocKind::MicRadioLicense,
            priority: 227,
            fences: &["mic-radio", "musen-xml", "radio-license"],
            match_fn: formats::mic_radio::is_mic_radio_xml,
            inspect_fn: formats::mic_radio::inspect_parsed,
        });
        reg.register(BuiltinHandler {
            id: "quake-station-xml",
            label: "地震カタログ・観測点メタデータ XML (QuakeML / FDSN StationXML)",
            kind: DocKind::QuakeStationXml,
            priority: 232,
            fences: &["quakeml", "stationxml", "fdsn-xml"],
            match_fn: formats::quake_station::is_quake_station_xml,
            inspect_fn: formats::quake_station::inspect_parsed,
        });
        reg.register(BuiltinHandler {
            id: "gleif-lei-xml",
            label: "GLEIF LEI-CDF / RR-CDF 国際取引主体識別子 XML",
            kind: DocKind::GleifLeiXml,
            priority: 253,
            fences: &["lei-cdf", "gleif-xml", "rr-cdf"],
            match_fn: formats::gleif_lei::is_gleif_lei_xml,
            inspect_fn: formats::gleif_lei::inspect_parsed,
        });
        reg.register(BuiltinHandler {
            id: "jp-infra-aviation",
            label: "インフラ点検・河川水文・航空情報 XML (点検調書 / WaterML / AIXM・IWXXM・FIXM)",
            kind: DocKind::JpInfraAviation,
            priority: 263,
            fences: &[
                "bridge-inspection",
                "waterml-xml",
                "aixm-xml",
                "iwxxm-xml",
                "fixm-xml",
            ],
            match_fn: formats::jp_infra_aviation::is_jp_infra_aviation_xml,
            inspect_fn: formats::jp_infra_aviation::inspect_parsed,
        });
        #[cfg(feature = "jp-gov")]
        reg.register(BuiltinHandler {
            id: "st-bridge-xml",
            label: "ST-Bridge 建築構造 BIM モデル XML (buildingSMART Japan)",
            kind: DocKind::StBridgeXml,
            priority: 264,
            fences: &["st-bridge", "stb-xml"],
            match_fn: formats::st_bridge::is_st_bridge_xml,
            inspect_fn: formats::st_bridge::inspect_parsed,
        });
        #[cfg(feature = "jp-gov")]
        reg.register(BuiltinHandler {
            id: "building-confirmation",
            label: "建築確認・完了検査電子申請 XML (ICBA / 国土交通省)",
            kind: DocKind::BuildingConfirmation,
            priority: 266,
            fences: &["icba-xml", "kenchiku-kakunin"],
            match_fn: formats::building_confirmation::is_building_confirmation_xml,
            inspect_fn: formats::building_confirmation::inspect_parsed,
        });
        reg.register(BuiltinHandler {
            id: "geo-metadata-ogc",
            label: "地理空間メタデータ・OGC・海事・公共測量 XML (ISO 19139・JMP / OGC / S-100 / 地籍調査)",
            kind: DocKind::GeoMetadataOgc,
            priority: 267,
            fences: &[
                "iso19139",
                "jmp-xml",
                "ogc-capabilities",
                "sensorml",
                "s100-gml",
            ],
            match_fn: formats::geo_metadata_ogc::is_geo_metadata_ogc_xml,
            inspect_fn: formats::geo_metadata_ogc::inspect_parsed,
        });
        reg.register(BuiltinHandler {
            id: "transit-its-xml",
            label: "公共交通・ITS XML (DATEX II / NeTEx / SIRI)",
            kind: DocKind::TransitItsXml,
            priority: 272,
            fences: &["datex2-xml", "netex-xml", "siri-xml"],
            match_fn: formats::transit_its::is_transit_its_xml,
            inspect_fn: formats::transit_its::inspect_parsed,
        });
        reg.register(BuiltinHandler {
            id: "critical-infra-xml",
            label: "重要インフラ・鉄道・自動運転 XML (IEC 61850 SCL / CGMES・CIM / railML / OpenDRIVE)",
            kind: DocKind::CriticalInfraXml,
            priority: 273,
            fences: &["iec61850-scl", "cgmes-cim", "railml", "opendrive"],
            match_fn: formats::critical_infra::is_critical_infra_xml,
            inspect_fn: formats::critical_infra::inspect_parsed,
        });
        #[cfg(feature = "jp-gov")]
        reg.register(BuiltinHandler {
            id: "occto-power-plan",
            label: "電力広域的運営推進機関 (OCCTO) 計画提出 XML",
            kind: DocKind::OcctoPowerPlan,
            priority: 279,
            fences: &["occto-xml", "power-plan-xml"],
            match_fn: formats::occto::is_occto_xml,
            inspect_fn: formats::occto::inspect_parsed,
        });
        #[cfg(feature = "jp-gov")]
        reg.register(BuiltinHandler {
            id: "jp-env-monitoring",
            label: "環境・産廃・放射線モニタリング XML (PRTR / JWNET / 原子力規制委)",
            kind: DocKind::JpEnvMonitoring,
            priority: 282,
            fences: &["prtr-xml", "jwnet-xml", "radiation-xml"],
            match_fn: formats::jp_env_monitoring::is_jp_env_monitoring_xml,
            inspect_fn: formats::jp_env_monitoring::inspect_parsed,
        });
        reg.register(BuiltinHandler {
            id: "etsi-trust-list",
            label: "ETSI TS 119 612 トラストリスト (TSL/LOTL) / ASiC XML",
            kind: DocKind::EtsiTrustList,
            priority: 305,
            fences: &["etsi-tsl", "tsl-xml", "asic-xml"],
            match_fn: formats::etsi_trust::is_etsi_trust_xml,
            inspect_fn: formats::etsi_trust::inspect_parsed,
        });
        reg.register(BuiltinHandler {
            id: "education-xml",
            label: "教育・CBT 評価 XML (IMS QTI / SCORM)",
            kind: DocKind::EducationXml,
            priority: 325,
            fences: &["qti-xml", "scorm-xml", "ims-manifest"],
            match_fn: formats::education_xml::is_education_xml,
            inspect_fn: formats::education_xml::inspect_parsed,
        });
        reg.register(BuiltinHandler {
            id: "digital-archive-xml",
            label: "デジタルアーカイブ長期保存・文化財・図書館 XML (METS / PREMIS / LIDO / SRU / MODS / MARCXML)",
            kind: DocKind::DigitalArchiveXml,
            priority: 333,
            fences: &[
                "mets-xml",
                "premis-xml",
                "lido-xml",
                "mods-xml",
                "marcxml",
                "sru-xml",
            ],
            match_fn: formats::digital_archive::is_digital_archive_xml,
            inspect_fn: formats::digital_archive::inspect_parsed,
        });
        reg.register(BuiltinHandler {
            id: "jp-archive-diet",
            label: "国会会議録・公文書目録・リポジトリ XML (NDL / JPCOAR / EAD)",
            kind: DocKind::JpArchiveDiet,
            priority: 334,
            fences: &["diet-xml", "jpcoar-xml", "oai-pmh", "ead-xml"],
            match_fn: formats::jp_archive_diet::is_jp_archive_diet_xml,
            inspect_fn: formats::jp_archive_diet::inspect_parsed,
        });
        reg.register(GenericFallbackHandler);
        reg
    }

    /// Return the lazily initialized static built-in registry.
    pub fn default_builtin() -> &'static Self {
        &BUILTIN_REGISTRY
    }

    /// Register a custom [`XmlFormatHandler`] and re-sort stably by `(priority, registration_order)`.
    pub fn register<H: XmlFormatHandler + 'static>(&mut self, handler: H) -> &mut Self {
        if handler.uses_dom_matcher() {
            self.has_dom_matchers = true;
        }
        let order = self.next_order;
        self.next_order += 1;
        self.handlers.push(RegisteredHandler {
            order,
            handler: Box::new(handler),
        });
        self.handlers
            .sort_by_key(|entry| (entry.handler.priority(), entry.order));
        self
    }

    /// Builder-style variant of [`Self::register`].
    pub fn with_handler<H: XmlFormatHandler + 'static>(mut self, handler: H) -> Self {
        self.register(handler);
        self
    }

    /// Validate and register a parsed [`XmlViewDefinition`].
    pub fn register_view(&mut self, def: XmlViewDefinition) -> Result<&mut Self, GovXmlError> {
        def.validate()?;
        self.register(def);
        Ok(self)
    }

    /// Parse, validate, and register a single JSON [`XmlViewDefinition`] from bytes.
    pub fn register_view_json(&mut self, def_json: &[u8]) -> Result<&mut Self, GovXmlError> {
        if def_json.len() > DEFAULT_MAX_XML_BYTES {
            return Err(GovXmlError::SizeLimit(
                "XML view definition exceeds size limit".into(),
            ));
        }
        let def: XmlViewDefinition = serde_json::from_slice(def_json)
            .map_err(|e| GovXmlError::InvalidDefinition(e.to_string()))?;
        self.register_view(def)
    }

    /// Builder-style variant of [`Self::register_view_json`].
    pub fn with_view_json(mut self, def_json: &[u8]) -> Result<Self, GovXmlError> {
        self.register_view_json(def_json)?;
        Ok(self)
    }

    /// Parse and register either a single JSON view object or a JSON array of view objects.
    pub fn register_views_json_str(&mut self, json_str: &str) -> Result<usize, GovXmlError> {
        if json_str.len() > DEFAULT_MAX_XML_BYTES {
            return Err(GovXmlError::SizeLimit(
                "XML view definition exceeds size limit".into(),
            ));
        }
        let trimmed = json_str.trim();
        if trimmed.is_empty() {
            return Ok(0);
        }
        if trimmed.starts_with('[') {
            let defs: Vec<XmlViewDefinition> = serde_json::from_str(trimmed)
                .map_err(|e| GovXmlError::InvalidDefinition(e.to_string()))?;
            let count = defs.len();
            for def in defs {
                self.register_view(def)?;
            }
            Ok(count)
        } else {
            let def: XmlViewDefinition = serde_json::from_str(trimmed)
                .map_err(|e| GovXmlError::InvalidDefinition(e.to_string()))?;
            self.register_view(def)?;
            Ok(1)
        }
    }

    /// Load and register all `*.json` view files in `dir` in sorted filename order.
    #[cfg(not(target_arch = "wasm32"))]
    pub fn register_views_dir(&mut self, dir: &std::path::Path) -> Result<usize, GovXmlError> {
        use std::io::Read as _;

        let mut paths = Vec::new();
        let read_dir = std::fs::read_dir(dir).map_err(|e| {
            GovXmlError::InvalidDefinition(format!(
                "failed to read views directory '{}': {e}",
                dir.display()
            ))
        })?;
        for entry in read_dir {
            let entry = entry.map_err(|e| {
                GovXmlError::InvalidDefinition(format!(
                    "failed to iterate views directory '{}': {e}",
                    dir.display()
                ))
            })?;
            let file_type = entry.file_type().map_err(|e| {
                GovXmlError::InvalidDefinition(format!(
                    "failed to inspect view entry '{}': {e}",
                    entry.path().display()
                ))
            })?;
            if file_type.is_symlink() || !file_type.is_file() {
                continue;
            }
            let path = entry.path();
            if path
                .extension()
                .and_then(|ext| ext.to_str())
                .is_some_and(|ext| ext.eq_ignore_ascii_case("json"))
            {
                paths.push(path);
            }
        }
        paths.sort();

        let mut total = 0usize;
        for path in paths {
            let file = std::fs::File::open(&path).map_err(|e| {
                GovXmlError::InvalidDefinition(format!(
                    "failed to open view file '{}': {e}",
                    path.display()
                ))
            })?;
            let mut bytes = Vec::new();
            file.take(DEFAULT_MAX_XML_BYTES as u64 + 1)
                .read_to_end(&mut bytes)
                .map_err(|e| {
                    GovXmlError::InvalidDefinition(format!(
                        "failed to read view file '{}': {e}",
                        path.display()
                    ))
                })?;
            if bytes.len() > DEFAULT_MAX_XML_BYTES {
                return Err(GovXmlError::SizeLimit(format!(
                    "view file '{}' exceeds {DEFAULT_MAX_XML_BYTES}-byte limit",
                    path.display()
                )));
            }
            let text = String::from_utf8(bytes).map_err(|e| {
                GovXmlError::InvalidDefinition(format!(
                    "view file '{}' is not valid UTF-8: {e}",
                    path.display()
                ))
            })?;
            total += self.register_views_json_str(&text).map_err(|e| {
                GovXmlError::InvalidDefinition(format!(
                    "invalid view file '{}': {e}",
                    path.display()
                ))
            })?;
        }
        Ok(total)
    }

    /// Iterate over registered handlers in dispatch order.
    pub fn handlers(&self) -> impl Iterator<Item = &dyn XmlFormatHandler> {
        self.handlers.iter().map(|entry| entry.handler.as_ref())
    }

    /// Return true if `"gov-xml"` or any registered handler claims the given fence language.
    pub fn supports_fence_language(&self, lang: &str) -> bool {
        let lower = lang.trim().to_ascii_lowercase();
        if lower == "gov-xml" {
            return true;
        }
        self.handlers
            .iter()
            .any(|entry| entry.handler.matches_fence_language(&lower))
    }

    /// Return a sorted, deduplicated list of `"gov-xml"` and all fence languages claimed by registered handlers.
    pub fn all_fence_languages(&self) -> Vec<String> {
        let mut langs = std::collections::BTreeSet::new();
        langs.insert("gov-xml".to_owned());
        for entry in &self.handlers {
            for &lang in entry.handler.fence_languages() {
                langs.insert(lang.trim().to_ascii_lowercase());
            }
        }
        langs.into_iter().collect()
    }

    /// Return sorted, deduplicated metadata for `"gov-xml"` and every fence language claimed by
    /// registered handlers. When multiple handlers share a fence language, the highest-priority
    /// handler in dispatch order supplies its metadata.
    pub fn fence_language_infos(&self) -> Vec<FenceLanguageInfo> {
        let mut infos = std::collections::BTreeMap::new();
        infos.insert("gov-xml".to_owned(), FenceLanguageInfo::auto_detect());
        for entry in &self.handlers {
            for &raw_lang in entry.handler.fence_languages() {
                let language = raw_lang.trim().to_ascii_lowercase();
                if language.is_empty() {
                    continue;
                }
                infos
                    .entry(language.clone())
                    .or_insert_with(|| FenceLanguageInfo {
                        language,
                        handler_id: entry.handler.id().to_owned(),
                        label: entry.handler.label().to_owned(),
                        doc_kind: Some(entry.handler.doc_kind()),
                    });
            }
        }
        infos.into_values().collect()
    }

    /// Render a deterministic Markdown specification catalog covering every registered handler,
    /// its `DocKind`, dispatch priority, and every supported Markdown fence language.
    pub fn to_markdown_catalog(&self) -> String {
        use std::collections::BTreeSet;
        use std::fmt::Write as _;

        let fence_infos = self.fence_language_infos();
        let mut unique_kinds = BTreeSet::new();
        for entry in &self.handlers {
            unique_kinds.insert(entry.handler.doc_kind().as_str());
        }
        unique_kinds.insert(DocKind::GenericXml.as_str());

        let mut out = String::new();
        let _ = writeln!(out, "## Supported XML Formats\n");
        let _ = writeln!(out, "- Registered handlers: **{}**", self.handlers.len());
        let _ = writeln!(
            out,
            "- Distinct `DocKind` domains (including fallback `GenericXml`): **{}**",
            unique_kinds.len()
        );
        let _ = writeln!(
            out,
            "- Supported Markdown fence languages: **{}**\n",
            fence_infos.len()
        );
        out.push_str("| Priority | Handler ID | `DocKind` | Fence languages | Label |\n");
        out.push_str("| ---: | --- | --- | --- | --- |\n");
        for entry in &self.handlers {
            let h = &entry.handler;
            let langs = if h.fence_languages().is_empty() {
                "—".to_owned()
            } else {
                h.fence_languages()
                    .iter()
                    .map(|l| format!("`{}`", l.trim()))
                    .collect::<Vec<_>>()
                    .join(", ")
            };
            let label = h.label().replace('|', "\\|");
            let _ = writeln!(
                out,
                "| {} | `{}` | `{}` | {} | {} |",
                h.priority(),
                h.id(),
                h.doc_kind().as_str(),
                langs,
                label
            );
        }
        let _ = writeln!(
            out,
            "| Fallback | `generic` | `{}` | `gov-xml` | Generic XML |\n",
            DocKind::GenericXml.as_str()
        );

        out.push_str("## Supported Markdown Fence Languages\n\n");
        out.push_str("| Fence language | Handler ID | `DocKind` | Label |\n");
        out.push_str("| --- | --- | --- | --- |\n");
        for info in &fence_infos {
            let kind = info
                .doc_kind
                .map(|k| format!("`{}`", k.as_str()))
                .unwrap_or_else(|| "`auto`".to_owned());
            let label = info.label.replace('|', "\\|");
            let _ = writeln!(
                out,
                "| `{}` | `{}` | {} | {} |",
                info.language, info.handler_id, kind, label
            );
        }
        out
    }

    /// Look up canonical [`FenceLanguageInfo`] for a fence language identifier (case-insensitive).
    pub fn fence_language_info(&self, lang: &str) -> Option<FenceLanguageInfo> {
        let lower = lang.trim().to_ascii_lowercase();
        if lower.is_empty() {
            return None;
        }
        if lower == "gov-xml" {
            return Some(FenceLanguageInfo::auto_detect());
        }
        self.handlers
            .iter()
            .find(|entry| entry.handler.matches_fence_language(&lower))
            .map(|entry| FenceLanguageInfo {
                language: lower,
                handler_id: entry.handler.id().to_owned(),
                label: entry.handler.label().to_owned(),
                doc_kind: Some(entry.handler.doc_kind()),
            })
    }

    /// Detect the [`DocKind`] from raw XML or ZIP bytes using priority-ordered handlers.
    pub fn detect_kind(&self, bytes: &[u8]) -> Option<DocKind> {
        if bytes.is_empty() {
            return None;
        }
        #[cfg(feature = "zip")]
        if crate::zip::is_zip_bytes(bytes) {
            if formats::egov::is_egov_zip(bytes) {
                return Some(DocKind::EgovPackage);
            }
            return None;
        }
        #[cfg(feature = "pdf")]
        if crate::security_audit::is_pdf_bytes(bytes) {
            return Some(DocKind::PdfDocument);
        }
        if bytes.len() > DEFAULT_MAX_XML_BYTES {
            #[cfg(feature = "jp-gov")]
            if bytes.len() <= formats::plateau_citygml::MAX_STREAMING_PLATEAU_BYTES
                && formats::plateau_citygml::is_plateau_citygml_xml(bytes)
            {
                return Some(DocKind::PlateauCityGml);
            }
            return None;
        }
        if !self.has_dom_matchers {
            return self
                .handlers
                .iter()
                .find(|entry| entry.handler.matches_bytes(bytes))
                .map(|entry| entry.handler.doc_kind());
        }

        if let Ok(prepared) = PreparedXml::from_bytes(bytes)
            && let Ok(parsed) = prepared.parse(bytes)
        {
            return self
                .handlers
                .iter()
                .find(|entry| entry.handler.matches_parsed(&parsed))
                .map(|entry| entry.handler.doc_kind());
        }

        self.handlers
            .iter()
            .find(|entry| entry.handler.matches_bytes(bytes))
            .map(|entry| entry.handler.doc_kind())
    }

    /// Inspect raw XML, ZIP, or PDF bytes using the highest-priority matching handler.
    pub fn inspect(&self, bytes: &[u8]) -> Result<GovDocument, GovXmlError> {
        self.inspect_with_options(bytes, XmlParseOptions::default())
    }

    /// Inspect raw XML, ZIP, or PDF bytes using explicit [`formats::InspectOptions`]
    /// (parse limits plus optional cryptographic signature verification).
    pub fn inspect_with_inspect_options(
        &self,
        bytes: &[u8],
        options: &formats::InspectOptions,
    ) -> Result<GovDocument, GovXmlError> {
        #[cfg_attr(not(feature = "signature-verification"), allow(unused_mut))]
        let mut doc = self.inspect_with_options(bytes, options.parse)?;
        #[cfg(feature = "signature-verification")]
        if let Some(ref verify) = options.verify {
            #[cfg(feature = "zip")]
            if crate::zip::is_zip_bytes(bytes) {
                crate::signature::apply_zip_verifications(&mut doc, bytes, verify)?;
                return Ok(doc);
            }
            #[cfg(feature = "pdf")]
            if crate::security_audit::is_pdf_bytes(bytes) {
                return Ok(doc);
            }
            crate::signature::apply_xml_verifications(&mut doc, bytes, verify)?;
        }
        Ok(doc)
    }

    /// Inspect raw XML, ZIP, or PDF bytes using explicit [`XmlParseOptions`] (byte/node limits and doctype policy).
    pub fn inspect_with_options(
        &self,
        bytes: &[u8],
        options: XmlParseOptions,
    ) -> Result<GovDocument, GovXmlError> {
        if bytes.is_empty() {
            return Err(GovXmlError::XmlParse("empty input".into()));
        }
        #[cfg(feature = "zip")]
        if crate::zip::is_zip_bytes(bytes) {
            return formats::egov::inspect_zip_with_registry_and_options(bytes, self, options);
        }
        #[cfg(not(feature = "zip"))]
        if bytes.starts_with(b"PK\x03\x04") {
            return Err(GovXmlError::Unsupported(
                "ZIP support is disabled (enable the 'zip' feature)".into(),
            ));
        }
        #[cfg(feature = "pdf")]
        if crate::security_audit::is_pdf_bytes(bytes) {
            return crate::pdf::inspect_pdf_document(bytes);
        }
        #[cfg(not(feature = "pdf"))]
        if bytes[..bytes.len().min(1024)]
            .windows(5)
            .any(|w| w == b"%PDF-")
        {
            return Err(GovXmlError::Unsupported(
                "PDF support is disabled (enable the 'pdf' feature)".into(),
            ));
        }

        #[cfg(feature = "jp-gov")]
        let is_default_limits = options.max_bytes >= DEFAULT_MAX_XML_BYTES
            && options.max_nodes >= crate::xml_util::DEFAULT_MAX_XML_NODES;
        #[cfg(feature = "jp-gov")]
        if is_default_limits
            && bytes.len() > options.max_bytes
            && formats::plateau_citygml::is_plateau_citygml_xml(bytes)
        {
            return formats::plateau_citygml::inspect_streaming(bytes, None);
        }

        let prepared = PreparedXml::from_bytes_with_options(bytes, options)?;
        let parsed = match prepared.parse_with_options(bytes, options) {
            Ok(p) => p,
            #[cfg(feature = "jp-gov")]
            Err(GovXmlError::SizeLimit(_))
                if is_default_limits && formats::plateau_citygml::is_plateau_citygml_xml(bytes) =>
            {
                return formats::plateau_citygml::inspect_streaming(bytes, None);
            }
            Err(err) => return Err(err),
        };
        let entry = self
            .handlers
            .iter()
            .find(|e| e.handler.matches_parsed(&parsed))
            .ok_or_else(|| GovXmlError::XmlParse("input is not recognized as XML or ZIP".into()))?;
        let mut doc = entry.handler.inspect_parsed(&parsed)?;
        if doc.format_id.is_none() {
            doc.format_id = Some(entry.handler.id().to_owned());
        }
        Ok(doc)
    }

    /// Inspect XML sourced from a Markdown code fence with language `lang`.
    pub fn inspect_for_fence(&self, lang: &str, bytes: &[u8]) -> Result<GovDocument, GovXmlError> {
        let lower = lang.trim().to_ascii_lowercase();
        if lower == "gov-xml" {
            return self.inspect(bytes);
        }
        if bytes.is_empty() {
            return Err(GovXmlError::XmlParse("empty input".into()));
        }
        let prepared = PreparedXml::from_bytes(bytes)?;
        let parsed = prepared.parse(bytes)?;

        let owners: Vec<&RegisteredHandler> = self
            .handlers
            .iter()
            .filter(|entry| {
                entry.handler.id() != "generic-xml" && entry.handler.matches_fence_language(&lower)
            })
            .collect();

        let selected = owners
            .iter()
            .copied()
            .find(|entry| entry.handler.matches_parsed(&parsed))
            .or_else(|| {
                if owners.len() == 1 {
                    let owner = owners[0];
                    let has_higher_match = self.handlers.iter().any(|entry| {
                        (entry.handler.priority(), entry.order)
                            < (owner.handler.priority(), owner.order)
                            && entry.handler.matches_parsed(&parsed)
                    });
                    if !has_higher_match {
                        return Some(owner);
                    }
                }
                None
            })
            .or_else(|| {
                self.handlers
                    .iter()
                    .find(|entry| entry.handler.matches_parsed(&parsed))
            })
            .ok_or_else(|| GovXmlError::XmlParse("input is not recognized as XML or ZIP".into()))?;

        let mut doc = selected.handler.inspect_parsed(&parsed)?;
        if doc.format_id.is_none() {
            doc.format_id = Some(selected.handler.id().to_owned());
        }
        Ok(doc)
    }

    /// Return a deterministic SHA-256 fingerprint covering all registered handlers in dispatch
    /// order, or `None` if any registered handler does not provide a fingerprint.
    pub fn config_fingerprint(&self) -> Option<String> {
        use std::fmt::Write as _;

        let mut hasher = Sha256::new();
        let mut feed = |bytes: &[u8]| {
            hasher.update(&(bytes.len() as u64).to_le_bytes());
            hasher.update(bytes);
        };
        feed(b"sorane-gov-xml-registry-v1");
        feed(&(self.handlers.len() as u64).to_le_bytes());
        for entry in &self.handlers {
            let fp = entry.handler.config_fingerprint()?;
            feed(&entry.handler.priority().to_le_bytes());
            feed(entry.handler.id().as_bytes());
            feed(fp.as_bytes());
        }
        let digest = hasher.finalize();
        let mut hex = String::with_capacity(64);
        for byte in digest {
            let _ = write!(hex, "{byte:02x}");
        }
        Some(hex)
    }

    /// Evaluate all registered declarative XML view handlers (`DocKind::CustomXmlView`) against
    /// a parsed document, distinguishing no match, a unique match, and multiple matches.
    pub fn match_views_parsed(&self, parsed: &ParsedXml<'_>) -> Result<XmlViewMatch, GovXmlError> {
        let mut matched: Vec<&RegisteredHandler> = Vec::new();
        for entry in &self.handlers {
            if entry.handler.doc_kind() == DocKind::CustomXmlView
                && entry.handler.matches_parsed(parsed)
            {
                matched.push(entry);
            }
        }
        match matched.as_slice() {
            [] => Ok(XmlViewMatch::None),
            [single] => {
                let mut document = single.handler.inspect_parsed(parsed)?;
                if document.format_id.is_none() {
                    document.format_id = Some(single.handler.id().to_owned());
                }
                Ok(XmlViewMatch::Unique {
                    id: single.handler.id().to_owned(),
                    document: Box::new(document),
                })
            }
            many => Ok(XmlViewMatch::Multiple {
                ids: many.iter().map(|e| e.handler.id().to_owned()).collect(),
            }),
        }
    }

    /// Evaluate all registered declarative XML view handlers against raw XML bytes using default
    /// parsing options.
    pub fn match_views(&self, bytes: &[u8]) -> Result<XmlViewMatch, GovXmlError> {
        self.match_views_with_options(bytes, XmlParseOptions::default())
    }

    /// Evaluate all registered declarative XML view handlers against raw XML bytes using
    /// caller-specified [`XmlParseOptions`].
    pub fn match_views_with_options(
        &self,
        bytes: &[u8],
        options: XmlParseOptions,
    ) -> Result<XmlViewMatch, GovXmlError> {
        let prepared = PreparedXml::from_bytes_with_options(bytes, options)?;
        let parsed = prepared.parse_with_options(bytes, options)?;
        self.match_views_parsed(&parsed)
    }
}

struct BuiltinHandler {
    id: &'static str,
    label: &'static str,
    kind: DocKind,
    priority: u16,
    fences: &'static [&'static str],
    match_fn: fn(&[u8]) -> bool,
    inspect_fn: fn(&ParsedXml<'_>) -> Result<GovDocument, GovXmlError>,
}

impl XmlFormatHandler for BuiltinHandler {
    fn id(&self) -> &str {
        self.id
    }

    fn label(&self) -> &str {
        self.label
    }

    fn doc_kind(&self) -> DocKind {
        self.kind
    }

    fn priority(&self) -> u16 {
        self.priority
    }

    fn fence_languages(&self) -> &[&str] {
        self.fences
    }

    fn matches_bytes(&self, bytes: &[u8]) -> bool {
        (self.match_fn)(bytes)
    }

    fn config_fingerprint(&self) -> Option<String> {
        Some(format!(
            "builtin:{}:{}:{}",
            self.id,
            self.priority,
            self.fences.join(",")
        ))
    }

    fn inspect_parsed(&self, parsed: &ParsedXml<'_>) -> Result<GovDocument, GovXmlError> {
        (self.inspect_fn)(parsed)
    }
}

struct GenericFallbackHandler;

impl XmlFormatHandler for GenericFallbackHandler {
    fn id(&self) -> &str {
        "generic-xml"
    }

    fn label(&self) -> &str {
        "XML 文書"
    }

    fn doc_kind(&self) -> DocKind {
        DocKind::GenericXml
    }

    fn priority(&self) -> u16 {
        1000
    }

    fn fence_languages(&self) -> &[&str] {
        &["gov-xml"]
    }

    fn matches_bytes(&self, bytes: &[u8]) -> bool {
        crate::xml_util::looks_like_xml(bytes)
    }

    fn config_fingerprint(&self) -> Option<String> {
        Some("builtin:generic-xml:1000:gov-xml".into())
    }

    fn inspect_parsed(&self, parsed: &ParsedXml<'_>) -> Result<GovDocument, GovXmlError> {
        formats::generic::inspect_parsed(parsed)
    }
}

struct Sha256 {
    state: [u32; 8],
    len_bytes: u64,
    buffer: [u8; 64],
    buf_len: usize,
}

impl Sha256 {
    const H0: [u32; 8] = [
        0x6a09_e667,
        0xbb67_ae85,
        0x3c6e_f372,
        0xa54f_f53a,
        0x510e_527f,
        0x9b05_688c,
        0x1f83_d9ab,
        0x5be0_cd19,
    ];

    const K: [u32; 64] = [
        0x428a_2f98,
        0x7137_4491,
        0xb5c0_fbcf,
        0xe9b5_dba5,
        0x3956_c25b,
        0x59f1_11f1,
        0x923f_82a4,
        0xab1c_5ed5,
        0xd807_aa98,
        0x1283_5b01,
        0x2431_85be,
        0x550c_7dc3,
        0x72be_5d74,
        0x80de_b1fe,
        0x9bdc_06a7,
        0xc19b_f174,
        0xe49b_69c1,
        0xefbe_4786,
        0x0fc1_9dc6,
        0x240c_a1cc,
        0x2de9_2c6f,
        0x4a74_84aa,
        0x5cb0_a9dc,
        0x76f9_88da,
        0x983e_5152,
        0xa831_c66d,
        0xb003_27c8,
        0xbf59_7fc7,
        0xc6e0_0bf3,
        0xd5a7_9147,
        0x06ca_6351,
        0x1429_2967,
        0x27b7_0a85,
        0x2e1b_2138,
        0x4d2c_6dfc,
        0x5338_0d13,
        0x650a_7354,
        0x766a_0abb,
        0x81c2_c92e,
        0x9272_2c85,
        0xa2bf_e8a1,
        0xa81a_664b,
        0xc24b_8b70,
        0xc76c_51a3,
        0xd192_e819,
        0xd699_0624,
        0xf40e_3585,
        0x106a_a070,
        0x19a4_c116,
        0x1e37_6c08,
        0x2748_774c,
        0x34b0_bcb5,
        0x391c_0cb3,
        0x4ed8_aa4a,
        0x5b9c_ca4f,
        0x682e_6ff3,
        0x748f_82ee,
        0x78a5_636f,
        0x84c8_7814,
        0x8cc7_0208,
        0x90be_fffa,
        0xa450_6ceb,
        0xbef9_a3f7,
        0xc671_78f2,
    ];

    fn new() -> Self {
        Self {
            state: Self::H0,
            len_bytes: 0,
            buffer: [0; 64],
            buf_len: 0,
        }
    }

    fn update(&mut self, mut data: &[u8]) {
        self.len_bytes = self.len_bytes.wrapping_add(data.len() as u64);
        if self.buf_len > 0 {
            let need = 64 - self.buf_len;
            if data.len() < need {
                self.buffer[self.buf_len..self.buf_len + data.len()].copy_from_slice(data);
                self.buf_len += data.len();
                return;
            }
            self.buffer[self.buf_len..64].copy_from_slice(&data[..need]);
            let block = self.buffer;
            Self::compress(&mut self.state, &block);
            self.buf_len = 0;
            data = &data[need..];
        }
        while let Some((block, rest)) = data.split_first_chunk::<64>() {
            Self::compress(&mut self.state, block);
            data = rest;
        }
        if !data.is_empty() {
            self.buffer[..data.len()].copy_from_slice(data);
            self.buf_len = data.len();
        }
    }

    fn finalize(mut self) -> [u8; 32] {
        let total_bits = self.len_bytes.wrapping_mul(8);
        self.buffer[self.buf_len] = 0x80;
        self.buf_len += 1;
        if self.buf_len > 56 {
            self.buffer[self.buf_len..64].fill(0);
            let block = self.buffer;
            Self::compress(&mut self.state, &block);
            self.buf_len = 0;
        }
        self.buffer[self.buf_len..56].fill(0);
        self.buffer[56..64].copy_from_slice(&total_bits.to_be_bytes());
        let block = self.buffer;
        Self::compress(&mut self.state, &block);

        let mut out = [0u8; 32];
        for (idx, word) in self.state.iter().enumerate() {
            out[idx * 4..(idx + 1) * 4].copy_from_slice(&word.to_be_bytes());
        }
        out
    }

    fn compress(state: &mut [u32; 8], block: &[u8; 64]) {
        let mut w = [0u32; 64];
        for (dst, chunk) in w[..16].iter_mut().zip(block.as_chunks::<4>().0) {
            *dst = u32::from_be_bytes(*chunk);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }

        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = *state;
        for (&k, &word) in Self::K.iter().zip(w.iter()) {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let temp1 = h
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(k)
                .wrapping_add(word);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = s0.wrapping_add(maj);

            h = g;
            g = f;
            f = e;
            e = d.wrapping_add(temp1);
            d = c;
            c = b;
            b = a;
            a = temp1.wrapping_add(temp2);
        }

        state[0] = state[0].wrapping_add(a);
        state[1] = state[1].wrapping_add(b);
        state[2] = state[2].wrapping_add(c);
        state[3] = state[3].wrapping_add(d);
        state[4] = state[4].wrapping_add(e);
        state[5] = state[5].wrapping_add(f);
        state[6] = state[6].wrapping_add(g);
        state[7] = state[7].wrapping_add(h);
    }
}
