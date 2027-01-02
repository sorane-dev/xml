// SPDX-License-Identifier: MIT OR Apache-2.0

//! Reader and typed anchor extractor for ETSI TS 119 612 Trust Service Status Lists (TSL / LOTL)
//! and ETSI TS 119 162 / EN 319 162 ASiC-E / ASiC-S XML manifests (`XAdESSignatures`, `ASiCManifest`).
//!
//! Per ADR-002, XML parsing and Enveloped XAdES verification live in `sorane-xml`, while
//! `sorane-trust` remains strictly XML-free. Use [`parse_etsi_trust_list`] and
//! [`EtsiTrustList::granted_ca_ders`] / [`EtsiTrustList::granted_tsa_ders`] **only after**
//! verifying the TSL XML signature with `verify_xml_signatures_with_trust`.

use roxmltree::Node;
use serde::{Deserialize, Serialize};
use sorane_trust::hash::{decode_standard_base64, sha256_hex};
use sorane_trust::trust_list::{
    AdditionalServiceInfo, CriteriaCombinator, QualificationCriteria, QualificationQualifier,
    QualificationRule, ServiceHistoryEntry, ServiceInformationExtensions, TrustListPointer,
    TrustListSnapshot, TrustServiceRecord,
};
use sorane_trust::x509::{X509CertSummary, parse_x509_der};

use crate::{
    error::GovXmlError,
    ir::{DocKind, GovDocument, KeyValue, TableSection},
    xml_util::{
        DEFAULT_MAX_FIELDS, ParsedXml, PreparedXml, child_text, collect_leaf_fields, collect_text,
        first_descendant_text, looks_like_xml, push_kv, sniff_head,
    },
};

const MAX_ROWS: usize = 300;
const MAX_TSL_POINTERS: usize = 512;
const MAX_TSL_SERVICES: usize = 4_096;
const MAX_HISTORY_ENTRIES_PER_SERVICE: usize = 64;
const MAX_CRITERIA_DEPTH: usize = 8;
const ETSI_TSL_NS: &str = "http://uri.etsi.org/02231/v2#";
const ETSI_ASIC_NS: &str = "http://uri.etsi.org/02918/v1.2.1#";

/// Pointer from a List of Trusted Lists (LOTL) to another national or regional trust list.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EtsiLotlPointer {
    /// Territory code (e.g. `"EU"`, `"JP"`, `"DE"`).
    pub territory: Option<String>,
    /// Scheme operator name.
    pub scheme_operator: Option<String>,
    /// Referenced trust list location URI.
    pub tsl_location: String,
    /// Declared MIME type.
    pub mime_type: Option<String>,
    /// Declared `TSLType` URI of the referenced trust list, when present in `AdditionalInformation`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tsl_type: Option<String>,
    /// Raw DER-encoded signer certificates authorized for the target trust list.
    #[serde(skip)]
    pub signer_cert_ders: Vec<Vec<u8>>,
}

/// Extracted trust service entry from an ETSI TS 119 612 `<TSPService>`.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EtsiTrustService {
    /// Trust Service Provider organization name.
    pub tsp_name: String,
    /// Service display name.
    pub service_name: String,
    /// Raw ETSI `ServiceTypeIdentifier` URI.
    pub service_type_uri: String,
    /// Human-readable decoded service category label.
    pub service_type_label: String,
    /// Raw ETSI `ServiceStatus` URI.
    pub status_uri: String,
    /// Human-readable decoded status label.
    pub status_label: String,
    /// True when the status represents a granted / active service.
    pub active: bool,
    /// ISO-8601 status starting timestamp.
    pub status_starting_time: Option<String>,
    /// Parsed X.509 certificate metadata summaries.
    pub cert_summaries: Vec<X509CertSummary>,
    /// Raw DER bytes of embedded `<X509Certificate>` digital identities.
    #[serde(skip)]
    pub cert_ders: Vec<Vec<u8>>,
    /// Structured `<ServiceInformationExtensions>` (ASI, Qualifications, TakenOverBy, etc.).
    #[serde(default)]
    pub extensions: ServiceInformationExtensions,
    /// Chronological `<ServiceHistory>` entries for historical / LTV qualification checks.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub history: Vec<ServiceHistoryEntry>,
}

/// Typed representation of a parsed ETSI TS 119 612 Trust Service Status List (TSL / LOTL).
#[non_exhaustive]
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct EtsiTrustList {
    /// TSL version identifier.
    pub tsl_version: Option<String>,
    /// Sequence number.
    pub sequence_number: Option<u64>,
    /// TSL type URI.
    pub tsl_type: Option<String>,
    /// Scheme operator name.
    pub scheme_operator: Option<String>,
    /// Territory code.
    pub territory: Option<String>,
    /// Issue date/time (ISO-8601).
    pub issue_date: Option<String>,
    /// Next scheduled update date/time (ISO-8601).
    pub next_update: Option<String>,
    /// LOTL pointers to other trust lists.
    pub pointers: Vec<EtsiLotlPointer>,
    /// Trust service records.
    pub services: Vec<EtsiTrustService>,
}

impl EtsiTrustList {
    /// Convert this parsed ETSI TS 119 612 XML list into a format-agnostic
    /// [`sorane_trust::TrustListSnapshot`] suitable for `VerifiedTrustList`, `TrustListPool`,
    /// and eIDAS qualification evaluation.
    ///
    /// Note: This conversion preserves only parsed structure. Callers MUST verify the TSL XML
    /// signature (for example via `verify_tsl_and_extract_trust`) before promoting the snapshot
    /// into a `VerifiedTrustList` or trusting extracted certificates.
    pub fn to_trust_list_snapshot(&self) -> TrustListSnapshot {
        let mut snapshot = TrustListSnapshot::default();
        snapshot.tsl_version = self.tsl_version.clone();
        snapshot.sequence_number = self.sequence_number;
        snapshot.tsl_type = self.tsl_type.clone();
        snapshot.scheme_operator = self.scheme_operator.clone();
        snapshot.territory = self.territory.clone();
        snapshot.issue_date = self.issue_date.clone();
        snapshot.next_update = self.next_update.clone();

        snapshot.pointers = self
            .pointers
            .iter()
            .map(|p| {
                let mut ptr = TrustListPointer::new(p.tsl_location.clone());
                ptr.territory = p.territory.clone();
                ptr.scheme_operator = p.scheme_operator.clone();
                ptr.mime_type = p.mime_type.clone();
                ptr.tsl_type = p.tsl_type.clone();
                ptr.signer_cert_ders = p.signer_cert_ders.clone();
                ptr
            })
            .collect();

        snapshot.services = self
            .services
            .iter()
            .map(|s| {
                let mut rec = TrustServiceRecord::new(
                    s.tsp_name.clone(),
                    s.service_name.clone(),
                    s.service_type_uri.clone(),
                    s.status_uri.clone(),
                    s.status_starting_time.clone(),
                    s.cert_ders.clone(),
                );
                rec.extensions = s.extensions.clone();
                rec.history = s.history.clone();
                rec
            })
            .collect();

        snapshot
    }

    /// Extract deduplicated DER certificates from active CA services (`CA/QC`, `CA/PKC`, `NationalRootCA-QC`).
    ///
    /// Callers MUST verify the TSL XML signature before trusting these anchors.
    pub fn granted_ca_ders(&self) -> Vec<Vec<u8>> {
        self.collect_active_ders(|svc| is_ca_service_uri(&svc.service_type_uri))
    }

    /// Extract deduplicated DER certificates from active TSA services (`TSA/QTST`, `TSA`).
    ///
    /// Callers MUST verify the TSL XML signature before trusting these anchors.
    pub fn granted_tsa_ders(&self) -> Vec<Vec<u8>> {
        self.collect_active_ders(|svc| is_tsa_service_uri(&svc.service_type_uri))
    }

    /// Extract all deduplicated DER certificates from active services.
    pub fn active_cert_ders(&self) -> Vec<Vec<u8>> {
        self.collect_active_ders(|_| true)
    }

    fn collect_active_ders<F>(&self, mut predicate: F) -> Vec<Vec<u8>>
    where
        F: FnMut(&EtsiTrustService) -> bool,
    {
        let mut out: Vec<Vec<u8>> = Vec::new();
        for svc in &self.services {
            if svc.active && predicate(svc) {
                for der in &svc.cert_ders {
                    if !out.iter().any(|existing| existing == der) {
                        out.push(der.clone());
                    }
                }
            }
        }
        out
    }
}

impl From<&EtsiTrustList> for TrustListSnapshot {
    fn from(value: &EtsiTrustList) -> Self {
        value.to_trust_list_snapshot()
    }
}

/// Return true if bytes represent an ETSI TS 119 612 TrustServiceStatusList or ETSI ASiC XML.
pub fn is_etsi_trust_xml(data: &[u8]) -> bool {
    if !looks_like_xml(data) {
        return false;
    }
    let head = sniff_head(data, 4096);
    is_tsl_head(&head) || is_asic_head(&head)
}

fn is_tsl_head(head: &str) -> bool {
    head.contains(ETSI_TSL_NS)
        || head.contains("<TrustServiceStatusList")
        || head.contains(":TrustServiceStatusList")
}

fn is_asic_head(head: &str) -> bool {
    head.contains(ETSI_ASIC_NS)
        || head.contains("<XAdESSignatures")
        || head.contains(":XAdESSignatures")
        || head.contains("<ASiCManifest")
        || head.contains(":ASiCManifest")
}

/// Parse an ETSI TS 119 612 Trust Service Status List XML into a typed [`EtsiTrustList`].
pub fn parse_etsi_trust_list(data: &[u8]) -> Result<EtsiTrustList, GovXmlError> {
    parse_etsi_trust_list_with_options(data, crate::xml_util::XmlParseOptions::default())
}

/// Strictly parse an ETSI TS 119 612 TSL XML (`DoctypePolicy::RejectAll`, strict encoding)
/// for cryptographic verification pipelines so parsing matches the signature verifier.
#[cfg(feature = "signature-verification")]
pub(crate) fn parse_etsi_trust_list_strict(data: &[u8]) -> Result<EtsiTrustList, GovXmlError> {
    parse_etsi_trust_list_with_options(data, crate::xml_util::XmlParseOptions::strict())
}

fn parse_etsi_trust_list_with_options(
    data: &[u8],
    options: crate::xml_util::XmlParseOptions,
) -> Result<EtsiTrustList, GovXmlError> {
    let prepared = PreparedXml::from_bytes_with_options(data, options)?;
    let parsed = prepared.parse_with_options(data, options)?;
    let root = parsed.root();
    if root.tag_name().name() != "TrustServiceStatusList" {
        return Err(GovXmlError::XmlParse(
            "expected <TrustServiceStatusList> root element".into(),
        ));
    }
    Ok(extract_tsl(root))
}

/// Inspect an ETSI TS 119 612 TSL / LOTL or ETSI ASiC XML document into a [`GovDocument`].
pub fn inspect(data: &[u8]) -> Result<GovDocument, GovXmlError> {
    let prepared = PreparedXml::from_bytes(data)?;
    let parsed = prepared.parse(data)?;
    inspect_parsed(&parsed)
}

/// Inspect a pre-parsed ETSI TS 119 612 TSL / LOTL or ETSI ASiC XML document.
pub(crate) fn inspect_parsed(parsed: &ParsedXml<'_>) -> Result<GovDocument, GovXmlError> {
    let root = parsed.root();
    let root_name = root.tag_name().name();
    let namespace = root.tag_name().namespace().map(str::to_owned);
    let stylesheet_href = parsed.stylesheet_href.map(str::to_owned);
    let signatures = parsed.signatures();

    let (title, metadata, sections) = if root_name == "TrustServiceStatusList" {
        inspect_tsl_doc(root)
    } else {
        inspect_asic_doc(root)
    };

    let fields = collect_leaf_fields(root, DEFAULT_MAX_FIELDS, false);

    Ok(GovDocument {
        kind: DocKind::EtsiTrustList,
        format_id: Some("etsi-trust-list".into()),
        title,
        root_element: root_name.to_owned(),
        namespace,
        stylesheet_href,
        metadata,
        sections,
        fields,
        package_entries: Vec::new(),
        signatures,
        preview_svg: None,
        diagnostics: Vec::new(),
    })
}

fn inspect_tsl_doc(root: Node<'_, '_>) -> (String, Vec<KeyValue>, Vec<TableSection>) {
    let tsl = extract_tsl(root);
    let is_lotl = tsl
        .tsl_type
        .as_deref()
        .is_some_and(|t| t.to_ascii_lowercase().contains("listofthelists"))
        || (!tsl.pointers.is_empty() && tsl.services.is_empty());

    let base_title = if is_lotl {
        "ETSI TS 119 612 トラストリスト一覧 (LOTL)"
    } else {
        "ETSI TS 119 612 トラストサービスステータスリスト (TSL)"
    };
    let title = match (tsl.territory.as_deref(), tsl.sequence_number) {
        (Some(terr), Some(seq)) => format!("{base_title}（{terr} / 第{seq}版）"),
        (Some(terr), None) => format!("{base_title}（{terr}）"),
        (None, Some(seq)) => format!("{base_title}（第{seq}版）"),
        (None, None) => base_title.to_owned(),
    };

    let mut metadata = Vec::new();
    push_kv(
        &mut metadata,
        "運営主体 (SchemeOperator)",
        tsl.scheme_operator.clone(),
    );
    push_kv(
        &mut metadata,
        "対象国・地域 (Territory)",
        tsl.territory.clone(),
    );
    push_kv(
        &mut metadata,
        "連番 (SequenceNumber)",
        tsl.sequence_number.map(|n| n.to_string()),
    );
    push_kv(&mut metadata, "TSL バージョン", tsl.tsl_version.clone());
    push_kv(&mut metadata, "TSL 種別", tsl.tsl_type.clone());
    push_kv(&mut metadata, "発行日時", tsl.issue_date.clone());
    push_kv(&mut metadata, "次回更新予定", tsl.next_update.clone());

    let active_ca = tsl.granted_ca_ders().len();
    let active_tsa = tsl.granted_tsa_ders().len();
    if !tsl.services.is_empty() {
        push_kv(
            &mut metadata,
            "収録サービス数",
            Some(tsl.services.len().to_string()),
        );
        push_kv(
            &mut metadata,
            "有効 CA / TSA 証明書数",
            Some(format!("CA: {active_ca} / TSA: {active_tsa}")),
        );
    }
    if !tsl.pointers.is_empty() {
        push_kv(
            &mut metadata,
            "参照先 TSL ポインタ数",
            Some(tsl.pointers.len().to_string()),
        );
    }

    let mut sections = Vec::new();
    if !tsl.pointers.is_empty() {
        let rows = tsl
            .pointers
            .iter()
            .take(MAX_ROWS)
            .map(|p| {
                vec![
                    p.territory.clone().unwrap_or_else(|| "-".into()),
                    p.scheme_operator.clone().unwrap_or_else(|| "-".into()),
                    p.tsl_location.clone(),
                    p.mime_type.clone().unwrap_or_else(|| "-".into()),
                    p.signer_cert_ders.len().to_string(),
                ]
            })
            .collect();
        sections.push(TableSection {
            title: "参照先トラストリスト一覧 (PointersToOtherTSL)".into(),
            headers: vec![
                "国・地域".into(),
                "運営主体".into(),
                "TSL ロケーション".into(),
                "MIME 型".into(),
                "署名証明書数".into(),
            ],
            rows,
        });
    }

    if !tsl.services.is_empty() {
        let rows = tsl
            .services
            .iter()
            .take(MAX_ROWS)
            .map(|s| {
                let cert_hint = match (s.cert_summaries.first(), s.cert_ders.first()) {
                    (Some(c), Some(der)) => {
                        let subj = c
                            .subject_cn
                            .as_deref()
                            .or(c.subject.as_deref())
                            .unwrap_or("-");
                        let digest = sha256_hex(der);
                        format!("{subj} ({})", &digest[..digest.len().min(12)])
                    }
                    (None, Some(der)) => {
                        let digest = sha256_hex(der);
                        format!(
                            "{} 件 ({})",
                            s.cert_ders.len(),
                            &digest[..digest.len().min(12)]
                        )
                    }
                    _ => format!("{} 件", s.cert_ders.len()),
                };
                vec![
                    s.tsp_name.clone(),
                    s.service_name.clone(),
                    s.service_type_label.clone(),
                    s.status_label.clone(),
                    s.status_starting_time.clone().unwrap_or_else(|| "-".into()),
                    cert_hint,
                ]
            })
            .collect();
        sections.push(TableSection {
            title: "トラストサービス一覧 (TrustServiceProviderList)".into(),
            headers: vec![
                "事業者 (TSP)".into(),
                "サービス名".into(),
                "サービス種別".into(),
                "ステータス".into(),
                "適用開始日時".into(),
                "証明書 (Subject / SHA-256)".into(),
            ],
            rows,
        });
    }

    (title, metadata, sections)
}

fn inspect_asic_doc(root: Node<'_, '_>) -> (String, Vec<KeyValue>, Vec<TableSection>) {
    let root_name = root.tag_name().name();
    let title = if root_name == "ASiCManifest" {
        "ETSI ASiC-E マニフェスト XML (ASiCManifest)".to_owned()
    } else {
        "ETSI ASiC-E / ASiC-S XAdES 署名コンテナ XML (XAdESSignatures)".to_owned()
    };

    let mut metadata = Vec::new();
    let sig_count = root
        .descendants()
        .filter(|n| n.is_element() && n.tag_name().name() == "Signature")
        .count();
    push_kv(
        &mut metadata,
        "署名要素数 (ds:Signature)",
        Some(sig_count.to_string()),
    );
    if let Some(sig_ref) = root
        .descendants()
        .find(|n| n.is_element() && n.tag_name().name() == "SigReference")
    {
        push_kv(
            &mut metadata,
            "署名ファイル参照 (SigReference)",
            sig_ref.attribute("URI").map(str::to_owned),
        );
        push_kv(
            &mut metadata,
            "署名 MIME 型",
            sig_ref.attribute("MimeType").map(str::to_owned),
        );
    }

    let mut sections = Vec::new();
    let mut obj_rows = Vec::new();
    for obj in root
        .descendants()
        .filter(|n| n.is_element() && n.tag_name().name() == "DataObjectReference")
        .take(MAX_ROWS)
    {
        let uri = obj.attribute("URI").unwrap_or("-").to_owned();
        let mime = obj.attribute("MimeType").unwrap_or("-").to_owned();
        let alg = obj
            .descendants()
            .find(|n| n.is_element() && n.tag_name().name() == "DigestMethod")
            .and_then(|n| n.attribute("Algorithm"))
            .unwrap_or("-")
            .to_owned();
        let digest = first_descendant_text(obj, &["DigestValue"]).unwrap_or_else(|| "-".into());
        obj_rows.push(vec![uri, mime, alg, digest]);
    }
    if !obj_rows.is_empty() {
        sections.push(TableSection {
            title: "署名対象データ一覧 (DataObjectReference)".into(),
            headers: vec![
                "対象 URI".into(),
                "MIME 型".into(),
                "ダイジェスト方式".into(),
                "ダイジェスト値".into(),
            ],
            rows: obj_rows,
        });
    }

    (title, metadata, sections)
}

fn is_tsl_elem(node: Node<'_, '_>, local: &str) -> bool {
    node.is_element()
        && node.tag_name().name() == local
        && node
            .tag_name()
            .namespace()
            .is_none_or(|ns| ns == ETSI_TSL_NS || ns.starts_with("http://uri.etsi.org/02231/"))
}

fn is_inside_signature(node: Node<'_, '_>) -> bool {
    node.ancestors().any(|anc| {
        anc.is_element()
            && anc.tag_name().name() == "Signature"
            && anc
                .tag_name()
                .namespace()
                .is_none_or(|ns| ns == crate::xml_util::XMLDSIG_NS)
    })
}

fn extract_tsl(root: Node<'_, '_>) -> EtsiTrustList {
    let mut tsl = EtsiTrustList::default();
    if let Some(scheme_info) = root
        .children()
        .find(|n| is_tsl_elem(*n, "SchemeInformation"))
    {
        tsl.tsl_version = child_text(scheme_info, "TSLVersionIdentifier").map(str::to_owned);
        tsl.sequence_number =
            child_text(scheme_info, "TSLSequenceNumber").and_then(|s| s.trim().parse::<u64>().ok());
        tsl.tsl_type = child_text(scheme_info, "TSLType").map(str::to_owned);
        tsl.territory = child_text(scheme_info, "SchemeTerritory").map(str::to_owned);
        tsl.issue_date = child_text(scheme_info, "ListIssueDateTime").map(str::to_owned);
        tsl.next_update = scheme_info
            .children()
            .find(|n| is_tsl_elem(*n, "NextUpdate"))
            .and_then(|nu| first_descendant_text(nu, &["dateTime"]));
        tsl.scheme_operator = scheme_info
            .children()
            .find(|n| is_tsl_elem(*n, "SchemeOperatorName"))
            .and_then(pick_international_name);

        for pointers_list in scheme_info
            .children()
            .filter(|n| is_tsl_elem(*n, "PointersToOtherTSL"))
        {
            for ptr in pointers_list
                .children()
                .filter(|n| is_tsl_elem(*n, "OtherTSLPointer") && !is_inside_signature(*n))
            {
                if tsl.pointers.len() >= MAX_TSL_POINTERS {
                    break;
                }
                let location = child_text(ptr, "TSLLocation")
                    .unwrap_or_default()
                    .to_owned();
                if location.is_empty() {
                    continue;
                }
                let territory = first_descendant_text(ptr, &["SchemeTerritory"]);
                let operator = ptr
                    .descendants()
                    .find(|n| {
                        n.is_element()
                            && n.tag_name().name() == "SchemeOperatorName"
                            && !is_inside_signature(*n)
                    })
                    .and_then(pick_international_name);
                let mime_type = first_descendant_text(ptr, &["MimeType"]);
                let tsl_type = first_descendant_text(ptr, &["TSLType"]);
                let signer_cert_ders = collect_x509_ders(ptr);
                tsl.pointers.push(EtsiLotlPointer {
                    territory,
                    scheme_operator: operator,
                    tsl_location: location,
                    mime_type,
                    tsl_type,
                    signer_cert_ders,
                });
            }
        }
    }

    for tsp_list in root
        .children()
        .filter(|n| is_tsl_elem(*n, "TrustServiceProviderList"))
    {
        for tsp in tsp_list
            .children()
            .filter(|n| is_tsl_elem(*n, "TrustServiceProvider") && !is_inside_signature(*n))
        {
            if tsl.services.len() >= MAX_TSL_SERVICES {
                break;
            }
            let tsp_name = tsp
                .children()
                .find(|n| is_tsl_elem(*n, "TSPInformation"))
                .and_then(|info| info.children().find(|n| is_tsl_elem(*n, "TSPName")))
                .and_then(pick_international_name)
                .unwrap_or_else(|| "-".into());

            for services_container in tsp.children().filter(|n| is_tsl_elem(*n, "TSPServices")) {
                for svc in services_container
                    .children()
                    .filter(|n| is_tsl_elem(*n, "TSPService") && !is_inside_signature(*n))
                {
                    if tsl.services.len() >= MAX_TSL_SERVICES {
                        break;
                    }
                    let info = svc
                        .children()
                        .find(|n| is_tsl_elem(*n, "ServiceInformation"))
                        .unwrap_or(svc);
                    let service_type_uri = child_text(info, "ServiceTypeIdentifier")
                        .unwrap_or_default()
                        .to_owned();
                    let service_name = info
                        .children()
                        .find(|n| is_tsl_elem(*n, "ServiceName"))
                        .and_then(pick_international_name)
                        .unwrap_or_else(|| "-".into());
                    let status_uri = child_text(info, "ServiceStatus")
                        .unwrap_or_default()
                        .to_owned();
                    let status_starting_time =
                        child_text(info, "StatusStartingTime").map(str::to_owned);
                    let cert_ders = collect_x509_ders(info);
                    let cert_summaries = cert_ders
                        .iter()
                        .filter_map(|der| parse_x509_der(der))
                        .collect();
                    let extensions = parse_service_extensions(info);
                    let history = parse_service_history(svc);

                    tsl.services.push(EtsiTrustService {
                        tsp_name: tsp_name.clone(),
                        service_name,
                        service_type_label: decode_service_type_uri(&service_type_uri).to_owned(),
                        service_type_uri,
                        status_label: decode_status_uri(&status_uri).to_owned(),
                        active: is_active_status_uri(&status_uri),
                        status_uri,
                        status_starting_time,
                        cert_summaries,
                        cert_ders,
                        extensions,
                        history,
                    });
                }
            }
        }
    }

    tsl
}

fn parse_service_extensions(scope: Node<'_, '_>) -> ServiceInformationExtensions {
    let mut ext = ServiceInformationExtensions::default();
    let Some(ext_container) = scope
        .children()
        .find(|n| n.is_element() && n.tag_name().name() == "ServiceInformationExtensions")
    else {
        return ext;
    };

    for node in ext_container.descendants().filter(|n| n.is_element()) {
        match node.tag_name().name() {
            "AdditionalServiceInformation" => {
                if let Some(uri) = first_descendant_text(node, &["URI"]) {
                    ext.additional_service_information
                        .push(AdditionalServiceInfo::from_etsi_uri(&uri));
                }
            }
            "ExpiredCertsRevocationInfo" => {
                let text = collect_text(node);
                if !text.is_empty() {
                    ext.expired_certs_revocation_info = Some(text);
                }
            }
            "TakenOverBy" => {
                let name = node
                    .descendants()
                    .find(|n| n.is_element() && n.tag_name().name() == "TSPName")
                    .and_then(pick_international_name)
                    .or_else(|| first_descendant_text(node, &["URI"]));
                if let Some(val) = name {
                    ext.taken_over_by = Some(val);
                }
            }
            "QualificationElement" => {
                if let Some(rule) = parse_qualification_element(node) {
                    ext.qualifications.push(rule);
                }
            }
            _ => {}
        }
    }
    ext
}

fn parse_qualification_element(element: Node<'_, '_>) -> Option<QualificationRule> {
    let mut qualifiers = Vec::new();
    for q in element
        .descendants()
        .filter(|n| n.is_element() && n.tag_name().name() == "Qualifier")
    {
        if let Some(uri) = q.attribute("uri").or_else(|| q.attribute("URI")) {
            qualifiers.push(QualificationQualifier::from_etsi_uri(uri));
        }
    }
    let criteria_node = element
        .children()
        .find(|n| n.is_element() && n.tag_name().name() == "CriteriaList")?;
    let criteria = parse_qualification_criteria(criteria_node, 0);
    Some(QualificationRule {
        qualifiers,
        criteria,
    })
}

fn parse_qualification_criteria(node: Node<'_, '_>, depth: usize) -> QualificationCriteria {
    let combinator = match node.attribute("assert").unwrap_or("all") {
        "atLeastOne" => CriteriaCombinator::AtLeastOne,
        "none" => CriteriaCombinator::None,
        _ => CriteriaCombinator::All,
    };
    let mut criteria = QualificationCriteria {
        combinator,
        policy_sets: Vec::new(),
        key_usage_bits: Vec::new(),
        asserted_oids: Vec::new(),
        nested: Vec::new(),
    };
    if depth >= MAX_CRITERIA_DEPTH {
        return criteria;
    }

    for child in node.children().filter(|n| n.is_element()) {
        match child.tag_name().name() {
            "PolicySet" => {
                let mut oids = Vec::new();
                for id in child
                    .descendants()
                    .filter(|n| n.is_element() && n.tag_name().name() == "Identifier")
                {
                    let raw = collect_text(id);
                    let trimmed = raw
                        .trim()
                        .strip_prefix("urn:oid:")
                        .unwrap_or_else(|| raw.trim());
                    if !trimmed.is_empty() {
                        oids.push(trimmed.to_owned());
                    }
                }
                if !oids.is_empty() {
                    criteria.policy_sets.push(oids);
                }
            }
            "KeyUsage" => {
                for bit in child
                    .descendants()
                    .filter(|n| n.is_element() && n.tag_name().name() == "KeyUsageBit")
                {
                    if let Some(name) = bit.attribute("name") {
                        let expected = collect_text(bit).trim().eq_ignore_ascii_case("true");
                        criteria.key_usage_bits.push((name.to_owned(), expected));
                    }
                }
            }
            "OtherCriteriaList" => {
                for id in child
                    .descendants()
                    .filter(|n| n.is_element() && n.tag_name().name() == "Identifier")
                {
                    let raw = collect_text(id);
                    let trimmed = raw
                        .trim()
                        .strip_prefix("urn:oid:")
                        .unwrap_or_else(|| raw.trim());
                    if !trimmed.is_empty() {
                        criteria.asserted_oids.push(trimmed.to_owned());
                    }
                }
            }
            "CriteriaList" => {
                criteria
                    .nested
                    .push(parse_qualification_criteria(child, depth + 1));
            }
            _ => {}
        }
    }
    criteria
}

fn parse_service_history(svc: Node<'_, '_>) -> Vec<ServiceHistoryEntry> {
    let Some(history_container) = svc
        .children()
        .find(|n| n.is_element() && n.tag_name().name() == "ServiceHistory")
    else {
        return Vec::new();
    };

    let mut entries = Vec::new();
    for inst in history_container
        .children()
        .filter(|n| n.is_element() && n.tag_name().name() == "ServiceHistoryInstance")
        .take(MAX_HISTORY_ENTRIES_PER_SERVICE)
    {
        let service_type_uri = child_text(inst, "ServiceTypeIdentifier")
            .unwrap_or_default()
            .to_owned();
        let status_uri = child_text(inst, "ServiceStatus")
            .unwrap_or_default()
            .to_owned();
        let Some(starting_time) = child_text(inst, "StatusStartingTime").map(str::to_owned) else {
            continue;
        };
        let mut entry = ServiceHistoryEntry::new(service_type_uri, status_uri, starting_time);
        entry.extensions = parse_service_extensions(inst);
        entries.push(entry);
    }
    entries
}

fn pick_international_name(container: Node<'_, '_>) -> Option<String> {
    let mut first = None;
    for name in container
        .children()
        .filter(|n| n.is_element() && n.tag_name().name() == "Name")
    {
        let text = collect_text(name);
        if text.is_empty() {
            continue;
        }
        let lang = name
            .attributes()
            .find(|a| a.name() == "lang")
            .map(|a| a.value());
        if matches!(lang, Some("ja" | "ja-JP")) {
            return Some(text);
        }
        if first.is_none() || matches!(lang, Some("en")) {
            first = Some(text);
        }
    }
    first
}

fn collect_x509_ders(scope: Node<'_, '_>) -> Vec<Vec<u8>> {
    let mut ders = Vec::new();
    for cert_node in scope
        .descendants()
        .filter(|n| n.is_element() && n.tag_name().name() == "X509Certificate")
    {
        let raw = collect_text(cert_node);
        let compact: String = raw.chars().filter(|c| !c.is_ascii_whitespace()).collect();
        if let Some(der) = decode_standard_base64(&compact)
            && !der.is_empty()
        {
            ders.push(der);
        }
    }
    ders
}

fn is_ca_service_uri(uri: &str) -> bool {
    let trimmed = uri.trim();
    trimmed.ends_with("/CA/QC")
        || trimmed.ends_with("/CA/PKC")
        || trimmed.ends_with("/NationalRootCA-QC")
}

fn is_tsa_service_uri(uri: &str) -> bool {
    uri.trim().contains("/TSA")
}

fn is_active_status_uri(uri: &str) -> bool {
    let lower = uri.trim().to_ascii_lowercase();
    lower.ends_with("/granted")
        || lower.ends_with("/recognisedatnationallevel")
        || lower.ends_with("/recognizedatnationallevel")
        || lower.ends_with("/accredited")
        || lower.ends_with("/undersupervision")
}

fn decode_service_type_uri(uri: &str) -> &'static str {
    let trimmed = uri.trim();
    if trimmed.ends_with("/CA/QC") {
        "適格電子証明書発行局 (CA/QC)"
    } else if trimmed.ends_with("/CA/PKC") {
        "公開鍵認証局 (CA/PKC)"
    } else if trimmed.ends_with("/TSA/QTST") {
        "適格タイムスタンプ局 (TSA/QTST)"
    } else if trimmed.contains("/TSA") {
        "タイムスタンプ局 (TSA)"
    } else if trimmed.contains("/QESValidation") {
        "適格検証サービス (QESValidation)"
    } else if trimmed.contains("/Certstatus/OCSP") {
        "OCSP レスポンダー"
    } else if trimmed.contains("/Certstatus/CRL") {
        "CRL 発行局"
    } else if trimmed.ends_with("/EAA/Q") {
        "適格属性証明発行者 (QEAA)"
    } else if trimmed.ends_with("/EAA") {
        "属性証明発行者 (EAA)"
    } else if trimmed.ends_with("/NationalRootCA-QC") {
        "国家ルート認証局 (NationalRootCA-QC)"
    } else {
        "その他トラストサービス"
    }
}

fn decode_status_uri(uri: &str) -> &'static str {
    let lower = uri.trim().to_ascii_lowercase();
    if lower.ends_with("/granted") {
        "認定済 (granted)"
    } else if lower.ends_with("/recognisedatnationallevel")
        || lower.ends_with("/recognizedatnationallevel")
    {
        "国内認定 (recognised)"
    } else if lower.ends_with("/accredited") {
        "認定 (accredited)"
    } else if lower.ends_with("/undersupervision") {
        "監督下 (under supervision)"
    } else if lower.ends_with("/withdrawn") {
        "取消・終了 (withdrawn)"
    } else if lower.ends_with("/deprecatedatnationallevel") {
        "非推奨 (deprecated)"
    } else if lower.ends_with("/supervisionceased") || lower.ends_with("/supervisionrevoked") {
        "監督終了・取消"
    } else {
        "その他"
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_etsi_tsl_and_filters_active_ca_and_tsa_ders() {
        let xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<TrustServiceStatusList xmlns="http://uri.etsi.org/02231/v2#" TSLTag="http://uri.etsi.org/19612/TSLTag">
  <SchemeInformation>
    <TSLVersionIdentifier>5</TSLVersionIdentifier>
    <TSLSequenceNumber>42</TSLSequenceNumber>
    <TSLType>http://uri.etsi.org/TrstSvc/TrustedList/TSLType/EUgeneric</TSLType>
    <SchemeOperatorName>
      <Name xml:lang="en">Japan Trust Authority</Name>
      <Name xml:lang="ja">日本トラスト認証基盤</Name>
    </SchemeOperatorName>
    <SchemeTerritory>JP</SchemeTerritory>
    <ListIssueDateTime>2026-12-01T00:00:00Z</ListIssueDateTime>
    <NextUpdate><dateTime>2027-06-01T00:00:00Z</dateTime></NextUpdate>
  </SchemeInformation>
  <TrustServiceProviderList>
    <TrustServiceProvider>
      <TSPInformation>
        <TSPName><Name xml:lang="ja">テスト認定認証局</Name></TSPName>
      </TSPInformation>
      <TSPServices>
        <TSPService>
          <ServiceInformation>
            <ServiceTypeIdentifier>http://uri.etsi.org/TrstSvc/Svctype/CA/QC</ServiceTypeIdentifier>
            <ServiceName><Name xml:lang="ja">適格署名CA</Name></ServiceName>
            <ServiceDigitalIdentity>
              <DigitalId><X509Certificate>MAMB</X509Certificate></DigitalId>
            </ServiceDigitalIdentity>
            <ServiceStatus>http://uri.etsi.org/TrstSvc/TrustedList/Svcstatus/granted</ServiceStatus>
            <StatusStartingTime>2025-04-01T00:00:00Z</StatusStartingTime>
          </ServiceInformation>
        </TSPService>
        <TSPService>
          <ServiceInformation>
            <ServiceTypeIdentifier>http://uri.etsi.org/TrstSvc/Svctype/CA/QC</ServiceTypeIdentifier>
            <ServiceName><Name xml:lang="ja">旧CA</Name></ServiceName>
            <ServiceDigitalIdentity>
              <DigitalId><X509Certificate>MAMC</X509Certificate></DigitalId>
            </ServiceDigitalIdentity>
            <ServiceStatus>http://uri.etsi.org/TrstSvc/TrustedList/Svcstatus/withdrawn</ServiceStatus>
            <StatusStartingTime>2024-04-01T00:00:00Z</StatusStartingTime>
          </ServiceInformation>
        </TSPService>
        <TSPService>
          <ServiceInformation>
            <ServiceTypeIdentifier>http://uri.etsi.org/TrstSvc/Svctype/TSA/QTST</ServiceTypeIdentifier>
            <ServiceName><Name xml:lang="ja">認定時刻認証局</Name></ServiceName>
            <ServiceDigitalIdentity>
              <DigitalId><X509Certificate>MAMD</X509Certificate></DigitalId>
            </ServiceDigitalIdentity>
            <ServiceStatus>http://uri.etsi.org/TrstSvc/TrustedList/Svcstatus/granted</ServiceStatus>
            <StatusStartingTime>2025-04-01T00:00:00Z</StatusStartingTime>
          </ServiceInformation>
        </TSPService>
      </TSPServices>
    </TrustServiceProvider>
  </TrustServiceProviderList>
</TrustServiceStatusList>"#.as_bytes();

        assert!(is_etsi_trust_xml(xml));
        let tsl = parse_etsi_trust_list(xml).expect("parse tsl");
        assert_eq!(tsl.territory.as_deref(), Some("JP"));
        assert_eq!(tsl.sequence_number, Some(42));
        assert_eq!(tsl.services.len(), 3);
        assert_eq!(tsl.granted_ca_ders().len(), 1);
        assert_eq!(tsl.granted_tsa_ders().len(), 1);

        let doc = inspect(xml).expect("inspect tsl");
        assert_eq!(doc.kind, DocKind::EtsiTrustList);
        assert!(doc.title.contains("JP"));
        assert_eq!(doc.sections.len(), 1);
        assert_eq!(doc.sections[0].rows.len(), 3);
    }

    #[test]
    fn detects_and_inspects_asic_manifest() {
        let xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<asic:ASiCManifest xmlns:asic="http://uri.etsi.org/02918/v1.2.1#" xmlns:ds="http://www.w3.org/2000/09/xmldsig#">
  <asic:SigReference URI="META-INF/signature001.p7s" MimeType="application/x-pkcs7-signature"/>
  <asic:DataObjectReference URI="document.pdf" MimeType="application/pdf">
    <ds:DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"/>
    <ds:DigestValue>47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU=</ds:DigestValue>
  </asic:DataObjectReference>
</asic:ASiCManifest>"#.as_bytes();

        assert!(is_etsi_trust_xml(xml));
        let doc = inspect(xml).expect("inspect asic");
        assert_eq!(doc.kind, DocKind::EtsiTrustList);
        assert!(doc.title.contains("ASiC-E"));
        assert_eq!(doc.sections.len(), 1);
        assert_eq!(doc.sections[0].rows[0][0], "document.pdf");
    }
}
