// SPDX-License-Identifier: MIT OR Apache-2.0

//! ETSI TS 119 102-2 v1.3.1 XML `<ValidationReport>` serializer for `sorane_trust::eidas`
//! validation results.
//!
//! Produces a standards-aligned, strictly XML-escaped, deterministic `<vr:ValidationReport>`
//! document (`http://uri.etsi.org/19102/v1.2.1#`) directly from one or more
//! [`EidasValidationReport`] records without requiring external XML writers or time crates.

use std::fmt::Write as _;

use serde::Deserialize;
use sorane_trust::eidas::{
    CertificateQualification, EidasValidationReport, EtsiMainIndication, EtsiSubIndication,
    QscdStatus, SignatureQualification, TimestampQualification,
};

use crate::{error::GovXmlError, xml_util::escape_xml};

/// ETSI TS 119 102-2 Validation Report XML namespace URI.
pub const ETSI_VR_NS: &str = "http://uri.etsi.org/19102/v1.2.1#";
/// W3C XMLDSig namespace URI used for `<ds:DigestMethod>` / `<ds:DigestValue>`.
const XMLDSIG_NS: &str = "http://www.w3.org/2000/09/xmldsig#";
/// W3C SHA-256 DigestMethod algorithm URI.
const SHA256_ALG_URI: &str = "http://www.w3.org/2001/04/xmlenc#sha256";
/// ETSI TS 119 102-2 Proof-of-Existence type URI for validation-time / timestamp PoE.
const POE_VALIDATION_URI: &str = "http://uri.etsi.org/19102/v1.2.1#POE-validation";
const POE_PROVIDED_URI: &str = "http://uri.etsi.org/19102/v1.2.1#POE-provided";

/// Input record for rendering one `<vr:SignatureValidationReport>` inside an
/// ETSI TS 119 102-2 `<vr:ValidationReport>`.
#[non_exhaustive]
#[derive(Debug, Clone)]
pub struct EtsiSignatureReportEntry<'a> {
    /// Optional signature identifier (`Id` attribute, CMS entry path, PDF object ref, or JAdES `kid`).
    pub signature_id: Option<&'a str>,
    /// Optional display name or container path of the validated document.
    pub document_name: Option<&'a str>,
    /// Optional lowercase hex SHA-256 digest of the signed document bytes.
    pub document_sha256_hex: Option<&'a str>,
    /// Optional lowercase hex SHA-256 digest of the matched signing certificate DER.
    pub signer_cert_sha256_hex: Option<&'a str>,
    /// Optional signature format descriptor (e.g. `"XAdES"`, `"CAdES"`, `"PAdES"`, `"JAdES"`).
    pub signature_format: Option<&'a str>,
    /// Optional evaluation clock timestamp in UTC Unix seconds (defaults to `best_signature_time_unix`).
    pub validation_time_unix: Option<u64>,
    /// Structured eIDAS validation report produced by `sorane-trust`.
    pub report: &'a EidasValidationReport,
}

impl<'a> EtsiSignatureReportEntry<'a> {
    /// Create a minimal entry wrapping an [`EidasValidationReport`].
    pub fn new(report: &'a EidasValidationReport) -> Self {
        Self {
            signature_id: None,
            document_name: None,
            document_sha256_hex: None,
            signer_cert_sha256_hex: None,
            signature_format: None,
            validation_time_unix: None,
            report,
        }
    }

    /// Attach a signature identifier.
    pub fn with_signature_id(mut self, id: &'a str) -> Self {
        self.signature_id = Some(id);
        self
    }

    /// Attach the validated document name / path.
    pub fn with_document_name(mut self, name: &'a str) -> Self {
        self.document_name = Some(name);
        self
    }

    /// Attach the lowercase hex SHA-256 digest of the signed document.
    pub fn with_document_sha256_hex(mut self, sha256_hex: &'a str) -> Self {
        self.document_sha256_hex = Some(sha256_hex);
        self
    }

    /// Attach the lowercase hex SHA-256 digest of the signing certificate DER.
    pub fn with_signer_cert_sha256_hex(mut self, sha256_hex: &'a str) -> Self {
        self.signer_cert_sha256_hex = Some(sha256_hex);
        self
    }

    /// Attach the signature format label (`XAdES`, `CAdES`, `PAdES`, `JAdES`, etc.).
    pub fn with_signature_format(mut self, format: &'a str) -> Self {
        self.signature_format = Some(format);
        self
    }

    /// Attach the validation clock timestamp in UTC Unix seconds.
    pub fn with_validation_time_unix(mut self, unix_seconds: u64) -> Self {
        self.validation_time_unix = Some(unix_seconds);
        self
    }
}

/// Map [`EtsiMainIndication`] to its normative ETSI EN 319 102-1 / TS 119 102-2 URN.
pub fn main_indication_uri(indication: EtsiMainIndication) -> &'static str {
    match indication {
        EtsiMainIndication::TotalPassed => "urn:etsi:019102:mainindication:total-passed",
        EtsiMainIndication::TotalFailed => "urn:etsi:019102:mainindication:total-failed",
        EtsiMainIndication::Indeterminate => "urn:etsi:019102:mainindication:indeterminate",
        _ => "urn:etsi:019102:mainindication:indeterminate",
    }
}

/// Map [`EtsiSubIndication`] to its normative ETSI EN 319 102-1 / TS 119 102-2 URN.
pub fn sub_indication_uri(indication: EtsiSubIndication) -> &'static str {
    match indication {
        EtsiSubIndication::FormatFailure => "urn:etsi:019102:subindication:FORMAT_FAILURE",
        EtsiSubIndication::HashFailure => "urn:etsi:019102:subindication:HASH_FAILURE",
        EtsiSubIndication::SigCryptoFailure => "urn:etsi:019102:subindication:SIG_CRYPTO_FAILURE",
        EtsiSubIndication::Revoked => "urn:etsi:019102:subindication:REVOKED",
        EtsiSubIndication::OutOfBoundsNoPoe => "urn:etsi:019102:subindication:OUT_OF_BOUNDS_NO_POE",
        EtsiSubIndication::NotYetValid => "urn:etsi:019102:subindication:NOT_YET_VALID",
        EtsiSubIndication::NoCertificateChainFound => {
            "urn:etsi:019102:subindication:NO_CERTIFICATE_CHAIN_FOUND"
        }
        EtsiSubIndication::CertificateChainGeneralFailure => {
            "urn:etsi:019102:subindication:CERTIFICATE_CHAIN_GENERAL_FAILURE"
        }
        EtsiSubIndication::RevocationOutOfBoundsNoPoe => {
            "urn:etsi:019102:subindication:REVOCATION_OUT_OF_BOUNDS_NO_POE"
        }
        EtsiSubIndication::CryptoConstraintsFailure => {
            "urn:etsi:019102:subindication:CRYPTO_CONSTRAINTS_FAILURE"
        }
        EtsiSubIndication::CryptoConstraintsFailureNoPoe => {
            "urn:etsi:019102:subindication:CRYPTO_CONSTRAINTS_FAILURE_NO_POE"
        }
        EtsiSubIndication::NoPoe => "urn:etsi:019102:subindication:NO_POE",
        EtsiSubIndication::TryLater => "urn:etsi:019102:subindication:TRY_LATER",
        EtsiSubIndication::Generic => "urn:etsi:019102:subindication:GENERIC",
        _ => "urn:etsi:019102:subindication:GENERIC",
    }
}

/// Map [`SignatureQualification`] to its ETSI TS 119 172-4 / TS 119 102-2 qualification URN.
pub fn signature_qualification_uri(qual: SignatureQualification) -> &'static str {
    match qual {
        SignatureQualification::Qes => "urn:etsi:019102:signature-qualification:QESig",
        SignatureQualification::Qeseal => "urn:etsi:019102:signature-qualification:QESeal",
        SignatureQualification::AdesQcESig => "urn:etsi:019102:signature-qualification:AdESig-QC",
        SignatureQualification::AdesQcESeal => "urn:etsi:019102:signature-qualification:AdESeal-QC",
        SignatureQualification::AdesESig => "urn:etsi:019102:signature-qualification:AdESig",
        SignatureQualification::AdesESeal => "urn:etsi:019102:signature-qualification:AdESeal",
        SignatureQualification::Ades => "urn:etsi:019102:signature-qualification:AdES",
        SignatureQualification::NotAdes => "urn:etsi:019102:signature-qualification:NotAdES",
        SignatureQualification::Indeterminate => {
            "urn:etsi:019102:signature-qualification:Indeterminate"
        }
        _ => "urn:etsi:019102:signature-qualification:Indeterminate",
    }
}

fn cert_qualification_code(qual: CertificateQualification) -> &'static str {
    match qual {
        CertificateQualification::QcForESig => "qc-for-esig",
        CertificateQualification::QcForESeal => "qc-for-eseal",
        CertificateQualification::Qwac => "qwac",
        CertificateQualification::NotQualified => "not-qualified",
        CertificateQualification::Indeterminate => "indeterminate",
        _ => "indeterminate",
    }
}

fn qscd_status_code(qscd: QscdStatus) -> &'static str {
    match qscd {
        QscdStatus::WithQscd => "with-qscd",
        QscdStatus::ManagedOnBehalf => "managed-on-behalf",
        QscdStatus::NoQscd => "no-qscd",
        QscdStatus::Unknown => "unknown",
        _ => "unknown",
    }
}

fn timestamp_qualification_code(qual: TimestampQualification) -> &'static str {
    match qual {
        TimestampQualification::Qtst => "QTST",
        TimestampQualification::Tst => "TST",
        TimestampQualification::Indeterminate => "Indeterminate",
        _ => "Indeterminate",
    }
}

/// Render a single [`EtsiSignatureReportEntry`] as an ETSI TS 119 102-2 XML `<vr:ValidationReport>`.
pub fn render_single_etsi_validation_report_xml(entry: &EtsiSignatureReportEntry<'_>) -> String {
    render_etsi_validation_report_xml(std::slice::from_ref(entry))
}

/// Render one or more [`EtsiSignatureReportEntry`] items into an ETSI TS 119 102-2 v1.3.1
/// XML `<vr:ValidationReport>` document.
pub fn render_etsi_validation_report_xml(entries: &[EtsiSignatureReportEntry<'_>]) -> String {
    let mut xml = String::with_capacity(1024 + entries.len() * 1024);
    xml.push_str("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n");
    let _ = writeln!(
        xml,
        "<vr:ValidationReport xmlns:vr=\"{ETSI_VR_NS}\" xmlns:ds=\"{XMLDSIG_NS}\">"
    );

    for (idx, entry) in entries.iter().enumerate() {
        let sig_id_owned;
        let sig_id = match entry.signature_id {
            Some(id) if !id.trim().is_empty() => id.trim(),
            _ => {
                sig_id_owned = format!("sig-{}", idx + 1);
                &sig_id_owned
            }
        };
        let report = entry.report;
        let val_time = entry
            .validation_time_unix
            .unwrap_or(report.best_signature_time_unix);
        let poe_type = if report.timestamp_qualification.is_some() {
            POE_PROVIDED_URI
        } else {
            POE_VALIDATION_URI
        };

        xml.push_str("  <vr:SignatureValidationReport>\n");

        // <vr:SignatureIdentifier>
        let _ = writeln!(
            xml,
            "    <vr:SignatureIdentifier id=\"{}\">",
            escape_xml_attr(sig_id)
        );
        if let Some(cert_hex) = entry.signer_cert_sha256_hex
            && let Some(b64) = hex_to_base64(cert_hex)
        {
            xml.push_str("      <vr:DigestAlgAndValue>\n");
            let _ = writeln!(
                xml,
                "        <ds:DigestMethod Algorithm=\"{SHA256_ALG_URI}\"/>"
            );
            let _ = writeln!(xml, "        <ds:DigestValue>{b64}</ds:DigestValue>");
            xml.push_str("      </vr:DigestAlgAndValue>\n");
        }
        xml.push_str("      <vr:HashOnly>true</vr:HashOnly>\n");
        xml.push_str("      <vr:DocHashOnly>false</vr:DocHashOnly>\n");
        xml.push_str("    </vr:SignatureIdentifier>\n");

        // <vr:ValidationTimeInfo>
        xml.push_str("    <vr:ValidationTimeInfo>\n");
        let _ = writeln!(
            xml,
            "      <vr:ValidationTime>{}</vr:ValidationTime>",
            format_unix_rfc3339(val_time)
        );
        xml.push_str("      <vr:BestSignatureTime>\n");
        let _ = writeln!(
            xml,
            "        <vr:POETime>{}</vr:POETime>",
            format_unix_rfc3339(report.best_signature_time_unix)
        );
        let _ = writeln!(xml, "        <vr:TypeOfProof>{poe_type}</vr:TypeOfProof>");
        xml.push_str("      </vr:BestSignatureTime>\n");
        xml.push_str("    </vr:ValidationTimeInfo>\n");

        // <vr:SignersDocument>
        if entry.document_name.is_some() || entry.document_sha256_hex.is_some() {
            xml.push_str("    <vr:SignersDocument>\n");
            if let Some(doc_hex) = entry.document_sha256_hex
                && let Some(b64) = hex_to_base64(doc_hex)
            {
                xml.push_str("      <vr:DigestAlgAndValue>\n");
                let _ = writeln!(
                    xml,
                    "        <ds:DigestMethod Algorithm=\"{SHA256_ALG_URI}\"/>"
                );
                let _ = writeln!(xml, "        <ds:DigestValue>{b64}</ds:DigestValue>");
                xml.push_str("      </vr:DigestAlgAndValue>\n");
            }
            if let Some(doc_name) = entry.document_name {
                let _ = writeln!(
                    xml,
                    "      <vr:SignersDocumentRepresentation>{}</vr:SignersDocumentRepresentation>",
                    escape_xml(doc_name)
                );
            }
            xml.push_str("    </vr:SignersDocument>\n");
        }

        // <vr:SignatureQuality>
        xml.push_str("    <vr:SignatureQuality>\n");
        let _ = writeln!(
            xml,
            "      <vr:SignatureQualityInformation>{}</vr:SignatureQualityInformation>",
            signature_qualification_uri(report.signature_qualification)
        );
        xml.push_str("    </vr:SignatureQuality>\n");

        // <vr:SignatureValidationStatus>
        xml.push_str("    <vr:SignatureValidationStatus>\n");
        let _ = writeln!(
            xml,
            "      <vr:MainIndication>{}</vr:MainIndication>",
            main_indication_uri(report.main_indication)
        );
        if let Some(sub) = report.sub_indication {
            let _ = writeln!(
                xml,
                "      <vr:SubIndication>{}</vr:SubIndication>",
                sub_indication_uri(sub)
            );
        }

        // <vr:AssociatedValidationReportData>
        let has_extra = entry.signature_format.is_some()
            || report.certificate_qualification.is_some()
            || report.timestamp_qualification.is_some()
            || report.crypto_suitability.is_some()
            || !report.diagnostics.is_empty();
        if has_extra {
            xml.push_str("      <vr:AssociatedValidationReportData>\n");
            if let Some(ref suit) = report.crypto_suitability {
                xml.push_str("        <vr:CryptoInformation>\n");
                let _ = writeln!(
                    xml,
                    "          <vr:SecureAlgorithm>{}</vr:SecureAlgorithm>",
                    if suit.acceptable { "true" } else { "false" }
                );
                if let Some(ref reason) = suit.reason {
                    let _ = writeln!(
                        xml,
                        "          <vr:NotAfterReason>{}</vr:NotAfterReason>",
                        escape_xml(reason)
                    );
                }
                xml.push_str("        </vr:CryptoInformation>\n");
            }
            xml.push_str("        <vr:AdditionalValidationReportData>\n");
            if let Some(fmt) = entry.signature_format {
                push_report_data(&mut xml, "urn:sorane:etsi-vr:signature-format", fmt);
            }
            push_report_data(
                &mut xml,
                "urn:sorane:etsi-vr:signature-qualification-label",
                report.signature_qualification.label(),
            );
            if let Some(ref cq) = report.certificate_qualification {
                push_report_data(
                    &mut xml,
                    "urn:sorane:etsi-vr:certificate-qualification",
                    cert_qualification_code(cq.qualification),
                );
                push_report_data(
                    &mut xml,
                    "urn:sorane:etsi-vr:qscd-status",
                    qscd_status_code(cq.qscd),
                );
                if let Some(ref terr) = cq.territory {
                    push_report_data(&mut xml, "urn:sorane:etsi-vr:trust-list-territory", terr);
                }
                if let Some(ref tsp) = cq.tsp_name {
                    push_report_data(&mut xml, "urn:sorane:etsi-vr:tsp-name", tsp);
                }
                if let Some(ref svc) = cq.service_name {
                    push_report_data(&mut xml, "urn:sorane:etsi-vr:service-name", svc);
                }
                if cq.overruled_by_trust_list {
                    push_report_data(
                        &mut xml,
                        "urn:sorane:etsi-vr:overruled-by-trust-list",
                        "true",
                    );
                }
                for note in &cq.notes {
                    push_report_data(&mut xml, "urn:sorane:etsi-vr:qualification-note", note);
                }
            }
            if let Some(ts_q) = report.timestamp_qualification {
                push_report_data(
                    &mut xml,
                    "urn:sorane:etsi-vr:timestamp-qualification",
                    timestamp_qualification_code(ts_q),
                );
            }
            for diag in &report.diagnostics {
                push_report_data(&mut xml, "urn:sorane:etsi-vr:diagnostic", diag);
            }
            xml.push_str("        </vr:AdditionalValidationReportData>\n");
            xml.push_str("      </vr:AssociatedValidationReportData>\n");
        }

        xml.push_str("    </vr:SignatureValidationStatus>\n");
        xml.push_str("  </vr:SignatureValidationReport>\n");
    }

    xml.push_str("</vr:ValidationReport>\n");
    xml
}

/// Owned JSON-deserializable input record accepted by [`render_etsi_validation_report_xml_from_json`].
#[derive(Debug, Clone, Deserialize)]
struct EtsiReportEntryInput {
    #[serde(default)]
    signature_id: Option<String>,
    #[serde(default)]
    document_name: Option<String>,
    #[serde(default)]
    document_sha256_hex: Option<String>,
    #[serde(default)]
    signer_cert_sha256_hex: Option<String>,
    #[serde(default)]
    signature_format: Option<String>,
    #[serde(default)]
    validation_time_unix: Option<u64>,
    report: EidasValidationReport,
}

/// Render an ETSI TS 119 102-2 XML `<vr:ValidationReport>` from a JSON string representing:
/// - a single [`EidasValidationReport`],
/// - a single `{ "report": EidasValidationReport, ... }` entry object, or
/// - a JSON array of entry objects or [`EidasValidationReport`] values.
pub fn render_etsi_validation_report_xml_from_json(json: &str) -> Result<String, GovXmlError> {
    let value: serde_json::Value =
        serde_json::from_str(json).map_err(|err| GovXmlError::XmlParse(err.to_string()))?;

    let parse_one = |v: serde_json::Value| -> Result<EtsiReportEntryInput, GovXmlError> {
        if v.get("report").is_some() {
            serde_json::from_value::<EtsiReportEntryInput>(v)
                .map_err(|err| GovXmlError::XmlParse(err.to_string()))
        } else {
            let report: EidasValidationReport =
                serde_json::from_value(v).map_err(|err| GovXmlError::XmlParse(err.to_string()))?;
            Ok(EtsiReportEntryInput {
                signature_id: None,
                document_name: None,
                document_sha256_hex: None,
                signer_cert_sha256_hex: None,
                signature_format: None,
                validation_time_unix: None,
                report,
            })
        }
    };

    let owned: Vec<EtsiReportEntryInput> = match value {
        serde_json::Value::Array(items) => {
            items.into_iter().map(parse_one).collect::<Result<_, _>>()?
        }
        other => vec![parse_one(other)?],
    };

    let entries: Vec<EtsiSignatureReportEntry<'_>> = owned
        .iter()
        .map(|item| EtsiSignatureReportEntry {
            signature_id: item.signature_id.as_deref(),
            document_name: item.document_name.as_deref(),
            document_sha256_hex: item.document_sha256_hex.as_deref(),
            signer_cert_sha256_hex: item.signer_cert_sha256_hex.as_deref(),
            signature_format: item.signature_format.as_deref(),
            validation_time_unix: item.validation_time_unix,
            report: &item.report,
        })
        .collect();

    Ok(render_etsi_validation_report_xml(&entries))
}

fn push_report_data(xml: &mut String, data_type: &str, value: &str) {
    xml.push_str("          <vr:ReportData>\n");
    let _ = writeln!(
        xml,
        "            <vr:Type>{}</vr:Type>",
        escape_xml(data_type)
    );
    let _ = writeln!(
        xml,
        "            <vr:Value>{}</vr:Value>",
        escape_xml(value)
    );
    xml.push_str("          </vr:ReportData>\n");
}

fn escape_xml_attr(value: &str) -> String {
    escape_xml(value)
}

fn hex_to_base64(hex_str: &str) -> Option<String> {
    let trimmed = hex_str.trim();
    if trimmed.is_empty() || !trimmed.len().is_multiple_of(2) {
        return None;
    }
    let mut bytes = Vec::with_capacity(trimmed.len() / 2);
    let raw = trimmed.as_bytes();
    let (pairs, _) = raw.as_chunks::<2>();
    for &[h, l] in pairs {
        let hi = hex_nibble(h)?;
        let lo = hex_nibble(l)?;
        bytes.push((hi << 4) | lo);
    }
    Some(sorane_trust::hash::base64_encode(&bytes))
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// Format UTC Unix epoch seconds as RFC 3339 (`YYYY-MM-DDTHH:MM:SSZ`) using Howard Hinnant's
/// civil-from-days algorithm without external date/time dependencies.
pub(crate) fn format_unix_rfc3339(unix_seconds: u64) -> String {
    let days = (unix_seconds / 86_400) as i64;
    let rem = unix_seconds % 86_400;
    let hour = rem / 3600;
    let minute = (rem % 3600) / 60;
    let second = rem % 60;

    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if m <= 2 { y + 1 } else { y };

    format!("{year:04}-{m:02}-{d:02}T{hour:02}:{minute:02}:{second:02}Z")
}

#[cfg(test)]
mod tests {
    use super::*;
    use sorane_trust::eidas::{CertificateQualificationReport, CryptoSuitability};

    #[test]
    fn formats_unix_timestamps_to_rfc3339() {
        assert_eq!(format_unix_rfc3339(0), "1970-01-01T00:00:00Z");
        assert_eq!(format_unix_rfc3339(1_709_208_000), "2024-02-29T12:00:00Z");
        assert_eq!(format_unix_rfc3339(1_801_440_000), "2027-02-01T00:00:00Z");
    }

    #[test]
    fn renders_well_formed_etsi_ts_119_102_2_xml_report() {
        let mut report: EidasValidationReport = serde_json::from_value(serde_json::json!({
            "main_indication": "TOTAL_PASSED",
            "signature_qualification": "qes",
            "best_signature_time_unix": 1_801_440_000u64,
            "certificate_qualification": {
                "qualification": "qc-for-e-sig",
                "qscd": "with-qscd",
                "territory": "DE",
                "tsp_name": "Example <QTSP> & Co.",
                "service_name": "QES Issuing CA",
                "overruled_by_trust_list": false,
                "notes": []
            },
            "timestamp_qualification": "qtst",
            "crypto_suitability": {
                "acceptable": true
            },
            "diagnostics": []
        }))
        .expect("deserialize eidas report");
        let _ = &report.certificate_qualification as &Option<CertificateQualificationReport>;
        let _ = &report.crypto_suitability as &Option<CryptoSuitability>;

        let entry = EtsiSignatureReportEntry::new(&report)
            .with_signature_id("sig-001")
            .with_document_name("invoice.xml")
            .with_document_sha256_hex(
                "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
            )
            .with_signer_cert_sha256_hex(
                "0000000000000000000000000000000000000000000000000000000000000001",
            )
            .with_signature_format("XAdES")
            .with_validation_time_unix(1_801_440_000);

        let xml = render_single_etsi_validation_report_xml(&entry);
        let parsed = roxmltree::Document::parse(&xml).expect("valid XML");
        assert_eq!(parsed.root_element().tag_name().name(), "ValidationReport");
        assert_eq!(
            parsed.root_element().tag_name().namespace(),
            Some(ETSI_VR_NS)
        );
        assert!(xml.contains("urn:etsi:019102:mainindication:total-passed"));
        assert!(xml.contains("urn:etsi:019102:signature-qualification:QESig"));
        assert!(xml.contains("Example &lt;QTSP&gt; &amp; Co."));
        assert!(xml.contains("47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU="));
        assert!(xml.contains("2027-02-01T00:00:00Z"));

        // Verify failed report emits SubIndication
        report.main_indication = EtsiMainIndication::TotalFailed;
        report.sub_indication = Some(EtsiSubIndication::Revoked);
        report.signature_qualification = SignatureQualification::NotAdes;
        let failed_xml =
            render_single_etsi_validation_report_xml(&EtsiSignatureReportEntry::new(&report));
        assert!(failed_xml.contains("urn:etsi:019102:mainindication:total-failed"));
        assert!(failed_xml.contains("urn:etsi:019102:subindication:REVOKED"));
        assert!(failed_xml.contains("urn:etsi:019102:signature-qualification:NotAdES"));
    }

    #[test]
    fn escapes_xml_1_0_apostrophes_and_strips_illegal_control_chars() {
        let report: EidasValidationReport = serde_json::from_value(serde_json::json!({
            "main_indication": "TOTAL_PASSED",
            "signature_qualification": "qes",
            "best_signature_time_unix": 1_801_440_000u64,
            "diagnostics": ["Signer's note\u{0000}\u{000B} ok"]
        }))
        .expect("deserialize eidas report");

        let entry = EtsiSignatureReportEntry::new(&report)
            .with_signature_id("sig'\"<\u{0007}1")
            .with_document_name("O'Brien\u{0001}.xml");

        let xml = render_single_etsi_validation_report_xml(&entry);
        let parsed = roxmltree::Document::parse(&xml).expect("valid XML 1.0");
        let sig_id_attr = parsed
            .descendants()
            .find(|n| n.is_element() && n.tag_name().name() == "SignatureIdentifier")
            .and_then(|n| n.attribute("id"));
        assert_eq!(sig_id_attr, Some("sig'\"<1"));
        assert!(xml.contains("id=\"sig&apos;&quot;&lt;1\""));
        assert!(xml.contains("O&apos;Brien.xml"));
        assert!(xml.contains("Signer&apos;s note ok"));
        assert!(!xml.contains("&#39;"));
    }
}
