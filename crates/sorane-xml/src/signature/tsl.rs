// SPDX-License-Identifier: MIT OR Apache-2.0

//! Verified ETSI TS 119 612 Trust Service Status List (TSL) dynamic trust-anchor pipeline.
//!
//! Per ADR-002, this module binds XML parsing ([`parse_etsi_trust_list`]) with mandatory
//! Enveloped XMLDSig/XAdES verification against caller-supplied LOTL / national trust anchors
//! and `NextUpdate` freshness validation. Downstream CA and TSA trust-anchor DER certificates
//! are extracted **only** when signature integrity, PKI trust, and `NextUpdate` checks all pass
//! (fail-closed).

use serde::{Deserialize, Serialize};

use super::{
    SignerTrust,
    pki::{
        CertificatePathReport, CertificateValidationOptions, CertificateValidator,
        TimestampValidator,
    },
    xml::{XmlReferenceTarget, XmlSignatureVerification, verify_xml_signatures_with_trust},
};
use crate::{
    GovXmlError,
    formats::etsi_trust::{EtsiTrustList, parse_etsi_trust_list},
};

/// Verification policy for validating an ETSI TS 119 612 Trust Service Status List (TSL).
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TslVerificationOptions {
    /// Caller-supplied evaluation time in Unix epoch seconds (UTC).
    pub verification_time_unix_seconds: u64,
    /// Explicit DER-encoded CA trust anchors authorized to sign the TSL (for example from a
    /// verified LOTL pointer or pinned national trust anchor).
    pub lotl_trust_anchors: Vec<Vec<u8>>,
    /// Additional DER-encoded intermediate CA certificates for validating the TSL signer chain.
    pub intermediates: Vec<Vec<u8>>,
    /// Optional DER-encoded CRLs for validating the TSL signer chain.
    pub crls: Vec<Vec<u8>>,
    /// Optional DER-encoded OCSP responses for validating the TSL signer chain.
    pub ocsp_responses: Vec<Vec<u8>>,
    /// Require fresh CRL/OCSP revocation evidence for the TSL signer certificate chain.
    pub require_revocation: bool,
    /// Allow extracting anchors even when `<NextUpdate>` is earlier than
    /// `verification_time_unix_seconds` (defaults to `false`).
    pub allow_expired_next_update: bool,
}

impl TslVerificationOptions {
    /// Create TSL verification options with an explicit evaluation time and LOTL trust anchors.
    pub fn new(verification_time_unix_seconds: u64, lotl_trust_anchors: Vec<Vec<u8>>) -> Self {
        Self {
            verification_time_unix_seconds,
            lotl_trust_anchors,
            intermediates: Vec::new(),
            crls: Vec::new(),
            ocsp_responses: Vec::new(),
            require_revocation: false,
            allow_expired_next_update: false,
        }
    }
}

/// Fail-closed verification result and extracted trust anchors from an ETSI TS 119 612 TSL.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerifiedTslTrust {
    /// Parsed TSL metadata, LOTL pointers, and service list.
    pub trust_list: EtsiTrustList,
    /// XMLDSig / XAdES signature verification results on the TSL XML document.
    pub tsl_signatures: Vec<XmlSignatureVerification>,
    /// Parsed `<NextUpdate>` timestamp in Unix epoch seconds (UTC), when present and valid.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next_update_unix_seconds: Option<u64>,
    /// True when `<NextUpdate>` is earlier than the verification time.
    pub next_update_expired: bool,
    /// Deduplicated active CA anchor DER certificates (`CA/QC`, `CA/PKC`, `NationalRootCA-QC`).
    /// Empty unless [`Self::is_trusted`] returns `true`.
    #[serde(skip)]
    pub ca_anchor_ders: Vec<Vec<u8>>,
    /// Deduplicated active TSA anchor DER certificates (`TSA/QTST`, `TSA`).
    /// Empty unless [`Self::is_trusted`] returns `true`.
    #[serde(skip)]
    pub tsa_anchor_ders: Vec<Vec<u8>>,
    /// Explicit reasons why the TSL was not trusted (empty when trusted).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub rejection_reasons: Vec<String>,
}

impl VerifiedTslTrust {
    /// Return `true` iff the TSL signature integrity, PKI path/revocation trust against the
    /// LOTL anchors, root-document coverage, and `NextUpdate` freshness policy all succeeded.
    pub fn is_trusted(&self) -> bool {
        self.rejection_reasons.is_empty() && !self.tsl_signatures.is_empty()
    }

    /// Build [`CertificateValidationOptions`] pre-populated with verified granted CA anchors.
    ///
    /// Returns `None` if the TSL is not trusted or contains no active CA anchors.
    pub fn build_ca_validation_options(
        &self,
        verification_time_unix_seconds: u64,
    ) -> Option<CertificateValidationOptions> {
        if !self.is_trusted() || self.ca_anchor_ders.is_empty() {
            return None;
        }
        Some(CertificateValidationOptions::new(
            verification_time_unix_seconds,
            self.ca_anchor_ders.clone(),
        ))
    }

    /// Build a [`CertificateValidator`] for downstream document verification from verified granted
    /// CA anchors.
    ///
    /// Returns `Ok(None)` if the TSL is not trusted or contains no active CA anchors.
    pub fn build_ca_validator(
        &self,
        verification_time_unix_seconds: u64,
    ) -> Result<Option<CertificateValidator>, GovXmlError> {
        let Some(opts) = self.build_ca_validation_options(verification_time_unix_seconds) else {
            return Ok(None);
        };
        Ok(Some(CertificateValidator::new(&opts)?))
    }

    /// Build [`CertificateValidationOptions`] pre-populated with verified granted TSA anchors.
    ///
    /// Returns `None` if the TSL is not trusted or contains no active TSA anchors.
    pub fn build_tsa_validation_options(
        &self,
        verification_time_unix_seconds: u64,
    ) -> Option<CertificateValidationOptions> {
        if !self.is_trusted() || self.tsa_anchor_ders.is_empty() {
            return None;
        }
        Some(CertificateValidationOptions::new(
            verification_time_unix_seconds,
            self.tsa_anchor_ders.clone(),
        ))
    }

    /// Build a [`TimestampValidator`] for downstream RFC 3161 timestamp verification from verified
    /// granted TSA anchors.
    ///
    /// Returns `Ok(None)` if the TSL is not trusted or contains no active TSA anchors.
    pub fn build_tsa_validator(
        &self,
        verification_time_unix_seconds: u64,
    ) -> Result<Option<TimestampValidator>, GovXmlError> {
        let Some(opts) = self.build_tsa_validation_options(verification_time_unix_seconds) else {
            return Ok(None);
        };
        Ok(Some(TimestampValidator::new(&opts)?))
    }
}

/// Verify an ETSI TS 119 612 Trust Service Status List XML against caller-supplied LOTL trust
/// anchors and extract active CA/TSA anchors only when all integrity, PKI trust, and `NextUpdate`
/// checks pass.
pub fn verify_tsl_and_extract_trust(
    xml_bytes: &[u8],
    options: &TslVerificationOptions,
) -> Result<VerifiedTslTrust, GovXmlError> {
    let trust_list = parse_etsi_trust_list(xml_bytes)?;

    let mut cert_opts = CertificateValidationOptions::new(
        options.verification_time_unix_seconds,
        options.lotl_trust_anchors.clone(),
    );
    cert_opts.intermediates = options.intermediates.clone();
    cert_opts.crls = options.crls.clone();
    cert_opts.ocsp_responses = options.ocsp_responses.clone();
    cert_opts.require_revocation = options.require_revocation;

    let validator = CertificateValidator::new(&cert_opts)?;
    let tsl_signatures = verify_xml_signatures_with_trust(xml_bytes, &validator)?;

    let mut rejection_reasons = Vec::new();

    if tsl_signatures.is_empty() {
        rejection_reasons.push("TSL XML contains no XMLDSig/XAdES signature".into());
    } else {
        if !tsl_signatures
            .iter()
            .all(XmlSignatureVerification::integrity_matches)
        {
            rejection_reasons.push("TSL XML signature integrity check failed".into());
        }

        let covers_document = tsl_signatures.iter().any(|sig| {
            sig.integrity_matches()
                && sig
                    .references
                    .iter()
                    .any(|r| r.target == Some(XmlReferenceTarget::Document))
        });
        if !covers_document {
            rejection_reasons.push(
                "TSL signature does not cover the root <TrustServiceStatusList> document".into(),
            );
        }

        let signer_trusted = tsl_signatures.iter().any(|sig| {
            sig.integrity_matches()
                && sig.signer_trust == SignerTrust::PathValidated
                && sig
                    .certificate_path
                    .as_ref()
                    .is_some_and(CertificatePathReport::meets_trust_requirements)
                && sig
                    .references
                    .iter()
                    .any(|r| r.target == Some(XmlReferenceTarget::Document))
        });
        if !signer_trusted {
            rejection_reasons.push(
                "TSL signer certificate failed PKI path or revocation validation against LOTL trust anchors".into(),
            );
        }
    }

    let mut next_update_unix_seconds = None;
    let mut next_update_expired = false;
    if let Some(raw_next_update) = trust_list.next_update.as_deref() {
        match parse_rfc3339_utc_unix_seconds(raw_next_update) {
            Some(ts) => {
                next_update_unix_seconds = Some(ts);
                if ts < options.verification_time_unix_seconds {
                    next_update_expired = true;
                    if !options.allow_expired_next_update {
                        rejection_reasons.push(format!(
                            "TSL NextUpdate ({raw_next_update}) is expired at verification time {}",
                            options.verification_time_unix_seconds
                        ));
                    }
                }
            }
            None => {
                rejection_reasons.push(format!(
                    "TSL NextUpdate ({raw_next_update}) is not a valid RFC 3339 timestamp"
                ));
            }
        }
    }

    let (ca_anchor_ders, tsa_anchor_ders) = if rejection_reasons.is_empty() {
        (trust_list.granted_ca_ders(), trust_list.granted_tsa_ders())
    } else {
        (Vec::new(), Vec::new())
    };

    Ok(VerifiedTslTrust {
        trust_list,
        tsl_signatures,
        next_update_unix_seconds,
        next_update_expired,
        ca_anchor_ders,
        tsa_anchor_ders,
        rejection_reasons,
    })
}

/// Pure-Rust RFC 3339 timestamp parser returning Unix epoch seconds (UTC).
///
/// Accepts `YYYY-MM-DDTHH:MM:SS(.frac)?(Z|z|[+-]HH:MM)` for timestamps on or after
/// `1970-01-01T00:00:00Z`.
pub(crate) fn parse_rfc3339_utc_unix_seconds(input: &str) -> Option<u64> {
    let s = input.trim();
    let bytes = s.as_bytes();
    if bytes.len() < 20 {
        return None;
    }
    let year: i64 = parse_digits(&s[0..4])?;
    if bytes[4] != b'-' {
        return None;
    }
    let month: u32 = parse_digits(&s[5..7])?;
    if bytes[7] != b'-' {
        return None;
    }
    let day: u32 = parse_digits(&s[8..10])?;
    if !matches!(bytes[10], b'T' | b't' | b' ') {
        return None;
    }
    let hour: u32 = parse_digits(&s[11..13])?;
    if bytes[13] != b':' {
        return None;
    }
    let minute: u32 = parse_digits(&s[14..16])?;
    if bytes[16] != b':' {
        return None;
    }
    let second_raw: u32 = parse_digits(&s[17..19])?;

    if !(1..=12).contains(&month) || hour > 23 || minute > 59 || second_raw > 60 {
        return None;
    }
    let max_day = days_in_month(year, month)?;
    if day == 0 || day > max_day {
        return None;
    }
    let second = second_raw.min(59);

    let mut rest = &s[19..];
    if let Some(after_dot) = rest.strip_prefix('.') {
        let frac_len = after_dot.bytes().take_while(u8::is_ascii_digit).count();
        if frac_len == 0 {
            return None;
        }
        rest = &after_dot[frac_len..];
    }

    let offset_seconds: i64 = if rest.eq_ignore_ascii_case("Z") {
        0
    } else if rest.len() == 6 {
        let sign: i64 = match rest.as_bytes()[0] {
            b'+' => 1,
            b'-' => -1,
            _ => return None,
        };
        if rest.as_bytes()[3] != b':' {
            return None;
        }
        let off_h: i64 = parse_digits(&rest[1..3])?;
        let off_m: i64 = parse_digits(&rest[4..6])?;
        if off_h > 23 || off_m > 59 {
            return None;
        }
        sign * (off_h * 3600 + off_m * 60)
    } else {
        return None;
    };

    let days = days_from_civil(year, month, day);
    let local_secs = days
        .checked_mul(86_400)?
        .checked_add(i64::from(hour) * 3600 + i64::from(minute) * 60 + i64::from(second))?;
    let utc_secs = local_secs.checked_sub(offset_seconds)?;
    u64::try_from(utc_secs).ok()
}

fn parse_digits<T: std::str::FromStr>(slice: &str) -> Option<T> {
    if slice.is_empty() || !slice.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    slice.parse().ok()
}

fn is_leap_year(year: i64) -> bool {
    (year % 4 == 0 && year % 100 != 0) || (year % 400 == 0)
}

fn days_in_month(year: i64, month: u32) -> Option<u32> {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => Some(31),
        4 | 6 | 9 | 11 => Some(30),
        2 => Some(if is_leap_year(year) { 29 } else { 28 }),
        _ => None,
    }
}

/// Howard Hinnant's civil-to-days algorithm (days since 1970-01-01).
fn days_from_civil(year: i64, month: u32, day: u32) -> i64 {
    let m = i64::from(month);
    let d = i64::from(day);
    let y = if m <= 2 { year - 1 } else { year };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let mp = if m > 2 { m - 3 } else { m + 9 };
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

#[cfg(test)]
mod tests {
    use super::parse_rfc3339_utc_unix_seconds;

    #[test]
    fn parses_rfc3339_utc_and_offset_timestamps() {
        assert_eq!(
            parse_rfc3339_utc_unix_seconds("1970-01-01T00:00:00Z"),
            Some(0)
        );
        assert_eq!(
            parse_rfc3339_utc_unix_seconds("2026-06-01T00:00:00Z"),
            Some(1_780_272_000)
        );
        assert_eq!(
            parse_rfc3339_utc_unix_seconds("2026-06-01T09:00:00+09:00"),
            Some(1_780_272_000)
        );
        assert_eq!(
            parse_rfc3339_utc_unix_seconds("2026-06-01T00:00:00.123456Z"),
            Some(1_780_272_000)
        );
        assert_eq!(
            parse_rfc3339_utc_unix_seconds("2024-02-29T12:00:00Z"),
            Some(1_709_208_000)
        );
        assert_eq!(parse_rfc3339_utc_unix_seconds("2025-02-29T12:00:00Z"), None);
        assert_eq!(parse_rfc3339_utc_unix_seconds("not-a-timestamp"), None);
    }
}
