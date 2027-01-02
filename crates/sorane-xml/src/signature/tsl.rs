// SPDX-License-Identifier: MIT OR Apache-2.0

//! Verified ETSI TS 119 612 Trust Service Status List (TSL) dynamic trust-anchor pipeline.
//!
//! Per ADR-002, this module binds XML parsing ([`crate::formats::etsi_trust::parse_etsi_trust_list`]) with mandatory
//! Enveloped XMLDSig/XAdES verification against caller-supplied LOTL / national trust anchors
//! and `NextUpdate` freshness validation. Downstream CA and TSA trust-anchor DER certificates
//! are extracted **only** when signature integrity, PKI trust, and `NextUpdate` checks all pass
//! (fail-closed).

use serde::{Deserialize, Serialize};

use super::{
    SignerTrust, SigningEkuPolicy, VerifyOptions,
    pki::{
        CertificatePathReport, CertificateValidationOptions, CertificateValidator,
        TimestampValidator,
    },
    trust_list::{TrustListPool, TrustListVerificationMeta, VerifiedTrustList},
    xml::{XmlReferenceTarget, XmlSignatureVerification, verify_xml_signatures_with_trust},
};
use crate::{
    GovXmlError,
    formats::etsi_trust::{EtsiTrustList, parse_etsi_trust_list_strict},
};

/// Verification policy for validating an ETSI TS 119 612 Trust Service Status List (TSL / LOTL).
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TslVerificationOptions {
    /// Caller-supplied evaluation time in Unix epoch seconds (UTC).
    pub verification_time_unix_seconds: u64,
    /// Explicit DER-encoded trust anchors authorized to sign the TSL (either CA certificates or
    /// direct end-entity TSL/LOTL signer certificates from a verified LOTL pointer or pinned config).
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
    /// Permit non-CA end-entity certificates in `lotl_trust_anchors` to directly authenticate an
    /// exact-matching TSL/LOTL signer certificate (defaults to `true` per ETSI TS 119 612).
    pub allow_end_entity_trust_anchors: bool,
    /// Extended Key Usage policy applied to TSL/LOTL signer certificates
    /// (defaults to [`SigningEkuPolicy::EidasQualified`]).
    pub eku_policy: SigningEkuPolicy,
    /// Optional maximum age (in seconds) of revocation evidence relative to evaluation time.
    pub revocation_freshness_max_age_seconds: Option<u64>,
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
            allow_end_entity_trust_anchors: true,
            eku_policy: SigningEkuPolicy::EidasQualified,
            revocation_freshness_max_age_seconds: None,
        }
    }

    /// Toggle direct non-CA end-entity trust anchor matching for TSL/LOTL signer certificates.
    pub fn with_allow_end_entity_trust_anchors(mut self, allow: bool) -> Self {
        self.allow_end_entity_trust_anchors = allow;
        self
    }

    /// Set the Extended Key Usage policy for TSL/LOTL signer certificates.
    pub fn with_eku_policy(mut self, policy: SigningEkuPolicy) -> Self {
        self.eku_policy = policy;
        self
    }

    /// Toggle accepting TSLs whose `<NextUpdate>` has elapsed relative to verification time.
    pub fn with_allow_expired_next_update(mut self, allow: bool) -> Self {
        self.allow_expired_next_update = allow;
        self
    }

    /// Require complete revocation evidence for CA-chained TSL signer certificates.
    pub fn with_require_revocation(mut self, require: bool) -> Self {
        self.require_revocation = require;
        self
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
    /// Evaluation timestamp in Unix epoch seconds (UTC) used during TSL verification.
    #[serde(default)]
    pub verification_time_unix_seconds: u64,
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

    /// Promote this verified TSL into a format-agnostic [`VerifiedTrustList`] suitable for
    /// insertion into a [`TrustListPool`] and eIDAS qualification checks.
    ///
    /// Returns `Ok(None)` when [`Self::is_trusted`] is `false` (fail-closed).
    pub fn to_verified_trust_list(
        &self,
        source_url: Option<String>,
    ) -> Result<Option<VerifiedTrustList>, GovXmlError> {
        if !self.is_trusted() {
            return Ok(None);
        }
        let signer_cert_sha256 = self
            .tsl_signatures
            .iter()
            .find(|sig| {
                sig.integrity_matches()
                    && sig.signer_trust == SignerTrust::PathValidated
                    && sig
                        .references
                        .iter()
                        .any(|r| r.target == Some(XmlReferenceTarget::Document))
            })
            .and_then(|sig| sig.matching_certificate_sha256.clone());

        let meta = TrustListVerificationMeta {
            signature_format: "xades-enveloped-b-b".to_owned(),
            signer_cert_sha256,
            verified_at_unix: self.verification_time_unix_seconds,
            source_url,
        };
        let verified = VerifiedTrustList::from_verified_signature(
            self.trust_list.to_trust_list_snapshot(),
            meta,
        )?;
        Ok(Some(verified))
    }

    /// Build a single-list [`TrustListPool`] containing this verified TSL.
    ///
    /// Returns `Ok(None)` when [`Self::is_trusted`] is `false` (fail-closed).
    pub fn to_trust_list_pool(
        &self,
        source_url: Option<String>,
    ) -> Result<Option<TrustListPool>, GovXmlError> {
        let Some(verified) = self.to_verified_trust_list(source_url)? else {
            return Ok(None);
        };
        let mut pool = TrustListPool::new();
        pool.insert_or_update(verified)?;
        Ok(Some(pool))
    }

    /// Build eIDAS-configured [`VerifyOptions`] seeded with active CA and TSA anchors from this
    /// verified TSL (via [`TrustListPool`]) at `verification_time_unix_seconds`.
    ///
    /// Returns `Ok(None)` when [`Self::is_trusted`] is `false`.
    pub fn build_verify_options(
        &self,
        verification_time_unix_seconds: u64,
    ) -> Result<Option<VerifyOptions>, GovXmlError> {
        let Some(pool) = self.to_trust_list_pool(None)? else {
            return Ok(None);
        };
        Ok(Some(VerifyOptions::from_trust_list_pool(
            &pool,
            verification_time_unix_seconds,
        )))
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

    /// Build [`CertificateValidationOptions`] pre-populated with verified granted TSA anchors
    /// (with direct end-entity TSA anchor matching enabled per ETSI TS 119 612).
    ///
    /// Returns `None` if the TSL is not trusted or contains no active TSA anchors.
    pub fn build_tsa_validation_options(
        &self,
        verification_time_unix_seconds: u64,
    ) -> Option<CertificateValidationOptions> {
        if !self.is_trusted() || self.tsa_anchor_ders.is_empty() {
            return None;
        }
        let mut opts = CertificateValidationOptions::new(
            verification_time_unix_seconds,
            self.tsa_anchor_ders.clone(),
        );
        opts.allow_end_entity_trust_anchors = true;
        Some(opts)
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

/// Fail-closed verification result for a 2-stage LOTL → national TSL chain.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerifiedLotlAndTsl {
    /// Verified List of Trusted Lists (LOTL) result.
    pub lotl: VerifiedTslTrust,
    /// Verified child/national TSL results authorized by pointers inside `lotl`.
    pub child_tsls: Vec<VerifiedTslTrust>,
    /// Top-level rejection reasons covering LOTL verification or pointer matching failures.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub rejection_reasons: Vec<String>,
}

impl VerifiedLotlAndTsl {
    /// Return `true` iff the LOTL passed verification, at least one child TSL was verified,
    /// every child TSL passed verification, and there are no rejection reasons.
    pub fn is_trusted(&self) -> bool {
        self.rejection_reasons.is_empty()
            && self.lotl.is_trusted()
            && !self.child_tsls.is_empty()
            && self.child_tsls.iter().all(VerifiedTslTrust::is_trusted)
    }

    /// Collect all verified child TSLs (and the verified LOTL) into an aggregated [`TrustListPool`].
    ///
    /// Returns `Ok(None)` if [`Self::is_trusted`] is `false` (fail-closed).
    pub fn to_trust_list_pool(&self) -> Result<Option<TrustListPool>, GovXmlError> {
        if !self.is_trusted() {
            return Ok(None);
        }
        let mut pool = TrustListPool::new();
        if let Some(verified_lotl) = self.lotl.to_verified_trust_list(None)? {
            pool.insert_or_update(verified_lotl)?;
        }
        for child in &self.child_tsls {
            let Some(verified_child) = child.to_verified_trust_list(None)? else {
                return Ok(None);
            };
            pool.insert_or_update(verified_child)?;
        }
        Ok(Some(pool))
    }

    /// Build eIDAS-configured [`VerifyOptions`] from the aggregated [`TrustListPool`] at
    /// `verification_time_unix_seconds`.
    ///
    /// Returns `Ok(None)` if [`Self::is_trusted`] is `false`.
    pub fn build_verify_options(
        &self,
        verification_time_unix_seconds: u64,
    ) -> Result<Option<VerifyOptions>, GovXmlError> {
        let Some(pool) = self.to_trust_list_pool()? else {
            return Ok(None);
        };
        Ok(Some(VerifyOptions::from_trust_list_pool(
            &pool,
            verification_time_unix_seconds,
        )))
    }
}

/// Verify an ETSI TS 119 612 Trust Service Status List XML against caller-supplied LOTL trust
/// anchors and extract active CA/TSA anchors only when all integrity, PKI trust, and `NextUpdate`
/// checks pass.
pub fn verify_tsl_and_extract_trust(
    xml_bytes: &[u8],
    options: &TslVerificationOptions,
) -> Result<VerifiedTslTrust, GovXmlError> {
    let trust_list = parse_etsi_trust_list_strict(xml_bytes)?;

    let mut cert_opts = CertificateValidationOptions::new(
        options.verification_time_unix_seconds,
        options.lotl_trust_anchors.clone(),
    );
    cert_opts.intermediates = options.intermediates.clone();
    cert_opts.crls = options.crls.clone();
    cert_opts.ocsp_responses = options.ocsp_responses.clone();
    cert_opts.require_revocation = options.require_revocation;
    cert_opts.allow_end_entity_trust_anchors = options.allow_end_entity_trust_anchors;
    cert_opts.eku_policy = options.eku_policy;
    cert_opts.revocation_freshness_max_age_seconds = options.revocation_freshness_max_age_seconds;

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
    } else if !options.allow_expired_next_update {
        rejection_reasons.push("TSL XML is missing mandatory <NextUpdate> timestamp".into());
    }

    let (ca_anchor_ders, tsa_anchor_ders) = if rejection_reasons.is_empty() {
        (trust_list.granted_ca_ders(), trust_list.granted_tsa_ders())
    } else {
        (Vec::new(), Vec::new())
    };

    Ok(VerifiedTslTrust {
        trust_list,
        tsl_signatures,
        verification_time_unix_seconds: options.verification_time_unix_seconds,
        next_update_unix_seconds,
        next_update_expired,
        ca_anchor_ders,
        tsa_anchor_ders,
        rejection_reasons,
    })
}

/// Perform 2-stage offline verification of an ETSI TS 119 612 LOTL XML followed by a single
/// referenced national/regional TSL XML.
///
/// The LOTL is verified against `lotl_options`, then the child TSL is verified strictly against
/// the `<OtherTSLPointer>` signer certificate(s) authorized for its territory (with direct
/// end-entity signer certificate pinning enabled).
pub fn verify_lotl_and_child_tsl(
    lotl_xml: &[u8],
    child_tsl_xml: &[u8],
    lotl_options: &TslVerificationOptions,
    territory_filter: Option<&str>,
) -> Result<VerifiedLotlAndTsl, GovXmlError> {
    verify_lotl_and_child_tsls(lotl_xml, &[child_tsl_xml], lotl_options, territory_filter)
}

/// Perform 2-stage offline verification of an ETSI TS 119 612 LOTL XML followed by one or more
/// referenced national/regional TSL XMLs.
///
/// Each child TSL's `<SchemeTerritory>` (or `territory_filter` when supplied) is matched against
/// the verified LOTL's `<OtherTSLPointer>` entries so a signer authorized for territory A cannot
/// sign a TSL for territory B.
pub fn verify_lotl_and_child_tsls(
    lotl_xml: &[u8],
    child_tsl_xmls: &[&[u8]],
    lotl_options: &TslVerificationOptions,
    territory_filter: Option<&str>,
) -> Result<VerifiedLotlAndTsl, GovXmlError> {
    let lotl = verify_tsl_and_extract_trust(lotl_xml, lotl_options)?;
    let mut rejection_reasons = Vec::new();

    if !lotl.is_trusted() {
        rejection_reasons.push("LOTL XML failed verification".into());
        return Ok(VerifiedLotlAndTsl {
            lotl,
            child_tsls: Vec::new(),
            rejection_reasons,
        });
    }
    if child_tsl_xmls.is_empty() {
        rejection_reasons.push("no child TSL XML documents supplied".into());
        return Ok(VerifiedLotlAndTsl {
            lotl,
            child_tsls: Vec::new(),
            rejection_reasons,
        });
    }

    let mut child_tsls = Vec::with_capacity(child_tsl_xmls.len());
    for (idx, child_xml) in child_tsl_xmls.iter().enumerate() {
        let parsed_child = parse_etsi_trust_list_strict(child_xml)?;
        if let Some(expected_terr) = territory_filter
            && !parsed_child
                .territory
                .as_deref()
                .is_some_and(|t| t.eq_ignore_ascii_case(expected_terr))
        {
            rejection_reasons.push(format!(
                "child TSL #{idx} territory ({:?}) does not match requested territory '{expected_terr}'",
                parsed_child.territory
            ));
            continue;
        }

        let Some(target_territory) = territory_filter.or(parsed_child.territory.as_deref()) else {
            rejection_reasons.push(format!(
                "child TSL #{idx} is missing mandatory <SchemeTerritory> for LOTL pointer authorization"
            ));
            continue;
        };
        let pointer_certs: Vec<Vec<u8>> = lotl
            .trust_list
            .pointers
            .iter()
            .filter(|ptr| {
                // Exclude self-LOTL pivot pointers when validating national child TSLs.
                let is_lotl_ptr = ptr
                    .tsl_type
                    .as_deref()
                    .is_some_and(|t| t.to_ascii_lowercase().contains("listofthelists"));
                if is_lotl_ptr {
                    return false;
                }
                ptr.territory
                    .as_deref()
                    .is_some_and(|pt| pt.eq_ignore_ascii_case(target_territory))
            })
            .flat_map(|ptr| ptr.signer_cert_ders.iter().cloned())
            .collect();

        if pointer_certs.is_empty() {
            rejection_reasons.push(format!(
                "LOTL contains no authorized signer certificate pointer for child TSL #{idx} (territory={target_territory:?})"
            ));
            continue;
        }

        let mut child_opts =
            TslVerificationOptions::new(lotl_options.verification_time_unix_seconds, pointer_certs);
        child_opts.intermediates = lotl_options.intermediates.clone();
        child_opts.crls = lotl_options.crls.clone();
        child_opts.ocsp_responses = lotl_options.ocsp_responses.clone();
        child_opts.require_revocation = lotl_options.require_revocation;
        child_opts.allow_expired_next_update = lotl_options.allow_expired_next_update;
        child_opts.allow_end_entity_trust_anchors = true;
        child_opts.eku_policy = lotl_options.eku_policy;
        child_opts.revocation_freshness_max_age_seconds =
            lotl_options.revocation_freshness_max_age_seconds;

        let verified_child = verify_tsl_and_extract_trust(child_xml, &child_opts)?;
        if !verified_child.is_trusted() {
            rejection_reasons.push(format!(
                "child TSL #{idx} failed verification: {}",
                verified_child.rejection_reasons.join("; ")
            ));
        }
        child_tsls.push(verified_child);
    }

    Ok(VerifiedLotlAndTsl {
        lotl,
        child_tsls,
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
    if !s.is_ascii() || bytes.len() < 20 {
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
