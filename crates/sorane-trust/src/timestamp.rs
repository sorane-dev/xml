// SPDX-License-Identifier: MIT OR Apache-2.0

//! Offline RFC 3161 timestamp checks with an explicit TSA trust policy.

use serde::{Deserialize, Serialize};
use x509_cert::{
    der::{
        Any, DateTime, Decode, Sequence, Tag, Tagged,
        asn1::{Int, ObjectIdentifier, OctetString},
    },
    ext::{
        Extensions,
        pkix::{ExtendedKeyUsage, SubjectAltName, name::GeneralName},
    },
    spki::AlgorithmIdentifierOwned,
};

use crate::{
    certificate::EmbeddedCertificate,
    cms::{self, digest, oid, unavailable, unsupported, valid_digest_params},
    pki::{CertificatePathReport, CertificateValidator, RevocationStatus, TimestampValidator},
    validation::SignatureCheck,
};

const TST_INFO: ObjectIdentifier = oid("1.2.840.113549.1.9.16.1.4");
const TIME_STAMPING: ObjectIdentifier = oid("1.3.6.1.5.5.7.3.8");

/// Timestamp token integrity and verification of the time-stamping authority.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TimestampEvidence {
    /// Result of checking the CMS signer and the imprint over the expected bytes.
    pub check: SignatureCheck,
    /// UTC seconds in the token, rounded down before considering its accuracy.
    pub generation_time_unix_seconds: Option<u64>,
    /// Earliest time consistent with the encoded generation time and accuracy.
    pub earliest_unix_seconds: Option<u64>,
    /// Latest time consistent with the encoded generation time and accuracy.
    pub latest_unix_seconds: Option<u64>,
    /// TSA certificate check, including revocation, if trust was configured.
    pub certificate_path: Option<CertificatePathReport>,
    /// Display attributes of the timestamp signer and other embedded certificates.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub embedded_certificates: Vec<EmbeddedCertificate>,
}

impl TimestampEvidence {
    /// Construct a failed [`TimestampEvidence`] carrying only the failure check status.
    pub fn failed(check: SignatureCheck) -> Self {
        Self {
            check,
            generation_time_unix_seconds: None,
            earliest_unix_seconds: None,
            latest_unix_seconds: None,
            certificate_path: None,
            embedded_certificates: Vec::new(),
        }
    }

    /// Returns the authenticated bounds on the time at which the stamped bytes existed.
    pub fn trusted_interval(&self) -> Option<(u64, u64)> {
        if self.check == SignatureCheck::Match
            && self.certificate_path.as_ref().is_some_and(good_path)
        {
            self.earliest_unix_seconds.zip(self.latest_unix_seconds)
        } else {
            None
        }
    }
}

/// Verify a DER TimeStampToken against the bytes supplied for its message imprint.
pub fn verify_timestamp_token(
    token: &[u8],
    stamped: &[u8],
    validator: Option<&TimestampValidator>,
) -> TimestampEvidence {
    inspect_token(token, &[stamped], false, validator)
}

/// Inspect and verify a DER RFC 3161 `TimeStampToken` over one or more byte slices.
pub fn inspect_token(
    token: &[u8],
    stamped: &[&[u8]],
    padded: bool,
    validator: Option<&TimestampValidator>,
) -> TimestampEvidence {
    check_token(token, stamped, padded, validator).unwrap_or_else(TimestampEvidence::failed)
}

#[derive(Sequence)]
struct MessageImprint {
    algorithm: AlgorithmIdentifierOwned,
    hash: OctetString,
}

#[derive(Sequence)]
struct Accuracy {
    seconds: Option<u32>,
    #[asn1(context_specific = "0", tag_mode = "IMPLICIT", optional = "true")]
    millis: Option<u16>,
    #[asn1(context_specific = "1", tag_mode = "IMPLICIT", optional = "true")]
    micros: Option<u16>,
}

#[derive(Sequence)]
struct TstInfo {
    version: u8,
    policy: ObjectIdentifier,
    imprint: MessageImprint,
    serial: Int,
    generation_time: Any,
    accuracy: Option<Accuracy>,
    #[asn1(default = "bool::default")]
    ordering: bool,
    nonce: Option<Int>,
    #[asn1(context_specific = "0", tag_mode = "EXPLICIT", optional = "true")]
    tsa: Option<GeneralName>,
    #[asn1(context_specific = "1", tag_mode = "IMPLICIT", optional = "true")]
    extensions: Option<Extensions>,
}

fn check_token(
    token: &[u8],
    stamped: &[&[u8]],
    padded: bool,
    validator: Option<&TimestampValidator>,
) -> Result<TimestampEvidence, SignatureCheck> {
    let malformed = || unavailable("malformed RFC 3161 TSTInfo");
    let data = cms::decode_signed_data(token, padded)?;
    if data.encap_content_info.econtent_type != TST_INFO {
        return Err(unsupported("expected RFC 3161 TSTInfo"));
    }
    let signer = data
        .signer_infos
        .0
        .get(0)
        .filter(|_| data.signer_infos.0.len() == 1)
        .ok_or_else(|| unavailable("expected exactly one RFC 3161 signer"))?;
    let encoded: OctetString = data
        .encap_content_info
        .econtent
        .as_ref()
        .ok_or_else(malformed)?
        .decode_as()
        .map_err(|_| malformed())?;
    let info = TstInfo::from_der(encoded.as_bytes()).map_err(|_| malformed())?;
    if info.version != 1
        || info
            .extensions
            .as_ref()
            .is_some_and(|exts| exts.iter().any(|ext| ext.critical))
    {
        return Err(unsupported("RFC 3161 version or critical extension"));
    }
    if !valid_digest_params(&info.imprint.algorithm) {
        return Err(malformed());
    }
    if digest(info.imprint.algorithm.oid, stamped)? != info.imprint.hash.as_bytes() {
        return Err(SignatureCheck::Mismatch);
    }
    let (generation, earliest, latest) = time_interval(&info).ok_or_else(malformed)?;
    let signer = cms::verify_signer(&data, signer, &[encoded.as_bytes()])?;
    if !signer.has_certificate_binding {
        return Err(unavailable(
            "RFC 3161 signer has no signed certificate binding",
        ));
    }
    let tbs = signer.cert.tbs_certificate();
    if !matches!(tbs.get_extension::<ExtendedKeyUsage>(),
        Ok(Some((true, usage))) if usage.0.as_slice() == [TIME_STAMPING])
    {
        return Err(unavailable(
            "TSA certificate requires the critical, exclusive timeStamping EKU",
        ));
    }
    if let Some(name) = &info.tsa {
        let matches_subject =
            matches!(name, GeneralName::DirectoryName(subject) if subject == tbs.subject());
        let matches_alt = tbs
            .get_extension::<SubjectAltName>()
            .map_err(|_| malformed())?
            .is_some_and(|(_, names)| names.0.contains(name));
        if !matches_subject && !matches_alt {
            return Err(unavailable(
                "TSA name does not match the signing certificate",
            ));
        }
    }
    let mut check = SignatureCheck::Match;
    let certificate_path = validator.and_then(|validator| {
        if latest > validator.0.verification_time() {
            check = unavailable("timestamp is later than the verification time");
            return None;
        }
        Some(path_for_interval(
            &validator.0,
            &signer.certificate,
            &signer.intermediates,
            (earliest, latest),
        ))
    });
    Ok(TimestampEvidence {
        check,
        generation_time_unix_seconds: Some(generation),
        earliest_unix_seconds: Some(earliest),
        latest_unix_seconds: Some(latest),
        certificate_path,
        embedded_certificates: EmbeddedCertificate::for_signers(
            std::slice::from_ref(&signer.certificate),
            &signer.intermediates,
        ),
    })
}

fn time_interval(info: &TstInfo) -> Option<(u64, u64, u64)> {
    if info.generation_time.tag() != Tag::GeneralizedTime {
        return None;
    }
    let value = std::str::from_utf8(info.generation_time.value())
        .ok()?
        .strip_suffix('Z')?;
    let (whole, fraction) = value
        .split_once('.')
        .map_or((value, None), |(a, b)| (a, Some(b)));
    if whole.len() != 14
        || !whole.bytes().all(|b| b.is_ascii_digit())
        || fraction.is_some_and(|f| {
            f.is_empty() || f.ends_with('0') || !f.bytes().all(|b| b.is_ascii_digit())
        })
    {
        return None;
    }
    let time = DateTime::new(
        whole[..4].parse().ok()?,
        whole[4..6].parse().ok()?,
        whole[6..8].parse().ok()?,
        whole[8..10].parse().ok()?,
        whole[10..12].parse().ok()?,
        whole[12..14].parse().ok()?,
    )
    .ok()?
    .unix_duration()
    .as_secs();
    let margin = match &info.accuracy {
        Some(accuracy) => {
            let parts = [accuracy.millis, accuracy.micros];
            if parts
                .into_iter()
                .flatten()
                .any(|part| !(1..=999).contains(&part))
            {
                return None;
            }
            u64::from(accuracy.seconds.unwrap_or_default())
                + u64::from(parts.iter().any(Option::is_some))
        }
        None => 0,
    };
    Some((
        time,
        time.checked_sub(margin)?,
        time.checked_add(margin + u64::from(fraction.is_some()))?,
    ))
}

fn good_path(path: &CertificatePathReport) -> bool {
    path.meets_trust_requirements() && path.revocation == RevocationStatus::Good
}

fn path_for_interval(
    validator: &CertificateValidator,
    leaf: &[u8],
    intermediates: &[Vec<u8>],
    (earliest, latest): (u64, u64),
) -> CertificatePathReport {
    let upper = validator.validate_historical(leaf, intermediates, latest);
    if earliest == latest || !good_path(&upper) {
        return upper;
    }
    let lower = validator.validate_historical(leaf, intermediates, earliest);
    if good_path(&lower) && lower.chain == upper.chain {
        upper
    } else if good_path(&lower) {
        let mut result = upper;
        result.revocation = RevocationStatus::Unknown;
        result.reason =
            Some("one certificate path could not be established across the time interval".into());
        result
    } else {
        lower
    }
}

/// Evaluate current and optional timestamp-bounded historical signer certificate paths.
pub fn signer_paths(
    validator: &CertificateValidator,
    leaf: &[u8],
    intermediates: &[Vec<u8>],
    interval: Option<(u64, u64)>,
) -> (CertificatePathReport, Option<CertificatePathReport>) {
    let historical =
        interval.map(|bounds| path_for_interval(validator, leaf, intermediates, bounds));
    let selected = historical
        .as_ref()
        .filter(|report| good_path(report) || report.revocation == RevocationStatus::Revoked)
        .cloned()
        .unwrap_or_else(|| validator.validate_signer(leaf, intermediates));
    (selected, historical)
}
