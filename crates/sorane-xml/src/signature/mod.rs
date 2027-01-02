// SPDX-License-Identifier: MIT OR Apache-2.0

//! Signature verification results shared by format-specific verification code.
//!
//! Format-agnostic X.509/PKI, CMS, RFC 3161 timestamp, and trust-validation primitives are
//! provided by [`sorane_trust`] and re-exported here for v1.x compatibility.

#[cfg(feature = "zip")]
pub mod asic;
#[cfg(feature = "zip")]
pub mod egov;
#[cfg(feature = "pdf-signature-verification")]
pub mod pdf;
pub mod tsl;
pub mod xml;

pub use sorane_trust::{
    SignatureCheck, SignatureValidation, SignerTrust, SigningEkuPolicy, VerifyOptions, cades,
    certificate, cms, eidas, jades, lote, pki, timestamp, trust_list,
};

fn check_status_name(check: &SignatureCheck) -> &'static str {
    match check {
        SignatureCheck::Match => "match",
        SignatureCheck::Mismatch => "mismatch",
        SignatureCheck::Unsupported(_) => "unsupported",
        SignatureCheck::Unavailable(_) => "unavailable",
        _ => "unavailable",
    }
}

fn check_reason(check: &SignatureCheck) -> Option<String> {
    match check {
        SignatureCheck::Unsupported(r) | SignatureCheck::Unavailable(r) => Some(r.clone()),
        _ => None,
    }
}

fn signer_trust_name(trust: SignerTrust) -> &'static str {
    match trust {
        SignerTrust::NotEvaluated => "not_evaluated",
        SignerTrust::PathValidated => "path_validated",
        SignerTrust::Rejected => "rejected",
        SignerTrust::Indeterminate => "indeterminate",
        _ => "indeterminate",
    }
}

fn path_status_name(status: pki::CertificatePathStatus) -> &'static str {
    match status {
        pki::CertificatePathStatus::Validated => "validated",
        pki::CertificatePathStatus::Rejected => "rejected",
        pki::CertificatePathStatus::Indeterminate => "indeterminate",
        _ => "indeterminate",
    }
}

fn revocation_status_name(status: pki::RevocationStatus) -> &'static str {
    match status {
        pki::RevocationStatus::NotChecked => "not_checked",
        pki::RevocationStatus::Good => "good",
        pki::RevocationStatus::Revoked => "revoked",
        pki::RevocationStatus::Unknown => "unknown",
        _ => "unknown",
    }
}

fn match_preset_for_chain(
    chain: &[pki::CertificatePathEntry],
) -> Option<(&'static str, &'static str)> {
    let anchor = chain.last()?;
    for preset in crate::trust_anchors::all_trust_presets() {
        if preset
            .anchors
            .iter()
            .any(|a| a.sha256.eq_ignore_ascii_case(&anchor.sha256))
        {
            return Some((preset.id, preset.label));
        }
    }
    None
}

fn verification_to_summary(
    v: &xml::XmlSignatureVerification,
) -> crate::ir::SignatureVerificationSummary {
    let (
        matched_preset_id,
        matched_preset_label,
        path_status,
        revocation_status,
        chain,
        path_reason,
    ) = if let Some(ref path) = v.certificate_path {
        let preset = match_preset_for_chain(&path.chain);
        (
            preset.map(|(id, _)| id.to_owned()),
            preset.map(|(_, label)| label.to_owned()),
            Some(path_status_name(path.status).to_owned()),
            Some(revocation_status_name(path.revocation).to_owned()),
            path.chain.iter().map(|c| c.subject.clone()).collect(),
            path.reason.clone(),
        )
    } else {
        (None, None, None, None, Vec::new(), None)
    };
    let xades_binding_failed = v
        .xades_signer_certificate
        .as_ref()
        .is_some_and(|c| *c != SignatureCheck::Match);
    let xades_reason = v
        .xades_signer_certificate
        .as_ref()
        .filter(|c| **c != SignatureCheck::Match)
        .and_then(|c| {
            check_reason(c).or_else(|| Some("XAdES signing certificate digest mismatch".into()))
        });
    let reason = check_reason(&v.signature_value)
        .or(xades_reason)
        .or(path_reason);
    crate::ir::SignatureVerificationSummary {
        integrity_matches: v.integrity_matches() && !xades_binding_failed,
        signature_value_status: check_status_name(&v.signature_value).to_owned(),
        signer_trust: signer_trust_name(v.signer_trust).to_owned(),
        matched_preset_id,
        matched_preset_label,
        path_status,
        revocation_status,
        certificate_chain: chain,
        reason,
    }
}

fn merge_verifications_into_doc(
    doc: &mut crate::ir::GovDocument,
    verified: &[xml::XmlSignatureVerification],
) {
    let mut used = vec![false; doc.signatures.len()];
    let count_matches = doc.signatures.len() == verified.len();
    for (idx, v) in verified.iter().enumerate() {
        let target = v
            .id
            .as_deref()
            .and_then(|id| {
                let mut matches = doc
                    .signatures
                    .iter()
                    .enumerate()
                    .filter(|(i, s)| !used[*i] && s.id.as_deref() == Some(id));
                let first = matches.next().map(|(i, _)| i)?;
                // Only bind by Id when unique among remaining summaries.
                if matches.next().is_some() {
                    None
                } else {
                    Some(first)
                }
            })
            .or_else(|| (count_matches && idx < doc.signatures.len() && !used[idx]).then_some(idx));
        let summary = verification_to_summary(v);
        if let Some(pos) = target {
            used[pos] = true;
            doc.signatures[pos].verified = summary.integrity_matches;
            doc.signatures[pos].verification = Some(summary);
        } else {
            doc.signatures.push(crate::ir::SignatureSummary {
                id: v.id.clone(),
                c14n_method: None,
                signature_method: None,
                references: Vec::new(),
                x509_subject_name: None,
                has_x509_certificate: !v.embedded_certificates.is_empty(),
                x509_cert: None,
                has_xades: v.xades_signer_certificate.is_some() || !v.timestamps.is_empty(),
                xades_signing_time: None,
                xades_has_signing_certificate: v.xades_signer_certificate.is_some(),
                xades_has_timestamp: !v.timestamps.is_empty(),
                verified: summary.integrity_matches,
                verification: Some(summary),
            });
            used.push(true);
        }
    }
}

pub(crate) fn apply_xml_verifications(
    doc: &mut crate::ir::GovDocument,
    bytes: &[u8],
    opts: &VerifyOptions,
) -> Result<(), crate::GovXmlError> {
    if bytes.len() > xml::MAX_XML_SIGNATURE_INPUT_BYTES {
        doc.diagnostics.push(format!(
            "署名検証を省略しました（XMLサイズが検証上限 {} バイトを超過）",
            xml::MAX_XML_SIGNATURE_INPUT_BYTES
        ));
        return Ok(());
    }
    let (signer, tsa) = opts.build_validators()?;
    let policy = SignatureValidation {
        signer: signer.as_ref(),
        tsa: tsa.as_ref(),
    };
    let verified = xml::verify_xml_signatures_with_policy(bytes, policy)?;
    merge_verifications_into_doc(doc, &verified);
    Ok(())
}

#[cfg(feature = "zip")]
pub(crate) fn apply_zip_verifications(
    doc: &mut crate::ir::GovDocument,
    bytes: &[u8],
    opts: &VerifyOptions,
) -> Result<(), crate::GovXmlError> {
    let (signer, tsa) = opts.build_validators()?;
    let policy = SignatureValidation {
        signer: signer.as_ref(),
        tsa: tsa.as_ref(),
    };
    if asic::is_asic_zip(bytes) {
        let asic_report = asic::verify_asic_zip_with_policy(bytes, policy)?;
        let flattened: Vec<xml::XmlSignatureVerification> = asic_report
            .sources
            .iter()
            .flat_map(|s| s.signatures.iter().cloned())
            .collect();
        merge_verifications_into_doc(doc, &flattened);
        if !asic_report.sources.is_empty() || !asic_report.manifests.is_empty() {
            doc.metadata.push(crate::ir::KeyValue {
                label: "ASiC署名検証（一致対象ファイル）".into(),
                value: format!("{} 件", asic_report.covered_entries.len()),
            });
            doc.diagnostics.push(format!(
                "ASiC ZIP署名検証: 一致 {} 件 / 未照合 {} 件 / マニフェスト {} 件",
                asic_report.covered_entries.len(),
                asic_report.uncovered_entries.len(),
                asic_report.manifests.len()
            ));
        }
        return Ok(());
    }
    let zip_report = egov::verify_egov_zip_with_policy(bytes, policy)?;
    let flattened: Vec<xml::XmlSignatureVerification> = zip_report
        .sources
        .iter()
        .flat_map(|s| s.signatures.iter().cloned())
        .collect();
    merge_verifications_into_doc(doc, &flattened);
    if !zip_report.sources.is_empty() {
        doc.metadata.push(crate::ir::KeyValue {
            label: "署名検証（一致対象ファイル）".into(),
            value: format!("{} 件", zip_report.covered_entries.len()),
        });
        doc.diagnostics.push(format!(
            "ZIP署名検証: 一致 {} 件 / 未照合 {} 件",
            zip_report.covered_entries.len(),
            zip_report.uncovered_entries.len()
        ));
    }
    Ok(())
}
