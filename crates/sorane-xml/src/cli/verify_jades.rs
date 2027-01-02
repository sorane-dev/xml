// SPDX-License-Identifier: MIT OR Apache-2.0

//! Compact JAdES verification, SARIF v2.1.0 report serialization, and signature format sniffing.

use super::*;

pub(super) fn verify_jades_file(
    path: &str,
    bytes: &[u8],
    policy: SignatureValidation<'_>,
    trust_anchors: &[Vec<u8>],
    trust_pool: &TrustListPool,
    eval_time: Option<u64>,
    doc_sha256: Option<&str>,
) -> FileVerifyOutcome {
    let fail = |msg: String| FileVerifyOutcome {
        path: path.to_string(),
        format: "jades",
        passed: false,
        summary: msg.clone(),
        report_json: None,
        issues: vec![VerifyIssue {
            rule_id: "SORANE-SIG-001",
            level: "error",
            message: msg.clone(),
        }],
        error: Some(msg),
        etsi_entries: Vec::new(),
    };

    let Ok(compact) = std::str::from_utf8(bytes) else {
        return fail("Compact JAdES input is not valid UTF-8".into());
    };
    let parsed = match parse_compact_jades(compact) {
        Ok(p) => p,
        Err(err) => return fail(err.to_string()),
    };

    if let Some(validator) = policy.signer
        && !parsed.x5c_ders.is_empty()
    {
        match verify_compact_jades_with_validator(compact, validator, Some(trust_pool), None) {
            Ok(res) => {
                let lote_snapshot = parse_lote_json(&res.verified.payload).ok();
                let mut etsi_entries = Vec::new();
                if let (Some(doc_hash), Some(eidas)) = (doc_sha256, res.eidas.clone()) {
                    etsi_entries.push(EtsiEntryRecord {
                        signature_id: res.verified.header.kid.clone(),
                        document_name: path.to_string(),
                        document_sha256_hex: doc_hash.to_owned(),
                        signer_cert_sha256_hex: Some(res.verified.signer_cert_sha256.clone()),
                        signature_format: "JAdES",
                        validation_time_unix: eval_time,
                        report: eidas,
                    });
                }
                let report_json = serde_json::json!({
                    "valid": true,
                    "alg": res.verified.header.alg,
                    "header": res.verified.header,
                    "signer_cert_sha256": res.verified.signer_cert_sha256,
                    "payload_bytes": res.verified.payload.len(),
                    "certificate_path": res.certificate_path,
                    "eidas": res.eidas,
                    "lote_snapshot": lote_snapshot,
                });
                let summary = if lote_snapshot.is_some() {
                    format!("Compact JAdES LoTE verified ({})", res.verified.header.alg)
                } else {
                    format!("Compact JAdES verified ({})", res.verified.header.alg)
                };
                FileVerifyOutcome {
                    path: path.to_string(),
                    format: "jades",
                    passed: true,
                    summary,
                    report_json: Some(report_json),
                    error: None,
                    issues: Vec::new(),
                    etsi_entries,
                }
            }
            Err(err) => fail(err.to_string()),
        }
    } else if !trust_anchors.is_empty() {
        match verify_compact_jades(compact, trust_anchors) {
            Ok(verified) => {
                let lote_snapshot = parse_lote_json(&verified.payload).ok();
                let mut etsi_entries = Vec::new();
                if let Some(doc_hash) = doc_sha256 {
                    let direct_path = CertificatePathReport {
                        verification_time_unix_seconds: eval_time.unwrap_or(0),
                        status: CertificatePathStatus::Validated,
                        chain: Vec::new(),
                        revocation: RevocationStatus::NotChecked,
                        reason: None,
                        matched_anchor_sha256: Some(verified.signer_cert_sha256.clone()),
                        direct_trust_anchor: true,
                    };
                    let eidas = evaluate_eidas_signature(
                        &SignatureCheck::Match,
                        &direct_path,
                        &verified.signer_cert_der,
                        None,
                        trust_pool,
                        None,
                    );
                    etsi_entries.push(EtsiEntryRecord {
                        signature_id: verified.header.kid.clone(),
                        document_name: path.to_string(),
                        document_sha256_hex: doc_hash.to_owned(),
                        signer_cert_sha256_hex: Some(verified.signer_cert_sha256.clone()),
                        signature_format: "JAdES",
                        validation_time_unix: eval_time,
                        report: eidas,
                    });
                }
                let report_json = serde_json::json!({
                    "valid": true,
                    "alg": verified.header.alg,
                    "header": verified.header,
                    "signer_cert_sha256": verified.signer_cert_sha256,
                    "payload_bytes": verified.payload.len(),
                    "lote_snapshot": lote_snapshot,
                });
                FileVerifyOutcome {
                    path: path.to_string(),
                    format: "jades",
                    passed: true,
                    summary: format!("Compact JAdES verified ({})", verified.header.alg),
                    report_json: Some(report_json),
                    error: None,
                    issues: Vec::new(),
                    etsi_entries,
                }
            }
            Err(err) => fail(err.to_string()),
        }
    } else if let Some(leaf) = parsed.x5c_ders.first() {
        // Integrity-only verification against the embedded x5c leaf certificate (no trust anchor).
        match verify_compact_jades(compact, std::slice::from_ref(leaf)) {
            Ok(verified) => {
                let lote_snapshot = parse_lote_json(&verified.payload).ok();
                let mut etsi_entries = Vec::new();
                if let Some(doc_hash) = doc_sha256 {
                    let fallback = fallback_indeterminate_path(
                        eval_time,
                        "no trust anchors configured for Compact JAdES verification",
                    );
                    let eidas = evaluate_eidas_signature(
                        &SignatureCheck::Match,
                        &fallback,
                        &verified.signer_cert_der,
                        None,
                        trust_pool,
                        None,
                    );
                    etsi_entries.push(EtsiEntryRecord {
                        signature_id: verified.header.kid.clone(),
                        document_name: path.to_string(),
                        document_sha256_hex: doc_hash.to_owned(),
                        signer_cert_sha256_hex: Some(verified.signer_cert_sha256.clone()),
                        signature_format: "JAdES",
                        validation_time_unix: eval_time,
                        report: eidas,
                    });
                }
                let report_json = serde_json::json!({
                    "valid": true,
                    "trust_evaluated": false,
                    "alg": verified.header.alg,
                    "header": verified.header,
                    "signer_cert_sha256": verified.signer_cert_sha256,
                    "payload_bytes": verified.payload.len(),
                    "lote_snapshot": lote_snapshot,
                });
                FileVerifyOutcome {
                    path: path.to_string(),
                    format: "jades",
                    passed: true,
                    summary: format!(
                        "Compact JAdES integrity verified ({}, trust not evaluated)",
                        verified.header.alg
                    ),
                    report_json: Some(report_json),
                    error: None,
                    issues: Vec::new(),
                    etsi_entries,
                }
            }
            Err(err) => fail(err.to_string()),
        }
    } else {
        fail("Compact JAdES has no x5c certificate; supply --trust-anchor, --tsl, or --lote".into())
    }
}

pub(super) fn build_verify_sarif(
    bin_name: &str,
    outcomes: &[FileVerifyOutcome],
) -> serde_json::Value {
    let results: Vec<serde_json::Value> = outcomes
        .iter()
        .flat_map(|outcome| {
            outcome.issues.iter().map(|issue| {
                serde_json::json!({
                    "ruleId": issue.rule_id,
                    "level": issue.level,
                    "message": { "text": issue.message },
                    "locations": [
                        {
                            "physicalLocation": {
                                "artifactLocation": { "uri": outcome.path }
                            }
                        }
                    ]
                })
            })
        })
        .collect();
    serde_json::json!({
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": bin_name,
                        "version": env!("CARGO_PKG_VERSION"),
                        "rules": [
                            {
                                "id": "SORANE-SIG-001",
                                "shortDescription": { "text": "Signature cryptographic or integrity verification failure" },
                                "defaultConfiguration": { "level": "error" }
                            },
                            {
                                "id": "SORANE-SIG-002",
                                "shortDescription": { "text": "Certificate trust chain, revocation, or timestamp policy not met" },
                                "defaultConfiguration": { "level": "warning" }
                            },
                            {
                                "id": "SORANE-SIG-003",
                                "shortDescription": { "text": "No verifiable electronic signature found" },
                                "defaultConfiguration": { "level": "warning" }
                            }
                        ]
                    }
                },
                "results": results
            }
        ]
    })
}

pub(super) fn parse_verification_time(text: &str) -> Result<u64, String> {
    let seconds = if let Ok(seconds) = text.parse::<u64>() {
        seconds
    } else {
        let timestamp = OffsetDateTime::parse(text, &Rfc3339)
            .map_err(|err| format!("invalid --at timestamp '{text}': {err}"))?;
        u64::try_from(timestamp.unix_timestamp())
            .map_err(|_| "--at must be after the Unix epoch".to_string())?
    };
    if seconds == 0 {
        return Err("--at must be after the Unix epoch".into());
    }
    Ok(seconds)
}

pub(super) fn is_signature_zip(bytes: &[u8]) -> bool {
    is_zip_bytes(bytes) || bytes.starts_with(b"PK\x05\x06")
}

pub(super) fn is_signature_pdf(bytes: &[u8]) -> bool {
    let window = &bytes[..bytes.len().min(1024)];
    for i in 0..window.len() {
        if window[i] == b'<' {
            return false;
        }
        if window[i..].starts_with(b"%PDF-") {
            return true;
        }
    }
    false
}
