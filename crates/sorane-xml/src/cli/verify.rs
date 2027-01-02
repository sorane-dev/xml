// SPDX-License-Identifier: MIT OR Apache-2.0

//! Signature verification (`verify`, `audit`), trust anchor seeding, JAdES/PAdES/XAdES/ASiC checks, and SARIF output.

use super::*;

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum VerifyFormat {
    Json,
    Sarif,
    Summary,
    EtsiXml,
}

pub(super) struct VerifyIssue {
    pub(super) rule_id: &'static str,
    pub(super) level: &'static str,
    pub(super) message: String,
}

pub(super) struct EtsiEntryRecord {
    pub(super) signature_id: Option<String>,
    pub(super) document_name: String,
    pub(super) document_sha256_hex: String,
    pub(super) signer_cert_sha256_hex: Option<String>,
    pub(super) signature_format: &'static str,
    pub(super) validation_time_unix: Option<u64>,
    pub(super) report: EidasValidationReport,
}

pub(super) struct FileVerifyOutcome {
    pub(super) path: String,
    pub(super) format: &'static str,
    pub(super) passed: bool,
    pub(super) summary: String,
    pub(super) report_json: Option<serde_json::Value>,
    pub(super) error: Option<String>,
    pub(super) issues: Vec<VerifyIssue>,
    pub(super) etsi_entries: Vec<EtsiEntryRecord>,
}

pub(super) const MAX_BATCH_FILES: usize = 512;
pub(super) const MAX_BATCH_DEPTH: usize = 16;

pub(super) fn run_audit(args: &[String], bin_name: &str) -> Result<ExitCode, String> {
    let mut input = None;
    let mut json = false;
    for arg in args {
        match arg.as_str() {
            "--json" => json = true,
            "-h" | "--help" | "help" => {
                print_usage(bin_name);
                return Ok(ExitCode::SUCCESS);
            }
            other if other.starts_with('-') => return Err(format!("unknown option '{other}'")),
            path if input.is_none() => input = Some(path),
            other => return Err(format!("unexpected argument '{other}'")),
        }
    }
    let path = input.ok_or("missing input file path")?;
    let bytes = read_document_input(path)?;
    if crate::is_ooxml_bytes(&bytes) || is_ooxml_extension(path) {
        let mut opts = crate::OoxmlAuditOptions::default();
        opts.filename = Path::new(path)
            .file_name()
            .and_then(|n| n.to_str())
            .map(str::to_owned);
        let report = crate::audit_ooxml_with_options(&bytes, &opts);
        if json {
            println!(
                "{}",
                serde_json::to_string_pretty(&report).map_err(|e| e.to_string())?
            );
        } else {
            print!("{}", format_ooxml_audit_markdown(&report));
        }
        return Ok(if report.safe {
            ExitCode::SUCCESS
        } else {
            ExitCode::FAILURE
        });
    }
    let report = if is_zip_bytes(&bytes) {
        crate::audit_zip_security(&bytes)
    } else if crate::is_pdf_bytes(&bytes) {
        crate::audit_pdf_security(&bytes)
    } else {
        crate::audit_xml_security(&bytes)
    };
    if json {
        println!(
            "{}",
            serde_json::to_string_pretty(&report).map_err(|e| e.to_string())?
        );
    } else {
        print!("{}", report.to_markdown());
    }
    Ok(if report.safe {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    })
}

pub(super) fn run_verify(args: &[String], bin_name: &str) -> Result<ExitCode, String> {
    let mut raw_paths: Vec<&str> = Vec::new();
    let mut format = VerifyFormat::Json;
    let mut at = None;
    let mut ltv_bundle_path: Option<&str> = None;
    let mut lotl_path: Option<&str> = None;
    let mut tsl_paths: Vec<&str> = Vec::new();
    let mut lotl_anchors: Vec<Vec<u8>> = Vec::new();
    let mut lote_paths: Vec<&str> = Vec::new();
    let mut lote_anchors: Vec<Vec<u8>> = Vec::new();
    let mut allow_expired_tsl = false;
    let mut options = CertificateValidationOptions::new(0, Vec::new());
    let mut tsa = CertificateValidationOptions::new(0, Vec::new());
    let mut remaining_bytes = MAX_TOTAL_TRUST_INPUT_BYTES;
    let mut args = args.iter().map(String::as_str);
    while let Some(arg) = args.next() {
        let (group, label, limit) = match arg {
            "--ltv-bundle" => {
                if ltv_bundle_path.is_some() {
                    return Err("--ltv-bundle may be specified once".into());
                }
                ltv_bundle_path = Some(
                    args.next()
                        .ok_or("--ltv-bundle requires a bundle JSON file path")?,
                );
                continue;
            }
            "--lotl" => {
                if lotl_path.is_some() {
                    return Err("--lotl may be specified once".into());
                }
                lotl_path = Some(args.next().ok_or("--lotl requires a LOTL XML file path")?);
                continue;
            }
            "--tsl" => {
                let file = args.next().ok_or("--tsl requires a TSL XML file path")?;
                if tsl_paths.len() >= MAX_TRUST_INPUTS_PER_TYPE {
                    return Err("too many --tsl files".into());
                }
                tsl_paths.push(file);
                continue;
            }
            "--lotl-anchor" => (&mut lotl_anchors, "CERTIFICATE", MAX_CERTIFICATE_BYTES),
            "--lote" => {
                let file = args
                    .next()
                    .ok_or("--lote requires a Compact JAdES LoTE file path")?;
                if lote_paths.len() >= MAX_TRUST_INPUTS_PER_TYPE {
                    return Err("too many --lote files".into());
                }
                lote_paths.push(file);
                continue;
            }
            "--lote-anchor" => (&mut lote_anchors, "CERTIFICATE", MAX_CERTIFICATE_BYTES),
            "--allow-expired-tsl" => {
                allow_expired_tsl = true;
                continue;
            }
            "--trust-anchor" => (
                &mut options.trust_anchors,
                "CERTIFICATE",
                MAX_CERTIFICATE_BYTES,
            ),
            "--intermediate" => (
                &mut options.intermediates,
                "CERTIFICATE",
                MAX_CERTIFICATE_BYTES,
            ),
            "--crl" => (&mut options.crls, "X509 CRL", MAX_REVOCATION_EVIDENCE_BYTES),
            "--ocsp" => (
                &mut options.ocsp_responses,
                "OCSP RESPONSE",
                MAX_REVOCATION_EVIDENCE_BYTES,
            ),
            "--tsa-trust-anchor" => (&mut tsa.trust_anchors, "CERTIFICATE", MAX_CERTIFICATE_BYTES),
            "--tsa-intermediate" => (&mut tsa.intermediates, "CERTIFICATE", MAX_CERTIFICATE_BYTES),
            "--tsa-crl" => (&mut tsa.crls, "X509 CRL", MAX_REVOCATION_EVIDENCE_BYTES),
            "--tsa-ocsp" => (
                &mut tsa.ocsp_responses,
                "OCSP RESPONSE",
                MAX_REVOCATION_EVIDENCE_BYTES,
            ),
            "--format" => {
                let value = args
                    .next()
                    .ok_or("--format requires one of: json, sarif, summary, etsi-xml")?;
                format = match value {
                    "json" => VerifyFormat::Json,
                    "sarif" => VerifyFormat::Sarif,
                    "summary" => VerifyFormat::Summary,
                    "etsi-xml" => VerifyFormat::EtsiXml,
                    other => {
                        return Err(format!(
                            "unknown --format '{other}' (expected json, sarif, summary, or etsi-xml)"
                        ));
                    }
                };
                continue;
            }
            "--at" => {
                if at.is_some() {
                    return Err("--at may be specified once".into());
                }
                let value = args.next().ok_or("--at requires a verification time")?;
                at = Some(parse_verification_time(value)?);
                continue;
            }
            "--require-revocation" => {
                options.require_revocation = true;
                continue;
            }
            "-h" | "--help" => {
                print_usage(bin_name);
                return Ok(ExitCode::SUCCESS);
            }
            flag if flag.starts_with('-') => return Err(format!("unknown flag '{flag}'")),
            input => {
                raw_paths.push(input);
                continue;
            }
        };
        let file = args
            .next()
            .ok_or_else(|| format!("{arg} requires a file path"))?;
        if group.len() == MAX_TRUST_INPUTS_PER_TYPE {
            return Err(format!("too many {arg} files"));
        }
        let der = read_trust_input(file, label, limit.min(remaining_bytes))?;
        remaining_bytes -= der.len();
        group.push(der);
    }
    if raw_paths.is_empty() {
        return Err("missing input file path".into());
    }
    if !tsl_paths.is_empty() && lotl_anchors.is_empty() {
        return Err("--tsl requires at least one --lotl-anchor certificate".into());
    }
    if tsl_paths.is_empty()
        && (lotl_path.is_some() || !lotl_anchors.is_empty() || allow_expired_tsl)
    {
        return Err("--lotl, --lotl-anchor, and --allow-expired-tsl require --tsl".into());
    }
    if !lote_paths.is_empty() && lote_anchors.is_empty() {
        return Err("--lote requires at least one --lote-anchor certificate".into());
    }
    if lote_paths.is_empty() && !lote_anchors.is_empty() {
        return Err("--lote-anchor requires --lote".into());
    }
    let eval_time = if !tsl_paths.is_empty()
        || !lote_paths.is_empty()
        || !options.trust_anchors.is_empty()
        || !tsa.trust_anchors.is_empty()
    {
        Some(match at {
            Some(value) => value,
            None => SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_err(|err| err.to_string())?
                .as_secs(),
        })
    } else {
        None
    };

    let mut trust_pool = TrustListPool::new();
    let mut remaining_anchor_bytes = MAX_TRUST_ANCHOR_TOTAL_BYTES;

    if let Some(verify_ts) = eval_time
        && !tsl_paths.is_empty()
    {
        let mut tsl_opts = TslVerificationOptions::new(verify_ts, lotl_anchors);
        tsl_opts.allow_expired_next_update = allow_expired_tsl;
        let verified_tsls = if let Some(lotl_file_path) = lotl_path {
            let lotl_file = fs::File::open(lotl_file_path)
                .map_err(|err| format!("failed to open LOTL '{lotl_file_path}': {err}"))?;
            let lotl_bytes =
                read_limited(lotl_file, lotl_file_path, MAX_XML_SIGNATURE_INPUT_BYTES)?;
            let mut child_bufs = Vec::with_capacity(tsl_paths.len());
            for tsl_path in &tsl_paths {
                let tsl_file = fs::File::open(tsl_path)
                    .map_err(|err| format!("failed to open TSL '{tsl_path}': {err}"))?;
                child_bufs.push(read_limited(
                    tsl_file,
                    tsl_path,
                    MAX_XML_SIGNATURE_INPUT_BYTES,
                )?);
            }
            let child_slices: Vec<&[u8]> = child_bufs.iter().map(Vec::as_slice).collect();
            let lotl_result =
                verify_lotl_and_child_tsls(&lotl_bytes, &child_slices, &tsl_opts, None)
                    .map_err(|err| format!("LOTL/TSL verification failed: {err}"))?;
            if !lotl_result.is_trusted() {
                let mut reasons = lotl_result.rejection_reasons;
                reasons.extend(lotl_result.lotl.rejection_reasons);
                return Err(format!(
                    "LOTL/TSL chain is not trusted: {}",
                    reasons.join("; ")
                ));
            }
            if let Some(verified_lotl) = lotl_result
                .lotl
                .to_verified_trust_list(None)
                .map_err(|err| err.to_string())?
            {
                trust_pool
                    .insert_or_update(verified_lotl)
                    .map_err(|err| err.to_string())?;
            }
            lotl_result.child_tsls
        } else {
            let mut out = Vec::with_capacity(tsl_paths.len());
            for tsl_path in &tsl_paths {
                let tsl_file = fs::File::open(tsl_path)
                    .map_err(|err| format!("failed to open TSL '{tsl_path}': {err}"))?;
                let tsl_bytes = read_limited(tsl_file, tsl_path, MAX_XML_SIGNATURE_INPUT_BYTES)?;
                let verified_tsl = verify_tsl_and_extract_trust(&tsl_bytes, &tsl_opts)
                    .map_err(|err| format!("TSL '{tsl_path}' verification failed: {err}"))?;
                if !verified_tsl.is_trusted() {
                    return Err(format!(
                        "TSL '{tsl_path}' is not trusted: {}",
                        verified_tsl.rejection_reasons.join("; ")
                    ));
                }
                out.push(verified_tsl);
            }
            out
        };

        for verified_tsl in verified_tsls {
            if let Some(vlist) = verified_tsl
                .to_verified_trust_list(None)
                .map_err(|err| err.to_string())?
            {
                trust_pool
                    .insert_or_update(vlist)
                    .map_err(|err| err.to_string())?;
            }
            seed_trust_anchors(
                &mut options.trust_anchors,
                "TSL CA anchor",
                verified_tsl.ca_anchor_ders,
                &mut remaining_anchor_bytes,
            )?;
            seed_trust_anchors(
                &mut tsa.trust_anchors,
                "TSL TSA anchor",
                verified_tsl.tsa_anchor_ders,
                &mut remaining_anchor_bytes,
            )?;
        }
        options.allow_end_entity_trust_anchors = true;
        options.eku_policy = SigningEkuPolicy::EidasQualified;
        tsa.allow_end_entity_trust_anchors = true;
    }

    if let Some(verify_ts) = eval_time
        && !lote_paths.is_empty()
    {
        let mut lote_cert_opts = CertificateValidationOptions::new(verify_ts, lote_anchors.clone());
        lote_cert_opts.allow_end_entity_trust_anchors = true;
        lote_cert_opts.eku_policy = SigningEkuPolicy::EidasQualified;
        let lote_validator = CertificateValidator::new(&lote_cert_opts)
            .map_err(|err| format!("invalid --lote-anchor certificate: {err}"))?;

        for lote_path in &lote_paths {
            let lote_file = fs::File::open(lote_path)
                .map_err(|err| format!("failed to open LoTE '{lote_path}': {err}"))?;
            let lote_bytes = read_limited(lote_file, lote_path, MAX_JADES_BYTES)?;
            let compact = std::str::from_utf8(&lote_bytes)
                .map_err(|_| format!("LoTE '{lote_path}' is not valid UTF-8 Compact JAdES"))?;
            let parsed = parse_compact_jades(compact)
                .map_err(|err| format!("LoTE '{lote_path}' JAdES parse failed: {err}"))?;
            let verified_list = if !parsed.x5c_ders.is_empty() {
                verify_and_parse_jades_lote_with_validator(compact, &lote_validator, None)
                    .map_err(|err| format!("LoTE '{lote_path}' verification failed: {err}"))?
                    .0
            } else {
                verify_and_parse_jades_lote(compact, &lote_anchors, verify_ts, None)
                    .map_err(|err| format!("LoTE '{lote_path}' verification failed: {err}"))?
            };
            let ca_ders = verified_list.snapshot().active_ca_ders_at(verify_ts);
            let tsa_ders = verified_list.snapshot().active_tsa_ders_at(verify_ts);
            let extra_ders = verified_list
                .snapshot()
                .active_cert_ders_at(verify_ts, |_, eff| {
                    !eff.category.is_ca() && !eff.category.is_tsa()
                });
            trust_pool
                .insert_or_update(verified_list)
                .map_err(|err| format!("LoTE '{lote_path}' pool insert failed: {err}"))?;

            seed_trust_anchors(
                &mut options.trust_anchors,
                "LoTE CA anchor",
                ca_ders,
                &mut remaining_anchor_bytes,
            )?;
            seed_trust_anchors(
                &mut options.trust_anchors,
                "LoTE service anchor",
                extra_ders,
                &mut remaining_anchor_bytes,
            )?;
            seed_trust_anchors(
                &mut tsa.trust_anchors,
                "LoTE TSA anchor",
                tsa_ders,
                &mut remaining_anchor_bytes,
            )?;
        }
        options.allow_end_entity_trust_anchors = true;
        options.eku_policy = SigningEkuPolicy::EidasQualified;
        tsa.allow_end_entity_trust_anchors = true;
    }

    let trust_requested = !options.trust_anchors.is_empty();
    let tsa_requested = !tsa.trust_anchors.is_empty();
    if let Some(bundle_path) = ltv_bundle_path {
        if raw_paths.len() != 1 || Path::new(raw_paths[0]).is_dir() {
            return Err("--ltv-bundle requires a single input file".into());
        }
        let bundle_file = fs::File::open(bundle_path)
            .map_err(|err| format!("failed to open '{bundle_path}': {err}"))?;
        let bundle_bytes = read_limited(bundle_file, bundle_path, MAX_TOTAL_TRUST_INPUT_BYTES)?;
        let bundle = crate::ltv_bundle::LtvEvidenceBundle::from_json_bytes(&bundle_bytes)
            .map_err(|err| err.to_string())?;
        let doc_bytes = read_signature_input(raw_paths[0])?;
        if !bundle.verify_document_binding(&doc_bytes) {
            return Err(format!(
                "LTV bundle document_sha256 does not match '{}'",
                raw_paths[0]
            ));
        }
        if trust_requested {
            for (target, label, items, item_limit) in [
                (
                    &mut options.intermediates,
                    "intermediate certificate",
                    bundle.decoded_intermediates().map_err(|e| e.to_string())?,
                    MAX_CERTIFICATE_BYTES,
                ),
                (
                    &mut options.crls,
                    "CRL",
                    bundle.decoded_crls().map_err(|e| e.to_string())?,
                    MAX_REVOCATION_EVIDENCE_BYTES,
                ),
                (
                    &mut options.ocsp_responses,
                    "OCSP response",
                    bundle.decoded_ocsp_responses().map_err(|e| e.to_string())?,
                    MAX_REVOCATION_EVIDENCE_BYTES,
                ),
            ] {
                for der in items {
                    if target.len() >= MAX_TRUST_INPUTS_PER_TYPE {
                        return Err(format!("too many {label} entries with --ltv-bundle"));
                    }
                    if der.len() > item_limit || der.len() > remaining_bytes {
                        return Err(format!("LTV bundle {label} exceeds trust input size limit"));
                    }
                    remaining_bytes -= der.len();
                    target.push(der);
                }
            }
        }
    }
    if !trust_requested
        && (!options.intermediates.is_empty()
            || !options.crls.is_empty()
            || !options.ocsp_responses.is_empty()
            || options.require_revocation)
    {
        return Err(
            "certificate validation options require --trust-anchor, --tsl, or --lote".into(),
        );
    }
    if !tsa_requested
        && (!tsa.intermediates.is_empty() || !tsa.crls.is_empty() || !tsa.ocsp_responses.is_empty())
    {
        return Err(
            "timestamp validation options require --tsa-trust-anchor, --tsl, or --lote".into(),
        );
    }
    if at.is_some()
        && !trust_requested
        && !tsa_requested
        && tsl_paths.is_empty()
        && lote_paths.is_empty()
    {
        return Err("--at requires certificate, timestamp, TSL, or LoTE trust anchors".into());
    }
    if let Some(verify_ts) = eval_time {
        options.verification_time_unix_seconds = verify_ts;
        tsa.verification_time_unix_seconds = verify_ts;
    }
    let validator = trust_requested
        .then(|| CertificateValidator::new(&options))
        .transpose()
        .map_err(|err| err.to_string())?;
    let tsa = tsa_requested
        .then(|| TimestampValidator::new(&tsa))
        .transpose()
        .map_err(|err| err.to_string())?;
    let policy = SignatureValidation {
        signer: validator.as_ref(),
        tsa: tsa.as_ref(),
    };

    let single_file_mode = raw_paths.len() == 1 && !Path::new(raw_paths[0]).is_dir();
    let target_paths = expand_verify_paths(&raw_paths)?;
    if target_paths.is_empty() {
        return Err(
            "no verifiable .xml, .zip, .asice, .asics, .pdf, .jws, .jades, or .jose files found"
                .into(),
        );
    }

    let collect_etsi = format == VerifyFormat::EtsiXml;
    let active_pool = (!trust_pool.lists().is_empty()).then_some(&trust_pool);
    let outcomes: Vec<FileVerifyOutcome> = target_paths
        .iter()
        .map(|p| {
            verify_single_file(
                p,
                policy,
                &options.trust_anchors,
                active_pool,
                eval_time,
                trust_requested,
                tsa_requested,
                collect_etsi,
            )
        })
        .collect();

    if single_file_mode && format == VerifyFormat::Json {
        let outcome = &outcomes[0];
        if let Some(err) = &outcome.error {
            return Err(err.clone());
        }
        if let Some(report_json) = &outcome.report_json {
            let json = serde_json::to_string_pretty(report_json).map_err(|err| err.to_string())?;
            println!("{json}");
        }
        return Ok(if outcome.passed {
            ExitCode::SUCCESS
        } else {
            ExitCode::FAILURE
        });
    }

    let total = outcomes.len();
    let passed_count = outcomes.iter().filter(|o| o.passed).count();
    let failed_count = total - passed_count;

    match format {
        VerifyFormat::Json => {
            let files: Vec<serde_json::Value> = outcomes
                .iter()
                .map(|o| {
                    serde_json::json!({
                        "path": o.path,
                        "format": o.format,
                        "passed": o.passed,
                        "summary": o.summary,
                        "error": o.error,
                        "report": o.report_json,
                    })
                })
                .collect();
            let payload = serde_json::json!({
                "summary": {
                    "total": total,
                    "passed": passed_count,
                    "failed": failed_count,
                },
                "files": files,
            });
            println!(
                "{}",
                serde_json::to_string_pretty(&payload).map_err(|err| err.to_string())?
            );
        }
        VerifyFormat::Summary => {
            for o in &outcomes {
                let status = if o.passed { "PASS" } else { "FAIL" };
                println!("{status} [{}] {} — {}", o.format, o.path, o.summary);
            }
            println!("Summary: {passed_count}/{total} passed, {failed_count} failed");
        }
        VerifyFormat::Sarif => {
            let sarif = build_verify_sarif(bin_name, &outcomes);
            println!(
                "{}",
                serde_json::to_string_pretty(&sarif).map_err(|err| err.to_string())?
            );
        }
        VerifyFormat::EtsiXml => {
            let entries: Vec<EtsiSignatureReportEntry<'_>> = outcomes
                .iter()
                .flat_map(|o| o.etsi_entries.iter())
                .map(|rec| {
                    let mut entry = EtsiSignatureReportEntry::new(&rec.report)
                        .with_document_name(&rec.document_name)
                        .with_document_sha256_hex(&rec.document_sha256_hex)
                        .with_signature_format(rec.signature_format);
                    if let Some(id) = rec.signature_id.as_deref() {
                        entry = entry.with_signature_id(id);
                    }
                    if let Some(cert_hex) = rec.signer_cert_sha256_hex.as_deref() {
                        entry = entry.with_signer_cert_sha256_hex(cert_hex);
                    }
                    if let Some(ts) = rec.validation_time_unix {
                        entry = entry.with_validation_time_unix(ts);
                    }
                    entry
                })
                .collect();
            print!("{}", render_etsi_validation_report_xml(&entries));
        }
    }

    Ok(if failed_count == 0 {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    })
}

pub(super) fn seed_trust_anchors(
    target: &mut Vec<Vec<u8>>,
    label: &str,
    ders: Vec<Vec<u8>>,
    remaining_anchor_bytes: &mut usize,
) -> Result<(), String> {
    for der in ders {
        if target.iter().any(|existing| existing == &der) {
            continue;
        }
        if target.len() >= MAX_TRUST_ANCHORS {
            return Err(format!("too many {label} entries"));
        }
        if der.len() > MAX_CERTIFICATE_BYTES || der.len() > *remaining_anchor_bytes {
            return Err(format!("{label} exceeds trust anchor size limit"));
        }
        *remaining_anchor_bytes -= der.len();
        target.push(der);
    }
    Ok(())
}

pub(super) fn expand_verify_paths(raw_paths: &[&str]) -> Result<Vec<String>, String> {
    let mut out = Vec::new();
    for &raw in raw_paths {
        let path = Path::new(raw);
        if path.is_dir() {
            collect_verifiable_files(path, 0, &mut out)?;
        } else {
            if out.len() >= MAX_BATCH_FILES {
                return Err(format!("batch limit exceeded ({MAX_BATCH_FILES} files)"));
            }
            out.push(raw.to_string());
        }
    }
    Ok(out)
}

pub(super) fn collect_verifiable_files(
    dir: &Path,
    depth: usize,
    out: &mut Vec<String>,
) -> Result<(), String> {
    if depth > MAX_BATCH_DEPTH {
        return Ok(());
    }
    let mut entries: Vec<_> = fs::read_dir(dir)
        .map_err(|err| format!("failed to read directory '{}': {err}", dir.display()))?
        .collect::<Result<Vec<_>, _>>()
        .map_err(|err| format!("failed to list directory '{}': {err}", dir.display()))?;
    entries.sort_by_key(|entry| entry.file_name());
    for entry in entries {
        let name = entry.file_name();
        if name.to_string_lossy().starts_with('.') {
            continue;
        }
        let file_type = entry.file_type().map_err(|err| {
            format!(
                "failed to inspect entry '{}': {err}",
                entry.path().display()
            )
        })?;
        if file_type.is_symlink() {
            continue;
        }
        let path = entry.path();
        if file_type.is_dir() {
            collect_verifiable_files(&path, depth + 1, out)?;
        } else if file_type.is_file() && has_verifiable_extension(&path) {
            if out.len() >= MAX_BATCH_FILES {
                return Err(format!("batch limit exceeded ({MAX_BATCH_FILES} files)"));
            }
            out.push(path.to_string_lossy().into_owned());
        }
    }
    Ok(())
}

pub(super) fn has_verifiable_extension(path: &Path) -> bool {
    path.extension()
        .and_then(|ext| ext.to_str())
        .is_some_and(|ext| {
            ext.eq_ignore_ascii_case("xml")
                || ext.eq_ignore_ascii_case("zip")
                || ext.eq_ignore_ascii_case("asice")
                || ext.eq_ignore_ascii_case("asics")
                || ext.eq_ignore_ascii_case("pdf")
                || ext.eq_ignore_ascii_case("jws")
                || ext.eq_ignore_ascii_case("jades")
                || ext.eq_ignore_ascii_case("jose")
        })
}

pub(super) fn looks_like_compact_jades(path: &str, bytes: &[u8]) -> bool {
    let ext_match = Path::new(path)
        .extension()
        .and_then(|ext| ext.to_str())
        .is_some_and(|ext| {
            ext.eq_ignore_ascii_case("jws")
                || ext.eq_ignore_ascii_case("jades")
                || ext.eq_ignore_ascii_case("jose")
        });
    if ext_match {
        return true;
    }
    let Ok(text) = std::str::from_utf8(bytes) else {
        return false;
    };
    let trimmed = text.trim();
    trimmed.starts_with("eyJ") && trimmed.split('.').count() == 3
}

pub(super) fn fallback_indeterminate_path(
    eval_time: Option<u64>,
    reason: &str,
) -> CertificatePathReport {
    CertificatePathReport {
        verification_time_unix_seconds: eval_time.unwrap_or(0),
        status: CertificatePathStatus::Indeterminate,
        chain: Vec::new(),
        revocation: RevocationStatus::NotChecked,
        reason: Some(reason.to_owned()),
        matched_anchor_sha256: None,
        direct_trust_anchor: false,
    }
}

pub(super) fn pdf_report_matches(
    report: &crate::signature::pdf::PdfSignatureVerification,
    trust_requested: bool,
    tsa_requested: bool,
) -> bool {
    report.check == SignatureCheck::Match
        && report.post_signature_update != Some(PdfRevisionPostUpdate::ContentModified)
        && report.coverage != PdfCoverage::Unverified
        && (!tsa_requested
            || report
                .timestamp
                .as_ref()
                .is_some_and(|stamp| stamp.trusted_interval().is_some()))
        && (!trust_requested
            || report.document_timestamp
            || report
                .certificate_path
                .as_ref()
                .is_some_and(|path| path.meets_trust_requirements()))
}

pub(super) fn xml_signature_matches(
    sig: &crate::signature::xml::XmlSignatureVerification,
    trust_requested: bool,
    tsa_requested: bool,
) -> bool {
    sig.integrity_matches()
        && sig
            .xades_signer_certificate
            .as_ref()
            .is_none_or(|c| *c == SignatureCheck::Match)
        && (!tsa_requested
            || sig
                .timestamps
                .iter()
                .any(|stamp| stamp.trusted_interval().is_some()))
        && (!trust_requested
            || sig
                .certificate_path
                .as_ref()
                .is_some_and(|path| path.meets_trust_requirements()))
}

#[allow(clippy::too_many_arguments)]
pub(super) fn verify_single_file(
    path: &str,
    policy: SignatureValidation<'_>,
    trust_anchors: &[Vec<u8>],
    trust_pool: Option<&TrustListPool>,
    eval_time: Option<u64>,
    trust_requested: bool,
    tsa_requested: bool,
    collect_etsi: bool,
) -> FileVerifyOutcome {
    let bytes = match read_signature_input(path) {
        Ok(bytes) => bytes,
        Err(err) => {
            return FileVerifyOutcome {
                path: path.to_string(),
                format: "error",
                passed: false,
                summary: err.clone(),
                report_json: None,
                issues: vec![VerifyIssue {
                    rule_id: "SORANE-SIG-001",
                    level: "error",
                    message: err.clone(),
                }],
                error: Some(err),
                etsi_entries: Vec::new(),
            };
        }
    };
    let doc_sha256 = collect_etsi.then(|| sha256_hex(&bytes));
    let empty_pool = TrustListPool::new();
    let effective_pool = trust_pool.unwrap_or(&empty_pool);

    if is_signature_pdf(&bytes) {
        match verify_pdf_signatures(&bytes, policy) {
            Ok(reports) => {
                let current = reports.iter().any(|report| {
                    !report.document_timestamp
                        && (report.coverage == PdfCoverage::CurrentRevision
                            || (report.coverage == PdfCoverage::EarlierRevision
                                && report.post_signature_update
                                    == Some(PdfRevisionPostUpdate::LtvOnly)))
                });
                let valid = reports
                    .iter()
                    .all(|report| pdf_report_matches(report, trust_requested, tsa_requested));
                let passed = current && valid;
                let mut issues = Vec::new();
                let mut etsi_entries = Vec::new();
                if reports.is_empty() {
                    issues.push(VerifyIssue {
                        rule_id: "SORANE-SIG-003",
                        level: "warning",
                        message: "No PDF signature found".into(),
                    });
                } else {
                    if !current {
                        issues.push(VerifyIssue {
                            rule_id: "SORANE-SIG-001",
                            level: "error",
                            message: "No PDF signature covers the current document revision".into(),
                        });
                    }
                    for report in &reports {
                        let (obj_num, obj_gen) = report.object_id;
                        if report.check != SignatureCheck::Match {
                            issues.push(VerifyIssue {
                                rule_id: "SORANE-SIG-001",
                                level: "error",
                                message: format!(
                                    "PDF signature ({obj_num} {obj_gen} R) cryptographic check failed ({:?})",
                                    report.check
                                ),
                            });
                        } else if !pdf_report_matches(report, trust_requested, tsa_requested) {
                            issues.push(VerifyIssue {
                                rule_id: "SORANE-SIG-002",
                                level: "warning",
                                message: format!(
                                    "PDF signature ({obj_num} {obj_gen} R) did not satisfy certificate trust or timestamp requirements",
                                ),
                            });
                        }
                        if let Some(ref doc_hash) = doc_sha256 {
                            let fallback = fallback_indeterminate_path(
                                eval_time,
                                "certificate path validator was not configured",
                            );
                            let path_rep = report.certificate_path.as_ref().unwrap_or(&fallback);
                            let eidas = evaluate_eidas_signature(
                                &report.check,
                                path_rep,
                                &[],
                                report.timestamp.as_ref(),
                                effective_pool,
                                None,
                            );
                            etsi_entries.push(EtsiEntryRecord {
                                signature_id: Some(format!("pdf-{obj_num}-{obj_gen}")),
                                document_name: path.to_string(),
                                document_sha256_hex: doc_hash.clone(),
                                signer_cert_sha256_hex: report.matching_certificate_sha256.clone(),
                                signature_format: "PAdES",
                                validation_time_unix: eval_time,
                                report: eidas,
                            });
                        }
                    }
                }
                let summary = if passed {
                    format!("{} PDF signature(s) verified", reports.len())
                } else if let Some(first) = issues.first() {
                    first.message.clone()
                } else {
                    "PDF signature verification failed".into()
                };
                FileVerifyOutcome {
                    path: path.to_string(),
                    format: "pdf",
                    passed,
                    summary,
                    report_json: serde_json::to_value(&reports).ok(),
                    error: None,
                    issues,
                    etsi_entries,
                }
            }
            Err(err) => {
                let msg = err.to_string();
                FileVerifyOutcome {
                    path: path.to_string(),
                    format: "pdf",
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
                }
            }
        }
    } else if is_signature_zip(&bytes) && is_asic_zip(&bytes) {
        let asic_res = if collect_etsi || trust_pool.is_some() {
            verify_asic_zip_with_trust_pool(&bytes, policy, effective_pool, None)
        } else {
            verify_asic_zip_with_policy(&bytes, policy)
        };
        match asic_res {
            Ok(report) => {
                let xml_ok = report
                    .sources
                    .iter()
                    .flat_map(|source| &source.signatures)
                    .all(|sig| xml_signature_matches(sig, trust_requested, tsa_requested));
                let cms_ok = report.cms_sources.iter().all(|src| {
                    src.check == SignatureCheck::Match
                        && (!trust_requested
                            || src
                                .certificate_path
                                .as_ref()
                                .is_some_and(|path| path.meets_trust_requirements()))
                        && (!tsa_requested
                            || src
                                .timestamp
                                .as_ref()
                                .is_some_and(|stamp| stamp.trusted_interval().is_some()))
                });
                let tst_ok = report.timestamp_sources.iter().all(|src| {
                    src.evidence.check == SignatureCheck::Match
                        && (!tsa_requested || src.evidence.trusted_interval().is_some())
                });
                let passed = report.integrity_matches() && xml_ok && cms_ok && tst_ok;
                let xml_sig_count: usize = report.sources.iter().map(|s| s.signatures.len()).sum();
                let cms_sig_count = report.cms_sources.len();
                let tst_count = report.timestamp_sources.len();
                let total_artifacts = xml_sig_count + cms_sig_count + tst_count;
                let manifest_count = report.manifests.len();
                let mut issues = Vec::new();
                if total_artifacts == 0 {
                    issues.push(VerifyIssue {
                        rule_id: "SORANE-SIG-003",
                        level: "warning",
                        message: "No verifiable signature or timestamp found in ASiC container"
                            .into(),
                    });
                } else if !report.integrity_matches() {
                    issues.push(VerifyIssue {
                        rule_id: "SORANE-SIG-001",
                        level: "error",
                        message:
                            "ASiC container signature, timestamp, or manifest digest check failed"
                                .into(),
                    });
                } else if !xml_ok || !cms_ok || !tst_ok {
                    issues.push(VerifyIssue {
                        rule_id: "SORANE-SIG-002",
                        level: "warning",
                        message:
                            "ASiC container signature did not satisfy trust or timestamp requirements"
                                .into(),
                    });
                }
                let mut etsi_entries = Vec::new();
                if let Some(ref doc_hash) = doc_sha256 {
                    for src in &report.sources {
                        for (idx, (sig, eidas)) in
                            src.signatures.iter().zip(&src.eidas_reports).enumerate()
                        {
                            etsi_entries.push(EtsiEntryRecord {
                                signature_id: sig
                                    .id
                                    .clone()
                                    .or_else(|| Some(format!("{}#{}", src.name, idx + 1))),
                                document_name: format!("{path}::{}", src.name),
                                document_sha256_hex: doc_hash.clone(),
                                signer_cert_sha256_hex: sig.matching_certificate_sha256.clone(),
                                signature_format: "ASiC-XAdES",
                                validation_time_unix: eval_time,
                                report: eidas.clone(),
                            });
                        }
                    }
                    for cms in &report.cms_sources {
                        if let Some(ref eidas) = cms.eidas {
                            etsi_entries.push(EtsiEntryRecord {
                                signature_id: Some(cms.name.clone()),
                                document_name: format!(
                                    "{path}::{}",
                                    cms.target_entry.as_deref().unwrap_or(&cms.name)
                                ),
                                document_sha256_hex: doc_hash.clone(),
                                signer_cert_sha256_hex: cms.matching_certificate_sha256.clone(),
                                signature_format: "ASiC-CAdES",
                                validation_time_unix: eval_time,
                                report: eidas.clone(),
                            });
                        }
                    }
                }
                let summary = if passed {
                    format!(
                        "ASiC verified ({xml_sig_count} XAdES, {cms_sig_count} CAdES, {tst_count} TST, {manifest_count} manifest(s), {} covered entry(ies))",
                        report.covered_entries.len()
                    )
                } else if let Some(first) = issues.first() {
                    first.message.clone()
                } else {
                    "ASiC verification failed".into()
                };
                FileVerifyOutcome {
                    path: path.to_string(),
                    format: "asic",
                    passed,
                    summary,
                    report_json: serde_json::to_value(&report).ok(),
                    error: None,
                    issues,
                    etsi_entries,
                }
            }
            Err(err) => {
                let msg = err.to_string();
                FileVerifyOutcome {
                    path: path.to_string(),
                    format: "asic",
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
                }
            }
        }
    } else if is_signature_zip(&bytes) {
        match verify_egov_zip_with_policy(&bytes, policy) {
            Ok(report) => {
                let xml_ok = report
                    .sources
                    .iter()
                    .flat_map(|source| &source.signatures)
                    .all(|sig| xml_signature_matches(sig, trust_requested, tsa_requested));
                let pdf_ok = report.pdf_sources.iter().all(|source| {
                    source.error.is_none()
                        && source
                            .signatures
                            .iter()
                            .all(|sig| pdf_report_matches(sig, trust_requested, tsa_requested))
                });
                let passed = report.integrity_matches() && xml_ok && pdf_ok;
                let xml_sig_count: usize = report.sources.iter().map(|s| s.signatures.len()).sum();
                let pdf_sig_count: usize =
                    report.pdf_sources.iter().map(|s| s.signatures.len()).sum();
                let mut issues = Vec::new();
                if xml_sig_count == 0 && pdf_sig_count == 0 {
                    issues.push(VerifyIssue {
                        rule_id: "SORANE-SIG-003",
                        level: "warning",
                        message: "No verifiable signature found in ZIP package".into(),
                    });
                } else if !report.integrity_matches() {
                    issues.push(VerifyIssue {
                        rule_id: "SORANE-SIG-001",
                        level: "error",
                        message: "ZIP package signature or embedded PDF integrity check failed"
                            .into(),
                    });
                } else if !xml_ok || !pdf_ok {
                    issues.push(VerifyIssue {
                        rule_id: "SORANE-SIG-002",
                        level: "warning",
                        message:
                            "ZIP package signature did not satisfy trust or timestamp requirements"
                                .into(),
                    });
                }
                let summary = if passed {
                    format!("ZIP verified ({xml_sig_count} XML + {pdf_sig_count} PDF signature(s))")
                } else if let Some(first) = issues.first() {
                    first.message.clone()
                } else {
                    "ZIP verification failed".into()
                };
                FileVerifyOutcome {
                    path: path.to_string(),
                    format: "zip",
                    passed,
                    summary,
                    report_json: serde_json::to_value(&report).ok(),
                    error: None,
                    issues,
                    etsi_entries: Vec::new(),
                }
            }
            Err(err) => {
                let msg = err.to_string();
                FileVerifyOutcome {
                    path: path.to_string(),
                    format: "zip",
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
                }
            }
        }
    } else if looks_like_compact_jades(path, &bytes) {
        verify_jades_file(
            path,
            &bytes,
            policy,
            trust_anchors,
            effective_pool,
            eval_time,
            doc_sha256.as_deref(),
        )
    } else if collect_etsi {
        match verify_xml_signatures_with_trust_pool(&bytes, policy, effective_pool, None) {
            Ok(assessments) => {
                let signatures: Vec<_> =
                    assessments.iter().map(|a| a.verification.clone()).collect();
                let passed = !signatures.is_empty()
                    && signatures
                        .iter()
                        .all(|sig| xml_signature_matches(sig, trust_requested, tsa_requested));
                let mut issues = Vec::new();
                let mut etsi_entries = Vec::new();
                let doc_hash = doc_sha256.unwrap_or_default();
                if signatures.is_empty() {
                    issues.push(VerifyIssue {
                        rule_id: "SORANE-SIG-003",
                        level: "warning",
                        message: "No XML signature found".into(),
                    });
                } else {
                    for (idx, a) in assessments.into_iter().enumerate() {
                        if !a.verification.integrity_matches() {
                            issues.push(VerifyIssue {
                                rule_id: "SORANE-SIG-001",
                                level: "error",
                                message: format!(
                                    "XML signature #{} integrity verification failed",
                                    idx + 1
                                ),
                            });
                        } else if !xml_signature_matches(
                            &a.verification,
                            trust_requested,
                            tsa_requested,
                        ) {
                            issues.push(VerifyIssue {
                                rule_id: "SORANE-SIG-002",
                                level: "warning",
                                message: format!(
                                    "XML signature #{} did not satisfy certificate trust or timestamp requirements",
                                    idx + 1
                                ),
                            });
                        }
                        etsi_entries.push(EtsiEntryRecord {
                            signature_id: a.verification.id.clone(),
                            document_name: path.to_string(),
                            document_sha256_hex: doc_hash.clone(),
                            signer_cert_sha256_hex: a
                                .verification
                                .matching_certificate_sha256
                                .clone(),
                            signature_format: "XAdES",
                            validation_time_unix: eval_time,
                            report: a.eidas,
                        });
                    }
                }
                let summary = if passed {
                    format!("{} XML signature(s) verified", signatures.len())
                } else if let Some(first) = issues.first() {
                    first.message.clone()
                } else {
                    "XML signature verification failed".into()
                };
                FileVerifyOutcome {
                    path: path.to_string(),
                    format: "xml",
                    passed,
                    summary,
                    report_json: serde_json::to_value(&signatures).ok(),
                    error: None,
                    issues,
                    etsi_entries,
                }
            }
            Err(err) => {
                let msg = err.to_string();
                FileVerifyOutcome {
                    path: path.to_string(),
                    format: "xml",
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
                }
            }
        }
    } else {
        match verify_xml_signatures_with_policy(&bytes, policy) {
            Ok(signatures) => {
                let passed = !signatures.is_empty()
                    && signatures
                        .iter()
                        .all(|sig| xml_signature_matches(sig, trust_requested, tsa_requested));
                let mut issues = Vec::new();
                if signatures.is_empty() {
                    issues.push(VerifyIssue {
                        rule_id: "SORANE-SIG-003",
                        level: "warning",
                        message: "No XML signature found".into(),
                    });
                } else {
                    for (idx, sig) in signatures.iter().enumerate() {
                        if !sig.integrity_matches() {
                            issues.push(VerifyIssue {
                                rule_id: "SORANE-SIG-001",
                                level: "error",
                                message: format!(
                                    "XML signature #{} integrity verification failed",
                                    idx + 1
                                ),
                            });
                        } else if !xml_signature_matches(sig, trust_requested, tsa_requested) {
                            issues.push(VerifyIssue {
                                rule_id: "SORANE-SIG-002",
                                level: "warning",
                                message: format!(
                                    "XML signature #{} did not satisfy certificate trust or timestamp requirements",
                                    idx + 1
                                ),
                            });
                        }
                    }
                }
                let summary = if passed {
                    format!("{} XML signature(s) verified", signatures.len())
                } else if let Some(first) = issues.first() {
                    first.message.clone()
                } else {
                    "XML signature verification failed".into()
                };
                FileVerifyOutcome {
                    path: path.to_string(),
                    format: "xml",
                    passed,
                    summary,
                    report_json: serde_json::to_value(&signatures).ok(),
                    error: None,
                    issues,
                    etsi_entries: Vec::new(),
                }
            }
            Err(err) => {
                let msg = err.to_string();
                FileVerifyOutcome {
                    path: path.to_string(),
                    format: "xml",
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
                }
            }
        }
    }
}
