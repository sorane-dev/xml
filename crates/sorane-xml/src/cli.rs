// SPDX-License-Identifier: MIT OR Apache-2.0

//! CLI implementation for `sorane-xml`.

use std::{
    env, fs,
    io::{BufRead, BufReader, Read},
    path::Path,
    process::ExitCode,
    time::{SystemTime, UNIX_EPOCH},
};

use crate::{
    FormatRegistry, PureRustXslt1Engine, SandboxOptions, TrustListPool, XsltOptions,
    build_sandboxed_iframe_tag,
    etsi_report::{EtsiSignatureReportEntry, render_etsi_validation_report_xml},
    render_official_package_with_registry, render_xml_with_xsl_with_registry, sha256_hex,
    signature::{
        SignatureCheck, SignatureValidation, SigningEkuPolicy,
        asic::{is_asic_zip, verify_asic_zip_with_policy, verify_asic_zip_with_trust_pool},
        egov::{MAX_EGOV_ZIP_INPUT_BYTES, verify_egov_zip_with_policy},
        eidas::{EidasValidationReport, evaluate_eidas_signature},
        jades::{
            MAX_JADES_BYTES, parse_compact_jades, verify_compact_jades,
            verify_compact_jades_with_validator,
        },
        lote::{
            parse_lote_json, verify_and_parse_jades_lote,
            verify_and_parse_jades_lote_with_validator,
        },
        pdf::{
            MAX_PDF_SIGNATURE_INPUT_BYTES, PdfCoverage, PdfRevisionPostUpdate,
            verify_pdf_signatures,
        },
        pki::{
            CertificatePathReport, CertificatePathStatus, CertificateValidationOptions,
            CertificateValidator, MAX_CERTIFICATE_BYTES, MAX_REVOCATION_EVIDENCE_BYTES,
            MAX_TOTAL_TRUST_INPUT_BYTES, MAX_TRUST_ANCHOR_TOTAL_BYTES, MAX_TRUST_ANCHORS,
            MAX_TRUST_INPUTS_PER_TYPE, RevocationStatus, TimestampValidator,
        },
        tsl::{TslVerificationOptions, verify_lotl_and_child_tsls, verify_tsl_and_extract_trust},
        xml::{
            MAX_XML_SIGNATURE_INPUT_BYTES, verify_xml_signatures_with_policy,
            verify_xml_signatures_with_trust_pool,
        },
    },
    xml_util::{DEFAULT_MAX_XML_BYTES, escape_html},
    zip::{MAX_TOTAL_BYTES, is_zip_bytes},
};
use time::{OffsetDateTime, format_description::well_known::Rfc3339};

/// Execute the XML inspection, audit, verification, and rendering CLI under `bin_name`.
pub fn run_cli(bin_name: &str) -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    let result = match args.first().map(String::as_str) {
        Some("verify") => run_verify(&args[1..], bin_name),
        Some("audit") => run_audit(&args[1..], bin_name),
        Some("verify-render") => run_verify_render(&args[1..], bin_name),
        Some("verify-ooxml-pdfa3") => run_verify_ooxml_pdfa3(&args[1..], bin_name),
        _ => run(&args, bin_name).map(|()| ExitCode::SUCCESS),
    };
    match result {
        Ok(code) => code,
        Err(err) => {
            eprintln!("{bin_name}: {err}");
            ExitCode::FAILURE
        }
    }
}

fn run(args: &[String], bin_name: &str) -> Result<(), String> {
    let Some(cmd) = args.first().map(String::as_str) else {
        print_usage(bin_name);
        return Err("missing subcommand".into());
    };
    match cmd {
        "inspect" => run_inspect(&args[1..]),
        "render" => run_render(&args[1..]),
        "render-ooxml" => run_render_ooxml(&args[1..]),
        "embed-ooxml-pdfa3" => run_embed_ooxml_pdfa3(&args[1..]),
        "diff" => run_diff(&args[1..]),
        "font-coverage" => run_font_coverage(&args[1..]),
        "redact" => run_redact(&args[1..]),
        "ltv-request" => run_ltv_request(&args[1..]),
        "validate-view" => run_validate_view(&args[1..]),
        "list-formats" => run_list_formats(&args[1..]),
        "-h" | "--help" | "help" => {
            print_usage(bin_name);
            Ok(())
        }
        other => {
            print_usage(bin_name);
            Err(format!("unknown subcommand '{other}'"))
        }
    }
}

fn print_usage(bin_name: &str) {
    eprintln!(
        "Usage:\n\
         \x20 {bin_name} inspect <file.xml|file.zip|file.pdf|file.docx|file.xlsx|file.pptx> [--json|--html|--print-html|--svg] [--view <view.json>]... [--views-dir <dir>]\n\
         \x20 {bin_name} audit <file.xml|file.xsl|file.svg|file.zip|file.pdf|file.docx|file.xlsx|file.pptx> [--json]\n\
         \x20 {bin_name} verify <file|dir>... [--format json|sarif|summary|etsi-xml] [--ltv-bundle <bundle.json>] [--trust-anchor <cert>]... [--intermediate <cert>]... [--at <RFC3339|unix-seconds>] [--crl <file>]... [--ocsp <file>]... [--require-revocation]\n\
         \x20     [--lotl <lotl.xml>] [--tsl <tsl.xml>]... [--lotl-anchor <cert>]... [--allow-expired-tsl]\n\
         \x20     [--lote <lote.jws>]... [--lote-anchor <cert>]...\n\
         \x20     [--tsa-trust-anchor <cert>]... [--tsa-intermediate <cert>]... [--tsa-crl <file>]... [--tsa-ocsp <file>]...\n\
         \x20 {bin_name} render <file.zip|file.xml> [--xsl <file.xsl>] [--out-dir <dir>] [--view <view.json>]... [--views-dir <dir>]\n\
         \x20 {bin_name} render-ooxml <file.docx|file.xlsx|file.pptx> [--format html|svg|ir-json] [--preset default|typeset-pdfa] [--out <file>] [--css-out <file.css>] [--envelope-out <envelope.json>] [--show-track-changes] [--include-hidden]\n\
         \x20 {bin_name} verify-render <original.docx|xlsx|pptx> <envelope.json> <rendered.html|svg|json> [--preset default|typeset-pdfa] [--show-track-changes] [--include-hidden] [--json]\n\
         \x20 {bin_name} embed-ooxml-pdfa3 <base.pdf> <original.docx|xlsx|pptx> --out <archive.pdf> [--source-name <name>] [--envelope-out <envelope.json>] [--preset default|typeset-pdfa] [--show-track-changes] [--include-hidden]\n\
         \x20 {bin_name} verify-ooxml-pdfa3 <archive.pdf> <source-filename> [--preset default|typeset-pdfa] [--show-track-changes] [--include-hidden] [--json]\n\
         \x20 {bin_name} diff <before.xml> <after.xml> [--json|--html]\n\
         \x20 {bin_name} font-coverage <file.xml> [--json]\n\
         \x20 {bin_name} redact <file.xml> [--mode mask|pseudonymize] [--json]\n\
         \x20 {bin_name} ltv-request <file.xml|file.zip|file.pdf>\n\
         \x20 {bin_name} validate-view <view.json|dir>...\n\
         \x20 {bin_name} list-formats [--json | --markdown] [--view <view.json>]... [--views-dir <dir>]"
    );
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum VerifyFormat {
    Json,
    Sarif,
    Summary,
    EtsiXml,
}

struct VerifyIssue {
    rule_id: &'static str,
    level: &'static str,
    message: String,
}

struct EtsiEntryRecord {
    signature_id: Option<String>,
    document_name: String,
    document_sha256_hex: String,
    signer_cert_sha256_hex: Option<String>,
    signature_format: &'static str,
    validation_time_unix: Option<u64>,
    report: EidasValidationReport,
}

struct FileVerifyOutcome {
    path: String,
    format: &'static str,
    passed: bool,
    summary: String,
    report_json: Option<serde_json::Value>,
    error: Option<String>,
    issues: Vec<VerifyIssue>,
    etsi_entries: Vec<EtsiEntryRecord>,
}

const MAX_BATCH_FILES: usize = 512;
const MAX_BATCH_DEPTH: usize = 16;

fn run_audit(args: &[String], bin_name: &str) -> Result<ExitCode, String> {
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

fn run_verify(args: &[String], bin_name: &str) -> Result<ExitCode, String> {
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

fn seed_trust_anchors(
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

fn expand_verify_paths(raw_paths: &[&str]) -> Result<Vec<String>, String> {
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

fn collect_verifiable_files(dir: &Path, depth: usize, out: &mut Vec<String>) -> Result<(), String> {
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

fn has_verifiable_extension(path: &Path) -> bool {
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

fn looks_like_compact_jades(path: &str, bytes: &[u8]) -> bool {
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

fn fallback_indeterminate_path(eval_time: Option<u64>, reason: &str) -> CertificatePathReport {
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

fn pdf_report_matches(
    report: &crate::signature::pdf::PdfSignatureVerification,
    trust_requested: bool,
    tsa_requested: bool,
) -> bool {
    report.check == SignatureCheck::Match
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

fn xml_signature_matches(
    sig: &crate::signature::xml::XmlSignatureVerification,
    trust_requested: bool,
    tsa_requested: bool,
) -> bool {
    sig.integrity_matches()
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
fn verify_single_file(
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

fn verify_jades_file(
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

fn build_verify_sarif(bin_name: &str, outcomes: &[FileVerifyOutcome]) -> serde_json::Value {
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

fn parse_verification_time(text: &str) -> Result<u64, String> {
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

fn is_signature_zip(bytes: &[u8]) -> bool {
    is_zip_bytes(bytes) || bytes.starts_with(b"PK\x05\x06")
}

fn is_signature_pdf(bytes: &[u8]) -> bool {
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

fn read_signature_input(path: &str) -> Result<Vec<u8>, String> {
    let mut reader = BufReader::new(open_input(path)?);
    let head = reader
        .fill_buf()
        .map_err(|err| format!("failed to read '{path}': {err}"))?;
    let limit = if is_signature_zip(head) {
        MAX_EGOV_ZIP_INPUT_BYTES
    } else if is_signature_pdf(head) {
        MAX_PDF_SIGNATURE_INPUT_BYTES
    } else {
        MAX_XML_SIGNATURE_INPUT_BYTES
    };
    read_limited(reader, path, limit)
}

fn read_document_input(path: &str) -> Result<Vec<u8>, String> {
    let mut reader = BufReader::new(open_input(path)?);
    let head = reader
        .fill_buf()
        .map_err(|err| format!("failed to read '{path}': {err}"))?;
    let limit = if is_signature_zip(head)
        || head.starts_with(&[0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1])
    {
        MAX_TOTAL_BYTES
    } else if is_signature_pdf(head) {
        MAX_PDF_SIGNATURE_INPUT_BYTES
    } else if crate::formats::plateau_citygml::is_plateau_citygml_xml(head) {
        crate::formats::plateau_citygml::MAX_STREAMING_PLATEAU_BYTES
    } else {
        DEFAULT_MAX_XML_BYTES
    };
    read_limited(reader, path, limit)
}

fn open_input(path: &str) -> Result<fs::File, String> {
    fs::File::open(path).map_err(|err| format!("failed to open '{path}': {err}"))
}

fn read_limited(reader: impl Read, path: &str, limit: usize) -> Result<Vec<u8>, String> {
    let mut bytes = Vec::new();
    reader
        .take(limit as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(|err| format!("failed to read '{path}': {err}"))?;
    if bytes.len() > limit {
        return Err(format!("'{path}' exceeds the {limit}-byte input limit"));
    }
    Ok(bytes)
}

fn read_trust_input(path: &str, label: &str, limit: usize) -> Result<Vec<u8>, String> {
    let bytes = read_limited(open_input(path)?, path, limit * 2 + 256)?;
    let der = if bytes.starts_with(b"-----BEGIN ") {
        let (actual, der) = pem_rfc7468::decode_vec(&bytes)
            .map_err(|err| format!("invalid PEM in '{path}': {err}"))?;
        if actual != label {
            return Err(format!("expected PEM label '{label}' in '{path}'"));
        }
        der
    } else {
        bytes
    };
    if der.is_empty() || der.len() > limit {
        return Err(format!(
            "'{path}' must contain between 1 and {limit} DER bytes"
        ));
    }
    Ok(der)
}

fn read_limited_utf8(path: &str, limit: usize) -> Result<String, String> {
    let bytes = read_limited(open_input(path)?, path, limit)?;
    String::from_utf8(bytes).map_err(|e| format!("'{path}' is not valid UTF-8: {e}"))
}

fn build_registry(view_files: &[&str], views_dirs: &[&str]) -> Result<FormatRegistry, String> {
    let mut reg = FormatRegistry::builtin();
    for dir in views_dirs {
        reg.register_views_dir(Path::new(dir))
            .map_err(|e| e.to_string())?;
    }
    for vf in view_files {
        let text = read_limited_utf8(vf, DEFAULT_MAX_XML_BYTES)?;
        reg.register_views_json_str(&text)
            .map_err(|e| format!("invalid view '{vf}': {e}"))?;
    }
    Ok(reg)
}

fn run_validate_view(args: &[String]) -> Result<(), String> {
    if args.is_empty() {
        return Err("validate-view requires at least one file or directory path".into());
    }
    let mut reg = FormatRegistry::empty();
    let mut count = 0usize;
    for arg in args {
        if arg.starts_with('-') {
            return Err(format!("unknown flag '{arg}'"));
        }
        let path = Path::new(arg);
        if path.is_dir() {
            count += reg.register_views_dir(path).map_err(|e| e.to_string())?;
        } else {
            let text = read_limited_utf8(arg, DEFAULT_MAX_XML_BYTES)?;
            count += reg
                .register_views_json_str(&text)
                .map_err(|e| format!("invalid view '{arg}': {e}"))?;
        }
    }
    println!("OK: {count} view definition(s) valid");
    Ok(())
}

fn run_list_formats(args: &[String]) -> Result<(), String> {
    let mut json = false;
    let mut markdown = false;
    let mut view_files: Vec<&str> = Vec::new();
    let mut views_dirs: Vec<&str> = Vec::new();
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--json" => json = true,
            "--markdown" | "--md" => markdown = true,
            "--view" => {
                i += 1;
                view_files.push(args.get(i).ok_or("--view requires a path")?.as_str());
            }
            "--views-dir" => {
                i += 1;
                views_dirs.push(args.get(i).ok_or("--views-dir requires a path")?.as_str());
            }
            flag => return Err(format!("unknown flag '{flag}'")),
        }
        i += 1;
    }

    let reg = build_registry(&view_files, &views_dirs)?;

    if json {
        let entries: Vec<serde_json::Value> = reg
            .handlers()
            .map(|h| {
                serde_json::json!({
                    "priority": h.priority(),
                    "id": h.id(),
                    "kind": h.doc_kind().as_str(),
                    "fence_languages": h.fence_languages(),
                    "label": h.label(),
                })
            })
            .collect();
        println!(
            "{}",
            serde_json::to_string_pretty(&entries).map_err(|e| e.to_string())?
        );
    } else if markdown {
        print!("{}", reg.to_markdown_catalog());
    } else {
        println!("| Priority | ID | Kind | Label |");
        println!("| ---: | --- | --- | --- |");
        for h in reg.handlers() {
            println!(
                "| {} | `{}` | `{}` | {} |",
                h.priority(),
                h.id(),
                h.doc_kind().as_str(),
                h.label()
            );
        }
    }
    Ok(())
}

fn run_inspect(args: &[String]) -> Result<(), String> {
    let mut input: Option<&str> = None;
    let mut mode = "markdown";
    let mut view_files: Vec<&str> = Vec::new();
    let mut views_dirs: Vec<&str> = Vec::new();
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--json" => mode = "json",
            "--html" => mode = "html",
            "--print-html" => mode = "print-html",
            "--svg" => mode = "svg",
            "--markdown" | "--md" => mode = "markdown",
            "--view" => {
                i += 1;
                view_files.push(args.get(i).ok_or("--view requires a path")?.as_str());
            }
            "--views-dir" => {
                i += 1;
                views_dirs.push(args.get(i).ok_or("--views-dir requires a path")?.as_str());
            }
            flag if flag.starts_with('-') => return Err(format!("unknown flag '{flag}'")),
            path => {
                if input.is_some() {
                    return Err("expected a single input path".into());
                }
                input = Some(path);
            }
        }
        i += 1;
    }
    let path = input.ok_or("missing input file path")?;
    let bytes = read_document_input(path)?;
    let doc = if crate::is_ooxml_bytes(&bytes) {
        crate::inspect_ooxml_document(&bytes).map_err(|e| e.to_string())?
    } else if view_files.is_empty() && views_dirs.is_empty() {
        FormatRegistry::default_builtin()
            .inspect(&bytes)
            .map_err(|e| e.to_string())?
    } else {
        let reg = build_registry(&view_files, &views_dirs)?;
        reg.inspect(&bytes).map_err(|e| e.to_string())?
    };
    let out = match mode {
        "json" => serde_json::to_string_pretty(&doc).map_err(|e| e.to_string())?,
        "html" => doc.to_html(),
        "print-html" => doc.to_printable_html(),
        "svg" => doc.to_summary_svg(),
        _ => doc.to_markdown(),
    };
    println!("{out}");
    Ok(())
}

fn run_render(args: &[String]) -> Result<(), String> {
    let mut input: Option<&str> = None;
    let mut xsl_path: Option<&str> = None;
    let mut out_dir: Option<&str> = None;
    let mut view_files: Vec<&str> = Vec::new();
    let mut views_dirs: Vec<&str> = Vec::new();
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--xsl" => {
                i += 1;
                xsl_path = Some(args.get(i).ok_or("--xsl requires a path")?.as_str());
            }
            "--out-dir" => {
                i += 1;
                out_dir = Some(args.get(i).ok_or("--out-dir requires a path")?.as_str());
            }
            "--view" => {
                i += 1;
                view_files.push(args.get(i).ok_or("--view requires a path")?.as_str());
            }
            "--views-dir" => {
                i += 1;
                views_dirs.push(args.get(i).ok_or("--views-dir requires a path")?.as_str());
            }
            flag if flag.starts_with('-') => return Err(format!("unknown flag '{flag}'")),
            path => {
                if input.is_some() {
                    return Err("expected a single input path".into());
                }
                input = Some(path);
            }
        }
        i += 1;
    }

    let path = input.ok_or("missing input file path")?;
    let bytes = read_document_input(path)?;
    let custom_reg = if view_files.is_empty() && views_dirs.is_empty() {
        None
    } else {
        Some(build_registry(&view_files, &views_dirs)?)
    };
    let registry = custom_reg
        .as_ref()
        .unwrap_or_else(|| FormatRegistry::default_builtin());
    let engine = PureRustXslt1Engine::new();
    let xslt_opts = XsltOptions::default();
    let sandbox_opts = SandboxOptions::default();

    if let Some(xsl) = xsl_path {
        let xsl_bytes = read_limited(open_input(xsl)?, xsl, DEFAULT_MAX_XML_BYTES)?;
        let rendered = render_xml_with_xsl_with_registry(
            &bytes,
            &xsl_bytes,
            None,
            &engine,
            &xslt_opts,
            &sandbox_opts,
            registry,
        )
        .map_err(|e| e.to_string())?;
        if let Some(dir) = out_dir {
            fs::create_dir_all(dir).map_err(|e| format!("failed to create '{dir}': {e}"))?;
            fs::write(
                Path::new(dir).join("index.html"),
                &rendered.sanitized_html.html,
            )
            .map_err(|e| e.to_string())?;
        } else {
            println!("{}", rendered.sanitized_html.html);
        }
        return Ok(());
    }

    let pkg =
        render_official_package_with_registry(&bytes, &engine, &xslt_opts, &sandbox_opts, registry)
            .map_err(|e| e.to_string())?;
    if let Some(dir) = out_dir {
        let out_path = Path::new(dir);
        fs::create_dir_all(out_path).map_err(|e| format!("failed to create '{dir}': {e}"))?;
        let mut index = String::from(
            "<!doctype html><html lang=\"ja\"><head><meta charset=\"UTF-8\"><title>e-Gov 公文書パッケージ</title></head><body><h1>e-Gov 公文書パッケージ</h1>",
        );
        for (idx, doc) in pkg.documents.iter().enumerate() {
            let filename = format!("doc-{idx}.html");
            fs::write(out_path.join(&filename), &doc.sanitized_html.html)
                .map_err(|e| e.to_string())?;
            index.push_str(&format!(
                "<section><h2>{} (<code>{}</code>)</h2>{}</section>",
                escape_html(&doc.title),
                escape_html(&doc.path),
                build_sandboxed_iframe_tag(&doc.sanitized_html, &doc.title)
            ));
        }
        index.push_str("</body></html>");
        fs::write(out_path.join("index.html"), index).map_err(|e| e.to_string())?;
    } else if let Some(first) = pkg.documents.first() {
        println!("{}", first.sanitized_html.html);
    }
    Ok(())
}

fn run_diff(args: &[String]) -> Result<(), String> {
    let mut files = Vec::new();
    let mut format = "markdown";
    for arg in args {
        match arg.as_str() {
            "--json" => format = "json",
            "--html" => format = "html",
            other if other.starts_with('-') => return Err(format!("unknown option '{other}'")),
            path => files.push(path),
        }
    }
    if files.len() != 2 {
        return Err("diff requires exactly two input XML files: <before.xml> <after.xml>".into());
    }
    let before = read_limited(open_input(files[0])?, files[0], DEFAULT_MAX_XML_BYTES)?;
    let after = read_limited(open_input(files[1])?, files[1], DEFAULT_MAX_XML_BYTES)?;
    let report = crate::diff::diff_xml(&before, &after).map_err(|e| e.to_string())?;
    match format {
        "json" => println!(
            "{}",
            serde_json::to_string_pretty(&report).map_err(|e| e.to_string())?
        ),
        "html" => println!("{}", report.to_html()),
        _ => println!("{}", report.to_markdown()),
    }
    Ok(())
}

fn run_font_coverage(args: &[String]) -> Result<(), String> {
    let mut input = None;
    let mut json = false;
    for arg in args {
        match arg.as_str() {
            "--json" => json = true,
            other if other.starts_with('-') => return Err(format!("unknown option '{other}'")),
            path if input.is_none() => input = Some(path),
            extra => return Err(format!("unexpected argument '{extra}'")),
        }
    }
    let path = input.ok_or_else(|| "missing input XML file".to_owned())?;
    let bytes = read_limited(open_input(path)?, path, DEFAULT_MAX_XML_BYTES)?;
    let cov = crate::ivs::extract_font_coverage_xml(&bytes).map_err(|e| e.to_string())?;
    if json {
        println!(
            "{}",
            serde_json::to_string_pretty(&cov).map_err(|e| e.to_string())?
        );
    } else {
        println!(
            "Total chars: {}, Unique codepoints: {}, Variation sequences: {}, IVS/MJ+ occurrences: {}",
            cov.total_chars,
            cov.unique_codepoints_hex.len(),
            cov.unique_variation_sequences.len(),
            cov.ivs_analysis.total_occurrences
        );
        for seq in &cov.ivs_analysis.sequences {
            println!("  {} ({}, count={})", seq.text, seq.code_id, seq.count);
        }
    }
    Ok(())
}

fn run_redact(args: &[String]) -> Result<(), String> {
    let mut input = None;
    let mut json = false;
    let mut mode = crate::pii::RedactionMode::Mask;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--json" => json = true,
            "--mode" => {
                i += 1;
                let val = args
                    .get(i)
                    .ok_or_else(|| "missing value for --mode".to_owned())?;
                mode = match val.as_str() {
                    "mask" => crate::pii::RedactionMode::Mask,
                    "pseudonymize" => crate::pii::RedactionMode::Pseudonymize,
                    other => {
                        return Err(format!(
                            "unknown --mode '{other}' (expected mask or pseudonymize)"
                        ));
                    }
                };
            }
            other if other.starts_with('-') => return Err(format!("unknown option '{other}'")),
            path if input.is_none() => input = Some(path),
            extra => return Err(format!("unexpected argument '{extra}'")),
        }
        i += 1;
    }
    let path = input.ok_or_else(|| "missing input XML file".to_owned())?;
    let bytes = read_limited(open_input(path)?, path, DEFAULT_MAX_XML_BYTES)?;
    let doc = crate::formats::inspect(&bytes).map_err(|e| e.to_string())?;
    let (redacted, report) = crate::pii::redact_document(&doc, mode);
    if json {
        let out = serde_json::json!({
            "document": redacted,
            "pii_report": report,
        });
        println!(
            "{}",
            serde_json::to_string_pretty(&out).map_err(|e| e.to_string())?
        );
    } else {
        println!("{}", redacted.to_markdown());
    }
    Ok(())
}

fn run_ltv_request(args: &[String]) -> Result<(), String> {
    let path = args
        .first()
        .map(String::as_str)
        .ok_or_else(|| "missing input file".to_owned())?;
    let bytes = read_limited(open_input(path)?, path, MAX_EGOV_ZIP_INPUT_BYTES)?;
    let req = crate::ltv_bundle::build_ltv_upgrade_request(&bytes).map_err(|e| e.to_string())?;
    println!(
        "{}",
        serde_json::to_string_pretty(&req).map_err(|e| e.to_string())?
    );
    Ok(())
}

fn is_ooxml_extension(path: &str) -> bool {
    let ext = Path::new(path)
        .extension()
        .and_then(|e| e.to_str())
        .map(str::to_ascii_lowercase)
        .unwrap_or_default();
    matches!(
        ext.as_str(),
        "docx"
            | "docm"
            | "dotx"
            | "dotm"
            | "xlsx"
            | "xlsm"
            | "xltx"
            | "xltm"
            | "pptx"
            | "pptm"
            | "potx"
            | "potm"
            | "ppsx"
            | "ppsm"
    )
}

fn format_ooxml_audit_markdown(report: &crate::OoxmlAuditReport) -> String {
    use std::fmt::Write as _;
    let mut out = String::new();
    let _ = writeln!(out, "# OOXML セキュリティ監査レポート\n");
    let _ = writeln!(
        out,
        "- 判定: {}",
        if report.safe {
            "安全 (高リスク検出なし)"
        } else {
            "要遮断 / 要確認 (高リスクまたは暗号化検出)"
        }
    );
    if let Some(kind) = report.kind {
        let _ = writeln!(out, "- 種別: {} (`{}`)", kind.label(), kind.as_str());
    }
    let _ = writeln!(out, "- SHA-256: `{}`", report.input_sha256);
    let _ = writeln!(out, "- 検出件数: {} 件\n", report.findings.len());
    if !report.findings.is_empty() {
        out.push_str("| 重要度 | コード | 箇所 | 内容 |\n| --- | --- | --- | --- |\n");
        for f in &report.findings {
            let loc = f.location.as_deref().unwrap_or("-");
            let _ = writeln!(
                out,
                "| `{}` | `{}` | `{}` | {} |",
                f.severity.as_str(),
                f.code.as_str(),
                loc,
                f.message.replace('|', "\\|")
            );
        }
    }
    out
}

fn build_ooxml_render_options(
    preset: &str,
    show_track_changes: bool,
    include_hidden: bool,
) -> Result<crate::OoxmlRenderOptions, String> {
    let mut opts = match preset {
        "default" => crate::OoxmlRenderOptions::default(),
        "typeset-pdfa" => crate::OoxmlRenderOptions::for_typeset_pdfa(),
        other => {
            return Err(format!(
                "unsupported --preset '{other}' (expected default or typeset-pdfa)"
            ));
        }
    };
    opts.show_track_changes = show_track_changes;
    opts.include_hidden_sheets = include_hidden;
    Ok(opts)
}

fn run_render_ooxml(args: &[String]) -> Result<(), String> {
    let mut input: Option<&str> = None;
    let mut format = "html";
    let mut preset = "default";
    let mut out_path: Option<&str> = None;
    let mut css_out: Option<&str> = None;
    let mut envelope_out: Option<&str> = None;
    let mut show_track_changes = false;
    let mut include_hidden = false;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--format" => {
                i += 1;
                let v = args
                    .get(i)
                    .ok_or("--format requires html, svg, or ir-json")?
                    .as_str();
                if !matches!(v, "html" | "svg" | "ir-json") {
                    return Err(format!(
                        "unsupported --format '{v}' (expected html, svg, or ir-json)"
                    ));
                }
                format = v;
            }
            "--preset" => {
                i += 1;
                preset = args
                    .get(i)
                    .ok_or("--preset requires default or typeset-pdfa")?
                    .as_str();
            }
            "--out" => {
                i += 1;
                out_path = Some(args.get(i).ok_or("--out requires a file path")?.as_str());
            }
            "--css-out" => {
                i += 1;
                css_out = Some(
                    args.get(i)
                        .ok_or("--css-out requires a CSS file path")?
                        .as_str(),
                );
            }
            "--envelope-out" => {
                i += 1;
                envelope_out = Some(
                    args.get(i)
                        .ok_or("--envelope-out requires a JSON file path")?
                        .as_str(),
                );
            }
            "--show-track-changes" => show_track_changes = true,
            "--include-hidden" => include_hidden = true,
            flag if flag.starts_with('-') => return Err(format!("unknown flag '{flag}'")),
            path => {
                if input.is_some() {
                    return Err("expected a single OOXML input file path".into());
                }
                input = Some(path);
            }
        }
        i += 1;
    }

    let path = input.ok_or("render-ooxml requires an input file path")?;
    let bytes = read_document_input(path)?;

    let (rendered_text, stylesheet_opt, envelope) = if format == "svg" {
        let mut opts = crate::PptxSvgOptions::default();
        opts.include_hidden_slides = include_hidden;
        let deck =
            crate::render_pptx_slides_svg_with_options(&bytes, &opts).map_err(|e| e.to_string())?;
        (deck.combined_svg, None, deck.envelope)
    } else if format == "ir-json" {
        let rendered = crate::render_ooxml_ir_json(&bytes).map_err(|e| e.to_string())?;
        (rendered.ir_json, None, rendered.envelope)
    } else {
        let opts = build_ooxml_render_options(preset, show_track_changes, include_hidden)?;
        let rendered =
            crate::render_ooxml_html_with_options(&bytes, &opts).map_err(|e| e.to_string())?;
        (
            rendered.document_html,
            Some(rendered.stylesheet),
            rendered.envelope,
        )
    };

    if let Some(out) = out_path {
        fs::write(out, rendered_text.as_bytes())
            .map_err(|e| format!("failed to write '{out}': {e}"))?;
    } else {
        print!("{rendered_text}");
    }

    if let Some(css_path) = css_out {
        let css = stylesheet_opt.unwrap_or_else(|| crate::OOXML_PRINT_CSS.to_owned());
        fs::write(css_path, css.as_bytes())
            .map_err(|e| format!("failed to write '{css_path}': {e}"))?;
    }

    if let Some(env_path) = envelope_out {
        let env_json = serde_json::to_string_pretty(&envelope).map_err(|e| e.to_string())?;
        fs::write(env_path, env_json.as_bytes())
            .map_err(|e| format!("failed to write '{env_path}': {e}"))?;
    }

    Ok(())
}

fn run_verify_render(args: &[String], bin_name: &str) -> Result<ExitCode, String> {
    let mut positional: Vec<&str> = Vec::new();
    let mut preset = "default";
    let mut show_track_changes = false;
    let mut include_hidden = false;
    let mut json = false;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--preset" => {
                i += 1;
                preset = args
                    .get(i)
                    .ok_or("--preset requires default or typeset-pdfa")?
                    .as_str();
            }
            "--show-track-changes" => show_track_changes = true,
            "--include-hidden" => include_hidden = true,
            "--json" => json = true,
            "-h" | "--help" | "help" => {
                print_usage(bin_name);
                return Ok(ExitCode::SUCCESS);
            }
            flag if flag.starts_with('-') => return Err(format!("unknown flag '{flag}'")),
            p => positional.push(p),
        }
        i += 1;
    }

    if positional.len() != 3 {
        return Err(
            "verify-render requires <original.docx|xlsx|pptx> <envelope.json> <rendered.html|svg|json>"
                .into(),
        );
    }
    let orig_bytes = read_document_input(positional[0])?;
    let env_text = read_limited_utf8(positional[1], DEFAULT_MAX_XML_BYTES)?;
    let envelope: crate::RenderEnvelope = serde_json::from_str(&env_text)
        .map_err(|e| format!("invalid RenderEnvelope JSON '{}': {e}", positional[1]))?;
    let rendered_bytes = read_limited(open_input(positional[2])?, positional[2], MAX_TOTAL_BYTES)?;

    let verification = match envelope.output.format {
        crate::RenderOutputFormat::StrictCspSvg => {
            let mut opts = crate::PptxSvgOptions::default();
            opts.include_hidden_slides = include_hidden;
            crate::verify_pptx_svg_envelope(&orig_bytes, &envelope, &rendered_bytes, &opts)
                .map_err(|e| e.to_string())?
        }
        crate::RenderOutputFormat::StrictCspHtml => {
            let opts = build_ooxml_render_options(preset, show_track_changes, include_hidden)?;
            crate::verify_ooxml_html_envelope(&orig_bytes, &envelope, &rendered_bytes, &opts)
                .map_err(|e| e.to_string())?
        }
        crate::RenderOutputFormat::IrJson => {
            let opts = crate::OoxmlInspectOptions::default();
            crate::verify_ooxml_ir_json_envelope(&orig_bytes, &envelope, &rendered_bytes, &opts)
                .map_err(|e| e.to_string())?
        }
        other => {
            return Err(format!(
                "verify-render supports deterministic strict-csp-html, strict-csp-svg, and ir-json envelopes, got '{}'",
                other.as_str()
            ));
        }
    };

    print_render_verification(&verification, json)
}

fn run_embed_ooxml_pdfa3(args: &[String]) -> Result<(), String> {
    let mut positional: Vec<&str> = Vec::new();
    let mut out_path: Option<&str> = None;
    let mut source_name: Option<&str> = None;
    let mut envelope_out: Option<&str> = None;
    let mut preset = "default";
    let mut show_track_changes = false;
    let mut include_hidden = false;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--out" => {
                i += 1;
                out_path = Some(
                    args.get(i)
                        .ok_or("--out requires an output PDF path")?
                        .as_str(),
                );
            }
            "--source-name" => {
                i += 1;
                source_name = Some(
                    args.get(i)
                        .ok_or("--source-name requires an embedded filename")?
                        .as_str(),
                );
            }
            "--envelope-out" => {
                i += 1;
                envelope_out = Some(
                    args.get(i)
                        .ok_or("--envelope-out requires a JSON file path")?
                        .as_str(),
                );
            }
            "--preset" => {
                i += 1;
                preset = args
                    .get(i)
                    .ok_or("--preset requires default or typeset-pdfa")?
                    .as_str();
            }
            "--show-track-changes" => show_track_changes = true,
            "--include-hidden" => include_hidden = true,
            flag if flag.starts_with('-') => return Err(format!("unknown flag '{flag}'")),
            p => positional.push(p),
        }
        i += 1;
    }

    if positional.len() != 2 {
        return Err(
            "embed-ooxml-pdfa3 requires <base.pdf> <original.docx|xlsx|pptx> --out <archive.pdf>"
                .into(),
        );
    }
    let out = out_path.ok_or("embed-ooxml-pdfa3 requires --out <archive.pdf>")?;
    let base_pdf = read_document_input(positional[0])?;
    let ooxml_bytes = read_document_input(positional[1])?;
    let embedded_name = source_name
        .map(str::to_owned)
        .or_else(|| {
            Path::new(positional[1])
                .file_name()
                .and_then(|s| s.to_str())
                .map(str::to_owned)
        })
        .unwrap_or_else(|| "attachment.docx".to_owned());

    let opts = build_ooxml_render_options(preset, show_track_changes, include_hidden)?;
    let (archived_pdf, rendered) =
        crate::embed_ooxml_archive_in_pdf_a3(&base_pdf, &embedded_name, &ooxml_bytes, &opts)
            .map_err(|e| e.to_string())?;

    fs::write(out, &archived_pdf).map_err(|e| format!("failed to write '{out}': {e}"))?;

    if let Some(env_path) = envelope_out {
        let env_json =
            serde_json::to_string_pretty(&rendered.envelope).map_err(|e| e.to_string())?;
        fs::write(env_path, env_json.as_bytes())
            .map_err(|e| format!("failed to write '{env_path}': {e}"))?;
    }

    Ok(())
}

fn run_verify_ooxml_pdfa3(args: &[String], bin_name: &str) -> Result<ExitCode, String> {
    let mut positional: Vec<&str> = Vec::new();
    let mut preset = "default";
    let mut show_track_changes = false;
    let mut include_hidden = false;
    let mut json = false;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--preset" => {
                i += 1;
                preset = args
                    .get(i)
                    .ok_or("--preset requires default or typeset-pdfa")?
                    .as_str();
            }
            "--show-track-changes" => show_track_changes = true,
            "--include-hidden" => include_hidden = true,
            "--json" => json = true,
            "-h" | "--help" | "help" => {
                print_usage(bin_name);
                return Ok(ExitCode::SUCCESS);
            }
            flag if flag.starts_with('-') => return Err(format!("unknown flag '{flag}'")),
            p => positional.push(p),
        }
        i += 1;
    }

    if positional.len() != 2 {
        return Err("verify-ooxml-pdfa3 requires <archive.pdf> <source-filename>".into());
    }
    let pdf_bytes = read_document_input(positional[0])?;
    let source_filename = positional[1];
    let opts = build_ooxml_render_options(preset, show_track_changes, include_hidden)?;
    let verification = crate::verify_ooxml_archive_in_pdf_a3(&pdf_bytes, source_filename, &opts)
        .map_err(|e| e.to_string())?;

    print_render_verification(&verification, json)
}

fn print_render_verification(
    verification: &crate::RenderVerificationResult,
    json: bool,
) -> Result<ExitCode, String> {
    if json {
        println!(
            "{}",
            serde_json::to_string_pretty(verification).map_err(|e| e.to_string())?
        );
    } else {
        println!(
            "trust_state={} input_sha256_matches={} output_sha256_matches={} recomputed_output_matches={}",
            verification.resulting_trust_state.as_str(),
            verification.input_sha256_matches,
            verification.output_sha256_matches,
            verification.recomputed_output_matches,
        );
        for d in &verification.diagnostics {
            eprintln!("  diagnostic: {d}");
        }
    }

    Ok(
        if verification.resulting_trust_state == crate::RenderTrustState::ServerVerified {
            ExitCode::SUCCESS
        } else {
            ExitCode::FAILURE
        },
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn read_limited_utf8_rejects_oversized_file() {
        let dir =
            std::env::temp_dir().join(format!("sorane_cli_limit_test_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("create temp dir");
        let file_path = dir.join("big.json");
        fs::write(&file_path, "x".repeat(128)).expect("write temp file");

        let path_str = file_path.to_string_lossy().into_owned();
        assert!(read_limited_utf8(&path_str, 64).is_err());
        assert_eq!(
            read_limited_utf8(&path_str, 128)
                .expect("within limit")
                .len(),
            128
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn collect_verifiable_files_skips_file_and_directory_symlinks() {
        use std::os::unix::fs::symlink;

        let dir =
            std::env::temp_dir().join(format!("sorane_cli_symlink_test_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("create temp dir");
        let real_xml = dir.join("real.xml");
        fs::write(&real_xml, b"<ok/>").expect("write real.xml");
        symlink(&real_xml, dir.join("link.xml")).expect("symlink file");
        symlink(&dir, dir.join("loop_dir")).expect("symlink dir loop");

        let mut out = Vec::new();
        collect_verifiable_files(&dir, 0, &mut out).expect("collect files");
        assert_eq!(out.len(), 1, "symlinks must be skipped: {out:?}");
        assert!(out[0].ends_with("real.xml"));
        let _ = fs::remove_dir_all(&dir);
    }
}
