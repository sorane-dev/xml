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
mod commands;
mod ooxml;
mod verify;
mod verify_jades;

use commands::*;
use ooxml::*;
use verify::*;
use verify_jades::*;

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
