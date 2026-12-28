// SPDX-License-Identifier: MIT OR Apache-2.0

//! Standalone `sorane-pdf` CLI for pure-Rust PDF inspection, Strict-CSP-safe SVG/HTML
//! rendering, static security auditing, CDR disarming, PAdES verification, and PDF/A-3
//! associated file / XMP embedding.

#![forbid(unsafe_code)]
#![cfg_attr(not(test), deny(clippy::unwrap_used, clippy::expect_used))]

use std::{
    env, fs,
    path::Path,
    process::ExitCode,
    time::{SystemTime, UNIX_EPOCH},
};

use sorane_pdf::{
    PdfAfRelationship, PdfAttachmentSpec, PdfDisarmOptions, audit_pdf_security, disarm_pdf,
    embed_pdf_a3_hybrid, inspect_pdf, render_pdf_page_svg, render_pdf_pages_html,
    render_pdf_pages_svg, verify_pdf_signatures,
};
use sorane_trust::{SignatureValidation, VerifyOptions};

fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    match run(&args) {
        Ok(code) => code,
        Err(msg) => {
            eprintln!("error: {msg}");
            ExitCode::FAILURE
        }
    }
}

fn run(args: &[String]) -> Result<ExitCode, String> {
    let Some(cmd) = args.first().map(String::as_str) else {
        print_usage();
        return Ok(ExitCode::SUCCESS);
    };
    match cmd {
        "-h" | "--help" | "help" => {
            print_usage();
            Ok(ExitCode::SUCCESS)
        }
        "-V" | "--version" => {
            println!("sorane-pdf {}", env!("CARGO_PKG_VERSION"));
            Ok(ExitCode::SUCCESS)
        }
        "inspect" => cmd_inspect(&args[1..]),
        "render" => cmd_render(&args[1..]),
        "audit" => cmd_audit(&args[1..]),
        "disarm" => cmd_disarm(&args[1..]),
        "verify" => cmd_verify(&args[1..]),
        "embed" => cmd_embed(&args[1..]),
        other => Err(format!(
            "unknown subcommand '{other}' (run `sorane-pdf --help` for usage)"
        )),
    }
}

fn print_usage() {
    println!(
        "\
sorane-pdf {ver} — Pure-Rust PDF inspector, SVG renderer, auditor, CDR, PAdES verifier & PDF/A-3 embedder

USAGE:
  sorane-pdf inspect <file.pdf> [--json]
  sorane-pdf render <file.pdf> [--page N | --max-pages N] [--format svg|html] [--out <path>]
  sorane-pdf audit <file.pdf> [--json]
  sorane-pdf disarm <in.pdf> --out <out.pdf> [--strict] [--json]
  sorane-pdf verify <file.pdf> [--trust-anchor <pem/der>...] [--jp-public-preset] [--verification-time <unix>] [--json]
  sorane-pdf embed <in.pdf> --out <out.pdf> [--attach <file> [--name <name>] [--mime <mime>] [--relationship alternative|data|source|supplement|unspecified] [--desc <text>]] [--xmp <xmp.xml>]",
        ver = env!("CARGO_PKG_VERSION")
    );
}

fn read_file(path: &str) -> Result<Vec<u8>, String> {
    fs::read(path).map_err(|e| format!("failed to read '{path}': {e}"))
}

fn cmd_inspect(args: &[String]) -> Result<ExitCode, String> {
    let mut input: Option<&str> = None;
    let mut json = false;
    for arg in args {
        match arg.as_str() {
            "--json" => json = true,
            a if !a.starts_with('-') && input.is_none() => input = Some(a),
            other => return Err(format!("unexpected argument '{other}'")),
        }
    }
    let path = input.ok_or_else(|| "inspect requires <file.pdf>".to_owned())?;
    let bytes = read_file(path)?;
    let info = inspect_pdf(&bytes).map_err(|e| e.to_string())?;
    if json {
        let out = serde_json::to_string_pretty(&info).map_err(|e| e.to_string())?;
        println!("{out}");
    } else {
        println!("PDF {} ({} page(s))", info.version, info.page_count);
        if let Some(ref title) = info.title {
            println!("Title: {title}");
        }
        if let Some(ref author) = info.author {
            println!("Author: {author}");
        }
        println!(
            "Signatures: {} | DSS: {} | Embedded files: {}",
            info.signature_field_count,
            info.has_dss,
            info.embedded_files.len()
        );
    }
    Ok(ExitCode::SUCCESS)
}

fn cmd_render(args: &[String]) -> Result<ExitCode, String> {
    let mut input: Option<&str> = None;
    let mut page: Option<u32> = None;
    let mut max_pages: usize = 16;
    let mut format = "html";
    let mut out_path: Option<&str> = None;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--page" => {
                i += 1;
                let v = args.get(i).ok_or("--page requires a 1-based page number")?;
                page = Some(
                    v.parse::<u32>()
                        .map_err(|_| format!("invalid --page '{v}'"))?,
                );
            }
            "--max-pages" => {
                i += 1;
                let v = args.get(i).ok_or("--max-pages requires a count")?;
                max_pages = v
                    .parse::<usize>()
                    .map_err(|_| format!("invalid --max-pages '{v}'"))?;
            }
            "--format" => {
                i += 1;
                let v = args.get(i).ok_or("--format requires svg or html")?;
                match v.as_str() {
                    "svg" => format = "svg",
                    "html" => format = "html",
                    other => {
                        return Err(format!("unsupported --format '{other}' (use svg or html)"));
                    }
                }
            }
            "--out" => {
                i += 1;
                out_path = Some(args.get(i).ok_or("--out requires a file path")?);
            }
            a if !a.starts_with('-') && input.is_none() => input = Some(a),
            other => return Err(format!("unexpected argument '{other}'")),
        }
        i += 1;
    }

    let path = input.ok_or_else(|| "render requires <file.pdf>".to_owned())?;
    let bytes = read_file(path)?;
    let output_str = match format {
        "svg" => {
            let p = page.unwrap_or(1);
            let rendered = render_pdf_page_svg(&bytes, p).map_err(|e| e.to_string())?;
            rendered.svg
        }
        _ => {
            let info = inspect_pdf(&bytes).map_err(|e| e.to_string())?;
            let pages = if let Some(p) = page {
                vec![render_pdf_page_svg(&bytes, p).map_err(|e| e.to_string())?]
            } else {
                render_pdf_pages_svg(&bytes, max_pages).map_err(|e| e.to_string())?
            };
            render_pdf_pages_html(&info, &pages)
        }
    };

    if let Some(dest) = out_path {
        fs::write(dest, output_str.as_bytes())
            .map_err(|e| format!("failed to write '{dest}': {e}"))?;
    } else {
        print!("{output_str}");
    }
    Ok(ExitCode::SUCCESS)
}

fn cmd_audit(args: &[String]) -> Result<ExitCode, String> {
    let mut input: Option<&str> = None;
    let mut json = false;
    for arg in args {
        match arg.as_str() {
            "--json" => json = true,
            a if !a.starts_with('-') && input.is_none() => input = Some(a),
            other => return Err(format!("unexpected argument '{other}'")),
        }
    }
    let path = input.ok_or_else(|| "audit requires <file.pdf>".to_owned())?;
    let bytes = read_file(path)?;
    let report = audit_pdf_security(&bytes);
    if json {
        let out = serde_json::to_string_pretty(&report).map_err(|e| e.to_string())?;
        println!("{out}");
    } else {
        println!(
            "safe={} findings={} bytes={}",
            report.safe,
            report.findings.len(),
            report.input_bytes
        );
        for f in &report.findings {
            println!("  [{:?}] {:?}: {}", f.severity, f.code, f.message);
        }
    }
    Ok(if report.safe {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(2)
    })
}

fn cmd_disarm(args: &[String]) -> Result<ExitCode, String> {
    let mut input: Option<&str> = None;
    let mut out_path: Option<&str> = None;
    let mut strict = false;
    let mut json = false;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--out" => {
                i += 1;
                out_path = Some(args.get(i).ok_or("--out requires a file path")?);
            }
            "--strict" => strict = true,
            "--json" => json = true,
            a if !a.starts_with('-') && input.is_none() => input = Some(a),
            other => return Err(format!("unexpected argument '{other}'")),
        }
        i += 1;
    }
    let path = input.ok_or_else(|| "disarm requires <in.pdf>".to_owned())?;
    let dest = out_path.ok_or_else(|| "disarm requires --out <out.pdf>".to_owned())?;
    let bytes = read_file(path)?;
    let opts = if strict {
        PdfDisarmOptions::strict()
    } else {
        PdfDisarmOptions::standard()
    };
    let disarmed = disarm_pdf(&bytes, &opts).map_err(|e| e.to_string())?;
    fs::write(dest, &disarmed.bytes).map_err(|e| format!("failed to write '{dest}': {e}"))?;
    if json {
        let out = serde_json::to_string_pretty(&disarmed.report).map_err(|e| e.to_string())?;
        println!("{out}");
    } else {
        println!(
            "disarmed -> {dest} (stripped={}, output_safe={}, sha256={})",
            disarmed.report.stripped_count,
            disarmed.report.output_safe,
            disarmed.report.output_sha256
        );
    }
    Ok(ExitCode::SUCCESS)
}

fn cmd_verify(args: &[String]) -> Result<ExitCode, String> {
    let mut input: Option<&str> = None;
    let mut trust_anchor_paths: Vec<String> = Vec::new();
    let mut jp_public_preset = false;
    let mut verification_time: Option<u64> = None;
    let mut json = false;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--trust-anchor" => {
                i += 1;
                let p = args.get(i).ok_or("--trust-anchor requires a file path")?;
                trust_anchor_paths.push(p.clone());
            }
            "--jp-public-preset" => jp_public_preset = true,
            "--verification-time" => {
                i += 1;
                let v = args
                    .get(i)
                    .ok_or("--verification-time requires UTC unix seconds")?;
                verification_time = Some(
                    v.parse::<u64>()
                        .map_err(|_| format!("invalid --verification-time '{v}'"))?,
                );
            }
            "--json" => json = true,
            a if !a.starts_with('-') && input.is_none() => input = Some(a),
            other => return Err(format!("unexpected argument '{other}'")),
        }
        i += 1;
    }

    let path = input.ok_or_else(|| "verify requires <file.pdf>".to_owned())?;
    let bytes = read_file(path)?;

    let mut anchors = Vec::new();
    for ap in &trust_anchor_paths {
        let raw = read_file(ap)?;
        anchors.extend(parse_pem_or_der_certs(&raw)?);
    }

    let mut verify_opts = VerifyOptions::integrity_only();
    if jp_public_preset || !anchors.is_empty() {
        let eval_time = verification_time.unwrap_or_else(current_unix_seconds);
        verify_opts = verify_opts
            .with_verification_time(eval_time)
            .with_jp_public_preset(jp_public_preset)
            .with_trust_anchors(anchors);
    }
    let (signer, tsa) = verify_opts.build_validators().map_err(|e| e.to_string())?;
    let policy = SignatureValidation {
        signer: signer.as_ref(),
        tsa: tsa.as_ref(),
    };
    let reports = verify_pdf_signatures(&bytes, policy).map_err(|e| e.to_string())?;
    if json {
        let out = serde_json::to_string_pretty(&reports).map_err(|e| e.to_string())?;
        println!("{out}");
    } else if reports.is_empty() {
        println!("No PDF signatures found.");
    } else {
        for (idx, r) in reports.iter().enumerate() {
            println!(
                "Signature #{}: sub_filter={} check={:?} coverage={:?} trust={:?}",
                idx + 1,
                r.sub_filter,
                r.check,
                r.coverage,
                r.signer_trust
            );
        }
    }
    Ok(ExitCode::SUCCESS)
}

fn cmd_embed(args: &[String]) -> Result<ExitCode, String> {
    let mut input: Option<&str> = None;
    let mut out_path: Option<&str> = None;
    let mut attach_path: Option<&str> = None;
    let mut attach_name: Option<String> = None;
    let mut attach_mime: Option<String> = None;
    let mut attach_desc: Option<String> = None;
    let mut relationship = PdfAfRelationship::Data;
    let mut xmp_path: Option<&str> = None;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--out" => {
                i += 1;
                out_path = Some(args.get(i).ok_or("--out requires a file path")?);
            }
            "--attach" => {
                i += 1;
                attach_path = Some(args.get(i).ok_or("--attach requires a file path")?);
            }
            "--name" => {
                i += 1;
                attach_name = Some(args.get(i).ok_or("--name requires a filename")?.clone());
            }
            "--mime" => {
                i += 1;
                attach_mime = Some(args.get(i).ok_or("--mime requires a MIME type")?.clone());
            }
            "--desc" => {
                i += 1;
                attach_desc = Some(args.get(i).ok_or("--desc requires text")?.clone());
            }
            "--relationship" => {
                i += 1;
                let v = args.get(i).ok_or("--relationship requires a value")?;
                relationship = PdfAfRelationship::parse(v).ok_or_else(|| {
                    format!("invalid --relationship '{v}' (use alternative|data|source|supplement|unspecified)")
                })?;
            }
            "--xmp" => {
                i += 1;
                xmp_path = Some(args.get(i).ok_or("--xmp requires an XML file path")?);
            }
            a if !a.starts_with('-') && input.is_none() => input = Some(a),
            other => return Err(format!("unexpected argument '{other}'")),
        }
        i += 1;
    }

    let path = input.ok_or_else(|| "embed requires <in.pdf>".to_owned())?;
    let dest = out_path.ok_or_else(|| "embed requires --out <out.pdf>".to_owned())?;
    let pdf_bytes = read_file(path)?;

    let mut attachments = Vec::new();
    if let Some(ap) = attach_path {
        let payload = read_file(ap)?;
        let filename = attach_name.unwrap_or_else(|| {
            Path::new(ap)
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("attachment.bin")
                .to_owned()
        });
        let mime = attach_mime.unwrap_or_else(|| {
            if filename.to_ascii_lowercase().ends_with(".xml") {
                "application/xml".to_owned()
            } else if filename.to_ascii_lowercase().ends_with(".json") {
                "application/json".to_owned()
            } else {
                "application/octet-stream".to_owned()
            }
        });
        let mut spec = PdfAttachmentSpec::new(filename, mime, payload);
        spec.relationship = relationship;
        spec.description = attach_desc;
        attachments.push(spec);
    }

    let xmp_bytes = match xmp_path {
        Some(xp) => Some(read_file(xp)?),
        None => None,
    };

    let updated = embed_pdf_a3_hybrid(&pdf_bytes, &attachments, xmp_bytes.as_deref())
        .map_err(|e| e.to_string())?;
    fs::write(dest, &updated).map_err(|e| format!("failed to write '{dest}': {e}"))?;
    println!(
        "embedded -> {dest} (attachments={}, xmp={}, bytes={})",
        attachments.len(),
        xmp_bytes.is_some(),
        updated.len()
    );
    Ok(ExitCode::SUCCESS)
}

fn parse_pem_or_der_certs(raw: &[u8]) -> Result<Vec<Vec<u8>>, String> {
    if let Ok(text) = std::str::from_utf8(raw)
        && text.contains("-----BEGIN ")
    {
        let mut out = Vec::new();
        let mut rest = text;
        while let Some(start) = rest.find("-----BEGIN ") {
            let block = &rest[start..];
            let Some(end_tag) = block.find("-----END ") else {
                return Err("unterminated PEM block in trust anchor file".into());
            };
            let after_end_tag = &block[end_tag..];
            let Some(end_nl) = after_end_tag.find("-----") else {
                return Err("malformed PEM footer in trust anchor file".into());
            };
            let after_first = &after_end_tag[end_nl + 5..];
            let Some(end_close) = after_first.find("-----") else {
                return Err("malformed PEM footer in trust anchor file".into());
            };
            let total_len = end_tag + end_nl + 5 + end_close + 5;
            let pem_slice = &block[..total_len];
            let (_, der) = pem_rfc7468::decode_vec(pem_slice.as_bytes())
                .map_err(|e| format!("invalid PEM certificate: {e}"))?;
            out.push(der);
            rest = &block[total_len..];
        }
        return Ok(out);
    }
    Ok(vec![raw.to_vec()])
}

fn current_unix_seconds() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}
