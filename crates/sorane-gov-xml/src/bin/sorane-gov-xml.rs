// SPDX-License-Identifier: MIT OR Apache-2.0

//! Minimal CLI for inspecting and rendering Japanese official XML documents and ZIP packages.

use std::{
    env, fs,
    io::Read,
    path::Path,
    process::ExitCode,
    time::{SystemTime, UNIX_EPOCH},
};

use sorane_gov_xml::{
    FormatRegistry, PureRustXslt1Engine, SandboxOptions, XsltOptions, build_sandboxed_iframe_tag,
    render_official_package_with_registry, render_xml_with_xsl_with_registry,
    signature::{
        pki::{
            CertificateValidationOptions, CertificateValidator, MAX_CERTIFICATE_BYTES,
            MAX_REVOCATION_EVIDENCE_BYTES, MAX_TOTAL_TRUST_INPUT_BYTES, MAX_TRUST_INPUTS_PER_TYPE,
        },
        xml::MAX_XML_SIGNATURE_INPUT_BYTES,
    },
    verify_xml_signatures, verify_xml_signatures_with_trust,
    xml_util::escape_html,
};
use time::{OffsetDateTime, format_description::well_known::Rfc3339};

fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    let result = if args.first().map(String::as_str) == Some("verify") {
        run_verify(&args[1..])
    } else {
        run(&args).map(|()| ExitCode::SUCCESS)
    };
    match result {
        Ok(code) => code,
        Err(err) => {
            eprintln!("sorane-gov-xml: {err}");
            ExitCode::FAILURE
        }
    }
}

fn run(args: &[String]) -> Result<(), String> {
    let Some(cmd) = args.first().map(String::as_str) else {
        print_usage();
        return Err("missing subcommand".into());
    };
    match cmd {
        "inspect" => run_inspect(&args[1..]),
        "render" => run_render(&args[1..]),
        "validate-view" => run_validate_view(&args[1..]),
        "list-formats" => run_list_formats(&args[1..]),
        "-h" | "--help" | "help" => {
            print_usage();
            Ok(())
        }
        other => {
            print_usage();
            Err(format!("unknown subcommand '{other}'"))
        }
    }
}

fn print_usage() {
    eprintln!(
        "Usage:\n\
         \x20 sorane-gov-xml inspect <file.xml|file.zip> [--json|--html|--print-html|--svg] [--view <view.json>]... [--views-dir <dir>]\n\
         \x20 sorane-gov-xml verify <file.xml> [--trust-anchor <cert>]... [--intermediate <cert>]... [--at <RFC3339|unix-seconds>] [--crl <file>]... [--ocsp <file>]... [--require-revocation]\n\
         \x20 sorane-gov-xml render <file.zip|file.xml> [--xsl <file.xsl>] [--out-dir <dir>] [--view <view.json>]... [--views-dir <dir>]\n\
         \x20 sorane-gov-xml validate-view <view.json|dir>...\n\
         \x20 sorane-gov-xml list-formats [--json] [--view <view.json>]... [--views-dir <dir>]"
    );
}

fn run_verify(args: &[String]) -> Result<ExitCode, String> {
    let mut path = None;
    let mut at = None;
    let mut options = CertificateValidationOptions::new(0, Vec::new());
    let mut remaining_bytes = MAX_TOTAL_TRUST_INPUT_BYTES;
    let mut args = args.iter().map(String::as_str);
    while let Some(arg) = args.next() {
        let (group, label, limit) = match arg {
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
                print_usage();
                return Ok(ExitCode::SUCCESS);
            }
            flag if flag.starts_with('-') => return Err(format!("unknown flag '{flag}'")),
            input => {
                if path.replace(input).is_some() {
                    return Err("expected a single XML input path".into());
                }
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
    let path = path.ok_or("missing XML input file path")?;
    let trust_requested = !options.trust_anchors.is_empty();
    if !trust_requested
        && (at.is_some()
            || remaining_bytes != MAX_TOTAL_TRUST_INPUT_BYTES
            || options.require_revocation)
    {
        return Err("certificate validation options require --trust-anchor".into());
    }
    let bytes = read_limited_file(path, MAX_XML_SIGNATURE_INPUT_BYTES)?;
    let signatures = if trust_requested {
        options.verification_time_unix_seconds = match at {
            Some(value) => value,
            None => SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_err(|err| err.to_string())?
                .as_secs(),
        };
        let validator = CertificateValidator::new(&options).map_err(|err| err.to_string())?;
        verify_xml_signatures_with_trust(&bytes, &validator)
    } else {
        verify_xml_signatures(&bytes)
    }
    .map_err(|err| err.to_string())?;
    let json = serde_json::to_string_pretty(&signatures).map_err(|err| err.to_string())?;
    println!("{json}");
    if signatures.is_empty()
        || signatures.iter().any(|sig| {
            !sig.integrity_matches()
                || (trust_requested
                    && !sig
                        .certificate_path
                        .as_ref()
                        .is_some_and(|p| p.meets_trust_requirements()))
        })
    {
        Ok(ExitCode::FAILURE)
    } else {
        Ok(ExitCode::SUCCESS)
    }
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

fn read_limited_file(path: &str, limit: usize) -> Result<Vec<u8>, String> {
    let mut bytes = Vec::new();
    fs::File::open(path)
        .and_then(|file| file.take(limit as u64 + 1).read_to_end(&mut bytes))
        .map_err(|err| format!("failed to read '{path}': {err}"))?;
    if bytes.len() > limit {
        return Err(format!("'{path}' exceeds the {limit}-byte input limit"));
    }
    Ok(bytes)
}

fn read_trust_input(path: &str, label: &str, limit: usize) -> Result<Vec<u8>, String> {
    let bytes = read_limited_file(path, limit * 2 + 256)?;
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

fn build_registry(view_files: &[&str], views_dirs: &[&str]) -> Result<FormatRegistry, String> {
    let mut reg = FormatRegistry::builtin();
    for dir in views_dirs {
        reg.register_views_dir(Path::new(dir))
            .map_err(|e| e.to_string())?;
    }
    for vf in view_files {
        let text =
            fs::read_to_string(vf).map_err(|e| format!("failed to read view '{vf}': {e}"))?;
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
            let text =
                fs::read_to_string(path).map_err(|e| format!("failed to read '{arg}': {e}"))?;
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
    let mut view_files: Vec<&str> = Vec::new();
    let mut views_dirs: Vec<&str> = Vec::new();
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--json" => json = true,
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
                    "label": h.label(),
                })
            })
            .collect();
        println!(
            "{}",
            serde_json::to_string_pretty(&entries).map_err(|e| e.to_string())?
        );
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
    let bytes = fs::read(path).map_err(|e| format!("failed to read '{path}': {e}"))?;
    let doc = if view_files.is_empty() && views_dirs.is_empty() {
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
    let bytes = fs::read(path).map_err(|e| format!("failed to read '{path}': {e}"))?;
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
        let xsl_bytes = fs::read(xsl).map_err(|e| format!("failed to read '{xsl}': {e}"))?;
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
