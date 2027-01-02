// SPDX-License-Identifier: MIT OR Apache-2.0

//! Core XML inspection, rendering, diff, redaction, font-coverage, view validation, and LTV commands.

use super::*;

pub(super) fn run_validate_view(args: &[String]) -> Result<(), String> {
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

pub(super) fn run_list_formats(args: &[String]) -> Result<(), String> {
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

pub(super) fn run_inspect(args: &[String]) -> Result<(), String> {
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

pub(super) fn run_render(args: &[String]) -> Result<(), String> {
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

pub(super) fn run_diff(args: &[String]) -> Result<(), String> {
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

pub(super) fn run_font_coverage(args: &[String]) -> Result<(), String> {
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

pub(super) fn run_redact(args: &[String]) -> Result<(), String> {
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

pub(super) fn run_ltv_request(args: &[String]) -> Result<(), String> {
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
