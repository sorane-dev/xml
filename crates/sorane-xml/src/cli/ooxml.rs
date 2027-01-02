// SPDX-License-Identifier: MIT OR Apache-2.0

//! OOXML rendering, render-verification, and PDF/A-3 attachment embedding/verification commands.

use super::*;

pub(super) fn is_ooxml_extension(path: &str) -> bool {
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

pub(super) fn format_ooxml_audit_markdown(report: &crate::OoxmlAuditReport) -> String {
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

pub(super) fn build_ooxml_render_options(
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

pub(super) fn run_render_ooxml(args: &[String]) -> Result<(), String> {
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

pub(super) fn run_verify_render(args: &[String], bin_name: &str) -> Result<ExitCode, String> {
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

pub(super) fn run_embed_ooxml_pdfa3(args: &[String]) -> Result<(), String> {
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

pub(super) fn run_verify_ooxml_pdfa3(args: &[String], bin_name: &str) -> Result<ExitCode, String> {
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

pub(super) fn print_render_verification(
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
