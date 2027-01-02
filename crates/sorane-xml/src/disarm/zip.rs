// SPDX-License-Identifier: MIT OR Apache-2.0

//! ZIP archive Content Disarm and Reconstruction (CDR) and clean archive repacking.

use std::collections::BTreeSet;

use super::{
    DisarmAction, DisarmActionKind, DisarmOptions, DisarmProfile, DisarmReport, DisarmedZip,
    SVG_NS, disarm_svg, disarm_xml, sha256_hex, svg::sanitize_svg_css,
};
use crate::{error::GovXmlError, security_audit::XmlSecurityAuditOptions};

/// Disarm and repack a ZIP archive containing XML/XSL/SVG/HTML documents.
///
/// Validates all archive paths (rejecting Zip Slip), drops duplicate normalized entries and
/// disallowed file extensions, reconstructs XML/SVG entries via [`disarm_xml`] / [`disarm_svg`]
/// (and HTML entries via [`crate::sanitize_form_html`] when `xslt` is enabled), optionally
/// disarms 1-level nested ZIPs, and repacks clean entries into a fresh ZIP archive without
/// comments or extra fields.
pub fn disarm_zip(zip_bytes: &[u8], options: &DisarmOptions) -> Result<DisarmedZip, GovXmlError> {
    let mut remaining_budget = crate::zip::MAX_TOTAL_BYTES;
    disarm_zip_inner(zip_bytes, options, 0, &mut remaining_budget)
}

fn sniff_svg_entry(bytes: &[u8]) -> bool {
    let head = crate::xml_util::sniff_head(bytes, 4096);
    crate::xml_util::sniff_root_tag_and_ns(&head)
        .is_some_and(|(tag, ns)| tag.eq_ignore_ascii_case("svg") || ns.as_deref() == Some(SVG_NS))
}

fn looks_like_html_entry(bytes: &[u8]) -> bool {
    let head = crate::xml_util::sniff_head(bytes, 4096);
    let trimmed = head.trim_start().to_ascii_lowercase();
    if trimmed.starts_with("<!doctype html")
        || trimmed.starts_with("<html")
        || trimmed.starts_with("<script")
        || trimmed.starts_with("<iframe")
    {
        return true;
    }
    crate::xml_util::sniff_root_tag_and_ns(&head).is_some_and(|(tag, ns)| {
        tag.eq_ignore_ascii_case("html")
            || tag.eq_ignore_ascii_case("script")
            || tag.eq_ignore_ascii_case("iframe")
            || ns.as_deref() == Some("http://www.w3.org/1999/xhtml")
    })
}

fn disarm_zip_inner(
    zip_bytes: &[u8],
    options: &DisarmOptions,
    depth: usize,
    remaining_budget: &mut usize,
) -> Result<DisarmedZip, GovXmlError> {
    let input_sha256 = sha256_hex(zip_bytes);
    let audit_opts = XmlSecurityAuditOptions {
        max_bytes: options.xml_options.max_bytes,
        max_nodes: options.xml_options.max_nodes,
        ..XmlSecurityAuditOptions::default()
    };
    let input_audit = crate::audit_zip_security_with_options(zip_bytes, &audit_opts);
    let archive = crate::zip::ZipArchive::open(zip_bytes)?;

    let mut actions = Vec::new();
    let mut seen_paths: BTreeSet<String> = BTreeSet::new();
    let mut blocked_entries = Vec::new();
    let mut clean_entries: Vec<(String, Vec<u8>)> = Vec::new();
    let mut signature_present = false;

    for entry in archive.entries() {
        let name = entry.name.clone();
        if !seen_paths.insert(name.clone()) {
            blocked_entries.push(name.clone());
            actions.push(DisarmAction {
                kind: DisarmActionKind::Blocked,
                rule_id: "CDR-ZIP-DUPLICATE".into(),
                location: Some(name),
                detail: "dropped duplicate normalized ZIP entry path".into(),
            });
            continue;
        }

        let ext = name
            .rsplit('.')
            .next()
            .filter(|e| *e != name && !e.contains('/'))
            .map(|e| e.to_ascii_lowercase())
            .unwrap_or_default();

        let is_nested_zip = ext == "zip";
        if is_nested_zip {
            if !options.allow_nested_zip || depth >= 1 {
                blocked_entries.push(name.clone());
                actions.push(DisarmAction {
                    kind: DisarmActionKind::Blocked,
                    rule_id: "CDR-ZIP-NESTED".into(),
                    location: Some(name),
                    detail: "blocked nested ZIP archive".into(),
                });
                continue;
            }
            let nested_raw = archive.read_entry_info_with_budget(entry, remaining_budget)?;
            let nested = disarm_zip_inner(&nested_raw, options, depth + 1, remaining_budget)?;
            signature_present |= nested.report.signature_present;
            for act in nested.report.actions {
                actions.push(DisarmAction {
                    location: Some(match act.location {
                        Some(loc) => format!("{name}!{loc}"),
                        None => name.clone(),
                    }),
                    ..act
                });
            }
            clean_entries.push((name, nested.bytes));
            continue;
        }

        if let Some(ref allowlist) = options.allowed_zip_extensions
            && !allowlist.iter().any(|allowed| allowed == &ext)
        {
            blocked_entries.push(name.clone());
            actions.push(DisarmAction {
                kind: DisarmActionKind::Blocked,
                rule_id: "CDR-ZIP-DISALLOWED-EXT".into(),
                location: Some(name),
                detail: format!("blocked disallowed file extension `.{ext}`"),
            });
            continue;
        }

        let raw = archive.read_entry_info_with_budget(entry, remaining_budget)?;

        // Content-sniff disguised archives, PDFs, SVG, HTML, and XML regardless of extension.
        if crate::zip::is_zip_bytes(&raw) {
            blocked_entries.push(name.clone());
            actions.push(DisarmAction {
                kind: DisarmActionKind::Blocked,
                rule_id: "CDR-ZIP-HIDDEN-ARCHIVE".into(),
                location: Some(name),
                detail: "blocked disguised ZIP archive entry".into(),
            });
            continue;
        }
        if ext == "pdf" || raw.starts_with(b"%PDF-") {
            if options.profile == DisarmProfile::Strict {
                blocked_entries.push(name.clone());
                actions.push(DisarmAction {
                    kind: DisarmActionKind::Blocked,
                    rule_id: "CDR-ZIP-DISALLOWED-PDF".into(),
                    location: Some(name),
                    detail: "blocked active PDF entry under strict CDR profile".into(),
                });
                continue;
            }
            #[cfg(feature = "pdf")]
            {
                match super::disarm_pdf(&raw, options) {
                    Ok(d) => {
                        signature_present |= d.report.signature_present;
                        for act in d.report.actions {
                            actions.push(DisarmAction {
                                location: Some(match act.location {
                                    Some(loc) => format!("{name}:{loc}"),
                                    None => name.clone(),
                                }),
                                ..act
                            });
                        }
                        clean_entries.push((name, d.bytes));
                    }
                    Err(err) => {
                        blocked_entries.push(name.clone());
                        actions.push(DisarmAction {
                            kind: DisarmActionKind::Blocked,
                            rule_id: "CDR-ZIP-UNSAFE-PDF".into(),
                            location: Some(name),
                            detail: format!("blocked unsafe PDF entry: {err}"),
                        });
                    }
                }
                continue;
            }
            #[cfg(not(feature = "pdf"))]
            {
                blocked_entries.push(name.clone());
                actions.push(DisarmAction {
                    kind: DisarmActionKind::Blocked,
                    rule_id: "CDR-ZIP-UNSANITIZED-PDF".into(),
                    location: Some(name),
                    detail: "blocked PDF entry because PDF CDR feature is disabled".into(),
                });
                continue;
            }
        }

        let is_svg_content = ext == "svg" || sniff_svg_entry(&raw);
        let is_xml_ext = matches!(
            ext.as_str(),
            "xml" | "xsl" | "xslt" | "xsd" | "gml" | "kml" | "gpx" | "landxml" | "xtx" | "xbrl"
        );
        let is_html_content = matches!(ext.as_str(), "html" | "htm" | "xhtml")
            || (!is_xml_ext && looks_like_html_entry(&raw));

        if is_svg_content {
            match disarm_svg(&raw, options) {
                Ok(d) => {
                    signature_present |= d.report.signature_present;
                    for act in d.report.actions {
                        actions.push(DisarmAction {
                            location: Some(match act.location {
                                Some(loc) => format!("{name}:{loc}"),
                                None => name.clone(),
                            }),
                            ..act
                        });
                    }
                    clean_entries.push((name, d.xml.into_bytes()));
                }
                Err(err) => {
                    blocked_entries.push(name.clone());
                    actions.push(DisarmAction {
                        kind: DisarmActionKind::Blocked,
                        rule_id: "CDR-ZIP-UNSAFE-XML".into(),
                        location: Some(name),
                        detail: format!("blocked unsafe SVG entry: {err}"),
                    });
                }
            }
        } else if is_html_content {
            #[cfg(feature = "xslt")]
            {
                let decoded = crate::xml_util::decode_xml_bytes(&raw);
                let sanitized =
                    crate::sandbox::sanitize_form_html(&decoded, &crate::SandboxOptions::strict());
                if sanitized.stripped_elements > 0 || sanitized.stripped_attributes > 0 {
                    actions.push(DisarmAction {
                        kind: DisarmActionKind::Stripped,
                        rule_id: "CDR-ZIP-HTML-SANITIZE".into(),
                        location: Some(name.clone()),
                        detail: format!(
                            "sanitized HTML entry (stripped {} elements, {} attributes)",
                            sanitized.stripped_elements, sanitized.stripped_attributes
                        ),
                    });
                }
                clean_entries.push((name, sanitized.html.into_bytes()));
            }
            #[cfg(not(feature = "xslt"))]
            {
                blocked_entries.push(name.clone());
                actions.push(DisarmAction {
                    kind: DisarmActionKind::Blocked,
                    rule_id: "CDR-ZIP-UNSANITIZED-HTML".into(),
                    location: Some(name),
                    detail: "blocked HTML entry because HTML sandbox feature is disabled".into(),
                });
            }
        } else if is_xml_ext
            || crate::xml_util::looks_like_xml(&raw)
            || crate::xml_util::has_utf7_prefix(&raw)
            || crate::xml_util::is_utf32_bom(&raw)
        {
            match disarm_xml(&raw, options) {
                Ok(d) => {
                    signature_present |= d.report.signature_present;
                    for act in d.report.actions {
                        actions.push(DisarmAction {
                            location: Some(match act.location {
                                Some(loc) => format!("{name}:{loc}"),
                                None => name.clone(),
                            }),
                            ..act
                        });
                    }
                    clean_entries.push((name, d.xml.into_bytes()));
                }
                Err(err) => {
                    blocked_entries.push(name.clone());
                    actions.push(DisarmAction {
                        kind: DisarmActionKind::Blocked,
                        rule_id: "CDR-ZIP-UNSAFE-XML".into(),
                        location: Some(name),
                        detail: format!("blocked unsafe XML entry: {err}"),
                    });
                }
            }
        } else if ext == "css" {
            let decoded = crate::xml_util::decode_xml_bytes(&raw);
            let safe = sanitize_svg_css(&decoded);
            if safe.is_empty() && !decoded.trim().is_empty() {
                actions.push(DisarmAction {
                    kind: DisarmActionKind::Stripped,
                    rule_id: "CDR-ZIP-CSS".into(),
                    location: Some(name.clone()),
                    detail: "stripped unsafe CSS entry".into(),
                });
            }
            clean_entries.push((name, safe.into_bytes()));
        } else {
            clean_entries.push((name, raw));
        }
    }

    let retained_entries: Vec<String> = clean_entries.iter().map(|(n, _)| n.clone()).collect();
    let repacked = build_clean_zip(&clean_entries)?;
    let output_sha256 = sha256_hex(&repacked);
    let output_audit = crate::audit_zip_security_with_options(&repacked, &audit_opts);
    let stripped_count = actions
        .iter()
        .filter(|a| a.kind == DisarmActionKind::Stripped)
        .count();
    let rewritten_count = actions
        .iter()
        .filter(|a| {
            matches!(
                a.kind,
                DisarmActionKind::Rewritten | DisarmActionKind::Normalized
            )
        })
        .count();

    Ok(DisarmedZip {
        bytes: repacked.clone(),
        retained_entries,
        report: DisarmReport {
            profile: options.profile,
            engine_version: env!("CARGO_PKG_VERSION").to_owned(),
            input_bytes: zip_bytes.len(),
            output_bytes: repacked.len(),
            input_sha256,
            output_sha256,
            input_audit,
            output_safe: output_audit.safe,
            signature_present,
            signature_invalidated: signature_present,
            actions,
            stripped_count,
            rewritten_count,
            blocked_entries,
        },
    })
}

fn build_clean_zip(entries: &[(String, Vec<u8>)]) -> Result<Vec<u8>, GovXmlError> {
    if entries.len() > u16::MAX as usize {
        return Err(GovXmlError::SizeLimit(
            "too many ZIP entries for standard ZIP archive".into(),
        ));
    }
    let mut out = Vec::new();
    let mut central_dir = Vec::new();

    for (name, body) in entries {
        let name_bytes = name.as_bytes();
        if name_bytes.len() > u16::MAX as usize || body.len() > u32::MAX as usize {
            return Err(GovXmlError::SizeLimit(format!(
                "ZIP entry `{name}` exceeds standard ZIP header limits"
            )));
        }
        let offset = u32::try_from(out.len())
            .map_err(|_| GovXmlError::SizeLimit("ZIP archive offset overflow".into()))?;
        let crc = crate::zip::crc32_ieee(body);
        let compressed = miniz_oxide::deflate::compress_to_vec(body, 6);
        let (method, payload): (u16, &[u8]) = if compressed.len() < body.len() {
            (8, &compressed)
        } else {
            (0, body.as_slice())
        };
        let comp_len = u32::try_from(payload.len())
            .map_err(|_| GovXmlError::SizeLimit("ZIP compressed size overflow".into()))?;
        let uncomp_len = body.len() as u32;
        let name_len = name_bytes.len() as u16;
        let flags: u16 = 0x0800; // UTF-8 filename flag

        // Local file header (30 bytes)
        out.extend_from_slice(&[0x50, 0x4B, 0x03, 0x04]);
        out.extend_from_slice(&20u16.to_le_bytes()); // version needed
        out.extend_from_slice(&flags.to_le_bytes());
        out.extend_from_slice(&method.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes()); // mod time
        out.extend_from_slice(&0u16.to_le_bytes()); // mod date
        out.extend_from_slice(&crc.to_le_bytes());
        out.extend_from_slice(&comp_len.to_le_bytes());
        out.extend_from_slice(&uncomp_len.to_le_bytes());
        out.extend_from_slice(&name_len.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes()); // extra len
        out.extend_from_slice(name_bytes);
        out.extend_from_slice(payload);

        // Central directory header (46 bytes)
        central_dir.extend_from_slice(&[0x50, 0x4B, 0x01, 0x02]);
        central_dir.extend_from_slice(&20u16.to_le_bytes()); // version made by
        central_dir.extend_from_slice(&20u16.to_le_bytes()); // version needed
        central_dir.extend_from_slice(&flags.to_le_bytes());
        central_dir.extend_from_slice(&method.to_le_bytes());
        central_dir.extend_from_slice(&0u16.to_le_bytes()); // mod time
        central_dir.extend_from_slice(&0u16.to_le_bytes()); // mod date
        central_dir.extend_from_slice(&crc.to_le_bytes());
        central_dir.extend_from_slice(&comp_len.to_le_bytes());
        central_dir.extend_from_slice(&uncomp_len.to_le_bytes());
        central_dir.extend_from_slice(&name_len.to_le_bytes());
        central_dir.extend_from_slice(&0u16.to_le_bytes()); // extra len
        central_dir.extend_from_slice(&0u16.to_le_bytes()); // comment len
        central_dir.extend_from_slice(&0u16.to_le_bytes()); // disk start
        central_dir.extend_from_slice(&0u16.to_le_bytes()); // internal attrs
        central_dir.extend_from_slice(&0u32.to_le_bytes()); // external attrs
        central_dir.extend_from_slice(&offset.to_le_bytes());
        central_dir.extend_from_slice(name_bytes);
    }

    let cd_offset = u32::try_from(out.len())
        .map_err(|_| GovXmlError::SizeLimit("ZIP central directory offset overflow".into()))?;
    let cd_size = u32::try_from(central_dir.len())
        .map_err(|_| GovXmlError::SizeLimit("ZIP central directory size overflow".into()))?;
    let count = entries.len() as u16;

    out.extend_from_slice(&central_dir);
    // End of central directory record (22 bytes)
    out.extend_from_slice(&[0x50, 0x4B, 0x05, 0x06]);
    out.extend_from_slice(&0u16.to_le_bytes()); // disk number
    out.extend_from_slice(&0u16.to_le_bytes()); // cd disk
    out.extend_from_slice(&count.to_le_bytes());
    out.extend_from_slice(&count.to_le_bytes());
    out.extend_from_slice(&cd_size.to_le_bytes());
    out.extend_from_slice(&cd_offset.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes()); // comment len

    Ok(out)
}
