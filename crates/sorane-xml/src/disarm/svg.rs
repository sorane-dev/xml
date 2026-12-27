// SPDX-License-Identifier: MIT OR Apache-2.0

//! Strict allowlist SVG Content Disarm and Reconstruction (CDR).

use std::{collections::BTreeSet, fmt::Write as _};

use roxmltree::{Node, NodeType};

use super::{
    DisarmAction, DisarmActionKind, DisarmOptions, XLINK_NS, XML_NS, xml::contains_external_uri,
};
use crate::xml_util::escape_xml;

const ALLOWED_SVG_ELEMENTS: &[&str] = &[
    "svg",
    "g",
    "defs",
    "symbol",
    "title",
    "desc",
    "metadata",
    "path",
    "rect",
    "circle",
    "ellipse",
    "line",
    "polyline",
    "polygon",
    "text",
    "tspan",
    "textpath",
    "lineargradient",
    "radialgradient",
    "stop",
    "clippath",
    "mask",
    "pattern",
    "marker",
    "filter",
    "fegaussianblur",
    "feoffset",
    "feblend",
    "fecolormatrix",
    "fecomponenttransfer",
    "fefuncr",
    "fefuncg",
    "fefuncb",
    "fefunca",
    "fecomposite",
    "feflood",
    "femerge",
    "femergenode",
    "fedropshadow",
    "use",
    "image",
    "style",
];

const ALLOWED_SVG_ATTRS: &[&str] = &[
    "id",
    "class",
    "lang",
    "role",
    "tabindex",
    "viewbox",
    "preserveaspectratio",
    "width",
    "height",
    "x",
    "y",
    "x1",
    "y1",
    "x2",
    "y2",
    "cx",
    "cy",
    "r",
    "rx",
    "ry",
    "dx",
    "dy",
    "d",
    "points",
    "transform",
    "transform-origin",
    "fill",
    "fill-opacity",
    "fill-rule",
    "stroke",
    "stroke-width",
    "stroke-opacity",
    "stroke-linecap",
    "stroke-linejoin",
    "stroke-dasharray",
    "stroke-dashoffset",
    "stroke-miterlimit",
    "opacity",
    "color",
    "display",
    "visibility",
    "overflow",
    "font-family",
    "font-size",
    "font-weight",
    "font-style",
    "font-variant",
    "letter-spacing",
    "word-spacing",
    "text-anchor",
    "text-decoration",
    "dominant-baseline",
    "alignment-baseline",
    "baseline-shift",
    "direction",
    "writing-mode",
    "textlength",
    "lengthadjust",
    "startoffset",
    "method",
    "spacing",
    "offset",
    "stop-color",
    "stop-opacity",
    "gradientunits",
    "gradienttransform",
    "spreadmethod",
    "fx",
    "fy",
    "fr",
    "clip-path",
    "clip-rule",
    "clippathunits",
    "mask",
    "maskunits",
    "maskcontentunits",
    "patternunits",
    "patterncontentunits",
    "patterntransform",
    "markerwidth",
    "markerheight",
    "markerunits",
    "refx",
    "refy",
    "orient",
    "marker-start",
    "marker-mid",
    "marker-end",
    "filter",
    "filterunits",
    "primitiveunits",
    "stddeviation",
    "in",
    "in2",
    "result",
    "mode",
    "type",
    "values",
    "operator",
    "k1",
    "k2",
    "k3",
    "k4",
    "flood-color",
    "flood-opacity",
    "color-interpolation-filters",
    "shape-rendering",
    "text-rendering",
    "image-rendering",
    "vector-effect",
    "paint-order",
    "version",
];

fn is_safe_svg_uri(tag_lower: &str, raw: &str) -> bool {
    let compact: String = raw
        .to_ascii_lowercase()
        .chars()
        .filter(|c| !c.is_whitespace() && !c.is_control())
        .collect();
    if compact.starts_with('#') {
        return true;
    }
    if tag_lower == "image" {
        return compact.starts_with("data:image/png")
            || compact.starts_with("data:image/jpeg")
            || compact.starts_with("data:image/jpg")
            || compact.starts_with("data:image/gif")
            || compact.starts_with("data:image/webp");
    }
    false
}

/// Strip CSS `/* ... */` comments (outside quoted strings) and decode CSS backslash escapes
/// (`\HHHHHH` or `\x`) before inspecting CSS for active/external payloads.
fn normalize_css_for_inspection(css: &str) -> String {
    let mut no_comments = String::with_capacity(css.len());
    let bytes = css.as_bytes();
    let mut i = 0;
    let mut in_quote: Option<u8> = None;
    while i < bytes.len() {
        if let Some(q) = in_quote {
            let b = bytes[i];
            if b == b'\\' && i + 1 < bytes.len() {
                no_comments.push('\\');
                i += 1;
                let Some(ch) = css[i..].chars().next() else {
                    break;
                };
                no_comments.push(ch);
                i += ch.len_utf8();
            } else {
                let Some(ch) = css[i..].chars().next() else {
                    break;
                };
                no_comments.push(ch);
                i += ch.len_utf8();
                if b == q || matches!(b, b'\n' | b'\r' | 0x0C) {
                    in_quote = None;
                }
            }
            continue;
        }
        if matches!(bytes[i], b'"' | b'\'') {
            in_quote = Some(bytes[i]);
            no_comments.push(bytes[i] as char);
            i += 1;
        } else if i + 1 < bytes.len() && bytes[i] == b'/' && bytes[i + 1] == b'*' {
            i += 2;
            while i + 1 < bytes.len() && !(bytes[i] == b'*' && bytes[i + 1] == b'/') {
                i += 1;
            }
            i = (i + 2).min(bytes.len());
        } else {
            let Some(ch) = css[i..].chars().next() else {
                break;
            };
            no_comments.push(ch);
            i += ch.len_utf8();
        }
    }

    let mut decoded = String::with_capacity(no_comments.len());
    let mut chars = no_comments.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '\\' {
            let mut hex = String::new();
            while hex.len() < 6 && chars.peek().is_some_and(|ch| ch.is_ascii_hexdigit()) {
                if let Some(h) = chars.next() {
                    hex.push(h);
                }
            }
            if !hex.is_empty() {
                if chars.peek().is_some_and(|ch| ch.is_whitespace()) {
                    let _ = chars.next();
                }
                if let Ok(code) = u32::from_str_radix(&hex, 16)
                    && let Some(ch) = char::from_u32(code)
                    && ch != '\0'
                {
                    decoded.push(ch);
                }
            } else if let Some(escaped) = chars.next() {
                decoded.push(escaped);
            }
        } else {
            decoded.push(c);
        }
    }
    decoded
}

fn has_non_fragment_css_url(compact_lower: &str) -> bool {
    let mut rest = compact_lower;
    while let Some(pos) = rest.find("url(") {
        let after = &rest[pos + 4..];
        let trimmed = after.trim_start_matches(['\'', '"']);
        if !trimmed.starts_with('#') {
            return true;
        }
        rest = after;
    }
    false
}

pub(super) fn sanitize_svg_css(css: &str) -> String {
    let normalized = normalize_css_for_inspection(css);
    let compact: String = normalized
        .to_ascii_lowercase()
        .chars()
        .filter(|c| !c.is_whitespace() && !c.is_control())
        .collect();
    if compact.contains("@import")
        || compact.contains("javascript:")
        || compact.contains("vbscript:")
        || compact.contains("expression(")
        || compact.contains("behavior:")
        || compact.contains("-moz-binding:")
        || compact.contains("image-set(")
        || compact.contains("-webkit-image-set(")
        || compact.contains("cross-fade(")
        || compact.contains("src(")
        || compact.contains("data:")
        || compact.contains("blob:")
        || compact.contains("http://")
        || compact.contains("https://")
        || compact.contains("file:")
        || compact.contains("ftp://")
        || compact.contains("ws://")
        || compact.contains("wss://")
        || compact.contains("netdoc:")
        || compact.contains("url(//")
        || has_non_fragment_css_url(&compact)
    {
        return String::new();
    }
    css.to_owned()
}

fn is_safe_svg_paint_attr_value(val: &str) -> bool {
    let normalized = normalize_css_for_inspection(val);
    let compact: String = normalized
        .to_ascii_lowercase()
        .chars()
        .filter(|c| !c.is_whitespace() && !c.is_control())
        .collect();
    if contains_external_uri(&compact)
        || compact.contains("javascript:")
        || compact.contains("data:")
    {
        return false;
    }
    !has_non_fragment_css_url(&compact)
}

fn is_allowed_svg_attr(alower: &str) -> bool {
    ALLOWED_SVG_ATTRS.contains(&alower)
        || alower.starts_with("aria-")
        || alower.starts_with("data-")
}

pub(super) fn reconstruct_svg_node(
    node: Node<'_, '_>,
    out: &mut String,
    options: &DisarmOptions,
    actions: &mut Vec<DisarmAction>,
    depth: usize,
) {
    if depth > options.xml_options.max_depth {
        return;
    }
    match node.node_type() {
        NodeType::Element => {
            let local = node.tag_name().name();
            let lower = local.to_ascii_lowercase();
            if !ALLOWED_SVG_ELEMENTS.contains(&lower.as_str()) {
                actions.push(DisarmAction {
                    kind: DisarmActionKind::Stripped,
                    rule_id: "CDR-SVG-ELEMENT".into(),
                    location: Some(local.to_owned()),
                    detail: format!("stripped disallowed SVG element <{local}>"),
                });
                return;
            }

            out.push('<');
            out.push_str(local);
            if lower == "svg" {
                out.push_str(r#" xmlns="http://www.w3.org/2000/svg""#);
            }

            let mut emitted_attrs: BTreeSet<String> = BTreeSet::new();
            for attr in node.attributes() {
                let aname = attr.name();
                let alower = aname.to_ascii_lowercase();
                let aval = attr.value();
                if alower.starts_with("on") {
                    actions.push(DisarmAction {
                        kind: DisarmActionKind::Stripped,
                        rule_id: "CDR-SVG-EVENT".into(),
                        location: Some(local.to_owned()),
                        detail: format!("stripped SVG event attribute @{aname}"),
                    });
                    continue;
                }
                if attr.namespace() == Some(XML_NS) && alower == "base" {
                    actions.push(DisarmAction {
                        kind: DisarmActionKind::Stripped,
                        rule_id: "CDR-SVG-ATTR".into(),
                        location: Some(local.to_owned()),
                        detail: "stripped xml:base attribute from SVG".into(),
                    });
                    continue;
                }
                if let Some(ans) = attr.namespace()
                    && ans != XML_NS
                    && ans != XLINK_NS
                {
                    actions.push(DisarmAction {
                        kind: DisarmActionKind::Stripped,
                        rule_id: "CDR-SVG-ATTR".into(),
                        location: Some(local.to_owned()),
                        detail: format!("stripped foreign-namespace SVG attribute @{aname}"),
                    });
                    continue;
                }
                if matches!(alower.as_str(), "href" | "src" | "action" | "formaction")
                    || (attr.namespace() == Some(XLINK_NS) && alower == "href")
                {
                    if !is_safe_svg_uri(&lower, aval) {
                        actions.push(DisarmAction {
                            kind: DisarmActionKind::Stripped,
                            rule_id: "CDR-SVG-URI".into(),
                            location: Some(local.to_owned()),
                            detail: format!("stripped unsafe SVG URI attribute @{aname}"),
                        });
                        continue;
                    }
                    if emitted_attrs.insert("href".to_owned()) {
                        let _ = write!(out, r#" href="{}""#, escape_xml(aval));
                    }
                    continue;
                }
                if attr.namespace() == Some(XLINK_NS) {
                    actions.push(DisarmAction {
                        kind: DisarmActionKind::Stripped,
                        rule_id: "CDR-SVG-ATTR".into(),
                        location: Some(local.to_owned()),
                        detail: format!("stripped non-href xlink attribute @{aname}"),
                    });
                    continue;
                }
                if alower == "style" {
                    let safe = sanitize_svg_css(aval);
                    if safe.is_empty() && !aval.trim().is_empty() {
                        actions.push(DisarmAction {
                            kind: DisarmActionKind::Stripped,
                            rule_id: "CDR-SVG-CSS".into(),
                            location: Some(local.to_owned()),
                            detail: "stripped unsafe inline SVG style".into(),
                        });
                        continue;
                    }
                    if emitted_attrs.insert("style".to_owned()) {
                        let _ = write!(out, r#" style="{}""#, escape_xml(&safe));
                    }
                    continue;
                }
                if !is_allowed_svg_attr(&alower) {
                    actions.push(DisarmAction {
                        kind: DisarmActionKind::Stripped,
                        rule_id: "CDR-SVG-ATTR".into(),
                        location: Some(local.to_owned()),
                        detail: format!("stripped non-allowlisted SVG attribute @{aname}"),
                    });
                    continue;
                }
                if matches!(
                    alower.as_str(),
                    "fill"
                        | "stroke"
                        | "filter"
                        | "clip-path"
                        | "mask"
                        | "marker-start"
                        | "marker-mid"
                        | "marker-end"
                ) && !is_safe_svg_paint_attr_value(aval)
                {
                    actions.push(DisarmAction {
                        kind: DisarmActionKind::Stripped,
                        rule_id: "CDR-SVG-URI".into(),
                        location: Some(local.to_owned()),
                        detail: format!("stripped external URI reference in @{aname}"),
                    });
                    continue;
                }
                let emitted_name = if attr.namespace() == Some(XML_NS) {
                    format!("xml:{aname}")
                } else {
                    aname.to_owned()
                };
                if !emitted_attrs.insert(emitted_name.clone()) {
                    actions.push(DisarmAction {
                        kind: DisarmActionKind::Stripped,
                        rule_id: "CDR-SVG-ATTR".into(),
                        location: Some(local.to_owned()),
                        detail: format!("stripped duplicate SVG attribute @{emitted_name}"),
                    });
                    continue;
                }
                let _ = write!(out, r#" {emitted_name}="{}""#, escape_xml(aval));
            }

            if lower == "style" {
                let text: String = node.children().filter_map(|c| c.text()).collect();
                let safe = sanitize_svg_css(&text);
                if safe.is_empty() && !text.trim().is_empty() {
                    actions.push(DisarmAction {
                        kind: DisarmActionKind::Stripped,
                        rule_id: "CDR-SVG-CSS".into(),
                        location: Some("style".into()),
                        detail: "stripped unsafe SVG <style> block".into(),
                    });
                }
                let _ = write!(out, ">{}</{local}>", escape_xml(&safe));
                return;
            }

            if !node.has_children() {
                out.push_str("/>");
                return;
            }
            out.push('>');
            for child in node.children() {
                reconstruct_svg_node(child, out, options, actions, depth + 1);
            }
            let _ = write!(out, "</{local}>");
        }
        NodeType::Text => {
            if let Some(t) = node.text() {
                out.push_str(&escape_xml(t));
            }
        }
        NodeType::Comment => {
            if options.strip_comments {
                actions.push(DisarmAction {
                    kind: DisarmActionKind::Stripped,
                    rule_id: "CDR-SVG-COMMENT".into(),
                    location: None,
                    detail: "stripped SVG comment".into(),
                });
            }
        }
        NodeType::PI | NodeType::Root => {}
    }
}
