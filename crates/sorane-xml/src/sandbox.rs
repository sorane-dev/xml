// SPDX-License-Identifier: MIT OR Apache-2.0

//! Safe HTML sanitizer and Quirks-Mode-preserving sandbox `<iframe>` builder for XSLT output.

use std::collections::BTreeSet;

use base64::{Engine as _, engine::general_purpose::STANDARD};

use crate::{xml_util::escape_html, xslt::normalize_rel_path};

/// Default strict Content-Security-Policy injected when [`SandboxOptions::inject_csp_meta`] is enabled.
pub const STRICT_SANDBOX_CSP: &str = "default-src 'none'; img-src data:; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'";

/// Policy options for sanitizing XSLT-generated HTML forms.
#[non_exhaustive]
#[derive(Debug, Clone)]
pub struct SandboxOptions {
    /// Do not inject `<!doctype html>` when absent, so legacy e-Gov table layouts keep Quirks Mode.
    pub preserve_quirks_mode: bool,
    /// Ensure `<meta charset="UTF-8">` is present near the top of the document.
    pub inject_utf8_meta: bool,
    /// Inject a restrictive `<meta http-equiv="Content-Security-Policy">` tag for defense-in-depth.
    pub inject_csp_meta: bool,
    /// Allow inline raster `data:image/png|jpeg|gif|webp` URIs inside `<img>` / CSS `url()`.
    pub allow_data_uri_images: bool,
    /// Normalized in-package relative paths whose `<a href="...">` links are rewritten for host routing.
    pub rewrite_package_links: BTreeSet<String>,
    /// Base directory of the source XML inside the package (used when resolving relative `<a href>`).
    pub base_dir: String,
}

impl Default for SandboxOptions {
    fn default() -> Self {
        Self {
            preserve_quirks_mode: true,
            inject_utf8_meta: true,
            inject_csp_meta: false,
            allow_data_uri_images: true,
            rewrite_package_links: BTreeSet::new(),
            base_dir: String::new(),
        }
    }
}

impl SandboxOptions {
    /// Construct a strict CDR-grade sandbox policy with CSP meta injection enabled.
    pub fn strict() -> Self {
        Self {
            preserve_quirks_mode: false,
            inject_utf8_meta: true,
            inject_csp_meta: true,
            allow_data_uri_images: true,
            rewrite_package_links: BTreeSet::new(),
            base_dir: String::new(),
        }
    }

    /// Enable or disable restrictive `<meta http-equiv="Content-Security-Policy">` injection.
    pub fn with_inject_csp_meta(mut self, inject_csp_meta: bool) -> Self {
        self.inject_csp_meta = inject_csp_meta;
        self
    }
}

/// Sanitized HTML output together with audit counters.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SanitizedHtml {
    /// Sanitized HTML string ready for a sandboxed iframe / Blob URL.
    pub html: String,
    /// Number of disallowed elements dropped (`<script>`, `<iframe>`, etc.).
    pub stripped_elements: usize,
    /// Number of disallowed attributes dropped (`on*`, `javascript:`, external `src`, etc.).
    pub stripped_attributes: usize,
    /// Number of internal package links rewritten to `data-sorane-package-href`.
    pub rewritten_links: usize,
    /// True when the sanitized HTML has no `<!doctype ...>` declaration.
    pub quirks_mode: bool,
}

/// Active content and mXSS parser-switching container tags dropped with their inner content.
const DROPPED_BLOCK_TAGS: &[&str] = &[
    "script",
    "iframe",
    "object",
    "applet",
    "noscript",
    "template",
    "foreignobject",
    "math",
    "svg",
    "frame",
    "frameset",
    "portal",
    "animate",
    "set",
    "handler",
    "listener",
    "noframes",
    "noembed",
    "xmp",
    "plaintext",
];
const DROPPED_EMPTY_TAGS: &[&str] = &["embed", "base"];

/// Sanitize HTML produced by an XSLT stylesheet for safe isolated display.
pub fn sanitize_form_html(raw_html: &str, options: &SandboxOptions) -> SanitizedHtml {
    let mut out = String::with_capacity(raw_html.len() + 64);
    let mut stripped_elements = 0usize;
    let mut stripped_attributes = 0usize;
    let mut rewritten_links = 0usize;
    let mut has_doctype = false;
    let mut has_charset_meta = false;
    let mut meta_injected = false;

    let bytes = raw_html.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        let Some(rel_lt) = bytes[i..].iter().position(|&b| b == b'<') else {
            out.push_str(&raw_html[i..]);
            break;
        };
        let lt = i + rel_lt;
        out.push_str(&raw_html[i..lt]);

        if bytes[lt..].starts_with(b"<!--") {
            // Handle HTML5 abrupt comment closing (`<!-->` / `<!--->`) as well as `--!>` and `-->`,
            // and strip comments so parser differentials cannot hide active markup.
            let end = if bytes[lt..].starts_with(b"<!-->") {
                lt + 5
            } else if bytes[lt..].starts_with(b"<!--->") {
                lt + 6
            } else {
                find_html_comment_end(bytes, lt + 4)
            };
            i = end;
            continue;
        }
        if bytes[lt..].starts_with(b"<!") {
            // HTML5 DOCTYPE and bogus-comment declarations always terminate at the first `>`
            // (never honoring quoted attributes). Reconstruct clean DOCTYPEs instead of echoing
            // arbitrary attacker-controlled bytes verbatim.
            let end = bytes[lt + 2..]
                .iter()
                .position(|&b| b == b'>')
                .map_or(bytes.len(), |p| lt + 2 + p + 1);
            let decl = &raw_html[lt..end];
            if !has_doctype
                && decl.len() >= 9
                && decl[..9].eq_ignore_ascii_case("<!doctype")
                && decl
                    .as_bytes()
                    .get(9)
                    .is_some_and(|b| b.is_ascii_whitespace())
            {
                has_doctype = true;
                if is_safe_html_doctype(decl) {
                    out.push_str(decl);
                } else {
                    stripped_elements += 1;
                    out.push_str("<!doctype html>");
                }
            }
            i = end;
            continue;
        }
        if bytes[lt..].starts_with(b"<?") {
            // HTML5 enters the bogus comment state on `<?` and terminates at the first `>`.
            // Matching that rule avoids parser differentials and cleanly strips both XML-style
            // `<?...?>` and XSLT HTML-method `<?...>` processing instructions.
            let end = bytes[lt + 2..]
                .iter()
                .position(|&b| b == b'>')
                .map_or(bytes.len(), |p| lt + 2 + p + 1);
            i = end;
            continue;
        }

        // Per HTML5 §13.2.5.6 Tag open state, `<` must be immediately followed by `/` or an ASCII
        // letter to begin a tag; otherwise it is literal text and must be escaped so subsequent
        // `<script>` tokens cannot hide inside a fake quoted attribute.
        let Some(&next_b) = bytes.get(lt + 1) else {
            out.push_str("&lt;");
            break;
        };
        if next_b == b'/' {
            if !bytes.get(lt + 2).is_some_and(u8::is_ascii_alphabetic) {
                // HTML5 §13.2.5.7 bogus comment state ends at the first `>`.
                let end = bytes[lt + 2..]
                    .iter()
                    .position(|&b| b == b'>')
                    .map_or(bytes.len(), |p| lt + 2 + p + 1);
                stripped_elements += 1;
                i = end;
                continue;
            }
            let Some(gt) = find_tag_end(bytes, lt + 2) else {
                stripped_elements += 1;
                break;
            };
            let name = parse_tag_name(&raw_html[lt + 2..gt]);
            let lower = name.to_ascii_lowercase();
            if name.is_empty()
                || DROPPED_BLOCK_TAGS.contains(&lower.as_str())
                || DROPPED_EMPTY_TAGS.contains(&lower.as_str())
            {
                stripped_elements += 1;
            } else {
                // Reconstruct a clean closing tag with zero trailing attributes.
                out.push_str("</");
                out.push_str(name);
                out.push('>');
            }
            i = gt + 1;
            continue;
        }
        if !next_b.is_ascii_alphabetic() {
            out.push_str("&lt;");
            i = lt + 1;
            continue;
        }

        let Some(gt) = find_tag_end(bytes, lt + 1) else {
            stripped_elements += 1;
            break;
        };
        let raw_tag = &raw_html[lt + 1..gt];
        let tag_name = parse_tag_name(raw_tag);
        if tag_name.is_empty() {
            out.push_str("&lt;");
            i = lt + 1;
            continue;
        }
        let lower = tag_name.to_ascii_lowercase();
        let after_name = &raw_tag[tag_name.len()..];
        let self_closing = after_name.trim_end().ends_with('/');
        let attr_str = if self_closing {
            let t = after_name.trim_end();
            &t[..t.len().saturating_sub(1)]
        } else {
            after_name
        };

        if DROPPED_BLOCK_TAGS.contains(&lower.as_str()) {
            stripped_elements += 1;
            if self_closing {
                i = gt + 1;
            } else {
                i = skip_raw_block(raw_html, gt + 1, &lower);
            }
            continue;
        }
        if DROPPED_EMPTY_TAGS.contains(&lower.as_str()) {
            stripped_elements += 1;
            i = gt + 1;
            continue;
        }

        if lower == "style" {
            let body_start = gt + 1;
            let (body_end, next_i) = find_closing_tag(raw_html, body_start, "style");
            let sanitized_css = sanitize_style_block(&raw_html[body_start..body_end], options);
            let attrs = sanitize_attrs(
                "style",
                attr_str,
                options,
                &mut stripped_attributes,
                &mut rewritten_links,
            );
            out.push_str("<style");
            out.push_str(&attrs);
            out.push('>');
            out.push_str(&sanitized_css);
            out.push_str("</style>");
            i = next_i;
            continue;
        }

        // HTML5 RCDATA elements (`<title>`, `<textarea>`) cannot contain child elements; escape
        // `<` and `>` inside them so parser differentials cannot close RCDATA early and smuggle
        // active tags.
        if matches!(lower.as_str(), "title" | "textarea") {
            let body_start = gt + 1;
            let (body_end, next_i) = find_closing_tag(raw_html, body_start, &lower);
            let attrs = sanitize_attrs(
                &lower,
                attr_str,
                options,
                &mut stripped_attributes,
                &mut rewritten_links,
            );
            let escaped_body = raw_html[body_start..body_end]
                .replace('<', "&lt;")
                .replace('>', "&gt;");
            out.push('<');
            out.push_str(tag_name);
            out.push_str(&attrs);
            out.push('>');
            out.push_str(&escaped_body);
            out.push_str("</");
            out.push_str(tag_name);
            out.push('>');
            i = next_i;
            continue;
        }

        if lower == "meta" {
            let parsed = parse_attrs(attr_str);
            let http_equiv_val = parsed
                .iter()
                .find(|(k, _)| k.eq_ignore_ascii_case("http-equiv"))
                .map(|(_, v)| decode_html_entities(v).trim().to_ascii_lowercase());
            if let Some(ref eq) = http_equiv_val
                && eq != "content-type"
            {
                stripped_elements += 1;
                i = gt + 1;
                continue;
            }
            let declares_charset = parsed
                .iter()
                .any(|(k, _)| k.eq_ignore_ascii_case("charset"))
                || http_equiv_val.as_deref() == Some("content-type");
            if declares_charset {
                if options.inject_utf8_meta {
                    // Replace legacy Shift_JIS content-type meta with a single UTF-8 meta tag.
                    if !meta_injected {
                        out.push_str(r#"<meta charset="UTF-8">"#);
                        meta_injected = true;
                    }
                    has_charset_meta = true;
                    i = gt + 1;
                    continue;
                }
                has_charset_meta = true;
            }
        }

        if lower == "link" {
            let parsed = parse_attrs(attr_str);
            let rel_blocked = parsed.iter().any(|(k, v)| {
                if !k.eq_ignore_ascii_case("rel") {
                    return false;
                }
                let rl = v.to_ascii_lowercase();
                rl.contains("preload")
                    || rl.contains("preconnect")
                    || rl.contains("dns-prefetch")
                    || rl.contains("import")
            });
            let href_blocked = parsed.iter().any(|(k, v)| {
                if !k.eq_ignore_ascii_case("href") {
                    return false;
                }
                let c = compact_decoded_url(v);
                c.starts_with("http://")
                    || c.starts_with("https://")
                    || c.starts_with("//")
                    || c.starts_with("javascript:")
                    || c.starts_with("vbscript:")
                    || c.starts_with("data:")
                    || c.starts_with("file:")
            });
            if rel_blocked || href_blocked {
                stripped_elements += 1;
                i = gt + 1;
                continue;
            }
        }

        let attrs = sanitize_attrs(
            &lower,
            attr_str,
            options,
            &mut stripped_attributes,
            &mut rewritten_links,
        );
        out.push('<');
        out.push_str(tag_name);
        out.push_str(&attrs);
        if self_closing {
            out.push_str(" />");
        } else {
            out.push('>');
        }
        if lower == "head" && options.inject_utf8_meta && !meta_injected {
            out.push_str(r#"<meta charset="UTF-8">"#);
            meta_injected = true;
            has_charset_meta = true;
        }
        i = gt + 1;
    }

    if options.inject_utf8_meta && !has_charset_meta {
        if has_doctype
            && out.len() >= 9
            && out[..9].eq_ignore_ascii_case("<!doctype")
            && let Some(rel_gt) = out.as_bytes()[9..].iter().position(|&b| b == b'>')
        {
            let mut insert_at = 9 + rel_gt + 1;
            if out.as_bytes().get(insert_at) == Some(&b'\n') {
                insert_at += 1;
            }
            out.insert_str(insert_at, r#"<meta charset="UTF-8">"#);
        } else {
            out.insert_str(0, r#"<meta charset="UTF-8">"#);
        }
    }

    if options.inject_csp_meta {
        let csp_tag = format!(
            r#"<meta http-equiv="Content-Security-Policy" content="{}">"#,
            STRICT_SANDBOX_CSP
        );
        if has_doctype
            && out.len() >= 9
            && out[..9].eq_ignore_ascii_case("<!doctype")
            && let Some(rel_gt) = out.as_bytes()[9..].iter().position(|&b| b == b'>')
        {
            let mut insert_at = 9 + rel_gt + 1;
            if out.as_bytes().get(insert_at) == Some(&b'\n') {
                insert_at += 1;
            }
            out.insert_str(insert_at, &csp_tag);
        } else {
            out.insert_str(0, &csp_tag);
        }
    }

    let quirks_mode = if !options.preserve_quirks_mode && !has_doctype {
        out.insert_str(0, "<!doctype html>\n");
        false
    } else {
        !has_doctype
    };

    SanitizedHtml {
        html: out,
        stripped_elements,
        stripped_attributes,
        rewritten_links,
        quirks_mode,
    }
}

fn is_safe_html_doctype(decl: &str) -> bool {
    let Some(inner) = decl.strip_prefix('<').and_then(|s| s.strip_suffix('>')) else {
        return false;
    };
    !inner
        .chars()
        .any(|c| matches!(c, '<' | '>' | '=' | '[' | ']') || (c.is_control() && !c.is_whitespace()))
}

/// Wrap [`SanitizedHtml`] inside an isolated `<iframe sandbox="allow-same-origin allow-modals">`
/// using a base64 `data:text/html;charset=utf-8` URL (preserving Quirks Mode without `srcdoc`).
pub fn build_sandboxed_iframe_tag(sanitized: &SanitizedHtml, title: &str) -> String {
    let b64 = STANDARD.encode(sanitized.html.as_bytes());
    format!(
        r#"<iframe class="sorane-gov-form-frame" sandbox="allow-same-origin allow-modals" title="{}" data-quirks-mode="{}" src="data:text/html;charset=utf-8;base64,{}" style="width:100%;min-height:480px;border:1px solid #cbd5e1;background:#fff;"></iframe>"#,
        escape_html(title),
        if sanitized.quirks_mode {
            "true"
        } else {
            "false"
        },
        b64
    )
}

fn find_html_comment_end(bytes: &[u8], start: usize) -> usize {
    let mut i = start;
    while i + 2 < bytes.len() {
        if bytes[i] == b'-' && bytes[i + 1] == b'-' {
            if bytes[i + 2] == b'>' {
                return i + 3;
            }
            if i + 3 < bytes.len() && bytes[i + 2] == b'!' && bytes[i + 3] == b'>' {
                return i + 4;
            }
        }
        i += 1;
    }
    bytes.len()
}

fn is_valid_html_attr_name(name: &str) -> bool {
    let bytes = name.as_bytes();
    let Some(&first) = bytes.first() else {
        return false;
    };
    (first.is_ascii_alphabetic() || first == b'_')
        && bytes
            .iter()
            .all(|&b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b':'))
}

fn find_tag_end(bytes: &[u8], start: usize) -> Option<usize> {
    enum State {
        Tag,
        AfterEq,
        Quote(u8),
    }
    let mut state = State::Tag;
    for (idx, &b) in bytes[start..].iter().enumerate() {
        match state {
            State::Quote(q) => {
                if b == q {
                    state = State::Tag;
                }
            }
            State::AfterEq => {
                if b.is_ascii_whitespace() {
                    continue;
                }
                match b {
                    b'"' | b'\'' => state = State::Quote(b),
                    b'>' => return Some(start + idx),
                    _ => state = State::Tag,
                }
            }
            State::Tag => match b {
                b'=' => state = State::AfterEq,
                b'>' => return Some(start + idx),
                _ => {}
            },
        }
    }
    None
}

fn parse_tag_name(s: &str) -> &str {
    let end = s
        .bytes()
        .position(|b| !(b.is_ascii_alphanumeric() || b == b'-' || b == b'_' || b == b':'))
        .unwrap_or(s.len());
    &s[..end]
}

fn skip_raw_block(html: &str, from: usize, tag_lower: &str) -> usize {
    let (_, next_i) = find_closing_tag(html, from, tag_lower);
    next_i
}

fn find_closing_tag(html: &str, from: usize, tag_lower: &str) -> (usize, usize) {
    let lower = html[from..].to_ascii_lowercase();
    let needle = format!("</{tag_lower}");
    let mut pos = 0usize;
    while let Some(rel) = lower[pos..].find(&needle) {
        let abs = pos + rel;
        let after = abs + needle.len();
        let valid_end = lower
            .as_bytes()
            .get(after)
            .is_none_or(|&b| b.is_ascii_whitespace() || b == b'>' || b == b'/');
        if valid_end && let Some(gt_rel) = lower[after..].find('>') {
            return (from + abs, from + after + gt_rel + 1);
        }
        pos = abs + needle.len();
    }
    (html.len(), html.len())
}

fn parse_attrs(raw: &str) -> Vec<(String, String)> {
    let mut attrs = Vec::new();
    let bytes = raw.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= bytes.len() {
            break;
        }
        let name_start = i;
        while i < bytes.len()
            && !bytes[i].is_ascii_whitespace()
            && bytes[i] != b'='
            && bytes[i] != b'/'
        {
            i += 1;
        }
        let name = &raw[name_start..i];
        if name.is_empty() {
            i += 1;
            continue;
        }
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        let val = if bytes.get(i) == Some(&b'=') {
            i += 1;
            while i < bytes.len() && bytes[i].is_ascii_whitespace() {
                i += 1;
            }
            match bytes.get(i) {
                Some(&q @ (b'"' | b'\'')) => {
                    i += 1;
                    let vstart = i;
                    while i < bytes.len() && bytes[i] != q {
                        i += 1;
                    }
                    let v = raw[vstart..i].to_owned();
                    if i < bytes.len() {
                        i += 1;
                    }
                    v
                }
                Some(_) => {
                    let vstart = i;
                    while i < bytes.len() && !bytes[i].is_ascii_whitespace() {
                        i += 1;
                    }
                    raw[vstart..i].to_owned()
                }
                None => String::new(),
            }
        } else {
            String::new()
        };
        attrs.push((name.to_owned(), val));
    }
    attrs
}

fn sanitize_attrs(
    tag_lower: &str,
    attr_str: &str,
    options: &SandboxOptions,
    stripped_attrs: &mut usize,
    rewritten_links: &mut usize,
) -> String {
    let parsed = parse_attrs(attr_str);
    let has_rewritten_package_link = tag_lower == "a"
        && parsed.iter().any(|(name, val)| {
            if !name.eq_ignore_ascii_case("href") {
                return false;
            }
            let compact = compact_decoded_url(val);
            rewritten_package_href(&compact, val, options).is_some()
        });
    let mut out = String::new();
    for (name, val) in parsed {
        if !is_valid_html_attr_name(&name) {
            *stripped_attrs += 1;
            continue;
        }
        let lower_name = name.to_ascii_lowercase();
        if lower_name.starts_with("on") || matches!(lower_name.as_str(), "srcdoc" | "ping") {
            *stripped_attrs += 1;
            continue;
        }
        if has_rewritten_package_link && lower_name == "target" {
            continue;
        }
        if lower_name == "style" {
            let mut safe_css = sanitize_inline_css(&val, options);
            if safe_css.is_empty() {
                *stripped_attrs += 1;
                continue;
            }
            if tag_lower == "pre" {
                safe_css = normalize_pre_inline_style(&safe_css);
            }
            out.push_str(&format!(r#" style="{}""#, escape_html(&safe_css)));
            continue;
        }
        if matches!(
            lower_name.as_str(),
            "href" | "src" | "action" | "formaction" | "xlink:href" | "background" | "poster"
        ) {
            let compact = compact_decoded_url(&val);
            if compact.starts_with("javascript:")
                || compact.starts_with("vbscript:")
                || compact.starts_with("file:")
                || compact.starts_with("blob:")
            {
                *stripped_attrs += 1;
                continue;
            }

            if matches!(
                lower_name.as_str(),
                "src" | "background" | "poster" | "action" | "formaction"
            ) {
                if is_external_url(&compact)
                    || (compact.starts_with("data:")
                        && (matches!(lower_name.as_str(), "action" | "formaction")
                            || !is_allowed_data_image(&compact, options)))
                {
                    *stripped_attrs += 1;
                    continue;
                }
            } else if compact.starts_with("data:") {
                *stripped_attrs += 1;
                continue;
            }

            if tag_lower == "a"
                && lower_name == "href"
                && let Some(norm) = rewritten_package_href(&compact, &val, options)
            {
                *rewritten_links += 1;
                out.push_str(&format!(
                    r##" href="#sorane-package-link" data-sorane-package-href="{}""##,
                    escape_html(&norm)
                ));
                continue;
            }
        }
        if lower_name == "srcset" {
            let blocked = val.split(',').any(|candidate| {
                let url = candidate.split_whitespace().next().unwrap_or("");
                let compact = compact_decoded_url(url);
                compact.starts_with("javascript:")
                    || compact.starts_with("vbscript:")
                    || compact.starts_with("file:")
                    || is_external_url(&compact)
                    || (compact.starts_with("data:") && !is_allowed_data_image(&compact, options))
            });
            if blocked {
                *stripped_attrs += 1;
                continue;
            }
        }
        out.push(' ');
        out.push_str(&name);
        out.push_str(r#"=""#);
        out.push_str(&escape_html(&val));
        out.push('"');
    }
    out
}

fn rewritten_package_href(
    compact: &str,
    raw_val: &str,
    options: &SandboxOptions,
) -> Option<String> {
    if compact.starts_with("javascript:")
        || compact.starts_with("vbscript:")
        || compact.starts_with("file:")
        || compact.starts_with("data:")
        || compact.starts_with("http://")
        || compact.starts_with("https://")
        || compact.starts_with("mailto:")
        || compact.starts_with('#')
        || options.rewrite_package_links.is_empty()
    {
        return None;
    }
    let norm = normalize_rel_path(&options.base_dir, raw_val).ok()?;
    options
        .rewrite_package_links
        .contains(&norm)
        .then_some(norm)
}

fn is_external_url(compact_lower: &str) -> bool {
    compact_lower.starts_with("http://")
        || compact_lower.starts_with("https://")
        || compact_lower.starts_with("ftp://")
        || compact_lower.starts_with("ws://")
        || compact_lower.starts_with("wss://")
        || compact_lower.starts_with("blob:")
        || compact_lower.starts_with("//")
}

fn compact_decoded_url(raw: &str) -> String {
    let decoded = decode_html_entities(raw);
    decoded
        .to_ascii_lowercase()
        .chars()
        .filter(|c| !c.is_control() && !c.is_whitespace())
        .collect()
}

fn decode_html_entities(input: &str) -> String {
    if !input.contains('&') {
        return input.to_owned();
    }
    let mut out = String::with_capacity(input.len());
    let mut rest = input;
    while let Some(amp) = rest.find('&') {
        out.push_str(&rest[..amp]);
        let after = &rest[amp + 1..];
        let Some(semi) = after.find(';').filter(|&p| p <= 12) else {
            out.push('&');
            rest = after;
            continue;
        };
        let entity = &after[..semi];
        let decoded = if let Some(hex) = entity
            .strip_prefix("#x")
            .or_else(|| entity.strip_prefix("#X"))
        {
            u32::from_str_radix(hex, 16).ok().and_then(char::from_u32)
        } else if let Some(dec) = entity.strip_prefix('#') {
            dec.parse::<u32>().ok().and_then(char::from_u32)
        } else {
            match entity.to_ascii_lowercase().as_str() {
                "colon" => Some(':'),
                "tab" => Some('\t'),
                "newline" => Some('\n'),
                "amp" => Some('&'),
                "lt" => Some('<'),
                "gt" => Some('>'),
                "quot" => Some('"'),
                "apos" => Some('\''),
                _ => None,
            }
        };
        if let Some(ch) = decoded {
            out.push(ch);
            rest = &after[semi + 1..];
        } else {
            out.push('&');
            rest = after;
        }
    }
    out.push_str(rest);
    out
}

fn is_allowed_data_image(compact_lower: &str, options: &SandboxOptions) -> bool {
    if !options.allow_data_uri_images {
        return false;
    }
    compact_lower.starts_with("data:image/png")
        || compact_lower.starts_with("data:image/jpeg")
        || compact_lower.starts_with("data:image/jpg")
        || compact_lower.starts_with("data:image/gif")
        || compact_lower.starts_with("data:image/webp")
}

fn strip_css_comments(css: &str) -> String {
    if !css.contains("/*") {
        return css.to_owned();
    }
    let mut out = String::with_capacity(css.len());
    let bytes = css.as_bytes();
    let mut i = 0usize;
    let mut quote: Option<u8> = None;
    while i < bytes.len() {
        let b = bytes[i];
        if let Some(q) = quote {
            let Some(ch) = css[i..].chars().next() else {
                break;
            };
            out.push(ch);
            i += ch.len_utf8();
            if b == b'\\' && i < bytes.len() {
                let Some(esc) = css[i..].chars().next() else {
                    break;
                };
                out.push(esc);
                i += esc.len_utf8();
            } else if b == q {
                quote = None;
            }
            continue;
        }
        if b == b'"' || b == b'\'' {
            quote = Some(b);
            out.push(b as char);
            i += 1;
            continue;
        }
        if b == b'/' && bytes.get(i + 1) == Some(&b'*') {
            i += 2;
            while i + 1 < bytes.len() && !(bytes[i] == b'*' && bytes[i + 1] == b'/') {
                i += 1;
            }
            if i + 1 < bytes.len() {
                out.push(' ');
                i += 2;
            } else {
                break;
            }
            continue;
        }
        let Some(ch) = css[i..].chars().next() else {
            break;
        };
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

fn strip_css_at_imports(css: &str) -> String {
    let mut out = String::with_capacity(css.len());
    let mut rest = css;
    while !rest.is_empty() {
        let lower = rest.to_ascii_lowercase();
        let Some(idx) = lower.find("@import") else {
            out.push_str(rest);
            break;
        };
        out.push_str(&rest[..idx]);
        let after = &rest[idx..];
        let semi = after.find(';');
        let nl = after.find('\n');
        let skip = match (semi, nl) {
            (Some(s), Some(n)) => (s + 1).min(n + 1),
            (Some(s), None) => s + 1,
            (None, Some(n)) => n + 1,
            (None, None) => after.len(),
        };
        rest = &after[skip..];
    }
    out
}

fn decode_css_escapes(css: &str) -> String {
    if !css.contains('\\') {
        return css.to_owned();
    }
    let mut out = String::with_capacity(css.len());
    let mut chars = css.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch != '\\' {
            out.push(ch);
            continue;
        }
        let mut hex = String::new();
        while hex.len() < 6 && chars.peek().is_some_and(|c| c.is_ascii_hexdigit()) {
            if let Some(h) = chars.next() {
                hex.push(h);
            }
        }
        if !hex.is_empty() {
            // CSS consumes a single optional whitespace after a hex escape.
            if chars
                .peek()
                .is_some_and(|c| matches!(c, ' ' | '\t' | '\n' | '\r' | '\x0C'))
            {
                chars.next();
            }
            if let Ok(code) = u32::from_str_radix(&hex, 16)
                && code != 0
                && let Some(decoded) = char::from_u32(code)
            {
                out.push(decoded);
            }
        } else if let Some(next) = chars.next()
            && !matches!(next, '\n' | '\r' | '\x0C')
        {
            out.push(next);
        }
    }
    out
}

fn sanitize_style_block(css: &str, options: &SandboxOptions) -> String {
    let decoded = decode_css_escapes(&decode_html_entities(css));
    let no_comments = strip_css_comments(&decoded);
    let no_imports = strip_css_at_imports(&no_comments);
    let mut cleaned = String::with_capacity(no_imports.len());
    for line in no_imports.lines() {
        let trimmed = line.trim_start();
        if trimmed == "<!--" || trimmed == "-->" || trimmed.is_empty() {
            continue;
        }
        let body = trimmed.strip_prefix("<!--").unwrap_or(line);
        let safe_line = sanitize_inline_css_clean(body, options);
        // Prevent raw `</style` breakout inside `<style>` elements.
        let safe_line = safe_line.replace("</", "<\\/");
        cleaned.push_str(&safe_line);
        cleaned.push('\n');
    }
    normalize_pre_wrapping_css(&cleaned)
}

fn css_declarations(decl_lower: &str) -> Vec<&str> {
    let mut parts = Vec::new();
    let bytes = decl_lower.as_bytes();
    let mut quote: Option<u8> = None;
    let mut paren_depth = 0usize;
    let mut start = 0usize;
    let mut i = 0usize;
    while i < bytes.len() {
        let b = bytes[i];
        if let Some(q) = quote {
            if b == b'\\' {
                i += 2;
                continue;
            }
            if b == q {
                quote = None;
            }
        } else {
            match b {
                b'"' | b'\'' => quote = Some(b),
                b'(' => paren_depth += 1,
                b')' => paren_depth = paren_depth.saturating_sub(1),
                b';' if paren_depth == 0 => {
                    parts.push(&decl_lower[start..i]);
                    start = i + 1;
                }
                _ => {}
            }
        }
        i += 1;
    }
    parts.push(&decl_lower[start..]);
    parts
}

fn css_decl_requests_wrap(decl_lower: &str) -> bool {
    css_declarations(decl_lower).into_iter().any(|decl| {
        let Some((prop, raw_val)) = decl.split_once(':') else {
            return false;
        };
        let prop = prop.trim();
        let val = raw_val.trim();
        let val = val.strip_suffix("!important").map_or(val, str::trim);
        match prop {
            "word-wrap" => val == "break-word",
            "overflow-wrap" => matches!(val, "break-word" | "anywhere"),
            "line-break" => val == "anywhere",
            _ => false,
        }
    })
}

fn css_decl_has_white_space(decl_lower: &str) -> bool {
    css_declarations(decl_lower).into_iter().any(|decl| {
        let Some((prop, _)) = decl.split_once(':') else {
            return false;
        };
        prop.trim() == "white-space"
    })
}

fn selector_targets_pre(selector: &str) -> bool {
    let bytes = selector.as_bytes();
    let mut i = 0usize;
    let mut bracket_depth = 0usize;
    while i < bytes.len() {
        match bytes[i] {
            b'[' => {
                bracket_depth += 1;
                i += 1;
            }
            b']' => {
                bracket_depth = bracket_depth.saturating_sub(1);
                i += 1;
            }
            _ if bracket_depth > 0 => {
                i += 1;
            }
            b if b.eq_ignore_ascii_case(&b'p')
                && bytes.len() >= i + 3
                && bytes[i + 1].eq_ignore_ascii_case(&b'r')
                && bytes[i + 2].eq_ignore_ascii_case(&b'e') =>
            {
                let prev_ok = i == 0
                    || !matches!(
                        bytes[i - 1],
                        b'.' | b'#' | b':' | b'-' | b'_' | b'a'..=b'z' | b'A'..=b'Z' | b'0'..=b'9'
                    );
                let next = i + 3;
                let next_ok = next == bytes.len()
                    || !matches!(
                        bytes[next],
                        b'-' | b'_' | b'a'..=b'z' | b'A'..=b'Z' | b'0'..=b'9'
                    );
                if prev_ok && next_ok {
                    return true;
                }
                i += 1;
            }
            _ => {
                i += 1;
            }
        }
    }
    false
}

fn append_pre_wrap_fallback(target: &mut String, existing: &str) {
    let trimmed = existing.trim_end();
    if !trimmed.is_empty() && !trimmed.ends_with(';') {
        target.push(';');
    }
    if !existing.is_empty() && !existing.ends_with(char::is_whitespace) {
        target.push(' ');
    }
    target.push_str("white-space: pre-wrap; white-space: break-spaces;");
}

fn normalize_pre_inline_style(css: &str) -> String {
    let lower = css.to_ascii_lowercase();
    if css_decl_requests_wrap(&lower) && !css_decl_has_white_space(&lower) {
        let mut out = css.to_owned();
        append_pre_wrap_fallback(&mut out, css);
        out
    } else {
        css.to_owned()
    }
}

fn normalize_pre_wrapping_css(css: &str) -> String {
    let mut out = String::with_capacity(css.len() + 64);
    let mut blocks: Vec<(String, usize, bool)> = Vec::new();
    let mut seg_start = 0usize;
    let mut quote: Option<u8> = None;
    let mut escaped = false;

    for (idx, ch) in css.char_indices() {
        if let Some(q) = quote {
            out.push(ch);
            if escaped {
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch.is_ascii() && ch as u8 == q {
                quote = None;
            }
            continue;
        }
        match ch {
            '"' | '\'' => {
                quote = Some(ch as u8);
                out.push(ch);
            }
            '{' => {
                if let Some(parent) = blocks.last_mut() {
                    parent.2 = true;
                }
                let selector = css[seg_start..idx].to_owned();
                blocks.push((selector, out.len(), false));
                out.push('{');
                seg_start = idx + 1;
            }
            '}' => {
                if let Some((selector, open_pos, has_nested)) = blocks.pop()
                    && !has_nested
                    && !selector.trim_start().starts_with('@')
                    && selector_targets_pre(&selector)
                {
                    let body_lower = out[open_pos + 1..].to_ascii_lowercase();
                    if css_decl_requests_wrap(&body_lower) && !css_decl_has_white_space(&body_lower)
                    {
                        let existing = out[open_pos + 1..].to_owned();
                        append_pre_wrap_fallback(&mut out, &existing);
                    }
                }
                out.push('}');
                seg_start = idx + 1;
            }
            ';' => {
                out.push(';');
                seg_start = idx + 1;
            }
            _ => out.push(ch),
        }
    }
    out
}

fn contains_css_func_call(lower: &str, name: &str) -> bool {
    let mut rest = lower;
    while let Some(idx) = rest.find(name) {
        let prev_ok = idx == 0
            || rest.as_bytes()[idx - 1].is_ascii_whitespace()
            || matches!(
                rest.as_bytes()[idx - 1],
                b':' | b';' | b'{' | b',' | b'(' | b'"' | b'\''
            );
        let after = &rest[idx + name.len()..];
        if prev_ok && after.trim_start().starts_with('(') {
            return true;
        }
        rest = after;
    }
    false
}

fn sanitize_inline_css(css: &str, options: &SandboxOptions) -> String {
    let decoded = decode_css_escapes(&decode_html_entities(css));
    let no_comments = strip_css_comments(&decoded);
    sanitize_inline_css_clean(&no_comments, options)
}

fn sanitize_inline_css_clean(css: &str, options: &SandboxOptions) -> String {
    let lower = css.to_ascii_lowercase();
    let compact: String = lower
        .chars()
        .filter(|c| !c.is_whitespace() && !c.is_control())
        .collect();
    let has_external_or_unsafe_css_ref = compact.contains("http://")
        || compact.contains("https://")
        || compact.contains("file://")
        || compact.contains("data:")
        || compact.contains("//");
    if contains_css_func_call(&lower, "expression")
        || compact.contains("behavior:")
        || compact.contains("-moz-binding:")
        || compact.contains("javascript:")
        || compact.contains("vbscript:")
        || ((contains_css_func_call(&lower, "image-set")
            || contains_css_func_call(&lower, "-webkit-image-set")
            || contains_css_func_call(&lower, "cross-fade")
            || contains_css_func_call(&lower, "src"))
            && has_external_or_unsafe_css_ref)
    {
        return String::new();
    }

    let mut out = String::with_capacity(css.len());
    let mut rest = css;
    while !rest.is_empty() {
        let rest_lower = rest.to_ascii_lowercase();
        let Some(idx) = rest_lower.find("url") else {
            out.push_str(rest);
            break;
        };
        let prev_ok = idx == 0
            || rest_lower.as_bytes()[idx - 1].is_ascii_whitespace()
            || matches!(
                rest_lower.as_bytes()[idx - 1],
                b':' | b';' | b'{' | b',' | b'(' | b'"' | b'\''
            );
        let after_url = &rest[idx + 3..];
        let ws_len = after_url.len() - after_url.trim_start().len();
        if !prev_ok || !after_url[ws_len..].starts_with('(') {
            out.push_str(&rest[..idx + 3]);
            rest = after_url;
            continue;
        }
        out.push_str(&rest[..idx]);
        let after_paren = &after_url[ws_len + 1..];
        let Some(end_rel) = after_paren.find(')') else {
            break;
        };
        let raw_target = after_paren[..end_rel].trim().trim_matches(['"', '\'']);
        let target_compact = compact_decoded_url(raw_target);
        let allowed = if target_compact.starts_with("data:") {
            is_allowed_data_image(&target_compact, options)
        } else {
            !is_external_url(&target_compact)
                && !target_compact.starts_with("file:")
                && !target_compact.starts_with("javascript:")
                && !target_compact.starts_with("vbscript:")
        };
        if allowed {
            out.push_str(&rest[idx..idx + 3 + ws_len + 1 + end_rel + 1]);
        } else {
            out.push_str("none");
        }
        rest = &after_paren[end_rel + 1..];
    }
    out
}
