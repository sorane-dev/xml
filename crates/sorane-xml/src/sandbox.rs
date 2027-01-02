// SPDX-License-Identifier: MIT OR Apache-2.0

//! Safe HTML sanitizer and Quirks-Mode-preserving sandbox `<iframe>` builder for XSLT output.
//!
//! Uses clean-room HTML5 (§13.2.5) and CSS Syntax Level 3 (§4.3) state-machine tokenizers
//! (`html_tokenizer`, `css_tokenizer`) to eliminate start-tag/attribute parser
//! differentials, CSS escape/comment smuggling, and selector breakout vectors.

mod css_tokenizer;
mod html_tokenizer;

use std::collections::BTreeSet;

use crate::{xml_util::escape_html, xslt::normalize_rel_path};

use self::{
    css_tokenizer::{sanitize_inline_style_tokens, sanitize_stylesheet_tokens},
    html_tokenizer::{DROPPED_EMPTY_TAGS, HtmlToken, HtmlTokenizer, is_dropped_block_tag},
};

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

/// Sanitize HTML produced by an XSLT stylesheet for safe isolated display.
pub fn sanitize_form_html(raw_html: &str, options: &SandboxOptions) -> SanitizedHtml {
    let mut out = String::with_capacity(raw_html.len() + 64);
    let mut stripped_elements = 0usize;
    let mut stripped_attributes = 0usize;
    let mut rewritten_links = 0usize;
    let mut has_doctype = false;
    let mut has_charset_meta = false;
    let mut meta_injected = false;

    let mut tokenizer = HtmlTokenizer::new(raw_html);
    while let Some(tok) = tokenizer.next_token() {
        match tok {
            HtmlToken::Text(text) => {
                out.push_str(text);
            }
            HtmlToken::LiteralLt => {
                out.push_str("&lt;");
            }
            HtmlToken::Comment => {}
            HtmlToken::BogusComment {
                counts_as_stripped_element,
            } => {
                if counts_as_stripped_element {
                    stripped_elements += 1;
                }
            }
            HtmlToken::Doctype(decl) => {
                if !has_doctype {
                    has_doctype = true;
                    if is_safe_html_doctype(decl) {
                        out.push_str(decl);
                    } else {
                        stripped_elements += 1;
                        out.push_str("<!doctype html>");
                    }
                }
            }
            HtmlToken::DroppedBlock => {
                stripped_elements += 1;
            }
            HtmlToken::EndTag { name, lower_name } => {
                if name.is_empty()
                    || is_dropped_block_tag(&lower_name)
                    || DROPPED_EMPTY_TAGS.contains(&lower_name.as_str())
                {
                    stripped_elements += 1;
                } else {
                    out.push_str("</");
                    out.push_str(name);
                    out.push('>');
                }
            }
            HtmlToken::StyleElement { attrs, body } => {
                let sanitized_css = sanitize_style_block(body, options);
                let safe_attrs = sanitize_attrs(
                    "style",
                    attrs,
                    options,
                    &mut stripped_attributes,
                    &mut rewritten_links,
                );
                out.push_str("<style");
                out.push_str(&safe_attrs);
                out.push('>');
                out.push_str(&sanitized_css);
                out.push_str("</style>");
            }
            HtmlToken::RcDataElement {
                name,
                lower_name,
                attrs,
                body,
            } => {
                let safe_attrs = sanitize_attrs(
                    &lower_name,
                    attrs,
                    options,
                    &mut stripped_attributes,
                    &mut rewritten_links,
                );
                let escaped_body = body.replace('<', "&lt;").replace('>', "&gt;");
                out.push('<');
                out.push_str(name);
                out.push_str(&safe_attrs);
                out.push('>');
                out.push_str(&escaped_body);
                out.push_str("</");
                out.push_str(name);
                out.push('>');
            }
            HtmlToken::StartTag {
                name,
                lower_name,
                attrs,
                self_closing,
            } => {
                if DROPPED_EMPTY_TAGS.contains(&lower_name.as_str()) {
                    stripped_elements += 1;
                    continue;
                }

                if lower_name == "meta" {
                    // Reject `<meta>` if ANY `http-equiv` attribute is anything other than `content-type`.
                    let has_blocked_http_equiv = attrs.iter().any(|(k, v)| {
                        k.eq_ignore_ascii_case("http-equiv")
                            && !decode_html_entities(v)
                                .trim()
                                .eq_ignore_ascii_case("content-type")
                    });
                    if has_blocked_http_equiv {
                        stripped_elements += 1;
                        continue;
                    }
                    let declares_charset = attrs.iter().any(|(k, v)| {
                        k.eq_ignore_ascii_case("charset")
                            || (k.eq_ignore_ascii_case("http-equiv")
                                && decode_html_entities(v)
                                    .trim()
                                    .eq_ignore_ascii_case("content-type"))
                    });
                    if declares_charset {
                        if options.inject_utf8_meta {
                            if !meta_injected {
                                out.push_str(r#"<meta charset="UTF-8">"#);
                                meta_injected = true;
                            }
                            has_charset_meta = true;
                            continue;
                        }
                        has_charset_meta = true;
                    }
                }

                if lower_name == "link" {
                    let rel_blocked = attrs.iter().any(|(k, v)| {
                        if !k.eq_ignore_ascii_case("rel") {
                            return false;
                        }
                        let rl = v.to_ascii_lowercase();
                        rl.contains("preload")
                            || rl.contains("preconnect")
                            || rl.contains("dns-prefetch")
                            || rl.contains("import")
                    });
                    let href_blocked = attrs.iter().any(|(k, v)| {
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
                        continue;
                    }
                }

                let safe_attrs = sanitize_attrs(
                    &lower_name,
                    attrs,
                    options,
                    &mut stripped_attributes,
                    &mut rewritten_links,
                );
                out.push('<');
                out.push_str(name);
                out.push_str(&safe_attrs);
                if self_closing {
                    out.push_str(" />");
                } else {
                    out.push('>');
                }
                if lower_name == "head" && options.inject_utf8_meta && !meta_injected {
                    out.push_str(r#"<meta charset="UTF-8">"#);
                    meta_injected = true;
                    has_charset_meta = true;
                }
            }
        }
    }

    if options.inject_utf8_meta && !has_charset_meta {
        insert_after_doctype(&mut out, has_doctype, r#"<meta charset="UTF-8">"#);
    }

    if options.inject_csp_meta {
        let csp_tag = format!(
            r#"<meta http-equiv="Content-Security-Policy" content="{}">"#,
            STRICT_SANDBOX_CSP
        );
        insert_after_doctype(&mut out, has_doctype, &csp_tag);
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

fn insert_after_doctype(out: &mut String, has_doctype: bool, tag: &str) {
    if has_doctype
        && out
            .as_bytes()
            .get(..9)
            .is_some_and(|b| b.eq_ignore_ascii_case(b"<!doctype"))
        && let Some(rel_gt) = out.as_bytes()[9..].iter().position(|&b| b == b'>')
    {
        let mut insert_at = 9 + rel_gt + 1;
        if out.as_bytes().get(insert_at) == Some(&b'\n') {
            insert_at += 1;
        }
        out.insert_str(insert_at, tag);
    } else {
        out.insert_str(0, tag);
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
    let b64 = sorane_trust::base64_encode(sanitized.html.as_bytes());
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

fn sanitize_attrs(
    tag_lower: &str,
    parsed: Vec<(String, String)>,
    options: &SandboxOptions,
    stripped_attrs: &mut usize,
    rewritten_links: &mut usize,
) -> String {
    // Enforce HTML5 §13.2.5.33 first-attribute-wins semantics so duplicate attributes cannot
    // smuggle values past browsers or downstream sanitizers.
    let mut seen_names: BTreeSet<String> = BTreeSet::new();
    let mut deduped: Vec<(String, String)> = Vec::with_capacity(parsed.len());
    for (name, val) in parsed {
        if !is_valid_html_attr_name(&name) {
            *stripped_attrs += 1;
            continue;
        }
        let lower_name = name.to_ascii_lowercase();
        if !seen_names.insert(lower_name) {
            *stripped_attrs += 1;
            continue;
        }
        deduped.push((name, val));
    }

    let has_rewritten_package_link = tag_lower == "a"
        && deduped.iter().any(|(name, val)| {
            if !name.eq_ignore_ascii_case("href") {
                return false;
            }
            let compact = compact_decoded_url(val);
            rewritten_package_href(&compact, val, options).is_some()
        });

    let mut out = String::new();
    for (name, val) in deduped {
        let lower_name = name.to_ascii_lowercase();
        if lower_name.starts_with("on") || matches!(lower_name.as_str(), "srcdoc" | "ping") {
            *stripped_attrs += 1;
            continue;
        }
        if has_rewritten_package_link && lower_name == "target" {
            continue;
        }
        if lower_name == "style" {
            let mut safe_css = sanitize_inline_style_tokens(&val, options);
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

fn sanitize_style_block(css: &str, options: &SandboxOptions) -> String {
    let safe_block = sanitize_stylesheet_tokens(css, options);
    normalize_pre_wrapping_css(&safe_block)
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
