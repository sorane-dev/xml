// SPDX-License-Identifier: MIT OR Apache-2.0

#![no_main]

use libfuzzer_sys::fuzz_target;
use sorane_xml::{SandboxOptions, build_sandboxed_iframe_tag, sanitize_form_html};

/// Strip `<style>...</style>` RAWTEXT blocks so we can assert no forbidden HTML elements survive
/// outside CSS string literals.
fn strip_style_blocks(html: &str) -> String {
    let mut out = String::with_capacity(html.len());
    let lower = html.to_ascii_lowercase();
    let mut pos = 0usize;
    while let Some(rel) = lower[pos..].find("<style") {
        let start = pos + rel;
        out.push_str(&html[pos..start]);
        if let Some(close_rel) = lower[start..].find("</style>") {
            pos = start + close_rel + "</style>".len();
        } else {
            pos = html.len();
            break;
        }
    }
    if pos < html.len() {
        out.push_str(&html[pos..]);
    }
    out
}

fn has_forbidden_tag(html_without_style: &str, tag: &str) -> bool {
    let lower = html_without_style.to_ascii_lowercase();
    let needle = format!("<{tag}");
    let bytes = lower.as_bytes();
    let mut pos = 0usize;
    while let Some(rel) = lower[pos..].find(&needle) {
        let after = pos + rel + needle.len();
        if bytes
            .get(after)
            .is_some_and(|&b| b.is_ascii_whitespace() || b == b'>' || b == b'/')
        {
            return true;
        }
        pos = after;
    }
    false
}

fuzz_target!(|data: &[u8]| {
    if data.len() > 64 * 1024 {
        return;
    }
    let Ok(raw_html) = std::str::from_utf8(data) else {
        return;
    };

    let def = sanitize_form_html(raw_html, &SandboxOptions::default());
    let strict = sanitize_form_html(raw_html, &SandboxOptions::strict());
    let _ = build_sandboxed_iframe_tag(&strict, "fuzz");

    for sanitized in [&def.html, &strict.html] {
        let stripped = strip_style_blocks(sanitized);
        for forbidden in ["script", "iframe", "svg", "math", "object", "embed", "base"] {
            assert!(
                !has_forbidden_tag(&stripped, forbidden),
                "forbidden tag <{forbidden}> survived sanitization"
            );
        }
    }
});
