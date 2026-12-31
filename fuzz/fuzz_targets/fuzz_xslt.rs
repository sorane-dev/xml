// SPDX-License-Identifier: MIT OR Apache-2.0

#![no_main]

use libfuzzer_sys::fuzz_target;
use sorane_xml::{
    PureRustXslt1Engine, SandboxOptions, XsltEngine, XsltOptions, sanitize_form_html,
};

fuzz_target!(|data: &[u8]| {
    let (xml_bytes, xsl_bytes) = match data.iter().position(|&b| b == 0) {
        Some(idx) => (&data[..idx], &data[idx + 1..]),
        None => {
            let mid = data.len() / 2;
            (&data[..mid], &data[mid..])
        }
    };
    let (Ok(xml), Ok(xsl)) = (
        std::str::from_utf8(xml_bytes),
        std::str::from_utf8(xsl_bytes),
    ) else {
        return;
    };
    let engine = PureRustXslt1Engine::new();
    let opts = XsltOptions {
        max_output_bytes: 256 * 1024,
        max_steps: 50_000,
        ..XsltOptions::default()
    };
    if let Ok(out) = engine.transform(xml, xsl, None, &opts) {
        let _ = sanitize_form_html(&out.content, &SandboxOptions::strict());
    }
});
