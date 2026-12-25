// SPDX-License-Identifier: MIT OR Apache-2.0

//! WebAssembly entry points for `sorane-gov-xml` (thin wrappers over `sorane_xml::wasm_api`).

use wasm_bindgen::prelude::*;

/// Verify the XMLDSig signature values and same-document reference digests.
#[cfg(feature = "signature-verification")]
#[wasm_bindgen]
pub fn verify_xml_signatures_json(bytes: &[u8]) -> Result<String, JsValue> {
    sorane_xml::wasm_api::verify_xml_signatures_json(bytes)
}

/// Verify XMLDSig integrity and certificate paths using offline DER inputs.
#[cfg(feature = "signature-verification")]
#[wasm_bindgen]
pub fn verify_xml_signatures_with_trust_json(
    bytes: &[u8],
    trust_anchors: js_sys::Array,
    intermediates: js_sys::Array,
    crls: js_sys::Array,
    ocsp_responses: js_sys::Array,
    verification_time_unix_seconds: u64,
    require_revocation: bool,
) -> Result<String, JsValue> {
    sorane_xml::wasm_api::verify_xml_signatures_with_trust_json(
        bytes,
        trust_anchors,
        intermediates,
        crls,
        ocsp_responses,
        verification_time_unix_seconds,
        require_revocation,
    )
}

/// Statically audit raw XML, XSL, SVG, or ZIP bytes for XXE, XInclude, XSLT,
/// encoding, ZIP, and XML Signature Wrapping (XSW) security risks.
#[wasm_bindgen]
pub fn audit_xml_security_json(bytes: &[u8]) -> Result<String, JsValue> {
    sorane_xml::wasm_api::audit_xml_security_json(bytes)
}

/// Inspect raw XML or ZIP bytes and return a JSON-serialized [`crate::GovDocument`].
#[wasm_bindgen]
pub fn inspect_xml_json(bytes: &[u8]) -> Result<String, JsValue> {
    sorane_xml::wasm_api::inspect_xml_json(bytes)
}

/// Inspect raw XML or ZIP bytes and return rendered Markdown.
#[wasm_bindgen]
pub fn inspect_xml_markdown(bytes: &[u8]) -> Result<String, JsValue> {
    sorane_xml::wasm_api::inspect_xml_markdown(bytes)
}

/// Inspect raw XML or ZIP bytes and return rendered HTML summary markup.
#[wasm_bindgen]
pub fn inspect_xml_html(bytes: &[u8]) -> Result<String, JsValue> {
    sorane_xml::wasm_api::inspect_xml_html(bytes)
}

/// Inspect raw XML or ZIP bytes and return a standalone printable HTML document with `@page` print CSS.
#[wasm_bindgen]
pub fn inspect_xml_printable_html(bytes: &[u8]) -> Result<String, JsValue> {
    sorane_xml::wasm_api::inspect_xml_printable_html(bytes)
}

/// Inspect raw XML or ZIP bytes and return a summary SVG card.
#[wasm_bindgen]
pub fn inspect_xml_svg(bytes: &[u8]) -> Result<String, JsValue> {
    sorane_xml::wasm_api::inspect_xml_svg(bytes)
}

/// Inspect raw XML or ZIP bytes with one or more custom JSON view definitions (object or array)
/// and return a JSON-serialized [`crate::GovDocument`].
#[wasm_bindgen]
pub fn inspect_xml_with_views_json(bytes: &[u8], views_json: &str) -> Result<String, JsValue> {
    sorane_xml::wasm_api::inspect_xml_with_views_json(bytes, views_json)
}

/// Inspect raw XML or ZIP bytes with custom JSON view definitions and return rendered Markdown.
#[wasm_bindgen]
pub fn inspect_xml_with_views_markdown(bytes: &[u8], views_json: &str) -> Result<String, JsValue> {
    sorane_xml::wasm_api::inspect_xml_with_views_markdown(bytes, views_json)
}

/// Inspect raw XML or ZIP bytes with custom JSON view definitions and return rendered HTML summary markup.
#[wasm_bindgen]
pub fn inspect_xml_with_views_html(bytes: &[u8], views_json: &str) -> Result<String, JsValue> {
    sorane_xml::wasm_api::inspect_xml_with_views_html(bytes, views_json)
}

/// Inspect raw XML or ZIP bytes with custom JSON view definitions and return a standalone printable HTML document.
#[wasm_bindgen]
pub fn inspect_xml_with_views_printable_html(
    bytes: &[u8],
    views_json: &str,
) -> Result<String, JsValue> {
    sorane_xml::wasm_api::inspect_xml_with_views_printable_html(bytes, views_json)
}

/// List registered format handlers as a JSON array matching `sorane-gov-xml list-formats --json`.
#[wasm_bindgen]
pub fn list_formats_json(views_json: Option<String>) -> Result<String, JsValue> {
    sorane_xml::wasm_api::list_formats_json(views_json)
}

/// Validate one or more declarative JSON view definitions and return a JSON summary.
#[wasm_bindgen]
pub fn validate_view_json(views_json: &str) -> Result<String, JsValue> {
    sorane_xml::wasm_api::validate_view_json(views_json)
}

/// Match raw XML bytes against one or more declarative JSON view definitions.
#[wasm_bindgen]
pub fn match_views_json(bytes: &[u8], views_json: &str) -> Result<String, JsValue> {
    sorane_xml::wasm_api::match_views_json(bytes, views_json)
}

/// Transform a single XML document using an explicit XSL stylesheet and return a JSON summary.
#[cfg(feature = "xslt")]
#[wasm_bindgen]
pub fn render_xml_with_xsl_json(xml_bytes: &[u8], xsl_bytes: &[u8]) -> Result<String, JsValue> {
    sorane_xml::wasm_api::render_xml_with_xsl_json(xml_bytes, xsl_bytes)
}

/// Transform a single XML document using an explicit XSL stylesheet and custom JSON view definitions.
#[cfg(feature = "xslt")]
#[wasm_bindgen]
pub fn render_xml_with_xsl_with_views_json(
    xml_bytes: &[u8],
    xsl_bytes: &[u8],
    views_json: &str,
) -> Result<String, JsValue> {
    sorane_xml::wasm_api::render_xml_with_xsl_with_views_json(xml_bytes, xsl_bytes, views_json)
}

/// Transform and sanitize an official document ZIP package and return a JSON summary object.
#[cfg(all(feature = "xslt", feature = "zip"))]
#[wasm_bindgen]
pub fn render_package_json(bytes: &[u8]) -> Result<String, JsValue> {
    sorane_xml::wasm_api::render_package_json(bytes)
}

/// Transform and sanitize an official document ZIP package using custom JSON view definitions.
#[cfg(all(feature = "xslt", feature = "zip"))]
#[wasm_bindgen]
pub fn render_package_with_views_json(bytes: &[u8], views_json: &str) -> Result<String, JsValue> {
    sorane_xml::wasm_api::render_package_with_views_json(bytes, views_json)
}

/// Verify original document bytes with separate local signer and TSA inputs.
#[cfg(feature = "local-viewer")]
#[wasm_bindgen]
pub fn verify_local_document_json(
    bytes: &[u8],
    kind: &str,
    signer_inputs: JsValue,
    tsa_inputs: JsValue,
    verification_time: u64,
    require_revocation: bool,
) -> Result<String, JsValue> {
    sorane_xml::wasm_api::verify_local_document_json(
        bytes,
        kind,
        signer_inputs,
        tsa_inputs,
        verification_time,
        require_revocation,
    )
}

/// Disarm and reconstruct raw XML, SVG, or ZIP bytes using CDR and return a JSON manifest.
#[wasm_bindgen]
pub fn disarm_document_json(bytes: &[u8], options_json: Option<String>) -> Result<String, JsValue> {
    sorane_xml::wasm_api::disarm_document_json(bytes, options_json)
}

/// Run the one-shot security audit, structured IR/Markdown extraction, and CDR pipeline.
#[wasm_bindgen]
pub fn process_document_json(
    bytes: &[u8],
    options_json: Option<String>,
) -> Result<String, JsValue> {
    sorane_xml::wasm_api::process_document_json(bytes, options_json)
}

/// Render document content for the standalone offline viewer.
#[cfg(feature = "local-viewer")]
#[wasm_bindgen]
pub fn preview_local_document_json(bytes: &[u8], kind: &str) -> Result<String, JsValue> {
    sorane_xml::wasm_api::preview_local_document_json(bytes, kind)
}

/// Disarm and reconstruct a document for the standalone offline viewer.
#[cfg(feature = "local-viewer")]
#[wasm_bindgen]
pub fn disarm_local_document_json(
    bytes: &[u8],
    kind: &str,
    profile: &str,
) -> Result<String, JsValue> {
    sorane_xml::wasm_api::disarm_local_document_json(bytes, kind, profile)
}
