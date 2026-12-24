// SPDX-License-Identifier: MIT OR Apache-2.0

//! Shared WebAssembly JSON API implementations for `sorane-xml` and `sorane-gov-xml`.

use wasm_bindgen::JsValue;

#[cfg(feature = "signature-verification")]
use crate::signature::pki::{
    CertificateValidationOptions, CertificateValidator, MAX_CERTIFICATE_BYTES,
    MAX_REVOCATION_EVIDENCE_BYTES, MAX_TOTAL_TRUST_INPUT_BYTES, MAX_TRUST_INPUTS_PER_TYPE,
};

/// Verify the XMLDSig signature values and same-document reference digests.
#[cfg(feature = "signature-verification")]
pub fn verify_xml_signatures_json(bytes: &[u8]) -> Result<String, JsValue> {
    let report =
        crate::verify_xml_signatures(bytes).map_err(|err| JsValue::from_str(&err.to_string()))?;
    serde_json::to_string(&report).map_err(|err| JsValue::from_str(&err.to_string()))
}

/// Verify XMLDSig integrity and certificate paths using offline DER inputs.
#[cfg(feature = "signature-verification")]
pub fn verify_xml_signatures_with_trust_json(
    bytes: &[u8],
    trust_anchors: js_sys::Array,
    intermediates: js_sys::Array,
    crls: js_sys::Array,
    ocsp_responses: js_sys::Array,
    verification_time_unix_seconds: u64,
    require_revocation: bool,
) -> Result<String, JsValue> {
    let mut remaining = MAX_TOTAL_TRUST_INPUT_BYTES;
    let options = CertificateValidationOptions {
        verification_time_unix_seconds,
        trust_anchors: trust_buffers(trust_anchors, MAX_CERTIFICATE_BYTES, &mut remaining)?,
        intermediates: trust_buffers(intermediates, MAX_CERTIFICATE_BYTES, &mut remaining)?,
        crls: trust_buffers(crls, MAX_REVOCATION_EVIDENCE_BYTES, &mut remaining)?,
        ocsp_responses: trust_buffers(
            ocsp_responses,
            MAX_REVOCATION_EVIDENCE_BYTES,
            &mut remaining,
        )?,
        require_revocation,
    };
    let validator =
        CertificateValidator::new(&options).map_err(|err| JsValue::from_str(&err.to_string()))?;
    let report = crate::verify_xml_signatures_with_trust(bytes, &validator)
        .map_err(|err| JsValue::from_str(&err.to_string()))?;
    serde_json::to_string(&report).map_err(|err| JsValue::from_str(&err.to_string()))
}

#[cfg(feature = "signature-verification")]
pub fn trust_buffers(
    values: js_sys::Array,
    limit: usize,
    remaining: &mut usize,
) -> Result<Vec<Vec<u8>>, JsValue> {
    use wasm_bindgen::JsCast;

    if values.length() as usize > MAX_TRUST_INPUTS_PER_TYPE {
        return Err(JsValue::from_str("too many certificate validation inputs"));
    }
    values
        .iter()
        .map(|value| {
            let bytes = value
                .dyn_into::<js_sys::Uint8Array>()
                .map_err(|_| JsValue::from_str("expected a Uint8Array of DER bytes"))?;
            let size = bytes.length() as usize;
            if size == 0 || size > limit || size > *remaining {
                return Err(JsValue::from_str(
                    "certificate validation input size outside supported limits",
                ));
            }
            *remaining -= size;
            Ok(bytes.to_vec())
        })
        .collect()
}

/// Statically audit raw XML, XSL, SVG, or ZIP bytes for XXE, XInclude, XSLT,
/// encoding, ZIP, and XML Signature Wrapping (XSW) security risks.
pub fn audit_xml_security_json(bytes: &[u8]) -> Result<String, JsValue> {
    #[cfg(feature = "zip")]
    let report = if crate::zip::is_zip_bytes(bytes) {
        crate::audit_zip_security(bytes)
    } else {
        crate::audit_xml_security(bytes)
    };
    #[cfg(not(feature = "zip"))]
    let report = crate::audit_xml_security(bytes);
    serde_json::to_string(&report).map_err(|e| JsValue::from_str(&e.to_string()))
}

/// Inspect raw XML or ZIP bytes and return a JSON-serialized [`crate::GovDocument`].
pub fn inspect_xml_json(bytes: &[u8]) -> Result<String, JsValue> {
    let doc = crate::formats::inspect(bytes).map_err(|e| JsValue::from_str(&e.to_string()))?;
    serde_json::to_string(&doc).map_err(|e| JsValue::from_str(&e.to_string()))
}

/// Inspect raw XML or ZIP bytes and return rendered Markdown.
pub fn inspect_xml_markdown(bytes: &[u8]) -> Result<String, JsValue> {
    let doc = crate::formats::inspect(bytes).map_err(|e| JsValue::from_str(&e.to_string()))?;
    Ok(doc.to_markdown())
}

/// Inspect raw XML or ZIP bytes and return rendered HTML summary markup.
pub fn inspect_xml_html(bytes: &[u8]) -> Result<String, JsValue> {
    let doc = crate::formats::inspect(bytes).map_err(|e| JsValue::from_str(&e.to_string()))?;
    Ok(doc.to_html())
}

/// Inspect raw XML or ZIP bytes and return a standalone printable HTML document with `@page` print CSS.
pub fn inspect_xml_printable_html(bytes: &[u8]) -> Result<String, JsValue> {
    let doc = crate::formats::inspect(bytes).map_err(|e| JsValue::from_str(&e.to_string()))?;
    Ok(doc.to_printable_html())
}

/// Inspect raw XML or ZIP bytes and return a summary SVG card.
pub fn inspect_xml_svg(bytes: &[u8]) -> Result<String, JsValue> {
    let doc = crate::formats::inspect(bytes).map_err(|e| JsValue::from_str(&e.to_string()))?;
    Ok(doc.to_summary_svg())
}

fn registry_with_views(views_json: &str) -> Result<crate::FormatRegistry, JsValue> {
    let mut reg = crate::FormatRegistry::builtin();
    reg.register_views_json_str(views_json)
        .map_err(|e| JsValue::from_str(&e.to_string()))?;
    Ok(reg)
}

fn inspect_with_views_inner(bytes: &[u8], views_json: &str) -> Result<crate::GovDocument, JsValue> {
    registry_with_views(views_json)?
        .inspect(bytes)
        .map_err(|e| JsValue::from_str(&e.to_string()))
}

/// Inspect raw XML or ZIP bytes with one or more custom JSON view definitions (object or array)
/// and return a JSON-serialized [`crate::GovDocument`].
pub fn inspect_xml_with_views_json(bytes: &[u8], views_json: &str) -> Result<String, JsValue> {
    let doc = inspect_with_views_inner(bytes, views_json)?;
    serde_json::to_string(&doc).map_err(|e| JsValue::from_str(&e.to_string()))
}

/// Inspect raw XML or ZIP bytes with custom JSON view definitions and return rendered Markdown.
pub fn inspect_xml_with_views_markdown(bytes: &[u8], views_json: &str) -> Result<String, JsValue> {
    Ok(inspect_with_views_inner(bytes, views_json)?.to_markdown())
}

/// Inspect raw XML or ZIP bytes with custom JSON view definitions and return rendered HTML summary markup.
pub fn inspect_xml_with_views_html(bytes: &[u8], views_json: &str) -> Result<String, JsValue> {
    Ok(inspect_with_views_inner(bytes, views_json)?.to_html())
}

/// Inspect raw XML or ZIP bytes with custom JSON view definitions and return a standalone printable HTML document.
pub fn inspect_xml_with_views_printable_html(
    bytes: &[u8],
    views_json: &str,
) -> Result<String, JsValue> {
    Ok(inspect_with_views_inner(bytes, views_json)?.to_printable_html())
}

/// List registered format handlers (optionally including custom JSON view definitions)
/// as a JSON array matching `sorane-xml list-formats --json`.
pub fn list_formats_json(views_json: Option<String>) -> Result<String, JsValue> {
    let mut reg = crate::FormatRegistry::builtin();
    if let Some(json) = views_json.as_deref()
        && !json.trim().is_empty()
    {
        reg.register_views_json_str(json)
            .map_err(|e| JsValue::from_str(&e.to_string()))?;
    }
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
    serde_json::to_string(&entries).map_err(|e| JsValue::from_str(&e.to_string()))
}

/// Validate one or more declarative JSON view definitions (object or array) and return
/// a JSON summary `{ "valid": true, "count": N, "ids": [...] }`.
pub fn validate_view_json(views_json: &str) -> Result<String, JsValue> {
    let mut reg = crate::FormatRegistry::empty();
    let count = reg
        .register_views_json_str(views_json)
        .map_err(|e| JsValue::from_str(&e.to_string()))?;
    let ids: Vec<String> = reg.handlers().map(|h| h.id().to_owned()).collect();
    let payload = serde_json::json!({
        "valid": true,
        "count": count,
        "ids": ids,
    });
    serde_json::to_string(&payload).map_err(|e| JsValue::from_str(&e.to_string()))
}

/// Match raw XML bytes against one or more declarative JSON view definitions (object or array),
/// returning a discriminated JSON object with `status` set to `"none"`, `"unique"`, or `"multiple"`.
pub fn match_views_json(bytes: &[u8], views_json: &str) -> Result<String, JsValue> {
    let mut reg = crate::FormatRegistry::empty();
    reg.register_views_json_str(views_json)
        .map_err(|e| JsValue::from_str(&e.to_string()))?;
    let outcome = reg
        .match_views(bytes)
        .map_err(|e| JsValue::from_str(&e.to_string()))?;
    let payload = match outcome {
        crate::XmlViewMatch::None => serde_json::json!({ "status": "none" }),
        crate::XmlViewMatch::Unique { id, document } => serde_json::json!({
            "status": "unique",
            "id": id,
            "document": document,
        }),
        crate::XmlViewMatch::Multiple { ids } => serde_json::json!({
            "status": "multiple",
            "ids": ids,
        }),
    };
    serde_json::to_string(&payload).map_err(|e| JsValue::from_str(&e.to_string()))
}

#[cfg(feature = "xslt")]
fn rendered_form_to_json(doc: crate::RenderedFormDocument) -> serde_json::Value {
    serde_json::json!({
        "path": doc.path,
        "title": doc.title,
        "doc_kind": doc.doc_kind,
        "stylesheet_used": doc.stylesheet_used,
        "rendered_via_xslt": doc.rendered_via_xslt,
        "html": doc.sanitized_html.html,
        "quirks_mode": doc.sanitized_html.quirks_mode,
        "stripped_elements": doc.sanitized_html.stripped_elements,
        "stripped_attributes": doc.sanitized_html.stripped_attributes,
        "rewritten_links": doc.sanitized_html.rewritten_links,
        "diagnostics": doc.diagnostics,
    })
}

/// Transform a single XML document using an explicit XSL stylesheet and return a JSON summary.
#[cfg(feature = "xslt")]
pub fn render_xml_with_xsl_json(xml_bytes: &[u8], xsl_bytes: &[u8]) -> Result<String, JsValue> {
    let engine = crate::xslt::PureRustXslt1Engine::new();
    let doc = crate::package::render_xml_with_xsl(
        xml_bytes,
        xsl_bytes,
        None,
        &engine,
        &crate::xslt::XsltOptions::default(),
        &crate::sandbox::SandboxOptions::default(),
    )
    .map_err(|e| JsValue::from_str(&e.to_string()))?;

    serde_json::to_string(&rendered_form_to_json(doc))
        .map_err(|e| JsValue::from_str(&e.to_string()))
}

/// Transform a single XML document using an explicit XSL stylesheet and custom JSON view
/// definitions, returning a JSON summary.
#[cfg(feature = "xslt")]
pub fn render_xml_with_xsl_with_views_json(
    xml_bytes: &[u8],
    xsl_bytes: &[u8],
    views_json: &str,
) -> Result<String, JsValue> {
    let reg = registry_with_views(views_json)?;
    let engine = crate::xslt::PureRustXslt1Engine::new();
    let doc = crate::package::render_xml_with_xsl_with_registry(
        xml_bytes,
        xsl_bytes,
        None,
        &engine,
        &crate::xslt::XsltOptions::default(),
        &crate::sandbox::SandboxOptions::default(),
        &reg,
    )
    .map_err(|e| JsValue::from_str(&e.to_string()))?;

    serde_json::to_string(&rendered_form_to_json(doc))
        .map_err(|e| JsValue::from_str(&e.to_string()))
}

#[cfg(all(feature = "xslt", feature = "zip"))]
fn rendered_package_to_json(pkg: crate::RenderedPackage) -> serde_json::Value {
    let items: Vec<serde_json::Value> = pkg
        .documents
        .into_iter()
        .map(rendered_form_to_json)
        .collect();
    serde_json::json!({
        "documents": items,
        "package_entries": pkg.package_entries,
        "diagnostics": pkg.diagnostics,
    })
}

/// Transform and sanitize an official document ZIP package and return a JSON summary object.
#[cfg(all(feature = "xslt", feature = "zip"))]
pub fn render_package_json(bytes: &[u8]) -> Result<String, JsValue> {
    let engine = crate::xslt::PureRustXslt1Engine::new();
    let pkg = crate::package::render_official_package(
        bytes,
        &engine,
        &crate::xslt::XsltOptions::default(),
        &crate::sandbox::SandboxOptions::default(),
    )
    .map_err(|e| JsValue::from_str(&e.to_string()))?;

    serde_json::to_string(&rendered_package_to_json(pkg))
        .map_err(|e| JsValue::from_str(&e.to_string()))
}

/// Transform and sanitize an official document ZIP package using custom JSON view definitions
/// and return a JSON summary object.
#[cfg(all(feature = "xslt", feature = "zip"))]
pub fn render_package_with_views_json(bytes: &[u8], views_json: &str) -> Result<String, JsValue> {
    let reg = registry_with_views(views_json)?;
    let engine = crate::xslt::PureRustXslt1Engine::new();
    let pkg = crate::package::render_official_package_with_registry(
        bytes,
        &engine,
        &crate::xslt::XsltOptions::default(),
        &crate::sandbox::SandboxOptions::default(),
        &reg,
    )
    .map_err(|e| JsValue::from_str(&e.to_string()))?;

    serde_json::to_string(&rendered_package_to_json(pkg))
        .map_err(|e| JsValue::from_str(&e.to_string()))
}

#[cfg(feature = "local-viewer")]
pub fn verify_local_document_json(
    bytes: &[u8],
    kind: &str,
    signer_inputs: JsValue,
    tsa_inputs: JsValue,
    verification_time: u64,
    require_revocation: bool,
) -> Result<String, JsValue> {
    use crate::signature::{
        SignatureValidation,
        egov::verify_egov_zip_with_policy,
        pdf::verify_pdf_signatures,
        pki::{
            MAX_CERTIFICATE_BYTES, MAX_REVOCATION_EVIDENCE_BYTES, MAX_TOTAL_TRUST_INPUT_BYTES,
            TimestampValidator,
        },
        xml::verify_xml_signatures_with_policy,
    };
    use js_sys::Array;
    use wasm_bindgen::JsCast;

    let js_error = |error: Box<dyn std::fmt::Display>| JsValue::from_str(&error.to_string());
    let invalid_inputs = || {
        JsValue::from_str("expected four DER input groups (anchors, intermediates, CRLs and OCSP)")
    };
    let read_options = |inputs: JsValue,
                        verification_time_unix_seconds: u64,
                        req_revocation: bool,
                        remaining: &mut usize|
     -> Result<Option<CertificateValidationOptions>, JsValue> {
        if inputs.is_undefined() {
            return Ok(None);
        }
        let inputs = inputs.dyn_into::<Array>().map_err(|_| invalid_inputs())?;
        if inputs.length() != 4 {
            return Err(invalid_inputs());
        }
        let mut read = |index, limit| {
            let array = inputs
                .get(index)
                .dyn_into::<Array>()
                .map_err(|_| invalid_inputs())?;
            trust_buffers(array, limit, remaining)
        };
        Ok(Some(CertificateValidationOptions {
            verification_time_unix_seconds,
            trust_anchors: read(0, MAX_CERTIFICATE_BYTES)?,
            intermediates: read(1, MAX_CERTIFICATE_BYTES)?,
            crls: read(2, MAX_REVOCATION_EVIDENCE_BYTES)?,
            ocsp_responses: read(3, MAX_REVOCATION_EVIDENCE_BYTES)?,
            require_revocation: req_revocation,
        }))
    };

    let mut remaining = MAX_TOTAL_TRUST_INPUT_BYTES;
    let signer = read_options(
        signer_inputs,
        verification_time,
        require_revocation,
        &mut remaining,
    )?
    .as_ref()
    .map(CertificateValidator::new)
    .transpose()
    .map_err(|e| js_error(Box::new(e)))?;
    let tsa = read_options(tsa_inputs, verification_time, true, &mut remaining)?
        .as_ref()
        .map(TimestampValidator::new)
        .transpose()
        .map_err(|e| js_error(Box::new(e)))?;
    let policy = SignatureValidation {
        signer: signer.as_ref(),
        tsa: tsa.as_ref(),
    };
    let report = match kind {
        "xml" => serde_json::to_string(
            &verify_xml_signatures_with_policy(bytes, policy).map_err(|e| js_error(Box::new(e)))?,
        ),
        "zip" => serde_json::to_string(
            &verify_egov_zip_with_policy(bytes, policy).map_err(|e| js_error(Box::new(e)))?,
        ),
        "pdf" => serde_json::to_string(
            &verify_pdf_signatures(bytes, policy).map_err(|e| js_error(Box::new(e)))?,
        ),
        _ => {
            return Err(JsValue::from_str(
                "unsupported local viewer document format",
            ));
        }
    };
    report.map_err(|e| js_error(Box::new(e)))
}

#[cfg(feature = "local-viewer")]
pub fn preview_local_document_json(bytes: &[u8], kind: &str) -> Result<String, JsValue> {
    let js_error = |e: String| JsValue::from_str(&e);
    let report = match kind {
        "xml" => {
            let document = crate::inspect(bytes).map_err(|e| js_error(e.to_string()))?;
            serde_json::json!({
                "documents": [{"html": document.printable_html(false), "structured": true}],
            })
        }
        "zip" => {
            let package = crate::render_official_package(
                bytes,
                &crate::PureRustXslt1Engine::new(),
                &crate::XsltOptions::default(),
                &crate::SandboxOptions::default(),
            )
            .map_err(|e| js_error(e.to_string()))?;
            let documents = package
                .documents
                .into_iter()
                .map(|document| {
                    let structured = !document.rendered_via_xslt;
                    let html = if structured {
                        document.summary.printable_html(false)
                    } else {
                        document.sanitized_html.html
                    };
                    serde_json::json!({"path": document.path, "html": html, "structured": structured})
                })
                .collect::<Vec<_>>();
            serde_json::json!({"documents": documents, "diagnostics": package.diagnostics})
        }
        _ => return Err(JsValue::from_str("unsupported local viewer preview format")),
    };
    serde_json::to_string(&report).map_err(|e| js_error(e.to_string()))
}
