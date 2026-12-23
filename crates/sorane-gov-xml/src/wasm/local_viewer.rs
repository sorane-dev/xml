// SPDX-License-Identifier: MIT OR Apache-2.0

//! Entry points specific to the standalone offline viewer.

use super::{CertificateValidationOptions, CertificateValidator, trust_buffers};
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
use wasm_bindgen::{JsCast, prelude::*};

/// Verify original document bytes with separate local signer and TSA inputs.
#[wasm_bindgen]
pub fn verify_local_document_json(
    bytes: &[u8],
    kind: &str,
    signer_inputs: JsValue,
    tsa_inputs: JsValue,
    verification_time: u64,
    require_revocation: bool,
) -> Result<String, JsValue> {
    let mut remaining = MAX_TOTAL_TRUST_INPUT_BYTES;
    let signer = options(
        signer_inputs,
        verification_time,
        require_revocation,
        &mut remaining,
    )?
    .as_ref()
    .map(CertificateValidator::new)
    .transpose()
    .map_err(js_error)?;
    let tsa = options(tsa_inputs, verification_time, true, &mut remaining)?
        .as_ref()
        .map(TimestampValidator::new)
        .transpose()
        .map_err(js_error)?;
    let policy = SignatureValidation {
        signer: signer.as_ref(),
        tsa: tsa.as_ref(),
    };
    let report = match kind {
        "xml" => serde_json::to_string(
            &verify_xml_signatures_with_policy(bytes, policy).map_err(js_error)?,
        ),
        "zip" => {
            serde_json::to_string(&verify_egov_zip_with_policy(bytes, policy).map_err(js_error)?)
        }
        "pdf" => serde_json::to_string(&verify_pdf_signatures(bytes, policy).map_err(js_error)?),
        _ => {
            return Err(JsValue::from_str(
                "unsupported local viewer document format",
            ));
        }
    };
    report.map_err(js_error)
}

fn options(
    inputs: JsValue,
    verification_time_unix_seconds: u64,
    require_revocation: bool,
    remaining: &mut usize,
) -> Result<Option<CertificateValidationOptions>, JsValue> {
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
        require_revocation,
    }))
}

fn js_error(error: impl std::fmt::Display) -> JsValue {
    JsValue::from_str(&error.to_string())
}

fn invalid_inputs() -> JsValue {
    JsValue::from_str("expected four DER input groups (anchors, intermediates, CRLs and OCSP)")
}

/// Render document content for the viewer while keeping extracted signature metadata
/// out of the preview's structured summaries.
#[wasm_bindgen]
pub fn preview_local_document_json(bytes: &[u8], kind: &str) -> Result<String, JsValue> {
    let report = match kind {
        "xml" => {
            let document = crate::inspect(bytes).map_err(js_error)?;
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
            .map_err(js_error)?;
            let documents = package.documents.into_iter().map(|document| {
                let structured = !document.rendered_via_xslt;
                let html = if structured {
                    document.summary.printable_html(false)
                } else {
                    document.sanitized_html.html
                };
                serde_json::json!({"path": document.path, "html": html, "structured": structured})
            }).collect::<Vec<_>>();
            serde_json::json!({"documents": documents, "diagnostics": package.diagnostics})
        }
        _ => return Err(JsValue::from_str("unsupported local viewer preview format")),
    };
    serde_json::to_string(&report).map_err(js_error)
}
