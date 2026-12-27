// SPDX-License-Identifier: MIT OR Apache-2.0

//! WebAssembly JSON API implementations for `sorane-xml`.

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

/// Return the static security audit for XML, XSL, SVG, ZIP, or PDF content as JSON.
pub fn audit_xml_security_json(bytes: &[u8]) -> Result<String, JsValue> {
    #[cfg(feature = "zip")]
    if crate::zip::is_zip_bytes(bytes) {
        let report = crate::audit_zip_security(bytes);
        return serde_json::to_string(&report).map_err(|e| JsValue::from_str(&e.to_string()));
    }
    #[cfg(feature = "pdf")]
    if crate::is_pdf_bytes(bytes) {
        let report = crate::audit_pdf_security(bytes);
        return serde_json::to_string(&report).map_err(|e| JsValue::from_str(&e.to_string()));
    }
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

/// Disarm and reconstruct raw XML, SVG, or ZIP bytes using Content Disarm & Reconstruction (CDR),
/// returning a JSON object with `kind`, `mime_type`, `extension`, `report`, optional `output_base64`,
/// and optional `sarif_json`.
pub fn disarm_document_json(bytes: &[u8], options_json: Option<String>) -> Result<String, JsValue> {
    crate::pipeline::disarm_document_json_string(bytes, options_json.as_deref())
        .map_err(|e| JsValue::from_str(&e.to_string()))
}

/// Run the unified one-shot security audit, inspection/Markdown extraction, and CDR pipeline
/// over raw XML, SVG, or ZIP bytes, returning a JSON-serialized [`crate::ProcessedDocument`].
pub fn process_document_json(
    bytes: &[u8],
    options_json: Option<String>,
) -> Result<String, JsValue> {
    crate::pipeline::process_document_json_string(bytes, options_json.as_deref())
        .map_err(|e| JsValue::from_str(&e.to_string()))
}

#[cfg(feature = "local-viewer")]
pub fn preview_local_document_json(bytes: &[u8], kind: &str) -> Result<String, JsValue> {
    crate::pipeline::preview_local_document_json_string(bytes, kind)
        .map_err(|e| JsValue::from_str(&e.to_string()))
}

#[cfg(feature = "local-viewer")]
pub fn disarm_local_document_json(
    bytes: &[u8],
    kind: &str,
    profile: &str,
) -> Result<String, JsValue> {
    crate::pipeline::disarm_local_document_json_string(bytes, kind, profile)
        .map_err(|e| JsValue::from_str(&e.to_string()))
}

#[cfg(feature = "local-viewer")]
pub fn extract_local_zip_entry_bytes(bytes: &[u8], entry_path: &str) -> Result<Vec<u8>, JsValue> {
    crate::pipeline::extract_local_zip_entry_bytes(bytes, entry_path)
        .map_err(|e| JsValue::from_str(&e.to_string()))
}

/// Extract full-document character and IVS coverage from raw XML bytes (for unified Bunsen Mincho
/// static chunk loading or dynamic `sorane-font` subsetting).
pub fn extract_font_coverage_xml_json(bytes: &[u8]) -> Result<String, JsValue> {
    let cov = crate::ivs::extract_font_coverage_xml(bytes)
        .map_err(|e| JsValue::from_str(&e.to_string()))?;
    serde_json::to_string(&cov).map_err(|e| JsValue::from_str(&e.to_string()))
}

/// Extract full-document character and IVS coverage from rendered HTML.
pub fn extract_font_coverage_html_json(html: &str) -> Result<String, JsValue> {
    let cov = crate::ivs::extract_font_coverage_html(html);
    serde_json::to_string(&cov).map_err(|e| JsValue::from_str(&e.to_string()))
}

/// Detect and redact or pseudonymize PII in an inspected XML document (`mode`: `"mask"` or `"pseudonymize"`).
pub fn redact_document_json(bytes: &[u8], mode: Option<String>) -> Result<String, JsValue> {
    let doc = crate::formats::inspect(bytes).map_err(|e| JsValue::from_str(&e.to_string()))?;
    let redaction_mode = match mode.as_deref() {
        Some("pseudonymize") => crate::pii::RedactionMode::Pseudonymize,
        _ => crate::pii::RedactionMode::Mask,
    };
    let (redacted_doc, report) = crate::pii::redact_document(&doc, redaction_mode);
    let payload = serde_json::json!({
        "document": redacted_doc,
        "markdown": redacted_doc.to_markdown(),
        "pii_report": report,
    });
    serde_json::to_string(&payload).map_err(|e| JsValue::from_str(&e.to_string()))
}

/// Compute a semantic XML diff report comparing two XML documents.
pub fn diff_xml_json(before_bytes: &[u8], after_bytes: &[u8]) -> Result<String, JsValue> {
    let report = crate::diff::diff_xml(before_bytes, after_bytes)
        .map_err(|e| JsValue::from_str(&e.to_string()))?;
    serde_json::to_string(&report).map_err(|e| JsValue::from_str(&e.to_string()))
}

/// Build a zero-upload LTV upgrade request (SHA-256 digests + RFC 3161 TimeStampReq DER only).
pub fn build_ltv_upgrade_request_json(bytes: &[u8]) -> Result<String, JsValue> {
    let req = crate::ltv_bundle::build_ltv_upgrade_request(bytes)
        .map_err(|e| JsValue::from_str(&e.to_string()))?;
    serde_json::to_string(&req).map_err(|e| JsValue::from_str(&e.to_string()))
}

/// Extract a compact local-metric 3D scene JSON for interactive client-side PLATEAU rendering.
#[cfg(feature = "jp-gov")]
pub fn inspect_plateau_3d_scene_json(bytes: &[u8]) -> Result<String, JsValue> {
    let model = crate::formats::plateau_citygml::parse_plateau_citygml(bytes)
        .map_err(|e| JsValue::from_str(&e.to_string()))?;
    let scene = crate::formats::plateau_export::build_plateau_3d_scene(&model)
        .ok_or_else(|| JsValue::from_str("PLATEAU 3D シーンに描画可能な建築物がありません。"))?;
    serde_json::to_string(&scene).map_err(|e| JsValue::from_str(&e.to_string()))
}

/// Render an isometric 3D SVG for a PLATEAU CityGML document with optional JSON camera/color options.
#[cfg(feature = "jp-gov")]
pub fn render_plateau_isometric_svg(
    bytes: &[u8],
    options_json: Option<String>,
) -> Result<String, JsValue> {
    let opts: crate::formats::plateau_export::Plateau3dOptions = match options_json {
        Some(raw) if !raw.trim().is_empty() => {
            serde_json::from_str(&raw).map_err(|e| JsValue::from_str(&e.to_string()))?
        }
        _ => crate::formats::plateau_export::Plateau3dOptions::default(),
    };
    let model = crate::formats::plateau_citygml::parse_plateau_citygml(bytes)
        .map_err(|e| JsValue::from_str(&e.to_string()))?;
    crate::formats::plateau_export::render_isometric_svg_with_options(&model, &opts)
        .ok_or_else(|| JsValue::from_str("PLATEAU 擬似3D SVG を生成できる建築物がありません。"))
}

/// Export a PLATEAU CityGML document as an RFC 7946 GeoJSON FeatureCollection string.
#[cfg(feature = "jp-gov")]
pub fn export_plateau_geojson(bytes: &[u8]) -> Result<String, JsValue> {
    let model = crate::formats::plateau_citygml::parse_plateau_citygml(bytes)
        .map_err(|e| JsValue::from_str(&e.to_string()))?;
    Ok(crate::formats::plateau_export::export_plateau_geojson(
        &model,
    ))
}

/// Export a PLATEAU CityGML document as a Wavefront OBJ 3D mesh string.
#[cfg(feature = "jp-gov")]
pub fn export_plateau_obj(bytes: &[u8]) -> Result<String, JsValue> {
    let model = crate::formats::plateau_citygml::parse_plateau_citygml(bytes)
        .map_err(|e| JsValue::from_str(&e.to_string()))?;
    crate::formats::plateau_export::export_plateau_obj(&model)
        .ok_or_else(|| JsValue::from_str("OBJ に変換できる 3D 建築物ジオメトリがありません。"))
}

/// Export a PLATEAU CityGML document as a binary glTF 2.0 (GLB) byte buffer.
#[cfg(feature = "jp-gov")]
pub fn export_plateau_glb(bytes: &[u8], color_mode: Option<String>) -> Result<Vec<u8>, JsValue> {
    let mode = color_mode
        .as_deref()
        .map(crate::formats::plateau_export::PlateauColorMode::parse)
        .unwrap_or_default();
    let model = crate::formats::plateau_citygml::parse_plateau_citygml(bytes)
        .map_err(|e| JsValue::from_str(&e.to_string()))?;
    crate::formats::plateau_export::export_plateau_glb(&model, mode)
        .ok_or_else(|| JsValue::from_str("GLB に変換できる 3D 建築物ジオメトリがありません。"))
}

/// Auto-detect PLATEAU CityGML, LandXML, or GSI DEM (XML or ZIP) and return a unified tagged 3D scene JSON.
pub fn inspect_3d_scene_json(bytes: &[u8]) -> Result<String, JsValue> {
    let scene = crate::scene3d::build_3d_scene_from_bytes(bytes)
        .map_err(|e| JsValue::from_str(&e.to_string()))?;
    serde_json::to_string(&scene).map_err(|e| JsValue::from_str(&e.to_string()))
}

/// Auto-detect PLATEAU CityGML, LandXML, or GSI DEM (XML or ZIP) and export as Wavefront OBJ.
pub fn export_3d_obj(bytes: &[u8]) -> Result<String, JsValue> {
    crate::scene3d::export_3d_obj_from_bytes(bytes).map_err(|e| JsValue::from_str(&e.to_string()))
}

/// Auto-detect PLATEAU CityGML, LandXML, or GSI DEM (XML or ZIP) and export as Binary glTF 2.0 (GLB).
pub fn export_3d_glb(bytes: &[u8], color_mode: Option<String>) -> Result<Vec<u8>, JsValue> {
    crate::scene3d::export_3d_glb_from_bytes(bytes, color_mode.as_deref())
        .map_err(|e| JsValue::from_str(&e.to_string()))
}

/// Statically audit raw PDF bytes for JS, active actions, XFA, URIs, embedded files, and Shadow Attacks.
#[cfg(feature = "pdf")]
pub fn audit_pdf_security_json(bytes: &[u8]) -> Result<String, JsValue> {
    let report = crate::audit_pdf_security(bytes);
    serde_json::to_string(&report).map_err(|e| JsValue::from_str(&e.to_string()))
}

/// Inspect raw PDF bytes and return structured metadata, XMP, text, and embedded file list as JSON.
#[cfg(feature = "pdf")]
pub fn inspect_pdf_json(bytes: &[u8]) -> Result<String, JsValue> {
    let info = crate::pdf::inspect_pdf(bytes).map_err(|e| JsValue::from_str(&e.to_string()))?;
    serde_json::to_string(&info).map_err(|e| JsValue::from_str(&e.to_string()))
}

/// Render up to `max_pages` (default 16) PDF pages into pure-Rust Strict-CSP-safe SVG markup as JSON.
#[cfg(feature = "pdf")]
pub fn render_pdf_pages_svg_json(
    bytes: &[u8],
    max_pages: Option<usize>,
) -> Result<String, JsValue> {
    let limit = max_pages.unwrap_or(16).clamp(1, 64);
    let pages = crate::pdf::render_pdf_pages_svg(bytes, limit)
        .map_err(|e| JsValue::from_str(&e.to_string()))?;
    serde_json::to_string(&pages).map_err(|e| JsValue::from_str(&e.to_string()))
}

/// Render a single 1-indexed PDF page into a pure-Rust Strict-CSP-safe SVG string.
#[cfg(feature = "pdf")]
pub fn render_pdf_page_svg(bytes: &[u8], page_number: u32) -> Result<String, JsValue> {
    let page = crate::pdf::render_pdf_page_svg(bytes, page_number)
        .map_err(|e| JsValue::from_str(&e.to_string()))?;
    Ok(page.svg)
}

/// Extract a single embedded file payload from a PDF document for the local viewer.
#[cfg(feature = "local-viewer")]
pub fn extract_local_pdf_embedded_bytes(
    bytes: &[u8],
    entry_name: &str,
) -> Result<Vec<u8>, JsValue> {
    crate::pipeline::extract_local_pdf_embedded_bytes(bytes, entry_name)
        .map_err(|e| JsValue::from_str(&e.to_string()))
}

/// Verify PDF / PAdES signatures (ByteRange, CMS/CAdES, RFC 3161 DocTimeStamp, Shadow Attack check) as JSON.
#[cfg(feature = "pdf-signature-verification")]
pub fn verify_pdf_signatures_json(bytes: &[u8]) -> Result<String, JsValue> {
    let report =
        crate::verify_pdf_signatures(bytes, crate::signature::SignatureValidation::default())
            .map_err(|e| JsValue::from_str(&e.to_string()))?;
    serde_json::to_string(&report).map_err(|e| JsValue::from_str(&e.to_string()))
}

/// Verify PDF / PAdES signatures and certificate paths using offline DER inputs.
#[cfg(feature = "pdf-signature-verification")]
pub fn verify_pdf_signatures_with_trust_json(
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
    let policy = crate::signature::SignatureValidation {
        signer: Some(&validator),
        tsa: None,
    };
    let report = crate::verify_pdf_signatures(bytes, policy)
        .map_err(|err| JsValue::from_str(&err.to_string()))?;
    serde_json::to_string(&report).map_err(|err| JsValue::from_str(&err.to_string()))
}

/// Generate the `#[wasm_bindgen]` wrapper functions delegating to the specified `wasm_api` path.
#[doc(hidden)]
#[macro_export]
macro_rules! define_wasm_bindgen_exports {
    ($api:path) => {
        use wasm_bindgen::prelude::*;

        /// Verify the XMLDSig signature values and same-document reference digests.
        #[cfg(feature = "signature-verification")]
        #[wasm_bindgen]
        pub fn verify_xml_signatures_json(bytes: &[u8]) -> Result<String, JsValue> {
            use $api as api;
            api::verify_xml_signatures_json(bytes)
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
            use $api as api;
            api::verify_xml_signatures_with_trust_json(
                bytes,
                trust_anchors,
                intermediates,
                crls,
                ocsp_responses,
                verification_time_unix_seconds,
                require_revocation,
            )
        }

        /// Return the static security audit for XML, XSL, SVG, or ZIP content as JSON.
        #[wasm_bindgen]
        pub fn audit_xml_security_json(bytes: &[u8]) -> Result<String, JsValue> {
            use $api as api;
            api::audit_xml_security_json(bytes)
        }

        /// Inspect raw XML or ZIP bytes and return a JSON-serialized document summary.
        #[wasm_bindgen]
        pub fn inspect_xml_json(bytes: &[u8]) -> Result<String, JsValue> {
            use $api as api;
            api::inspect_xml_json(bytes)
        }

        /// Inspect raw XML or ZIP bytes and return rendered Markdown.
        #[wasm_bindgen]
        pub fn inspect_xml_markdown(bytes: &[u8]) -> Result<String, JsValue> {
            use $api as api;
            api::inspect_xml_markdown(bytes)
        }

        /// Inspect raw XML or ZIP bytes and return rendered HTML summary markup.
        #[wasm_bindgen]
        pub fn inspect_xml_html(bytes: &[u8]) -> Result<String, JsValue> {
            use $api as api;
            api::inspect_xml_html(bytes)
        }

        /// Inspect raw XML or ZIP bytes and return a standalone printable HTML document.
        #[wasm_bindgen]
        pub fn inspect_xml_printable_html(bytes: &[u8]) -> Result<String, JsValue> {
            use $api as api;
            api::inspect_xml_printable_html(bytes)
        }

        /// Inspect raw XML or ZIP bytes and return a summary SVG card.
        #[wasm_bindgen]
        pub fn inspect_xml_svg(bytes: &[u8]) -> Result<String, JsValue> {
            use $api as api;
            api::inspect_xml_svg(bytes)
        }

        /// Inspect raw XML or ZIP bytes with custom JSON view definitions and return JSON.
        #[wasm_bindgen]
        pub fn inspect_xml_with_views_json(
            bytes: &[u8],
            views_json: &str,
        ) -> Result<String, JsValue> {
            use $api as api;
            api::inspect_xml_with_views_json(bytes, views_json)
        }

        /// Inspect raw XML or ZIP bytes with custom JSON view definitions and return Markdown.
        #[wasm_bindgen]
        pub fn inspect_xml_with_views_markdown(
            bytes: &[u8],
            views_json: &str,
        ) -> Result<String, JsValue> {
            use $api as api;
            api::inspect_xml_with_views_markdown(bytes, views_json)
        }

        /// Inspect raw XML or ZIP bytes with custom JSON view definitions and return HTML summary markup.
        #[wasm_bindgen]
        pub fn inspect_xml_with_views_html(
            bytes: &[u8],
            views_json: &str,
        ) -> Result<String, JsValue> {
            use $api as api;
            api::inspect_xml_with_views_html(bytes, views_json)
        }

        /// Inspect raw XML or ZIP bytes with custom JSON view definitions and return printable HTML.
        #[wasm_bindgen]
        pub fn inspect_xml_with_views_printable_html(
            bytes: &[u8],
            views_json: &str,
        ) -> Result<String, JsValue> {
            use $api as api;
            api::inspect_xml_with_views_printable_html(bytes, views_json)
        }

        /// List registered format handlers as a JSON array.
        #[wasm_bindgen]
        pub fn list_formats_json(views_json: Option<String>) -> Result<String, JsValue> {
            use $api as api;
            api::list_formats_json(views_json)
        }

        /// Validate one or more declarative JSON view definitions and return a JSON summary.
        #[wasm_bindgen]
        pub fn validate_view_json(views_json: &str) -> Result<String, JsValue> {
            use $api as api;
            api::validate_view_json(views_json)
        }

        /// Match raw XML bytes against declarative JSON view definitions.
        #[wasm_bindgen]
        pub fn match_views_json(bytes: &[u8], views_json: &str) -> Result<String, JsValue> {
            use $api as api;
            api::match_views_json(bytes, views_json)
        }

        /// Transform a single XML document using an explicit XSL stylesheet and return a JSON summary.
        #[cfg(feature = "xslt")]
        #[wasm_bindgen]
        pub fn render_xml_with_xsl_json(
            xml_bytes: &[u8],
            xsl_bytes: &[u8],
        ) -> Result<String, JsValue> {
            use $api as api;
            api::render_xml_with_xsl_json(xml_bytes, xsl_bytes)
        }

        /// Transform a single XML document using an explicit XSL stylesheet and custom JSON views.
        #[cfg(feature = "xslt")]
        #[wasm_bindgen]
        pub fn render_xml_with_xsl_with_views_json(
            xml_bytes: &[u8],
            xsl_bytes: &[u8],
            views_json: &str,
        ) -> Result<String, JsValue> {
            use $api as api;
            api::render_xml_with_xsl_with_views_json(xml_bytes, xsl_bytes, views_json)
        }

        /// Transform and sanitize a document ZIP package and return a JSON summary object.
        #[cfg(all(feature = "xslt", feature = "zip"))]
        #[wasm_bindgen]
        pub fn render_package_json(bytes: &[u8]) -> Result<String, JsValue> {
            use $api as api;
            api::render_package_json(bytes)
        }

        /// Transform and sanitize a document ZIP package using custom JSON view definitions.
        #[cfg(all(feature = "xslt", feature = "zip"))]
        #[wasm_bindgen]
        pub fn render_package_with_views_json(
            bytes: &[u8],
            views_json: &str,
        ) -> Result<String, JsValue> {
            use $api as api;
            api::render_package_with_views_json(bytes, views_json)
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
            use $api as api;
            api::verify_local_document_json(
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
        pub fn disarm_document_json(
            bytes: &[u8],
            options_json: Option<String>,
        ) -> Result<String, JsValue> {
            use $api as api;
            api::disarm_document_json(bytes, options_json)
        }

        /// Run the one-shot security audit, structured IR/Markdown extraction, and CDR pipeline.
        #[wasm_bindgen]
        pub fn process_document_json(
            bytes: &[u8],
            options_json: Option<String>,
        ) -> Result<String, JsValue> {
            use $api as api;
            api::process_document_json(bytes, options_json)
        }

        /// Render document content for the standalone offline viewer.
        #[cfg(feature = "local-viewer")]
        #[wasm_bindgen]
        pub fn preview_local_document_json(bytes: &[u8], kind: &str) -> Result<String, JsValue> {
            use $api as api;
            api::preview_local_document_json(bytes, kind)
        }

        /// Disarm and reconstruct a document for the standalone offline viewer.
        #[cfg(feature = "local-viewer")]
        #[wasm_bindgen]
        pub fn disarm_local_document_json(
            bytes: &[u8],
            kind: &str,
            profile: &str,
        ) -> Result<String, JsValue> {
            use $api as api;
            api::disarm_local_document_json(bytes, kind, profile)
        }

        /// Extract a single attachment entry from a ZIP package for the local viewer.
        #[cfg(feature = "local-viewer")]
        #[wasm_bindgen]
        pub fn extract_local_zip_entry_bytes(
            bytes: &[u8],
            entry_path: &str,
        ) -> Result<Vec<u8>, JsValue> {
            use $api as api;
            api::extract_local_zip_entry_bytes(bytes, entry_path)
        }

        /// Extract full-document character and IVS coverage from raw XML bytes.
        #[wasm_bindgen]
        pub fn extract_font_coverage_xml_json(bytes: &[u8]) -> Result<String, JsValue> {
            use $api as api;
            api::extract_font_coverage_xml_json(bytes)
        }

        /// Extract full-document character and IVS coverage from rendered HTML.
        #[wasm_bindgen]
        pub fn extract_font_coverage_html_json(html: &str) -> Result<String, JsValue> {
            use $api as api;
            api::extract_font_coverage_html_json(html)
        }

        /// Detect and redact or pseudonymize PII in an XML document.
        #[wasm_bindgen]
        pub fn redact_document_json(bytes: &[u8], mode: Option<String>) -> Result<String, JsValue> {
            use $api as api;
            api::redact_document_json(bytes, mode)
        }

        /// Compute a semantic diff comparing two XML documents.
        #[wasm_bindgen]
        pub fn diff_xml_json(before_bytes: &[u8], after_bytes: &[u8]) -> Result<String, JsValue> {
            use $api as api;
            api::diff_xml_json(before_bytes, after_bytes)
        }

        /// Build a zero-upload LTV upgrade request (digests + RFC 3161 TimeStampReq DER).
        #[wasm_bindgen]
        pub fn build_ltv_upgrade_request_json(bytes: &[u8]) -> Result<String, JsValue> {
            use $api as api;
            api::build_ltv_upgrade_request_json(bytes)
        }

        /// Extract a compact local-metric 3D scene JSON for interactive PLATEAU rendering.
        #[cfg(feature = "jp-gov")]
        #[wasm_bindgen]
        pub fn inspect_plateau_3d_scene_json(bytes: &[u8]) -> Result<String, JsValue> {
            use $api as api;
            api::inspect_plateau_3d_scene_json(bytes)
        }

        /// Render an isometric 3D SVG for a PLATEAU CityGML document.
        #[cfg(feature = "jp-gov")]
        #[wasm_bindgen]
        pub fn render_plateau_isometric_svg(
            bytes: &[u8],
            options_json: Option<String>,
        ) -> Result<String, JsValue> {
            use $api as api;
            api::render_plateau_isometric_svg(bytes, options_json)
        }

        /// Export a PLATEAU CityGML document as an RFC 7946 GeoJSON FeatureCollection string.
        #[cfg(feature = "jp-gov")]
        #[wasm_bindgen]
        pub fn export_plateau_geojson(bytes: &[u8]) -> Result<String, JsValue> {
            use $api as api;
            api::export_plateau_geojson(bytes)
        }

        /// Export a PLATEAU CityGML document as a Wavefront OBJ 3D mesh string.
        #[cfg(feature = "jp-gov")]
        #[wasm_bindgen]
        pub fn export_plateau_obj(bytes: &[u8]) -> Result<String, JsValue> {
            use $api as api;
            api::export_plateau_obj(bytes)
        }

        /// Export a PLATEAU CityGML document as a binary glTF 2.0 (GLB) byte buffer.
        #[cfg(feature = "jp-gov")]
        #[wasm_bindgen]
        pub fn export_plateau_glb(
            bytes: &[u8],
            color_mode: Option<String>,
        ) -> Result<Vec<u8>, JsValue> {
            use $api as api;
            api::export_plateau_glb(bytes, color_mode)
        }

        /// Auto-detect PLATEAU CityGML, LandXML, or GSI DEM (XML/ZIP) and return a unified 3D scene JSON.
        #[wasm_bindgen]
        pub fn inspect_3d_scene_json(bytes: &[u8]) -> Result<String, JsValue> {
            use $api as api;
            api::inspect_3d_scene_json(bytes)
        }

        /// Auto-detect PLATEAU CityGML, LandXML, or GSI DEM (XML/ZIP) and export as Wavefront OBJ.
        #[wasm_bindgen]
        pub fn export_3d_obj(bytes: &[u8]) -> Result<String, JsValue> {
            use $api as api;
            api::export_3d_obj(bytes)
        }

        /// Auto-detect PLATEAU CityGML, LandXML, or GSI DEM (XML/ZIP) and export as Binary glTF 2.0 (GLB).
        #[wasm_bindgen]
        pub fn export_3d_glb(bytes: &[u8], color_mode: Option<String>) -> Result<Vec<u8>, JsValue> {
            use $api as api;
            api::export_3d_glb(bytes, color_mode)
        }

        /// Statically audit raw PDF bytes for JS, active actions, XFA, URIs, embedded files, and Shadow Attacks.
        #[cfg(feature = "pdf")]
        #[wasm_bindgen]
        pub fn audit_pdf_security_json(bytes: &[u8]) -> Result<String, JsValue> {
            use $api as api;
            api::audit_pdf_security_json(bytes)
        }

        /// Inspect raw PDF bytes and return structured metadata, XMP, text, and embedded file list as JSON.
        #[cfg(feature = "pdf")]
        #[wasm_bindgen]
        pub fn inspect_pdf_json(bytes: &[u8]) -> Result<String, JsValue> {
            use $api as api;
            api::inspect_pdf_json(bytes)
        }

        /// Render up to `max_pages` (default 16) PDF pages into pure-Rust Strict-CSP-safe SVG markup as JSON.
        #[cfg(feature = "pdf")]
        #[wasm_bindgen]
        pub fn render_pdf_pages_svg_json(
            bytes: &[u8],
            max_pages: Option<usize>,
        ) -> Result<String, JsValue> {
            use $api as api;
            api::render_pdf_pages_svg_json(bytes, max_pages)
        }

        /// Render a single 1-indexed PDF page into a pure-Rust Strict-CSP-safe SVG string.
        #[cfg(feature = "pdf")]
        #[wasm_bindgen]
        pub fn render_pdf_page_svg(bytes: &[u8], page_number: u32) -> Result<String, JsValue> {
            use $api as api;
            api::render_pdf_page_svg(bytes, page_number)
        }

        /// Extract a single embedded file payload from a PDF document for the local viewer.
        #[cfg(feature = "local-viewer")]
        #[wasm_bindgen]
        pub fn extract_local_pdf_embedded_bytes(
            bytes: &[u8],
            entry_name: &str,
        ) -> Result<Vec<u8>, JsValue> {
            use $api as api;
            api::extract_local_pdf_embedded_bytes(bytes, entry_name)
        }

        /// Verify PDF / PAdES signatures (ByteRange, CMS/CAdES, RFC 3161 DocTimeStamp, Shadow Attack check) as JSON.
        #[cfg(feature = "pdf-signature-verification")]
        #[wasm_bindgen]
        pub fn verify_pdf_signatures_json(bytes: &[u8]) -> Result<String, JsValue> {
            use $api as api;
            api::verify_pdf_signatures_json(bytes)
        }

        /// Verify PDF / PAdES signatures and certificate paths using offline DER inputs.
        #[cfg(feature = "pdf-signature-verification")]
        #[wasm_bindgen]
        pub fn verify_pdf_signatures_with_trust_json(
            bytes: &[u8],
            trust_anchors: js_sys::Array,
            intermediates: js_sys::Array,
            crls: js_sys::Array,
            ocsp_responses: js_sys::Array,
            verification_time_unix_seconds: u64,
            require_revocation: bool,
        ) -> Result<String, JsValue> {
            use $api as api;
            api::verify_pdf_signatures_with_trust_json(
                bytes,
                trust_anchors,
                intermediates,
                crls,
                ocsp_responses,
                verification_time_unix_seconds,
                require_revocation,
            )
        }
    };
}
