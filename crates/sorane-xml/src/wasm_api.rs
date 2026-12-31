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
#[cfg_attr(feature = "wasm", wasm_bindgen::prelude::wasm_bindgen)]
pub fn verify_xml_signatures_json(bytes: &[u8]) -> Result<String, JsValue> {
    let report =
        crate::verify_xml_signatures(bytes).map_err(|err| JsValue::from_str(&err.to_string()))?;
    serde_json::to_string(&report).map_err(|err| JsValue::from_str(&err.to_string()))
}

#[cfg(feature = "signature-verification")]
fn build_validator_from_js(
    trust_anchors: js_sys::Array,
    intermediates: js_sys::Array,
    crls: js_sys::Array,
    ocsp_responses: js_sys::Array,
    verification_time_unix_seconds: u64,
    require_revocation: bool,
) -> Result<CertificateValidator, JsValue> {
    let mut remaining = MAX_TOTAL_TRUST_INPUT_BYTES;
    let mut options = CertificateValidationOptions::new(
        verification_time_unix_seconds,
        trust_buffers(trust_anchors, MAX_CERTIFICATE_BYTES, &mut remaining)?,
    );
    options.intermediates = trust_buffers(intermediates, MAX_CERTIFICATE_BYTES, &mut remaining)?;
    options.crls = trust_buffers(crls, MAX_REVOCATION_EVIDENCE_BYTES, &mut remaining)?;
    options.ocsp_responses = trust_buffers(
        ocsp_responses,
        MAX_REVOCATION_EVIDENCE_BYTES,
        &mut remaining,
    )?;
    options.require_revocation = require_revocation;
    CertificateValidator::new(&options).map_err(|err| JsValue::from_str(&err.to_string()))
}

/// Verify XMLDSig integrity and certificate paths using offline DER inputs.
#[cfg(feature = "signature-verification")]
#[cfg_attr(feature = "wasm", wasm_bindgen::prelude::wasm_bindgen)]
pub fn verify_xml_signatures_with_trust_json(
    bytes: &[u8],
    trust_anchors: js_sys::Array,
    intermediates: js_sys::Array,
    crls: js_sys::Array,
    ocsp_responses: js_sys::Array,
    verification_time_unix_seconds: u64,
    require_revocation: bool,
) -> Result<String, JsValue> {
    let validator = build_validator_from_js(
        trust_anchors,
        intermediates,
        crls,
        ocsp_responses,
        verification_time_unix_seconds,
        require_revocation,
    )?;
    let report = crate::verify_xml_signatures_with_trust(bytes, &validator)
        .map_err(|err| JsValue::from_str(&err.to_string()))?;
    serde_json::to_string(&report).map_err(|err| JsValue::from_str(&err.to_string()))
}

/// Verify detached XAdES, CAdES (`.p7s`), RFC 3161 (`.tst`), and `ASiCManifest` digests
/// inside an ETSI ASiC-E or ASiC-S ZIP container and return JSON.
#[cfg(all(feature = "signature-verification", feature = "zip"))]
#[cfg_attr(feature = "wasm", wasm_bindgen::prelude::wasm_bindgen)]
pub fn verify_asic_zip_json(bytes: &[u8]) -> Result<String, JsValue> {
    let report =
        crate::verify_asic_zip(bytes, None).map_err(|err| JsValue::from_str(&err.to_string()))?;
    serde_json::to_string(&report).map_err(|err| JsValue::from_str(&err.to_string()))
}

/// Verify an ETSI TS 119 612 Trust Service Status List (TSL) XML against explicit LOTL trust
/// anchors and return a JSON summary including `is_trusted`, `ca_anchor_count`,
/// `tsa_anchor_count`, `next_update_expired`, `rejection_reasons`, and the parsed TSL.
#[cfg(feature = "signature-verification")]
#[cfg_attr(feature = "wasm", wasm_bindgen::prelude::wasm_bindgen)]
#[allow(clippy::too_many_arguments)]
pub fn verify_tsl_and_extract_trust_json(
    bytes: &[u8],
    lotl_anchors: js_sys::Array,
    intermediates: js_sys::Array,
    crls: js_sys::Array,
    ocsp_responses: js_sys::Array,
    verification_time_unix_seconds: u64,
    require_revocation: bool,
    allow_expired_next_update: bool,
) -> Result<String, JsValue> {
    let mut remaining = MAX_TOTAL_TRUST_INPUT_BYTES;
    let mut opts = crate::TslVerificationOptions::new(
        verification_time_unix_seconds,
        trust_buffers(lotl_anchors, MAX_CERTIFICATE_BYTES, &mut remaining)?,
    );
    opts.intermediates = trust_buffers(intermediates, MAX_CERTIFICATE_BYTES, &mut remaining)?;
    opts.crls = trust_buffers(crls, MAX_REVOCATION_EVIDENCE_BYTES, &mut remaining)?;
    opts.ocsp_responses = trust_buffers(
        ocsp_responses,
        MAX_REVOCATION_EVIDENCE_BYTES,
        &mut remaining,
    )?;
    opts.require_revocation = require_revocation;
    opts.allow_expired_next_update = allow_expired_next_update;

    let verified = crate::verify_tsl_and_extract_trust(bytes, &opts)
        .map_err(|err| JsValue::from_str(&err.to_string()))?;
    let payload = serde_json::json!({
        "is_trusted": verified.is_trusted(),
        "next_update_unix_seconds": verified.next_update_unix_seconds,
        "next_update_expired": verified.next_update_expired,
        "ca_anchor_count": verified.ca_anchor_ders.len(),
        "tsa_anchor_count": verified.tsa_anchor_ders.len(),
        "rejection_reasons": verified.rejection_reasons,
        "trust_list": verified.trust_list,
        "tsl_signatures": verified.tsl_signatures,
    });
    serde_json::to_string(&payload).map_err(|err| JsValue::from_str(&err.to_string()))
}

/// Perform 2-stage offline verification of an ETSI TS 119 612 LOTL XML followed by a referenced
/// national/regional TSL XML against explicit LOTL trust anchors, returning JSON.
#[cfg(feature = "signature-verification")]
#[cfg_attr(feature = "wasm", wasm_bindgen::prelude::wasm_bindgen)]
#[allow(clippy::too_many_arguments)]
pub fn verify_lotl_and_child_tsl_json(
    lotl_xml: &[u8],
    child_tsl_xml: &[u8],
    lotl_anchors: js_sys::Array,
    verification_time_unix_seconds: u64,
    allow_expired_next_update: bool,
    territory_filter: Option<String>,
) -> Result<String, JsValue> {
    let mut remaining = MAX_TOTAL_TRUST_INPUT_BYTES;
    let mut opts = crate::TslVerificationOptions::new(
        verification_time_unix_seconds,
        trust_buffers(lotl_anchors, MAX_CERTIFICATE_BYTES, &mut remaining)?,
    );
    opts.allow_expired_next_update = allow_expired_next_update;

    let verified = crate::verify_lotl_and_child_tsl(
        lotl_xml,
        child_tsl_xml,
        &opts,
        territory_filter.as_deref(),
    )
    .map_err(|err| JsValue::from_str(&err.to_string()))?;
    let ca_anchor_count: usize = verified
        .child_tsls
        .iter()
        .map(|t| t.ca_anchor_ders.len())
        .sum();
    let tsa_anchor_count: usize = verified
        .child_tsls
        .iter()
        .map(|t| t.tsa_anchor_ders.len())
        .sum();
    let payload = serde_json::json!({
        "is_trusted": verified.is_trusted(),
        "ca_anchor_count": ca_anchor_count,
        "tsa_anchor_count": tsa_anchor_count,
        "rejection_reasons": verified.rejection_reasons,
        "lotl": verified.lotl,
        "child_tsls": verified.child_tsls,
    });
    serde_json::to_string(&payload).map_err(|err| JsValue::from_str(&err.to_string()))
}

/// Parse an ETSI TS 119 602 JSON List of Trusted Entities (LoTE) payload into a JSON-serialized
/// [`crate::TrustListSnapshot`] (structural extraction only; verify JAdES signature first via
/// `verify_lote_jades_json` before trusting anchors).
#[cfg_attr(feature = "wasm", wasm_bindgen::prelude::wasm_bindgen)]
pub fn parse_lote_json_str(lote_json: &str) -> Result<String, JsValue> {
    let snapshot = crate::lote::parse_lote_json(lote_json.as_bytes())
        .map_err(|err| JsValue::from_str(&err.to_string()))?;
    serde_json::to_string(&snapshot).map_err(|err| JsValue::from_str(&err.to_string()))
}

/// Verify a Compact JAdES (`ETSI TS 119 182-1`) token against explicit DER trust anchors and
/// return a JSON report (including `lote_snapshot` when the payload is an ETSI TS 119 602 LoTE).
#[cfg(feature = "signature-verification")]
#[cfg_attr(feature = "wasm", wasm_bindgen::prelude::wasm_bindgen)]
#[allow(clippy::too_many_arguments)]
pub fn verify_jades_json(
    compact_jades: &str,
    trust_anchors: js_sys::Array,
    intermediates: js_sys::Array,
    crls: js_sys::Array,
    ocsp_responses: js_sys::Array,
    verification_time_unix_seconds: u64,
    require_revocation: bool,
) -> Result<String, JsValue> {
    let mut remaining = MAX_TOTAL_TRUST_INPUT_BYTES;
    let anchors = trust_buffers(trust_anchors, MAX_CERTIFICATE_BYTES, &mut remaining)?;
    let inters = trust_buffers(intermediates, MAX_CERTIFICATE_BYTES, &mut remaining)?;
    let crl_bufs = trust_buffers(crls, MAX_REVOCATION_EVIDENCE_BYTES, &mut remaining)?;
    let ocsp_bufs = trust_buffers(
        ocsp_responses,
        MAX_REVOCATION_EVIDENCE_BYTES,
        &mut remaining,
    )?;

    let parsed = crate::signature::jades::parse_compact_jades(compact_jades)
        .map_err(|err| JsValue::from_str(&err.to_string()))?;

    let payload = if !parsed.x5c_ders.is_empty() && !anchors.is_empty() {
        let mut opts = CertificateValidationOptions::new(verification_time_unix_seconds, anchors);
        opts.intermediates = inters;
        opts.crls = crl_bufs;
        opts.ocsp_responses = ocsp_bufs;
        opts.require_revocation = require_revocation;
        opts.allow_end_entity_trust_anchors = true;
        opts.eku_policy = crate::SigningEkuPolicy::EidasQualified;
        let validator =
            CertificateValidator::new(&opts).map_err(|err| JsValue::from_str(&err.to_string()))?;
        let res = crate::signature::jades::verify_compact_jades_with_validator(
            compact_jades,
            &validator,
            None,
            None,
        )
        .map_err(|err| JsValue::from_str(&err.to_string()))?;
        let lote_snapshot = crate::lote::parse_lote_json(&res.verified.payload).ok();
        serde_json::json!({
            "valid": true,
            "alg": res.verified.header.alg,
            "header": res.verified.header,
            "signer_cert_sha256": res.verified.signer_cert_sha256,
            "payload_bytes": res.verified.payload.len(),
            "certificate_path": res.certificate_path,
            "lote_snapshot": lote_snapshot,
        })
    } else {
        let verified = crate::signature::jades::verify_compact_jades(compact_jades, &anchors)
            .map_err(|err| JsValue::from_str(&err.to_string()))?;
        let lote_snapshot = crate::lote::parse_lote_json(&verified.payload).ok();
        serde_json::json!({
            "valid": true,
            "alg": verified.header.alg,
            "header": verified.header,
            "signer_cert_sha256": verified.signer_cert_sha256,
            "payload_bytes": verified.payload.len(),
            "lote_snapshot": lote_snapshot,
        })
    };
    serde_json::to_string(&payload).map_err(|err| JsValue::from_str(&err.to_string()))
}

/// Verify a Compact JAdES-signed ETSI TS 119 602 JSON LoTE against explicit DER trust anchors,
/// enforce `NextUpdate` freshness, and return a JSON summary including `snapshot`, `freshness`,
/// `warnings`, and active CA/TSA anchor counts.
#[cfg(feature = "signature-verification")]
#[cfg_attr(feature = "wasm", wasm_bindgen::prelude::wasm_bindgen)]
#[allow(clippy::too_many_arguments)]
pub fn verify_lote_jades_json(
    compact_jades: &str,
    trust_anchors: js_sys::Array,
    intermediates: js_sys::Array,
    crls: js_sys::Array,
    ocsp_responses: js_sys::Array,
    verification_time_unix_seconds: u64,
    require_revocation: bool,
) -> Result<String, JsValue> {
    let mut remaining = MAX_TOTAL_TRUST_INPUT_BYTES;
    let anchors = trust_buffers(trust_anchors, MAX_CERTIFICATE_BYTES, &mut remaining)?;
    let inters = trust_buffers(intermediates, MAX_CERTIFICATE_BYTES, &mut remaining)?;
    let crl_bufs = trust_buffers(crls, MAX_REVOCATION_EVIDENCE_BYTES, &mut remaining)?;
    let ocsp_bufs = trust_buffers(
        ocsp_responses,
        MAX_REVOCATION_EVIDENCE_BYTES,
        &mut remaining,
    )?;

    let parsed = crate::signature::jades::parse_compact_jades(compact_jades)
        .map_err(|err| JsValue::from_str(&err.to_string()))?;

    let (verified_list, certificate_path) = if !parsed.x5c_ders.is_empty() {
        let mut opts = CertificateValidationOptions::new(verification_time_unix_seconds, anchors);
        opts.intermediates = inters;
        opts.crls = crl_bufs;
        opts.ocsp_responses = ocsp_bufs;
        opts.require_revocation = require_revocation;
        opts.allow_end_entity_trust_anchors = true;
        opts.eku_policy = crate::SigningEkuPolicy::EidasQualified;
        let validator =
            CertificateValidator::new(&opts).map_err(|err| JsValue::from_str(&err.to_string()))?;
        let (list, path) = crate::signature::lote::verify_and_parse_jades_lote_with_validator(
            compact_jades,
            &validator,
            None,
        )
        .map_err(|err| JsValue::from_str(&err.to_string()))?;
        (list, Some(path))
    } else {
        let list = crate::signature::lote::verify_and_parse_jades_lote(
            compact_jades,
            &anchors,
            verification_time_unix_seconds,
            None,
        )
        .map_err(|err| JsValue::from_str(&err.to_string()))?;
        (list, None)
    };

    let ca_anchor_count = verified_list
        .snapshot()
        .active_ca_ders_at(verification_time_unix_seconds)
        .len();
    let tsa_anchor_count = verified_list
        .snapshot()
        .active_tsa_ders_at(verification_time_unix_seconds)
        .len();
    let payload = serde_json::json!({
        "is_trusted": true,
        "freshness": verified_list.freshness(),
        "warnings": verified_list.warnings(),
        "meta": verified_list.verification_meta(),
        "ca_anchor_count": ca_anchor_count,
        "tsa_anchor_count": tsa_anchor_count,
        "certificate_path": certificate_path,
        "snapshot": verified_list.snapshot(),
    });
    serde_json::to_string(&payload).map_err(|err| JsValue::from_str(&err.to_string()))
}

/// Render an ETSI TS 119 102-2 XML `<vr:ValidationReport>` string from a JSON-serialized
/// `EidasValidationReport` (or JSON array of `{ report, signature_id?, document_name?, ... }`).
#[cfg_attr(feature = "wasm", wasm_bindgen::prelude::wasm_bindgen)]
pub fn render_etsi_validation_report_xml_json(eidas_reports_json: &str) -> Result<String, JsValue> {
    crate::render_etsi_validation_report_xml_from_json(eidas_reports_json)
        .map_err(|err| JsValue::from_str(&err.to_string()))
}

/// Verify standalone XMLDSig/XAdES signatures with offline DER trust inputs and render the
/// result directly as an ETSI TS 119 102-2 XML `<vr:ValidationReport>`.
#[cfg(feature = "signature-verification")]
#[cfg_attr(feature = "wasm", wasm_bindgen::prelude::wasm_bindgen)]
#[allow(clippy::too_many_arguments)]
pub fn verify_xml_to_etsi_report_xml(
    bytes: &[u8],
    trust_anchors: js_sys::Array,
    intermediates: js_sys::Array,
    crls: js_sys::Array,
    ocsp_responses: js_sys::Array,
    verification_time_unix_seconds: u64,
    require_revocation: bool,
) -> Result<String, JsValue> {
    let validator = build_validator_from_js(
        trust_anchors,
        intermediates,
        crls,
        ocsp_responses,
        verification_time_unix_seconds,
        require_revocation,
    )?;
    let pool = crate::TrustListPool::new();
    let policy = crate::signature::SignatureValidation {
        signer: Some(&validator),
        tsa: None,
    };
    let assessments = crate::verify_xml_signatures_with_trust_pool(bytes, policy, &pool, None)
        .map_err(|err| JsValue::from_str(&err.to_string()))?;
    let doc_hash = crate::sha256_hex(bytes);
    let entries: Vec<crate::EtsiSignatureReportEntry<'_>> = assessments
        .iter()
        .map(|a| {
            let mut entry = crate::EtsiSignatureReportEntry::new(&a.eidas)
                .with_document_sha256_hex(&doc_hash)
                .with_signature_format("XAdES")
                .with_validation_time_unix(verification_time_unix_seconds);
            if let Some(id) = a.verification.id.as_deref() {
                entry = entry.with_signature_id(id);
            }
            if let Some(cert_hex) = a.verification.matching_certificate_sha256.as_deref() {
                entry = entry.with_signer_cert_sha256_hex(cert_hex);
            }
            entry
        })
        .collect();
    Ok(crate::render_etsi_validation_report_xml(&entries))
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
#[cfg_attr(feature = "wasm", wasm_bindgen::prelude::wasm_bindgen)]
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
#[cfg_attr(feature = "wasm", wasm_bindgen::prelude::wasm_bindgen)]
pub fn inspect_xml_json(bytes: &[u8]) -> Result<String, JsValue> {
    let doc = crate::formats::inspect(bytes).map_err(|e| JsValue::from_str(&e.to_string()))?;
    serde_json::to_string(&doc).map_err(|e| JsValue::from_str(&e.to_string()))
}

/// Inspect raw XML or ZIP bytes and return rendered Markdown.
#[cfg_attr(feature = "wasm", wasm_bindgen::prelude::wasm_bindgen)]
pub fn inspect_xml_markdown(bytes: &[u8]) -> Result<String, JsValue> {
    let doc = crate::formats::inspect(bytes).map_err(|e| JsValue::from_str(&e.to_string()))?;
    Ok(doc.to_markdown())
}

/// Inspect raw XML or ZIP bytes and return rendered HTML summary markup.
#[cfg_attr(feature = "wasm", wasm_bindgen::prelude::wasm_bindgen)]
pub fn inspect_xml_html(bytes: &[u8]) -> Result<String, JsValue> {
    let doc = crate::formats::inspect(bytes).map_err(|e| JsValue::from_str(&e.to_string()))?;
    Ok(doc.to_html())
}

/// Inspect raw XML or ZIP bytes and return a standalone printable HTML document with `@page` print CSS.
#[cfg_attr(feature = "wasm", wasm_bindgen::prelude::wasm_bindgen)]
pub fn inspect_xml_printable_html(bytes: &[u8]) -> Result<String, JsValue> {
    let doc = crate::formats::inspect(bytes).map_err(|e| JsValue::from_str(&e.to_string()))?;
    Ok(doc.to_printable_html())
}

/// Inspect raw XML or ZIP bytes and return a summary SVG card.
#[cfg_attr(feature = "wasm", wasm_bindgen::prelude::wasm_bindgen)]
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
#[cfg_attr(feature = "wasm", wasm_bindgen::prelude::wasm_bindgen)]
pub fn inspect_xml_with_views_json(bytes: &[u8], views_json: &str) -> Result<String, JsValue> {
    let doc = inspect_with_views_inner(bytes, views_json)?;
    serde_json::to_string(&doc).map_err(|e| JsValue::from_str(&e.to_string()))
}

/// Inspect raw XML or ZIP bytes with custom JSON view definitions and return rendered Markdown.
#[cfg_attr(feature = "wasm", wasm_bindgen::prelude::wasm_bindgen)]
pub fn inspect_xml_with_views_markdown(bytes: &[u8], views_json: &str) -> Result<String, JsValue> {
    Ok(inspect_with_views_inner(bytes, views_json)?.to_markdown())
}

/// Inspect raw XML or ZIP bytes with custom JSON view definitions and return rendered HTML summary markup.
#[cfg_attr(feature = "wasm", wasm_bindgen::prelude::wasm_bindgen)]
pub fn inspect_xml_with_views_html(bytes: &[u8], views_json: &str) -> Result<String, JsValue> {
    Ok(inspect_with_views_inner(bytes, views_json)?.to_html())
}

/// Inspect raw XML or ZIP bytes with custom JSON view definitions and return a standalone printable HTML document.
#[cfg_attr(feature = "wasm", wasm_bindgen::prelude::wasm_bindgen)]
pub fn inspect_xml_with_views_printable_html(
    bytes: &[u8],
    views_json: &str,
) -> Result<String, JsValue> {
    Ok(inspect_with_views_inner(bytes, views_json)?.to_printable_html())
}

/// List registered format handlers (optionally including custom JSON view definitions)
/// as a JSON array matching `sorane-xml list-formats --json`.
#[cfg_attr(feature = "wasm", wasm_bindgen::prelude::wasm_bindgen)]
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
#[cfg_attr(feature = "wasm", wasm_bindgen::prelude::wasm_bindgen)]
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
#[cfg_attr(feature = "wasm", wasm_bindgen::prelude::wasm_bindgen)]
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
#[cfg_attr(feature = "wasm", wasm_bindgen::prelude::wasm_bindgen)]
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
#[cfg_attr(feature = "wasm", wasm_bindgen::prelude::wasm_bindgen)]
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
#[cfg_attr(feature = "wasm", wasm_bindgen::prelude::wasm_bindgen)]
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
#[cfg_attr(feature = "wasm", wasm_bindgen::prelude::wasm_bindgen)]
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
#[cfg_attr(feature = "wasm", wasm_bindgen::prelude::wasm_bindgen)]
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
        asic::{is_asic_zip, verify_asic_zip_with_policy},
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
        let mut options = CertificateValidationOptions::new(
            verification_time_unix_seconds,
            read(0, MAX_CERTIFICATE_BYTES)?,
        );
        options.intermediates = read(1, MAX_CERTIFICATE_BYTES)?;
        options.crls = read(2, MAX_REVOCATION_EVIDENCE_BYTES)?;
        options.ocsp_responses = read(3, MAX_REVOCATION_EVIDENCE_BYTES)?;
        options.require_revocation = req_revocation;
        Ok(Some(options))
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
        "asic" => serde_json::to_string(
            &verify_asic_zip_with_policy(bytes, policy).map_err(|e| js_error(Box::new(e)))?,
        ),
        "zip" if is_asic_zip(bytes) => serde_json::to_string(
            &verify_asic_zip_with_policy(bytes, policy).map_err(|e| js_error(Box::new(e)))?,
        ),
        "zip" => serde_json::to_string(
            &verify_egov_zip_with_policy(bytes, policy).map_err(|e| js_error(Box::new(e)))?,
        ),
        "pdf" => serde_json::to_string(
            &verify_pdf_signatures(bytes, policy).map_err(|e| js_error(Box::new(e)))?,
        ),
        "jades" => {
            let compact = std::str::from_utf8(bytes)
                .map_err(|_| JsValue::from_str("Compact JAdES input is not valid UTF-8"))?;
            let parsed = crate::signature::jades::parse_compact_jades(compact)
                .map_err(|e| js_error(Box::new(e)))?;
            let payload = if let Some(validator) = policy.signer
                && !parsed.x5c_ders.is_empty()
            {
                let res = crate::signature::jades::verify_compact_jades_with_validator(
                    compact, validator, None, None,
                )
                .map_err(|e| js_error(Box::new(e)))?;
                let lote_snapshot = crate::lote::parse_lote_json(&res.verified.payload).ok();
                serde_json::json!({
                    "valid": true,
                    "alg": res.verified.header.alg,
                    "header": res.verified.header,
                    "signer_cert_sha256": res.verified.signer_cert_sha256,
                    "payload_bytes": res.verified.payload.len(),
                    "certificate_path": res.certificate_path,
                    "lote_snapshot": lote_snapshot,
                })
            } else if let Some(leaf) = parsed.x5c_ders.first() {
                let verified = crate::signature::jades::verify_compact_jades(
                    compact,
                    std::slice::from_ref(leaf),
                )
                .map_err(|e| js_error(Box::new(e)))?;
                let lote_snapshot = crate::lote::parse_lote_json(&verified.payload).ok();
                serde_json::json!({
                    "valid": true,
                    "trust_evaluated": false,
                    "alg": verified.header.alg,
                    "header": verified.header,
                    "signer_cert_sha256": verified.signer_cert_sha256,
                    "payload_bytes": verified.payload.len(),
                    "lote_snapshot": lote_snapshot,
                })
            } else {
                return Err(JsValue::from_str(
                    "Compact JAdES has no x5c certificate; supply trust anchors via verify_jades_json",
                ));
            };
            serde_json::to_string(&payload)
        }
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
#[cfg_attr(feature = "wasm", wasm_bindgen::prelude::wasm_bindgen)]
pub fn disarm_document_json(bytes: &[u8], options_json: Option<String>) -> Result<String, JsValue> {
    crate::pipeline::disarm_document_json_string(bytes, options_json.as_deref())
        .map_err(|e| JsValue::from_str(&e.to_string()))
}

/// Run the unified one-shot security audit, inspection/Markdown extraction, and CDR pipeline
/// over raw XML, SVG, or ZIP bytes, returning a JSON-serialized [`crate::ProcessedDocument`].
#[cfg_attr(feature = "wasm", wasm_bindgen::prelude::wasm_bindgen)]
pub fn process_document_json(
    bytes: &[u8],
    options_json: Option<String>,
) -> Result<String, JsValue> {
    crate::pipeline::process_document_json_string(bytes, options_json.as_deref())
        .map_err(|e| JsValue::from_str(&e.to_string()))
}

#[cfg(feature = "local-viewer")]
#[cfg_attr(feature = "wasm", wasm_bindgen::prelude::wasm_bindgen)]
pub fn preview_local_document_json(bytes: &[u8], kind: &str) -> Result<String, JsValue> {
    crate::pipeline::preview_local_document_json_string(bytes, kind)
        .map_err(|e| JsValue::from_str(&e.to_string()))
}

#[cfg(feature = "local-viewer")]
#[cfg_attr(feature = "wasm", wasm_bindgen::prelude::wasm_bindgen)]
pub fn disarm_local_document_json(
    bytes: &[u8],
    kind: &str,
    profile: &str,
) -> Result<String, JsValue> {
    crate::pipeline::disarm_local_document_json_string(bytes, kind, profile)
        .map_err(|e| JsValue::from_str(&e.to_string()))
}

#[cfg(feature = "local-viewer")]
#[cfg_attr(feature = "wasm", wasm_bindgen::prelude::wasm_bindgen)]
pub fn extract_local_zip_entry_bytes(bytes: &[u8], entry_path: &str) -> Result<Vec<u8>, JsValue> {
    crate::pipeline::extract_local_zip_entry_bytes(bytes, entry_path)
        .map_err(|e| JsValue::from_str(&e.to_string()))
}

/// Extract full-document character and IVS coverage from raw XML bytes (for unified Bunsen Mincho
/// static chunk loading or dynamic `sorane-font` subsetting).
#[cfg_attr(feature = "wasm", wasm_bindgen::prelude::wasm_bindgen)]
pub fn extract_font_coverage_xml_json(bytes: &[u8]) -> Result<String, JsValue> {
    let cov = crate::ivs::extract_font_coverage_xml(bytes)
        .map_err(|e| JsValue::from_str(&e.to_string()))?;
    serde_json::to_string(&cov).map_err(|e| JsValue::from_str(&e.to_string()))
}

/// Extract full-document character and IVS coverage from rendered HTML.
#[cfg_attr(feature = "wasm", wasm_bindgen::prelude::wasm_bindgen)]
pub fn extract_font_coverage_html_json(html: &str) -> Result<String, JsValue> {
    let cov = crate::ivs::extract_font_coverage_html(html);
    serde_json::to_string(&cov).map_err(|e| JsValue::from_str(&e.to_string()))
}

/// Detect and redact or pseudonymize PII in an inspected XML document (`mode`: `"mask"` or `"pseudonymize"`).
#[cfg_attr(feature = "wasm", wasm_bindgen::prelude::wasm_bindgen)]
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
#[cfg_attr(feature = "wasm", wasm_bindgen::prelude::wasm_bindgen)]
pub fn diff_xml_json(before_bytes: &[u8], after_bytes: &[u8]) -> Result<String, JsValue> {
    let report = crate::diff::diff_xml(before_bytes, after_bytes)
        .map_err(|e| JsValue::from_str(&e.to_string()))?;
    serde_json::to_string(&report).map_err(|e| JsValue::from_str(&e.to_string()))
}

/// Build a zero-upload LTV upgrade request (SHA-256 digests + RFC 3161 TimeStampReq DER only).
#[cfg_attr(feature = "wasm", wasm_bindgen::prelude::wasm_bindgen)]
pub fn build_ltv_upgrade_request_json(bytes: &[u8]) -> Result<String, JsValue> {
    let req = crate::ltv_bundle::build_ltv_upgrade_request(bytes)
        .map_err(|e| JsValue::from_str(&e.to_string()))?;
    serde_json::to_string(&req).map_err(|e| JsValue::from_str(&e.to_string()))
}

/// Extract a compact local-metric 3D scene JSON for interactive client-side PLATEAU rendering.
#[cfg(feature = "jp-gov")]
#[cfg_attr(feature = "wasm", wasm_bindgen::prelude::wasm_bindgen)]
pub fn inspect_plateau_3d_scene_json(bytes: &[u8]) -> Result<String, JsValue> {
    let model = crate::formats::plateau_citygml::parse_plateau_citygml(bytes)
        .map_err(|e| JsValue::from_str(&e.to_string()))?;
    let scene = crate::formats::plateau_export::build_plateau_3d_scene(&model)
        .ok_or_else(|| JsValue::from_str("PLATEAU 3D シーンに描画可能な建築物がありません。"))?;
    serde_json::to_string(&scene).map_err(|e| JsValue::from_str(&e.to_string()))
}

/// Render an isometric 3D SVG for a PLATEAU CityGML document with optional JSON camera/color options.
#[cfg(feature = "jp-gov")]
#[cfg_attr(feature = "wasm", wasm_bindgen::prelude::wasm_bindgen)]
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
#[cfg_attr(feature = "wasm", wasm_bindgen::prelude::wasm_bindgen)]
pub fn export_plateau_geojson(bytes: &[u8]) -> Result<String, JsValue> {
    let model = crate::formats::plateau_citygml::parse_plateau_citygml(bytes)
        .map_err(|e| JsValue::from_str(&e.to_string()))?;
    Ok(crate::formats::plateau_export::export_plateau_geojson(
        &model,
    ))
}

/// Export a PLATEAU CityGML document as a Wavefront OBJ 3D mesh string.
#[cfg(feature = "jp-gov")]
#[cfg_attr(feature = "wasm", wasm_bindgen::prelude::wasm_bindgen)]
pub fn export_plateau_obj(bytes: &[u8]) -> Result<String, JsValue> {
    let model = crate::formats::plateau_citygml::parse_plateau_citygml(bytes)
        .map_err(|e| JsValue::from_str(&e.to_string()))?;
    crate::formats::plateau_export::export_plateau_obj(&model)
        .ok_or_else(|| JsValue::from_str("OBJ に変換できる 3D 建築物ジオメトリがありません。"))
}

/// Export a PLATEAU CityGML document as a binary glTF 2.0 (GLB) byte buffer.
#[cfg(feature = "jp-gov")]
#[cfg_attr(feature = "wasm", wasm_bindgen::prelude::wasm_bindgen)]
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
#[cfg_attr(feature = "wasm", wasm_bindgen::prelude::wasm_bindgen)]
pub fn inspect_3d_scene_json(bytes: &[u8]) -> Result<String, JsValue> {
    let scene = crate::scene3d::build_3d_scene_from_bytes(bytes)
        .map_err(|e| JsValue::from_str(&e.to_string()))?;
    serde_json::to_string(&scene).map_err(|e| JsValue::from_str(&e.to_string()))
}

/// Auto-detect PLATEAU CityGML, LandXML, or GSI DEM (XML or ZIP) and export as Wavefront OBJ.
#[cfg_attr(feature = "wasm", wasm_bindgen::prelude::wasm_bindgen)]
pub fn export_3d_obj(bytes: &[u8]) -> Result<String, JsValue> {
    crate::scene3d::export_3d_obj_from_bytes(bytes).map_err(|e| JsValue::from_str(&e.to_string()))
}

/// Auto-detect PLATEAU CityGML, LandXML, or GSI DEM (XML or ZIP) and export as Binary glTF 2.0 (GLB).
#[cfg_attr(feature = "wasm", wasm_bindgen::prelude::wasm_bindgen)]
pub fn export_3d_glb(bytes: &[u8], color_mode: Option<String>) -> Result<Vec<u8>, JsValue> {
    crate::scene3d::export_3d_glb_from_bytes(bytes, color_mode.as_deref())
        .map_err(|e| JsValue::from_str(&e.to_string()))
}

/// Statically audit raw PDF bytes for JS, active actions, XFA, URIs, embedded files, and Shadow Attacks.
#[cfg(feature = "pdf")]
#[cfg_attr(feature = "wasm", wasm_bindgen::prelude::wasm_bindgen)]
pub fn audit_pdf_security_json(bytes: &[u8]) -> Result<String, JsValue> {
    let report = crate::audit_pdf_security(bytes);
    serde_json::to_string(&report).map_err(|e| JsValue::from_str(&e.to_string()))
}

/// Inspect raw PDF bytes and return structured metadata, XMP, text, and embedded file list as JSON.
#[cfg(feature = "pdf")]
#[cfg_attr(feature = "wasm", wasm_bindgen::prelude::wasm_bindgen)]
pub fn inspect_pdf_json(bytes: &[u8]) -> Result<String, JsValue> {
    let info = crate::pdf::inspect_pdf(bytes).map_err(|e| JsValue::from_str(&e.to_string()))?;
    serde_json::to_string(&info).map_err(|e| JsValue::from_str(&e.to_string()))
}

/// Render up to `max_pages` (default 16) PDF pages into pure-Rust Strict-CSP-safe SVG markup as JSON.
#[cfg(feature = "pdf")]
#[cfg_attr(feature = "wasm", wasm_bindgen::prelude::wasm_bindgen)]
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
#[cfg_attr(feature = "wasm", wasm_bindgen::prelude::wasm_bindgen)]
pub fn render_pdf_page_svg(bytes: &[u8], page_number: u32) -> Result<String, JsValue> {
    let page = crate::pdf::render_pdf_page_svg(bytes, page_number)
        .map_err(|e| JsValue::from_str(&e.to_string()))?;
    Ok(page.svg)
}

/// Extract a single embedded file payload from a PDF document for the local viewer.
#[cfg(feature = "local-viewer")]
#[cfg_attr(feature = "wasm", wasm_bindgen::prelude::wasm_bindgen)]
pub fn extract_local_pdf_embedded_bytes(
    bytes: &[u8],
    entry_name: &str,
) -> Result<Vec<u8>, JsValue> {
    crate::pipeline::extract_local_pdf_embedded_bytes(bytes, entry_name)
        .map_err(|e| JsValue::from_str(&e.to_string()))
}

/// Verify PDF / PAdES signatures (ByteRange, CMS/CAdES, RFC 3161 DocTimeStamp, Shadow Attack check) as JSON.
#[cfg(feature = "pdf-signature-verification")]
#[cfg_attr(feature = "wasm", wasm_bindgen::prelude::wasm_bindgen)]
pub fn verify_pdf_signatures_json(bytes: &[u8]) -> Result<String, JsValue> {
    let report =
        crate::verify_pdf_signatures(bytes, crate::signature::SignatureValidation::default())
            .map_err(|e| JsValue::from_str(&e.to_string()))?;
    serde_json::to_string(&report).map_err(|e| JsValue::from_str(&e.to_string()))
}

/// Verify PDF / PAdES signatures and certificate paths using offline DER inputs.
#[cfg(feature = "pdf-signature-verification")]
#[cfg_attr(feature = "wasm", wasm_bindgen::prelude::wasm_bindgen)]
pub fn verify_pdf_signatures_with_trust_json(
    bytes: &[u8],
    trust_anchors: js_sys::Array,
    intermediates: js_sys::Array,
    crls: js_sys::Array,
    ocsp_responses: js_sys::Array,
    verification_time_unix_seconds: u64,
    require_revocation: bool,
) -> Result<String, JsValue> {
    let validator = build_validator_from_js(
        trust_anchors,
        intermediates,
        crls,
        ocsp_responses,
        verification_time_unix_seconds,
        require_revocation,
    )?;
    let policy = crate::signature::SignatureValidation {
        signer: Some(&validator),
        tsa: None,
    };
    let report = crate::verify_pdf_signatures(bytes, policy)
        .map_err(|err| JsValue::from_str(&err.to_string()))?;
    serde_json::to_string(&report).map_err(|err| JsValue::from_str(&err.to_string()))
}

/// Audit an OOXML (`.docx` / `.xlsx` / `.pptx`) attachment for macros, active external links,
/// DDE, OLE/ActiveX, XXE, Zip Slip, encrypted containers, and review disclosures as JSON.
#[cfg(feature = "ooxml")]
#[cfg_attr(feature = "wasm", wasm_bindgen::prelude::wasm_bindgen)]
pub fn audit_ooxml_json(bytes: &[u8], filename: Option<String>) -> Result<String, JsValue> {
    let mut opts = crate::OoxmlAuditOptions::default();
    opts.filename = filename;
    let report = crate::audit_ooxml_with_options(bytes, &opts);
    serde_json::to_string(&report).map_err(|err| JsValue::from_str(&err.to_string()))
}

/// Inspect an OOXML attachment's OPC metadata, structure, media assets, and unrendered objects as JSON.
#[cfg(feature = "ooxml")]
#[cfg_attr(feature = "wasm", wasm_bindgen::prelude::wasm_bindgen)]
pub fn inspect_ooxml_json(bytes: &[u8]) -> Result<String, JsValue> {
    let inspected =
        crate::inspect_ooxml(bytes).map_err(|err| JsValue::from_str(&err.to_string()))?;
    serde_json::to_string(&inspected).map_err(|err| JsValue::from_str(&err.to_string()))
}

/// Render an OOXML attachment (DOCX / XLSX / PPTX) into deterministic Strict-CSP HTML5 + CSS Paged Media
/// together with its Mode A [`crate::RenderEnvelope`] as JSON.
#[cfg(feature = "ooxml")]
#[cfg_attr(feature = "wasm", wasm_bindgen::prelude::wasm_bindgen)]
pub fn render_ooxml_html_json(bytes: &[u8]) -> Result<String, JsValue> {
    let rendered =
        crate::render_ooxml_html(bytes).map_err(|err| JsValue::from_str(&err.to_string()))?;
    serde_json::to_string(&rendered).map_err(|err| JsValue::from_str(&err.to_string()))
}

/// Render a PPTX attachment into deterministic Strict-CSP SVGs together with its Mode A
/// [`crate::RenderEnvelope`] as JSON.
#[cfg(feature = "ooxml")]
#[cfg_attr(feature = "wasm", wasm_bindgen::prelude::wasm_bindgen)]
pub fn render_pptx_slides_svg_json(bytes: &[u8]) -> Result<String, JsValue> {
    let rendered =
        crate::render_pptx_slides_svg(bytes).map_err(|err| JsValue::from_str(&err.to_string()))?;
    serde_json::to_string(&rendered).map_err(|err| JsValue::from_str(&err.to_string()))
}

/// Render an OOXML attachment into deterministic Lane C IR JSON together with its Mode A
/// [`crate::RenderEnvelope`] as JSON.
#[cfg(feature = "ooxml")]
#[cfg_attr(feature = "wasm", wasm_bindgen::prelude::wasm_bindgen)]
pub fn render_ooxml_ir_json(bytes: &[u8]) -> Result<String, JsValue> {
    let rendered =
        crate::render_ooxml_ir_json(bytes).map_err(|err| JsValue::from_str(&err.to_string()))?;
    serde_json::to_string(&rendered).map_err(|err| JsValue::from_str(&err.to_string()))
}
