// SPDX-License-Identifier: MIT OR Apache-2.0

//! `wasm-bindgen` exports for `@sorane/pdf`.
//!
//! Thin `wasm32-unknown-unknown` wrappers delegating to [`crate::wasm_bridge`].

use wasm_bindgen::prelude::*;

#[cfg(feature = "pades")]
use sorane_trust::{
    DigestAlgorithm,
    pki::{
        MAX_CERTIFICATE_BYTES, MAX_REVOCATION_EVIDENCE_BYTES, MAX_TOTAL_TRUST_INPUT_BYTES,
        MAX_TRUST_INPUTS_PER_TYPE,
    },
};

use crate::wasm_bridge;

fn to_js_err(err: impl std::fmt::Display) -> JsValue {
    JsValue::from_str(&err.to_string())
}

/// Inspect raw PDF bytes and return structured metadata, XMP, text, and embedded files as JSON.
#[wasm_bindgen]
pub fn inspect_pdf_json(bytes: &[u8]) -> Result<String, JsValue> {
    wasm_bridge::inspect_pdf_json(bytes).map_err(to_js_err)
}

/// Render a single 1-indexed PDF page into a Strict-CSP-safe standalone SVG document.
#[wasm_bindgen]
pub fn render_pdf_page_svg(bytes: &[u8], page_number: u32) -> Result<String, JsValue> {
    wasm_bridge::render_pdf_page_svg_str(bytes, page_number).map_err(to_js_err)
}

/// Render up to `max_pages` (default 16) PDF pages into Strict-CSP-safe SVG records as JSON.
#[wasm_bindgen]
pub fn render_pdf_pages_svg_json(
    bytes: &[u8],
    max_pages: Option<usize>,
) -> Result<String, JsValue> {
    wasm_bridge::render_pdf_pages_svg_json(bytes, max_pages).map_err(to_js_err)
}

/// Render up to `max_pages` (default 16) PDF pages into a Strict-CSP-safe HTML fragment.
#[wasm_bindgen]
pub fn render_pdf_pages_html(bytes: &[u8], max_pages: Option<usize>) -> Result<String, JsValue> {
    wasm_bridge::render_pdf_pages_html_str(bytes, max_pages).map_err(to_js_err)
}

/// Statically audit raw PDF bytes for JS, active actions, XFA, URIs, embedded files, and Shadow Attacks.
#[wasm_bindgen]
pub fn audit_pdf_security_json(
    bytes: &[u8],
    options_json: Option<String>,
) -> Result<String, JsValue> {
    wasm_bridge::audit_pdf_security_json(bytes, options_json.as_deref()).map_err(to_js_err)
}

/// Disarm active PDF content via CDR and return JSON `{ report, disarmed_pdf_base64 }`.
#[wasm_bindgen]
pub fn disarm_pdf_json(bytes: &[u8], options_json: Option<String>) -> Result<String, JsValue> {
    wasm_bridge::disarm_pdf_json(bytes, options_json.as_deref()).map_err(to_js_err)
}

/// Disarm active PDF content via CDR and return reconstructed PDF bytes directly.
#[wasm_bindgen]
pub fn disarm_pdf_bytes(bytes: &[u8], options_json: Option<String>) -> Result<Vec<u8>, JsValue> {
    wasm_bridge::disarm_pdf_bytes(bytes, options_json.as_deref()).map_err(to_js_err)
}

/// Embed one PDF/A-3 Associated File attachment described by `options_json`.
#[wasm_bindgen]
pub fn embed_pdf_attachment(
    pdf_bytes: &[u8],
    payload: &[u8],
    options_json: &str,
) -> Result<Vec<u8>, JsValue> {
    wasm_bridge::embed_pdf_attachment_bytes(pdf_bytes, payload, options_json).map_err(to_js_err)
}

/// Embed uncompressed XMP metadata XML into Catalog `/Metadata`.
#[wasm_bindgen]
pub fn embed_pdf_xmp(pdf_bytes: &[u8], xmp_bytes: &[u8]) -> Result<Vec<u8>, JsValue> {
    wasm_bridge::embed_pdf_xmp_bytes(pdf_bytes, xmp_bytes).map_err(to_js_err)
}

/// Embed one PDF/A-3 Associated File attachment and optional XMP metadata in one incremental update.
#[wasm_bindgen]
pub fn embed_pdf_a3_hybrid(
    pdf_bytes: &[u8],
    payload: &[u8],
    xmp_bytes: Option<Vec<u8>>,
    options_json: &str,
) -> Result<Vec<u8>, JsValue> {
    wasm_bridge::embed_pdf_a3_hybrid_bytes(pdf_bytes, payload, xmp_bytes.as_deref(), options_json)
        .map_err(to_js_err)
}

/// Return bundled Japanese public-document CA trust presets as JSON.
#[wasm_bindgen]
pub fn trust_presets_json() -> Result<String, JsValue> {
    wasm_bridge::trust_presets_json().map_err(to_js_err)
}

/// Convert an IEEE P1363 raw ECDSA signature (`r || s`, e.g. from `crypto.subtle.sign`) to ASN.1 DER.
#[wasm_bindgen]
pub fn ecdsa_p1363_to_der(raw_rs: &[u8]) -> Result<Vec<u8>, JsValue> {
    wasm_bridge::ecdsa_p1363_to_der(raw_rs).map_err(to_js_err)
}

/// Verify PDF / PAdES signatures (ByteRange, CMS/CAdES, RFC 3161 DocTimeStamp, Shadow Attack check) as JSON.
#[cfg(feature = "pades")]
#[wasm_bindgen]
pub fn verify_pdf_signatures_json(bytes: &[u8]) -> Result<String, JsValue> {
    wasm_bridge::verify_pdf_signatures_json(bytes).map_err(to_js_err)
}

/// Verify PDF / PAdES signatures and certificate paths using offline DER inputs as JSON.
#[cfg(feature = "pades")]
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
    let mut remaining = MAX_TOTAL_TRUST_INPUT_BYTES;
    let anchors = collect_der_buffers(trust_anchors, MAX_CERTIFICATE_BYTES, &mut remaining)?;
    let inters = collect_der_buffers(intermediates, MAX_CERTIFICATE_BYTES, &mut remaining)?;
    let crl_list = collect_der_buffers(crls, MAX_REVOCATION_EVIDENCE_BYTES, &mut remaining)?;
    let ocsp_list = collect_der_buffers(
        ocsp_responses,
        MAX_REVOCATION_EVIDENCE_BYTES,
        &mut remaining,
    )?;
    wasm_bridge::verify_pdf_signatures_with_trust_json(
        bytes,
        anchors,
        inters,
        crl_list,
        ocsp_list,
        verification_time_unix_seconds,
        require_revocation,
    )
    .map_err(to_js_err)
}

/// Two-phase prepared PAdES signature handle for browser WebCrypto, HSM, or Cloud KMS signing.
#[cfg(feature = "pades")]
#[wasm_bindgen]
pub struct WasmPreparedPadesSignature {
    inner: Option<crate::PreparedPadesSignature>,
}

#[cfg(feature = "pades")]
#[wasm_bindgen]
impl WasmPreparedPadesSignature {
    /// Canonical DER-encoded CMS `SignedAttributes` bytes to sign with WebCrypto / KMS.
    #[wasm_bindgen]
    pub fn signed_attrs_der(&self) -> Result<Vec<u8>, JsValue> {
        let inner = self
            .inner
            .as_ref()
            .ok_or_else(|| JsValue::from_str("prepared PAdES signature already finalized"))?;
        Ok(inner.signed_attrs_der().to_vec())
    }

    /// Exact `[offset1, len1, offset2, len2]` byte range covered by this signature.
    #[wasm_bindgen]
    pub fn byte_range(&self) -> Result<Vec<u32>, JsValue> {
        let inner = self
            .inner
            .as_ref()
            .ok_or_else(|| JsValue::from_str("prepared PAdES signature already finalized"))?;
        inner
            .byte_range()
            .iter()
            .map(|&v| u32::try_from(v).map_err(|_| JsValue::from_str("ByteRange exceeds u32")))
            .collect()
    }

    /// Finalize the PAdES-signed PDF with the raw DER signature bytes (and optional RFC 3161 TSA token DER).
    #[wasm_bindgen]
    pub fn finalize(
        &mut self,
        signature_bytes: &[u8],
        signature_timestamp_token_der: Option<Vec<u8>>,
    ) -> Result<Vec<u8>, JsValue> {
        let inner = self
            .inner
            .take()
            .ok_or_else(|| JsValue::from_str("prepared PAdES signature already finalized"))?;
        inner
            .finalize(signature_bytes, signature_timestamp_token_der.as_deref())
            .map_err(to_js_err)
    }
}

/// Prepare a two-phase PAdES-B-B / PAdES-B-T signature ready for WebCrypto or remote signing.
#[cfg(feature = "pades")]
#[wasm_bindgen]
pub fn prepare_pades_signature(
    pdf_bytes: &[u8],
    signer_cert_der: &[u8],
    chain_certs_der: js_sys::Array,
    options_json: Option<String>,
) -> Result<WasmPreparedPadesSignature, JsValue> {
    let mut remaining = MAX_TOTAL_TRUST_INPUT_BYTES;
    let chain = collect_der_buffers(chain_certs_der, MAX_CERTIFICATE_BYTES, &mut remaining)?;
    let prepared = wasm_bridge::prepare_pades_signature_from_json(
        pdf_bytes,
        signer_cert_der,
        &chain,
        options_json.as_deref(),
    )
    .map_err(to_js_err)?;
    Ok(WasmPreparedPadesSignature {
        inner: Some(prepared),
    })
}

/// Append a `/DSS` (Document Security Store) incremental update (PAdES-B-LT).
#[cfg(feature = "pades")]
#[wasm_bindgen]
pub fn append_pdf_dss(
    pdf_bytes: &[u8],
    certs: js_sys::Array,
    crls: js_sys::Array,
    ocsps: js_sys::Array,
    vri_json: Option<String>,
) -> Result<Vec<u8>, JsValue> {
    let mut remaining = MAX_TOTAL_TRUST_INPUT_BYTES;
    let cert_list = collect_der_buffers(certs, MAX_CERTIFICATE_BYTES, &mut remaining)?;
    let crl_list = collect_der_buffers(crls, MAX_REVOCATION_EVIDENCE_BYTES, &mut remaining)?;
    let ocsp_list = collect_der_buffers(ocsps, MAX_REVOCATION_EVIDENCE_BYTES, &mut remaining)?;
    wasm_bridge::append_pdf_dss_from_parts(
        pdf_bytes,
        cert_list,
        crl_list,
        ocsp_list,
        vri_json.as_deref(),
    )
    .map_err(to_js_err)
}

/// Two-phase prepared `ETSI.RFC3161` Document TimeStamp handle (PAdES-B-LTA).
#[cfg(feature = "pades")]
#[wasm_bindgen]
pub struct WasmPreparedDocTimestamp {
    inner: Option<crate::PreparedPdfDocTimestamp>,
}

#[cfg(feature = "pades")]
#[wasm_bindgen]
impl WasmPreparedDocTimestamp {
    /// Exact `[offset1, len1, offset2, len2]` byte range covered by this Document TimeStamp.
    #[wasm_bindgen]
    pub fn byte_range(&self) -> Result<Vec<u32>, JsValue> {
        let inner = self
            .inner
            .as_ref()
            .ok_or_else(|| JsValue::from_str("prepared DocTimeStamp already finalized"))?;
        inner
            .byte_range()
            .iter()
            .map(|&v| u32::try_from(v).map_err(|_| JsValue::from_str("ByteRange exceeds u32")))
            .collect()
    }

    /// Build a DER-encoded RFC 3161 `TimeStampReq` covering the Document TimeStamp ByteRange.
    #[wasm_bindgen]
    pub fn timestamp_req_der(&self, digest_algorithm: Option<String>) -> Result<Vec<u8>, JsValue> {
        let inner = self
            .inner
            .as_ref()
            .ok_or_else(|| JsValue::from_str("prepared DocTimeStamp already finalized"))?;
        let alg = match digest_algorithm.as_deref() {
            Some(raw) => wasm_bridge::parse_digest_algorithm(raw).map_err(to_js_err)?,
            None => DigestAlgorithm::Sha256,
        };
        inner.timestamp_req_der(alg).map_err(to_js_err)
    }

    /// Embed a DER-encoded RFC 3161 `TimeStampToken` and return the finalized PAdES-B-LTA PDF bytes.
    #[wasm_bindgen]
    pub fn finalize(&mut self, timestamp_token_der: &[u8]) -> Result<Vec<u8>, JsValue> {
        let inner = self
            .inner
            .take()
            .ok_or_else(|| JsValue::from_str("prepared DocTimeStamp already finalized"))?;
        inner.finalize(timestamp_token_der).map_err(to_js_err)
    }
}

/// Prepare a two-phase `ETSI.RFC3161` Document TimeStamp (`PAdES-B-LTA`).
#[cfg(feature = "pades")]
#[wasm_bindgen]
pub fn prepare_pdf_doc_timestamp(
    pdf_bytes: &[u8],
    options_json: Option<String>,
) -> Result<WasmPreparedDocTimestamp, JsValue> {
    let prepared =
        wasm_bridge::prepare_pdf_doc_timestamp_from_json(pdf_bytes, options_json.as_deref())
            .map_err(to_js_err)?;
    Ok(WasmPreparedDocTimestamp {
        inner: Some(prepared),
    })
}

#[cfg(feature = "pades")]
fn collect_der_buffers(
    values: js_sys::Array,
    limit: usize,
    remaining: &mut usize,
) -> Result<Vec<Vec<u8>>, JsValue> {
    use wasm_bindgen::JsCast;

    if values.length() as usize > MAX_TRUST_INPUTS_PER_TYPE {
        return Err(JsValue::from_str("too many DER buffer inputs"));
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
                    "DER buffer input size outside supported limits",
                ));
            }
            *remaining -= size;
            Ok(bytes.to_vec())
        })
        .collect()
}
