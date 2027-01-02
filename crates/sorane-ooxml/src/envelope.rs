// SPDX-License-Identifier: MIT OR Apache-2.0

//! Deterministic Browser-to-Server Render Result Envelope (`RenderEnvelope`) and
//! Mode A server-side re-verification helpers (ADR-003).
//!
//! Cryptographic integrity (`input_sha256_matches`, `output_sha256_matches`,
//! `recomputed_output_matches`) is intentionally kept separate from trust state
//! ([`RenderTrustState`]) so downstream e-filing systems never collapse integrity
//! and trust into a single boolean (`CODE-RUST-04`).

use serde::{Deserialize, Serialize};

use crate::{
    audit::OoxmlAuditReport,
    error::OoxmlError,
    opc::{OoxmlKind, sha256_hex},
};

/// Current [`RenderEnvelope`] schema version.
pub const RENDER_ENVELOPE_SCHEMA_VERSION: &str = "1.0";

/// Trust classification of a rendered presentation payload stored in Lane C (ADR-003).
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RenderTrustState {
    /// Submitted by an untrusted client (e.g. applicant browser) and not yet re-verified by the server.
    ClientSupplied,
    /// Independently recomputed by the server from the Lane A original bytes with matching SHA-256 (Mode A).
    ServerVerified,
    /// Server re-verification detected a digest mismatch against the original bytes or supplied payload.
    VerificationMismatch,
    /// Generated and cached by an authenticated internal staff browser (Mode B).
    StaffCached,
    /// Rendered payload explicitly confirmed and signed by the applicant as the legal original (Mode C).
    ApplicantSignedRender,
}

impl RenderTrustState {
    /// Stable snake_case identifier.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ClientSupplied => "client_supplied",
            Self::ServerVerified => "server_verified",
            Self::VerificationMismatch => "verification_mismatch",
            Self::StaffCached => "staff_cached",
            Self::ApplicantSignedRender => "applicant_signed_render",
        }
    }
}

/// Output format carried alongside a [`RenderEnvelope`].
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum RenderOutputFormat {
    /// Strict-CSP HTML5 + CSS Paged Media (`@page`) output (deterministic, Mode A primary).
    StrictCspHtml,
    /// Strict-CSP SVG output (deterministic, Mode A primary).
    StrictCspSvg,
    /// Structured JSON IR output (deterministic, Mode A primary).
    IrJson,
    /// Rasterized PNG thumbnail (typically non-deterministic across OS/browsers; Mode B/C).
    ThumbnailPng,
    /// Rasterized WebP thumbnail (typically non-deterministic across OS/browsers; Mode B/C).
    ThumbnailWebp,
    /// PDF/A output (deterministic when produced by `sorane-typeset` with pinned font bundle).
    PdfA,
}

impl RenderOutputFormat {
    /// Stable kebab-case identifier.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::StrictCspHtml => "strict-csp-html",
            Self::StrictCspSvg => "strict-csp-svg",
            Self::IrJson => "ir-json",
            Self::ThumbnailPng => "thumbnail-png",
            Self::ThumbnailWebp => "thumbnail-webp",
            Self::PdfA => "pdf-a",
        }
    }
}

/// Renderer identity and canonical options fingerprint recorded in [`RenderEnvelope`].
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RenderRendererInfo {
    /// Engine identifier (e.g. `"sorane-ooxml"`).
    pub engine: String,
    /// SemVer version string of the renderer crate/Wasm build.
    pub version: String,
    /// SHA-256 hex digest of canonical serialized render options.
    pub options_sha256: String,
}

/// Output payload digest and determinism declaration recorded in [`RenderEnvelope`].
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RenderOutputInfo {
    /// Format of the rendered payload.
    pub format: RenderOutputFormat,
    /// Lowercase hex SHA-256 digest of the rendered output bytes.
    pub sha256: String,
    /// Exact byte length of the rendered output payload.
    pub byte_len: usize,
    /// Whether the renderer guarantees bit-for-bit deterministic output for identical inputs and options.
    pub deterministic: bool,
}

/// Compact security audit summary embedded in [`RenderEnvelope`].
///
/// Note: Servers MUST NOT blindly trust client-supplied audit summaries; they must re-run
/// [`crate::audit_ooxml`] on the Lane A original bytes and sanitize any supplied HTML/SVG.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RenderAuditSummary {
    /// Whether the audit found zero `Critical` and zero `High` findings.
    pub safe: bool,
    /// Number of security/diagnostic findings recorded.
    pub finding_count: usize,
    /// Whether VBA macros or macro-enabled OOXML content types were detected.
    pub has_macros: bool,
    /// Whether active external relationships (remote templates, external links, etc.) were detected.
    pub has_external_active_refs: bool,
    /// Whether DDE / DDEAUTO / external field execution constructs were detected.
    pub has_dde: bool,
    /// Whether embedded OLE or ActiveX parts were detected.
    pub has_ole_or_activex: bool,
    /// Whether Word track changes were detected.
    pub has_track_changes: bool,
    /// Whether document comments were detected.
    pub has_comments: bool,
    /// Whether hidden sheets, rows, columns, or slides were detected.
    pub has_hidden_content: bool,
}

impl From<&OoxmlAuditReport> for RenderAuditSummary {
    fn from(report: &OoxmlAuditReport) -> Self {
        Self {
            safe: report.safe,
            finding_count: report.findings.len(),
            has_macros: report.has_macros,
            has_external_active_refs: report.has_external_active_refs,
            has_dde: report.has_dde,
            has_ole_or_activex: report.has_ole_or_activex,
            has_track_changes: report.has_track_changes,
            has_comments: report.has_comments,
            has_hidden_content: report.has_hidden_content,
        }
    }
}

/// Explicit notice for an OOXML object that cannot be faithfully rendered and requires
/// reviewer attention against the Lane A original file (ADR-003 silent-omission prohibition).
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UnrenderedObjectNotice {
    /// OPC part path where the object resides (e.g. `word/media/image2.emf`, `xl/worksheets/sheet1.xml`).
    pub part: String,
    /// Stable category (e.g. `"emf"`, `"wmf"`, `"vml"`, `"ole"`, `"smartart"`, `"chart"`, `"uncached_formula"`).
    pub kind: String,
    /// Human-readable reason explaining why this item is flagged for reviewer inspection.
    pub reason: String,
}

/// Envelope binding a rendered output payload to its original OOXML bytes, renderer configuration,
/// security summary, unrendered object notices, and trust state (ADR-003).
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RenderEnvelope {
    /// Envelope schema version (currently `"1.0"`).
    pub schema_version: String,
    /// Lowercase hex SHA-256 of the Lane A original OOXML bytes.
    pub input_sha256: String,
    /// Detected input classification string (e.g. `"ooxml-docx"`).
    pub input_kind: String,
    /// Renderer engine, version, and options digest.
    pub renderer: RenderRendererInfo,
    /// Rendered payload metadata and digest.
    pub output: RenderOutputInfo,
    /// Trust state of this envelope in the Lane C store.
    pub trust_state: RenderTrustState,
    /// Summary of OOXML security/review audit findings.
    pub audit_summary: RenderAuditSummary,
    /// Explicit inventory of any objects not faithfully rendered.
    pub unrendered_objects: Vec<UnrenderedObjectNotice>,
}

/// Detailed result of Mode A server-side deterministic verification.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RenderVerificationResult {
    /// Whether `sha256(original_bytes)` matches `envelope.input_sha256`.
    pub input_sha256_matches: bool,
    /// Whether `sha256(supplied_output)` matches `envelope.output.sha256` and byte length matches.
    pub output_sha256_matches: bool,
    /// Whether server-side recomputed output bytes match `supplied_output` bit-for-bit.
    pub recomputed_output_matches: bool,
    /// Resulting trust state determined by the server.
    pub resulting_trust_state: RenderTrustState,
    /// Non-empty diagnostics explaining any mismatch or non-deterministic refusal.
    pub diagnostics: Vec<String>,
}

/// Compute a deterministic SHA-256 fingerprint of a serializable options struct.
pub fn canonical_options_sha256<T: Serialize>(options: &T) -> Result<String, OoxmlError> {
    let bytes = serde_json::to_vec(options)
        .map_err(|e| OoxmlError::InvalidPackage(format!("failed to serialize options: {e}")))?;
    Ok(sha256_hex(&bytes))
}

/// Construct a [`RenderEnvelope`] for a rendered payload produced by `sorane-ooxml`.
#[allow(clippy::too_many_arguments)]
pub fn build_render_envelope(
    original_bytes: &[u8],
    kind: OoxmlKind,
    options_sha256: String,
    format: RenderOutputFormat,
    output_bytes: &[u8],
    deterministic: bool,
    trust_state: RenderTrustState,
    audit_report: &OoxmlAuditReport,
    unrendered_objects: Vec<UnrenderedObjectNotice>,
) -> RenderEnvelope {
    RenderEnvelope {
        schema_version: RENDER_ENVELOPE_SCHEMA_VERSION.to_owned(),
        input_sha256: sha256_hex(original_bytes),
        input_kind: kind.as_str().to_owned(),
        renderer: RenderRendererInfo {
            engine: "sorane-ooxml".to_owned(),
            version: env!("CARGO_PKG_VERSION").to_owned(),
            options_sha256,
        },
        output: RenderOutputInfo {
            format,
            sha256: sha256_hex(output_bytes),
            byte_len: output_bytes.len(),
            deterministic,
        },
        trust_state,
        audit_summary: RenderAuditSummary::from(audit_report),
        unrendered_objects,
    }
}

/// Verify a client-supplied [`RenderEnvelope`] and rendered payload against Lane A `original_bytes`
/// by recomputing the output server-side (Mode A deterministic verification).
///
/// Non-deterministic envelopes (`envelope.output.deterministic == false`) are never promoted to
/// [`RenderTrustState::ServerVerified`].
pub fn verify_render_envelope_deterministic<F>(
    original_bytes: &[u8],
    envelope: &RenderEnvelope,
    supplied_output: &[u8],
    recompute: F,
) -> Result<RenderVerificationResult, OoxmlError>
where
    F: FnOnce(&[u8]) -> Result<Vec<u8>, OoxmlError>,
{
    let mut diagnostics = Vec::new();

    let actual_input_sha = sha256_hex(original_bytes);
    let input_sha256_matches = actual_input_sha.eq_ignore_ascii_case(&envelope.input_sha256);
    if !input_sha256_matches {
        diagnostics.push(format!(
            "input SHA-256 mismatch: envelope declared {}, original bytes are {actual_input_sha}",
            envelope.input_sha256
        ));
    }

    let actual_output_sha = sha256_hex(supplied_output);
    let output_sha256_matches = actual_output_sha.eq_ignore_ascii_case(&envelope.output.sha256)
        && supplied_output.len() == envelope.output.byte_len;
    if !output_sha256_matches {
        diagnostics.push(format!(
            "supplied output digest/length mismatch: envelope declared {} ({} bytes), received {} ({} bytes)",
            envelope.output.sha256,
            envelope.output.byte_len,
            actual_output_sha,
            supplied_output.len()
        ));
    }

    if !envelope.output.deterministic {
        diagnostics.push(
            "envelope is marked non-deterministic; Mode A server_verified promotion is disallowed"
                .into(),
        );
        return Ok(RenderVerificationResult {
            input_sha256_matches,
            output_sha256_matches,
            recomputed_output_matches: false,
            resulting_trust_state: if input_sha256_matches && output_sha256_matches {
                RenderTrustState::ClientSupplied
            } else {
                RenderTrustState::VerificationMismatch
            },
            diagnostics,
        });
    }

    let recomputed = recompute(original_bytes)?;
    let recomputed_sha = sha256_hex(&recomputed);
    let recomputed_output_matches =
        recomputed.len() == supplied_output.len() && recomputed_sha == actual_output_sha;
    if !recomputed_output_matches {
        diagnostics.push(format!(
            "server recomputed output SHA-256 ({recomputed_sha}) does not match supplied output ({actual_output_sha})"
        ));
    }

    let resulting_trust_state =
        if input_sha256_matches && output_sha256_matches && recomputed_output_matches {
            RenderTrustState::ServerVerified
        } else {
            RenderTrustState::VerificationMismatch
        };

    Ok(RenderVerificationResult {
        input_sha256_matches,
        output_sha256_matches,
        recomputed_output_matches,
        resulting_trust_state,
        diagnostics,
    })
}

/// Compare client-supplied [`RenderEnvelope`] security and structural metadata against a
/// server-recomputed [`RenderEnvelope`], recording diagnostics and downgrading `res` to
/// [`RenderTrustState::VerificationMismatch`] if any field was tampered with.
pub(crate) fn enforce_envelope_metadata_match(
    recomputed: &RenderEnvelope,
    supplied: &RenderEnvelope,
    res: &mut RenderVerificationResult,
) {
    let mut mismatch = false;
    if supplied.schema_version != recomputed.schema_version {
        res.diagnostics.push(format!(
            "envelope schema_version mismatch: supplied '{}', expected '{}'",
            supplied.schema_version, recomputed.schema_version
        ));
        mismatch = true;
    }
    if supplied.input_kind != recomputed.input_kind {
        res.diagnostics.push(format!(
            "envelope input_kind mismatch: supplied '{}', expected '{}'",
            supplied.input_kind, recomputed.input_kind
        ));
        mismatch = true;
    }
    if supplied.output.format != recomputed.output.format {
        res.diagnostics.push(format!(
            "envelope output.format mismatch: supplied '{}', expected '{}'",
            supplied.output.format.as_str(),
            recomputed.output.format.as_str()
        ));
        mismatch = true;
    }
    if supplied.renderer.engine != recomputed.renderer.engine
        || !supplied
            .renderer
            .options_sha256
            .eq_ignore_ascii_case(&recomputed.renderer.options_sha256)
    {
        res.diagnostics.push(format!(
            "envelope renderer/options mismatch: supplied ({}, {}), expected ({}, {})",
            supplied.renderer.engine,
            supplied.renderer.options_sha256,
            recomputed.renderer.engine,
            recomputed.renderer.options_sha256
        ));
        mismatch = true;
    }
    if supplied.audit_summary != recomputed.audit_summary {
        res.diagnostics
            .push("envelope audit_summary does not match server-recomputed security audit".into());
        mismatch = true;
    }
    if supplied.unrendered_objects != recomputed.unrendered_objects {
        res.diagnostics
            .push("envelope unrendered_objects does not match server-recomputed inventory".into());
        mismatch = true;
    }
    if mismatch {
        res.resulting_trust_state = RenderTrustState::VerificationMismatch;
    }
}
