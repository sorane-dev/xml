// SPDX-License-Identifier: MIT OR Apache-2.0

//! Content Disarm and Reconstruction (CDR) for untrusted XML, SVG, and ZIP packages.
//!
//! Rebuilds clean UTF-8 XML/SVG documents and sanitized ZIP archives from parsed structural trees
//! using allowlist serialization, stripping active content (DOCTYPE/DTD/ENTITY, XInclude,
//! dangerous XSLT extensions, external `xml-stylesheet` / `xsi:schemaLocation` / `xml:base`,
//! SVG scripts/event handlers/external URIs, and disallowed ZIP entries) while emitting a
//! cryptographic before/after SHA-256 manifest ([`DisarmReport`]).

#[cfg(feature = "pdf")]
mod pdf;
mod svg;
mod xml;
#[cfg(feature = "zip")]
mod zip;

use std::fmt::Write as _;

use serde::{Deserialize, Serialize};

use crate::{security_audit::XmlSecurityAuditReport, xml_util::XmlParseOptions};

#[cfg(feature = "pdf")]
pub use pdf::{DisarmedPdf, disarm_pdf};
pub use xml::{disarm_svg, disarm_xml};
#[cfg(feature = "zip")]
pub use zip::disarm_zip;

pub(super) const SVG_NS: &str = "http://www.w3.org/2000/svg";
pub(super) const XLINK_NS: &str = "http://www.w3.org/1999/xlink";
pub(super) const XML_NS: &str = "http://www.w3.org/XML/1998/namespace";

#[cfg(feature = "zip")]
const DEFAULT_ALLOWED_ZIP_EXTENSIONS: &[&str] = &[
    "xml", "xsl", "xslt", "xsd", "gml", "kml", "gpx", "landxml", "xtx", "xbrl", "svg", "html",
    "htm", "xhtml", "css", "txt", "csv", "json", "pdf", "png", "jpg", "jpeg", "gif", "webp",
];

#[cfg(feature = "zip")]
const STRICT_ALLOWED_ZIP_EXTENSIONS: &[&str] = &[
    "xml", "xsl", "xslt", "xsd", "gml", "kml", "gpx", "landxml", "xtx", "xbrl", "svg", "html",
    "htm", "xhtml", "css", "txt", "csv", "json", "png", "jpg", "jpeg", "gif", "webp",
];

/// Predefined CDR policy profiles tuned for common deployment environments.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DisarmProfile {
    /// Strict zero-trust CDR (e.g. LGWAN / financial gateways): strips comments, all PIs,
    /// XInclude, external schema locations, external xml:base, and disallowed ZIP entries.
    Strict,
    /// Official document viewing profile (default): preserves safe local relative
    /// `<?xml-stylesheet href="..."?>` PIs while stripping DTDs, XInclude, external refs,
    /// and active content. Records `signature_invalidated` when XMLDSig elements are present.
    #[default]
    GovDocument,
    /// AI / WebMCP ingestion profile: strict XML/SVG reconstruction stripping comments and PIs
    /// for clean, deterministic text/IR extraction.
    AiIngest,
}

impl DisarmProfile {
    /// Parse a profile name (`"strict"`, `"gov_document"`, `"ai_ingest"`).
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "strict" => Some(Self::Strict),
            "gov_document" | "gov-document" | "gov" => Some(Self::GovDocument),
            "ai_ingest" | "ai-ingest" | "ai" => Some(Self::AiIngest),
            _ => None,
        }
    }

    /// Stable snake_case identifier.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Strict => "strict",
            Self::GovDocument => "gov_document",
            Self::AiIngest => "ai_ingest",
        }
    }
}

/// Configuration options controlling CDR reconstruction and resource bounds.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DisarmOptions {
    /// Selected CDR policy profile.
    pub profile: DisarmProfile,
    /// Bounded XML parsing options (byte limit, node limit, DOCTYPE policy).
    pub xml_options: XmlParseOptions,
    /// Strip XML comments during reconstruction.
    pub strip_comments: bool,
    /// Strip processing instructions (`<?...?>`) during reconstruction.
    pub strip_processing_instructions: bool,
    /// Preserve a verified safe local relative `<?xml-stylesheet href="..."?>` prolog PI.
    pub allow_safe_local_stylesheet_pi: bool,
    /// Strip `<xi:include>` / `<xi:fallback>` elements in the XInclude namespace.
    pub strip_xinclude: bool,
    /// Strip external `xsi:schemaLocation` and `xsi:noNamespaceSchemaLocation` attributes.
    pub strip_external_schema_locations: bool,
    /// Strip external `xml:base` attributes.
    pub strip_external_xml_base: bool,
    /// Optional allowlist of lowercase file extensions permitted inside reconstructed ZIP archives.
    /// When `None`, all non-executable extensions except active scripts/binaries are allowed.
    pub allowed_zip_extensions: Option<Vec<String>>,
    /// Allow 1-level nested ZIP disarming; when `false`, nested ZIPs are dropped (`Blocked`).
    pub allow_nested_zip: bool,
}

impl Default for DisarmOptions {
    fn default() -> Self {
        Self::gov_document()
    }
}

impl DisarmOptions {
    /// Strict zero-trust CDR options (strips comments, all PIs, nested ZIPs, strict extension allowlist).
    pub fn strict() -> Self {
        Self {
            profile: DisarmProfile::Strict,
            xml_options: XmlParseOptions::default(),
            strip_comments: true,
            strip_processing_instructions: true,
            allow_safe_local_stylesheet_pi: false,
            strip_xinclude: true,
            strip_external_schema_locations: true,
            strip_external_xml_base: true,
            #[cfg(feature = "zip")]
            allowed_zip_extensions: Some(
                STRICT_ALLOWED_ZIP_EXTENSIONS
                    .iter()
                    .map(|s| (*s).to_owned())
                    .collect(),
            ),
            #[cfg(not(feature = "zip"))]
            allowed_zip_extensions: None,
            allow_nested_zip: false,
        }
    }

    /// Official-document CDR options (preserves safe relative `<?xml-stylesheet?>` PIs and 1-level nested ZIPs).
    pub fn gov_document() -> Self {
        Self {
            profile: DisarmProfile::GovDocument,
            xml_options: XmlParseOptions::default(),
            strip_comments: true,
            strip_processing_instructions: true,
            allow_safe_local_stylesheet_pi: true,
            strip_xinclude: true,
            strip_external_schema_locations: true,
            strip_external_xml_base: true,
            #[cfg(feature = "zip")]
            allowed_zip_extensions: Some(
                DEFAULT_ALLOWED_ZIP_EXTENSIONS
                    .iter()
                    .map(|s| (*s).to_owned())
                    .collect(),
            ),
            #[cfg(not(feature = "zip"))]
            allowed_zip_extensions: None,
            allow_nested_zip: true,
        }
    }

    /// AI / WebMCP ingestion CDR options (strips comments and all PIs for clean text/IR pipelines).
    pub fn ai_ingest() -> Self {
        Self {
            profile: DisarmProfile::AiIngest,
            xml_options: XmlParseOptions::default(),
            strip_comments: true,
            strip_processing_instructions: true,
            allow_safe_local_stylesheet_pi: false,
            strip_xinclude: true,
            strip_external_schema_locations: true,
            strip_external_xml_base: true,
            #[cfg(feature = "zip")]
            allowed_zip_extensions: Some(
                DEFAULT_ALLOWED_ZIP_EXTENSIONS
                    .iter()
                    .map(|s| (*s).to_owned())
                    .collect(),
            ),
            #[cfg(not(feature = "zip"))]
            allowed_zip_extensions: None,
            allow_nested_zip: true,
        }
    }

    /// Construct default [`DisarmOptions`] for a given [`DisarmProfile`].
    pub fn for_profile(profile: DisarmProfile) -> Self {
        match profile {
            DisarmProfile::Strict => Self::strict(),
            DisarmProfile::GovDocument => Self::gov_document(),
            DisarmProfile::AiIngest => Self::ai_ingest(),
        }
    }

    /// Override the bounded [`XmlParseOptions`] used during parsing.
    pub fn with_xml_options(mut self, xml_options: XmlParseOptions) -> Self {
        self.xml_options = xml_options;
        self
    }

    /// Override whether comments are stripped.
    pub fn with_strip_comments(mut self, strip: bool) -> Self {
        self.strip_comments = strip;
        self
    }

    /// Override whether safe local `<?xml-stylesheet?>` PIs are preserved.
    pub fn with_allow_safe_local_stylesheet_pi(mut self, allow: bool) -> Self {
        self.allow_safe_local_stylesheet_pi = allow;
        self
    }
}

/// Category of CDR action taken during reconstruction.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DisarmActionKind {
    /// An unsafe element, attribute, comment, PI, or DOCTYPE was removed.
    Stripped,
    /// An encoding, URI, or container entry was normalized or rewritten safely.
    Rewritten,
    /// A disallowed entry or nested archive was omitted from the reconstructed output.
    Blocked,
    /// Output encoding / formatting was canonicalized (e.g. converted to UTF-8).
    Normalized,
}

/// Single auditable CDR transformation entry recorded in [`DisarmReport`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DisarmAction {
    pub kind: DisarmActionKind,
    pub rule_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub location: Option<String>,
    pub detail: String,
}

/// Cryptographically bound CDR manifest summarizing before/after digests, security audit results,
/// and all disarm actions applied during reconstruction.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DisarmReport {
    pub profile: DisarmProfile,
    pub engine_version: String,
    pub input_bytes: usize,
    pub output_bytes: usize,
    pub input_sha256: String,
    pub output_sha256: String,
    pub input_audit: XmlSecurityAuditReport,
    /// True when re-auditing the reconstructed output passes with `safe == true`.
    pub output_safe: bool,
    /// True when the source document contained `<Signature>` elements.
    pub signature_present: bool,
    /// True when cryptographic signatures in the original document are invalidated by CDR
    /// reconstruction (verify original raw bytes first, then inspect/use the disarmed artifact).
    pub signature_invalidated: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub actions: Vec<DisarmAction>,
    pub stripped_count: usize,
    pub rewritten_count: usize,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub blocked_entries: Vec<String>,
}

impl DisarmReport {
    /// Export the CDR audit trail and input findings as a SARIF 2.1.0 JSON log.
    pub fn to_sarif_json(&self) -> String {
        let mut results = Vec::new();
        for finding in &self.input_audit.findings {
            let level = match finding.severity {
                crate::SecuritySeverity::Critical | crate::SecuritySeverity::High => "error",
                crate::SecuritySeverity::Medium => "warning",
                crate::SecuritySeverity::Low => "note",
            };
            results.push(serde_json::json!({
                "ruleId": format!("AUDIT-{}", finding.code.as_str().to_ascii_uppercase()),
                "level": level,
                "message": { "text": finding.message },
                "properties": {
                    "phase": "input_audit",
                    "severity": finding.severity.as_str(),
                    "location": finding.location,
                    "snippet": finding.snippet,
                }
            }));
        }
        for action in &self.actions {
            results.push(serde_json::json!({
                "ruleId": action.rule_id,
                "level": "note",
                "message": { "text": action.detail },
                "properties": {
                    "phase": "cdr_reconstruct",
                    "action": action.kind,
                    "location": action.location,
                }
            }));
        }
        let sarif = serde_json::json!({
            "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
            "version": "2.1.0",
            "runs": [{
                "tool": {
                    "driver": {
                        "name": "sorane-xml-cdr",
                        "version": self.engine_version,
                    }
                },
                "properties": {
                    "profile": self.profile.as_str(),
                    "input_sha256": self.input_sha256,
                    "output_sha256": self.output_sha256,
                    "output_safe": self.output_safe,
                    "signature_present": self.signature_present,
                    "signature_invalidated": self.signature_invalidated,
                },
                "results": results,
            }]
        });
        serde_json::to_string_pretty(&sarif).unwrap_or_else(|_| "{}".into())
    }
}

/// Reconstructed, disarmed UTF-8 XML or SVG output together with its [`DisarmReport`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DisarmedXml {
    /// Clean, reconstructed UTF-8 XML or SVG document.
    pub xml: String,
    /// True when the document was reconstructed under strict SVG allowlist rules.
    pub is_svg: bool,
    /// Cryptographically bound CDR manifest.
    pub report: DisarmReport,
}

/// Reconstructed, disarmed ZIP archive together with its [`DisarmReport`].
#[cfg(feature = "zip")]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DisarmedZip {
    /// Clean, repacked ZIP archive bytes.
    pub bytes: Vec<u8>,
    /// Normalized paths retained in the reconstructed ZIP archive.
    pub retained_entries: Vec<String>,
    /// Cryptographically bound CDR manifest.
    pub report: DisarmReport,
}

/// Compute lowercase hex SHA-256 digest of `data` using pure Rust (FIPS 180-4, no unsafe code).
pub fn sha256_hex(data: &[u8]) -> String {
    let digest = sha256_bytes(data);
    let mut out = String::with_capacity(64);
    for b in digest {
        let _ = write!(out, "{b:02x}");
    }
    out
}

fn sha256_bytes(data: &[u8]) -> [u8; 32] {
    const K: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4,
        0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe,
        0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f,
        0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
        0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc,
        0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
        0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116,
        0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7,
        0xc67178f2,
    ];
    let mut h: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
        0x5be0cd19,
    ];

    let bit_len = (data.len() as u64).wrapping_mul(8);
    let mut padded = Vec::with_capacity((data.len() + 9).div_ceil(64) * 64);
    padded.extend_from_slice(data);
    padded.push(0x80);
    while (padded.len() % 64) != 56 {
        padded.push(0);
    }
    padded.extend_from_slice(&bit_len.to_be_bytes());

    for chunk in padded.as_chunks::<64>().0 {
        let mut w = [0u32; 64];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([
                chunk[i * 4],
                chunk[i * 4 + 1],
                chunk[i * 4 + 2],
                chunk[i * 4 + 3],
            ]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }

        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = h;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let temp1 = hh
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = s0.wrapping_add(maj);

            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(temp1);
            d = c;
            c = b;
            b = a;
            a = temp1.wrapping_add(temp2);
        }

        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
        h[5] = h[5].wrapping_add(f);
        h[6] = h[6].wrapping_add(g);
        h[7] = h[7].wrapping_add(hh);
    }

    let mut out = [0u8; 32];
    for (i, word) in h.into_iter().enumerate() {
        out[i * 4..i * 4 + 4].copy_from_slice(&word.to_be_bytes());
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sha256_matches_nist_vectors() {
        assert_eq!(
            sha256_hex(b""),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            sha256_hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }
}
