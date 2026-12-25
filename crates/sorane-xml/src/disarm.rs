// SPDX-License-Identifier: MIT OR Apache-2.0

//! Content Disarm and Reconstruction (CDR) for untrusted XML, SVG, and ZIP packages.
//!
//! Rebuilds clean UTF-8 XML/SVG documents and sanitized ZIP archives from parsed structural trees
//! using allowlist serialization, stripping active content (DOCTYPE/DTD/ENTITY, XInclude,
//! dangerous XSLT extensions, external `xml-stylesheet` / `xsi:schemaLocation` / `xml:base`,
//! SVG scripts/event handlers/external URIs, and disallowed ZIP entries) while emitting a
//! cryptographic before/after SHA-256 manifest ([`DisarmReport`]).

#[cfg(feature = "zip")]
use std::collections::BTreeSet;
use std::fmt::Write as _;

use roxmltree::{Node, NodeType};
use serde::{Deserialize, Serialize};

use crate::{
    error::GovXmlError,
    security_audit::{
        SecurityFindingCode, XmlSecurityAuditOptions, XmlSecurityAuditReport,
        audit_xml_security_with_options,
    },
    xml_util::{
        PreparedXml, XMLDSIG_NS, XmlParseOptions, escape_xml, extract_stylesheet_href,
        strip_external_doctype,
    },
};

const XINCLUDE_NS: &str = "http://www.w3.org/2001/XInclude";
const XSI_NS: &str = "http://www.w3.org/2001/XMLSchema-instance";
const XSLT_NS: &str = "http://www.w3.org/1999/XSL/Transform";
const SVG_NS: &str = "http://www.w3.org/2000/svg";
const XLINK_NS: &str = "http://www.w3.org/1999/xlink";
const XML_NS: &str = "http://www.w3.org/XML/1998/namespace";

const DANGEROUS_XSLT_NS_PREFIXES: &[&str] = &[
    "urn:schemas-microsoft-com:xslt",
    "http://xml.apache.org/xalan/java",
    "http://xml.apache.org/xalan/redirect",
    "http://saxon.sf.net",
    "http://icl.com/saxon",
    "http://php.net/xsl",
    "http://exslt.org/common",
    "http://exslt.org/dynamic",
    "http://exslt.org/functions",
    "http://xmlsoft.org/xslt",
    "http://www.jclark.com/xt",
    "java:",
];

const ALLOWED_SVG_ELEMENTS: &[&str] = &[
    "svg",
    "g",
    "defs",
    "symbol",
    "title",
    "desc",
    "metadata",
    "path",
    "rect",
    "circle",
    "ellipse",
    "line",
    "polyline",
    "polygon",
    "text",
    "tspan",
    "textpath",
    "lineargradient",
    "radialgradient",
    "stop",
    "clippath",
    "mask",
    "pattern",
    "marker",
    "filter",
    "fegaussianblur",
    "feoffset",
    "feblend",
    "fecolormatrix",
    "fecomponenttransfer",
    "fefuncr",
    "fefuncg",
    "fefuncb",
    "fefunca",
    "fecomposite",
    "feflood",
    "femerge",
    "femergenode",
    "fedropshadow",
    "use",
    "image",
    "style",
];

const ALLOWED_SVG_ATTRS: &[&str] = &[
    "id",
    "class",
    "lang",
    "role",
    "tabindex",
    "viewbox",
    "preserveaspectratio",
    "width",
    "height",
    "x",
    "y",
    "x1",
    "y1",
    "x2",
    "y2",
    "cx",
    "cy",
    "r",
    "rx",
    "ry",
    "dx",
    "dy",
    "d",
    "points",
    "transform",
    "transform-origin",
    "fill",
    "fill-opacity",
    "fill-rule",
    "stroke",
    "stroke-width",
    "stroke-opacity",
    "stroke-linecap",
    "stroke-linejoin",
    "stroke-dasharray",
    "stroke-dashoffset",
    "stroke-miterlimit",
    "opacity",
    "color",
    "display",
    "visibility",
    "overflow",
    "font-family",
    "font-size",
    "font-weight",
    "font-style",
    "font-variant",
    "letter-spacing",
    "word-spacing",
    "text-anchor",
    "text-decoration",
    "dominant-baseline",
    "alignment-baseline",
    "baseline-shift",
    "direction",
    "writing-mode",
    "textlength",
    "lengthadjust",
    "startoffset",
    "method",
    "spacing",
    "offset",
    "stop-color",
    "stop-opacity",
    "gradientunits",
    "gradienttransform",
    "spreadmethod",
    "fx",
    "fy",
    "fr",
    "clip-path",
    "clip-rule",
    "clippathunits",
    "mask",
    "maskunits",
    "maskcontentunits",
    "patternunits",
    "patterncontentunits",
    "patterntransform",
    "markerwidth",
    "markerheight",
    "markerunits",
    "refx",
    "refy",
    "orient",
    "marker-start",
    "marker-mid",
    "marker-end",
    "filter",
    "filterunits",
    "primitiveunits",
    "stddeviation",
    "in",
    "in2",
    "result",
    "mode",
    "type",
    "values",
    "operator",
    "k1",
    "k2",
    "k3",
    "k4",
    "flood-color",
    "flood-opacity",
    "color-interpolation-filters",
    "shape-rendering",
    "text-rendering",
    "image-rendering",
    "vector-effect",
    "paint-order",
    "version",
];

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

/// Disarm and reconstruct an untrusted XML (or SVG) payload into clean UTF-8 XML.
///
/// Rejects inputs with internal DTD subsets / entity declarations (`allow_dtd = false`) or
/// unsafe encodings such as UTF-7, strips external-only `<!DOCTYPE ...>` declarations, XInclude,
/// dangerous XSLT extensions, external schema locations, external `xml:base`, disallowed PIs,
/// and (when root is `<svg>`) applies strict SVG element/attribute/URI allowlisting.
pub fn disarm_xml(data: &[u8], options: &DisarmOptions) -> Result<DisarmedXml, GovXmlError> {
    disarm_xml_inner(data, options, false)
}

/// Disarm and reconstruct an untrusted SVG document using strict SVG element/attribute/URI
/// allowlisting.
pub fn disarm_svg(data: &[u8], options: &DisarmOptions) -> Result<DisarmedXml, GovXmlError> {
    disarm_xml_inner(data, options, true)
}

fn disarm_xml_inner(
    data: &[u8],
    options: &DisarmOptions,
    force_svg: bool,
) -> Result<DisarmedXml, GovXmlError> {
    let input_sha256 = sha256_hex(data);
    let audit_opts = XmlSecurityAuditOptions {
        max_bytes: options.xml_options.max_bytes,
        max_nodes: options.xml_options.max_nodes,
        ..XmlSecurityAuditOptions::default()
    };
    let input_audit = audit_xml_security_with_options(data, &audit_opts);

    // Hard-block obfuscated UTF-7 payloads before decoding/parsing.
    if input_audit
        .findings
        .iter()
        .any(|f| f.code == SecurityFindingCode::UnsafeXmlEncoding)
    {
        return Err(GovXmlError::Encoding(
            "blocked unsafe XML encoding (UTF-7) during CDR disarm".into(),
        ));
    }

    // Respect caller's XmlParseOptions (defaults to StripExternal for e-Gov compatibility;
    // internal DTD subsets / entities are always rejected by `roxmltree` with `allow_dtd = false`).
    let parse_opts = options.xml_options;
    let prepared = PreparedXml::from_bytes_with_options(data, parse_opts)?;
    let parsed = prepared.parse_with_options(data, parse_opts)?;

    let mut actions = Vec::new();
    if matches!(
        strip_external_doctype(&prepared.text),
        std::borrow::Cow::Owned(_)
    ) {
        actions.push(DisarmAction {
            kind: DisarmActionKind::Stripped,
            rule_id: "CDR-XML-DOCTYPE".into(),
            location: Some("prolog".into()),
            detail: "stripped external <!DOCTYPE> declaration".into(),
        });
    }

    let root = parsed.root();
    let is_svg = force_svg
        || root.tag_name().name().eq_ignore_ascii_case("svg")
        || root.tag_name().namespace() == Some(SVG_NS);
    let is_xslt = root.tag_name().namespace() == Some(XSLT_NS)
        || (matches!(root.tag_name().name(), "stylesheet" | "transform")
            && root.namespaces().any(|ns| ns.uri() == XSLT_NS));
    if force_svg && !root.tag_name().name().eq_ignore_ascii_case("svg") {
        return Err(GovXmlError::XmlParse(
            "expected <svg> root element for disarm_svg".into(),
        ));
    }

    let signature_present = parsed.doc.descendants().any(|n| {
        n.is_element()
            && n.tag_name().name() == "Signature"
            && n.tag_name().namespace().is_none_or(|ns| ns == XMLDSIG_NS)
    });

    let mut out = String::with_capacity(prepared.clean.len() + 64);
    out.push_str("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n");

    // Preserve a verified safe local relative xml-stylesheet PI if permitted by policy.
    if !is_svg
        && options.allow_safe_local_stylesheet_pi
        && let Some(href) = extract_stylesheet_href(&prepared.text)
    {
        let _ = writeln!(
            out,
            r#"<?xml-stylesheet type="text/xsl" href="{}"?>"#,
            escape_xml(&href)
        );
    } else if !is_svg
        && prepared.text.contains("<?xml-stylesheet")
        && (options.strip_processing_instructions || !options.allow_safe_local_stylesheet_pi)
    {
        actions.push(DisarmAction {
            kind: DisarmActionKind::Stripped,
            rule_id: "CDR-XML-STYLESHEET-PI".into(),
            location: Some("prolog".into()),
            detail: "stripped <?xml-stylesheet?> processing instruction".into(),
        });
    }

    // Check top-level non-root children (comments / PIs).
    for child in parsed.doc.root().children() {
        match child.node_type() {
            NodeType::Element => {
                if is_svg {
                    reconstruct_svg_node(child, &mut out, options, &mut actions, 0);
                } else {
                    reconstruct_xml_node(child, &mut out, options, &mut actions, is_xslt, 0);
                }
            }
            NodeType::Comment => {
                if options.strip_comments {
                    actions.push(DisarmAction {
                        kind: DisarmActionKind::Stripped,
                        rule_id: "CDR-XML-COMMENT".into(),
                        location: Some("prolog".into()),
                        detail: "stripped top-level XML comment".into(),
                    });
                } else if let Some(text) = child.text() {
                    let _ = writeln!(out, "<!--{}-->", sanitize_xml_comment(text));
                }
            }
            NodeType::PI => {
                if let Some(pi) = child.pi()
                    && pi.target != "xml-stylesheet"
                    && options.strip_processing_instructions
                {
                    actions.push(DisarmAction {
                        kind: DisarmActionKind::Stripped,
                        rule_id: "CDR-XML-PI".into(),
                        location: Some("prolog".into()),
                        detail: format!("stripped processing instruction <?{}?>", pi.target),
                    });
                }
            }
            _ => {}
        }
    }
    if !out.ends_with('\n') {
        out.push('\n');
    }

    // Record encoding normalization if original bytes were not plain UTF-8 without BOM.
    if data.starts_with(b"\xEF\xBB\xBF")
        || data.starts_with(b"\xFF\xFE")
        || data.starts_with(b"\xFE\xFF")
        || std::str::from_utf8(data).is_err()
    {
        actions.push(DisarmAction {
            kind: DisarmActionKind::Normalized,
            rule_id: "CDR-XML-UTF8".into(),
            location: None,
            detail: "normalized input encoding to BOM-less UTF-8".into(),
        });
    }

    let output_sha256 = sha256_hex(out.as_bytes());
    let output_audit = audit_xml_security_with_options(out.as_bytes(), &audit_opts);
    let stripped_count = actions
        .iter()
        .filter(|a| a.kind == DisarmActionKind::Stripped)
        .count();
    let rewritten_count = actions
        .iter()
        .filter(|a| {
            matches!(
                a.kind,
                DisarmActionKind::Rewritten | DisarmActionKind::Normalized
            )
        })
        .count();
    let signature_invalidated = signature_present && output_sha256 != input_sha256;

    Ok(DisarmedXml {
        xml: out.clone(),
        is_svg,
        report: DisarmReport {
            profile: options.profile,
            engine_version: env!("CARGO_PKG_VERSION").to_owned(),
            input_bytes: data.len(),
            output_bytes: out.len(),
            input_sha256,
            output_sha256,
            input_audit,
            output_safe: output_audit.safe,
            signature_present,
            signature_invalidated,
            actions,
            stripped_count,
            rewritten_count,
            blocked_entries: Vec::new(),
        },
    })
}

fn sanitize_xml_comment(text: &str) -> String {
    let mut s = text.to_owned();
    while s.contains("--") {
        s = s.replace("--", "- -");
    }
    if s.ends_with('-') {
        s.push(' ');
    }
    s
}

fn is_dangerous_xslt_ns(ns: &str) -> bool {
    let lower = ns.trim().to_ascii_lowercase();
    DANGEROUS_XSLT_NS_PREFIXES
        .iter()
        .any(|prefix| lower.starts_with(prefix))
}

fn format_qname(node: Node<'_, '_>) -> String {
    let local = node.tag_name().name();
    if let Some(ns) = node.tag_name().namespace()
        && let Some(prefix) = node.lookup_prefix(ns)
    {
        return format!("{prefix}:{local}");
    }
    local.to_owned()
}

fn format_attr_qname(node: Node<'_, '_>, attr: roxmltree::Attribute<'_, '_>) -> String {
    let local = attr.name();
    if let Some(ns) = attr.namespace() {
        if ns == XML_NS {
            return format!("xml:{local}");
        }
        if let Some(prefix) = node.lookup_prefix(ns) {
            return format!("{prefix}:{local}");
        }
    }
    local.to_owned()
}

fn write_declared_namespaces(
    node: Node<'_, '_>,
    out: &mut String,
    actions: &mut Vec<DisarmAction>,
) {
    // Only emit namespace declarations introduced (or overridden) on this element compared to parent.
    let parent_ns: Vec<(Option<&str>, &str)> = node
        .parent_element()
        .map(|p| p.namespaces().map(|ns| (ns.name(), ns.uri())).collect())
        .unwrap_or_default();

    for ns in node.namespaces() {
        let pair = (ns.name(), ns.uri());
        if parent_ns.contains(&pair) {
            continue;
        }
        if ns.uri() == XINCLUDE_NS || is_dangerous_xslt_ns(ns.uri()) {
            actions.push(DisarmAction {
                kind: DisarmActionKind::Stripped,
                rule_id: "CDR-XML-UNSAFE-NS".into(),
                location: Some(node.tag_name().name().to_owned()),
                detail: format!("stripped unsafe namespace binding {}", ns.uri()),
            });
            continue;
        }
        match ns.name() {
            Some(prefix) => {
                let _ = write!(out, r#" xmlns:{prefix}="{}""#, escape_xml(ns.uri()));
            }
            None => {
                let _ = write!(out, r#" xmlns="{}""#, escape_xml(ns.uri()));
            }
        }
    }
}

fn contains_external_uri(value: &str) -> bool {
    let lower = value.to_ascii_lowercase();
    lower.contains("http://")
        || lower.contains("https://")
        || lower.contains("file://")
        || lower.contains("ftp://")
        || lower.contains("gopher:")
        || lower.contains("php:")
        || lower.contains("jar:")
        || lower.contains("expect:")
        || lower.trim_start().starts_with("//")
}

fn is_unsafe_xslt_element(node: Node<'_, '_>) -> bool {
    let ns = node.tag_name().namespace().unwrap_or("");
    let local = node.tag_name().name();
    if is_dangerous_xslt_ns(ns) {
        return true;
    }
    if ns == XSLT_NS && matches!(local, "script" | "result-document" | "evaluate") {
        return true;
    }
    if ns == XSLT_NS
        && matches!(local, "include" | "import")
        && node.attribute("href").is_some_and(|href| {
            let trimmed = href.trim();
            contains_external_uri(trimmed)
                || trimmed.starts_with('/')
                || trimmed.starts_with('\\')
                || trimmed.split(['/', '\\']).any(|seg| seg == "..")
        })
    {
        return true;
    }
    false
}

fn has_unsafe_xslt_document_call(value: &str) -> bool {
    const FUNCS: &[&str] = &["document", "doc", "unparsed-text", "collection"];
    let lower = value.to_ascii_lowercase();
    for &func in FUNCS {
        let mut rest = value;
        let mut lower_rest = lower.as_str();
        while let Some(pos) = lower_rest.find(func) {
            let prev_ok = pos == 0
                || !matches!(
                    lower_rest.as_bytes()[pos - 1],
                    b'a'..=b'z' | b'0'..=b'9' | b'_' | b'-' | b':'
                );
            let after = &rest[pos + func.len()..];
            let trimmed = after.trim_start();
            if prev_ok && let Some(inner) = trimmed.strip_prefix('(') {
                let arg = inner.trim_start();
                if let Some(q @ ('\'' | '"')) = arg.chars().next() {
                    let val_start = &arg[1..];
                    if let Some(end_q) = val_start.find(q) {
                        let uri = val_start[..end_q].trim();
                        if contains_external_uri(uri)
                            || uri.starts_with('/')
                            || uri.starts_with('\\')
                            || uri.to_ascii_lowercase().starts_with("data:")
                            || uri.to_ascii_lowercase().starts_with("javascript:")
                            || uri.split(['/', '\\']).any(|seg| seg == "..")
                        {
                            return true;
                        }
                    } else {
                        return true;
                    }
                } else if !arg.starts_with(')') {
                    // Dynamic/non-literal argument (e.g. variable or concat(...)).
                    return true;
                }
            }
            rest = after;
            lower_rest = &lower_rest[pos + func.len()..];
        }
    }
    false
}

fn reconstruct_xml_node(
    node: Node<'_, '_>,
    out: &mut String,
    options: &DisarmOptions,
    actions: &mut Vec<DisarmAction>,
    is_xslt: bool,
    depth: usize,
) {
    if depth > options.xml_options.max_depth {
        return;
    }
    match node.node_type() {
        NodeType::Element => {
            let ns = node.tag_name().namespace().unwrap_or("");
            let local = node.tag_name().name();

            if options.strip_xinclude && ns == XINCLUDE_NS {
                actions.push(DisarmAction {
                    kind: DisarmActionKind::Stripped,
                    rule_id: "CDR-XML-XINCLUDE".into(),
                    location: Some(local.to_owned()),
                    detail: format!("stripped XInclude element <{local}>"),
                });
                return;
            }
            if is_unsafe_xslt_element(node) {
                actions.push(DisarmAction {
                    kind: DisarmActionKind::Stripped,
                    rule_id: "CDR-XSLT-UNSAFE-ELEMENT".into(),
                    location: Some(local.to_owned()),
                    detail: format!("stripped unsafe XSLT element <{local}>"),
                });
                return;
            }

            let qname = format_qname(node);
            out.push('<');
            out.push_str(&qname);
            write_declared_namespaces(node, out, actions);

            for attr in node.attributes() {
                let attr_ns = attr.namespace().unwrap_or("");
                let attr_name = attr.name();
                let attr_val = attr.value();

                if options.strip_external_schema_locations
                    && (attr_ns == XSI_NS || attr_name.ends_with("schemaLocation"))
                    && matches!(attr_name, "schemaLocation" | "noNamespaceSchemaLocation")
                    && contains_external_uri(attr_val)
                {
                    actions.push(DisarmAction {
                        kind: DisarmActionKind::Stripped,
                        rule_id: "CDR-XML-SCHEMA-LOC".into(),
                        location: Some(qname.clone()),
                        detail: format!("stripped external {attr_name}"),
                    });
                    continue;
                }
                if options.strip_external_xml_base
                    && attr_ns == XML_NS
                    && attr_name == "base"
                    && contains_external_uri(attr_val)
                {
                    actions.push(DisarmAction {
                        kind: DisarmActionKind::Stripped,
                        rule_id: "CDR-XML-BASE".into(),
                        location: Some(qname.clone()),
                        detail: "stripped external xml:base attribute".into(),
                    });
                    continue;
                }
                let check_doc_call = if ns == XSLT_NS {
                    true
                } else {
                    is_xslt && attr_val.contains('{')
                };
                if check_doc_call && has_unsafe_xslt_document_call(attr_val) {
                    actions.push(DisarmAction {
                        kind: DisarmActionKind::Stripped,
                        rule_id: "CDR-XSLT-DOCUMENT-CALL".into(),
                        location: Some(qname.clone()),
                        detail: format!("stripped unsafe external document() call in @{attr_name}"),
                    });
                    continue;
                }
                if is_dangerous_xslt_ns(attr_ns) {
                    actions.push(DisarmAction {
                        kind: DisarmActionKind::Stripped,
                        rule_id: "CDR-XSLT-EXTENSION-ATTR".into(),
                        location: Some(qname.clone()),
                        detail: format!("stripped unsafe extension attribute @{attr_name}"),
                    });
                    continue;
                }

                let aqname = format_attr_qname(node, attr);
                let _ = write!(out, r#" {aqname}="{}""#, escape_xml(attr_val));
            }

            if !node.has_children() {
                out.push_str("/>");
                return;
            }
            out.push('>');
            for child in node.children() {
                reconstruct_xml_node(child, out, options, actions, is_xslt, depth + 1);
            }
            let _ = write!(out, "</{qname}>");
        }
        NodeType::Text => {
            if let Some(t) = node.text() {
                out.push_str(&escape_xml(t));
            }
        }
        NodeType::Comment => {
            if options.strip_comments {
                actions.push(DisarmAction {
                    kind: DisarmActionKind::Stripped,
                    rule_id: "CDR-XML-COMMENT".into(),
                    location: node
                        .parent_element()
                        .map(|p| p.tag_name().name().to_owned()),
                    detail: "stripped XML comment".into(),
                });
            } else if let Some(text) = node.text() {
                let _ = write!(out, "<!--{}-->", sanitize_xml_comment(text));
            }
        }
        NodeType::PI => {
            if let Some(pi) = node.pi() {
                if options.strip_processing_instructions {
                    actions.push(DisarmAction {
                        kind: DisarmActionKind::Stripped,
                        rule_id: "CDR-XML-PI".into(),
                        location: node
                            .parent_element()
                            .map(|p| p.tag_name().name().to_owned()),
                        detail: format!("stripped processing instruction <?{}?>", pi.target),
                    });
                } else {
                    match pi.value {
                        Some(v) => {
                            let _ = write!(out, "<?{} {}?>", pi.target, v.replace("?>", "? >"));
                        }
                        None => {
                            let _ = write!(out, "<?{}?>", pi.target);
                        }
                    }
                }
            }
        }
        NodeType::Root => {}
    }
}

fn is_safe_svg_uri(tag_lower: &str, raw: &str) -> bool {
    let compact: String = raw
        .to_ascii_lowercase()
        .chars()
        .filter(|c| !c.is_whitespace() && !c.is_control())
        .collect();
    if compact.starts_with('#') {
        return true;
    }
    if tag_lower == "image" {
        return compact.starts_with("data:image/png")
            || compact.starts_with("data:image/jpeg")
            || compact.starts_with("data:image/jpg")
            || compact.starts_with("data:image/gif")
            || compact.starts_with("data:image/webp");
    }
    false
}

/// Strip CSS `/* ... */` comments and decode CSS backslash escapes (`\HHHHHH` or `\x`)
/// before inspecting CSS for active/external payloads.
fn normalize_css_for_inspection(css: &str) -> String {
    let mut no_comments = String::with_capacity(css.len());
    let bytes = css.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if i + 1 < bytes.len() && bytes[i] == b'/' && bytes[i + 1] == b'*' {
            i += 2;
            while i + 1 < bytes.len() && !(bytes[i] == b'*' && bytes[i + 1] == b'/') {
                i += 1;
            }
            i = (i + 2).min(bytes.len());
        } else {
            let ch = css[i..].chars().next().unwrap();
            no_comments.push(ch);
            i += ch.len_utf8();
        }
    }

    let mut decoded = String::with_capacity(no_comments.len());
    let mut chars = no_comments.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '\\' {
            let mut hex = String::new();
            while hex.len() < 6 && chars.peek().is_some_and(|ch| ch.is_ascii_hexdigit()) {
                hex.push(chars.next().unwrap());
            }
            if !hex.is_empty() {
                if chars.peek().is_some_and(|ch| ch.is_whitespace()) {
                    let _ = chars.next();
                }
                if let Ok(code) = u32::from_str_radix(&hex, 16)
                    && let Some(ch) = char::from_u32(code)
                    && ch != '\0'
                {
                    decoded.push(ch);
                }
            } else if let Some(escaped) = chars.next() {
                decoded.push(escaped);
            }
        } else {
            decoded.push(c);
        }
    }
    decoded
}

fn has_non_fragment_css_url(compact_lower: &str) -> bool {
    let mut rest = compact_lower;
    while let Some(pos) = rest.find("url(") {
        let after = &rest[pos + 4..];
        let trimmed = after.trim_start_matches(['\'', '"']);
        if !trimmed.starts_with('#') {
            return true;
        }
        rest = after;
    }
    false
}

fn sanitize_svg_css(css: &str) -> String {
    let normalized = normalize_css_for_inspection(css);
    let compact: String = normalized
        .to_ascii_lowercase()
        .chars()
        .filter(|c| !c.is_whitespace() && !c.is_control())
        .collect();
    if compact.contains("@import")
        || compact.contains("javascript:")
        || compact.contains("vbscript:")
        || compact.contains("expression(")
        || compact.contains("behavior:")
        || compact.contains("-moz-binding:")
        || compact.contains("image-set(")
        || compact.contains("-webkit-image-set(")
        || compact.contains("cross-fade(")
        || compact.contains("src(")
        || compact.contains("data:")
        || compact.contains("http://")
        || compact.contains("https://")
        || compact.contains("file://")
        || compact.contains("ftp://")
        || compact.contains("url(//")
        || has_non_fragment_css_url(&compact)
    {
        return String::new();
    }
    css.to_owned()
}

fn is_safe_svg_paint_attr_value(val: &str) -> bool {
    let normalized = normalize_css_for_inspection(val);
    let compact: String = normalized
        .to_ascii_lowercase()
        .chars()
        .filter(|c| !c.is_whitespace() && !c.is_control())
        .collect();
    if contains_external_uri(&compact)
        || compact.contains("javascript:")
        || compact.contains("data:")
    {
        return false;
    }
    !has_non_fragment_css_url(&compact)
}

fn is_allowed_svg_attr(alower: &str) -> bool {
    ALLOWED_SVG_ATTRS.contains(&alower)
        || alower.starts_with("aria-")
        || alower.starts_with("data-")
}

fn reconstruct_svg_node(
    node: Node<'_, '_>,
    out: &mut String,
    options: &DisarmOptions,
    actions: &mut Vec<DisarmAction>,
    depth: usize,
) {
    if depth > options.xml_options.max_depth {
        return;
    }
    match node.node_type() {
        NodeType::Element => {
            let local = node.tag_name().name();
            let lower = local.to_ascii_lowercase();
            if !ALLOWED_SVG_ELEMENTS.contains(&lower.as_str()) {
                actions.push(DisarmAction {
                    kind: DisarmActionKind::Stripped,
                    rule_id: "CDR-SVG-ELEMENT".into(),
                    location: Some(local.to_owned()),
                    detail: format!("stripped disallowed SVG element <{local}>"),
                });
                return;
            }

            out.push('<');
            out.push_str(local);
            if lower == "svg" {
                out.push_str(r#" xmlns="http://www.w3.org/2000/svg""#);
            }

            let mut emitted_href = false;
            for attr in node.attributes() {
                let aname = attr.name();
                let alower = aname.to_ascii_lowercase();
                let aval = attr.value();
                if alower.starts_with("on") {
                    actions.push(DisarmAction {
                        kind: DisarmActionKind::Stripped,
                        rule_id: "CDR-SVG-EVENT".into(),
                        location: Some(local.to_owned()),
                        detail: format!("stripped SVG event attribute @{aname}"),
                    });
                    continue;
                }
                if attr.namespace() == Some(XML_NS) && alower == "base" {
                    actions.push(DisarmAction {
                        kind: DisarmActionKind::Stripped,
                        rule_id: "CDR-SVG-ATTR".into(),
                        location: Some(local.to_owned()),
                        detail: "stripped xml:base attribute from SVG".into(),
                    });
                    continue;
                }
                if matches!(alower.as_str(), "href" | "src" | "action" | "formaction")
                    || (attr.namespace() == Some(XLINK_NS) && alower == "href")
                {
                    if !is_safe_svg_uri(&lower, aval) {
                        actions.push(DisarmAction {
                            kind: DisarmActionKind::Stripped,
                            rule_id: "CDR-SVG-URI".into(),
                            location: Some(local.to_owned()),
                            detail: format!("stripped unsafe SVG URI attribute @{aname}"),
                        });
                        continue;
                    }
                    if !emitted_href {
                        let _ = write!(out, r#" href="{}""#, escape_xml(aval));
                        emitted_href = true;
                    }
                    continue;
                }
                if alower == "style" {
                    let safe = sanitize_svg_css(aval);
                    if safe.is_empty() && !aval.trim().is_empty() {
                        actions.push(DisarmAction {
                            kind: DisarmActionKind::Stripped,
                            rule_id: "CDR-SVG-CSS".into(),
                            location: Some(local.to_owned()),
                            detail: "stripped unsafe inline SVG style".into(),
                        });
                        continue;
                    }
                    let _ = write!(out, r#" style="{}""#, escape_xml(&safe));
                    continue;
                }
                if !is_allowed_svg_attr(&alower) {
                    actions.push(DisarmAction {
                        kind: DisarmActionKind::Stripped,
                        rule_id: "CDR-SVG-ATTR".into(),
                        location: Some(local.to_owned()),
                        detail: format!("stripped non-allowlisted SVG attribute @{aname}"),
                    });
                    continue;
                }
                if matches!(
                    alower.as_str(),
                    "fill"
                        | "stroke"
                        | "filter"
                        | "clip-path"
                        | "mask"
                        | "marker-start"
                        | "marker-mid"
                        | "marker-end"
                ) && !is_safe_svg_paint_attr_value(aval)
                {
                    actions.push(DisarmAction {
                        kind: DisarmActionKind::Stripped,
                        rule_id: "CDR-SVG-URI".into(),
                        location: Some(local.to_owned()),
                        detail: format!("stripped external URI reference in @{aname}"),
                    });
                    continue;
                }
                let _ = write!(out, r#" {aname}="{}""#, escape_xml(aval));
            }

            if lower == "style" {
                let text: String = node.children().filter_map(|c| c.text()).collect();
                let safe = sanitize_svg_css(&text);
                if safe.is_empty() && !text.trim().is_empty() {
                    actions.push(DisarmAction {
                        kind: DisarmActionKind::Stripped,
                        rule_id: "CDR-SVG-CSS".into(),
                        location: Some("style".into()),
                        detail: "stripped unsafe SVG <style> block".into(),
                    });
                }
                let _ = write!(out, ">{}</{local}>", escape_xml(&safe));
                return;
            }

            if !node.has_children() {
                out.push_str("/>");
                return;
            }
            out.push('>');
            for child in node.children() {
                reconstruct_svg_node(child, out, options, actions, depth + 1);
            }
            let _ = write!(out, "</{local}>");
        }
        NodeType::Text => {
            if let Some(t) = node.text() {
                out.push_str(&escape_xml(t));
            }
        }
        NodeType::Comment => {
            if options.strip_comments {
                actions.push(DisarmAction {
                    kind: DisarmActionKind::Stripped,
                    rule_id: "CDR-SVG-COMMENT".into(),
                    location: None,
                    detail: "stripped SVG comment".into(),
                });
            }
        }
        NodeType::PI | NodeType::Root => {}
    }
}

/// Disarm and repack a ZIP archive containing XML/XSL/SVG/HTML documents.
///
/// Validates all archive paths (rejecting Zip Slip), drops duplicate normalized entries and
/// disallowed file extensions, reconstructs XML/SVG entries via [`disarm_xml`] / [`disarm_svg`]
/// (and HTML entries via [`crate::sanitize_form_html`] when `xslt` is enabled), optionally
/// disarms 1-level nested ZIPs, and repacks clean entries into a fresh ZIP archive without
/// comments or extra fields.
#[cfg(feature = "zip")]
pub fn disarm_zip(zip_bytes: &[u8], options: &DisarmOptions) -> Result<DisarmedZip, GovXmlError> {
    let mut remaining_budget = crate::zip::MAX_TOTAL_BYTES;
    disarm_zip_inner(zip_bytes, options, 0, &mut remaining_budget)
}

#[cfg(feature = "zip")]
fn sniff_svg_entry(bytes: &[u8]) -> bool {
    let head = crate::xml_util::sniff_head(bytes, 4096);
    crate::xml_util::sniff_root_tag_and_ns(&head)
        .is_some_and(|(tag, ns)| tag.eq_ignore_ascii_case("svg") || ns.as_deref() == Some(SVG_NS))
}

#[cfg(feature = "zip")]
fn looks_like_html_entry(bytes: &[u8]) -> bool {
    let head = crate::xml_util::sniff_head(bytes, 4096);
    let trimmed = head.trim_start().to_ascii_lowercase();
    trimmed.starts_with("<!doctype html")
        || trimmed.starts_with("<html")
        || trimmed.starts_with("<script")
        || trimmed.starts_with("<iframe")
}

#[cfg(feature = "zip")]
fn disarm_zip_inner(
    zip_bytes: &[u8],
    options: &DisarmOptions,
    depth: usize,
    remaining_budget: &mut usize,
) -> Result<DisarmedZip, GovXmlError> {
    let input_sha256 = sha256_hex(zip_bytes);
    let audit_opts = XmlSecurityAuditOptions {
        max_bytes: options.xml_options.max_bytes,
        max_nodes: options.xml_options.max_nodes,
        ..XmlSecurityAuditOptions::default()
    };
    let input_audit = crate::audit_zip_security_with_options(zip_bytes, &audit_opts);
    let archive = crate::zip::ZipArchive::open(zip_bytes)?;

    let mut actions = Vec::new();
    let mut seen_paths: BTreeSet<String> = BTreeSet::new();
    let mut blocked_entries = Vec::new();
    let mut clean_entries: Vec<(String, Vec<u8>)> = Vec::new();
    let mut signature_present = false;

    for entry in archive.entries() {
        let name = entry.name.clone();
        if !seen_paths.insert(name.clone()) {
            blocked_entries.push(name.clone());
            actions.push(DisarmAction {
                kind: DisarmActionKind::Blocked,
                rule_id: "CDR-ZIP-DUPLICATE".into(),
                location: Some(name),
                detail: "dropped duplicate normalized ZIP entry path".into(),
            });
            continue;
        }

        let ext = name
            .rsplit('.')
            .next()
            .filter(|e| *e != name && !e.contains('/'))
            .map(|e| e.to_ascii_lowercase())
            .unwrap_or_default();

        let is_nested_zip = ext == "zip";
        if is_nested_zip {
            if !options.allow_nested_zip || depth >= 1 {
                blocked_entries.push(name.clone());
                actions.push(DisarmAction {
                    kind: DisarmActionKind::Blocked,
                    rule_id: "CDR-ZIP-NESTED".into(),
                    location: Some(name),
                    detail: "blocked nested ZIP archive".into(),
                });
                continue;
            }
            let Some(nested_raw) = archive.read_entry_with_budget(&name, remaining_budget)? else {
                continue;
            };
            let nested = disarm_zip_inner(&nested_raw, options, depth + 1, remaining_budget)?;
            signature_present |= nested.report.signature_present;
            for act in nested.report.actions {
                actions.push(DisarmAction {
                    location: Some(match act.location {
                        Some(loc) => format!("{name}!{loc}"),
                        None => name.clone(),
                    }),
                    ..act
                });
            }
            clean_entries.push((name, nested.bytes));
            continue;
        }

        if let Some(ref allowlist) = options.allowed_zip_extensions
            && !allowlist.iter().any(|allowed| allowed == &ext)
        {
            blocked_entries.push(name.clone());
            actions.push(DisarmAction {
                kind: DisarmActionKind::Blocked,
                rule_id: "CDR-ZIP-DISALLOWED-EXT".into(),
                location: Some(name),
                detail: format!("blocked disallowed file extension `.{ext}`"),
            });
            continue;
        }

        let Some(raw) = archive.read_entry_with_budget(&name, remaining_budget)? else {
            continue;
        };

        // Content-sniff disguised archives, PDFs, SVG, HTML, and XML regardless of extension.
        if crate::zip::is_zip_bytes(&raw) {
            blocked_entries.push(name.clone());
            actions.push(DisarmAction {
                kind: DisarmActionKind::Blocked,
                rule_id: "CDR-ZIP-HIDDEN-ARCHIVE".into(),
                location: Some(name),
                detail: "blocked disguised ZIP archive entry".into(),
            });
            continue;
        }
        if options.profile == DisarmProfile::Strict && raw.starts_with(b"%PDF-") {
            blocked_entries.push(name.clone());
            actions.push(DisarmAction {
                kind: DisarmActionKind::Blocked,
                rule_id: "CDR-ZIP-DISALLOWED-PDF".into(),
                location: Some(name),
                detail: "blocked active PDF entry under strict CDR profile".into(),
            });
            continue;
        }

        let is_svg_content = ext == "svg" || sniff_svg_entry(&raw);
        let is_html_content =
            matches!(ext.as_str(), "html" | "htm" | "xhtml") || looks_like_html_entry(&raw);
        let is_xml_ext = matches!(
            ext.as_str(),
            "xml" | "xsl" | "xslt" | "xsd" | "gml" | "kml" | "gpx" | "landxml" | "xtx" | "xbrl"
        );

        if is_svg_content {
            match disarm_svg(&raw, options) {
                Ok(d) => {
                    signature_present |= d.report.signature_present;
                    for act in d.report.actions {
                        actions.push(DisarmAction {
                            location: Some(match act.location {
                                Some(loc) => format!("{name}:{loc}"),
                                None => name.clone(),
                            }),
                            ..act
                        });
                    }
                    clean_entries.push((name, d.xml.into_bytes()));
                }
                Err(err) => {
                    blocked_entries.push(name.clone());
                    actions.push(DisarmAction {
                        kind: DisarmActionKind::Blocked,
                        rule_id: "CDR-ZIP-UNSAFE-XML".into(),
                        location: Some(name),
                        detail: format!("blocked unsafe SVG entry: {err}"),
                    });
                }
            }
        } else if is_html_content {
            #[cfg(feature = "xslt")]
            {
                let decoded = crate::xml_util::decode_xml_bytes(&raw);
                let sanitized =
                    crate::sandbox::sanitize_form_html(&decoded, &crate::SandboxOptions::strict());
                if sanitized.stripped_elements > 0 || sanitized.stripped_attributes > 0 {
                    actions.push(DisarmAction {
                        kind: DisarmActionKind::Stripped,
                        rule_id: "CDR-ZIP-HTML-SANITIZE".into(),
                        location: Some(name.clone()),
                        detail: format!(
                            "sanitized HTML entry (stripped {} elements, {} attributes)",
                            sanitized.stripped_elements, sanitized.stripped_attributes
                        ),
                    });
                }
                clean_entries.push((name, sanitized.html.into_bytes()));
            }
            #[cfg(not(feature = "xslt"))]
            {
                blocked_entries.push(name.clone());
                actions.push(DisarmAction {
                    kind: DisarmActionKind::Blocked,
                    rule_id: "CDR-ZIP-UNSANITIZED-HTML".into(),
                    location: Some(name),
                    detail: "blocked HTML entry because HTML sandbox feature is disabled".into(),
                });
            }
        } else if is_xml_ext || crate::xml_util::looks_like_xml(&raw) {
            match disarm_xml(&raw, options) {
                Ok(d) => {
                    signature_present |= d.report.signature_present;
                    for act in d.report.actions {
                        actions.push(DisarmAction {
                            location: Some(match act.location {
                                Some(loc) => format!("{name}:{loc}"),
                                None => name.clone(),
                            }),
                            ..act
                        });
                    }
                    clean_entries.push((name, d.xml.into_bytes()));
                }
                Err(err) => {
                    blocked_entries.push(name.clone());
                    actions.push(DisarmAction {
                        kind: DisarmActionKind::Blocked,
                        rule_id: "CDR-ZIP-UNSAFE-XML".into(),
                        location: Some(name),
                        detail: format!("blocked unsafe XML entry: {err}"),
                    });
                }
            }
        } else if ext == "css" {
            let decoded = crate::xml_util::decode_xml_bytes(&raw);
            let safe = sanitize_svg_css(&decoded);
            if safe.is_empty() && !decoded.trim().is_empty() {
                actions.push(DisarmAction {
                    kind: DisarmActionKind::Stripped,
                    rule_id: "CDR-ZIP-CSS".into(),
                    location: Some(name.clone()),
                    detail: "stripped unsafe CSS entry".into(),
                });
            }
            clean_entries.push((name, safe.into_bytes()));
        } else {
            clean_entries.push((name, raw));
        }
    }

    let retained_entries: Vec<String> = clean_entries.iter().map(|(n, _)| n.clone()).collect();
    let repacked = build_clean_zip(&clean_entries)?;
    let output_sha256 = sha256_hex(&repacked);
    let output_audit = crate::audit_zip_security_with_options(&repacked, &audit_opts);
    let stripped_count = actions
        .iter()
        .filter(|a| a.kind == DisarmActionKind::Stripped)
        .count();
    let rewritten_count = actions
        .iter()
        .filter(|a| {
            matches!(
                a.kind,
                DisarmActionKind::Rewritten | DisarmActionKind::Normalized
            )
        })
        .count();

    Ok(DisarmedZip {
        bytes: repacked.clone(),
        retained_entries,
        report: DisarmReport {
            profile: options.profile,
            engine_version: env!("CARGO_PKG_VERSION").to_owned(),
            input_bytes: zip_bytes.len(),
            output_bytes: repacked.len(),
            input_sha256,
            output_sha256,
            input_audit,
            output_safe: output_audit.safe,
            signature_present,
            signature_invalidated: signature_present,
            actions,
            stripped_count,
            rewritten_count,
            blocked_entries,
        },
    })
}

#[cfg(feature = "zip")]
fn build_clean_zip(entries: &[(String, Vec<u8>)]) -> Result<Vec<u8>, GovXmlError> {
    if entries.len() > u16::MAX as usize {
        return Err(GovXmlError::SizeLimit(
            "too many ZIP entries for standard ZIP archive".into(),
        ));
    }
    let mut out = Vec::new();
    let mut central_dir = Vec::new();

    for (name, body) in entries {
        let name_bytes = name.as_bytes();
        if name_bytes.len() > u16::MAX as usize || body.len() > u32::MAX as usize {
            return Err(GovXmlError::SizeLimit(format!(
                "ZIP entry `{name}` exceeds standard ZIP header limits"
            )));
        }
        let offset = u32::try_from(out.len())
            .map_err(|_| GovXmlError::SizeLimit("ZIP archive offset overflow".into()))?;
        let crc = crate::zip::crc32_ieee(body);
        let compressed = miniz_oxide::deflate::compress_to_vec(body, 6);
        let (method, payload): (u16, &[u8]) = if compressed.len() < body.len() {
            (8, &compressed)
        } else {
            (0, body.as_slice())
        };
        let comp_len = u32::try_from(payload.len())
            .map_err(|_| GovXmlError::SizeLimit("ZIP compressed size overflow".into()))?;
        let uncomp_len = body.len() as u32;
        let name_len = name_bytes.len() as u16;
        let flags: u16 = 0x0800; // UTF-8 filename flag

        // Local file header (30 bytes)
        out.extend_from_slice(&[0x50, 0x4B, 0x03, 0x04]);
        out.extend_from_slice(&20u16.to_le_bytes()); // version needed
        out.extend_from_slice(&flags.to_le_bytes());
        out.extend_from_slice(&method.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes()); // mod time
        out.extend_from_slice(&0u16.to_le_bytes()); // mod date
        out.extend_from_slice(&crc.to_le_bytes());
        out.extend_from_slice(&comp_len.to_le_bytes());
        out.extend_from_slice(&uncomp_len.to_le_bytes());
        out.extend_from_slice(&name_len.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes()); // extra len
        out.extend_from_slice(name_bytes);
        out.extend_from_slice(payload);

        // Central directory header (46 bytes)
        central_dir.extend_from_slice(&[0x50, 0x4B, 0x01, 0x02]);
        central_dir.extend_from_slice(&20u16.to_le_bytes()); // version made by
        central_dir.extend_from_slice(&20u16.to_le_bytes()); // version needed
        central_dir.extend_from_slice(&flags.to_le_bytes());
        central_dir.extend_from_slice(&method.to_le_bytes());
        central_dir.extend_from_slice(&0u16.to_le_bytes()); // mod time
        central_dir.extend_from_slice(&0u16.to_le_bytes()); // mod date
        central_dir.extend_from_slice(&crc.to_le_bytes());
        central_dir.extend_from_slice(&comp_len.to_le_bytes());
        central_dir.extend_from_slice(&uncomp_len.to_le_bytes());
        central_dir.extend_from_slice(&name_len.to_le_bytes());
        central_dir.extend_from_slice(&0u16.to_le_bytes()); // extra len
        central_dir.extend_from_slice(&0u16.to_le_bytes()); // comment len
        central_dir.extend_from_slice(&0u16.to_le_bytes()); // disk start
        central_dir.extend_from_slice(&0u16.to_le_bytes()); // internal attrs
        central_dir.extend_from_slice(&0u32.to_le_bytes()); // external attrs
        central_dir.extend_from_slice(&offset.to_le_bytes());
        central_dir.extend_from_slice(name_bytes);
    }

    let cd_offset = u32::try_from(out.len())
        .map_err(|_| GovXmlError::SizeLimit("ZIP central directory offset overflow".into()))?;
    let cd_size = u32::try_from(central_dir.len())
        .map_err(|_| GovXmlError::SizeLimit("ZIP central directory size overflow".into()))?;
    let count = entries.len() as u16;

    out.extend_from_slice(&central_dir);
    // End of central directory record (22 bytes)
    out.extend_from_slice(&[0x50, 0x4B, 0x05, 0x06]);
    out.extend_from_slice(&0u16.to_le_bytes()); // disk number
    out.extend_from_slice(&0u16.to_le_bytes()); // cd disk
    out.extend_from_slice(&count.to_le_bytes());
    out.extend_from_slice(&count.to_le_bytes());
    out.extend_from_slice(&cd_size.to_le_bytes());
    out.extend_from_slice(&cd_offset.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes()); // comment len

    Ok(out)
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
