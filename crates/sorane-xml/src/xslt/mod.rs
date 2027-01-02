// SPDX-License-Identifier: MIT OR Apache-2.0

//! Pluggable XSLT transformation trait and pure-Rust XSLT 1.0 engine.

pub mod engine;
pub mod serialize;
pub mod xpath;

use std::collections::BTreeMap;

use crate::error::GovXmlError;

pub use engine::PureRustXslt1Engine;

/// Host-provided resolver for relative in-package XSL resources (`xsl:include` / `xsl:import`).
pub trait ResourceResolver {
    /// Read a UTF-8 resource at a normalized relative path inside the package.
    fn resolve_utf8(&self, rel_path: &str) -> Result<Option<String>, GovXmlError>;
}

/// In-memory [`ResourceResolver`] backed by normalized relative paths.
#[derive(Debug, Clone, Default)]
pub struct MemoryResourceResolver {
    files: BTreeMap<String, String>,
}

impl MemoryResourceResolver {
    /// Create an empty in-memory resource resolver.
    pub fn new() -> Self {
        Self::default()
    }

    /// Insert or replace a resource at a relative path (backslashes normalized to `/`).
    pub fn insert(&mut self, path: impl Into<String>, content: impl Into<String>) {
        let key = path.into().replace('\\', "/");
        self.files.insert(key, content.into());
    }

    /// Return all registered resource paths in sorted order.
    pub fn paths(&self) -> impl Iterator<Item = &str> {
        self.files.keys().map(String::as_str)
    }

    /// Look up a resource by exact path or, if absent, unique case-insensitive basename.
    pub fn get_exact_or_basename(&self, path: &str) -> Option<(&str, &str)> {
        if let Some((k, v)) = self.files.get_key_value(path) {
            return Some((k.as_str(), v.as_str()));
        }
        let target_base = path
            .replace('\\', "/")
            .rsplit('/')
            .next()
            .unwrap_or(path)
            .to_ascii_lowercase();
        let mut iter = self.files.iter().filter(|(k, _)| {
            k.rsplit('/')
                .next()
                .unwrap_or(k.as_str())
                .to_ascii_lowercase()
                == target_base
        });
        let first = iter.next()?;
        if iter.next().is_some() {
            return None;
        }
        Some((first.0.as_str(), first.1.as_str()))
    }
}

impl ResourceResolver for MemoryResourceResolver {
    fn resolve_utf8(&self, rel_path: &str) -> Result<Option<String>, GovXmlError> {
        let norm = normalize_rel_path("", rel_path)?;
        Ok(self.files.get(&norm).cloned())
    }
}

/// Resolve and normalize a relative href against `base_dir`, rejecting URI schemes,
/// control characters, and percent-encoded or literal `..` escapes.
pub fn normalize_rel_path(base_dir: &str, href: &str) -> Result<String, GovXmlError> {
    let raw = href.trim();
    if raw.is_empty() {
        return Err(GovXmlError::Xslt("empty relative resource path".into()));
    }
    let raw_no_frag = raw.split('#').next().unwrap_or(raw);
    let raw_no_query = raw_no_frag.split('?').next().unwrap_or(raw_no_frag);

    // Decode ASCII percent-escapes (up to two passes) so obfuscated traversal
    // (`%2e%2e%2f`, `%252e%252e%252f`, `%5c`), NUL bytes (`%00`), or encoded schemes
    // (`http%3a%2f%2f`) cannot bypass path normalization. Non-ASCII UTF-8 percent sequences
    // remain intact.
    let decoded_once = crate::xml_util::decode_percent_ascii_for_check(raw_no_query);
    let decoded_twice = crate::xml_util::decode_percent_ascii_for_check(&decoded_once);

    // Reject percent-encoded path delimiters or dots (`%2e`, `%2f`, `%5c` at single or double
    // encoding depth), which are never emitted for RFC 3986 unreserved `.` or valid path segments
    // and indicate path-traversal obfuscation even inside subdirectories.
    if has_percent_encoded_path_syntax(raw_no_query)
        || has_percent_encoded_path_syntax(&decoded_once)
    {
        return Err(GovXmlError::Xslt(format!(
            "percent-encoded path delimiter or dot segment rejected: '{href}'"
        )));
    }

    let normalized = normalize_rel_path_single(base_dir, &decoded_once, href)?;
    if decoded_twice != decoded_once {
        // Also ensure a second decode pass cannot smuggle schemes, absolute paths,
        // control characters, or traversal escapes.
        let _ = normalize_rel_path_single(base_dir, &decoded_twice, href)?;
    }
    Ok(normalized)
}

fn has_percent_encoded_path_syntax(s: &str) -> bool {
    let lower = s.to_ascii_lowercase();
    lower.contains("%2e") || lower.contains("%2f") || lower.contains("%5c")
}

fn normalize_rel_path_single(
    base_dir: &str,
    candidate: &str,
    orig_href: &str,
) -> Result<String, GovXmlError> {
    if candidate.chars().any(char::is_control) {
        return Err(GovXmlError::Xslt(format!(
            "control character in resource path: '{orig_href}'"
        )));
    }
    let slash_norm = candidate.replace('\\', "/");
    if slash_norm.starts_with('/') {
        return Err(GovXmlError::Xslt(format!(
            "absolute resource path rejected: '{orig_href}'"
        )));
    }
    if let Some((scheme, _)) = slash_norm.split_once(':')
        && !scheme.is_empty()
        && scheme
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.'))
    {
        return Err(GovXmlError::Xslt(format!(
            "external URI scheme rejected in resource path: '{orig_href}'"
        )));
    }

    let base_norm = base_dir.replace('\\', "/");
    let mut stack: Vec<&str> = Vec::new();
    for seg in base_norm.split('/') {
        if !seg.is_empty() && seg != "." {
            stack.push(seg);
        }
    }
    for seg in slash_norm.split('/') {
        match seg {
            "" | "." => {}
            ".." => {
                if stack.pop().is_none() {
                    return Err(GovXmlError::Xslt(format!(
                        "resource path escapes package root: '{orig_href}'"
                    )));
                }
            }
            other => {
                if other.chars().any(char::is_control) {
                    return Err(GovXmlError::Xslt(format!(
                        "control character in resource path: '{orig_href}'"
                    )));
                }
                stack.push(other);
            }
        }
    }
    if stack.is_empty() {
        return Err(GovXmlError::Xslt(format!(
            "empty normalized resource path: '{orig_href}'"
        )));
    }
    let joined = stack.join("/");
    if let Some((scheme, _)) = joined.split_once(':')
        && !scheme.is_empty()
        && scheme
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.'))
    {
        return Err(GovXmlError::Xslt(format!(
            "external URI scheme or drive prefix rejected in normalized resource path: '{orig_href}'"
        )));
    }
    Ok(joined)
}

/// Resource and safety limits for XSLT execution.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct XsltOptions {
    /// Maximum template/include recursion depth.
    pub max_depth: usize,
    /// Maximum instruction evaluation steps before aborting.
    pub max_steps: usize,
    /// Maximum serialized output size in bytes.
    pub max_output_bytes: usize,
    /// Whether XPath `document()` is allowed (always disabled in the built-in pure-Rust engine).
    pub allow_document_fn: bool,
}

impl Default for XsltOptions {
    fn default() -> Self {
        Self {
            max_depth: 64,
            max_steps: 200_000,
            max_output_bytes: 8 * 1024 * 1024,
            allow_document_fn: false,
        }
    }
}

/// Serialization format produced by an XSLT stylesheet.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OutputMethod {
    /// HTML 4/5 serialization (void tags without closing tag, non-void empty tags explicitly closed).
    Html,
    /// Well-formed XML serialization.
    Xml,
    /// Plain text output.
    Text,
}

/// Output returned by an [`XsltEngine`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct XsltOutput {
    /// Serialized transformed output.
    pub content: String,
    /// Effective output method used for serialization.
    pub method: OutputMethod,
    /// Non-fatal diagnostics (for example, unsupported optional instructions skipped).
    pub warnings: Vec<String>,
}

/// Abstraction over an XSLT transformation backend.
///
/// Hosts may plug in [`PureRustXslt1Engine`], a platform engine (e.g., MSXML on Windows),
/// or a WASM/test double without changing callers.
pub trait XsltEngine {
    /// Transform `xml` using stylesheet `xsl` and an optional in-package [`ResourceResolver`].
    fn transform(
        &self,
        xml: &str,
        xsl: &str,
        resolver: Option<&dyn ResourceResolver>,
        options: &XsltOptions,
    ) -> Result<XsltOutput, GovXmlError>;
}
