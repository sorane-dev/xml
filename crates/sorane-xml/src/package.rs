// SPDX-License-Identifier: MIT OR Apache-2.0

//! Standalone XML+XSL and official ZIP package rendering orchestration.

use crate::{
    error::GovXmlError,
    ir::{DocKind, GovDocument, PackageEntry},
    sandbox::{SandboxOptions, SanitizedHtml, sanitize_form_html},
    xml_util::decode_xml_bytes,
    xslt::{ResourceResolver, XsltEngine, XsltOptions},
};

#[cfg(feature = "zip")]
use crate::{
    formats,
    xml_util::extract_stylesheet_href,
    xslt::{MemoryResourceResolver, normalize_rel_path},
};

/// Single official document rendered via XSLT (or fallback structured HTML summary).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RenderedFormDocument {
    /// Virtual path inside the package (or `"document.xml"` for standalone input).
    pub path: String,
    /// Human-readable title extracted from the XML summary.
    pub title: String,
    /// Detected document classification.
    pub doc_kind: DocKind,
    /// Stylesheet path applied, if any.
    pub stylesheet_used: Option<String>,
    /// True when rendered via the [`XsltEngine`]; false when falling back to summary HTML.
    pub rendered_via_xslt: bool,
    /// Sanitized HTML output.
    pub sanitized_html: SanitizedHtml,
    /// Structured summary metadata and fields.
    pub summary: GovDocument,
    /// Non-fatal diagnostics (missing XSL, fallback notices, etc.).
    pub diagnostics: Vec<String>,
}

/// Complete official document ZIP package rendered into sanitized HTML forms.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RenderedPackage {
    /// Rendered XML documents in deterministic sorted path order.
    pub documents: Vec<RenderedFormDocument>,
    /// Inventory of all files discovered inside the package.
    pub package_entries: Vec<PackageEntry>,
    /// Package-level diagnostics.
    pub diagnostics: Vec<String>,
}

/// Transform a single XML document using an explicit XSL stylesheet and sanitize the HTML output.
pub fn render_xml_with_xsl(
    xml_bytes: &[u8],
    xsl_bytes: &[u8],
    resolver: Option<&dyn ResourceResolver>,
    engine: &dyn XsltEngine,
    xslt_opts: &XsltOptions,
    sandbox_opts: &SandboxOptions,
) -> Result<RenderedFormDocument, GovXmlError> {
    render_xml_with_xsl_with_registry(
        xml_bytes,
        xsl_bytes,
        resolver,
        engine,
        xslt_opts,
        sandbox_opts,
        crate::registry::FormatRegistry::default_builtin(),
    )
}

/// Transform a single XML document using an explicit XSL stylesheet, summarizing XML with `registry`.
pub fn render_xml_with_xsl_with_registry(
    xml_bytes: &[u8],
    xsl_bytes: &[u8],
    resolver: Option<&dyn ResourceResolver>,
    engine: &dyn XsltEngine,
    xslt_opts: &XsltOptions,
    sandbox_opts: &SandboxOptions,
    registry: &crate::registry::FormatRegistry,
) -> Result<RenderedFormDocument, GovXmlError> {
    if xml_bytes.len() > crate::xml_util::DEFAULT_MAX_XML_BYTES {
        return Err(GovXmlError::SizeLimit(format!(
            "XML exceeds {} bytes",
            crate::xml_util::DEFAULT_MAX_XML_BYTES
        )));
    }
    if xsl_bytes.len() > crate::xml_util::DEFAULT_MAX_XML_BYTES {
        return Err(GovXmlError::SizeLimit(format!(
            "XSL stylesheet exceeds {} bytes",
            crate::xml_util::DEFAULT_MAX_XML_BYTES
        )));
    }
    let xml_text = decode_xml_bytes(xml_bytes);
    let xsl_text = decode_xml_bytes(xsl_bytes);
    let summary = registry.inspect(xml_bytes)?;
    let xslt_out = engine.transform(&xml_text, &xsl_text, resolver, xslt_opts)?;
    let sanitized_html = sanitize_form_html(&xslt_out.content, sandbox_opts);
    let mut diagnostics = xslt_out.warnings;
    diagnostics.retain(|w| !w.is_empty());

    Ok(RenderedFormDocument {
        path: "document.xml".into(),
        title: summary.title.clone(),
        doc_kind: summary.kind,
        stylesheet_used: summary.stylesheet_href.clone(),
        rendered_via_xslt: true,
        sanitized_html,
        summary,
        diagnostics,
    })
}

/// Open an official document ZIP package (including nested ZIPs), resolve each XML's
/// `<?xml-stylesheet?>` XSL, transform via `engine`, and sanitize the resulting HTML forms.
///
/// Missing stylesheets or XSLT errors degrade gracefully to structured summary HTML for the
/// affected XML entry while emitting a clear diagnostic.
#[cfg(feature = "zip")]
pub fn render_official_package(
    zip_bytes: &[u8],
    engine: &dyn XsltEngine,
    xslt_opts: &XsltOptions,
    sandbox_opts: &SandboxOptions,
) -> Result<RenderedPackage, GovXmlError> {
    render_official_package_with_registry(
        zip_bytes,
        engine,
        xslt_opts,
        sandbox_opts,
        crate::registry::FormatRegistry::default_builtin(),
    )
}

/// Open an official document ZIP package and inspect each XML entry through `registry`.
#[cfg(feature = "zip")]
pub fn render_official_package_with_registry(
    zip_bytes: &[u8],
    engine: &dyn XsltEngine,
    xslt_opts: &XsltOptions,
    sandbox_opts: &SandboxOptions,
    registry: &crate::registry::FormatRegistry,
) -> Result<RenderedPackage, GovXmlError> {
    let archive = crate::zip::ZipArchive::open(zip_bytes)?;
    let expanded = archive.expand_nested_zips(1)?;

    let mut package_entries = Vec::new();
    let mut resolver = MemoryResourceResolver::new();
    let mut xml_files = Vec::new();
    let mut link_targets = sandbox_opts.rewrite_package_links.clone();
    #[cfg(feature = "jp-gov")]
    let mut plateau_codelists = formats::plateau_citygml::PlateauCodelists::new();
    #[cfg(feature = "jp-gov")]
    let mut has_plateau_gml = false;

    for (path, bytes) in &expanded {
        let lower = path.to_ascii_lowercase();
        let is_xml = formats::egov::is_inspectable_xml_entry(&lower, bytes);
        let kind_hint = if is_xml {
            "xml"
        } else {
            formats::egov::classify_entry_kind(&lower)
        };
        package_entries.push(PackageEntry {
            path: path.clone(),
            size_bytes: bytes.len(),
            kind_hint: kind_hint.to_owned(),
        });
        if matches!(kind_hint, "xml" | "pdf" | "csv") {
            link_targets.insert(path.clone());
        }
        match kind_hint {
            "xsl" => {
                resolver.insert(path.clone(), decode_xml_bytes(bytes));
            }
            "xml" => {
                #[cfg(feature = "jp-gov")]
                if formats::plateau_citygml::is_plateau_codelist_xml(bytes) {
                    let _ = plateau_codelists.load_gml_dictionary(path, bytes);
                }
                #[cfg(feature = "jp-gov")]
                if formats::plateau_citygml::is_plateau_citygml_xml(bytes) {
                    has_plateau_gml = true;
                }
                xml_files.push((path.clone(), bytes));
            }
            _ => {}
        }
    }

    let mut documents = Vec::new();
    let mut pkg_diags = Vec::new();

    for (path, bytes) in xml_files {
        #[cfg(feature = "jp-gov")]
        if has_plateau_gml && formats::plateau_citygml::is_plateau_codelist_xml(bytes) {
            continue;
        }
        let base_dir = path.rsplit_once('/').map(|(dir, _)| dir).unwrap_or("");
        let xml_text = decode_xml_bytes(bytes);
        #[cfg(feature = "jp-gov")]
        let summary_res = if !plateau_codelists.is_empty()
            && formats::plateau_citygml::is_plateau_citygml_xml(bytes)
        {
            formats::plateau_citygml::inspect_with_codelists(bytes, Some(&plateau_codelists))
        } else {
            registry.inspect(bytes)
        };
        #[cfg(not(feature = "jp-gov"))]
        let summary_res = registry.inspect(bytes);
        let summary = match summary_res {
            Ok(doc) => doc,
            Err(err) => {
                pkg_diags.push(format!("'{path}' の解析に失敗しました: {err}"));
                continue;
            }
        };

        let mut per_doc_sandbox = sandbox_opts.clone();
        per_doc_sandbox.base_dir = base_dir.to_owned();
        per_doc_sandbox.rewrite_package_links = link_targets.clone();

        let xsl_href = extract_stylesheet_href(&xml_text);
        let resolved_xsl = xsl_href.as_deref().and_then(|href| {
            let exact = normalize_rel_path(base_dir, href).ok();
            if let Some(ref norm) = exact
                && let Some((k, v)) = resolver.get_exact_or_basename(norm)
            {
                return Some((k.to_owned(), v.to_owned()));
            }
            resolver
                .get_exact_or_basename(href)
                .map(|(k, v)| (k.to_owned(), v.to_owned()))
        });

        match resolved_xsl {
            Some((xsl_path, xsl_text)) => {
                let xsl_dir = xsl_path.rsplit_once('/').map(|(dir, _)| dir).unwrap_or("");
                let scoped = ScopedResolver {
                    base_dir: xsl_dir,
                    inner: &resolver,
                };
                match engine.transform(&xml_text, &xsl_text, Some(&scoped), xslt_opts) {
                    Ok(xslt_out) => {
                        let sanitized_html =
                            sanitize_form_html(&xslt_out.content, &per_doc_sandbox);
                        documents.push(RenderedFormDocument {
                            path,
                            title: summary.title.clone(),
                            doc_kind: summary.kind,
                            stylesheet_used: Some(xsl_path),
                            rendered_via_xslt: true,
                            sanitized_html,
                            summary,
                            diagnostics: xslt_out.warnings,
                        });
                    }
                    Err(err) => {
                        let diag = format!(
                            "XSLT 変換に失敗したためサマリ表示にフォールバックしました ({xsl_path}): {err}"
                        );
                        let fallback = sanitize_form_html(&summary.to_html(), &per_doc_sandbox);
                        documents.push(RenderedFormDocument {
                            path,
                            title: summary.title.clone(),
                            doc_kind: summary.kind,
                            stylesheet_used: Some(xsl_path),
                            rendered_via_xslt: false,
                            sanitized_html: fallback,
                            summary,
                            diagnostics: vec![diag],
                        });
                    }
                }
            }
            None => {
                let diag = match xsl_href {
                    Some(href) => format!(
                        "参照スタイルシート '{href}' がパッケージ内に見つからないためサマリ表示にフォールバックしました。"
                    ),
                    None => "<?xml-stylesheet?> 宣言がないためサマリ表示を使用しました。".into(),
                };
                let fallback = sanitize_form_html(&summary.to_html(), &per_doc_sandbox);
                documents.push(RenderedFormDocument {
                    path,
                    title: summary.title.clone(),
                    doc_kind: summary.kind,
                    stylesheet_used: None,
                    rendered_via_xslt: false,
                    sanitized_html: fallback,
                    summary,
                    diagnostics: vec![diag],
                });
            }
        }
    }

    Ok(RenderedPackage {
        documents,
        package_entries,
        diagnostics: pkg_diags,
    })
}

#[cfg(feature = "zip")]
struct ScopedResolver<'a> {
    base_dir: &'a str,
    inner: &'a MemoryResourceResolver,
}

#[cfg(feature = "zip")]
impl ResourceResolver for ScopedResolver<'_> {
    fn resolve_utf8(&self, rel_path: &str) -> Result<Option<String>, GovXmlError> {
        if let Ok(scoped) = normalize_rel_path(self.base_dir, rel_path)
            && let Some((_, content)) = self.inner.get_exact_or_basename(&scoped)
        {
            return Ok(Some(content.to_owned()));
        }
        let norm = normalize_rel_path("", rel_path)?;
        Ok(self
            .inner
            .get_exact_or_basename(&norm)
            .map(|(_, content)| content.to_owned()))
    }
}
