// SPDX-License-Identifier: MIT OR Apache-2.0

//! Adapter implementing `sorane_mark::FenceRenderer` for Japanese official XML code fences.

use sorane_mark::{FenceContext, FenceError, FenceRenderer};

use crate::{error::GovXmlError, ir::GovDocument, registry::FormatRegistry, xml_util::escape_html};

#[cfg(feature = "xslt")]
use crate::{
    sandbox::{SandboxOptions, build_sandboxed_iframe_tag, sanitize_form_html},
    xml_util::{decode_xml_bytes, extract_stylesheet_href},
    xslt::{PureRustXslt1Engine, ResourceResolver, XsltEngine, XsltOptions, normalize_rel_path},
};

/// Fence languages recognized by [`GovXmlFenceRenderer`].
pub const SUPPORTED_FENCE_LANGUAGES: &[&str] = &[
    "gov-xml",
    "egov-xml",
    "egov-notice",
    "etax",
    "eltax",
    "tax-deduction",
    "kojo-xml",
    "moj-touki",
    "touki-xml",
    "moj-map",
    "chizu-xml",
    "myna-xml",
    "fhir-xml",
    "jp-fhir",
    "pmda-xml",
    "packins-xml",
    "jp-pint",
    "peppol-ubl",
    "ubl-xml",
    "jma-xml",
    "l-alert",
    "cap-xml",
    "egov-law-xml",
    "law-xml",
    "jpo-xml",
    "edinet-xbrl",
    "xbrl-xml",
    "ixbrl",
    "iso20022",
    "zengin-xml",
    "boring-xml",
    "kunijiban",
    "cals-xml",
    "landxml",
    "j-landxml",
    "gsi-gml",
    "fgd-gml",
    "ksj-gml",
    "citygml",
    "plateau-gml",
    "kml",
    "kml-xml",
    "gpx-xml",
];

/// Custom [`sorane_mark::FenceRenderer`] that renders Japanese official XML fences as
/// structured HTML tables, summary SVGs, rendered Markdown, escaped source, or (with the
/// `xslt` feature) sandboxed XSLT-transformed HTML forms.
pub struct GovXmlFenceRenderer<'a> {
    registry: Option<&'a FormatRegistry>,
    #[cfg(feature = "xslt")]
    resolver: Option<&'a dyn ResourceResolver>,
    #[cfg(feature = "xslt")]
    engine: Option<&'a dyn XsltEngine>,
    #[cfg(feature = "xslt")]
    xslt_options: XsltOptions,
}

impl Default for GovXmlFenceRenderer<'_> {
    fn default() -> Self {
        Self::new()
    }
}

impl<'a> GovXmlFenceRenderer<'a> {
    /// Create a default [`GovXmlFenceRenderer`].
    pub const fn new() -> Self {
        Self {
            registry: None,
            #[cfg(feature = "xslt")]
            resolver: None,
            #[cfg(feature = "xslt")]
            engine: None,
            #[cfg(feature = "xslt")]
            xslt_options: XsltOptions {
                max_depth: 64,
                max_steps: 200_000,
                max_output_bytes: 8 * 1024 * 1024,
                allow_document_fn: false,
            },
        }
    }

    /// Override the [`FormatRegistry`] used to recognize fence languages and inspect XML payloads.
    pub fn with_registry(mut self, registry: &'a FormatRegistry) -> Self {
        self.registry = Some(registry);
        self
    }

    /// Attach an in-package [`ResourceResolver`] used by `layout=form` to load `.xsl` files.
    #[cfg(feature = "xslt")]
    pub fn with_resolver(mut self, resolver: &'a dyn ResourceResolver) -> Self {
        self.resolver = Some(resolver);
        self
    }

    /// Override the [`XsltEngine`] used by `layout=form` (defaults to [`PureRustXslt1Engine`]).
    #[cfg(feature = "xslt")]
    pub fn with_xslt_engine(mut self, engine: &'a dyn XsltEngine) -> Self {
        self.engine = Some(engine);
        self
    }

    /// Override XSLT safety/resource limits used by `layout=form`.
    #[cfg(feature = "xslt")]
    pub fn with_xslt_options(mut self, options: XsltOptions) -> Self {
        self.xslt_options = options;
        self
    }

    fn active_registry(&self) -> &FormatRegistry {
        self.registry
            .unwrap_or_else(|| FormatRegistry::default_builtin())
    }
}

impl FenceRenderer for GovXmlFenceRenderer<'_> {
    fn cache_key(&self, ctx: &FenceContext<'_>) -> Option<String> {
        let lang = ctx.language.trim().to_ascii_lowercase();
        if !self.active_registry().supports_fence_language(&lang) {
            return None;
        }
        #[cfg(feature = "xslt")]
        {
            let layout = parse_attr(ctx.info, "layout")
                .unwrap_or("table")
                .to_ascii_lowercase();
            if layout == "form" && (self.resolver.is_some() || self.engine.is_some()) {
                return None;
            }
        }
        self.active_registry()
            .config_fingerprint()
            .map(|fp| format!("sorane-gov-xml-v1:{fp}"))
    }

    fn render_fence(&mut self, ctx: &FenceContext<'_>) -> Option<Result<String, FenceError>> {
        let lang = ctx.language.trim().to_ascii_lowercase();
        if !self.active_registry().supports_fence_language(&lang) {
            return None;
        }
        Some(self.render_inner(&lang, ctx.info, ctx.source))
    }
}

impl GovXmlFenceRenderer<'_> {
    fn render_inner(&self, lang: &str, info: &str, source: &str) -> Result<String, FenceError> {
        let err_map = |e: GovXmlError| FenceError {
            language: lang.to_owned(),
            message: e.to_string(),
        };

        let layout = parse_attr(info, "layout")
            .unwrap_or("table")
            .to_ascii_lowercase();
        let include_source = matches!(parse_attr(info, "source"), Some("full"));

        let mut html = match layout.as_str() {
            "source" => format!(
                r#"<pre class="sorane-gov-source"><code class="language-xml">{}</code></pre>"#,
                escape_html(source)
            ),
            "table" => {
                let doc = self.inspect_for_lang(lang, source).map_err(err_map)?;
                doc.to_html()
            }
            "svg" => {
                let doc = self.inspect_for_lang(lang, source).map_err(err_map)?;
                format!(
                    r#"<figure class="sorane-gov-svg">{}</figure>"#,
                    doc.to_summary_svg()
                )
            }
            "markdown" => {
                let doc = self.inspect_for_lang(lang, source).map_err(err_map)?;
                let md = doc.to_markdown();
                let rendered = sorane_mark::render(&md, &sorane_mark::RenderOptions::default())
                    .map_err(|e| FenceError {
                        language: lang.to_owned(),
                        message: e.to_string(),
                    })?;
                rendered.html
            }
            "form" => self.render_form(lang, info, source).map_err(err_map)?,
            other => {
                return Err(FenceError {
                    language: lang.to_owned(),
                    message: format!(
                        "unsupported layout '{other}' (expected table, svg, markdown, form, or source)"
                    ),
                });
            }
        };

        if include_source && layout != "source" {
            html.push_str(&format!(
                r#"<details class="sorane-gov-source-disclosure"><summary>Source (XML)</summary><pre><code class="language-xml">{}</code></pre></details>"#,
                escape_html(source)
            ));
        }

        Ok(html)
    }

    fn inspect_for_lang(&self, lang: &str, source: &str) -> Result<GovDocument, GovXmlError> {
        self.active_registry()
            .inspect_for_fence(lang, source.as_bytes())
    }

    #[cfg(feature = "xslt")]
    fn render_form(&self, lang: &str, info: &str, source: &str) -> Result<String, GovXmlError> {
        let doc = self.inspect_for_lang(lang, source)?;
        let xsl_href = parse_attr(info, "xsl")
            .map(str::to_owned)
            .or_else(|| extract_stylesheet_href(source));
        let Some(href) = xsl_href else {
            return Ok(doc.to_html());
        };
        let Some(resolver) = self.resolver else {
            return Err(GovXmlError::Unsupported(format!(
                "layout=form requires a ResourceResolver to load '{href}'"
            )));
        };
        let norm = normalize_rel_path("", &href)?;
        let Some(xsl_text) = resolver.resolve_utf8(&norm)? else {
            return Err(GovXmlError::Xslt(format!(
                "stylesheet '{norm}' not found in ResourceResolver"
            )));
        };
        let xml_text = decode_xml_bytes(source.as_bytes());
        let default_engine = PureRustXslt1Engine::new();
        let engine = self.engine.unwrap_or(&default_engine);
        let output = engine.transform(&xml_text, &xsl_text, Some(resolver), &self.xslt_options)?;
        let sanitized = sanitize_form_html(&output.content, &SandboxOptions::default());
        Ok(build_sandboxed_iframe_tag(&sanitized, &doc.title))
    }

    #[cfg(not(feature = "xslt"))]
    fn render_form(&self, _lang: &str, _info: &str, _source: &str) -> Result<String, GovXmlError> {
        Err(GovXmlError::Unsupported(
            "layout=form requires enabling the 'xslt' feature on sorane-gov-xml".into(),
        ))
    }
}

fn parse_attr<'a>(info: &'a str, key: &str) -> Option<&'a str> {
    for token in info.split_whitespace() {
        if let Some((k, v)) = token.split_once('=')
            && k == key
        {
            return Some(v.trim_matches(['"', '\'']));
        }
    }
    None
}
