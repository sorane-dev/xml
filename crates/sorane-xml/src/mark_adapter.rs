// SPDX-License-Identifier: MIT OR Apache-2.0

//! Adapter implementing `sorane_mark::FenceRenderer` for Japanese official XML code fences.

use sorane_mark::{
    FenceBlock, FenceBlockDocument, FenceCapabilities, FenceCellTone, FenceContext,
    FenceDocumentMode, FenceError, FenceInline, FenceOutputKind, FenceRenderer, FenceTableCell,
    parse_svg_dimensions,
};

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
    "tax-cert",
    "etax-poa",
    "tax-deduction",
    "kojo-xml",
    "crs-xml",
    "cbcr-xml",
    "oecd-tax-xml",
    "moj-touki",
    "touki-xml",
    "moj-map",
    "chizu-xml",
    "myna-xml",
    "fhir-xml",
    "jp-fhir",
    "jp-clins",
    "pmda-xml",
    "packins-xml",
    "e2b-r3",
    "icsr-xml",
    "pmda-icsr",
    "seijishikin",
    "political-funds",
    "jp-pint",
    "peppol-ubl",
    "ubl-xml",
    "cii-xml",
    "xrechnung-cii",
    "facturx-xml",
    "eforms-xml",
    "ted-eforms",
    "jma-xml",
    "l-alert",
    "cap-xml",
    "egov-law-xml",
    "law-xml",
    "akn-xml",
    "akoma-ntoso",
    "legaldocml",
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
    "shakensho-xml",
    "oss-xml",
    "citygml",
    "plateau-gml",
    "kml",
    "kml-xml",
    "gpx-xml",
    "sdmx-xml",
    "estat-xml",
    "eegs-xml",
    "ontai-xml",
    "ghg-xml",
    "cyclonedx-xml",
    "spdx-xml",
    "jvn-xml",
    "scap-xml",
    "oval-xml",
    "xccdf-xml",
    "jats-xml",
    "epub-opf",
    "tei-xml",
    "ifc-xml",
    "ifcxml",
    "dcndl",
    "dcndl-xml",
    "ndl-rdf",
    "dcat-xml",
    "saml-xml",
    "xacml-xml",
    "ooxml-xml",
    "odf-xml",
    "rss-xml",
    "atom-xml",
    "nenkin-xml",
    "hellowork-xml",
    "shaho-xml",
    "nta-houjin",
    "nta-invoice-api",
    "houjin-bango",
    "geps-xml",
    "jacic-bid",
    "jp-procurement",
    "naccs-xml",
    "wco-xml",
    "ephyto-xml",
    "ectd-xml",
    "pmda-ectd",
    "myna-record",
    "myna-self-info",
    "kakenhi-xml",
    "kaigo-life",
    "election-xml",
    "bridge-inspection",
    "waterml-xml",
    "aixm-xml",
    "iwxxm-xml",
    "icba-xml",
    "kenchiku-kakunin",
    "prtr-xml",
    "jwnet-xml",
    "radiation-xml",
    "diet-xml",
    "jpcoar-xml",
    "oai-pmh",
    "ead-xml",
    "carf-xml",
    "fatca-xml",
    "saft-xml",
    "fixm-xml",
    "rouki-xml",
    "36kyoutei-xml",
    "rouho-xml",
    "bcf-xml",
    "bcfxml",
    "oscal-xml",
    "define-xml",
    "cdisc-odm",
    "cdisc-define",
    "etsi-tsl",
    "tsl-xml",
    "asic-xml",
    "occto-xml",
    "power-plan-xml",
    "mets-xml",
    "premis-xml",
    "lido-xml",
    "mods-xml",
    "marcxml",
    "sru-xml",
    "iso19139",
    "jmp-xml",
    "ogc-capabilities",
    "sensorml",
    "s100-gml",
    "datex2-xml",
    "netex-xml",
    "siri-xml",
    "qti-xml",
    "scorm-xml",
    "ims-manifest",
    "edxl-have",
    "edxl-sitrep",
    "legalruleml",
    "ddi-xml",
    "ddi-codebook",
    "epcis-xml",
    "cites-xml",
    "ihe-xds",
    "xds-xml",
    "ebxml-rim",
    "mic-radio",
    "musen-xml",
    "radio-license",
    "quakeml",
    "stationxml",
    "fdsn-xml",
    "lei-cdf",
    "gleif-xml",
    "rr-cdf",
    "st-bridge",
    "stb-xml",
    "iec61850-scl",
    "cgmes-cim",
    "railml",
    "opendrive",
];

/// Custom [`sorane_mark::FenceRenderer`] that renders Japanese official XML fences as
/// structured HTML tables, native [`FenceBlockDocument`]s, summary SVGs, rendered Markdown,
/// escaped source, or (with the `xslt` feature) sandboxed XSLT-transformed HTML forms.
pub struct GovXmlFenceRenderer<'a> {
    registry: Option<&'a FormatRegistry>,
    require_preview: bool,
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
            require_preview: false,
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

    /// Require an explicit `preview` flag in the fence info string (matching built-in
    /// preview-only fences such as `gpx preview` or `csv preview`).
    pub fn with_require_preview(mut self, require: bool) -> Self {
        self.require_preview = require;
        self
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

    fn matches_info(&self, info: &str) -> Option<String> {
        let mut tokens = info.split_whitespace();
        let lang = tokens.next()?.trim().to_ascii_lowercase();
        if !self.active_registry().supports_fence_language(&lang) {
            return None;
        }
        if self.require_preview && !tokens.any(|t| t == "preview") {
            return None;
        }
        Some(lang)
    }
}

impl FenceRenderer for GovXmlFenceRenderer<'_> {
    fn cache_key(&self, ctx: &FenceContext<'_>) -> Option<String> {
        self.matches_info(ctx.info)?;
        #[cfg(feature = "xslt")]
        {
            let layout = parse_layout(ctx.info);
            if layout == "form" && (self.resolver.is_some() || self.engine.is_some()) {
                return None;
            }
        }
        self.active_registry()
            .config_fingerprint()
            .map(|fp| format!("sorane-gov-xml-v1:{fp}"))
    }

    fn capabilities(&self, info: &str) -> Option<FenceCapabilities> {
        let lang = self.matches_info(info)?;
        let layout = parse_layout(info);
        let (output_kind, preferred_document_mode, is_visual, produces_svg) = match layout.as_str()
        {
            "source" => (
                FenceOutputKind::StructuredBlocks,
                FenceDocumentMode::SourceCode,
                false,
                false,
            ),
            "svg" | "diagram" => (FenceOutputKind::Svg, FenceDocumentMode::Visual, true, true),
            "form" => (
                FenceOutputKind::RasterImage,
                FenceDocumentMode::Visual,
                true,
                false,
            ),
            _ => (
                FenceOutputKind::StructuredBlocks,
                FenceDocumentMode::StructuredBlocks,
                false,
                false,
            ),
        };
        let mut caps = FenceCapabilities::extension(lang, output_kind);
        caps.preferred_document_mode = preferred_document_mode;
        caps.is_visual = is_visual;
        caps.produces_svg = produces_svg;
        caps.requires_preview = self.require_preview;
        caps.supports_diagram = true;
        caps.supports_layout_attr = true;
        caps.supports_table_attr = true;
        Some(caps)
    }

    fn render_blocks(
        &mut self,
        ctx: &FenceContext<'_>,
    ) -> Option<Result<FenceBlockDocument, FenceError>> {
        let lang = self.matches_info(ctx.info)?;
        Some(self.render_blocks_inner(&lang, ctx.info, ctx.source))
    }

    fn render_fence(&mut self, ctx: &FenceContext<'_>) -> Option<Result<String, FenceError>> {
        let lang = self.matches_info(ctx.info)?;
        Some(self.render_inner(&lang, ctx.info, ctx.source))
    }
}

impl GovXmlFenceRenderer<'_> {
    fn render_inner(&self, lang: &str, info: &str, source: &str) -> Result<String, FenceError> {
        let err_map = |e: GovXmlError| FenceError {
            language: lang.to_owned(),
            message: e.to_string(),
        };

        let layout = parse_layout(info);
        let include_source = matches!(parse_attr(info, "source"), Some("full"));
        let include_table = is_truthy_attr(info, "table");

        let mut html = match layout.as_str() {
            "source" => format!(
                r#"<pre class="sorane-gov-source"><code class="language-xml">{}</code></pre>"#,
                escape_html(source)
            ),
            "table" => {
                let doc = self.inspect_for_lang(lang, source).map_err(err_map)?;
                doc.to_html()
            }
            "svg" | "diagram" => {
                let doc = self.inspect_for_lang(lang, source).map_err(err_map)?;
                let mut out = format!(
                    r#"<figure class="sorane-gov-svg">{}</figure>"#,
                    doc.preview_svg
                        .as_deref()
                        .map_or_else(|| doc.to_summary_svg(), str::to_owned)
                );
                if include_table {
                    out.push_str(&doc.to_html());
                }
                out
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
                        "unsupported layout '{other}' (expected table, svg, diagram, markdown, form, or source)"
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

    fn render_blocks_inner(
        &self,
        lang: &str,
        info: &str,
        source: &str,
    ) -> Result<FenceBlockDocument, FenceError> {
        let err_map = |e: GovXmlError| FenceError {
            language: lang.to_owned(),
            message: e.to_string(),
        };
        let layout = parse_layout(info);
        let include_table = is_truthy_attr(info, "table");

        match layout.as_str() {
            "source" => Ok(FenceBlockDocument {
                canonical: lang.to_owned(),
                output_kind: FenceOutputKind::StructuredBlocks,
                blocks: vec![FenceBlock::Code {
                    language: Some("xml".to_owned()),
                    text: source.to_owned(),
                }],
            }),
            "svg" | "diagram" => {
                let doc = self.inspect_for_lang(lang, source).map_err(err_map)?;
                let svg = doc
                    .preview_svg
                    .clone()
                    .unwrap_or_else(|| doc.to_summary_svg());
                let (width, height) = parse_svg_dimensions(&svg);
                let mut blocks = vec![FenceBlock::Svg {
                    svg,
                    width,
                    height,
                    alt: Some(doc.title.clone()),
                    caption: Some(doc.kind.label().to_owned()),
                }];
                if include_table {
                    blocks.extend(gov_document_to_blocks(&doc, false));
                }
                Ok(FenceBlockDocument {
                    canonical: lang.to_owned(),
                    output_kind: FenceOutputKind::Svg,
                    blocks,
                })
            }
            "table" | "markdown" => {
                let doc = self.inspect_for_lang(lang, source).map_err(err_map)?;
                Ok(FenceBlockDocument {
                    canonical: lang.to_owned(),
                    output_kind: FenceOutputKind::StructuredBlocks,
                    blocks: gov_document_to_blocks(&doc, true),
                })
            }
            "form" => {
                // Fall back to HTML scraping or report unsupported form cleanly.
                let html = self.render_form(lang, info, source).map_err(err_map)?;
                Ok(FenceBlockDocument {
                    canonical: lang.to_owned(),
                    output_kind: FenceOutputKind::RasterImage,
                    blocks: vec![FenceBlock::Code {
                        language: Some("html".to_owned()),
                        text: html,
                    }],
                })
            }
            other => Err(FenceError {
                language: lang.to_owned(),
                message: format!(
                    "unsupported layout '{other}' (expected table, svg, diagram, markdown, form, or source)"
                ),
            }),
        }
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
            "layout=form requires enabling the 'xslt' feature on sorane-xml".into(),
        ))
    }
}

fn gov_document_to_blocks(doc: &GovDocument, include_preview_svg: bool) -> Vec<FenceBlock> {
    let mut blocks = Vec::new();
    blocks.push(FenceBlock::Heading {
        level: 3,
        text: doc.title.clone(),
    });
    let subtitle = doc.kind.label().to_owned();
    blocks.push(FenceBlock::Paragraph {
        inlines: vec![FenceInline::Text {
            text: subtitle.clone(),
        }],
        text: subtitle,
    });

    if !doc.metadata.is_empty() {
        blocks.push(FenceBlock::Table {
            caption: Some("メタデータ".to_owned()),
            headers: vec![
                FenceTableCell::plain("項目", true),
                FenceTableCell::plain("値", true),
            ],
            rows: doc
                .metadata
                .iter()
                .map(|kv| {
                    vec![
                        FenceTableCell::plain(&kv.label, false),
                        FenceTableCell::plain(&kv.value, false),
                    ]
                })
                .collect(),
        });
    }

    if !doc.package_entries.is_empty() {
        blocks.push(FenceBlock::Table {
            caption: Some("同梱ファイル一覧".to_owned()),
            headers: vec![
                FenceTableCell::plain("パス", true),
                FenceTableCell::plain("種別", true),
                FenceTableCell::plain("サイズ (bytes)", true),
            ],
            rows: doc
                .package_entries
                .iter()
                .map(|entry| {
                    vec![
                        FenceTableCell::plain(&entry.path, false),
                        FenceTableCell::plain(&entry.kind_hint, false),
                        FenceTableCell::plain(entry.size_bytes.to_string(), false),
                    ]
                })
                .collect(),
        });
    }

    if include_preview_svg && let Some(ref svg) = doc.preview_svg {
        let (width, height) = parse_svg_dimensions(svg);
        blocks.push(FenceBlock::Svg {
            svg: svg.clone(),
            width,
            height,
            alt: Some(doc.title.clone()),
            caption: None,
        });
    }

    for section in &doc.sections {
        if section.headers.is_empty() && section.rows.is_empty() {
            continue;
        }
        blocks.push(FenceBlock::Table {
            caption: (!section.title.trim().is_empty()).then(|| section.title.clone()),
            headers: section
                .headers
                .iter()
                .map(|h| FenceTableCell::plain(h, true))
                .collect(),
            rows: section
                .rows
                .iter()
                .map(|row| {
                    row.iter()
                        .map(|c| FenceTableCell::plain(c, false))
                        .collect()
                })
                .collect(),
        });
    }

    if !doc.signatures.is_empty() {
        let rows = doc
            .signatures
            .iter()
            .map(|sig| {
                let id = sig.id.as_deref().unwrap_or("-");
                let subject = sig
                    .x509_cert
                    .as_ref()
                    .and_then(|c| c.subject_cn.as_deref().or(c.subject.as_deref()))
                    .or(sig.x509_subject_name.as_deref())
                    .unwrap_or("-");
                let (status_label, tone) = match &sig.verification {
                    Some(v) if v.integrity_matches => ("検証一致", FenceCellTone::Success),
                    Some(_) => ("不一致", FenceCellTone::Danger),
                    None if sig.verified => ("検証一致", FenceCellTone::Success),
                    None => ("未検証", FenceCellTone::Warning),
                };
                let mut status_cell = FenceTableCell::plain(status_label, false);
                status_cell.role = Some("status".to_owned());
                status_cell.tone = tone;
                let preset = sig
                    .verification
                    .as_ref()
                    .and_then(|v| {
                        v.matched_preset_label
                            .as_deref()
                            .or(v.matched_preset_id.as_deref())
                    })
                    .unwrap_or("-");
                vec![
                    FenceTableCell::plain(id, false),
                    FenceTableCell::plain(subject, false),
                    status_cell,
                    FenceTableCell::plain(preset, false),
                ]
            })
            .collect();
        blocks.push(FenceBlock::Table {
            caption: Some("電子署名".to_owned()),
            headers: vec![
                FenceTableCell::plain("ID", true),
                FenceTableCell::plain("署名者", true),
                FenceTableCell::plain("状態", true),
                FenceTableCell::plain("認証局プリセット", true),
            ],
            rows,
        });
    }

    if !doc.fields.is_empty() {
        const MAX_BLOCK_FIELDS: usize = 200;
        let rows = doc
            .fields
            .iter()
            .take(MAX_BLOCK_FIELDS)
            .map(|f| {
                vec![
                    FenceTableCell::plain(&f.path, false),
                    FenceTableCell::plain(&f.value, false),
                ]
            })
            .collect();
        blocks.push(FenceBlock::Table {
            caption: Some("XML 項目".to_owned()),
            headers: vec![
                FenceTableCell::plain("項目パス", true),
                FenceTableCell::plain("値", true),
            ],
            rows,
        });
        if doc.fields.len() > MAX_BLOCK_FIELDS {
            let note = format!("…他 {} 項目", doc.fields.len() - MAX_BLOCK_FIELDS);
            blocks.push(FenceBlock::Paragraph {
                inlines: vec![FenceInline::Text { text: note.clone() }],
                text: note,
            });
        }
    }

    if !doc.diagnostics.is_empty() {
        let items = doc
            .diagnostics
            .iter()
            .map(|msg| vec![FenceInline::Text { text: msg.clone() }])
            .collect();
        blocks.push(FenceBlock::Callout {
            kind: "warning".to_owned(),
            title: Some("診断メッセージ".to_owned()),
            blocks: vec![FenceBlock::List {
                ordered: false,
                items,
            }],
        });
    }

    blocks
}

fn parse_layout(info: &str) -> String {
    parse_attr(info, "layout")
        .unwrap_or("table")
        .to_ascii_lowercase()
}

fn is_truthy_attr(info: &str, key: &str) -> bool {
    matches!(
        parse_attr(info, key)
            .map(|v| v.to_ascii_lowercase())
            .as_deref(),
        Some("true" | "1" | "yes")
    )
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
