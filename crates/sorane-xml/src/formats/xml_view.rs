// SPDX-License-Identifier: MIT OR Apache-2.0

//! Declarative namespace-aware JSON view definitions (v1 and v2) for official and custom XMLs.
//!
//! v2 views integrate directly into [`crate::FormatRegistry`] via [`XmlFormatHandler`],
//! supporting flexible root/namespace/stylesheet/element matchers, `table` sections,
//! code-map lookups, Japanese era / compact dates, comma-grouped / JPY currency formatting,
//! custom fence language tags, and optional inclusion of unmapped leaf fields.

use std::collections::BTreeMap;

use roxmltree::{ExpandedName, Node};
use serde::{Deserialize, Serialize};

use crate::{
    error::GovXmlError,
    ir::{DocKind, FieldEntry, GovDocument, KeyValue, TableSection},
    registry::XmlFormatHandler,
    xml_util::{
        DEFAULT_MAX_FIELDS, DEFAULT_MAX_XML_BYTES, ParsedXml, PreparedXml, XmlParseOptions,
        canonical_element_path, collect_leaf_fields_with_source_paths, format_compact_date,
        format_jp_date_node, format_yen_if_integer, group_integer_digits,
    },
};

const MAX_DEPTH: usize = 32;
const MAX_TABLE_ROWS: usize = 256;
const DEFAULT_VIEW_PRIORITY: u16 = 50;

/// Built-in display formatter applied to an extracted XML value.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ValueFormat {
    /// Format structured `<era>/<yy>/<mm>/<dd>` or `<yyyy>/<mm>/<dd>` date nodes.
    JpEraDate,
    /// Format 8-digit compact dates (`YYYYMMDD`) as `YYYY-MM-DD`.
    CompactDate,
    /// Format integer strings as comma-grouped Japanese yen (`120,000円`).
    Jpy,
    /// Insert ASCII thousands separators into integer strings (`120,000`).
    CommaInt,
}

/// Declarative XML view specification (schema version `1` or `2`).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct XmlViewDefinition {
    /// Schema version (`1` or `2`).
    pub version: u32,
    /// Display title for the rendered document.
    pub title: String,
    /// Stable identifier reported as `GovDocument::format_id`.
    #[serde(default)]
    pub id: Option<String>,
    /// Human-readable handler label (defaults to `title`).
    #[serde(default)]
    pub label: Option<String>,
    /// Registry dispatch priority (lower runs first; defaults to `50`).
    #[serde(default)]
    pub priority: Option<u16>,
    /// Markdown code-fence language tags claimed when registered in [`crate::FormatRegistry`].
    #[serde(default)]
    pub fence_languages: Vec<String>,
    /// Optional path to a leaf element overriding the static `title` when non-empty.
    #[serde(default)]
    pub title_path: Option<Vec<String>>,
    /// Append remaining flattened leaf fields after the mapped entries.
    #[serde(default)]
    pub include_unmapped_fields: bool,
    /// Root and document matching criteria.
    pub root: RootMatcher,
    /// Prefix-to-URI namespace map used by element and attribute selectors.
    #[serde(default)]
    pub namespaces: BTreeMap<String, String>,
    /// Ordered field, group, and table extractors.
    pub entries: Vec<ViewEntry>,
}

/// Matching criteria for an [`XmlViewDefinition`].
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RootMatcher {
    /// Expected root namespace URI (empty string matches no namespace in v1, or any in v2 unless constrained).
    #[serde(default)]
    pub namespace: String,
    /// Optional namespace URI prefix match (v2).
    #[serde(default)]
    pub namespace_prefix: Option<String>,
    /// Expected root element local name.
    #[serde(default)]
    pub name: String,
    /// Acceptable root element local names (v2; matches if root matches any entry).
    #[serde(default)]
    pub names: Vec<String>,
    /// Required substring in the prolog `<?xml-stylesheet href="..."?>` target (v2).
    #[serde(default)]
    pub stylesheet_contains: Option<String>,
    /// Require at least one matching descendant element local name (v2).
    #[serde(default)]
    pub any_elements: Vec<String>,
    /// Required exact attribute values on the root element.
    #[serde(default)]
    pub attributes: BTreeMap<String, String>,
    /// Required descendant leaf values matching given paths.
    #[serde(default)]
    pub elements: Vec<ElementSelector>,
}

/// Child element equality selector inside [`RootMatcher`].
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ElementSelector {
    /// Element path relative to the root.
    pub path: Vec<String>,
    /// Expected trimmed leaf text.
    pub value: String,
}

/// Column extractor inside a [`ViewEntry::Table`].
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TableColumn {
    /// Relative element path within each row element.
    pub path: Vec<String>,
    /// Column header label.
    pub label: String,
    /// Optional unit suffix appended to non-empty values.
    #[serde(default)]
    pub unit: String,
    /// Insert ASCII thousands separators for integer values.
    #[serde(default)]
    pub group_digits: bool,
    /// Optional built-in display formatter.
    #[serde(default)]
    pub format: Option<ValueFormat>,
    /// Optional code-to-label lookup map applied before formatting.
    #[serde(default)]
    pub code_map: BTreeMap<String, String>,
}

/// Extractor node inside an [`XmlViewDefinition`].
#[non_exhaustive]
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "lowercase", deny_unknown_fields)]
pub enum ViewEntry {
    /// Extract a leaf (or `jp-era-date` structured) element's value.
    Field {
        path: Vec<String>,
        label: String,
        #[serde(default)]
        unit: String,
        #[serde(default)]
        group_digits: bool,
        #[serde(default)]
        format: Option<ValueFormat>,
        #[serde(default)]
        code_map: BTreeMap<String, String>,
        #[serde(default)]
        metadata: Option<bool>,
    },
    /// Repeat nested extractors for every element matching `path`.
    Group {
        path: Vec<String>,
        label: String,
        entries: Vec<ViewEntry>,
    },
    /// Extract repeating elements matching `path` into a structured [`TableSection`].
    Table {
        path: Vec<String>,
        title: String,
        columns: Vec<TableColumn>,
    },
}

/// Outcome of matching an XML document against a set of declarative view definitions.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum XmlViewMatch {
    /// No view definition matched the document.
    None,
    /// Exactly one view definition matched.
    Unique {
        /// Stable identifier of the matching view definition.
        id: String,
        /// Inspected document produced by the matching view definition.
        document: Box<GovDocument>,
    },
    /// Multiple view definitions matched the same document.
    Multiple {
        /// Stable identifiers of all matching view definitions in evaluation order.
        ids: Vec<String>,
    },
}

/// Apply a declarative JSON [`XmlViewDefinition`] (v1 or v2) to raw XML bytes.
pub fn apply_xml_view(xml_bytes: &[u8], def_json: &[u8]) -> Result<GovDocument, GovXmlError> {
    if def_json.len() > DEFAULT_MAX_XML_BYTES {
        return Err(GovXmlError::SizeLimit(
            "XML view definition exceeds size limit".into(),
        ));
    }
    let def: XmlViewDefinition = serde_json::from_slice(def_json)
        .map_err(|e| GovXmlError::InvalidDefinition(e.to_string()))?;
    def.validate()?;

    let prepared = PreparedXml::from_bytes(xml_bytes)?;
    let parsed = prepared.parse(xml_bytes)?;
    if !def.matches_parsed(&parsed)? {
        return Err(GovXmlError::InvalidDefinition(
            "XML does not match view definition root selectors".into(),
        ));
    }
    def.inspect_parsed(&parsed)
}

/// Evaluate all supplied [`XmlViewDefinition`] values against a parsed XML document,
/// distinguishing no match, a unique match, and multiple matching definitions.
pub fn match_xml_views_parsed(
    parsed: &ParsedXml<'_>,
    defs: &[XmlViewDefinition],
) -> Result<XmlViewMatch, GovXmlError> {
    let mut matched: Vec<&XmlViewDefinition> = Vec::new();
    for def in defs {
        def.validate()?;
        if def.matches_xml(parsed)? {
            matched.push(def);
        }
    }
    match matched.as_slice() {
        [] => Ok(XmlViewMatch::None),
        [single] => {
            let document = single.inspect_xml(parsed)?;
            Ok(XmlViewMatch::Unique {
                id: single.resolved_id().to_owned(),
                document: Box::new(document),
            })
        }
        many => Ok(XmlViewMatch::Multiple {
            ids: many
                .iter()
                .map(|def| def.resolved_id().to_owned())
                .collect(),
        }),
    }
}

/// Evaluate all supplied [`XmlViewDefinition`] values against raw XML bytes using default
/// parsing options, distinguishing no match, a unique match, and multiple matches.
pub fn match_xml_views(
    xml_bytes: &[u8],
    defs: &[XmlViewDefinition],
) -> Result<XmlViewMatch, GovXmlError> {
    match_xml_views_with_options(xml_bytes, defs, XmlParseOptions::default())
}

/// Evaluate all supplied [`XmlViewDefinition`] values against raw XML bytes using
/// caller-specified [`XmlParseOptions`].
pub fn match_xml_views_with_options(
    xml_bytes: &[u8],
    defs: &[XmlViewDefinition],
    options: XmlParseOptions,
) -> Result<XmlViewMatch, GovXmlError> {
    let prepared = PreparedXml::from_bytes_with_options(xml_bytes, options)?;
    let parsed = prepared.parse_with_options(xml_bytes, options)?;
    match_xml_views_parsed(&parsed, defs)
}

impl XmlViewDefinition {
    /// Validate schema version, required fields, and matcher predicates.
    pub fn validate(&self) -> Result<(), GovXmlError> {
        if self.version != 1 && self.version != 2 {
            return Err(GovXmlError::InvalidDefinition(format!(
                "unsupported XML view version {} (expected 1 or 2)",
                self.version
            )));
        }
        if self.title.trim().is_empty() {
            return Err(GovXmlError::InvalidDefinition(
                "expected non-empty title".into(),
            ));
        }
        if self.version == 1 {
            if self.root.name.trim().is_empty() {
                return Err(GovXmlError::InvalidDefinition(
                    "version=1 XML view requires non-empty root.name".into(),
                ));
            }
        } else {
            let has_predicate = !self.root.name.trim().is_empty()
                || self.root.names.iter().any(|n| !n.trim().is_empty())
                || !self.root.namespace.trim().is_empty()
                || self
                    .root
                    .namespace_prefix
                    .as_deref()
                    .is_some_and(|p| !p.trim().is_empty())
                || self
                    .root
                    .stylesheet_contains
                    .as_deref()
                    .is_some_and(|s| !s.trim().is_empty())
                || self.root.any_elements.iter().any(|n| !n.trim().is_empty());
            if !has_predicate {
                return Err(GovXmlError::InvalidDefinition(
                    "version=2 XML view requires at least one root matcher predicate".into(),
                ));
            }
        }
        Ok(())
    }

    /// Return the stable identifier reported in `GovDocument::format_id`.
    pub fn resolved_id(&self) -> &str {
        self.id
            .as_deref()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or("custom-xml-view")
    }

    /// Test whether a parsed XML document matches this view definition's selectors.
    pub fn matches_xml(&self, parsed: &ParsedXml<'_>) -> Result<bool, GovXmlError> {
        self.matches_parsed(parsed)
    }

    /// Inspect a parsed XML document according to this view definition.
    pub fn inspect_xml(&self, parsed: &ParsedXml<'_>) -> Result<GovDocument, GovXmlError> {
        <Self as XmlFormatHandler>::inspect_parsed(self, parsed)
    }

    fn matches_parsed(&self, parsed: &ParsedXml<'_>) -> Result<bool, GovXmlError> {
        let root = parsed.root();

        if self.version == 1 {
            let expected = make_expanded(
                (!self.root.namespace.is_empty()).then_some(self.root.namespace.as_str()),
                &self.root.name,
            );
            if root.tag_name() != expected {
                return Ok(false);
            }
        } else {
            if !self.root.namespace.is_empty()
                && root.tag_name().namespace() != Some(self.root.namespace.as_str())
            {
                return Ok(false);
            }
            if let Some(prefix) = self
                .root
                .namespace_prefix
                .as_deref()
                .filter(|p| !p.is_empty())
            {
                let ns = root
                    .tag_name()
                    .namespace()
                    .or_else(|| root.default_namespace());
                if !ns.is_some_and(|uri| uri.starts_with(prefix)) {
                    return Ok(false);
                }
            }
            if !self.root.name.is_empty() && root.tag_name().name() != self.root.name {
                return Ok(false);
            }
            if !self.root.names.is_empty()
                && !self.root.names.iter().any(|n| n == root.tag_name().name())
            {
                return Ok(false);
            }
            if let Some(needle) = self
                .root
                .stylesheet_contains
                .as_deref()
                .filter(|s| !s.is_empty())
            {
                let matched = parsed
                    .stylesheet_href
                    .is_some_and(|href| href.contains(needle));
                if !matched {
                    return Ok(false);
                }
            }
            if !self.root.any_elements.is_empty() {
                let matched = root.descendants().any(|n| {
                    n.is_element()
                        && self
                            .root
                            .any_elements
                            .iter()
                            .any(|el| el == n.tag_name().name())
                });
                if !matched {
                    return Ok(false);
                }
            }
        }

        for (k, expected_val) in &self.root.attributes {
            let attr_name = self.selector_name(k, None)?;
            let found = root
                .attributes()
                .find(|a| a.name() == attr_name.name() && a.namespace() == attr_name.namespace())
                .map(|a| a.value());
            if found != Some(expected_val.as_str()) {
                return Ok(false);
            }
        }
        for sel in &self.root.elements {
            let nodes = self.select(root, &sel.path)?;
            let [node] = nodes.as_slice() else {
                return Ok(false);
            };
            if leaf_text(*node).is_none_or(|v| v.trim() != sel.value) {
                return Ok(false);
            }
        }
        Ok(true)
    }

    fn select<'a, 'i>(
        &self,
        root: Node<'a, 'i>,
        path: &[String],
    ) -> Result<Vec<Node<'a, 'i>>, GovXmlError> {
        if path.is_empty() || path.len() > MAX_DEPTH {
            return Err(GovXmlError::InvalidDefinition(
                "invalid XML view path length".into(),
            ));
        }
        let default_ns = self.effective_default_ns(root);
        let mut nodes = vec![root];
        for seg in path {
            let name = self.selector_name(seg, default_ns)?;
            nodes = nodes
                .into_iter()
                .flat_map(|n| n.children())
                .filter(|c| c.is_element() && self.node_matches_selector(*c, seg, name))
                .collect();
        }
        Ok(nodes)
    }

    fn effective_default_ns<'a>(&'a self, root: Node<'a, '_>) -> Option<&'a str> {
        if !self.root.namespace.is_empty() {
            Some(self.root.namespace.as_str())
        } else if self.version == 2 {
            root.tag_name()
                .namespace()
                .or_else(|| root.default_namespace())
        } else {
            None
        }
    }

    fn node_matches_selector(
        &self,
        node: Node<'_, '_>,
        raw_selector: &str,
        expected: ExpandedName<'_, '_>,
    ) -> bool {
        if node.tag_name() == expected {
            return true;
        }
        // In v2, unqualified path segments also match elements in any namespace when no exact namespace was pinned.
        self.version == 2
            && !raw_selector.contains(':')
            && self.root.namespace.is_empty()
            && node.tag_name().name() == raw_selector
    }

    fn selector_name<'a>(
        &'a self,
        selector: &'a str,
        default_ns: Option<&'a str>,
    ) -> Result<ExpandedName<'a, 'a>, GovXmlError> {
        let (ns, local) = match selector.split_once(':') {
            Some((prefix, local)) => {
                let uri = self.namespaces.get(prefix).ok_or_else(|| {
                    GovXmlError::InvalidDefinition(format!("unknown namespace prefix '{prefix}'"))
                })?;
                (Some(uri.as_str()), local)
            }
            None => (default_ns, selector),
        };
        if local.is_empty() || local.contains([':', '/', '*', '[', ']']) {
            return Err(GovXmlError::InvalidDefinition(format!(
                "invalid element name '{local}'"
            )));
        }
        Ok(make_expanded(ns, local))
    }

    fn render(
        &self,
        context: Node<'_, '_>,
        entries: &[ViewEntry],
        depth: usize,
        metadata: &mut Vec<KeyValue>,
        sections: &mut Vec<TableSection>,
        fields: &mut Vec<FieldEntry>,
    ) -> Result<(), GovXmlError> {
        if depth > MAX_DEPTH {
            return Err(GovXmlError::InvalidDefinition(
                "XML view nesting depth exceeded".into(),
            ));
        }
        for entry in entries {
            match entry {
                ViewEntry::Field {
                    path,
                    label,
                    unit,
                    group_digits,
                    format,
                    code_map,
                    metadata: metadata_flag,
                } => {
                    for node in self.select(context, path)? {
                        if fields.len() >= DEFAULT_MAX_FIELDS {
                            break;
                        }
                        let value = format_extracted_node(
                            node,
                            label,
                            unit,
                            *group_digits,
                            *format,
                            code_map,
                        )?;
                        let include_meta = metadata_flag.unwrap_or(depth == 0);
                        if include_meta && metadata.len() < 8 {
                            metadata.push(KeyValue {
                                label: label.clone(),
                                value: value.clone(),
                            });
                        }
                        fields.push(FieldEntry::with_source_path(
                            label.clone(),
                            value,
                            canonical_element_path(node),
                        ));
                    }
                }
                ViewEntry::Group {
                    path,
                    label,
                    entries: nested,
                } => {
                    for (idx, node) in self.select(context, path)?.into_iter().enumerate() {
                        fields.push(FieldEntry::with_source_path(
                            format!("{label} {}", idx + 1),
                            String::new(),
                            canonical_element_path(node),
                        ));
                        self.render(node, nested, depth + 1, metadata, sections, fields)?;
                    }
                }
                ViewEntry::Table {
                    path,
                    title,
                    columns,
                } => {
                    if columns.is_empty() {
                        continue;
                    }
                    let row_nodes = self.select(context, path)?;
                    let mut rows = Vec::new();
                    for row_node in row_nodes.into_iter().take(MAX_TABLE_ROWS) {
                        let mut row = Vec::with_capacity(columns.len());
                        for col in columns {
                            let cell = match self.select(row_node, &col.path)?.into_iter().next() {
                                Some(cell_node) => format_extracted_node(
                                    cell_node,
                                    &col.label,
                                    &col.unit,
                                    col.group_digits,
                                    col.format,
                                    &col.code_map,
                                )
                                .unwrap_or_else(|_| "-".into()),
                                None => "-".into(),
                            };
                            row.push(if cell.is_empty() { "-".into() } else { cell });
                        }
                        rows.push(row);
                    }
                    if !rows.is_empty() {
                        sections.push(TableSection {
                            title: title.clone(),
                            headers: columns.iter().map(|c| c.label.clone()).collect(),
                            rows,
                        });
                    }
                }
            }
        }
        Ok(())
    }
}

impl XmlFormatHandler for XmlViewDefinition {
    fn id(&self) -> &str {
        self.resolved_id()
    }

    fn label(&self) -> &str {
        self.label
            .as_deref()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or(&self.title)
    }

    fn doc_kind(&self) -> DocKind {
        DocKind::CustomXmlView
    }

    fn priority(&self) -> u16 {
        self.priority.unwrap_or(DEFAULT_VIEW_PRIORITY)
    }

    fn fence_languages(&self) -> &[&str] {
        &[]
    }

    fn matches_fence_language(&self, lang: &str) -> bool {
        self.fence_languages
            .iter()
            .any(|f| f.eq_ignore_ascii_case(lang))
    }

    fn uses_dom_matcher(&self) -> bool {
        true
    }

    fn matches_parsed(&self, parsed: &ParsedXml<'_>) -> bool {
        self.matches_parsed(parsed).unwrap_or(false)
    }

    fn config_fingerprint(&self) -> Option<String> {
        serde_json::to_string(self)
            .ok()
            .map(|s| format!("xml-view:{s}"))
    }

    fn inspect_parsed(&self, parsed: &ParsedXml<'_>) -> Result<GovDocument, GovXmlError> {
        let root = parsed.root();
        let mut metadata = Vec::new();
        let mut sections = Vec::new();
        let mut fields = Vec::new();
        self.render(
            root,
            &self.entries,
            0,
            &mut metadata,
            &mut sections,
            &mut fields,
        )?;

        if self.include_unmapped_fields {
            let remaining = DEFAULT_MAX_FIELDS.saturating_sub(fields.len());
            if remaining > 0 {
                fields.extend(collect_leaf_fields_with_source_paths(root, remaining, true));
            }
        }

        let title = self
            .title_path
            .as_deref()
            .and_then(|p| self.select(root, p).ok())
            .and_then(|nodes| nodes.into_iter().next())
            .and_then(leaf_text)
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| self.title.clone());

        let stylesheet_href = parsed.stylesheet_href.map(str::to_owned);
        let mut diagnostics = Vec::new();
        if let Some(href) = stylesheet_href.as_deref() {
            diagnostics.push(format!(
                "参照スタイルシート `{href}` が指定されています（XSL本体を同梱して `layout=form` で再現できます）。"
            ));
        }

        Ok(GovDocument {
            kind: DocKind::CustomXmlView,
            format_id: Some(self.resolved_id().to_owned()),
            title,
            root_element: root.tag_name().name().to_owned(),
            namespace: root
                .tag_name()
                .namespace()
                .or_else(|| root.default_namespace())
                .map(str::to_owned),
            stylesheet_href,
            metadata,
            sections,
            fields,
            signatures: parsed.signatures(),
            package_entries: Vec::new(),
            preview_svg: None,
            diagnostics,
        })
    }
}

fn format_extracted_node(
    node: Node<'_, '_>,
    label: &str,
    unit: &str,
    group_digits: bool,
    format: Option<ValueFormat>,
    code_map: &BTreeMap<String, String>,
) -> Result<String, GovXmlError> {
    if format == Some(ValueFormat::JpEraDate)
        && let Some(date) = format_jp_date_node(node)
    {
        return Ok(append_unit(date, unit));
    }
    let raw = leaf_text(node).ok_or_else(|| {
        GovXmlError::InvalidDefinition(format!("field '{label}' must select a leaf element"))
    })?;
    let trimmed = raw.trim();
    let mapped = code_map
        .get(trimmed)
        .cloned()
        .unwrap_or_else(|| trimmed.to_owned());

    let formatted = match format {
        Some(ValueFormat::JpEraDate) => mapped,
        Some(ValueFormat::CompactDate) => {
            format_compact_date(&mapped).unwrap_or_else(|| mapped.clone())
        }
        Some(ValueFormat::Jpy) => format_yen_if_integer(&mapped),
        Some(ValueFormat::CommaInt) => group_integer_digits(&mapped),
        None if group_digits => group_integer_digits(&mapped),
        None => mapped,
    };
    Ok(append_unit(formatted, unit))
}

fn append_unit(mut value: String, unit: &str) -> String {
    if !unit.is_empty() && !value.is_empty() {
        value.push(' ');
        value.push_str(unit);
    }
    value
}

fn make_expanded<'a, 'b>(ns: Option<&'a str>, local: &'b str) -> ExpandedName<'a, 'b> {
    match ns.filter(|u| !u.is_empty()) {
        Some(uri) => (uri, local).into(),
        None => local.into(),
    }
}

fn leaf_text(node: Node<'_, '_>) -> Option<String> {
    if node.children().any(|c| c.is_element()) {
        return None;
    }
    Some(node.text().unwrap_or("").trim().to_owned())
}

// ---------------------------------------------------------------------------
// Starter view inference (`infer_xml_view`)
// ---------------------------------------------------------------------------

const MAX_INFER_DEPTH: usize = 6;
const MAX_INFER_ENTRIES: usize = 32;
const MAX_INFER_TABLE_COLS: usize = 8;

/// Analyze a sample XML document and infer a ready-to-edit v2 [`XmlViewDefinition`].
///
/// Automatically derives root/namespace matchers, formatted scalar fields (`jp-era-date`,
/// `compact-date`, `jpy`, `comma-int`), and repeating sibling groups as `table` entries.
pub fn infer_xml_view(
    xml_bytes: &[u8],
    id: &str,
    title: Option<&str>,
) -> Result<XmlViewDefinition, GovXmlError> {
    infer_xml_view_with_options(xml_bytes, id, title, XmlParseOptions::default())
}

/// Variant of [`infer_xml_view`] accepting explicit [`XmlParseOptions`].
pub fn infer_xml_view_with_options(
    xml_bytes: &[u8],
    id: &str,
    title: Option<&str>,
    options: XmlParseOptions,
) -> Result<XmlViewDefinition, GovXmlError> {
    let prepared = PreparedXml::from_bytes_with_options(xml_bytes, options)?;
    let parsed = prepared.parse_with_options(xml_bytes, options)?;
    let root = parsed.root();
    let root_local = root.tag_name().name().to_owned();
    let root_ns = root.tag_name().namespace().filter(|u| !u.is_empty());

    let resolved_id = {
        let trimmed = id.trim();
        if trimmed.is_empty() {
            "inferred-xml-view".to_owned()
        } else {
            trimmed.to_owned()
        }
    };
    let resolved_title = title
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .unwrap_or_else(|| root_local.clone());

    let has_unnamespaced_descendant = root_ns.is_some()
        && root
            .descendants()
            .skip(1)
            .any(|n| n.is_element() && n.tag_name().namespace().is_none());

    let mut namespaces: BTreeMap<String, String> = BTreeMap::new();
    let mut uri_to_prefix: BTreeMap<String, String> = BTreeMap::new();

    let (matcher_ns, matcher_ns_prefix, default_ns) = match root_ns {
        Some(uri) if !has_unnamespaced_descendant => (uri.to_owned(), None, Some(uri)),
        Some(uri) => (String::new(), Some(uri.to_owned()), None),
        None => (String::new(), None, None),
    };

    let mut entries = Vec::new();
    let mut seen_paths = Vec::new();
    infer_children(
        root,
        &[],
        0,
        default_ns,
        &mut uri_to_prefix,
        &mut namespaces,
        &mut seen_paths,
        &mut entries,
    );

    let def = XmlViewDefinition {
        version: 2,
        title: resolved_title,
        id: Some(resolved_id),
        label: None,
        priority: Some(DEFAULT_VIEW_PRIORITY),
        fence_languages: Vec::new(),
        title_path: None,
        include_unmapped_fields: true,
        root: RootMatcher {
            namespace: matcher_ns,
            namespace_prefix: matcher_ns_prefix,
            name: root_local,
            ..Default::default()
        },
        namespaces,
        entries,
    };
    def.validate()?;
    Ok(def)
}

type ChildGroup<'a, 'i> = ((Option<String>, String), Vec<Node<'a, 'i>>);

#[allow(clippy::too_many_arguments)]
fn infer_children(
    parent: Node<'_, '_>,
    path_prefix: &[String],
    depth: usize,
    default_ns: Option<&str>,
    uri_to_prefix: &mut BTreeMap<String, String>,
    namespaces: &mut BTreeMap<String, String>,
    seen_paths: &mut Vec<String>,
    entries: &mut Vec<ViewEntry>,
) {
    if depth >= MAX_INFER_DEPTH || entries.len() >= MAX_INFER_ENTRIES {
        return;
    }

    let mut groups: Vec<ChildGroup<'_, '_>> = Vec::new();
    for child in parent.children().filter(Node::is_element) {
        let local = child.tag_name().name();
        if local == "Signature" {
            continue;
        }
        let ns = child
            .tag_name()
            .namespace()
            .filter(|u| !u.is_empty())
            .map(str::to_owned);
        let key = (ns, local.to_owned());
        if let Some((_, nodes)) = groups.iter_mut().find(|(k, _)| k == &key) {
            nodes.push(child);
        } else {
            groups.push((key, vec![child]));
        }
    }

    for ((ns, local), nodes) in groups {
        if entries.len() >= MAX_INFER_ENTRIES {
            break;
        }
        let seg = qualify_segment(ns.as_deref(), &local, default_ns, uri_to_prefix, namespaces);
        let mut full_path = path_prefix.to_vec();
        full_path.push(seg);
        let path_key = full_path.join("/");
        if seen_paths.contains(&path_key) {
            continue;
        }

        let first = nodes[0];
        let is_structured_repeating = nodes.len() >= 2
            && nodes
                .iter()
                .any(|n| n.children().any(|c| c.is_element()) && format_jp_date_node(*n).is_none());

        if is_structured_repeating {
            let columns = infer_table_columns(&nodes, default_ns, uri_to_prefix, namespaces);
            if !columns.is_empty() {
                seen_paths.push(path_key);
                entries.push(ViewEntry::Table {
                    path: full_path,
                    title: local,
                    columns,
                });
                continue;
            }
        }

        if format_jp_date_node(first).is_some() {
            seen_paths.push(path_key);
            entries.push(ViewEntry::Field {
                path: full_path,
                label: local,
                unit: String::new(),
                group_digits: false,
                format: Some(ValueFormat::JpEraDate),
                code_map: BTreeMap::new(),
                metadata: Some(depth == 0),
            });
            continue;
        }

        if first.children().any(|c| c.is_element()) {
            infer_children(
                first,
                &full_path,
                depth + 1,
                default_ns,
                uri_to_prefix,
                namespaces,
                seen_paths,
                entries,
            );
            continue;
        }

        if let Some(val) = leaf_text(first).filter(|s| !s.is_empty()) {
            let fmt = infer_value_format(&local, &val);
            seen_paths.push(path_key);
            entries.push(ViewEntry::Field {
                path: full_path,
                label: local,
                unit: String::new(),
                group_digits: false,
                format: fmt,
                code_map: BTreeMap::new(),
                metadata: Some(depth == 0),
            });
        }
    }
}

fn infer_table_columns(
    rows: &[Node<'_, '_>],
    default_ns: Option<&str>,
    uri_to_prefix: &mut BTreeMap<String, String>,
    namespaces: &mut BTreeMap<String, String>,
) -> Vec<TableColumn> {
    let mut columns: Vec<TableColumn> = Vec::new();
    let mut seen_col_keys: Vec<String> = Vec::new();
    for row in rows {
        collect_inferred_columns(
            *row,
            &[],
            0,
            default_ns,
            uri_to_prefix,
            namespaces,
            &mut seen_col_keys,
            &mut columns,
        );
        if columns.len() >= MAX_INFER_TABLE_COLS {
            break;
        }
    }
    columns
}

#[allow(clippy::too_many_arguments)]
fn collect_inferred_columns(
    node: Node<'_, '_>,
    prefix: &[String],
    depth: usize,
    default_ns: Option<&str>,
    uri_to_prefix: &mut BTreeMap<String, String>,
    namespaces: &mut BTreeMap<String, String>,
    seen_keys: &mut Vec<String>,
    columns: &mut Vec<TableColumn>,
) {
    if depth >= 3 || columns.len() >= MAX_INFER_TABLE_COLS {
        return;
    }
    for child in node.children().filter(Node::is_element) {
        if columns.len() >= MAX_INFER_TABLE_COLS {
            break;
        }
        let local = child.tag_name().name();
        if local == "Signature" {
            continue;
        }
        let ns = child.tag_name().namespace().filter(|u| !u.is_empty());
        let seg = qualify_segment(ns, local, default_ns, uri_to_prefix, namespaces);
        let mut path = prefix.to_vec();
        path.push(seg);
        let key = path.join("/");
        if seen_keys.contains(&key) {
            continue;
        }
        if format_jp_date_node(child).is_some() {
            seen_keys.push(key);
            columns.push(TableColumn {
                path,
                label: local.to_owned(),
                unit: String::new(),
                group_digits: false,
                format: Some(ValueFormat::JpEraDate),
                code_map: BTreeMap::new(),
            });
            continue;
        }
        if child.children().any(|c| c.is_element()) {
            collect_inferred_columns(
                child,
                &path,
                depth + 1,
                default_ns,
                uri_to_prefix,
                namespaces,
                seen_keys,
                columns,
            );
            continue;
        }
        if let Some(val) = leaf_text(child).filter(|s| !s.is_empty()) {
            seen_keys.push(key);
            columns.push(TableColumn {
                path,
                label: local.to_owned(),
                unit: String::new(),
                group_digits: false,
                format: infer_value_format(local, &val),
                code_map: BTreeMap::new(),
            });
        }
    }
}

fn qualify_segment(
    ns: Option<&str>,
    local: &str,
    default_ns: Option<&str>,
    uri_to_prefix: &mut BTreeMap<String, String>,
    namespaces: &mut BTreeMap<String, String>,
) -> String {
    match ns {
        None => local.to_owned(),
        Some(uri) if Some(uri) == default_ns => local.to_owned(),
        Some(uri) => {
            let prefix = if let Some(existing) = uri_to_prefix.get(uri) {
                existing.clone()
            } else {
                let p = format!("ns{}", uri_to_prefix.len() + 1);
                uri_to_prefix.insert(uri.to_owned(), p.clone());
                namespaces.insert(p.clone(), uri.to_owned());
                p
            };
            format!("{prefix}:{local}")
        }
    }
}

fn infer_value_format(local: &str, value: &str) -> Option<ValueFormat> {
    let trimmed = value.trim();
    if is_compact_date_value(trimmed) {
        return Some(ValueFormat::CompactDate);
    }
    let digits = trimmed.strip_prefix('-').unwrap_or(trimmed);
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let lower = local.to_ascii_lowercase();
    let looks_identifier = [
        "id",
        "code",
        "no",
        "num",
        "zip",
        "tel",
        "phone",
        "year",
        "date",
        "番号",
        "コード",
        "郵便",
        "電話",
    ]
    .iter()
    .any(|h| lower.contains(h));
    if looks_identifier {
        return None;
    }
    let looks_amount = [
        "amount", "price", "total", "gaku", "kin", "yen", "金額", "額", "費", "料", "税", "残高",
    ]
    .iter()
    .any(|h| lower.contains(h));
    if looks_amount && digits.len() >= 2 {
        return Some(ValueFormat::Jpy);
    }
    if digits.len() >= 4 {
        return Some(ValueFormat::CommaInt);
    }
    None
}

fn is_compact_date_value(s: &str) -> bool {
    if s.len() != 8 || !s.bytes().all(|b| b.is_ascii_digit()) {
        return false;
    }
    let Ok(y) = s[0..4].parse::<u32>() else {
        return false;
    };
    let Ok(m) = s[4..6].parse::<u32>() else {
        return false;
    };
    let Ok(d) = s[6..8].parse::<u32>() else {
        return false;
    };
    (1900..=2100).contains(&y) && (1..=12).contains(&m) && (1..=31).contains(&d)
}
