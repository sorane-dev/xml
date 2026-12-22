// SPDX-License-Identifier: MIT OR Apache-2.0

//! Clean-room XPath 1.0 lexer, parser, evaluator, and XSLT match-pattern engine over `roxmltree`.

use std::{
    collections::{BTreeMap, BTreeSet},
    sync::Arc,
};

use roxmltree::{Document, Node};

use crate::{
    error::GovXmlError,
    xml_util::{DEFAULT_MAX_XML_NODES, parse_xml_stripped, strip_external_doctype},
    xslt::{
        ResourceResolver, normalize_rel_path,
        serialize::{OutNode, nodes_plain_text},
    },
};

/// Decimal formatting symbols configured via `xsl:decimal-format`.
#[derive(Debug, Clone)]
pub struct DecimalFormat {
    pub decimal_separator: char,
    pub grouping_separator: char,
    pub minus_sign: char,
    pub zero_digit: char,
    pub digit: char,
    pub pattern_separator: char,
    pub percent: char,
    pub per_mille: char,
    pub nan: String,
    pub infinity: String,
}

impl Default for DecimalFormat {
    fn default() -> Self {
        Self {
            decimal_separator: '.',
            grouping_separator: ',',
            minus_sign: '-',
            zero_digit: '0',
            digit: '#',
            pattern_separator: ';',
            percent: '%',
            per_mille: '\u{2030}',
            nan: "NaN".into(),
            infinity: "Infinity".into(),
        }
    }
}

/// Name test used by `xsl:strip-space` and `xsl:preserve-space`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SpaceNameTest {
    /// Matches all elements (`*`, priority `-0.5`).
    Any,
    /// Matches all elements in the resolved namespace URI (`prefix:*`, priority `-0.25`).
    NamespaceWildcard(String),
    /// Matches a specific element name and optional namespace URI (`local` / `prefix:local`, priority `0.0`).
    Name {
        namespace: Option<String>,
        local: String,
    },
}

/// Compiled `xsl:strip-space` or `xsl:preserve-space` rule.
#[derive(Debug, Clone, PartialEq)]
pub struct SpaceRule {
    pub test: SpaceNameTest,
    pub strip: bool,
    pub import_precedence: usize,
    pub priority: f64,
    pub order: usize,
}

/// Return true if `node` is a whitespace-only text node that should be stripped under `rules`.
pub fn should_strip_whitespace_text(node: Node<'_, '_>, rules: &[SpaceRule]) -> bool {
    if rules.is_empty() || !node.is_text() {
        return false;
    }
    let text = node.text().unwrap_or("");
    if !text
        .bytes()
        .all(|b| matches!(b, b' ' | b'\t' | b'\r' | b'\n'))
    {
        return false;
    }
    let Some(parent) = node.parent().filter(Node::is_element) else {
        return false;
    };
    for anc in parent.ancestors() {
        if anc.is_element()
            && let Some(val) = anc.attribute((roxmltree::NS_XML_URI, "space"))
        {
            if val.trim() == "preserve" {
                return false;
            }
            if val.trim() == "default" {
                break;
            }
        }
    }
    let mut best: Option<(usize, f64, bool, usize, bool)> = None;
    for rule in rules {
        let matched = match &rule.test {
            SpaceNameTest::Any => true,
            SpaceNameTest::NamespaceWildcard(ns) => {
                parent.tag_name().namespace() == Some(ns.as_str())
            }
            SpaceNameTest::Name { namespace, local } => {
                parent.tag_name().name() == local.as_str()
                    && parent.tag_name().namespace() == namespace.as_deref()
            }
        };
        if !matched {
            continue;
        }
        // On exact precedence/priority tie, preserve-space beats strip-space, then later declaration order.
        let score = (
            rule.import_precedence,
            rule.priority,
            !rule.strip,
            rule.order,
        );
        let replace = match best {
            None => true,
            Some((bp, bprio, bpres, bord, _)) => {
                score.0 > bp
                    || (score.0 == bp && score.1 > bprio)
                    || (score.0 == bp
                        && (score.1 - bprio).abs() < f64::EPSILON
                        && ((score.2 && !bpres) || (score.2 == bpres && score.3 > bord)))
            }
        };
        if replace {
            best = Some((score.0, score.1, score.2, score.3, rule.strip));
        }
    }
    best.is_some_and(|(_, _, _, _, strip)| strip)
}

/// Immutable owned XML tree backing `exsl:node-set()` result-tree fragments and
/// external documents loaded via `document(uri)`.
#[derive(Debug)]
pub struct OwnedDoc {
    pub id: u64,
    pub nodes: Vec<OwnedNode>,
}

/// Single node inside an [`OwnedDoc`].
#[derive(Debug)]
pub struct OwnedNode {
    pub parent: Option<usize>,
    pub children: Vec<usize>,
    pub kind: OwnedNodeKind,
}

/// Node kind payload for an [`OwnedNode`].
#[derive(Debug)]
pub enum OwnedNodeKind {
    Root,
    Element {
        local: String,
        prefix: Option<String>,
        namespace: Option<String>,
        attrs: Vec<OwnedAttr>,
    },
    Text(String),
    Comment(String),
    Pi {
        target: String,
        value: Option<String>,
    },
}

/// Attribute payload stored on an [`OwnedNodeKind::Element`].
#[derive(Debug)]
pub struct OwnedAttr {
    pub local: String,
    pub prefix: Option<String>,
    pub namespace: Option<String>,
    pub value: String,
}

impl OwnedDoc {
    /// Build an [`OwnedDoc`] from XSLT result-tree fragment [`OutNode`] items.
    pub fn from_out_nodes(
        nodes: &[OutNode],
        id: u64,
        max_nodes: usize,
    ) -> Result<Arc<Self>, GovXmlError> {
        let mut owned = Self {
            id,
            nodes: vec![OwnedNode {
                parent: None,
                children: Vec::new(),
                kind: OwnedNodeKind::Root,
            }],
        };
        let ns_map = BTreeMap::new();
        for n in nodes {
            owned.append_out_node(0, n, &ns_map, max_nodes)?;
        }
        Ok(Arc::new(owned))
    }

    fn push_node(
        &mut self,
        parent: usize,
        kind: OwnedNodeKind,
        max_nodes: usize,
    ) -> Result<usize, GovXmlError> {
        if self.nodes.len() >= max_nodes {
            return Err(GovXmlError::SizeLimit(format!(
                "owned XML node count exceeds limit ({max_nodes})"
            )));
        }
        let idx = self.nodes.len();
        self.nodes.push(OwnedNode {
            parent: Some(parent),
            children: Vec::new(),
            kind,
        });
        self.nodes[parent].children.push(idx);
        Ok(idx)
    }

    fn append_out_node(
        &mut self,
        parent: usize,
        node: &OutNode,
        parent_ns: &BTreeMap<String, String>,
        max_nodes: usize,
    ) -> Result<(), GovXmlError> {
        match node {
            OutNode::Text { text, .. } => {
                self.push_node(parent, OwnedNodeKind::Text(text.clone()), max_nodes)?;
            }
            OutNode::Comment(text) => {
                self.push_node(parent, OwnedNodeKind::Comment(text.clone()), max_nodes)?;
            }
            OutNode::Element {
                tag,
                attrs,
                children,
            } => {
                let mut scope_ns = parent_ns.clone();
                for (k, v) in attrs {
                    if k == "xmlns" {
                        if v.is_empty() {
                            scope_ns.remove("");
                        } else {
                            scope_ns.insert(String::new(), v.clone());
                        }
                    } else if let Some(prefix) = k.strip_prefix("xmlns:") {
                        if v.is_empty() {
                            scope_ns.remove(prefix);
                        } else {
                            scope_ns.insert(prefix.to_owned(), v.clone());
                        }
                    }
                }
                let (prefix, local) = match tag.split_once(':') {
                    Some((p, l)) => (Some(p.to_owned()), l.to_owned()),
                    None => (None, tag.clone()),
                };
                let namespace = match prefix.as_deref() {
                    Some(p) => scope_ns.get(p).cloned(),
                    None => scope_ns.get("").cloned(),
                };
                let mut owned_attrs = Vec::new();
                for (k, v) in attrs {
                    if k == "xmlns" || k.starts_with("xmlns:") {
                        continue;
                    }
                    let (ap, al) = match k.split_once(':') {
                        Some((p, l)) => (Some(p.to_owned()), l.to_owned()),
                        None => (None, k.clone()),
                    };
                    // Per XML Namespaces 1.0, default namespace does not apply to unprefixed attributes.
                    let ans = match ap.as_deref() {
                        Some("xml") => Some(roxmltree::NS_XML_URI.to_owned()),
                        Some(p) => scope_ns.get(p).cloned(),
                        None => None,
                    };
                    owned_attrs.push(OwnedAttr {
                        local: al,
                        prefix: ap,
                        namespace: ans,
                        value: v.clone(),
                    });
                }
                let elem_idx = self.push_node(
                    parent,
                    OwnedNodeKind::Element {
                        local,
                        prefix,
                        namespace,
                        attrs: owned_attrs,
                    },
                    max_nodes,
                )?;
                for child in children {
                    self.append_out_node(elem_idx, child, &scope_ns, max_nodes)?;
                }
            }
        }
        Ok(())
    }

    /// Build an [`OwnedDoc`] from a parsed `roxmltree::Document` (used for external `document(uri)`).
    pub fn from_roxml_doc(
        doc: &Document<'_>,
        id: u64,
        max_nodes: usize,
    ) -> Result<Arc<Self>, GovXmlError> {
        let mut owned = Self {
            id,
            nodes: vec![OwnedNode {
                parent: None,
                children: Vec::new(),
                kind: OwnedNodeKind::Root,
            }],
        };
        for child in doc.root().children() {
            owned.append_roxml_node(0, child, max_nodes)?;
        }
        Ok(Arc::new(owned))
    }

    fn append_roxml_node(
        &mut self,
        parent: usize,
        node: Node<'_, '_>,
        max_nodes: usize,
    ) -> Result<(), GovXmlError> {
        if node.is_text() {
            self.push_node(
                parent,
                OwnedNodeKind::Text(node.text().unwrap_or("").to_owned()),
                max_nodes,
            )?;
        } else if node.is_comment() {
            self.push_node(
                parent,
                OwnedNodeKind::Comment(node.text().unwrap_or("").to_owned()),
                max_nodes,
            )?;
        } else if node.is_pi() {
            if let Some(pi) = node.pi() {
                self.push_node(
                    parent,
                    OwnedNodeKind::Pi {
                        target: pi.target.to_owned(),
                        value: pi.value.map(str::to_owned),
                    },
                    max_nodes,
                )?;
            }
        } else if node.is_element() {
            let local = node.tag_name().name().to_owned();
            let namespace = node.tag_name().namespace().map(str::to_owned);
            let prefix = namespace
                .as_deref()
                .and_then(|ns| node.lookup_prefix(ns))
                .filter(|p| !p.is_empty())
                .map(str::to_owned);
            let attrs: Vec<OwnedAttr> = node
                .attributes()
                .map(|a| {
                    let ans = a.namespace().map(str::to_owned);
                    let ap = ans
                        .as_deref()
                        .and_then(|ns| node.lookup_prefix(ns))
                        .filter(|p| !p.is_empty())
                        .map(str::to_owned);
                    OwnedAttr {
                        local: a.name().to_owned(),
                        prefix: ap,
                        namespace: ans,
                        value: a.value().to_owned(),
                    }
                })
                .collect();
            let elem_idx = self.push_node(
                parent,
                OwnedNodeKind::Element {
                    local,
                    prefix,
                    namespace,
                    attrs,
                },
                max_nodes,
            )?;
            for child in node.children() {
                self.append_roxml_node(elem_idx, child, max_nodes)?;
            }
        }
        Ok(())
    }

    pub fn string_value(&self, idx: usize) -> String {
        match &self.nodes[idx].kind {
            OwnedNodeKind::Text(t) | OwnedNodeKind::Comment(t) => t.clone(),
            OwnedNodeKind::Pi { value, .. } => value.clone().unwrap_or_default(),
            OwnedNodeKind::Root | OwnedNodeKind::Element { .. } => {
                let mut out = String::new();
                self.collect_text(idx, &mut out);
                out
            }
        }
    }

    fn collect_text(&self, idx: usize, out: &mut String) {
        let node = &self.nodes[idx];
        match &node.kind {
            OwnedNodeKind::Text(t) => out.push_str(t),
            OwnedNodeKind::Root | OwnedNodeKind::Element { .. } => {
                for &c in &node.children {
                    self.collect_text(c, out);
                }
            }
            OwnedNodeKind::Comment(_) | OwnedNodeKind::Pi { .. } => {}
        }
    }

    fn collect_descendants(&self, idx: usize, include_self: bool, out: &mut Vec<usize>) {
        if include_self {
            out.push(idx);
        }
        for &c in &self.nodes[idx].children {
            self.collect_descendants(c, true, out);
        }
    }

    fn collect_descendants_rev(&self, idx: usize, out: &mut Vec<usize>) {
        for &c in self.nodes[idx].children.iter().rev() {
            self.collect_descendants_rev(c, out);
        }
        out.push(idx);
    }

    fn lookup_attr(&self, elem_idx: usize, local: &str, ns: Option<&str>) -> Option<&str> {
        let OwnedNodeKind::Element { attrs, .. } = &self.nodes[elem_idx].kind else {
            return None;
        };
        attrs
            .iter()
            .find(|a| a.local == local && a.namespace.as_deref() == ns)
            .map(|a| a.value.as_str())
    }
}

/// Wrapper for a `roxmltree::Node`, attribute node, or owned node from `exsl:node-set()` / `document()`.
#[derive(Debug, Clone)]
pub enum XNode<'a, 'i> {
    Node(Node<'a, 'i>),
    Attr {
        owner: Node<'a, 'i>,
        index: usize,
    },
    Owned {
        doc: Arc<OwnedDoc>,
        idx: usize,
    },
    OwnedAttr {
        doc: Arc<OwnedDoc>,
        owner: usize,
        index: usize,
    },
}

impl PartialEq for XNode<'_, '_> {
    fn eq(&self, other: &Self) -> bool {
        self.doc_order_key() == other.doc_order_key()
    }
}

impl Eq for XNode<'_, '_> {}

impl<'a, 'i> XNode<'a, 'i> {
    /// Return a deterministic document-order key `(kind_tag, doc_id, node_id, attr_rank)`.
    pub fn doc_order_key(&self) -> (u8, usize, u32, usize) {
        match self {
            Self::Node(n) => (
                0,
                std::ptr::from_ref(n.document()) as usize,
                n.id().get(),
                0,
            ),
            Self::Attr { owner, index } => (
                0,
                std::ptr::from_ref(owner.document()) as usize,
                owner.id().get(),
                *index + 1,
            ),
            Self::Owned { doc, idx } => (1, doc.id as usize, *idx as u32, 0),
            Self::OwnedAttr { doc, owner, index } => {
                (1, doc.id as usize, *owner as u32, *index + 1)
            }
        }
    }

    /// Return the root node of the document owning this node.
    pub fn root_node(&self) -> Self {
        match self {
            Self::Node(n) => Self::Node(n.document().root()),
            Self::Attr { owner, .. } => Self::Node(owner.document().root()),
            Self::Owned { doc, .. } | Self::OwnedAttr { doc, .. } => Self::Owned {
                doc: Arc::clone(doc),
                idx: 0,
            },
        }
    }

    /// Return the parent node of this node, if any.
    pub fn parent_node(&self) -> Option<Self> {
        match self {
            Self::Node(n) => n.parent().map(Self::Node),
            Self::Attr { owner, .. } => Some(Self::Node(*owner)),
            Self::Owned { doc, idx } => doc.nodes[*idx].parent.map(|p| Self::Owned {
                doc: Arc::clone(doc),
                idx: p,
            }),
            Self::OwnedAttr { doc, owner, .. } => Some(Self::Owned {
                doc: Arc::clone(doc),
                idx: *owner,
            }),
        }
    }

    /// Return true if this node is a document root node.
    pub fn is_root(&self) -> bool {
        match self {
            Self::Node(n) => n.is_root(),
            Self::Owned { doc, idx } => matches!(doc.nodes[*idx].kind, OwnedNodeKind::Root),
            Self::Attr { .. } | Self::OwnedAttr { .. } => false,
        }
    }

    /// Return true if this node is an element node.
    pub fn is_element(&self) -> bool {
        match self {
            Self::Node(n) => n.is_element(),
            Self::Owned { doc, idx } => {
                matches!(doc.nodes[*idx].kind, OwnedNodeKind::Element { .. })
            }
            Self::Attr { .. } | Self::OwnedAttr { .. } => false,
        }
    }

    /// Return the string-value of this node as defined by XPath 1.0.
    pub fn string_value(&self) -> String {
        match self {
            Self::Attr { owner, index } => owner
                .attributes()
                .nth(*index)
                .map(|a| a.value().to_owned())
                .unwrap_or_default(),
            Self::Node(n) => node_string_value(*n),
            Self::Owned { doc, idx } => doc.string_value(*idx),
            Self::OwnedAttr { doc, owner, index } => match &doc.nodes[*owner].kind {
                OwnedNodeKind::Element { attrs, .. } => attrs
                    .get(*index)
                    .map(|a| a.value.clone())
                    .unwrap_or_default(),
                _ => String::new(),
            },
        }
    }

    /// Return the local name of this node (empty for root/text/comment).
    pub fn local_name(&self) -> &str {
        match self {
            Self::Attr { owner, index } => owner
                .attributes()
                .nth(*index)
                .map(|a| a.name())
                .unwrap_or(""),
            Self::Node(n) => {
                if n.is_element() {
                    n.tag_name().name()
                } else if n.is_pi() {
                    n.pi().map(|p| p.target).unwrap_or("")
                } else {
                    ""
                }
            }
            Self::Owned { doc, idx } => match &doc.nodes[*idx].kind {
                OwnedNodeKind::Element { local, .. } => local.as_str(),
                OwnedNodeKind::Pi { target, .. } => target.as_str(),
                _ => "",
            },
            Self::OwnedAttr { doc, owner, index } => match &doc.nodes[*owner].kind {
                OwnedNodeKind::Element { attrs, .. } => {
                    attrs.get(*index).map(|a| a.local.as_str()).unwrap_or("")
                }
                _ => "",
            },
        }
    }

    /// Return the qualified name (`prefix:local` when prefixed, otherwise `local`).
    pub fn qualified_name(&self) -> String {
        match self {
            Self::Attr { owner, index } => owner
                .attributes()
                .nth(*index)
                .map(|a| {
                    if let Some(ns) = a.namespace()
                        && let Some(prefix) = owner.lookup_prefix(ns)
                        && !prefix.is_empty()
                    {
                        format!("{prefix}:{}", a.name())
                    } else {
                        a.name().to_owned()
                    }
                })
                .unwrap_or_default(),
            Self::Node(n) => {
                if n.is_element() {
                    if let Some(ns) = n.tag_name().namespace()
                        && let Some(prefix) = n.lookup_prefix(ns)
                        && !prefix.is_empty()
                    {
                        format!("{prefix}:{}", n.tag_name().name())
                    } else {
                        n.tag_name().name().to_owned()
                    }
                } else if n.is_pi() {
                    n.pi().map(|p| p.target.to_owned()).unwrap_or_default()
                } else {
                    String::new()
                }
            }
            Self::Owned { doc, idx } => match &doc.nodes[*idx].kind {
                OwnedNodeKind::Element { prefix, local, .. } => match prefix.as_deref() {
                    Some(p) if !p.is_empty() => format!("{p}:{local}"),
                    _ => local.clone(),
                },
                OwnedNodeKind::Pi { target, .. } => target.clone(),
                _ => String::new(),
            },
            Self::OwnedAttr { doc, owner, index } => match &doc.nodes[*owner].kind {
                OwnedNodeKind::Element { attrs, .. } => attrs
                    .get(*index)
                    .map(|a| match a.prefix.as_deref() {
                        Some(p) if !p.is_empty() => format!("{p}:{}", a.local),
                        _ => a.local.clone(),
                    })
                    .unwrap_or_default(),
                _ => String::new(),
            },
        }
    }

    /// Return the namespace URI of this node (empty if none).
    pub fn namespace_uri(&self) -> &str {
        match self {
            Self::Attr { owner, index } => owner
                .attributes()
                .nth(*index)
                .and_then(|a| a.namespace())
                .unwrap_or(""),
            Self::Node(n) => {
                if n.is_element() {
                    n.tag_name().namespace().unwrap_or("")
                } else {
                    ""
                }
            }
            Self::Owned { doc, idx } => match &doc.nodes[*idx].kind {
                OwnedNodeKind::Element { namespace, .. } => namespace.as_deref().unwrap_or(""),
                _ => "",
            },
            Self::OwnedAttr { doc, owner, index } => match &doc.nodes[*owner].kind {
                OwnedNodeKind::Element { attrs, .. } => attrs
                    .get(*index)
                    .and_then(|a| a.namespace.as_deref())
                    .unwrap_or(""),
                _ => "",
            },
        }
    }
}

/// Return the XPath 1.0 string-value of a `roxmltree::Node`.
pub fn node_string_value(node: Node<'_, '_>) -> String {
    if node.is_text() || node.is_comment() {
        return node.text().unwrap_or("").to_owned();
    }
    if node.is_pi() {
        return node.pi().and_then(|p| p.value).unwrap_or("").to_owned();
    }
    let mut out = String::new();
    for d in node.descendants() {
        if d.is_text()
            && let Some(t) = d.text()
        {
            out.push_str(t);
        }
    }
    out
}

/// XPath 1.0 runtime value.
#[derive(Debug, Clone)]
pub enum XVal<'a, 'i> {
    NodeSet(Vec<XNode<'a, 'i>>),
    Rtf(Vec<OutNode>),
    String(String),
    Number(f64),
    Bool(bool),
}

impl<'a, 'i> XVal<'a, 'i> {
    /// Convert this value to a string using XPath 1.0 rules.
    pub fn to_xpath_string(&self) -> String {
        match self {
            Self::String(s) => s.clone(),
            Self::Rtf(nodes) => nodes_plain_text(nodes),
            Self::Bool(b) => if *b { "true" } else { "false" }.to_owned(),
            Self::Number(n) => format_xpath_number(*n),
            Self::NodeSet(nodes) => nodes.first().map(|n| n.string_value()).unwrap_or_default(),
        }
    }

    /// Convert this value to a boolean using XPath 1.0 rules.
    pub fn to_xpath_bool(&self) -> bool {
        match self {
            Self::Bool(b) => *b,
            Self::Number(n) => !n.is_nan() && *n != 0.0,
            Self::String(s) => !s.is_empty(),
            Self::Rtf(_) => true,
            Self::NodeSet(nodes) => !nodes.is_empty(),
        }
    }

    /// Convert this value to an IEEE 754 number using XPath 1.0 rules.
    pub fn to_xpath_number(&self) -> f64 {
        match self {
            Self::Number(n) => *n,
            Self::Bool(b) => {
                if *b {
                    1.0
                } else {
                    0.0
                }
            }
            Self::String(s) => parse_xpath_number(s),
            Self::Rtf(nodes) => parse_xpath_number(&nodes_plain_text(nodes)),
            Self::NodeSet(_) => parse_xpath_number(&self.to_xpath_string()),
        }
    }
}

/// Format a float following XPath 1.0 string conversion rules.
pub fn format_xpath_number(n: f64) -> String {
    if n.is_nan() {
        return "NaN".into();
    }
    if n == 0.0 {
        return "0".into();
    }
    if n.is_infinite() {
        return if n.is_sign_positive() {
            "Infinity".into()
        } else {
            "-Infinity".into()
        };
    }
    if n.fract() == 0.0 && n.abs() < 1e15 {
        return format!("{n:.0}");
    }
    let s = format!("{n}");
    if s.contains('.') {
        s.trim_end_matches('0').trim_end_matches('.').to_owned()
    } else {
        s
    }
}

/// Parse a string into an XPath number (`NaN` on invalid input).
pub fn parse_xpath_number(s: &str) -> f64 {
    let t = s.trim();
    if t.is_empty() {
        return f64::NAN;
    }
    t.parse::<f64>().unwrap_or(f64::NAN)
}

/// Evaluation context passed to [`eval_expr`].
pub struct EvalContext<'a, 'i, 'e> {
    pub doc: &'a Document<'i>,
    pub stylesheet_doc: Option<&'a Document<'i>>,
    pub resolver: Option<&'e dyn ResourceResolver>,
    pub allow_document_fn: bool,
    pub next_owned_doc_id: &'e mut u64,
    pub loaded_docs: &'e mut BTreeMap<String, Arc<OwnedDoc>>,
    pub node: XNode<'a, 'i>,
    pub current_node: XNode<'a, 'i>,
    pub position: usize,
    pub last: usize,
    pub vars: &'e BTreeMap<String, XVal<'a, 'i>>,
    pub namespaces: &'e BTreeMap<String, String>,
    pub decimal_formats: &'e BTreeMap<String, DecimalFormat>,
    pub keys: &'e BTreeMap<(String, String), Vec<XNode<'a, 'i>>>,
    pub space_rules: &'e [SpaceRule],
    pub steps: &'e mut usize,
    pub max_steps: usize,
}

impl<'a, 'i, 'e> EvalContext<'a, 'i, 'e> {
    fn tick(&mut self) -> Result<(), GovXmlError> {
        *self.steps += 1;
        if *self.steps > self.max_steps {
            return Err(GovXmlError::Xslt(format!(
                "XSLT step limit exceeded ({})",
                self.max_steps
            )));
        }
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// AST
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
pub enum Expr {
    Literal(String),
    Number(f64),
    VarRef(String),
    Path {
        absolute: bool,
        steps: Vec<Step>,
    },
    Filter {
        expr: Box<Expr>,
        predicates: Vec<Expr>,
        steps: Vec<Step>,
    },
    Union(Box<Expr>, Box<Expr>),
    Binary {
        op: BinOp,
        left: Box<Expr>,
        right: Box<Expr>,
    },
    Neg(Box<Expr>),
    FuncCall {
        name: String,
        args: Vec<Expr>,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BinOp {
    Or,
    And,
    Eq,
    Neq,
    Lt,
    Le,
    Gt,
    Ge,
    Add,
    Sub,
    Mul,
    Div,
    Mod,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Axis {
    Child,
    Attribute,
    SelfAxis,
    Parent,
    Descendant,
    DescendantOrSelf,
    Ancestor,
    AncestorOrSelf,
    FollowingSibling,
    PrecedingSibling,
    Following,
    Preceding,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NodeTest {
    Any,
    Name {
        prefix: Option<String>,
        local: String,
    },
    PrefixWildcard(String),
    Text,
    Node,
    Comment,
    ProcessingInstruction(Option<String>),
}

#[derive(Debug, Clone)]
pub struct Step {
    pub axis: Axis,
    pub test: NodeTest,
    pub predicates: Vec<Expr>,
}

/// One branch of an XSLT `match` pattern (`a/b[1] | @attr`).
#[derive(Debug, Clone)]
pub struct PatternBranch {
    pub absolute: bool,
    pub steps: Vec<Step>,
    pub priority: f64,
}

// ---------------------------------------------------------------------------
// Lexer
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq)]
enum Tok {
    Name(String),
    Literal(String),
    Number(f64),
    Slash,
    DoubleSlash,
    Dot,
    DoubleDot,
    At,
    ColonColon,
    LParen,
    RParen,
    LBracket,
    RBracket,
    Comma,
    Pipe,
    Plus,
    Minus,
    Star,
    Eq,
    Neq,
    Lt,
    Le,
    Gt,
    Ge,
    Dollar,
}

fn tokenize(input: &str) -> Result<Vec<Tok>, GovXmlError> {
    let mut toks = Vec::new();
    let bytes = input.as_bytes();
    let mut i = 0;

    while i < bytes.len() {
        let ch = bytes[i];
        if ch.is_ascii_whitespace() {
            i += 1;
            continue;
        }
        match ch {
            b'/' => {
                if bytes.get(i + 1) == Some(&b'/') {
                    toks.push(Tok::DoubleSlash);
                    i += 2;
                } else {
                    toks.push(Tok::Slash);
                    i += 1;
                }
            }
            b'.' => {
                if bytes.get(i + 1) == Some(&b'.') {
                    toks.push(Tok::DoubleDot);
                    i += 2;
                } else if bytes.get(i + 1).is_some_and(|b| b.is_ascii_digit()) {
                    let start = i;
                    i += 1;
                    while i < bytes.len() && bytes[i].is_ascii_digit() {
                        i += 1;
                    }
                    let num = input[start..i].parse::<f64>().map_err(|_| {
                        GovXmlError::Xslt(format!("invalid number in XPath: {input}"))
                    })?;
                    toks.push(Tok::Number(num));
                } else {
                    toks.push(Tok::Dot);
                    i += 1;
                }
            }
            b'@' => {
                toks.push(Tok::At);
                i += 1;
            }
            b':' if bytes.get(i + 1) == Some(&b':') => {
                toks.push(Tok::ColonColon);
                i += 2;
            }
            b'(' => {
                toks.push(Tok::LParen);
                i += 1;
            }
            b')' => {
                toks.push(Tok::RParen);
                i += 1;
            }
            b'[' => {
                toks.push(Tok::LBracket);
                i += 1;
            }
            b']' => {
                toks.push(Tok::RBracket);
                i += 1;
            }
            b',' => {
                toks.push(Tok::Comma);
                i += 1;
            }
            b'|' => {
                toks.push(Tok::Pipe);
                i += 1;
            }
            b'+' => {
                toks.push(Tok::Plus);
                i += 1;
            }
            b'-' => {
                toks.push(Tok::Minus);
                i += 1;
            }
            b'*' => {
                toks.push(Tok::Star);
                i += 1;
            }
            b'=' => {
                toks.push(Tok::Eq);
                i += 1;
            }
            b'!' if bytes.get(i + 1) == Some(&b'=') => {
                toks.push(Tok::Neq);
                i += 2;
            }
            b'<' => {
                if bytes.get(i + 1) == Some(&b'=') {
                    toks.push(Tok::Le);
                    i += 2;
                } else {
                    toks.push(Tok::Lt);
                    i += 1;
                }
            }
            b'>' => {
                if bytes.get(i + 1) == Some(&b'=') {
                    toks.push(Tok::Ge);
                    i += 2;
                } else {
                    toks.push(Tok::Gt);
                    i += 1;
                }
            }
            b'$' => {
                toks.push(Tok::Dollar);
                i += 1;
            }
            b'\'' | b'"' => {
                let q = ch;
                i += 1;
                let start = i;
                while i < bytes.len() && bytes[i] != q {
                    i += 1;
                }
                if i >= bytes.len() {
                    return Err(GovXmlError::Xslt(format!(
                        "unterminated string literal in XPath: {input}"
                    )));
                }
                toks.push(Tok::Literal(input[start..i].to_owned()));
                i += 1;
            }
            b'0'..=b'9' => {
                let start = i;
                while i < bytes.len() && bytes[i].is_ascii_digit() {
                    i += 1;
                }
                if bytes.get(i) == Some(&b'.') {
                    i += 1;
                    while i < bytes.len() && bytes[i].is_ascii_digit() {
                        i += 1;
                    }
                }
                let num = input[start..i]
                    .parse::<f64>()
                    .map_err(|_| GovXmlError::Xslt(format!("invalid number in XPath: {input}")))?;
                toks.push(Tok::Number(num));
            }
            _ => {
                let rest = &input[i..];
                let mut chars = rest.char_indices();
                let Some((_, first)) = chars.next() else {
                    break;
                };
                if !is_name_start(first) {
                    return Err(GovXmlError::Xslt(format!(
                        "unexpected character '{first}' in XPath: {input}"
                    )));
                }
                let mut len = first.len_utf8();
                let tail = &rest[len..];
                let mut iter = tail.char_indices().peekable();
                while let Some(&(rel, c)) = iter.peek() {
                    if c == ':' {
                        // Stop before `::` axis separator!
                        if tail[rel..].starts_with("::") {
                            break;
                        }
                        // Allow prefix:name and prefix:* QName tokens.
                        let after_colon = &tail[rel + 1..];
                        if after_colon.starts_with('*') {
                            len += 2;
                            iter.next();
                            iter.next();
                            break;
                        }
                        if after_colon.chars().next().is_some_and(is_name_start) {
                            len += 1;
                            iter.next();
                            continue;
                        }
                        break;
                    }
                    if is_name_char(c) {
                        len += c.len_utf8();
                        iter.next();
                    } else {
                        break;
                    }
                }
                toks.push(Tok::Name(rest[..len].to_owned()));
                i += len;
            }
        }
    }
    Ok(toks)
}

fn is_name_start(c: char) -> bool {
    c == '_' || c.is_alphabetic()
}

fn is_name_char(c: char) -> bool {
    c == '_' || c == '-' || c == '.' || c.is_alphanumeric()
}

// ---------------------------------------------------------------------------
// Parser
// ---------------------------------------------------------------------------

struct Parser {
    toks: Vec<Tok>,
    pos: usize,
}

impl Parser {
    fn peek(&self) -> Option<&Tok> {
        self.toks.get(self.pos)
    }

    fn peek_at(&self, offset: usize) -> Option<&Tok> {
        self.toks.get(self.pos + offset)
    }

    fn next(&mut self) -> Option<Tok> {
        let tok = self.toks.get(self.pos).cloned();
        if tok.is_some() {
            self.pos += 1;
        }
        tok
    }

    fn eat(&mut self, expected: &Tok) -> bool {
        if self.peek() == Some(expected) {
            self.pos += 1;
            true
        } else {
            false
        }
    }

    fn expect(&mut self, expected: &Tok) -> Result<(), GovXmlError> {
        if self.eat(expected) {
            Ok(())
        } else {
            Err(GovXmlError::Xslt(format!(
                "expected {expected:?} in XPath, got {:?}",
                self.peek()
            )))
        }
    }

    fn parse_or(&mut self) -> Result<Expr, GovXmlError> {
        let mut left = self.parse_and()?;
        while matches!(self.peek(), Some(Tok::Name(n)) if n == "or") {
            self.pos += 1;
            let right = self.parse_and()?;
            left = Expr::Binary {
                op: BinOp::Or,
                left: Box::new(left),
                right: Box::new(right),
            };
        }
        Ok(left)
    }

    fn parse_and(&mut self) -> Result<Expr, GovXmlError> {
        let mut left = self.parse_eq()?;
        while matches!(self.peek(), Some(Tok::Name(n)) if n == "and") {
            self.pos += 1;
            let right = self.parse_eq()?;
            left = Expr::Binary {
                op: BinOp::And,
                left: Box::new(left),
                right: Box::new(right),
            };
        }
        Ok(left)
    }

    fn parse_eq(&mut self) -> Result<Expr, GovXmlError> {
        let mut left = self.parse_rel()?;
        loop {
            let op = match self.peek() {
                Some(Tok::Eq) => BinOp::Eq,
                Some(Tok::Neq) => BinOp::Neq,
                _ => break,
            };
            self.pos += 1;
            let right = self.parse_rel()?;
            left = Expr::Binary {
                op,
                left: Box::new(left),
                right: Box::new(right),
            };
        }
        Ok(left)
    }

    fn parse_rel(&mut self) -> Result<Expr, GovXmlError> {
        let mut left = self.parse_add()?;
        loop {
            let op = match self.peek() {
                Some(Tok::Lt) => BinOp::Lt,
                Some(Tok::Le) => BinOp::Le,
                Some(Tok::Gt) => BinOp::Gt,
                Some(Tok::Ge) => BinOp::Ge,
                _ => break,
            };
            self.pos += 1;
            let right = self.parse_add()?;
            left = Expr::Binary {
                op,
                left: Box::new(left),
                right: Box::new(right),
            };
        }
        Ok(left)
    }

    fn parse_add(&mut self) -> Result<Expr, GovXmlError> {
        let mut left = self.parse_mul()?;
        loop {
            let op = match self.peek() {
                Some(Tok::Plus) => BinOp::Add,
                Some(Tok::Minus) => BinOp::Sub,
                _ => break,
            };
            self.pos += 1;
            let right = self.parse_mul()?;
            left = Expr::Binary {
                op,
                left: Box::new(left),
                right: Box::new(right),
            };
        }
        Ok(left)
    }

    fn parse_mul(&mut self) -> Result<Expr, GovXmlError> {
        let mut left = self.parse_unary()?;
        loop {
            let op = match self.peek() {
                Some(Tok::Star) => BinOp::Mul,
                Some(Tok::Name(n)) if n == "div" => BinOp::Div,
                Some(Tok::Name(n)) if n == "mod" => BinOp::Mod,
                _ => break,
            };
            self.pos += 1;
            let right = self.parse_unary()?;
            left = Expr::Binary {
                op,
                left: Box::new(left),
                right: Box::new(right),
            };
        }
        Ok(left)
    }

    fn parse_unary(&mut self) -> Result<Expr, GovXmlError> {
        if self.eat(&Tok::Minus) {
            return Ok(Expr::Neg(Box::new(self.parse_unary()?)));
        }
        self.parse_union()
    }

    fn parse_union(&mut self) -> Result<Expr, GovXmlError> {
        let mut left = self.parse_path_expr()?;
        while self.eat(&Tok::Pipe) {
            let right = self.parse_path_expr()?;
            left = Expr::Union(Box::new(left), Box::new(right));
        }
        Ok(left)
    }

    fn parse_path_expr(&mut self) -> Result<Expr, GovXmlError> {
        match self.peek() {
            Some(Tok::Slash) => {
                self.pos += 1;
                let mut steps = Vec::new();
                if self.starts_step() {
                    self.parse_relative_steps(&mut steps)?;
                }
                return Ok(Expr::Path {
                    absolute: true,
                    steps,
                });
            }
            Some(Tok::DoubleSlash) => {
                self.pos += 1;
                let mut steps = vec![Step {
                    axis: Axis::DescendantOrSelf,
                    test: NodeTest::Node,
                    predicates: Vec::new(),
                }];
                self.parse_relative_steps(&mut steps)?;
                return Ok(Expr::Path {
                    absolute: true,
                    steps,
                });
            }
            _ => {}
        }

        // Check if this is a FilterExpr (literal, number, $var, parenthesized expr, or function call
        // that is NOT a node-type test like text(), node(), comment(), processing-instruction()).
        let is_primary = match self.peek() {
            Some(Tok::Literal(_) | Tok::Number(_) | Tok::Dollar | Tok::LParen) => true,
            Some(Tok::Name(n)) => self.peek_at(1) == Some(&Tok::LParen) && !is_node_type_test(n),
            _ => false,
        };

        if is_primary {
            let expr = self.parse_primary()?;
            let mut predicates = Vec::new();
            while self.eat(&Tok::LBracket) {
                predicates.push(self.parse_or()?);
                self.expect(&Tok::RBracket)?;
            }
            let mut steps = Vec::new();
            if self.eat(&Tok::Slash) {
                self.parse_relative_steps(&mut steps)?;
            } else if self.eat(&Tok::DoubleSlash) {
                steps.push(Step {
                    axis: Axis::DescendantOrSelf,
                    test: NodeTest::Node,
                    predicates: Vec::new(),
                });
                self.parse_relative_steps(&mut steps)?;
            }
            if predicates.is_empty() && steps.is_empty() {
                return Ok(expr);
            }
            return Ok(Expr::Filter {
                expr: Box::new(expr),
                predicates,
                steps,
            });
        }

        let mut steps = Vec::new();
        self.parse_relative_steps(&mut steps)?;
        Ok(Expr::Path {
            absolute: false,
            steps,
        })
    }

    fn parse_primary(&mut self) -> Result<Expr, GovXmlError> {
        match self.next() {
            Some(Tok::Literal(s)) => Ok(Expr::Literal(s)),
            Some(Tok::Number(n)) => Ok(Expr::Number(n)),
            Some(Tok::Dollar) => match self.next() {
                Some(Tok::Name(name)) => Ok(Expr::VarRef(name)),
                other => Err(GovXmlError::Xslt(format!(
                    "expected variable name after '$', got {other:?}"
                ))),
            },
            Some(Tok::LParen) => {
                let inner = self.parse_or()?;
                self.expect(&Tok::RParen)?;
                Ok(inner)
            }
            Some(Tok::Name(name)) => {
                self.expect(&Tok::LParen)?;
                let mut args = Vec::new();
                if !self.eat(&Tok::RParen) {
                    loop {
                        args.push(self.parse_or()?);
                        if !self.eat(&Tok::Comma) {
                            break;
                        }
                    }
                    self.expect(&Tok::RParen)?;
                }
                Ok(Expr::FuncCall { name, args })
            }
            other => Err(GovXmlError::Xslt(format!(
                "unexpected token in XPath primary expression: {other:?}"
            ))),
        }
    }

    fn starts_step(&self) -> bool {
        matches!(
            self.peek(),
            Some(Tok::Name(_) | Tok::Star | Tok::At | Tok::Dot | Tok::DoubleDot)
        )
    }

    fn parse_relative_steps(&mut self, steps: &mut Vec<Step>) -> Result<(), GovXmlError> {
        loop {
            steps.push(self.parse_step()?);
            if self.eat(&Tok::Slash) {
                continue;
            }
            if self.eat(&Tok::DoubleSlash) {
                steps.push(Step {
                    axis: Axis::DescendantOrSelf,
                    test: NodeTest::Node,
                    predicates: Vec::new(),
                });
                continue;
            }
            break;
        }
        Ok(())
    }

    fn parse_step(&mut self) -> Result<Step, GovXmlError> {
        match self.peek() {
            Some(Tok::Dot) => {
                self.pos += 1;
                return Ok(Step {
                    axis: Axis::SelfAxis,
                    test: NodeTest::Node,
                    predicates: Vec::new(),
                });
            }
            Some(Tok::DoubleDot) => {
                self.pos += 1;
                return Ok(Step {
                    axis: Axis::Parent,
                    test: NodeTest::Node,
                    predicates: Vec::new(),
                });
            }
            _ => {}
        }

        let axis = if self.eat(&Tok::At) {
            Axis::Attribute
        } else if let Some(Tok::Name(axis_name)) = self.peek()
            && self.peek_at(1) == Some(&Tok::ColonColon)
        {
            let axis = match axis_name.as_str() {
                "child" => Axis::Child,
                "attribute" => Axis::Attribute,
                "self" => Axis::SelfAxis,
                "parent" => Axis::Parent,
                "descendant" => Axis::Descendant,
                "descendant-or-self" => Axis::DescendantOrSelf,
                "ancestor" => Axis::Ancestor,
                "ancestor-or-self" => Axis::AncestorOrSelf,
                "following-sibling" => Axis::FollowingSibling,
                "preceding-sibling" => Axis::PrecedingSibling,
                "following" => Axis::Following,
                "preceding" => Axis::Preceding,
                other => {
                    return Err(GovXmlError::Xslt(format!(
                        "unsupported XPath axis '{other}::'"
                    )));
                }
            };
            self.pos += 2;
            axis
        } else {
            Axis::Child
        };

        let test = self.parse_node_test()?;
        let mut predicates = Vec::new();
        while self.eat(&Tok::LBracket) {
            predicates.push(self.parse_or()?);
            self.expect(&Tok::RBracket)?;
        }
        Ok(Step {
            axis,
            test,
            predicates,
        })
    }

    fn parse_node_test(&mut self) -> Result<NodeTest, GovXmlError> {
        match self.next() {
            Some(Tok::Star) => Ok(NodeTest::Any),
            Some(Tok::Name(name)) => {
                if self.peek() == Some(&Tok::LParen) && is_node_type_test(&name) {
                    self.pos += 1;
                    let arg = if name == "processing-instruction" {
                        match self.peek() {
                            Some(Tok::Literal(s)) => {
                                let s = s.clone();
                                self.pos += 1;
                                Some(s)
                            }
                            _ => None,
                        }
                    } else {
                        None
                    };
                    self.expect(&Tok::RParen)?;
                    return Ok(match name.as_str() {
                        "text" => NodeTest::Text,
                        "node" => NodeTest::Node,
                        "comment" => NodeTest::Comment,
                        _ => NodeTest::ProcessingInstruction(arg),
                    });
                }
                if name.ends_with(":*") {
                    return Ok(NodeTest::PrefixWildcard(
                        name.trim_end_matches(":*").to_owned(),
                    ));
                }
                if let Some((prefix, local)) = name.split_once(':') {
                    Ok(NodeTest::Name {
                        prefix: Some(prefix.to_owned()),
                        local: local.to_owned(),
                    })
                } else {
                    Ok(NodeTest::Name {
                        prefix: None,
                        local: name,
                    })
                }
            }
            other => Err(GovXmlError::Xslt(format!(
                "expected XPath node test, got {other:?}"
            ))),
        }
    }
}

fn is_node_type_test(name: &str) -> bool {
    matches!(name, "text" | "node" | "comment" | "processing-instruction")
}

/// Parse an XPath 1.0 expression string.
pub fn parse_expr(input: &str) -> Result<Expr, GovXmlError> {
    let toks = tokenize(input)?;
    if toks.is_empty() {
        return Err(GovXmlError::Xslt("empty XPath expression".into()));
    }
    let mut parser = Parser { toks, pos: 0 };
    let expr = parser.parse_or()?;
    if parser.pos < parser.toks.len() {
        return Err(GovXmlError::Xslt(format!(
            "unexpected trailing token in XPath '{input}': {:?}",
            parser.peek()
        )));
    }
    Ok(expr)
}

/// Parse an XSLT `match` pattern into priority-annotated branches.
pub fn parse_pattern(input: &str) -> Result<Vec<PatternBranch>, GovXmlError> {
    let expr = parse_expr(input)?;
    let mut branches = Vec::new();
    flatten_pattern(expr, &mut branches)?;
    Ok(branches)
}

fn flatten_pattern(expr: Expr, out: &mut Vec<PatternBranch>) -> Result<(), GovXmlError> {
    match expr {
        Expr::Union(l, r) => {
            flatten_pattern(*l, out)?;
            flatten_pattern(*r, out)?;
            Ok(())
        }
        Expr::Path { absolute, steps } => {
            let priority = default_pattern_priority(absolute, &steps);
            out.push(PatternBranch {
                absolute,
                steps,
                priority,
            });
            Ok(())
        }
        _ => Err(GovXmlError::Xslt("unsupported XSLT match pattern".into())),
    }
}

fn default_pattern_priority(absolute: bool, steps: &[Step]) -> f64 {
    if absolute && steps.is_empty() {
        return 0.5;
    }
    if steps.len() == 1 && !absolute {
        let s = &steps[0];
        if !s.predicates.is_empty() {
            return 0.5;
        }
        return match &s.test {
            NodeTest::Name { .. } => 0.0,
            NodeTest::PrefixWildcard(_) => -0.25,
            NodeTest::Any
            | NodeTest::Text
            | NodeTest::Node
            | NodeTest::Comment
            | NodeTest::ProcessingInstruction(_) => -0.5,
        };
    }
    0.5
}

// ---------------------------------------------------------------------------
// Evaluator
// ---------------------------------------------------------------------------

/// Evaluate a parsed XPath 1.0 expression against `ctx`.
pub fn eval_expr<'a, 'i, 'e>(
    expr: &Expr,
    ctx: &mut EvalContext<'a, 'i, 'e>,
) -> Result<XVal<'a, 'i>, GovXmlError> {
    ctx.tick()?;
    match expr {
        Expr::Literal(s) => Ok(XVal::String(s.clone())),
        Expr::Number(n) => Ok(XVal::Number(*n)),
        Expr::VarRef(name) => ctx
            .vars
            .get(name)
            .cloned()
            .ok_or_else(|| GovXmlError::Xslt(format!("undefined XSLT variable '${name}'"))),
        Expr::Neg(inner) => Ok(XVal::Number(-eval_expr(inner, ctx)?.to_xpath_number())),
        Expr::Union(l, r) => {
            let mut a = match eval_expr(l, ctx)? {
                XVal::NodeSet(ns) => ns,
                _ => return Err(GovXmlError::Xslt("union operand is not a node-set".into())),
            };
            let b = match eval_expr(r, ctx)? {
                XVal::NodeSet(ns) => ns,
                _ => return Err(GovXmlError::Xslt("union operand is not a node-set".into())),
            };
            a.extend(b);
            sort_dedup(&mut a);
            Ok(XVal::NodeSet(a))
        }
        Expr::Binary { op, left, right } => eval_binary(*op, left, right, ctx),
        Expr::Path { absolute, steps } => {
            let start = if *absolute {
                vec![ctx.node.root_node()]
            } else {
                vec![ctx.node.clone()]
            };
            let result = eval_steps(start, steps, ctx)?;
            Ok(XVal::NodeSet(result))
        }
        Expr::Filter {
            expr,
            predicates,
            steps,
        } => {
            let mut nodes = match eval_expr(expr, ctx)? {
                XVal::NodeSet(ns) => ns,
                _ => {
                    return Err(GovXmlError::Xslt(
                        "filter expression did not evaluate to a node-set".into(),
                    ));
                }
            };
            for pred in predicates {
                nodes = apply_predicate(nodes, pred, ctx)?;
            }
            if !steps.is_empty() {
                nodes = eval_steps(nodes, steps, ctx)?;
            }
            Ok(XVal::NodeSet(nodes))
        }
        Expr::FuncCall { name, args } => eval_func(name, args, ctx),
    }
}

fn eval_steps<'a, 'i, 'e>(
    mut current: Vec<XNode<'a, 'i>>,
    steps: &[Step],
    ctx: &mut EvalContext<'a, 'i, 'e>,
) -> Result<Vec<XNode<'a, 'i>>, GovXmlError> {
    for step in steps {
        let mut next = Vec::new();
        for node in current {
            ctx.tick()?;
            let mut matched =
                select_axis_nodes(node, step.axis, &step.test, ctx.namespaces, ctx.space_rules);
            for pred in &step.predicates {
                matched = apply_predicate(matched, pred, ctx)?;
            }
            next.extend(matched);
        }
        sort_dedup(&mut next);
        current = next;
        if current.is_empty() {
            break;
        }
    }
    Ok(current)
}

fn apply_predicate<'a, 'i, 'e>(
    nodes: Vec<XNode<'a, 'i>>,
    pred: &Expr,
    ctx: &mut EvalContext<'a, 'i, 'e>,
) -> Result<Vec<XNode<'a, 'i>>, GovXmlError> {
    let last = nodes.len();
    let mut kept = Vec::new();
    let saved_node = ctx.node.clone();
    let saved_pos = ctx.position;
    let saved_last = ctx.last;

    for (idx, candidate) in nodes.into_iter().enumerate() {
        let pos = idx + 1;
        ctx.node = candidate.clone();
        ctx.position = pos;
        ctx.last = last;
        let val = eval_expr(pred, ctx)?;
        let keep = match val {
            XVal::Number(n) => (n - pos as f64).abs() < f64::EPSILON,
            other => other.to_xpath_bool(),
        };
        if keep {
            kept.push(candidate);
        }
    }

    ctx.node = saved_node;
    ctx.position = saved_pos;
    ctx.last = saved_last;
    Ok(kept)
}

fn select_axis_nodes<'a, 'i>(
    node: XNode<'a, 'i>,
    axis: Axis,
    test: &NodeTest,
    namespaces: &BTreeMap<String, String>,
    space_rules: &[SpaceRule],
) -> Vec<XNode<'a, 'i>> {
    let mut out = Vec::new();
    let push_if_match = |n: Node<'a, 'i>, out: &mut Vec<XNode<'a, 'i>>| {
        if should_strip_whitespace_text(n, space_rules) {
            return;
        }
        let xn = XNode::Node(n);
        if matches_test(&xn, test, axis, namespaces) {
            out.push(xn);
        }
    };
    let push_owned_if_match = |doc: &Arc<OwnedDoc>, idx: usize, out: &mut Vec<XNode<'a, 'i>>| {
        let xn = XNode::Owned {
            doc: Arc::clone(doc),
            idx,
        };
        if matches_test(&xn, test, axis, namespaces) {
            out.push(xn);
        }
    };
    match axis {
        Axis::SelfAxis => {
            if matches_test(&node, test, Axis::SelfAxis, namespaces) {
                out.push(node);
            }
        }
        Axis::Parent => {
            if let Some(p) = node.parent_node()
                && matches_test(&p, test, Axis::Parent, namespaces)
            {
                out.push(p);
            }
        }
        Axis::Attribute => match &node {
            XNode::Node(n) if n.is_element() => {
                for idx in 0..n.attributes().len() {
                    let xn = XNode::Attr {
                        owner: *n,
                        index: idx,
                    };
                    if matches_test(&xn, test, Axis::Attribute, namespaces) {
                        out.push(xn);
                    }
                }
            }
            XNode::Owned { doc, idx } => {
                if let OwnedNodeKind::Element { attrs, .. } = &doc.nodes[*idx].kind {
                    for a_idx in 0..attrs.len() {
                        let xn = XNode::OwnedAttr {
                            doc: Arc::clone(doc),
                            owner: *idx,
                            index: a_idx,
                        };
                        if matches_test(&xn, test, Axis::Attribute, namespaces) {
                            out.push(xn);
                        }
                    }
                }
            }
            _ => {}
        },
        Axis::Child => match &node {
            XNode::Node(n) => {
                for c in n.children() {
                    push_if_match(c, &mut out);
                }
            }
            XNode::Owned { doc, idx } => {
                for &c in &doc.nodes[*idx].children {
                    push_owned_if_match(doc, c, &mut out);
                }
            }
            _ => {}
        },
        Axis::Descendant => match &node {
            XNode::Node(n) => {
                for d in n.descendants().skip(1) {
                    push_if_match(d, &mut out);
                }
            }
            XNode::Owned { doc, idx } => {
                let mut desc = Vec::new();
                doc.collect_descendants(*idx, false, &mut desc);
                for d in desc {
                    push_owned_if_match(doc, d, &mut out);
                }
            }
            _ => {}
        },
        Axis::DescendantOrSelf => match &node {
            XNode::Node(n) => {
                for d in n.descendants() {
                    push_if_match(d, &mut out);
                }
            }
            XNode::Owned { doc, idx } => {
                let mut desc = Vec::new();
                doc.collect_descendants(*idx, true, &mut desc);
                for d in desc {
                    push_owned_if_match(doc, d, &mut out);
                }
            }
            _ => {}
        },
        Axis::Ancestor => {
            let mut cur = node.parent_node();
            while let Some(a) = cur {
                let next = a.parent_node();
                if matches_test(&a, test, Axis::Ancestor, namespaces) {
                    out.push(a);
                }
                cur = next;
            }
        }
        Axis::AncestorOrSelf => {
            let mut cur = Some(node);
            while let Some(a) = cur {
                let next = a.parent_node();
                if matches_test(&a, test, Axis::AncestorOrSelf, namespaces) {
                    out.push(a);
                }
                cur = next;
            }
        }
        Axis::FollowingSibling => match &node {
            XNode::Node(n) => {
                for sib in n.next_siblings().skip(1) {
                    push_if_match(sib, &mut out);
                }
            }
            XNode::Owned { doc, idx } => {
                if let Some(parent_idx) = doc.nodes[*idx].parent {
                    let sibs = &doc.nodes[parent_idx].children;
                    if let Some(pos) = sibs.iter().position(|&c| c == *idx) {
                        for &sib in &sibs[pos + 1..] {
                            push_owned_if_match(doc, sib, &mut out);
                        }
                    }
                }
            }
            _ => {}
        },
        Axis::PrecedingSibling => match &node {
            XNode::Node(n) => {
                // Reverse axis: keep closest-first order so positional predicates evaluate per XPath 1.0.
                for sib in n.prev_siblings().skip(1) {
                    push_if_match(sib, &mut out);
                }
            }
            XNode::Owned { doc, idx } => {
                if let Some(parent_idx) = doc.nodes[*idx].parent {
                    let sibs = &doc.nodes[parent_idx].children;
                    if let Some(pos) = sibs.iter().position(|&c| c == *idx) {
                        for &sib in sibs[..pos].iter().rev() {
                            push_owned_if_match(doc, sib, &mut out);
                        }
                    }
                }
            }
            _ => {}
        },
        Axis::Following => match &node {
            XNode::Node(_) | XNode::Attr { .. } => {
                let anchor = match &node {
                    XNode::Attr { owner, .. } => {
                        for d in owner.descendants().skip(1) {
                            push_if_match(d, &mut out);
                        }
                        *owner
                    }
                    XNode::Node(n) => *n,
                    _ => unreachable!(),
                };
                for a in anchor.ancestors() {
                    for sib in a.next_siblings().skip(1) {
                        for d in sib.descendants() {
                            push_if_match(d, &mut out);
                        }
                    }
                }
            }
            XNode::Owned { doc, idx }
            | XNode::OwnedAttr {
                doc, owner: idx, ..
            } => {
                if matches!(node, XNode::OwnedAttr { .. }) {
                    let mut desc = Vec::new();
                    doc.collect_descendants(*idx, false, &mut desc);
                    for d in desc {
                        push_owned_if_match(doc, d, &mut out);
                    }
                }
                let mut cur = *idx;
                while let Some(parent_idx) = doc.nodes[cur].parent {
                    let sibs = &doc.nodes[parent_idx].children;
                    if let Some(pos) = sibs.iter().position(|&c| c == cur) {
                        for &sib in &sibs[pos + 1..] {
                            let mut desc = Vec::new();
                            doc.collect_descendants(sib, true, &mut desc);
                            for d in desc {
                                push_owned_if_match(doc, d, &mut out);
                            }
                        }
                    }
                    cur = parent_idx;
                }
            }
        },
        Axis::Preceding => match &node {
            XNode::Node(_) | XNode::Attr { .. } => {
                let anchor = match &node {
                    XNode::Attr { owner, .. } => *owner,
                    XNode::Node(n) => *n,
                    _ => unreachable!(),
                };
                // Reverse axis: yield closest preceding nodes first so positional predicates work per XPath 1.0.
                for a in anchor.ancestors() {
                    for sib in a.prev_siblings().skip(1) {
                        let desc: Vec<_> = sib.descendants().collect();
                        for d in desc.into_iter().rev() {
                            push_if_match(d, &mut out);
                        }
                    }
                }
            }
            XNode::Owned { doc, idx }
            | XNode::OwnedAttr {
                doc, owner: idx, ..
            } => {
                let mut cur = *idx;
                while let Some(parent_idx) = doc.nodes[cur].parent {
                    let sibs = &doc.nodes[parent_idx].children;
                    if let Some(pos) = sibs.iter().position(|&c| c == cur) {
                        for &sib in sibs[..pos].iter().rev() {
                            let mut desc = Vec::new();
                            doc.collect_descendants_rev(sib, &mut desc);
                            for d in desc {
                                push_owned_if_match(doc, d, &mut out);
                            }
                        }
                    }
                    cur = parent_idx;
                }
            }
        },
    }
    out
}

fn matches_test(
    node: &XNode<'_, '_>,
    test: &NodeTest,
    axis: Axis,
    namespaces: &BTreeMap<String, String>,
) -> bool {
    match test {
        NodeTest::Node => match axis {
            Axis::Attribute => matches!(node, XNode::Attr { .. } | XNode::OwnedAttr { .. }),
            Axis::Child => !node.is_root(),
            _ => true,
        },
        NodeTest::Text => match node {
            XNode::Node(n) => n.is_text(),
            XNode::Owned { doc, idx } => matches!(doc.nodes[*idx].kind, OwnedNodeKind::Text(_)),
            _ => false,
        },
        NodeTest::Comment => match node {
            XNode::Node(n) => n.is_comment(),
            XNode::Owned { doc, idx } => matches!(doc.nodes[*idx].kind, OwnedNodeKind::Comment(_)),
            _ => false,
        },
        NodeTest::ProcessingInstruction(target) => match node {
            XNode::Node(n) if n.is_pi() => match target {
                Some(want) => n.pi().is_some_and(|p| p.target == want),
                None => true,
            },
            XNode::Owned { doc, idx } => match &doc.nodes[*idx].kind {
                OwnedNodeKind::Pi { target: t, .. } => match target {
                    Some(want) => t == want,
                    None => true,
                },
                _ => false,
            },
            _ => false,
        },
        NodeTest::Any => match axis {
            Axis::Attribute => matches!(node, XNode::Attr { .. } | XNode::OwnedAttr { .. }),
            _ => node.is_element(),
        },
        NodeTest::PrefixWildcard(prefix) => {
            let Some(uri) = namespaces.get(prefix) else {
                return false;
            };
            match node {
                XNode::Attr { .. } | XNode::OwnedAttr { .. } => {
                    node.namespace_uri() == uri.as_str()
                }
                _ if node.is_element() => node.namespace_uri() == uri.as_str(),
                _ => false,
            }
        }
        NodeTest::Name { prefix, local } => {
            let expected_ns = match prefix {
                Some(p) => match namespaces.get(p) {
                    Some(uri) => Some(uri.as_str()),
                    None => return false,
                },
                None => None,
            };
            let actual_ns = {
                let uri = node.namespace_uri();
                (!uri.is_empty()).then_some(uri)
            };
            match node {
                XNode::Attr { .. } | XNode::OwnedAttr { .. } => {
                    axis == Axis::Attribute
                        && node.local_name() == local.as_str()
                        && actual_ns == expected_ns
                }
                _ if node.is_element() => {
                    axis != Axis::Attribute
                        && node.local_name() == local.as_str()
                        && actual_ns == expected_ns
                }
                _ => false,
            }
        }
    }
}

fn sort_dedup(nodes: &mut Vec<XNode<'_, '_>>) {
    nodes.sort_by_key(|n| n.doc_order_key());
    let mut seen = BTreeSet::new();
    nodes.retain(|n| seen.insert(n.doc_order_key()));
}

fn eval_binary<'a, 'i, 'e>(
    op: BinOp,
    left: &Expr,
    right: &Expr,
    ctx: &mut EvalContext<'a, 'i, 'e>,
) -> Result<XVal<'a, 'i>, GovXmlError> {
    match op {
        BinOp::Or => {
            let l = eval_expr(left, ctx)?.to_xpath_bool();
            if l {
                return Ok(XVal::Bool(true));
            }
            Ok(XVal::Bool(eval_expr(right, ctx)?.to_xpath_bool()))
        }
        BinOp::And => {
            let l = eval_expr(left, ctx)?.to_xpath_bool();
            if !l {
                return Ok(XVal::Bool(false));
            }
            Ok(XVal::Bool(eval_expr(right, ctx)?.to_xpath_bool()))
        }
        BinOp::Eq | BinOp::Neq | BinOp::Lt | BinOp::Le | BinOp::Gt | BinOp::Ge => {
            let l = eval_expr(left, ctx)?;
            let r = eval_expr(right, ctx)?;
            Ok(XVal::Bool(compare_values(op, &l, &r)))
        }
        BinOp::Add => Ok(XVal::Number(
            eval_expr(left, ctx)?.to_xpath_number() + eval_expr(right, ctx)?.to_xpath_number(),
        )),
        BinOp::Sub => Ok(XVal::Number(
            eval_expr(left, ctx)?.to_xpath_number() - eval_expr(right, ctx)?.to_xpath_number(),
        )),
        BinOp::Mul => Ok(XVal::Number(
            eval_expr(left, ctx)?.to_xpath_number() * eval_expr(right, ctx)?.to_xpath_number(),
        )),
        BinOp::Div => Ok(XVal::Number(
            eval_expr(left, ctx)?.to_xpath_number() / eval_expr(right, ctx)?.to_xpath_number(),
        )),
        BinOp::Mod => Ok(XVal::Number(
            eval_expr(left, ctx)?.to_xpath_number() % eval_expr(right, ctx)?.to_xpath_number(),
        )),
    }
}

fn compare_values(op: BinOp, l: &XVal<'_, '_>, r: &XVal<'_, '_>) -> bool {
    match (l, r) {
        (XVal::NodeSet(a), XVal::NodeSet(b)) => a.iter().any(|x| {
            b.iter()
                .any(|y| cmp_strings(op, &x.string_value(), &y.string_value()))
        }),
        (XVal::NodeSet(a), other) => match other {
            XVal::Bool(b) => cmp_bools(op, !a.is_empty(), *b),
            XVal::Number(n) => a
                .iter()
                .any(|x| cmp_nums(op, parse_xpath_number(&x.string_value()), *n)),
            XVal::String(s) => a.iter().any(|x| cmp_strings(op, &x.string_value(), s)),
            XVal::Rtf(nodes) => {
                let s = nodes_plain_text(nodes);
                a.iter().any(|x| cmp_strings(op, &x.string_value(), &s))
            }
            XVal::NodeSet(_) => unreachable!(),
        },
        (other, XVal::NodeSet(b)) => {
            let flipped = flip_op(op);
            compare_values(flipped, &XVal::NodeSet(b.clone()), other)
        }
        (XVal::Bool(_), _) | (_, XVal::Bool(_)) if matches!(op, BinOp::Eq | BinOp::Neq) => {
            cmp_bools(op, l.to_xpath_bool(), r.to_xpath_bool())
        }
        (XVal::Number(_), _) | (_, XVal::Number(_)) => {
            cmp_nums(op, l.to_xpath_number(), r.to_xpath_number())
        }
        _ if matches!(op, BinOp::Eq | BinOp::Neq) => {
            cmp_strings(op, &l.to_xpath_string(), &r.to_xpath_string())
        }
        _ => cmp_nums(op, l.to_xpath_number(), r.to_xpath_number()),
    }
}

fn flip_op(op: BinOp) -> BinOp {
    match op {
        BinOp::Lt => BinOp::Gt,
        BinOp::Le => BinOp::Ge,
        BinOp::Gt => BinOp::Lt,
        BinOp::Ge => BinOp::Le,
        other => other,
    }
}

fn cmp_bools(op: BinOp, a: bool, b: bool) -> bool {
    match op {
        BinOp::Eq => a == b,
        BinOp::Neq => a != b,
        _ => cmp_nums(op, if a { 1.0 } else { 0.0 }, if b { 1.0 } else { 0.0 }),
    }
}

fn cmp_strings(op: BinOp, a: &str, b: &str) -> bool {
    match op {
        BinOp::Eq => a == b,
        BinOp::Neq => a != b,
        _ => cmp_nums(op, parse_xpath_number(a), parse_xpath_number(b)),
    }
}

fn cmp_nums(op: BinOp, a: f64, b: f64) -> bool {
    match op {
        BinOp::Eq => a == b,
        BinOp::Neq => a != b,
        BinOp::Lt => a < b,
        BinOp::Le => a <= b,
        BinOp::Gt => a > b,
        BinOp::Ge => a >= b,
        _ => false,
    }
}

fn eval_func<'a, 'i, 'e>(
    name: &str,
    args: &[Expr],
    ctx: &mut EvalContext<'a, 'i, 'e>,
) -> Result<XVal<'a, 'i>, GovXmlError> {
    let arg_or_self =
        |args: &[Expr], ctx: &mut EvalContext<'a, 'i, 'e>| -> Result<XVal<'a, 'i>, GovXmlError> {
            if let Some(a) = args.first() {
                eval_expr(a, ctx)
            } else {
                Ok(XVal::NodeSet(vec![ctx.node.clone()]))
            }
        };

    match name {
        "last" => Ok(XVal::Number(ctx.last as f64)),
        "position" => Ok(XVal::Number(ctx.position as f64)),
        "current" => Ok(XVal::NodeSet(vec![ctx.current_node.clone()])),
        "true" => Ok(XVal::Bool(true)),
        "false" => Ok(XVal::Bool(false)),
        "count" => {
            let expr = args
                .first()
                .ok_or_else(|| GovXmlError::Xslt("count() requires 1 argument".into()))?;
            match eval_expr(expr, ctx)? {
                XVal::NodeSet(ns) => Ok(XVal::Number(ns.len() as f64)),
                _ => Err(GovXmlError::Xslt(
                    "count() argument must be a node-set".into(),
                )),
            }
        }
        "local-name" => {
            let v = arg_or_self(args, ctx)?;
            let name = match v {
                XVal::NodeSet(ns) => ns
                    .first()
                    .map(|n| n.local_name().to_owned())
                    .unwrap_or_default(),
                _ => String::new(),
            };
            Ok(XVal::String(name))
        }
        "namespace-uri" => {
            let v = arg_or_self(args, ctx)?;
            let uri = match v {
                XVal::NodeSet(ns) => ns
                    .first()
                    .map(|n| n.namespace_uri().to_owned())
                    .unwrap_or_default(),
                _ => String::new(),
            };
            Ok(XVal::String(uri))
        }
        "name" => {
            let v = arg_or_self(args, ctx)?;
            let nm = match v {
                XVal::NodeSet(ns) => ns.first().map(|n| n.qualified_name()).unwrap_or_default(),
                _ => String::new(),
            };
            Ok(XVal::String(nm))
        }
        "string" => Ok(XVal::String(arg_or_self(args, ctx)?.to_xpath_string())),
        "concat" => {
            let mut out = String::new();
            for a in args {
                out.push_str(&eval_expr(a, ctx)?.to_xpath_string());
            }
            Ok(XVal::String(out))
        }
        "starts-with" => {
            if args.len() != 2 {
                return Err(GovXmlError::Xslt(
                    "starts-with() requires 2 arguments".into(),
                ));
            }
            let a = eval_expr(&args[0], ctx)?.to_xpath_string();
            let b = eval_expr(&args[1], ctx)?.to_xpath_string();
            Ok(XVal::Bool(a.starts_with(&b)))
        }
        "contains" => {
            if args.len() != 2 {
                return Err(GovXmlError::Xslt("contains() requires 2 arguments".into()));
            }
            let a = eval_expr(&args[0], ctx)?.to_xpath_string();
            let b = eval_expr(&args[1], ctx)?.to_xpath_string();
            Ok(XVal::Bool(a.contains(&b)))
        }
        "substring-before" => {
            if args.len() != 2 {
                return Err(GovXmlError::Xslt(
                    "substring-before() requires 2 arguments".into(),
                ));
            }
            let a = eval_expr(&args[0], ctx)?.to_xpath_string();
            let b = eval_expr(&args[1], ctx)?.to_xpath_string();
            Ok(XVal::String(
                a.split_once(&b)
                    .map(|(p, _)| p.to_owned())
                    .unwrap_or_default(),
            ))
        }
        "substring-after" => {
            if args.len() != 2 {
                return Err(GovXmlError::Xslt(
                    "substring-after() requires 2 arguments".into(),
                ));
            }
            let a = eval_expr(&args[0], ctx)?.to_xpath_string();
            let b = eval_expr(&args[1], ctx)?.to_xpath_string();
            Ok(XVal::String(
                a.split_once(&b)
                    .map(|(_, s)| s.to_owned())
                    .unwrap_or_default(),
            ))
        }
        "substring" => {
            if !(2..=3).contains(&args.len()) {
                return Err(GovXmlError::Xslt(
                    "substring() requires 2 or 3 arguments".into(),
                ));
            }
            let s = eval_expr(&args[0], ctx)?.to_xpath_string();
            let chars: Vec<char> = s.chars().collect();
            let start_f = xpath_round(eval_expr(&args[1], ctx)?.to_xpath_number());
            let len_f = if let Some(len_arg) = args.get(2) {
                xpath_round(eval_expr(len_arg, ctx)?.to_xpath_number())
            } else {
                f64::INFINITY
            };
            if start_f.is_nan() || len_f.is_nan() {
                return Ok(XVal::String(String::new()));
            }
            let end_f = start_f + len_f;
            let mut out = String::new();
            for (idx, &ch) in chars.iter().enumerate() {
                let p = (idx + 1) as f64;
                if p >= start_f && p < end_f {
                    out.push(ch);
                }
            }
            Ok(XVal::String(out))
        }
        "string-length" => {
            let s = arg_or_self(args, ctx)?.to_xpath_string();
            Ok(XVal::Number(s.chars().count() as f64))
        }
        "normalize-space" => {
            let s = arg_or_self(args, ctx)?.to_xpath_string();
            let normalized = s.split_whitespace().collect::<Vec<_>>().join(" ");
            Ok(XVal::String(normalized))
        }
        "translate" => {
            if args.len() != 3 {
                return Err(GovXmlError::Xslt("translate() requires 3 arguments".into()));
            }
            let s = eval_expr(&args[0], ctx)?.to_xpath_string();
            let from: Vec<char> = eval_expr(&args[1], ctx)?
                .to_xpath_string()
                .chars()
                .collect();
            let to: Vec<char> = eval_expr(&args[2], ctx)?
                .to_xpath_string()
                .chars()
                .collect();
            let mut out = String::with_capacity(s.len());
            for ch in s.chars() {
                if let Some(pos) = from.iter().position(|&c| c == ch) {
                    if let Some(&repl) = to.get(pos) {
                        out.push(repl);
                    }
                } else {
                    out.push(ch);
                }
            }
            Ok(XVal::String(out))
        }
        "boolean" => {
            let expr = args
                .first()
                .ok_or_else(|| GovXmlError::Xslt("boolean() requires 1 argument".into()))?;
            Ok(XVal::Bool(eval_expr(expr, ctx)?.to_xpath_bool()))
        }
        "not" => {
            let expr = args
                .first()
                .ok_or_else(|| GovXmlError::Xslt("not() requires 1 argument".into()))?;
            Ok(XVal::Bool(!eval_expr(expr, ctx)?.to_xpath_bool()))
        }
        "number" => Ok(XVal::Number(arg_or_self(args, ctx)?.to_xpath_number())),
        "sum" => {
            let expr = args
                .first()
                .ok_or_else(|| GovXmlError::Xslt("sum() requires 1 argument".into()))?;
            match eval_expr(expr, ctx)? {
                XVal::NodeSet(ns) => {
                    let total = ns
                        .iter()
                        .map(|n| parse_xpath_number(&n.string_value()))
                        .sum::<f64>();
                    Ok(XVal::Number(total))
                }
                _ => Err(GovXmlError::Xslt(
                    "sum() argument must be a node-set".into(),
                )),
            }
        }
        "floor" => {
            let n = eval_expr(
                args.first()
                    .ok_or_else(|| GovXmlError::Xslt("floor() requires 1 argument".into()))?,
                ctx,
            )?
            .to_xpath_number();
            Ok(XVal::Number(n.floor()))
        }
        "ceiling" => {
            let n = eval_expr(
                args.first()
                    .ok_or_else(|| GovXmlError::Xslt("ceiling() requires 1 argument".into()))?,
                ctx,
            )?
            .to_xpath_number();
            Ok(XVal::Number(n.ceil()))
        }
        "round" => {
            let n = eval_expr(
                args.first()
                    .ok_or_else(|| GovXmlError::Xslt("round() requires 1 argument".into()))?,
                ctx,
            )?
            .to_xpath_number();
            Ok(XVal::Number(xpath_round(n)))
        }
        "format-number" => {
            if !(2..=3).contains(&args.len()) {
                return Err(GovXmlError::Xslt(
                    "format-number() requires 2 or 3 arguments".into(),
                ));
            }
            let n = eval_expr(&args[0], ctx)?.to_xpath_number();
            let pattern = eval_expr(&args[1], ctx)?.to_xpath_string();
            let fmt_name = if let Some(a) = args.get(2) {
                eval_expr(a, ctx)?.to_xpath_string()
            } else {
                String::new()
            };
            let default_fmt = DecimalFormat::default();
            let fmt = ctx.decimal_formats.get(&fmt_name).unwrap_or(&default_fmt);
            Ok(XVal::String(format_number(n, &pattern, fmt)))
        }
        "generate-id" => {
            let v = arg_or_self(args, ctx)?;
            let id = match v {
                XVal::NodeSet(ns) => ns
                    .first()
                    .map(|n| {
                        let (kind, doc_id, nid, rank) = n.doc_order_key();
                        if kind == 0 {
                            format!("id-{nid}-{rank}")
                        } else {
                            format!("id-o{doc_id}-{nid}-{rank}")
                        }
                    })
                    .unwrap_or_default(),
                _ => String::new(),
            };
            Ok(XVal::String(id))
        }
        "key" => {
            if args.len() != 2 {
                return Err(GovXmlError::Xslt("key() requires 2 arguments".into()));
            }
            let key_name = eval_expr(&args[0], ctx)?.to_xpath_string();
            let val = eval_expr(&args[1], ctx)?;
            let mut matched = Vec::new();
            match val {
                XVal::NodeSet(ns) => {
                    for n in ns {
                        if let Some(items) = ctx.keys.get(&(key_name.clone(), n.string_value())) {
                            matched.extend(items.iter().cloned());
                        }
                    }
                    sort_dedup(&mut matched);
                }
                other => {
                    if let Some(items) = ctx.keys.get(&(key_name, other.to_xpath_string())) {
                        matched.extend(items.iter().cloned());
                    }
                }
            }
            Ok(XVal::NodeSet(matched))
        }
        "id" => {
            let expr = args
                .first()
                .ok_or_else(|| GovXmlError::Xslt("id() requires 1 argument".into()))?;
            let val = eval_expr(expr, ctx)?;
            let mut wanted: BTreeSet<String> = BTreeSet::new();
            match val {
                XVal::NodeSet(ns) => {
                    for n in ns {
                        for tok in n.string_value().split_whitespace() {
                            wanted.insert(tok.to_owned());
                        }
                    }
                }
                other => {
                    for tok in other.to_xpath_string().split_whitespace() {
                        wanted.insert(tok.to_owned());
                    }
                }
            }
            let mut matched = Vec::new();
            if !wanted.is_empty() {
                match ctx.node.root_node() {
                    XNode::Node(root) => {
                        for n in root.descendants().filter(Node::is_element) {
                            let hit = n.attribute("id").is_some_and(|v| wanted.contains(v.trim()))
                                || n.attribute((roxmltree::NS_XML_URI, "id"))
                                    .is_some_and(|v| wanted.contains(v.trim()));
                            if hit {
                                matched.push(XNode::Node(n));
                            }
                        }
                    }
                    XNode::Owned { doc, .. } => {
                        for (idx, node) in doc.nodes.iter().enumerate() {
                            if matches!(node.kind, OwnedNodeKind::Element { .. }) {
                                let hit = doc
                                    .lookup_attr(idx, "id", None)
                                    .is_some_and(|v| wanted.contains(v.trim()))
                                    || doc
                                        .lookup_attr(idx, "id", Some(roxmltree::NS_XML_URI))
                                        .is_some_and(|v| wanted.contains(v.trim()));
                                if hit {
                                    matched.push(XNode::Owned {
                                        doc: Arc::clone(&doc),
                                        idx,
                                    });
                                }
                            }
                        }
                    }
                    _ => {}
                }
            }
            Ok(XVal::NodeSet(matched))
        }
        "lang" => {
            let expr = args
                .first()
                .ok_or_else(|| GovXmlError::Xslt("lang() requires 1 argument".into()))?;
            let target = eval_expr(expr, ctx)?.to_xpath_string().to_ascii_lowercase();
            let mut cur = if ctx.node.is_element() {
                Some(ctx.node.clone())
            } else {
                ctx.node.parent_node()
            };
            let mut found: Option<String> = None;
            while let Some(c) = cur {
                match &c {
                    XNode::Node(n) if n.is_element() => {
                        if let Some(v) = n.attribute((roxmltree::NS_XML_URI, "lang")) {
                            found = Some(v.to_owned());
                            break;
                        }
                    }
                    XNode::Owned { doc, idx }
                        if matches!(doc.nodes[*idx].kind, OwnedNodeKind::Element { .. }) =>
                    {
                        if let Some(v) = doc.lookup_attr(*idx, "lang", Some(roxmltree::NS_XML_URI))
                        {
                            found = Some(v.to_owned());
                            break;
                        }
                    }
                    _ => {}
                }
                cur = c.parent_node();
            }
            let ok = found.is_some_and(|raw| {
                let val = raw.trim().to_ascii_lowercase();
                !target.is_empty() && (val == target || val.starts_with(&format!("{target}-")))
            });
            Ok(XVal::Bool(ok))
        }
        "system-property" => {
            let expr = args
                .first()
                .ok_or_else(|| GovXmlError::Xslt("system-property() requires 1 argument".into()))?;
            let qname = eval_expr(expr, ctx)?.to_xpath_string();
            let qname = qname.trim();
            let (is_xslt_ns, local) = match qname.split_once(':') {
                Some((prefix, local)) => {
                    let ns = ctx.namespaces.get(prefix).map(String::as_str);
                    (
                        ns == Some("http://www.w3.org/1999/XSL/Transform") || prefix == "xsl",
                        local,
                    )
                }
                None => (false, qname),
            };
            let val = if is_xslt_ns {
                match local {
                    "version" => "1.0",
                    "vendor" => "sorane-gov-xml",
                    "vendor-url" => "https://sorane.dev",
                    _ => "",
                }
            } else {
                ""
            };
            Ok(XVal::String(val.to_owned()))
        }
        "function-available" => {
            let expr = args.first().ok_or_else(|| {
                GovXmlError::Xslt("function-available() requires 1 argument".into())
            })?;
            let qname = eval_expr(expr, ctx)?.to_xpath_string();
            let qname = qname.trim();
            let available = if qname.contains(':') {
                is_node_set_extension(qname, ctx.namespaces)
            } else {
                matches!(
                    qname,
                    "last"
                        | "position"
                        | "current"
                        | "true"
                        | "false"
                        | "count"
                        | "local-name"
                        | "namespace-uri"
                        | "name"
                        | "string"
                        | "concat"
                        | "starts-with"
                        | "contains"
                        | "substring-before"
                        | "substring-after"
                        | "substring"
                        | "string-length"
                        | "normalize-space"
                        | "translate"
                        | "boolean"
                        | "not"
                        | "number"
                        | "sum"
                        | "floor"
                        | "ceiling"
                        | "round"
                        | "format-number"
                        | "generate-id"
                        | "key"
                        | "id"
                        | "lang"
                        | "system-property"
                        | "function-available"
                        | "element-available"
                        | "document"
                )
            };
            Ok(XVal::Bool(available))
        }
        "element-available" => {
            let expr = args.first().ok_or_else(|| {
                GovXmlError::Xslt("element-available() requires 1 argument".into())
            })?;
            let qname = eval_expr(expr, ctx)?.to_xpath_string();
            let qname = qname.trim();
            let available = match qname.split_once(':') {
                Some((prefix, local)) => {
                    let ns = ctx.namespaces.get(prefix).map(String::as_str);
                    (ns == Some("http://www.w3.org/1999/XSL/Transform") || prefix == "xsl")
                        && matches!(
                            local,
                            "value-of"
                                | "apply-templates"
                                | "apply-imports"
                                | "call-template"
                                | "for-each"
                                | "if"
                                | "choose"
                                | "when"
                                | "otherwise"
                                | "variable"
                                | "param"
                                | "with-param"
                                | "copy"
                                | "copy-of"
                                | "element"
                                | "attribute"
                                | "comment"
                                | "number"
                                | "text"
                                | "sort"
                                | "fallback"
                                | "message"
                        )
                }
                None => false,
            };
            Ok(XVal::Bool(available))
        }
        "document" => {
            if args.is_empty() || args.len() > 2 {
                return Err(GovXmlError::Xslt(
                    "document() requires 1 or 2 arguments".into(),
                ));
            }
            let first = eval_expr(&args[0], ctx)?;
            let uris: Vec<String> = match first {
                XVal::NodeSet(ns) => ns.into_iter().map(|n| n.string_value()).collect(),
                other => vec![other.to_xpath_string()],
            };
            let mut result = Vec::new();
            for raw_uri in uris {
                let uri = raw_uri.trim();
                if uri.is_empty() {
                    if let Some(sdoc) = ctx.stylesheet_doc {
                        result.push(XNode::Node(sdoc.root()));
                    }
                    continue;
                }
                if !ctx.allow_document_fn {
                    return Err(GovXmlError::Xslt(
                        "XPath document() is disabled in pure-Rust sandbox mode".into(),
                    ));
                }
                let norm = normalize_rel_path("", uri)?;
                let doc = if let Some(cached) = ctx.loaded_docs.get(&norm) {
                    Arc::clone(cached)
                } else {
                    if ctx.loaded_docs.len() >= 32 {
                        return Err(GovXmlError::Xslt(
                            "XPath document() cache limit exceeded (32 documents)".into(),
                        ));
                    }
                    let Some(resolver) = ctx.resolver else {
                        return Err(GovXmlError::Xslt(format!(
                            "XPath document('{norm}') requires a ResourceResolver"
                        )));
                    };
                    let Some(text) = resolver.resolve_utf8(&norm)? else {
                        return Err(GovXmlError::Xslt(format!(
                            "XPath document('{norm}') not found in ResourceResolver"
                        )));
                    };
                    let clean = strip_external_doctype(&text);
                    let parsed = parse_xml_stripped(&clean, DEFAULT_MAX_XML_NODES)?;
                    let id = *ctx.next_owned_doc_id;
                    *ctx.next_owned_doc_id = ctx.next_owned_doc_id.saturating_add(1);
                    let owned =
                        OwnedDoc::from_roxml_doc(&parsed, id, DEFAULT_MAX_XML_NODES as usize)?;
                    ctx.loaded_docs.insert(norm, Arc::clone(&owned));
                    owned
                };
                result.push(XNode::Owned { doc, idx: 0 });
            }
            sort_dedup(&mut result);
            Ok(XVal::NodeSet(result))
        }
        other if is_node_set_extension(other, ctx.namespaces) => {
            if args.len() != 1 {
                return Err(GovXmlError::Xslt(format!("{other}() requires 1 argument")));
            }
            let val = eval_expr(&args[0], ctx)?;
            match val {
                XVal::NodeSet(ns) => Ok(XVal::NodeSet(ns)),
                XVal::Rtf(nodes) => {
                    let id = *ctx.next_owned_doc_id;
                    *ctx.next_owned_doc_id = ctx.next_owned_doc_id.saturating_add(1);
                    let owned =
                        OwnedDoc::from_out_nodes(&nodes, id, DEFAULT_MAX_XML_NODES as usize)?;
                    Ok(XVal::NodeSet(vec![XNode::Owned { doc: owned, idx: 0 }]))
                }
                scalar => {
                    let id = *ctx.next_owned_doc_id;
                    *ctx.next_owned_doc_id = ctx.next_owned_doc_id.saturating_add(1);
                    let owned = OwnedDoc::from_out_nodes(
                        &[OutNode::Text {
                            text: scalar.to_xpath_string(),
                            disable_escaping: false,
                        }],
                        id,
                        DEFAULT_MAX_XML_NODES as usize,
                    )?;
                    Ok(XVal::NodeSet(vec![XNode::Owned { doc: owned, idx: 0 }]))
                }
            }
        }
        other => Err(GovXmlError::Xslt(format!(
            "unsupported XPath function '{other}()'"
        ))),
    }
}

fn is_node_set_extension(qname: &str, namespaces: &BTreeMap<String, String>) -> bool {
    let Some((prefix, local)) = qname.split_once(':') else {
        return false;
    };
    let ns = namespaces.get(prefix).map(String::as_str);
    matches!(
        (ns, prefix, local),
        (Some("http://exslt.org/common"), _, "node-set")
            | (None, "exsl" | "common", "node-set")
            | (Some("urn:schemas-microsoft-com:xslt"), _, "node-set")
            | (None, "msxsl", "node-set")
            | (
                Some("http://xml.apache.org/xalan"),
                _,
                "nodeset" | "node-set"
            )
            | (None, "xalan", "nodeset" | "node-set")
    )
}

fn xpath_round(n: f64) -> f64 {
    if n.is_nan() || n.is_infinite() || n == 0.0 {
        return n;
    }
    (n + 0.5).floor()
}

/// Format a number using an XSLT 1.0 `format-number()` picture string (e.g., `#,##0.00`).
pub fn format_number(num: f64, pattern: &str, fmt: &DecimalFormat) -> String {
    if num.is_nan() {
        return fmt.nan.clone();
    }
    if num.is_infinite() {
        return if num.is_sign_positive() {
            fmt.infinity.clone()
        } else {
            format!("{}{}", fmt.minus_sign, fmt.infinity)
        };
    }

    let (pos_pat, neg_pat) = match pattern.split_once(fmt.pattern_separator) {
        Some((p, n)) => (p, Some(n)),
        None => (pattern, None),
    };
    let is_neg = num.is_sign_negative() && num != 0.0;
    let active_pat = if is_neg {
        neg_pat.unwrap_or(pos_pat)
    } else {
        pos_pat
    };

    let (prefix, core, suffix) = split_affixes(active_pat, fmt);
    let mut scaled = num.abs();
    if suffix.contains(fmt.percent) || prefix.contains(fmt.percent) {
        scaled *= 100.0;
    } else if suffix.contains(fmt.per_mille) || prefix.contains(fmt.per_mille) {
        scaled *= 1000.0;
    }

    let (int_pat, frac_pat) = match core.split_once(fmt.decimal_separator) {
        Some((i, f)) => (i, Some(f)),
        None => (core, None),
    };

    let min_int = int_pat.chars().filter(|&c| c == fmt.zero_digit).count();
    let group_size = int_pat
        .rfind(fmt.grouping_separator)
        .map(|idx| {
            int_pat[idx + fmt.grouping_separator.len_utf8()..]
                .chars()
                .count()
        })
        .filter(|&n| n > 0);

    let (min_frac, max_frac) = match frac_pat {
        Some(fp) => {
            let min_f = fp.chars().filter(|&c| c == fmt.zero_digit).count();
            let max_f = fp
                .chars()
                .filter(|&c| c == fmt.zero_digit || c == fmt.digit)
                .count();
            (min_f, max_f)
        }
        None => (0, 0),
    };

    let formatted = format!("{scaled:.max_frac$}");
    let (raw_int, raw_frac) = match formatted.split_once('.') {
        Some((i, f)) => (i, f),
        None => (formatted.as_str(), ""),
    };

    let mut int_str = if raw_int == "0" && min_int == 0 && !raw_frac.is_empty() {
        String::new()
    } else {
        raw_int.to_owned()
    };
    while int_str.len() < min_int {
        int_str.insert(0, '0');
    }
    if let Some(g) = group_size
        && int_str.len() > g
    {
        let mut grouped = String::with_capacity(int_str.len() + int_str.len() / g);
        for (i, ch) in int_str.chars().enumerate() {
            if i > 0 && (int_str.len() - i).is_multiple_of(g) {
                grouped.push(fmt.grouping_separator);
            }
            grouped.push(ch);
        }
        int_str = grouped;
    }

    let mut frac_str = raw_frac.to_owned();
    while frac_str.len() > min_frac && frac_str.ends_with('0') {
        frac_str.pop();
    }

    let mut out = String::new();
    if is_neg && neg_pat.is_none() {
        out.push(fmt.minus_sign);
    }
    out.push_str(prefix);
    out.push_str(&int_str);
    if !frac_str.is_empty() {
        out.push(fmt.decimal_separator);
        out.push_str(&frac_str);
    }
    out.push_str(suffix);
    out
}

fn split_affixes<'a>(pat: &'a str, fmt: &DecimalFormat) -> (&'a str, &'a str, &'a str) {
    let is_num = |c: char| {
        c == fmt.zero_digit
            || c == fmt.digit
            || c == fmt.grouping_separator
            || c == fmt.decimal_separator
    };
    let start = pat
        .char_indices()
        .find(|&(_, c)| is_num(c))
        .map(|(i, _)| i)
        .unwrap_or(pat.len());
    let end = pat
        .char_indices()
        .rev()
        .find(|&(_, c)| is_num(c))
        .map(|(i, c)| i + c.len_utf8())
        .unwrap_or(start);
    (&pat[..start], &pat[start..end], &pat[end..])
}

/// Test whether `node` matches an XSLT [`PatternBranch`].
pub fn matches_pattern_branch<'a, 'i, 'e>(
    node: XNode<'a, 'i>,
    branch: &PatternBranch,
    ctx: &mut EvalContext<'a, 'i, 'e>,
) -> Result<bool, GovXmlError> {
    if branch.absolute && branch.steps.is_empty() {
        return Ok(node.is_root());
    }
    if branch.steps.is_empty() {
        return Ok(false);
    }
    matches_step_chain(node, &branch.steps, branch.absolute, ctx)
}

fn matches_step_chain<'a, 'i, 'e>(
    node: XNode<'a, 'i>,
    steps: &[Step],
    absolute: bool,
    ctx: &mut EvalContext<'a, 'i, 'e>,
) -> Result<bool, GovXmlError> {
    let last_idx = steps.len() - 1;
    let step = &steps[last_idx];
    if !matches_test(&node, &step.test, step.axis, ctx.namespaces) {
        return Ok(false);
    }
    if !step.predicates.is_empty() {
        let siblings = match &node {
            XNode::Attr { owner, .. } => select_axis_nodes(
                XNode::Node(*owner),
                Axis::Attribute,
                &step.test,
                ctx.namespaces,
                ctx.space_rules,
            ),
            XNode::OwnedAttr { doc, owner, .. } => select_axis_nodes(
                XNode::Owned {
                    doc: Arc::clone(doc),
                    idx: *owner,
                },
                Axis::Attribute,
                &step.test,
                ctx.namespaces,
                ctx.space_rules,
            ),
            _ => match node.parent_node() {
                Some(p) => {
                    select_axis_nodes(p, Axis::Child, &step.test, ctx.namespaces, ctx.space_rules)
                }
                None => vec![node.clone()],
            },
        };
        let mut filtered = siblings;
        for pred in &step.predicates {
            filtered = apply_predicate(filtered, pred, ctx)?;
        }
        if !filtered
            .iter()
            .any(|x| x.doc_order_key() == node.doc_order_key())
        {
            return Ok(false);
        }
    }

    if last_idx == 0 {
        if absolute {
            return Ok(node.parent_node().is_some_and(|p| p.is_root()));
        }
        return Ok(true);
    }

    let prev = &steps[last_idx - 1];
    let Some(parent_node) = node.parent_node() else {
        return Ok(false);
    };

    if prev.axis == Axis::DescendantOrSelf
        && prev.test == NodeTest::Node
        && prev.predicates.is_empty()
    {
        let prefix = &steps[..last_idx - 1];
        if prefix.is_empty() {
            return Ok(true);
        }
        let mut cur = Some(parent_node);
        while let Some(c) = cur {
            if matches_step_chain(c.clone(), prefix, absolute, ctx)? {
                return Ok(true);
            }
            cur = c.parent_node();
        }
        return Ok(false);
    }

    matches_step_chain(parent_node, &steps[..last_idx], absolute, ctx)
}
