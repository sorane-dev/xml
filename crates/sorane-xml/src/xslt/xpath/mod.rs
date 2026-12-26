// SPDX-License-Identifier: MIT OR Apache-2.0

//! Clean-room XPath 1.0 lexer, parser, evaluator, and XSLT match-pattern engine over `roxmltree`.

mod eval;
mod functions;
mod lexer;
mod parser;

use std::{collections::BTreeMap, sync::Arc};

use roxmltree::{Document, Node};

use crate::{
    error::GovXmlError,
    xslt::{
        ResourceResolver,
        serialize::{OutNode, nodes_plain_text},
    },
};

pub use self::eval::{eval_expr, matches_pattern_branch};
pub use self::functions::format_number;
pub use self::parser::{parse_expr, parse_pattern};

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
            OutNode::ProcessingInstruction { target, data } => {
                self.push_node(
                    parent,
                    OwnedNodeKind::Pi {
                        target: target.clone(),
                        value: (!data.is_empty()).then(|| data.clone()),
                    },
                    max_nodes,
                )?;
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
    pub max_string_bytes: usize,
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
