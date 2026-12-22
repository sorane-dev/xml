// SPDX-License-Identifier: MIT OR Apache-2.0

//! Clean-room pure-Rust XSLT 1.0 compiler and evaluator tailored for Japanese official XML forms.

use std::{
    cmp::Ordering,
    collections::{BTreeMap, BTreeSet},
    sync::Arc,
};

use roxmltree::{Document, Node};

use crate::{
    error::GovXmlError,
    xml_util::{DEFAULT_MAX_XML_NODES, parse_xml_stripped, strip_external_doctype},
    xslt::{
        OutputMethod, ResourceResolver, XsltEngine, XsltOptions, XsltOutput, normalize_rel_path,
        serialize::{
            OutNode, detect_output_method, nodes_plain_text, serialize_nodes_with_doctype,
        },
        xpath::{
            DecimalFormat, EvalContext, Expr, OwnedDoc, OwnedNodeKind, PatternBranch,
            SpaceNameTest, SpaceRule, XNode, XVal, eval_expr, matches_pattern_branch,
            node_string_value, parse_expr, parse_pattern, should_strip_whitespace_text,
        },
    },
};

const XSLT_NS: &str = "http://www.w3.org/1999/XSL/Transform";
const XMLNS_PREFIX: &str = "http://www.w3.org/2000/xmlns/";

/// Pure-Rust XSLT 1.0 engine supporting real-world e-Gov / Pension Service stylesheet features.
#[derive(Debug, Default, Clone, Copy)]
pub struct PureRustXslt1Engine;

impl PureRustXslt1Engine {
    /// Create a new [`PureRustXslt1Engine`].
    pub const fn new() -> Self {
        Self
    }
}

impl XsltEngine for PureRustXslt1Engine {
    fn transform(
        &self,
        xml: &str,
        xsl: &str,
        resolver: Option<&dyn ResourceResolver>,
        options: &XsltOptions,
    ) -> Result<XsltOutput, GovXmlError> {
        let xml_clean = strip_external_doctype(xml);
        let xml_doc = parse_xml_stripped(&xml_clean, DEFAULT_MAX_XML_NODES)?;
        let xsl_clean = strip_external_doctype(xsl);
        let xsl_doc = parse_xml_stripped(&xsl_clean, DEFAULT_MAX_XML_NODES)?;

        let mut sheet = CompiledStylesheet::default();
        let mut visited = BTreeSet::new();
        visited.insert("<root>".to_owned());
        compile_stylesheet_doc(
            &xsl_doc,
            "",
            1,
            resolver,
            options,
            &mut sheet,
            &mut visited,
            0,
        )?;

        let mut rt = Runtime {
            xml_doc: &xml_doc,
            stylesheet_doc: &xsl_doc,
            resolver,
            sheet: &sheet,
            options,
            steps: 0,
            next_owned_doc_id: 1,
            loaded_docs: BTreeMap::new(),
            keys: build_keys(&xml_doc, &sheet, options.max_steps)?,
            active_templates: Vec::new(),
        };

        let mut global_vars = BTreeMap::new();
        for binding in &sheet.top_level_vars {
            let val = rt.eval_binding(
                binding,
                XNode::Node(xml_doc.root()),
                XNode::Node(xml_doc.root()),
                1,
                1,
                &global_vars,
                None,
                0,
            )?;
            global_vars.insert(binding.name.clone(), val);
        }

        let mut output_nodes = Vec::new();
        let mut root_attrs = Vec::new();
        rt.apply_templates_to_node(
            XNode::Node(xml_doc.root()),
            1,
            1,
            None,
            None,
            &global_vars,
            &BTreeMap::new(),
            &mut output_nodes,
            &mut root_attrs,
            0,
        )?;

        let method = detect_output_method(sheet.output_method, &output_nodes);
        let content = serialize_nodes_with_doctype(
            &output_nodes,
            method,
            sheet.doctype_public.as_deref(),
            sheet.doctype_system.as_deref(),
            options.max_output_bytes,
        )?;
        Ok(XsltOutput {
            content,
            method,
            warnings: sheet.warnings,
        })
    }
}

// ---------------------------------------------------------------------------
// Compiled AST
// ---------------------------------------------------------------------------

#[derive(Default)]
struct CompiledStylesheet {
    templates: Vec<Template>,
    top_level_vars: Vec<VarBinding>,
    decimal_formats: BTreeMap<String, DecimalFormat>,
    keys: Vec<KeyDef>,
    space_rules: Vec<SpaceRule>,
    attribute_sets: BTreeMap<String, Vec<AttributeSetDef>>,
    output_method: Option<OutputMethod>,
    doctype_public: Option<String>,
    doctype_system: Option<String>,
    warnings: Vec<String>,
    next_order: usize,
    next_space_order: usize,
}

struct AttributeSetDef {
    use_attribute_sets: Vec<String>,
    attrs: Vec<Instr>,
}

struct Template {
    match_branches: Vec<PatternBranch>,
    name: Option<String>,
    mode: Option<String>,
    explicit_priority: Option<f64>,
    import_precedence: usize,
    order: usize,
    namespaces: BTreeMap<String, String>,
    params: Vec<VarBinding>,
    body: Vec<Instr>,
}

struct KeyDef {
    name: String,
    match_branches: Vec<PatternBranch>,
    use_expr: Expr,
    namespaces: BTreeMap<String, String>,
}

struct VarBinding {
    name: String,
    select: Option<Expr>,
    body: Vec<Instr>,
    namespaces: BTreeMap<String, String>,
}

struct SortSpec {
    select: Expr,
    descending: bool,
    numeric: bool,
    namespaces: BTreeMap<String, String>,
}

struct WithParam {
    name: String,
    select: Option<Expr>,
    body: Vec<Instr>,
    namespaces: BTreeMap<String, String>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum NumberLevel {
    Single,
    Any,
    Multiple,
}

enum Instr {
    LiteralElem {
        tag: String,
        use_attribute_sets: Vec<String>,
        attrs: Vec<(String, Avt)>,
        children: Vec<Instr>,
    },
    Text {
        text: String,
        disable_escaping: bool,
    },
    ValueOf {
        select: Expr,
        disable_escaping: bool,
        namespaces: BTreeMap<String, String>,
    },
    ApplyTemplates {
        select: Option<Expr>,
        mode: Option<String>,
        sorts: Vec<SortSpec>,
        with_params: Vec<WithParam>,
        namespaces: BTreeMap<String, String>,
    },
    ApplyImports,
    CallTemplate {
        name: String,
        with_params: Vec<WithParam>,
    },
    ForEach {
        select: Expr,
        sorts: Vec<SortSpec>,
        body: Vec<Instr>,
        namespaces: BTreeMap<String, String>,
    },
    If {
        test: Expr,
        body: Vec<Instr>,
        namespaces: BTreeMap<String, String>,
    },
    Choose {
        whens: Vec<(Expr, BTreeMap<String, String>, Vec<Instr>)>,
        otherwise: Vec<Instr>,
    },
    Variable(VarBinding),
    Copy {
        use_attribute_sets: Vec<String>,
        body: Vec<Instr>,
    },
    CopyOf {
        select: Expr,
        namespaces: BTreeMap<String, String>,
    },
    Element {
        name: Avt,
        use_attribute_sets: Vec<String>,
        children: Vec<Instr>,
    },
    Attribute {
        name: Avt,
        body: Vec<Instr>,
    },
    Comment {
        body: Vec<Instr>,
    },
    Number {
        value: Option<Expr>,
        count: Option<Vec<PatternBranch>>,
        from: Option<Vec<PatternBranch>>,
        level: NumberLevel,
        format: String,
        namespaces: BTreeMap<String, String>,
    },
}

enum AvtPart {
    Lit(String),
    Expr(Expr),
}

struct Avt {
    parts: Vec<AvtPart>,
    namespaces: BTreeMap<String, String>,
}

// ---------------------------------------------------------------------------
// Compiler
// ---------------------------------------------------------------------------

#[allow(clippy::too_many_arguments)]
fn compile_stylesheet_text(
    xsl: &str,
    base_dir: &str,
    import_precedence: usize,
    resolver: Option<&dyn ResourceResolver>,
    options: &XsltOptions,
    sheet: &mut CompiledStylesheet,
    visited: &mut BTreeSet<String>,
    depth: usize,
) -> Result<(), GovXmlError> {
    if depth > options.max_depth {
        return Err(GovXmlError::Xslt(
            "xsl:include/import depth exceeded".into(),
        ));
    }
    let clean = strip_external_doctype(xsl);
    let doc = parse_xml_stripped(&clean, DEFAULT_MAX_XML_NODES)?;
    compile_stylesheet_doc(
        &doc,
        base_dir,
        import_precedence,
        resolver,
        options,
        sheet,
        visited,
        depth,
    )
}

#[allow(clippy::too_many_arguments)]
fn compile_stylesheet_doc(
    doc: &Document<'_>,
    base_dir: &str,
    import_precedence: usize,
    resolver: Option<&dyn ResourceResolver>,
    options: &XsltOptions,
    sheet: &mut CompiledStylesheet,
    visited: &mut BTreeSet<String>,
    depth: usize,
) -> Result<(), GovXmlError> {
    if depth > options.max_depth {
        return Err(GovXmlError::Xslt(
            "xsl:include/import depth exceeded".into(),
        ));
    }
    let root = doc.root_element();
    if root.tag_name().namespace() != Some(XSLT_NS)
        || !matches!(root.tag_name().name(), "stylesheet" | "transform")
    {
        return Err(GovXmlError::Xslt(
            "expected XSLT 1.0 <xsl:stylesheet> or <xsl:transform> root element".into(),
        ));
    }

    let exclude_prefixes = collect_exclude_prefixes(root);

    for child in root.children().filter(Node::is_element) {
        if child.tag_name().namespace() != Some(XSLT_NS) {
            continue;
        }
        let ns_map = in_scope_namespaces(child);
        match child.tag_name().name() {
            "include" | "import" => {
                let Some(href) = child.attribute("href") else {
                    continue;
                };
                let norm = normalize_rel_path(base_dir, href)?;
                if !visited.insert(norm.clone()) {
                    return Err(GovXmlError::Xslt(format!(
                        "cyclic xsl:include/import detected: '{norm}'"
                    )));
                }
                let Some(res) = resolver else {
                    sheet.warnings.push(format!(
                        "skipped xsl:{} '{href}' (no resource resolver provided)",
                        child.tag_name().name()
                    ));
                    continue;
                };
                let Some(included_xsl) = res.resolve_utf8(&norm)? else {
                    return Err(GovXmlError::Xslt(format!(
                        "included stylesheet not found: '{norm}'"
                    )));
                };
                let next_dir = norm.rsplit_once('/').map(|(d, _)| d).unwrap_or("");
                let prec = if child.tag_name().name() == "import" {
                    import_precedence.saturating_sub(1)
                } else {
                    import_precedence
                };
                compile_stylesheet_text(
                    &included_xsl,
                    next_dir,
                    prec,
                    resolver,
                    options,
                    sheet,
                    visited,
                    depth + 1,
                )?;
            }
            "output" => {
                if let Some(m) = child.attribute("method") {
                    sheet.output_method = Some(match m.trim().to_ascii_lowercase().as_str() {
                        "html" => OutputMethod::Html,
                        "text" => OutputMethod::Text,
                        _ => OutputMethod::Xml,
                    });
                }
                if let Some(p) = child.attribute("doctype-public") {
                    sheet.doctype_public = Some(p.to_owned());
                }
                if let Some(s) = child.attribute("doctype-system") {
                    sheet.doctype_system = Some(s.to_owned());
                }
            }
            "decimal-format" => {
                let name = child.attribute("name").unwrap_or("").to_owned();
                let mut df = DecimalFormat::default();
                if let Some(c) = first_char_attr(child, "decimal-separator") {
                    df.decimal_separator = c;
                }
                if let Some(c) = first_char_attr(child, "grouping-separator") {
                    df.grouping_separator = c;
                }
                if let Some(c) = first_char_attr(child, "minus-sign") {
                    df.minus_sign = c;
                }
                if let Some(c) = first_char_attr(child, "zero-digit") {
                    df.zero_digit = c;
                }
                if let Some(c) = first_char_attr(child, "digit") {
                    df.digit = c;
                }
                if let Some(c) = first_char_attr(child, "pattern-separator") {
                    df.pattern_separator = c;
                }
                if let Some(c) = first_char_attr(child, "percent") {
                    df.percent = c;
                }
                if let Some(c) = first_char_attr(child, "per-mille") {
                    df.per_mille = c;
                }
                if let Some(s) = child.attribute("NaN") {
                    df.nan = s.to_owned();
                }
                if let Some(s) = child.attribute("infinity") {
                    df.infinity = s.to_owned();
                }
                sheet.decimal_formats.insert(name, df);
            }
            "key" => {
                if let (Some(name), Some(m), Some(u)) = (
                    child.attribute("name"),
                    child.attribute("match"),
                    child.attribute("use"),
                ) {
                    sheet.keys.push(KeyDef {
                        name: name.to_owned(),
                        match_branches: parse_pattern(m)?,
                        use_expr: parse_expr(u)?,
                        namespaces: ns_map,
                    });
                }
            }
            "variable" | "param" => {
                sheet
                    .top_level_vars
                    .push(compile_var_binding(child, &exclude_prefixes)?);
            }
            "template" => {
                let match_branches = match child.attribute("match") {
                    Some(m) => parse_pattern(m)?,
                    None => Vec::new(),
                };
                let name = child.attribute("name").map(str::to_owned);
                let mode = child.attribute("mode").map(str::to_owned);
                let explicit_priority = child
                    .attribute("priority")
                    .and_then(|p| p.trim().parse::<f64>().ok());
                let mut params = Vec::new();
                let mut body_nodes = Vec::new();
                for n in child.children() {
                    if n.is_element()
                        && n.tag_name().namespace() == Some(XSLT_NS)
                        && n.tag_name().name() == "param"
                    {
                        params.push(compile_var_binding(n, &exclude_prefixes)?);
                    } else {
                        body_nodes.push(n);
                    }
                }
                let mut body = Vec::new();
                for n in body_nodes {
                    if let Some(instr) = compile_node(n, &exclude_prefixes, sheet)? {
                        body.push(instr);
                    }
                }
                let order = sheet.next_order;
                sheet.next_order += 1;
                sheet.templates.push(Template {
                    match_branches,
                    name,
                    mode,
                    explicit_priority,
                    import_precedence,
                    order,
                    namespaces: ns_map,
                    params,
                    body,
                });
            }
            "strip-space" | "preserve-space" => {
                let strip = child.tag_name().name() == "strip-space";
                if let Some(elements) = child.attribute("elements") {
                    for tok in elements.split_whitespace() {
                        let (test, priority) = if tok == "*" {
                            (SpaceNameTest::Any, -0.5)
                        } else if let Some(prefix) = tok.strip_suffix(":*") {
                            if let Some(uri) = ns_map.get(prefix) {
                                (SpaceNameTest::NamespaceWildcard(uri.clone()), -0.25)
                            } else {
                                continue;
                            }
                        } else if let Some((prefix, local)) = tok.split_once(':') {
                            if let Some(uri) = ns_map.get(prefix) {
                                (
                                    SpaceNameTest::Name {
                                        namespace: Some(uri.clone()),
                                        local: local.to_owned(),
                                    },
                                    0.0,
                                )
                            } else {
                                continue;
                            }
                        } else {
                            (
                                SpaceNameTest::Name {
                                    namespace: None,
                                    local: tok.to_owned(),
                                },
                                0.0,
                            )
                        };
                        let order = sheet.next_space_order;
                        sheet.next_space_order += 1;
                        sheet.space_rules.push(SpaceRule {
                            test,
                            strip,
                            import_precedence,
                            priority,
                            order,
                        });
                    }
                }
            }
            "attribute-set" => {
                let Some(name) = child.attribute("name") else {
                    continue;
                };
                let use_attribute_sets = parse_name_list(child.attribute("use-attribute-sets"));
                let mut attrs = Vec::new();
                for attr_node in child.children().filter(Node::is_element) {
                    if attr_node.tag_name().namespace() == Some(XSLT_NS)
                        && attr_node.tag_name().name() == "attribute"
                        && let Some(instr) = compile_node(attr_node, &exclude_prefixes, sheet)?
                    {
                        attrs.push(instr);
                    }
                }
                sheet
                    .attribute_sets
                    .entry(name.to_owned())
                    .or_default()
                    .push(AttributeSetDef {
                        use_attribute_sets,
                        attrs,
                    });
            }
            "namespace-alias" => {}
            other => {
                sheet
                    .warnings
                    .push(format!("ignored top-level XSLT element <xsl:{other}>"));
            }
        }
    }
    Ok(())
}

fn compile_var_binding(
    node: Node<'_, '_>,
    exclude_prefixes: &BTreeSet<String>,
) -> Result<VarBinding, GovXmlError> {
    let name = node
        .attribute("name")
        .ok_or_else(|| GovXmlError::Xslt("xsl:variable/param missing 'name'".into()))?
        .to_owned();
    let select = match node.attribute("select") {
        Some(s) => Some(parse_expr(s)?),
        None => None,
    };
    let mut dummy = CompiledStylesheet::default();
    let body = if select.is_none() {
        compile_children(node, exclude_prefixes, &mut dummy)?
    } else {
        Vec::new()
    };
    Ok(VarBinding {
        name,
        select,
        body,
        namespaces: in_scope_namespaces(node),
    })
}

fn compile_children(
    node: Node<'_, '_>,
    exclude_prefixes: &BTreeSet<String>,
    sheet: &mut CompiledStylesheet,
) -> Result<Vec<Instr>, GovXmlError> {
    let mut out = Vec::new();
    for child in node.children() {
        if let Some(instr) = compile_node(child, exclude_prefixes, sheet)? {
            out.push(instr);
        }
    }
    Ok(out)
}

fn compile_node(
    node: Node<'_, '_>,
    exclude_prefixes: &BTreeSet<String>,
    sheet: &mut CompiledStylesheet,
) -> Result<Option<Instr>, GovXmlError> {
    if node.is_text() {
        let text = node.text().unwrap_or("");
        if text.trim().is_empty() {
            return Ok(None);
        }
        return Ok(Some(Instr::Text {
            text: text.to_owned(),
            disable_escaping: false,
        }));
    }
    if !node.is_element() {
        return Ok(None);
    }

    let ns_map = in_scope_namespaces(node);
    if node.tag_name().namespace() == Some(XSLT_NS) {
        return match node.tag_name().name() {
            "text" => {
                let disable_escaping = node.attribute("disable-output-escaping") == Some("yes");
                let mut text = String::new();
                for c in node.children() {
                    if c.is_text()
                        && let Some(t) = c.text()
                    {
                        text.push_str(t);
                    }
                }
                Ok(Some(Instr::Text {
                    text,
                    disable_escaping,
                }))
            }
            "value-of" => {
                let sel = node
                    .attribute("select")
                    .ok_or_else(|| GovXmlError::Xslt("xsl:value-of missing 'select'".into()))?;
                let disable_escaping = node.attribute("disable-output-escaping") == Some("yes");
                Ok(Some(Instr::ValueOf {
                    select: parse_expr(sel)?,
                    disable_escaping,
                    namespaces: ns_map,
                }))
            }
            "apply-templates" => {
                let select = match node.attribute("select") {
                    Some(s) => Some(parse_expr(s)?),
                    None => None,
                };
                let mode = node.attribute("mode").map(str::to_owned);
                let mut sorts = Vec::new();
                let mut with_params = Vec::new();
                for c in node.children().filter(Node::is_element) {
                    if c.tag_name().namespace() == Some(XSLT_NS) {
                        match c.tag_name().name() {
                            "sort" => sorts.push(compile_sort(c)?),
                            "with-param" => {
                                with_params.push(compile_with_param(c, exclude_prefixes)?)
                            }
                            _ => {}
                        }
                    }
                }
                Ok(Some(Instr::ApplyTemplates {
                    select,
                    mode,
                    sorts,
                    with_params,
                    namespaces: ns_map,
                }))
            }
            "apply-imports" => Ok(Some(Instr::ApplyImports)),
            "call-template" => {
                let name = node
                    .attribute("name")
                    .ok_or_else(|| GovXmlError::Xslt("xsl:call-template missing 'name'".into()))?
                    .to_owned();
                let mut with_params = Vec::new();
                for c in node.children().filter(Node::is_element) {
                    if c.tag_name().namespace() == Some(XSLT_NS)
                        && c.tag_name().name() == "with-param"
                    {
                        with_params.push(compile_with_param(c, exclude_prefixes)?);
                    }
                }
                Ok(Some(Instr::CallTemplate { name, with_params }))
            }
            "for-each" => {
                let sel = node
                    .attribute("select")
                    .ok_or_else(|| GovXmlError::Xslt("xsl:for-each missing 'select'".into()))?;
                let mut sorts = Vec::new();
                let mut body = Vec::new();
                for c in node.children() {
                    if c.is_element()
                        && c.tag_name().namespace() == Some(XSLT_NS)
                        && c.tag_name().name() == "sort"
                    {
                        sorts.push(compile_sort(c)?);
                    } else if let Some(instr) = compile_node(c, exclude_prefixes, sheet)? {
                        body.push(instr);
                    }
                }
                Ok(Some(Instr::ForEach {
                    select: parse_expr(sel)?,
                    sorts,
                    body,
                    namespaces: ns_map,
                }))
            }
            "if" => {
                let test = node
                    .attribute("test")
                    .ok_or_else(|| GovXmlError::Xslt("xsl:if missing 'test'".into()))?;
                Ok(Some(Instr::If {
                    test: parse_expr(test)?,
                    body: compile_children(node, exclude_prefixes, sheet)?,
                    namespaces: ns_map,
                }))
            }
            "choose" => {
                let mut whens = Vec::new();
                let mut otherwise = Vec::new();
                for c in node.children().filter(Node::is_element) {
                    if c.tag_name().namespace() != Some(XSLT_NS) {
                        continue;
                    }
                    match c.tag_name().name() {
                        "when" => {
                            let test = c.attribute("test").ok_or_else(|| {
                                GovXmlError::Xslt("xsl:when missing 'test'".into())
                            })?;
                            whens.push((
                                parse_expr(test)?,
                                in_scope_namespaces(c),
                                compile_children(c, exclude_prefixes, sheet)?,
                            ));
                        }
                        "otherwise" => {
                            otherwise = compile_children(c, exclude_prefixes, sheet)?;
                        }
                        _ => {}
                    }
                }
                Ok(Some(Instr::Choose { whens, otherwise }))
            }
            "variable" | "param" => Ok(Some(Instr::Variable(compile_var_binding(
                node,
                exclude_prefixes,
            )?))),
            "copy" => Ok(Some(Instr::Copy {
                use_attribute_sets: parse_name_list(node.attribute("use-attribute-sets")),
                body: compile_children(node, exclude_prefixes, sheet)?,
            })),
            "copy-of" => {
                let sel = node
                    .attribute("select")
                    .ok_or_else(|| GovXmlError::Xslt("xsl:copy-of missing 'select'".into()))?;
                Ok(Some(Instr::CopyOf {
                    select: parse_expr(sel)?,
                    namespaces: ns_map,
                }))
            }
            "element" => {
                let name = node
                    .attribute("name")
                    .ok_or_else(|| GovXmlError::Xslt("xsl:element missing 'name'".into()))?;
                Ok(Some(Instr::Element {
                    name: compile_avt(name, &ns_map)?,
                    use_attribute_sets: parse_name_list(node.attribute("use-attribute-sets")),
                    children: compile_children(node, exclude_prefixes, sheet)?,
                }))
            }
            "attribute" => {
                let name = node
                    .attribute("name")
                    .ok_or_else(|| GovXmlError::Xslt("xsl:attribute missing 'name'".into()))?;
                Ok(Some(Instr::Attribute {
                    name: compile_avt(name, &ns_map)?,
                    body: compile_children(node, exclude_prefixes, sheet)?,
                }))
            }
            "comment" => Ok(Some(Instr::Comment {
                body: compile_children(node, exclude_prefixes, sheet)?,
            })),
            "number" => {
                let value = match node.attribute("value") {
                    Some(v) => Some(parse_expr(v)?),
                    None => None,
                };
                let count = match node.attribute("count") {
                    Some(c) => Some(parse_pattern(c)?),
                    None => None,
                };
                let from = match node.attribute("from") {
                    Some(f) => Some(parse_pattern(f)?),
                    None => None,
                };
                let level = match node.attribute("level") {
                    Some("any") => NumberLevel::Any,
                    Some("multiple") => NumberLevel::Multiple,
                    _ => NumberLevel::Single,
                };
                let format = node.attribute("format").unwrap_or("1").to_owned();
                Ok(Some(Instr::Number {
                    value,
                    count,
                    from,
                    level,
                    format,
                    namespaces: ns_map,
                }))
            }
            "fallback" | "message" => Ok(None),
            other => {
                sheet.warnings.push(format!(
                    "ignored unsupported XSLT instruction <xsl:{other}>"
                ));
                Ok(None)
            }
        };
    }

    // Literal result element
    let tag = node.tag_name().name().to_owned();
    let use_attribute_sets = parse_name_list(node.attribute((XSLT_NS, "use-attribute-sets")));
    let mut attrs = Vec::new();
    for attr in node.attributes() {
        if attr.namespace() == Some(XSLT_NS) || attr.namespace() == Some(XMLNS_PREFIX) {
            continue;
        }
        if attr.name() == "xmlns" || attr.name().starts_with("xmlns:") {
            continue;
        }
        if let Some(ns) = attr.namespace()
            && exclude_prefixes
                .iter()
                .any(|p| ns_map.get(p).map(String::as_str) == Some(ns))
        {
            continue;
        }
        attrs.push((attr.name().to_owned(), compile_avt(attr.value(), &ns_map)?));
    }
    let children = compile_children(node, exclude_prefixes, sheet)?;
    Ok(Some(Instr::LiteralElem {
        tag,
        use_attribute_sets,
        attrs,
        children,
    }))
}

fn parse_name_list(raw: Option<&str>) -> Vec<String> {
    raw.map(|s| s.split_whitespace().map(str::to_owned).collect())
        .unwrap_or_default()
}

fn compile_sort(node: Node<'_, '_>) -> Result<SortSpec, GovXmlError> {
    let sel_str = node.attribute("select").unwrap_or(".");
    Ok(SortSpec {
        select: parse_expr(sel_str)?,
        descending: node.attribute("order") == Some("descending"),
        numeric: node.attribute("data-type") == Some("number"),
        namespaces: in_scope_namespaces(node),
    })
}

fn compile_with_param(
    node: Node<'_, '_>,
    exclude_prefixes: &BTreeSet<String>,
) -> Result<WithParam, GovXmlError> {
    let binding = compile_var_binding(node, exclude_prefixes)?;
    Ok(WithParam {
        name: binding.name,
        select: binding.select,
        body: binding.body,
        namespaces: binding.namespaces,
    })
}

fn compile_avt(raw: &str, ns_map: &BTreeMap<String, String>) -> Result<Avt, GovXmlError> {
    let mut parts = Vec::new();
    let mut lit = String::new();
    let chars: Vec<char> = raw.chars().collect();
    let mut i = 0;

    while i < chars.len() {
        match chars[i] {
            '{' => {
                if chars.get(i + 1) == Some(&'{') {
                    lit.push('{');
                    i += 2;
                    continue;
                }
                if !lit.is_empty() {
                    parts.push(AvtPart::Lit(std::mem::take(&mut lit)));
                }
                i += 1;
                let mut expr_str = String::new();
                let mut quote: Option<char> = None;
                let mut closed = false;
                while i < chars.len() {
                    let ch = chars[i];
                    match quote {
                        Some(q) if ch == q => {
                            quote = None;
                            expr_str.push(ch);
                        }
                        Some(_) => expr_str.push(ch),
                        None if ch == '\'' || ch == '"' => {
                            quote = Some(ch);
                            expr_str.push(ch);
                        }
                        None if ch == '}' => {
                            closed = true;
                            i += 1;
                            break;
                        }
                        None => expr_str.push(ch),
                    }
                    i += 1;
                }
                if !closed {
                    return Err(GovXmlError::Xslt(format!(
                        "unterminated attribute value template: '{raw}'"
                    )));
                }
                parts.push(AvtPart::Expr(parse_expr(&expr_str)?));
            }
            '}' if chars.get(i + 1) == Some(&'}') => {
                lit.push('}');
                i += 2;
            }
            ch => {
                lit.push(ch);
                i += 1;
            }
        }
    }
    if !lit.is_empty() {
        parts.push(AvtPart::Lit(lit));
    }
    Ok(Avt {
        parts,
        namespaces: ns_map.clone(),
    })
}

fn in_scope_namespaces(node: Node<'_, '_>) -> BTreeMap<String, String> {
    let mut map = BTreeMap::new();
    for anc in node.ancestors() {
        for ns in anc.namespaces() {
            if let Some(prefix) = ns.name() {
                map.entry(prefix.to_owned())
                    .or_insert_with(|| ns.uri().to_owned());
            }
        }
    }
    map
}

fn collect_exclude_prefixes(root: Node<'_, '_>) -> BTreeSet<String> {
    let mut set = BTreeSet::new();
    if let Some(raw) = root.attribute("exclude-result-prefixes") {
        for p in raw.split_whitespace() {
            set.insert(p.to_owned());
        }
    }
    set
}

fn first_char_attr(node: Node<'_, '_>, name: &str) -> Option<char> {
    node.attribute(name).and_then(|s| s.chars().next())
}

// ---------------------------------------------------------------------------
// Evaluator
// ---------------------------------------------------------------------------

struct Runtime<'a, 'i, 's, 'r> {
    xml_doc: &'a Document<'i>,
    stylesheet_doc: &'a Document<'i>,
    resolver: Option<&'r dyn ResourceResolver>,
    sheet: &'s CompiledStylesheet,
    options: &'s XsltOptions,
    steps: usize,
    next_owned_doc_id: u64,
    loaded_docs: BTreeMap<String, Arc<OwnedDoc>>,
    keys: BTreeMap<(String, String), Vec<XNode<'a, 'i>>>,
    active_templates: Vec<(usize, Option<String>)>,
}

fn build_keys<'a, 'i>(
    doc: &'a Document<'i>,
    sheet: &CompiledStylesheet,
    max_steps: usize,
) -> Result<BTreeMap<(String, String), Vec<XNode<'a, 'i>>>, GovXmlError> {
    let mut table: BTreeMap<(String, String), Vec<XNode<'a, 'i>>> = BTreeMap::new();
    if sheet.keys.is_empty() {
        return Ok(table);
    }
    let empty_vars = BTreeMap::new();
    let empty_keys = BTreeMap::new();
    let mut steps = 0usize;
    let mut next_owned_doc_id = 1u64;
    let mut loaded_docs = BTreeMap::new();
    for key_def in &sheet.keys {
        for node in doc.descendants() {
            let xn = XNode::Node(node);
            let mut ctx = EvalContext {
                doc,
                stylesheet_doc: None,
                resolver: None,
                allow_document_fn: false,
                next_owned_doc_id: &mut next_owned_doc_id,
                loaded_docs: &mut loaded_docs,
                node: xn.clone(),
                current_node: xn.clone(),
                position: 1,
                last: 1,
                vars: &empty_vars,
                namespaces: &key_def.namespaces,
                decimal_formats: &sheet.decimal_formats,
                keys: &empty_keys,
                space_rules: &sheet.space_rules,
                steps: &mut steps,
                max_steps,
            };
            let matched = key_def
                .match_branches
                .iter()
                .any(|b| matches_pattern_branch(xn.clone(), b, &mut ctx).unwrap_or(false));
            if matched {
                let val = eval_expr(&key_def.use_expr, &mut ctx)?;
                match val {
                    XVal::NodeSet(ns) => {
                        for item in ns {
                            table
                                .entry((key_def.name.clone(), item.string_value()))
                                .or_default()
                                .push(xn.clone());
                        }
                    }
                    other => {
                        table
                            .entry((key_def.name.clone(), other.to_xpath_string()))
                            .or_default()
                            .push(xn);
                    }
                }
            }
        }
    }
    Ok(table)
}

impl<'a, 'i, 's, 'r> Runtime<'a, 'i, 's, 'r> {
    fn tick(&mut self) -> Result<(), GovXmlError> {
        self.steps += 1;
        if self.steps > self.options.max_steps {
            return Err(GovXmlError::Xslt(format!(
                "XSLT step limit exceeded ({})",
                self.options.max_steps
            )));
        }
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    fn eval_xpath(
        &mut self,
        expr: &Expr,
        node: XNode<'a, 'i>,
        current_node: XNode<'a, 'i>,
        position: usize,
        last: usize,
        vars: &BTreeMap<String, XVal<'a, 'i>>,
        namespaces: &BTreeMap<String, String>,
    ) -> Result<XVal<'a, 'i>, GovXmlError> {
        let mut ctx = EvalContext {
            doc: self.xml_doc,
            stylesheet_doc: Some(self.stylesheet_doc),
            resolver: self.resolver,
            allow_document_fn: self.options.allow_document_fn,
            next_owned_doc_id: &mut self.next_owned_doc_id,
            loaded_docs: &mut self.loaded_docs,
            node,
            current_node,
            position,
            last,
            vars,
            namespaces,
            decimal_formats: &self.sheet.decimal_formats,
            keys: &self.keys,
            space_rules: &self.sheet.space_rules,
            steps: &mut self.steps,
            max_steps: self.options.max_steps,
        };
        eval_expr(expr, &mut ctx)
    }

    #[allow(clippy::too_many_arguments)]
    fn eval_binding(
        &mut self,
        binding: &VarBinding,
        node: XNode<'a, 'i>,
        current_node: XNode<'a, 'i>,
        position: usize,
        last: usize,
        vars: &BTreeMap<String, XVal<'a, 'i>>,
        override_val: Option<&XVal<'a, 'i>>,
        depth: usize,
    ) -> Result<XVal<'a, 'i>, GovXmlError> {
        if let Some(v) = override_val {
            return Ok(v.clone());
        }
        if let Some(ref expr) = binding.select {
            return self.eval_xpath(
                expr,
                node,
                current_node,
                position,
                last,
                vars,
                &binding.namespaces,
            );
        }
        let mut temp = Vec::new();
        let mut attrs = Vec::new();
        self.exec_body(
            &binding.body,
            node,
            current_node,
            position,
            last,
            vars,
            &mut temp,
            &mut attrs,
            depth + 1,
        )?;
        Ok(temp_to_xval(temp))
    }

    #[allow(clippy::too_many_arguments)]
    fn eval_avt(
        &mut self,
        avt: &Avt,
        node: XNode<'a, 'i>,
        current_node: XNode<'a, 'i>,
        position: usize,
        last: usize,
        vars: &BTreeMap<String, XVal<'a, 'i>>,
    ) -> Result<String, GovXmlError> {
        let mut out = String::new();
        for part in &avt.parts {
            match part {
                AvtPart::Lit(s) => out.push_str(s),
                AvtPart::Expr(expr) => {
                    let v = self.eval_xpath(
                        expr,
                        node.clone(),
                        current_node.clone(),
                        position,
                        last,
                        vars,
                        &avt.namespaces,
                    )?;
                    out.push_str(&v.to_xpath_string());
                }
            }
        }
        Ok(out)
    }

    #[allow(clippy::too_many_arguments)]
    fn apply_templates_to_node(
        &mut self,
        node: XNode<'a, 'i>,
        position: usize,
        last: usize,
        mode: Option<&str>,
        max_precedence: Option<usize>,
        global_vars: &BTreeMap<String, XVal<'a, 'i>>,
        params: &BTreeMap<String, XVal<'a, 'i>>,
        out: &mut Vec<OutNode>,
        elem_attrs: &mut Vec<(String, String)>,
        depth: usize,
    ) -> Result<(), GovXmlError> {
        self.tick()?;
        if depth > self.options.max_depth {
            return Err(GovXmlError::Xslt(format!(
                "XSLT recursion depth exceeded ({})",
                self.options.max_depth
            )));
        }

        let mut best: Option<(usize, f64, usize, usize)> = None;
        for (idx, tpl) in self.sheet.templates.iter().enumerate() {
            if tpl.mode.as_deref() != mode {
                continue;
            }
            if let Some(limit) = max_precedence
                && tpl.import_precedence >= limit
            {
                continue;
            }
            for branch in &tpl.match_branches {
                let mut ctx = EvalContext {
                    doc: self.xml_doc,
                    stylesheet_doc: Some(self.stylesheet_doc),
                    resolver: self.resolver,
                    allow_document_fn: self.options.allow_document_fn,
                    next_owned_doc_id: &mut self.next_owned_doc_id,
                    loaded_docs: &mut self.loaded_docs,
                    node: node.clone(),
                    current_node: node.clone(),
                    position,
                    last,
                    vars: global_vars,
                    namespaces: &tpl.namespaces,
                    decimal_formats: &self.sheet.decimal_formats,
                    keys: &self.keys,
                    space_rules: &self.sheet.space_rules,
                    steps: &mut self.steps,
                    max_steps: self.options.max_steps,
                };
                if matches_pattern_branch(node.clone(), branch, &mut ctx)? {
                    let prio = tpl.explicit_priority.unwrap_or(branch.priority);
                    let score = (tpl.import_precedence, prio, tpl.order);
                    let replace = match best {
                        None => true,
                        Some((b_prec, b_prio, b_ord, _)) => {
                            score.0 > b_prec
                                || (score.0 == b_prec && score.1 > b_prio)
                                || (score.0 == b_prec
                                    && (score.1 - b_prio).abs() < f64::EPSILON
                                    && score.2 > b_ord)
                        }
                    };
                    if replace {
                        best = Some((score.0, score.1, score.2, idx));
                    }
                }
            }
        }

        if let Some((_, _, _, tpl_idx)) = best {
            let tpl = &self.sheet.templates[tpl_idx];
            let mut local_vars = global_vars.clone();
            for p in &tpl.params {
                let val = self.eval_binding(
                    p,
                    node.clone(),
                    node.clone(),
                    position,
                    last,
                    &local_vars,
                    params.get(&p.name),
                    depth + 1,
                )?;
                local_vars.insert(p.name.clone(), val);
            }
            self.active_templates
                .push((tpl.import_precedence, tpl.mode.clone()));
            let res = self.exec_body(
                &tpl.body,
                node.clone(),
                node,
                position,
                last,
                &local_vars,
                out,
                elem_attrs,
                depth + 1,
            );
            self.active_templates.pop();
            return res;
        }

        // XSLT 1.0 built-in template rules
        match &node {
            XNode::Attr { .. } | XNode::OwnedAttr { .. } => {
                out.push(OutNode::Text {
                    text: node.string_value(),
                    disable_escaping: false,
                });
            }
            XNode::Node(n) if n.is_text() => {
                out.push(OutNode::Text {
                    text: n.text().unwrap_or("").to_owned(),
                    disable_escaping: false,
                });
            }
            XNode::Node(n) if n.is_root() || n.is_element() => {
                let children: Vec<XNode<'a, 'i>> = n
                    .children()
                    .filter(|c| !should_strip_whitespace_text(*c, &self.sheet.space_rules))
                    .map(XNode::Node)
                    .collect();
                let total = children.len();
                for (i, child) in children.into_iter().enumerate() {
                    let mut child_attrs = Vec::new();
                    self.apply_templates_to_node(
                        child,
                        i + 1,
                        total,
                        mode,
                        None,
                        global_vars,
                        &BTreeMap::new(),
                        out,
                        &mut child_attrs,
                        depth + 1,
                    )?;
                }
            }
            XNode::Owned { doc, idx } => match &doc.nodes[*idx].kind {
                OwnedNodeKind::Text(t) => {
                    out.push(OutNode::Text {
                        text: t.clone(),
                        disable_escaping: false,
                    });
                }
                OwnedNodeKind::Root | OwnedNodeKind::Element { .. } => {
                    let children: Vec<XNode<'a, 'i>> = doc.nodes[*idx]
                        .children
                        .iter()
                        .map(|&c| XNode::Owned {
                            doc: Arc::clone(doc),
                            idx: c,
                        })
                        .collect();
                    let total = children.len();
                    for (i, child) in children.into_iter().enumerate() {
                        let mut child_attrs = Vec::new();
                        self.apply_templates_to_node(
                            child,
                            i + 1,
                            total,
                            mode,
                            None,
                            global_vars,
                            &BTreeMap::new(),
                            out,
                            &mut child_attrs,
                            depth + 1,
                        )?;
                    }
                }
                _ => {}
            },
            _ => {}
        }
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    fn sort_nodes(
        &mut self,
        nodes: &mut [XNode<'a, 'i>],
        sorts: &[SortSpec],
        current_node: XNode<'a, 'i>,
        vars: &BTreeMap<String, XVal<'a, 'i>>,
    ) -> Result<(), GovXmlError> {
        if sorts.is_empty() || nodes.len() <= 1 {
            return Ok(());
        }
        let total = nodes.len();
        let mut keyed: Vec<(XNode<'a, 'i>, Vec<String>)> = Vec::with_capacity(total);
        for (i, n) in nodes.iter().enumerate() {
            let mut vals = Vec::with_capacity(sorts.len());
            for s in sorts {
                let v = self.eval_xpath(
                    &s.select,
                    n.clone(),
                    current_node.clone(),
                    i + 1,
                    total,
                    vars,
                    &s.namespaces,
                )?;
                vals.push(v.to_xpath_string());
            }
            keyed.push((n.clone(), vals));
        }
        keyed.sort_by(|a, b| {
            for (idx, s) in sorts.iter().enumerate() {
                let ord = if s.numeric {
                    let na = a.1[idx].trim().parse::<f64>().unwrap_or(f64::NAN);
                    let nb = b.1[idx].trim().parse::<f64>().unwrap_or(f64::NAN);
                    na.partial_cmp(&nb).unwrap_or(Ordering::Equal)
                } else {
                    a.1[idx].cmp(&b.1[idx])
                };
                let ord = if s.descending { ord.reverse() } else { ord };
                if ord != Ordering::Equal {
                    return ord;
                }
            }
            Ordering::Equal
        });
        for (slot, (n, _)) in nodes.iter_mut().zip(keyed) {
            *slot = n;
        }
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    fn eval_with_params(
        &mut self,
        with_params: &[WithParam],
        node: XNode<'a, 'i>,
        current_node: XNode<'a, 'i>,
        position: usize,
        last: usize,
        vars: &BTreeMap<String, XVal<'a, 'i>>,
        depth: usize,
    ) -> Result<BTreeMap<String, XVal<'a, 'i>>, GovXmlError> {
        let mut out = BTreeMap::new();
        for wp in with_params {
            let val = if let Some(ref expr) = wp.select {
                self.eval_xpath(
                    expr,
                    node.clone(),
                    current_node.clone(),
                    position,
                    last,
                    vars,
                    &wp.namespaces,
                )?
            } else {
                let mut temp = Vec::new();
                let mut attrs = Vec::new();
                self.exec_body(
                    &wp.body,
                    node.clone(),
                    current_node.clone(),
                    position,
                    last,
                    vars,
                    &mut temp,
                    &mut attrs,
                    depth + 1,
                )?;
                temp_to_xval(temp)
            };
            out.insert(wp.name.clone(), val);
        }
        Ok(out)
    }

    #[allow(clippy::too_many_arguments)]
    fn exec_body(
        &mut self,
        body: &[Instr],
        node: XNode<'a, 'i>,
        current_node: XNode<'a, 'i>,
        position: usize,
        last: usize,
        vars: &BTreeMap<String, XVal<'a, 'i>>,
        out: &mut Vec<OutNode>,
        elem_attrs: &mut Vec<(String, String)>,
        depth: usize,
    ) -> Result<(), GovXmlError> {
        if depth > self.options.max_depth {
            return Err(GovXmlError::Xslt(format!(
                "XSLT recursion depth exceeded ({})",
                self.options.max_depth
            )));
        }
        let mut local_vars = vars.clone();
        for instr in body {
            self.tick()?;
            match instr {
                Instr::Text {
                    text,
                    disable_escaping,
                } => out.push(OutNode::Text {
                    text: text.clone(),
                    disable_escaping: *disable_escaping,
                }),
                Instr::ValueOf {
                    select,
                    disable_escaping,
                    namespaces,
                } => {
                    let v = self.eval_xpath(
                        select,
                        node.clone(),
                        current_node.clone(),
                        position,
                        last,
                        &local_vars,
                        namespaces,
                    )?;
                    out.push(OutNode::Text {
                        text: v.to_xpath_string(),
                        disable_escaping: *disable_escaping,
                    });
                }
                Instr::LiteralElem {
                    tag,
                    use_attribute_sets,
                    attrs,
                    children,
                } => {
                    let mut rendered_attrs = Vec::with_capacity(attrs.len());
                    if !use_attribute_sets.is_empty() {
                        let mut seen = BTreeSet::new();
                        self.apply_attribute_sets(
                            use_attribute_sets,
                            node.clone(),
                            current_node.clone(),
                            position,
                            last,
                            &local_vars,
                            &mut rendered_attrs,
                            &mut seen,
                            depth + 1,
                        )?;
                    }
                    for (k, avt) in attrs {
                        let val = self.eval_avt(
                            avt,
                            node.clone(),
                            current_node.clone(),
                            position,
                            last,
                            &local_vars,
                        )?;
                        upsert_attr(&mut rendered_attrs, k.clone(), val);
                    }
                    let mut rendered_children = Vec::new();
                    self.exec_body(
                        children,
                        node.clone(),
                        current_node.clone(),
                        position,
                        last,
                        &local_vars,
                        &mut rendered_children,
                        &mut rendered_attrs,
                        depth + 1,
                    )?;
                    out.push(OutNode::Element {
                        tag: tag.clone(),
                        attrs: rendered_attrs,
                        children: rendered_children,
                    });
                }
                Instr::Element {
                    name,
                    use_attribute_sets,
                    children,
                } => {
                    let tag = self.eval_avt(
                        name,
                        node.clone(),
                        current_node.clone(),
                        position,
                        last,
                        &local_vars,
                    )?;
                    let mut rendered_attrs = Vec::new();
                    if !use_attribute_sets.is_empty() {
                        let mut seen = BTreeSet::new();
                        self.apply_attribute_sets(
                            use_attribute_sets,
                            node.clone(),
                            current_node.clone(),
                            position,
                            last,
                            &local_vars,
                            &mut rendered_attrs,
                            &mut seen,
                            depth + 1,
                        )?;
                    }
                    let mut rendered_children = Vec::new();
                    self.exec_body(
                        children,
                        node.clone(),
                        current_node.clone(),
                        position,
                        last,
                        &local_vars,
                        &mut rendered_children,
                        &mut rendered_attrs,
                        depth + 1,
                    )?;
                    out.push(OutNode::Element {
                        tag,
                        attrs: rendered_attrs,
                        children: rendered_children,
                    });
                }
                Instr::Attribute { name, body } => {
                    let attr_name = self.eval_avt(
                        name,
                        node.clone(),
                        current_node.clone(),
                        position,
                        last,
                        &local_vars,
                    )?;
                    let mut temp = Vec::new();
                    let mut dummy = Vec::new();
                    self.exec_body(
                        body,
                        node.clone(),
                        current_node.clone(),
                        position,
                        last,
                        &local_vars,
                        &mut temp,
                        &mut dummy,
                        depth + 1,
                    )?;
                    let val = nodes_plain_text(&temp);
                    upsert_attr(elem_attrs, attr_name, val);
                }
                Instr::Comment { body } => {
                    let mut temp = Vec::new();
                    let mut dummy = Vec::new();
                    self.exec_body(
                        body,
                        node.clone(),
                        current_node.clone(),
                        position,
                        last,
                        &local_vars,
                        &mut temp,
                        &mut dummy,
                        depth + 1,
                    )?;
                    out.push(OutNode::Comment(nodes_plain_text(&temp)));
                }
                Instr::Variable(binding) => {
                    let val = self.eval_binding(
                        binding,
                        node.clone(),
                        current_node.clone(),
                        position,
                        last,
                        &local_vars,
                        None,
                        depth + 1,
                    )?;
                    local_vars.insert(binding.name.clone(), val);
                }
                Instr::If {
                    test,
                    body,
                    namespaces,
                } => {
                    let ok = self
                        .eval_xpath(
                            test,
                            node.clone(),
                            current_node.clone(),
                            position,
                            last,
                            &local_vars,
                            namespaces,
                        )?
                        .to_xpath_bool();
                    if ok {
                        self.exec_body(
                            body,
                            node.clone(),
                            current_node.clone(),
                            position,
                            last,
                            &local_vars,
                            out,
                            elem_attrs,
                            depth + 1,
                        )?;
                    }
                }
                Instr::Choose { whens, otherwise } => {
                    let mut matched = false;
                    for (test, ns_map, wbody) in whens {
                        if self
                            .eval_xpath(
                                test,
                                node.clone(),
                                current_node.clone(),
                                position,
                                last,
                                &local_vars,
                                ns_map,
                            )?
                            .to_xpath_bool()
                        {
                            matched = true;
                            self.exec_body(
                                wbody,
                                node.clone(),
                                current_node.clone(),
                                position,
                                last,
                                &local_vars,
                                out,
                                elem_attrs,
                                depth + 1,
                            )?;
                            break;
                        }
                    }
                    if !matched {
                        self.exec_body(
                            otherwise,
                            node.clone(),
                            current_node.clone(),
                            position,
                            last,
                            &local_vars,
                            out,
                            elem_attrs,
                            depth + 1,
                        )?;
                    }
                }
                Instr::ForEach {
                    select,
                    sorts,
                    body,
                    namespaces,
                } => {
                    let mut nodes = match self.eval_xpath(
                        select,
                        node.clone(),
                        current_node.clone(),
                        position,
                        last,
                        &local_vars,
                        namespaces,
                    )? {
                        XVal::NodeSet(ns) => ns,
                        _ => Vec::new(),
                    };
                    self.sort_nodes(&mut nodes, sorts, current_node.clone(), &local_vars)?;
                    let total = nodes.len();
                    for (i, n) in nodes.into_iter().enumerate() {
                        self.exec_body(
                            body,
                            n.clone(),
                            n,
                            i + 1,
                            total,
                            &local_vars,
                            out,
                            elem_attrs,
                            depth + 1,
                        )?;
                    }
                }
                Instr::ApplyTemplates {
                    select,
                    mode,
                    sorts,
                    with_params,
                    namespaces,
                } => {
                    let params = self.eval_with_params(
                        with_params,
                        node.clone(),
                        current_node.clone(),
                        position,
                        last,
                        &local_vars,
                        depth + 1,
                    )?;
                    let mut nodes = match select {
                        Some(expr) => match self.eval_xpath(
                            expr,
                            node.clone(),
                            current_node.clone(),
                            position,
                            last,
                            &local_vars,
                            namespaces,
                        )? {
                            XVal::NodeSet(ns) => ns,
                            _ => Vec::new(),
                        },
                        None => match &node {
                            XNode::Node(n) => n
                                .children()
                                .filter(|c| {
                                    !should_strip_whitespace_text(*c, &self.sheet.space_rules)
                                })
                                .map(XNode::Node)
                                .collect(),
                            XNode::Owned { doc, idx } => doc.nodes[*idx]
                                .children
                                .iter()
                                .map(|&c| XNode::Owned {
                                    doc: Arc::clone(doc),
                                    idx: c,
                                })
                                .collect(),
                            XNode::Attr { .. } | XNode::OwnedAttr { .. } => Vec::new(),
                        },
                    };
                    self.sort_nodes(&mut nodes, sorts, current_node.clone(), &local_vars)?;
                    let total = nodes.len();
                    for (i, n) in nodes.into_iter().enumerate() {
                        self.apply_templates_to_node(
                            n,
                            i + 1,
                            total,
                            mode.as_deref(),
                            None,
                            &local_vars,
                            &params,
                            out,
                            elem_attrs,
                            depth + 1,
                        )?;
                    }
                }
                Instr::ApplyImports => {
                    if let Some((prec, mode)) = self.active_templates.last().cloned() {
                        self.apply_templates_to_node(
                            node.clone(),
                            position,
                            last,
                            mode.as_deref(),
                            Some(prec),
                            &local_vars,
                            &BTreeMap::new(),
                            out,
                            elem_attrs,
                            depth + 1,
                        )?;
                    }
                }
                Instr::CallTemplate { name, with_params } => {
                    let tpl_idx = self
                        .sheet
                        .templates
                        .iter()
                        .position(|t| t.name.as_deref() == Some(name.as_str()))
                        .ok_or_else(|| {
                            GovXmlError::Xslt(format!("named template '{name}' not found"))
                        })?;
                    let params = self.eval_with_params(
                        with_params,
                        node.clone(),
                        current_node.clone(),
                        position,
                        last,
                        &local_vars,
                        depth + 1,
                    )?;
                    let tpl = &self.sheet.templates[tpl_idx];
                    let mut callee_vars = local_vars.clone();
                    for p in &tpl.params {
                        let val = self.eval_binding(
                            p,
                            node.clone(),
                            current_node.clone(),
                            position,
                            last,
                            &callee_vars,
                            params.get(&p.name),
                            depth + 1,
                        )?;
                        callee_vars.insert(p.name.clone(), val);
                    }
                    self.exec_body(
                        &tpl.body,
                        node.clone(),
                        current_node.clone(),
                        position,
                        last,
                        &callee_vars,
                        out,
                        elem_attrs,
                        depth + 1,
                    )?;
                }
                Instr::Copy {
                    use_attribute_sets,
                    body,
                } => match &node {
                    XNode::Attr { owner, index } => {
                        if let Some(a) = owner.attributes().nth(*index) {
                            upsert_attr(elem_attrs, a.name().to_owned(), a.value().to_owned());
                        }
                    }
                    XNode::OwnedAttr { doc, owner, index } => {
                        if let OwnedNodeKind::Element { attrs, .. } = &doc.nodes[*owner].kind
                            && let Some(a) = attrs.get(*index)
                        {
                            upsert_attr(elem_attrs, a.local.clone(), a.value.clone());
                        }
                    }
                    XNode::Node(n) if n.is_text() => out.push(OutNode::Text {
                        text: n.text().unwrap_or("").to_owned(),
                        disable_escaping: false,
                    }),
                    XNode::Node(n) if n.is_comment() => {
                        out.push(OutNode::Comment(n.text().unwrap_or("").to_owned()))
                    }
                    XNode::Node(n) if n.is_element() => {
                        let mut rendered_attrs = Vec::new();
                        if !use_attribute_sets.is_empty() {
                            let mut seen = BTreeSet::new();
                            self.apply_attribute_sets(
                                use_attribute_sets,
                                node.clone(),
                                current_node.clone(),
                                position,
                                last,
                                &local_vars,
                                &mut rendered_attrs,
                                &mut seen,
                                depth + 1,
                            )?;
                        }
                        let mut rendered_children = Vec::new();
                        self.exec_body(
                            body,
                            node.clone(),
                            current_node.clone(),
                            position,
                            last,
                            &local_vars,
                            &mut rendered_children,
                            &mut rendered_attrs,
                            depth + 1,
                        )?;
                        out.push(OutNode::Element {
                            tag: n.tag_name().name().to_owned(),
                            attrs: rendered_attrs,
                            children: rendered_children,
                        });
                    }
                    XNode::Owned { doc, idx } => match &doc.nodes[*idx].kind {
                        OwnedNodeKind::Text(t) => out.push(OutNode::Text {
                            text: t.clone(),
                            disable_escaping: false,
                        }),
                        OwnedNodeKind::Comment(c) => out.push(OutNode::Comment(c.clone())),
                        OwnedNodeKind::Element { local, .. } => {
                            let mut rendered_attrs = Vec::new();
                            if !use_attribute_sets.is_empty() {
                                let mut seen = BTreeSet::new();
                                self.apply_attribute_sets(
                                    use_attribute_sets,
                                    node.clone(),
                                    current_node.clone(),
                                    position,
                                    last,
                                    &local_vars,
                                    &mut rendered_attrs,
                                    &mut seen,
                                    depth + 1,
                                )?;
                            }
                            let mut rendered_children = Vec::new();
                            self.exec_body(
                                body,
                                node.clone(),
                                current_node.clone(),
                                position,
                                last,
                                &local_vars,
                                &mut rendered_children,
                                &mut rendered_attrs,
                                depth + 1,
                            )?;
                            out.push(OutNode::Element {
                                tag: local.clone(),
                                attrs: rendered_attrs,
                                children: rendered_children,
                            });
                        }
                        _ => self.exec_body(
                            body,
                            node.clone(),
                            current_node.clone(),
                            position,
                            last,
                            &local_vars,
                            out,
                            elem_attrs,
                            depth + 1,
                        )?,
                    },
                    _ => self.exec_body(
                        body,
                        node.clone(),
                        current_node.clone(),
                        position,
                        last,
                        &local_vars,
                        out,
                        elem_attrs,
                        depth + 1,
                    )?,
                },
                Instr::CopyOf { select, namespaces } => {
                    match self.eval_xpath(
                        select,
                        node.clone(),
                        current_node.clone(),
                        position,
                        last,
                        &local_vars,
                        namespaces,
                    )? {
                        XVal::NodeSet(ns) => {
                            for item in ns {
                                copy_xnode(item, &self.sheet.space_rules, out, elem_attrs);
                            }
                        }
                        XVal::Rtf(nodes) => out.extend(nodes),
                        other => out.push(OutNode::Text {
                            text: other.to_xpath_string(),
                            disable_escaping: false,
                        }),
                    }
                }
                Instr::Number {
                    value,
                    count,
                    from,
                    level,
                    format,
                    namespaces,
                } => {
                    let nums = if let Some(expr) = value {
                        let n = self
                            .eval_xpath(
                                expr,
                                node.clone(),
                                current_node.clone(),
                                position,
                                last,
                                &local_vars,
                                namespaces,
                            )?
                            .to_xpath_number();
                        if n.is_finite() && n >= 0.5 {
                            vec![(n + 0.5).floor() as usize]
                        } else {
                            Vec::new()
                        }
                    } else {
                        self.compute_numbers(
                            node.clone(),
                            count.as_deref(),
                            from.as_deref(),
                            *level,
                            namespaces,
                        )
                    };
                    if !nums.is_empty() {
                        out.push(OutNode::Text {
                            text: format_xslt_number(&nums, format),
                            disable_escaping: false,
                        });
                    }
                }
            }
        }
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    fn apply_attribute_sets(
        &mut self,
        names: &[String],
        node: XNode<'a, 'i>,
        current_node: XNode<'a, 'i>,
        position: usize,
        last: usize,
        vars: &BTreeMap<String, XVal<'a, 'i>>,
        elem_attrs: &mut Vec<(String, String)>,
        visiting: &mut BTreeSet<String>,
        depth: usize,
    ) -> Result<(), GovXmlError> {
        if depth > self.options.max_depth {
            return Err(GovXmlError::Xslt(format!(
                "XSLT attribute-set depth exceeded ({})",
                self.options.max_depth
            )));
        }
        for name in names {
            if !visiting.insert(name.clone()) {
                return Err(GovXmlError::Xslt(format!(
                    "cyclic xsl:attribute-set reference: '{name}'"
                )));
            }
            if let Some(defs) = self.sheet.attribute_sets.get(name) {
                for def in defs {
                    if !def.use_attribute_sets.is_empty() {
                        self.apply_attribute_sets(
                            &def.use_attribute_sets,
                            node.clone(),
                            current_node.clone(),
                            position,
                            last,
                            vars,
                            elem_attrs,
                            visiting,
                            depth + 1,
                        )?;
                    }
                    let mut dummy = Vec::new();
                    self.exec_body(
                        &def.attrs,
                        node.clone(),
                        current_node.clone(),
                        position,
                        last,
                        vars,
                        &mut dummy,
                        elem_attrs,
                        depth + 1,
                    )?;
                }
            }
            visiting.remove(name);
        }
        Ok(())
    }

    fn node_matches_patterns(
        &mut self,
        n: Node<'a, 'i>,
        branches: &[PatternBranch],
        namespaces: &BTreeMap<String, String>,
    ) -> bool {
        let empty_vars = BTreeMap::new();
        let xn = XNode::Node(n);
        let mut ctx = EvalContext {
            doc: self.xml_doc,
            stylesheet_doc: Some(self.stylesheet_doc),
            resolver: self.resolver,
            allow_document_fn: self.options.allow_document_fn,
            next_owned_doc_id: &mut self.next_owned_doc_id,
            loaded_docs: &mut self.loaded_docs,
            node: xn.clone(),
            current_node: xn.clone(),
            position: 1,
            last: 1,
            vars: &empty_vars,
            namespaces,
            decimal_formats: &self.sheet.decimal_formats,
            keys: &self.keys,
            space_rules: &self.sheet.space_rules,
            steps: &mut self.steps,
            max_steps: self.options.max_steps,
        };
        branches
            .iter()
            .any(|b| matches_pattern_branch(xn.clone(), b, &mut ctx).unwrap_or(false))
    }

    fn count_preceding_siblings(
        &mut self,
        target: Node<'a, 'i>,
        count: Option<&[PatternBranch]>,
        from: Option<&[PatternBranch]>,
        namespaces: &BTreeMap<String, String>,
    ) -> usize {
        let mut n = 1usize;
        for sib in target.prev_siblings().skip(1) {
            if let Some(fb) = from
                && self.node_matches_patterns(sib, fb, namespaces)
            {
                break;
            }
            let hit = if let Some(cb) = count {
                self.node_matches_patterns(sib, cb, namespaces)
            } else {
                sib.is_element()
                    && target.is_element()
                    && sib.tag_name().name() == target.tag_name().name()
            };
            if hit {
                n += 1;
            }
        }
        n
    }

    fn compute_numbers(
        &mut self,
        node: XNode<'a, 'i>,
        count: Option<&[PatternBranch]>,
        from: Option<&[PatternBranch]>,
        level: NumberLevel,
        namespaces: &BTreeMap<String, String>,
    ) -> Vec<usize> {
        let target = match node {
            XNode::Node(t) => t,
            XNode::Owned { doc, idx } => {
                // Basic single-level sibling element counting for owned node-sets.
                let Some(parent_idx) = doc.nodes[idx].parent else {
                    return vec![1];
                };
                let target_local = match &doc.nodes[idx].kind {
                    OwnedNodeKind::Element { local, .. } => Some(local.as_str()),
                    _ => None,
                };
                let mut n = 1usize;
                for &sib in &doc.nodes[parent_idx].children {
                    if sib == idx {
                        break;
                    }
                    if let Some(want) = target_local
                        && matches!(&doc.nodes[sib].kind, OwnedNodeKind::Element { local, .. } if local == want)
                    {
                        n += 1;
                    }
                }
                return vec![n];
            }
            _ => return vec![1],
        };

        match level {
            NumberLevel::Any => {
                let mut n = 0usize;
                for d in self.xml_doc.descendants() {
                    if let Some(fb) = from
                        && self.node_matches_patterns(d, fb, namespaces)
                    {
                        n = 0;
                    }
                    let hit = if let Some(cb) = count {
                        self.node_matches_patterns(d, cb, namespaces)
                    } else {
                        d.is_element()
                            && target.is_element()
                            && d.tag_name().name() == target.tag_name().name()
                    };
                    if hit {
                        n += 1;
                    }
                    if d.id() == target.id() {
                        break;
                    }
                }
                if n == 0 { Vec::new() } else { vec![n] }
            }
            NumberLevel::Multiple => {
                let mut ancestors = Vec::new();
                for anc in target.ancestors() {
                    if let Some(fb) = from
                        && self.node_matches_patterns(anc, fb, namespaces)
                    {
                        break;
                    }
                    if anc.is_element() {
                        ancestors.push(anc);
                    }
                }
                ancestors.reverse();
                let mut nums = Vec::new();
                for anc in ancestors {
                    let hit = if let Some(cb) = count {
                        self.node_matches_patterns(anc, cb, namespaces)
                    } else {
                        anc.tag_name().name() == target.tag_name().name()
                    };
                    if hit {
                        nums.push(self.count_preceding_siblings(anc, count, from, namespaces));
                    }
                }
                nums
            }
            NumberLevel::Single => {
                let mut selected = None;
                for anc in target.ancestors() {
                    let is_from =
                        from.is_some_and(|fb| self.node_matches_patterns(anc, fb, namespaces));
                    let is_match = if let Some(cb) = count {
                        self.node_matches_patterns(anc, cb, namespaces)
                    } else {
                        anc.id() == target.id()
                    };
                    if is_match {
                        selected = Some(anc);
                        break;
                    }
                    if is_from {
                        break;
                    }
                }
                match selected {
                    Some(el) => vec![self.count_preceding_siblings(el, count, from, namespaces)],
                    None => Vec::new(),
                }
            }
        }
    }
}

fn temp_to_xval<'a, 'i>(temp: Vec<OutNode>) -> XVal<'a, 'i> {
    if temp
        .iter()
        .any(|n| matches!(n, OutNode::Element { .. } | OutNode::Comment(_)))
    {
        XVal::Rtf(temp)
    } else {
        XVal::String(nodes_plain_text(&temp))
    }
}

fn upsert_attr(attrs: &mut Vec<(String, String)>, name: String, value: String) {
    if let Some((_, existing)) = attrs.iter_mut().find(|(k, _)| k == &name) {
        *existing = value;
    } else {
        attrs.push((name, value));
    }
}

fn copy_xnode(
    node: XNode<'_, '_>,
    space_rules: &[SpaceRule],
    out: &mut Vec<OutNode>,
    elem_attrs: &mut Vec<(String, String)>,
) {
    match node {
        XNode::Attr { owner, index } => {
            if let Some(a) = owner.attributes().nth(index) {
                upsert_attr(elem_attrs, a.name().to_owned(), a.value().to_owned());
            }
        }
        XNode::OwnedAttr { doc, owner, index } => {
            if let OwnedNodeKind::Element { attrs, .. } = &doc.nodes[owner].kind
                && let Some(a) = attrs.get(index)
            {
                upsert_attr(elem_attrs, a.local.clone(), a.value.clone());
            }
        }
        XNode::Node(n) if n.is_text() => out.push(OutNode::Text {
            text: n.text().unwrap_or("").to_owned(),
            disable_escaping: false,
        }),
        XNode::Node(n) if n.is_comment() => {
            out.push(OutNode::Comment(n.text().unwrap_or("").to_owned()))
        }
        XNode::Node(n) if n.is_element() => {
            let attrs = n
                .attributes()
                .map(|a| (a.name().to_owned(), a.value().to_owned()))
                .collect();
            let mut children = Vec::new();
            let mut dummy = Vec::new();
            for c in n.children() {
                if !should_strip_whitespace_text(c, space_rules) {
                    copy_xnode(XNode::Node(c), space_rules, &mut children, &mut dummy);
                }
            }
            out.push(OutNode::Element {
                tag: n.tag_name().name().to_owned(),
                attrs,
                children,
            });
        }
        XNode::Node(n) => {
            out.push(OutNode::Text {
                text: node_string_value(n),
                disable_escaping: false,
            });
        }
        XNode::Owned { doc, idx } => match &doc.nodes[idx].kind {
            OwnedNodeKind::Text(t) => out.push(OutNode::Text {
                text: t.clone(),
                disable_escaping: false,
            }),
            OwnedNodeKind::Comment(c) => out.push(OutNode::Comment(c.clone())),
            OwnedNodeKind::Element { local, attrs, .. } => {
                let out_attrs = attrs
                    .iter()
                    .map(|a| (a.local.clone(), a.value.clone()))
                    .collect();
                let mut children = Vec::new();
                let mut dummy = Vec::new();
                for &c in &doc.nodes[idx].children {
                    copy_xnode(
                        XNode::Owned {
                            doc: Arc::clone(&doc),
                            idx: c,
                        },
                        space_rules,
                        &mut children,
                        &mut dummy,
                    );
                }
                out.push(OutNode::Element {
                    tag: local.clone(),
                    attrs: out_attrs,
                    children,
                });
            }
            OwnedNodeKind::Root => {
                let mut dummy = Vec::new();
                for &c in &doc.nodes[idx].children {
                    copy_xnode(
                        XNode::Owned {
                            doc: Arc::clone(&doc),
                            idx: c,
                        },
                        space_rules,
                        out,
                        &mut dummy,
                    );
                }
            }
            OwnedNodeKind::Pi { .. } => {}
        },
    }
}

fn format_xslt_number(nums: &[usize], fmt: &str) -> String {
    let mut tokens: Vec<&str> = Vec::new();
    let mut seps: Vec<&str> = Vec::new();
    let mut suffix = "";

    let is_fmt_char = |c: char| matches!(c, '0'..='9' | 'a' | 'A' | 'i' | 'I');
    let mut idx = 0usize;
    let bytes = fmt.as_bytes();
    while idx < bytes.len() {
        let ch = fmt[idx..].chars().next().unwrap();
        if is_fmt_char(ch) {
            break;
        }
        idx += ch.len_utf8();
    }
    let prefix = &fmt[..idx];

    while idx < bytes.len() {
        let tok_start = idx;
        while idx < bytes.len() {
            let ch = fmt[idx..].chars().next().unwrap();
            if !is_fmt_char(ch) {
                break;
            }
            idx += ch.len_utf8();
        }
        tokens.push(&fmt[tok_start..idx]);
        let sep_start = idx;
        while idx < bytes.len() {
            let ch = fmt[idx..].chars().next().unwrap();
            if is_fmt_char(ch) {
                break;
            }
            idx += ch.len_utf8();
        }
        if idx < bytes.len() {
            seps.push(&fmt[sep_start..idx]);
        } else {
            suffix = &fmt[sep_start..idx];
        }
    }

    if tokens.is_empty() {
        tokens.push("1");
    }

    let mut out = String::from(prefix);
    for (i, &n) in nums.iter().enumerate() {
        if i > 0 {
            let sep = if i - 1 < seps.len() {
                seps[i - 1]
            } else {
                seps.last().copied().unwrap_or(".")
            };
            out.push_str(sep);
        }
        let tok = tokens
            .get(i)
            .or_else(|| tokens.last())
            .copied()
            .unwrap_or("1");
        out.push_str(&format_single_token(n, tok));
    }
    out.push_str(suffix);
    out
}

fn format_single_token(n: usize, tok: &str) -> String {
    if tok.starts_with('0') && tok.bytes().all(|b| b == b'0' || b == b'1') {
        return format!("{n:0>width$}", width = tok.len());
    }
    match tok {
        "a" if (1..=26).contains(&n) => ((b'a' + (n as u8 - 1)) as char).to_string(),
        "A" if (1..=26).contains(&n) => ((b'A' + (n as u8 - 1)) as char).to_string(),
        "i" if (1..=3999).contains(&n) => to_roman(n, false),
        "I" if (1..=3999).contains(&n) => to_roman(n, true),
        _ => n.to_string(),
    }
}

fn to_roman(mut n: usize, uppercase: bool) -> String {
    const TABLE: &[(usize, &str, &str)] = &[
        (1000, "M", "m"),
        (900, "CM", "cm"),
        (500, "D", "d"),
        (400, "CD", "cd"),
        (100, "C", "c"),
        (90, "XC", "xc"),
        (50, "L", "l"),
        (40, "XL", "xl"),
        (10, "X", "x"),
        (9, "IX", "ix"),
        (5, "V", "v"),
        (4, "IV", "iv"),
        (1, "I", "i"),
    ];
    let mut out = String::new();
    for &(val, up, low) in TABLE {
        while n >= val {
            out.push_str(if uppercase { up } else { low });
            n -= val;
        }
    }
    out
}
