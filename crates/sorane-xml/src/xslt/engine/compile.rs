// SPDX-License-Identifier: MIT OR Apache-2.0

use roxmltree::{Document, Node};
use std::collections::{BTreeMap, BTreeSet};

use super::{
    AttributeSetDef, Avt, AvtPart, CompiledStylesheet, Instr, KeyDef, NumberLevel, SortSpec,
    Template, VarBinding, WithParam, XMLNS_PREFIX, XSLT_NS,
};
use crate::{
    error::GovXmlError,
    xml_util::{DEFAULT_MAX_XML_NODES, parse_xml_stripped, strip_external_doctype},
    xslt::{
        OutputMethod, ResourceResolver, XsltOptions, normalize_rel_path,
        xpath::{DecimalFormat, SpaceNameTest, SpaceRule, parse_expr, parse_pattern},
    },
};

#[allow(clippy::too_many_arguments)]
pub(super) fn compile_stylesheet_text(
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
pub(super) fn compile_stylesheet_doc(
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
                sheet.top_level_vars.push(compile_var_binding(
                    child,
                    &exclude_prefixes,
                    0,
                    options.max_depth,
                )?);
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
                        params.push(compile_var_binding(
                            n,
                            &exclude_prefixes,
                            0,
                            options.max_depth,
                        )?);
                    } else {
                        body_nodes.push(n);
                    }
                }
                let mut body = Vec::new();
                for n in body_nodes {
                    if let Some(instr) =
                        compile_node(n, &exclude_prefixes, sheet, 0, options.max_depth)?
                    {
                        body.push(instr);
                    }
                }
                let order = sheet.next_order;
                sheet.next_order += 1;
                let tpl_idx = sheet.templates.len();
                if let Some(tpl_name) = name {
                    sheet.named_templates.entry(tpl_name).or_insert(tpl_idx);
                }
                sheet.templates.push(Template {
                    match_branches,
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
                        && let Some(instr) =
                            compile_node(attr_node, &exclude_prefixes, sheet, 0, options.max_depth)?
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
    depth: usize,
    max_depth: usize,
) -> Result<VarBinding, GovXmlError> {
    if depth > max_depth {
        return Err(GovXmlError::Xslt(format!(
            "XSLT stylesheet nesting depth exceeded ({max_depth})"
        )));
    }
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
        compile_children(node, exclude_prefixes, &mut dummy, depth + 1, max_depth)?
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
    depth: usize,
    max_depth: usize,
) -> Result<Vec<Instr>, GovXmlError> {
    if depth > max_depth {
        return Err(GovXmlError::Xslt(format!(
            "XSLT stylesheet nesting depth exceeded ({max_depth})"
        )));
    }
    let mut out = Vec::new();
    for child in node.children() {
        if let Some(instr) = compile_node(child, exclude_prefixes, sheet, depth, max_depth)? {
            out.push(instr);
        }
    }
    Ok(out)
}

fn compile_node(
    node: Node<'_, '_>,
    exclude_prefixes: &BTreeSet<String>,
    sheet: &mut CompiledStylesheet,
    depth: usize,
    max_depth: usize,
) -> Result<Option<Instr>, GovXmlError> {
    if depth > max_depth {
        return Err(GovXmlError::Xslt(format!(
            "XSLT stylesheet nesting depth exceeded ({max_depth})"
        )));
    }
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
                            "with-param" => with_params.push(compile_with_param(
                                c,
                                exclude_prefixes,
                                depth + 1,
                                max_depth,
                            )?),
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
                        with_params.push(compile_with_param(
                            c,
                            exclude_prefixes,
                            depth + 1,
                            max_depth,
                        )?);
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
                    } else if let Some(instr) =
                        compile_node(c, exclude_prefixes, sheet, depth + 1, max_depth)?
                    {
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
                    body: compile_children(node, exclude_prefixes, sheet, depth + 1, max_depth)?,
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
                                compile_children(c, exclude_prefixes, sheet, depth + 1, max_depth)?,
                            ));
                        }
                        "otherwise" => {
                            otherwise =
                                compile_children(c, exclude_prefixes, sheet, depth + 1, max_depth)?;
                        }
                        _ => {}
                    }
                }
                Ok(Some(Instr::Choose { whens, otherwise }))
            }
            "variable" | "param" => Ok(Some(Instr::Variable(compile_var_binding(
                node,
                exclude_prefixes,
                depth + 1,
                max_depth,
            )?))),
            "copy" => Ok(Some(Instr::Copy {
                use_attribute_sets: parse_name_list(node.attribute("use-attribute-sets")),
                body: compile_children(node, exclude_prefixes, sheet, depth + 1, max_depth)?,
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
                    children: compile_children(
                        node,
                        exclude_prefixes,
                        sheet,
                        depth + 1,
                        max_depth,
                    )?,
                }))
            }
            "attribute" => {
                let name = node
                    .attribute("name")
                    .ok_or_else(|| GovXmlError::Xslt("xsl:attribute missing 'name'".into()))?;
                Ok(Some(Instr::Attribute {
                    name: compile_avt(name, &ns_map)?,
                    body: compile_children(node, exclude_prefixes, sheet, depth + 1, max_depth)?,
                }))
            }
            "comment" => Ok(Some(Instr::Comment {
                body: compile_children(node, exclude_prefixes, sheet, depth + 1, max_depth)?,
            })),
            "processing-instruction" => {
                let name = node.attribute("name").ok_or_else(|| {
                    GovXmlError::Xslt("xsl:processing-instruction missing 'name'".into())
                })?;
                Ok(Some(Instr::ProcessingInstruction {
                    name: compile_avt(name, &ns_map)?,
                    body: compile_children(node, exclude_prefixes, sheet, depth + 1, max_depth)?,
                }))
            }
            "message" => {
                let terminate = node
                    .attribute("terminate")
                    .is_some_and(|v| v.trim() == "yes");
                Ok(Some(Instr::Message {
                    terminate,
                    body: compile_children(node, exclude_prefixes, sheet, depth + 1, max_depth)?,
                }))
            }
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
                let format = compile_avt(node.attribute("format").unwrap_or("1"), &ns_map)?;
                Ok(Some(Instr::Number {
                    value,
                    count,
                    from,
                    level,
                    format,
                    namespaces: ns_map,
                }))
            }
            "fallback" => Ok(None),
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
    let children = compile_children(node, exclude_prefixes, sheet, depth + 1, max_depth)?;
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
    let ns_map = in_scope_namespaces(node);
    let order = node
        .attribute("order")
        .map(|raw| compile_avt(raw, &ns_map))
        .transpose()?;
    let data_type = node
        .attribute("data-type")
        .map(|raw| compile_avt(raw, &ns_map))
        .transpose()?;
    let case_order = node
        .attribute("case-order")
        .map(|raw| compile_avt(raw, &ns_map))
        .transpose()?;
    Ok(SortSpec {
        select: parse_expr(sel_str)?,
        order,
        data_type,
        case_order,
        namespaces: ns_map,
    })
}

fn compile_with_param(
    node: Node<'_, '_>,
    exclude_prefixes: &BTreeSet<String>,
    depth: usize,
    max_depth: usize,
) -> Result<WithParam, GovXmlError> {
    let binding = compile_var_binding(node, exclude_prefixes, depth, max_depth)?;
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
