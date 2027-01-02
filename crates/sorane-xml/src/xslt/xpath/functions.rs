// SPDX-License-Identifier: MIT OR Apache-2.0

use roxmltree::Node;
use std::{
    collections::{BTreeMap, BTreeSet},
    sync::Arc,
};

use super::eval::sort_dedup;
use super::{
    DecimalFormat, EvalContext, Expr, OwnedDoc, OwnedNodeKind, XNode, XVal, eval_expr,
    parse_xpath_number,
};
use crate::{
    error::GovXmlError,
    xml_util::{DEFAULT_MAX_XML_NODES, parse_xml_stripped, strip_external_doctype},
    xslt::{normalize_rel_path, serialize::OutNode},
};

pub(super) fn eval_func<'a, 'i, 'e>(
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
                let piece = eval_expr(a, ctx)?.to_xpath_string();
                if out.len().saturating_add(piece.len()) > ctx.max_string_bytes {
                    return Err(GovXmlError::SizeLimit(format!(
                        "XPath concat() string exceeds {} bytes",
                        ctx.max_string_bytes
                    )));
                }
                out.push_str(&piece);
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
            let from_str = eval_expr(&args[1], ctx)?.to_xpath_string();
            let to_str = eval_expr(&args[2], ctx)?.to_xpath_string();
            let mut to_chars = to_str.chars();
            let mut map: std::collections::HashMap<char, Option<char>> =
                std::collections::HashMap::new();
            for (idx, from_ch) in from_str.chars().enumerate() {
                if idx & 63 == 0 {
                    ctx.tick()?;
                }
                let replacement = to_chars.next();
                map.entry(from_ch).or_insert(replacement);
            }
            let mut out = String::with_capacity(s.len().min(ctx.max_string_bytes));
            for (idx, ch) in s.chars().enumerate() {
                if idx & 63 == 0 {
                    ctx.tick()?;
                }
                let emitted = match map.get(&ch) {
                    Some(Some(repl)) => Some(*repl),
                    Some(None) => None,
                    None => Some(ch),
                };
                if let Some(c) = emitted {
                    if out.len().saturating_add(c.len_utf8()) > ctx.max_string_bytes {
                        return Err(GovXmlError::SizeLimit(format!(
                            "XPath translate() result exceeds {} bytes",
                            ctx.max_string_bytes
                        )));
                    }
                    out.push(c);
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
                    let mut total = 0.0f64;
                    for n in &ns {
                        ctx.tick()?;
                        total += parse_xpath_number(&n.string_value());
                    }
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
                    let mut seen_keys = BTreeSet::new();
                    for n in ns {
                        ctx.tick()?;
                        if let Some(items) = ctx.keys.get(&(key_name.clone(), n.string_value())) {
                            for item in items {
                                ctx.tick()?;
                                if seen_keys.insert(item.doc_order_key()) {
                                    matched.push(item.clone());
                                }
                            }
                        }
                    }
                    matched.sort_by_key(|n| n.doc_order_key());
                }
                other => {
                    ctx.tick()?;
                    if let Some(items) = ctx.keys.get(&(key_name, other.to_xpath_string())) {
                        for item in items {
                            ctx.tick()?;
                            matched.push(item.clone());
                        }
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
                        ctx.tick()?;
                        for tok in n.string_value().split_whitespace() {
                            ctx.tick()?;
                            wanted.insert(tok.to_owned());
                        }
                    }
                }
                other => {
                    for tok in other.to_xpath_string().split_whitespace() {
                        ctx.tick()?;
                        wanted.insert(tok.to_owned());
                    }
                }
            }
            let mut matched = Vec::new();
            if !wanted.is_empty() {
                match ctx.node.root_node() {
                    XNode::Node(root) => {
                        for n in root.descendants().filter(Node::is_element) {
                            ctx.tick()?;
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
                            ctx.tick()?;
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
                    "vendor" => "sorane-xml",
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
                        | "unparsed-entity-uri"
                )
            };
            Ok(XVal::Bool(available))
        }
        "unparsed-entity-uri" => {
            let expr = args.first().ok_or_else(|| {
                GovXmlError::Xslt("unparsed-entity-uri() requires 1 argument".into())
            })?;
            let _ = eval_expr(expr, ctx)?.to_xpath_string();
            // External DTD subsets and unparsed entities are disabled for XXE protection.
            Ok(XVal::String(String::new()))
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
                                | "processing-instruction"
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

    const MAX_FORMAT_DIGITS: usize = 64;
    let min_int = int_pat
        .chars()
        .filter(|&c| c == fmt.zero_digit)
        .count()
        .min(MAX_FORMAT_DIGITS);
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
            let min_f = fp
                .chars()
                .filter(|&c| c == fmt.zero_digit)
                .count()
                .min(MAX_FORMAT_DIGITS);
            let max_f = fp
                .chars()
                .filter(|&c| c == fmt.zero_digit || c == fmt.digit)
                .count()
                .min(MAX_FORMAT_DIGITS);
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
    if int_str.len() < min_int {
        let pad = min_int - int_str.len();
        let mut padded = String::with_capacity(min_int);
        for _ in 0..pad {
            padded.push('0');
        }
        padded.push_str(&int_str);
        int_str = padded;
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
