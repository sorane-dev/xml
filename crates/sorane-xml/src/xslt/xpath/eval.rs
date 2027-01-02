// SPDX-License-Identifier: MIT OR Apache-2.0

use roxmltree::Node;
use std::{collections::BTreeMap, sync::Arc};

use super::functions::eval_func;
use super::{
    Axis, BinOp, EvalContext, Expr, NodeTest, OwnedDoc, OwnedNodeKind, PatternBranch, Step, XNode,
    XVal, parse_xpath_number, should_strip_whitespace_text,
};
use crate::{error::GovXmlError, xslt::serialize::nodes_plain_text};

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
        Expr::Union(_, _) => eval_union(expr, ctx),
        Expr::Binary { .. } => eval_binary(expr, ctx),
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

fn eval_union<'a, 'i, 'e>(
    expr: &Expr,
    ctx: &mut EvalContext<'a, 'i, 'e>,
) -> Result<XVal<'a, 'i>, GovXmlError> {
    let mut parts = Vec::new();
    let mut cur = expr;
    while let Expr::Union(l, r) = cur {
        parts.push(r.as_ref());
        cur = l.as_ref();
    }
    parts.push(cur);

    let mut acc = Vec::new();
    for operand in parts.into_iter().rev() {
        let ns = match eval_expr(operand, ctx)? {
            XVal::NodeSet(ns) => ns,
            _ => return Err(GovXmlError::Xslt("union operand is not a node-set".into())),
        };
        acc.extend(ns);
    }
    sort_dedup(&mut acc);
    Ok(XVal::NodeSet(acc))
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
            let mut matched = select_axis_nodes(node, step.axis, &step.test, ctx)?;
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

fn select_axis_nodes<'a, 'i, 'e>(
    node: XNode<'a, 'i>,
    axis: Axis,
    test: &NodeTest,
    ctx: &mut EvalContext<'a, 'i, 'e>,
) -> Result<Vec<XNode<'a, 'i>>, GovXmlError> {
    let namespaces = ctx.namespaces;
    let space_rules = ctx.space_rules;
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
                    ctx.tick()?;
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
                        ctx.tick()?;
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
                    ctx.tick()?;
                    push_if_match(c, &mut out);
                }
            }
            XNode::Owned { doc, idx } => {
                for &c in &doc.nodes[*idx].children {
                    ctx.tick()?;
                    push_owned_if_match(doc, c, &mut out);
                }
            }
            _ => {}
        },
        Axis::Descendant => match &node {
            XNode::Node(n) => {
                for d in n.descendants().skip(1) {
                    ctx.tick()?;
                    push_if_match(d, &mut out);
                }
            }
            XNode::Owned { doc, idx } => {
                let mut desc = Vec::new();
                doc.collect_descendants(*idx, false, &mut desc);
                for d in desc {
                    ctx.tick()?;
                    push_owned_if_match(doc, d, &mut out);
                }
            }
            _ => {}
        },
        Axis::DescendantOrSelf => match &node {
            XNode::Node(n) => {
                for d in n.descendants() {
                    ctx.tick()?;
                    push_if_match(d, &mut out);
                }
            }
            XNode::Owned { doc, idx } => {
                let mut desc = Vec::new();
                doc.collect_descendants(*idx, true, &mut desc);
                for d in desc {
                    ctx.tick()?;
                    push_owned_if_match(doc, d, &mut out);
                }
            }
            _ => {}
        },
        Axis::Ancestor => {
            let mut cur = node.parent_node();
            while let Some(a) = cur {
                ctx.tick()?;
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
                ctx.tick()?;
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
                    ctx.tick()?;
                    push_if_match(sib, &mut out);
                }
            }
            XNode::Owned { doc, idx } => {
                if let Some(parent_idx) = doc.nodes[*idx].parent {
                    let sibs = &doc.nodes[parent_idx].children;
                    if let Some(pos) = sibs.iter().position(|&c| c == *idx) {
                        for &sib in &sibs[pos + 1..] {
                            ctx.tick()?;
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
                    ctx.tick()?;
                    push_if_match(sib, &mut out);
                }
            }
            XNode::Owned { doc, idx } => {
                if let Some(parent_idx) = doc.nodes[*idx].parent {
                    let sibs = &doc.nodes[parent_idx].children;
                    if let Some(pos) = sibs.iter().position(|&c| c == *idx) {
                        for &sib in sibs[..pos].iter().rev() {
                            ctx.tick()?;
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
                            ctx.tick()?;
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
                            ctx.tick()?;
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
                        ctx.tick()?;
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
                                ctx.tick()?;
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
                            ctx.tick()?;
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
                                ctx.tick()?;
                                push_owned_if_match(doc, d, &mut out);
                            }
                        }
                    }
                    cur = parent_idx;
                }
            }
        },
    }
    Ok(out)
}

pub(super) fn matches_test(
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

pub(super) fn sort_dedup(nodes: &mut Vec<XNode<'_, '_>>) {
    nodes.sort_by_key(|n| n.doc_order_key());
    nodes.dedup_by_key(|n| n.doc_order_key());
}

fn eval_binary<'a, 'i, 'e>(
    expr: &Expr,
    ctx: &mut EvalContext<'a, 'i, 'e>,
) -> Result<XVal<'a, 'i>, GovXmlError> {
    // Flatten left-associative chains of binary expressions iteratively so
    // deeply chained `a + b + c + ...` or `a or b or c ...` evaluates in O(1) stack.
    let mut chain: Vec<(BinOp, &Expr)> = Vec::new();
    let mut cur = expr;
    while let Expr::Binary { op, left, right } = cur {
        chain.push((*op, right.as_ref()));
        cur = left.as_ref();
    }

    let mut acc = eval_expr(cur, ctx)?;
    for (op, right) in chain.into_iter().rev() {
        ctx.tick()?;
        acc = match op {
            BinOp::Or => {
                if acc.to_xpath_bool() {
                    XVal::Bool(true)
                } else {
                    XVal::Bool(eval_expr(right, ctx)?.to_xpath_bool())
                }
            }
            BinOp::And => {
                if !acc.to_xpath_bool() {
                    XVal::Bool(false)
                } else {
                    XVal::Bool(eval_expr(right, ctx)?.to_xpath_bool())
                }
            }
            BinOp::Eq | BinOp::Neq | BinOp::Lt | BinOp::Le | BinOp::Gt | BinOp::Ge => {
                let r = eval_expr(right, ctx)?;
                XVal::Bool(compare_values(op, &acc, &r, ctx)?)
            }
            BinOp::Add => {
                XVal::Number(acc.to_xpath_number() + eval_expr(right, ctx)?.to_xpath_number())
            }
            BinOp::Sub => {
                XVal::Number(acc.to_xpath_number() - eval_expr(right, ctx)?.to_xpath_number())
            }
            BinOp::Mul => {
                XVal::Number(acc.to_xpath_number() * eval_expr(right, ctx)?.to_xpath_number())
            }
            BinOp::Div => {
                XVal::Number(acc.to_xpath_number() / eval_expr(right, ctx)?.to_xpath_number())
            }
            BinOp::Mod => {
                XVal::Number(acc.to_xpath_number() % eval_expr(right, ctx)?.to_xpath_number())
            }
        };
    }
    Ok(acc)
}

fn compare_values<'a, 'i, 'e>(
    op: BinOp,
    l: &XVal<'a, 'i>,
    r: &XVal<'a, 'i>,
    ctx: &mut EvalContext<'a, 'i, 'e>,
) -> Result<bool, GovXmlError> {
    match (l, r) {
        (XVal::NodeSet(a), XVal::NodeSet(b)) => {
            if a.is_empty() || b.is_empty() {
                return Ok(false);
            }
            let max_compare_bytes = ctx.max_string_bytes.saturating_mul(4);
            let mut b_bytes = 0usize;
            let mut b_strings = Vec::with_capacity(b.len().min(1024));
            for n in b {
                ctx.tick()?;
                let s = n.string_value();
                b_bytes = b_bytes.saturating_add(s.len().max(1));
                if b_bytes > max_compare_bytes {
                    return Err(GovXmlError::SizeLimit(format!(
                        "XPath node-set comparison exceeds {max_compare_bytes} bytes"
                    )));
                }
                b_strings.push(s);
            }
            for x in a {
                ctx.tick()?;
                let xs = x.string_value();
                for ys in &b_strings {
                    ctx.tick()?;
                    if cmp_strings(op, &xs, ys) {
                        return Ok(true);
                    }
                }
            }
            Ok(false)
        }
        (XVal::NodeSet(a), other) => match other {
            XVal::Bool(b) => Ok(cmp_bools(op, !a.is_empty(), *b)),
            XVal::Number(n) => {
                for x in a {
                    ctx.tick()?;
                    if cmp_nums(op, parse_xpath_number(&x.string_value()), *n) {
                        return Ok(true);
                    }
                }
                Ok(false)
            }
            XVal::String(s) => {
                for x in a {
                    ctx.tick()?;
                    if cmp_strings(op, &x.string_value(), s) {
                        return Ok(true);
                    }
                }
                Ok(false)
            }
            XVal::Rtf(nodes) => {
                let s = nodes_plain_text(nodes);
                for x in a {
                    ctx.tick()?;
                    if cmp_strings(op, &x.string_value(), &s) {
                        return Ok(true);
                    }
                }
                Ok(false)
            }
            XVal::NodeSet(_) => unreachable!(),
        },
        (_, XVal::NodeSet(_)) => {
            let flipped = flip_op(op);
            compare_values(flipped, r, l, ctx)
        }
        (XVal::Bool(_), _) | (_, XVal::Bool(_)) if matches!(op, BinOp::Eq | BinOp::Neq) => {
            Ok(cmp_bools(op, l.to_xpath_bool(), r.to_xpath_bool()))
        }
        (XVal::Number(_), _) | (_, XVal::Number(_)) => {
            Ok(cmp_nums(op, l.to_xpath_number(), r.to_xpath_number()))
        }
        _ if matches!(op, BinOp::Eq | BinOp::Neq) => {
            Ok(cmp_strings(op, &l.to_xpath_string(), &r.to_xpath_string()))
        }
        _ => Ok(cmp_nums(op, l.to_xpath_number(), r.to_xpath_number())),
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
    ctx.tick()?;
    let last_idx = steps.len() - 1;
    let step = &steps[last_idx];
    if !matches_test(&node, &step.test, step.axis, ctx.namespaces) {
        return Ok(false);
    }
    if !step.predicates.is_empty() {
        let siblings = match &node {
            XNode::Attr { owner, .. } => {
                select_axis_nodes(XNode::Node(*owner), Axis::Attribute, &step.test, ctx)?
            }
            XNode::OwnedAttr { doc, owner, .. } => select_axis_nodes(
                XNode::Owned {
                    doc: Arc::clone(doc),
                    idx: *owner,
                },
                Axis::Attribute,
                &step.test,
                ctx,
            )?,
            _ => match node.parent_node() {
                Some(p) => select_axis_nodes(p, Axis::Child, &step.test, ctx)?,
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
