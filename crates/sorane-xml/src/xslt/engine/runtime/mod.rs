// SPDX-License-Identifier: MIT OR Apache-2.0

use std::{
    cmp::Ordering,
    collections::{BTreeMap, BTreeSet},
    sync::Arc,
};

use roxmltree::{Document, Node};

use super::number::format_xslt_number;
use super::{
    Avt, AvtPart, CompiledStylesheet, Instr, NumberLevel, SortSpec, VarBinding, WithParam,
};
use crate::{
    error::GovXmlError,
    xslt::{
        ResourceResolver, XsltOptions,
        serialize::{OutNode, nodes_plain_text},
        xpath::{
            EvalContext, Expr, OwnedDoc, OwnedNodeKind, PatternBranch, XNode, XVal, eval_expr,
            matches_pattern_branch, node_string_value, should_strip_whitespace_text,
        },
    },
};

mod helpers;

pub(super) struct Runtime<'a, 'i, 's, 'r> {
    pub(super) xml_doc: &'a Document<'i>,
    pub(super) stylesheet_doc: &'a Document<'i>,
    pub(super) resolver: Option<&'r dyn ResourceResolver>,
    pub(super) sheet: &'s CompiledStylesheet,
    pub(super) options: &'s XsltOptions,
    pub(super) steps: usize,
    pub(super) work_bytes: usize,
    pub(super) max_work_bytes: usize,
    pub(super) next_owned_doc_id: u64,
    pub(super) loaded_docs: BTreeMap<String, Arc<OwnedDoc>>,
    pub(super) keys: BTreeMap<(String, String), Vec<XNode<'a, 'i>>>,
    pub(super) active_templates: Vec<(usize, Option<String>)>,
    pub(super) warnings: Vec<String>,
}

pub(super) type KeyTable<'a, 'i> = BTreeMap<(String, String), Vec<XNode<'a, 'i>>>;
pub(super) type BuiltKeyIndex<'a, 'i> = (KeyTable<'a, 'i>, usize, usize);

pub(super) fn build_keys<'a, 'i>(
    doc: &'a Document<'i>,
    sheet: &CompiledStylesheet,
    options: &XsltOptions,
    max_work_bytes: usize,
) -> Result<BuiltKeyIndex<'a, 'i>, GovXmlError> {
    let mut table: BTreeMap<(String, String), Vec<XNode<'a, 'i>>> = BTreeMap::new();
    if sheet.keys.is_empty() {
        return Ok((table, 0, 0));
    }
    let max_steps = options.max_steps;
    let empty_vars = BTreeMap::new();
    let empty_keys = BTreeMap::new();
    let mut steps = 0usize;
    let mut work_bytes = 0usize;
    let mut next_owned_doc_id = 1u64;
    let mut loaded_docs = BTreeMap::new();
    for key_def in &sheet.keys {
        for node in doc.descendants() {
            steps += 1;
            if steps > max_steps {
                return Err(GovXmlError::Xslt(format!(
                    "XSLT step limit exceeded ({max_steps})"
                )));
            }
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
                max_string_bytes: options.max_output_bytes,
            };
            let mut matched = false;
            for b in &key_def.match_branches {
                if matches_pattern_branch(xn.clone(), b, &mut ctx)? {
                    matched = true;
                    break;
                }
            }
            if matched {
                let val = eval_expr(&key_def.use_expr, &mut ctx)?;
                match val {
                    XVal::NodeSet(ns) => {
                        for item in ns {
                            steps += 1;
                            if steps > max_steps {
                                return Err(GovXmlError::Xslt(format!(
                                    "XSLT step limit exceeded ({max_steps})"
                                )));
                            }
                            let key_str = item.string_value();
                            work_bytes = work_bytes
                                .saturating_add(key_def.name.len())
                                .saturating_add(key_str.len())
                                .saturating_add(32);
                            if work_bytes > max_work_bytes {
                                return Err(GovXmlError::SizeLimit(format!(
                                    "XSLT key index memory limit exceeded ({max_work_bytes} bytes)"
                                )));
                            }
                            table
                                .entry((key_def.name.clone(), key_str))
                                .or_default()
                                .push(xn.clone());
                        }
                    }
                    other => {
                        let key_str = other.to_xpath_string();
                        work_bytes = work_bytes
                            .saturating_add(key_def.name.len())
                            .saturating_add(key_str.len())
                            .saturating_add(32);
                        if work_bytes > max_work_bytes {
                            return Err(GovXmlError::SizeLimit(format!(
                                "XSLT key index memory limit exceeded ({max_work_bytes} bytes)"
                            )));
                        }
                        table
                            .entry((key_def.name.clone(), key_str))
                            .or_default()
                            .push(xn);
                    }
                }
            }
        }
    }
    Ok((table, steps, work_bytes))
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

    fn charge_bytes(&mut self, bytes: usize) -> Result<(), GovXmlError> {
        self.work_bytes = self.work_bytes.saturating_add(bytes);
        if self.work_bytes > self.max_work_bytes {
            return Err(GovXmlError::SizeLimit(format!(
                "XSLT working memory limit exceeded ({} bytes)",
                self.max_work_bytes
            )));
        }
        Ok(())
    }

    fn charge_out_nodes(&mut self, nodes: &[OutNode]) -> Result<(), GovXmlError> {
        let mut stack: Vec<&OutNode> = nodes.iter().collect();
        while let Some(node) = stack.pop() {
            self.tick()?;
            match node {
                OutNode::Text { text, .. } => self.charge_bytes(text.len().max(1))?,
                OutNode::Comment(text) => self.charge_bytes(text.len().saturating_add(7))?,
                OutNode::ProcessingInstruction { target, data } => {
                    self.charge_bytes(target.len().saturating_add(data.len()).saturating_add(5))?;
                }
                OutNode::Element {
                    tag,
                    attrs,
                    children,
                } => {
                    let mut cost = tag.len().saturating_mul(2).saturating_add(5);
                    for (k, v) in attrs {
                        cost = cost
                            .saturating_add(k.len())
                            .saturating_add(v.len())
                            .saturating_add(4);
                    }
                    self.charge_bytes(cost)?;
                    stack.extend(children.iter());
                }
            }
        }
        Ok(())
    }

    fn charge_xval(&mut self, val: &XVal<'_, '_>) -> Result<(), GovXmlError> {
        match val {
            XVal::String(s) => self.charge_bytes(s.len().max(1)),
            XVal::Rtf(nodes) => self.charge_out_nodes(nodes),
            XVal::NodeSet(ns) => self.charge_bytes(ns.len().saturating_mul(16).max(1)),
            XVal::Bool(_) | XVal::Number(_) => self.charge_bytes(8),
        }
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
            max_string_bytes: self.options.max_output_bytes,
        };
        eval_expr(expr, &mut ctx)
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn eval_binding(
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
            self.charge_xval(v)?;
            return Ok(v.clone());
        }
        if let Some(ref expr) = binding.select {
            let val = self.eval_xpath(
                expr,
                node,
                current_node,
                position,
                last,
                vars,
                &binding.namespaces,
            )?;
            self.charge_xval(&val)?;
            return Ok(val);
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
            let piece: std::borrow::Cow<'_, str> = match part {
                AvtPart::Lit(s) => std::borrow::Cow::Borrowed(s.as_str()),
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
                    std::borrow::Cow::Owned(v.to_xpath_string())
                }
            };
            if out.len().saturating_add(piece.len()) > self.options.max_output_bytes {
                return Err(GovXmlError::SizeLimit(format!(
                    "XSLT attribute value exceeds {} bytes",
                    self.options.max_output_bytes
                )));
            }
            out.push_str(&piece);
        }
        Ok(out)
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn apply_templates_to_node(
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
                    max_string_bytes: self.options.max_output_bytes,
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
            let mut local_vars = std::borrow::Cow::Borrowed(global_vars);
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
                local_vars.to_mut().insert(p.name.clone(), val);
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
                let text = node.string_value();
                self.charge_bytes(text.len())?;
                out.push(OutNode::Text {
                    text,
                    disable_escaping: false,
                });
            }
            XNode::Node(n) if n.is_text() => {
                let text = n.text().unwrap_or("").to_owned();
                self.charge_bytes(text.len())?;
                out.push(OutNode::Text {
                    text,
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
                    self.charge_bytes(t.len())?;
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
                let v = self.eval_xpath(
                    expr,
                    node.clone(),
                    current_node.clone(),
                    position,
                    last,
                    vars,
                    &wp.namespaces,
                )?;
                self.charge_xval(&v)?;
                v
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
        let mut local_vars = std::borrow::Cow::Borrowed(vars);
        for instr in body {
            self.tick()?;
            match instr {
                Instr::Text {
                    text,
                    disable_escaping,
                } => {
                    self.charge_bytes(text.len())?;
                    out.push(OutNode::Text {
                        text: text.clone(),
                        disable_escaping: *disable_escaping,
                    });
                }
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
                    let text = v.to_xpath_string();
                    self.charge_bytes(text.len())?;
                    out.push(OutNode::Text {
                        text,
                        disable_escaping: *disable_escaping,
                    });
                }
                Instr::LiteralElem {
                    tag,
                    use_attribute_sets,
                    attrs,
                    children,
                } => {
                    self.charge_bytes(tag.len().saturating_mul(2).saturating_add(5))?;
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
                        self.charge_bytes(k.len().saturating_add(val.len()).saturating_add(4))?;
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
                    self.charge_bytes(tag.len().saturating_mul(2).saturating_add(5))?;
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
                    self.charge_bytes(attr_name.len().saturating_add(val.len()).saturating_add(4))?;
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
                    let text = nodes_plain_text(&temp);
                    self.charge_bytes(text.len().saturating_add(7))?;
                    out.push(OutNode::Comment(text));
                }
                Instr::ProcessingInstruction { name, body } => {
                    let target = self
                        .eval_avt(
                            name,
                            node.clone(),
                            current_node.clone(),
                            position,
                            last,
                            &local_vars,
                        )?
                        .trim()
                        .to_owned();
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
                    let data = nodes_plain_text(&temp).trim_start().to_owned();
                    self.charge_bytes(target.len().saturating_add(data.len()).saturating_add(5))?;
                    out.push(OutNode::ProcessingInstruction { target, data });
                }
                Instr::Message { terminate, body } => {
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
                    let msg = nodes_plain_text(&temp);
                    if *terminate {
                        return Err(GovXmlError::Xslt(format!(
                            "xsl:message terminated transformation: {msg}"
                        )));
                    }
                    if self.warnings.len() < 64 {
                        self.warnings.push(format!("xsl:message: {msg}"));
                    }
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
                    local_vars.to_mut().insert(binding.name.clone(), val);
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
                    self.sort_nodes(
                        &mut nodes,
                        sorts,
                        node.clone(),
                        current_node.clone(),
                        position,
                        last,
                        &local_vars,
                    )?;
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
                    self.sort_nodes(
                        &mut nodes,
                        sorts,
                        node.clone(),
                        current_node.clone(),
                        position,
                        last,
                        &local_vars,
                    )?;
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
                    let tpl_idx =
                        *self
                            .sheet
                            .named_templates
                            .get(name.as_str())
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
                    let mut callee_vars = std::borrow::Cow::Borrowed(&*local_vars);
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
                        callee_vars.to_mut().insert(p.name.clone(), val);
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
                            let k = a.name().to_owned();
                            let v = a.value().to_owned();
                            self.charge_bytes(k.len().saturating_add(v.len()).saturating_add(4))?;
                            upsert_attr(elem_attrs, k, v);
                        }
                    }
                    XNode::OwnedAttr { doc, owner, index } => {
                        if let OwnedNodeKind::Element { attrs, .. } = &doc.nodes[*owner].kind
                            && let Some(a) = attrs.get(*index)
                        {
                            self.charge_bytes(
                                a.local
                                    .len()
                                    .saturating_add(a.value.len())
                                    .saturating_add(4),
                            )?;
                            upsert_attr(elem_attrs, a.local.clone(), a.value.clone());
                        }
                    }
                    XNode::Node(n) if n.is_text() => {
                        let text = n.text().unwrap_or("").to_owned();
                        self.charge_bytes(text.len().max(1))?;
                        out.push(OutNode::Text {
                            text,
                            disable_escaping: false,
                        });
                    }
                    XNode::Node(n) if n.is_comment() => {
                        let text = n.text().unwrap_or("").to_owned();
                        self.charge_bytes(text.len().saturating_add(7))?;
                        out.push(OutNode::Comment(text));
                    }
                    XNode::Node(n) if n.is_pi() => {
                        if let Some(pi) = n.pi() {
                            let target = pi.target.to_owned();
                            let data = pi.value.unwrap_or("").to_owned();
                            self.charge_bytes(
                                target.len().saturating_add(data.len()).saturating_add(5),
                            )?;
                            out.push(OutNode::ProcessingInstruction { target, data });
                        }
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
                        let tag = n.tag_name().name().to_owned();
                        self.charge_bytes(tag.len().saturating_mul(2).saturating_add(5))?;
                        out.push(OutNode::Element {
                            tag,
                            attrs: rendered_attrs,
                            children: rendered_children,
                        });
                    }
                    XNode::Owned { doc, idx } => match &doc.nodes[*idx].kind {
                        OwnedNodeKind::Text(t) => {
                            self.charge_bytes(t.len().max(1))?;
                            out.push(OutNode::Text {
                                text: t.clone(),
                                disable_escaping: false,
                            });
                        }
                        OwnedNodeKind::Comment(c) => {
                            self.charge_bytes(c.len().saturating_add(7))?;
                            out.push(OutNode::Comment(c.clone()));
                        }
                        OwnedNodeKind::Pi { target, value } => {
                            let data = value.clone().unwrap_or_default();
                            self.charge_bytes(
                                target.len().saturating_add(data.len()).saturating_add(5),
                            )?;
                            out.push(OutNode::ProcessingInstruction {
                                target: target.clone(),
                                data,
                            });
                        }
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
                            self.charge_bytes(local.len().saturating_mul(2).saturating_add(5))?;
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
                                self.copy_xnode(item, out, elem_attrs, depth + 1)?;
                            }
                        }
                        XVal::Rtf(nodes) => {
                            let rtf_depth = out_nodes_max_depth(&nodes);
                            if depth.saturating_add(rtf_depth) > self.options.max_depth {
                                return Err(GovXmlError::Xslt(format!(
                                    "XSLT recursion depth exceeded ({})",
                                    self.options.max_depth
                                )));
                            }
                            self.charge_out_nodes(&nodes)?;
                            out.extend(nodes);
                        }
                        other => {
                            let text = other.to_xpath_string();
                            self.charge_bytes(text.len())?;
                            out.push(OutNode::Text {
                                text,
                                disable_escaping: false,
                            });
                        }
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
                        )?
                    };
                    if !nums.is_empty() {
                        let fmt_str = self.eval_avt(
                            format,
                            node.clone(),
                            current_node.clone(),
                            position,
                            last,
                            &local_vars,
                        )?;
                        let text =
                            format_xslt_number(&nums, &fmt_str, self.options.max_output_bytes)?;
                        self.charge_bytes(text.len())?;
                        out.push(OutNode::Text {
                            text,
                            disable_escaping: false,
                        });
                    }
                }
            }
        }
        Ok(())
    }
}

fn out_nodes_max_depth(nodes: &[OutNode]) -> usize {
    let mut max_depth = 0usize;
    let mut stack: Vec<(&OutNode, usize)> = nodes.iter().map(|n| (n, 1usize)).collect();
    while let Some((node, d)) = stack.pop() {
        if d > max_depth {
            max_depth = d;
        }
        if let OutNode::Element { children, .. } = node {
            for child in children {
                stack.push((child, d.saturating_add(1)));
            }
        }
    }
    max_depth
}

fn temp_to_xval<'a, 'i>(temp: Vec<OutNode>) -> XVal<'a, 'i> {
    if temp.iter().any(|n| {
        matches!(
            n,
            OutNode::Element { .. } | OutNode::Comment(_) | OutNode::ProcessingInstruction { .. }
        )
    }) {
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
