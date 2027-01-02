// SPDX-License-Identifier: MIT OR Apache-2.0

//! XSLT 1.0 sorting, attribute-sets, pattern matching, `xsl:number` counting, and node deep-copying.

use super::*;

impl<'a, 'i, 's, 'r> Runtime<'a, 'i, 's, 'r> {
    #[allow(clippy::too_many_arguments)]
    pub(super) fn sort_nodes(
        &mut self,
        nodes: &mut [XNode<'a, 'i>],
        sorts: &[SortSpec],
        context_node: XNode<'a, 'i>,
        current_node: XNode<'a, 'i>,
        position: usize,
        last: usize,
        vars: &BTreeMap<String, XVal<'a, 'i>>,
    ) -> Result<(), GovXmlError> {
        if sorts.is_empty() || nodes.len() <= 1 {
            return Ok(());
        }
        struct ResolvedSort {
            descending: bool,
            numeric: bool,
            case_order: Option<bool>, // Some(true) => upper-first, Some(false) => lower-first
        }
        let mut resolved = Vec::with_capacity(sorts.len());
        for s in sorts {
            let descending = match &s.order {
                Some(avt) => {
                    self.eval_avt(
                        avt,
                        context_node.clone(),
                        current_node.clone(),
                        position,
                        last,
                        vars,
                    )?
                    .trim()
                        == "descending"
                }
                None => false,
            };
            let numeric = match &s.data_type {
                Some(avt) => {
                    self.eval_avt(
                        avt,
                        context_node.clone(),
                        current_node.clone(),
                        position,
                        last,
                        vars,
                    )?
                    .trim()
                        == "number"
                }
                None => false,
            };
            let case_order = match &s.case_order {
                Some(avt) => match self
                    .eval_avt(
                        avt,
                        context_node.clone(),
                        current_node.clone(),
                        position,
                        last,
                        vars,
                    )?
                    .trim()
                {
                    "upper-first" => Some(true),
                    "lower-first" => Some(false),
                    _ => None,
                },
                None => None,
            };
            resolved.push(ResolvedSort {
                descending,
                numeric,
                case_order,
            });
        }
        enum SortKeyVal {
            Number(f64),
            Text(String),
        }

        let total = nodes.len();
        let mut keyed: Vec<(XNode<'a, 'i>, Vec<SortKeyVal>)> = Vec::with_capacity(total);
        for (i, n) in nodes.iter().enumerate() {
            self.tick()?;
            let mut vals = Vec::with_capacity(sorts.len());
            for (s, rs) in sorts.iter().zip(resolved.iter()) {
                let v = self.eval_xpath(
                    &s.select,
                    n.clone(),
                    current_node.clone(),
                    i + 1,
                    total,
                    vars,
                    &s.namespaces,
                )?;
                let text = v.to_xpath_string();
                if rs.numeric {
                    vals.push(SortKeyVal::Number(
                        text.trim().parse::<f64>().unwrap_or(f64::NAN),
                    ));
                } else {
                    self.charge_bytes(text.len())?;
                    vals.push(SortKeyVal::Text(text));
                }
            }
            keyed.push((n.clone(), vals));
        }
        keyed.sort_by(|a, b| {
            for (idx, s) in resolved.iter().enumerate() {
                let ord = match (&a.1[idx], &b.1[idx]) {
                    (SortKeyVal::Number(na), SortKeyVal::Number(nb)) => cmp_sort_f64(*na, *nb),
                    (SortKeyVal::Text(ta), SortKeyVal::Text(tb)) => {
                        if let Some(upper_first) = s.case_order {
                            cmp_case_order(ta, tb, upper_first)
                        } else {
                            ta.cmp(tb)
                        }
                    }
                    _ => Ordering::Equal,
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
    pub(super) fn apply_attribute_sets(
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
        self.tick()?;
        if depth > self.options.max_depth {
            return Err(GovXmlError::Xslt(format!(
                "XSLT attribute-set depth exceeded ({})",
                self.options.max_depth
            )));
        }
        for name in names {
            self.tick()?;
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

    pub(super) fn node_matches_patterns(
        &mut self,
        n: Node<'a, 'i>,
        branches: &[PatternBranch],
        namespaces: &BTreeMap<String, String>,
    ) -> Result<bool, GovXmlError> {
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
            max_string_bytes: self.options.max_output_bytes,
        };
        for b in branches {
            if matches_pattern_branch(xn.clone(), b, &mut ctx)? {
                return Ok(true);
            }
        }
        Ok(false)
    }

    pub(super) fn count_preceding_siblings(
        &mut self,
        target: Node<'a, 'i>,
        count: Option<&[PatternBranch]>,
        from: Option<&[PatternBranch]>,
        namespaces: &BTreeMap<String, String>,
    ) -> Result<usize, GovXmlError> {
        let mut n = 1usize;
        for sib in target.prev_siblings().skip(1) {
            self.tick()?;
            if let Some(fb) = from
                && self.node_matches_patterns(sib, fb, namespaces)?
            {
                break;
            }
            let hit = if let Some(cb) = count {
                self.node_matches_patterns(sib, cb, namespaces)?
            } else {
                sib.is_element()
                    && target.is_element()
                    && sib.tag_name().name() == target.tag_name().name()
            };
            if hit {
                n += 1;
            }
        }
        Ok(n)
    }

    pub(super) fn compute_numbers(
        &mut self,
        node: XNode<'a, 'i>,
        count: Option<&[PatternBranch]>,
        from: Option<&[PatternBranch]>,
        level: NumberLevel,
        namespaces: &BTreeMap<String, String>,
    ) -> Result<Vec<usize>, GovXmlError> {
        let target = match node {
            XNode::Node(t) => t,
            XNode::Owned { doc, idx } => {
                // Basic single-level sibling element counting for owned node-sets.
                let Some(parent_idx) = doc.nodes[idx].parent else {
                    return Ok(vec![1]);
                };
                let target_local = match &doc.nodes[idx].kind {
                    OwnedNodeKind::Element { local, .. } => Some(local.as_str()),
                    _ => None,
                };
                let mut n = 1usize;
                for &sib in &doc.nodes[parent_idx].children {
                    self.tick()?;
                    if sib == idx {
                        break;
                    }
                    if let Some(want) = target_local
                        && matches!(&doc.nodes[sib].kind, OwnedNodeKind::Element { local, .. } if local == want)
                    {
                        n += 1;
                    }
                }
                return Ok(vec![n]);
            }
            _ => return Ok(vec![1]),
        };

        match level {
            NumberLevel::Any => {
                let mut n = 0usize;
                for d in self.xml_doc.descendants() {
                    self.tick()?;
                    if let Some(fb) = from
                        && self.node_matches_patterns(d, fb, namespaces)?
                    {
                        n = 0;
                    }
                    let hit = if let Some(cb) = count {
                        self.node_matches_patterns(d, cb, namespaces)?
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
                Ok(if n == 0 { Vec::new() } else { vec![n] })
            }
            NumberLevel::Multiple => {
                let mut ancestors = Vec::new();
                for anc in target.ancestors() {
                    self.tick()?;
                    if let Some(fb) = from
                        && self.node_matches_patterns(anc, fb, namespaces)?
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
                    self.tick()?;
                    let hit = if let Some(cb) = count {
                        self.node_matches_patterns(anc, cb, namespaces)?
                    } else {
                        anc.tag_name().name() == target.tag_name().name()
                    };
                    if hit {
                        nums.push(self.count_preceding_siblings(anc, count, from, namespaces)?);
                    }
                }
                Ok(nums)
            }
            NumberLevel::Single => {
                let mut selected = None;
                for anc in target.ancestors() {
                    self.tick()?;
                    let is_from = match from {
                        Some(fb) => self.node_matches_patterns(anc, fb, namespaces)?,
                        None => false,
                    };
                    let is_match = if let Some(cb) = count {
                        self.node_matches_patterns(anc, cb, namespaces)?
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
                    Some(el) => Ok(vec![
                        self.count_preceding_siblings(el, count, from, namespaces)?,
                    ]),
                    None => Ok(Vec::new()),
                }
            }
        }
    }

    pub(super) fn copy_xnode(
        &mut self,
        node: XNode<'_, '_>,
        out: &mut Vec<OutNode>,
        elem_attrs: &mut Vec<(String, String)>,
        depth: usize,
    ) -> Result<(), GovXmlError> {
        self.tick()?;
        if depth > self.options.max_depth {
            return Err(GovXmlError::Xslt(format!(
                "XSLT copy-of recursion depth exceeded ({})",
                self.options.max_depth
            )));
        }
        match node {
            XNode::Attr { owner, index } => {
                if let Some(a) = owner.attributes().nth(index) {
                    let k = a.name().to_owned();
                    let v = a.value().to_owned();
                    self.charge_bytes(k.len().saturating_add(v.len()).saturating_add(4))?;
                    upsert_attr(elem_attrs, k, v);
                }
            }
            XNode::OwnedAttr { doc, owner, index } => {
                if let OwnedNodeKind::Element { attrs, .. } = &doc.nodes[owner].kind
                    && let Some(a) = attrs.get(index)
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
                self.charge_bytes(text.len())?;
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
                    self.charge_bytes(target.len().saturating_add(data.len()).saturating_add(5))?;
                    out.push(OutNode::ProcessingInstruction { target, data });
                }
            }
            XNode::Node(n) if n.is_element() => {
                let tag = n.tag_name().name().to_owned();
                let mut cost = tag.len().saturating_mul(2).saturating_add(5);
                let mut attrs = Vec::new();
                for a in n.attributes() {
                    let k = a.name().to_owned();
                    let v = a.value().to_owned();
                    cost = cost
                        .saturating_add(k.len())
                        .saturating_add(v.len())
                        .saturating_add(4);
                    attrs.push((k, v));
                }
                self.charge_bytes(cost)?;
                let mut children = Vec::new();
                let mut dummy = Vec::new();
                for c in n.children() {
                    if !should_strip_whitespace_text(c, &self.sheet.space_rules) {
                        self.copy_xnode(XNode::Node(c), &mut children, &mut dummy, depth + 1)?;
                    }
                }
                out.push(OutNode::Element {
                    tag,
                    attrs,
                    children,
                });
            }
            XNode::Node(n) => {
                let text = node_string_value(n);
                self.charge_bytes(text.len())?;
                out.push(OutNode::Text {
                    text,
                    disable_escaping: false,
                });
            }
            XNode::Owned { doc, idx } => match &doc.nodes[idx].kind {
                OwnedNodeKind::Text(t) => {
                    self.charge_bytes(t.len())?;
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
                    self.charge_bytes(target.len().saturating_add(data.len()).saturating_add(5))?;
                    out.push(OutNode::ProcessingInstruction {
                        target: target.clone(),
                        data,
                    });
                }
                OwnedNodeKind::Element { local, attrs, .. } => {
                    let mut cost = local.len().saturating_mul(2).saturating_add(5);
                    let mut out_attrs = Vec::with_capacity(attrs.len());
                    for a in attrs {
                        cost = cost
                            .saturating_add(a.local.len())
                            .saturating_add(a.value.len())
                            .saturating_add(4);
                        out_attrs.push((a.local.clone(), a.value.clone()));
                    }
                    self.charge_bytes(cost)?;
                    let mut children = Vec::new();
                    let mut dummy = Vec::new();
                    for &c in &doc.nodes[idx].children {
                        self.copy_xnode(
                            XNode::Owned {
                                doc: Arc::clone(&doc),
                                idx: c,
                            },
                            &mut children,
                            &mut dummy,
                            depth + 1,
                        )?;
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
                        self.copy_xnode(
                            XNode::Owned {
                                doc: Arc::clone(&doc),
                                idx: c,
                            },
                            out,
                            &mut dummy,
                            depth + 1,
                        )?;
                    }
                }
            },
        }
        Ok(())
    }
}

pub(super) fn cmp_case_order(a: &str, b: &str, upper_first: bool) -> Ordering {
    for (ca, cb) in a.chars().zip(b.chars()) {
        let base = ca.to_lowercase().cmp(cb.to_lowercase());
        if base != Ordering::Equal {
            return base;
        }
        if ca != cb {
            let a_upper = ca.is_uppercase();
            let b_upper = cb.is_uppercase();
            if a_upper != b_upper {
                return if upper_first {
                    if a_upper {
                        Ordering::Less
                    } else {
                        Ordering::Greater
                    }
                } else if a_upper {
                    Ordering::Greater
                } else {
                    Ordering::Less
                };
            }
            return ca.cmp(&cb);
        }
    }
    a.chars().count().cmp(&b.chars().count())
}

pub(super) fn cmp_sort_f64(a: f64, b: f64) -> Ordering {
    match (a.is_nan(), b.is_nan()) {
        (true, true) => Ordering::Equal,
        (true, false) => Ordering::Less,
        (false, true) => Ordering::Greater,
        (false, false) => {
            let norm_a = if a == 0.0 { 0.0 } else { a };
            let norm_b = if b == 0.0 { 0.0 } else { b };
            norm_a.total_cmp(&norm_b)
        }
    }
}
