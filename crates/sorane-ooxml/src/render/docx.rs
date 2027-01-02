// SPDX-License-Identifier: MIT OR Apache-2.0

use super::*;

// ---------------------------------------------------------------------------
// DOCX renderer
// ---------------------------------------------------------------------------

pub(super) struct DocxContext<'a> {
    pkg: &'a OpcPackage<'a>,
    options: &'a OoxmlRenderOptions,
    /// Style ID -> heading level (1..=6).
    heading_levels: BTreeMap<String, u8>,
    /// `numId` -> `(ordered: bool)` for list classification.
    list_ordered: BTreeMap<String, bool>,
    /// Relationship `rId` -> `(target, is_external, rel_type)`.
    rels: BTreeMap<String, (String, bool, String)>,
    /// Cumulative embedded image bytes written so far.
    embedded_image_bytes: usize,
    /// Remaining OPC decompression budget.
    remaining_budget: &'a mut usize,
    unrendered: &'a mut Vec<UnrenderedObjectNotice>,
    rendered_charts: &'a mut BTreeSet<String>,
    diagnostics: &'a mut Vec<String>,
}

#[allow(clippy::too_many_arguments)]
pub(super) fn render_docx_body(
    pkg: &OpcPackage<'_>,
    doc_path: &str,
    options: &OoxmlRenderOptions,
    remaining_budget: &mut usize,
    out: &mut String,
    unrendered: &mut Vec<UnrenderedObjectNotice>,
    diagnostics: &mut Vec<String>,
) -> Result<(), OoxmlError> {
    let doc_xml = read_safe_xml_text(pkg, doc_path, remaining_budget)?;
    let doc = parse_roxml_bounded(&doc_xml, options.limits.max_xml_nodes)?;

    let doc_rels = pkg
        .parse_rels(&rels_path_for_part(doc_path), remaining_budget)
        .unwrap_or_default();
    let mut rels_map = BTreeMap::new();
    let mut header_paths = Vec::new();
    let mut footer_paths = Vec::new();
    let mut footnote_path = None;
    let mut endnote_path = None;
    let mut comments_path = None;
    for r in doc_rels {
        let target = if r.target_mode_external {
            r.target.clone()
        } else {
            r.resolved_target
                .clone()
                .unwrap_or_else(|| r.target.clone())
        };
        if !r.target_mode_external {
            if r.rel_type.ends_with("/header") {
                header_paths.push(target.clone());
            } else if r.rel_type.ends_with("/footer") {
                footer_paths.push(target.clone());
            } else if r.rel_type.ends_with("/footnotes") {
                footnote_path = Some(target.clone());
            } else if r.rel_type.ends_with("/endnotes") {
                endnote_path = Some(target.clone());
            } else if r.rel_type.ends_with("/comments") {
                comments_path = Some(target.clone());
            }
        }
        rels_map.insert(r.id, (target, r.target_mode_external, r.rel_type));
    }
    header_paths.sort();
    header_paths.dedup();
    footer_paths.sort();
    footer_paths.dedup();

    let heading_levels = parse_docx_heading_styles(pkg, options, remaining_budget);
    let list_ordered = parse_docx_numbering(pkg, options, remaining_budget);
    let mut rendered_charts = BTreeSet::new();

    let mut ctx = DocxContext {
        pkg,
        options,
        heading_levels,
        list_ordered,
        rels: rels_map,
        embedded_image_bytes: 0,
        remaining_budget,
        unrendered,
        rendered_charts: &mut rendered_charts,
        diagnostics,
    };

    // Optional headers (text-only summary band at top).
    for hp in &header_paths {
        if let Ok(hxml) = read_safe_xml_text(ctx.pkg, hp, ctx.remaining_budget)
            && let Ok(hdoc) = parse_roxml_bounded(&hxml, ctx.options.limits.max_xml_nodes)
        {
            let mut hbuf = String::new();
            render_docx_block_children(hdoc.root_element(), &mut ctx, &mut hbuf, 64);
            if !hbuf.trim().is_empty() {
                out.push_str("<header class=\"ooxml-header\">\n");
                out.push_str(&hbuf);
                out.push_str("</header>\n");
            }
        }
    }

    if let Some(body) = doc
        .root_element()
        .children()
        .find(|n| n.is_element() && n.tag_name().name() == "body")
    {
        render_docx_body_sections(body, &mut ctx, out, options.max_blocks);
    }

    // Optional footnotes.
    if let Some(fp) = footnote_path
        && let Ok(fxml) = read_safe_xml_text(ctx.pkg, &fp, ctx.remaining_budget)
        && let Ok(fdoc) = parse_roxml_bounded(&fxml, ctx.options.limits.max_xml_nodes)
    {
        let mut notes = Vec::new();
        for fn_node in fdoc
            .descendants()
            .filter(|n| n.is_element() && n.tag_name().name() == "footnote")
        {
            let fn_type = fn_node
                .attributes()
                .find(|a| a.name() == "type")
                .map(|a| a.value())
                .unwrap_or("normal");
            if matches!(fn_type, "separator" | "continuationSeparator") {
                continue;
            }
            let id = fn_node
                .attributes()
                .find(|a| a.name() == "id")
                .map(|a| a.value())
                .unwrap_or("");
            let mut nbuf = String::new();
            render_docx_block_children(fn_node, &mut ctx, &mut nbuf, 64);
            if !nbuf.trim().is_empty() {
                notes.push((id.to_owned(), nbuf));
            }
        }
        if !notes.is_empty() {
            out.push_str("<aside class=\"ooxml-footnotes\">\n<h4>脚注</h4>\n<ol>\n");
            for (id, html) in notes {
                let _ = writeln!(
                    out,
                    "<li data-footnote-id=\"{}\">{html}</li>",
                    escape_html(&id)
                );
            }
            out.push_str("</ol>\n</aside>\n");
        }
    }

    // Optional endnotes.
    if let Some(ep) = endnote_path
        && let Ok(exml) = read_safe_xml_text(ctx.pkg, &ep, ctx.remaining_budget)
        && let Ok(edoc) = parse_roxml_bounded(&exml, ctx.options.limits.max_xml_nodes)
    {
        let mut notes = Vec::new();
        for en_node in edoc
            .descendants()
            .filter(|n| n.is_element() && n.tag_name().name() == "endnote")
        {
            let en_type = en_node
                .attributes()
                .find(|a| a.name() == "type")
                .map(|a| a.value())
                .unwrap_or("normal");
            if matches!(en_type, "separator" | "continuationSeparator") {
                continue;
            }
            let id = en_node
                .attributes()
                .find(|a| a.name() == "id")
                .map(|a| a.value())
                .unwrap_or("");
            let mut nbuf = String::new();
            render_docx_block_children(en_node, &mut ctx, &mut nbuf, 64);
            if !nbuf.trim().is_empty() {
                notes.push((id.to_owned(), nbuf));
            }
        }
        if !notes.is_empty() {
            out.push_str("<aside class=\"ooxml-endnotes\">\n<h4>文末脚注</h4>\n<ol>\n");
            for (id, html) in notes {
                let _ = writeln!(
                    out,
                    "<li data-endnote-id=\"{}\">{html}</li>",
                    escape_html(&id)
                );
            }
            out.push_str("</ol>\n</aside>\n");
        }
    }

    // Optional comments disclosure (reviewer visibility in electronic filing).
    if let Some(cp) = comments_path
        && let Ok(cxml) = read_safe_xml_text(ctx.pkg, &cp, ctx.remaining_budget)
        && let Ok(cdoc) = parse_roxml_bounded(&cxml, ctx.options.limits.max_xml_nodes)
    {
        let mut comments = Vec::new();
        for cnode in cdoc
            .descendants()
            .filter(|n| n.is_element() && n.tag_name().name() == "comment")
            .take(128)
        {
            let id = cnode
                .attributes()
                .find(|a| a.name() == "id")
                .map(|a| a.value())
                .unwrap_or("");
            let author = cnode
                .attributes()
                .find(|a| a.name() == "author")
                .map(|a| a.value())
                .unwrap_or("不明");
            let date = cnode
                .attributes()
                .find(|a| a.name() == "date")
                .map(|a| a.value())
                .unwrap_or("");
            let mut cbuf = String::new();
            render_docx_block_children(cnode, &mut ctx, &mut cbuf, 32);
            if !cbuf.trim().is_empty() {
                comments.push((id.to_owned(), author.to_owned(), date.to_owned(), cbuf));
            }
        }
        if !comments.is_empty() {
            out.push_str(
                "<aside class=\"ooxml-comments\">\n<h4>文書内コメント（審査確認用開示）</h4>\n<ul>\n",
            );
            for (id, author, date, html) in comments {
                let meta = if date.is_empty() {
                    format!("[#{} {}]", id, author)
                } else {
                    format!("[#{} {} / {}]", id, author, date)
                };
                let _ = writeln!(
                    out,
                    "<li><span class=\"ooxml-comment-meta\">{}</span>{html}</li>",
                    escape_html(&meta)
                );
            }
            out.push_str("</ul>\n</aside>\n");
        }
    }

    // Optional footers.
    for fp in &footer_paths {
        if let Ok(fxml) = read_safe_xml_text(ctx.pkg, fp, ctx.remaining_budget)
            && let Ok(fdoc) = parse_roxml_bounded(&fxml, ctx.options.limits.max_xml_nodes)
        {
            let mut fbuf = String::new();
            render_docx_block_children(fdoc.root_element(), &mut ctx, &mut fbuf, 64);
            if !fbuf.trim().is_empty() {
                out.push_str("<footer class=\"ooxml-footer\">\n");
                out.push_str(&fbuf);
                out.push_str("</footer>\n");
            }
        }
    }

    if !ctx.rendered_charts.is_empty() {
        let rendered = ctx.rendered_charts.clone();
        ctx.unrendered
            .retain(|item| !(item.kind == "chart" && rendered.contains(&item.part)));
    }

    Ok(())
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub(super) struct DocxSectionStyle {
    vertical_rl: bool,
    landscape: bool,
}

pub(super) fn parse_docx_sect_pr(sect_pr: roxmltree::Node<'_, '_>) -> DocxSectionStyle {
    let mut style = DocxSectionStyle::default();
    for child in sect_pr.children().filter(|n| n.is_element()) {
        match child.tag_name().name() {
            "textDirection" => {
                if let Some(val) = word_attr(child, "val")
                    && matches!(val, "tbRl" | "tbRlV")
                {
                    style.vertical_rl = true;
                }
            }
            "pgSz" => {
                if let Some(orient) = word_attr(child, "orient")
                    && orient.eq_ignore_ascii_case("landscape")
                {
                    style.landscape = true;
                }
            }
            _ => {}
        }
    }
    style
}

pub(super) fn paragraph_sect_pr<'a, 'input>(
    p: roxmltree::Node<'a, 'input>,
) -> Option<roxmltree::Node<'a, 'input>> {
    p.children()
        .find(|n| n.is_element() && n.tag_name().name() == "pPr")
        .and_then(|ppr| {
            ppr.children()
                .find(|n| n.is_element() && n.tag_name().name() == "sectPr")
        })
}

pub(super) fn render_docx_body_sections(
    body: roxmltree::Node<'_, '_>,
    ctx: &mut DocxContext<'_>,
    out: &mut String,
    max_blocks: usize,
) {
    let mut sections: Vec<(Vec<roxmltree::Node<'_, '_>>, DocxSectionStyle)> = Vec::new();
    let mut current: Vec<roxmltree::Node<'_, '_>> = Vec::new();
    let mut final_style = DocxSectionStyle::default();

    for child in body.children().filter(|n| n.is_element()) {
        if child.tag_name().name() == "sectPr" {
            final_style = parse_docx_sect_pr(child);
            continue;
        }
        let para_sect = if child.tag_name().name() == "p" {
            paragraph_sect_pr(child).map(parse_docx_sect_pr)
        } else {
            None
        };
        current.push(child);
        if let Some(st) = para_sect {
            sections.push((std::mem::take(&mut current), st));
        }
    }
    if !current.is_empty() || sections.is_empty() {
        sections.push((current, final_style));
    }

    let needs_wrapper = sections.len() > 1
        || sections
            .first()
            .is_some_and(|(_, st)| st.vertical_rl || st.landscape);
    let mut remaining_blocks = max_blocks;

    for (idx, (nodes, style)) in sections.into_iter().enumerate() {
        if remaining_blocks == 0 || out.len() >= ctx.options.max_output_bytes {
            break;
        }
        if needs_wrapper {
            let mut classes: Vec<&'static str> = vec!["ooxml-section"];
            if idx > 0 {
                classes.push("ooxml-sheet-break");
            }
            if style.vertical_rl {
                classes.push("ooxml-vertical-rl");
            }
            if style.landscape {
                classes.push("ooxml-section-landscape");
            }
            if style.vertical_rl {
                let _ = writeln!(
                    out,
                    "<section class=\"{}\" data-writing-mode=\"vertical-rl\">",
                    classes.join(" ")
                );
            } else {
                let _ = writeln!(out, "<section class=\"{}\">", classes.join(" "));
            }
            let rendered = render_docx_block_nodes(&nodes, ctx, out, remaining_blocks);
            remaining_blocks = remaining_blocks.saturating_sub(rendered);
            out.push_str("</section>\n");
        } else {
            let rendered = render_docx_block_nodes(&nodes, ctx, out, remaining_blocks);
            remaining_blocks = remaining_blocks.saturating_sub(rendered);
        }
    }
}

pub(super) fn render_docx_block_children(
    container: roxmltree::Node<'_, '_>,
    ctx: &mut DocxContext<'_>,
    out: &mut String,
    max_blocks: usize,
) -> usize {
    let nodes: Vec<roxmltree::Node<'_, '_>> =
        container.children().filter(|n| n.is_element()).collect();
    render_docx_block_nodes(&nodes, ctx, out, max_blocks)
}

pub(super) fn render_docx_block_nodes(
    nodes: &[roxmltree::Node<'_, '_>],
    ctx: &mut DocxContext<'_>,
    out: &mut String,
    max_blocks: usize,
) -> usize {
    let mut blocks_rendered = 0usize;
    let mut open_list: Option<(String, bool)> = None; // (numId, ordered)

    for &child in nodes {
        if blocks_rendered >= max_blocks {
            close_open_list(&mut open_list, out);
            ctx.diagnostics
                .push(format!("DOCX rendering truncated at {max_blocks} blocks"));
            out.push_str("<div class=\"ooxml-banner ooxml-banner-warn\">文書ブロック数上限に達したため残りを省略しました（原本確認要）。</div>\n");
            break;
        }
        if out.len() >= ctx.options.max_output_bytes {
            close_open_list(&mut open_list, out);
            break;
        }

        match child.tag_name().name() {
            "p" => {
                blocks_rendered += 1;
                let ppr = inspect_docx_ppr(child, ctx);
                if ppr.page_break_before {
                    close_open_list(&mut open_list, out);
                    out.push_str("<div class=\"ooxml-page-break\" role=\"separator\"></div>\n");
                }
                if let Some((num_id, ordered)) = ppr.list_info {
                    let same_list = open_list.as_ref().is_some_and(|(id, _)| id == &num_id);
                    if !same_list {
                        close_open_list(&mut open_list, out);
                        out.push_str(if ordered { "<ol>\n" } else { "<ul>\n" });
                        open_list = Some((num_id, ordered));
                    }
                    let mut inner = String::new();
                    render_docx_inline_children(child, ctx, &mut inner);
                    if !inner.is_empty() {
                        if !ppr.classes.is_empty() {
                            let _ = writeln!(
                                out,
                                "<li class=\"{}\">{inner}</li>",
                                ppr.classes.join(" ")
                            );
                        } else {
                            let _ = writeln!(out, "<li>{inner}</li>");
                        }
                    }
                } else {
                    close_open_list(&mut open_list, out);
                    let mut inner = String::new();
                    render_docx_inline_children(child, ctx, &mut inner);
                    if inner.is_empty() {
                        continue;
                    }
                    let heading = ppr
                        .style_id
                        .as_deref()
                        .and_then(|s| resolve_heading_level(s, &ctx.heading_levels));
                    let tag = match heading {
                        Some(1) => "h1",
                        Some(2) => "h2",
                        Some(3) => "h3",
                        Some(4) => "h4",
                        Some(5) => "h5",
                        Some(6) => "h6",
                        _ => "p",
                    };
                    if !ppr.classes.is_empty() {
                        let _ = writeln!(
                            out,
                            "<{tag} class=\"{}\">{inner}</{tag}>",
                            ppr.classes.join(" ")
                        );
                    } else {
                        let _ = writeln!(out, "<{tag}>{inner}</{tag}>");
                    }
                }
            }
            "tbl" => {
                close_open_list(&mut open_list, out);
                blocks_rendered += 1;
                render_docx_table(child, ctx, out);
            }
            "sdt" => {
                if let Some(content) = child
                    .children()
                    .find(|n| n.is_element() && n.tag_name().name() == "sdtContent")
                {
                    close_open_list(&mut open_list, out);
                    let rendered = render_docx_block_children(
                        content,
                        ctx,
                        out,
                        max_blocks.saturating_sub(blocks_rendered),
                    );
                    blocks_rendered = blocks_rendered.saturating_add(rendered);
                }
            }
            "oMathPara" | "oMath" => {
                close_open_list(&mut open_list, out);
                blocks_rendered += 1;
                let html = if ctx.options.prefer_mathml {
                    crate::omml::render_omml_mathml(child, true)
                } else {
                    crate::omml::render_omml_html(child, true)
                };
                if !html.is_empty() {
                    out.push_str(&html);
                    out.push('\n');
                }
            }
            _ => {}
        }
        if out.len() >= ctx.options.max_output_bytes {
            break;
        }
    }

    close_open_list(&mut open_list, out);
    blocks_rendered
}

pub(super) fn close_open_list(open_list: &mut Option<(String, bool)>, out: &mut String) {
    if let Some((_, ordered)) = open_list.take() {
        out.push_str(if ordered { "</ol>\n" } else { "</ul>\n" });
    }
}

pub(super) struct DocxPprInfo {
    style_id: Option<String>,
    classes: Vec<&'static str>,
    list_info: Option<(String, bool)>,
    page_break_before: bool,
}

pub(super) fn inspect_docx_ppr(p: roxmltree::Node<'_, '_>, ctx: &DocxContext<'_>) -> DocxPprInfo {
    let Some(ppr) = p
        .children()
        .find(|n| n.is_element() && n.tag_name().name() == "pPr")
    else {
        return DocxPprInfo {
            style_id: None,
            classes: Vec::new(),
            list_info: None,
            page_break_before: false,
        };
    };
    let style_id = ppr
        .children()
        .find(|n| n.is_element() && n.tag_name().name() == "pStyle")
        .and_then(|st| word_attr(st, "val"))
        .map(str::to_owned);

    let mut classes: Vec<&'static str> = Vec::new();
    if let Some(align) = ppr
        .children()
        .find(|n| n.is_element() && n.tag_name().name() == "jc")
        .and_then(|jc| word_attr(jc, "val"))
        .and_then(|v| match v {
            "center" => Some("ooxml-align-center"),
            "right" | "end" => Some("ooxml-align-right"),
            "both" => Some("ooxml-align-justify"),
            "distribute" | "thaiDistribute" => Some("ooxml-align-distribute"),
            "left" | "start" => Some("ooxml-align-left"),
            _ => None,
        })
    {
        classes.push(align);
    }

    if let Some(ind) = ppr
        .children()
        .find(|n| n.is_element() && n.tag_name().name() == "ind")
    {
        let first_chars = word_attr(ind, "firstLineChars")
            .and_then(|v| v.parse::<i32>().ok())
            .filter(|&v| v > 0);
        let first_twips = word_attr(ind, "firstLine")
            .and_then(|v| v.parse::<i32>().ok())
            .filter(|&v| v > 0);
        let hang_chars = word_attr(ind, "hangingChars")
            .and_then(|v| v.parse::<i32>().ok())
            .filter(|&v| v > 0);
        let hang_twips = word_attr(ind, "hanging")
            .and_then(|v| v.parse::<i32>().ok())
            .filter(|&v| v > 0);
        let left_chars = word_attr(ind, "leftChars")
            .or_else(|| word_attr(ind, "startChars"))
            .and_then(|v| v.parse::<i32>().ok())
            .filter(|&v| v > 0);
        let left_twips = word_attr(ind, "left")
            .or_else(|| word_attr(ind, "start"))
            .and_then(|v| v.parse::<i32>().ok())
            .filter(|&v| v > 0);

        if let Some(hc) = hang_chars {
            classes.push(if hc >= 150 {
                "ooxml-hanging-2"
            } else {
                "ooxml-hanging-1"
            });
        } else if let Some(ht) = hang_twips {
            classes.push(if ht >= 300 {
                "ooxml-hanging-2"
            } else {
                "ooxml-hanging-1"
            });
        } else if let Some(fc) = first_chars {
            classes.push(if fc >= 150 {
                "ooxml-indent-2"
            } else {
                "ooxml-indent-1"
            });
        } else if let Some(ft) = first_twips {
            classes.push(if ft >= 300 {
                "ooxml-indent-2"
            } else {
                "ooxml-indent-1"
            });
        }

        let pad_em = left_chars
            .map(|c| c.saturating_add(50) / 100)
            .or_else(|| left_twips.map(|t| t.saturating_add(100) / 200))
            .unwrap_or(0);
        if hang_chars.is_none() && hang_twips.is_none() {
            match pad_em {
                1 => classes.push("ooxml-pad-1"),
                2 => classes.push("ooxml-pad-2"),
                3 => classes.push("ooxml-pad-3"),
                n if n >= 4 => classes.push("ooxml-pad-4"),
                _ => {}
            }
        }
    }

    let page_break_before = ppr
        .children()
        .find(|n| n.is_element() && n.tag_name().name() == "pageBreakBefore")
        .is_some_and(|pb| !matches!(word_attr(pb, "val"), Some("0" | "false")));

    let list_info = ppr
        .children()
        .find(|n| n.is_element() && n.tag_name().name() == "numPr")
        .and_then(|num_pr| {
            num_pr
                .children()
                .find(|n| n.is_element() && n.tag_name().name() == "numId")
                .and_then(|nid| word_attr(nid, "val"))
        })
        .filter(|id| *id != "0")
        .map(|num_id| {
            let ordered = ctx.list_ordered.get(num_id).copied().unwrap_or(false);
            (num_id.to_owned(), ordered)
        });
    DocxPprInfo {
        style_id,
        classes,
        list_info,
        page_break_before,
    }
}

pub(super) enum ComplexFieldState {
    None,
    CollectingInstr(String),
    CollectingResult { instr: String, display_html: String },
}

pub(super) fn render_docx_inline_children(
    node: roxmltree::Node<'_, '_>,
    ctx: &mut DocxContext<'_>,
    out: &mut String,
) {
    let mut field_state = ComplexFieldState::None;

    for child in node.children().filter(|n| n.is_element()) {
        match child.tag_name().name() {
            "r" => {
                // Check for complex field boundaries (<w:fldChar>) or instruction text (<w:instrText>).
                let fld_char = child
                    .children()
                    .find(|n| n.is_element() && n.tag_name().name() == "fldChar")
                    .and_then(|fc| word_attr(fc, "fldCharType"));
                match fld_char {
                    Some("begin") => {
                        field_state = ComplexFieldState::CollectingInstr(String::new());
                        continue;
                    }
                    Some("separate") => {
                        if let ComplexFieldState::CollectingInstr(instr) =
                            std::mem::replace(&mut field_state, ComplexFieldState::None)
                        {
                            field_state = ComplexFieldState::CollectingResult {
                                instr,
                                display_html: String::new(),
                            };
                        }
                        continue;
                    }
                    Some("end") => {
                        match std::mem::replace(&mut field_state, ComplexFieldState::None) {
                            ComplexFieldState::CollectingInstr(instr) => {
                                emit_docx_field(&instr, "", ctx, out);
                            }
                            ComplexFieldState::CollectingResult {
                                instr,
                                display_html,
                            } => {
                                emit_docx_field(&instr, &display_html, ctx, out);
                            }
                            ComplexFieldState::None => {}
                        }
                        continue;
                    }
                    _ => {}
                }

                match &mut field_state {
                    ComplexFieldState::CollectingInstr(instr) => {
                        for it in child
                            .children()
                            .filter(|n| n.is_element() && n.tag_name().name() == "instrText")
                        {
                            if let Some(t) = it.text()
                                && instr.len() < 4096
                            {
                                instr.push_str(t);
                            }
                        }
                    }
                    ComplexFieldState::CollectingResult { display_html, .. } => {
                        render_docx_run(child, ctx, display_html);
                    }
                    ComplexFieldState::None => {
                        render_docx_run(child, ctx, out);
                    }
                }
            }
            "fldSimple" => {
                let instr = word_attr(child, "instr").unwrap_or("");
                let mut inner = String::new();
                render_docx_inline_children(child, ctx, &mut inner);
                emit_docx_field(instr, &inner, ctx, out);
            }
            "hyperlink" => {
                let mut inner = String::new();
                render_docx_inline_children(child, ctx, &mut inner);
                if inner.is_empty() {
                    continue;
                }
                let rid = child
                    .attributes()
                    .find(|a| a.name() == "id")
                    .map(|a| a.value());
                let href = rid
                    .and_then(|id| ctx.rels.get(id))
                    .filter(|(target, is_ext, _)| *is_ext && is_safe_href(target))
                    .map(|(target, _, _)| target.as_str());
                let target_buf = match &mut field_state {
                    ComplexFieldState::CollectingResult { display_html, .. } => display_html,
                    _ => out,
                };
                if let Some(url) = href {
                    let _ = write!(
                        target_buf,
                        "<a href=\"{}\" rel=\"noopener noreferrer\">{inner}</a>",
                        escape_html(url)
                    );
                } else {
                    target_buf.push_str(&inner);
                }
            }
            "ins" => {
                let mut inner = String::new();
                render_docx_inline_children(child, ctx, &mut inner);
                if !inner.is_empty() {
                    if ctx.options.show_track_changes {
                        let _ = write!(out, "<ins class=\"ooxml-ins\">{inner}</ins>");
                    } else {
                        out.push_str(&inner);
                    }
                }
            }
            "del" => {
                if ctx.options.show_track_changes {
                    let mut inner = String::new();
                    for desc in child.descendants().filter(|n| n.is_element()) {
                        if matches!(desc.tag_name().name(), "delText" | "t")
                            && let Some(t) = desc.text()
                        {
                            inner.push_str(&escape_html(t));
                        }
                    }
                    if !inner.is_empty() {
                        let _ = write!(out, "<del class=\"ooxml-del\">{inner}</del>");
                    }
                }
            }
            "sdt" => {
                if let Some(content) = child
                    .children()
                    .find(|n| n.is_element() && n.tag_name().name() == "sdtContent")
                {
                    render_docx_inline_children(content, ctx, out);
                }
            }
            "oMath" | "oMathPara" => {
                let is_display = child.tag_name().name() == "oMathPara";
                let html = if ctx.options.prefer_mathml {
                    crate::omml::render_omml_mathml(child, is_display)
                } else {
                    crate::omml::render_omml_html(child, is_display)
                };
                if !html.is_empty() {
                    out.push_str(&html);
                }
            }
            _ => {}
        }
    }

    // Flush any unclosed complex field safely without dropping text.
    if let ComplexFieldState::CollectingResult {
        instr,
        display_html,
    } = field_state
    {
        emit_docx_field(&instr, &display_html, ctx, out);
    }
}

pub(super) fn emit_docx_field(
    instr: &str,
    display_html: &str,
    ctx: &mut DocxContext<'_>,
    out: &mut String,
) {
    let trimmed = instr.trim();
    let mut tokens = trimmed.split_whitespace();
    let keyword = tokens.next().unwrap_or("FIELD").to_ascii_uppercase();

    if matches!(
        keyword.as_str(),
        "DDE" | "DDEAUTO" | "INCLUDETEXT" | "INCLUDEPICTURE" | "LINK" | "IMPORT"
    ) {
        let _ = write!(
            out,
            "<span class=\"ooxml-unrendered\">[遮断フィールド ({}): 原本確認要]</span>",
            escape_html(&keyword)
        );
        ctx.unrendered.push(UnrenderedObjectNotice {
            part: "word/document.xml".into(),
            kind: "blocked_field".into(),
            reason: format!(
                "active/external Word field '{keyword}' is never executed in Strict-CSP mode"
            ),
        });
        return;
    }

    let display_trimmed = display_html.trim();

    if keyword == "HYPERLINK" {
        let raw_url = tokens
            .next()
            .unwrap_or("")
            .trim_matches('"')
            .trim_matches('\'');
        if is_safe_href(raw_url) && !display_trimmed.is_empty() {
            let _ = write!(
                out,
                "<a href=\"{}\" rel=\"noopener noreferrer\">{display_trimmed}</a>",
                escape_html(raw_url)
            );
            return;
        }
        if !display_trimmed.is_empty() {
            out.push_str(display_trimmed);
            return;
        }
    }

    if keyword == "MERGEFIELD" {
        let field_name = tokens
            .next()
            .unwrap_or("項目")
            .trim_matches('"')
            .trim_matches('\'');
        let looks_placeholder = display_trimmed.is_empty()
            || (display_trimmed.starts_with('«') && display_trimmed.ends_with('»'));
        if !looks_placeholder {
            let _ = write!(
                out,
                "<span class=\"ooxml-field\" data-field-type=\"MERGEFIELD\">{display_trimmed}</span>"
            );
        } else {
            let _ = write!(
                out,
                "<span class=\"ooxml-field ooxml-field-unresolved\" data-field-type=\"MERGEFIELD\">[差込項目: {}]</span>",
                escape_html(field_name)
            );
            ctx.unrendered.push(UnrenderedObjectNotice {
                part: "word/document.xml".into(),
                kind: "merge_field".into(),
                reason: format!(
                    "unresolved Word MERGEFIELD '{field_name}' has no cached value; inspect original"
                ),
            });
        }
        return;
    }

    if !display_trimmed.is_empty() {
        let _ = write!(
            out,
            "<span class=\"ooxml-field\" data-field-type=\"{}\">{display_trimmed}</span>",
            escape_html(&keyword)
        );
    } else if !trimmed.is_empty() {
        let _ = write!(
            out,
            "<span class=\"ooxml-field ooxml-field-unresolved\" data-field-type=\"{}\">[未評価フィールド: {}]</span>",
            escape_html(&keyword),
            escape_html(&keyword)
        );
        ctx.unrendered.push(UnrenderedObjectNotice {
            part: "word/document.xml".into(),
            kind: "uncached_field".into(),
            reason: format!(
                "Word field '{keyword}' has no cached display value and is not dynamically evaluated"
            ),
        });
    }
}

pub(super) fn render_docx_ruby(
    ruby: roxmltree::Node<'_, '_>,
    ctx: &mut DocxContext<'_>,
    out: &mut String,
) {
    let mut base_html = String::new();
    let mut rt_html = String::new();
    for child in ruby.children().filter(|n| n.is_element()) {
        match child.tag_name().name() {
            "rubyBase" => render_docx_inline_children(child, ctx, &mut base_html),
            "rt" => render_docx_inline_children(child, ctx, &mut rt_html),
            _ => {}
        }
    }
    if base_html.is_empty() && rt_html.is_empty() {
        return;
    }
    if rt_html.is_empty() {
        out.push_str(&base_html);
    } else {
        let _ = write!(
            out,
            "<ruby class=\"ooxml-ruby\"><rb>{base_html}</rb><rp>(</rp><rt>{rt_html}</rt><rp>)</rp></ruby>"
        );
    }
}

pub(super) fn render_docx_run(
    run: roxmltree::Node<'_, '_>,
    ctx: &mut DocxContext<'_>,
    out: &mut String,
) {
    let mut bold = false;
    let mut italic = false;
    let mut underline = false;
    let mut strike = false;
    let mut tcy = false;
    let mut vert_align: Option<&str> = None;

    if let Some(rpr) = run
        .children()
        .find(|n| n.is_element() && n.tag_name().name() == "rPr")
    {
        for prop in rpr.children().filter(|n| n.is_element()) {
            let disabled = matches!(word_attr(prop, "val"), Some("0" | "false" | "none"));
            match prop.tag_name().name() {
                "b" | "bCs" if !disabled => bold = true,
                "i" | "iCs" if !disabled => italic = true,
                "u" if !disabled => underline = true,
                "strike" | "dstrike" if !disabled => strike = true,
                "vertAlign" => vert_align = word_attr(prop, "val"),
                "eastAsianLayout" => {
                    let combine = matches!(word_attr(prop, "combine"), Some("1" | "true"));
                    let vert = matches!(word_attr(prop, "vert"), Some("1" | "true"));
                    if combine || vert {
                        tcy = true;
                    }
                }
                _ => {}
            }
        }
    }

    let mut content = String::new();
    for child in run.children().filter(|n| n.is_element()) {
        match child.tag_name().name() {
            "t" => {
                if let Some(t) = child.text() {
                    content.push_str(&escape_html(t));
                }
            }
            "tab" => content.push_str("&#9;"),
            "br" => {
                if word_attr(child, "type") == Some("page") {
                    content.push_str("<span class=\"ooxml-page-break\" role=\"separator\"></span>");
                } else {
                    content.push_str("<br>");
                }
            }
            "cr" => content.push_str("<br>"),
            "ruby" => render_docx_ruby(child, ctx, &mut content),
            "footnoteReference" => {
                if let Some(id) = word_attr(child, "id") {
                    let _ = write!(content, "<sup>[{}]</sup>", escape_html(id));
                }
            }
            "endnoteReference" => {
                if let Some(id) = word_attr(child, "id") {
                    let _ = write!(content, "<sup>[E{}]</sup>", escape_html(id));
                }
            }
            "drawing" => render_docx_drawing(child, ctx, &mut content),
            "pict" | "object" => {
                content.push_str(
                    "<span class=\"ooxml-unrendered\">[未描画レガシー図形/OLEオブジェクト: 原本確認要]</span>",
                );
                ctx.unrendered.push(UnrenderedObjectNotice {
                    part: "word/document.xml".into(),
                    kind: "vml_or_ole".into(),
                    reason: "legacy VML picture or embedded OLE object omitted in Strict-CSP HTML"
                        .into(),
                });
            }
            _ => {}
        }
    }

    if content.is_empty() {
        return;
    }

    match vert_align {
        Some("superscript") => out.push_str("<sup>"),
        Some("subscript") => out.push_str("<sub>"),
        _ => {}
    }
    if bold {
        out.push_str("<strong>");
    }
    if italic {
        out.push_str("<em>");
    }
    if underline {
        out.push_str("<u>");
    }
    if strike {
        out.push_str("<s>");
    }
    if tcy {
        out.push_str("<span class=\"ooxml-tcy\">");
    }
    out.push_str(&content);
    if tcy {
        out.push_str("</span>");
    }
    if strike {
        out.push_str("</s>");
    }
    if underline {
        out.push_str("</u>");
    }
    if italic {
        out.push_str("</em>");
    }
    if bold {
        out.push_str("</strong>");
    }
    match vert_align {
        Some("superscript") => out.push_str("</sup>"),
        Some("subscript") => out.push_str("</sub>"),
        _ => {}
    }
}

pub(super) fn render_docx_drawing(
    drawing: roxmltree::Node<'_, '_>,
    ctx: &mut DocxContext<'_>,
    out: &mut String,
) {
    let alt = drawing
        .descendants()
        .find(|n| n.is_element() && n.tag_name().name() == "docPr")
        .and_then(|n| n.attribute("descr").or_else(|| n.attribute("name")))
        .unwrap_or("埋込画像");

    let mut found_blip = false;
    for blip in drawing
        .descendants()
        .filter(|n| n.is_element() && n.tag_name().name() == "blip")
    {
        if let Some(rid) = blip
            .attributes()
            .find(|a| a.name() == "embed")
            .map(|a| a.value())
            && let Some((target, is_ext, _)) = ctx.rels.get(rid).cloned()
        {
            found_blip = true;
            if is_ext {
                out.push_str(
                    "<span class=\"ooxml-unrendered\">[外部参照画像を遮断しました]</span>",
                );
                continue;
            }
            if !ctx.options.embed_safe_images {
                let _ = write!(
                    out,
                    "<span class=\"ooxml-unrendered\">[画像: {}]</span>",
                    escape_html(&target)
                );
                continue;
            }
            match ctx.pkg.read_part_with_budget(&target, ctx.remaining_budget) {
                Ok(img_bytes) => {
                    let (mime, is_safe) = sniff_media_mime(&img_bytes);
                    let within_limits = img_bytes.len() <= ctx.options.max_embedded_image_bytes
                        && ctx.embedded_image_bytes.saturating_add(img_bytes.len())
                            <= ctx.options.max_total_embedded_image_bytes;
                    if is_safe && within_limits {
                        ctx.embedded_image_bytes += img_bytes.len();
                        let b64 = encode_base64(&img_bytes);
                        let _ = write!(
                            out,
                            "<img class=\"ooxml-img\" src=\"data:{mime};base64,{b64}\" alt=\"{}\">",
                            escape_html(alt)
                        );
                    } else {
                        let reason = if !is_safe {
                            format!(
                                "non-web media asset ({mime}) omitted in Strict-CSP HTML; inspect original"
                            )
                        } else {
                            "embedded image exceeded configured byte budget".into()
                        };
                        let _ = write!(
                            out,
                            "<span class=\"ooxml-unrendered\">[未描画画像 ({mime}): {}]</span>",
                            escape_html(&target)
                        );
                        ctx.unrendered.push(UnrenderedObjectNotice {
                            part: target,
                            kind: mime.to_owned(),
                            reason,
                        });
                    }
                }
                Err(err) => {
                    ctx.diagnostics
                        .push(format!("failed to read embedded image '{target}': {err}"));
                }
            }
        }
    }

    if !found_blip {
        if let Some(chart_ref) = drawing
            .descendants()
            .find(|n| n.is_element() && n.tag_name().name() == "chart")
            && let Some(rid) = chart_ref
                .attributes()
                .find(|a| a.name() == "id")
                .map(|a| a.value())
            && let Some((target, is_ext, _)) = ctx.rels.get(rid).cloned()
            && !is_ext
            && ctx.pkg.has_part(&target)
        {
            match ctx.pkg.read_part_with_budget(&target, ctx.remaining_budget) {
                Ok(chart_bytes) => {
                    match crate::chart_svg::parse_drawingml_chart(&chart_bytes, &ctx.options.limits)
                    {
                        Ok(Some(chart_data)) => {
                            out.push_str(&crate::chart_svg::render_chart_html_figure(&chart_data));
                            ctx.rendered_charts.insert(target);
                            return;
                        }
                        Ok(None) => {}
                        Err(err) => {
                            ctx.diagnostics
                                .push(format!("failed to parse DOCX chart '{target}': {err}"));
                        }
                    }
                }
                Err(err) => {
                    ctx.diagnostics
                        .push(format!("failed to read DOCX chart '{target}': {err}"));
                }
            }
        }
        // DrawingML chart, SmartArt, or vector shape without raster blip.
        let mut shape_text = String::new();
        for t in drawing
            .descendants()
            .filter(|n| n.is_element() && n.tag_name().name() == "t")
        {
            if let Some(txt) = t.text() {
                shape_text.push_str(txt);
            }
        }
        let cleaned = shape_text.trim();
        if !cleaned.is_empty() {
            let _ = write!(
                out,
                "<span class=\"ooxml-unrendered\">[図形テキスト: {}]</span>",
                escape_html(cleaned)
            );
        } else {
            out.push_str(
                "<span class=\"ooxml-unrendered\">[未描画図形/グラフ/SmartArt: 原本確認要]</span>",
            );
        }
    }
}

pub(super) struct DocxCellData {
    html: String,
    colspan: usize,
    rowspan: usize,
    is_header: bool,
    covered: bool,
    classes: Vec<&'static str>,
}

pub(super) fn inspect_docx_tc_pr_classes(tc_pr: roxmltree::Node<'_, '_>) -> Vec<&'static str> {
    let mut classes: Vec<&'static str> = Vec::new();
    for child in tc_pr.children().filter(|n| n.is_element()) {
        match child.tag_name().name() {
            "textDirection" => match word_attr(child, "val") {
                Some("tbRl" | "tbRlV") => classes.push("ooxml-cell-vertical-rl"),
                Some("btLr") => classes.push("ooxml-cell-vertical-lr"),
                _ => {}
            },
            "shd" => {
                if let Some(fill) = word_attr(child, "fill") {
                    let norm = fill.trim();
                    if !norm.is_empty()
                        && !norm.eq_ignore_ascii_case("auto")
                        && !norm.eq_ignore_ascii_case("ffffff")
                    {
                        classes.push("ooxml-cell-shaded");
                    }
                }
            }
            "vAlign" => match word_attr(child, "val") {
                Some("center") => classes.push("ooxml-valign-middle"),
                Some("bottom") => classes.push("ooxml-valign-bottom"),
                _ => {}
            },
            "tcBorders" => {
                let mut sides_checked = 0u8;
                let mut all_none = true;
                for side in child.children().filter(|n| n.is_element()) {
                    if matches!(
                        side.tag_name().name(),
                        "top" | "bottom" | "left" | "right" | "start" | "end"
                    ) {
                        sides_checked = sides_checked.saturating_add(1);
                        if !matches!(word_attr(side, "val"), Some("none" | "nil")) {
                            all_none = false;
                        }
                    }
                }
                if sides_checked >= 4 && all_none {
                    classes.push("ooxml-cell-noborder");
                }
            }
            _ => {}
        }
    }
    classes
}

pub(super) fn render_docx_table(
    tbl: roxmltree::Node<'_, '_>,
    ctx: &mut DocxContext<'_>,
    out: &mut String,
) {
    let mut grid: Vec<Vec<DocxCellData>> = Vec::new();
    let mut vmerge_anchors: BTreeMap<usize, (usize, usize)> = BTreeMap::new(); // logical_col -> (row_idx, cell_idx)

    for tr in tbl
        .children()
        .filter(|n| n.is_element() && n.tag_name().name() == "tr")
        .take(ctx.options.max_rows_per_sheet)
    {
        if out.len() >= ctx.options.max_output_bytes {
            break;
        }
        let is_header_row = tr
            .children()
            .find(|n| n.is_element() && n.tag_name().name() == "trPr")
            .is_some_and(|pr| {
                pr.children()
                    .any(|n| n.is_element() && n.tag_name().name() == "tblHeader")
            });

        let row_idx = grid.len();
        let mut row_cells = Vec::new();
        let mut logical_col = 0usize;

        for tc in tr
            .children()
            .filter(|n| n.is_element() && n.tag_name().name() == "tc")
            .take(ctx.options.max_cols_per_sheet)
        {
            let tc_pr = tc
                .children()
                .find(|n| n.is_element() && n.tag_name().name() == "tcPr");
            let colspan = tc_pr
                .and_then(|pr| {
                    pr.children()
                        .find(|n| n.is_element() && n.tag_name().name() == "gridSpan")
                })
                .and_then(|gs| word_attr(gs, "val"))
                .and_then(|v| v.parse::<usize>().ok())
                .filter(|n| (1..=64).contains(n))
                .unwrap_or(1);
            let vmerge = tc_pr
                .and_then(|pr| {
                    pr.children()
                        .find(|n| n.is_element() && n.tag_name().name() == "vMerge")
                })
                .map(|vm| word_attr(vm, "val").unwrap_or("continue"));
            let cell_classes = tc_pr.map(inspect_docx_tc_pr_classes).unwrap_or_default();

            let mut cell_html = String::new();
            render_docx_block_children(tc, ctx, &mut cell_html, 128);

            let mut covered = false;
            match vmerge {
                Some("restart") => {
                    let cell_idx = row_cells.len();
                    for c in logical_col..logical_col.saturating_add(colspan) {
                        vmerge_anchors.insert(c, (row_idx, cell_idx));
                    }
                }
                Some(_) => {
                    if let Some(&(anchor_row, anchor_cell)) = vmerge_anchors.get(&logical_col)
                        && let Some(r) = grid.get_mut(anchor_row)
                        && let Some(c) = r.get_mut(anchor_cell)
                    {
                        c.rowspan = c.rowspan.saturating_add(1);
                        covered = true;
                    }
                }
                None => {
                    for c in logical_col..logical_col.saturating_add(colspan) {
                        vmerge_anchors.remove(&c);
                    }
                }
            }

            row_cells.push(DocxCellData {
                html: cell_html,
                colspan,
                rowspan: 1,
                is_header: is_header_row,
                covered,
                classes: cell_classes,
            });
            logical_col = logical_col.saturating_add(colspan);
        }
        grid.push(row_cells);
    }

    if grid.is_empty() {
        return;
    }

    out.push_str("<table>\n<tbody>\n");
    for row in grid {
        if out.len() >= ctx.options.max_output_bytes {
            break;
        }
        out.push_str("<tr>");
        for cell in row {
            if cell.covered {
                continue;
            }
            let tag = if cell.is_header { "th" } else { "td" };
            let _ = write!(out, "<{tag}");
            if !cell.classes.is_empty() {
                let _ = write!(out, " class=\"{}\"", cell.classes.join(" "));
            }
            if cell.colspan > 1 {
                let _ = write!(out, " colspan=\"{}\"", cell.colspan);
            }
            if cell.rowspan > 1 {
                let _ = write!(out, " rowspan=\"{}\"", cell.rowspan);
            }
            let _ = write!(out, ">{}</{tag}>", cell.html.trim());
        }
        out.push_str("</tr>\n");
    }
    out.push_str("</tbody>\n</table>\n");
}

pub(super) fn parse_docx_heading_styles(
    pkg: &OpcPackage<'_>,
    options: &OoxmlRenderOptions,
    remaining_budget: &mut usize,
) -> BTreeMap<String, u8> {
    let mut map = BTreeMap::new();
    if !pkg.has_part("word/styles.xml") {
        return map;
    }
    let Ok(xml) = read_safe_xml_text(pkg, "word/styles.xml", remaining_budget) else {
        return map;
    };
    let Ok(doc) = parse_roxml_bounded(&xml, options.limits.max_xml_nodes) else {
        return map;
    };
    for style in doc
        .descendants()
        .filter(|n| n.is_element() && n.tag_name().name() == "style")
    {
        let Some(style_id) = word_attr(style, "styleId") else {
            continue;
        };
        let outline = style
            .descendants()
            .find(|n| n.is_element() && n.tag_name().name() == "outlineLvl")
            .and_then(|n| word_attr(n, "val"))
            .and_then(|v| v.parse::<u8>().ok())
            .map(|lvl| lvl.saturating_add(1).min(6));
        if let Some(level) = outline {
            map.insert(style_id.to_owned(), level);
            continue;
        }
        let style_name = style
            .children()
            .find(|n| n.is_element() && n.tag_name().name() == "name")
            .and_then(|n| word_attr(n, "val"))
            .unwrap_or("");
        if let Some(level) = heading_level_from_name(style_name) {
            map.insert(style_id.to_owned(), level);
        }
    }
    map
}

pub(super) fn resolve_heading_level(
    style_id: &str,
    styles_map: &BTreeMap<String, u8>,
) -> Option<u8> {
    if let Some(&lvl) = styles_map.get(style_id) {
        return Some(lvl);
    }
    heading_level_from_name(style_id)
}

pub(super) fn heading_level_from_name(name: &str) -> Option<u8> {
    let low = name.trim().to_ascii_lowercase();
    if low == "title" || low == "表題" {
        return Some(1);
    }
    if low == "subtitle" || low == "副題" {
        return Some(2);
    }
    for prefix in ["heading ", "heading", "見出し ", "見出し"] {
        if let Some(rest) = low.strip_prefix(prefix)
            && let Ok(n) = rest.trim().parse::<u8>()
            && (1..=6).contains(&n)
        {
            return Some(n);
        }
    }
    None
}

pub(super) fn parse_docx_numbering(
    pkg: &OpcPackage<'_>,
    options: &OoxmlRenderOptions,
    remaining_budget: &mut usize,
) -> BTreeMap<String, bool> {
    let mut result = BTreeMap::new();
    if !pkg.has_part("word/numbering.xml") {
        return result;
    }
    let Ok(xml) = read_safe_xml_text(pkg, "word/numbering.xml", remaining_budget) else {
        return result;
    };
    let Ok(doc) = parse_roxml_bounded(&xml, options.limits.max_xml_nodes) else {
        return result;
    };

    let mut abstract_ordered: BTreeMap<String, bool> = BTreeMap::new();
    for abs in doc
        .descendants()
        .filter(|n| n.is_element() && n.tag_name().name() == "abstractNum")
    {
        let Some(abs_id) = word_attr(abs, "abstractNumId") else {
            continue;
        };
        let ordered = abs
            .descendants()
            .find(|n| n.is_element() && n.tag_name().name() == "numFmt")
            .and_then(|n| word_attr(n, "val"))
            .is_some_and(|fmt| fmt != "bullet" && fmt != "none");
        abstract_ordered.insert(abs_id.to_owned(), ordered);
    }

    for num in doc
        .descendants()
        .filter(|n| n.is_element() && n.tag_name().name() == "num")
    {
        let Some(num_id) = word_attr(num, "numId") else {
            continue;
        };
        let abs_id = num
            .children()
            .find(|n| n.is_element() && n.tag_name().name() == "abstractNumId")
            .and_then(|n| word_attr(n, "val"));
        if let Some(aid) = abs_id
            && let Some(&ordered) = abstract_ordered.get(aid)
        {
            result.insert(num_id.to_owned(), ordered);
        }
    }
    result
}
