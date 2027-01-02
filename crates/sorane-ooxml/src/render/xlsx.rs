// SPDX-License-Identifier: MIT OR Apache-2.0

use super::*;

// ---------------------------------------------------------------------------
// XLSX renderer
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(super) enum XlsxNumKind {
    #[default]
    General,
    GroupedInt,
    GroupedDecimal,
    CurrencyJpy,
    CurrencyYenSuffix,
    CurrencyUsd,
    Date,
    DateTime,
    WarekiDate,
    Percent,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(super) struct XlsxCellStyle {
    num_kind: XlsxNumKind,
    bold: bool,
    italic: bool,
    shaded: bool,
    align: Option<&'static str>,
}

pub(super) struct XlsxCellEntry {
    text: String,
    is_num: bool,
    uncached: bool,
    style: XlsxCellStyle,
}

pub(super) struct XlsxCommentItem {
    cell_ref: String,
    author: String,
    text: String,
}

#[allow(clippy::too_many_arguments)]
pub(super) fn render_xlsx_body(
    pkg: &OpcPackage<'_>,
    wb_path: &str,
    options: &OoxmlRenderOptions,
    remaining_budget: &mut usize,
    out: &mut String,
    unrendered: &mut Vec<UnrenderedObjectNotice>,
    diagnostics: &mut Vec<String>,
) -> Result<(), OoxmlError> {
    let wb_xml = read_safe_xml_text(pkg, wb_path, remaining_budget)?;
    let wb_doc = parse_roxml_bounded(&wb_xml, options.limits.max_xml_nodes)?;
    let wb_rels = pkg
        .parse_rels(&rels_path_for_part(wb_path), remaining_budget)
        .unwrap_or_default();
    let rel_map: BTreeMap<String, String> = wb_rels
        .into_iter()
        .filter_map(|r| {
            if r.target_mode_external {
                None
            } else {
                r.resolved_target.map(|t| (r.id, t))
            }
        })
        .collect();

    let date_1904 = wb_doc
        .descendants()
        .find(|n| n.is_element() && n.tag_name().name() == "workbookPr")
        .is_some_and(|n| matches!(n.attribute("date1904"), Some("1" | "true")));

    let shared_strings = load_xlsx_shared_strings(pkg, options, remaining_budget, diagnostics);
    let cell_styles = load_xlsx_cell_styles(pkg, options, remaining_budget);

    let mut hidden_sheet_names = Vec::new();
    let mut rendered_sheet_count = 0usize;
    let mut total_cells_rendered = 0usize;
    let mut embedded_image_bytes = 0usize;
    let mut rendered_charts: BTreeSet<String> = BTreeSet::new();

    let sheets: Vec<(String, String, Option<String>)> = wb_doc
        .descendants()
        .filter(|n| n.is_element() && n.tag_name().name() == "sheet")
        .map(|s| {
            let name = s.attribute("name").unwrap_or("(unnamed)").to_owned();
            let state = s.attribute("state").unwrap_or("visible").to_owned();
            let path = s
                .attributes()
                .find(|a| a.name() == "id")
                .and_then(|a| rel_map.get(a.value()))
                .cloned();
            (name, state, path)
        })
        .collect();

    for (name, state, _) in &sheets {
        if state != "visible" {
            hidden_sheet_names.push(format!("{name} ({state})"));
        }
    }

    if !hidden_sheet_names.is_empty() && !options.include_hidden_sheets {
        let _ = writeln!(
            out,
            "<div class=\"ooxml-banner ooxml-banner-warn\">非表示シートが {} 件含まれています（既定では非表示）: {}</div>",
            hidden_sheet_names.len(),
            escape_html(&hidden_sheet_names.join(", "))
        );
    }

    for (name, state, path_opt) in sheets {
        let is_hidden = state != "visible";
        if is_hidden && !options.include_hidden_sheets {
            continue;
        }
        let Some(spath) = path_opt else {
            continue;
        };
        if !pkg.has_part(&spath) {
            diagnostics.push(format!("missing worksheet part '{spath}'"));
            continue;
        }
        let sheet_xml = read_safe_xml_text(pkg, &spath, remaining_budget)?;
        let sheet_doc = parse_roxml_bounded(&sheet_xml, options.limits.max_xml_nodes)?;

        let is_landscape = sheet_doc
            .descendants()
            .find(|n| n.is_element() && n.tag_name().name() == "pageSetup")
            .is_some_and(|n| n.attribute("orientation") == Some("landscape"));

        let sheet_rels = pkg
            .parse_rels(&rels_path_for_part(&spath), remaining_budget)
            .unwrap_or_default();
        let mut drawing_paths: Vec<String> = Vec::new();
        let mut comment_paths: Vec<String> = Vec::new();
        for r in sheet_rels {
            if r.target_mode_external {
                continue;
            }
            let target = r.resolved_target.unwrap_or(r.target);
            if r.rel_type.ends_with("/drawing") {
                drawing_paths.push(target);
            } else if r.rel_type.ends_with("/comments") {
                comment_paths.push(target);
            }
        }
        drawing_paths.sort();
        drawing_paths.dedup();
        comment_paths.sort();
        comment_paths.dedup();

        let mut comments: Vec<XlsxCommentItem> = Vec::new();
        let mut commented_cells: BTreeSet<(usize, usize)> = BTreeSet::new();
        for cpath in &comment_paths {
            let loaded = load_xlsx_comments(pkg, cpath, options, remaining_budget);
            for item in loaded {
                if let Some(rc) = parse_a1_ref(&item.cell_ref) {
                    commented_cells.insert(rc);
                }
                comments.push(item);
            }
        }

        let mut section_cls = String::from("ooxml-sheet");
        if rendered_sheet_count > 0 {
            section_cls.push_str(" ooxml-sheet-break");
        }
        if is_landscape {
            section_cls.push_str(" ooxml-sheet-landscape");
        }
        rendered_sheet_count += 1;

        let _ = writeln!(out, "<section class=\"{section_cls}\">");
        out.push_str("<h2 class=\"ooxml-sheet-title\">");
        out.push_str(&escape_html(&name));
        if is_hidden {
            let _ = write!(
                out,
                "<span class=\"ooxml-badge-hidden\">非表示シート ({})</span>",
                escape_html(&state)
            );
        }
        if is_landscape {
            out.push_str("<span class=\"ooxml-badge-landscape\">横向き印刷</span>");
        }
        out.push_str("</h2>\n");

        render_xlsx_sheet_table(
            &sheet_doc,
            &name,
            &spath,
            &shared_strings,
            &cell_styles,
            &commented_cells,
            date_1904,
            options,
            &mut total_cells_rendered,
            out,
            unrendered,
            diagnostics,
        );

        for dpath in &drawing_paths {
            render_xlsx_drawing(
                pkg,
                dpath,
                options,
                &mut embedded_image_bytes,
                remaining_budget,
                out,
                unrendered,
                &mut rendered_charts,
                diagnostics,
            );
        }

        if !comments.is_empty() {
            out.push_str(
                "<aside class=\"ooxml-comments\">\n<h4>セルコメント（審査確認用開示）</h4>\n<ul>\n",
            );
            for item in comments {
                let meta = if item.author.is_empty() {
                    format!("[{}]", item.cell_ref)
                } else {
                    format!("[{} / {}]", item.cell_ref, item.author)
                };
                let _ = writeln!(
                    out,
                    "<li><span class=\"ooxml-comment-meta\">{}</span>{}</li>",
                    escape_html(&meta),
                    escape_html(&item.text)
                );
            }
            out.push_str("</ul>\n</aside>\n");
        }

        out.push_str("</section>\n");
        if out.len() >= options.max_output_bytes {
            break;
        }
    }

    if !rendered_charts.is_empty() {
        unrendered.retain(|item| !(item.kind == "chart" && rendered_charts.contains(&item.part)));
    }

    Ok(())
}

#[allow(clippy::too_many_arguments)]
pub(super) fn render_xlsx_drawing(
    pkg: &OpcPackage<'_>,
    drawing_path: &str,
    options: &OoxmlRenderOptions,
    embedded_image_bytes: &mut usize,
    remaining_budget: &mut usize,
    out: &mut String,
    unrendered: &mut Vec<UnrenderedObjectNotice>,
    rendered_charts: &mut BTreeSet<String>,
    diagnostics: &mut Vec<String>,
) {
    if !pkg.has_part(drawing_path) {
        return;
    }
    let Ok(dxml) = read_safe_xml_text(pkg, drawing_path, remaining_budget) else {
        diagnostics.push(format!("failed to read XLSX drawing '{drawing_path}'"));
        return;
    };
    let Ok(ddoc) = parse_roxml_bounded(&dxml, options.limits.max_xml_nodes) else {
        diagnostics.push(format!("failed to read XLSX drawing '{drawing_path}'"));
        return;
    };
    let drels = pkg
        .parse_rels(&rels_path_for_part(drawing_path), remaining_budget)
        .unwrap_or_default();
    let mut rel_map: BTreeMap<String, (String, bool)> = BTreeMap::new();
    for r in drels {
        let target = if r.target_mode_external {
            r.target
        } else {
            r.resolved_target.unwrap_or(r.target)
        };
        rel_map.insert(r.id, (target, r.target_mode_external));
    }

    // 1. Render embedded DrawingML charts.
    for chart_ref in ddoc
        .descendants()
        .filter(|n| n.is_element() && n.tag_name().name() == "chart")
        .take(32)
    {
        if let Some(rid) = chart_ref
            .attributes()
            .find(|a| a.name() == "id")
            .map(|a| a.value())
            && let Some((target, is_ext)) = rel_map.get(rid)
        {
            if *is_ext {
                out.push_str(
                    "<div class=\"ooxml-unrendered\">[外部参照グラフを遮断しました]</div>\n",
                );
                continue;
            }
            if pkg.has_part(target) {
                match pkg.read_part_with_budget(target, remaining_budget) {
                    Ok(chart_bytes) => {
                        match crate::chart_svg::parse_drawingml_chart(&chart_bytes, &options.limits)
                        {
                            Ok(Some(chart_data)) => {
                                out.push_str(&crate::chart_svg::render_chart_html_figure(
                                    &chart_data,
                                ));
                                out.push('\n');
                                rendered_charts.insert(target.clone());
                            }
                            Ok(None) => {
                                out.push_str("<div class=\"ooxml-unrendered\">[未対応形式のグラフ: 原本確認要]</div>\n");
                            }
                            Err(err) => {
                                diagnostics
                                    .push(format!("failed to parse XLSX chart '{target}': {err}"));
                            }
                        }
                    }
                    Err(err) => {
                        diagnostics.push(format!("failed to read XLSX chart '{target}': {err}"));
                    }
                }
            }
        }
    }

    // 2. Render embedded safe web images.
    for pic in ddoc
        .descendants()
        .filter(|n| n.is_element() && n.tag_name().name() == "pic")
        .take(64)
    {
        let alt = pic
            .descendants()
            .find(|n| n.is_element() && n.tag_name().name() == "cNvPr")
            .and_then(|n| n.attribute("descr").or_else(|| n.attribute("name")))
            .unwrap_or("シート埋込画像");
        for blip in pic
            .descendants()
            .filter(|n| n.is_element() && n.tag_name().name() == "blip")
        {
            if let Some(rid) = blip
                .attributes()
                .find(|a| a.name() == "embed")
                .map(|a| a.value())
                && let Some((target, is_ext)) = rel_map.get(rid)
            {
                if *is_ext {
                    out.push_str(
                        "<div class=\"ooxml-unrendered\">[外部参照画像を遮断しました]</div>\n",
                    );
                    continue;
                }
                if !options.embed_safe_images {
                    let _ = writeln!(
                        out,
                        "<div class=\"ooxml-unrendered\">[画像: {}]</div>",
                        escape_html(target)
                    );
                    continue;
                }
                match pkg.read_part_with_budget(target, remaining_budget) {
                    Ok(img_bytes) => {
                        let (mime, is_safe) = sniff_media_mime(&img_bytes);
                        let within_limits = img_bytes.len() <= options.max_embedded_image_bytes
                            && embedded_image_bytes.saturating_add(img_bytes.len())
                                <= options.max_total_embedded_image_bytes;
                        if is_safe && within_limits {
                            *embedded_image_bytes += img_bytes.len();
                            let b64 = encode_base64(&img_bytes);
                            let _ = writeln!(
                                out,
                                "<figure class=\"ooxml-sheet-image\"><img class=\"ooxml-img\" src=\"data:{mime};base64,{b64}\" alt=\"{}\"></figure>",
                                escape_html(alt)
                            );
                        } else {
                            let reason = if !is_safe {
                                format!(
                                    "non-web media asset ({mime}) omitted in Strict-CSP HTML; inspect original"
                                )
                            } else {
                                "embedded sheet image exceeded configured byte budget".into()
                            };
                            let _ = writeln!(
                                out,
                                "<div class=\"ooxml-unrendered\">[未描画画像 ({mime}): {}]</div>",
                                escape_html(target)
                            );
                            unrendered.push(UnrenderedObjectNotice {
                                part: target.clone(),
                                kind: mime.to_owned(),
                                reason,
                            });
                        }
                    }
                    Err(err) => {
                        diagnostics
                            .push(format!("failed to read XLSX sheet image '{target}': {err}"));
                    }
                }
            }
        }
    }
}

pub(super) fn load_xlsx_comments(
    pkg: &OpcPackage<'_>,
    comment_path: &str,
    options: &OoxmlRenderOptions,
    remaining_budget: &mut usize,
) -> Vec<XlsxCommentItem> {
    if !pkg.has_part(comment_path) {
        return Vec::new();
    }
    let Ok(xml) = read_safe_xml_text(pkg, comment_path, remaining_budget) else {
        return Vec::new();
    };
    let Ok(doc) = parse_roxml_bounded(&xml, options.limits.max_xml_nodes) else {
        return Vec::new();
    };

    let authors: Vec<String> = doc
        .descendants()
        .filter(|n| n.is_element() && n.tag_name().name() == "author")
        .map(|n| n.text().unwrap_or("").trim().to_owned())
        .collect();

    let mut out = Vec::new();
    for cnode in doc
        .descendants()
        .filter(|n| n.is_element() && n.tag_name().name() == "comment")
        .take(256)
    {
        let cell_ref = cnode.attribute("ref").unwrap_or("").trim().to_owned();
        let author = cnode
            .attribute("authorId")
            .and_then(|s| s.parse::<usize>().ok())
            .and_then(|i| authors.get(i))
            .cloned()
            .unwrap_or_default();
        let mut text = String::new();
        for t in cnode
            .descendants()
            .filter(|n| n.is_element() && n.tag_name().name() == "t")
        {
            if let Some(s) = t.text() {
                text.push_str(s);
            }
        }
        let cleaned = text.trim();
        if !cleaned.is_empty() {
            out.push(XlsxCommentItem {
                cell_ref,
                author,
                text: cleaned.to_owned(),
            });
        }
    }
    out
}

#[allow(clippy::too_many_arguments)]
pub(super) fn render_xlsx_sheet_table(
    doc: &roxmltree::Document<'_>,
    sheet_name: &str,
    sheet_path: &str,
    shared_strings: &[String],
    cell_styles: &[XlsxCellStyle],
    commented_cells: &BTreeSet<(usize, usize)>,
    date_1904: bool,
    options: &OoxmlRenderOptions,
    total_cells_rendered: &mut usize,
    out: &mut String,
    unrendered: &mut Vec<UnrenderedObjectNotice>,
    diagnostics: &mut Vec<String>,
) {
    // Parse `<mergeCells><mergeCell ref="A1:C2"/></mergeCells>` within bounded row/col/cell limits.
    const MAX_MERGE_CELLS: usize = 10_000;
    let mut merge_spans: BTreeMap<(usize, usize), (usize, usize)> = BTreeMap::new(); // (r, c) -> (rowspan, colspan)
    let mut merge_covered: BTreeSet<(usize, usize)> = BTreeSet::new();
    for mc in doc
        .descendants()
        .filter(|n| n.is_element() && n.tag_name().name() == "mergeCell")
        .take(MAX_MERGE_CELLS)
    {
        if merge_covered.len() >= options.max_cells_total {
            break;
        }
        if let Some(ref_attr) = mc.attribute("ref")
            && let Some((start_ref, end_ref)) = ref_attr.split_once(':')
            && let (Some((r1, c1)), Some((r2, c2))) =
                (parse_a1_ref(start_ref), parse_a1_ref(end_ref))
            && r1 <= options.max_rows_per_sheet
            && c1 <= options.max_cols_per_sheet
            && r2 >= r1
            && c2 >= c1
            && r2 - r1 < 500
            && c2 - c1 < 64
        {
            let r2_clamped = r2.min(options.max_rows_per_sheet);
            let c2_clamped = c2.min(options.max_cols_per_sheet);
            let span_cells = (r2_clamped - r1 + 1).saturating_mul(c2_clamped - c1 + 1);
            if merge_covered
                .len()
                .saturating_add(span_cells.saturating_sub(1))
                > options.max_cells_total
            {
                break;
            }
            merge_spans.insert((r1, c1), (r2_clamped - r1 + 1, c2_clamped - c1 + 1));
            for r in r1..=r2_clamped {
                for c in c1..=c2_clamped {
                    if (r, c) != (r1, c1) {
                        merge_covered.insert((r, c));
                    }
                }
            }
        }
    }

    // Collect non-empty cells bounded by limits (neutralizes `XFD1048576` and sharedStrings bombs).
    let mut cells: BTreeMap<(usize, usize), XlsxCellEntry> = BTreeMap::new();
    let mut max_row = 0usize;
    let mut max_col = 0usize;
    let mut uncached_formulas = 0usize;
    let mut truncated = false;
    let mut rows_seen = 0usize;
    let mut cell_text_bytes = 0usize;

    for row in doc
        .descendants()
        .filter(|n| n.is_element() && n.tag_name().name() == "row")
    {
        rows_seen += 1;
        if rows_seen > options.max_rows_per_sheet {
            truncated = true;
            break;
        }
        let declared_r = row
            .attribute("r")
            .and_then(|v| v.parse::<usize>().ok())
            .unwrap_or(rows_seen);
        let mut col_seq = 0usize;
        for cell in row
            .children()
            .filter(|n| n.is_element() && n.tag_name().name() == "c")
        {
            col_seq += 1;
            let (r_idx, c_idx) = cell
                .attribute("r")
                .and_then(parse_a1_ref)
                .unwrap_or((declared_r, col_seq));

            let cell_type = cell.attribute("t").unwrap_or("");
            let style_idx = cell.attribute("s").and_then(|s| s.parse::<usize>().ok());
            let style = style_idx
                .and_then(|idx| cell_styles.get(idx).copied())
                .unwrap_or_default();
            let has_formula = cell
                .children()
                .any(|n| n.is_element() && n.tag_name().name() == "f");
            let raw_val = cell
                .children()
                .find(|n| n.is_element() && n.tag_name().name() == "v")
                .and_then(|n| n.text())
                .map(str::trim);

            let mut is_num = false;
            let display = match cell_type {
                "s" => {
                    let s_ref = raw_val
                        .and_then(|v| v.parse::<usize>().ok())
                        .and_then(|i| shared_strings.get(i))
                        .map(String::as_str)
                        .unwrap_or("");
                    if cell_text_bytes.saturating_add(s_ref.len()) > options.max_output_bytes {
                        truncated = true;
                        break;
                    }
                    s_ref.to_owned()
                }
                "inlineStr" => {
                    let mut s = String::new();
                    for t in cell
                        .descendants()
                        .filter(|n| n.is_element() && n.tag_name().name() == "t")
                    {
                        if let Some(txt) = t.text() {
                            if cell_text_bytes
                                .saturating_add(s.len())
                                .saturating_add(txt.len())
                                > options.max_output_bytes
                            {
                                truncated = true;
                                break;
                            }
                            s.push_str(txt);
                        }
                    }
                    s
                }
                "b" => match raw_val {
                    Some("1") => "TRUE".into(),
                    Some("0") => "FALSE".into(),
                    _ => String::new(),
                },
                "str" | "e" => raw_val.unwrap_or("").to_owned(),
                _ => {
                    if let Some(v) = raw_val
                        && !v.is_empty()
                    {
                        is_num = matches!(
                            style.num_kind,
                            XlsxNumKind::General
                                | XlsxNumKind::GroupedInt
                                | XlsxNumKind::GroupedDecimal
                                | XlsxNumKind::CurrencyJpy
                                | XlsxNumKind::CurrencyYenSuffix
                                | XlsxNumKind::CurrencyUsd
                                | XlsxNumKind::Percent
                        );
                        format_xlsx_number(v, style.num_kind, date_1904)
                    } else {
                        String::new()
                    }
                }
            };

            let uncached = has_formula && raw_val.is_none_or(str::is_empty);
            if uncached {
                uncached_formulas += 1;
            }
            if display.trim().is_empty() && !uncached && !commented_cells.contains(&(r_idx, c_idx))
            {
                continue;
            }

            if r_idx > options.max_rows_per_sheet || c_idx > options.max_cols_per_sheet {
                truncated = true;
                continue;
            }
            if *total_cells_rendered >= options.max_cells_total
                || cell_text_bytes.saturating_add(display.len()) > options.max_output_bytes
            {
                truncated = true;
                break;
            }
            *total_cells_rendered += 1;
            cell_text_bytes = cell_text_bytes.saturating_add(display.len());
            max_row = max_row.max(r_idx);
            max_col = max_col.max(c_idx);
            cells.insert(
                (r_idx, c_idx),
                XlsxCellEntry {
                    text: display,
                    is_num,
                    uncached,
                    style,
                },
            );
        }
        if truncated
            && (*total_cells_rendered >= options.max_cells_total
                || cell_text_bytes >= options.max_output_bytes)
        {
            break;
        }
    }

    if uncached_formulas > 0 {
        unrendered.push(UnrenderedObjectNotice {
            part: sheet_path.to_owned(),
            kind: "uncached_formula".into(),
            reason: format!(
                "{uncached_formulas} formula cell(s) in sheet '{sheet_name}' lack cached values"
            ),
        });
    }

    if max_row == 0 || max_col == 0 {
        out.push_str("<p>（空のシート）</p>\n");
        return;
    }

    out.push_str("<table>\n<tbody>\n");
    for r in 1..=max_row {
        if out.len() >= options.max_output_bytes {
            truncated = true;
            break;
        }
        out.push_str("<tr>");
        for c in 1..=max_col {
            if out.len() >= options.max_output_bytes {
                truncated = true;
                break;
            }
            if merge_covered.contains(&(r, c)) {
                continue;
            }
            let span = merge_spans.get(&(r, c)).copied();
            let entry = cells.get(&(r, c));
            let mut classes: Vec<&str> = Vec::new();
            if let Some(cell) = entry {
                if cell.is_num {
                    classes.push("ooxml-num");
                }
                if cell.style.bold {
                    classes.push("ooxml-cell-bold");
                }
                if cell.style.italic {
                    classes.push("ooxml-cell-italic");
                }
                if cell.style.shaded {
                    classes.push("ooxml-cell-shaded");
                }
                if let Some(align_cls) = cell.style.align {
                    classes.push(align_cls);
                }
            }
            out.push_str("<td");
            if !classes.is_empty() {
                let _ = write!(out, " class=\"{}\"", classes.join(" "));
            }
            if let Some((rs, cs)) = span {
                if cs > 1 {
                    let _ = write!(out, " colspan=\"{cs}\"");
                }
                if rs > 1 {
                    let _ = write!(out, " rowspan=\"{rs}\"");
                }
            }
            out.push('>');
            if let Some(cell) = entry {
                if cell.uncached {
                    out.push_str("<span class=\"ooxml-uncached\">[未評価数式]</span>");
                } else {
                    out.push_str(&escape_html(&cell.text));
                }
            }
            if commented_cells.contains(&(r, c)) {
                out.push_str("<sup class=\"ooxml-comment-ref\">[注]</sup>");
            }
            out.push_str("</td>");
        }
        out.push_str("</tr>\n");
    }
    out.push_str("</tbody>\n</table>\n");

    if truncated {
        diagnostics.push(format!(
            "Excel worksheet '{sheet_name}' output truncated by bounded limits"
        ));
        out.push_str(
            "<div class=\"ooxml-banner ooxml-banner-warn\">シートの一部が上限により省略されました（原本確認要）。</div>\n",
        );
    }
}

pub(super) fn load_xlsx_shared_strings(
    pkg: &OpcPackage<'_>,
    options: &OoxmlRenderOptions,
    remaining_budget: &mut usize,
    diagnostics: &mut Vec<String>,
) -> Vec<String> {
    if !pkg.has_part("xl/sharedStrings.xml") {
        return Vec::new();
    }
    let Ok(xml) = read_safe_xml_text(pkg, "xl/sharedStrings.xml", remaining_budget) else {
        diagnostics.push("failed to parse xl/sharedStrings.xml during render".into());
        return Vec::new();
    };
    let Ok(doc) = parse_roxml_bounded(&xml, options.limits.max_xml_nodes) else {
        diagnostics.push("failed to parse xl/sharedStrings.xml during render".into());
        return Vec::new();
    };
    let mut out = Vec::new();
    for si in doc
        .descendants()
        .filter(|n| n.is_element() && n.tag_name().name() == "si")
        .take(200_000)
    {
        let mut s = String::new();
        for t in si
            .descendants()
            .filter(|n| n.is_element() && n.tag_name().name() == "t")
        {
            if let Some(txt) = t.text() {
                s.push_str(txt);
            }
        }
        out.push(s);
    }
    out
}

pub(super) fn load_xlsx_cell_styles(
    pkg: &OpcPackage<'_>,
    options: &OoxmlRenderOptions,
    remaining_budget: &mut usize,
) -> Vec<XlsxCellStyle> {
    if !pkg.has_part("xl/styles.xml") {
        return Vec::new();
    }
    let Ok(xml) = read_safe_xml_text(pkg, "xl/styles.xml", remaining_budget) else {
        return Vec::new();
    };
    let Ok(doc) = parse_roxml_bounded(&xml, options.limits.max_xml_nodes) else {
        return Vec::new();
    };

    let mut custom_fmts: BTreeMap<u32, String> = BTreeMap::new();
    for nf in doc
        .descendants()
        .filter(|n| n.is_element() && n.tag_name().name() == "numFmt")
    {
        if let (Some(id_s), Some(code)) = (nf.attribute("numFmtId"), nf.attribute("formatCode"))
            && let Ok(id) = id_s.parse::<u32>()
        {
            custom_fmts.insert(id, code.to_owned());
        }
    }

    // Parse fonts (bold, italic)
    let mut fonts: Vec<(bool, bool)> = Vec::new();
    if let Some(fonts_node) = doc
        .descendants()
        .find(|n| n.is_element() && n.tag_name().name() == "fonts")
    {
        for f in fonts_node
            .children()
            .filter(|n| n.is_element() && n.tag_name().name() == "font")
        {
            let bold = f
                .children()
                .find(|n| n.is_element() && n.tag_name().name() == "b")
                .is_some_and(|b| !matches!(b.attribute("val"), Some("0" | "false")));
            let italic = f
                .children()
                .find(|n| n.is_element() && n.tag_name().name() == "i")
                .is_some_and(|i| !matches!(i.attribute("val"), Some("0" | "false")));
            fonts.push((bold, italic));
        }
    }

    // Parse fills (whether non-white solid fill is applied)
    let mut fills_shaded: Vec<bool> = Vec::new();
    if let Some(fills_node) = doc
        .descendants()
        .find(|n| n.is_element() && n.tag_name().name() == "fills")
    {
        for fill in fills_node
            .children()
            .filter(|n| n.is_element() && n.tag_name().name() == "fill")
        {
            let shaded = fill
                .children()
                .find(|n| n.is_element() && n.tag_name().name() == "patternFill")
                .is_some_and(|pf| {
                    let pt = pf.attribute("patternType").unwrap_or("none");
                    if pt != "solid" {
                        return false;
                    }
                    let fg = pf
                        .children()
                        .find(|n| n.is_element() && n.tag_name().name() == "fgColor");
                    match fg.and_then(|c| c.attribute("rgb")) {
                        Some(rgb) => {
                            !rgb.eq_ignore_ascii_case("FFFFFFFF")
                                && !rgb.eq_ignore_ascii_case("00FFFFFF")
                        }
                        None => fg.is_some(),
                    }
                });
            fills_shaded.push(shaded);
        }
    }

    let mut out = Vec::new();
    if let Some(cell_xfs) = doc
        .descendants()
        .find(|n| n.is_element() && n.tag_name().name() == "cellXfs")
    {
        for xf in cell_xfs
            .children()
            .filter(|n| n.is_element() && n.tag_name().name() == "xf")
        {
            let id = xf
                .attribute("numFmtId")
                .and_then(|s| s.parse::<u32>().ok())
                .unwrap_or(0);
            let num_kind = classify_xlsx_num_fmt(id, custom_fmts.get(&id).map(String::as_str));
            let font_id = xf.attribute("fontId").and_then(|s| s.parse::<usize>().ok());
            let (bold, italic) = font_id
                .and_then(|i| fonts.get(i).copied())
                .unwrap_or((false, false));
            let fill_id = xf.attribute("fillId").and_then(|s| s.parse::<usize>().ok());
            let shaded = fill_id
                .and_then(|i| fills_shaded.get(i).copied())
                .unwrap_or(false);
            let align = xf
                .children()
                .find(|n| n.is_element() && n.tag_name().name() == "alignment")
                .and_then(|a| a.attribute("horizontal"))
                .and_then(|h| match h {
                    "center" | "centerContinuous" => Some("ooxml-align-center"),
                    "right" => Some("ooxml-align-right"),
                    "left" => Some("ooxml-align-left"),
                    "justify" => Some("ooxml-align-justify"),
                    _ => None,
                });
            out.push(XlsxCellStyle {
                num_kind,
                bold,
                italic,
                shaded,
                align,
            });
        }
    }
    out
}

pub(super) fn classify_xlsx_num_fmt(id: u32, custom_code: Option<&str>) -> XlsxNumKind {
    if let Some(code) = custom_code {
        let low = code.to_ascii_lowercase();
        if low.contains('%') {
            return XlsxNumKind::Percent;
        }
        if low.contains("ggg") || (low.contains("ge") && (low.contains('m') || low.contains('年')))
        {
            return XlsxNumKind::WarekiDate;
        }
        if code.contains('¥') || code.contains('￥') || low.contains("\\¥") {
            return XlsxNumKind::CurrencyJpy;
        }
        if code.contains('円') && (code.contains('#') || code.contains('0')) {
            return XlsxNumKind::CurrencyYenSuffix;
        }
        if code.contains('$') && !low.contains("[$-") && (code.contains('#') || code.contains('0'))
        {
            return XlsxNumKind::CurrencyUsd;
        }
        let has_date = low.contains('y') || low.contains('d') || code.contains('年');
        let has_time = low.contains('h') || low.contains(":mm") || low.contains("ss");
        if has_date && has_time {
            return XlsxNumKind::DateTime;
        }
        if has_date {
            return XlsxNumKind::Date;
        }
        if code.contains("#,##0.0") {
            return XlsxNumKind::GroupedDecimal;
        }
        if code.contains("#,##0") {
            return XlsxNumKind::GroupedInt;
        }
    }
    match id {
        3 | 37 | 38 => XlsxNumKind::GroupedInt,
        4 | 39 | 40 => XlsxNumKind::GroupedDecimal,
        9 | 10 => XlsxNumKind::Percent,
        27..=31 | 36 | 50..=58 => XlsxNumKind::WarekiDate,
        14..=17 | 32..=35 => XlsxNumKind::Date,
        18..=22 | 45..=47 => XlsxNumKind::DateTime,
        _ => XlsxNumKind::General,
    }
}

pub(super) fn format_xlsx_number(raw: &str, kind: XlsxNumKind, date_1904: bool) -> String {
    let Ok(val) = raw.parse::<f64>() else {
        return raw.to_owned();
    };
    if !val.is_finite() {
        return raw.to_owned();
    }
    match kind {
        XlsxNumKind::Percent => format!("{:.1}%", val * 100.0),
        XlsxNumKind::GroupedInt => format_grouped_int(val.round() as i64),
        XlsxNumKind::GroupedDecimal => format_grouped_decimal(val),
        XlsxNumKind::CurrencyJpy => {
            if val < 0.0 {
                format!("-¥{}", format_grouped_int((-val).round() as i64))
            } else {
                format!("¥{}", format_grouped_int(val.round() as i64))
            }
        }
        XlsxNumKind::CurrencyYenSuffix => {
            format!("{}円", format_grouped_int(val.round() as i64))
        }
        XlsxNumKind::CurrencyUsd => {
            if val < 0.0 {
                format!("-${}", format_grouped_decimal(-val))
            } else {
                format!("${}", format_grouped_decimal(val))
            }
        }
        XlsxNumKind::Date => {
            excel_serial_to_iso(val, date_1904, false).unwrap_or_else(|| raw.to_owned())
        }
        XlsxNumKind::DateTime => {
            excel_serial_to_iso(val, date_1904, true).unwrap_or_else(|| raw.to_owned())
        }
        XlsxNumKind::WarekiDate => {
            excel_serial_to_wareki(val, date_1904).unwrap_or_else(|| raw.to_owned())
        }
        XlsxNumKind::General => raw.to_owned(),
    }
}

pub(super) fn format_grouped_int(n: i64) -> String {
    let neg = n < 0;
    let digits = n.unsigned_abs().to_string();
    let mut out = String::with_capacity(digits.len() + digits.len() / 3 + 1);
    if neg {
        out.push('-');
    }
    let len = digits.len();
    for (i, ch) in digits.chars().enumerate() {
        if i > 0 && (len - i).is_multiple_of(3) {
            out.push(',');
        }
        out.push(ch);
    }
    out
}

pub(super) fn format_grouped_decimal(val: f64) -> String {
    let neg = val < 0.0;
    let fixed = format!("{:.2}", val.abs());
    let (int_part, frac_part) = fixed.split_once('.').unwrap_or((&fixed, "00"));
    let grouped = if let Ok(n) = int_part.parse::<i64>() {
        format_grouped_int(n)
    } else {
        int_part.to_owned()
    };
    if neg {
        format!("-{grouped}.{frac_part}")
    } else {
        format!("{grouped}.{frac_part}")
    }
}

pub(super) fn excel_serial_to_ymd(serial: f64, date_1904: bool) -> Option<(i64, u32, u32, f64)> {
    if !(0.0..=2_958_465.0).contains(&serial) {
        return None;
    }
    let whole_days = serial.floor() as i64;
    let frac = serial - serial.floor();

    // Days since 1970-01-01 (Unix epoch):
    // 1900 system: serial 1 = 1900-01-01, with Lotus 1-2-3 fake 1900-02-29 at serial 60.
    // Offset from 1899-12-30 to 1970-01-01 is 25_569 days.
    // 1904 system: serial 0 = 1904-01-01 -> offset to 1970-01-01 is 24_107 days.
    let days_since_unix = if date_1904 {
        whole_days - 24_107
    } else if whole_days >= 60 {
        whole_days - 25_569
    } else {
        whole_days - 25_568
    };

    let (y, m, d) = civil_from_days(days_since_unix);
    Some((y, m, d, frac))
}

/// Convert an Excel serial date number into `YYYY-MM-DD` (or `YYYY-MM-DD HH:MM`).
pub(super) fn excel_serial_to_iso(serial: f64, date_1904: bool, with_time: bool) -> Option<String> {
    let (y, m, d, frac) = excel_serial_to_ymd(serial, date_1904)?;
    if with_time {
        let total_minutes = (frac * 1440.0).round() as u32;
        let hh = (total_minutes / 60) % 24;
        let mm = total_minutes % 60;
        Some(format!("{y:04}-{m:02}-{d:02} {hh:02}:{mm:02}"))
    } else {
        Some(format!("{y:04}-{m:02}-{d:02}"))
    }
}

/// Convert an Excel serial date number into Japanese Wareki (`令和8年12月31日`, etc.).
pub(super) fn excel_serial_to_wareki(serial: f64, date_1904: bool) -> Option<String> {
    let (y, m, d, _) = excel_serial_to_ymd(serial, date_1904)?;
    let key = (y, m, d);
    let era = if key >= (2019, 5, 1) {
        Some(("令和", y - 2018))
    } else if key >= (1989, 1, 8) {
        Some(("平成", y - 1988))
    } else if key >= (1926, 12, 25) {
        Some(("昭和", y - 1925))
    } else if key >= (1912, 7, 30) {
        Some(("大正", y - 1911))
    } else if key >= (1868, 1, 25) {
        Some(("明治", y - 1867))
    } else {
        None
    };
    match era {
        Some((name, 1)) => Some(format!("{name}元年{m}月{d}日")),
        Some((name, ey)) => Some(format!("{name}{ey}年{m}月{d}日")),
        None => Some(format!("{y:04}-{m:02}-{d:02}")),
    }
}

/// Howard Hinnant's civil-from-days algorithm (pure arithmetic, no external date crate needed).
pub(super) fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = y + i64::from(m <= 2);
    (y, m as u32, d as u32)
}
