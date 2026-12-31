// SPDX-License-Identifier: MIT OR Apache-2.0

//! Office Math Markup Language (OMML, `m:oMath` / `m:oMathPara`) converters.
//!
//! Provides three deterministic, recursion-bounded outputs from a parsed `roxmltree::Node`:
//!
//! - [`render_omml_html`]: Pure Strict-CSP HTML5 semantic math (`<span class="ooxml-math">`,
//!   fractions, superscripts/subscripts, radicals, matrices) that avoids HTML5 foreign-namespace
//!   `<math>` parser switching and passes `sorane-xml`'s strict HTML sandbox with zero stripped
//!   elements or attributes.
//! - [`render_omml_mathml`]: Standard W3C MathML 3 (`<math xmlns="http://www.w3.org/1998/Math/MathML">`)
//!   for callers that consume XML MathML directly.
//! - [`render_omml_plain_text`]: Readable linear mathematical notation (e.g. `(a + b) / c`, `x^2`)
//!   for SVG `<text>` and Markdown/plain-text extraction.

use crate::render::escape_html;

/// Maximum OMML nesting depth to prevent stack exhaustion on adversarial inputs.
pub const MAX_OMML_DEPTH: usize = 32;

/// Renders an OMML node (`m:oMath` or `m:oMathPara`) into pure Strict-CSP HTML5 markup.
///
/// The emitted HTML uses only standard HTML5 tags (`div`, `span`, `sup`, `sub`, `table`, `tbody`,
/// `tr`, `td`) with class attributes and no inline `style="..."` attributes.
pub fn render_omml_html(node: roxmltree::Node<'_, '_>, display: bool) -> String {
    let mut inner = String::new();
    render_html_node(node, 0, &mut inner);
    if display {
        format!("<div class=\"ooxml-math-block\" role=\"math\">{inner}</div>")
    } else {
        format!("<span class=\"ooxml-math\" role=\"math\">{inner}</span>")
    }
}

/// Renders an OMML node (`m:oMath` or `m:oMathPara`) into standard W3C MathML XML.
pub fn render_omml_mathml(node: roxmltree::Node<'_, '_>, display: bool) -> String {
    let mut inner = String::new();
    render_mathml_node(node, 0, &mut inner);
    let disp = if display { "block" } else { "inline" };
    format!("<math xmlns=\"http://www.w3.org/1998/Math/MathML\" display=\"{disp}\">{inner}</math>")
}

/// Renders an OMML node (`m:oMath` or `m:oMathPara`) into concise readable linear text.
pub fn render_omml_plain_text(node: roxmltree::Node<'_, '_>) -> String {
    let mut out = String::new();
    render_text_node(node, 0, &mut out);
    out.trim().to_owned()
}

fn child_by_name<'a, 'input>(
    node: roxmltree::Node<'a, 'input>,
    local: &str,
) -> Option<roxmltree::Node<'a, 'input>> {
    node.children()
        .find(|n| n.is_element() && n.tag_name().name() == local)
}

fn omml_val<'a>(
    node: roxmltree::Node<'a, '_>,
    prop_container: &str,
    prop_name: &str,
) -> Option<&'a str> {
    let pr = child_by_name(node, prop_container)?;
    let prop = child_by_name(pr, prop_name)?;
    prop.attributes()
        .find(|a| a.name() == "val")
        .map(|a| a.value())
}

fn collect_run_text(node: roxmltree::Node<'_, '_>) -> String {
    let mut s = String::new();
    for desc in node.descendants() {
        if desc.is_element()
            && desc.tag_name().name() == "t"
            && let Some(txt) = desc.text()
        {
            s.push_str(txt);
        }
    }
    s
}

fn render_html_children(node: roxmltree::Node<'_, '_>, depth: usize, out: &mut String) {
    for child in node.children().filter(|n| n.is_element()) {
        render_html_node(child, depth + 1, out);
    }
}

fn render_html_node(node: roxmltree::Node<'_, '_>, depth: usize, out: &mut String) {
    if depth > MAX_OMML_DEPTH {
        out.push('…');
        return;
    }
    match node.tag_name().name() {
        "oMathPara" | "oMath" | "e" | "num" | "den" | "sub" | "sup" | "deg" | "lim" | "fName" => {
            render_html_children(node, depth, out);
        }
        "r" => {
            let txt = collect_run_text(node);
            if !txt.is_empty() {
                out.push_str(&escape_html(&txt));
            }
        }
        "f" => {
            out.push_str("<span class=\"ooxml-frac\"><span class=\"ooxml-frac-num\">");
            if let Some(num) = child_by_name(node, "num") {
                render_html_children(num, depth + 1, out);
            }
            out.push_str(
                "</span><span class=\"ooxml-frac-sep\">/</span><span class=\"ooxml-frac-den\">",
            );
            if let Some(den) = child_by_name(node, "den") {
                render_html_children(den, depth + 1, out);
            }
            out.push_str("</span></span>");
        }
        "sSup" => {
            if let Some(base) = child_by_name(node, "e") {
                render_html_children(base, depth + 1, out);
            }
            out.push_str("<sup>");
            if let Some(sup) = child_by_name(node, "sup") {
                render_html_children(sup, depth + 1, out);
            }
            out.push_str("</sup>");
        }
        "sSub" => {
            if let Some(base) = child_by_name(node, "e") {
                render_html_children(base, depth + 1, out);
            }
            out.push_str("<sub>");
            if let Some(sub) = child_by_name(node, "sub") {
                render_html_children(sub, depth + 1, out);
            }
            out.push_str("</sub>");
        }
        "sSubSup" => {
            if let Some(base) = child_by_name(node, "e") {
                render_html_children(base, depth + 1, out);
            }
            out.push_str("<sub>");
            if let Some(sub) = child_by_name(node, "sub") {
                render_html_children(sub, depth + 1, out);
            }
            out.push_str("</sub><sup>");
            if let Some(sup) = child_by_name(node, "sup") {
                render_html_children(sup, depth + 1, out);
            }
            out.push_str("</sup>");
        }
        "rad" => {
            out.push_str("<span class=\"ooxml-rad\">");
            if let Some(deg) = child_by_name(node, "deg") {
                let mut deg_html = String::new();
                render_html_children(deg, depth + 1, &mut deg_html);
                if !deg_html.trim().is_empty() {
                    out.push_str("<sup class=\"ooxml-rad-deg\">");
                    out.push_str(&deg_html);
                    out.push_str("</sup>");
                }
            }
            out.push_str("<span class=\"ooxml-rad-sign\">√</span><span class=\"ooxml-rad-body\">");
            if let Some(base) = child_by_name(node, "e") {
                render_html_children(base, depth + 1, out);
            }
            out.push_str("</span></span>");
        }
        "nary" => {
            let chr = omml_val(node, "naryPr", "chr").unwrap_or("∫");
            out.push_str("<span class=\"ooxml-nary\"><span class=\"ooxml-nary-op\">");
            out.push_str(&escape_html(chr));
            out.push_str("</span>");
            if let Some(sub) = child_by_name(node, "sub") {
                let mut sub_html = String::new();
                render_html_children(sub, depth + 1, &mut sub_html);
                if !sub_html.trim().is_empty() {
                    out.push_str("<sub>");
                    out.push_str(&sub_html);
                    out.push_str("</sub>");
                }
            }
            if let Some(sup) = child_by_name(node, "sup") {
                let mut sup_html = String::new();
                render_html_children(sup, depth + 1, &mut sup_html);
                if !sup_html.trim().is_empty() {
                    out.push_str("<sup>");
                    out.push_str(&sup_html);
                    out.push_str("</sup>");
                }
            }
            out.push_str("</span>");
            if let Some(base) = child_by_name(node, "e") {
                render_html_children(base, depth + 1, out);
            }
        }
        "d" => {
            let beg = omml_val(node, "dPr", "begChr").unwrap_or("(");
            let end = omml_val(node, "dPr", "endChr").unwrap_or(")");
            let sep = omml_val(node, "dPr", "sepChr").unwrap_or(",");
            out.push_str(&escape_html(beg));
            let elems: Vec<_> = node
                .children()
                .filter(|n| n.is_element() && n.tag_name().name() == "e")
                .collect();
            for (i, elem) in elems.into_iter().enumerate() {
                if i > 0 {
                    out.push_str(&escape_html(sep));
                }
                render_html_children(elem, depth + 1, out);
            }
            out.push_str(&escape_html(end));
        }
        "m" => {
            out.push_str("<table class=\"ooxml-matrix\"><tbody>");
            for mr in node
                .children()
                .filter(|n| n.is_element() && n.tag_name().name() == "mr")
            {
                out.push_str("<tr>");
                for cell in mr
                    .children()
                    .filter(|n| n.is_element() && n.tag_name().name() == "e")
                {
                    out.push_str("<td>");
                    render_html_children(cell, depth + 1, out);
                    out.push_str("</td>");
                }
                out.push_str("</tr>");
            }
            out.push_str("</tbody></table>");
        }
        "func" => {
            if let Some(fname) = child_by_name(node, "fName") {
                out.push_str("<span class=\"ooxml-func\">");
                render_html_children(fname, depth + 1, out);
                out.push_str("</span>");
            }
            if let Some(base) = child_by_name(node, "e") {
                render_html_children(base, depth + 1, out);
            }
        }
        "limLow" => {
            if let Some(base) = child_by_name(node, "e") {
                render_html_children(base, depth + 1, out);
            }
            if let Some(lim) = child_by_name(node, "lim") {
                out.push_str("<sub>");
                render_html_children(lim, depth + 1, out);
                out.push_str("</sub>");
            }
        }
        "limUpp" => {
            if let Some(base) = child_by_name(node, "e") {
                render_html_children(base, depth + 1, out);
            }
            if let Some(lim) = child_by_name(node, "lim") {
                out.push_str("<sup>");
                render_html_children(lim, depth + 1, out);
                out.push_str("</sup>");
            }
        }
        "acc" => {
            let chr = omml_val(node, "accPr", "chr").unwrap_or("^");
            out.push_str("<span class=\"ooxml-acc\">");
            if let Some(base) = child_by_name(node, "e") {
                render_html_children(base, depth + 1, out);
            }
            out.push_str("<sup>");
            out.push_str(&escape_html(chr));
            out.push_str("</sup></span>");
        }
        "bar" => {
            let pos = omml_val(node, "barPr", "pos").unwrap_or("top");
            let cls = if pos == "bot" {
                "ooxml-bar-bot"
            } else {
                "ooxml-bar-top"
            };
            out.push_str("<span class=\"");
            out.push_str(cls);
            out.push_str("\">");
            if let Some(base) = child_by_name(node, "e") {
                render_html_children(base, depth + 1, out);
            }
            out.push_str("</span>");
        }
        // Skip metadata/property nodes
        name if name.ends_with("Pr") => {}
        _ => {
            render_html_children(node, depth, out);
        }
    }
}

fn render_mathml_children(node: roxmltree::Node<'_, '_>, depth: usize, out: &mut String) {
    for child in node.children().filter(|n| n.is_element()) {
        render_mathml_node(child, depth + 1, out);
    }
}

fn emit_mathml_token(txt: &str, out: &mut String) {
    let trimmed = txt.trim();
    if trimmed.is_empty() {
        return;
    }
    let tag = if trimmed
        .chars()
        .all(|c| c.is_ascii_digit() || c == '.' || c == ',')
    {
        "mn"
    } else if trimmed.chars().count() == 1
        && matches!(
            trimmed.chars().next(),
            Some(
                '+' | '-'
                    | '='
                    | '<'
                    | '>'
                    | '*'
                    | '/'
                    | '('
                    | ')'
                    | '['
                    | ']'
                    | '±'
                    | '×'
                    | '÷'
                    | '≤'
                    | '≥'
                    | '≠'
                    | '∑'
                    | '∫'
                    | '∏'
                    | '∞'
            )
        )
    {
        "mo"
    } else if trimmed.chars().all(|c| c.is_alphabetic()) && trimmed.chars().count() <= 3 {
        "mi"
    } else {
        "mtext"
    };
    out.push('<');
    out.push_str(tag);
    out.push('>');
    out.push_str(&escape_html(trimmed));
    out.push_str("</");
    out.push_str(tag);
    out.push('>');
}

fn render_mathml_node(node: roxmltree::Node<'_, '_>, depth: usize, out: &mut String) {
    if depth > MAX_OMML_DEPTH {
        out.push_str("<mo>…</mo>");
        return;
    }
    match node.tag_name().name() {
        "oMathPara" | "oMath" => {
            out.push_str("<mrow>");
            render_mathml_children(node, depth, out);
            out.push_str("</mrow>");
        }
        "e" | "num" | "den" | "sub" | "sup" | "deg" | "lim" | "fName" => {
            out.push_str("<mrow>");
            render_mathml_children(node, depth, out);
            out.push_str("</mrow>");
        }
        "r" => {
            let txt = collect_run_text(node);
            emit_mathml_token(&txt, out);
        }
        "f" => {
            out.push_str("<mfrac>");
            if let Some(num) = child_by_name(node, "num") {
                render_mathml_node(num, depth + 1, out);
            } else {
                out.push_str("<mrow/>");
            }
            if let Some(den) = child_by_name(node, "den") {
                render_mathml_node(den, depth + 1, out);
            } else {
                out.push_str("<mrow/>");
            }
            out.push_str("</mfrac>");
        }
        "sSup" => {
            out.push_str("<msup>");
            if let Some(base) = child_by_name(node, "e") {
                render_mathml_node(base, depth + 1, out);
            } else {
                out.push_str("<mrow/>");
            }
            if let Some(sup) = child_by_name(node, "sup") {
                render_mathml_node(sup, depth + 1, out);
            } else {
                out.push_str("<mrow/>");
            }
            out.push_str("</msup>");
        }
        "sSub" => {
            out.push_str("<msub>");
            if let Some(base) = child_by_name(node, "e") {
                render_mathml_node(base, depth + 1, out);
            } else {
                out.push_str("<mrow/>");
            }
            if let Some(sub) = child_by_name(node, "sub") {
                render_mathml_node(sub, depth + 1, out);
            } else {
                out.push_str("<mrow/>");
            }
            out.push_str("</msub>");
        }
        "sSubSup" => {
            out.push_str("<msubsup>");
            if let Some(base) = child_by_name(node, "e") {
                render_mathml_node(base, depth + 1, out);
            } else {
                out.push_str("<mrow/>");
            }
            if let Some(sub) = child_by_name(node, "sub") {
                render_mathml_node(sub, depth + 1, out);
            } else {
                out.push_str("<mrow/>");
            }
            if let Some(sup) = child_by_name(node, "sup") {
                render_mathml_node(sup, depth + 1, out);
            } else {
                out.push_str("<mrow/>");
            }
            out.push_str("</msubsup>");
        }
        "rad" => {
            let deg = child_by_name(node, "deg").and_then(|d| {
                let mut tmp = String::new();
                render_mathml_children(d, depth + 1, &mut tmp);
                if tmp.is_empty() { None } else { Some(tmp) }
            });
            if let Some(deg_xml) = deg {
                out.push_str("<mroot>");
                if let Some(base) = child_by_name(node, "e") {
                    render_mathml_node(base, depth + 1, out);
                } else {
                    out.push_str("<mrow/>");
                }
                out.push_str("<mrow>");
                out.push_str(&deg_xml);
                out.push_str("</mrow></mroot>");
            } else {
                out.push_str("<msqrt>");
                if let Some(base) = child_by_name(node, "e") {
                    render_mathml_node(base, depth + 1, out);
                }
                out.push_str("</msqrt>");
            }
        }
        "nary" => {
            let chr = omml_val(node, "naryPr", "chr").unwrap_or("∫");
            out.push_str("<mrow><msubsup><mo>");
            out.push_str(&escape_html(chr));
            out.push_str("</mo>");
            if let Some(sub) = child_by_name(node, "sub") {
                render_mathml_node(sub, depth + 1, out);
            } else {
                out.push_str("<mrow/>");
            }
            if let Some(sup) = child_by_name(node, "sup") {
                render_mathml_node(sup, depth + 1, out);
            } else {
                out.push_str("<mrow/>");
            }
            out.push_str("</msubsup>");
            if let Some(base) = child_by_name(node, "e") {
                render_mathml_node(base, depth + 1, out);
            }
            out.push_str("</mrow>");
        }
        "d" => {
            let beg = omml_val(node, "dPr", "begChr").unwrap_or("(");
            let end = omml_val(node, "dPr", "endChr").unwrap_or(")");
            let sep = omml_val(node, "dPr", "sepChr").unwrap_or(",");
            out.push_str("<mrow><mo>");
            out.push_str(&escape_html(beg));
            out.push_str("</mo>");
            let elems: Vec<_> = node
                .children()
                .filter(|n| n.is_element() && n.tag_name().name() == "e")
                .collect();
            for (i, elem) in elems.into_iter().enumerate() {
                if i > 0 {
                    out.push_str("<mo>");
                    out.push_str(&escape_html(sep));
                    out.push_str("</mo>");
                }
                render_mathml_node(elem, depth + 1, out);
            }
            out.push_str("<mo>");
            out.push_str(&escape_html(end));
            out.push_str("</mo></mrow>");
        }
        "m" => {
            out.push_str("<mtable>");
            for mr in node
                .children()
                .filter(|n| n.is_element() && n.tag_name().name() == "mr")
            {
                out.push_str("<mtr>");
                for cell in mr
                    .children()
                    .filter(|n| n.is_element() && n.tag_name().name() == "e")
                {
                    out.push_str("<mtd>");
                    render_mathml_node(cell, depth + 1, out);
                    out.push_str("</mtd>");
                }
                out.push_str("</mtr>");
            }
            out.push_str("</mtable>");
        }
        "func" => {
            out.push_str("<mrow>");
            if let Some(fname) = child_by_name(node, "fName") {
                render_mathml_node(fname, depth + 1, out);
            }
            if let Some(base) = child_by_name(node, "e") {
                render_mathml_node(base, depth + 1, out);
            }
            out.push_str("</mrow>");
        }
        "limLow" => {
            out.push_str("<munder>");
            if let Some(base) = child_by_name(node, "e") {
                render_mathml_node(base, depth + 1, out);
            } else {
                out.push_str("<mrow/>");
            }
            if let Some(lim) = child_by_name(node, "lim") {
                render_mathml_node(lim, depth + 1, out);
            } else {
                out.push_str("<mrow/>");
            }
            out.push_str("</munder>");
        }
        "limUpp" => {
            out.push_str("<mover>");
            if let Some(base) = child_by_name(node, "e") {
                render_mathml_node(base, depth + 1, out);
            } else {
                out.push_str("<mrow/>");
            }
            if let Some(lim) = child_by_name(node, "lim") {
                render_mathml_node(lim, depth + 1, out);
            } else {
                out.push_str("<mrow/>");
            }
            out.push_str("</mover>");
        }
        "acc" => {
            let chr = omml_val(node, "accPr", "chr").unwrap_or("^");
            out.push_str("<mover accent=\"true\">");
            if let Some(base) = child_by_name(node, "e") {
                render_mathml_node(base, depth + 1, out);
            } else {
                out.push_str("<mrow/>");
            }
            out.push_str("<mo>");
            out.push_str(&escape_html(chr));
            out.push_str("</mo></mover>");
        }
        "bar" => {
            let pos = omml_val(node, "barPr", "pos").unwrap_or("top");
            let tag = if pos == "bot" { "munder" } else { "mover" };
            out.push('<');
            out.push_str(tag);
            out.push('>');
            if let Some(base) = child_by_name(node, "e") {
                render_mathml_node(base, depth + 1, out);
            } else {
                out.push_str("<mrow/>");
            }
            out.push_str("<mo>‾</mo></");
            out.push_str(tag);
            out.push('>');
        }
        name if name.ends_with("Pr") => {}
        _ => render_mathml_children(node, depth, out),
    }
}

fn render_text_children(node: roxmltree::Node<'_, '_>, depth: usize, out: &mut String) {
    for child in node.children().filter(|n| n.is_element()) {
        render_text_node(child, depth + 1, out);
    }
}

fn render_text_node(node: roxmltree::Node<'_, '_>, depth: usize, out: &mut String) {
    if depth > MAX_OMML_DEPTH {
        out.push('…');
        return;
    }
    match node.tag_name().name() {
        "oMathPara" | "oMath" | "e" | "num" | "den" | "sub" | "sup" | "deg" | "lim" | "fName" => {
            render_text_children(node, depth, out);
        }
        "r" => {
            out.push_str(&collect_run_text(node));
        }
        "f" => {
            out.push('(');
            if let Some(num) = child_by_name(node, "num") {
                render_text_children(num, depth + 1, out);
            }
            out.push_str(")/(");
            if let Some(den) = child_by_name(node, "den") {
                render_text_children(den, depth + 1, out);
            }
            out.push(')');
        }
        "sSup" => {
            if let Some(base) = child_by_name(node, "e") {
                render_text_children(base, depth + 1, out);
            }
            out.push('^');
            if let Some(sup) = child_by_name(node, "sup") {
                render_text_children(sup, depth + 1, out);
            }
        }
        "sSub" => {
            if let Some(base) = child_by_name(node, "e") {
                render_text_children(base, depth + 1, out);
            }
            out.push('_');
            if let Some(sub) = child_by_name(node, "sub") {
                render_text_children(sub, depth + 1, out);
            }
        }
        "sSubSup" => {
            if let Some(base) = child_by_name(node, "e") {
                render_text_children(base, depth + 1, out);
            }
            out.push('_');
            if let Some(sub) = child_by_name(node, "sub") {
                render_text_children(sub, depth + 1, out);
            }
            out.push('^');
            if let Some(sup) = child_by_name(node, "sup") {
                render_text_children(sup, depth + 1, out);
            }
        }
        "rad" => {
            out.push_str("√(");
            if let Some(base) = child_by_name(node, "e") {
                render_text_children(base, depth + 1, out);
            }
            out.push(')');
        }
        "nary" => {
            let chr = omml_val(node, "naryPr", "chr").unwrap_or("∫");
            out.push_str(chr);
            if let Some(sub) = child_by_name(node, "sub") {
                let mut s = String::new();
                render_text_children(sub, depth + 1, &mut s);
                if !s.trim().is_empty() {
                    out.push('_');
                    out.push_str(s.trim());
                }
            }
            if let Some(sup) = child_by_name(node, "sup") {
                let mut s = String::new();
                render_text_children(sup, depth + 1, &mut s);
                if !s.trim().is_empty() {
                    out.push('^');
                    out.push_str(s.trim());
                }
            }
            out.push(' ');
            if let Some(base) = child_by_name(node, "e") {
                render_text_children(base, depth + 1, out);
            }
        }
        "d" => {
            let beg = omml_val(node, "dPr", "begChr").unwrap_or("(");
            let end = omml_val(node, "dPr", "endChr").unwrap_or(")");
            let sep = omml_val(node, "dPr", "sepChr").unwrap_or(",");
            out.push_str(beg);
            let elems: Vec<_> = node
                .children()
                .filter(|n| n.is_element() && n.tag_name().name() == "e")
                .collect();
            for (i, elem) in elems.into_iter().enumerate() {
                if i > 0 {
                    out.push_str(sep);
                }
                render_text_children(elem, depth + 1, out);
            }
            out.push_str(end);
        }
        "m" => {
            out.push('[');
            let rows: Vec<_> = node
                .children()
                .filter(|n| n.is_element() && n.tag_name().name() == "mr")
                .collect();
            for (ri, mr) in rows.into_iter().enumerate() {
                if ri > 0 {
                    out.push_str("; ");
                }
                let cells: Vec<_> = mr
                    .children()
                    .filter(|n| n.is_element() && n.tag_name().name() == "e")
                    .collect();
                for (ci, cell) in cells.into_iter().enumerate() {
                    if ci > 0 {
                        out.push_str(", ");
                    }
                    render_text_children(cell, depth + 1, out);
                }
            }
            out.push(']');
        }
        name if name.ends_with("Pr") => {}
        _ => render_text_children(node, depth, out),
    }
}
