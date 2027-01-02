// SPDX-License-Identifier: MIT OR Apache-2.0

//! DrawingML Chart (`c:chartSpace`) parser and deterministic Strict-CSP SVG / HTML5 renderer.
//!
//! Supports the most common business and electronic-filing chart types:
//! - Column & Bar charts (`c:barChart`, `c:bar3DChart`)
//! - Line charts (`c:lineChart`, `c:line3DChart`)
//! - Pie & Doughnut charts (`c:pieChart`, `c:pie3DChart`, `c:doughnutChart`)
//!
//! Unsupported chart types return `Ok(None)` so callers preserve explicit unrendered-object
//! disclosure notices (`UnrenderedObjectNotice`). All emitted SVG uses pure geometric primitives
//! (`<rect>`, `<line>`, `<polyline>`, `<circle>`, `<path>`, `<text>`) with zero inline `style=""`
//! attributes and zero script/event attributes.

use std::collections::BTreeMap;
use std::f64::consts::PI;
use std::fmt::Write as _;

use crate::{
    error::OoxmlError,
    opc::{OpcLimits, decode_xml_strict, parse_roxml_bounded_with_depth, scan_xml_lexical_risks},
    render::escape_html,
};

/// Maximum series extracted per DrawingML chart.
pub const MAX_CHART_SERIES: usize = 16;

/// Maximum data points extracted per series.
pub const MAX_CHART_POINTS: usize = 128;

/// High-contrast, print-friendly palette for chart series / slices.
const CHART_PALETTE: &[&str] = &[
    "#2563eb", "#dc2626", "#16a34a", "#d97706", "#7c3aed", "#0891b2", "#db2777", "#475569",
];

/// Supported DrawingML chart kinds.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChartKind {
    /// Vertical column chart (`barDir="col"`).
    Column,
    /// Horizontal bar chart (`barDir="bar"`).
    Bar,
    /// Line chart (`c:lineChart` / `c:line3DChart`).
    Line,
    /// Pie or doughnut chart (`c:pieChart` / `c:pie3DChart` / `c:doughnutChart`).
    Pie,
}

impl ChartKind {
    /// Short Japanese/readable label for HTML figure captions.
    pub const fn label(self) -> &'static str {
        match self {
            Self::Column => "縦棒グラフ",
            Self::Bar => "横棒グラフ",
            Self::Line => "折れ線グラフ",
            Self::Pie => "円グラフ",
        }
    }
}

/// A single data series extracted from a DrawingML chart.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq)]
pub struct ChartSeries {
    /// Series display name (or synthesized fallback `Series N`).
    pub name: String,
    /// Numeric values aligned with [`ChartData::categories`].
    pub values: Vec<f64>,
}

/// Parsed DrawingML chart model ready for SVG or HTML rendering.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq)]
pub struct ChartData {
    /// Chart title extracted from `c:title`, if present.
    pub title: Option<String>,
    /// Detected chart kind.
    pub kind: ChartKind,
    /// Category labels along the primary axis / slices.
    pub categories: Vec<String>,
    /// Extracted numeric series.
    pub series: Vec<ChartSeries>,
}

/// Parses raw OOXML chart XML bytes (`ppt/charts/chart*.xml`, `word/charts/chart*.xml`, etc.).
///
/// Returns `Ok(None)` when the chart uses an unsupported chart type or contains no cached numeric
/// values, allowing the caller to fall back to an explicit unrendered-object notice.
pub fn parse_drawingml_chart(
    xml_bytes: &[u8],
    limits: &OpcLimits,
) -> Result<Option<ChartData>, OoxmlError> {
    let xml = decode_xml_strict(xml_bytes)?;
    let risks = scan_xml_lexical_risks(&xml);
    if !risks.is_empty() {
        return Err(OoxmlError::XmlParse(format!(
            "DrawingML chart rejected due to XML lexical security risk: {}",
            risks[0].detail
        )));
    }
    let doc = parse_roxml_bounded_with_depth(&xml, limits.max_xml_nodes, limits.max_xml_depth)?;

    let Some(chart_node) = doc
        .descendants()
        .find(|n| n.is_element() && n.tag_name().name() == "chart")
    else {
        return Ok(None);
    };

    let title = extract_chart_title(chart_node);

    let Some(plot_area) = chart_node
        .children()
        .find(|n| n.is_element() && n.tag_name().name() == "plotArea")
    else {
        return Ok(None);
    };

    let mut kind_and_node: Option<(ChartKind, roxmltree::Node<'_, '_>)> = None;
    for child in plot_area.children().filter(|n| n.is_element()) {
        match child.tag_name().name() {
            "barChart" | "bar3DChart" => {
                let dir = child
                    .children()
                    .find(|n| n.is_element() && n.tag_name().name() == "barDir")
                    .and_then(|n| n.attribute("val"))
                    .unwrap_or("col");
                let kind = if dir == "bar" {
                    ChartKind::Bar
                } else {
                    ChartKind::Column
                };
                kind_and_node = Some((kind, child));
                break;
            }
            "lineChart" | "line3DChart" => {
                kind_and_node = Some((ChartKind::Line, child));
                break;
            }
            "pieChart" | "pie3DChart" | "doughnutChart" => {
                kind_and_node = Some((ChartKind::Pie, child));
                break;
            }
            _ => {}
        }
    }

    let Some((kind, chart_elem)) = kind_and_node else {
        return Ok(None);
    };

    let mut categories: Vec<String> = Vec::new();
    let mut series: Vec<ChartSeries> = Vec::new();

    for (idx, ser) in chart_elem
        .children()
        .filter(|n| n.is_element() && n.tag_name().name() == "ser")
        .take(MAX_CHART_SERIES)
        .enumerate()
    {
        let name = extract_series_name(ser).unwrap_or_else(|| format!("系列 {}", idx + 1));
        if categories.is_empty() {
            categories = extract_indexed_strings(ser, "cat");
        }
        let values = extract_indexed_numbers(ser, "val");
        if !values.is_empty() {
            series.push(ChartSeries { name, values });
        }
    }

    if series.is_empty() {
        return Ok(None);
    }

    let max_len = series
        .iter()
        .map(|s| s.values.len())
        .max()
        .unwrap_or(0)
        .min(MAX_CHART_POINTS);
    if max_len == 0 {
        return Ok(None);
    }
    if categories.len() < max_len {
        for i in categories.len()..max_len {
            categories.push(format!("{}", i + 1));
        }
    } else {
        categories.truncate(max_len);
    }
    for s in &mut series {
        s.values.truncate(max_len);
    }

    Ok(Some(ChartData {
        title,
        kind,
        categories,
        series,
    }))
}

fn extract_chart_title(chart_node: roxmltree::Node<'_, '_>) -> Option<String> {
    let title_node = chart_node
        .children()
        .find(|n| n.is_element() && n.tag_name().name() == "title")?;
    let mut text = String::new();
    for desc in title_node.descendants() {
        if desc.is_element()
            && matches!(desc.tag_name().name(), "t" | "v")
            && let Some(t) = desc.text()
        {
            if !text.is_empty() {
                text.push(' ');
            }
            text.push_str(t.trim());
        }
    }
    let trimmed = text.trim();
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed.to_owned())
    }
}

fn extract_series_name(ser: roxmltree::Node<'_, '_>) -> Option<String> {
    let tx = ser
        .children()
        .find(|n| n.is_element() && n.tag_name().name() == "tx")?;
    for desc in tx.descendants() {
        if desc.is_element()
            && desc.tag_name().name() == "v"
            && let Some(t) = desc.text()
        {
            let trimmed = t.trim();
            if !trimmed.is_empty() {
                return Some(trimmed.to_owned());
            }
        }
    }
    None
}

fn extract_indexed_strings(ser: roxmltree::Node<'_, '_>, container: &str) -> Vec<String> {
    let Some(node) = ser
        .children()
        .find(|n| n.is_element() && n.tag_name().name() == container)
    else {
        return Vec::new();
    };
    let mut map: BTreeMap<usize, String> = BTreeMap::new();
    for pt in node
        .descendants()
        .filter(|n| n.is_element() && n.tag_name().name() == "pt")
        .take(MAX_CHART_POINTS)
    {
        let idx = pt
            .attribute("idx")
            .and_then(|v| v.parse::<usize>().ok())
            .unwrap_or(map.len());
        if idx >= MAX_CHART_POINTS {
            continue;
        }
        let val = pt
            .children()
            .find(|n| n.is_element() && n.tag_name().name() == "v")
            .and_then(|n| n.text())
            .unwrap_or("")
            .trim()
            .to_owned();
        map.insert(idx, val);
    }
    if map.is_empty() {
        return Vec::new();
    }
    let max_idx = map.keys().next_back().copied().unwrap_or(0);
    (0..=max_idx)
        .map(|i| map.remove(&i).unwrap_or_else(|| format!("{}", i + 1)))
        .collect()
}

fn extract_indexed_numbers(ser: roxmltree::Node<'_, '_>, container: &str) -> Vec<f64> {
    let Some(node) = ser
        .children()
        .find(|n| n.is_element() && n.tag_name().name() == container)
    else {
        return Vec::new();
    };
    let mut map: BTreeMap<usize, f64> = BTreeMap::new();
    for pt in node
        .descendants()
        .filter(|n| n.is_element() && n.tag_name().name() == "pt")
        .take(MAX_CHART_POINTS)
    {
        let idx = pt
            .attribute("idx")
            .and_then(|v| v.parse::<usize>().ok())
            .unwrap_or(map.len());
        if idx >= MAX_CHART_POINTS {
            continue;
        }
        let val = pt
            .children()
            .find(|n| n.is_element() && n.tag_name().name() == "v")
            .and_then(|n| n.text())
            .and_then(|s| s.trim().parse::<f64>().ok())
            .filter(|v| v.is_finite())
            .map(|v| v.clamp(-1e15, 1e15))
            .unwrap_or(0.0);
        map.insert(idx, val);
    }
    if map.is_empty() {
        return Vec::new();
    }
    let max_idx = map.keys().next_back().copied().unwrap_or(0);
    (0..=max_idx)
        .map(|i| map.get(&i).copied().unwrap_or(0.0))
        .collect()
}

/// Renders a [`ChartData`] as an embeddable Strict-CSP SVG `<g class="ooxml-chart">` fragment
/// bounded to `(x, y, w, h)`.
pub fn render_chart_svg_group(chart: &ChartData, x: f64, y: f64, w: f64, h: f64) -> String {
    let w = w.max(160.0);
    let h = h.max(120.0);
    let mut svg = String::new();
    svg.push_str("<g class=\"ooxml-chart\">");
    let _ = write!(
        svg,
        "<rect x=\"{x:.1}\" y=\"{y:.1}\" width=\"{w:.1}\" height=\"{h:.1}\" rx=\"4\" fill=\"#ffffff\" stroke=\"#cbd5e1\" stroke-width=\"1\"/>"
    );

    let mut top_y = y + 14.0;
    if let Some(title) = &chart.title {
        let tx = x + w / 2.0;
        let ty = y + 22.0;
        let _ = write!(
            svg,
            "<text x=\"{tx:.1}\" y=\"{ty:.1}\" text-anchor=\"middle\" font-size=\"13\" font-weight=\"700\" fill=\"#0f172a\" font-family=\"sans-serif\">{}</text>",
            escape_html(title)
        );
        top_y = y + 34.0;
    }

    let legend_h = 20.0;
    let plot_x = x + 48.0;
    let plot_y = top_y + 6.0;
    let plot_w = (w - 64.0).max(60.0);
    let plot_h = (h - (plot_y - y) - legend_h - 26.0).max(40.0);

    match chart.kind {
        ChartKind::Column => {
            render_column_chart_svg(chart, plot_x, plot_y, plot_w, plot_h, &mut svg)
        }
        ChartKind::Bar => render_bar_chart_svg(chart, plot_x, plot_y, plot_w, plot_h, &mut svg),
        ChartKind::Line => render_line_chart_svg(chart, plot_x, plot_y, plot_w, plot_h, &mut svg),
        ChartKind::Pie => render_pie_chart_svg(
            chart,
            x + 16.0,
            top_y,
            w - 32.0,
            h - (top_y - y) - legend_h - 8.0,
            &mut svg,
        ),
    }

    // Legend row at the bottom
    let legend_y = y + h - 10.0;
    let legend_items: Vec<(&str, &str)> = if chart.kind == ChartKind::Pie {
        chart
            .categories
            .iter()
            .enumerate()
            .take(8)
            .map(|(i, c)| (c.as_str(), CHART_PALETTE[i % CHART_PALETTE.len()]))
            .collect()
    } else {
        chart
            .series
            .iter()
            .enumerate()
            .take(8)
            .map(|(i, s)| (s.name.as_str(), CHART_PALETTE[i % CHART_PALETTE.len()]))
            .collect()
    };
    let item_step = (w - 24.0) / (legend_items.len().max(1) as f64);
    for (i, (label, color)) in legend_items.into_iter().enumerate() {
        let lx = x + 12.0 + (i as f64) * item_step;
        let ly = legend_y - 8.0;
        let _ = write!(
            svg,
            "<rect x=\"{lx:.1}\" y=\"{ly:.1}\" width=\"8\" height=\"8\" fill=\"{color}\"/>"
        );
        let tx = lx + 11.0;
        let short_label = truncate_label(label, 14);
        let _ = write!(
            svg,
            "<text x=\"{tx:.1}\" y=\"{legend_y:.1}\" font-size=\"9\" fill=\"#334155\" font-family=\"sans-serif\">{}</text>",
            escape_html(&short_label)
        );
    }

    svg.push_str("</g>");
    svg
}

/// Renders a standalone Strict-CSP `<svg>` document for a [`ChartData`].
pub fn render_chart_standalone_svg(chart: &ChartData, width: u32, height: u32) -> String {
    let w = width.max(240);
    let h = height.max(160);
    let title = chart.title.as_deref().unwrap_or(chart.kind.label());
    let inner = render_chart_svg_group(chart, 0.0, 0.0, f64::from(w), f64::from(h));
    format!(
        "<svg xmlns=\"http://www.w3.org/2000/svg\" viewBox=\"0 0 {w} {h}\" role=\"img\" aria-label=\"{}\">{inner}</svg>",
        escape_html(title)
    )
}

/// Renders a [`ChartData`] as an accessible, pure-HTML5 `<figure class="ooxml-chart">`
/// table suitable for Strict-CSP HTML5 rendering (passes `sanitize_form_html(strict)` with 0
/// stripped elements/attributes).
pub fn render_chart_html_figure(chart: &ChartData) -> String {
    let mut out = String::new();
    out.push_str("<figure class=\"ooxml-chart\">");
    let caption = match &chart.title {
        Some(t) => format!("{}（{}）", t, chart.kind.label()),
        None => chart.kind.label().to_owned(),
    };
    out.push_str("<figcaption class=\"ooxml-chart-caption\">");
    out.push_str(&escape_html(&caption));
    out.push_str("</figcaption>");
    out.push_str("<table class=\"ooxml-chart-table\"><thead><tr><th>項目</th>");
    for ser in &chart.series {
        out.push_str("<th>");
        out.push_str(&escape_html(&ser.name));
        out.push_str("</th>");
    }
    out.push_str("</tr></thead><tbody>");
    for (ci, cat) in chart.categories.iter().enumerate() {
        out.push_str("<tr><td>");
        out.push_str(&escape_html(cat));
        out.push_str("</td>");
        for ser in &chart.series {
            let val = ser.values.get(ci).copied().unwrap_or(0.0);
            out.push_str("<td class=\"ooxml-num\">");
            out.push_str(&escape_html(&format_chart_number(val)));
            out.push_str("</td>");
        }
        out.push_str("</tr>");
    }
    out.push_str("</tbody></table></figure>");
    out
}

fn value_bounds(chart: &ChartData) -> (f64, f64) {
    let mut min_v = 0.0_f64;
    let mut max_v = 0.0_f64;
    for ser in &chart.series {
        for &v in &ser.values {
            if v < min_v {
                min_v = v;
            }
            if v > max_v {
                max_v = v;
            }
        }
    }
    if (max_v - min_v).abs() < f64::EPSILON {
        max_v = min_v + 1.0;
    }
    (min_v, max_v)
}

fn draw_grid_and_y_axis(
    plot_x: f64,
    plot_y: f64,
    plot_w: f64,
    plot_h: f64,
    min_v: f64,
    max_v: f64,
    svg: &mut String,
) {
    let ticks = 4usize;
    for i in 0..=ticks {
        let frac = (i as f64) / (ticks as f64);
        let gy = plot_y + plot_h * (1.0 - frac);
        let val = min_v + (max_v - min_v) * frac;
        let x2 = plot_x + plot_w;
        let _ = write!(
            svg,
            "<line x1=\"{plot_x:.1}\" y1=\"{gy:.1}\" x2=\"{x2:.1}\" y2=\"{gy:.1}\" stroke=\"#e2e8f0\" stroke-width=\"1\"/>"
        );
        let lx = plot_x - 5.0;
        let ly = gy + 3.0;
        let _ = write!(
            svg,
            "<text x=\"{lx:.1}\" y=\"{ly:.1}\" text-anchor=\"end\" font-size=\"9\" fill=\"#64748b\" font-family=\"sans-serif\">{}</text>",
            escape_html(&format_chart_number(val))
        );
    }
    let y2 = plot_y + plot_h;
    let x2 = plot_x + plot_w;
    let _ = write!(
        svg,
        "<line x1=\"{plot_x:.1}\" y1=\"{plot_y:.1}\" x2=\"{plot_x:.1}\" y2=\"{y2:.1}\" stroke=\"#94a3b8\" stroke-width=\"1\"/>"
    );
    let _ = write!(
        svg,
        "<line x1=\"{plot_x:.1}\" y1=\"{y2:.1}\" x2=\"{x2:.1}\" y2=\"{y2:.1}\" stroke=\"#94a3b8\" stroke-width=\"1\"/>"
    );
}

fn render_column_chart_svg(
    chart: &ChartData,
    plot_x: f64,
    plot_y: f64,
    plot_w: f64,
    plot_h: f64,
    svg: &mut String,
) {
    let (min_v, max_v) = value_bounds(chart);
    draw_grid_and_y_axis(plot_x, plot_y, plot_w, plot_h, min_v, max_v, svg);

    let cat_count = chart.categories.len().max(1);
    let ser_count = chart.series.len().max(1);
    let group_w = plot_w / (cat_count as f64);
    let bar_w = ((group_w * 0.76) / (ser_count as f64)).max(3.0);
    let zero_y = plot_y + plot_h * (max_v / (max_v - min_v));

    for (ci, cat) in chart.categories.iter().enumerate() {
        let gx = plot_x + (ci as f64) * group_w + group_w * 0.12;
        for (si, ser) in chart.series.iter().enumerate() {
            let val = ser.values.get(ci).copied().unwrap_or(0.0);
            let vy = plot_y + plot_h * ((max_v - val) / (max_v - min_v));
            let bx = gx + (si as f64) * bar_w;
            let by = vy.min(zero_y);
            let bh = (vy - zero_y).abs().max(1.0);
            let color = CHART_PALETTE[si % CHART_PALETTE.len()];
            let _ = write!(
                svg,
                "<rect x=\"{bx:.1}\" y=\"{by:.1}\" width=\"{:.1}\" height=\"{bh:.1}\" fill=\"{color}\"/>",
                (bar_w - 1.0).max(2.0)
            );
        }
        let cx = plot_x + ((ci as f64) + 0.5) * group_w;
        let cy = plot_y + plot_h + 13.0;
        let _ = write!(
            svg,
            "<text x=\"{cx:.1}\" y=\"{cy:.1}\" text-anchor=\"middle\" font-size=\"9\" fill=\"#334155\" font-family=\"sans-serif\">{}</text>",
            escape_html(&truncate_label(cat, 10))
        );
    }
}

fn render_bar_chart_svg(
    chart: &ChartData,
    plot_x: f64,
    plot_y: f64,
    plot_w: f64,
    plot_h: f64,
    svg: &mut String,
) {
    let (min_v, max_v) = value_bounds(chart);
    let y2 = plot_y + plot_h;
    let x2 = plot_x + plot_w;
    let _ = write!(
        svg,
        "<line x1=\"{plot_x:.1}\" y1=\"{plot_y:.1}\" x2=\"{plot_x:.1}\" y2=\"{y2:.1}\" stroke=\"#94a3b8\" stroke-width=\"1\"/>"
    );
    let _ = write!(
        svg,
        "<line x1=\"{plot_x:.1}\" y1=\"{y2:.1}\" x2=\"{x2:.1}\" y2=\"{y2:.1}\" stroke=\"#94a3b8\" stroke-width=\"1\"/>"
    );

    let cat_count = chart.categories.len().max(1);
    let ser_count = chart.series.len().max(1);
    let group_h = plot_h / (cat_count as f64);
    let bar_h = ((group_h * 0.76) / (ser_count as f64)).max(3.0);
    let zero_x = plot_x + plot_w * (-min_v / (max_v - min_v));

    for (ci, cat) in chart.categories.iter().enumerate() {
        let gy = plot_y + (ci as f64) * group_h + group_h * 0.12;
        for (si, ser) in chart.series.iter().enumerate() {
            let val = ser.values.get(ci).copied().unwrap_or(0.0);
            let vx = plot_x + plot_w * ((val - min_v) / (max_v - min_v));
            let bx = vx.min(zero_x);
            let bw = (vx - zero_x).abs().max(1.0);
            let by = gy + (si as f64) * bar_h;
            let color = CHART_PALETTE[si % CHART_PALETTE.len()];
            let _ = write!(
                svg,
                "<rect x=\"{bx:.1}\" y=\"{by:.1}\" width=\"{bw:.1}\" height=\"{:.1}\" fill=\"{color}\"/>",
                (bar_h - 1.0).max(2.0)
            );
        }
        let lx = plot_x - 5.0;
        let ly = plot_y + ((ci as f64) + 0.5) * group_h + 3.0;
        let _ = write!(
            svg,
            "<text x=\"{lx:.1}\" y=\"{ly:.1}\" text-anchor=\"end\" font-size=\"9\" fill=\"#334155\" font-family=\"sans-serif\">{}</text>",
            escape_html(&truncate_label(cat, 8))
        );
    }
}

fn render_line_chart_svg(
    chart: &ChartData,
    plot_x: f64,
    plot_y: f64,
    plot_w: f64,
    plot_h: f64,
    svg: &mut String,
) {
    let (min_v, max_v) = value_bounds(chart);
    draw_grid_and_y_axis(plot_x, plot_y, plot_w, plot_h, min_v, max_v, svg);

    let cat_count = chart.categories.len().max(1);
    let step_x = if cat_count > 1 {
        plot_w / ((cat_count - 1) as f64)
    } else {
        0.0
    };

    for (ci, cat) in chart.categories.iter().enumerate() {
        let cx = if cat_count > 1 {
            plot_x + (ci as f64) * step_x
        } else {
            plot_x + plot_w / 2.0
        };
        let cy = plot_y + plot_h + 13.0;
        let _ = write!(
            svg,
            "<text x=\"{cx:.1}\" y=\"{cy:.1}\" text-anchor=\"middle\" font-size=\"9\" fill=\"#334155\" font-family=\"sans-serif\">{}</text>",
            escape_html(&truncate_label(cat, 10))
        );
    }

    for (si, ser) in chart.series.iter().enumerate() {
        let color = CHART_PALETTE[si % CHART_PALETTE.len()];
        let mut pts = String::new();
        let mut coords: Vec<(f64, f64)> = Vec::new();
        for (ci, &val) in ser.values.iter().enumerate() {
            let px = if cat_count > 1 {
                plot_x + (ci as f64) * step_x
            } else {
                plot_x + plot_w / 2.0
            };
            let py = plot_y + plot_h * ((max_v - val) / (max_v - min_v));
            if !pts.is_empty() {
                pts.push(' ');
            }
            let _ = write!(pts, "{px:.1},{py:.1}");
            coords.push((px, py));
        }
        if coords.len() >= 2 {
            let _ = write!(
                svg,
                "<polyline points=\"{pts}\" fill=\"none\" stroke=\"{color}\" stroke-width=\"2\"/>"
            );
        }
        for (px, py) in coords {
            let _ = write!(
                svg,
                "<circle cx=\"{px:.1}\" cy=\"{py:.1}\" r=\"3\" fill=\"{color}\"/>"
            );
        }
    }
}

fn render_pie_chart_svg(
    chart: &ChartData,
    area_x: f64,
    area_y: f64,
    area_w: f64,
    area_h: f64,
    svg: &mut String,
) {
    let Some(first) = chart.series.first() else {
        return;
    };
    let positive: Vec<(usize, f64)> = first
        .values
        .iter()
        .enumerate()
        .map(|(i, &v)| (i, v.max(0.0)))
        .filter(|(_, v)| *v > 0.0)
        .collect();
    let total: f64 = positive.iter().map(|(_, v)| *v).sum();
    if total <= 0.0 {
        return;
    }

    let cx = area_x + area_w / 2.0;
    let cy = area_y + area_h / 2.0;
    let r = (area_w.min(area_h) * 0.42).max(20.0);

    if positive.len() == 1 {
        let color = CHART_PALETTE[positive[0].0 % CHART_PALETTE.len()];
        let _ = write!(
            svg,
            "<circle cx=\"{cx:.1}\" cy=\"{cy:.1}\" r=\"{r:.1}\" fill=\"{color}\" stroke=\"#ffffff\" stroke-width=\"1\"/>"
        );
        return;
    }

    let mut angle = -PI / 2.0;
    for (idx, val) in positive {
        let sweep = (val / total) * 2.0 * PI;
        let next = angle + sweep;
        let x1 = cx + r * angle.cos();
        let y1 = cy + r * angle.sin();
        let x2 = cx + r * next.cos();
        let y2 = cy + r * next.sin();
        let large_arc = if sweep > PI { 1 } else { 0 };
        let color = CHART_PALETTE[idx % CHART_PALETTE.len()];
        let _ = write!(
            svg,
            "<path d=\"M {cx:.1} {cy:.1} L {x1:.1} {y1:.1} A {r:.1} {r:.1} 0 {large_arc} 1 {x2:.1} {y2:.1} Z\" fill=\"{color}\" stroke=\"#ffffff\" stroke-width=\"1\"/>"
        );
        angle = next;
    }
}

fn format_chart_number(v: f64) -> String {
    if (v - v.round()).abs() < 1e-6 && v.abs() < 1e12 {
        format!("{}", v.round() as i64)
    } else {
        format!("{v:.2}")
    }
}

fn truncate_label(input: &str, max_chars: usize) -> String {
    let mut iter = input.chars();
    let collected: String = iter.by_ref().take(max_chars).collect();
    if iter.next().is_some() {
        format!("{collected}…")
    } else {
        collected
    }
}
