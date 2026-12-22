// SPDX-License-Identifier: MIT OR Apache-2.0

//! Reader and North-up SVG parcel boundary visualizer for MOJ cadastral map XML
//! (法務省 登記所備付地図 XML).

use std::{collections::BTreeMap, fmt::Write as _};

use roxmltree::Node;

use crate::{
    error::GovXmlError,
    ir::{DocKind, GovDocument, KeyValue, TableSection},
    xml_util::{ParsedXml, PreparedXml, escape_xml, looks_like_xml, sniff_head, truncate_chars},
};

const MAX_POINTS: usize = 20_000;
const MAX_CURVES: usize = 20_000;
const MAX_SURFACES: usize = 2_000;
const MAX_LABELS: usize = 150;
const MAX_PARCEL_ROWS: usize = 500;

/// Return true if bytes appear to be an MOJ cadastral map XML (`登記所備付地図 XML`).
pub fn is_moj_map_xml(data: &[u8]) -> bool {
    if !looks_like_xml(data) {
        return false;
    }
    let head = sniff_head(data, 4096);
    if head.contains("http://www.moj.go.jp/MINJI/tizu") {
        return true;
    }
    head.contains("<地図")
        && (head.contains("<空間属性")
            || head.contains("<主題属性")
            || head.contains("GM_Point")
            || head.contains("GM_Surface"))
}

/// Inspect a standalone MOJ cadastral map XML document into a [`GovDocument`].
pub fn inspect(data: &[u8]) -> Result<GovDocument, GovXmlError> {
    let prepared = PreparedXml::from_bytes(data)?;
    let parsed = prepared.parse(data)?;
    inspect_parsed(&parsed)
}

pub(crate) fn inspect_parsed(parsed: &ParsedXml<'_>) -> Result<GovDocument, GovXmlError> {
    let root = parsed.root();
    let mut metadata = Vec::new();
    let mut coord_system = String::new();
    let mut map_name = String::new();

    for (tag, label) in [
        ("地図名", "地図名"),
        ("市区町村名", "市区町村名"),
        ("市区町村コード", "市区町村コード"),
        ("座標系", "座標系"),
        ("測地系判別", "測地系判別"),
        ("図郭名", "図郭名"),
        ("地図番号", "地図番号"),
        ("縮尺分母", "縮尺分母"),
    ] {
        if let Some(val) = find_descendant_text(root, tag)
            && !val.is_empty()
        {
            if tag == "座標系" {
                coord_system = val.clone();
            } else if tag == "地図名" {
                map_name = val.clone();
            }
            metadata.push(KeyValue {
                label: label.to_owned(),
                value: val,
            });
        }
    }

    let is_arbitrary_coord = coord_system.contains("任意");

    // 1. Parse <空間属性> geometry (bounded)
    let mut points: BTreeMap<String, (f64, f64)> = BTreeMap::new();
    let mut curves: BTreeMap<String, Vec<(f64, f64)>> = BTreeMap::new();
    let mut surfaces: BTreeMap<String, Vec<(f64, f64)>> = BTreeMap::new();

    if let Some(spatial) = find_child_local(root, "空間属性") {
        // First pass: GM_Point
        for n in spatial.descendants().filter(Node::is_element) {
            if n.tag_name().name() == "GM_Point" {
                if points.len() >= MAX_POINTS {
                    break;
                }
                if let Some(id) = n.attribute("id")
                    && let Some(pt) = extract_xy(n)
                {
                    points.insert(id.to_owned(), pt);
                }
            }
        }

        // Second pass: GM_Curve
        for n in spatial.descendants().filter(Node::is_element) {
            if n.tag_name().name() == "GM_Curve" {
                if curves.len() >= MAX_CURVES {
                    break;
                }
                if let Some(id) = n.attribute("id") {
                    let pts = extract_curve_points(n, &points);
                    if !pts.is_empty() {
                        curves.insert(id.to_owned(), pts);
                    }
                }
            }
        }

        // Third pass: GM_Surface exterior rings
        for n in spatial.descendants().filter(Node::is_element) {
            if n.tag_name().name() == "GM_Surface" {
                if surfaces.len() >= MAX_SURFACES {
                    break;
                }
                if let Some(id) = n.attribute("id") {
                    let ring = extract_surface_ring(n, &curves, &points);
                    if ring.len() >= 3 {
                        surfaces.insert(id.to_owned(), ring);
                    }
                }
            }
        }
    }

    // 2. Parse <主題属性> <筆> parcels
    let mut parcel_rows = Vec::new();
    let mut polygons: Vec<(String, Vec<(f64, f64)>)> = Vec::new();
    let mut total_parcels = 0usize;

    if let Some(theme) = find_child_local(root, "主題属性") {
        for n in theme.descendants().filter(Node::is_element) {
            if n.tag_name().name() != "筆" {
                continue;
            }
            total_parcels += 1;
            let parcel_id = n.attribute("id").unwrap_or("").to_owned();
            let oaza = find_child_text(n, "大字名").unwrap_or_default();
            let chome = find_child_text(n, "丁目名").unwrap_or_default();
            let koaza = find_child_text(n, "小字名").unwrap_or_default();
            let loc = [oaza, chome, koaza]
                .into_iter()
                .filter(|s| !s.is_empty())
                .collect::<Vec<_>>()
                .join(" ");
            let chiban = find_child_text(n, "地番").unwrap_or_default();
            let accuracy = find_child_text(n, "精度区分").unwrap_or_default();
            let coord_type = find_child_text(n, "座標値種別").unwrap_or_default();
            let shape_ref = find_child_local(n, "形状").and_then(|s| s.attribute("idref"));

            let ring = shape_ref.and_then(|r| surfaces.get(r));
            let (vertex_count, area_str) = if let Some(pts) = ring {
                if polygons.len() < MAX_SURFACES {
                    let label = if chiban.is_empty() {
                        parcel_id.clone()
                    } else {
                        chiban.clone()
                    };
                    polygons.push((label, pts.clone()));
                }
                let area_display = if is_arbitrary_coord {
                    "-".to_owned()
                } else {
                    let area = shoelace_area(pts);
                    if area > 0.0 && area.is_finite() {
                        format!("{area:.2}")
                    } else {
                        "-".to_owned()
                    }
                };
                (pts.len().to_string(), area_display)
            } else {
                ("-".to_owned(), "-".to_owned())
            };

            if parcel_rows.len() < MAX_PARCEL_ROWS {
                parcel_rows.push(vec![
                    parcel_id,
                    if loc.is_empty() { "-".to_owned() } else { loc },
                    if chiban.is_empty() {
                        "-".to_owned()
                    } else {
                        chiban
                    },
                    if accuracy.is_empty() {
                        "-".to_owned()
                    } else {
                        accuracy
                    },
                    if coord_type.is_empty() {
                        "-".to_owned()
                    } else {
                        coord_type
                    },
                    vertex_count,
                    area_str,
                ]);
            }
        }
    }

    metadata.push(KeyValue {
        label: "筆数".to_owned(),
        value: total_parcels.to_string(),
    });
    metadata.push(KeyValue {
        label: "空間要素数".to_owned(),
        value: format!(
            "点 {} / 線 {} / 面 {}",
            points.len(),
            curves.len(),
            surfaces.len()
        ),
    });

    let mut sections = Vec::new();
    if !parcel_rows.is_empty() {
        sections.push(TableSection {
            title: "筆一覧".to_owned(),
            headers: vec![
                "筆ID".to_owned(),
                "大字・丁目・小字".to_owned(),
                "地番".to_owned(),
                "精度区分".to_owned(),
                "座標値種別".to_owned(),
                "頂点数".to_owned(),
                "概算面積 (㎡)".to_owned(),
            ],
            rows: parcel_rows,
        });
    }

    let title = if map_name.is_empty() {
        "登記所備付地図 XML".to_owned()
    } else {
        map_name
    };

    let mut diagnostics = Vec::new();
    if total_parcels > MAX_PARCEL_ROWS {
        diagnostics.push(format!(
            "筆一覧は先頭 {MAX_PARCEL_ROWS} 件のみ表示しています（全 {total_parcels} 件）。"
        ));
    }
    if is_arbitrary_coord {
        diagnostics.push("任意座標系のため概算面積の算出を省略しています。".to_owned());
    }

    let preview_svg = if polygons.is_empty() {
        diagnostics.push(
            "有効な筆ポリゴン（GM_Surface）が含まれないため地図SVGは生成されませんでした。"
                .to_owned(),
        );
        None
    } else {
        Some(render_cadastral_svg(
            &title,
            &coord_system,
            total_parcels,
            &polygons,
            !is_arbitrary_coord,
        ))
    };

    let signatures = parsed.signatures();

    Ok(GovDocument {
        kind: DocKind::MojCadastralMap,
        format_id: Some("moj-cadastral-map".into()),
        title,
        root_element: root.tag_name().name().to_owned(),
        namespace: root.default_namespace().map(str::to_owned),
        stylesheet_href: parsed.stylesheet_href.map(str::to_owned),
        metadata,
        sections,
        fields: Vec::new(),
        signatures,
        package_entries: Vec::new(),
        preview_svg,
        diagnostics,
    })
}

fn find_child_local<'a, 'i>(parent: Node<'a, 'i>, local: &str) -> Option<Node<'a, 'i>> {
    parent
        .children()
        .find(|n| n.is_element() && n.tag_name().name() == local)
}

fn find_child_text(parent: Node<'_, '_>, local: &str) -> Option<String> {
    find_child_local(parent, local).and_then(|n| n.text().map(|t| t.trim().to_owned()))
}

fn find_descendant_text(parent: Node<'_, '_>, local: &str) -> Option<String> {
    parent
        .descendants()
        .find(|n| n.is_element() && n.tag_name().name() == local)
        .and_then(|n| n.text().map(|t| t.trim().to_owned()))
}

/// Extract surveying `(X=North, Y=East)` coordinates from a `GM_Point` or `DirectPosition` subtree.
fn extract_xy(node: Node<'_, '_>) -> Option<(f64, f64)> {
    let x_str = node
        .descendants()
        .find(|n| n.is_element() && n.tag_name().name() == "X")
        .and_then(|n| n.text())?;
    let y_str = node
        .descendants()
        .find(|n| n.is_element() && n.tag_name().name() == "Y")
        .and_then(|n| n.text())?;
    let x = x_str.trim().parse::<f64>().ok()?;
    let y = y_str.trim().parse::<f64>().ok()?;
    if x.is_finite() && y.is_finite() {
        Some((x, y))
    } else {
        None
    }
}

fn extract_curve_points(
    curve_node: Node<'_, '_>,
    points: &BTreeMap<String, (f64, f64)>,
) -> Vec<(f64, f64)> {
    let mut pts = Vec::new();
    for n in curve_node.descendants().filter(Node::is_element) {
        match n.tag_name().name() {
            "GM_PointRef" => {
                if let Some(idref) = n.attribute("idref")
                    && let Some(&pt) = points.get(idref)
                {
                    push_dedup(&mut pts, pt);
                }
            }
            "GM_Position.direct" | "DirectPosition" => {
                if let Some(pt) = extract_xy(n) {
                    push_dedup(&mut pts, pt);
                }
            }
            _ => {}
        }
    }
    pts
}

fn extract_surface_ring(
    surface_node: Node<'_, '_>,
    curves: &BTreeMap<String, Vec<(f64, f64)>>,
    points: &BTreeMap<String, (f64, f64)>,
) -> Vec<(f64, f64)> {
    let mut segments: Vec<Vec<(f64, f64)>> = Vec::new();

    // Prefer exterior boundary when present.
    let scope = surface_node
        .descendants()
        .find(|n| n.is_element() && n.tag_name().name() == "GM_SurfaceBoundary.exterior")
        .unwrap_or(surface_node);

    for n in scope.descendants().filter(Node::is_element) {
        if n.tag_name().name() == "GM_CompositeCurve.generator"
            && let Some(idref) = n.attribute("idref")
            && let Some(seg) = curves.get(idref)
            && !seg.is_empty()
        {
            segments.push(seg.clone());
        }
    }

    if segments.is_empty() {
        // Fallback: inline point refs or direct positions inside the surface boundary.
        let inline = extract_curve_points(scope, points);
        if inline.len() >= 3 {
            return strip_closing_vertex(inline);
        }
        return Vec::new();
    }

    // Stitch curve segments in order, reversing a segment when its end matches the current tail better.
    let mut ring: Vec<(f64, f64)> = Vec::new();
    let mut remaining = segments;
    let first = remaining.remove(0);
    for pt in first {
        push_dedup(&mut ring, pt);
    }

    while !remaining.is_empty() {
        let tail = ring.last().copied().unwrap_or((0.0, 0.0));
        let mut best_idx = 0usize;
        let mut best_rev = false;
        let mut best_dist = f64::INFINITY;

        for (idx, seg) in remaining.iter().enumerate() {
            if let (Some(&s_start), Some(&s_end)) = (seg.first(), seg.last()) {
                let d_start = dist_sq(tail, s_start);
                let d_end = dist_sq(tail, s_end);
                if d_start < best_dist {
                    best_dist = d_start;
                    best_idx = idx;
                    best_rev = false;
                }
                if d_end < best_dist {
                    best_dist = d_end;
                    best_idx = idx;
                    best_rev = true;
                }
            }
        }

        let mut next_seg = remaining.remove(best_idx);
        if best_rev {
            next_seg.reverse();
        }
        for pt in next_seg {
            push_dedup(&mut ring, pt);
        }
    }

    strip_closing_vertex(ring)
}

fn dist_sq(a: (f64, f64), b: (f64, f64)) -> f64 {
    let dx = a.0 - b.0;
    let dy = a.1 - b.1;
    dx * dx + dy * dy
}

fn push_dedup(pts: &mut Vec<(f64, f64)>, pt: (f64, f64)) {
    if let Some(&last) = pts.last()
        && dist_sq(last, pt) < 1e-12
    {
        return;
    }
    pts.push(pt);
}

fn strip_closing_vertex(mut ring: Vec<(f64, f64)>) -> Vec<(f64, f64)> {
    if ring.len() >= 2
        && let (Some(&first), Some(&last)) = (ring.first(), ring.last())
        && dist_sq(first, last) < 1e-12
    {
        ring.pop();
    }
    ring
}

/// Planar shoelace area (`|Σ(x_i y_{i+1} - x_{i+1} y_i)| / 2`).
fn shoelace_area(ring: &[(f64, f64)]) -> f64 {
    if ring.len() < 3 {
        return 0.0;
    }
    let mut sum = 0.0;
    let n = ring.len();
    for i in 0..n {
        let (x1, y1) = ring[i];
        let (x2, y2) = ring[(i + 1) % n];
        sum += x1 * y2 - x2 * y1;
    }
    (sum * 0.5).abs()
}

fn polygon_centroid(ring: &[(f64, f64)]) -> (f64, f64) {
    let n = ring.len();
    if n == 0 {
        return (0.0, 0.0);
    }
    let mut area2 = 0.0;
    let mut cx = 0.0;
    let mut cy = 0.0;
    for i in 0..n {
        let (x1, y1) = ring[i];
        let (x2, y2) = ring[(i + 1) % n];
        let cross = x1 * y2 - x2 * y1;
        area2 += cross;
        cx += (x1 + x2) * cross;
        cy += (y1 + y2) * cross;
    }
    if area2.abs() < 1e-9 {
        let sx: f64 = ring.iter().map(|p| p.0).sum();
        let sy: f64 = ring.iter().map(|p| p.1).sum();
        return (sx / n as f64, sy / n as f64);
    }
    let denom = 3.0 * area2;
    (cx / denom, cy / denom)
}

/// Render a North-up SVG parcel boundary map (`screen_x = Y`, `screen_y = -X`).
fn render_cadastral_svg(
    title: &str,
    coord_system: &str,
    total_parcels: usize,
    polygons: &[(String, Vec<(f64, f64)>)],
    show_metric_scale: bool,
) -> String {
    let width = 800.0_f64;
    let height = 520.0_f64;
    let map_left = 24.0_f64;
    let map_top = 58.0_f64;
    let map_w = 752.0_f64;
    let map_h = 426.0_f64;

    // Japanese surveying coordinates: X = North, Y = East.
    let mut min_sx = f64::INFINITY;
    let mut max_sx = f64::NEG_INFINITY;
    let mut min_sy = f64::INFINITY;
    let mut max_sy = f64::NEG_INFINITY;

    for (_, ring) in polygons {
        for &(north_x, east_y) in ring {
            let sx = east_y;
            let sy = -north_x;
            min_sx = min_sx.min(sx);
            max_sx = max_sx.max(sx);
            min_sy = min_sy.min(sy);
            max_sy = max_sy.max(sy);
        }
    }

    let span_x = (max_sx - min_sx).max(1e-6);
    let span_y = (max_sy - min_sy).max(1e-6);
    let pad = 20.0_f64;
    let scale = ((map_w - 2.0 * pad) / span_x).min((map_h - 2.0 * pad) / span_y);
    let drawn_w = span_x * scale;
    let drawn_h = span_y * scale;
    let off_x = map_left + (map_w - drawn_w) * 0.5;
    let off_y = map_top + (map_h - drawn_h) * 0.5;

    let to_svg = |north_x: f64, east_y: f64| -> (f64, f64) {
        let sx = east_y;
        let sy = -north_x;
        (off_x + (sx - min_sx) * scale, off_y + (sy - min_sy) * scale)
    };

    let mut svg = String::new();
    let _ = writeln!(
        svg,
        r#"<svg xmlns="http://www.w3.org/2000/svg" width="{width:.0}" height="{height:.0}" viewBox="0 0 {width:.0} {height:.0}" role="img">"#
    );
    let _ = writeln!(svg, "<title>{}</title>", escape_xml(title));
    let _ = writeln!(
        svg,
        r##"<rect width="{width:.0}" height="{height:.0}" fill="#f8fafc"/>"##
    );
    let _ = writeln!(
        svg,
        r##"<rect width="{width:.0}" height="44" fill="#0f172a"/>"##
    );
    let _ = writeln!(
        svg,
        r##"<text x="20" y="27" fill="#f8fafc" font-family="sans-serif" font-size="14" font-weight="bold">{}</text>"##,
        escape_xml(&truncate_chars(title, 38))
    );

    let badge = if coord_system.is_empty() {
        format!("{total_parcels}筆")
    } else {
        format!("{} / {total_parcels}筆", truncate_chars(coord_system, 12))
    };
    let _ = writeln!(
        svg,
        r##"<rect x="576" y="10" width="204" height="24" rx="12" fill="#1d4ed8"/>"##
    );
    let _ = writeln!(
        svg,
        r##"<text x="678" y="26" text-anchor="middle" fill="#ffffff" font-family="sans-serif" font-size="11" font-weight="bold">{}</text>"##,
        escape_xml(&badge)
    );

    // Map canvas frame
    let _ = writeln!(
        svg,
        r##"<rect x="{map_left:.0}" y="{map_top:.0}" width="{map_w:.0}" height="{map_h:.0}" rx="4" fill="#ffffff" stroke="#cbd5e1" stroke-width="1"/>"##
    );

    // Parcel polygons
    for (_, ring) in polygons {
        let mut pts_attr = String::new();
        for (i, &(nx, ey)) in ring.iter().enumerate() {
            let (px, py) = to_svg(nx, ey);
            if i > 0 {
                pts_attr.push(' ');
            }
            let _ = write!(pts_attr, "{px:.1},{py:.1}");
        }
        let _ = writeln!(
            svg,
            r##"<polygon points="{pts_attr}" fill="#eff6ff" stroke="#1d4ed8" stroke-width="1.2"/>"##
        );
    }

    // Parcel centroid labels (capped to prevent clutter)
    for (label, ring) in polygons.iter().take(MAX_LABELS) {
        if label.is_empty() {
            continue;
        }
        let (cx_n, cy_e) = polygon_centroid(ring);
        let (lx, ly) = to_svg(cx_n, cy_e);
        let _ = writeln!(
            svg,
            r##"<text x="{lx:.1}" y="{ly:.1}" text-anchor="middle" dominant-baseline="central" fill="#1e3a8a" font-family="sans-serif" font-size="10">{}</text>"##,
            escape_xml(&truncate_chars(label, 12))
        );
    }

    // North arrow in top-right of map canvas
    let na_x = map_left + map_w - 30.0;
    let na_y = map_top + 46.0;
    let _ = writeln!(
        svg,
        r##"<line x1="{na_x:.1}" y1="{:.1}" x2="{na_x:.1}" y2="{:.1}" stroke="#0f172a" stroke-width="2"/>"##,
        na_y + 10.0,
        na_y - 16.0
    );
    let _ = writeln!(
        svg,
        r##"<polygon points="{na_x:.1},{:.1} {:.1},{:.1} {:.1},{:.1}" fill="#0f172a"/>"##,
        na_y - 22.0,
        na_x - 5.0,
        na_y - 10.0,
        na_x + 5.0,
        na_y - 10.0
    );
    let _ = writeln!(
        svg,
        r##"<text x="{na_x:.1}" y="{:.1}" text-anchor="middle" fill="#0f172a" font-family="sans-serif" font-size="11" font-weight="bold">N</text>"##,
        na_y - 26.0
    );

    // Metric scale bar in footer area
    if show_metric_scale && scale > 0.0 && scale.is_finite() {
        let target_meters = 140.0 / scale;
        let nice_meters = nice_scale_length(target_meters);
        let bar_px = (nice_meters * scale).clamp(24.0, 220.0);
        let bx = map_left;
        let by = 500.0;
        let _ = writeln!(
            svg,
            r##"<line x1="{bx:.1}" y1="{by:.1}" x2="{:.1}" y2="{by:.1}" stroke="#334155" stroke-width="2"/>"##,
            bx + bar_px
        );
        let _ = writeln!(
            svg,
            r##"<line x1="{bx:.1}" y1="{:.1}" x2="{bx:.1}" y2="{:.1}" stroke="#334155" stroke-width="2"/>"##,
            by - 4.0,
            by + 4.0
        );
        let _ = writeln!(
            svg,
            r##"<line x1="{:.1}" y1="{:.1}" x2="{:.1}" y2="{:.1}" stroke="#334155" stroke-width="2"/>"##,
            bx + bar_px,
            by - 4.0,
            bx + bar_px,
            by + 4.0
        );
        let scale_label = if nice_meters >= 1000.0 {
            format!("{:.0} km", nice_meters / 1000.0)
        } else if nice_meters >= 1.0 {
            format!("{nice_meters:.0} m")
        } else {
            format!("{nice_meters:.1} m")
        };
        let _ = writeln!(
            svg,
            r##"<text x="{:.1}" y="{:.1}" fill="#334155" font-family="sans-serif" font-size="11">{scale_label}</text>"##,
            bx + bar_px + 8.0,
            by + 4.0
        );
    } else {
        let _ = writeln!(
            svg,
            r##"<text x="{map_left:.0}" y="504" fill="#64748b" font-family="sans-serif" font-size="11">任意座標系（縮尺バー非表示）</text>"##
        );
    }

    let _ = writeln!(
        svg,
        r##"<text x="776" y="504" text-anchor="end" fill="#64748b" font-family="sans-serif" font-size="10">法務省 登記所備付地図 XML ビュー</text>"##
    );
    svg.push_str("</svg>\n");
    svg
}

fn nice_scale_length(raw: f64) -> f64 {
    if raw <= 0.0 || !raw.is_finite() {
        return 10.0;
    }
    let exp = raw.log10().floor();
    let base = 10.0_f64.powf(exp);
    let frac = raw / base;
    let mult = if frac <= 1.5 {
        1.0
    } else if frac <= 3.5 {
        2.0
    } else if frac <= 7.5 {
        5.0
    } else {
        10.0
    };
    mult * base
}
