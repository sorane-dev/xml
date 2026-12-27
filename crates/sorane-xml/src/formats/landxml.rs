// SPDX-License-Identifier: MIT OR Apache-2.0

//! Reader for LandXML 1.2 / MLIT i-Construction J-LandXML 3D design data.

use std::{
    collections::{HashMap, HashSet},
    fmt::Write as _,
};

use roxmltree::Node;

use crate::{
    error::GovXmlError,
    ir::{DocKind, FieldEntry, GovDocument, KeyValue, TableSection},
    xml_util::{
        DEFAULT_MAX_FIELDS, ParsedXml, PreparedXml, XmlParseOptions, escape_xml, looks_like_xml,
        sniff_head, truncate_chars,
    },
};

const MAX_ALIGN_POINTS: usize = 512;
const MAX_TIN_POINTS: usize = 5_000;
const MAX_SVG_TIN_TRIANGLES: usize = 400;
const MAX_FEATURE_ROWS: usize = 50;

struct DrawnAlignment {
    name: String,
    points: Vec<(f64, f64)>, // (Northing, Easting)
}

struct DrawnTriangle {
    p1: (f64, f64),
    p2: (f64, f64),
    p3: (f64, f64),
}

/// Return true if raw bytes appear to be a LandXML / J-LandXML document.
pub fn is_landxml_xml(data: &[u8]) -> bool {
    if !looks_like_xml(data) {
        return false;
    }
    let head = sniff_head(data, 4096);
    if head.contains("landxml.org/schema/LandXML") {
        return true;
    }
    (head.contains("<LandXML") || head.contains(":LandXML"))
        && (head.contains("<Units")
            || head.contains("<Alignments")
            || head.contains("<Surfaces")
            || head.contains("<Project")
            || head.contains("<CoordinateSystem")
            || head.contains("version="))
}

/// Inspect a standalone LandXML / J-LandXML document.
pub fn inspect(data: &[u8]) -> Result<GovDocument, GovXmlError> {
    let prepared = PreparedXml::from_bytes(data)?;
    let parsed = prepared.parse(data)?;
    inspect_parsed(&parsed)
}

/// Inspect a pre-parsed LandXML / J-LandXML document.
pub(crate) fn inspect_parsed(parsed: &ParsedXml<'_>) -> Result<GovDocument, GovXmlError> {
    let root = parsed.root();
    let root_ns = root.tag_name().namespace();
    let version = root.attribute("version").unwrap_or("1.2").trim();

    let project_node = root
        .children()
        .find(|n| n.is_element() && n.tag_name().name() == "Project");
    let project_name = project_node
        .and_then(|p| p.attribute("name"))
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned);
    let project_desc = project_node
        .and_then(|p| p.attribute("desc"))
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned);

    let is_metric = root
        .descendants()
        .any(|n| n.is_element() && n.tag_name().name() == "Metric");
    let has_jland_hint = is_metric
        || root.descendants().any(|n| {
            n.is_element() && matches!(n.tag_name().name(), "Feature" | "CoordinateSystem")
        });
    let spec_label = if has_jland_hint {
        format!("LandXML {version} (J-LandXML)")
    } else {
        format!("LandXML {version}")
    };

    let created = match (root.attribute("date"), root.attribute("time")) {
        (Some(d), Some(t)) => Some(format!("{} {}", d.trim(), t.trim())),
        (Some(d), None) => Some(d.trim().to_owned()),
        _ => None,
    };

    let application = root
        .children()
        .find(|n| n.is_element() && n.tag_name().name() == "Application")
        .map(|a| {
            let mut parts = Vec::new();
            if let Some(m) = a.attribute("manufacturer").filter(|s| !s.trim().is_empty()) {
                parts.push(m.trim());
            }
            if let Some(n) = a.attribute("name").filter(|s| !s.trim().is_empty()) {
                parts.push(n.trim());
            }
            if let Some(v) = a.attribute("version").filter(|s| !s.trim().is_empty()) {
                parts.push(v.trim());
            }
            parts.join(" ")
        })
        .filter(|s| !s.is_empty());

    let units = extract_units(root);
    let coord_sys = extract_coord_system(root);

    // Alignments
    let mut align_rows = Vec::new();
    let mut drawn_aligns = Vec::new();
    for align in root
        .descendants()
        .filter(|n| n.is_element() && n.tag_name().name() == "Alignment")
    {
        let name = align.attribute("name").unwrap_or("-").trim().to_owned();
        let length = align.attribute("length").unwrap_or("-").trim().to_owned();
        let sta_start = align.attribute("staStart").unwrap_or("0").trim().to_owned();

        let mut lines = 0usize;
        let mut curves = 0usize;
        let mut spirals = 0usize;
        let mut pts = Vec::new();

        if let Some(cg) = align
            .children()
            .find(|n| n.is_element() && n.tag_name().name() == "CoordGeom")
        {
            for seg in cg.children().filter(Node::is_element) {
                match seg.tag_name().name() {
                    "Line" => lines += 1,
                    "Curve" => curves += 1,
                    "Spiral" => spirals += 1,
                    _ => continue,
                }
                if pts.len() < MAX_ALIGN_POINTS {
                    if let Some(start) = child_coord_ne(seg, "Start") {
                        push_distinct(&mut pts, start);
                        if seg.tag_name().name() == "Curve"
                            && let Some(end) = child_coord_ne(seg, "End")
                        {
                            sample_curve_points(seg, start, end, &mut pts);
                            continue;
                        }
                        if seg.tag_name().name() == "Spiral" {
                            let end = child_coord_ne(seg, "End");
                            let pi = child_coord_ne(seg, "PI");
                            let len = seg
                                .attribute("length")
                                .and_then(|v| v.trim().parse::<f64>().ok())
                                .filter(|v| v.is_finite() && *v > 0.0)
                                .or_else(|| end.map(|e| (e.0 - start.0).hypot(e.1 - start.1)))
                                .unwrap_or(0.0);
                            let rs = seg.attribute("radiusStart").and_then(parse_radius);
                            let re = seg.attribute("radiusEnd").and_then(parse_radius);
                            let ds = seg
                                .attribute("dirStart")
                                .and_then(|v| v.trim().parse::<f64>().ok());
                            let rot = seg.attribute("rot").unwrap_or("cw");
                            for sp in
                                sample_spiral_points(Some(start), end, pi, len, rs, re, ds, rot)
                            {
                                if pts.len() >= MAX_ALIGN_POINTS {
                                    break;
                                }
                                push_distinct(&mut pts, sp);
                            }
                            continue;
                        }
                    }
                    if let Some(end) = child_coord_ne(seg, "End")
                        && pts.len() < MAX_ALIGN_POINTS
                    {
                        push_distinct(&mut pts, end);
                    }
                }
            }
        }

        let has_profile = align
            .children()
            .any(|n| n.is_element() && n.tag_name().name() == "Profile");
        let has_xsect = align
            .children()
            .any(|n| n.is_element() && n.tag_name().name() == "CrossSects");
        let extra = match (has_profile, has_xsect) {
            (true, true) => "縦断・横断",
            (true, false) => "縦断",
            (false, true) => "横断",
            (false, false) => "-",
        };

        align_rows.push(vec![
            name.clone(),
            length,
            sta_start,
            format!("{lines} / {curves} / {spirals}"),
            extra.into(),
        ]);

        if pts.len() >= 2 {
            drawn_aligns.push(DrawnAlignment { name, points: pts });
        }
    }

    // TIN Surfaces
    let mut surface_rows = Vec::new();
    let mut drawn_tris = Vec::new();
    let mut surface_pts_fallback: Vec<(f64, f64)> = Vec::new();

    for surf in root
        .descendants()
        .filter(|n| n.is_element() && n.tag_name().name() == "Surface")
    {
        let name = surf.attribute("name").unwrap_or("-").trim().to_owned();
        let def = surf
            .children()
            .find(|n| n.is_element() && n.tag_name().name() == "Definition");
        let surf_type = def
            .and_then(|d| d.attribute("surfType"))
            .unwrap_or("TIN")
            .trim()
            .to_owned();

        let mut pnt_map: HashMap<String, (f64, f64)> = HashMap::new();
        let mut pnt_count = 0usize;
        let mut min_z = f64::INFINITY;
        let mut max_z = f64::NEG_INFINITY;

        if let Some(pnts_node) = def.and_then(|d| {
            d.children()
                .find(|n| n.is_element() && n.tag_name().name() == "Pnts")
        }) {
            for p in pnts_node
                .children()
                .filter(|n| n.is_element() && n.tag_name().name() == "P")
            {
                pnt_count += 1;
                let Some(text) = p.text() else {
                    continue;
                };
                let nums: Vec<f64> = text
                    .split_whitespace()
                    .filter_map(|s| s.parse::<f64>().ok())
                    .filter(|v| v.is_finite())
                    .collect();
                if nums.len() >= 2 {
                    let ne = (nums[0], nums[1]);
                    if nums.len() >= 3 {
                        min_z = min_z.min(nums[2]);
                        max_z = max_z.max(nums[2]);
                    }
                    if pnt_map.len() < MAX_TIN_POINTS
                        && let Some(id) = p.attribute("id").map(str::trim)
                    {
                        pnt_map.insert(id.to_owned(), ne);
                    }
                    if surface_pts_fallback.len() < 500 {
                        surface_pts_fallback.push(ne);
                    }
                }
            }
        }

        let mut face_count = 0usize;
        if let Some(faces_node) = def.and_then(|d| {
            d.children()
                .find(|n| n.is_element() && n.tag_name().name() == "Faces")
        }) {
            for f in faces_node
                .children()
                .filter(|n| n.is_element() && n.tag_name().name() == "F")
            {
                face_count += 1;
                if drawn_tris.len() < MAX_SVG_TIN_TRIANGLES
                    && let Some(text) = f.text()
                {
                    let ids: Vec<&str> = text.split_whitespace().collect();
                    if ids.len() >= 3
                        && let (Some(&p1), Some(&p2), Some(&p3)) = (
                            pnt_map.get(ids[0]),
                            pnt_map.get(ids[1]),
                            pnt_map.get(ids[2]),
                        )
                    {
                        drawn_tris.push(DrawnTriangle { p1, p2, p3 });
                    }
                }
            }
        }

        let elev_range = if min_z.is_finite() && max_z.is_finite() {
            format!("{min_z:.2} 〜 {max_z:.2}")
        } else {
            "-".into()
        };

        surface_rows.push(vec![
            name,
            surf_type,
            pnt_count.to_string(),
            face_count.to_string(),
            elev_range,
        ]);
    }

    // J-LandXML Feature properties
    let mut feature_rows = Vec::new();
    for feat in root
        .descendants()
        .filter(|n| n.is_element() && n.tag_name().name() == "Feature")
        .take(MAX_FEATURE_ROWS)
    {
        let code = feat
            .attribute("code")
            .or_else(|| feat.attribute("source"))
            .unwrap_or("-")
            .trim()
            .to_owned();
        let props: Vec<String> = feat
            .children()
            .filter(|n| n.is_element() && n.tag_name().name() == "Property")
            .filter_map(|p| {
                let lbl = p.attribute("label")?.trim();
                let val = p.attribute("value")?.trim();
                Some(format!("{lbl}={val}"))
            })
            .collect();
        if !props.is_empty() || code != "-" {
            feature_rows.push(vec![code, truncate_chars(&props.join(", "), 140)]);
        }
    }

    let mut metadata = vec![KeyValue {
        label: "規格 / バージョン".into(),
        value: spec_label,
    }];
    if let Some(name) = &project_name {
        let val = match &project_desc {
            Some(d) => format!("{name}（{d}）"),
            None => name.clone(),
        };
        metadata.push(KeyValue {
            label: "プロジェクト名".into(),
            value: val,
        });
    }
    if let Some(val) = &created {
        metadata.push(KeyValue {
            label: "作成日時".into(),
            value: val.clone(),
        });
    }
    if let Some(val) = &application {
        metadata.push(KeyValue {
            label: "作成ソフトウェア".into(),
            value: val.clone(),
        });
    }
    if let Some(val) = &units {
        metadata.push(KeyValue {
            label: "単位系".into(),
            value: val.clone(),
        });
    }
    if let Some(val) = &coord_sys {
        metadata.push(KeyValue {
            label: "座標系".into(),
            value: val.clone(),
        });
    }
    metadata.push(KeyValue {
        label: "線形数 / サーフェス数".into(),
        value: format!("{} / {}", align_rows.len(), surface_rows.len()),
    });

    let title = if let Some(name) = &project_name {
        format!("{name}（J-LandXML）")
    } else {
        "J-LandXML / LandXML 3次元設計データ".into()
    };

    let mut sections = Vec::new();
    if !align_rows.is_empty() {
        sections.push(TableSection {
            title: "線形 (Alignments) 一覧".into(),
            headers: vec![
                "線形名".into(),
                "延長".into(),
                "開始測点".into(),
                "直線/曲線/緩和曲線".into(),
                "縦断・横断".into(),
            ],
            rows: align_rows,
        });
    }
    if !surface_rows.is_empty() {
        sections.push(TableSection {
            title: "地形・設計面 (Surfaces / TIN) 一覧".into(),
            headers: vec![
                "面名称".into(),
                "種別".into(),
                "点数".into(),
                "三角形(Face)数".into(),
                "標高範囲 (m)".into(),
            ],
            rows: surface_rows,
        });
    }
    if !feature_rows.is_empty() {
        sections.push(TableSection {
            title: "J-LandXML 拡張属性 (Feature)".into(),
            headers: vec!["コード / 名称".into(), "属性".into()],
            rows: feature_rows,
        });
    }

    let meters_per_unit = extract_meters_per_unit(root);
    let preview_svg =
        if !drawn_aligns.is_empty() || !drawn_tris.is_empty() || !surface_pts_fallback.is_empty() {
            Some(render_landxml_svg(
                &title,
                is_metric,
                meters_per_unit,
                &drawn_aligns,
                &drawn_tris,
                &surface_pts_fallback,
            ))
        } else {
            None
        };

    let mut fields = Vec::new();
    collect_summary_fields(root, "", &mut fields);

    Ok(GovDocument {
        kind: DocKind::LandXml,
        format_id: Some("landxml".into()),
        title,
        root_element: root.tag_name().name().into(),
        namespace: root_ns.map(str::to_owned),
        stylesheet_href: parsed.stylesheet_href.map(str::to_owned),
        metadata,
        sections,
        fields,
        signatures: parsed.signatures(),
        package_entries: Vec::new(),
        preview_svg,
        diagnostics: Vec::new(),
    })
}

fn extract_units(root: Node<'_, '_>) -> Option<String> {
    let units = root
        .children()
        .find(|n| n.is_element() && n.tag_name().name() == "Units")?;
    let unit_child = units
        .children()
        .find(|n| n.is_element() && matches!(n.tag_name().name(), "Metric" | "Imperial"))?;
    let mut parts = vec![unit_child.tag_name().name().to_owned()];
    for (attr, label) in [
        ("linearUnit", "長さ"),
        ("areaUnit", "面積"),
        ("volumeUnit", "体積"),
        ("angularUnit", "角度"),
    ] {
        if let Some(v) = unit_child.attribute(attr).filter(|s| !s.trim().is_empty()) {
            parts.push(format!("{label}={}", v.trim()));
        }
    }
    Some(parts.join(" / "))
}

fn extract_coord_system(root: Node<'_, '_>) -> Option<String> {
    let cs = root
        .children()
        .find(|n| n.is_element() && n.tag_name().name() == "CoordinateSystem")?;
    let mut parts = Vec::new();
    for attr in [
        "horizontalCoordinateSystemName",
        "horizontalDatum",
        "verticalDatum",
        "epsgCode",
        "name",
    ] {
        if let Some(v) = cs.attribute(attr).filter(|s| !s.trim().is_empty()) {
            parts.push(if attr == "epsgCode" {
                format!("EPSG:{}", v.trim())
            } else {
                v.trim().to_owned()
            });
        }
    }
    if parts.is_empty() {
        None
    } else {
        Some(parts.join(" / "))
    }
}

fn child_coord_ne(parent: Node<'_, '_>, tag: &str) -> Option<(f64, f64)> {
    let node = parent
        .children()
        .find(|n| n.is_element() && n.tag_name().name() == tag)?;
    let text = node.text()?;
    let mut iter = text
        .split_whitespace()
        .filter_map(|s| s.parse::<f64>().ok())
        .filter(|v| v.is_finite());
    let n = iter.next()?;
    let e = iter.next()?;
    Some((n, e))
}

fn extract_meters_per_unit(root: Node<'_, '_>) -> f64 {
    let Some(metric) = root
        .children()
        .find(|n| n.is_element() && n.tag_name().name() == "Units")
        .and_then(|u| {
            u.children()
                .find(|n| n.is_element() && n.tag_name().name() == "Metric")
        })
    else {
        return 1.0;
    };
    match metric
        .attribute("linearUnit")
        .unwrap_or("meter")
        .trim()
        .to_ascii_lowercase()
        .as_str()
    {
        "millimeter" | "mm" => 0.001,
        "centimeter" | "cm" => 0.01,
        "kilometer" | "km" => 1000.0,
        _ => 1.0,
    }
}

fn sample_curve_points(
    seg: Node<'_, '_>,
    start: (f64, f64),
    end: (f64, f64),
    pts: &mut Vec<(f64, f64)>,
) {
    if let Some(center) = child_coord_ne(seg, "Center") {
        let (cn, ce) = center;
        let (dn1, de1) = (start.0 - cn, start.1 - ce);
        let (dn2, de2) = (end.0 - cn, end.1 - ce);
        let r1 = dn1.hypot(de1);
        let r2 = dn2.hypot(de2);
        if r1 > 1e-6 && r2 > 1e-6 {
            let a1 = dn1.atan2(de1);
            let a2 = dn2.atan2(de2);
            let cw = seg
                .attribute("rot")
                .is_some_and(|r| r.eq_ignore_ascii_case("cw"));
            let mut delta = a2 - a1;
            if cw {
                while delta >= 0.0 {
                    delta -= std::f64::consts::TAU;
                }
            } else {
                while delta <= 0.0 {
                    delta += std::f64::consts::TAU;
                }
            }
            let r = (r1 + r2) * 0.5;
            let steps = 12usize;
            for step in 1..steps {
                if pts.len() >= MAX_ALIGN_POINTS {
                    break;
                }
                let t = step as f64 / steps as f64;
                let a = a1 + delta * t;
                push_distinct(pts, (cn + r * a.sin(), ce + r * a.cos()));
            }
        }
    } else if let Some(pi) = child_coord_ne(seg, "PI")
        && pts.len() < MAX_ALIGN_POINTS
    {
        push_distinct(pts, pi);
    }
    if pts.len() < MAX_ALIGN_POINTS {
        push_distinct(pts, end);
    }
}

fn push_distinct(pts: &mut Vec<(f64, f64)>, pt: (f64, f64)) {
    if let Some(&(ln, le)) = pts.last()
        && (ln - pt.0).abs() < 1e-6
        && (le - pt.1).abs() < 1e-6
    {
        return;
    }
    pts.push(pt);
}

fn collect_summary_fields(node: Node<'_, '_>, prefix: &str, out: &mut Vec<FieldEntry>) {
    if out.len() >= DEFAULT_MAX_FIELDS {
        return;
    }
    let name = node.tag_name().name();
    if matches!(
        name,
        "Pnts" | "Faces" | "Signature" | "QualifyingProperties"
    ) {
        return;
    }
    let path = if prefix.is_empty() {
        name.to_owned()
    } else {
        format!("{prefix}/{name}")
    };
    let mut has_child_elem = false;
    for child in node.children().filter(Node::is_element) {
        has_child_elem = true;
        collect_summary_fields(child, &path, out);
    }
    if !has_child_elem && let Some(val) = node.text().map(str::trim).filter(|s| !s.is_empty()) {
        out.push(FieldEntry::new(path, truncate_chars(val, 160)));
    }
}

fn render_landxml_svg(
    title: &str,
    is_metric: bool,
    meters_per_unit: f64,
    aligns: &[DrawnAlignment],
    tris: &[DrawnTriangle],
    pts_fallback: &[(f64, f64)],
) -> String {
    let width = 800.0_f64;
    let height = 520.0_f64;
    let map_left = 24.0_f64;
    let map_top = 58.0_f64;
    let map_w = 752.0_f64;
    let map_h = 426.0_f64;

    // LandXML coordinate order: Northing (X=North), Easting (Y=East).
    let mut min_sx = f64::INFINITY;
    let mut max_sx = f64::NEG_INFINITY;
    let mut min_sy = f64::INFINITY;
    let mut max_sy = f64::NEG_INFINITY;

    let mut include = |n: f64, e: f64| {
        let sx = e;
        let sy = -n;
        min_sx = min_sx.min(sx);
        max_sx = max_sx.max(sx);
        min_sy = min_sy.min(sy);
        max_sy = max_sy.max(sy);
    };
    for tri in tris {
        include(tri.p1.0, tri.p1.1);
        include(tri.p2.0, tri.p2.1);
        include(tri.p3.0, tri.p3.1);
    }
    for al in aligns {
        for &(n, e) in &al.points {
            include(n, e);
        }
    }
    if tris.is_empty() && aligns.is_empty() {
        for &(n, e) in pts_fallback {
            include(n, e);
        }
    }

    let span_x = (max_sx - min_sx).max(1e-6);
    let span_y = (max_sy - min_sy).max(1e-6);
    let pad = 26.0_f64;
    let scale = ((map_w - 2.0 * pad) / span_x).min((map_h - 2.0 * pad) / span_y);
    let drawn_w = span_x * scale;
    let drawn_h = span_y * scale;
    let off_x = map_left + (map_w - drawn_w) * 0.5;
    let off_y = map_top + (map_h - drawn_h) * 0.5;

    let to_svg = |n: f64, e: f64| -> (f64, f64) {
        let sx = e;
        let sy = -n;
        (off_x + (sx - min_sx) * scale, off_y + (sy - min_sy) * scale)
    };

    let mut svg = String::new();
    let _ = writeln!(
        svg,
        r#"<svg xmlns="http://www.w3.org/2000/svg" width="{width:.0}" height="{height:.0}" viewBox="0 0 {width:.0} {height:.0}" role="img" font-family="{}" text-rendering="geometricPrecision" shape-rendering="geometricPrecision">"#,
        super::geo_svg::SVG_FONT_SANS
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
        r##"<text x="20" y="27" fill="#f8fafc" font-size="14" font-weight="bold">{}</text>"##,
        escape_xml(&truncate_chars(title, 38))
    );

    let badge = format!("線形 {} / TIN {}面", aligns.len(), tris.len());
    let _ = writeln!(
        svg,
        r##"<rect x="576" y="10" width="204" height="24" rx="12" fill="#0369a1"/>"##
    );
    let _ = writeln!(
        svg,
        r##"<text x="678" y="26" text-anchor="middle" fill="#ffffff" font-size="11" font-weight="bold">{}</text>"##,
        escape_xml(&badge)
    );

    let _ = writeln!(
        svg,
        r##"<rect x="{map_left:.0}" y="{map_top:.0}" width="{map_w:.0}" height="{map_h:.0}" rx="4" fill="#ffffff" stroke="#cbd5e1" stroke-width="1"/>"##
    );

    // TIN surface triangles
    for tri in tris {
        let (x1, y1) = to_svg(tri.p1.0, tri.p1.1);
        let (x2, y2) = to_svg(tri.p2.0, tri.p2.1);
        let (x3, y3) = to_svg(tri.p3.0, tri.p3.1);
        let _ = writeln!(
            svg,
            r##"<polygon points="{x1:.1},{y1:.1} {x2:.1},{y2:.1} {x3:.1},{y3:.1}" fill="#f1f5f9" stroke="#cbd5e1" stroke-width="0.8"/>"##
        );
    }

    if tris.is_empty() && !pts_fallback.is_empty() {
        for &(n, e) in pts_fallback {
            let (px, py) = to_svg(n, e);
            let _ = writeln!(
                svg,
                r##"<circle cx="{px:.1}" cy="{py:.1}" r="2.0" fill="#64748b"/>"##
            );
        }
    }

    // Alignment centerlines
    for al in aligns {
        let mut pts_attr = String::new();
        for (i, &(n, e)) in al.points.iter().enumerate() {
            let (px, py) = to_svg(n, e);
            if i > 0 {
                pts_attr.push(' ');
            }
            let _ = write!(pts_attr, "{px:.1},{py:.1}");
        }
        let _ = writeln!(
            svg,
            r##"<polyline points="{pts_attr}" fill="none" stroke="#1d4ed8" stroke-width="2.5" stroke-linejoin="round" stroke-linecap="round"/>"##
        );
        if let Some(&(sn, se)) = al.points.first() {
            let (sx, sy) = to_svg(sn, se);
            let _ = writeln!(
                svg,
                r##"<circle cx="{sx:.1}" cy="{sy:.1}" r="4.0" fill="#dc2626" stroke="#ffffff" stroke-width="1"/>"##
            );
            let _ = writeln!(
                svg,
                r##"<text x="{:.1}" y="{:.1}" fill="#1e3a8a" font-size="10" font-weight="bold">{}</text>"##,
                sx + 7.0,
                sy - 6.0,
                escape_xml(&truncate_chars(&al.name, 16))
            );
        }
        if let Some(&(en, ee)) = al.points.last() {
            let (ex, ey) = to_svg(en, ee);
            let _ = writeln!(
                svg,
                r##"<circle cx="{ex:.1}" cy="{ey:.1}" r="3.5" fill="#dc2626" stroke="#ffffff" stroke-width="1"/>"##
            );
        }
    }

    // North arrow
    super::geo_svg::draw_north_arrow(&mut svg, map_left + map_w - 30.0, map_top + 46.0);

    // Metric scale bar
    if is_metric {
        super::geo_svg::draw_metric_scale_bar(&mut svg, map_left, 500.0, scale, meters_per_unit);
    }

    let _ = writeln!(
        svg,
        r##"<text x="776" y="504" text-anchor="end" fill="#64748b" font-size="10">J-LandXML / LandXML 平面線形・TIN ビュー</text>"##
    );
    svg.push_str("</svg>\n");
    svg
}

// ---------------------------------------------------------------------------
// J-LandXML Geometric IR: Clothoid Spiral, StaEquation, CrossSects, TIN 3D
// ---------------------------------------------------------------------------

use serde::{Deserialize, Serialize};

/// 2D surveying coordinate (`northing` = X/North, `easting` = Y/East).
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct LandXmlPoint2d {
    pub northing: f64,
    pub easting: f64,
}

/// 3D surveying vertex or projected cross-section point.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct LandXmlPoint3d {
    pub id: String,
    pub northing: f64,
    pub easting: f64,
    pub elevation: f64,
}

/// Clothoid / transition spiral segment extracted from `<Spiral>`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct LandXmlSpiral {
    pub spi_type: String,
    pub rotation: String,
    pub length: f64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub radius_start: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub radius_end: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dir_start: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dir_end: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub start: Option<LandXmlPoint2d>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub end: Option<LandXmlPoint2d>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pi: Option<LandXmlPoint2d>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub sampled_points: Vec<LandXmlPoint2d>,
}

/// Station equation jump extracted from `<StaEquation>`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct LandXmlStaEquation {
    pub sta_ahead: f64,
    pub sta_back: f64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sta_internal: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub desc: Option<String>,
}

/// Single transverse offset/elevation point on a `<CrossSect>`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct LandXmlCrossSectPoint {
    pub offset: f64,
    pub elevation: f64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub code: Option<String>,
}

/// Cross-section profile and its 3D coordinates projected onto the parent alignment.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct LandXmlCrossSect {
    pub sta: f64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub design_points: Vec<LandXmlCrossSectPoint>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub projected_3d: Vec<LandXmlPoint3d>,
}

/// Horizontal alignment geometry segment.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum LandXmlAlignmentSegment {
    Line {
        start: LandXmlPoint2d,
        end: LandXmlPoint2d,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        length: Option<f64>,
    },
    Curve {
        start: LandXmlPoint2d,
        end: LandXmlPoint2d,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        radius: Option<f64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        rotation: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        length: Option<f64>,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        sampled_points: Vec<LandXmlPoint2d>,
    },
    Spiral(LandXmlSpiral),
}

/// Single vertical profile station/elevation point.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct LandXmlProfilePoint {
    pub sta: f64,
    pub elevation: f64,
}

/// Vertical alignment element extracted from `<Profile>/<ProfAlign>`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum LandXmlProfileElement {
    /// Point of vertical intersection (`<PVI>`).
    Pvi { sta: f64, elevation: f64 },
    /// Symmetric parabolic vertical curve (`<ParaCurve length="L">`).
    ParaCurve {
        pvi_sta: f64,
        pvi_elevation: f64,
        length: f64,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        grade_in: Option<f64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        grade_out: Option<f64>,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        sampled_points: Vec<LandXmlProfilePoint>,
    },
}

/// Vertical profile (`<Profile>/<ProfAlign>`) attached to a [`LandXmlAlignment`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct LandXmlProfile {
    pub name: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub elements: Vec<LandXmlProfileElement>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub sampled_points: Vec<LandXmlProfilePoint>,
}

impl LandXmlProfile {
    /// Evaluate vertical elevation at `sta` using exact `<ParaCurve>` parabola equations
    /// and linear interpolation along tangent grades.
    pub fn elevation_at(&self, sta: f64) -> Option<f64> {
        if !sta.is_finite() {
            return None;
        }
        for elem in &self.elements {
            if let LandXmlProfileElement::ParaCurve {
                pvi_sta,
                pvi_elevation,
                length,
                grade_in: Some(g1),
                grade_out: Some(g2),
                ..
            } = elem
                && *length > 1e-9
            {
                let half = 0.5 * length;
                let s_start = pvi_sta - half;
                let s_end = pvi_sta + half;
                if sta >= s_start && sta <= s_end {
                    let x = sta - s_start;
                    let z_start = pvi_elevation - g1 * half;
                    return Some(z_start + g1 * x + 0.5 * (g2 - g1) * x * x / length);
                }
            }
        }
        // Fall back to piecewise-linear interpolation across sampled profile vertices.
        for w in self.sampled_points.windows(2) {
            let (a, b) = (w[0], w[1]);
            let (lo, hi) = if a.sta <= b.sta { (a, b) } else { (b, a) };
            if sta >= lo.sta && sta <= hi.sta {
                let span = hi.sta - lo.sta;
                if span.abs() < 1e-12 {
                    return Some(lo.elevation);
                }
                let t = (sta - lo.sta) / span;
                return Some(lo.elevation + (hi.elevation - lo.elevation) * t);
            }
        }
        None
    }
}

/// Complete horizontal alignment with station equations, vertical profiles, and cross-sections.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct LandXmlAlignment {
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub length: Option<f64>,
    pub sta_start: f64,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub sta_equations: Vec<LandXmlStaEquation>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub segments: Vec<LandXmlAlignmentSegment>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub centerline: Vec<LandXmlPoint2d>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub profiles: Vec<LandXmlProfile>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub cross_sects: Vec<LandXmlCrossSect>,
}

impl LandXmlAlignment {
    /// Convert an internal chainage station to display station by applying `<StaEquation>` jumps.
    pub fn resolve_station(&self, internal_sta: f64) -> f64 {
        let mut adjusted = internal_sta;
        let mut eqs: Vec<&LandXmlStaEquation> = self.sta_equations.iter().collect();
        eqs.sort_by(|a, b| {
            a.sta_internal
                .unwrap_or(a.sta_back)
                .partial_cmp(&b.sta_internal.unwrap_or(b.sta_back))
                .unwrap_or(std::cmp::Ordering::Equal)
        });
        for eq in eqs {
            let trigger = eq.sta_internal.unwrap_or(eq.sta_back);
            if internal_sta >= trigger {
                adjusted += eq.sta_ahead - eq.sta_back;
            }
        }
        adjusted
    }
}

/// 0-based vertex index triple defining a visible TIN mesh triangle.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct LandXmlTinTriangle {
    pub v1: usize,
    pub v2: usize,
    pub v3: usize,
}

/// Structured 3D TIN surface mesh extracted from `<Surface>/<Definition surfType="TIN">`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct LandXmlTinSurface {
    pub name: String,
    /// Optional `name` attribute of the enclosing `<Surfaces name="...">` group element.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub group_name: Option<String>,
    /// Optional `surfType` attribute on `<Definition surfType="...">` (e.g. `"TIN"`, `"grid"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub surf_type: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub vertices: Vec<LandXmlPoint3d>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub triangles: Vec<LandXmlTinTriangle>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub min_elevation: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_elevation: Option<f64>,
    /// Number of `<P>` elements skipped because their ID or coordinate text was invalid or non-finite.
    #[serde(default)]
    pub invalid_points: usize,
    /// Number of hidden `<F i="1">` faces skipped.
    #[serde(default)]
    pub hidden_faces: usize,
    /// Number of visible `<F>` faces skipped due to malformed, missing, duplicate, or collinear vertex IDs.
    #[serde(default)]
    pub invalid_faces: usize,
}

/// Structured J-LandXML / LandXML 1.2 geometric model.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct LandXmlModel {
    pub version: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub project_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub units: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub coord_system: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub alignments: Vec<LandXmlAlignment>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub surfaces: Vec<LandXmlTinSurface>,
}

/// Options controlling bounded XML limits and TIN surface parsing for LandXML 1.2 / J-LandXML.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct LandXmlOptions {
    /// Bounded XML parsing options (byte limit, node limit, DOCTYPE policy).
    pub xml_options: XmlParseOptions,
    /// When true, only `<Surface>/<Definition>` elements with `surfType="TIN"` (case-insensitive)
    /// are included in [`LandXmlModel::surfaces`]; non-TIN definitions (such as `surfType="grid"`)
    /// are skipped.
    pub tin_surfaces_only: bool,
    /// When true, `<P>` elements missing an `id` attribute or carrying a non-`i64` `id` are
    /// counted in [`LandXmlTinSurface::invalid_points`] instead of returning an error.
    /// Duplicate numeric `<P id="...">` values still return an error.
    pub allow_invalid_point_ids: bool,
}

impl LandXmlOptions {
    /// Override the bounded [`XmlParseOptions`] used to decode and parse the LandXML document.
    pub const fn with_xml_options(mut self, xml_options: XmlParseOptions) -> Self {
        self.xml_options = xml_options;
        self
    }

    /// Control whether non-TIN `<Definition surfType="...">` surfaces (e.g. `"grid"`) are skipped.
    pub const fn with_tin_surfaces_only(mut self, tin_surfaces_only: bool) -> Self {
        self.tin_surfaces_only = tin_surfaces_only;
        self
    }

    /// Control whether `<P>` elements missing an `id` or carrying a non-`i64` `id` are counted in
    /// [`LandXmlTinSurface::invalid_points`] instead of returning an error.
    pub const fn with_allow_invalid_point_ids(mut self, allow_invalid_point_ids: bool) -> Self {
        self.allow_invalid_point_ids = allow_invalid_point_ids;
        self
    }
}

impl From<XmlParseOptions> for LandXmlOptions {
    fn from(xml_options: XmlParseOptions) -> Self {
        Self {
            xml_options,
            ..Self::default()
        }
    }
}

impl From<&LandXmlOptions> for LandXmlOptions {
    fn from(options: &LandXmlOptions) -> Self {
        *options
    }
}

/// Parse a LandXML 1.2 / J-LandXML file into a structured [`LandXmlModel`].
pub fn parse_landxml(data: &[u8]) -> Result<LandXmlModel, GovXmlError> {
    parse_landxml_with_options(data, LandXmlOptions::default())
}

/// Parse a LandXML 1.2 / J-LandXML file into a structured [`LandXmlModel`] using explicit
/// [`LandXmlOptions`] or [`XmlParseOptions`] (e.g. expanded `max_bytes` / `max_nodes` for large
/// TIN meshes, `tin_surfaces_only`, or `allow_invalid_point_ids`).
pub fn parse_landxml_with_options(
    data: &[u8],
    options: impl Into<LandXmlOptions>,
) -> Result<LandXmlModel, GovXmlError> {
    let options = options.into();
    let prepared = PreparedXml::from_bytes_with_options(data, options.xml_options)?;
    let parsed = prepared.parse_with_options(data, options.xml_options)?;
    parse_landxml_parsed(&parsed, options)
}

/// Parse a pre-parsed [`ParsedXml`] LandXML 1.2 / J-LandXML document into a structured
/// [`LandXmlModel`] without re-parsing XML bytes.
pub fn parse_landxml_parsed(
    parsed: &ParsedXml<'_>,
    options: impl Into<LandXmlOptions>,
) -> Result<LandXmlModel, GovXmlError> {
    let options = options.into();
    let root = parsed.root();

    let version = root.attribute("version").unwrap_or("1.2").trim().to_owned();
    let project_name = root
        .children()
        .find(|n| n.is_element() && n.tag_name().name() == "Project")
        .and_then(|p| p.attribute("name"))
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned);
    let units = extract_units(root);
    let coord_system = extract_coord_system(root);

    let mut alignments = Vec::new();
    for align in root
        .descendants()
        .filter(|n| n.is_element() && n.tag_name().name() == "Alignment")
    {
        let name = align.attribute("name").unwrap_or("-").trim().to_owned();
        let length = align
            .attribute("length")
            .and_then(|s| s.trim().parse::<f64>().ok())
            .filter(|v| v.is_finite());
        let sta_start = align
            .attribute("staStart")
            .and_then(|s| s.trim().parse::<f64>().ok())
            .unwrap_or(0.0);

        let mut sta_equations = Vec::new();
        for eq in align
            .children()
            .filter(|n| n.is_element() && n.tag_name().name() == "StaEquation")
        {
            let Some(sta_ahead) = eq.attribute("staAhead").and_then(|s| s.parse::<f64>().ok())
            else {
                continue;
            };
            let Some(sta_back) = eq.attribute("staBack").and_then(|s| s.parse::<f64>().ok()) else {
                continue;
            };
            let sta_internal = eq
                .attribute("staInternal")
                .and_then(|s| s.parse::<f64>().ok());
            let desc = eq
                .attribute("desc")
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_owned);
            sta_equations.push(LandXmlStaEquation {
                sta_ahead,
                sta_back,
                sta_internal,
                desc,
            });
        }

        let mut segments = Vec::new();
        let mut centerline_ne: Vec<(f64, f64)> = Vec::new();

        if let Some(cg) = align
            .children()
            .find(|n| n.is_element() && n.tag_name().name() == "CoordGeom")
        {
            for seg in cg.children().filter(Node::is_element) {
                match seg.tag_name().name() {
                    "Line" => {
                        if let (Some(s), Some(e)) =
                            (child_coord_ne(seg, "Start"), child_coord_ne(seg, "End"))
                        {
                            let len = seg
                                .attribute("length")
                                .and_then(|v| v.parse::<f64>().ok())
                                .filter(|v| v.is_finite());
                            push_distinct(&mut centerline_ne, s);
                            push_distinct(&mut centerline_ne, e);
                            segments.push(LandXmlAlignmentSegment::Line {
                                start: LandXmlPoint2d {
                                    northing: s.0,
                                    easting: s.1,
                                },
                                end: LandXmlPoint2d {
                                    northing: e.0,
                                    easting: e.1,
                                },
                                length: len,
                            });
                        }
                    }
                    "Curve" => {
                        if let (Some(s), Some(e)) =
                            (child_coord_ne(seg, "Start"), child_coord_ne(seg, "End"))
                        {
                            let mut sampled = vec![s];
                            sample_curve_points(seg, s, e, &mut sampled);
                            for &p in &sampled {
                                push_distinct(&mut centerline_ne, p);
                            }
                            let radius = seg
                                .attribute("radius")
                                .and_then(parse_radius)
                                .filter(|v| v.is_finite());
                            let rotation = seg
                                .attribute("rot")
                                .map(|r| r.trim().to_ascii_lowercase())
                                .filter(|r| !r.is_empty());
                            let len = seg
                                .attribute("length")
                                .and_then(|v| v.parse::<f64>().ok())
                                .filter(|v| v.is_finite());
                            segments.push(LandXmlAlignmentSegment::Curve {
                                start: LandXmlPoint2d {
                                    northing: s.0,
                                    easting: s.1,
                                },
                                end: LandXmlPoint2d {
                                    northing: e.0,
                                    easting: e.1,
                                },
                                radius,
                                rotation,
                                length: len,
                                sampled_points: sampled
                                    .into_iter()
                                    .map(|(northing, easting)| LandXmlPoint2d { northing, easting })
                                    .collect(),
                            });
                        }
                    }
                    "Spiral" => {
                        let spi_type = seg
                            .attribute("spiType")
                            .unwrap_or("clothoid")
                            .trim()
                            .to_owned();
                        let rotation = seg
                            .attribute("rot")
                            .unwrap_or("cw")
                            .trim()
                            .to_ascii_lowercase();
                        let start = child_coord_ne(seg, "Start");
                        let end = child_coord_ne(seg, "End");
                        let pi = child_coord_ne(seg, "PI");
                        let radius_start = seg.attribute("radiusStart").and_then(parse_radius);
                        let radius_end = seg.attribute("radiusEnd").and_then(parse_radius);
                        let dir_start = seg
                            .attribute("dirStart")
                            .and_then(|v| v.trim().parse::<f64>().ok());
                        let dir_end = seg
                            .attribute("dirEnd")
                            .and_then(|v| v.trim().parse::<f64>().ok());
                        let len = seg
                            .attribute("length")
                            .and_then(|v| v.trim().parse::<f64>().ok())
                            .filter(|v| v.is_finite() && *v > 0.0)
                            .or_else(|| match (start, end) {
                                (Some(s), Some(e)) => Some((e.0 - s.0).hypot(e.1 - s.1)),
                                _ => None,
                            })
                            .unwrap_or(0.0);
                        let sampled = sample_spiral_points(
                            start,
                            end,
                            pi,
                            len,
                            radius_start,
                            radius_end,
                            dir_start,
                            &rotation,
                        );
                        for &p in &sampled {
                            push_distinct(&mut centerline_ne, p);
                        }
                        segments.push(LandXmlAlignmentSegment::Spiral(LandXmlSpiral {
                            spi_type,
                            rotation,
                            length: len,
                            radius_start,
                            radius_end,
                            dir_start,
                            dir_end,
                            start: start
                                .map(|(northing, easting)| LandXmlPoint2d { northing, easting }),
                            end: end
                                .map(|(northing, easting)| LandXmlPoint2d { northing, easting }),
                            pi: pi.map(|(northing, easting)| LandXmlPoint2d { northing, easting }),
                            sampled_points: sampled
                                .into_iter()
                                .map(|(northing, easting)| LandXmlPoint2d { northing, easting })
                                .collect(),
                        }));
                    }
                    _ => {}
                }
            }
        }

        let profiles = extract_alignment_profiles(align);

        let mut cross_sects = Vec::new();
        if let Some(xs_container) = align
            .children()
            .find(|n| n.is_element() && n.tag_name().name() == "CrossSects")
        {
            for xs in xs_container
                .children()
                .filter(|n| n.is_element() && n.tag_name().name() == "CrossSect")
            {
                let sta = xs
                    .attribute("sta")
                    .and_then(|v| v.trim().parse::<f64>().ok())
                    .unwrap_or(0.0);
                let xs_name = xs
                    .attribute("name")
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_owned);
                let mut design_points = Vec::new();
                for pnt in xs
                    .descendants()
                    .filter(|n| n.is_element() && n.tag_name().name() == "CrossSectPnt")
                {
                    let Some(text) = pnt.text() else {
                        continue;
                    };
                    let mut nums = text
                        .split_whitespace()
                        .filter_map(|t| t.parse::<f64>().ok())
                        .filter(|v| v.is_finite());
                    if let (Some(offset), Some(elevation)) = (nums.next(), nums.next()) {
                        design_points.push(LandXmlCrossSectPoint {
                            offset,
                            elevation,
                            code: pnt
                                .attribute("code")
                                .map(str::trim)
                                .filter(|s| !s.is_empty())
                                .map(str::to_owned),
                        });
                    }
                }
                let projected_3d =
                    project_cross_sect(&centerline_ne, sta - sta_start, &design_points);
                cross_sects.push(LandXmlCrossSect {
                    sta,
                    name: xs_name,
                    design_points,
                    projected_3d,
                });
            }
        }

        alignments.push(LandXmlAlignment {
            name,
            length,
            sta_start,
            sta_equations,
            segments,
            centerline: centerline_ne
                .into_iter()
                .map(|(northing, easting)| LandXmlPoint2d { northing, easting })
                .collect(),
            profiles,
            cross_sects,
        });
    }

    // Parse TIN 3D surfaces with strict `i64` duplicate `<P id="...">` checking.
    let mut surfaces = Vec::new();
    for surf in root
        .descendants()
        .filter(|n| n.is_element() && n.tag_name().name() == "Surface")
    {
        let name = surf.attribute("name").unwrap_or("-").trim().to_owned();
        let group_name = surf
            .ancestors()
            .skip(1)
            .find(|n| n.is_element() && n.tag_name().name() == "Surfaces")
            .and_then(|s| s.attribute("name"))
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned);
        let Some(def) = surf
            .children()
            .find(|n| n.is_element() && n.tag_name().name() == "Definition")
        else {
            continue;
        };
        let surf_type = def
            .attribute("surfType")
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned);
        if options.tin_surfaces_only
            && !surf_type
                .as_deref()
                .is_some_and(|t| t.eq_ignore_ascii_case("TIN"))
        {
            continue;
        }
        let mut vertices = Vec::new();
        let mut seen_ids: HashSet<i64> = HashSet::new();
        let mut id_to_idx: HashMap<i64, usize> = HashMap::new();
        let mut min_z = f64::INFINITY;
        let mut max_z = f64::NEG_INFINITY;
        let mut invalid_points = 0usize;

        if let Some(pnts) = def
            .children()
            .find(|n| n.is_element() && n.tag_name().name() == "Pnts")
        {
            for p in pnts
                .children()
                .filter(|n| n.is_element() && n.tag_name().name() == "P")
            {
                let Some(id) = p.attribute("id").map(str::trim).filter(|s| !s.is_empty()) else {
                    if options.allow_invalid_point_ids {
                        invalid_points += 1;
                        continue;
                    }
                    return Err(GovXmlError::XmlParse(format!(
                        "surface `{name}`: <P> element missing required `id` attribute"
                    )));
                };
                let num_id = match id.parse::<i64>() {
                    Ok(v) => v,
                    Err(_) => {
                        if options.allow_invalid_point_ids {
                            invalid_points += 1;
                            continue;
                        }
                        return Err(GovXmlError::XmlParse(format!(
                            "surface `{name}`: invalid non-i64 <P id=\"{id}\">"
                        )));
                    }
                };
                if !seen_ids.insert(num_id) {
                    return Err(GovXmlError::XmlParse(format!(
                        "surface `{name}`: duplicate <P id=\"{num_id}\">"
                    )));
                }
                let Some(text) = p.text() else {
                    invalid_points += 1;
                    continue;
                };
                let mut toks = text.split_whitespace();
                let parsed_xyz = match (toks.next(), toks.next(), toks.next()) {
                    (Some(sn), Some(se), Some(sz)) => match (
                        sn.parse::<f64>().ok().filter(|v| v.is_finite()),
                        se.parse::<f64>().ok().filter(|v| v.is_finite()),
                        sz.parse::<f64>().ok().filter(|v| v.is_finite()),
                    ) {
                        (Some(n), Some(e), Some(z)) => Some((n, e, z)),
                        _ => None,
                    },
                    _ => None,
                };
                if let Some((n, e, z)) = parsed_xyz {
                    let idx = vertices.len();
                    id_to_idx.insert(num_id, idx);
                    vertices.push(LandXmlPoint3d {
                        id: num_id.to_string(),
                        northing: n,
                        easting: e,
                        elevation: z,
                    });
                    min_z = min_z.min(z);
                    max_z = max_z.max(z);
                } else {
                    invalid_points += 1;
                }
            }
        }

        let mut triangles = Vec::new();
        let mut hidden_faces = 0usize;
        let mut invalid_faces = 0usize;
        if let Some(faces) = def
            .children()
            .find(|n| n.is_element() && n.tag_name().name() == "Faces")
        {
            for f in faces
                .children()
                .filter(|n| n.is_element() && n.tag_name().name() == "F")
            {
                if f.attribute("i").is_some_and(|v| v.trim() == "1") {
                    hidden_faces += 1;
                    continue;
                }
                let Some(text) = f.text() else {
                    invalid_faces += 1;
                    continue;
                };
                let mut toks = text.split_whitespace();
                let parsed_ids = match (toks.next(), toks.next(), toks.next()) {
                    (Some(a), Some(b), Some(c)) => match (
                        a.parse::<i64>().ok(),
                        b.parse::<i64>().ok(),
                        c.parse::<i64>().ok(),
                    ) {
                        (Some(id1), Some(id2), Some(id3)) => Some((id1, id2, id3)),
                        _ => None,
                    },
                    _ => None,
                };
                if let Some((id1, id2, id3)) = parsed_ids
                    && let (Some(&v1), Some(&v2), Some(&v3)) = (
                        id_to_idx.get(&id1),
                        id_to_idx.get(&id2),
                        id_to_idx.get(&id3),
                    )
                    && v1 != v2
                    && v2 != v3
                    && v1 != v3
                    && !is_degenerate_triangle(&vertices[v1], &vertices[v2], &vertices[v3])
                {
                    triangles.push(LandXmlTinTriangle { v1, v2, v3 });
                } else {
                    invalid_faces += 1;
                }
            }
        }

        surfaces.push(LandXmlTinSurface {
            name,
            group_name,
            surf_type,
            vertices,
            triangles,
            min_elevation: min_z.is_finite().then_some(min_z),
            max_elevation: max_z.is_finite().then_some(max_z),
            invalid_points,
            hidden_faces,
            invalid_faces,
        });
    }

    Ok(LandXmlModel {
        version,
        project_name,
        units,
        coord_system,
        alignments,
        surfaces,
    })
}

fn is_degenerate_triangle(p1: &LandXmlPoint3d, p2: &LandXmlPoint3d, p3: &LandXmlPoint3d) -> bool {
    let dn1 = p2.northing - p1.northing;
    let de1 = p2.easting - p1.easting;
    let dz1 = p2.elevation - p1.elevation;
    let dn2 = p3.northing - p1.northing;
    let de2 = p3.easting - p1.easting;
    let dz2 = p3.elevation - p1.elevation;

    let len1_sq = dn1 * dn1 + de1 * de1 + dz1 * dz1;
    let len2_sq = dn2 * dn2 + de2 * de2 + dz2 * dz2;
    if !len1_sq.is_finite() || !len2_sq.is_finite() || len1_sq == 0.0 || len2_sq == 0.0 {
        return true;
    }

    let cx = de1 * dz2 - dz1 * de2;
    let cy = dz1 * dn2 - dn1 * dz2;
    let cz = dn1 * de2 - de1 * dn2;
    let cross_sq = cx * cx + cy * cy + cz * cz;
    !cross_sq.is_finite() || cross_sq <= 1e-24 * len1_sq * len2_sq
}

fn extract_alignment_profiles(align: Node<'_, '_>) -> Vec<LandXmlProfile> {
    enum RawVert {
        Pvi { sta: f64, elev: f64 },
        Para { sta: f64, elev: f64, length: f64 },
    }
    impl RawVert {
        fn sta_elev(&self) -> (f64, f64) {
            match *self {
                Self::Pvi { sta, elev } | Self::Para { sta, elev, .. } => (sta, elev),
            }
        }
    }

    const PARA_STEPS: usize = 16;
    let mut profiles = Vec::new();

    for prof in align
        .children()
        .filter(|n| n.is_element() && n.tag_name().name() == "Profile")
    {
        let prof_name = prof
            .attribute("name")
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("-");
        for pa in prof
            .children()
            .filter(|n| n.is_element() && n.tag_name().name() == "ProfAlign")
        {
            let name = pa
                .attribute("name")
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or(prof_name)
                .to_owned();
            let mut raw = Vec::new();
            for child in pa.children().filter(Node::is_element) {
                let tag = child.tag_name().name();
                if !matches!(tag, "PVI" | "ParaCurve") {
                    continue;
                }
                let Some(text) = child.text() else {
                    continue;
                };
                let mut nums = text
                    .split_whitespace()
                    .filter_map(|t| t.parse::<f64>().ok())
                    .filter(|v| v.is_finite());
                let (Some(sta), Some(elev)) = (nums.next(), nums.next()) else {
                    continue;
                };
                if tag == "ParaCurve" {
                    let length = child
                        .attribute("length")
                        .and_then(|v| v.trim().parse::<f64>().ok())
                        .filter(|v| v.is_finite() && *v > 0.0)
                        .unwrap_or(0.0);
                    raw.push(RawVert::Para { sta, elev, length });
                } else {
                    raw.push(RawVert::Pvi { sta, elev });
                }
            }

            let mut elements = Vec::with_capacity(raw.len());
            let mut sampled_points: Vec<LandXmlProfilePoint> = Vec::new();
            let push_prof_pt = |pts: &mut Vec<LandXmlProfilePoint>, pt: LandXmlProfilePoint| {
                let dup = pts.last().is_some_and(|p| {
                    (p.sta - pt.sta).abs() < 1e-9 && (p.elevation - pt.elevation).abs() < 1e-9
                });
                if !dup {
                    pts.push(pt);
                }
            };

            for (idx, item) in raw.iter().enumerate() {
                match *item {
                    RawVert::Pvi { sta, elev } => {
                        push_prof_pt(
                            &mut sampled_points,
                            LandXmlProfilePoint {
                                sta,
                                elevation: elev,
                            },
                        );
                        elements.push(LandXmlProfileElement::Pvi {
                            sta,
                            elevation: elev,
                        });
                    }
                    RawVert::Para { sta, elev, length } => {
                        let grade_in = idx.checked_sub(1).and_then(|pi| {
                            let (ps, pz) = raw[pi].sta_elev();
                            let ds = sta - ps;
                            (ds.abs() > 1e-9).then_some((elev - pz) / ds)
                        });
                        let grade_out = raw.get(idx + 1).and_then(|next| {
                            let (ns, nz) = next.sta_elev();
                            let ds = ns - sta;
                            (ds.abs() > 1e-9).then_some((nz - elev) / ds)
                        });
                        let mut curve_pts = Vec::new();
                        if length > 1e-9
                            && let (Some(g1), Some(g2)) = (grade_in, grade_out)
                        {
                            let half = 0.5 * length;
                            let s_start = sta - half;
                            let z_start = elev - g1 * half;
                            for step in 0..=PARA_STEPS {
                                let x = length * (step as f64 / PARA_STEPS as f64);
                                let z = z_start + g1 * x + 0.5 * (g2 - g1) * x * x / length;
                                let pt = LandXmlProfilePoint {
                                    sta: s_start + x,
                                    elevation: z,
                                };
                                curve_pts.push(pt);
                                push_prof_pt(&mut sampled_points, pt);
                            }
                        } else {
                            let pt = LandXmlProfilePoint {
                                sta,
                                elevation: elev,
                            };
                            curve_pts.push(pt);
                            push_prof_pt(&mut sampled_points, pt);
                        }
                        elements.push(LandXmlProfileElement::ParaCurve {
                            pvi_sta: sta,
                            pvi_elevation: elev,
                            length,
                            grade_in,
                            grade_out,
                            sampled_points: curve_pts,
                        });
                    }
                }
            }

            if !elements.is_empty() {
                profiles.push(LandXmlProfile {
                    name,
                    elements,
                    sampled_points,
                });
            }
        }
    }

    profiles
}

fn parse_radius(raw: &str) -> Option<f64> {
    let t = raw.trim();
    if t.eq_ignore_ascii_case("INF") || t.eq_ignore_ascii_case("infinite") {
        None
    } else {
        t.parse::<f64>().ok().filter(|v| v.is_finite() && *v > 0.0)
    }
}

/// Sample points along a clothoid (Euler spiral) using 8-point Gauss-Legendre quadrature.
#[allow(clippy::too_many_arguments)]
fn sample_spiral_points(
    start: Option<(f64, f64)>,
    end: Option<(f64, f64)>,
    pi: Option<(f64, f64)>,
    length: f64,
    radius_start: Option<f64>,
    radius_end: Option<f64>,
    dir_start_deg: Option<f64>,
    rotation: &str,
) -> Vec<(f64, f64)> {
    const STEPS: usize = 16;
    // Symmetric positive nodes and weights for 8-point Gauss-Legendre quadrature on [-1, 1].
    const GL8: [(f64, f64); 4] = [
        (0.183_434_642_495_649_8, 0.362_683_783_378_362),
        (0.525_532_409_916_329, 0.313_706_645_877_887_29),
        (0.796_666_477_413_626_7, 0.222_381_034_453_374_47),
        (0.960_289_856_497_536_2, 0.101_228_536_290_376_26),
    ];

    let Some(s) = start else {
        return end.into_iter().collect();
    };
    if length <= 1e-6 {
        return match end {
            Some(e) => vec![s, e],
            None => vec![s],
        };
    }

    let k0 = radius_start.map_or(0.0, |r| 1.0 / r);
    let k1 = radius_end.map_or(0.0, |r| 1.0 / r);
    let sign = if rotation.eq_ignore_ascii_case("ccw") {
        -1.0
    } else {
        1.0
    };
    // Surveying azimuth: 0 deg = North (+N), clockwise toward East (+E).
    let theta0 = if let Some(deg) = dir_start_deg {
        deg.to_radians()
    } else if let Some(p) = pi {
        (p.1 - s.1).atan2(p.0 - s.0)
    } else if let Some(e) = end {
        (e.1 - s.1).atan2(e.0 - s.0)
    } else {
        0.0
    };

    let ds = length / STEPS as f64;
    let mut n = s.0;
    let mut e = s.1;
    let mut pts = Vec::with_capacity(STEPS + 1);
    pts.push((n, e));
    for step in 0..STEPS {
        let a = step as f64 * ds;
        let b = (step + 1) as f64 * ds;
        let mid = 0.5 * (a + b);
        let half = 0.5 * (b - a);
        let mut dn_seg = 0.0_f64;
        let mut de_seg = 0.0_f64;
        for &(xi, w) in &GL8 {
            for s_q in [mid - half * xi, mid + half * xi] {
                let theta = theta0 + sign * (k0 * s_q + 0.5 * (k1 - k0) * s_q * s_q / length);
                dn_seg += w * theta.cos();
                de_seg += w * theta.sin();
            }
        }
        n += half * dn_seg;
        e += half * de_seg;
        pts.push((n, e));
    }

    // If an explicit <End> is supplied, smoothly distribute residual drift so endpoints match exactly.
    if let Some(target_end) = end {
        let last = pts[STEPS];
        let dn = target_end.0 - last.0;
        let de = target_end.1 - last.1;
        for (i, p) in pts.iter_mut().enumerate() {
            let t = i as f64 / STEPS as f64;
            p.0 += dn * t;
            p.1 += de * t;
        }
    }
    pts
}

fn project_cross_sect(
    centerline: &[(f64, f64)],
    target_dist: f64,
    points: &[LandXmlCrossSectPoint],
) -> Vec<LandXmlPoint3d> {
    if centerline.len() < 2 || points.is_empty() {
        return Vec::new();
    }
    // Walk polyline segments to locate (N, E) and local unit tangent (tn, te) at target_dist.
    let mut acc = 0.0_f64;
    let mut chosen = (centerline[0], centerline[1], 0.0_f64);
    let mut found = false;
    for w in centerline.windows(2) {
        let seg_len = (w[1].0 - w[0].0).hypot(w[1].1 - w[0].1);
        if seg_len < 1e-9 {
            continue;
        }
        if target_dist <= acc + seg_len {
            let t = ((target_dist - acc) / seg_len).clamp(0.0, 1.0);
            chosen = (w[0], w[1], t);
            found = true;
            break;
        }
        acc += seg_len;
        chosen = (w[0], w[1], 1.0);
    }
    let _ = found;
    let (a, b, t) = chosen;
    let dn = b.0 - a.0;
    let de = b.1 - a.1;
    let seg_len = dn.hypot(de).max(1e-9);
    let tn = dn / seg_len;
    let te = de / seg_len;
    // Right-hand surveying normal: heading North (1, 0) -> East (0, 1) => (-te, tn).
    // Wait: (1, 0) -> (0, 1); check heading East (0, 1) -> South (-1, 0). Exact!
    let rn = -te;
    let re = tn;
    let base_n = a.0 + dn * t;
    let base_e = a.1 + de * t;

    points
        .iter()
        .enumerate()
        .map(|(i, p)| LandXmlPoint3d {
            id: p.code.clone().unwrap_or_else(|| format!("xs_{i}")),
            northing: base_n + rn * p.offset,
            easting: base_e + re * p.offset,
            elevation: p.elevation,
        })
        .collect()
}
