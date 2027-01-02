// SPDX-License-Identifier: MIT OR Apache-2.0

//! 2D plan-view SVG preview rendering for PLATEAU CityGML building footprints.

use super::*;

pub(super) struct Footprint {
    pub(super) is_building: bool,
    pub(super) tag: String,
    pub(super) height_m: Option<f64>,
    pub(super) coords: Vec<(f64, f64)>,
    pub(super) interiors: Vec<Vec<(f64, f64)>>,
}

pub(super) fn height_fill_color(height_m: Option<f64>) -> &'static str {
    match height_m {
        Some(h) if h >= 60.0 => "#1e3a8a",
        Some(h) if h >= 30.0 => "#1d4ed8",
        Some(h) if h >= 12.0 => "#60a5fa",
        Some(_) => "#cbd5e1",
        None => "#94a3b8",
    }
}

pub(super) fn render_plateau_svg(
    title: &str,
    version: &str,
    srs_name: &str,
    total_objects: usize,
    footprints: &[Footprint],
) -> String {
    let width = 800.0_f64;
    let height = 520.0_f64;
    let map_left = 24.0_f64;
    let map_top = 58.0_f64;
    let map_w = 752.0_f64;
    let map_h = 426.0_f64;

    let mut min_lat = f64::INFINITY;
    let mut max_lat = f64::NEG_INFINITY;
    let mut min_lon = f64::INFINITY;
    let mut max_lon = f64::NEG_INFINITY;
    for fp in footprints {
        for &(lat, lon) in &fp.coords {
            min_lat = min_lat.min(lat);
            max_lat = max_lat.max(lat);
            min_lon = min_lon.min(lon);
            max_lon = max_lon.max(lon);
        }
    }

    let projected =
        crate::formats::geo_svg::is_projected_crs(srs_name, min_lat, max_lat, min_lon, max_lon);
    let cos_lat = crate::formats::geo_svg::cos_lat_scale(projected, min_lat, max_lat);
    let min_sx = min_lon * cos_lat;
    let max_sx = max_lon * cos_lat;
    let min_sy = -max_lat;
    let max_sy = -min_lat;
    let span_x = (max_sx - min_sx).max(1e-6);
    let span_y = (max_sy - min_sy).max(1e-6);
    let pad = 22.0_f64;
    let scale = ((map_w - 2.0 * pad) / span_x).min((map_h - 2.0 * pad) / span_y);
    let drawn_w = span_x * scale;
    let drawn_h = span_y * scale;
    let off_x = map_left + (map_w - drawn_w) * 0.5;
    let off_y = map_top + (map_h - drawn_h) * 0.5;

    let to_svg = |lat: f64, lon: f64| -> (f64, f64) {
        let sx = lon * cos_lat;
        let sy = -lat;
        (off_x + (sx - min_sx) * scale, off_y + (sy - min_sy) * scale)
    };

    let mut svg = String::new();
    let _ = writeln!(
        svg,
        r#"<svg xmlns="http://www.w3.org/2000/svg" width="{width:.0}" height="{height:.0}" viewBox="0 0 {width:.0} {height:.0}" role="img" font-family="{}" text-rendering="geometricPrecision" shape-rendering="geometricPrecision">"#,
        crate::formats::geo_svg::SVG_FONT_SANS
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

    let badge = format!("CityGML {version} / {total_objects}件");
    let _ = writeln!(
        svg,
        r##"<rect x="576" y="10" width="204" height="24" rx="12" fill="#1e40af"/>"##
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

    for fp in footprints.iter().filter(|f| !f.is_building) {
        let (fill, stroke) = match fp.tag.as_str() {
            "WaterBody" => ("#bfdbfe", "#3b82f6"),
            "Road" => ("#e2e8f0", "#94a3b8"),
            "Bridge" => ("#fde68a", "#d97706"),
            _ => ("#ecfdf5", "#6ee7b7"),
        };
        let pts = format_svg_points(&fp.coords, to_svg);
        let _ = writeln!(
            svg,
            r#"<polygon points="{pts}" fill="{fill}" stroke="{stroke}" stroke-width="0.9"/>"#
        );
    }

    for fp in footprints.iter().filter(|f| f.is_building) {
        let fill = height_fill_color(fp.height_m);
        if fp.interiors.is_empty() {
            let pts = format_svg_points(&fp.coords, to_svg);
            let _ = writeln!(
                svg,
                r##"<polygon points="{pts}" fill="{fill}" stroke="#0f172a" stroke-width="0.9" fill-opacity="0.88"/>"##
            );
        } else {
            let mut d = format_svg_path_ring(&fp.coords, to_svg);
            for hole in &fp.interiors {
                if hole.len() >= 3 {
                    d.push(' ');
                    d.push_str(&format_svg_path_ring(hole, to_svg));
                }
            }
            let _ = writeln!(
                svg,
                r##"<path d="{d}" fill="{fill}" fill-rule="evenodd" stroke="#0f172a" stroke-width="0.9" fill-opacity="0.88"/>"##
            );
        }
    }

    crate::formats::geo_svg::draw_north_arrow(&mut svg, map_left + map_w - 30.0, map_top + 46.0);
    if projected {
        crate::formats::geo_svg::draw_metric_scale_bar(
            &mut svg,
            map_left + 14.0,
            map_top + map_h - 18.0,
            scale,
            1.0,
        );
    }

    let legend = [
        ("#cbd5e1", "<12m"),
        ("#60a5fa", "12-30m"),
        ("#1d4ed8", "30-60m"),
        ("#1e3a8a", "60m+"),
    ];
    let mut lx = map_left;
    for (color, lbl) in legend {
        let _ = writeln!(
            svg,
            r##"<rect x="{lx:.0}" y="495" width="12" height="10" fill="{color}" stroke="#0f172a" stroke-width="0.5"/>"##
        );
        let _ = writeln!(
            svg,
            r##"<text x="{:.0}" y="504" fill="#334155" font-size="10">{}</text>"##,
            lx + 16.0,
            crate::xml_util::escape_xml(lbl)
        );
        lx += 66.0;
    }

    let _ = writeln!(
        svg,
        r##"<text x="776" y="504" text-anchor="end" fill="#64748b" font-size="10">PLATEAU / CityGML 建築物フットプリントビュー</text>"##
    );
    svg.push_str("</svg>\n");
    svg
}

use crate::formats::geo_svg::format_svg_points;

pub(super) fn format_svg_path_ring(
    coords: &[(f64, f64)],
    to_svg: impl Fn(f64, f64) -> (f64, f64),
) -> String {
    let mut out = String::new();
    for (i, &(lat, lon)) in coords.iter().enumerate() {
        let (px, py) = to_svg(lat, lon);
        if i == 0 {
            let _ = write!(out, "M{px:.1},{py:.1}");
        } else {
            let _ = write!(out, " L{px:.1},{py:.1}");
        }
    }
    out.push('Z');
    out
}

// ---------------------------------------------------------------------------
// Typed PLATEAU / CityGML Building IR
// ---------------------------------------------------------------------------
