// SPDX-License-Identifier: MIT OR Apache-2.0

//! SVG map preview rendering for GSI Fundamental Geospatial Data (FGD GML).

use super::*;

pub(super) fn render_gsi_svg(
    title: &str,
    srs_name: &str,
    total_features: usize,
    geoms: &[DrawnGeom],
    envelope: Option<((f64, f64), (f64, f64))>,
    dem_info: Option<&DemSummary>,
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

    for g in geoms {
        for &(lat, lon) in &g.coords {
            min_lat = min_lat.min(lat);
            max_lat = max_lat.max(lat);
            min_lon = min_lon.min(lon);
            max_lon = max_lon.max(lon);
        }
    }
    if (!min_lat.is_finite() || !min_lon.is_finite())
        && let Some((lc, uc)) = envelope
    {
        min_lat = lc.0.min(uc.0);
        max_lat = lc.0.max(uc.0);
        min_lon = lc.1.min(uc.1);
        max_lon = lc.1.max(uc.1);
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

    let badge = if srs_name.is_empty() {
        format!("{total_features}地物")
    } else {
        format!(
            "{} / {total_features}地物",
            truncate_chars(srs_hint(srs_name).unwrap_or(srs_name), 12)
        )
    };
    let _ = writeln!(
        svg,
        r##"<rect x="576" y="10" width="204" height="24" rx="12" fill="#0f766e"/>"##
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

    if geoms.is_empty() && envelope.is_some() {
        // DEM envelope preview box when only gridded elevation data exists.
        let (x1, y1) = to_svg(max_lat, min_lon);
        let (x2, y2) = to_svg(min_lat, max_lon);
        let rw = (x2 - x1).max(20.0);
        let rh = (y2 - y1).max(20.0);
        let _ = writeln!(
            svg,
            r##"<rect x="{x1:.1}" y="{y1:.1}" width="{rw:.1}" height="{rh:.1}" fill="#ecfeff" stroke="#0891b2" stroke-width="1.5" stroke-dasharray="6,4"/>"##
        );
        let label = dem_info
            .and_then(|d| {
                d.elevation_stats
                    .map(|(mn, mx, _)| format!("DEM 標高 {mn:.1} 〜 {mx:.1} m"))
            })
            .unwrap_or_else(|| "DEM グリッド範囲".into());
        let _ = writeln!(
            svg,
            r##"<text x="{:.1}" y="{:.1}" text-anchor="middle" dominant-baseline="central" fill="#0e7490" font-size="13" font-weight="bold">{}</text>"##,
            x1 + rw * 0.5,
            y1 + rh * 0.5,
            escape_xml(&label)
        );
    }

    // Layer order: polygons -> polylines -> points
    for g in geoms {
        if !matches!(g.kind, GeomKind::Polygon) {
            continue;
        }
        let (fill, stroke, sw, dash) = match g.tag.as_str() {
            "WA" => ("#dbeafe", "#2563eb", "1.0", ""),
            "BldA" => ("#e2e8f0", "#334155", "1.0", ""),
            "AdmArea" => ("#f8fafc", "#475569", "1.2", r#" stroke-dasharray="5,3""#),
            _ => ("#eff6ff", "#0f766e", "1.0", ""),
        };
        let pts = format_svg_points(&g.coords, to_svg);
        let _ = writeln!(
            svg,
            r#"<polygon points="{pts}" fill="{fill}" stroke="{stroke}" stroke-width="{sw}"{dash}/>"#
        );
    }

    for g in geoms {
        if !matches!(g.kind, GeomKind::Polyline) {
            continue;
        }
        let (stroke, sw, dash) = match g.tag.as_str() {
            "WL" | "Cstline" => ("#2563eb", "1.3", ""),
            "RdEdg" | "RdCompt" => ("#64748b", "1.4", ""),
            "RailCL" => ("#b45309", "1.8", r#" stroke-dasharray="6,3""#),
            "Cntr" => ("#d97706", "0.9", ""),
            "AdmBdry" => ("#475569", "1.3", r#" stroke-dasharray="5,3""#),
            _ => ("#334155", "1.2", ""),
        };
        let pts = format_svg_points(&g.coords, to_svg);
        let _ = writeln!(
            svg,
            r#"<polyline points="{pts}" fill="none" stroke="{stroke}" stroke-width="{sw}"{dash}/>"#
        );
    }

    for g in geoms {
        if !matches!(g.kind, GeomKind::Point) {
            continue;
        }
        for &(lat, lon) in &g.coords {
            let (px, py) = to_svg(lat, lon);
            let _ = writeln!(
                svg,
                r##"<circle cx="{px:.1}" cy="{py:.1}" r="3.2" fill="#dc2626" stroke="#ffffff" stroke-width="0.8"/>"##
            );
        }
    }

    // North arrow in top-right of map canvas
    crate::formats::geo_svg::draw_north_arrow(&mut svg, map_left + map_w - 30.0, map_top + 46.0);

    // Scale bar (for projected planar meters) or coordinate bounds footer
    if projected {
        crate::formats::geo_svg::draw_metric_scale_bar(&mut svg, map_left, 500.0, scale, 1.0);
    } else {
        let _ = writeln!(
            svg,
            r##"<text x="{map_left:.0}" y="504" fill="#475569" font-size="10">({min_lat:.4}, {min_lon:.4}) 〜 ({max_lat:.4}, {max_lon:.4})</text>"##
        );
    }
    let _ = writeln!(
        svg,
        r##"<text x="776" y="504" text-anchor="end" fill="#64748b" font-size="10">国土地理院 基盤地図情報 / 国土数値情報 GML ビュー</text>"##
    );
    svg.push_str("</svg>\n");
    svg
}

use crate::formats::geo_svg::format_svg_points;
