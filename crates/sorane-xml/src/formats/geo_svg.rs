// SPDX-License-Identifier: MIT OR Apache-2.0

//! Shared SVG map projection, North arrow, scale bar, and polygon area helpers
//! used across geospatial format readers (`gsi_gml`, `plateau_citygml`, `landxml`, `kml_gpx`, `jma`).

use std::fmt::Write as _;

/// Outline-first CJK sans-serif font stack for crisp standalone and rasterized SVG labels.
pub(crate) const SVG_FONT_SANS: &str = "'BIZ UDPGothic','Hiragino Sans','Hiragino Kaku Gothic ProN','Yu Gothic UI','Yu Gothic','Meiryo','Noto Sans CJK JP','IPAexGothic',sans-serif";

/// Outline-first CJK monospace font stack for SVG code/path columns.
pub(crate) const SVG_FONT_MONO: &str = "'BIZ UDGothic','Cascadia Mono','SFMono-Regular',Consolas,'Menlo','Noto Sans Mono CJK JP',monospace";

/// Return true when `srs_name` indicates a projected planar coordinate system (meters)
/// or when coordinate bounds fall outside geographic `[-90, 90] x [-180, 180]` degrees.
pub(crate) fn is_projected_crs(
    srs_name: &str,
    min_n: f64,
    max_n: f64,
    min_e: f64,
    max_e: f64,
) -> bool {
    let lower = srs_name.to_ascii_lowercase();
    let named_projected = lower.contains("平面直角")
        || lower.contains("3857")
        || (6669..=6687).any(|epsg| lower.contains(&epsg.to_string()))
        || (2443..=2461).any(|epsg| lower.contains(&epsg.to_string()))
        || (3097..=3100).any(|epsg| lower.contains(&epsg.to_string()));
    if named_projected {
        return true;
    }
    !(-90.0..=90.0).contains(&min_n)
        || !(-90.0..=90.0).contains(&max_n)
        || !(-180.0..=180.0).contains(&min_e)
        || !(-180.0..=180.0).contains(&max_e)
}

/// Horizontal aspect-ratio scaling factor (`1.0` for projected planar meters,
/// `cos(mean_lat)` for geographic latitude/longitude degrees).
pub(crate) fn cos_lat_scale(projected: bool, min_n: f64, max_n: f64) -> f64 {
    if projected {
        1.0
    } else {
        let mean_lat = ((min_n + max_n) * 0.5).clamp(-85.0, 85.0);
        mean_lat.to_radians().cos().max(0.1)
    }
}

/// Absolute 2D polygon area using the shoelace formula.
#[cfg(feature = "jp-gov")]
pub(crate) fn shoelace_area_2d(coords: &[(f64, f64)]) -> f64 {
    if coords.len() < 3 {
        return 0.0;
    }
    let mut sum = 0.0_f64;
    for i in 0..coords.len() {
        let (x1, y1) = coords[i];
        let (x2, y2) = coords[(i + 1) % coords.len()];
        sum += x1 * y2 - x2 * y1;
    }
    (sum * 0.5).abs()
}

/// Draw a compact North arrow centered horizontally at `na_x`.
pub(crate) fn draw_north_arrow(svg: &mut String, na_x: f64, na_y: f64) {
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
        r##"<text x="{na_x:.1}" y="{:.1}" text-anchor="middle" fill="#0f172a" font-size="11" font-weight="bold">N</text>"##,
        na_y - 26.0
    );
}

/// Draw a metric scale bar for a projected coordinate plot.
/// `scale_px_per_unit` is pixels per coordinate unit; `meters_per_unit` converts that unit to meters.
pub(crate) fn draw_metric_scale_bar(
    svg: &mut String,
    bx: f64,
    by: f64,
    scale_px_per_unit: f64,
    meters_per_unit: f64,
) {
    if scale_px_per_unit <= 0.0
        || !scale_px_per_unit.is_finite()
        || meters_per_unit <= 0.0
        || !meters_per_unit.is_finite()
    {
        return;
    }
    let px_per_meter = scale_px_per_unit / meters_per_unit;
    if px_per_meter <= 0.0 || !px_per_meter.is_finite() {
        return;
    }
    let target_meters = 140.0 / px_per_meter;
    let nice_meters = nice_scale_length(target_meters);
    let bar_px = (nice_meters * px_per_meter).clamp(24.0, 220.0);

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
        format!("{nice_meters:.2} m")
    };
    let _ = writeln!(
        svg,
        r##"<text x="{:.1}" y="{:.1}" fill="#334155" font-size="11">{scale_label}</text>"##,
        bx + bar_px + 8.0,
        by + 4.0
    );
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

/// Format projected `(lat, lon)` points into an SVG `points` attribute string.
#[cfg(feature = "jp-gov")]
pub(crate) fn format_svg_points(
    coords: &[(f64, f64)],
    to_svg: impl Fn(f64, f64) -> (f64, f64),
) -> String {
    let mut out = String::new();
    for (i, &(lat, lon)) in coords.iter().enumerate() {
        let (px, py) = to_svg(lat, lon);
        if i > 0 {
            out.push(' ');
        }
        let _ = write!(out, "{px:.1},{py:.1}");
    }
    out
}
