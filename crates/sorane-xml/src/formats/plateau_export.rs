// SPDX-License-Identifier: MIT OR Apache-2.0

//! 3D isometric projection, interactive 3D scene payload, and standard GIS/3D
//! exporters (RFC 7946 GeoJSON, Wavefront OBJ, binary glTF 2.0 / GLB) for
//! [`super::plateau_citygml::PlateauCityModel`].

use std::fmt::Write as _;

use serde::{Deserialize, Serialize};

use super::plateau_citygml::{PlateauBuilding, PlateauCityModel, PlateauSurface3D};
use crate::xml_util::{escape_xml, truncate_chars};

const MAX_RENDER_BUILDINGS: usize = 600;
const MAX_EXPORT_BUILDINGS: usize = 2_000;
const MAX_SCENE_BUILDINGS: usize = 600;
const MAX_LOD2_SURFACES_PER_BLDG: usize = 256;

/// Color encoding mode for PLATEAU 3D visualization and glTF vertex colors.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PlateauColorMode {
    /// Highlight flood/landslide risk in amber/red, otherwise shade by building height.
    #[default]
    HeightAndRisk,
    /// Shade purely by building height above ground.
    Height,
    /// Emphasize disaster risk (river flood, inland flood, tsunami, landslide).
    DisasterRisk,
    /// Color by building usage category (office, commercial, residential, public, etc.).
    Usage,
    /// Color by ground elevation (`base_elevation_m`).
    Elevation,
}

impl PlateauColorMode {
    /// Parse a color mode from a string identifier.
    pub fn parse(raw: &str) -> Self {
        match raw.trim().to_ascii_lowercase().as_str() {
            "height" => Self::Height,
            "risk" | "flood" | "disaster" | "disaster_risk" => Self::DisasterRisk,
            "usage" => Self::Usage,
            "elevation" | "terrain" | "z" => Self::Elevation,
            _ => Self::HeightAndRisk,
        }
    }
}

/// Camera and rendering options for [`render_isometric_svg_with_options`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Plateau3dOptions {
    /// Camera azimuth angle in degrees (`0..360`; `45` looks from SW toward NE).
    #[serde(default = "default_azimuth_deg")]
    pub azimuth_deg: f64,
    /// Camera elevation pitch in degrees (`5..85`; `30` is classic isometric).
    #[serde(default = "default_elevation_deg")]
    pub elevation_deg: f64,
    /// Color shading mode.
    #[serde(default)]
    pub color_mode: PlateauColorMode,
    /// When true, preserve relative ground elevation (`base_elevation_m`) on sloped terrain.
    #[serde(default = "default_true")]
    pub use_true_elevation: bool,
    /// When true, render actual LOD2/LOD3 3D surface polygons when available on a building.
    #[serde(default = "default_true")]
    pub use_lod2_surfaces: bool,
    /// Maximum extruded building height cap in meters (default `600.0`).
    #[serde(default = "default_max_height_m")]
    pub max_height_m: f64,
}

const fn default_azimuth_deg() -> f64 {
    45.0
}

const fn default_elevation_deg() -> f64 {
    30.0
}

const fn default_true() -> bool {
    true
}

const fn default_max_height_m() -> f64 {
    600.0
}

impl Default for Plateau3dOptions {
    fn default() -> Self {
        Self {
            azimuth_deg: default_azimuth_deg(),
            elevation_deg: default_elevation_deg(),
            color_mode: PlateauColorMode::default(),
            use_true_elevation: true,
            use_lod2_surfaces: true,
            max_height_m: default_max_height_m(),
        }
    }
}

/// Compact local-metric 3D building representation for interactive client-side
/// Canvas/SVG rendering without requiring external 3D libraries.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Plateau3dSceneBuilding {
    pub id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub usage: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub usage_code: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub address: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub storeys: Option<u32>,
    pub height_m: f64,
    pub base_z_m: f64,
    pub rel_base_z_m: f64,
    pub has_flood_risk: bool,
    pub has_landslide_risk: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub risk_summary: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub structure: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lod_type: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub lods: Vec<String>,
    /// Footprint exterior ring in local meters `(east_x, north_y)`.
    pub footprint_m: Vec<[f64; 2]>,
    /// Optional courtyard holes in local meters `(east_x, north_y)`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub interiors_m: Vec<Vec<[f64; 2]>>,
    /// Optional LOD2/LOD3 3D polygons in local meters `(east_x, north_y, rel_z)`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub faces_m: Vec<Plateau3dSceneFace>,
}

/// Single 3D polygon face in local metric scene coordinates.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Plateau3dSceneFace {
    pub role: String,
    pub ring: Vec<[f64; 3]>,
}

/// Interactive 3D scene payload returned to browser viewers for smooth client-side
/// azimuth/elevation rotation, hover inspection, and color-mode switching.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Plateau3dScene {
    pub version: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub model_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub srs_name: Option<String>,
    pub origin_lat: f64,
    pub origin_lon: f64,
    pub min_ground_z_m: f64,
    pub max_ground_z_m: f64,
    pub max_height_m: f64,
    pub total_buildings: usize,
    pub truncated: bool,
    pub has_lod2: bool,
    pub buildings: Vec<Plateau3dSceneBuilding>,
}

struct LocalFrame {
    ref_lat: f64,
    ref_lon: f64,
    m_per_lat: f64,
    m_per_lon: f64,
    min_ground_z: f64,
    max_ground_z: f64,
    projected: bool,
}

impl LocalFrame {
    fn from_buildings(model: &PlateauCityModel, buildings: &[&PlateauBuilding]) -> Option<Self> {
        let mut min_lat = f64::INFINITY;
        let mut max_lat = f64::NEG_INFINITY;
        let mut min_lon = f64::INFINITY;
        let mut max_lon = f64::NEG_INFINITY;
        let mut min_z = f64::INFINITY;
        let mut max_z = f64::NEG_INFINITY;

        for b in buildings {
            for &(lat, lon) in &b.footprint {
                if lat.is_finite() && lon.is_finite() {
                    min_lat = min_lat.min(lat);
                    max_lat = max_lat.max(lat);
                    min_lon = min_lon.min(lon);
                    max_lon = max_lon.max(lon);
                }
            }
            for s in &b.surfaces_3d {
                for &(lat, lon, z) in &s.exterior {
                    if lat.is_finite() && lon.is_finite() {
                        min_lat = min_lat.min(lat);
                        max_lat = max_lat.max(lat);
                        min_lon = min_lon.min(lon);
                        max_lon = max_lon.max(lon);
                    }
                    if z.is_finite() && z > -500.0 && z < 10_000.0 {
                        min_z = min_z.min(z);
                    }
                }
            }
            if let Some(bz) = b.base_elevation_m
                && bz.is_finite()
                && bz > -500.0
                && bz < 10_000.0
            {
                min_z = min_z.min(bz);
                max_z = max_z.max(bz);
            }
        }
        if !min_lat.is_finite() || !min_lon.is_finite() {
            return None;
        }
        if !min_z.is_finite() {
            min_z = 0.0;
        }
        if !max_z.is_finite() {
            max_z = min_z;
        }

        let srs = model.srs_name.as_deref().unwrap_or("");
        let projected = super::geo_svg::is_projected_crs(srs, min_lat, max_lat, min_lon, max_lon);
        let ref_lat = (min_lat + max_lat) * 0.5;
        let ref_lon = (min_lon + max_lon) * 0.5;
        let (m_per_lat, m_per_lon) = if projected {
            (1.0, 1.0)
        } else {
            (111_320.0, 111_320.0 * ref_lat.to_radians().cos().max(0.1))
        };

        Some(Self {
            ref_lat,
            ref_lon,
            m_per_lat,
            m_per_lon,
            min_ground_z: min_z,
            max_ground_z: max_z,
            projected,
        })
    }

    /// Convert `(lat_or_northing, lon_or_easting)` to local meters `(east_x, north_y)`.
    #[inline]
    fn to_xy(&self, lat: f64, lon: f64) -> (f64, f64) {
        (
            (lon - self.ref_lon) * self.m_per_lon,
            (lat - self.ref_lat) * self.m_per_lat,
        )
    }
}

fn effective_height_m(b: &PlateauBuilding, max_height_m: f64) -> f64 {
    let cap = max_height_m.clamp(20.0, 2_000.0);
    b.measured_height_m
        .filter(|&h| h.is_finite() && h > 0.0)
        .or(match (b.base_elevation_m, b.roof_elevation_m) {
            (Some(bz), Some(rz)) if rz > bz + 0.5 => Some(rz - bz),
            _ => None,
        })
        .or_else(|| {
            b.storeys_above_ground
                .filter(|&s| s > 0 && s < 200)
                .map(|s| s as f64 * 3.5)
        })
        .unwrap_or(6.0)
        .clamp(0.5, cap)
}

fn has_flood_risk(b: &PlateauBuilding) -> bool {
    b.flood_risks.iter().any(|r| {
        r.kind != "landslide"
            && (r.depth_m.is_some_and(|d| d > 0.0) || r.rank.is_some() || r.description.is_some())
    })
}

fn has_landslide_risk(b: &PlateauBuilding) -> bool {
    b.landslide_risk.is_some() || b.flood_risks.iter().any(|r| r.kind == "landslide")
}

fn format_risk_summary(b: &PlateauBuilding) -> Option<String> {
    let mut parts = Vec::new();
    for r in &b.flood_risks {
        let mut item = Vec::new();
        if let Some(ref d) = r.description {
            item.push(d.clone());
        }
        if let Some(ref rk) = r.rank {
            item.push(rk.clone());
        }
        if let Some(depth) = r.depth_m
            && depth > 0.0
        {
            item.push(format!("{depth:.2}m"));
        }
        if !item.is_empty() {
            parts.push(item.join(" "));
        }
    }
    if let Some(ref ls) = b.landslide_risk
        && !parts.iter().any(|p| p.contains(ls))
    {
        parts.push(ls.clone());
    }
    if parts.is_empty() {
        None
    } else {
        Some(parts.join(" / "))
    }
}

fn rgb_to_hex(rgb: [u8; 3]) -> String {
    format!("#{:02x}{:02x}{:02x}", rgb[0], rgb[1], rgb[2])
}

fn scale_rgb(rgb: [u8; 3], factor: f64) -> [u8; 3] {
    [
        ((rgb[0] as f64) * factor).clamp(0.0, 255.0) as u8,
        ((rgb[1] as f64) * factor).clamp(0.0, 255.0) as u8,
        ((rgb[2] as f64) * factor).clamp(0.0, 255.0) as u8,
    ]
}

fn building_base_rgb(
    b: &PlateauBuilding,
    height_m: f64,
    mode: PlateauColorMode,
    min_ground_z: f64,
    max_ground_z: f64,
) -> [u8; 3] {
    let flood = has_flood_risk(b);
    let landslide = has_landslide_risk(b);
    match mode {
        PlateauColorMode::DisasterRisk => {
            if landslide && flood {
                [220, 38, 38] // red-600
            } else if landslide {
                [234, 88, 12] // orange-600
            } else if flood {
                let max_d = b
                    .flood_risks
                    .iter()
                    .filter_map(|r| r.depth_m)
                    .fold(0.0_f64, f64::max);
                if max_d >= 3.0 {
                    [217, 119, 6]
                } else {
                    [245, 158, 11]
                }
            } else {
                [148, 163, 184]
            }
        }
        PlateauColorMode::Usage => match b.usage_code.as_deref().map(str::trim) {
            Some("401") => [37, 99, 235],          // office: blue
            Some("402" | "404") => [219, 39, 119], // commercial: pink
            Some("403") => [147, 51, 234],         // hotel: purple
            Some("411" | "412" | "413" | "414" | "415") => [22, 163, 74], // residential: green
            Some("421" | "422") => [13, 148, 136], // public/education: teal
            Some("431" | "441") => [100, 116, 139], // industrial/warehouse: slate
            _ => [148, 163, 184],
        },
        PlateauColorMode::Elevation => {
            let z = b.base_elevation_m.unwrap_or(min_ground_z);
            let span = (max_ground_z - min_ground_z).max(1.0);
            let t = ((z - min_ground_z) / span).clamp(0.0, 1.0);
            // Low (teal/green) -> Mid (amber) -> High (sienna/indigo)
            let r = (34.0 + t * 186.0) as u8;
            let g = (150.0 - (t - 0.5).abs() * 60.0) as u8;
            let bl = (160.0 - t * 115.0) as u8;
            [r, g, bl]
        }
        PlateauColorMode::Height => height_rgb(height_m),
        PlateauColorMode::HeightAndRisk => {
            if landslide {
                [234, 88, 12]
            } else if flood {
                [245, 158, 11]
            } else {
                height_rgb(height_m)
            }
        }
    }
}

fn height_rgb(height_m: f64) -> [u8; 3] {
    if height_m >= 100.0 {
        [30, 41, 138]
    } else if height_m >= 60.0 {
        [30, 58, 138]
    } else if height_m >= 30.0 {
        [29, 78, 216]
    } else if height_m >= 12.0 {
        [96, 165, 250]
    } else {
        [203, 213, 225]
    }
}

fn dedup_ring_2d(pts: &[(f64, f64)]) -> Vec<(f64, f64)> {
    let mut out: Vec<(f64, f64)> = Vec::with_capacity(pts.len());
    for &p in pts {
        if !p.0.is_finite() || !p.1.is_finite() {
            continue;
        }
        if let Some(&prev) = out.last()
            && (prev.0 - p.0).hypot(prev.1 - p.1) < 1e-6
        {
            continue;
        }
        out.push(p);
    }
    if out.len() >= 2 {
        let first = out[0];
        let last = *out.last().unwrap();
        if (first.0 - last.0).hypot(first.1 - last.1) < 1e-6 {
            out.pop();
        }
    }
    out
}

fn signed_area_2d(pts: &[(f64, f64)]) -> f64 {
    if pts.len() < 3 {
        return 0.0;
    }
    let mut sum = 0.0;
    for i in 0..pts.len() {
        let (x1, y1) = pts[i];
        let (x2, y2) = pts[(i + 1) % pts.len()];
        sum += x1 * y2 - x2 * y1;
    }
    sum * 0.5
}

/// Ensure ring is counter-clockwise (positive signed area in XY plane).
fn ensure_ccw(mut pts: Vec<(f64, f64)>) -> Vec<(f64, f64)> {
    if signed_area_2d(&pts) < 0.0 {
        pts.reverse();
    }
    pts
}

/// Render an isometric / axonometric 3D SVG view of a [`PlateauCityModel`] using
/// configurable camera angles, real terrain Z elevations, LOD2/LOD3 surfaces,
/// back-face wall culling, and color modes.
pub fn render_isometric_svg_with_options(
    model: &PlateauCityModel,
    opts: &Plateau3dOptions,
) -> Option<String> {
    let drawable: Vec<&PlateauBuilding> = model
        .buildings
        .iter()
        .filter(|b| b.footprint.len() >= 3 || !b.surfaces_3d.is_empty())
        .take(MAX_RENDER_BUILDINGS)
        .collect();
    if drawable.is_empty() {
        return None;
    }

    let frame = LocalFrame::from_buildings(model, &drawable)?;
    let az = opts.azimuth_deg.rem_euclid(360.0).to_radians();
    let el = opts.elevation_deg.clamp(5.0, 85.0).to_radians();
    let (sin_az, cos_az) = az.sin_cos();
    let (sin_el, cos_el) = el.sin_cos();

    // Camera view basis (right, up_screen, forward_depth):
    // Larger depth_val = farther from viewer (drawn first in painter's order).
    let project = |x: f64, y: f64, z: f64| -> (f64, f64, f64) {
        let rx = x * cos_az - y * sin_az;
        let ry = x * sin_az + y * cos_az;
        let sx = rx;
        let sy = -ry * sin_el - z * cos_el;
        let depth = ry * cos_el - z * sin_el;
        (sx, sy, depth)
    };

    // View direction vector pointing FROM scene TOWARD camera (in local meters East/North/Up)
    let view_dir = (-sin_az * cos_el, -cos_az * cos_el, sin_el);
    // Sun direction (SE elevated)
    let sun_dir = (0.45_f64, -0.55_f64, 0.70_f64);

    struct DrawPoly {
        pts_2d: Vec<(f64, f64)>,
        depth: f64,
        fill: String,
        stroke: &'static str,
        stroke_w: f64,
        opacity: f64,
        bldg_idx: usize,
    }

    let mut polys: Vec<DrawPoly> = Vec::new();
    let mut min_sx = f64::INFINITY;
    let mut max_sx = f64::NEG_INFINITY;
    let mut min_sy = f64::INFINITY;
    let mut max_sy = f64::NEG_INFINITY;

    let mut update_bounds = |pts: &[(f64, f64)]| {
        for &(px, py) in pts {
            if px.is_finite() && py.is_finite() {
                min_sx = min_sx.min(px);
                max_sx = max_sx.max(px);
                min_sy = min_sy.min(py);
                max_sy = max_sy.max(py);
            }
        }
    };

    for (bldg_idx, b) in drawable.iter().enumerate() {
        let height_m = effective_height_m(b, opts.max_height_m);
        let base_z = if opts.use_true_elevation {
            b.base_elevation_m
                .map(|z| (z - frame.min_ground_z).max(0.0))
                .unwrap_or(0.0)
        } else {
            0.0
        };
        let base_rgb = building_base_rgb(
            b,
            height_m,
            opts.color_mode,
            frame.min_ground_z,
            frame.max_ground_z,
        );

        let use_lod2 = opts.use_lod2_surfaces && !b.surfaces_3d.is_empty();
        if use_lod2 {
            for s in b.surfaces_3d.iter().take(MAX_LOD2_SURFACES_PER_BLDG) {
                if s.exterior.len() < 3 {
                    continue;
                }
                let verts3: Vec<(f64, f64, f64)> = s
                    .exterior
                    .iter()
                    .map(|&(lat, lon, z)| {
                        let (x, y) = frame.to_xy(lat, lon);
                        let rel_z = if opts.use_true_elevation {
                            (z - frame.min_ground_z).max(0.0)
                        } else {
                            (z - b.base_elevation_m.unwrap_or(frame.min_ground_z)).max(0.0)
                        };
                        (x, y, rel_z)
                    })
                    .collect();

                let normal = polygon_normal_3d(&verts3);
                let ndotl = (normal.0 * sun_dir.0 + normal.1 * sun_dir.1 + normal.2 * sun_dir.2)
                    .abs()
                    .clamp(0.0, 1.0);
                let shade = match s.role.as_str() {
                    "roof" => 0.85 + 0.25 * ndotl,
                    "ground" => 0.55,
                    "window" | "door" => 0.45,
                    _ => 0.58 + 0.30 * ndotl,
                };
                let rgb = if s.role == "window" {
                    [56, 189, 248]
                } else {
                    scale_rgb(base_rgb, shade)
                };

                let mut pts_2d = Vec::with_capacity(verts3.len());
                let mut depth_sum = 0.0;
                for &(x, y, z) in &verts3 {
                    let (sx, sy, d) = project(x, y, z);
                    pts_2d.push((sx, sy));
                    depth_sum += d;
                }
                update_bounds(&pts_2d);
                let mut depth = depth_sum / verts3.len() as f64;
                if s.role == "roof" {
                    depth -= 0.05;
                } else if s.role == "ground" {
                    depth += 0.2;
                }
                polys.push(DrawPoly {
                    pts_2d,
                    depth,
                    fill: rgb_to_hex(rgb),
                    stroke: "#0f172a",
                    stroke_w: if s.role == "roof" { 0.7 } else { 0.45 },
                    opacity: 0.92,
                    bldg_idx,
                });
            }
        } else {
            let raw_pts: Vec<(f64, f64)> = b
                .footprint
                .iter()
                .map(|&(lat, lon)| frame.to_xy(lat, lon))
                .collect();
            let pts = ensure_ccw(dedup_ring_2d(&raw_pts));
            if pts.len() < 3 {
                continue;
            }
            let top_z = base_z + height_m;

            // Ground shadow / base footprint
            let mut base_2d = Vec::with_capacity(pts.len());
            let mut base_depth = 0.0;
            for &(x, y) in &pts {
                let (sx, sy, d) = project(x, y, base_z);
                base_2d.push((sx, sy));
                base_depth += d;
            }
            update_bounds(&base_2d);
            polys.push(DrawPoly {
                pts_2d: base_2d,
                depth: base_depth / pts.len() as f64 + 0.5,
                fill: "#cbd5e1".into(),
                stroke: "#94a3b8",
                stroke_w: 0.5,
                opacity: 0.45,
                bldg_idx,
            });

            // Extruded walls with back-face culling (CCW ring -> outward normal is (dy, -dx, 0))
            for i in 0..pts.len() {
                let (x1, y1) = pts[i];
                let (x2, y2) = pts[(i + 1) % pts.len()];
                let dx = x2 - x1;
                let dy = y2 - y1;
                let len = dx.hypot(dy);
                if len < 1e-4 {
                    continue;
                }
                let nx = dy / len;
                let ny = -dx / len;
                // Back-face cull walls facing away from the camera
                let facing = nx * view_dir.0 + ny * view_dir.1;
                if facing < -0.05 {
                    continue;
                }
                let ndotl = (nx * sun_dir.0 + ny * sun_dir.1).clamp(-1.0, 1.0);
                let shade = 0.55 + 0.28 * (ndotl * 0.5 + 0.5);
                let wall_rgb = scale_rgb(base_rgb, shade);

                let (bx1, by1, d1) = project(x1, y1, base_z);
                let (bx2, by2, d2) = project(x2, y2, base_z);
                let (tx2, ty2, d3) = project(x2, y2, top_z);
                let (tx1, ty1, d4) = project(x1, y1, top_z);
                let quad = vec![(bx1, by1), (bx2, by2), (tx2, ty2), (tx1, ty1)];
                update_bounds(&quad);
                polys.push(DrawPoly {
                    pts_2d: quad,
                    depth: (d1 + d2 + d3 + d4) * 0.25,
                    fill: rgb_to_hex(wall_rgb),
                    stroke: "#1e293b",
                    stroke_w: 0.45,
                    opacity: 0.90,
                    bldg_idx,
                });
            }

            // Roof polygon
            let mut roof_2d = Vec::with_capacity(pts.len());
            let mut roof_depth = 0.0;
            for &(x, y) in &pts {
                let (sx, sy, d) = project(x, y, top_z);
                roof_2d.push((sx, sy));
                roof_depth += d;
            }
            update_bounds(&roof_2d);
            polys.push(DrawPoly {
                pts_2d: roof_2d,
                depth: roof_depth / pts.len() as f64 - 0.15,
                fill: rgb_to_hex(base_rgb),
                stroke: "#0f172a",
                stroke_w: 0.75,
                opacity: 0.95,
                bldg_idx,
            });
        }
    }

    if polys.is_empty() || !min_sx.is_finite() {
        return None;
    }

    // Painter's algorithm: far (high depth) to near (low depth)
    polys.sort_by(|a, b| {
        b.depth
            .partial_cmp(&a.depth)
            .unwrap_or(std::cmp::Ordering::Equal)
    });

    let width = 800.0_f64;
    let height = 520.0_f64;
    let map_left = 24.0_f64;
    let map_top = 58.0_f64;
    let map_w = 752.0_f64;
    let map_h = 426.0_f64;
    let span_x = (max_sx - min_sx).max(1.0);
    let span_y = (max_sy - min_sy).max(1.0);
    let pad = 28.0_f64;
    let scale = ((map_w - 2.0 * pad) / span_x).min((map_h - 2.0 * pad) / span_y);
    let off_x = map_left + (map_w - span_x * scale) * 0.5;
    let off_y = map_top + (map_h - span_y * scale) * 0.5;

    let title = model
        .model_name
        .as_deref()
        .unwrap_or("PLATEAU 3D アイソメトリック都市モデル");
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
    let lod2_count = drawable
        .iter()
        .filter(|b| !b.surfaces_3d.is_empty())
        .count();
    let badge = if lod2_count > 0 {
        format!("Isometric 3D / {}棟 (LOD2:{lod2_count})", drawable.len())
    } else {
        format!("Isometric 3D / {}棟", drawable.len())
    };
    let _ = writeln!(
        svg,
        r##"<rect x="540" y="10" width="240" height="24" rx="12" fill="#0f766e"/>"##
    );
    let _ = writeln!(
        svg,
        r##"<text x="660" y="26" text-anchor="middle" fill="#ffffff" font-size="11" font-weight="bold">{}</text>"##,
        escape_xml(&badge)
    );
    let _ = writeln!(
        svg,
        r##"<rect x="{map_left:.0}" y="{map_top:.0}" width="{map_w:.0}" height="{map_h:.0}" rx="4" fill="#eef2f6" stroke="#cbd5e1" stroke-width="1"/>"##
    );

    for poly in &polys {
        let mut pts_str = String::new();
        for (i, &(sx, sy)) in poly.pts_2d.iter().enumerate() {
            if i > 0 {
                pts_str.push(' ');
            }
            let px = off_x + (sx - min_sx) * scale;
            let py = off_y + (sy - min_sy) * scale;
            let _ = write!(pts_str, "{px:.1},{py:.1}");
        }
        let bid = &drawable[poly.bldg_idx].id;
        let _ = writeln!(
            svg,
            r#"<polygon data-building-id="{}" points="{pts_str}" fill="{}" fill-opacity="{:.2}" stroke="{}" stroke-width="{:.2}"/>"#,
            escape_xml(bid),
            poly.fill,
            poly.opacity,
            poly.stroke,
            poly.stroke_w,
        );
    }

    super::geo_svg::draw_north_arrow(&mut svg, map_left + map_w - 30.0, map_top + 46.0);
    let z_note = if opts.use_true_elevation && (frame.max_ground_z - frame.min_ground_z) > 0.5 {
        format!(
            "地盤標高 {:.1}〜{:.1}m 反映 · 方位{:.0}° 仰角{:.0}°",
            frame.min_ground_z, frame.max_ground_z, opts.azimuth_deg, opts.elevation_deg
        )
    } else {
        format!(
            "方位{:.0}° 仰角{:.0}°",
            opts.azimuth_deg, opts.elevation_deg
        )
    };
    let legend_note = match opts.color_mode {
        PlateauColorMode::DisasterRisk => "赤=土砂+浸水 · 橙=土砂 · 黄=浸水想定",
        PlateauColorMode::Usage => "青=業務 · 桃=商業 · 緑=住宅 · 緑青=官公庁/文教",
        PlateauColorMode::Elevation => "青緑=低標高 → 橙赤=高標高",
        PlateauColorMode::Height => "青濃淡=建物高さ (12m / 30m / 60m / 100m+)",
        PlateauColorMode::HeightAndRisk => "黄/橙=浸水・土砂想定あり · 青濃淡=建物高さ",
    };
    let _ = writeln!(
        svg,
        r##"<text x="{map_left:.0}" y="504" fill="#334155" font-size="10">{legend_note}</text>"##
    );
    let _ = writeln!(
        svg,
        r##"<text x="776" y="504" text-anchor="end" fill="#64748b" font-size="10">{} · PLATEAU 擬似3Dビュー</text>"##,
        escape_xml(&z_note)
    );
    svg.push_str("</svg>\n");
    Some(svg)
}

/// Build a compact local-metric [`Plateau3dScene`] for zero-dependency interactive
/// 3D rotation, hover inspection, and color-mode switching in browser viewers.
pub fn build_plateau_3d_scene(model: &PlateauCityModel) -> Option<Plateau3dScene> {
    let drawable: Vec<&PlateauBuilding> = model
        .buildings
        .iter()
        .filter(|b| b.footprint.len() >= 3 || !b.surfaces_3d.is_empty())
        .take(MAX_SCENE_BUILDINGS)
        .collect();
    if drawable.is_empty() {
        return None;
    }

    let frame = LocalFrame::from_buildings(model, &drawable)?;
    let mut max_h = 0.0_f64;
    let mut has_lod2 = false;
    let mut buildings = Vec::with_capacity(drawable.len());

    for b in &drawable {
        let h = effective_height_m(b, 600.0);
        max_h = max_h.max(h);
        let base_z = b.base_elevation_m.unwrap_or(frame.min_ground_z);
        let rel_base_z = (base_z - frame.min_ground_z).max(0.0);

        let raw_fp: Vec<(f64, f64)> = b
            .footprint
            .iter()
            .map(|&(lat, lon)| frame.to_xy(lat, lon))
            .collect();
        let fp = ensure_ccw(dedup_ring_2d(&raw_fp));
        let footprint_m: Vec<[f64; 2]> = fp.iter().map(|&(x, y)| [round2(x), round2(y)]).collect();

        let interiors_m: Vec<Vec<[f64; 2]>> = b
            .footprint_interiors
            .iter()
            .filter_map(|ring| {
                let mapped: Vec<(f64, f64)> = ring
                    .iter()
                    .map(|&(lat, lon)| frame.to_xy(lat, lon))
                    .collect();
                let dedup = dedup_ring_2d(&mapped);
                (dedup.len() >= 3).then(|| {
                    dedup
                        .into_iter()
                        .map(|(x, y)| [round2(x), round2(y)])
                        .collect()
                })
            })
            .collect();

        let mut faces_m = Vec::new();
        if !b.surfaces_3d.is_empty() {
            has_lod2 = true;
            for s in b.surfaces_3d.iter().take(MAX_LOD2_SURFACES_PER_BLDG) {
                if s.exterior.len() < 3 {
                    continue;
                }
                let ring: Vec<[f64; 3]> = s
                    .exterior
                    .iter()
                    .map(|&(lat, lon, z)| {
                        let (x, y) = frame.to_xy(lat, lon);
                        [
                            round2(x),
                            round2(y),
                            round2((z - frame.min_ground_z).max(0.0)),
                        ]
                    })
                    .collect();
                faces_m.push(Plateau3dSceneFace {
                    role: s.role.clone(),
                    ring,
                });
            }
        }

        let structure = match (&b.structure_type, &b.fireproof_structure_type) {
            (Some(s), Some(f)) => Some(format!("{s} / {f}")),
            (Some(s), None) => Some(s.clone()),
            (None, Some(f)) => Some(f.clone()),
            (None, None) => None,
        };

        buildings.push(Plateau3dSceneBuilding {
            id: b.id.clone(),
            name: b.name.clone(),
            usage: b.usage_label.clone().or_else(|| b.usage_code.clone()),
            usage_code: b.usage_code.clone(),
            address: b.address.clone(),
            storeys: b.storeys_above_ground,
            height_m: round2(h),
            base_z_m: round2(base_z),
            rel_base_z_m: round2(rel_base_z),
            has_flood_risk: has_flood_risk(b),
            has_landslide_risk: has_landslide_risk(b),
            risk_summary: format_risk_summary(b),
            structure,
            lod_type: b.lod_type.clone(),
            lods: b.lods.clone(),
            footprint_m,
            interiors_m,
            faces_m,
        });
    }

    Some(Plateau3dScene {
        version: model.version.clone(),
        model_name: model.model_name.clone(),
        srs_name: model.srs_name.clone(),
        origin_lat: frame.ref_lat,
        origin_lon: frame.ref_lon,
        min_ground_z_m: round2(frame.min_ground_z),
        max_ground_z_m: round2(frame.max_ground_z),
        max_height_m: round2(max_h),
        total_buildings: model.buildings.len(),
        truncated: model.buildings.len() > MAX_SCENE_BUILDINGS || model.truncated,
        has_lod2,
        buildings,
    })
}

#[inline]
fn round2(v: f64) -> f64 {
    (v * 100.0).round() / 100.0
}

// ---------------------------------------------------------------------------
// RFC 7946 GeoJSON Exporter
// ---------------------------------------------------------------------------

/// Export a [`PlateauCityModel`] as an RFC 7946 GeoJSON `FeatureCollection` string
/// with 3D coordinates `[lon, lat, base_z]`, courtyard interior rings, and PLATEAU
/// building/risk attributes.
pub fn export_plateau_geojson(model: &PlateauCityModel) -> String {
    let mut features = Vec::new();
    for b in model.buildings.iter().take(MAX_EXPORT_BUILDINGS) {
        if b.footprint.len() < 3 {
            continue;
        }
        let z = b.base_elevation_m;
        let mut rings = Vec::new();
        rings.push(close_geojson_ring(&b.footprint, z));
        for hole in &b.footprint_interiors {
            if hole.len() >= 3 {
                rings.push(close_geojson_ring(hole, z));
            }
        }
        let mut props = serde_json::Map::new();
        props.insert("id".into(), serde_json::json!(b.id));
        if let Some(ref v) = b.name {
            props.insert("name".into(), serde_json::json!(v));
        }
        if let Some(ref v) = b.usage_code {
            props.insert("usage_code".into(), serde_json::json!(v));
        }
        if let Some(ref v) = b.usage_label {
            props.insert("usage".into(), serde_json::json!(v));
        }
        if let Some(v) = b.measured_height_m {
            props.insert("measured_height_m".into(), serde_json::json!(v));
        }
        if let Some(v) = b.base_elevation_m {
            props.insert("base_elevation_m".into(), serde_json::json!(v));
        }
        if let Some(v) = b.roof_elevation_m {
            props.insert("roof_elevation_m".into(), serde_json::json!(v));
        }
        if let Some(v) = b.storeys_above_ground {
            props.insert("storeys_above_ground".into(), serde_json::json!(v));
        }
        if let Some(v) = b.storeys_below_ground {
            props.insert("storeys_below_ground".into(), serde_json::json!(v));
        }
        if let Some(v) = b.year_of_construction {
            props.insert("year_of_construction".into(), serde_json::json!(v));
        }
        if let Some(ref v) = b.structure_type {
            props.insert("structure_type".into(), serde_json::json!(v));
        }
        if let Some(ref v) = b.fireproof_structure_type {
            props.insert("fireproof_structure_type".into(), serde_json::json!(v));
        }
        if let Some(ref v) = b.address {
            props.insert("address".into(), serde_json::json!(v));
        }
        if let Some(ref v) = b.lod_type {
            props.insert("lod_type".into(), serde_json::json!(v));
        }
        if !b.lods.is_empty() {
            props.insert("lods".into(), serde_json::json!(b.lods));
        }
        if !b.flood_risks.is_empty() {
            props.insert("flood_risks".into(), serde_json::json!(b.flood_risks));
        }
        if let Some(ref v) = b.landslide_risk {
            props.insert("landslide_risk".into(), serde_json::json!(v));
        }

        features.push(serde_json::json!({
            "type": "Feature",
            "id": b.id,
            "geometry": {
                "type": "Polygon",
                "coordinates": rings,
            },
            "properties": props,
        }));
    }

    let fc = serde_json::json!({
        "type": "FeatureCollection",
        "name": model.model_name.as_deref().unwrap_or("PLATEAU CityGML"),
        "features": features,
    });
    serde_json::to_string_pretty(&fc)
        .unwrap_or_else(|_| r#"{"type":"FeatureCollection","features":[]}"#.into())
}

fn close_geojson_ring(ring: &[(f64, f64)], z: Option<f64>) -> Vec<serde_json::Value> {
    let mut coords: Vec<serde_json::Value> = ring
        .iter()
        .map(|&(lat, lon)| match z {
            Some(zv) if zv.is_finite() => serde_json::json!([lon, lat, round2(zv)]),
            _ => serde_json::json!([lon, lat]),
        })
        .collect();
    if let (Some(first), Some(last)) = (ring.first(), ring.last())
        && (first.0 - last.0).abs() + (first.1 - last.1).abs() > 1e-10
    {
        coords.push(match z {
            Some(zv) if zv.is_finite() => serde_json::json!([first.1, first.0, round2(zv)]),
            _ => serde_json::json!([first.1, first.0]),
        });
    }
    coords
}

// ---------------------------------------------------------------------------
// 3D Mesh Builder (Triangulation + OBJ + Binary glTF 2.0 / GLB)
// ---------------------------------------------------------------------------

struct MeshTriangle {
    p0: [f32; 3],
    p1: [f32; 3],
    p2: [f32; 3],
    normal: [f32; 3],
    color: [f32; 3],
}

fn build_building_triangles(
    b: &PlateauBuilding,
    frame: &LocalFrame,
    color_mode: PlateauColorMode,
) -> Vec<MeshTriangle> {
    let mut tris = Vec::new();
    let height_m = effective_height_m(b, 600.0);
    let base_rgb = building_base_rgb(
        b,
        height_m,
        color_mode,
        frame.min_ground_z,
        frame.max_ground_z,
    );
    let roof_col = [
        base_rgb[0] as f32 / 255.0,
        base_rgb[1] as f32 / 255.0,
        base_rgb[2] as f32 / 255.0,
    ];
    let wall_col = [
        (base_rgb[0] as f32 / 255.0) * 0.78,
        (base_rgb[1] as f32 / 255.0) * 0.78,
        (base_rgb[2] as f32 / 255.0) * 0.78,
    ];

    if !b.surfaces_3d.is_empty() {
        for s in b.surfaces_3d.iter().take(MAX_LOD2_SURFACES_PER_BLDG) {
            triangulate_surface_3d(s, frame, roof_col, wall_col, &mut tris);
        }
        if !tris.is_empty() {
            return tris;
        }
    }

    let raw_fp: Vec<(f64, f64)> = b
        .footprint
        .iter()
        .map(|&(lat, lon)| frame.to_xy(lat, lon))
        .collect();
    let ring = ensure_ccw(dedup_ring_2d(&raw_fp));
    if ring.len() < 3 {
        return tris;
    }
    let base_z = b
        .base_elevation_m
        .map(|z| (z - frame.min_ground_z).max(0.0))
        .unwrap_or(0.0) as f32;
    let top_z = base_z + height_m as f32;

    // glTF right-handed Y-up: X = East, Y = Up (elevation), Z = -North
    let to_gltf = |x: f64, y: f64, z: f32| -> [f32; 3] { [x as f32, z, -(y as f32)] };

    // Ear-clip roof & floor polygons
    let idx_tris = ear_clip_2d(&ring);
    for [i0, i1, i2] in idx_tris {
        let (x0, y0) = ring[i0];
        let (x1, y1) = ring[i1];
        let (x2, y2) = ring[i2];
        // Roof (CCW when viewed from +Y)
        push_tri(
            &mut tris,
            to_gltf(x0, y0, top_z),
            to_gltf(x1, y1, top_z),
            to_gltf(x2, y2, top_z),
            roof_col,
        );
        // Floor (reversed winding facing -Y)
        push_tri(
            &mut tris,
            to_gltf(x0, y0, base_z),
            to_gltf(x2, y2, base_z),
            to_gltf(x1, y1, base_z),
            wall_col,
        );
    }

    // Extruded walls
    for i in 0..ring.len() {
        let (x1, y1) = ring[i];
        let (x2, y2) = ring[(i + 1) % ring.len()];
        let b1 = to_gltf(x1, y1, base_z);
        let b2 = to_gltf(x2, y2, base_z);
        let t2 = to_gltf(x2, y2, top_z);
        let t1 = to_gltf(x1, y1, top_z);
        push_tri(&mut tris, b1, b2, t2, wall_col);
        push_tri(&mut tris, b1, t2, t1, wall_col);
    }
    tris
}

fn triangulate_surface_3d(
    s: &PlateauSurface3D,
    frame: &LocalFrame,
    roof_col: [f32; 3],
    wall_col: [f32; 3],
    out: &mut Vec<MeshTriangle>,
) {
    if s.exterior.len() < 3 {
        return;
    }
    let mut pts3: Vec<[f64; 3]> = Vec::with_capacity(s.exterior.len());
    for &(lat, lon, z) in &s.exterior {
        let (x, y) = frame.to_xy(lat, lon);
        let rel_z = (z - frame.min_ground_z).max(0.0);
        let p = [x, rel_z, -y]; // glTF Y-up
        if let Some(&prev) = pts3.last() {
            let d = (p[0] - prev[0]).powi(2) + (p[1] - prev[1]).powi(2) + (p[2] - prev[2]).powi(2);
            if d < 1e-10 {
                continue;
            }
        }
        pts3.push(p);
    }
    if pts3.len() >= 2 {
        let f = pts3[0];
        let l = *pts3.last().unwrap();
        if (f[0] - l[0]).powi(2) + (f[1] - l[1]).powi(2) + (f[2] - l[2]).powi(2) < 1e-10 {
            pts3.pop();
        }
    }
    if pts3.len() < 3 {
        return;
    }

    // Project onto dominant normal plane for 2D ear-clipping
    let n = polygon_normal_3d_arr(&pts3);
    let ax = n[0].abs();
    let ay = n[1].abs();
    let az = n[2].abs();
    let proj2d: Vec<(f64, f64)> = pts3
        .iter()
        .map(|p| {
            if ay >= ax && ay >= az {
                (p[0], -p[2])
            } else if ax >= az {
                (p[2], p[1])
            } else {
                (p[0], p[1])
            }
        })
        .collect();

    let flip = signed_area_2d(&proj2d) < 0.0;
    let ring2d = if flip {
        let mut r = proj2d;
        r.reverse();
        r
    } else {
        proj2d
    };
    let len = pts3.len();
    let col = match s.role.as_str() {
        "roof" => roof_col,
        "window" => [0.22, 0.74, 0.97],
        _ => wall_col,
    };
    for [i0, i1, i2] in ear_clip_2d(&ring2d) {
        let (a, b, c) = if flip {
            (len - 1 - i0, len - 1 - i2, len - 1 - i1)
        } else {
            (i0, i1, i2)
        };
        let p0 = [pts3[a][0] as f32, pts3[a][1] as f32, pts3[a][2] as f32];
        let p1 = [pts3[b][0] as f32, pts3[b][1] as f32, pts3[b][2] as f32];
        let p2 = [pts3[c][0] as f32, pts3[c][1] as f32, pts3[c][2] as f32];
        push_tri(out, p0, p1, p2, col);
    }
}

fn push_tri(
    out: &mut Vec<MeshTriangle>,
    p0: [f32; 3],
    p1: [f32; 3],
    p2: [f32; 3],
    color: [f32; 3],
) {
    let u = [p1[0] - p0[0], p1[1] - p0[1], p1[2] - p0[2]];
    let v = [p2[0] - p0[0], p2[1] - p0[1], p2[2] - p0[2]];
    let nx = u[1] * v[2] - u[2] * v[1];
    let ny = u[2] * v[0] - u[0] * v[2];
    let nz = u[0] * v[1] - u[1] * v[0];
    let len = (nx * nx + ny * ny + nz * nz).sqrt();
    if !len.is_finite() || len < 1e-6 {
        return;
    }
    out.push(MeshTriangle {
        p0,
        p1,
        p2,
        normal: [nx / len, ny / len, nz / len],
        color,
    });
}

fn polygon_normal_3d(pts: &[(f64, f64, f64)]) -> (f64, f64, f64) {
    let mut nx = 0.0;
    let mut ny = 0.0;
    let mut nz = 0.0;
    for i in 0..pts.len() {
        let a = pts[i];
        let b = pts[(i + 1) % pts.len()];
        nx += (a.1 - b.1) * (a.2 + b.2);
        ny += (a.2 - b.2) * (a.0 + b.0);
        nz += (a.0 - b.0) * (a.1 + b.1);
    }
    let len = (nx * nx + ny * ny + nz * nz).sqrt();
    if len > 1e-9 {
        (nx / len, ny / len, nz / len)
    } else {
        (0.0, 0.0, 1.0)
    }
}

fn polygon_normal_3d_arr(pts: &[[f64; 3]]) -> [f64; 3] {
    let mut nx = 0.0;
    let mut ny = 0.0;
    let mut nz = 0.0;
    for i in 0..pts.len() {
        let a = pts[i];
        let b = pts[(i + 1) % pts.len()];
        nx += (a[1] - b[1]) * (a[2] + b[2]);
        ny += (a[2] - b[2]) * (a[0] + b[0]);
        nz += (a[0] - b[0]) * (a[1] + b[1]);
    }
    let len = (nx * nx + ny * ny + nz * nz).sqrt();
    if len > 1e-9 {
        [nx / len, ny / len, nz / len]
    } else {
        [0.0, 1.0, 0.0]
    }
}

/// Simple ear-clipping triangulator for CCW 2D polygons (handles concave footprints cleanly).
fn ear_clip_2d(pts: &[(f64, f64)]) -> Vec<[usize; 3]> {
    let n = pts.len();
    if n < 3 {
        return Vec::new();
    }
    if n == 3 {
        return vec![[0, 1, 2]];
    }
    let mut indices: Vec<usize> = (0..n).collect();
    let mut out = Vec::with_capacity(n - 2);
    let mut guard = n * n;

    while indices.len() > 3 && guard > 0 {
        guard -= 1;
        let m = indices.len();
        let mut ear_found = false;
        for i in 0..m {
            let prev = indices[(i + m - 1) % m];
            let curr = indices[i];
            let next = indices[(i + 1) % m];
            let a = pts[prev];
            let b = pts[curr];
            let c = pts[next];
            if cross_2d(a, b, c) <= 1e-9 {
                continue;
            }
            let contains_other = indices.iter().any(|&k| {
                k != prev && k != curr && k != next && point_in_triangle(pts[k], a, b, c)
            });
            if !contains_other {
                out.push([prev, curr, next]);
                indices.remove(i);
                ear_found = true;
                break;
            }
        }
        if !ear_found {
            // Fallback fan for nearly-collinear/self-touching rings
            for i in 1..indices.len() - 1 {
                out.push([indices[0], indices[i], indices[i + 1]]);
            }
            return out;
        }
    }
    if indices.len() == 3 {
        out.push([indices[0], indices[1], indices[2]]);
    }
    out
}

#[inline]
fn cross_2d(a: (f64, f64), b: (f64, f64), c: (f64, f64)) -> f64 {
    (b.0 - a.0) * (c.1 - a.1) - (b.1 - a.1) * (c.0 - a.0)
}

fn point_in_triangle(p: (f64, f64), a: (f64, f64), b: (f64, f64), c: (f64, f64)) -> bool {
    let c1 = cross_2d(a, b, p);
    let c2 = cross_2d(b, c, p);
    let c3 = cross_2d(c, a, p);
    c1 >= -1e-9 && c2 >= -1e-9 && c3 >= -1e-9
}

/// Export a [`PlateauCityModel`] as a Wavefront `.obj` 3D mesh in local meters
/// (Y-up: X = East, Y = Elevation above lowest ground point, Z = -North).
pub fn export_plateau_obj(model: &PlateauCityModel) -> Option<String> {
    let drawable: Vec<&PlateauBuilding> = model
        .buildings
        .iter()
        .filter(|b| b.footprint.len() >= 3 || !b.surfaces_3d.is_empty())
        .take(MAX_EXPORT_BUILDINGS)
        .collect();
    if drawable.is_empty() {
        return None;
    }
    let frame = LocalFrame::from_buildings(model, &drawable)?;

    let mut obj = String::new();
    let _ = writeln!(
        obj,
        "# Generated by sorane-xml (PLATEAU CityGML 3D exporter)"
    );
    if let Some(ref name) = model.model_name {
        let _ = writeln!(obj, "# Model: {}", name.replace(['\r', '\n'], " "));
    }
    if let Some(ref srs) = model.srs_name {
        let _ = writeln!(obj, "# Source SRS: {}", srs.replace(['\r', '\n'], " "));
    }
    if !frame.projected {
        let _ = writeln!(
            obj,
            "# Local origin (meters, Y-up): lat={:.6} lon={:.6} base_z={:.2}m",
            frame.ref_lat, frame.ref_lon, frame.min_ground_z
        );
    }

    let mut v_idx: usize = 1;
    let mut total_tris: usize = 0;

    for b in &drawable {
        let tris = build_building_triangles(b, &frame, PlateauColorMode::HeightAndRisk);
        if tris.is_empty() {
            continue;
        }
        let safe_id: String =
            b.id.chars()
                .map(|c| {
                    if c.is_ascii_alphanumeric() || matches!(c, '_' | '-') {
                        c
                    } else {
                        '_'
                    }
                })
                .collect();
        let _ = writeln!(obj, "o {safe_id}");
        for t in &tris {
            let _ = writeln!(obj, "v {:.3} {:.3} {:.3}", t.p0[0], t.p0[1], t.p0[2]);
            let _ = writeln!(obj, "v {:.3} {:.3} {:.3}", t.p1[0], t.p1[1], t.p1[2]);
            let _ = writeln!(obj, "v {:.3} {:.3} {:.3}", t.p2[0], t.p2[1], t.p2[2]);
            let _ = writeln!(obj, "f {} {} {}", v_idx, v_idx + 1, v_idx + 2);
            v_idx += 3;
            total_tris += 1;
        }
    }

    (total_tris > 0).then_some(obj)
}

/// Export a [`PlateauCityModel`] as a spec-compliant Binary glTF 2.0 (`.glb`) file
/// with triangulated 3D geometry (LOD2 surfaces when present, else extruded prisms),
/// real relative ground elevations, flat-shaded normals, and PBR vertex colors.
pub fn export_plateau_glb(
    model: &PlateauCityModel,
    color_mode: PlateauColorMode,
) -> Option<Vec<u8>> {
    let drawable: Vec<&PlateauBuilding> = model
        .buildings
        .iter()
        .filter(|b| b.footprint.len() >= 3 || !b.surfaces_3d.is_empty())
        .take(MAX_EXPORT_BUILDINGS)
        .collect();
    if drawable.is_empty() {
        return None;
    }
    let frame = LocalFrame::from_buildings(model, &drawable)?;

    let mut all_tris = Vec::new();
    for b in &drawable {
        all_tris.extend(build_building_triangles(b, &frame, color_mode));
    }
    if all_tris.is_empty() {
        return None;
    }

    let vert_count = all_tris.len() * 3;
    let mut pos_bytes = Vec::with_capacity(vert_count * 12);
    let mut norm_bytes = Vec::with_capacity(vert_count * 12);
    let mut col_bytes = Vec::with_capacity(vert_count * 12);

    let mut min_p = [f32::INFINITY; 3];
    let mut max_p = [f32::NEG_INFINITY; 3];

    for t in &all_tris {
        for p in [t.p0, t.p1, t.p2] {
            for axis in 0..3 {
                min_p[axis] = min_p[axis].min(p[axis]);
                max_p[axis] = max_p[axis].max(p[axis]);
                pos_bytes.extend_from_slice(&p[axis].to_le_bytes());
            }
            for &n in &t.normal {
                norm_bytes.extend_from_slice(&n.to_le_bytes());
            }
            for &c in &t.color {
                col_bytes.extend_from_slice(&c.to_le_bytes());
            }
        }
    }

    let pos_len = pos_bytes.len();
    let norm_off = pos_len;
    let norm_len = norm_bytes.len();
    let col_off = norm_off + norm_len;
    let col_len = col_bytes.len();
    let mut bin = Vec::with_capacity(pos_len + norm_len + col_len + 4);
    bin.extend_from_slice(&pos_bytes);
    bin.extend_from_slice(&norm_bytes);
    bin.extend_from_slice(&col_bytes);
    while bin.len() % 4 != 0 {
        bin.push(0x00);
    }

    let gltf_json = serde_json::json!({
        "asset": {
            "version": "2.0",
            "generator": "sorane-xml PLATEAU 3D Exporter"
        },
        "scene": 0,
        "scenes": [{ "name": model.model_name.as_deref().unwrap_or("PLATEAU"), "nodes": [0] }],
        "nodes": [{ "name": "PLATEAU_Buildings", "mesh": 0 }],
        "materials": [{
            "name": "PlateauVertexColor",
            "pbrMetallicRoughness": {
                "baseColorFactor": [1.0, 1.0, 1.0, 1.0],
                "metallicFactor": 0.05,
                "roughnessFactor": 0.85
            },
            "doubleSided": true
        }],
        "meshes": [{
            "name": "Buildings",
            "primitives": [{
                "attributes": {
                    "POSITION": 0,
                    "NORMAL": 1,
                    "COLOR_0": 2
                },
                "material": 0,
                "mode": 4
            }]
        }],
        "buffers": [{ "byteLength": bin.len() }],
        "bufferViews": [
            { "buffer": 0, "byteOffset": 0, "byteLength": pos_len, "target": 34962 },
            { "buffer": 0, "byteOffset": norm_off, "byteLength": norm_len, "target": 34962 },
            { "buffer": 0, "byteOffset": col_off, "byteLength": col_len, "target": 34962 }
        ],
        "accessors": [
            {
                "bufferView": 0,
                "componentType": 5126,
                "count": vert_count,
                "type": "VEC3",
                "min": min_p,
                "max": max_p
            },
            {
                "bufferView": 1,
                "componentType": 5126,
                "count": vert_count,
                "type": "VEC3"
            },
            {
                "bufferView": 2,
                "componentType": 5126,
                "count": vert_count,
                "type": "VEC3"
            }
        ]
    });

    let mut json_bytes = serde_json::to_vec(&gltf_json).ok()?;
    while json_bytes.len() % 4 != 0 {
        json_bytes.push(0x20); // JSON chunk padded with ASCII spaces per glTF 2.0 spec
    }

    let total_len = 12 + 8 + json_bytes.len() + 8 + bin.len();
    let mut glb = Vec::with_capacity(total_len);
    // GLB header: magic "glTF" (0x46546C67), version 2, total byte length
    glb.extend_from_slice(&0x4654_6C67_u32.to_le_bytes());
    glb.extend_from_slice(&2_u32.to_le_bytes());
    glb.extend_from_slice(&(total_len as u32).to_le_bytes());
    // Chunk 0: JSON (0x4E4F534A)
    glb.extend_from_slice(&(json_bytes.len() as u32).to_le_bytes());
    glb.extend_from_slice(&0x4E4F_534A_u32.to_le_bytes());
    glb.extend_from_slice(&json_bytes);
    // Chunk 1: BIN (0x004E4942)
    glb.extend_from_slice(&(bin.len() as u32).to_le_bytes());
    glb.extend_from_slice(&0x004E_4942_u32.to_le_bytes());
    glb.extend_from_slice(&bin);

    Some(glb)
}
