// SPDX-License-Identifier: MIT OR Apache-2.0

//! Shared geospatial vector intermediate representation (`GeoDataset`) for GML/KML/GPX readers.

use std::{collections::BTreeMap, fmt::Write as _};

use serde::{Deserialize, Serialize};

use crate::{
    formats::geo_svg,
    ir::{DocKind, GovDocument, KeyValue, TableSection},
    xml_util::{escape_xml, truncate_chars},
};

const MAX_SVG_FEATURES: usize = 1200;
const MAX_TABLE_ROWS: usize = 100;

/// Normalized 2D/3D coordinate (`x` = longitude or Easting, `y` = latitude or Northing).
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct GeoCoord {
    pub x: f64,
    pub y: f64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub z: Option<f64>,
}

impl GeoCoord {
    /// Construct a 2D coordinate.
    pub const fn xy(x: f64, y: f64) -> Self {
        Self { x, y, z: None }
    }

    /// Construct a 3D coordinate.
    pub const fn xyz(x: f64, y: f64, z: f64) -> Self {
        Self { x, y, z: Some(z) }
    }
}

/// Axis-aligned 2D bounding box in dataset coordinate units.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct GeoBounds {
    pub min_x: f64,
    pub min_y: f64,
    pub max_x: f64,
    pub max_y: f64,
}

impl GeoBounds {
    /// Create a degenerate bounding box centered on a single coordinate.
    pub const fn from_coord(c: GeoCoord) -> Self {
        Self {
            min_x: c.x,
            min_y: c.y,
            max_x: c.x,
            max_y: c.y,
        }
    }

    /// Expand this bounding box to include `(x, y)`.
    pub fn extend(&mut self, x: f64, y: f64) {
        if !x.is_finite() || !y.is_finite() {
            return;
        }
        self.min_x = self.min_x.min(x);
        self.min_y = self.min_y.min(y);
        self.max_x = self.max_x.max(x);
        self.max_y = self.max_y.max(y);
    }

    /// Expand this bounding box to include `other`.
    pub fn merge(&mut self, other: &GeoBounds) {
        self.extend(other.min_x, other.min_y);
        self.extend(other.max_x, other.max_y);
    }

    /// Expand an optional bounding box in place.
    pub fn extend_opt(bounds: &mut Option<Self>, c: GeoCoord) {
        if !c.x.is_finite() || !c.y.is_finite() {
            return;
        }
        match bounds {
            Some(b) => b.extend(c.x, c.y),
            None => *bounds = Some(Self::from_coord(c)),
        }
    }
}

/// Structured vector geometry representation aligned with GeoJSON primitives.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum GeoGeometry {
    /// Feature without drawable geometry (e.g. attribute-only GML features).
    Empty,
    Point(GeoCoord),
    LineString(Vec<GeoCoord>),
    Polygon {
        exterior: Vec<GeoCoord>,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        interiors: Vec<Vec<GeoCoord>>,
    },
    MultiPoint(Vec<GeoCoord>),
    MultiLineString(Vec<Vec<GeoCoord>>),
    MultiPolygon(Vec<Vec<Vec<GeoCoord>>>),
}

impl GeoGeometry {
    /// Return true if this geometry carries no drawable coordinates ([`Self::Empty`]).
    pub const fn is_empty(&self) -> bool {
        matches!(self, Self::Empty)
    }

    /// Short display label for tables and summaries.
    pub const fn kind_name(&self) -> &'static str {
        match self {
            Self::Empty => "Empty",
            Self::Point(_) => "Point",
            Self::LineString(_) => "LineString",
            Self::Polygon { .. } => "Polygon",
            Self::MultiPoint(_) => "MultiPoint",
            Self::MultiLineString(_) => "MultiLineString",
            Self::MultiPolygon(_) => "MultiPolygon",
        }
    }

    /// Visit every coordinate inside this geometry.
    pub fn for_each_coord(&self, mut f: impl FnMut(GeoCoord)) {
        match self {
            Self::Empty => {}
            Self::Point(c) => f(*c),
            Self::LineString(cs) | Self::MultiPoint(cs) => {
                for &c in cs {
                    f(c);
                }
            }
            Self::Polygon {
                exterior,
                interiors,
            } => {
                for &c in exterior {
                    f(c);
                }
                for ring in interiors {
                    for &c in ring {
                        f(c);
                    }
                }
            }
            Self::MultiLineString(lines) => {
                for line in lines {
                    for &c in line {
                        f(c);
                    }
                }
            }
            Self::MultiPolygon(polys) => {
                for poly in polys {
                    for ring in poly {
                        for &c in ring {
                            f(c);
                        }
                    }
                }
            }
        }
    }
}

/// A single geospatial feature carrying structured geometry and key/value attributes.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct GeoFeature {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    pub layer: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
    /// Source filename from which this feature was parsed (when available).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_file: Option<String>,
    pub geometry: GeoGeometry,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub properties: BTreeMap<String, String>,
}

/// Collection of vector features merged from one or more geospatial files.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct GeoDataset {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub srs_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bounds: Option<GeoBounds>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub layers: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub features: Vec<GeoFeature>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub source_files: Vec<String>,
    /// Per-file total count of feature elements encountered (including skipped/empty-geometry features).
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub feature_counts_by_file: BTreeMap<String, usize>,
    /// Per-file count of feature elements omitted because they lacked drawable geometry.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub skipped_features_by_file: BTreeMap<String, usize>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub diagnostics: Vec<String>,
}

impl GeoDataset {
    /// Recompute `bounds` from all feature coordinates if any exist.
    pub fn recompute_bounds(&mut self) {
        let mut bounds: Option<GeoBounds> = None;
        for feat in &self.features {
            feat.geometry
                .for_each_coord(|c| GeoBounds::extend_opt(&mut bounds, c));
        }
        if bounds.is_some() {
            self.bounds = bounds;
        }
    }

    /// Render a North-up SVG map preview of this dataset.
    pub fn to_svg(&self) -> Option<String> {
        let bounds = self.bounds.or_else(|| {
            let mut b = None;
            for feat in &self.features {
                feat.geometry
                    .for_each_coord(|c| GeoBounds::extend_opt(&mut b, c));
            }
            b
        })?;

        let srs = self.srs_name.as_deref().unwrap_or("");
        let projected =
            geo_svg::is_projected_crs(srs, bounds.min_y, bounds.max_y, bounds.min_x, bounds.max_x);
        let cos_lat = geo_svg::cos_lat_scale(projected, bounds.min_y, bounds.max_y);

        let width = 800.0_f64;
        let height = 520.0_f64;
        let map_left = 24.0_f64;
        let map_top = 58.0_f64;
        let map_w = 752.0_f64;
        let map_h = 426.0_f64;

        let min_sx = bounds.min_x * cos_lat;
        let max_sx = bounds.max_x * cos_lat;
        let min_sy = -bounds.max_y;
        let max_sy = -bounds.min_y;
        let span_x = (max_sx - min_sx).max(1e-6);
        let span_y = (max_sy - min_sy).max(1e-6);
        let pad = 22.0_f64;
        let scale = ((map_w - 2.0 * pad) / span_x).min((map_h - 2.0 * pad) / span_y);
        let drawn_w = span_x * scale;
        let drawn_h = span_y * scale;
        let off_x = map_left + (map_w - drawn_w) * 0.5;
        let off_y = map_top + (map_h - drawn_h) * 0.5;

        let to_svg = |c: GeoCoord| -> (f64, f64) {
            (
                off_x + (c.x * cos_lat - min_sx) * scale,
                off_y + (-c.y - min_sy) * scale,
            )
        };

        let title = self
            .name
            .as_deref()
            .unwrap_or("地理空間ベクトルデータセット");
        let badge = format!("{}レイヤ / {}地物", self.layers.len(), self.features.len());

        let mut svg = String::new();
        let _ = writeln!(
            svg,
            r#"<svg xmlns="http://www.w3.org/2000/svg" width="{width:.0}" height="{height:.0}" viewBox="0 0 {width:.0} {height:.0}" role="img" font-family="{}" text-rendering="geometricPrecision" shape-rendering="geometricPrecision">"#,
            geo_svg::SVG_FONT_SANS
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
            escape_xml(&truncate_chars(title, 40))
        );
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

        let limited = &self.features[..self.features.len().min(MAX_SVG_FEATURES)];

        // Draw order: polygons -> lines -> points
        for feat in limited {
            let (fill, stroke, sw, dash) = polygon_style(&feat.layer);
            match &feat.geometry {
                GeoGeometry::Polygon {
                    exterior,
                    interiors,
                } => {
                    write_polygon_path(
                        &mut svg, exterior, interiors, to_svg, fill, stroke, sw, dash,
                    );
                }
                GeoGeometry::MultiPolygon(polys) => {
                    for rings in polys {
                        if let Some((ext, ints)) = rings.split_first() {
                            write_polygon_path(&mut svg, ext, ints, to_svg, fill, stroke, sw, dash);
                        }
                    }
                }
                _ => {}
            }
        }
        for feat in limited {
            let (stroke, sw, dash) = line_style(&feat.layer);
            match &feat.geometry {
                GeoGeometry::LineString(coords) => {
                    let pts = format_pts(coords, to_svg);
                    let _ = writeln!(
                        svg,
                        r#"<polyline points="{pts}" fill="none" stroke="{stroke}" stroke-width="{sw}"{dash}/>"#
                    );
                }
                GeoGeometry::MultiLineString(lines) => {
                    for coords in lines {
                        let pts = format_pts(coords, to_svg);
                        let _ = writeln!(
                            svg,
                            r#"<polyline points="{pts}" fill="none" stroke="{stroke}" stroke-width="{sw}"{dash}/>"#
                        );
                    }
                }
                _ => {}
            }
        }
        for feat in limited {
            match &feat.geometry {
                GeoGeometry::Point(c) => {
                    let (px, py) = to_svg(*c);
                    let _ = writeln!(
                        svg,
                        r##"<circle cx="{px:.1}" cy="{py:.1}" r="3.2" fill="#dc2626" stroke="#ffffff" stroke-width="0.8"/>"##
                    );
                }
                GeoGeometry::MultiPoint(cs) => {
                    for c in cs {
                        let (px, py) = to_svg(*c);
                        let _ = writeln!(
                            svg,
                            r##"<circle cx="{px:.1}" cy="{py:.1}" r="3.2" fill="#dc2626" stroke="#ffffff" stroke-width="0.8"/>"##
                        );
                    }
                }
                _ => {}
            }
        }

        geo_svg::draw_north_arrow(&mut svg, map_left + map_w - 30.0, map_top + 46.0);
        if projected {
            geo_svg::draw_metric_scale_bar(&mut svg, map_left, 500.0, scale, 1.0);
        } else {
            let _ = writeln!(
                svg,
                r##"<text x="{map_left:.0}" y="504" fill="#475569" font-size="10">({:.4}, {:.4}) 〜 ({:.4}, {:.4})</text>"##,
                bounds.min_y, bounds.min_x, bounds.max_y, bounds.max_x
            );
        }
        let _ = writeln!(
            svg,
            r##"<text x="776" y="504" text-anchor="end" fill="#64748b" font-size="10">GeoDataset Vector Preview</text>"##
        );
        svg.push_str("</svg>\n");
        Some(svg)
    }

    /// Convert this structured vector dataset into a unified [`GovDocument`].
    pub fn to_gov_document(&self, kind: DocKind, title: impl Into<String>) -> GovDocument {
        let mut layer_counts: BTreeMap<&str, usize> = BTreeMap::new();
        for f in &self.features {
            *layer_counts.entry(&f.layer).or_insert(0) += 1;
        }
        let mut metadata = vec![
            KeyValue {
                label: "地物数".into(),
                value: self.features.len().to_string(),
            },
            KeyValue {
                label: "レイヤ数".into(),
                value: layer_counts.len().to_string(),
            },
        ];
        if !self.source_files.is_empty() {
            metadata.push(KeyValue {
                label: "ソースファイル数".into(),
                value: self.source_files.len().to_string(),
            });
        }
        if let Some(srs) = &self.srs_name {
            metadata.push(KeyValue {
                label: "測地系 / CRS".into(),
                value: srs.clone(),
            });
        }
        if let Some(b) = &self.bounds {
            metadata.push(KeyValue {
                label: "範囲 (minX, minY 〜 maxX, maxY)".into(),
                value: format!(
                    "({:.5}, {:.5}) 〜 ({:.5}, {:.5})",
                    b.min_x, b.min_y, b.max_x, b.max_y
                ),
            });
        }

        let mut sections = Vec::new();
        if !layer_counts.is_empty() {
            sections.push(TableSection {
                title: "レイヤ別地物数".into(),
                headers: vec!["レイヤ".into(), "件数".into()],
                rows: layer_counts
                    .into_iter()
                    .map(|(k, v)| vec![k.to_owned(), v.to_string()])
                    .collect(),
            });
        }
        if !self.features.is_empty() {
            let rows = self
                .features
                .iter()
                .take(MAX_TABLE_ROWS)
                .map(|f| {
                    let attrs = f
                        .properties
                        .iter()
                        .take(4)
                        .map(|(k, v)| format!("{k}={v}"))
                        .collect::<Vec<_>>()
                        .join(", ");
                    vec![
                        f.id.clone().unwrap_or_else(|| "-".into()),
                        f.layer.clone(),
                        f.geometry.kind_name().to_owned(),
                        truncate_chars(&attrs, 120),
                    ]
                })
                .collect();
            sections.push(TableSection {
                title: "地物一覧 (先頭100件)".into(),
                headers: vec![
                    "ID".into(),
                    "レイヤ".into(),
                    "ジオメトリ".into(),
                    "属性".into(),
                ],
                rows,
            });
        }

        GovDocument {
            kind,
            format_id: Some(kind.as_str().to_owned()),
            title: title.into(),
            root_element: "Dataset".into(),
            namespace: None,
            stylesheet_href: None,
            metadata,
            sections,
            fields: Vec::new(),
            signatures: Vec::new(),
            package_entries: Vec::new(),
            preview_svg: self.to_svg(),
            diagnostics: self.diagnostics.clone(),
        }
    }
}

fn format_pts(coords: &[GeoCoord], to_svg: impl Fn(GeoCoord) -> (f64, f64)) -> String {
    let mut out = String::new();
    for (i, &c) in coords.iter().enumerate() {
        let (px, py) = to_svg(c);
        if i > 0 {
            out.push(' ');
        }
        let _ = write!(out, "{px:.1},{py:.1}");
    }
    out
}

#[allow(clippy::too_many_arguments)]
fn write_polygon_path(
    svg: &mut String,
    exterior: &[GeoCoord],
    interiors: &[Vec<GeoCoord>],
    to_svg: impl Fn(GeoCoord) -> (f64, f64),
    fill: &str,
    stroke: &str,
    sw: &str,
    dash: &str,
) {
    if exterior.len() < 3 {
        return;
    }
    let mut d = String::new();
    append_ring_path(&mut d, exterior, &to_svg);
    for inner in interiors {
        if inner.len() >= 3 {
            append_ring_path(&mut d, inner, &to_svg);
        }
    }
    let _ = writeln!(
        svg,
        r#"<path d="{d}" fill="{fill}" fill-rule="evenodd" stroke="{stroke}" stroke-width="{sw}"{dash}/>"#
    );
}

fn append_ring_path(d: &mut String, ring: &[GeoCoord], to_svg: impl Fn(GeoCoord) -> (f64, f64)) {
    for (i, &c) in ring.iter().enumerate() {
        let (px, py) = to_svg(c);
        if i == 0 {
            let _ = write!(d, "M{px:.1},{py:.1}");
        } else {
            let _ = write!(d, " L{px:.1},{py:.1}");
        }
    }
    d.push_str(" Z");
}

fn polygon_style(layer: &str) -> (&'static str, &'static str, &'static str, &'static str) {
    match layer {
        "WA" | "WaterBody" => ("#dbeafe", "#2563eb", "1.0", ""),
        "BldA" | "Building" => ("#e2e8f0", "#334155", "1.0", ""),
        "AdmArea" => ("#f8fafc", "#475569", "1.2", r#" stroke-dasharray="5,3""#),
        _ => ("#eff6ff", "#0f766e", "1.0", ""),
    }
}

fn line_style(layer: &str) -> (&'static str, &'static str, &'static str) {
    match layer {
        "WL" | "Cstline" => ("#2563eb", "1.3", ""),
        "RdEdg" | "RdCompt" => ("#64748b", "1.4", ""),
        "RailCL" => ("#b45309", "1.8", r#" stroke-dasharray="6,3""#),
        "Cntr" => ("#d97706", "0.9", ""),
        "AdmBdry" => ("#475569", "1.3", r#" stroke-dasharray="5,3""#),
        _ => ("#334155", "1.2", ""),
    }
}
