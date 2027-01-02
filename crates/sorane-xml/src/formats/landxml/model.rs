// SPDX-License-Identifier: MIT OR Apache-2.0

//! LandXML 1.2 / J-LandXML geometric IR data structures and parser options.

use super::*;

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
