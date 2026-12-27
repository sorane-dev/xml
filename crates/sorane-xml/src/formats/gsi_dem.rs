// SPDX-License-Identifier: MIT OR Apache-2.0

//! Streaming multi-tile elevation grid merger for GSI Fundamental Geospatial Data DEM XML
//! (基盤地図情報 数値標高モデル DEM5A / DEM5B / DEM5C / DEM10B).

use std::fmt::Write as _;

use roxmltree::Node;
use serde::{Deserialize, Serialize};

use crate::{
    error::GovXmlError,
    formats::geo_svg,
    ir::{DocKind, GovDocument, KeyValue, TableSection},
    xml_util::{PreparedXml, XmlParseOptions, escape_xml},
};

/// Default maximum number of DEM XML tiles accepted in a single merge.
pub const MAX_DEM_TILES: usize = 128;

/// Default maximum merged raster dimension (pixels along width or height).
pub const DEFAULT_MAX_OUTPUT_DIM: usize = 2048;

const NODATA_THRESHOLD: f32 = -999.0;

/// Metadata extracted for a single DEM tile during pass 1 of a streaming merge.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DemTileMeta {
    pub source_name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mesh_code: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dem_type: Option<String>,
    pub min_lat: f64,
    pub max_lat: f64,
    pub min_lon: f64,
    pub max_lon: f64,
    pub cols: usize,
    pub rows: usize,
    pub start_col: usize,
    pub start_row: usize,
}

/// Bounds, resolution, XML limit, and validation options for parsing/merging DEM tiles.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DemMergeOptions {
    /// Maximum number of DEM tiles to merge (clamped to at least 1).
    pub max_tiles: usize,
    /// Maximum output width or height in grid cells.
    pub max_output_dim: usize,
    /// Bounded XML parsing options (byte limit, node limit, DOCTYPE policy) applied to each tile.
    pub xml_options: XmlParseOptions,
    /// Optional hard limit on total grid cells (`cols * rows`) enforced for each tile and the
    /// merged output grid.
    pub max_cells: Option<usize>,
    /// Optional case-insensitive allowlist of accepted `<Envelope srsName="...">` values.
    /// When `Some`, any tile missing `srsName` or carrying an unlisted value returns an error.
    pub allowed_srs_names: Option<Vec<String>>,
    /// When true, validate every tile's `srsName` via [`crate::validate_srs_name`] and reject
    /// missing or unrecognized values.
    pub validate_srs: bool,
    /// When true, reject unrecognized `<gml:tupleList>` point-type labels with an error instead
    /// of falling back to [`DemPointKind::Land`] or [`DemPointKind::Missing`].
    pub strict_point_kinds: bool,
}

impl Default for DemMergeOptions {
    fn default() -> Self {
        Self {
            max_tiles: MAX_DEM_TILES,
            max_output_dim: DEFAULT_MAX_OUTPUT_DIM,
            xml_options: XmlParseOptions::default(),
            max_cells: None,
            allowed_srs_names: None,
            validate_srs: false,
            strict_point_kinds: false,
        }
    }
}

impl DemMergeOptions {
    /// Override the maximum number of DEM tiles accepted in a single merge.
    pub fn with_max_tiles(mut self, max_tiles: usize) -> Self {
        self.max_tiles = max_tiles;
        self
    }

    /// Override the maximum output width or height in grid cells.
    pub fn with_max_output_dim(mut self, max_output_dim: usize) -> Self {
        self.max_output_dim = max_output_dim;
        self
    }

    /// Override the bounded [`XmlParseOptions`] used when decoding and parsing each DEM XML tile.
    pub fn with_xml_options(mut self, xml_options: XmlParseOptions) -> Self {
        self.xml_options = xml_options;
        self
    }

    /// Set a hard limit on total grid cells (`cols * rows`) per tile and for the merged grid.
    pub fn with_max_cells(mut self, max_cells: usize) -> Self {
        self.max_cells = Some(max_cells);
        self
    }

    /// Set a case-insensitive allowlist of permitted `<Envelope srsName="...">` values.
    pub fn with_allowed_srs_names(
        mut self,
        allowed: impl IntoIterator<Item = impl Into<String>>,
    ) -> Self {
        self.allowed_srs_names = Some(allowed.into_iter().map(Into::into).collect());
        self
    }

    /// Enable or disable built-in `srsName` validation via [`crate::validate_srs_name`].
    pub fn with_validate_srs(mut self, validate_srs: bool) -> Self {
        self.validate_srs = validate_srs;
        self
    }

    /// Enable or disable strict validation of `<gml:tupleList>` point-type labels.
    pub fn with_strict_point_kinds(mut self, strict: bool) -> Self {
        self.strict_point_kinds = strict;
        self
    }
}

/// Classification of a GSI DEM grid sample extracted from `<gml:tupleList>`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DemPointKind {
    /// Missing / NoData sample (`データなし` or sentinel elevation `<= -999`).
    #[default]
    Missing,
    /// Ground or surface elevation (`地表面`, `表層面`, etc.).
    Land,
    /// Sea or inland water surface (`海水面`, `内水面`, etc.).
    Water,
    /// Sea bed or inland water bed (`海水底面`, `内水底面`, etc.).
    Bed,
}

/// Summary counts of each [`DemPointKind`] in a [`DemGrid`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DemPointKindCounts {
    pub missing: usize,
    pub land: usize,
    pub water: usize,
    pub bed: usize,
}

/// Merged North-to-South, West-to-East floating-point elevation grid.
///
/// Missing / NoData cells store `f32::NAN`. `row = 0` corresponds to `max_lat` (North),
/// and `col = 0` corresponds to `min_lon` (West).
#[derive(Debug, Clone, PartialEq)]
pub struct DemGrid {
    pub srs_name: Option<String>,
    pub dem_type: Option<String>,
    pub min_lat: f64,
    pub max_lat: f64,
    pub min_lon: f64,
    pub max_lon: f64,
    pub cols: usize,
    pub rows: usize,
    pub cell_size_lon: f64,
    pub cell_size_lat: f64,
    pub elevations: Vec<f32>,
    /// Per-cell surface classification aligned 1:1 with `elevations`.
    pub point_kinds: Vec<DemPointKind>,
    pub min_elevation: Option<f32>,
    pub max_elevation: Option<f32>,
    pub valid_samples: usize,
    pub tiles: Vec<DemTileMeta>,
    pub diagnostics: Vec<String>,
}

impl DemGrid {
    /// Return the elevation at `(row, col)` if in bounds and not NoData (`NaN`).
    pub fn elevation_at(&self, row: usize, col: usize) -> Option<f32> {
        if row >= self.rows || col >= self.cols {
            return None;
        }
        let v = self.elevations[row * self.cols + col];
        v.is_finite().then_some(v)
    }

    /// Return the [`DemPointKind`] at `(row, col)` if in bounds.
    pub fn point_kind_at(&self, row: usize, col: usize) -> Option<DemPointKind> {
        if row >= self.rows || col >= self.cols {
            return None;
        }
        self.point_kinds.get(row * self.cols + col).copied()
    }

    /// Count cells by [`DemPointKind`] across the entire merged grid.
    pub fn point_kind_counts(&self) -> DemPointKindCounts {
        let mut counts = DemPointKindCounts::default();
        for &kind in &self.point_kinds {
            match kind {
                DemPointKind::Missing => counts.missing += 1,
                DemPointKind::Land => counts.land += 1,
                DemPointKind::Water => counts.water += 1,
                DemPointKind::Bed => counts.bed += 1,
            }
        }
        counts
    }

    /// Render a hypsometric (elevation color-ramp) SVG preview downsampled up to 120×120 cells.
    pub fn render_hypsometric_svg(&self) -> Option<String> {
        let counts = self.point_kind_counts();
        if self.cols == 0
            || self.rows == 0
            || (self.valid_samples == 0 && counts.water == 0 && counts.bed == 0)
        {
            return None;
        }
        let min_z = self.min_elevation.unwrap_or(0.0);
        let max_z = self.max_elevation.unwrap_or(min_z);
        let span_z = (max_z - min_z).max(1e-3);

        let width = 800.0_f64;
        let height = 520.0_f64;
        let map_left = 24.0_f64;
        let map_top = 58.0_f64;
        let map_w = 700.0_f64;
        let map_h = 418.0_f64;

        let draw_cols = self.cols.min(120);
        let draw_rows = self.rows.min(120);

        let cos_lat = geo_svg::cos_lat_scale(false, self.min_lat, self.max_lat);
        let aspect_x = ((self.max_lon - self.min_lon) * cos_lat).max(1e-6);
        let aspect_y = (self.max_lat - self.min_lat).max(1e-6);
        let scale = (map_w / aspect_x).min(map_h / aspect_y);
        let drawn_w = aspect_x * scale;
        let drawn_h = aspect_y * scale;
        let off_x = map_left + (map_w - drawn_w) * 0.5;
        let off_y = map_top + (map_h - drawn_h) * 0.5;
        let cell_w = drawn_w / draw_cols as f64;
        let cell_h = drawn_h / draw_rows as f64;

        let title = format!(
            "DEM 標高グリッド ({}タイル / {}×{})",
            self.tiles.len(),
            self.cols,
            self.rows
        );
        let mut svg = String::new();
        let _ = writeln!(
            svg,
            r#"<svg xmlns="http://www.w3.org/2000/svg" width="{width:.0}" height="{height:.0}" viewBox="0 0 {width:.0} {height:.0}" role="img" font-family="{}" shape-rendering="crispEdges">"#,
            geo_svg::SVG_FONT_SANS
        );
        let _ = writeln!(svg, "<title>{}</title>", escape_xml(&title));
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
            escape_xml(&title)
        );
        let _ = writeln!(
            svg,
            r##"<rect x="{map_left:.0}" y="{map_top:.0}" width="{map_w:.0}" height="{map_h:.0}" fill="#e2e8f0" stroke="#cbd5e1" stroke-width="1"/>"##
        );

        for dr in 0..draw_rows {
            let r0 = dr * self.rows / draw_rows;
            let r1 = ((dr + 1) * self.rows / draw_rows)
                .max(r0 + 1)
                .min(self.rows);
            for dc in 0..draw_cols {
                let c0 = dc * self.cols / draw_cols;
                let c1 = ((dc + 1) * self.cols / draw_cols)
                    .max(c0 + 1)
                    .min(self.cols);
                let mut sum = 0.0_f64;
                let mut cnt = 0usize;
                let mut land_cnt = 0usize;
                let mut water_cnt = 0usize;
                let mut bed_cnt = 0usize;
                for r in r0..r1 {
                    for c in c0..c1 {
                        let idx = r * self.cols + c;
                        let kind = self
                            .point_kinds
                            .get(idx)
                            .copied()
                            .unwrap_or(DemPointKind::Missing);
                        match kind {
                            DemPointKind::Land => land_cnt += 1,
                            DemPointKind::Water => water_cnt += 1,
                            DemPointKind::Bed => bed_cnt += 1,
                            DemPointKind::Missing => {}
                        }
                        let v = self.elevations[idx];
                        if v.is_finite() {
                            sum += v as f64;
                            cnt += 1;
                        }
                    }
                }
                let color = if water_cnt > 0 && water_cnt >= land_cnt && water_cnt >= bed_cnt {
                    "#38bdf8"
                } else if bed_cnt > 0 && bed_cnt >= land_cnt {
                    "#1e40af"
                } else if cnt > 0 {
                    let mean = (sum / cnt as f64) as f32;
                    let t = ((mean - min_z) / span_z).clamp(0.0, 1.0);
                    hypsometric_color(t)
                } else {
                    continue;
                };
                let rx = off_x + dc as f64 * cell_w;
                let ry = off_y + dr as f64 * cell_h;
                let _ = writeln!(
                    svg,
                    r#"<rect x="{rx:.1}" y="{ry:.1}" width="{:.1}" height="{:.1}" fill="{color}"/>"#,
                    cell_w + 0.3,
                    cell_h + 0.3
                );
            }
        }

        // Color legend bar
        let lx = 740.0_f64;
        let ly = 96.0_f64;
        let lh = 300.0_f64;
        let steps = 24usize;
        for i in 0..steps {
            let t = 1.0 - (i as f32 / (steps - 1) as f32);
            let sy = ly + (i as f64 / steps as f64) * lh;
            let sh = lh / steps as f64 + 0.5;
            let _ = writeln!(
                svg,
                r#"<rect x="{lx:.1}" y="{sy:.1}" width="18" height="{sh:.1}" fill="{}"/>"#,
                hypsometric_color(t)
            );
        }
        let _ = writeln!(
            svg,
            r##"<rect x="{lx:.1}" y="{ly:.1}" width="18" height="{lh:.1}" fill="none" stroke="#475569" stroke-width="0.8"/>"##
        );
        let _ = writeln!(
            svg,
            r##"<text x="{:.1}" y="{:.1}" fill="#334155" font-size="10">{max_z:.1} m</text>"##,
            lx + 22.0,
            ly + 4.0
        );
        let _ = writeln!(
            svg,
            r##"<text x="{:.1}" y="{:.1}" fill="#334155" font-size="10">{min_z:.1} m</text>"##,
            lx + 22.0,
            ly + lh + 2.0
        );
        if counts.water > 0 {
            let _ = writeln!(
                svg,
                r##"<rect x="{lx:.1}" y="412" width="12" height="12" fill="#38bdf8" stroke="#475569" stroke-width="0.6"/>"##
            );
            let _ = writeln!(
                svg,
                r##"<text x="{:.1}" y="422" fill="#334155" font-size="9">水面</text>"##,
                lx + 16.0
            );
        }
        if counts.bed > 0 {
            let _ = writeln!(
                svg,
                r##"<rect x="{lx:.1}" y="430" width="12" height="12" fill="#1e40af" stroke="#475569" stroke-width="0.6"/>"##
            );
            let _ = writeln!(
                svg,
                r##"<text x="{:.1}" y="440" fill="#334155" font-size="9">底面</text>"##,
                lx + 16.0
            );
        }

        geo_svg::draw_north_arrow(&mut svg, map_left + map_w - 28.0, map_top + 42.0);
        let _ = writeln!(
            svg,
            r##"<text x="{map_left:.0}" y="502" fill="#475569" font-size="10">({:.5}, {:.5}) 〜 ({:.5}, {:.5})</text>"##,
            self.min_lat, self.min_lon, self.max_lat, self.max_lon
        );
        let _ = writeln!(
            svg,
            r##"<text x="776" y="502" text-anchor="end" fill="#64748b" font-size="10">GSI DEM Multi-Tile Elevation Grid</text>"##
        );
        svg.push_str("</svg>\n");
        Some(svg)
    }

    /// Convert this merged elevation grid into a [`GovDocument`].
    pub fn to_gov_document(&self) -> GovDocument {
        let counts = self.point_kind_counts();
        let mut metadata = vec![
            KeyValue {
                label: "タイル数".into(),
                value: self.tiles.len().to_string(),
            },
            KeyValue {
                label: "グリッド解像度".into(),
                value: format!("{} x {}", self.cols, self.rows),
            },
            KeyValue {
                label: "有効サンプル数".into(),
                value: self.valid_samples.to_string(),
            },
            KeyValue {
                label: "構成点種別".into(),
                value: format!(
                    "地表面 {} / 水面 {} / 底面 {} / 欠損 {}",
                    counts.land, counts.water, counts.bed, counts.missing
                ),
            },
        ];
        if let Some(t) = &self.dem_type {
            metadata.push(KeyValue {
                label: "DEM 種別".into(),
                value: t.clone(),
            });
        }
        if let (Some(mn), Some(mx)) = (self.min_elevation, self.max_elevation) {
            metadata.push(KeyValue {
                label: "標高範囲".into(),
                value: format!("{mn:.2} m 〜 {mx:.2} m"),
            });
        }
        let sections = vec![TableSection {
            title: "統合タイル一覧".into(),
            headers: vec![
                "ファイル".into(),
                "メッシュコード".into(),
                "サイズ".into(),
                "緯度範囲".into(),
                "経度範囲".into(),
            ],
            rows: self
                .tiles
                .iter()
                .map(|t| {
                    vec![
                        t.source_name.clone(),
                        t.mesh_code.clone().unwrap_or_else(|| "-".into()),
                        format!("{}x{}", t.cols, t.rows),
                        format!("{:.5} 〜 {:.5}", t.min_lat, t.max_lat),
                        format!("{:.5} 〜 {:.5}", t.min_lon, t.max_lon),
                    ]
                })
                .collect(),
        }];
        GovDocument {
            kind: DocKind::GsiGml,
            format_id: Some("gsi-dem-grid".into()),
            title: format!("国土地理院 DEM 統合グリッド ({}タイル)", self.tiles.len()),
            root_element: "DEM".into(),
            namespace: None,
            stylesheet_href: None,
            metadata,
            sections,
            fields: Vec::new(),
            signatures: Vec::new(),
            package_entries: Vec::new(),
            preview_svg: self.render_hypsometric_svg(),
            diagnostics: self.diagnostics.clone(),
        }
    }
}

/// Parse a single GSI DEM XML file into a [`DemGrid`] using default [`DemMergeOptions`].
pub fn parse_dem_tile(source_name: &str, data: &[u8]) -> Result<DemGrid, GovXmlError> {
    parse_dem_tile_with_options(source_name, data, &DemMergeOptions::default())
}

/// Parse a single GSI DEM XML file into a [`DemGrid`] with explicit [`DemMergeOptions`]
/// (including [`XmlParseOptions`], `max_cells`, `srsName` validation, and strict point kinds).
pub fn parse_dem_tile_with_options(
    source_name: &str,
    data: &[u8],
    options: &DemMergeOptions,
) -> Result<DemGrid, GovXmlError> {
    merge_dem_tiles(&[(source_name, data)], options)
}

/// Merge multiple GSI DEM XML byte slices into a single streaming North-up [`DemGrid`].
pub fn merge_dem_tiles(
    tiles: &[(&str, &[u8])],
    options: &DemMergeOptions,
) -> Result<DemGrid, GovXmlError> {
    if tiles.is_empty() {
        return Err(GovXmlError::XmlParse("no DEM tiles provided".into()));
    }
    let max_tiles = options.max_tiles.max(1);
    let mut diagnostics = Vec::new();
    let slice = if tiles.len() > max_tiles {
        diagnostics.push(format!(
            "DEM tile count {} exceeded max_tiles {max_tiles}; truncated",
            tiles.len()
        ));
        &tiles[..max_tiles]
    } else {
        tiles
    };

    // Pass 1: collect tile envelopes and native grid dimensions without keeping tuple buffers.
    let mut metas = Vec::with_capacity(slice.len());
    let mut srs_name = None;
    for &(name, bytes) in slice {
        let (meta, srs) = scan_dem_meta(name, bytes, options)?;
        if srs_name.is_none() {
            srs_name = srs;
        }
        metas.push(meta);
    }

    let mut grid = allocate_merged_grid(&metas, srs_name, options, diagnostics)?;

    // Pass 2: stream each tile one at a time directly into the single merged buffer.
    for (idx, &(_, bytes)) in slice.iter().enumerate() {
        stream_tile_into_grid(bytes, &metas[idx], &mut grid, options)?;
    }
    Ok(grid)
}

/// Stream-merge GSI DEM XML entries from a flat or 1-level nested ZIP archive.
#[cfg(feature = "zip")]
pub fn merge_dem_zip(zip_bytes: &[u8], options: &DemMergeOptions) -> Result<DemGrid, GovXmlError> {
    let archive = crate::zip::ZipArchive::open(zip_bytes)?;
    let max_tiles = options.max_tiles.max(1);
    let mut diagnostics = Vec::new();

    // Collect entry refs without decompressing all payloads simultaneously.
    #[derive(Clone)]
    enum TileLoc {
        Top(String),
        Nested {
            zip_name: String,
            inner_name: String,
        },
    }
    let mut locs: Vec<TileLoc> = Vec::new();

    for entry in archive.entries() {
        if entry.name.ends_with('/') {
            continue;
        }
        let lower = entry.name.to_ascii_lowercase();
        if lower.ends_with(".xml") || lower.ends_with(".gml") {
            locs.push(TileLoc::Top(entry.name.clone()));
        } else if lower.ends_with(".zip")
            && let Ok(Some(nested_bytes)) = archive.read_entry(&entry.name)
            && let Ok(nested) = crate::zip::ZipArchive::open(&nested_bytes)
        {
            for inner in nested.entries() {
                if !inner.name.ends_with('/') {
                    let il = inner.name.to_ascii_lowercase();
                    if il.ends_with(".xml") || il.ends_with(".gml") {
                        locs.push(TileLoc::Nested {
                            zip_name: entry.name.clone(),
                            inner_name: inner.name.clone(),
                        });
                    }
                }
            }
        }
    }

    if locs.is_empty() {
        return Err(GovXmlError::XmlParse(
            "no DEM XML entries found in ZIP".into(),
        ));
    }
    if locs.len() > max_tiles {
        diagnostics.push(format!(
            "ZIP contains {} DEM entries exceeding max_tiles {max_tiles}; truncated",
            locs.len()
        ));
        locs.truncate(max_tiles);
    }

    let read_loc = |loc: &TileLoc| -> Result<(String, Vec<u8>), GovXmlError> {
        match loc {
            TileLoc::Top(name) => {
                let bytes = archive
                    .read_entry(name)?
                    .ok_or_else(|| GovXmlError::Zip(format!("missing ZIP entry: {name}")))?;
                Ok((name.clone(), bytes))
            }
            TileLoc::Nested {
                zip_name,
                inner_name,
            } => {
                let nb = archive
                    .read_entry(zip_name)?
                    .ok_or_else(|| GovXmlError::Zip(format!("missing ZIP entry: {zip_name}")))?;
                let inner_zip = crate::zip::ZipArchive::open(&nb)?;
                let bytes = inner_zip
                    .read_entry(inner_name)?
                    .ok_or_else(|| GovXmlError::Zip(format!("missing ZIP entry: {inner_name}")))?;
                Ok((format!("{zip_name}!{inner_name}"), bytes))
            }
        }
    };

    // Pass 1: decompress one entry at a time and scan only metadata.
    let mut metas = Vec::new();
    let mut active_locs = Vec::new();
    let mut srs_name = None;
    for loc in locs {
        let (label, bytes) = read_loc(&loc)?;
        match scan_dem_meta(&label, &bytes, options) {
            Ok((meta, srs)) => {
                if srs_name.is_none() {
                    srs_name = srs;
                }
                metas.push(meta);
                active_locs.push(loc);
            }
            Err(e @ GovXmlError::SizeLimit(_)) => return Err(e),
            Err(_) => {}
        }
    }

    if metas.is_empty() {
        return Err(GovXmlError::XmlParse(
            "no valid GSI DEM tiles found in ZIP".into(),
        ));
    }

    let mut grid = allocate_merged_grid(&metas, srs_name, options, diagnostics)?;

    // Pass 2: decompress & stream one tile at a time into the merged buffer.
    for (idx, loc) in active_locs.iter().enumerate() {
        let (_, bytes) = read_loc(loc)?;
        stream_tile_into_grid(&bytes, &metas[idx], &mut grid, options)?;
    }

    Ok(grid)
}

fn scan_dem_meta(
    source_name: &str,
    data: &[u8],
    options: &DemMergeOptions,
) -> Result<(DemTileMeta, Option<String>), GovXmlError> {
    let prepared = PreparedXml::from_bytes_with_options(data, options.xml_options)?;
    let parsed = prepared.parse_with_options(data, options.xml_options)?;
    let root = parsed.root();

    let dem = root
        .descendants()
        .find(|n| n.is_element() && n.tag_name().name() == "DEM")
        .ok_or_else(|| GovXmlError::XmlParse(format!("{source_name}: missing <DEM> element")))?;

    let mesh_code = child_text(dem, "mesh");
    let dem_type = child_text(dem, "type");

    let env = dem
        .descendants()
        .find(|n| n.is_element() && n.tag_name().name() == "Envelope")
        .ok_or_else(|| GovXmlError::XmlParse(format!("{source_name}: missing <Envelope>")))?;
    let srs_name = env
        .attribute("srsName")
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned);
    if let Some(ref allowlist) = options.allowed_srs_names {
        let Some(ref srs) = srs_name else {
            return Err(GovXmlError::XmlParse(format!(
                "{source_name}: missing srsName attribute"
            )));
        };
        if !allowlist.iter().any(|a| a.trim().eq_ignore_ascii_case(srs)) {
            return Err(GovXmlError::XmlParse(format!(
                "{source_name}: srsName `{srs}` is not in allowed_srs_names"
            )));
        }
    }
    if options.validate_srs {
        let Some(ref srs) = srs_name else {
            return Err(GovXmlError::XmlParse(format!(
                "{source_name}: missing srsName attribute"
            )));
        };
        crate::formats::gsi_gml::validate_srs_name(srs).map_err(|reason| {
            GovXmlError::XmlParse(format!("{source_name}: invalid srsName ({reason})"))
        })?;
    }
    let lc = parse_pair(&child_text(env, "lowerCorner").unwrap_or_default())
        .ok_or_else(|| GovXmlError::XmlParse(format!("{source_name}: invalid lowerCorner")))?;
    let uc = parse_pair(&child_text(env, "upperCorner").unwrap_or_default())
        .ok_or_else(|| GovXmlError::XmlParse(format!("{source_name}: invalid upperCorner")))?;

    let ge = dem
        .descendants()
        .find(|n| n.is_element() && n.tag_name().name() == "GridEnvelope")
        .ok_or_else(|| GovXmlError::XmlParse(format!("{source_name}: missing <GridEnvelope>")))?;
    let low = parse_int_pair(&child_text(ge, "low").unwrap_or_default()).unwrap_or((0, 0));
    let high = parse_int_pair(&child_text(ge, "high").unwrap_or_default()).ok_or_else(|| {
        GovXmlError::XmlParse(format!("{source_name}: invalid GridEnvelope/high"))
    })?;
    let cols = high.0.saturating_sub(low.0).saturating_add(1).max(1) as usize;
    let rows = high.1.saturating_sub(low.1).saturating_add(1).max(1) as usize;
    if let Some(limit) = options.max_cells {
        let cells = cols.checked_mul(rows).ok_or_else(|| {
            GovXmlError::SizeLimit(format!(
                "{source_name}: DEM grid cell count overflows max_cells {limit}"
            ))
        })?;
        if cells > limit {
            return Err(GovXmlError::SizeLimit(format!(
                "{source_name}: DEM grid cell count {cells} exceeds max_cells {limit}"
            )));
        }
    }

    let (start_col, start_row) = dem
        .descendants()
        .find(|n| n.is_element() && n.tag_name().name() == "startPoint")
        .and_then(|n| n.text())
        .and_then(parse_int_pair)
        .map(|(c, r)| (c.max(0) as usize, r.max(0) as usize))
        .unwrap_or((0, 0));

    Ok((
        DemTileMeta {
            source_name: source_name.to_owned(),
            mesh_code,
            dem_type,
            min_lat: lc.0.min(uc.0),
            max_lat: lc.0.max(uc.0),
            min_lon: lc.1.min(uc.1),
            max_lon: lc.1.max(uc.1),
            cols,
            rows,
            start_col,
            start_row,
        },
        srs_name,
    ))
}

fn allocate_merged_grid(
    metas: &[DemTileMeta],
    srs_name: Option<String>,
    options: &DemMergeOptions,
    diagnostics: Vec<String>,
) -> Result<DemGrid, GovXmlError> {
    let min_lat = metas
        .iter()
        .map(|m| m.min_lat)
        .fold(f64::INFINITY, f64::min);
    let max_lat = metas
        .iter()
        .map(|m| m.max_lat)
        .fold(f64::NEG_INFINITY, f64::max);
    let min_lon = metas
        .iter()
        .map(|m| m.min_lon)
        .fold(f64::INFINITY, f64::min);
    let max_lon = metas
        .iter()
        .map(|m| m.max_lon)
        .fold(f64::NEG_INFINITY, f64::max);

    if !min_lat.is_finite() || !max_lat.is_finite() || !min_lon.is_finite() || !max_lon.is_finite()
    {
        return Err(GovXmlError::XmlParse("invalid DEM envelope bounds".into()));
    }

    let base_cell_lon = metas
        .iter()
        .map(|m| (m.max_lon - m.min_lon) / m.cols.max(1) as f64)
        .filter(|v| *v > 0.0 && v.is_finite())
        .fold(f64::INFINITY, f64::min);
    let base_cell_lat = metas
        .iter()
        .map(|m| (m.max_lat - m.min_lat) / m.rows.max(1) as f64)
        .filter(|v| *v > 0.0 && v.is_finite())
        .fold(f64::INFINITY, f64::min);

    let max_dim = options.max_output_dim.clamp(1, 4096);
    let raw_cols = if base_cell_lon.is_finite() && base_cell_lon > 0.0 {
        ((max_lon - min_lon) / base_cell_lon).round().max(1.0) as usize
    } else {
        metas.iter().map(|m| m.cols).max().unwrap_or(1)
    };
    let raw_rows = if base_cell_lat.is_finite() && base_cell_lat > 0.0 {
        ((max_lat - min_lat) / base_cell_lat).round().max(1.0) as usize
    } else {
        metas.iter().map(|m| m.rows).max().unwrap_or(1)
    };

    let cols = raw_cols.clamp(1, max_dim);
    let rows = raw_rows.clamp(1, max_dim);
    let total_cells = cols
        .checked_mul(rows)
        .ok_or_else(|| GovXmlError::SizeLimit("merged DEM grid cell count overflow".into()))?;
    if let Some(limit) = options.max_cells
        && total_cells > limit
    {
        return Err(GovXmlError::SizeLimit(format!(
            "merged DEM grid cell count {total_cells} exceeds max_cells {limit}"
        )));
    }
    let cell_size_lon = (max_lon - min_lon).max(1e-9) / cols as f64;
    let cell_size_lat = (max_lat - min_lat).max(1e-9) / rows as f64;
    let dem_type = metas.iter().find_map(|m| m.dem_type.clone());

    Ok(DemGrid {
        srs_name,
        dem_type,
        min_lat,
        max_lat,
        min_lon,
        max_lon,
        cols,
        rows,
        cell_size_lon,
        cell_size_lat,
        elevations: vec![f32::NAN; total_cells],
        point_kinds: vec![DemPointKind::Missing; total_cells],
        min_elevation: None,
        max_elevation: None,
        valid_samples: 0,
        tiles: metas.to_vec(),
        diagnostics,
    })
}

fn classify_dem_point_kind(label: &str, has_valid_elevation: bool) -> DemPointKind {
    let trimmed = label.trim();
    if trimmed.contains("底面") {
        DemPointKind::Bed
    } else if trimmed.contains("水面") || trimmed.contains("海面") {
        DemPointKind::Water
    } else if trimmed.contains("データなし") {
        DemPointKind::Missing
    } else if has_valid_elevation {
        DemPointKind::Land
    } else {
        DemPointKind::Missing
    }
}

fn classify_dem_point_kind_strict(
    label: &str,
    has_valid_elevation: bool,
) -> Result<DemPointKind, String> {
    match label.trim() {
        "地表面" | "表層面" | "障害物" | "その他" => Ok(if has_valid_elevation {
            DemPointKind::Land
        } else {
            DemPointKind::Missing
        }),
        "海水面" | "内水面" => Ok(DemPointKind::Water),
        "海水底面" | "内水底面" => Ok(DemPointKind::Bed),
        "データなし" => Ok(DemPointKind::Missing),
        other => Err(format!("unknown DEM point kind `{other}`")),
    }
}

fn stream_tile_into_grid(
    data: &[u8],
    meta: &DemTileMeta,
    grid: &mut DemGrid,
    options: &DemMergeOptions,
) -> Result<(), GovXmlError> {
    let prepared = PreparedXml::from_bytes_with_options(data, options.xml_options)?;
    let parsed = prepared.parse_with_options(data, options.xml_options)?;
    let root = parsed.root();

    let Some(tuple_text) = root
        .descendants()
        .find(|n| n.is_element() && n.tag_name().name() == "tupleList")
        .and_then(|n| n.text())
    else {
        return Ok(());
    };

    let tile_cell_lon = (meta.max_lon - meta.min_lon) / meta.cols.max(1) as f64;
    let tile_cell_lat = (meta.max_lat - meta.min_lat) / meta.rows.max(1) as f64;

    let mut local_col = meta.start_col;
    let mut local_row = meta.start_row;

    for token in tuple_text.split_whitespace() {
        if local_row >= meta.rows {
            break;
        }
        let (type_label, val_str) = match token.rsplit_once(',') {
            Some((lbl, val)) => (lbl.trim(), val.trim()),
            None => ("", token),
        };
        let z_valid = val_str
            .parse::<f32>()
            .ok()
            .filter(|z| z.is_finite() && *z > NODATA_THRESHOLD);
        let kind = if options.strict_point_kinds {
            classify_dem_point_kind_strict(type_label, z_valid.is_some()).map_err(|reason| {
                GovXmlError::XmlParse(format!("{}: {reason}", meta.source_name))
            })?
        } else {
            classify_dem_point_kind(type_label, z_valid.is_some())
        };

        if z_valid.is_some() || kind != DemPointKind::Missing {
            let lat = meta.max_lat - (local_row as f64 + 0.5) * tile_cell_lat;
            let lon = meta.min_lon + (local_col as f64 + 0.5) * tile_cell_lon;
            let out_row = ((grid.max_lat - lat) / grid.cell_size_lat).floor() as isize;
            let out_col = ((lon - grid.min_lon) / grid.cell_size_lon).floor() as isize;
            if out_row >= 0
                && (out_row as usize) < grid.rows
                && out_col >= 0
                && (out_col as usize) < grid.cols
            {
                let idx = out_row as usize * grid.cols + out_col as usize;
                if let Some(z) = z_valid {
                    let was_nan = grid.elevations[idx].is_nan();
                    grid.elevations[idx] = z;
                    if was_nan {
                        grid.valid_samples += 1;
                    }
                    grid.min_elevation = Some(grid.min_elevation.map_or(z, |m| m.min(z)));
                    grid.max_elevation = Some(grid.max_elevation.map_or(z, |m| m.max(z)));
                }
                if kind != DemPointKind::Missing {
                    grid.point_kinds[idx] = kind;
                }
            }
        }
        local_col += 1;
        if local_col >= meta.cols {
            local_col = 0;
            local_row += 1;
        }
    }
    Ok(())
}

fn hypsometric_color(t: f32) -> &'static str {
    if t < 0.12 {
        "#2563eb"
    } else if t < 0.25 {
        "#0891b2"
    } else if t < 0.40 {
        "#16a34a"
    } else if t < 0.55 {
        "#84cc16"
    } else if t < 0.70 {
        "#eab308"
    } else if t < 0.85 {
        "#b45309"
    } else {
        "#78350f"
    }
}

fn child_text(node: Node<'_, '_>, name: &str) -> Option<String> {
    node.children()
        .find(|n| n.is_element() && n.tag_name().name() == name)
        .and_then(|n| n.text())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
}

fn parse_pair(raw: &str) -> Option<(f64, f64)> {
    let mut it = raw
        .split_whitespace()
        .filter_map(|t| t.parse::<f64>().ok())
        .filter(|v| v.is_finite());
    Some((it.next()?, it.next()?))
}

fn parse_int_pair(raw: &str) -> Option<(i64, i64)> {
    let mut it = raw.split_whitespace().filter_map(|t| t.parse::<i64>().ok());
    Some((it.next()?, it.next()?))
}
