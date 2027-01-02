// SPDX-License-Identifier: MIT OR Apache-2.0

//! Structured GeoDataset IR parsing and cross-file OrientableCurve merging for FGD GML/ZIP.

use super::*;

// ---------------------------------------------------------------------------
// Structured GeoDataset IR + multi-file / cross-file OrientableCurve merge
// ---------------------------------------------------------------------------

use crate::geo_ir::{GeoBounds, GeoCoord, GeoDataset, GeoFeature, GeoGeometry};

/// One ordered curve segment within an indexed surface ring.
#[derive(Clone)]
pub(super) enum RingSegmentSpec {
    Ref { href: String, reversed: bool },
    Inline(Vec<GeoCoord>),
}

/// Ring coordinates or ordered curve segments extracted for an indexed surface patch.
#[derive(Clone)]
pub(super) enum RingSpec {
    Segments(Vec<RingSegmentSpec>),
    Incomplete,
    Inline(Vec<GeoCoord>),
}

/// Exterior and optional interior rings for a single polygon patch.
#[derive(Clone)]
pub(super) struct PatchSpec {
    exterior: RingSpec,
    interiors: Vec<RingSpec>,
}

/// Raw indexed curve/point/surface primitive shared across all files in a merge.
#[derive(Clone)]
pub(super) enum CrossGeom {
    Point(GeoCoord),
    Curve(Vec<GeoCoord>),
    OrientableCurve { href: String, reversed: bool },
    Surface(Vec<PatchSpec>),
}

/// Validate a GML `srsName` attribute value against known GSI / OGC / EPSG CRS identifiers.
///
/// Returns `Ok(())` for recognized CRS names (such as `fguuid:jgd2011.bl`, `jpsuuid:jgd2011.bl`,
/// `jpsuuid:jgd2024.bl`, `EPSG:6668`, `http://www.opengis.net/def/crs/EPSG/0/6668`,
/// `urn:ogc:def:crs:EPSG::6668`, `JGD2011`, `JGD2024`, `WGS84`, `CRS84`) and `Err(reason)`
/// otherwise.
pub fn validate_srs_name(srs: &str) -> Result<(), String> {
    let trimmed = srs.trim();
    if trimmed.is_empty() {
        return Err("srsName is empty".into());
    }
    if trimmed.chars().any(char::is_control) {
        return Err("srsName contains control characters".into());
    }
    let lower = trimmed.to_ascii_lowercase();
    let recognized = lower
        .strip_prefix("fguuid:")
        .is_some_and(|rest| !rest.is_empty())
        || lower
            .strip_prefix("jpsuuid:")
            .is_some_and(|rest| !rest.is_empty())
        || lower.starts_with("http://www.opengis.net/def/crs/")
        || lower.starts_with("https://www.opengis.net/def/crs/")
        || lower.starts_with("http://www.opengis.net/gml/srs/")
        || lower.starts_with("urn:ogc:def:crs:")
        || lower.starts_with("urn:x-ogc:def:crs:")
        || lower
            .strip_prefix("epsg:")
            .is_some_and(|code| !code.is_empty() && code.bytes().all(|b| b.is_ascii_digit()))
        || matches!(
            lower.as_str(),
            "jgd2011" | "jgd2000" | "jgd2024" | "wgs84" | "crs84" | "tokyo"
        )
        || srs_hint(trimmed).is_some();
    if recognized {
        Ok(())
    } else {
        Err(format!("unrecognized CRS identifier `{trimmed}`"))
    }
}

pub(super) fn canonical_srs_key(srs: &str) -> String {
    let lower = srs.trim().to_ascii_lowercase();
    if lower.contains("jgd2024") {
        return "jgd2024".into();
    }
    if lower.contains("6697") {
        return "epsg:6697".into();
    }
    if lower.contains("6668") || lower.contains("jgd2011.bl") || lower == "jgd2011" {
        return "epsg:6668".into();
    }
    if lower.contains("4612") || lower.contains("jgd2000.bl") || lower == "jgd2000" {
        return "epsg:4612".into();
    }
    if lower.contains("4326") || lower.contains("wgs84") || lower.contains("crs84") {
        return "epsg:4326".into();
    }
    for epsg in 6669..=6687 {
        let code = epsg.to_string();
        if lower.contains(&code) {
            return format!("epsg:{code}");
        }
    }
    lower
}

pub(super) fn srs_names_compatible(a: &str, b: &str) -> bool {
    canonical_srs_key(a) == canonical_srs_key(b)
}

/// Options controlling bounded XML limits, CRS validation, attribute preservation, and
/// non-drawable feature handling for GSI FGD / DKGD / DKGNI / MLIT KSJ GML parsing and merging.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct FgdGmlOptions {
    /// Bounded XML parsing options (byte limit, node limit, DOCTYPE policy).
    pub xml_options: XmlParseOptions,
    /// When true, retain features lacking drawable geometry in [`GeoDataset::features`] with
    /// [`GeoGeometry::Empty`] (preserving document order, IDs, layers, labels, and attributes)
    /// in addition to recording their per-file counts in [`GeoDataset::skipped_features_by_file`].
    pub include_empty_geometry: bool,
    /// Optional case-insensitive allowlist of accepted `srsName` attribute values.
    /// When `Some`, any unlisted `srsName` (or a dataset carrying no `srsName`) returns an error.
    pub allowed_srs_names: Option<Vec<String>>,
    /// When true, validate every `srsName` via [`validate_srs_name`] and reject missing or
    /// unrecognized values with an error.
    pub validate_srs: bool,
    /// When true, preserve `gml:id`, `srsName`, and child elements wrapping `<gml:timePosition>`
    /// (such as `lfSpanFr`, `lfSpanTo`, `devDate`) inside [`GeoFeature::properties`].
    pub include_gml_attributes: bool,
}

impl FgdGmlOptions {
    /// Override the bounded [`XmlParseOptions`] used to decode and parse each GML file.
    pub fn with_xml_options(mut self, xml_options: XmlParseOptions) -> Self {
        self.xml_options = xml_options;
        self
    }

    /// Control whether features lacking drawable geometry are retained as [`GeoGeometry::Empty`].
    pub fn with_include_empty_geometry(mut self, include_empty_geometry: bool) -> Self {
        self.include_empty_geometry = include_empty_geometry;
        self
    }

    /// Set a case-insensitive allowlist of permitted `srsName` attribute values.
    pub fn with_allowed_srs_names(
        mut self,
        allowed: impl IntoIterator<Item = impl Into<String>>,
    ) -> Self {
        self.allowed_srs_names = Some(allowed.into_iter().map(Into::into).collect());
        self
    }

    /// Enable or disable strict built-in `srsName` validation via [`validate_srs_name`].
    pub fn with_validate_srs(mut self, validate_srs: bool) -> Self {
        self.validate_srs = validate_srs;
        self
    }

    /// Control whether `gml:id`, `srsName`, and wrapped `<gml:timePosition>` elements are
    /// preserved inside [`GeoFeature::properties`].
    pub fn with_include_gml_attributes(mut self, include_gml_attributes: bool) -> Self {
        self.include_gml_attributes = include_gml_attributes;
        self
    }
}

impl From<XmlParseOptions> for FgdGmlOptions {
    fn from(xml_options: XmlParseOptions) -> Self {
        Self {
            xml_options,
            ..Self::default()
        }
    }
}

/// Parse a standalone GSI FGD/DKGD/DKGNI or MLIT KSJ GML document into a structured [`GeoDataset`].
///
/// Note: GML `posList` values are encoded as `(lat, lon)` (or `(northing, easting)`); they are
/// normalized into [`GeoCoord`] as `{ x: lon, y: lat, z }`.
pub fn parse_fgd_gml(data: &[u8]) -> Result<GeoDataset, GovXmlError> {
    parse_fgd_gml_with_options(data, &FgdGmlOptions::default())
}

/// Parse a standalone GSI FGD/DKGD/DKGNI or MLIT KSJ GML document with explicit [`FgdGmlOptions`].
pub fn parse_fgd_gml_with_options(
    data: &[u8],
    options: &FgdGmlOptions,
) -> Result<GeoDataset, GovXmlError> {
    merge_fgd_gml_files_with_options(&[("input.gml", data)], options)
}

/// Merge multiple FGD / KSJ GML files into a single [`GeoDataset`] with two-pass cross-file
/// `gml:id` / `xlink:href` resolution (including `<OrientableCurve orientation="-">` reversal,
/// `<Ring>` -> `<curveMember>` stitching for `<Surface>` / `<Polygon>`, and
/// `<gml:PolyhedralSurface>` `<gml:polygonPatches>` extraction).
pub fn merge_fgd_gml_files(files: &[(&str, &[u8])]) -> Result<GeoDataset, GovXmlError> {
    merge_fgd_gml_files_with_options(files, &FgdGmlOptions::default())
}

/// Merge multiple FGD / KSJ GML files into a single [`GeoDataset`] with explicit [`FgdGmlOptions`]
/// (including custom [`XmlParseOptions`] limits, strict `srsName` allowlisting, GML attribute
/// preservation, and optional retention of attribute-only features as [`GeoGeometry::Empty`]).
pub fn merge_fgd_gml_files_with_options(
    files: &[(&str, &[u8])],
    options: &FgdGmlOptions,
) -> Result<GeoDataset, GovXmlError> {
    use std::collections::BTreeSet;

    if files.is_empty() {
        return Err(GovXmlError::XmlParse("no GML files provided".into()));
    }

    let mut geom_index: HashMap<String, CrossGeom> = HashMap::new();
    let mut geom_srs_index: HashMap<String, String> = HashMap::new();
    let mut name: Option<String> = None;
    let mut srs_name: Option<String> = None;
    let mut source_files: Vec<String> = Vec::with_capacity(files.len());
    let mut feature_counts_by_file: BTreeMap<String, usize> = BTreeMap::new();
    let mut skipped_features_by_file: BTreeMap<String, usize> = BTreeMap::new();
    let mut diagnostics: Vec<String> = Vec::new();

    // Pass 1: index all geometry primitives across all files under `#id`, `base#id`, and
    // `filename#id`, and validate `srsName` attributes.
    for &(filename, bytes) in files {
        source_files.push(filename.to_owned());
        let prepared = PreparedXml::from_bytes_with_options(bytes, options.xml_options)?;
        let parsed = prepared.parse_with_options(bytes, options.xml_options)?;
        let root = parsed.root();
        if name.is_none() {
            name =
                direct_child_text(root, "name").or_else(|| direct_child_text(root, "description"));
        }
        let mut seen_file_srs: BTreeSet<String> = BTreeSet::new();
        for node in root.descendants().filter(Node::is_element) {
            if let Some(raw_srs) = node.attribute("srsName") {
                let trimmed = raw_srs.trim();
                if seen_file_srs.insert(trimmed.to_owned()) {
                    if let Some(ref allowlist) = options.allowed_srs_names
                        && (trimmed.is_empty()
                            || !allowlist
                                .iter()
                                .any(|a| a.trim().eq_ignore_ascii_case(trimmed)))
                    {
                        return Err(GovXmlError::XmlParse(format!(
                            "{filename}: srsName `{trimmed}` is not in allowed_srs_names"
                        )));
                    }
                    if options.validate_srs {
                        validate_srs_name(trimmed).map_err(|reason| {
                            GovXmlError::XmlParse(format!("{filename}: invalid srsName ({reason})"))
                        })?;
                    }
                    let accepted_for_primary = if options.allowed_srs_names.is_some() {
                        true
                    } else if let Err(reason) = validate_srs_name(trimmed) {
                        diagnostics.push(format!("{filename}: invalid srsName ({reason})"));
                        false
                    } else {
                        true
                    };
                    if accepted_for_primary {
                        if let Some(ref primary) = srs_name {
                            if !srs_names_compatible(primary, trimmed) {
                                diagnostics.push(format!(
                                    "{filename}: mismatched srsName `{trimmed}` (expected `{primary}`)"
                                ));
                            }
                        } else {
                            srs_name = Some(trimmed.to_owned());
                        }
                    }
                }
            }
        }
        let base = filename.rsplit('/').next().unwrap_or(filename);
        for node in root.descendants().filter(Node::is_element) {
            let local = node.tag_name().name();
            let Some(id) = gml_id(node) else {
                continue;
            };
            let entry = match local {
                "Point" => parse_node_coords(node, 4)
                    .into_iter()
                    .next()
                    .map(CrossGeom::Point),
                "Curve" | "LineString" => {
                    let cs = parse_curve_coords(node, MAX_VERTICES_PER_GEOM * 4);
                    (!cs.is_empty()).then_some(CrossGeom::Curve(cs))
                }
                "OrientableCurve" => {
                    let reversed = node
                        .attribute("orientation")
                        .is_some_and(|o| o.trim() == "-");
                    if let Some(bc) = node
                        .children()
                        .find(|n| n.is_element() && n.tag_name().name() == "baseCurve")
                    {
                        if let Some(href) = xlink_href(bc) {
                            Some(CrossGeom::OrientableCurve {
                                href: href.to_owned(),
                                reversed,
                            })
                        } else {
                            let mut cs = parse_curve_coords(bc, MAX_VERTICES_PER_GEOM * 4);
                            if reversed {
                                cs.reverse();
                            }
                            (!cs.is_empty()).then_some(CrossGeom::Curve(cs))
                        }
                    } else {
                        None
                    }
                }
                "Surface" | "PolyhedralSurface" | "Polygon" => {
                    let patches = extract_indexed_patches(node);
                    if !patches.is_empty() {
                        Some(CrossGeom::Surface(patches))
                    } else {
                        let cs = parse_node_coords(node, MAX_VERTICES_PER_GEOM * 4);
                        (!cs.is_empty()).then_some(CrossGeom::Curve(cs))
                    }
                }
                _ => None,
            };
            if let Some(prim) = entry {
                geom_index
                    .entry(id.to_owned())
                    .or_insert_with(|| prim.clone());
                geom_index
                    .entry(format!("{base}#{id}"))
                    .or_insert_with(|| prim.clone());
                geom_index.entry(format!("{filename}#{id}")).or_insert(prim);

                if let Some(node_srs) = node
                    .attribute("srsName")
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                {
                    geom_srs_index
                        .entry(id.to_owned())
                        .or_insert_with(|| node_srs.to_owned());
                    geom_srs_index
                        .entry(format!("{base}#{id}"))
                        .or_insert_with(|| node_srs.to_owned());
                    geom_srs_index
                        .entry(format!("{filename}#{id}"))
                        .or_insert_with(|| node_srs.to_owned());
                }
            }
        }
    }

    if (options.allowed_srs_names.is_some() || options.validate_srs) && srs_name.is_none() {
        return Err(GovXmlError::XmlParse("missing srsName attribute".into()));
    }

    // Pass 2: extract features across all files using the shared cross-file index.
    let mut features = Vec::new();
    let mut layers_set: BTreeSet<String> = BTreeSet::new();
    let mut bounds: Option<GeoBounds> = None;

    for &(filename, bytes) in files {
        feature_counts_by_file
            .entry(filename.to_owned())
            .or_insert(0);
        let prepared = PreparedXml::from_bytes_with_options(bytes, options.xml_options)?;
        let parsed = prepared.parse_with_options(bytes, options.xml_options)?;
        let root = parsed.root();

        let mut feature_nodes = Vec::new();
        for child in root.children().filter(Node::is_element) {
            let local = child.tag_name().name();
            if matches!(local, "featureMember" | "featureMembers") {
                feature_nodes.extend(child.children().filter(Node::is_element));
            } else {
                feature_nodes.push(child);
            }
        }

        for node in feature_nodes {
            let layer = node.tag_name().name();
            if matches!(
                layer,
                "description"
                    | "name"
                    | "boundedBy"
                    | "Curve"
                    | "LineString"
                    | "OrientableCurve"
                    | "Surface"
                    | "PolyhedralSurface"
                    | "Polygon"
                    | "Point"
                    | "Grid"
                    | "RectifiedGrid"
                    | "DEM"
                    | "Signature"
                    | "QualifyingProperties"
            ) {
                continue;
            }
            *feature_counts_by_file
                .entry(filename.to_owned())
                .or_insert(0) += 1;

            let geometry = match extract_geo_feature_geometry(
                node,
                layer,
                filename,
                &geom_index,
                &mut diagnostics,
            ) {
                Some(geometry) => geometry,
                None => {
                    *skipped_features_by_file
                        .entry(filename.to_owned())
                        .or_insert(0) += 1;
                    if !options.include_empty_geometry {
                        continue;
                    }
                    GeoGeometry::Empty
                }
            };
            geometry.for_each_coord(|c| GeoBounds::extend_opt(&mut bounds, c));
            layers_set.insert(layer.to_owned());

            let mut properties = BTreeMap::new();
            for child in node.children().filter(Node::is_element) {
                if child.children().all(|c| !c.is_element())
                    && let Some(val) = child.text().map(str::trim).filter(|s| !s.is_empty())
                {
                    properties.insert(child.tag_name().name().to_owned(), val.to_owned());
                }
            }
            if options.include_gml_attributes {
                if let Some(id) = gml_id(node) {
                    properties.insert("gml:id".to_owned(), id.to_owned());
                }
                if let Some(srs) = find_feature_srs_name(node, filename, &geom_srs_index) {
                    properties.insert("srsName".to_owned(), srs);
                }
                for child in node.children().filter(Node::is_element) {
                    let key = child.tag_name().name();
                    if properties.contains_key(key) {
                        continue;
                    }
                    if let Some(tp) = child
                        .descendants()
                        .find(|n| {
                            n.is_element()
                                && n.tag_name().name() == "timePosition"
                                && n.children().all(|c| !c.is_element())
                        })
                        .and_then(|n| n.text())
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                    {
                        properties.insert(key.to_owned(), tp.to_owned());
                    }
                }
            }
            // Extract DKGNI / DKGD place name & annotation labels even when nested.
            for label_key in ["knj", "pfName", "kana"] {
                if !properties.contains_key(label_key)
                    && let Some(val) = node
                        .descendants()
                        .find(|n| {
                            n.is_element()
                                && n.tag_name().name() == label_key
                                && n.children().all(|c| !c.is_element())
                        })
                        .and_then(|n| n.text())
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                {
                    properties.insert(label_key.to_owned(), val.to_owned());
                }
            }
            let label = properties
                .get("knj")
                .or_else(|| properties.get("pfName"))
                .or_else(|| properties.get("name"))
                .or_else(|| properties.get("stationName"))
                .cloned();
            features.push(GeoFeature {
                id: gml_id(node).map(str::to_owned),
                layer: layer.to_owned(),
                label,
                source_file: Some(filename.to_owned()),
                geometry,
                properties,
            });
        }
    }

    Ok(GeoDataset {
        name,
        srs_name,
        bounds,
        layers: layers_set.into_iter().collect(),
        features,
        source_files,
        feature_counts_by_file,
        skipped_features_by_file,
        diagnostics,
    })
}

/// Extract and merge FGD / KSJ GML vector files from a ZIP archive (including 1-level nested ZIPs).
#[cfg(feature = "zip")]
pub fn parse_fgd_zip(zip_bytes: &[u8]) -> Result<GeoDataset, GovXmlError> {
    parse_fgd_zip_with_options(zip_bytes, &FgdGmlOptions::default())
}

/// Extract and merge FGD / KSJ GML vector files from a ZIP archive with explicit [`FgdGmlOptions`].
#[cfg(feature = "zip")]
pub fn parse_fgd_zip_with_options(
    zip_bytes: &[u8],
    options: &FgdGmlOptions,
) -> Result<GeoDataset, GovXmlError> {
    let archive = crate::zip::ZipArchive::open(zip_bytes)?;
    let mut owned: Vec<(String, Vec<u8>)> = Vec::new();
    let mut dem_fallback: Vec<(String, Vec<u8>)> = Vec::new();

    let mut push_entry = |name: String, bytes: Vec<u8>| {
        if !is_gsi_gml_xml(&bytes) {
            return;
        }
        let head = sniff_head(&bytes, 2048);
        if (head.contains("<DEM") || head.contains(":DEM"))
            && !head.contains("BldA")
            && !head.contains("RdEdg")
        {
            dem_fallback.push((name, bytes));
        } else {
            owned.push((name, bytes));
        }
    };

    for entry in archive.entries() {
        if entry.name.ends_with('/') {
            continue;
        }
        let lower = entry.name.to_ascii_lowercase();
        if lower.ends_with(".xml") || lower.ends_with(".gml") {
            if let Ok(Some(bytes)) = archive.read_entry(&entry.name) {
                push_entry(entry.name.clone(), bytes);
            }
        } else if lower.ends_with(".zip")
            && let Ok(Some(nested_bytes)) = archive.read_entry(&entry.name)
            && let Ok(nested) = crate::zip::ZipArchive::open(&nested_bytes)
        {
            for inner in nested.entries() {
                if !inner.name.ends_with('/') {
                    let il = inner.name.to_ascii_lowercase();
                    if (il.ends_with(".xml") || il.ends_with(".gml"))
                        && let Ok(Some(bytes)) = nested.read_entry(&inner.name)
                    {
                        push_entry(format!("{}!{}", entry.name, inner.name), bytes);
                    }
                }
            }
        }
    }

    if owned.is_empty() {
        owned = dem_fallback;
    }
    if owned.is_empty() {
        return Err(GovXmlError::XmlParse(
            "no FGD/KSJ GML entries found in ZIP".into(),
        ));
    }
    let refs: Vec<(&str, &[u8])> = owned
        .iter()
        .map(|(n, b)| (n.as_str(), b.as_slice()))
        .collect();
    merge_fgd_gml_files_with_options(&refs, options)
}

pub(super) fn collect_curve_element_specs(
    elem: Node<'_, '_>,
    reversed: bool,
    out: &mut Vec<RingSegmentSpec>,
) -> bool {
    match elem.tag_name().name() {
        "OrientableCurve" => {
            let rev = reversed
                ^ elem
                    .attribute("orientation")
                    .is_some_and(|o| o.trim() == "-");
            if let Some(bc) = elem
                .children()
                .find(|n| n.is_element() && n.tag_name().name() == "baseCurve")
            {
                if let Some(href) = xlink_href(bc) {
                    out.push(RingSegmentSpec::Ref {
                        href: href.to_owned(),
                        reversed: rev,
                    });
                    return true;
                }
                if let Some(inner) = bc.children().find(Node::is_element) {
                    return collect_curve_element_specs(inner, rev, out);
                }
                let mut cs = parse_curve_coords(bc, MAX_VERTICES_PER_GEOM * 4);
                if cs.is_empty() {
                    return false;
                }
                if rev {
                    cs.reverse();
                }
                out.push(RingSegmentSpec::Inline(cs));
                return true;
            }
            if let Some(href) = xlink_href(elem) {
                out.push(RingSegmentSpec::Ref {
                    href: href.to_owned(),
                    reversed: rev,
                });
                return true;
            }
            false
        }
        "CompositeCurve" => {
            let mut sub = Vec::new();
            let mut found = false;
            for child in elem.children().filter(Node::is_element) {
                if child.tag_name().name() == "curveMember" {
                    found = true;
                    if !collect_curve_member_specs(child, false, &mut sub) {
                        return false;
                    }
                }
            }
            if !found {
                return false;
            }
            if reversed {
                sub.reverse();
                for seg in &mut sub {
                    match seg {
                        RingSegmentSpec::Ref { reversed: r, .. } => *r = !*r,
                        RingSegmentSpec::Inline(cs) => cs.reverse(),
                    }
                }
            }
            out.extend(sub);
            true
        }
        _ => {
            if let Some(href) = xlink_href(elem) {
                out.push(RingSegmentSpec::Ref {
                    href: href.to_owned(),
                    reversed,
                });
                return true;
            }
            let mut cs = parse_curve_coords(elem, MAX_VERTICES_PER_GEOM * 4);
            if cs.is_empty() {
                return false;
            }
            if reversed {
                cs.reverse();
            }
            out.push(RingSegmentSpec::Inline(cs));
            true
        }
    }
}

pub(super) fn collect_curve_member_specs(
    member: Node<'_, '_>,
    reversed: bool,
    out: &mut Vec<RingSegmentSpec>,
) -> bool {
    if let Some(href) = xlink_href(member) {
        out.push(RingSegmentSpec::Ref {
            href: href.to_owned(),
            reversed,
        });
        return true;
    }
    if let Some(child) = member.children().find(Node::is_element) {
        return collect_curve_element_specs(child, reversed, out);
    }
    false
}

pub(super) fn extract_ring_spec(ring_container: Node<'_, '_>) -> Option<RingSpec> {
    let ring_host = ring_container
        .descendants()
        .find(|n| n.is_element() && n.tag_name().name() == "Ring")
        .unwrap_or(ring_container);

    let mut segs = Vec::new();
    let mut found_member = false;
    let mut incomplete = false;

    for child in ring_host.children().filter(Node::is_element) {
        match child.tag_name().name() {
            "curveMember" => {
                found_member = true;
                if !collect_curve_member_specs(child, false, &mut segs) {
                    incomplete = true;
                }
            }
            "OrientableCurve" | "Curve" | "LineString" | "CompositeCurve" => {
                found_member = true;
                if !collect_curve_element_specs(child, false, &mut segs) {
                    incomplete = true;
                }
            }
            _ => {}
        }
    }

    if found_member {
        if incomplete || segs.is_empty() {
            return Some(RingSpec::Incomplete);
        }
        return Some(RingSpec::Segments(segs));
    }

    let coords = parse_curve_coords(ring_container, MAX_VERTICES_PER_GEOM * 4);
    (coords.len() >= 3).then_some(RingSpec::Inline(coords))
}

pub(super) fn extract_patch_spec(patch_node: Node<'_, '_>) -> Option<PatchSpec> {
    let mut exterior = None;
    let mut interiors = Vec::new();
    for desc in patch_node.descendants().filter(Node::is_element) {
        if desc.tag_name().name() == "exterior" && exterior.is_none() {
            exterior = extract_ring_spec(desc);
        } else if desc.tag_name().name() == "interior"
            && let Some(ring) = extract_ring_spec(desc)
        {
            interiors.push(ring);
        }
    }
    exterior.map(|exterior| PatchSpec {
        exterior,
        interiors,
    })
}

pub(super) fn extract_indexed_patches(surface_node: Node<'_, '_>) -> Vec<PatchSpec> {
    let patch_nodes: Vec<Node<'_, '_>> = surface_node
        .descendants()
        .filter(|n| n.is_element() && matches!(n.tag_name().name(), "PolygonPatch" | "Polygon"))
        .collect();
    if !patch_nodes.is_empty() {
        let patches: Vec<PatchSpec> = patch_nodes
            .into_iter()
            .filter_map(extract_patch_spec)
            .collect();
        if !patches.is_empty() {
            return patches;
        }
    }
    extract_patch_spec(surface_node).into_iter().collect()
}

pub(super) fn xlink_href<'a>(node: Node<'a, '_>) -> Option<&'a str> {
    node.attributes()
        .find(|a| a.name() == "href")
        .map(|a| a.value().trim())
        .filter(|s| !s.is_empty())
}

pub(super) fn resolve_relative_href_path(current_filename: &str, href_file: &str) -> String {
    let current_norm = current_filename.replace('\\', "/");
    let href_norm = href_file.replace('\\', "/");
    let mut parts: Vec<&str> = Vec::new();
    if !href_norm.starts_with('/')
        && let Some((dir, _)) = current_norm.rsplit_once('/')
    {
        for seg in dir.split('/') {
            if !seg.is_empty() && seg != "." {
                parts.push(seg);
            }
        }
    }
    for seg in href_norm.split('/') {
        match seg {
            "" | "." => {}
            ".." => {
                parts.pop();
            }
            other => parts.push(other),
        }
    }
    parts.join("/")
}

pub(super) fn lookup_cross_map<'a, T>(
    href: &str,
    current_filename: &str,
    index: &'a HashMap<String, T>,
) -> Option<&'a T> {
    let current_base = current_filename
        .rsplit('/')
        .next()
        .unwrap_or(current_filename);
    if let Some(id) = href.strip_prefix('#') {
        index
            .get(&format!("{current_filename}#{id}"))
            .or_else(|| index.get(&format!("{current_base}#{id}")))
            .or_else(|| index.get(id))
    } else if let Some((file, id)) = href.split_once('#') {
        let resolved = resolve_relative_href_path(current_filename, file);
        let base = file.rsplit('/').next().unwrap_or(file);
        index
            .get(&format!("{resolved}#{id}"))
            .or_else(|| index.get(&format!("{file}#{id}")))
            .or_else(|| index.get(&format!("{base}#{id}")))
            .or_else(|| index.get(id))
    } else {
        index.get(href)
    }
}

pub(super) fn lookup_cross_geom<'a>(
    href: &str,
    current_filename: &str,
    index: &'a HashMap<String, CrossGeom>,
) -> Option<&'a CrossGeom> {
    lookup_cross_map(href, current_filename, index)
}

pub(super) fn find_feature_srs_name(
    node: Node<'_, '_>,
    current_filename: &str,
    geom_srs_index: &HashMap<String, String>,
) -> Option<String> {
    if let Some(srs) = node
        .attribute("srsName")
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        return Some(srs.to_owned());
    }
    for desc in node.descendants().filter(Node::is_element) {
        if let Some(srs) = desc
            .attribute("srsName")
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            return Some(srs.to_owned());
        }
    }
    for desc in node.descendants().filter(Node::is_element) {
        if let Some(href) = xlink_href(desc)
            && let Some(srs) = lookup_cross_map(href, current_filename, geom_srs_index)
        {
            return Some(srs.clone());
        }
    }
    None
}

pub(super) fn resolve_curve_ref(
    href: &str,
    current_filename: &str,
    index: &HashMap<String, CrossGeom>,
    depth: usize,
) -> Option<Vec<GeoCoord>> {
    if depth > 8 {
        return None;
    }
    match lookup_cross_geom(href, current_filename, index)? {
        CrossGeom::Curve(cs) => Some(cs.clone()),
        CrossGeom::Point(c) => Some(vec![*c]),
        CrossGeom::OrientableCurve {
            href: inner_href,
            reversed,
        } => {
            let mut cs = resolve_curve_ref(inner_href, current_filename, index, depth + 1)?;
            if *reversed {
                cs.reverse();
            }
            Some(cs)
        }
        CrossGeom::Surface(_) => None,
    }
}

pub(super) fn resolve_ring_spec(
    spec: &RingSpec,
    current_filename: &str,
    index: &HashMap<String, CrossGeom>,
    diagnostics: &mut Vec<String>,
) -> Vec<GeoCoord> {
    match spec {
        RingSpec::Incomplete => Vec::new(),
        RingSpec::Inline(coords) => coords.clone(),
        RingSpec::Segments(segments) => {
            let mut resolved = Vec::with_capacity(segments.len());
            for seg in segments {
                match seg {
                    RingSegmentSpec::Inline(cs) => {
                        if cs.is_empty() {
                            return Vec::new();
                        }
                        resolved.push(cs.clone());
                    }
                    RingSegmentSpec::Ref { href, reversed } => {
                        if let Some(mut cs) = resolve_curve_ref(href, current_filename, index, 0)
                            && !cs.is_empty()
                        {
                            if *reversed {
                                cs.reverse();
                            }
                            resolved.push(cs);
                        } else {
                            diagnostics.push(format!("unresolved ring curve href: {href}"));
                            return Vec::new();
                        }
                    }
                }
            }
            stitch_ring_segments(resolved)
        }
    }
}

pub(super) fn polygons_to_geometry(
    mut polys: Vec<(Vec<GeoCoord>, Vec<Vec<GeoCoord>>)>,
) -> Option<GeoGeometry> {
    if polys.is_empty() {
        None
    } else if polys.len() == 1 {
        let (exterior, interiors) = polys.remove(0);
        Some(GeoGeometry::Polygon {
            exterior,
            interiors,
        })
    } else {
        let multi = polys
            .into_iter()
            .map(|(ext, mut ints)| {
                let mut rings = Vec::with_capacity(1 + ints.len());
                rings.push(ext);
                rings.append(&mut ints);
                rings
            })
            .collect();
        Some(GeoGeometry::MultiPolygon(multi))
    }
}

pub(super) fn stitch_ring_segments(segments: Vec<Vec<GeoCoord>>) -> Vec<GeoCoord> {
    let mut ring: Vec<GeoCoord> = Vec::new();
    for seg in segments {
        for c in seg {
            let duplicate = ring
                .last()
                .is_some_and(|p| (p.x - c.x).abs() < 1e-12 && (p.y - c.y).abs() < 1e-12);
            if !duplicate {
                ring.push(c);
            }
        }
    }
    ring
}

pub(super) fn extract_geo_feature_geometry(
    node: Node<'_, '_>,
    layer: &str,
    current_filename: &str,
    index: &HashMap<String, CrossGeom>,
    diagnostics: &mut Vec<String>,
) -> Option<GeoGeometry> {
    // 1a. Check PolyhedralSurface / Surface with PolygonPatch elements (polygonPatches / patches).
    let patch_nodes: Vec<Node<'_, '_>> = node
        .descendants()
        .filter(|n| n.is_element() && n.tag_name().name() == "PolygonPatch")
        .collect();
    if !patch_nodes.is_empty() {
        let mut resolved = Vec::new();
        for patch in patch_nodes {
            let mut ext_node = None;
            let mut int_nodes = Vec::new();
            for desc in patch.descendants().filter(Node::is_element) {
                if desc.tag_name().name() == "exterior" && ext_node.is_none() {
                    ext_node = Some(desc);
                } else if desc.tag_name().name() == "interior" {
                    int_nodes.push(desc);
                }
            }
            if let Some(ext) = ext_node {
                let exterior = resolve_ring_node(ext, current_filename, index, diagnostics);
                if exterior.len() >= 3 {
                    let interiors = int_nodes
                        .into_iter()
                        .map(|n| resolve_ring_node(n, current_filename, index, diagnostics))
                        .filter(|r| r.len() >= 3)
                        .collect();
                    resolved.push((exterior, interiors));
                }
            }
        }
        return polygons_to_geometry(resolved);
    }

    // 1b. Check Surface / Polygon with exterior/interior Ring -> curveMember (including OrientableCurve)
    let mut ext_node = None;
    let mut int_nodes = Vec::new();
    for desc in node.descendants().filter(Node::is_element) {
        if desc.tag_name().name() == "exterior" && ext_node.is_none() {
            ext_node = Some(desc);
        } else if desc.tag_name().name() == "interior" {
            int_nodes.push(desc);
        }
    }
    if let Some(ext) = ext_node {
        let exterior = resolve_ring_node(ext, current_filename, index, diagnostics);
        if exterior.len() >= 3 {
            let interiors = int_nodes
                .into_iter()
                .map(|n| resolve_ring_node(n, current_filename, index, diagnostics))
                .filter(|r| r.len() >= 3)
                .collect();
            return Some(GeoGeometry::Polygon {
                exterior,
                interiors,
            });
        }
        return None;
    }

    // 2. Direct OrientableCurve child
    if let Some(oc) = node
        .descendants()
        .find(|n| n.is_element() && n.tag_name().name() == "OrientableCurve")
    {
        let reversed = oc.attribute("orientation").is_some_and(|o| o.trim() == "-");
        if let Some(bc) = oc
            .children()
            .find(|n| n.is_element() && n.tag_name().name() == "baseCurve")
        {
            if let Some(href) = xlink_href(bc) {
                if let Some(mut cs) = resolve_curve_ref(href, current_filename, index, 0) {
                    if reversed {
                        cs.reverse();
                    }
                    return Some(GeoGeometry::LineString(cs));
                }
                diagnostics.push(format!("unresolved OrientableCurve xlink:href: {href}"));
                return None;
            }
            let mut cs = parse_curve_coords(bc, MAX_VERTICES_PER_GEOM * 4);
            if reversed {
                cs.reverse();
            }
            if !cs.is_empty() {
                return Some(GeoGeometry::LineString(cs));
            }
        }
        return None;
    }

    // 3. Direct xlink:href references on geometry properties (KSJ / FGD)
    for desc in node.descendants().filter(Node::is_element) {
        if let Some(href) = xlink_href(desc) {
            if let Some(cs) = resolve_curve_ref(href, current_filename, index, 0) {
                return Some(match default_geom_kind(layer) {
                    GeomKind::Polygon if cs.len() >= 3 => GeoGeometry::Polygon {
                        exterior: cs,
                        interiors: Vec::new(),
                    },
                    GeomKind::Point => GeoGeometry::Point(cs[0]),
                    _ => GeoGeometry::LineString(cs),
                });
            }
            if let Some(CrossGeom::Surface(patches)) =
                lookup_cross_geom(href, current_filename, index)
            {
                let mut resolved = Vec::new();
                for patch in patches {
                    let ext_ring =
                        resolve_ring_spec(&patch.exterior, current_filename, index, diagnostics);
                    if ext_ring.len() >= 3 {
                        let int_rings = patch
                            .interiors
                            .iter()
                            .map(|r| resolve_ring_spec(r, current_filename, index, diagnostics))
                            .filter(|r| r.len() >= 3)
                            .collect();
                        resolved.push((ext_ring, int_rings));
                    }
                }
                return polygons_to_geometry(resolved);
            }
            diagnostics.push(format!("unresolved xlink:href: {href}"));
        }
    }

    // 4. Inline posList / pos fallback
    let coords = parse_node_coords(node, MAX_VERTICES_PER_GEOM * 4);
    if coords.is_empty() {
        return None;
    }
    Some(match default_geom_kind(layer) {
        GeomKind::Polygon if coords.len() >= 3 => GeoGeometry::Polygon {
            exterior: coords,
            interiors: Vec::new(),
        },
        GeomKind::Point => GeoGeometry::Point(coords[0]),
        _ if coords.len() == 1 => GeoGeometry::Point(coords[0]),
        _ => GeoGeometry::LineString(coords),
    })
}

pub(super) fn resolve_ring_node(
    ring_container: Node<'_, '_>,
    current_filename: &str,
    index: &HashMap<String, CrossGeom>,
    diagnostics: &mut Vec<String>,
) -> Vec<GeoCoord> {
    let Some(spec) = extract_ring_spec(ring_container) else {
        return Vec::new();
    };
    resolve_ring_spec(&spec, current_filename, index, diagnostics)
}

pub(super) fn parse_curve_coords(node: Node<'_, '_>, max_pts: usize) -> Vec<GeoCoord> {
    let mut segs: Vec<Vec<GeoCoord>> = Vec::new();
    let mut remaining = max_pts;
    for pl in node
        .descendants()
        .filter(|n| n.is_element() && n.tag_name().name() == "posList")
    {
        if remaining == 0 {
            break;
        }
        if let Some(text) = pl.text() {
            let dim = parse_srs_dim(pl).unwrap_or(2);
            let pts = parse_geo_coords_lat_lon(text, dim, remaining);
            if !pts.is_empty() {
                remaining = remaining.saturating_sub(pts.len());
                segs.push(pts);
            }
        }
    }
    if !segs.is_empty() {
        return stitch_ring_segments(segs);
    }
    let mut pos_pts = Vec::new();
    for pos in node.descendants().filter(|n| {
        n.is_element()
            && n.tag_name().name() == "pos"
            && n.children().all(|c| !c.is_element())
            && n.text().is_some_and(|t| !t.trim().is_empty())
    }) {
        if pos_pts.len() >= max_pts {
            break;
        }
        if let Some(text) = pos.text() {
            let dim = parse_srs_dim(pos).unwrap_or(2);
            pos_pts.extend(parse_geo_coords_lat_lon(text, dim, 1));
        }
    }
    pos_pts
}

pub(super) fn parse_node_coords(node: Node<'_, '_>, max_pts: usize) -> Vec<GeoCoord> {
    if let Some(pl) = node
        .descendants()
        .find(|n| n.is_element() && n.tag_name().name() == "posList")
        && let Some(text) = pl.text()
    {
        let dim = parse_srs_dim(pl).unwrap_or(2);
        return parse_geo_coords_lat_lon(text, dim, max_pts);
    }
    if let Some(pos) = node.descendants().find(|n| {
        n.is_element()
            && n.tag_name().name() == "pos"
            && n.children().all(|c| !c.is_element())
            && n.text().is_some_and(|t| !t.trim().is_empty())
    }) && let Some(text) = pos.text()
    {
        let dim = parse_srs_dim(pos).unwrap_or(2);
        return parse_geo_coords_lat_lon(text, dim, 4);
    }
    Vec::new()
}

pub(super) fn parse_geo_coords_lat_lon(raw: &str, dim: usize, max_pts: usize) -> Vec<GeoCoord> {
    let stride = if dim == 3 { 3 } else { 2 };
    let mut nums = Vec::new();
    for tok in raw.split_whitespace() {
        if let Ok(v) = tok.parse::<f64>()
            && v.is_finite()
        {
            nums.push(v);
            if nums.len() >= max_pts * stride {
                break;
            }
        }
    }
    let mut out = Vec::with_capacity(nums.len() / stride);
    let mut i = 0;
    while i + 1 < nums.len() {
        let lat = nums[i];
        let lon = nums[i + 1];
        let z = if stride == 3 && i + 2 < nums.len() {
            Some(nums[i + 2])
        } else {
            None
        };
        out.push(GeoCoord { x: lon, y: lat, z });
        i += stride;
    }
    out
}
