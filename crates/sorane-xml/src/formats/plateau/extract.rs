// SPDX-License-Identifier: MIT OR Apache-2.0

//! CityGML 2.0/3.0 DOM extraction for buildings, 3D surfaces, footprints, disaster risks, and metadata.

use super::*;

pub(super) fn extract_model_from_root(
    root: Node<'_, '_>,
    codelists: Option<&PlateauCodelists>,
) -> PlateauCityModel {
    let version = detect_citygml_version(root).to_owned();
    let iur_modules = detect_iur_modules(root);
    let model_name = direct_child_text(root, "name")
        .or_else(|| direct_child_text(root, "description"))
        .map(|s| truncate_chars(&s, 120));
    let (srs_name, envelope_raw, env_dim) = extract_envelope_info(root);

    let mut object_counts: BTreeMap<String, usize> = BTreeMap::new();
    let mut lod_counts: BTreeMap<String, usize> = BTreeMap::new();
    let mut buildings = Vec::new();
    let mut features = Vec::new();
    let mut truncated = false;

    for member in root
        .children()
        .filter(|n| n.is_element() && n.tag_name().name() == "cityObjectMember")
    {
        for obj in member.children().filter(Node::is_element) {
            ingest_city_object(
                obj,
                env_dim,
                codelists,
                &mut object_counts,
                &mut lod_counts,
                &mut buildings,
                &mut features,
                usize::MAX,
                usize::MAX,
                &mut truncated,
            );
        }
    }

    let total_objects: usize = object_counts.values().sum();
    let (lower_corner_raw, upper_corner_raw) = match &envelope_raw {
        Some((lc, uc)) => (Some(lc.clone()), Some(uc.clone())),
        None => (None, None),
    };
    let envelope = parse_envelope_2d(envelope_raw.as_ref());

    PlateauCityModel {
        version,
        model_name,
        srs_name,
        iur_modules,
        envelope,
        lower_corner_raw,
        upper_corner_raw,
        lod_counts,
        object_counts,
        total_objects,
        truncated,
        diagnostics: Vec::new(),
        buildings,
        features,
    }
}

#[allow(clippy::too_many_arguments)]
pub(super) fn ingest_city_object(
    obj: Node<'_, '_>,
    env_dim: Option<usize>,
    codelists: Option<&PlateauCodelists>,
    object_counts: &mut BTreeMap<String, usize>,
    lod_counts: &mut BTreeMap<String, usize>,
    buildings: &mut Vec<PlateauBuilding>,
    features: &mut Vec<PlateauCityFeature>,
    max_buildings: usize,
    max_features: usize,
    truncated: &mut bool,
) {
    let local = obj.tag_name().name();
    *object_counts.entry(local.to_owned()).or_insert(0) += 1;

    if local == "Building" {
        let lods = detect_building_lods(obj);
        for lod in &lods {
            *lod_counts.entry(lod.clone()).or_insert(0) += 1;
        }
        if buildings.len() < max_buildings {
            buildings.push(extract_building(obj, env_dim, codelists, lods));
        } else {
            *truncated = true;
        }

        // Also extract nested BuildingPart elements inside consistsOfBuildingPart.
        for part in obj
            .descendants()
            .filter(|n| n.is_element() && n.tag_name().name() == "BuildingPart")
        {
            *object_counts.entry("BuildingPart".to_owned()).or_insert(0) += 1;
            if features.len() < max_features {
                features.push(extract_city_feature(part, "BuildingPart", env_dim));
            } else {
                *truncated = true;
            }
        }
    } else {
        let feat = extract_city_feature(obj, local, env_dim);
        for lod in &feat.lods {
            *lod_counts.entry(lod.clone()).or_insert(0) += 1;
        }
        if features.len() < max_features {
            features.push(feat);
        } else {
            *truncated = true;
        }
    }
}

pub(super) fn extract_building(
    obj: Node<'_, '_>,
    env_dim: Option<usize>,
    codelists: Option<&PlateauCodelists>,
    lods: Vec<String>,
) -> PlateauBuilding {
    let id = gml_id(obj).unwrap_or("-").to_owned();
    let name = direct_child_text(obj, "name");

    let (usage_code, usage_cs) = direct_child_text_and_codespace(obj, "usage");
    let usage_label = usage_code
        .as_deref()
        .map(|code| decode_usage_code_with(code, usage_cs.as_deref(), codelists));

    let storeys_above_ground = direct_child_text(obj, "storeysAboveGround")
        .and_then(|s| s.parse::<u32>().ok())
        .filter(|&v| v < 9999)
        .or_else(|| count_citygml3_storeys(obj));
    let storeys_below_ground = direct_child_text(obj, "storeysBelowGround")
        .and_then(|s| s.parse::<u32>().ok())
        .filter(|&v| v < 9999);

    let raw_measured_height = direct_child_text(obj, "measuredHeight")
        .or_else(|| extract_citygml3_height(obj))
        .and_then(|s| s.parse::<f64>().ok())
        .filter(|&v| v.is_finite() && v > 0.0 && v < 9000.0);

    let year_of_construction = direct_child_text(obj, "yearOfConstruction")
        .or_else(|| first_descendant_text(obj, "yearOfConstruction"))
        .and_then(|s| s.parse::<u32>().ok())
        .filter(|&y| (1600..=2200).contains(&y));

    let structure_type = first_descendant_text_and_codespace(obj, "buildingStructureType")
        .map(|(code, cs)| decode_structure_type(&code, cs.as_deref(), codelists));
    let fireproof_structure_type =
        first_descendant_text_and_codespace(obj, "fireproofStructureType")
            .map(|(code, cs)| decode_fireproof_type(&code, cs.as_deref(), codelists));
    let lod_type = first_descendant_text_and_codespace(obj, "lodType")
        .map(|(code, cs)| decode_lod_type(&code, cs.as_deref(), codelists));

    let roof_edge_area_m2 = first_descendant_text(obj, "buildingRoofEdgeArea")
        .or_else(|| first_descendant_text(obj, "totalFloorArea"))
        .and_then(|s| s.parse::<f64>().ok())
        .filter(|&v| v.is_finite() && v > 0.0);

    let address = extract_building_address(obj);
    let (flood_risks, landslide_risk) = extract_structured_disaster_risks(obj, codelists);

    let (footprint, footprint_interiors) =
        extract_building_footprint_with_holes(obj, env_dim).unwrap_or_default();

    let surfaces_3d = extract_building_surfaces_3d(obj, env_dim);
    let (base_elevation_m, roof_elevation_m) = extract_building_z_range(obj, env_dim, &surfaces_3d);

    let measured_height_m =
        raw_measured_height.or_else(|| match (base_elevation_m, roof_elevation_m) {
            (Some(bz), Some(rz)) if rz > bz + 0.5 => Some(((rz - bz) * 10.0).round() / 10.0),
            _ => None,
        });

    PlateauBuilding {
        id,
        name,
        usage_code,
        usage_label,
        storeys_above_ground,
        storeys_below_ground,
        measured_height_m,
        base_elevation_m,
        roof_elevation_m,
        year_of_construction,
        structure_type,
        fireproof_structure_type,
        roof_edge_area_m2,
        address,
        lod_type,
        landslide_risk,
        lods,
        flood_risks,
        footprint,
        footprint_interiors,
        surfaces_3d,
    }
}

pub(super) fn extract_citygml3_height(building: Node<'_, '_>) -> Option<String> {
    for h in building
        .descendants()
        .filter(|n| n.is_element() && n.tag_name().name() == "Height")
    {
        if let Some(val) = direct_child_text(h, "value") {
            return Some(val);
        }
    }
    None
}

pub(super) fn count_citygml3_storeys(building: Node<'_, '_>) -> Option<u32> {
    let count = building
        .descendants()
        .filter(|n| n.is_element() && n.tag_name().name() == "Storey")
        .count();
    (count > 0).then_some(count as u32)
}

pub(super) fn extract_city_feature(
    obj: Node<'_, '_>,
    kind: &str,
    env_dim: Option<usize>,
) -> PlateauCityFeature {
    let id = gml_id(obj).unwrap_or("-").to_owned();
    let name = direct_child_text(obj, "name");
    let class_code = direct_child_text(obj, "class");
    let function_code = direct_child_text(obj, "function");
    let usage_code = direct_child_text(obj, "usage");
    let measured_height_m = direct_child_text(obj, "measuredHeight")
        .or_else(|| direct_child_text(obj, "height"))
        .or_else(|| direct_child_text(obj, "averageHeight"))
        .and_then(|s| s.parse::<f64>().ok())
        .filter(|&v| v.is_finite() && v > 0.0 && v < 9000.0);
    let lods = detect_building_lods(obj);
    let footprint = if kind == "BuildingPart" {
        extract_building_footprint_with_holes(obj, env_dim)
            .map(|(ext, _)| ext)
            .or_else(|| extract_first_pos_list_2d(obj, env_dim))
            .unwrap_or_default()
    } else {
        extract_first_pos_list_2d(obj, env_dim).unwrap_or_default()
    };

    PlateauCityFeature {
        id,
        kind: kind.to_owned(),
        name,
        class_code,
        function_code,
        usage_code,
        measured_height_m,
        lods,
        footprint,
    }
}

// ---------------------------------------------------------------------------
// 3D Geometry, Z-Elevation, LOD2/LOD3 Surfaces & Interior Holes
// ---------------------------------------------------------------------------

pub(super) type Ring2d = Vec<(f64, f64)>;
pub(super) type Polygon2dWithHoles = (Ring2d, Vec<Ring2d>);

pub(super) fn extract_building_footprint_with_holes(
    building: Node<'_, '_>,
    env_dim: Option<usize>,
) -> Option<Polygon2dWithHoles> {
    let preferred_containers = [
        "lod0FootPrint",
        "lod0RoofEdge",
        "lod0MultiSurface",
        "GroundSurface",
    ];
    for container_name in preferred_containers {
        if let Some(container) = building
            .descendants()
            .find(|n| n.is_element() && n.tag_name().name() == container_name)
            && let Some(poly) = extract_first_polygon_2d_with_holes(container, env_dim)
        {
            return Some(poly);
        }
    }
    // Fallback for lod1Solid / lod2Solid: pick the horizontal polygon with the largest 2D projected area.
    let mut best: Option<(f64, Polygon2dWithHoles)> = None;
    for poly_node in building
        .descendants()
        .filter(|n| n.is_element() && n.tag_name().name() == "Polygon")
        .take(64)
    {
        if let Some(poly) = parse_polygon_node_2d_with_holes(poly_node, env_dim) {
            let area = crate::formats::geo_svg::shoelace_area_2d(&poly.0);
            if area > 0.0 && best.as_ref().is_none_or(|(b, _)| area > *b) {
                best = Some((area, poly));
            }
        }
    }
    if let Some((_, poly)) = best {
        return Some(poly);
    }
    // Last-resort posList scan when Polygon wrapper is absent.
    let mut best_pl: Option<(f64, Ring2d)> = None;
    for pl in building
        .descendants()
        .filter(|n| n.is_element() && n.tag_name().name() == "posList")
        .take(64)
    {
        if let Some(coords) = parse_pos_list_node_2d(pl, env_dim) {
            let area = crate::formats::geo_svg::shoelace_area_2d(&coords);
            if area > 0.0 && best_pl.as_ref().is_none_or(|(b, _)| area > *b) {
                best_pl = Some((area, coords));
            }
        }
    }
    best_pl.map(|(_, ext)| (ext, Vec::new()))
}

pub(super) fn extract_first_polygon_2d_with_holes(
    scope: Node<'_, '_>,
    env_dim: Option<usize>,
) -> Option<Polygon2dWithHoles> {
    if let Some(poly_node) = scope
        .descendants()
        .find(|n| n.is_element() && n.tag_name().name() == "Polygon")
        && let Some(res) = parse_polygon_node_2d_with_holes(poly_node, env_dim)
    {
        return Some(res);
    }
    extract_first_pos_list_2d(scope, env_dim).map(|ext| (ext, Vec::new()))
}

pub(super) fn parse_polygon_node_2d_with_holes(
    poly: Node<'_, '_>,
    env_dim: Option<usize>,
) -> Option<Polygon2dWithHoles> {
    let ext_node = poly
        .children()
        .find(|n| n.is_element() && n.tag_name().name() == "exterior")?;
    let exterior = extract_first_pos_list_2d(ext_node, env_dim)?;
    let mut interiors = Vec::new();
    for int_node in poly
        .children()
        .filter(|n| n.is_element() && n.tag_name().name() == "interior")
    {
        if let Some(hole) = extract_first_pos_list_2d(int_node, env_dim) {
            interiors.push(hole);
        }
    }
    Some((exterior, interiors))
}

pub(super) fn extract_building_surfaces_3d(
    building: Node<'_, '_>,
    env_dim: Option<usize>,
) -> Vec<PlateauSurface3D> {
    // Index local Polygon nodes by gml:id for xlink:href="#..." resolution within the building.
    let mut poly_by_id: HashMap<&str, Node<'_, '_>> = HashMap::new();
    for node in building
        .descendants()
        .filter(|n| n.is_element() && n.tag_name().name() == "Polygon")
    {
        if let Some(id) = gml_id(node) {
            poly_by_id.insert(id, node);
        }
    }

    let mut out = Vec::new();
    for bnd in building
        .children()
        .filter(|n| n.is_element() && n.tag_name().name() == "boundedBy")
    {
        for surf in bnd.children().filter(Node::is_element) {
            let role = match surf.tag_name().name() {
                "RoofSurface" => "roof",
                "WallSurface" => "wall",
                "GroundSurface" => "ground",
                "ClosureSurface" | "OuterCeilingSurface" | "OuterFloorSurface" => "closure",
                _ => continue,
            };
            collect_surfaces_from_semantic_node(surf, role, env_dim, &poly_by_id, &mut out);
            // Also extract LOD3 openings (Window / Door) nested inside WallSurface/RoofSurface
            for opening in surf
                .descendants()
                .filter(|n| n.is_element() && matches!(n.tag_name().name(), "Window" | "Door"))
            {
                let open_role = if opening.tag_name().name() == "Window" {
                    "window"
                } else {
                    "door"
                };
                collect_surfaces_from_semantic_node(
                    opening,
                    open_role,
                    env_dim,
                    &poly_by_id,
                    &mut out,
                );
            }
            if out.len() >= MAX_SURFACES_PER_BUILDING {
                return out;
            }
        }
    }
    out
}

pub(super) fn collect_surfaces_from_semantic_node(
    scope: Node<'_, '_>,
    role: &str,
    env_dim: Option<usize>,
    poly_by_id: &HashMap<&str, Node<'_, '_>>,
    out: &mut Vec<PlateauSurface3D>,
) {
    for node in scope.descendants().filter(Node::is_element) {
        if out.len() >= MAX_SURFACES_PER_BUILDING {
            break;
        }
        let name = node.tag_name().name();
        if name == "Polygon" {
            if let Some(surface) = parse_polygon_node_3d(node, role, env_dim) {
                out.push(surface);
            }
        } else if name == "surfaceMember"
            && !node.children().any(|n| n.is_element())
            && let Some(href) = node
                .attributes()
                .find(|a| a.name() == "href")
                .map(|a| a.value().trim())
            && let Some(target_id) = href.strip_prefix('#')
            && let Some(&target_poly) = poly_by_id.get(target_id)
            && let Some(surface) = parse_polygon_node_3d(target_poly, role, env_dim)
        {
            out.push(surface);
        }
    }
}

pub(super) fn parse_polygon_node_3d(
    poly: Node<'_, '_>,
    role: &str,
    env_dim: Option<usize>,
) -> Option<PlateauSurface3D> {
    let ext_node = poly
        .children()
        .find(|n| n.is_element() && n.tag_name().name() == "exterior")?;
    let pl = ext_node
        .descendants()
        .find(|n| n.is_element() && n.tag_name().name() == "posList")?;
    let exterior = parse_pos_list_node_3d(pl, env_dim)?;
    let mut interiors = Vec::new();
    for int_node in poly
        .children()
        .filter(|n| n.is_element() && n.tag_name().name() == "interior")
    {
        if let Some(ipl) = int_node
            .descendants()
            .find(|n| n.is_element() && n.tag_name().name() == "posList")
            && let Some(hole) = parse_pos_list_node_3d(ipl, env_dim)
        {
            interiors.push(hole);
        }
    }
    Some(PlateauSurface3D {
        role: role.to_owned(),
        exterior,
        interiors,
    })
}

/// Extract actual ground (`min_z`) and roof (`max_z`) elevations in meters from 3D solid
/// or boundary surfaces (preferring LOD2/LOD1 solids over LOD0 footprint which often stores z=0).
pub(super) fn extract_building_z_range(
    building: Node<'_, '_>,
    env_dim: Option<usize>,
    surfaces_3d: &[PlateauSurface3D],
) -> (Option<f64>, Option<f64>) {
    let mut min_z = f64::INFINITY;
    let mut max_z = f64::NEG_INFINITY;

    let update = |min_z: &mut f64, max_z: &mut f64, z: f64| {
        if z.is_finite() && z > -500.0 && z < 10_000.0 {
            *min_z = min_z.min(z);
            *max_z = max_z.max(z);
        }
    };

    for s in surfaces_3d {
        for &(_, _, z) in &s.exterior {
            update(&mut min_z, &mut max_z, z);
        }
    }

    if !min_z.is_finite() {
        // Inspect lod2Solid / lod1Solid / lod3Solid posLists for actual ground & roof Z
        for container_name in ["lod2Solid", "lod1Solid", "lod3Solid", "lod2MultiSurface"] {
            if let Some(container) = building
                .descendants()
                .find(|n| n.is_element() && n.tag_name().name() == container_name)
            {
                for pl in container
                    .descendants()
                    .filter(|n| n.is_element() && n.tag_name().name() == "posList")
                    .take(128)
                {
                    if let Some(pts) = parse_pos_list_node_3d(pl, env_dim) {
                        for (_, _, z) in pts {
                            update(&mut min_z, &mut max_z, z);
                        }
                    }
                }
                if min_z.is_finite() {
                    break;
                }
            }
        }
    }

    if min_z.is_finite() && max_z.is_finite() && (max_z > 0.0 || min_z != 0.0) {
        (
            Some((min_z * 100.0).round() / 100.0),
            Some((max_z * 100.0).round() / 100.0),
        )
    } else {
        (None, None)
    }
}

pub(super) fn extract_first_pos_list_2d(
    scope: Node<'_, '_>,
    env_dim: Option<usize>,
) -> Option<Vec<(f64, f64)>> {
    let pl = scope
        .descendants()
        .find(|n| n.is_element() && n.tag_name().name() == "posList")?;
    parse_pos_list_node_2d(pl, env_dim)
}

pub(super) fn parse_pos_list_node_2d(
    pl: Node<'_, '_>,
    env_dim: Option<usize>,
) -> Option<Vec<(f64, f64)>> {
    let (nums, stride) = parse_pos_list_raw(pl, env_dim)?;
    let mut coords = Vec::with_capacity(nums.len() / stride);
    let mut i = 0;
    while i + 1 < nums.len() && coords.len() < MAX_VERTICES_PER_POLY {
        coords.push((nums[i], nums[i + 1]));
        i += stride;
    }
    (coords.len() >= 3).then_some(coords)
}

pub(super) fn parse_pos_list_node_3d(
    pl: Node<'_, '_>,
    env_dim: Option<usize>,
) -> Option<Vec<(f64, f64, f64)>> {
    let (nums, stride) = parse_pos_list_raw(pl, env_dim)?;
    if stride < 3 {
        return None;
    }
    let mut coords = Vec::with_capacity(nums.len() / 3);
    let mut i = 0;
    while i + 2 < nums.len() && coords.len() < MAX_VERTICES_PER_POLY {
        coords.push((nums[i], nums[i + 1], nums[i + 2]));
        i += 3;
    }
    (coords.len() >= 3).then_some(coords)
}

pub(super) fn parse_pos_list_raw(
    pl: Node<'_, '_>,
    env_dim: Option<usize>,
) -> Option<(Vec<f64>, usize)> {
    let raw = pl.text()?;
    let mut nums = Vec::new();
    for tok in raw.split_whitespace() {
        if let Ok(v) = tok.parse::<f64>()
            && v.is_finite()
        {
            nums.push(v);
            if nums.len() >= MAX_VERTICES_PER_POLY * 3 {
                break;
            }
        }
    }
    if nums.len() < 6 {
        return None;
    }

    let explicit_dim = pl
        .attribute("srsDimension")
        .and_then(|s| s.parse::<usize>().ok())
        .filter(|&d| d == 2 || d == 3)
        .or_else(|| {
            pl.ancestors()
                .find_map(|a| a.attribute("srsDimension"))
                .and_then(|s| s.parse::<usize>().ok())
                .filter(|&d| d == 2 || d == 3)
        })
        .or(env_dim);

    let stride = match explicit_dim {
        Some(d) => d,
        None => {
            if nums.len() >= 9
                && nums.len() % 3 == 0
                && (nums.len() % 2 != 0 || looks_like_triplets(&nums))
            {
                3
            } else {
                2
            }
        }
    };
    Some((nums, stride))
}

pub(super) fn looks_like_triplets(nums: &[f64]) -> bool {
    let (a, b) = (nums[0], nums[1]);
    let (a2, b2) = (nums[3], nums[4]);
    (20.0..=46.5).contains(&a)
        && (122.0..=154.5).contains(&b)
        && (20.0..=46.5).contains(&a2)
        && (122.0..=154.5).contains(&b2)
}

// ---------------------------------------------------------------------------
// Disaster risks, metadata, SRS hints, and codelist decoders
// ---------------------------------------------------------------------------

pub(super) fn extract_structured_disaster_risks(
    building: Node<'_, '_>,
    codelists: Option<&PlateauCodelists>,
) -> (Vec<PlateauFloodRisk>, Option<String>) {
    let mut out = Vec::new();
    let mut landslide_risk: Option<String> = None;

    for desc in building.descendants().filter(Node::is_element) {
        let name = desc.tag_name().name();
        let kind = match name {
            "BuildingRiverFloodingRiskAttribute" | "RiverFloodingRiskAttribute" => "river_flood",
            "BuildingTsunamiRiskAttribute" | "TsunamiRiskAttribute" => "tsunami",
            "BuildingHighTideRiskAttribute" | "HighTideRiskAttribute" => "high_tide",
            "BuildingInlandFloodingRiskAttribute" | "InlandFloodingRiskAttribute" => "inland_flood",
            "BuildingLandSlideRiskAttribute" | "LandSlideRiskAttribute" => {
                let area = first_descendant_text_and_codespace(desc, "areaType")
                    .map(|(c, cs)| decode_landslide_area_type(&c, cs.as_deref(), codelists));
                let ldesc =
                    first_descendant_text_and_codespace(desc, "description").map(|(c, cs)| {
                        codelists
                            .and_then(|cl| {
                                cl.resolve(cs.as_deref(), "LandSlideRiskAttribute_description", &c)
                            })
                            .map(str::to_owned)
                            .unwrap_or(c)
                    });
                let label = match (area, ldesc) {
                    (Some(a), Some(d)) => format!("{a} ({d})"),
                    (Some(a), None) => a,
                    (None, Some(d)) => format!("土砂災害 ({d})"),
                    (None, None) => "土砂災害警戒区域".into(),
                };
                if landslide_risk.is_none() {
                    landslide_risk = Some(label.clone());
                }
                out.push(PlateauFloodRisk {
                    kind: "landslide".into(),
                    description: Some(label),
                    rank: None,
                    depth_m: None,
                });
                continue;
            }
            "buildingDisasterRiskAttribute" | "bldgDisasterRiskAttribute"
                if !desc.children().any(|c| {
                    c.is_element()
                        && matches!(
                            c.tag_name().name(),
                            "BuildingRiverFloodingRiskAttribute"
                                | "RiverFloodingRiskAttribute"
                                | "BuildingTsunamiRiskAttribute"
                                | "TsunamiRiskAttribute"
                                | "BuildingHighTideRiskAttribute"
                                | "HighTideRiskAttribute"
                                | "BuildingInlandFloodingRiskAttribute"
                                | "InlandFloodingRiskAttribute"
                                | "BuildingLandSlideRiskAttribute"
                                | "LandSlideRiskAttribute"
                        )
                }) =>
            {
                "disaster_risk"
            }
            _ => continue,
        };

        let description =
            first_descendant_text_and_codespace(desc, "description").map(|(c, cs)| {
                codelists
                    .and_then(|cl| {
                        cl.resolve(cs.as_deref(), "RiverFloodingRiskAttribute_description", &c)
                    })
                    .map(str::to_owned)
                    .unwrap_or(c)
            });
        let rank = first_descendant_text_and_codespace(desc, "rank")
            .map(|(c, cs)| decode_flood_rank(&c, cs.as_deref(), codelists));
        let depth_m = first_descendant_text(desc, "depth")
            .and_then(|s| s.parse::<f64>().ok())
            .filter(|&v| v.is_finite() && (0.0..1000.0).contains(&v));

        if description.is_some() || rank.is_some() || depth_m.is_some() {
            out.push(PlateauFloodRisk {
                kind: kind.to_owned(),
                description,
                rank,
                depth_m,
            });
        }
    }
    (out, landslide_risk)
}

pub(super) fn detect_citygml_version(root: Node<'_, '_>) -> &'static str {
    for ns in root.namespaces() {
        let uri = ns.uri();
        if uri.contains("citygml/3.0") || uri.contains("citygml/building/3.0") {
            return "3.0";
        }
        if uri.contains("citygml/2.0") || uri.contains("citygml/building/2.0") {
            return "2.0";
        }
        if uri.contains("citygml/1.0") {
            return "1.0";
        }
    }
    "不明"
}

pub(super) fn detect_iur_modules(root: Node<'_, '_>) -> Vec<String> {
    let mut modules = Vec::new();
    for ns in root.namespaces() {
        let uri = ns.uri();
        if let Some(rest) = uri.split("geospatial.jp/iur/").nth(1) {
            let trimmed = rest.trim_end_matches('/');
            let entry = if let Some(prefix) = ns.name() {
                format!("{prefix} ({trimmed})")
            } else {
                trimmed.to_owned()
            };
            if !modules.contains(&entry) {
                modules.push(entry);
            }
        }
    }
    modules
}

pub(super) fn extract_envelope_info(
    root: Node<'_, '_>,
) -> (Option<String>, Option<(String, String)>, Option<usize>) {
    let Some(env) = root
        .descendants()
        .find(|n| n.is_element() && n.tag_name().name() == "Envelope")
    else {
        return (None, None, None);
    };
    let srs = env
        .attribute("srsName")
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned);
    let dim = env
        .attribute("srsDimension")
        .and_then(|s| s.parse::<usize>().ok())
        .filter(|&d| d == 2 || d == 3);
    let bounds = match (
        direct_child_text(env, "lowerCorner"),
        direct_child_text(env, "upperCorner"),
    ) {
        (Some(lc), Some(uc)) => Some((lc, uc)),
        _ => None,
    };
    (srs, bounds, dim)
}

pub(super) fn parse_envelope_2d(
    raw: Option<&(String, String)>,
) -> Option<((f64, f64), (f64, f64))> {
    let (lc, uc) = raw?;
    let mut l = lc
        .split_whitespace()
        .filter_map(|t| t.parse::<f64>().ok())
        .filter(|v| v.is_finite());
    let mut u = uc
        .split_whitespace()
        .filter_map(|t| t.parse::<f64>().ok())
        .filter(|v| v.is_finite());
    Some(((l.next()?, l.next()?), (u.next()?, u.next()?)))
}

pub(super) fn extract_building_address(building: Node<'_, '_>) -> Option<String> {
    let mut parts = Vec::new();
    for key in [
        "prefecture",
        "city",
        "AdministrativeAreaName",
        "LocalityName",
        "ThoroughfareName",
        "AddressLine",
    ] {
        if let Some(val) = first_descendant_text(building, key)
            && !parts.contains(&val)
        {
            parts.push(val);
        }
    }
    (!parts.is_empty()).then(|| parts.join(" "))
}

pub(super) fn detect_building_lods(building: Node<'_, '_>) -> Vec<String> {
    let mut has = [false; 4];
    for desc in building.descendants().filter(Node::is_element) {
        let n = desc.tag_name().name();
        if n.starts_with("lod0") {
            has[0] = true;
        } else if n.starts_with("lod1") {
            has[1] = true;
        } else if n.starts_with("lod2") {
            has[2] = true;
        } else if n.starts_with("lod3") {
            has[3] = true;
        }
    }
    let mut out = Vec::new();
    for (idx, present) in has.into_iter().enumerate() {
        if present {
            out.push(format!("LOD{idx}"));
        }
    }
    out
}

pub(super) fn gml_id<'a>(node: Node<'a, '_>) -> Option<&'a str> {
    node.attributes()
        .find(|a| a.name() == "id")
        .map(|a| a.value().trim())
        .filter(|s| !s.is_empty())
}

pub(super) fn direct_child_text(node: Node<'_, '_>, name: &str) -> Option<String> {
    node.children()
        .find(|n| n.is_element() && n.tag_name().name() == name)
        .and_then(|n| n.text())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
}

pub(super) fn direct_child_text_and_codespace(
    node: Node<'_, '_>,
    name: &str,
) -> (Option<String>, Option<String>) {
    let Some(el) = node
        .children()
        .find(|n| n.is_element() && n.tag_name().name() == name)
    else {
        return (None, None);
    };
    let text = el
        .text()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned);
    let cs = el
        .attribute("codeSpace")
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned);
    (text, cs)
}

pub(super) fn first_descendant_text(node: Node<'_, '_>, name: &str) -> Option<String> {
    node.descendants()
        .find(|n| n.is_element() && n.tag_name().name() == name)
        .and_then(|n| n.text())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
}

pub(super) fn first_descendant_text_and_codespace(
    node: Node<'_, '_>,
    name: &str,
) -> Option<(String, Option<String>)> {
    let el = node
        .descendants()
        .find(|n| n.is_element() && n.tag_name().name() == name)?;
    let text = el
        .text()
        .map(str::trim)
        .filter(|s| !s.is_empty())?
        .to_owned();
    let cs = el
        .attribute("codeSpace")
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned);
    Some((text, cs))
}

pub(super) fn collect_summary_fields(node: Node<'_, '_>, prefix: &str, out: &mut Vec<FieldEntry>) {
    if out.len() >= DEFAULT_MAX_FIELDS {
        return;
    }
    let name = node.tag_name().name();
    if matches!(name, "posList" | "Signature" | "QualifyingProperties") {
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
