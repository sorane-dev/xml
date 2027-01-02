// SPDX-License-Identifier: MIT OR Apache-2.0

//! LandXML 1.2 / J-LandXML alignment, clothoid spiral, profile, cross-section, and TIN parser.

use super::*;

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

pub(super) fn is_degenerate_triangle(
    p1: &LandXmlPoint3d,
    p2: &LandXmlPoint3d,
    p3: &LandXmlPoint3d,
) -> bool {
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

pub(super) fn extract_alignment_profiles(align: Node<'_, '_>) -> Vec<LandXmlProfile> {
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

pub(super) fn parse_radius(raw: &str) -> Option<f64> {
    let t = raw.trim();
    if t.eq_ignore_ascii_case("INF") || t.eq_ignore_ascii_case("infinite") {
        None
    } else {
        t.parse::<f64>().ok().filter(|v| v.is_finite() && *v > 0.0)
    }
}

/// Sample points along a clothoid (Euler spiral) using 8-point Gauss-Legendre quadrature.
#[allow(clippy::too_many_arguments)]
pub(super) fn sample_spiral_points(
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

pub(super) fn project_cross_sect(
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
