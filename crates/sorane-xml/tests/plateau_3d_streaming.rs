// SPDX-License-Identifier: MIT OR Apache-2.0

//! Integration tests for upgraded PLATEAU / CityGML 3D parsing, O(1)-DOM streaming,
//! i-UR 3.x codelists & ZIP bundles, LOD2/interior geometry, and GeoJSON / OBJ / GLB exports.

#![cfg(feature = "jp-gov")]

use sorane_xml::{
    DocKind, Plateau3dOptions, PlateauCodelists, PlateauColorMode, XmlParseOptions,
    build_plateau_3d_scene, detect_kind, export_plateau_geojson, export_plateau_glb,
    export_plateau_obj, inspect, parse_plateau_citygml, parse_plateau_citygml_streaming,
    parse_plateau_citygml_with_options_and_codelists, render_isometric_svg_with_options,
};

const RICH_PLATEAU_V4_GML: &[u8] = r##"<?xml version="1.0" encoding="UTF-8"?>
<core:CityModel xmlns:core="http://www.opengis.net/citygml/2.0"
                xmlns:bldg="http://www.opengis.net/citygml/building/2.0"
                xmlns:gml="http://www.opengis.net/gml"
                xmlns:uro="https://www.geospatial.jp/iur/uro/3.1"
                xmlns:xlink="http://www.w3.org/1999/xlink"
                xmlns:xAL="urn:oasis:names:tc:ciq:xsdschema:xAL:2.0">
  <gml:name>Kioicho Test Block</gml:name>
  <gml:boundedBy>
    <gml:Envelope srsName="http://www.opengis.net/def/crs/EPSG/0/6697" srsDimension="3">
      <gml:lowerCorner>35.6770 139.7340 10.0</gml:lowerCorner>
      <gml:upperCorner>35.6830 139.7380 170.0</gml:upperCorner>
    </gml:Envelope>
  </gml:boundedBy>
  <core:cityObjectMember>
    <bldg:Building gml:id="bldg_kioi_lod2">
      <gml:name>Kioi Ridge Tower</gml:name>
      <bldg:usage codeSpace="../../codelists/Building_usage.xml">401</bldg:usage>
      <bldg:measuredHeight uom="m">-9999</bldg:measuredHeight>
      <bldg:storeysAboveGround>9999</bldg:storeysAboveGround>
      <bldg:lod0RoofEdge>
        <gml:MultiSurface srsDimension="3">
          <gml:surfaceMember>
            <gml:Polygon>
              <gml:exterior>
                <gml:LinearRing>
                  <gml:posList>35.6820 139.7360 0 35.6820 139.7365 0 35.6824 139.7365 0 35.6824 139.7360 0 35.6820 139.7360 0</gml:posList>
                </gml:LinearRing>
              </gml:exterior>
              <gml:interior>
                <gml:LinearRing>
                  <gml:posList>35.6821 139.7361 0 35.6823 139.7361 0 35.6823 139.7364 0 35.6821 139.7364 0 35.6821 139.7361 0</gml:posList>
                </gml:LinearRing>
              </gml:interior>
            </gml:Polygon>
          </gml:surfaceMember>
        </gml:MultiSurface>
      </bldg:lod0RoofEdge>
      <bldg:boundedBy>
        <bldg:GroundSurface>
          <bldg:lod2MultiSurface>
            <gml:MultiSurface>
              <gml:surfaceMember>
                <gml:Polygon gml:id="poly_g1">
                  <gml:exterior>
                    <gml:LinearRing>
                      <gml:posList>35.6820 139.7360 28.5 35.6820 139.7365 28.5 35.6824 139.7365 28.5 35.6824 139.7360 28.5 35.6820 139.7360 28.5</gml:posList>
                    </gml:LinearRing>
                  </gml:exterior>
                </gml:Polygon>
              </gml:surfaceMember>
            </gml:MultiSurface>
          </bldg:lod2MultiSurface>
        </bldg:GroundSurface>
      </bldg:boundedBy>
      <bldg:boundedBy>
        <bldg:RoofSurface>
          <bldg:lod2MultiSurface>
            <gml:MultiSurface>
              <gml:surfaceMember>
                <gml:Polygon gml:id="poly_r1">
                  <gml:exterior>
                    <gml:LinearRing>
                      <gml:posList>35.6820 139.7360 88.5 35.6820 139.7365 88.5 35.6824 139.7365 92.5 35.6824 139.7360 92.5 35.6820 139.7360 88.5</gml:posList>
                    </gml:LinearRing>
                  </gml:exterior>
                </gml:Polygon>
              </gml:surfaceMember>
            </gml:MultiSurface>
          </bldg:lod2MultiSurface>
        </bldg:RoofSurface>
      </bldg:boundedBy>
      <bldg:boundedBy>
        <bldg:WallSurface>
          <bldg:lod2MultiSurface>
            <gml:MultiSurface>
              <gml:surfaceMember xlink:href="#poly_r1"/>
            </gml:MultiSurface>
          </bldg:lod2MultiSurface>
        </bldg:WallSurface>
      </bldg:boundedBy>
      <uro:buildingDetailAttribute>
        <uro:BuildingDetailAttribute>
          <uro:buildingStructureType codeSpace="../../codelists/BuildingDetailAttribute_buildingStructureType.xml">602</uro:buildingStructureType>
          <uro:fireproofStructureType codeSpace="../../codelists/BuildingDetailAttribute_fireproofStructureType.xml">1001</uro:fireproofStructureType>
          <uro:buildingRoofEdgeArea uom="m2">1234.5</uro:buildingRoofEdgeArea>
        </uro:BuildingDetailAttribute>
      </uro:buildingDetailAttribute>
      <uro:bldgDisasterRiskAttribute>
        <uro:RiverFloodingRiskAttribute>
          <uro:description codeSpace="../../codelists/RiverFloodingRiskAttribute_description.xml">8</uro:description>
          <uro:rank codeSpace="../../codelists/RiverFloodingRiskAttribute_rank.xml">2</uro:rank>
          <uro:depth uom="m">1.25</uro:depth>
        </uro:RiverFloodingRiskAttribute>
      </uro:bldgDisasterRiskAttribute>
      <uro:bldgDisasterRiskAttribute>
        <uro:LandSlideRiskAttribute>
          <uro:areaType codeSpace="../../codelists/LandSlideRiskAttribute_areaType.xml">1</uro:areaType>
        </uro:LandSlideRiskAttribute>
      </uro:bldgDisasterRiskAttribute>
      <uro:bldgDataQualityAttribute>
        <uro:DataQualityAttribute>
          <uro:lodType codeSpace="../../codelists/Building_lodType.xml">2.2</uro:lodType>
        </uro:DataQualityAttribute>
      </uro:bldgDataQualityAttribute>
    </bldg:Building>
  </core:cityObjectMember>
  <core:cityObjectMember>
    <bldg:Building gml:id="bldg_valley_lod1">
      <bldg:usage>412</bldg:usage>
      <bldg:measuredHeight uom="m">325.0</bldg:measuredHeight>
      <bldg:storeysAboveGround>64</bldg:storeysAboveGround>
      <bldg:lod0FootPrint>
        <gml:MultiSurface srsDimension="3">
          <gml:surfaceMember>
            <gml:Polygon>
              <gml:exterior>
                <gml:LinearRing>
                  <gml:posList>35.6780 139.7350 0 35.6780 139.7354 0 35.6784 139.7354 0 35.6784 139.7350 0 35.6780 139.7350 0</gml:posList>
                </gml:LinearRing>
              </gml:exterior>
            </gml:Polygon>
          </gml:surfaceMember>
        </gml:MultiSurface>
      </bldg:lod0FootPrint>
      <bldg:lod1Solid>
        <gml:Solid srsDimension="3">
          <gml:exterior>
            <gml:CompositeSurface>
              <gml:surfaceMember>
                <gml:Polygon>
                  <gml:exterior>
                    <gml:LinearRing>
                      <gml:posList>35.6780 139.7350 11.2 35.6780 139.7354 11.2 35.6784 139.7354 11.2 35.6784 139.7350 11.2 35.6780 139.7350 11.2</gml:posList>
                    </gml:LinearRing>
                  </gml:exterior>
                </gml:Polygon>
              </gml:surfaceMember>
            </gml:CompositeSurface>
          </gml:exterior>
        </gml:Solid>
      </bldg:lod1Solid>
    </bldg:Building>
  </core:cityObjectMember>
</core:CityModel>"##.as_bytes();

#[test]
fn plateau_v4_3d_elevations_sentinels_holes_lod2_and_iur3_risks() {
    let model = parse_plateau_citygml(RICH_PLATEAU_V4_GML).expect("parse v4");
    assert_eq!(model.buildings.len(), 2);

    let b0 = &model.buildings[0];
    assert_eq!(b0.id, "bldg_kioi_lod2");
    // Sentinel 9999 filtered out
    assert_eq!(b0.storeys_above_ground, None);
    // Sentinel -9999 falls back to roof_elevation_m - base_elevation_m (92.5 - 28.5 = 64.0)
    assert_eq!(b0.base_elevation_m, Some(28.5));
    assert_eq!(b0.roof_elevation_m, Some(92.5));
    assert_eq!(b0.measured_height_m, Some(64.0));
    // Courtyard hole preserved
    assert_eq!(b0.footprint_interiors.len(), 1);
    // LOD2 surfaces extracted including xlink:href="#poly_r1"
    assert_eq!(b0.surfaces_3d.len(), 3);
    // Built-in codelists decoded
    assert_eq!(b0.structure_type.as_deref(), Some("鉄骨鉄筋コンクリート造"));
    assert_eq!(b0.fireproof_structure_type.as_deref(), Some("耐火"));
    assert_eq!(b0.lod_type.as_deref(), Some("LOD2.2"));
    // i-UR 3.1 bldgDisasterRiskAttribute (RiverFlood + LandSlide)
    assert_eq!(b0.flood_risks.len(), 2);
    assert_eq!(b0.flood_risks[0].kind, "river_flood");
    assert_eq!(b0.flood_risks[0].rank.as_deref(), Some("0.5m以上3m未満"));
    assert_eq!(b0.flood_risks[0].depth_m, Some(1.25));
    assert_eq!(
        b0.landslide_risk.as_deref(),
        Some("土砂災害警戒区域（指定済）")
    );

    let b1 = &model.buildings[1];
    assert_eq!(b1.base_elevation_m, Some(11.2));
    assert_eq!(b1.measured_height_m, Some(325.0));

    // Streaming parser produces identical buildings & counts
    let streamed = parse_plateau_citygml_streaming(RICH_PLATEAU_V4_GML).expect("streaming");
    assert_eq!(streamed.buildings.len(), model.buildings.len());
    assert_eq!(streamed.buildings[0].id, model.buildings[0].id);
    assert_eq!(
        streamed.buildings[0].base_elevation_m,
        model.buildings[0].base_elevation_m
    );
    assert_eq!(
        streamed.buildings[0].surfaces_3d.len(),
        model.buildings[0].surfaces_3d.len()
    );

    // 2D SVG renders evenodd path for courtyard hole + elevation metadata
    let doc = inspect(RICH_PLATEAU_V4_GML).expect("inspect");
    assert_eq!(doc.kind, DocKind::PlateauCityGml);
    let svg2d = doc.preview_svg.as_deref().expect("2D svg");
    assert!(svg2d.contains(r#"fill-rule="evenodd""#));
    assert!(doc.metadata.iter().any(|kv| kv.label.contains("地盤標高")));
}

#[test]
fn plateau_3d_scene_isometric_options_and_geojson_obj_glb_exports() {
    let model = parse_plateau_citygml(RICH_PLATEAU_V4_GML).expect("parse");

    // 3D SVG with custom camera & color modes
    for mode in [
        PlateauColorMode::HeightAndRisk,
        PlateauColorMode::Height,
        PlateauColorMode::DisasterRisk,
        PlateauColorMode::Usage,
        PlateauColorMode::Elevation,
    ] {
        let opts = Plateau3dOptions::default()
            .with_azimuth_deg(135.0)
            .with_elevation_deg(35.0)
            .with_color_mode(mode)
            .with_true_elevation(true)
            .with_lod2_surfaces(true)
            .with_max_height_m(600.0);
        let svg = render_isometric_svg_with_options(&model, &opts).expect("iso svg");
        assert!(svg.contains("Isometric 3D"));
        assert!(svg.contains("LOD2:1"));
        assert!(svg.contains(r#"data-building-id="bldg_kioi_lod2""#));
    }

    // Compact interactive 3D scene JSON
    let scene = build_plateau_3d_scene(&model).expect("3d scene");
    assert_eq!(scene.buildings.len(), 2);
    assert!(scene.has_lod2);
    assert!((scene.min_ground_z_m - 11.2).abs() < 0.05);
    assert!((scene.max_ground_z_m - 28.5).abs() < 0.05);
    assert!(scene.buildings[0].has_landslide_risk);
    assert!(scene.buildings[0].has_flood_risk);
    assert_eq!(scene.buildings[0].interiors_m.len(), 1);
    assert_eq!(scene.buildings[0].faces_m.len(), 3);

    // GeoJSON export (RFC 7946 with [lon, lat, z] & hole ring)
    let geojson_str = export_plateau_geojson(&model);
    let gj: serde_json::Value = serde_json::from_str(&geojson_str).expect("valid geojson");
    assert_eq!(gj["type"], "FeatureCollection");
    assert_eq!(gj["features"].as_array().unwrap().len(), 2);
    let coords = gj["features"][0]["geometry"]["coordinates"]
        .as_array()
        .unwrap();
    assert_eq!(coords.len(), 2, "exterior + interior hole");
    assert_eq!(coords[0][0].as_array().unwrap().len(), 3, "[lon, lat, z]");

    // OBJ export
    let obj = export_plateau_obj(&model).expect("obj");
    assert!(obj.contains("o bldg_kioi_lod2"));
    assert!(obj.contains("o bldg_valley_lod1"));
    assert!(obj.contains("\nv "));
    assert!(obj.contains("\nf "));

    // Binary glTF 2.0 (GLB) export validation
    let glb = export_plateau_glb(&model, PlateauColorMode::HeightAndRisk).expect("glb");
    assert!(glb.len() > 28);
    assert_eq!(&glb[0..4], b"glTF");
    assert_eq!(u32::from_le_bytes(glb[4..8].try_into().unwrap()), 2);
    let total_len = u32::from_le_bytes(glb[8..12].try_into().unwrap()) as usize;
    assert_eq!(total_len, glb.len());
    let json_len = u32::from_le_bytes(glb[12..16].try_into().unwrap()) as usize;
    assert_eq!(&glb[16..20], b"JSON");
    let gltf_json: serde_json::Value =
        serde_json::from_slice(&glb[20..20 + json_len]).expect("valid glTF JSON chunk");
    assert_eq!(gltf_json["asset"]["version"], "2.0");
    assert_eq!(
        gltf_json["meshes"][0]["primitives"][0]["attributes"]["POSITION"],
        0
    );
    assert_eq!(
        gltf_json["meshes"][0]["primitives"][0]["attributes"]["NORMAL"],
        1
    );
    assert_eq!(
        gltf_json["meshes"][0]["primitives"][0]["attributes"]["COLOR_0"],
        2
    );
    let bin_hdr = 20 + json_len;
    assert_eq!(&glb[bin_hdr + 4..bin_hdr + 8], b"BIN\0");
}

#[test]
fn plateau_codelists_plane_rectangular_srs_and_citygml3() {
    let dict_xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<gml:Dictionary xmlns:gml="http://www.opengis.net/gml">
  <gml:name>RiverFloodingRiskAttribute_description</gml:name>
  <gml:dictionaryEntry>
    <gml:Definition gml:id="d8">
      <gml:description>神田川流域</gml:description>
      <gml:name>8</gml:name>
    </gml:Definition>
  </gml:dictionaryEntry>
</gml:Dictionary>"#
        .as_bytes();

    let mut codelists = PlateauCodelists::new();
    assert_eq!(
        codelists
            .load_gml_dictionary(
                "codelists/RiverFloodingRiskAttribute_description.xml",
                dict_xml
            )
            .expect("load dict"),
        1
    );
    let model = parse_plateau_citygml_with_options_and_codelists(
        RICH_PLATEAU_V4_GML,
        XmlParseOptions::default(),
        Some(&codelists),
    )
    .expect("parse with codelists");
    assert_eq!(
        model.buildings[0].flood_risks[0].description.as_deref(),
        Some("神田川流域")
    );

    // CityGML 3.0 con:height + Storey + Plane Rectangular CRS EPSG:6677 (CS IX)
    let gml3 = br#"<?xml version="1.0" encoding="UTF-8"?>
<core:CityModel xmlns:core="http://www.opengis.net/citygml/3.0"
                xmlns:bldg="http://www.opengis.net/citygml/building/3.0"
                xmlns:con="http://www.opengis.net/citygml/construction/3.0"
                xmlns:gml="http://www.opengis.net/gml/3.2">
  <gml:boundedBy>
    <gml:Envelope srsName="urn:ogc:def:crs:EPSG::6677" srsDimension="3">
      <gml:lowerCorner>-35000.0 -7000.0 10.0</gml:lowerCorner>
      <gml:upperCorner>-34900.0 -6900.0 60.0</gml:upperCorner>
    </gml:Envelope>
  </gml:boundedBy>
  <core:cityObjectMember>
    <bldg:Building gml:id="bldg_v3">
      <con:height>
        <con:Height>
          <con:value uom="m">42.0</con:value>
        </con:Height>
      </con:height>
      <bldg:buildingSubdivision><bldg:Storey gml:id="s1"/></bldg:buildingSubdivision>
      <bldg:buildingSubdivision><bldg:Storey gml:id="s2"/></bldg:buildingSubdivision>
    </bldg:Building>
  </core:cityObjectMember>
</core:CityModel>"#;
    let m3 = parse_plateau_citygml(gml3).expect("parse citygml 3.0");
    assert_eq!(m3.version, "3.0");
    assert_eq!(m3.buildings[0].measured_height_m, Some(42.0));
    assert_eq!(m3.buildings[0].storeys_above_ground, Some(2));
    let doc3 = inspect(gml3).expect("inspect citygml 3.0");
    assert!(doc3.metadata.iter().any(|kv| kv.value.contains("第9系")));
}

#[test]
fn plateau_streaming_rejects_doctype_and_detects_large_inputs() {
    let xxe = br#"<?xml version="1.0"?><!DOCTYPE foo [<!ENTITY xxe "bad">]><core:CityModel xmlns:core="http://www.opengis.net/citygml/2.0"/>"#;
    assert!(parse_plateau_citygml_streaming(xxe).is_err());
    assert_eq!(
        detect_kind(RICH_PLATEAU_V4_GML),
        Some(DocKind::PlateauCityGml)
    );
}
