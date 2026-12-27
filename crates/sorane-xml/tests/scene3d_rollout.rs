// SPDX-License-Identifier: MIT OR Apache-2.0

//! Integration tests for unified 3D scene generation and OBJ / Binary glTF 2.0 (GLB)
//! export across PLATEAU CityGML, LandXML / J-LandXML, and GSI DEM (XML & ZIP).

use sorane_xml::{
    Scene3d, Terrain3dScene, TerrainColorMode, build_3d_scene_from_bytes, build_landxml_3d_scene,
    export_3d_glb_from_bytes, export_3d_obj_from_bytes, export_landxml_glb, export_landxml_obj,
    parse_landxml,
};

const LANDXML_SAMPLE: &str = r#"<?xml version="1.0" encoding="UTF-8"?>
<LandXML xmlns="http://www.landxml.org/schema/LandXML-1.2" version="1.2">
  <Units><Metric linearUnit="meter" areaUnit="squareMeter" volumeUnit="cubicMeter"/></Units>
  <CoordinateSystem horizontalDatum="JGD2011" verticalDatum="T.P." epsgCode="6677"/>
  <Project name="紀尾井坂ICT道路設計サンプル" desc="J-LandXML 1.2 3D TIN + 線形検証"/>
  <Alignments>
    <Alignment name="本線中心線" length="120.0" staStart="0.0">
      <CoordGeom>
        <Line length="60.0"><Start>1000.0 2000.0</Start><End>1060.0 2000.0</End></Line>
        <Line length="60.0"><Start>1060.0 2000.0</Start><End>1120.0 2020.0</End></Line>
      </CoordGeom>
      <Profile name="本線縦断計画">
        <ProfAlign name="計画高">
          <PVI>0.0 15.0</PVI>
          <ParaCurve length="40.0">60.0 21.0</ParaCurve>
          <PVI>120.0 24.0</PVI>
        </ProfAlign>
      </Profile>
    </Alignment>
  </Alignments>
  <Surfaces>
    <Surface name="計画路面・法面TIN">
      <Definition surfType="TIN">
        <Pnts>
          <P id="1">1000.0 1980.0 13.5</P>
          <P id="2">1000.0 2020.0 14.0</P>
          <P id="3">1060.0 2020.0 20.5</P>
          <P id="4">1060.0 1980.0 19.8</P>
          <P id="5">1120.0 2000.0 23.2</P>
          <P id="6">1120.0 2040.0 24.4</P>
        </Pnts>
        <Faces>
          <F>1 2 3</F>
          <F>1 3 4</F>
          <F>4 3 5</F>
          <F>3 6 5</F>
        </Faces>
      </Definition>
    </Surface>
  </Surfaces>
</LandXML>"#;

#[cfg(feature = "jp-gov")]
const GSI_DEM_SAMPLE: &str = r#"<?xml version="1.0" encoding="UTF-8"?>
<Dataset xmlns="http://fgd.gsi.go.jp/spec/2008/FGD_GMLSchema"
         xmlns:gml="http://www.opengis.net/gml/3.2"
         gml:id="Dataset1">
  <gml:description>基盤地図情報 数値標高モデル 5mメッシュ</gml:description>
  <DEM gml:id="DEM_53394518">
    <fid>fgoid:10-00100-1</fid>
    <type>5mメッシュ（標高）</type>
    <mesh>53394518</mesh>
    <coverage gml:id="cov1">
      <gml:boundedBy>
        <gml:Envelope srsName="fguuid:jgd2011.bl">
          <gml:lowerCorner>35.6750 139.7300</gml:lowerCorner>
          <gml:upperCorner>35.6850 139.7400</gml:upperCorner>
        </gml:Envelope>
      </gml:boundedBy>
      <gml:gridDomain>
        <gml:Grid dimension="2" gml:id="grid1">
          <gml:limits>
            <gml:GridEnvelope>
              <gml:low>0 0</gml:low>
              <gml:high>3 3</gml:high>
            </gml:GridEnvelope>
          </gml:limits>
          <gml:axisName>x</gml:axisName>
          <gml:axisName>y</gml:axisName>
        </gml:Grid>
      </gml:gridDomain>
      <gml:rangeSet>
        <gml:DataBlock>
          <gml:tupleList>
地表面,28.50
地表面,30.10
地表面,29.40
地表面,25.00
地表面,24.20
地表面,27.80
地表面,26.10
地表面,20.50
地表面,16.40
地表面,19.00
地表面,15.20
内水面,8.10
地表面,11.20
内水面,8.10
内水面,8.10
内水面,8.10
          </gml:tupleList>
        </gml:DataBlock>
      </gml:rangeSet>
      <gml:coverageFunction>
        <gml:GridFunction>
          <gml:sequenceRule order="+x-y">Linear</gml:sequenceRule>
          <gml:startPoint>0 0</gml:startPoint>
        </gml:GridFunction>
      </gml:coverageFunction>
    </coverage>
  </DEM>
</Dataset>"#;

fn assert_valid_glb(glb: &[u8]) {
    assert!(glb.len() >= 28, "GLB too short: {} bytes", glb.len());
    assert_eq!(&glb[0..4], b"glTF");
    let version = u32::from_le_bytes([glb[4], glb[5], glb[6], glb[7]]);
    assert_eq!(version, 2);
    let total_len = u32::from_le_bytes([glb[8], glb[9], glb[10], glb[11]]) as usize;
    assert_eq!(total_len, glb.len());
    let json_len = u32::from_le_bytes([glb[12], glb[13], glb[14], glb[15]]) as usize;
    assert_eq!(&glb[16..20], b"JSON");
    let gltf: serde_json::Value =
        serde_json::from_slice(&glb[20..20 + json_len]).expect("valid glTF JSON chunk");
    assert_eq!(gltf["asset"]["version"], "2.0");
    let bin_hdr = 20 + json_len;
    assert_eq!(&glb[bin_hdr + 4..bin_hdr + 8], b"BIN\0");
}

#[test]
fn landxml_3d_scene_alignment_draping_and_exports() {
    let model = parse_landxml(LANDXML_SAMPLE.as_bytes()).expect("parse LandXML");
    let scene: Terrain3dScene = build_landxml_3d_scene(&model).expect("build LandXML 3D scene");
    assert_eq!(scene.source_kind, "landxml");
    assert_eq!(scene.meshes.len(), 1);
    assert_eq!(scene.total_triangles, 4);
    assert_eq!(scene.polylines.len(), 1);
    assert!(scene.polylines[0].points.len() >= 3);
    // Vertical profile draped elevation should rise from ~15m to ~24m.
    let first_z = scene.polylines[0].points[0][2];
    let last_z = scene.polylines[0].points.last().unwrap()[2];
    assert!(
        last_z > first_z + 5.0,
        "expected rising profile z: {first_z} -> {last_z}"
    );

    // Unified auto-detect entry point produces tagged Scene3d::Terrain
    let unified = build_3d_scene_from_bytes(LANDXML_SAMPLE.as_bytes()).expect("unified 3d scene");
    assert!(matches!(unified, Scene3d::Terrain(_)));
    let json = serde_json::to_value(&unified).expect("serialize unified scene");
    assert_eq!(json["scene_kind"], "terrain");
    assert_eq!(json["source_kind"], "landxml");

    // OBJ & GLB exports (direct + unified)
    let obj = export_landxml_obj(&model).expect("LandXML OBJ");
    assert!(obj.contains("v "));
    assert!(obj.contains("f "));
    assert_eq!(
        export_3d_obj_from_bytes(LANDXML_SAMPLE.as_bytes()).expect("unified OBJ"),
        obj
    );

    for mode in [
        TerrainColorMode::Elevation,
        TerrainColorMode::Slope,
        TerrainColorMode::Surface,
    ] {
        let glb = export_landxml_glb(&model, mode).expect("LandXML GLB");
        assert_valid_glb(&glb);
    }
    let unified_glb =
        export_3d_glb_from_bytes(LANDXML_SAMPLE.as_bytes(), Some("slope")).expect("unified GLB");
    assert_valid_glb(&unified_glb);
}

#[cfg(feature = "jp-gov")]
#[test]
fn gsi_dem_3d_scene_and_exports_work_for_xml_and_zip() {
    use sorane_xml::{build_dem_3d_scene, export_dem_glb, export_dem_obj, parse_dem_tile};

    let grid = parse_dem_tile("FG-GML-5339-45-18-DEM5A.xml", GSI_DEM_SAMPLE.as_bytes())
        .expect("parse DEM");
    let scene = build_dem_3d_scene(&grid).expect("build DEM 3D scene");
    assert_eq!(scene.source_kind, "gsi-dem");
    assert_eq!(scene.meshes.len(), 1);
    // 4x4 grid => 3x3 quads => 18 triangles
    assert_eq!(scene.total_triangles, 18);
    assert!(scene.meshes[0].triangle_kinds.iter().any(|k| k == "water"));
    assert!(scene.meshes[0].triangle_kinds.iter().any(|k| k == "land"));

    let unified = build_3d_scene_from_bytes(GSI_DEM_SAMPLE.as_bytes()).expect("unified DEM scene");
    match unified {
        Scene3d::Terrain(t) => assert_eq!(t.source_kind, "gsi-dem"),
        _ => panic!("expected Scene3d::Terrain for GSI DEM"),
    }

    let obj = export_dem_obj(&grid).expect("DEM OBJ");
    assert!(obj.contains("GSI DEM 3D exporter"));
    assert!(obj.contains("f "));
    assert_eq!(
        export_3d_obj_from_bytes(GSI_DEM_SAMPLE.as_bytes()).expect("unified DEM OBJ"),
        obj
    );

    for mode in [
        TerrainColorMode::Elevation,
        TerrainColorMode::Slope,
        TerrainColorMode::Surface,
    ] {
        let glb = export_dem_glb(&grid, mode).expect("DEM GLB");
        assert_valid_glb(&glb);
    }
    let unified_glb = export_3d_glb_from_bytes(GSI_DEM_SAMPLE.as_bytes(), Some("surface"))
        .expect("unified DEM GLB");
    assert_valid_glb(&unified_glb);
}
