// SPDX-License-Identifier: MIT OR Apache-2.0

#![cfg(feature = "jp-gov")]

mod common;

use sorane_xml::{
    DemMergeOptions, DemPointKind, FgdGmlOptions, GeoCoord, GeoGeometry, GovXmlError,
    InspectOptions, JpPintInvoice, JpPintLine, JpPintParty, LandXmlAlignmentSegment,
    LandXmlOptions, LandXmlProfileElement, Locale, PreparedXml, XmlParseOptions,
    build_jp_pint_invoice_xml, formats::jp_pint, inspect, inspect_fhir_with_options,
    inspect_with_locale, merge_dem_tiles, merge_fgd_gml_files, merge_fgd_gml_files_with_options,
    parse_dem_tile, parse_dem_tile_with_options, parse_edinet_package_files, parse_etax_typed,
    parse_fgd_gml_with_options, parse_jp_pint_invoice, parse_landxml, parse_landxml_parsed,
    parse_landxml_with_options, parse_plateau_citygml, parse_plateau_citygml_with_options,
    render_isometric_svg, validate_srs_name, xml_util::group_integer_digits,
};

#[cfg(feature = "zip")]
use sorane_xml::{merge_dem_zip, parse_edinet_zip, parse_fgd_zip};

#[test]
fn fgd_multi_file_merge_and_cross_file_orientable_curve() {
    let curves_xml = br#"<?xml version="1.0" encoding="UTF-8"?>
<Dataset xmlns="http://fgd.gsi.go.jp/spec/2008/FGD_GMLSchema"
         xmlns:gml="http://www.opengis.net/gml/3.2"
         xmlns:xlink="http://www.w3.org/1999/xlink">
  <gml:name>Shared Curves</gml:name>
  <gml:Curve gml:id="c_west" srsName="http://www.opengis.net/def/crs/EPSG/0/6668">
    <gml:segments>
      <gml:LineStringSegment>
        <gml:posList>35.6800 139.7600 35.6810 139.7600</gml:posList>
      </gml:LineStringSegment>
    </gml:segments>
  </gml:Curve>
  <gml:Curve gml:id="c_rev" srsName="http://www.opengis.net/def/crs/EPSG/0/6668">
    <gml:segments>
      <gml:LineStringSegment>
        <gml:posList>35.6810 139.7610 35.6810 139.7600</gml:posList>
      </gml:LineStringSegment>
    </gml:segments>
  </gml:Curve>
</Dataset>"#;

    let features_xml = r##"<?xml version="1.0" encoding="UTF-8"?>
<Dataset xmlns="http://fgd.gsi.go.jp/spec/2008/FGD_GMLSchema"
         xmlns:gml="http://www.opengis.net/gml/3.2"
         xmlns:xlink="http://www.w3.org/1999/xlink">
  <RdEdg gml:id="rd_1">
    <name>Reversed Road</name>
    <loc>
      <gml:OrientableCurve orientation="-">
        <gml:baseCurve xlink:href="curves.gml#c_rev"/>
      </gml:OrientableCurve>
    </loc>
  </RdEdg>
  <BldA gml:id="bld_1">
    <type>普通建物</type>
    <area>
      <gml:Surface>
        <gml:patches>
          <gml:PolygonPatch>
            <gml:exterior>
              <gml:Ring>
                <gml:curveMember xlink:href="curves.gml#c_west"/>
                <gml:curveMember>
                  <gml:OrientableCurve orientation="-">
                    <gml:baseCurve xlink:href="curves.gml#c_rev"/>
                  </gml:OrientableCurve>
                </gml:curveMember>
                <gml:curveMember xlink:href="#c_close"/>
              </gml:Ring>
            </gml:exterior>
          </gml:PolygonPatch>
        </gml:patches>
      </gml:Surface>
    </area>
  </BldA>
  <gml:Curve gml:id="c_close">
    <gml:segments>
      <gml:LineStringSegment>
        <gml:posList>35.6810 139.7610 35.6800 139.7610 35.6800 139.7600</gml:posList>
      </gml:LineStringSegment>
    </gml:segments>
  </gml:Curve>
</Dataset>"##
        .as_bytes();

    let ds = merge_fgd_gml_files(&[("curves.gml", curves_xml), ("features.gml", features_xml)])
        .expect("merge_fgd_gml_files");
    assert_eq!(ds.source_files.len(), 2);
    assert!(ds.layers.contains(&"RdEdg".to_owned()));
    assert!(ds.layers.contains(&"BldA".to_owned()));
    assert!(ds.bounds.is_some());

    let road = ds
        .features
        .iter()
        .find(|f| f.id.as_deref() == Some("rd_1"))
        .expect("road feature");
    match &road.geometry {
        GeoGeometry::LineString(coords) => {
            assert_eq!(coords.len(), 2);
            // c_rev reversed: (35.6810, 139.7600) -> (35.6810, 139.7610)
            assert!((coords[0].x - 139.7600).abs() < 1e-6);
            assert!((coords[1].x - 139.7610).abs() < 1e-6);
        }
        other => panic!("expected LineString, got {other:?}"),
    }

    let bld = ds
        .features
        .iter()
        .find(|f| f.id.as_deref() == Some("bld_1"))
        .expect("building feature");
    match &bld.geometry {
        GeoGeometry::Polygon { exterior, .. } => {
            assert!(exterior.len() >= 4, "ring={exterior:?}");
        }
        other => panic!("expected Polygon, got {other:?}"),
    }

    let svg = ds.to_svg().expect("GeoDataset SVG");
    assert!(svg.contains("<svg") && svg.contains("<path") && svg.contains("<polyline"));

    #[cfg(feature = "zip")]
    {
        let zip = common::build_zip(&[
            (b"FG-GML-curves.gml", true, curves_xml),
            (b"FG-GML-features.gml", true, features_xml),
        ]);
        let zipped_ds = parse_fgd_zip(&zip).expect("parse_fgd_zip");
        assert_eq!(zipped_ds.features.len(), 2);
    }
}

fn make_dem_tile(
    mesh: &str,
    min_lat: f64,
    max_lat: f64,
    min_lon: f64,
    max_lon: f64,
    vals: [f32; 4],
) -> Vec<u8> {
    format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<Dataset xmlns="http://fgd.gsi.go.jp/spec/2008/FGD_GMLSchema"
         xmlns:gml="http://www.opengis.net/gml/3.2">
  <DEM gml:id="DEM_{mesh}">
    <mesh>{mesh}</mesh>
    <type>5mメッシュ（標高）</type>
    <coverage>
      <gml:boundedBy>
        <gml:Envelope srsName="fguuid:jgd2011.bl">
          <gml:lowerCorner>{min_lat:.4} {min_lon:.4}</gml:lowerCorner>
          <gml:upperCorner>{max_lat:.4} {max_lon:.4}</gml:upperCorner>
        </gml:Envelope>
      </gml:boundedBy>
      <gml:gridDomain>
        <gml:Grid dimension="2">
          <gml:limits><gml:GridEnvelope><gml:low>0 0</gml:low><gml:high>1 1</gml:high></gml:GridEnvelope></gml:limits>
        </gml:Grid>
      </gml:gridDomain>
      <gml:rangeSet>
        <gml:DataBlock>
          <gml:tupleList>
地表面,{:.2}
地表面,{:.2}
地表面,{:.2}
データなし,{:.2}
          </gml:tupleList>
        </gml:DataBlock>
      </gml:rangeSet>
      <gml:coverageFunction><gml:GridFunction><gml:startPoint>0 0</gml:startPoint></gml:GridFunction></gml:coverageFunction>
    </coverage>
  </DEM>
</Dataset>"#,
        vals[0], vals[1], vals[2], vals[3]
    )
    .into_bytes()
}

#[test]
fn gsi_dem_multi_tile_merge_and_zip() {
    let t_nw = make_dem_tile(
        "53394600",
        35.01,
        35.02,
        139.00,
        139.01,
        [10.0, 20.0, 30.0, -9999.0],
    );
    let t_ne = make_dem_tile(
        "53394601",
        35.01,
        35.02,
        139.01,
        139.02,
        [25.0, 35.0, 45.0, 55.0],
    );
    let t_sw = make_dem_tile(
        "53394500",
        35.00,
        35.01,
        139.00,
        139.01,
        [5.0, 15.0, 12.0, 18.0],
    );
    let t_se = make_dem_tile(
        "53394501",
        35.00,
        35.01,
        139.01,
        139.02,
        [22.0, 28.0, 32.0, 40.0],
    );

    let grid = merge_dem_tiles(
        &[
            ("nw.xml", &t_nw),
            ("ne.xml", &t_ne),
            ("sw.xml", &t_sw),
            ("se.xml", &t_se),
        ],
        &DemMergeOptions::default(),
    )
    .expect("merge_dem_tiles");
    assert_eq!(grid.tiles.len(), 4);
    assert_eq!((grid.cols, grid.rows), (4, 4));
    assert_eq!(grid.min_elevation, Some(5.0));
    assert_eq!(grid.max_elevation, Some(55.0));
    // NW tile (row 0, col 0) is 10.0; (row 1, col 1) is NoData (-9999.0 -> None)
    assert_eq!(grid.elevation_at(0, 0), Some(10.0));
    assert_eq!(grid.elevation_at(1, 1), None);
    assert_eq!(grid.elevation_at(1, 3), Some(55.0));

    let svg = grid.render_hypsometric_svg().expect("hypsometric svg");
    assert!(svg.contains("<svg") && svg.contains("rect"));

    #[cfg(feature = "zip")]
    {
        let mut owned = Vec::new();
        for r in 0..4 {
            for c in 0..4 {
                let name = format!("FG-DEM-{r}{c}.xml");
                let base_lat = 35.0 + r as f64 * 0.01;
                let base_lon = 139.0 + c as f64 * 0.01;
                let v = (r * 4 + c) as f32 * 2.0 + 1.0;
                let bytes = make_dem_tile(
                    &format!("5339{r}{c}"),
                    base_lat,
                    base_lat + 0.01,
                    base_lon,
                    base_lon + 0.01,
                    [v, v + 0.5, v + 1.0, v + 1.5],
                );
                owned.push((name, bytes));
            }
        }
        let entries: Vec<(&[u8], bool, &[u8])> = owned
            .iter()
            .map(|(n, b)| (n.as_bytes(), true, b.as_slice()))
            .collect();
        let zip = common::build_zip(&entries);
        let zgrid = merge_dem_zip(&zip, &DemMergeOptions::default()).expect("merge_dem_zip");
        assert_eq!(zgrid.tiles.len(), 16);
        assert_eq!((zgrid.cols, zgrid.rows), (8, 8));
        assert_eq!(zgrid.valid_samples, 64);
    }
}

#[test]
fn plateau_citygml_typed_ir_and_isometric_svg() {
    let xml = br#"<?xml version="1.0" encoding="UTF-8"?>
<core:CityModel xmlns:core="http://www.opengis.net/citygml/2.0"
                xmlns:bldg="http://www.opengis.net/citygml/building/2.0"
                xmlns:gml="http://www.opengis.net/gml"
                xmlns:uro="https://www.geospatial.jp/iur/uro/2.0"
                xmlns:xAL="urn:oasis:names:tc:ciq:xsdschema:xAL:2.0">
  <gml:name>Sample PLATEAU District</gml:name>
  <gml:boundedBy>
    <gml:Envelope srsName="http://www.opengis.net/def/crs/EPSG/0/6697" srsDimension="3">
      <gml:lowerCorner>35.6800 139.7600 0</gml:lowerCorner>
      <gml:upperCorner>35.6820 139.7620 80</gml:upperCorner>
    </gml:Envelope>
  </gml:boundedBy>
  <core:cityObjectMember>
    <bldg:Building gml:id="bldg_001">
      <gml:name>Chiyoda Tower</gml:name>
      <bldg:usage>401</bldg:usage>
      <bldg:yearOfConstruction>2021</bldg:yearOfConstruction>
      <bldg:measuredHeight uom="m">45.5</bldg:measuredHeight>
      <bldg:storeysAboveGround>12</bldg:storeysAboveGround>
      <bldg:address>
        <core:Address>
          <core:xalAddress>
            <xAL:AddressDetails>
              <xAL:Locality><xAL:LocalityName>Chiyoda-ku</xAL:LocalityName></xAL:Locality>
            </xAL:AddressDetails>
          </core:xalAddress>
        </core:Address>
      </bldg:address>
      <uro:buildingDisasterRiskAttribute>
        <uro:BuildingRiverFloodingRiskAttribute>
          <uro:description>Arakawa River</uro:description>
          <uro:rank>H3</uro:rank>
          <uro:depth>2.5</uro:depth>
        </uro:BuildingRiverFloodingRiskAttribute>
      </uro:buildingDisasterRiskAttribute>
      <bldg:lod0FootPrint>
        <gml:MultiSurface>
          <gml:surfaceMember>
            <gml:Polygon>
              <gml:exterior>
                <gml:LinearRing>
                  <gml:posList srsDimension="3">
                    35.6802 139.7602 0 35.6802 139.7606 0 35.6806 139.7606 0 35.6806 139.7602 0 35.6802 139.7602 0
                  </gml:posList>
                </gml:LinearRing>
              </gml:exterior>
            </gml:Polygon>
          </gml:surfaceMember>
        </gml:MultiSurface>
      </bldg:lod0FootPrint>
      <bldg:lod1Solid><gml:Solid/></bldg:lod1Solid>
    </bldg:Building>
  </core:cityObjectMember>
</core:CityModel>"#;

    let model = parse_plateau_citygml(xml).expect("parse_plateau_citygml");
    assert_eq!(model.buildings.len(), 1);
    let b = &model.buildings[0];
    assert_eq!(b.id, "bldg_001");
    assert_eq!(b.usage_code.as_deref(), Some("401"));
    assert!(b.usage_label.as_deref().unwrap_or("").contains("業務施設"));
    assert_eq!(b.storeys_above_ground, Some(12));
    assert_eq!(b.measured_height_m, Some(45.5));
    assert_eq!(b.address.as_deref(), Some("Chiyoda-ku"));
    assert!(b.lods.contains(&"LOD0".to_owned()));
    assert!(b.lods.contains(&"LOD1".to_owned()));
    assert_eq!(model.lod_counts.get("LOD0"), Some(&1));
    assert_eq!(b.flood_risks.len(), 1);
    assert_eq!(b.flood_risks[0].depth_m, Some(2.5));

    let iso = render_isometric_svg(&model).expect("isometric SVG");
    assert!(iso.contains("Isometric 3D") && iso.contains("<polygon"));
}

#[test]
fn jlandxml_clothoid_sta_equation_cross_sect_and_tin() {
    let xml = br#"<?xml version="1.0" encoding="UTF-8"?>
<LandXML xmlns="http://www.landxml.org/schema/LandXML-1.2" version="1.2">
  <Project name="Route 1"/>
  <Units><Metric linearUnit="meter"/></Units>
  <Alignments>
    <Alignment name="CL-1" length="150.0" staStart="0.0">
      <StaEquation staAhead="200.0" staBack="100.0" staInternal="100.0" desc="Equation"/>
      <CoordGeom>
        <Line length="100.0">
          <Start>0.0 0.0</Start>
          <End>100.0 0.0</End>
        </Line>
        <Spiral spiType="clothoid" length="50.0" radiusStart="INF" radiusEnd="100.0" rot="cw" dirStart="0.0">
          <Start>100.0 0.0</Start>
          <End>149.0 4.2</End>
        </Spiral>
      </CoordGeom>
      <CrossSects>
        <CrossSect sta="50.0" name="STA50">
          <DesignCrossSectSurf name="Design">
            <CrossSectPnt code="CL">0.0 10.0</CrossSectPnt>
            <CrossSectPnt code="R">5.0 9.8</CrossSectPnt>
          </DesignCrossSectSurf>
        </CrossSect>
      </CrossSects>
    </Alignment>
  </Alignments>
  <Surfaces>
    <Surface name="Ground">
      <Definition surfType="TIN">
        <Pnts>
          <P id="1">0.0 0.0 10.0</P>
          <P id="2">10.0 0.0 12.5</P>
          <P id="3">0.0 10.0 11.0</P>
          <P id="4">10.0 10.0 14.0</P>
        </Pnts>
        <Faces>
          <F>1 2 3</F>
          <F i="1">2 3 4</F>
          <F>2 4 3</F>
        </Faces>
      </Definition>
    </Surface>
  </Surfaces>
</LandXML>"#;

    let model = parse_landxml(xml).expect("parse_landxml");
    assert_eq!(model.alignments.len(), 1);
    let al = &model.alignments[0];
    assert_eq!(al.resolve_station(50.0), 50.0);
    assert_eq!(al.resolve_station(120.0), 220.0);

    let spiral = al
        .segments
        .iter()
        .find_map(|s| match s {
            LandXmlAlignmentSegment::Spiral(sp) => Some(sp),
            _ => None,
        })
        .expect("spiral segment");
    assert!(spiral.sampled_points.len() >= 10);
    assert!((spiral.sampled_points.first().unwrap().northing - 100.0).abs() < 1e-6);
    assert!((spiral.sampled_points.last().unwrap().easting - 4.2).abs() < 1e-6);

    assert_eq!(al.cross_sects.len(), 1);
    let xs = &al.cross_sects[0];
    assert_eq!(xs.projected_3d.len(), 2);
    // Heading North at sta=50 -> centerline (50, 0); +5m offset right = East (50, 5)
    assert!((xs.projected_3d[1].northing - 50.0).abs() < 1e-6);
    assert!((xs.projected_3d[1].easting - 5.0).abs() < 1e-6);
    assert!((xs.projected_3d[1].elevation - 9.8).abs() < 1e-6);

    assert_eq!(model.surfaces.len(), 1);
    let surf = &model.surfaces[0];
    assert_eq!(surf.vertices.len(), 4);
    assert_eq!(surf.triangles.len(), 2); // invisible i="1" skipped
    assert_eq!(surf.min_elevation, Some(10.0));
    assert_eq!(surf.max_elevation, Some(14.0));
}

#[test]
fn etax_typed_filing_and_deduction_cert() {
    let cert_xml = br#"<?xml version="1.0" encoding="UTF-8"?>
<TEG800 xmlns="http://xml.e-tax.nta.go.jp/XSD/kyotsu" VR="1.0">
  <syomeisyoNo>CERT-2026-001</syomeisyoNo>
  <nensho>2026</nensho>
  <shimei>Taro Yamada</shimei>
  <kikanNM>Sorane Life Insurance</kikanNM>
  <koujoGaku>80,000</koujoGaku>
</TEG800>"#;

    let typed = parse_etax_typed(cert_xml).expect("parse_etax_typed cert");
    assert!(!typed.is_eltax);
    assert_eq!(typed.form_code.as_deref(), Some("TEG800"));
    assert_eq!(typed.deduction_category.as_deref(), Some("生命保険料控除"));
    assert_eq!(typed.amount_yen, Some(80_000));
    assert_eq!(typed.issuer.as_deref(), Some("Sorane Life Insurance"));
    assert_eq!(typed.taxpayer_name.as_deref(), Some("Taro Yamada"));
    assert_eq!(typed.certificate_number.as_deref(), Some("CERT-2026-001"));

    let filing_xml = br#"<?xml version="1.0" encoding="UTF-8"?>
<DATA xmlns="http://xml.e-tax.nta.go.jp/XSD/shotoku" VR="1.0" sakuseiDay="2026-03-01">
  <IT><ZEIMUSHO>Kojimachi</ZEIMUSHO><NOZEISYA_NM>Hanako Sato</NOZEISYA_NM></IT>
  <KOA010 VR="24.0"><NOZEI_GAKU>125000</NOZEI_GAKU></KOA010>
</DATA>"#;
    let filing = parse_etax_typed(filing_xml).expect("parse_etax_typed filing");
    assert_eq!(filing.form_code.as_deref(), Some("KOA010"));
    assert_eq!(filing.amount_yen, Some(125_000));
    assert_eq!(filing.issue_date.as_deref(), Some("2026-03-01"));
    assert_eq!(filing.forms.len(), 2);
}

#[test]
fn jp_pint_round_trip_builder_and_parser() {
    let invoice = JpPintInvoice {
        document_type: "Invoice".into(),
        id: "INV-2026-100".into(),
        issue_date: "2026-12-23".into(),
        due_date: Some("2027-01-31".into()),
        invoice_type_code: Some("380".into()),
        currency_code: "JPY".into(),
        customization_id: "urn:peppol:pint:billing-1@jp-1".into(),
        profile_id: Some("urn:peppol:bis:billing".into()),
        buyer_reference: Some("PO-999".into()),
        supplier: JpPintParty {
            name: "Sorane & Co.".into(),
            registration_id: Some("T1234567890123".into()),
            endpoint_id: Some("0000111122223".into()),
            endpoint_scheme: Some("0188".into()),
            address: Some("Tokyo Chiyoda".into()),
            country_code: Some("JP".into()),
        },
        customer: JpPintParty {
            name: "Client Corp".into(),
            ..JpPintParty::default()
        },
        tax_exclusive_amount: None,
        tax_amount: None,
        payable_amount: None,
        lines: vec![
            JpPintLine {
                id: "1".into(),
                item_name: "Consulting".into(),
                description: Some("Architecture review".into()),
                quantity: 2.0,
                unit_code: "HUR".into(),
                unit_price: 50_000.0,
                line_extension_amount: 100_000.0,
                tax_category_id: "S".into(),
                tax_percent: Some(10.0),
            },
            JpPintLine {
                id: "2".into(),
                item_name: "Food Sample".into(),
                description: None,
                quantity: 1.0,
                unit_code: "EA".into(),
                unit_price: 10_000.0,
                line_extension_amount: 10_000.0,
                tax_category_id: "S".into(),
                tax_percent: Some(8.0),
            },
        ],
    };

    let xml = build_jp_pint_invoice_xml(&invoice).expect("build_jp_pint_invoice_xml");
    assert!(xml.contains("Sorane &amp; Co."));
    let reparsed = parse_jp_pint_invoice(xml.as_bytes()).expect("parse_jp_pint_invoice");
    assert_eq!(reparsed.id, "INV-2026-100");
    assert_eq!(reparsed.supplier.name, "Sorane & Co.");
    assert_eq!(
        reparsed.supplier.registration_id.as_deref(),
        Some("T1234567890123")
    );
    assert_eq!(reparsed.tax_exclusive_amount, Some(110_000.0));
    assert_eq!(reparsed.tax_amount, Some(10_800.0));
    assert_eq!(reparsed.payable_amount, Some(120_800.0));
    assert_eq!(reparsed.lines.len(), 2);

    let gov_doc = jp_pint::inspect(xml.as_bytes()).expect("jp_pint::inspect");
    assert!(gov_doc.title.contains("INV-2026-100"));
}

#[test]
fn edinet_manifest_inline_merge_and_presentation_linkbase() {
    let manifest = br#"<?xml version="1.0" encoding="UTF-8"?>
<manifest>
  <tocComposition>
    <instance>
      <ixbrl>0101010_header.htm</ixbrl>
      <ixbrl>0102010_pl.htm</ixbrl>
    </instance>
  </tocComposition>
</manifest>"#;

    let ix_header = br#"<?xml version="1.0" encoding="UTF-8"?>
<html xmlns="http://www.w3.org/1999/xhtml"
      xmlns:ix="http://www.xbrl.org/2013/inlineXBRL"
      xmlns:xbrli="http://www.xbrl.org/2003/instance">
  <body>
    <ix:header><ix:resources>
      <xbrli:context id="FilingDateInstant"><xbrli:period><xbrli:instant>2026-06-30</xbrli:instant></xbrli:period></xbrli:context>
    </ix:resources></ix:header>
    <ix:nonNumeric name="jpdei_cor:FilerNameInJapaneseDEI" contextRef="FilingDateInstant">Sorane KK</ix:nonNumeric>
    <ix:nonNumeric name="jpdei_cor:EDINETCodeDEI" contextRef="FilingDateInstant">E99999</ix:nonNumeric>
  </body>
</html>"#;

    let ix_pl = br#"<?xml version="1.0" encoding="UTF-8"?>
<html xmlns="http://www.w3.org/1999/xhtml"
      xmlns:ix="http://www.xbrl.org/2013/inlineXBRL"
      xmlns:xbrli="http://www.xbrl.org/2003/instance">
  <body>
    <ix:header><ix:resources>
      <xbrli:context id="CurrentYearDuration"><xbrli:period><xbrli:startDate>2025-04-01</xbrli:startDate><xbrli:endDate>2026-03-31</xbrli:endDate></xbrli:period></xbrli:context>
      <xbrli:unit id="JPY"><xbrli:measure>iso4217:JPY</xbrli:measure></xbrli:unit>
    </ix:resources></ix:header>
    <ix:nonFraction name="jppfs_cor:NetSales" contextRef="CurrentYearDuration" unitRef="JPY" scale="6" decimals="-6">1,200</ix:nonFraction>
    <ix:nonFraction name="jppfs_cor:OperatingIncome" contextRef="CurrentYearDuration" unitRef="JPY" scale="6" sign="-" decimals="-6">50</ix:nonFraction>
  </body>
</html>"#;

    let pre = br#"<?xml version="1.0" encoding="UTF-8"?>
<linkbase xmlns="http://www.xbrl.org/2003/linkbase" xmlns:xlink="http://www.w3.org/1999/xlink">
  <presentationLink xlink:type="extended" xlink:role="http://example.com/role/IncomeStatement">
    <loc xlink:type="locator" xlink:href="schema.xsd#jppfs_cor_StatementHeading" xlink:label="root"/>
    <loc xlink:type="locator" xlink:href="schema.xsd#jppfs_cor_NetSales" xlink:label="sales"/>
    <loc xlink:type="locator" xlink:href="schema.xsd#jppfs_cor_OperatingIncome" xlink:label="op"/>
    <presentationArc xlink:type="arc" xlink:from="root" xlink:to="op" order="2.0"/>
    <presentationArc xlink:type="arc" xlink:from="root" xlink:to="sales" order="1.0"/>
  </presentationLink>
</linkbase>"#;

    let lab = r#"<?xml version="1.0" encoding="UTF-8"?>
<linkbase xmlns="http://www.xbrl.org/2003/linkbase" xmlns:xlink="http://www.w3.org/1999/xlink">
  <labelLink xlink:type="extended">
    <loc xlink:type="locator" xlink:href="schema.xsd#jppfs_cor_NetSales" xlink:label="sales"/>
    <label xlink:type="resource" xlink:label="sales_ja" xml:lang="ja">売上高（カスタム）</label>
    <labelArc xlink:type="arc" xlink:from="sales" xlink:to="sales_ja"/>
  </labelLink>
</linkbase>"#
        .as_bytes();

    let files: Vec<(&str, &[u8])> = vec![
        ("0102010_pl.htm", ix_pl),
        ("manifest_PublicDoc.xml", manifest),
        ("0101010_header.htm", ix_header),
        ("doc_pre.xml", pre),
        ("doc_lab.xml", lab),
    ];
    let pkg = parse_edinet_package_files(&files).expect("parse_edinet_package_files");
    assert_eq!(pkg.filer_name.as_deref(), Some("Sorane KK"));
    assert_eq!(pkg.edinet_code.as_deref(), Some("E99999"));
    assert_eq!(
        pkg.manifest_files,
        vec!["0101010_header.htm", "0102010_pl.htm"]
    );
    // Manifest order respected: header facts precede PL facts
    assert_eq!(pkg.facts[0].qname, "jpdei_cor:FilerNameInJapaneseDEI");
    assert_eq!(pkg.statements.len(), 1);
    let st = &pkg.statements[0];
    assert_eq!(st.title, "IncomeStatement");
    assert_eq!(st.rows.len(), 3);
    assert_eq!(st.rows[1].qname, "jppfs_cor:NetSales");
    assert_eq!(st.rows[1].label, "売上高（カスタム）");
    assert_eq!(st.rows[1].depth, 1);
    assert_eq!(
        st.rows[1].numeric_by_period.get("2025-04-01 〜 2026-03-31"),
        Some(&1_200_000_000.0)
    );
    assert_eq!(
        st.rows[2].numeric_by_period.get("2025-04-01 〜 2026-03-31"),
        Some(&-50_000_000.0)
    );

    #[cfg(feature = "zip")]
    {
        let zip = common::build_zip(&[
            (b"XBRL/PublicDoc/manifest_PublicDoc.xml", true, manifest),
            (b"XBRL/PublicDoc/0101010_header.htm", true, ix_header),
            (b"XBRL/PublicDoc/0102010_pl.htm", true, ix_pl),
            (b"XBRL/PublicDoc/doc_pre.xml", true, pre),
            (b"XBRL/PublicDoc/doc_lab.xml", true, lab),
        ]);
        let zpkg = parse_edinet_zip(&zip).expect("parse_edinet_zip");
        assert_eq!(zpkg.statements.len(), 1);
    }
}

#[test]
fn fhir_locale_json_and_hl7_v2_support() {
    let fhir_xml = br#"<?xml version="1.0" encoding="UTF-8"?>
<Bundle xmlns="http://hl7.org/fhir">
  <type value="document"/>
  <entry><resource>
    <Patient><name><text value="Taro Yamada"/></name><birthDate value="1980-01-01"/></Patient>
  </resource></entry>
  <entry><resource>
    <Observation>
      <code><text value="HbA1c"/></code>
      <status value="final"/>
      <valueQuantity><value value="5.8"/><unit value="%"/></valueQuantity>
    </Observation>
  </resource></entry>
  <signature>
    <when value="2026-12-01T09:00:00Z"/>
    <who><display value="Dr. Sato"/></who>
    <sigFormat value="application/signature+xml"/>
  </signature>
</Bundle>"#;

    let ja = inspect_with_locale(fhir_xml, Locale::Ja).expect("fhir xml ja");
    assert!(ja.metadata.iter().any(|m| m.label == "患者氏名"));
    assert_eq!(ja.signatures.len(), 1);
    assert_eq!(
        ja.signatures[0].x509_subject_name.as_deref(),
        Some("Dr. Sato")
    );

    let en = inspect_fhir_with_options(fhir_xml, Locale::En, &InspectOptions::default())
        .expect("fhir xml en");
    assert!(en.metadata.iter().any(|m| m.label == "Patient Name"));
    assert!(en.sections.iter().any(|s| s.title.contains("Observations")));

    let fhir_json = br#"{
      "resourceType": "Bundle",
      "type": "document",
      "timestamp": "2026-12-23T12:00:00Z",
      "entry": [
        { "resource": { "resourceType": "Patient", "name": [{ "text": "Alice Tanaka" }], "birthDate": "1990-05-10" } },
        { "resource": { "resourceType": "Observation", "code": { "text": "Glucose" }, "status": "final", "valueQuantity": { "value": 92, "unit": "mg/dL" } } }
      ],
      "signature": { "when": "2026-12-23T12:00:00Z", "who": { "display": "Tokyo Clinic" }, "sigFormat": "application/jose", "data": "YWJj" }
    }"#;
    let json_en = inspect_with_locale(fhir_json, Locale::En).expect("fhir json en");
    assert!(
        json_en
            .metadata
            .iter()
            .any(|m| m.label == "Patient Name" && m.value == "Alice Tanaka")
    );
    assert_eq!(json_en.signatures.len(), 1);
    assert_eq!(
        json_en.signatures[0].signature_method.as_deref(),
        Some("application/jose")
    );

    let hl7 = b"MSH|^~\\&|LAB|HOSP|EHR|CLINIC|202612231200||ORU^R01|MSG001|P|2.5\r\
PID|1||12345||Yamada^Taro||19800101|M\r\
OBX|1|NM|4548-4^HbA1c||6.1|%|||H|||F\r";
    let hl7_ja = inspect_with_locale(hl7, Locale::Ja).expect("hl7 ja");
    assert!(
        hl7_ja
            .metadata
            .iter()
            .any(|m| m.label == "患者氏名" && m.value == "Yamada Taro")
    );
    assert_eq!(hl7_ja.sections[0].rows[0][1], "6.1 %");
    let hl7_en = inspect_with_locale(hl7, Locale::En).expect("hl7 en");
    assert!(
        hl7_en
            .metadata
            .iter()
            .any(|m| m.label == "Message Type" && m.value == "ORU^R01")
    );
}

#[test]
fn gsi_dem_point_kinds_classify_land_water_bed_and_missing() {
    let xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<Dataset xmlns="http://fgd.gsi.go.jp/spec/2008/FGD_GMLSchema"
         xmlns:gml="http://www.opengis.net/gml/3.2">
  <DEM gml:id="DEM_53394600">
    <mesh>53394600</mesh>
    <type>5mメッシュ（標高）</type>
    <coverage>
      <gml:boundedBy>
        <gml:Envelope srsName="fguuid:jgd2011.bl">
          <gml:lowerCorner>35.0000 139.0000</gml:lowerCorner>
          <gml:upperCorner>35.0100 139.0100</gml:upperCorner>
        </gml:Envelope>
      </gml:boundedBy>
      <gml:gridDomain>
        <gml:Grid dimension="2">
          <gml:limits><gml:GridEnvelope><gml:low>0 0</gml:low><gml:high>1 1</gml:high></gml:GridEnvelope></gml:limits>
        </gml:Grid>
      </gml:gridDomain>
      <gml:rangeSet>
        <gml:DataBlock>
          <gml:tupleList>
地表面,12.50
海水面,-9999.00
海水底面,-3.20
データなし,-9999.00
          </gml:tupleList>
        </gml:DataBlock>
      </gml:rangeSet>
      <gml:coverageFunction><gml:GridFunction><gml:startPoint>0 0</gml:startPoint></gml:GridFunction></gml:coverageFunction>
    </coverage>
  </DEM>
</Dataset>"#
        .as_bytes();

    let grid = parse_dem_tile("dem.xml", xml).expect("parse_dem_tile");
    assert_eq!(grid.point_kind_at(0, 0), Some(DemPointKind::Land));
    assert_eq!(grid.point_kind_at(0, 1), Some(DemPointKind::Water));
    assert_eq!(grid.point_kind_at(1, 0), Some(DemPointKind::Bed));
    assert_eq!(grid.point_kind_at(1, 1), Some(DemPointKind::Missing));
    assert_eq!(grid.elevation_at(0, 0), Some(12.5));
    assert_eq!(grid.elevation_at(0, 1), None);
    assert_eq!(grid.elevation_at(1, 0), Some(-3.2));
    assert_eq!(grid.elevation_at(1, 1), None);

    let counts = grid.point_kind_counts();
    assert_eq!(counts.land, 1);
    assert_eq!(counts.water, 1);
    assert_eq!(counts.bed, 1);
    assert_eq!(counts.missing, 1);

    let svg = grid.render_hypsometric_svg().expect("svg");
    assert!(svg.contains("#38bdf8"), "expected water fill in SVG");
    assert!(svg.contains("#1e40af"), "expected bed fill in SVG");

    let doc = grid.to_gov_document();
    assert!(doc.metadata.iter().any(|kv| kv.label == "構成点種別"
        && kv.value.contains("水面 1")
        && kv.value.contains("底面 1")));
}

#[test]
fn plateau_citygml_extracts_non_building_features_and_uro_fields() {
    let xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<core:CityModel xmlns:core="http://www.opengis.net/citygml/2.0"
                xmlns:bldg="http://www.opengis.net/citygml/building/2.0"
                xmlns:tran="http://www.opengis.net/citygml/transportation/2.0"
                xmlns:luse="http://www.opengis.net/citygml/landuse/2.0"
                xmlns:wtr="http://www.opengis.net/citygml/waterbody/2.0"
                xmlns:brid="http://www.opengis.net/citygml/bridge/2.0"
                xmlns:gml="http://www.opengis.net/gml"
                xmlns:uro="https://www.geospatial.jp/iur/uro/2.0">
  <gml:boundedBy>
    <gml:Envelope srsName="http://www.opengis.net/def/crs/EPSG/0/6697" srsDimension="3">
      <gml:lowerCorner>35.6800 139.7600 1.25</gml:lowerCorner>
      <gml:upperCorner>35.6850 139.7650 95.50</gml:upperCorner>
    </gml:Envelope>
  </gml:boundedBy>
  <core:cityObjectMember>
    <bldg:Building gml:id="bldg_100">
      <gml:name>Marunouchi Hall</gml:name>
      <bldg:measuredHeight uom="m">52.0</bldg:measuredHeight>
      <uro:buildingDetailAttribute>
        <uro:BuildingDetailAttribute>
          <uro:buildingStructureType>鉄骨鉄筋コンクリート造</uro:buildingStructureType>
          <uro:buildingRoofEdgeArea uom="m2">412.75</uro:buildingRoofEdgeArea>
        </uro:BuildingDetailAttribute>
      </uro:buildingDetailAttribute>
      <bldg:consistsOfBuildingPart>
        <bldg:BuildingPart gml:id="bp_100_a">
          <bldg:measuredHeight uom="m">18.0</bldg:measuredHeight>
          <bldg:lod0FootPrint>
            <gml:MultiSurface><gml:surfaceMember><gml:Polygon><gml:exterior><gml:LinearRing>
              <gml:posList srsDimension="3">35.681 139.761 0 35.681 139.762 0 35.682 139.762 0 35.681 139.761 0</gml:posList>
            </gml:LinearRing></gml:exterior></gml:Polygon></gml:surfaceMember></gml:MultiSurface>
          </bldg:lod0FootPrint>
        </bldg:BuildingPart>
      </bldg:consistsOfBuildingPart>
    </bldg:Building>
  </core:cityObjectMember>
  <core:cityObjectMember>
    <tran:Road gml:id="road_01">
      <gml:name>Route 1</gml:name>
      <tran:class>1</tran:class>
      <tran:function>1020</tran:function>
      <tran:lod1MultiSurface>
        <gml:MultiSurface><gml:surfaceMember><gml:Polygon><gml:exterior><gml:LinearRing>
          <gml:posList srsDimension="3">35.680 139.760 0 35.680 139.764 0 35.681 139.764 0 35.680 139.760 0</gml:posList>
        </gml:LinearRing></gml:exterior></gml:Polygon></gml:surfaceMember></gml:MultiSurface>
      </tran:lod1MultiSurface>
    </tran:Road>
  </core:cityObjectMember>
  <core:cityObjectMember>
    <luse:LandUse gml:id="luse_01">
      <luse:class>211</luse:class>
      <luse:lod1MultiSurface>
        <gml:MultiSurface><gml:surfaceMember><gml:Polygon><gml:exterior><gml:LinearRing>
          <gml:posList srsDimension="3">35.682 139.760 0 35.682 139.761 0 35.683 139.761 0 35.682 139.760 0</gml:posList>
        </gml:LinearRing></gml:exterior></gml:Polygon></gml:surfaceMember></gml:MultiSurface>
      </luse:lod1MultiSurface>
    </luse:LandUse>
  </core:cityObjectMember>
  <core:cityObjectMember>
    <wtr:WaterBody gml:id="wtr_01">
      <gml:name>Outer Moat</gml:name>
      <wtr:lod0MultiSurface>
        <gml:MultiSurface><gml:surfaceMember><gml:Polygon><gml:exterior><gml:LinearRing>
          <gml:posList srsDimension="3">35.683 139.762 0 35.683 139.763 0 35.684 139.763 0 35.683 139.762 0</gml:posList>
        </gml:LinearRing></gml:exterior></gml:Polygon></gml:surfaceMember></gml:MultiSurface>
      </wtr:lod0MultiSurface>
    </wtr:WaterBody>
  </core:cityObjectMember>
  <core:cityObjectMember>
    <brid:Bridge gml:id="brid_01">
      <gml:name>Ote Bridge</gml:name>
      <brid:lod2MultiSurface>
        <gml:MultiSurface><gml:surfaceMember><gml:Polygon><gml:exterior><gml:LinearRing>
          <gml:posList srsDimension="3">35.684 139.763 5 35.684 139.764 5 35.685 139.764 5 35.684 139.763 5</gml:posList>
        </gml:LinearRing></gml:exterior></gml:Polygon></gml:surfaceMember></gml:MultiSurface>
      </brid:lod2MultiSurface>
    </brid:Bridge>
  </core:cityObjectMember>
</core:CityModel>"#
        .as_bytes();

    let model = parse_plateau_citygml(xml).expect("parse_plateau_citygml");
    assert_eq!(
        model.lower_corner_raw.as_deref(),
        Some("35.6800 139.7600 1.25")
    );
    assert_eq!(
        model.upper_corner_raw.as_deref(),
        Some("35.6850 139.7650 95.50")
    );

    assert_eq!(model.buildings.len(), 1);
    let b = &model.buildings[0];
    assert_eq!(b.structure_type.as_deref(), Some("鉄骨鉄筋コンクリート造"));
    assert_eq!(b.roof_edge_area_m2, Some(412.75));

    let kinds: Vec<&str> = model.features.iter().map(|f| f.kind.as_str()).collect();
    for expected in ["BuildingPart", "Road", "LandUse", "WaterBody", "Bridge"] {
        assert!(
            kinds.contains(&expected),
            "expected feature kind {expected} in {kinds:?}"
        );
    }
    let road = model
        .features
        .iter()
        .find(|f| f.id == "road_01")
        .expect("road_01");
    assert_eq!(road.name.as_deref(), Some("Route 1"));
    assert_eq!(road.class_code.as_deref(), Some("1"));
    assert_eq!(road.function_code.as_deref(), Some("1020"));
    assert!(road.footprint.len() >= 3);
}

#[test]
fn fgd_polyhedral_surface_skipped_counts_srs_validation_and_dkgni_labels() {
    assert!(validate_srs_name("fguuid:jgd2011.bl").is_ok());
    assert!(validate_srs_name("http://www.opengis.net/def/crs/EPSG/0/6668").is_ok());
    assert!(validate_srs_name("EPSG:6677").is_ok());
    assert!(validate_srs_name("invalid-unknown-crs").is_err());
    assert!(validate_srs_name("   ").is_err());

    let poly_xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<Dataset xmlns="http://fgd.gsi.go.jp/spec/2008/FGD_GMLSchema"
         xmlns:gml="http://www.opengis.net/gml/3.2">
  <BldA gml:id="bld_polyhedral">
    <area>
      <gml:PolyhedralSurface srsName="fguuid:jgd2011.bl">
        <gml:polygonPatches>
          <gml:PolygonPatch>
            <gml:exterior>
              <gml:LinearRing>
                <gml:posList>35.6800 139.7600 35.6800 139.7610 35.6810 139.7610 35.6800 139.7600</gml:posList>
              </gml:LinearRing>
            </gml:exterior>
          </gml:PolygonPatch>
          <gml:PolygonPatch>
            <gml:exterior>
              <gml:LinearRing>
                <gml:posList>35.6820 139.7620 35.6820 139.7630 35.6830 139.7630 35.6820 139.7620</gml:posList>
              </gml:LinearRing>
            </gml:exterior>
          </gml:PolygonPatch>
        </gml:polygonPatches>
      </gml:PolyhedralSurface>
    </area>
  </BldA>
  <BldA gml:id="bld_no_geom">
    <type>属性のみ</type>
  </BldA>
</Dataset>"#
        .as_bytes();

    let dkgni_xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<Dataset xmlns="http://gi.gsi.go.jp/spec/2018/DKGNI_GMLSchema"
         xmlns:gml="http://www.opengis.net/gml/3.2">
  <Anno gml:id="anno_1">
    <knj>富士山</knj>
    <kana>ふじさん</kana>
    <pos><gml:Point srsName="EPSG:6677"><gml:pos>35.3606 138.7274</gml:pos></gml:Point></pos>
  </Anno>
  <PubFac gml:id="pf_1">
    <pfName>東京都庁</pfName>
    <pos><gml:Point srsName="not-a-valid-srs"><gml:pos>35.6896 139.6917</gml:pos></gml:Point></pos>
  </PubFac>
</Dataset>"#
        .as_bytes();

    let ds = merge_fgd_gml_files(&[("poly.gml", poly_xml), ("dkgni.gml", dkgni_xml)])
        .expect("merge_fgd_gml_files");

    let poly_feat = ds
        .features
        .iter()
        .find(|f| f.id.as_deref() == Some("bld_polyhedral"))
        .expect("polyhedral building");
    match &poly_feat.geometry {
        GeoGeometry::MultiPolygon(patches) => {
            assert_eq!(patches.len(), 2, "expected 2 polygon patches");
        }
        other => panic!("expected MultiPolygon for 2-patch PolyhedralSurface, got {other:?}"),
    }

    assert_eq!(ds.skipped_features_by_file.get("poly.gml"), Some(&1));
    assert_eq!(ds.skipped_features_by_file.get("dkgni.gml"), None);

    let anno = ds
        .features
        .iter()
        .find(|f| f.id.as_deref() == Some("anno_1"))
        .expect("anno_1");
    assert_eq!(anno.label.as_deref(), Some("富士山"));

    let pf = ds
        .features
        .iter()
        .find(|f| f.id.as_deref() == Some("pf_1"))
        .expect("pf_1");
    assert_eq!(pf.label.as_deref(), Some("東京都庁"));

    assert!(
        ds.diagnostics
            .iter()
            .any(|d| d.contains("mismatched srsName")),
        "expected mismatched srsName diagnostic: {:?}",
        ds.diagnostics
    );
    assert!(
        ds.diagnostics.iter().any(|d| d.contains("invalid srsName")),
        "expected invalid srsName diagnostic: {:?}",
        ds.diagnostics
    );
}

#[test]
fn landxml_gl8_clothoid_paracurve_and_strict_i64_point_ids() {
    // 1. Clothoid without explicit <End>: verify 8-point Gauss-Legendre accuracy against Fresnel series.
    // For R0 = INF, R1 = 100, L = 50, theta(s) = s^2 / (2*R1*L) = s^2 / 10000.
    // At s = L = 50, u = theta(L) = 50^2 / 10000 = 0.25 rad.
    // Exact Fresnel integrals:
    // N(L) = integral_0^L cos(s^2 / (2*R1*L)) ds = L * sum_{k=0..} (-1)^k * u^(2k) / ((2k)! * (4k+1))
    // E(L) = integral_0^L sin(s^2 / (2*R1*L)) ds = L * sum_{k=0..} (-1)^k * u^(2k+1) / ((2k+1)! * (4k+3))
    let l = 50.0_f64;
    let u = 0.25_f64;
    let exact_n = l
        * (1.0 - u.powi(2) / (2.0 * 5.0) + u.powi(4) / (24.0 * 9.0) - u.powi(6) / (720.0 * 13.0)
            + u.powi(8) / (40_320.0 * 17.0));
    let exact_e = l
        * (u / 3.0 - u.powi(3) / (6.0 * 7.0) + u.powi(5) / (120.0 * 11.0)
            - u.powi(7) / (5040.0 * 15.0)
            + u.powi(9) / (362_880.0 * 19.0));

    let xml = br#"<?xml version="1.0" encoding="UTF-8"?>
<LandXML xmlns="http://www.landxml.org/schema/LandXML-1.2" version="1.2">
  <Alignments>
    <Alignment name="CL-GL8" length="200.0" staStart="0.0">
      <CoordGeom>
        <Spiral spiType="clothoid" length="50.0" radiusStart="INF" radiusEnd="100.0" rot="cw" dirStart="0.0">
          <Start>0.0 0.0</Start>
        </Spiral>
      </CoordGeom>
      <Profile name="DesignProf">
        <ProfAlign name="Vertical-1">
          <PVI>0.0 10.0</PVI>
          <ParaCurve length="100.0">100.0 14.0</ParaCurve>
          <PVI>200.0 12.0</PVI>
        </ProfAlign>
      </Profile>
    </Alignment>
  </Alignments>
</LandXML>"#;

    let model = parse_landxml(xml).expect("parse_landxml");
    let al = &model.alignments[0];
    let spiral = match &al.segments[0] {
        LandXmlAlignmentSegment::Spiral(sp) => sp,
        other => panic!("expected Spiral, got {other:?}"),
    };
    let end_pt = spiral.sampled_points.last().expect("end point");
    assert!(
        (end_pt.northing - exact_n).abs() < 1e-10,
        "GL8 northing mismatch: got {}, exact {}",
        end_pt.northing,
        exact_n
    );
    assert!(
        (end_pt.easting - exact_e).abs() < 1e-10,
        "GL8 easting mismatch: got {}, exact {}",
        end_pt.easting,
        exact_e
    );

    // 2. Vertical ParaCurve verification:
    // g1 = (14 - 10)/100 = +0.04, g2 = (12 - 14)/100 = -0.02, L = 100
    // BVC at sta=50: z = 14 - 0.04*50 = 12.0
    // At PVI sta=100 (x=50): z = 12.0 + 0.04*50 + 0.5*(-0.06)*2500/100 = 12.0 + 2.0 - 0.75 = 13.25
    // EVC at sta=150 (x=100): z = 14 + (-0.02)*50 = 13.0
    assert_eq!(al.profiles.len(), 1);
    let prof = &al.profiles[0];
    assert_eq!(prof.name, "Vertical-1");
    assert!(prof.elements.iter().any(|e| matches!(
        e,
        LandXmlProfileElement::ParaCurve { length, sampled_points, .. }
        if (*length - 100.0).abs() < 1e-9 && sampled_points.len() == 17
    )));
    assert!((prof.elevation_at(50.0).unwrap() - 12.0).abs() < 1e-9);
    assert!((prof.elevation_at(100.0).unwrap() - 13.25).abs() < 1e-9);
    assert!((prof.elevation_at(150.0).unwrap() - 13.0).abs() < 1e-9);
    assert!((prof.elevation_at(25.0).unwrap() - 11.0).abs() < 1e-9);

    // 3. Strict i64 duplicate <P id="..."> check (including numeric equivalence "1" vs "01").
    let dup_xml = br#"<?xml version="1.0" encoding="UTF-8"?>
<LandXML xmlns="http://www.landxml.org/schema/LandXML-1.2" version="1.2">
  <Surfaces>
    <Surface name="DupTIN">
      <Definition surfType="TIN">
        <Pnts>
          <P id="1">0.0 0.0 10.0</P>
          <P id="01">10.0 0.0 12.0</P>
        </Pnts>
      </Definition>
    </Surface>
  </Surfaces>
</LandXML>"#;
    let err = parse_landxml(dup_xml).expect_err("duplicate i64 P id must fail");
    assert!(err.to_string().contains("duplicate"), "err={err}");

    let non_int_xml = br#"<?xml version="1.0" encoding="UTF-8"?>
<LandXML xmlns="http://www.landxml.org/schema/LandXML-1.2" version="1.2">
  <Surfaces>
    <Surface name="BadIdTIN">
      <Definition surfType="TIN">
        <Pnts>
          <P id="P1">0.0 0.0 10.0</P>
        </Pnts>
      </Definition>
    </Surface>
  </Surfaces>
</LandXML>"#;
    let err2 = parse_landxml(non_int_xml).expect_err("non-i64 P id must fail");
    assert!(err2.to_string().contains("non-i64"), "err={err2}");
}

#[test]
fn group_integer_digits_supports_plus_sign_and_arbitrary_length() {
    assert_eq!(group_integer_digits("+1234567"), "+1,234,567");
    assert_eq!(group_integer_digits("-1234567"), "-1,234,567");
    assert_eq!(
        group_integer_digits("12345678901234567890"),
        "12,345,678,901,234,567,890"
    );
    assert_eq!(
        group_integer_digits("+98765432109876543210"),
        "+98,765,432,109,876,543,210"
    );
    assert_eq!(group_integer_digits("not-a-number"), "not-a-number");
}

#[test]
fn geospatial_parsers_respect_custom_xml_parse_options() {
    let tiny = XmlParseOptions::default().with_max_bytes(64);
    let large_dem = XmlParseOptions::default()
        .with_max_bytes(32 * 1024 * 1024)
        .with_max_nodes(500_000);
    let large_geo = XmlParseOptions::default()
        .with_max_bytes(96 * 1024 * 1024)
        .with_max_nodes(1_000_000);

    let dem_xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<Dataset xmlns="http://fgd.gsi.go.jp/spec/2008/FGD_GMLSchema" xmlns:gml="http://www.opengis.net/gml/3.2">
  <DEM gml:id="DEM_1">
    <coverage>
      <gml:boundedBy><gml:Envelope srsName="fguuid:jgd2011.bl"><gml:lowerCorner>35.0 139.0</gml:lowerCorner><gml:upperCorner>35.1 139.1</gml:upperCorner></gml:Envelope></gml:boundedBy>
      <gml:gridDomain><gml:Grid dimension="2"><gml:limits><gml:GridEnvelope><gml:low>0 0</gml:low><gml:high>1 0</gml:high></gml:GridEnvelope></gml:limits></gml:Grid></gml:gridDomain>
      <gml:rangeSet><gml:DataBlock><gml:tupleList>地表面,10.0 地表面,12.0</gml:tupleList></gml:DataBlock></gml:rangeSet>
    </coverage>
  </DEM>
</Dataset>"#.as_bytes();
    assert!(matches!(
        parse_dem_tile_with_options(
            "dem.xml",
            dem_xml,
            &DemMergeOptions::default().with_xml_options(tiny)
        ),
        Err(GovXmlError::SizeLimit(_))
    ));
    assert!(matches!(
        merge_dem_tiles(
            &[("dem.xml", dem_xml)],
            &DemMergeOptions::default().with_xml_options(tiny)
        ),
        Err(GovXmlError::SizeLimit(_))
    ));
    let dem_ok = parse_dem_tile_with_options(
        "dem.xml",
        dem_xml,
        &DemMergeOptions::default().with_xml_options(large_dem),
    )
    .expect("parse_dem_tile_with_options large");
    assert_eq!(dem_ok.valid_samples, 2);

    let plateau_xml = br#"<?xml version="1.0" encoding="UTF-8"?>
<core:CityModel xmlns:core="http://www.opengis.net/citygml/2.0" xmlns:bldg="http://www.opengis.net/citygml/building/2.0" xmlns:gml="http://www.opengis.net/gml">
  <core:cityObjectMember><bldg:Building gml:id="b1"><gml:name>Tower</gml:name></bldg:Building></core:cityObjectMember>
</core:CityModel>"#;
    assert!(matches!(
        parse_plateau_citygml_with_options(plateau_xml, tiny),
        Err(GovXmlError::SizeLimit(_))
    ));
    let city_ok = parse_plateau_citygml_with_options(plateau_xml, large_geo)
        .expect("parse_plateau_citygml_with_options large");
    assert_eq!(city_ok.buildings.len(), 1);

    let fgd_xml = br#"<?xml version="1.0" encoding="UTF-8"?>
<Dataset xmlns="http://fgd.gsi.go.jp/spec/2008/FGD_GMLSchema" xmlns:gml="http://www.opengis.net/gml/3.2">
  <ElevPt gml:id="p1"><pos><gml:Point srsName="fguuid:jgd2011.bl"><gml:pos>35.0 139.0</gml:pos></gml:Point></pos></ElevPt>
</Dataset>"#;
    assert!(matches!(
        parse_fgd_gml_with_options(fgd_xml, &FgdGmlOptions::from(tiny)),
        Err(GovXmlError::SizeLimit(_))
    ));
    assert!(matches!(
        merge_fgd_gml_files_with_options(&[("f.gml", fgd_xml)], &FgdGmlOptions::from(tiny)),
        Err(GovXmlError::SizeLimit(_))
    ));
    let fgd_ok =
        merge_fgd_gml_files_with_options(&[("f.gml", fgd_xml)], &FgdGmlOptions::from(large_geo))
            .expect("merge_fgd_gml_files_with_options large");
    assert_eq!(fgd_ok.features.len(), 1);

    let landxml = br#"<?xml version="1.0" encoding="UTF-8"?>
<LandXML xmlns="http://www.landxml.org/schema/LandXML-1.2" version="1.2">
  <Project name="BigRoad"/>
</LandXML>"#;
    assert!(matches!(
        parse_landxml_with_options(landxml, tiny),
        Err(GovXmlError::SizeLimit(_))
    ));
    let lx_ok =
        parse_landxml_with_options(landxml, large_geo).expect("parse_landxml_with_options large");
    assert_eq!(lx_ok.project_name.as_deref(), Some("BigRoad"));
}

#[test]
fn gsi_dem_whitespace_tuples_cell_limits_srs_allowlist_and_strict_point_kinds() {
    let single_line_xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<Dataset xmlns="http://fgd.gsi.go.jp/spec/2008/FGD_GMLSchema"
         xmlns:gml="http://www.opengis.net/gml/3.2">
  <DEM gml:id="DEM_WS">
    <mesh>53394601</mesh>
    <type>5mメッシュ（標高）</type>
    <coverage>
      <gml:boundedBy>
        <gml:Envelope srsName="jpsuuid:jgd2024.bl">
          <gml:lowerCorner>35.0000 139.0000</gml:lowerCorner>
          <gml:upperCorner>35.0100 139.0100</gml:upperCorner>
        </gml:Envelope>
      </gml:boundedBy>
      <gml:gridDomain>
        <gml:Grid dimension="2">
          <gml:limits><gml:GridEnvelope><gml:low>0 0</gml:low><gml:high>1 1</gml:high></gml:GridEnvelope></gml:limits>
        </gml:Grid>
      </gml:gridDomain>
      <gml:rangeSet>
        <gml:DataBlock>
          <gml:tupleList>地表面,0 海水面,0 データなし,-9999. 海水底面,-2</gml:tupleList>
        </gml:DataBlock>
      </gml:rangeSet>
      <gml:coverageFunction><gml:GridFunction><gml:startPoint>0 0</gml:startPoint></gml:GridFunction></gml:coverageFunction>
    </coverage>
  </DEM>
</Dataset>"#
        .as_bytes();

    let strict_opts = DemMergeOptions::default()
        .with_max_cells(4)
        .with_validate_srs(true)
        .with_allowed_srs_names(["fguuid:jgd2011.bl", "jpsuuid:jgd2024.bl"])
        .with_strict_point_kinds(true);

    let grid = parse_dem_tile_with_options("ws.xml", single_line_xml, &strict_opts)
        .expect("single-line whitespace DEM should parse");
    assert_eq!(grid.point_kind_at(0, 0), Some(DemPointKind::Land));
    assert_eq!(grid.elevation_at(0, 0), Some(0.0));
    assert_eq!(grid.point_kind_at(0, 1), Some(DemPointKind::Water));
    assert_eq!(grid.elevation_at(0, 1), Some(0.0));
    assert_eq!(grid.point_kind_at(1, 0), Some(DemPointKind::Missing));
    assert_eq!(grid.elevation_at(1, 0), None);
    assert_eq!(grid.point_kind_at(1, 1), Some(DemPointKind::Bed));
    assert_eq!(grid.elevation_at(1, 1), Some(-2.0));

    // max_cells exceeded
    let too_small = DemMergeOptions::default().with_max_cells(3);
    assert!(matches!(
        parse_dem_tile_with_options("ws.xml", single_line_xml, &too_small),
        Err(GovXmlError::SizeLimit(_))
    ));

    // srsName not in allowlist
    let wrong_srs = DemMergeOptions::default().with_allowed_srs_names(["fguuid:jgd2011.bl"]);
    let err = parse_dem_tile_with_options("ws.xml", single_line_xml, &wrong_srs)
        .expect_err("unlisted srsName must fail");
    assert!(err.to_string().contains("allowed_srs_names"), "err={err}");

    // Unknown point kind rejected when strict_point_kinds=true, tolerated when false
    let unknown_kind_xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<Dataset xmlns="http://fgd.gsi.go.jp/spec/2008/FGD_GMLSchema" xmlns:gml="http://www.opengis.net/gml/3.2">
  <DEM gml:id="DEM_UNK">
    <coverage>
      <gml:boundedBy><gml:Envelope srsName="fguuid:jgd2011.bl"><gml:lowerCorner>35.0 139.0</gml:lowerCorner><gml:upperCorner>35.1 139.1</gml:upperCorner></gml:Envelope></gml:boundedBy>
      <gml:gridDomain><gml:Grid dimension="2"><gml:limits><gml:GridEnvelope><gml:low>0 0</gml:low><gml:high>0 0</gml:high></gml:GridEnvelope></gml:limits></gml:Grid></gml:gridDomain>
      <gml:rangeSet><gml:DataBlock><gml:tupleList>未知種別,5.0</gml:tupleList></gml:DataBlock></gml:rangeSet>
    </coverage>
  </DEM>
</Dataset>"#
        .as_bytes();
    let err_kind = parse_dem_tile_with_options(
        "unk.xml",
        unknown_kind_xml,
        &DemMergeOptions::default().with_strict_point_kinds(true),
    )
    .expect_err("unknown point kind must fail in strict mode");
    assert!(
        err_kind.to_string().contains("unknown DEM point kind"),
        "err={err_kind}"
    );
    let permissive = parse_dem_tile("unk.xml", unknown_kind_xml).expect("permissive DEM");
    assert_eq!(permissive.point_kind_at(0, 0), Some(DemPointKind::Land));
}

#[test]
fn fgd_jpsuuid_srs_validation_and_empty_geometry_features() {
    assert!(validate_srs_name("jpsuuid:jgd2011.bl").is_ok());
    assert!(validate_srs_name("jpsuuid:jgd2024.bl").is_ok());
    assert!(validate_srs_name("jpsuuid:").is_err());
    assert!(validate_srs_name("fguuid:").is_err());

    let xml_a = r#"<?xml version="1.0" encoding="UTF-8"?>
<Dataset xmlns="http://fgd.gsi.go.jp/spec/2008/FGD_GMLSchema"
         xmlns:gml="http://www.opengis.net/gml/3.2">
  <BldA gml:id="bld_1">
    <type>普通建物</type>
    <area><gml:Surface srsName="fguuid:jgd2011.bl"><gml:patches><gml:PolygonPatch><gml:exterior><gml:LinearRing>
      <gml:posList>35.68 139.76 35.68 139.77 35.69 139.77 35.68 139.76</gml:posList>
    </gml:LinearRing></gml:exterior></gml:PolygonPatch></gml:patches></gml:Surface></area>
  </BldA>
  <BldA gml:id="bld_attr_only">
    <type>属性のみ建物</type>
    <name>無図形地物</name>
  </BldA>
</Dataset>"#
        .as_bytes();

    let xml_b = r#"<?xml version="1.0" encoding="UTF-8"?>
<Dataset xmlns="http://gi.gsi.go.jp/spec/2018/DKGNI_GMLSchema"
         xmlns:gml="http://www.opengis.net/gml/3.2">
  <Anno gml:id="anno_jps">
    <knj>皇居</knj>
    <pos><gml:Point srsName="jpsuuid:jgd2011.bl"><gml:pos>35.6852 139.7528</gml:pos></gml:Point></pos>
  </Anno>
</Dataset>"#
        .as_bytes();

    let opts = FgdGmlOptions::default().with_include_empty_geometry(true);
    let ds = merge_fgd_gml_files_with_options(&[("a.gml", xml_a), ("b.gml", xml_b)], &opts)
        .expect("merge_fgd_gml_files_with_options");

    assert!(
        ds.diagnostics.is_empty(),
        "fguuid:jgd2011.bl and jpsuuid:jgd2011.bl must be valid and compatible: {:?}",
        ds.diagnostics
    );
    assert_eq!(ds.skipped_features_by_file.get("a.gml"), Some(&1));
    assert_eq!(ds.features.len(), 3);
    assert_eq!(ds.features[0].id.as_deref(), Some("bld_1"));
    assert!(!ds.features[0].geometry.is_empty());

    let empty = &ds.features[1];
    assert_eq!(empty.id.as_deref(), Some("bld_attr_only"));
    assert_eq!(empty.layer, "BldA");
    assert_eq!(empty.label.as_deref(), Some("無図形地物"));
    assert_eq!(empty.geometry, GeoGeometry::Empty);
    assert!(empty.geometry.is_empty());
    assert_eq!(empty.geometry.kind_name(), "Empty");
    assert_eq!(
        empty.properties.get("type").map(String::as_str),
        Some("属性のみ建物")
    );

    assert_eq!(ds.features[2].id.as_deref(), Some("anno_jps"));
    assert!(
        ds.to_svg().is_some(),
        "SVG preview should still render drawable features"
    );
}

#[test]
fn plateau_citygml_extracts_all_city_object_member_kinds() {
    let xml = br#"<?xml version="1.0" encoding="UTF-8"?>
<core:CityModel xmlns:core="http://www.opengis.net/citygml/2.0"
                xmlns:veg="http://www.opengis.net/citygml/vegetation/2.0"
                xmlns:tran="http://www.opengis.net/citygml/transportation/2.0"
                xmlns:urf="https://www.geospatial.jp/iur/urf/2.0"
                xmlns:gml="http://www.opengis.net/gml">
  <core:cityObjectMember>
    <veg:SolitaryVegetationObject gml:id="veg_1">
      <gml:name>Keyaki Tree</gml:name>
      <veg:class>1000</veg:class>
      <veg:height uom="m">11.5</veg:height>
      <veg:lod1Geometry>
        <gml:Polygon><gml:exterior><gml:LinearRing>
          <gml:posList srsDimension="3">35.68 139.76 0 35.68 139.761 0 35.681 139.761 0 35.68 139.76 0</gml:posList>
        </gml:LinearRing></gml:exterior></gml:Polygon>
      </veg:lod1Geometry>
    </veg:SolitaryVegetationObject>
  </core:cityObjectMember>
  <core:cityObjectMember>
    <veg:PlantCover gml:id="pc_1">
      <veg:averageHeight uom="m">3.2</veg:averageHeight>
      <veg:lod2MultiSurface>
        <gml:MultiSurface><gml:surfaceMember><gml:Polygon><gml:exterior><gml:LinearRing>
          <gml:posList srsDimension="3">35.681 139.761 0 35.681 139.762 0 35.682 139.762 0 35.681 139.761 0</gml:posList>
        </gml:LinearRing></gml:exterior></gml:Polygon></gml:surfaceMember></gml:MultiSurface>
      </veg:lod2MultiSurface>
    </veg:PlantCover>
  </core:cityObjectMember>
  <core:cityObjectMember>
    <tran:TrafficArea gml:id="ta_1">
      <tran:function>1000</tran:function>
    </tran:TrafficArea>
  </core:cityObjectMember>
  <core:cityObjectMember>
    <tran:AuxiliaryTrafficArea gml:id="ata_1">
      <tran:function>2000</tran:function>
    </tran:AuxiliaryTrafficArea>
  </core:cityObjectMember>
  <core:cityObjectMember>
    <urf:FloodingRisk gml:id="fr_1"/>
  </core:cityObjectMember>
  <core:cityObjectMember>
    <urf:RiverFloodingRisk gml:id="rfr_1">
      <gml:name>Arakawa L2</gml:name>
      <urf:lod0MultiSurface>
        <gml:MultiSurface><gml:surfaceMember><gml:Polygon><gml:exterior><gml:LinearRing>
          <gml:posList srsDimension="3">35.682 139.762 0 35.682 139.763 0 35.683 139.763 0 35.682 139.762 0</gml:posList>
        </gml:LinearRing></gml:exterior></gml:Polygon></gml:surfaceMember></gml:MultiSurface>
      </urf:lod0MultiSurface>
    </urf:RiverFloodingRisk>
  </core:cityObjectMember>
</core:CityModel>"#;

    let model = parse_plateau_citygml(xml).expect("parse_plateau_citygml");
    assert_eq!(model.features.len(), 6);
    let kinds: Vec<&str> = model.features.iter().map(|f| f.kind.as_str()).collect();
    for expected in [
        "SolitaryVegetationObject",
        "PlantCover",
        "TrafficArea",
        "AuxiliaryTrafficArea",
        "FloodingRisk",
        "RiverFloodingRisk",
    ] {
        assert!(kinds.contains(&expected), "missing {expected} in {kinds:?}");
        assert_eq!(model.object_counts.get(expected), Some(&1));
    }
    let veg = model
        .features
        .iter()
        .find(|f| f.id == "veg_1")
        .expect("veg_1");
    assert_eq!(veg.name.as_deref(), Some("Keyaki Tree"));
    assert_eq!(veg.measured_height_m, Some(11.5));
    assert_eq!(veg.lods, vec!["LOD1".to_owned()]);
    assert!(veg.footprint.len() >= 3);

    let pc = model
        .features
        .iter()
        .find(|f| f.id == "pc_1")
        .expect("pc_1");
    assert_eq!(pc.measured_height_m, Some(3.2));
    assert_eq!(model.lod_counts.get("LOD0"), Some(&1));
    assert_eq!(model.lod_counts.get("LOD1"), Some(&1));
    assert_eq!(model.lod_counts.get("LOD2"), Some(&1));
}

#[test]
fn landxml_tin_surface_tracks_group_name_and_invalid_hidden_counts() {
    let xml = br#"<?xml version="1.0" encoding="UTF-8"?>
<LandXML xmlns="http://www.landxml.org/schema/LandXML-1.2" version="1.2">
  <Surfaces name="RoadwayGroup">
    <Surface name="FinishedGrade">
      <Definition surfType="TIN">
        <Pnts>
          <P id="1">0.0 0.0 10.0</P>
          <P id="2">10.0 0.0 11.0</P>
          <P id="3">0.0 10.0 12.0</P>
          <P id="4">10.0 10.0 13.0</P>
          <P id="5">1.0 2.0</P>
          <P id="6">1.0 NaN 3.0</P>
          <P id="7"/>
        </Pnts>
        <Faces>
          <F>1 2 3</F>
          <F i="1">2 3 4</F>
          <F i="1">1 3 4</F>
          <F>1 2 999</F>
          <F>1 1 2</F>
          <F>bad face</F>
          <F/>
        </Faces>
      </Definition>
    </Surface>
  </Surfaces>
</LandXML>"#;

    let model = parse_landxml(xml).expect("parse_landxml");
    assert_eq!(model.surfaces.len(), 1);
    let surf = &model.surfaces[0];
    assert_eq!(surf.name, "FinishedGrade");
    assert_eq!(surf.group_name.as_deref(), Some("RoadwayGroup"));
    assert_eq!(surf.surf_type.as_deref(), Some("TIN"));
    assert_eq!(surf.vertices.len(), 4);
    assert_eq!(surf.invalid_points, 3);
    assert_eq!(surf.triangles.len(), 1);
    assert_eq!(surf.hidden_faces, 2);
    assert_eq!(surf.invalid_faces, 4);
}

#[test]
fn fgd_mixed_inline_curve_and_orientable_curve_ring_and_unresolved_skip() {
    let lines_xml = br#"<?xml version="1.0" encoding="UTF-8"?>
<Dataset xmlns="http://fgd.gsi.go.jp/spec/2008/FGD_GMLSchema" xmlns:gml="http://www.opengis.net/gml/3.2">
  <AdmBdry gml:id="bdry_1"><loc>
    <gml:Curve gml:id="a" srsName="fguuid:jgd2011.bl"><gml:segments><gml:LineStringSegment>
      <gml:posList>35 139 36 139 36 140</gml:posList>
    </gml:LineStringSegment></gml:segments></gml:Curve>
  </loc></AdmBdry>
</Dataset>"#;

    let areas_xml = br#"<?xml version="1.0" encoding="UTF-8"?>
<Dataset xmlns="http://fgd.gsi.go.jp/spec/2008/FGD_GMLSchema" xmlns:gml="http://www.opengis.net/gml/3.2">
  <AdmArea gml:id="area_ok" xmlns:xlink="http://www.w3.org/1999/xlink"><area>
    <gml:PolyhedralSurface srsName="fguuid:jgd2011.bl"><gml:polygonPatches><gml:PolygonPatch><gml:exterior><gml:Ring>
      <gml:curveMember><gml:Curve><gml:segments><gml:LineStringSegment><gml:posList>35 139 36 140</gml:posList></gml:LineStringSegment></gml:segments></gml:Curve></gml:curveMember>
      <gml:curveMember><gml:OrientableCurve orientation="-"><gml:baseCurve xlink:href="../lines/FG-GML-544022-AdmBdry-20260101-0001.xml#a"/></gml:OrientableCurve></gml:curveMember>
    </gml:Ring></gml:exterior></gml:PolygonPatch></gml:polygonPatches></gml:PolyhedralSurface>
  </area></AdmArea>
  <AdmArea gml:id="area_broken" xmlns:xlink="http://www.w3.org/1999/xlink"><area>
    <gml:PolyhedralSurface srsName="fguuid:jgd2011.bl"><gml:polygonPatches><gml:PolygonPatch><gml:exterior><gml:Ring>
      <gml:curveMember><gml:Curve><gml:segments><gml:LineStringSegment><gml:posList>35 139 36 140 36 139</gml:posList></gml:LineStringSegment></gml:segments></gml:Curve></gml:curveMember>
      <gml:curveMember><gml:OrientableCurve orientation="-"><gml:baseCurve xlink:href="../lines/missing.xml#does_not_exist"/></gml:OrientableCurve></gml:curveMember>
    </gml:Ring></gml:exterior></gml:PolygonPatch></gml:polygonPatches></gml:PolyhedralSurface>
  </area></AdmArea>
  <AdmArea gml:id="area_broken_member" xmlns:xlink="http://www.w3.org/1999/xlink"><area>
    <gml:Surface srsName="fguuid:jgd2011.bl"><gml:patches><gml:PolygonPatch><gml:exterior><gml:Ring>
      <gml:curveMember><gml:Curve><gml:segments><gml:LineStringSegment><gml:posList>35 139 36 140 36 139</gml:posList></gml:LineStringSegment></gml:segments></gml:Curve></gml:curveMember>
      <gml:curveMember xlink:href="../lines/missing.xml#missing_member"/>
    </gml:Ring></gml:exterior></gml:PolygonPatch></gml:patches></gml:Surface>
  </area></AdmArea>
</Dataset>"#;

    let lines_path = "lines/FG-GML-544022-AdmBdry-20260101-0001.xml";
    let areas_path = "areas/FG-GML-544022-AdmArea-20260101-0001.xml";

    let ds = merge_fgd_gml_files(&[(lines_path, lines_xml), (areas_path, areas_xml)])
        .expect("merge_fgd_gml_files");

    assert_eq!(ds.feature_counts_by_file.get(lines_path), Some(&1));
    assert_eq!(ds.feature_counts_by_file.get(areas_path), Some(&3));
    assert_eq!(ds.skipped_features_by_file.get(lines_path), None);
    assert_eq!(ds.skipped_features_by_file.get(areas_path), Some(&2));
    // Only AdmBdry + area_ok should be drawn; area_broken and area_broken_member must be skipped.
    assert_eq!(ds.features.len(), 2);

    let area = ds
        .features
        .iter()
        .find(|f| f.id.as_deref() == Some("area_ok"))
        .expect("area_ok feature");
    assert_eq!(area.source_file.as_deref(), Some(areas_path));
    match &area.geometry {
        GeoGeometry::Polygon {
            exterior,
            interiors,
        } => {
            assert!(interiors.is_empty());
            assert_eq!(
                exterior,
                &vec![
                    GeoCoord::xy(139.0, 35.0),
                    GeoCoord::xy(140.0, 36.0),
                    GeoCoord::xy(139.0, 36.0),
                    GeoCoord::xy(139.0, 35.0),
                ]
            );
        }
        other => panic!("expected Polygon for area_ok, got {other:?}"),
    }

    assert!(
        ds.diagnostics
            .iter()
            .any(|d| d.contains("missing.xml#does_not_exist")),
        "expected unresolved diagnostic, got {:?}",
        ds.diagnostics
    );

    // With include_empty_geometry, broken areas appear as GeoGeometry::Empty rather than partial polygons.
    let opts = FgdGmlOptions::default().with_include_empty_geometry(true);
    let ds_empty = merge_fgd_gml_files_with_options(
        &[(lines_path, lines_xml), (areas_path, areas_xml)],
        &opts,
    )
    .expect("merge with empty geometry");
    assert_eq!(ds_empty.features.len(), 4);
    let broken = ds_empty
        .features
        .iter()
        .find(|f| f.id.as_deref() == Some("area_broken"))
        .expect("area_broken retained");
    assert_eq!(broken.geometry, GeoGeometry::Empty);
}

#[test]
fn fgd_strict_srs_allowlist_and_gml_attribute_preservation() {
    let curves_xml = br#"<?xml version="1.0" encoding="UTF-8"?>
<Dataset xmlns="http://fgd.gsi.go.jp/spec/2008/FGD_GMLSchema"
         xmlns:gml="http://www.opengis.net/gml/3.2">
  <gml:Curve gml:id="c_1" srsName="fguuid:jgd2011.bl">
    <gml:segments><gml:LineStringSegment><gml:posList>35.68 139.76 35.69 139.77</gml:posList></gml:LineStringSegment></gml:segments>
  </gml:Curve>
</Dataset>"#;

    let features_xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<Dataset xmlns="http://fgd.gsi.go.jp/spec/2008/FGD_GMLSchema"
         xmlns:gml="http://www.opengis.net/gml/3.2"
         xmlns:xlink="http://www.w3.org/1999/xlink">
  <BldA gml:id="K00001">
    <fid>fgoid-10-1</fid>
    <lfSpanFr gml:id="K00001-fr"><gml:timePosition>2016-05-01</gml:timePosition></lfSpanFr>
    <devDate gml:id="K00001-dev"><gml:TimeInstant><gml:timePosition>2024-04-01</gml:timePosition></gml:TimeInstant></devDate>
    <type>普通建物</type>
    <area><gml:Surface srsName="jpsuuid:jgd2024.bl"><gml:patches><gml:PolygonPatch><gml:exterior><gml:LinearRing>
      <gml:posList>35.68 139.76 35.68 139.77 35.69 139.77 35.68 139.76</gml:posList>
    </gml:LinearRing></gml:exterior></gml:PolygonPatch></gml:patches></gml:Surface></area>
  </BldA>
  <RdEdg gml:id="K00002">
    <loc><gml:OrientableCurve orientation="-"><gml:baseCurve xlink:href="curves.xml#c_1"/></gml:OrientableCurve></loc>
  </RdEdg>
</Dataset>"#
        .as_bytes();

    let opts = FgdGmlOptions::default()
        .with_allowed_srs_names([
            "fguuid:jgd2011.bl",
            "fguuid:jgd2024.bl",
            "jpsuuid:jgd2011.bl",
            "jpsuuid:jgd2024.bl",
        ])
        .with_validate_srs(true)
        .with_include_gml_attributes(true);

    let ds = merge_fgd_gml_files_with_options(
        &[("curves.xml", curves_xml), ("features.xml", features_xml)],
        &opts,
    )
    .expect("allowed srs + gml attributes");

    assert_eq!(ds.feature_counts_by_file.get("curves.xml"), Some(&0));
    assert_eq!(ds.feature_counts_by_file.get("features.xml"), Some(&2));
    assert_eq!(ds.features.len(), 2);

    let bld = &ds.features[0];
    assert_eq!(bld.source_file.as_deref(), Some("features.xml"));
    assert_eq!(
        bld.properties.get("gml:id").map(String::as_str),
        Some("K00001")
    );
    assert_eq!(
        bld.properties.get("srsName").map(String::as_str),
        Some("jpsuuid:jgd2024.bl")
    );
    assert_eq!(
        bld.properties.get("lfSpanFr").map(String::as_str),
        Some("2016-05-01")
    );
    assert_eq!(
        bld.properties.get("devDate").map(String::as_str),
        Some("2024-04-01")
    );
    assert_eq!(
        bld.properties.get("type").map(String::as_str),
        Some("普通建物")
    );

    let rd = &ds.features[1];
    assert_eq!(
        rd.properties.get("gml:id").map(String::as_str),
        Some("K00002")
    );
    assert_eq!(
        rd.properties.get("srsName").map(String::as_str),
        Some("fguuid:jgd2011.bl")
    );

    // Unlisted srsName must fail when allowed_srs_names is set.
    let strict_only_2011 = FgdGmlOptions::default().with_allowed_srs_names(["fguuid:jgd2011.bl"]);
    let err = merge_fgd_gml_files_with_options(
        &[("curves.xml", curves_xml), ("features.xml", features_xml)],
        &strict_only_2011,
    )
    .expect_err("unlisted srsName must fail");
    assert!(err.to_string().contains("allowed_srs_names"), "err={err}");

    // Missing srsName must fail when allowed_srs_names or validate_srs is set.
    let no_srs_xml = br#"<?xml version="1.0" encoding="UTF-8"?>
<Dataset xmlns="http://fgd.gsi.go.jp/spec/2008/FGD_GMLSchema" xmlns:gml="http://www.opengis.net/gml/3.2">
  <ElevPt gml:id="p1"><pos><gml:Point><gml:pos>35.0 139.0</gml:pos></gml:Point></pos></ElevPt>
</Dataset>"#;
    let err_missing = parse_fgd_gml_with_options(no_srs_xml, &strict_only_2011)
        .expect_err("missing srsName must fail with allowlist");
    assert!(
        err_missing.to_string().contains("missing srsName"),
        "err={err_missing}"
    );
}

#[test]
fn landxml_tin_surf_type_invalid_point_ids_collinear_faces_and_parsed() {
    let xml = br#"<?xml version="1.0" encoding="UTF-8"?>
<LandXML xmlns="http://www.landxml.org/schema/LandXML-1.2" version="1.2">
  <Surfaces name="DesignGroup">
    <Surface name="MainTin">
      <Definition surfType="TIN">
        <Pnts>
          <P id="1">0.0 0.0 10.0</P>
          <P id="2">10.0 0.0 10.0</P>
          <P id="3">0.0 10.0 12.0</P>
          <P id="4">5.0 0.0 10.0</P>
          <P id="5">0.0 0.0 10.0</P>
          <P id="6">2.0 4.0 6.0</P>
          <P id="7">4.0 8.0 12.0</P>
          <P id="8">6.0 12.0 18.0</P>
          <P>1.0 2.0 3.0</P>
          <P id="P_NON_INT">4.0 5.0 6.0</P>
        </Pnts>
        <Faces>
          <F>1 2 3</F>
          <F>1 4 2</F>
          <F>1 5 3</F>
          <F>6 7 8</F>
          <F i="1">1 2 3</F>
        </Faces>
      </Definition>
    </Surface>
    <Surface name="RasterGrid">
      <Definition surfType="grid">
        <Pnts>
          <P id="1">0.0 0.0 1.0</P>
        </Pnts>
      </Definition>
    </Surface>
  </Surfaces>
</LandXML>"#;

    // Default behavior still rejects missing/non-i64 <P id>.
    assert!(parse_landxml(xml).is_err());

    // Opt-in allow_invalid_point_ids counts missing/non-i64 <P id> into invalid_points,
    // exposes surf_type on every surface, and counts collinear/coincident triangles in invalid_faces.
    let opts_all = LandXmlOptions::default().with_allow_invalid_point_ids(true);
    let model_all =
        parse_landxml_with_options(xml, opts_all).expect("parse with invalid id opt-in");
    assert_eq!(model_all.surfaces.len(), 2);
    assert_eq!(model_all.surfaces[0].surf_type.as_deref(), Some("TIN"));
    assert_eq!(model_all.surfaces[1].surf_type.as_deref(), Some("grid"));

    let tin = &model_all.surfaces[0];
    assert_eq!(tin.vertices.len(), 8);
    assert_eq!(tin.invalid_points, 2);
    assert_eq!(tin.triangles.len(), 1); // only 1-2-3 is non-degenerate
    assert_eq!(tin.hidden_faces, 1);
    assert_eq!(tin.invalid_faces, 3); // 1-4-2 collinear, 1-5-3 coincident, 6-7-8 3D collinear

    // tin_surfaces_only filters out surfType="grid".
    let opts_tin_only = opts_all.with_tin_surfaces_only(true);
    let model_tin = parse_landxml_with_options(xml, opts_tin_only).expect("tin_surfaces_only");
    assert_eq!(model_tin.surfaces.len(), 1);
    assert_eq!(model_tin.surfaces[0].name, "MainTin");

    // Pre-parsed entry point avoids double XML parsing and produces an identical model.
    let prepared = PreparedXml::from_bytes(xml).expect("prepare");
    let parsed = prepared.parse(xml).expect("parse");
    let from_parsed = parse_landxml_parsed(&parsed, opts_tin_only).expect("parse_landxml_parsed");
    assert_eq!(from_parsed, model_tin);

    // Duplicate numeric <P id> still errors even when allow_invalid_point_ids is enabled.
    let dup_xml = br#"<?xml version="1.0" encoding="UTF-8"?>
<LandXML xmlns="http://www.landxml.org/schema/LandXML-1.2" version="1.2">
  <Surfaces>
    <Surface name="Dup">
      <Definition surfType="TIN">
        <Pnts>
          <P id="1">0.0 0.0 0.0</P>
          <P id="01">1.0 0.0 0.0</P>
        </Pnts>
      </Definition>
    </Surface>
  </Surfaces>
</LandXML>"#;
    let dup_err = parse_landxml_with_options(dup_xml, opts_all)
        .expect_err("duplicate numeric P id must still fail");
    assert!(dup_err.to_string().contains("duplicate"), "err={dup_err}");
}

#[test]
fn plateau_citygml_year_of_construction_descendant_fallback() {
    let xml = br#"<?xml version="1.0" encoding="UTF-8"?>
<core:CityModel xmlns:core="http://www.opengis.net/citygml/2.0"
                xmlns:bldg="http://www.opengis.net/citygml/building/2.0"
                xmlns:uro="https://www.geospatial.jp/iur/uro/2.0"
                xmlns:gml="http://www.opengis.net/gml">
  <core:cityObjectMember>
    <bldg:Building gml:id="bldg_nested_year">
      <uro:buildingDetailAttribute>
        <uro:BuildingDetailAttribute>
          <bldg:yearOfConstruction>1998</bldg:yearOfConstruction>
        </uro:BuildingDetailAttribute>
      </uro:buildingDetailAttribute>
    </bldg:Building>
  </core:cityObjectMember>
  <core:cityObjectMember>
    <bldg:Building gml:id="bldg_direct_year">
      <bldg:yearOfConstruction>2022</bldg:yearOfConstruction>
      <uro:buildingDetailAttribute>
        <uro:BuildingDetailAttribute>
          <bldg:yearOfConstruction>1990</bldg:yearOfConstruction>
        </uro:BuildingDetailAttribute>
      </uro:buildingDetailAttribute>
    </bldg:Building>
  </core:cityObjectMember>
</core:CityModel>"#;

    let model = parse_plateau_citygml(xml).expect("parse_plateau_citygml");
    assert_eq!(model.buildings.len(), 2);
    assert_eq!(model.buildings[0].year_of_construction, Some(1998));
    assert_eq!(model.buildings[1].year_of_construction, Some(2022));

    let doc = inspect(xml).expect("inspect plateau");
    let rows_text = doc
        .sections
        .iter()
        .flat_map(|s| s.rows.iter().flatten())
        .cloned()
        .collect::<Vec<_>>()
        .join(" ");
    assert!(rows_text.contains("1998"), "expected 1998 in {rows_text}");
    assert!(rows_text.contains("2022"), "expected 2022 in {rows_text}");
}
