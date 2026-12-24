// SPDX-License-Identifier: MIT OR Apache-2.0

#![cfg(feature = "jp-gov")]

mod common;

use sorane_xml::{
    DemMergeOptions, GeoGeometry, InspectOptions, JpPintInvoice, JpPintLine, JpPintParty,
    LandXmlAlignmentSegment, Locale, build_jp_pint_invoice_xml, formats::jp_pint,
    inspect_fhir_with_options, inspect_with_locale, merge_dem_tiles, merge_fgd_gml_files,
    parse_edinet_package_files, parse_etax_typed, parse_jp_pint_invoice, parse_landxml,
    parse_plateau_citygml, render_isometric_svg,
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
