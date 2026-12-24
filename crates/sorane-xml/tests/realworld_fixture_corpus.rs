// SPDX-License-Identifier: MIT OR Apache-2.0

#![cfg(feature = "jp-gov")]

use encoding_rs::SHIFT_JIS;
use sorane_xml::{
    DocKind, GovXmlError, XmlParseOptions, detect_kind, inspect, inspect_with_options,
};

fn fixture_bytes(name: &str) -> Vec<u8> {
    let path = format!(
        "{}/tests/realworld-fixtures/{name}",
        env!("CARGO_MANIFEST_DIR")
    );
    std::fs::read(&path).unwrap_or_else(|e| panic!("failed to read fixture {path}: {e}"))
}

fn meta_value<'a>(doc: &'a sorane_xml::GovDocument, label: &str) -> Option<&'a str> {
    doc.metadata
        .iter()
        .find(|kv| kv.label == label)
        .map(|kv| kv.value.as_str())
}

#[test]
fn all_realworld_fixtures_inspect_and_render_cleanly() {
    struct Case {
        file: &'static str,
        kind: DocKind,
        format_id: &'static str,
        expect_svg: bool,
    }

    let cases = [
        Case {
            file: "pmda_packins.xml",
            kind: DocKind::PmdaPackageInsert,
            format_id: "pmda-packins",
            expect_svg: false,
        },
        Case {
            file: "gsi_fgd_buildings.gml",
            kind: DocKind::GsiGml,
            format_id: "gsi-gml",
            expect_svg: true,
        },
        Case {
            file: "mlit_ksj_facility.gml",
            kind: DocKind::GsiGml,
            format_id: "gsi-gml",
            expect_svg: true,
        },
        Case {
            file: "plateau_citygml_bldg.gml",
            kind: DocKind::PlateauCityGml,
            format_id: "plateau-citygml",
            expect_svg: true,
        },
        Case {
            file: "jlandxml_road.landxml",
            kind: DocKind::LandXml,
            format_id: "landxml",
            expect_svg: true,
        },
        Case {
            file: "boring_log.xml",
            kind: DocKind::BoringLog,
            format_id: "boring-log",
            expect_svg: true,
        },
        Case {
            file: "kml_shelter.kml",
            kind: DocKind::GeoXml,
            format_id: "kml-gpx",
            expect_svg: true,
        },
        Case {
            file: "jma_cap_alert.xml",
            kind: DocKind::LAlertCommons,
            format_id: "l-alert-commons",
            expect_svg: true,
        },
        Case {
            file: "jma_disaster_atom.xml",
            kind: DocKind::JmaDisaster,
            format_id: "jma-disaster",
            expect_svg: false,
        },
        Case {
            file: "edinet_ixbrl_2013.xhtml",
            kind: DocKind::EdinetXbrl,
            format_id: "edinet-xbrl",
            expect_svg: false,
        },
        Case {
            file: "peppol_jp_pint_order.xml",
            kind: DocKind::JpPintInvoice,
            format_id: "jp-pint-invoice",
            expect_svg: false,
        },
        Case {
            file: "iso20022_pacs008.xml",
            kind: DocKind::Iso20022,
            format_id: "iso20022",
            expect_svg: false,
        },
    ];

    for case in cases {
        let bytes = fixture_bytes(case.file);
        assert_eq!(
            detect_kind(&bytes),
            Some(case.kind),
            "detect_kind({})",
            case.file
        );
        let doc = inspect(&bytes).unwrap_or_else(|e| panic!("inspect({}) failed: {e}", case.file));
        assert_eq!(doc.kind, case.kind, "kind mismatch for {}", case.file);
        assert_eq!(
            doc.format_id.as_deref(),
            Some(case.format_id),
            "format_id mismatch for {}",
            case.file
        );
        assert!(
            !doc.title.trim().is_empty(),
            "empty title for {}",
            case.file
        );
        assert!(
            !doc.sections.is_empty() || !doc.fields.is_empty(),
            "no sections or fields for {}",
            case.file
        );

        let md = doc.to_markdown();
        assert!(
            md.contains(&doc.title),
            "markdown missing title for {}",
            case.file
        );
        let html = doc.to_html();
        assert!(
            html.contains("sorane-gov-doc"),
            "html missing wrapper for {}",
            case.file
        );
        let printable = doc.to_printable_html();
        assert!(
            printable.starts_with("<!doctype html>") && printable.contains("@page"),
            "to_printable_html invalid for {}",
            case.file
        );
        let summary_svg = doc.to_summary_svg();
        assert!(
            summary_svg.contains("<svg") && summary_svg.contains("</svg>"),
            "summary SVG invalid for {}",
            case.file
        );
        assert!(
            summary_svg.contains(r#"text-rendering="geometricPrecision""#)
                && summary_svg.contains("BIZ UDPGothic")
                && !summary_svg.contains(r#"font-family="sans-serif""#),
            "summary SVG missing crisp CJK font stack for {}",
            case.file
        );

        if case.expect_svg {
            let svg = doc
                .preview_svg
                .as_deref()
                .unwrap_or_else(|| panic!("expected preview_svg for {}", case.file));
            assert!(
                svg.contains("<svg") && svg.contains("</svg>"),
                "invalid preview_svg for {}",
                case.file
            );
            assert!(
                svg.contains(r#"text-rendering="geometricPrecision""#)
                    && svg.contains("BIZ UDPGothic")
                    && !svg.contains(r#"font-family="sans-serif""#),
                "preview SVG missing crisp CJK font stack for {}",
                case.file
            );
            assert!(!svg.contains("NaN"), "NaN in SVG for {}", case.file);
            assert!(!svg.contains("inf"), "inf in SVG for {}", case.file);
        }

        // Format-specific deep assertions
        match case.file {
            "pmda_packins.xml" => {
                assert!(doc.sections.iter().any(|s| s.title == "改訂履歴"));
                let rev = doc.sections.iter().find(|s| s.title == "改訂履歴").unwrap();
                assert_eq!(rev.rows.len(), 2);
                let info = doc
                    .sections
                    .iter()
                    .find(|s| s.title == "品目・承認情報")
                    .unwrap();
                assert_eq!(info.rows.len(), 2);
                let clinical = doc
                    .sections
                    .iter()
                    .find(|s| s.title == "主要添付文書項目")
                    .unwrap();
                assert!(clinical.rows.iter().any(|r| r[0] == "22. 包装"));
            }
            "gsi_fgd_buildings.gml" => {
                let elev = meta_value(&doc, "標高範囲 (m)").expect("DEM elevation range");
                assert!(
                    elev.contains("12.40") && elev.contains("21.50") && !elev.contains("-9999"),
                    "unexpected elev range: {elev}"
                );
                let svg = doc.preview_svg.as_deref().unwrap();
                assert!(
                    svg.contains("<polygon")
                        && svg.contains("<polyline")
                        && svg.contains("<circle")
                );
            }
            "plateau_citygml_bldg.gml" => {
                let bldgs = doc
                    .sections
                    .iter()
                    .find(|s| s.title == "建築物一覧")
                    .unwrap();
                assert_eq!(bldgs.rows.len(), 2);
                assert!(bldgs.rows[0][5].contains("8400.0㎡"));
                assert!(bldgs.rows[0][5].contains("浸水深 1.2m"));
                let svg = doc.preview_svg.as_deref().unwrap();
                assert!(
                    svg.contains(" m</text>"),
                    "expected metric scale bar: {svg}"
                );
            }
            "jlandxml_road.landxml" => {
                let aligns = doc
                    .sections
                    .iter()
                    .find(|s| s.title == "線形 (Alignments) 一覧")
                    .unwrap();
                assert_eq!(aligns.rows[0][3], "1 / 1 / 1");
                let svg = doc.preview_svg.as_deref().unwrap();
                assert!(
                    svg.contains(" m</text>"),
                    "expected metric scale bar: {svg}"
                );
                assert!(svg.contains("<polygon") && svg.contains("<polyline"));
            }
            "boring_log.xml" => {
                let strata = doc
                    .sections
                    .iter()
                    .find(|s| s.title == "土質・地層区分")
                    .unwrap();
                assert_eq!(strata.rows.len(), 6);
                let spt = doc
                    .sections
                    .iter()
                    .find(|s| s.title == "標準貫入試験 (N値)")
                    .unwrap();
                assert!(spt.rows.len() >= 5);
            }
            "edinet_ixbrl_2013.xhtml" => {
                let facts = doc
                    .sections
                    .iter()
                    .find(|s| s.title == "財務・開示項目一覧")
                    .unwrap();
                assert!(
                    facts
                        .rows
                        .iter()
                        .any(|r| r[0] == "売上高" && r[1] == "2,400,000,000円"),
                    "rows: {:?}",
                    facts.rows
                );
                assert!(
                    facts
                        .rows
                        .iter()
                        .any(|r| r[0] == "営業利益" && r[1] == "-120,000,000円"),
                    "rows: {:?}",
                    facts.rows
                );
                assert!(
                    facts
                        .rows
                        .iter()
                        .any(|r| r[0] == "純資産" && r[1] == "(nil)"),
                    "rows: {:?}",
                    facts.rows
                );
            }
            "peppol_jp_pint_order.xml" => {
                let lines = doc.sections.iter().find(|s| s.title == "明細行").unwrap();
                assert_eq!(lines.rows.len(), 2);
            }
            "iso20022_pacs008.xml" => {
                let tx = doc
                    .sections
                    .iter()
                    .find(|s| s.title.contains("CdtTrfTxInf"))
                    .unwrap();
                assert_eq!(tx.rows.len(), 2);
                assert_eq!(tx.rows[0][2], "750,000円");
                assert_eq!(tx.rows[1][2], "125,000円");
            }
            _ => {}
        }
    }
}

#[test]
fn shift_jis_realworld_fixtures_parse_identically() {
    for name in ["boring_log.xml", "gsi_fgd_buildings.gml"] {
        let utf8_bytes = fixture_bytes(name);
        let utf8_doc = inspect(&utf8_bytes).expect("inspect UTF-8 fixture");
        let utf8_text = String::from_utf8(utf8_bytes).expect("valid UTF-8");
        let sjis_text = utf8_text.replacen(r#"encoding="UTF-8""#, r#"encoding="Shift_JIS""#, 1);
        let (sjis_bytes, _, had_errors) = SHIFT_JIS.encode(&sjis_text);
        assert!(
            !had_errors,
            "Shift_JIS encode had unmappable chars for {name}"
        );

        let sjis_doc = inspect(&sjis_bytes).expect("inspect Shift_JIS fixture");
        assert_eq!(sjis_doc.kind, utf8_doc.kind, "kind mismatch for {name}");
        assert_eq!(
            sjis_doc.format_id, utf8_doc.format_id,
            "format_id mismatch for {name}"
        );
        assert_eq!(sjis_doc.title, utf8_doc.title, "title mismatch for {name}");
        assert!(
            sjis_doc.preview_svg.is_some(),
            "missing preview_svg for Shift_JIS {name}"
        );
    }
}

#[test]
fn cross_format_misclassification_matrix() {
    let generic_gml = br#"<?xml version="1.0" encoding="UTF-8"?>
<gml:FeatureCollection xmlns:gml="http://www.opengis.net/gml/3.2">
  <gml:name>Generic Feature Collection</gml:name>
  <gml:featureMember><GenericPoint><gml:Point><gml:pos>35.0 139.0</gml:pos></gml:Point></GenericPoint></gml:featureMember>
</gml:FeatureCollection>"#;
    let g_kind = detect_kind(generic_gml);
    assert!(
        !matches!(
            g_kind,
            Some(DocKind::GsiGml | DocKind::PlateauCityGml | DocKind::MojCadastralMap)
        ),
        "generic GML misclassified as {g_kind:?}"
    );

    let generic_atom = br#"<?xml version="1.0" encoding="UTF-8"?>
<feed xmlns="http://www.w3.org/2005/Atom">
  <title>Tech Blog Feed</title>
  <id>https://example.org/feed.xml</id>
  <updated>2026-12-23T00:00:00Z</updated>
  <entry><title>Hello</title><id>urn:example:1</id><updated>2026-12-23T00:00:00Z</updated></entry>
</feed>"#;
    assert_ne!(detect_kind(generic_atom), Some(DocKind::JmaDisaster));

    let generic_xhtml = br#"<?xml version="1.0" encoding="UTF-8"?>
<html xmlns="http://www.w3.org/1999/xhtml">
  <head><title>Plain XHTML</title></head>
  <body><p>Hello world</p></body>
</html>"#;
    assert_ne!(detect_kind(generic_xhtml), Some(DocKind::EdinetXbrl));

    let landxml = fixture_bytes("jlandxml_road.landxml");
    assert_eq!(detect_kind(&landxml), Some(DocKind::LandXml));

    let citygml = fixture_bytes("plateau_citygml_bldg.gml");
    assert_eq!(detect_kind(&citygml), Some(DocKind::PlateauCityGml));

    let moj_map = r#"<?xml version="1.0" encoding="UTF-8"?>
<地図 xmlns="http://www.moj.go.jp/MINJI/tizu/v1">
  <地図名>登記所備付地図テスト</地図名>
  <座標系>公共座標9系</座標系>
  <主題属性><筆 id="H1"><地番>1-1</地番></筆></主題属性>
</地図>"#;
    assert_eq!(
        detect_kind(moj_map.as_bytes()),
        Some(DocKind::MojCadastralMap)
    );
}

#[test]
fn large_xml_options_boundaries_for_sorane_docs() {
    let base = String::from_utf8(fixture_bytes("gsi_fgd_buildings.gml")).expect("utf8 gml");

    let pad_4_5m = "a".repeat(4 * 1024 * 1024 + 512 * 1024);
    let gml_4_5m = base.replace("</Dataset>", &format!("<!-- {pad_4_5m} --></Dataset>"));
    let bytes_4_5m = gml_4_5m.as_bytes();
    assert!(bytes_4_5m.len() > 4 * 1024 * 1024 && bytes_4_5m.len() < 16 * 1024 * 1024);

    let ok_default = inspect(bytes_4_5m).expect("4.5 MiB should pass default 16 MiB limit");
    assert_eq!(ok_default.kind, DocKind::GsiGml);
    assert!(ok_default.preview_svg.is_some());

    let err_4m = inspect_with_options(
        bytes_4_5m,
        XmlParseOptions::default().with_max_bytes(4 * 1024 * 1024),
    );
    assert!(
        matches!(err_4m, Err(GovXmlError::SizeLimit(_))),
        "expected SizeLimit, got {err_4m:?}"
    );

    let pad_16_5m = "b".repeat(16 * 1024 * 1024 + 512 * 1024);
    let gml_16_5m = base.replace("</Dataset>", &format!("<!-- {pad_16_5m} --></Dataset>"));
    let bytes_16_5m = gml_16_5m.as_bytes();
    assert!(bytes_16_5m.len() > 16 * 1024 * 1024);

    let err_default = inspect(bytes_16_5m);
    assert!(
        matches!(err_default, Err(GovXmlError::SizeLimit(_))),
        "expected SizeLimit on default 16 MiB limit, got {err_default:?}"
    );

    let ok_32m = inspect_with_options(
        bytes_16_5m,
        XmlParseOptions::default().with_max_bytes(32 * 1024 * 1024),
    )
    .expect("16.5 MiB should pass 32 MiB XmlParseOptions");
    assert_eq!(ok_32m.kind, DocKind::GsiGml);
    assert!(ok_32m.preview_svg.is_some());
}

#[test]
fn malformed_and_degenerate_geometries_never_panic() {
    let inputs: &[&str] = &[
        // GML with NaN / inf / empty posList / extreme coords
        r#"<?xml version="1.0" encoding="UTF-8"?>
<Dataset xmlns="http://fgd.gsi.go.jp/spec/2008/FGD_GMLSchema" xmlns:gml="http://www.opengis.net/gml/3.2">
  <BldA gml:id="B1"><gml:posList>NaN inf -inf 1e300 -1e300</gml:posList></BldA>
  <BldA gml:id="B2"><gml:posList></gml:posList></BldA>
  <BldA gml:id="B3"><gml:posList>35.68 139.76</gml:posList></BldA>
</Dataset>"#,
        // CityGML with single point and invalid height
        r#"<?xml version="1.0" encoding="UTF-8"?>
<core:CityModel xmlns:core="http://www.opengis.net/citygml/2.0" xmlns:bldg="http://www.opengis.net/citygml/building/2.0" xmlns:gml="http://www.opengis.net/gml">
  <core:cityObjectMember><bldg:Building gml:id="b1"><bldg:measuredHeight>NaN</bldg:measuredHeight><bldg:lod0FootPrint><gml:posList>35.68 139.76 0</gml:posList></bldg:lod0FootPrint></bldg:Building></core:cityObjectMember>
</core:CityModel>"#,
        // LandXML with malformed coordinates and unclosed Curve
        r#"<?xml version="1.0" encoding="UTF-8"?>
<LandXML xmlns="http://www.landxml.org/schema/LandXML-1.2" version="1.2">
  <Alignments><Alignment name="Bad"><CoordGeom><Curve rot="cw"><Start>NaN 0</Start><End>inf 10</End></Curve></CoordGeom></Alignment></Alignments>
</LandXML>"#,
        // KML with single-point polygon & garbage coordinates
        r#"<?xml version="1.0" encoding="UTF-8"?>
<kml xmlns="http://www.opengis.net/kml/2.2"><Document><Placemark><Polygon><outerBoundaryIs><LinearRing><coordinates>abc,def 139.7,35.6</coordinates></LinearRing></outerBoundaryIs></Polygon></Placemark></Document></kml>"#,
        // CAP with malformed polygon
        r#"<?xml version="1.0" encoding="UTF-8"?>
<alert xmlns="urn:oasis:names:tc:emergency:cap:1.2"><info><event>破損テスト</event><area><polygon>NaN,inf 35.6,139.7</polygon></area></info></alert>"#,
        // Boring log with empty / non-numeric depths & N-values
        r#"<?xml version="1.0" encoding="UTF-8"?>
<ボーリング情報><標題情報><総掘進長>abc</総掘進長></標題情報><柱状図情報><工学的地質区分名><上端深度/><下端深度/></工学的地質区分名><標準貫入試験><開始深度>NaN</開始深度><合計打撃回数>?</合計打撃回数></標準貫入試験></柱状図情報></ボーリング情報>"#,
        // Unclosed XML tag
        r#"<?xml version="1.0" encoding="UTF-8"?><Dataset xmlns="http://fgd.gsi.go.jp/spec/2008/FGD_GMLSchema"><BldA>"#,
    ];

    for (idx, xml) in inputs.iter().enumerate() {
        if let Ok(doc) = inspect(xml.as_bytes())
            && let Some(svg) = doc.preview_svg.as_deref()
        {
            assert!(!svg.contains("NaN"), "case {idx} emitted NaN in SVG: {svg}");
            assert!(!svg.contains("inf"), "case {idx} emitted inf in SVG: {svg}");
        }
    }
}

#[cfg(feature = "zip")]
#[test]
fn zip_package_geospatial_preview_svg_propagation() {
    let fgd = fixture_bytes("gsi_fgd_buildings.gml");
    let kml = fixture_bytes("kml_shelter.kml");
    let zip_bytes = stored_zip_multi(&[("FG-GML-5339-35-SAMPLE.gml", &fgd), ("shelter.kml", &kml)]);
    let reg = sorane_xml::FormatRegistry::default_builtin();
    let doc = sorane_xml::inspect_zip_with_registry_and_options(
        &zip_bytes,
        reg,
        XmlParseOptions::default(),
    )
    .expect("inspect geospatial ZIP with registry and options");
    assert_eq!(doc.kind, DocKind::EgovPackage);
    let svg = doc
        .preview_svg
        .as_deref()
        .expect("expected propagated preview_svg from ZIP entry");
    assert!(svg.contains("<svg") && svg.contains("</svg>"));
}

#[cfg(feature = "zip")]
fn stored_zip_multi(entries: &[(&str, &[u8])]) -> Vec<u8> {
    fn crc32(data: &[u8]) -> u32 {
        let mut crc = 0xFFFF_FFFFu32;
        for &b in data {
            crc ^= u32::from(b);
            for _ in 0..8 {
                let mask = (crc & 1).wrapping_neg();
                crc = (crc >> 1) ^ (0xEDB8_8320 & mask);
            }
        }
        !crc
    }

    let mut out = Vec::new();
    let mut cd = Vec::new();
    for (name, body) in entries {
        let name_b = name.as_bytes();
        let crc = crc32(body);
        let len = body.len() as u32;
        let name_len = name_b.len() as u16;
        let local_offset = out.len() as u32;

        out.extend_from_slice(&0x0403_4b50u32.to_le_bytes());
        out.extend_from_slice(&20u16.to_le_bytes());
        out.extend_from_slice(&0x0800u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&crc.to_le_bytes());
        out.extend_from_slice(&len.to_le_bytes());
        out.extend_from_slice(&len.to_le_bytes());
        out.extend_from_slice(&name_len.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(name_b);
        out.extend_from_slice(body);

        cd.extend_from_slice(&0x0201_4b50u32.to_le_bytes());
        cd.extend_from_slice(&20u16.to_le_bytes());
        cd.extend_from_slice(&20u16.to_le_bytes());
        cd.extend_from_slice(&0x0800u16.to_le_bytes());
        cd.extend_from_slice(&0u16.to_le_bytes());
        cd.extend_from_slice(&0u16.to_le_bytes());
        cd.extend_from_slice(&0u16.to_le_bytes());
        cd.extend_from_slice(&crc.to_le_bytes());
        cd.extend_from_slice(&len.to_le_bytes());
        cd.extend_from_slice(&len.to_le_bytes());
        cd.extend_from_slice(&name_len.to_le_bytes());
        cd.extend_from_slice(&0u16.to_le_bytes());
        cd.extend_from_slice(&0u16.to_le_bytes());
        cd.extend_from_slice(&0u16.to_le_bytes());
        cd.extend_from_slice(&0u16.to_le_bytes());
        cd.extend_from_slice(&0u32.to_le_bytes());
        cd.extend_from_slice(&local_offset.to_le_bytes());
        cd.extend_from_slice(name_b);
    }

    let cd_offset = out.len() as u32;
    let cd_size = cd.len() as u32;
    let count = entries.len() as u16;
    out.extend_from_slice(&cd);
    out.extend_from_slice(&0x0605_4b50u32.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&count.to_le_bytes());
    out.extend_from_slice(&count.to_le_bytes());
    out.extend_from_slice(&cd_size.to_le_bytes());
    out.extend_from_slice(&cd_offset.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out
}
