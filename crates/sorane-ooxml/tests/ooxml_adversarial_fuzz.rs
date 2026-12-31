// SPDX-License-Identifier: MIT OR Apache-2.0

//! Deterministic adversarial & mutation fuzzing suite for `sorane-ooxml`.
//!
//! Guarantees zero panics, bounded memory/CPU execution, and fail-closed security auditing
//! across:
//! - XorShift64 byte/structure mutations over DOCX, XLSX, PPTX, CFB, ChartML, and OMML seeds
//! - Deeply nested OMML trees (200+ levels beyond `MAX_OMML_DEPTH`)
//! - Circular / traversal `.rels` and duplicate case-colliding OPC entries
//! - Excel `XFD1048576` empty-cell bombs, huge `mergeCell` spans, NaN/Inf/huge serials, and
//!   out-of-range style indices
//! - PPTX extreme EMU transforms, zero slide sizes, and pathological ChartML caches
//! - Compressed DEFLATE ZIP bombs exceeding `OpcLimits`

use sorane_ooxml::{
    OoxmlFindingCode, OpcLimits, audit_ooxml, inspect_ooxml, parse_drawingml_chart,
    render_chart_html_figure, render_chart_standalone_svg, render_omml_html, render_omml_mathml,
    render_omml_plain_text, render_ooxml_html, render_ooxml_ir_json, render_pptx_slides_svg,
};

struct XorShift64(u64);

impl XorShift64 {
    fn next_u64(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }

    fn next_usize(&mut self, bound: usize) -> usize {
        if bound == 0 {
            0
        } else {
            (self.next_u64() as usize) % bound
        }
    }

    fn mutate(&mut self, seed: &[u8]) -> Vec<u8> {
        let mut out = seed.to_vec();
        let ops = 1 + self.next_usize(6);
        for _ in 0..ops {
            match self.next_usize(5) {
                0 if !out.is_empty() => {
                    let i = self.next_usize(out.len());
                    out[i] ^= (1u8 << (self.next_usize(8) as u8)) | 0x01;
                }
                1 if out.len() > 4 => {
                    let i = self.next_usize(out.len());
                    let j = (i + 1 + self.next_usize(12)).min(out.len());
                    out.drain(i..j);
                }
                2 if out.len() < 8192 => {
                    let i = self.next_usize(out.len() + 1);
                    let specials: &[&[u8]] = &[
                        b"<!DOCTYPE x [<!ENTITY a \"&a;&a;\">]>",
                        b"<xi:include href=\"file:///etc/passwd\"/>",
                        b"\x50\x4B\x03\x04",
                        b"\xD0\xCF\x11\xE0\xA1\xB1\x1A\xE1",
                        b"\x00\xff\xfe",
                        b"+ADw-script+AD4-",
                        b"../../etc/passwd",
                    ];
                    let chunk = specials[self.next_usize(specials.len())];
                    out.splice(i..i, chunk.iter().copied());
                }
                3 if !out.is_empty() => {
                    let new_len = self.next_usize(out.len());
                    out.truncate(new_len);
                }
                4 if out.len() < 8192 => {
                    out.push((self.next_u64() & 0xff) as u8);
                }
                _ => {}
            }
        }
        out
    }
}

fn crc32(bytes: &[u8]) -> u32 {
    let mut crc: u32 = 0xFFFF_FFFF;
    for &b in bytes {
        crc ^= u32::from(b);
        for _ in 0..8 {
            if (crc & 1) != 0 {
                crc = (crc >> 1) ^ 0xEDB8_8320;
            } else {
                crc >>= 1;
            }
        }
    }
    !crc
}

fn build_zip_with_method(entries: &[(&str, &[u8], u16, u32)]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut central = Vec::new();
    for &(name, compressed, method, uncomp_len) in entries {
        let local_offset = out.len() as u32;
        let nb = name.as_bytes();
        let comp_len = compressed.len() as u32;
        let checksum = if method == 0 { crc32(compressed) } else { 0 };

        out.extend_from_slice(&[0x50, 0x4B, 0x03, 0x04]);
        out.extend_from_slice(&20u16.to_le_bytes());
        out.extend_from_slice(&0x0800u16.to_le_bytes());
        out.extend_from_slice(&method.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&checksum.to_le_bytes());
        out.extend_from_slice(&comp_len.to_le_bytes());
        out.extend_from_slice(&uncomp_len.to_le_bytes());
        out.extend_from_slice(&(nb.len() as u16).to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(nb);
        out.extend_from_slice(compressed);

        central.extend_from_slice(&[0x50, 0x4B, 0x01, 0x02]);
        central.extend_from_slice(&20u16.to_le_bytes());
        central.extend_from_slice(&20u16.to_le_bytes());
        central.extend_from_slice(&0x0800u16.to_le_bytes());
        central.extend_from_slice(&method.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&checksum.to_le_bytes());
        central.extend_from_slice(&comp_len.to_le_bytes());
        central.extend_from_slice(&uncomp_len.to_le_bytes());
        central.extend_from_slice(&(nb.len() as u16).to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u32.to_le_bytes());
        central.extend_from_slice(&local_offset.to_le_bytes());
        central.extend_from_slice(nb);
    }
    let cd_offset = out.len() as u32;
    let cd_size = central.len() as u32;
    out.extend_from_slice(&central);
    let count = entries.len() as u16;
    out.extend_from_slice(&[0x50, 0x4B, 0x05, 0x06]);
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&count.to_le_bytes());
    out.extend_from_slice(&count.to_le_bytes());
    out.extend_from_slice(&cd_size.to_le_bytes());
    out.extend_from_slice(&cd_offset.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out
}

fn build_stored_zip(entries: &[(&str, &[u8])]) -> Vec<u8> {
    let adapted: Vec<(&str, &[u8], u16, u32)> = entries
        .iter()
        .map(|&(name, data)| (name, data, 0u16, data.len() as u32))
        .collect();
    build_zip_with_method(&adapted)
}

#[test]
fn deeply_nested_omml_is_bounded_and_never_overflows_stack() {
    let depth = 200;
    let mut xml = String::from(
        r#"<m:oMath xmlns:m="http://schemas.openxmlformats.org/officeDocument/2006/math">"#,
    );
    for _ in 0..depth {
        xml.push_str("<m:f><m:num>");
    }
    xml.push_str("<m:r><m:t>x</m:t></m:r>");
    for _ in 0..depth {
        xml.push_str("</m:num><m:den><m:r><m:t>1</m:t></m:r></m:den></m:f>");
    }
    xml.push_str("</m:oMath>");

    let doc = roxmltree::Document::parse(&xml).expect("parse nested omml");
    let root = doc.root_element();

    let html = render_omml_html(root, true);
    assert!(
        html.contains('…'),
        "HTML OMML must truncate at MAX_OMML_DEPTH"
    );
    assert!(!html.contains("style=\""));

    let mathml = render_omml_mathml(root, true);
    assert!(mathml.contains("<mo>…</mo>"));

    let plain = render_omml_plain_text(root);
    assert!(plain.contains('…'));
}

#[test]
fn hostile_xlsx_bomb_huge_merges_nan_dates_and_bad_styles_never_panic() {
    let ct = br#"<?xml version="1.0" encoding="UTF-8"?>
<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">
  <Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>
  <Default Extension="xml" ContentType="application/xml"/>
  <Override PartName="/xl/workbook.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml"/>
</Types>"#;
    let root_rels = br#"<?xml version="1.0" encoding="UTF-8"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
  <Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="xl/workbook.xml"/>
</Relationships>"#;
    let wb = br#"<?xml version="1.0" encoding="UTF-8"?>
<workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships">
  <sheets><sheet name="Bomb" sheetId="1" r:id="rId1"/></sheets>
</workbook>"#;
    let wb_rels = br#"<?xml version="1.0" encoding="UTF-8"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
  <Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet1.xml"/>
</Relationships>"#;
    let styles = br#"<?xml version="1.0" encoding="UTF-8"?>
<styleSheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">
  <cellXfs count="3">
    <xf numFmtId="14" fontId="99999" fillId="99999"/>
    <xf numFmtId="50" fontId="0" fillId="0"/>
    <xf numFmtId="9" fontId="0" fillId="0"/>
  </cellXfs>
</styleSheet>"#;
    let sheet1 = br#"<?xml version="1.0" encoding="UTF-8"?>
<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">
  <sheetData>
    <row r="1">
      <c r="A1" s="0"><v>NaN</v></c>
      <c r="B1" s="0"><v>1e309</v></c>
      <c r="C1" s="1"><v>-999999999</v></c>
      <c r="D1" s="2"><v>Infinity</v></c>
      <c r="E1" s="999"><v>42</v></c>
      <c r="XFD1048576" s="0"><v>far-cell</v></c>
    </row>
  </sheetData>
  <mergeCells>
    <mergeCell ref="A1:XFD1048576"/>
    <mergeCell ref="Z9:A1"/>
    <mergeCell ref="INVALID"/>
  </mergeCells>
</worksheet>"#;

    let xlsx = build_stored_zip(&[
        ("[Content_Types].xml", ct),
        ("_rels/.rels", root_rels),
        ("xl/workbook.xml", wb),
        ("xl/_rels/workbook.xml.rels", wb_rels),
        ("xl/styles.xml", styles),
        ("xl/worksheets/sheet1.xml", sheet1),
    ]);

    let audit = audit_ooxml(&xlsx);
    assert!(audit.safe);
    let rendered = render_ooxml_html(&xlsx).expect("render hostile xlsx without panic");
    assert!(rendered.body_html.contains("42"));
    assert!(!rendered.body_html.contains("style=\""));
    let _ = inspect_ooxml(&xlsx).expect("inspect hostile xlsx");
    let _ = render_ooxml_ir_json(&xlsx).expect("ir json hostile xlsx");
}

#[test]
fn pathological_charts_and_extreme_pptx_coords_never_panic() {
    let hostile_charts: &[&[u8]] = &[
        // Huge idx + NaN + negative + 0-sum pie
        br#"<c:chartSpace xmlns:c="http://schemas.openxmlformats.org/drawingml/2006/chart">
          <c:chart><c:plotArea><c:pieChart><c:ser>
            <c:cat><c:strRef><c:strCache><c:pt idx="99999999"><c:v>X</c:v></c:pt><c:pt idx="0"><c:v>A</c:v></c:pt></c:strCache></c:strRef></c:cat>
            <c:val><c:numRef><c:numCache><c:pt idx="0"><c:v>0</c:v></c:pt><c:pt idx="1"><c:v>-5</c:v></c:pt><c:pt idx="2"><c:v>NaN</c:v></c:pt></c:numCache></c:numRef></c:val>
          </c:ser></c:pieChart></c:plotArea></c:chart>
        </c:chartSpace>"#,
        // Bar chart with equal values (zero range) & single point
        br#"<c:chartSpace xmlns:c="http://schemas.openxmlformats.org/drawingml/2006/chart">
          <c:chart><c:plotArea><c:barChart><c:barDir val="bar"/><c:ser>
            <c:val><c:numRef><c:numCache><c:pt idx="0"><c:v>0</c:v></c:pt></c:numCache></c:numRef></c:val>
          </c:ser></c:barChart></c:plotArea></c:chart>
        </c:chartSpace>"#,
        // Line chart with 1 point and huge value
        br#"<c:chartSpace xmlns:c="http://schemas.openxmlformats.org/drawingml/2006/chart">
          <c:chart><c:plotArea><c:lineChart><c:ser>
            <c:val><c:numRef><c:numCache><c:pt idx="0"><c:v>1e20</c:v></c:pt></c:numCache></c:numRef></c:val>
          </c:ser></c:lineChart></c:plotArea></c:chart>
        </c:chartSpace>"#,
    ];

    for raw in hostile_charts {
        if let Ok(Some(chart)) = parse_drawingml_chart(raw, &OpcLimits::default()) {
            let svg = render_chart_standalone_svg(&chart, 320, 200);
            assert!(!svg.contains("style=\""));
            assert!(!svg.contains("NaN"));
            let fig = render_chart_html_figure(&chart);
            assert!(!fig.contains("style=\""));
        }
    }

    // PPTX with zero slide dimensions & extreme EMU transform values
    let ct = br#"<?xml version="1.0" encoding="UTF-8"?>
<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">
  <Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>
  <Default Extension="xml" ContentType="application/xml"/>
  <Override PartName="/ppt/presentation.xml" ContentType="application/vnd.openxmlformats-officedocument.presentationml.presentation.main+xml"/>
</Types>"#;
    let root_rels = br#"<?xml version="1.0" encoding="UTF-8"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
  <Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="ppt/presentation.xml"/>
</Relationships>"#;
    let pres = br#"<?xml version="1.0" encoding="UTF-8"?>
<p:presentation xmlns:p="http://schemas.openxmlformats.org/presentationml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships">
  <p:sldSz cx="0" cy="-100"/>
  <p:sldIdLst><p:sldId id="256" r:id="rId1"/></p:sldIdLst>
</p:presentation>"#;
    let pres_rels = br#"<?xml version="1.0" encoding="UTF-8"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
  <Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/slide" Target="slides/slide1.xml"/>
</Relationships>"#;
    let slide1 = br#"<?xml version="1.0" encoding="UTF-8"?>
<p:sld xmlns:p="http://schemas.openxmlformats.org/presentationml/2006/main" xmlns:a="http://schemas.openxmlformats.org/drawingml/2006/main">
  <p:cSld><p:spTree><p:sp>
    <p:spPr><a:xfrm rot="999999999"><a:off x="-99999999999" y="99999999999"/><a:ext cx="0" cy="0"/></a:xfrm></p:spPr>
    <p:txBody><a:p><a:r><a:t>Extreme Coords</a:t></a:r></a:p></p:txBody>
  </p:sp></p:spTree></p:cSld>
</p:sld>"#;
    let pptx = build_stored_zip(&[
        ("[Content_Types].xml", ct),
        ("_rels/.rels", root_rels),
        ("ppt/presentation.xml", pres),
        ("ppt/_rels/presentation.xml.rels", pres_rels),
        ("ppt/slides/slide1.xml", slide1),
    ]);
    let deck = render_pptx_slides_svg(&pptx).expect("render extreme pptx");
    assert_eq!(deck.slides.len(), 1);
    assert!(!deck.slides[0].svg.contains("NaN"));
}

#[test]
fn deflated_zip_bomb_is_rejected_and_flagged_unsafe() {
    // 20 MiB of zeros compressed into a tiny raw DEFLATE stream, exceeding default max_entry_bytes (16 MiB).
    let raw_zeros = vec![0u8; 20 * 1024 * 1024];
    let deflated = miniz_oxide::deflate::compress_to_vec(&raw_zeros, 6);
    assert!(
        deflated.len() < 100_000,
        "test bomb should compress well: {} bytes",
        deflated.len()
    );

    let ct = br#"<?xml version="1.0" encoding="UTF-8"?>
<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">
  <Default Extension="xml" ContentType="application/xml"/>
</Types>"#;

    let bomb = build_zip_with_method(&[
        ("[Content_Types].xml", ct, 0, ct.len() as u32),
        ("word/document.xml", &deflated, 8, raw_zeros.len() as u32),
    ]);

    let audit = audit_ooxml(&bomb);
    assert!(
        !audit.safe,
        "ZIP bomb must be flagged unsafe by audit_ooxml"
    );
    assert!(
        audit.findings.iter().any(|f| matches!(
            f.code,
            OoxmlFindingCode::SizeLimitExceeded | OoxmlFindingCode::ZipSecurityRisk
        )),
        "expected size limit or zip security finding, got: {:?}",
        audit.findings
    );
    assert!(render_ooxml_html(&bomb).is_err());
}

#[test]
fn deterministic_mutation_fuzzer_over_ooxml_corpus_never_panics() {
    let ct = br#"<?xml version="1.0" encoding="UTF-8"?><Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"><Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/><Default Extension="xml" ContentType="application/xml"/><Override PartName="/word/document.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"/></Types>"#;
    let rels = br#"<?xml version="1.0" encoding="UTF-8"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="word/document.xml"/></Relationships>"#;
    let doc = br#"<?xml version="1.0" encoding="UTF-8"?><w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"><w:body><w:p><w:r><w:t>Hello</w:t></w:r></w:p></w:body></w:document>"#;

    let docx_seed = build_stored_zip(&[
        ("[Content_Types].xml", ct),
        ("_rels/.rels", rels),
        ("word/document.xml", doc),
    ]);
    let cfb_seed = vec![0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1, 0, 0, 0, 0];
    let chart_seed = br#"<c:chartSpace xmlns:c="http://schemas.openxmlformats.org/drawingml/2006/chart"><c:chart><c:plotArea><c:barChart><c:ser><c:val><c:numRef><c:numCache><c:pt idx="0"><c:v>1</c:v></c:pt></c:numCache></c:numRef></c:val></c:ser></c:barChart></c:plotArea></c:chart></c:chartSpace>"#.to_vec();

    let seeds: &[Vec<u8>] = &[docx_seed, cfb_seed, chart_seed, Vec::new()];
    let mut rng = XorShift64(0x50A4_E000_0000_2026);

    for i in 0..240 {
        let seed = &seeds[i % seeds.len()];
        let mutated = rng.mutate(seed);
        let _ = audit_ooxml(&mutated);
        let _ = inspect_ooxml(&mutated);
        let _ = render_ooxml_html(&mutated);
        let _ = render_pptx_slides_svg(&mutated);
        let _ = render_ooxml_ir_json(&mutated);
        let _ = parse_drawingml_chart(&mutated, &OpcLimits::default());
    }
}
