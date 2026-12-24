// SPDX-License-Identifier: MIT OR Apache-2.0

#![cfg(feature = "jp-gov")]

use sorane_xml::{DocKind, detect_kind, inspect};

fn meta_value<'a>(doc: &'a sorane_xml::GovDocument, label: &str) -> Option<&'a str> {
    doc.metadata
        .iter()
        .find(|kv| kv.label == label)
        .map(|kv| kv.value.as_str())
}

#[test]
fn moj_map_supports_gm_point_ref_point_idref() {
    let xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<地図 xmlns="http://www.moj.go.jp/MINJI/tizu/v1" xmlns:zmn="http://www.moj.go.jp/MINJI/tizuzumen">
  <地図名>G空間センター公式形式サンプル</地図名>
  <座標系>公共座標9系</座標系>
  <空間属性>
    <zmn:GM_Point id="P1"><zmn:GM_Point.position><zmn:DirectPosition><zmn:X>-35000.0</zmn:X><zmn:Y>-10000.0</zmn:Y></zmn:DirectPosition></zmn:GM_Point.position></zmn:GM_Point>
    <zmn:GM_Point id="P2"><zmn:GM_Point.position><zmn:DirectPosition><zmn:X>-34990.0</zmn:X><zmn:Y>-10000.0</zmn:Y></zmn:DirectPosition></zmn:GM_Point.position></zmn:GM_Point>
    <zmn:GM_Point id="P3"><zmn:GM_Point.position><zmn:DirectPosition><zmn:X>-34990.0</zmn:X><zmn:Y>-9990.0</zmn:Y></zmn:DirectPosition></zmn:GM_Point.position></zmn:GM_Point>
    <zmn:GM_Point id="P4"><zmn:GM_Point.position><zmn:DirectPosition><zmn:X>-35000.0</zmn:X><zmn:Y>-9990.0</zmn:Y></zmn:DirectPosition></zmn:GM_Point.position></zmn:GM_Point>
    <zmn:GM_Curve id="C1">
      <zmn:GM_Curve.segment>
        <zmn:GM_LineString>
          <zmn:GM_LineString.controlPoint>
            <zmn:GM_PointArray.column><zmn:GM_PointRef.point idref="P1"/></zmn:GM_PointArray.column>
            <zmn:GM_PointArray.column><zmn:GM_PointRef.point idref="P2"/></zmn:GM_PointArray.column>
            <zmn:GM_PointArray.column><zmn:GM_PointRef.point idref="P3"/></zmn:GM_PointArray.column>
            <zmn:GM_PointArray.column><zmn:GM_PointRef.point idref="P4"/></zmn:GM_PointArray.column>
            <zmn:GM_PointArray.column><zmn:GM_PointRef.point idref="P1"/></zmn:GM_PointArray.column>
          </zmn:GM_LineString.controlPoint>
        </zmn:GM_LineString>
      </zmn:GM_Curve.segment>
    </zmn:GM_Curve>
    <zmn:GM_Surface id="S1">
      <zmn:GM_Surface.patch>
        <zmn:GM_Polygon>
          <zmn:GM_Polygon.boundary>
            <zmn:GM_SurfaceBoundary.exterior>
              <zmn:GM_Ring>
                <zmn:GM_CompositeCurve.generator idref="C1"/>
              </zmn:GM_Ring>
            </zmn:GM_SurfaceBoundary.exterior>
          </zmn:GM_Polygon.boundary>
        </zmn:GM_Polygon>
      </zmn:GM_Surface.patch>
    </zmn:GM_Surface>
  </空間属性>
  <主題属性>
    <筆 id="H1"><地番>100-1</地番><形状 idref="S1"/></筆>
  </主題属性>
</地図>"#;

    let doc = inspect(xml.as_bytes()).expect("inspect MOJ map with GM_PointRef.point");
    assert_eq!(doc.kind, DocKind::MojCadastralMap);
    let svg = doc
        .preview_svg
        .as_deref()
        .expect("expected preview_svg for GM_PointRef.point");
    assert!(
        svg.contains("<polygon"),
        "expected polygon in MOJ SVG: {svg}"
    );
}

#[test]
fn myna_medical_expense_supports_jushin_ym_shiharatta_and_total() {
    let xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<医療費通知情報>
  <医療費通知明細>
    <受診年月>2026-10</受診年月>
    <被保険者氏名>そらね 太郎</被保険者氏名>
    <医療機関等名称>そらね内科クリニック</医療機関等名称>
    <支払った医療費の額>3,200</支払った医療費の額>
  </医療費通知明細>
  <医療費通知明細>
    <受診年月>2026-11</受診年月>
    <被保険者氏名>そらね 太郎</被保険者氏名>
    <医療機関等名称>そらね調剤薬局</医療機関等名称>
    <支払った医療費の額>２２００円</支払った医療費の額>
  </医療費通知明細>
</医療費通知情報>"#;

    assert_eq!(
        detect_kind(xml.as_bytes()),
        Some(DocKind::MynaMedicalExpense)
    );
    let doc = inspect(xml.as_bytes()).expect("inspect MynaPortal medical expense XML");
    assert_eq!(doc.kind, DocKind::MynaMedicalExpense);
    assert_eq!(meta_value(&doc, "明細件数"), Some("2 件"));
    assert_eq!(meta_value(&doc, "合計支払医療費"), Some("5400 円"));
    let sec = doc
        .sections
        .iter()
        .find(|s| s.title == "医療費明細")
        .expect("医療費明細 table");
    assert_eq!(sec.rows.len(), 2);
    assert_eq!(sec.rows[0][0], "2026-10");
    assert_eq!(sec.rows[0][2], "そらね内科クリニック");
    assert_eq!(sec.rows[1][0], "2026-11");
}

#[test]
fn etax_and_eltax_strict_root_namespace_detection() {
    let valid_default =
        br#"<?xml version="1.0" encoding="UTF-8"?><DATA xmlns="http://xml.e-tax.nta.go.jp/XSD/kyotsu" VR="2.0"><IT/></DATA>"#;
    assert_eq!(detect_kind(valid_default), Some(DocKind::Etax));

    let valid_prefixed = br#"<?xml version="1.0" encoding="UTF-8"?><xtx:DATA xmlns:xtx="http://xml.e-tax.nta.go.jp/XSD/kyotsu" VR="2.0"><xtx:IT/></xtx:DATA>"#;
    assert_eq!(detect_kind(valid_prefixed), Some(DocKind::Etax));
    let prefixed_doc = inspect(valid_prefixed).expect("inspect prefixed e-Tax XML");
    assert_eq!(prefixed_doc.kind, DocKind::Etax);

    let unused_ns_decl = br#"<?xml version="1.0" encoding="UTF-8"?><Report xmlns:x="http://xml.e-tax.nta.go.jp/XSD/kyotsu"><Memo>unrelated</Memo></Report>"#;
    assert_ne!(detect_kind(unused_ns_decl), Some(DocKind::Etax));

    let url_in_text = br#"<?xml version="1.0" encoding="UTF-8"?><Note>See http://xml.e-tax.nta.go.jp/ for details.</Note>"#;
    assert_ne!(detect_kind(url_in_text), Some(DocKind::Etax));

    let wrong_default_ns = br#"<?xml version="1.0" encoding="UTF-8"?><DATA xmlns="https://example.invalid" xmlns:etax="http://xml.e-tax.nta.go.jp/XSD/kyotsu"><Item/></DATA>"#;
    assert_ne!(detect_kind(wrong_default_ns), Some(DocKind::Etax));

    let valid_eltax = br#"<?xml version="1.0" encoding="UTF-8"?><el:ELTAX xmlns:el="http://www.eltax.jp/schema/v1"><el:H1>ok</el:H1></el:ELTAX>"#;
    assert_eq!(detect_kind(valid_eltax), Some(DocKind::Eltax));

    let unused_eltax_ns = br#"<?xml version="1.0" encoding="UTF-8"?><Note xmlns:e="http://www.eltax.jp/schema/v1">unrelated</Note>"#;
    assert_ne!(detect_kind(unused_eltax_ns), Some(DocKind::Eltax));
}

#[test]
fn edinet_xbrl_and_ixbrl_preserve_qname_and_attributes() {
    let xbrl = r#"<?xml version="1.0" encoding="UTF-8"?>
<xbrli:xbrl xmlns:xbrli="http://www.xbrl.org/2003/instance"
            xmlns:iso4217="http://www.xbrl.org/2003/iso4217"
            xmlns:jpdei_cor="http://disclosure.edinet-fsa.go.jp/taxonomy/jpdei/2024-02-01/jpdei_cor"
            xmlns:jppfs_cor="http://disclosure.edinet-fsa.go.jp/taxonomy/jppfs/2024-02-01/jppfs_cor">
  <xbrli:context id="CurrentYearDuration">
    <xbrli:entity><xbrli:identifier scheme="http://disclosure.edinet-fsa.go.jp">E90001-000</xbrli:identifier></xbrli:entity>
    <xbrli:period><xbrli:startDate>2025-04-01</xbrli:startDate><xbrli:endDate>2026-03-31</xbrli:endDate></xbrli:period>
  </xbrli:context>
  <xbrli:unit id="JPY"><xbrli:measure>iso4217:JPY</xbrli:measure></xbrli:unit>
  <jpdei_cor:FilerNameInJapaneseDEI contextRef="CurrentYearDuration">株式会社テスト</jpdei_cor:FilerNameInJapaneseDEI>
  <jppfs_cor:NetSales contextRef="CurrentYearDuration" unitRef="JPY" decimals="-6">1250000000</jppfs_cor:NetSales>
</xbrli:xbrl>"#;

    let doc = inspect(xbrl.as_bytes()).expect("inspect standard XBRL");
    let facts = doc
        .sections
        .iter()
        .find(|s| s.title == "財務・開示項目一覧")
        .expect("facts table");
    assert_eq!(facts.headers[4], "要素名 (QName)");
    assert_eq!(facts.headers[5], "XBRL属性");
    assert_eq!(facts.rows[0][0], "売上高");
    assert_eq!(facts.rows[0][4], "jppfs_cor:NetSales");
    assert!(facts.rows[0][5].contains("contextRef=CurrentYearDuration"));
    assert!(facts.rows[0][5].contains("unitRef=JPY"));
    assert!(facts.rows[0][5].contains("decimals=-6"));

    let ixbrl = r#"<?xml version="1.0" encoding="UTF-8"?>
<html xmlns="http://www.w3.org/1999/xhtml"
      xmlns:ix="http://www.xbrl.org/2013/inlineXBRL"
      xmlns:ixt="http://www.xbrl.org/inlineXBRL/transformation/2015-02-26"
      xmlns:xbrli="http://www.xbrl.org/2003/instance"
      xmlns:iso4217="http://www.xbrl.org/2003/iso4217"
      xmlns:jpcrp_cor="http://disclosure.edinet-fsa.go.jp/taxonomy/jpcrp/2024-02-01/jpcrp_cor">
  <head><title>iXBRL QName Test</title></head>
  <body>
    <ix:header>
      <ix:resources>
        <xbrli:context id="CY"><xbrli:entity><xbrli:identifier scheme="http://disclosure.edinet-fsa.go.jp">E1</xbrli:identifier></xbrli:entity><xbrli:period><xbrli:startDate>2025-04-01</xbrli:startDate><xbrli:endDate>2026-03-31</xbrli:endDate></xbrli:period></xbrli:context>
        <xbrli:unit id="JPY"><xbrli:measure>iso4217:JPY</xbrli:measure></xbrli:unit>
      </ix:resources>
    </ix:header>
    <p><ix:nonFraction name="jpcrp_cor:NetSales" contextRef="CY" unitRef="JPY" scale="6" sign="-" format="ixt:numdotdecimal">120</ix:nonFraction></p>
    <ix:nonNumeric name="jpcrp_cor:AccountingPolicyTextBlock" contextRef="CY" continuedAt="c1">概要</ix:nonNumeric>
    <ix:continuation id="c1">続き</ix:continuation>
  </body>
</html>"#;

    let idoc = inspect(ixbrl.as_bytes()).expect("inspect iXBRL");
    let ifacts = idoc
        .sections
        .iter()
        .find(|s| s.title == "財務・開示項目一覧")
        .expect("iXBRL facts table");
    assert_eq!(ifacts.rows[0][0], "売上高");
    assert_eq!(ifacts.rows[0][4], "jpcrp_cor:NetSales");
    assert!(ifacts.rows[0][5].contains("contextRef=CY"));
    assert!(ifacts.rows[0][5].contains("unitRef=JPY"));
    assert!(ifacts.rows[0][5].contains("scale=6"));
    assert!(ifacts.rows[0][5].contains("sign=-"));
    assert!(ifacts.rows[0][5].contains("format=ixt:numdotdecimal"));
    assert!(ifacts.rows[1][5].contains("continuedAt=c1"));
}

#[cfg(feature = "signature-verification")]
#[test]
fn inspect_with_inspect_options_verifies_xml_and_populates_chain() {
    use sorane_xml::{InspectOptions, VerifyOptions, inspect_with_inspect_options};

    let dir = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/signature-fixtures/pki/");
    let xml = std::fs::read(format!("{dir}xades-bound.xml")).expect("read xades-bound.xml");
    let root = std::fs::read(format!("{dir}root.der")).expect("read root.der");
    let crl = std::fs::read(format!("{dir}root.crl")).expect("read root.crl");
    let ocsp = std::fs::read(format!("{dir}good.ocsp")).expect("read good.ocsp");
    let time: u64 = std::fs::read_to_string(format!("{dir}time.txt"))
        .expect("read time.txt")
        .trim()
        .parse()
        .expect("parse unix time");

    let verify = VerifyOptions::integrity_only()
        .with_verification_time(time)
        .with_trust_anchors(vec![root])
        .with_crls(vec![crl])
        .with_ocsp_responses(vec![ocsp])
        .with_require_revocation(true);
    let opts = InspectOptions::default().with_verify(verify);
    let doc = inspect_with_inspect_options(&xml, &opts).expect("inspect + verify XML");

    assert_eq!(doc.signatures.len(), 1);
    let sig = &doc.signatures[0];
    assert!(sig.verified);
    let v = sig
        .verification
        .as_ref()
        .expect("verification summary attached");
    assert!(v.integrity_matches);
    assert_eq!(v.signature_value_status, "match");
    assert_eq!(v.signer_trust, "path_validated");
    assert_eq!(v.path_status.as_deref(), Some("validated"));
    assert_eq!(v.revocation_status.as_deref(), Some("good"));
    assert_eq!(v.certificate_chain.len(), 3);
    assert!(doc.to_markdown().contains("検証一致"));
    assert!(doc.to_html().contains("検証一致"));
    assert!(!doc.to_html().contains("未検証"));

    // Built-in JP presets verify cryptographic integrity even when synthetic root is unknown.
    let preset_opts =
        InspectOptions::default().with_verify(VerifyOptions::with_all_jp_presets(time));
    let preset_doc =
        inspect_with_inspect_options(&xml, &preset_opts).expect("inspect + verify with JP presets");
    let pv = preset_doc.signatures[0].verification.as_ref().unwrap();
    assert!(pv.integrity_matches);
    assert_eq!(pv.signer_trust, "indeterminate");
    assert!(pv.matched_preset_id.is_none());

    // Tampered XML fails verification cleanly inside single inspect call.
    let tampered = String::from_utf8(xml).expect("utf8 signed xml").replacen(
        "</Title>",
        " (Tampered)</Title>",
        1,
    );
    let tampered_opts = InspectOptions::default().with_verify(VerifyOptions::integrity_only());
    let tampered_doc = inspect_with_inspect_options(tampered.as_bytes(), &tampered_opts)
        .expect("inspect tampered XML");
    let tv = tampered_doc.signatures[0]
        .verification
        .as_ref()
        .expect("tampered verification summary");
    assert!(!tv.integrity_matches);
    assert_eq!(tampered_doc.signatures[0].verified, tv.integrity_matches);
    assert!(!tampered_doc.signatures[0].verified);
}

#[cfg(all(feature = "signature-verification", feature = "zip"))]
#[test]
fn inspect_zip_with_inspect_options_verifies_egov_zip() {
    use sorane_xml::{InspectOptions, VerifyOptions, inspect_with_inspect_options};

    let cfg = std::fs::read(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/signature-fixtures/egov-configuration.xml"
    ))
    .expect("read egov-configuration.xml");
    let zip_bytes = stored_zip_multi(&[
        ("kousei.xml", &cfg),
        ("application.xml", b"<Application>Example</Application>\r\n"),
        ("添付.txt", b"Attachment\r\n"),
    ]);

    let opts = InspectOptions::default().with_verify(VerifyOptions::integrity_only());
    let doc = inspect_with_inspect_options(&zip_bytes, &opts).expect("inspect + verify ZIP");
    assert_eq!(doc.kind, DocKind::EgovPackage);
    assert!(!doc.signatures.is_empty());
    let sig = &doc.signatures[0];
    assert!(sig.verified);
    let v = sig.verification.as_ref().expect("ZIP verification summary");
    assert!(v.integrity_matches);
    assert_eq!(v.signature_value_status, "match");
}

#[cfg(all(feature = "signature-verification", feature = "zip"))]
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
