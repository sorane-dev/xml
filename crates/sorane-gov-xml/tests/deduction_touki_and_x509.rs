// SPDX-License-Identifier: MIT OR Apache-2.0

#[cfg(all(feature = "xslt", feature = "zip"))]
mod common;

use sorane_gov_xml::{
    DocKind, detect_kind, inspect,
    x509::{MAX_CERT_DER_BYTES, parse_x509_base64, parse_x509_der},
};

fn encode_base64(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = chunk[0];
        let b1 = chunk.get(1).copied().unwrap_or(0);
        let b2 = chunk.get(2).copied().unwrap_or(0);
        out.push(TABLE[(b0 >> 2) as usize] as char);
        out.push(TABLE[(((b0 & 0x03) << 4) | (b1 >> 4)) as usize] as char);
        if chunk.len() > 1 {
            out.push(TABLE[(((b1 & 0x0F) << 2) | (b2 >> 6)) as usize] as char);
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(TABLE[(b2 & 0x3F) as usize] as char);
        } else {
            out.push('=');
        }
    }
    out
}

// Minimal ASN.1 DER encoder helpers for constructing deterministic synthetic X.509 certificates.
fn der_len(len: usize) -> Vec<u8> {
    if len < 0x80 {
        vec![len as u8]
    } else if len <= 0xFF {
        vec![0x81, len as u8]
    } else if len <= 0xFFFF {
        let bytes = (len as u16).to_be_bytes();
        vec![0x82, bytes[0], bytes[1]]
    } else {
        panic!("DER length too large for test helper: {len}");
    }
}

fn der_tlv(tag: u8, value: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(1 + 3 + value.len());
    out.push(tag);
    out.extend_from_slice(&der_len(value.len()));
    out.extend_from_slice(value);
    out
}

fn der_seq(items: &[Vec<u8>]) -> Vec<u8> {
    let mut body = Vec::new();
    for item in items {
        body.extend_from_slice(item);
    }
    der_tlv(0x30, &body)
}

fn der_set(items: &[Vec<u8>]) -> Vec<u8> {
    let mut body = Vec::new();
    for item in items {
        body.extend_from_slice(item);
    }
    der_tlv(0x31, &body)
}

fn der_oid(encoded: &[u8]) -> Vec<u8> {
    der_tlv(0x06, encoded)
}

fn der_utf8(s: &str) -> Vec<u8> {
    der_tlv(0x0C, s.as_bytes())
}

fn der_bmp_string(s: &str) -> Vec<u8> {
    let mut body = Vec::with_capacity(s.len() * 2);
    for unit in s.encode_utf16() {
        body.extend_from_slice(&unit.to_be_bytes());
    }
    der_tlv(0x1E, &body)
}

fn der_rdn(oid: &[u8], value: Vec<u8>) -> Vec<u8> {
    der_set(&[der_seq(&[der_oid(oid), value])])
}

fn der_name(rdns: Vec<Vec<u8>>) -> Vec<u8> {
    der_seq(&rdns)
}

// OIDs
const OID_CN: &[u8] = &[0x55, 0x04, 0x03];
const OID_C: &[u8] = &[0x55, 0x04, 0x06];
const OID_O: &[u8] = &[0x55, 0x04, 0x0A];
const OID_OU: &[u8] = &[0x55, 0x04, 0x0B];
const OID_SHA256_WITH_RSA: &[u8] = &[0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x0B];

fn build_synthetic_x509_der(
    serial: &[u8],
    issuer_rdns: Vec<Vec<u8>>,
    subject_rdns: Vec<Vec<u8>>,
    not_before: Vec<u8>,
    not_after: Vec<u8>,
) -> Vec<u8> {
    let version = der_tlv(0xA0, &der_tlv(0x02, &[2])); // v3
    let serial_tlv = der_tlv(0x02, serial);
    let sig_alg = der_seq(&[der_oid(OID_SHA256_WITH_RSA), der_tlv(0x05, &[])]);
    let issuer = der_name(issuer_rdns);
    let validity = der_seq(&[not_before, not_after]);
    let subject = der_name(subject_rdns);
    // Minimal dummy SPKI: SEQUENCE { AlgorithmIdentifier, BIT STRING }
    let spki = der_seq(&[sig_alg.clone(), der_tlv(0x03, &[0x00, 0x01, 0x02, 0x03])]);
    let tbs = der_seq(&[
        version,
        serial_tlv,
        sig_alg.clone(),
        issuer,
        validity,
        subject,
        spki,
    ]);
    let sig_val = der_tlv(0x03, &[0x00, 0xDE, 0xAD, 0xBE, 0xEF]);
    der_seq(&[tbs, sig_alg, sig_val])
}

fn moj_cert_der() -> Vec<u8> {
    build_synthetic_x509_der(
        &[0x01, 0x23, 0x45, 0x67, 0x89, 0xAB],
        vec![
            der_rdn(OID_C, der_tlv(0x13, b"JP")),
            der_rdn(OID_O, der_utf8("Japanese Government")),
            der_rdn(OID_OU, der_utf8("Ministry of Justice")),
            der_rdn(OID_CN, der_utf8("Commercial Registration CA")),
        ],
        vec![
            der_rdn(OID_C, der_tlv(0x13, b"JP")),
            der_rdn(OID_O, der_utf8("Japanese Government")),
            der_rdn(OID_CN, der_bmp_string("東京法務局 登記官")),
        ],
        der_tlv(0x17, b"240101000000Z"),
        der_tlv(0x18, b"20341231235959Z"),
    )
}

fn jpki_cert_der() -> Vec<u8> {
    build_synthetic_x509_der(
        &[0x00, 0xAB, 0xCD, 0xEF],
        vec![
            der_rdn(OID_C, der_tlv(0x13, b"JP")),
            der_rdn(OID_O, der_bmp_string("地方公共団体情報システム機構")),
            der_rdn(OID_CN, der_utf8("JPKI User Certificate CA")),
        ],
        vec![
            der_rdn(OID_C, der_tlv(0x13, b"JP")),
            der_rdn(OID_CN, der_utf8("山田 太郎")),
        ],
        der_tlv(0x17, b"250401000000Z"),
        der_tlv(0x17, b"300331235959Z"),
    )
}

#[test]
fn x509_parses_moj_bmpstring_and_jpki_metadata() {
    let moj_der = moj_cert_der();
    let moj = parse_x509_der(&moj_der).expect("parse MOJ DER");
    assert_eq!(moj.serial_number.as_deref(), Some("01:23:45:67:89:AB"));
    assert_eq!(moj.subject_cn.as_deref(), Some("東京法務局 登記官"));
    assert_eq!(moj.subject_org.as_deref(), Some("Japanese Government"));
    assert_eq!(moj.issuer_cn.as_deref(), Some("Commercial Registration CA"));
    assert_eq!(
        moj.authority_hint.as_deref(),
        Some("法務省 登記官 / 商業登記認証局")
    );
    assert_eq!(moj.not_before.as_deref(), Some("2024-01-01T00:00:00Z"));
    assert_eq!(moj.not_after.as_deref(), Some("2034-12-31T23:59:59Z"));
    assert_eq!(
        moj.signature_algorithm.as_deref(),
        Some("sha256WithRSAEncryption")
    );

    // Base64 with line breaks / whitespace
    let b64 = encode_base64(&moj_der);
    let wrapped = format!("\n  {}\n  {}\n", &b64[..40], &b64[40..]);
    let parsed_b64 = parse_x509_base64(&wrapped).expect("parse wrapped base64");
    assert_eq!(parsed_b64, moj);

    let jpki = parse_x509_der(&jpki_cert_der()).expect("parse JPKI DER");
    assert_eq!(
        jpki.issuer_org.as_deref(),
        Some("地方公共団体情報システム機構")
    );
    assert_eq!(
        jpki.authority_hint.as_deref(),
        Some("公的個人認証サービス (JPKI)")
    );
    assert_eq!(jpki.subject_cn.as_deref(), Some("山田 太郎"));
    assert_eq!(jpki.serial_number.as_deref(), Some("AB:CD:EF"));
}

#[test]
fn x509_rejects_malformed_and_oversized_inputs() {
    assert!(parse_x509_der(&[]).is_none());
    assert!(parse_x509_der(&[0x30, 0x10, 0x01, 0x02]).is_none());
    assert!(parse_x509_der(&vec![0x30; MAX_CERT_DER_BYTES + 1]).is_none());
    assert!(parse_x509_base64("!!!not-base64!!!").is_none());
    let huge_b64 = "A".repeat((MAX_CERT_DER_BYTES / 3 + 10) * 4);
    assert!(parse_x509_base64(&huge_b64).is_none());
}

#[test]
fn teg800_life_insurance_deduction_cert_detected_before_etax() {
    let cert_b64 = encode_base64(&moj_cert_der());
    let xml = format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<?xml-stylesheet type="text/xsl" href="CMTEG800-001.xsl"?>
<TEG800 xmlns="http://xml.e-tax.nta.go.jp/XSD/kyotsu" xmlns:gen="http://xml.e-tax.nta.go.jp/XSD/general" VR="1.0">
  <shoumeisyoNo>LIFE-2026-0001</shoumeisyoNo>
  <koufuDate><gen:era>5</gen:era><gen:yy>8</gen:yy><gen:mm>10</gen:mm><gen:dd>25</gen:dd></koufuDate>
  <shimei>テスト 太郎</shimei>
  <kikanNM>サンプル生命保険株式会社</kikanNM>
  <koujoGaku>120000</koujoGaku>
  <Meisai>
    <Item>
      <Shurui>一般生命保険</Shurui>
      <ShiharaiGaku>80000</ShiharaiGaku>
    </Item>
    <Item>
      <Shurui>介護医療保険</Shurui>
      <ShiharaiGaku>40000</ShiharaiGaku>
    </Item>
  </Meisai>
  <Signature xmlns="http://www.w3.org/2000/09/xmldsig#">
    <SignedInfo>
      <CanonicalizationMethod Algorithm="http://www.w3.org/TR/2001/REC-xml-c14n-20010315"/>
      <SignatureMethod Algorithm="http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"/>
      <Reference URI=""><DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"/></Reference>
    </SignedInfo>
    <KeyInfo><X509Data><X509Certificate>{cert_b64}</X509Certificate></X509Data></KeyInfo>
  </Signature>
</TEG800>"#
    );

    assert_eq!(detect_kind(xml.as_bytes()), Some(DocKind::TaxDeductionCert));
    let doc = inspect(xml.as_bytes()).expect("inspect TEG800");
    assert_eq!(doc.kind, DocKind::TaxDeductionCert);
    assert!(doc.title.contains("生命保険料控除証明書"));
    assert_eq!(doc.stylesheet_href.as_deref(), Some("CMTEG800-001.xsl"));

    assert!(
        doc.metadata
            .iter()
            .any(|kv| kv.label == "発行日" && kv.value == "令和8年10月25日")
    );
    assert!(
        doc.metadata
            .iter()
            .any(|kv| kv.label == "証明金額・控除額" && kv.value == "120,000円")
    );

    let detail = doc
        .sections
        .iter()
        .find(|s| s.title == "控除証明明細")
        .expect("repeating detail table");
    assert_eq!(detail.rows.len(), 2);

    let sig = &doc.signatures[0];
    assert!(sig.has_x509_certificate);
    let cert = sig.x509_cert.as_ref().expect("parsed X.509 cert");
    assert_eq!(cert.subject_cn.as_deref(), Some("東京法務局 登記官"));

    let md = doc.to_markdown();
    assert!(md.contains("認証局種別"));
    assert!(md.contains("法務省 登記官 / 商業登記認証局"));
    assert!(md.contains("01:23:45:67:89:AB"));
    assert!(md.contains("2024-01-01T00:00:00Z"));

    let html = doc.to_html();
    assert!(html.contains(r#"class="sorane-gov-section sorane-gov-signatures""#));
    assert!(html.contains("東京法務局 登記官"));
}

#[test]
fn other_deduction_forms_and_regular_etax_route_correctly() {
    let cases = [
        (
            r#"<?xml version="1.0"?><kyo:TEG820 xmlns:kyo="http://xml.e-tax.nta.go.jp/XSD/kyotsu"><gaku>50000</gaku></kyo:TEG820>"#,
            "寄附金受領証明書",
        ),
        (
            r#"<?xml version="1.0"?><TEG830 xmlns="http://xml.e-tax.nta.go.jp/XSD/kyotsu"><gaku>30000</gaku></TEG830>"#,
            "寄附金控除に関する証明書",
        ),
        (
            r#"<?xml version="1.0"?><TEG850 xmlns="http://xml.e-tax.nta.go.jp/XSD/kyotsu"><gaku>144000</gaku></TEG850>"#,
            "小規模企業共済等掛金控除証明書",
        ),
        (
            r#"<?xml version="1.0"?><TEG900 xmlns="http://xml.e-tax.nta.go.jp/XSD/kyotsu"><zandaka>25000000</zandaka></TEG900>"#,
            "住宅取得資金に係る借入金の年末残高等証明書",
        ),
        (
            r#"<?xml version="1.0"?><HSZ941 xmlns="http://xml.e-tax.nta.go.jp/XSD/kyotsu"><zandaka>18000000</zandaka></HSZ941>"#,
            "住宅取得資金に係る借入金等の年末残高等調書",
        ),
    ];
    for (xml, expected_label) in cases {
        assert_eq!(
            detect_kind(xml.as_bytes()),
            Some(DocKind::TaxDeductionCert),
            "wrong kind for {xml}"
        );
        let doc = inspect(xml.as_bytes()).expect("inspect deduction cert");
        assert!(
            doc.title.contains(expected_label),
            "unexpected title '{}' (expected '{}') for {}",
            doc.title,
            expected_label,
            xml
        );
    }

    let regular_etax = r#"<?xml version="1.0" encoding="UTF-8"?>
<DATA xmlns="http://xml.e-tax.nta.go.jp/XSD/shotoku" VR="1.0">
  <IT><NAME>テスト申告</NAME></IT>
  <KOA010 VR="1.0"><A>1</A></KOA010>
</DATA>"#;
    assert_eq!(detect_kind(regular_etax.as_bytes()), Some(DocKind::Etax));
    let etax_doc = inspect(regular_etax.as_bytes()).expect("inspect regular etax");
    assert_eq!(etax_doc.kind, DocKind::Etax);
}

#[test]
fn moj_touki_kanryoushou_shift_jis_and_commercial_touki() {
    let cert_b64 = encode_base64(&moj_cert_der());
    let kanryo_utf8 = format!(
        r#"<?xml version="1.0" encoding="Shift_JIS"?>
<?xml-stylesheet type="text/xsl" href="kanryo.xsl"?>
<登記完了証 xmlns="https://www.touki-kyoutaku-online.moj.go.jp/schema/touki">
  <登記完了証名称>登記完了証（不動産登記）</登記完了証名称>
  <申請受付年月日>令和8年12月10日</申請受付年月日>
  <申請受付番号>12345</申請受付番号>
  <登記の目的>所有権移転</登記の目的>
  <不動産の表示>
    <不動産>
      <不動産番号>0101000012345</不動産番号>
      <所在>東京都千代田区霞が関一丁目</所在>
      <地番>1番1</地番>
      <地目>宅地</地目>
    </不動産>
  </不動産の表示>
  <申請人>
    <区分>登記権利者</区分>
    <氏名>法務 花子</氏名>
    <住所>東京都港区赤坂1-1-1</住所>
  </申請人>
  <添付情報>
    <添付情報種別>登記原因証明情報</添付情報種別>
    <ファイル名>cause.pdf</ファイル名>
  </添付情報>
  <Signature xmlns="http://www.w3.org/2000/09/xmldsig#">
    <SignedInfo>
      <SignatureMethod Algorithm="http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"/>
    </SignedInfo>
    <KeyInfo><X509Data><X509Certificate>{cert_b64}</X509Certificate></X509Data></KeyInfo>
  </Signature>
</登記完了証>"#
    );
    let sjis_bytes = encoding_rs::SHIFT_JIS.encode(&kanryo_utf8).0.into_owned();
    assert_eq!(detect_kind(&sjis_bytes), Some(DocKind::MojTouki));
    let doc = inspect(&sjis_bytes).expect("inspect Shift_JIS MOJ 登記完了証");
    assert_eq!(doc.kind, DocKind::MojTouki);
    assert_eq!(doc.title, "登記完了証（不動産登記）");
    assert_eq!(doc.stylesheet_href.as_deref(), Some("kanryo.xsl"));
    assert!(
        doc.metadata
            .iter()
            .any(|kv| kv.label == "署名者 (証明書 CN)" && kv.value == "東京法務局 登記官")
    );
    assert!(doc.sections.iter().any(|s| s.title == "不動産の表示"));
    assert!(
        doc.sections
            .iter()
            .any(|s| s.title == "当事者・申請人・役員")
    );
    assert!(
        doc.sections
            .iter()
            .any(|s| s.title == "添付情報・構成ファイル")
    );

    let commercial_xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<商業登記>
  <会社法人等番号>0100-01-123456</会社法人等番号>
  <商号>株式会社サンプル</商号>
  <本店>東京都渋谷区1-2-3</本店>
  <役員>
    <役職>代表取締役</役職>
    <氏名>佐藤 一郎</氏名>
  </役員>
</商業登記>"#;
    assert_eq!(
        detect_kind(commercial_xml.as_bytes()),
        Some(DocKind::MojTouki)
    );
    let comm_doc = inspect(commercial_xml.as_bytes()).expect("inspect 商業登記");
    assert_eq!(comm_doc.title, "商業登記 XML");
    assert!(
        comm_doc
            .metadata
            .iter()
            .any(|kv| kv.label == "会社法人等番号" && kv.value == "0100-01-123456")
    );
    assert!(
        comm_doc
            .sections
            .iter()
            .any(|s| s.title == "当事者・申請人・役員" && s.rows[0][1] == "佐藤 一郎")
    );
}

#[cfg(all(feature = "xslt", feature = "zip"))]
#[test]
fn moj_touki_zip_package_renders_via_xslt() {
    let xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<?xml-stylesheet type="text/xsl" href="kanryo.xsl"?>
<登記完了証>
  <登記完了証名称>登記完了証</登記完了証名称>
  <申請受付番号>98765</申請受付番号>
</登記完了証>"#;
    let xsl = r#"<?xml version="1.0" encoding="UTF-8"?>
<xsl:stylesheet version="1.0" xmlns:xsl="http://www.w3.org/1999/XSL/Transform">
  <xsl:output method="html"/>
  <xsl:template match="/">
    <html><body><h1><xsl:value-of select="登記完了証/登記完了証名称"/></h1><p><xsl:value-of select="登記完了証/申請受付番号"/></p></body></html>
  </xsl:template>
</xsl:stylesheet>"#;
    let zip = common::build_zip(&[
        (b"kanryo.xml", true, xml.as_bytes()),
        (b"kanryo.xsl", true, xsl.as_bytes()),
    ]);
    let pkg = sorane_gov_xml::render_official_package(
        &zip,
        &sorane_gov_xml::PureRustXslt1Engine,
        &sorane_gov_xml::XsltOptions::default(),
        &sorane_gov_xml::SandboxOptions::default(),
    )
    .expect("render MOJ package");
    assert_eq!(pkg.documents.len(), 1);
    assert_eq!(pkg.documents[0].doc_kind, DocKind::MojTouki);
    assert!(pkg.documents[0].rendered_via_xslt);
    assert!(pkg.documents[0].sanitized_html.html.contains("98765"));
}

#[cfg(feature = "sorane-mark")]
#[test]
fn sorane_mark_adapter_renders_tax_deduction_and_moj_touki_fences() {
    use sorane_gov_xml::GovXmlFenceRenderer;
    use sorane_mark::{RenderExtensions, RenderOptions, render_with_extensions};

    let md = r#"```tax-deduction
<?xml version="1.0" encoding="UTF-8"?>
<TEG800 xmlns="http://xml.e-tax.nta.go.jp/XSD/kyotsu"><koujoGaku>50000</koujoGaku></TEG800>
```

```moj-touki
<?xml version="1.0" encoding="UTF-8"?>
<登記完了証><申請受付番号>54321</申請受付番号></登記完了証>
```
"#;
    let mut ext = RenderExtensions::new().before_builtin(GovXmlFenceRenderer::new());
    let rendered = render_with_extensions(md, &RenderOptions::default(), &mut ext)
        .expect("render markdown with gov-xml fences");
    let html = rendered.html;
    assert!(html.contains(r#"data-gov-kind="tax-deduction-cert""#));
    assert!(html.contains(r#"data-gov-kind="moj-touki""#));
    assert!(html.contains("54321"));
}

#[test]
fn bundled_viewer_trust_anchors_parse_and_identify_japanese_cas() {
    use std::{fs, path::Path};

    let anchors_dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("assets/trust_anchors");
    let manifest_text = fs::read_to_string(anchors_dir.join("public-documents.json"))
        .expect("read public-documents.json");
    let manifest: serde_json::Value =
        serde_json::from_str(&manifest_text).expect("parse public-documents.json");

    let mut files = Vec::new();
    for key in ["anchors", "intermediates"] {
        if let Some(arr) = manifest[key].as_array() {
            for entry in arr {
                files.push(entry["file"].as_str().expect("file field").to_owned());
            }
        }
    }
    if let Some(presets) = manifest["optional_presets"].as_array() {
        for preset in presets {
            for key in ["anchors", "intermediates"] {
                if let Some(arr) = preset[key].as_array() {
                    for entry in arr {
                        files.push(entry["file"].as_str().expect("file field").to_owned());
                    }
                }
            }
        }
    }
    assert_eq!(files.len(), 12, "unexpected anchor count: {}", files.len());

    // Verify canonical Rust trust_anchors API covers every bundled certificate.
    let presets = sorane_gov_xml::all_trust_presets();
    assert_eq!(presets.len(), 3);
    let api_count: usize = presets
        .iter()
        .map(|p| p.anchors.len() + p.intermediates.len())
        .sum();
    assert_eq!(api_count, files.len());
    for preset in presets {
        for cert in preset.anchors.iter().chain(preset.intermediates.iter()) {
            let parsed = sorane_gov_xml::x509::parse_x509_der(cert.der)
                .unwrap_or_else(|| panic!("failed to parse embedded cert: {}", cert.id));
            assert!(parsed.subject.is_some(), "missing subject in {}", cert.id);
            assert!(parsed.issuer.is_some(), "missing issuer in {}", cert.id);
            assert_eq!(cert.sha256.len(), 64);
        }
    }
    assert_eq!(sorane_gov_xml::jp_public_document_anchor_ders().len(), 5);
    assert_eq!(
        sorane_gov_xml::jp_public_document_intermediate_ders().len(),
        2
    );
    assert_eq!(
        sorane_gov_xml::moj_commercial_registration_anchors().len(),
        3
    );
    assert_eq!(sorane_gov_xml::jpki_signing_anchors().len(), 2);

    for file in &files {
        let der = fs::read(anchors_dir.join(file)).expect("read bundled DER cert");
        let parsed = sorane_gov_xml::x509::parse_x509_der(&der)
            .unwrap_or_else(|| panic!("failed to parse bundled DER cert: {file}"));
        assert!(parsed.subject.is_some(), "missing subject in {file}");
        assert!(parsed.issuer.is_some(), "missing issuer in {file}");
    }

    for gpki_file in [
        "gpki-jgca-root-2023.der",
        "gpki-jgca-ossubca-2023.der",
        "gpki-jgca-osubca-2024.der",
    ] {
        let der = fs::read(anchors_dir.join(gpki_file)).expect("read GPKI JGCA DER");
        let parsed = sorane_gov_xml::x509::parse_x509_der(&der).expect("parse GPKI JGCA DER");
        assert_eq!(
            parsed.authority_hint.as_deref(),
            Some("政府認証基盤 (GPKI)"),
            "unexpected authority hint for {gpki_file}"
        );
        assert!(
            parsed
                .subject
                .as_deref()
                .is_some_and(|s| s.contains("organizationIdentifier=NTRJP-8000012010038")),
            "missing organizationIdentifier in {gpki_file}: {:?}",
            parsed.subject
        );
    }

    let moj_der = fs::read(anchors_dir.join("moj-crca-root-2026.der")).expect("read MOJ DER");
    let moj_cert = sorane_gov_xml::x509::parse_x509_der(&moj_der).expect("parse MOJ DER");
    assert_eq!(
        moj_cert.authority_hint.as_deref(),
        Some("法務省 登記官 / 商業登記認証局")
    );

    let jpki_der = fs::read(anchors_dir.join("jpki-sign-ca-2023.der")).expect("read JPKI DER");
    let jpki_cert = sorane_gov_xml::x509::parse_x509_der(&jpki_der).expect("parse JPKI DER");
    assert_eq!(
        jpki_cert.authority_hint.as_deref(),
        Some("公的個人認証サービス (JPKI)")
    );
}
