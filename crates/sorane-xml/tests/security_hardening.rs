// SPDX-License-Identifier: MIT OR Apache-2.0

//! Regression suite for XML, ZIP, SVG, CDR, HTML sandbox, and XSLT hardening.

use sorane_xml::{
    DEFAULT_MAX_XML_DEPTH, DisarmOptions, SecurityFindingCode, XmlParseOptions,
    XmlSecurityAuditOptions, audit_xml_security, audit_xml_security_with_options,
    decode_xml_bytes_strict, disarm_svg, disarm_xml, parse_xml_with_options,
};

#[cfg(feature = "xslt")]
use sorane_xml::{
    PureRustXslt1Engine, SandboxOptions, XsltEngine, XsltOptions, sanitize_form_html,
};

#[cfg(feature = "zip")]
use sorane_xml::{DisarmActionKind, audit_zip_security, disarm_zip, zip::ZipArchive};

#[test]
fn xml_parser_rejects_excessive_nesting_depth() {
    let depth = DEFAULT_MAX_XML_DEPTH + 20;
    let xml = format!("{}<leaf/>{}", "<a>".repeat(depth), "</a>".repeat(depth));
    let err = parse_xml_with_options(&xml, XmlParseOptions::default());
    assert!(
        err.is_err(),
        "XML deeper than DEFAULT_MAX_XML_DEPTH must be rejected"
    );
}

#[test]
fn strict_encoding_rejects_utf7_and_bom_declaration_mismatch() {
    assert!(decode_xml_bytes_strict(b"+/v8<root/>").is_err());
    assert!(decode_xml_bytes_strict(b"+ADw-root/+AD4-").is_err());

    // UTF-8 BOM paired with Shift_JIS declaration must be rejected in strict mode.
    let mismatch = b"\xEF\xBB\xBF<?xml version=\"1.0\" encoding=\"Shift_JIS\"?><root/>";
    assert!(decode_xml_bytes_strict(mismatch).is_err());

    // Valid UTF-8 with UTF-8 BOM succeeds.
    let ok = b"\xEF\xBB\xBF<?xml version=\"1.0\" encoding=\"UTF-8\"?><root>ok</root>";
    assert!(
        decode_xml_bytes_strict(ok)
            .unwrap()
            .contains("<root>ok</root>")
    );
}

#[test]
fn security_audit_fails_closed_on_malformed_or_node_limited_xml() {
    let malformed = b"<root><unclosed>";
    let report = audit_xml_security(malformed);
    assert!(!report.safe, "malformed XML must report safe=false");
    assert!(
        report
            .findings
            .iter()
            .any(|f| f.code == SecurityFindingCode::MalformedXml)
    );

    let many_nodes = format!("<r>{}</r>", "<a/>".repeat(20));
    let limited = audit_xml_security_with_options(
        many_nodes.as_bytes(),
        &XmlSecurityAuditOptions::default().with_max_nodes(5),
    );
    assert!(
        !limited.safe,
        "node-limit parse failure must fail closed with safe=false"
    );
}

#[test]
fn security_audit_detects_descendant_xslt_extensions_avt_doc_and_wsu_duplicate_id() {
    let xsl = br#"<?xml version="1.0" encoding="UTF-8"?>
<xsl:stylesheet version="1.0" xmlns:xsl="http://www.w3.org/1999/XSL/Transform">
  <xsl:template match="/">
    <div xmlns:lib="http://xmlsoft.org/XSLT" data-x="{document('http://169.254.169.254/latest')}">
      <xsl:result-document href="pwn.txt">boom</xsl:result-document>
    </div>
  </xsl:template>
</xsl:stylesheet>"#;
    let report = audit_xml_security(xsl);
    assert!(!report.safe);
    let codes: Vec<_> = report.findings.iter().map(|f| f.code).collect();
    assert!(codes.contains(&SecurityFindingCode::XsltScriptExtension));
    assert!(codes.contains(&SecurityFindingCode::XsltExternalDocument));

    let soap_xsw = br#"<?xml version="1.0" encoding="UTF-8"?>
<Envelope xmlns:wsu="http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecurity-utility-1.0.xsd">
  <Body wsu:Id="body-1">Legit</Body>
  <Body wsu:Id="body-1">Evil</Body>
  <Signature/>
</Envelope>"#;
    let xsw_report = audit_xml_security(soap_xsw);
    assert!(!xsw_report.safe);
    let xsw_codes: Vec<_> = xsw_report.findings.iter().map(|f| f.code).collect();
    assert!(xsw_codes.contains(&SecurityFindingCode::DuplicateIdAttribute));
    assert!(xsw_codes.contains(&SecurityFindingCode::SignatureWrappingRisk));

    let utf7_bom = b"+/v8+ADw-root/+AD4-";
    let utf7_report = audit_xml_security(utf7_bom);
    assert!(!utf7_report.safe);
    assert!(
        utf7_report
            .findings
            .iter()
            .any(|f| f.code == SecurityFindingCode::UnsafeXmlEncoding)
    );
}

#[test]
fn disarm_svg_blocks_escaped_css_xml_base_and_deduplicates_href() {
    let svg = br##"<?xml version="1.0" encoding="UTF-8"?>
<svg xmlns="http://www.w3.org/2000/svg"
     xmlns:xlink="http://www.w3.org/1999/xlink"
     xml:base="https://evil.example/"
     unknown-attr="bad">
  <style>/*x*/@\69mport "https://evil.example/a.css"; .a { fill: \75\72\6c(//evil.example/p.png); }</style>
  <defs><path id="p1" d="M0 0 L10 10"/></defs>
  <use href="#p1" xlink:href="#p1" fill="url(//evil.example/g.svg#g)"/>
  <rect x="0" y="0" width="10" height="10" style="background:/*c*/u\72l(https://evil.example/b.png)"/>
</svg>"##;

    let disarmed = disarm_svg(svg, &DisarmOptions::strict()).expect("disarm svg");
    assert!(disarmed.report.output_safe);
    assert!(!disarmed.xml.contains("evil.example"));
    assert!(!disarmed.xml.contains("xml:base"));
    assert!(!disarmed.xml.contains("unknown-attr"));
    assert!(!disarmed.xml.contains("fill=\"url("));
    // Re-parse disarmed SVG to guarantee deduplicated href produces well-formed XML.
    assert!(parse_xml_with_options(&disarmed.xml, XmlParseOptions::strict()).is_ok());
}

#[test]
fn disarm_xml_honors_strict_reject_all_doctype_and_sanitizes_comments() {
    let ext_dtd = br#"<?xml version="1.0"?><!DOCTYPE r SYSTEM "http://example.invalid/a.dtd"><r/>"#;
    let strict_opts = DisarmOptions::strict().with_xml_options(XmlParseOptions::strict());
    assert!(
        disarm_xml(ext_dtd, &strict_opts).is_err(),
        "caller-selected DoctypePolicy::RejectAll must be honored"
    );

    let xsl_avt = br#"<?xml version="1.0"?>
<xsl:stylesheet version="1.0" xmlns:xsl="http://www.w3.org/1999/XSL/Transform">
  <xsl:template match="/">
    <div title="{document($target)}"><xsl:value-of select="'ok'"/></div>
  </xsl:template>
</xsl:stylesheet>"#;
    let disarmed = disarm_xml(xsl_avt, &DisarmOptions::strict()).expect("disarm xsl");
    assert!(!disarmed.xml.contains("document("));
    assert!(disarmed.report.output_safe);
}

#[cfg(feature = "xslt")]
#[test]
fn sandbox_blocks_svg_mxss_abrupt_comments_and_padded_meta_refresh() {
    let hostile = r#"<html><head>
      <meta http-equiv="  &#114;efresh  " content="0;url=https://evil.example">
      <meta http-equiv="Set-Cookie" content="a=b">
    </head><body>
      <svg><style><img src=x onerror=alert(1)></style></svg>
      <!--><script>alert('abrupt1')</script>-->
      <!---><script>alert('abrupt2')</script>-->
      <!-- hi --!><script>alert('bang')</script>-->
      <p title="ok" bad"attr="x">Safe</p>
      <div style="background: -webkit-image-set(url('https://evil.example/x.png') 1x)"></div>
    </body></html>"#;

    let res = sanitize_form_html(hostile, &SandboxOptions::strict());
    let lower = res.html.to_ascii_lowercase();
    assert!(!lower.contains("<svg"), "svg leaked: {}", res.html);
    assert!(!lower.contains("<script"), "script leaked: {}", res.html);
    assert!(!lower.contains("onerror"), "onerror leaked: {}", res.html);
    assert!(!lower.contains("refresh"), "refresh leaked: {}", res.html);
    assert!(
        !lower.contains("set-cookie"),
        "set-cookie leaked: {}",
        res.html
    );
    assert!(
        !lower.contains("evil.example"),
        "external url leaked: {}",
        res.html
    );
    assert!(res.html.contains("Safe"));
}

#[cfg(feature = "xslt")]
#[test]
fn xslt_blocks_deep_xpath_concat_bomb_and_tag_name_injection() {
    let engine = PureRustXslt1Engine::new();

    // 1. Deeply nested XPath expression must fail cleanly instead of overflowing the stack.
    let deep_xpath = format!("{}1{}", "(".repeat(120), ")".repeat(120));
    let xsl_deep = format!(
        r#"<xsl:stylesheet version="1.0" xmlns:xsl="http://www.w3.org/1999/XSL/Transform"><xsl:template match="/"><out><xsl:value-of select="{deep_xpath}"/></out></xsl:template></xsl:stylesheet>"#
    );
    assert!(
        engine
            .transform("<r/>", &xsl_deep, None, &XsltOptions::default())
            .is_err()
    );

    // 2. XPath concat() growth bomb must hit SizeLimit.
    let xsl_concat = r#"<xsl:stylesheet version="1.0" xmlns:xsl="http://www.w3.org/1999/XSL/Transform">
      <xsl:template match="/">
        <xsl:variable name="a" select="'01234567890123456789'"/>
        <xsl:variable name="b" select="concat($a,$a,$a,$a,$a)"/>
        <xsl:variable name="c" select="concat($b,$b,$b,$b,$b)"/>
        <out><xsl:value-of select="$c"/></out>
      </xsl:template>
    </xsl:stylesheet>"#;
    let err = engine.transform(
        "<r/>",
        xsl_concat,
        None,
        &XsltOptions {
            max_output_bytes: 128,
            ..XsltOptions::default()
        },
    );
    assert!(
        err.is_err(),
        "concat bomb exceeding max_output_bytes must fail"
    );

    // 3. Dynamic <xsl:element name="..."> injection must be rejected.
    let xsl_inject = r#"<xsl:stylesheet version="1.0" xmlns:xsl="http://www.w3.org/1999/XSL/Transform">
      <xsl:template match="/">
        <xsl:element name="div onclick=&quot;alert(1)&quot;"><xsl:text>hi</xsl:text></xsl:element>
      </xsl:template>
    </xsl:stylesheet>"#;
    assert!(
        engine
            .transform("<r/>", xsl_inject, None, &XsltOptions::default())
            .is_err(),
        "invalid dynamic XSLT element name must be rejected"
    );
}

#[cfg(feature = "zip")]
#[test]
fn zip_rejects_overlapping_lfh_bomb_crc_mismatch_and_disguised_entries() {
    fn crc32(data: &[u8]) -> u32 {
        let mut crc = 0xFFFF_FFFFu32;
        for &byte in data {
            crc ^= u32::from(byte);
            for _ in 0..8 {
                let mask = (crc & 1).wrapping_neg();
                crc = (crc >> 1) ^ (0xEDB8_8320 & mask);
            }
        }
        !crc
    }

    fn build_overlapping_zip() -> Vec<u8> {
        let body = b"<ok/>";
        let crc = crc32(body);
        let name1 = b"a.xml";
        let name2 = b"b.xml";
        let mut out = Vec::new();
        // Single LFH at offset 0 referenced by TWO Central Directory entries.
        out.extend_from_slice(&0x0403_4b50u32.to_le_bytes());
        out.extend_from_slice(&20u16.to_le_bytes());
        out.extend_from_slice(&0x0800u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&crc.to_le_bytes());
        out.extend_from_slice(&(body.len() as u32).to_le_bytes());
        out.extend_from_slice(&(body.len() as u32).to_le_bytes());
        out.extend_from_slice(&(name1.len() as u16).to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(name1);
        out.extend_from_slice(body);

        let cd_offset = out.len() as u32;
        let mut cd = Vec::new();
        for name in [name1.as_slice(), name2.as_slice()] {
            cd.extend_from_slice(&0x0201_4b50u32.to_le_bytes());
            cd.extend_from_slice(&20u16.to_le_bytes());
            cd.extend_from_slice(&20u16.to_le_bytes());
            cd.extend_from_slice(&0x0800u16.to_le_bytes());
            cd.extend_from_slice(&0u16.to_le_bytes());
            cd.extend_from_slice(&0u16.to_le_bytes());
            cd.extend_from_slice(&0u16.to_le_bytes());
            cd.extend_from_slice(&crc.to_le_bytes());
            cd.extend_from_slice(&(body.len() as u32).to_le_bytes());
            cd.extend_from_slice(&(body.len() as u32).to_le_bytes());
            cd.extend_from_slice(&(name.len() as u16).to_le_bytes());
            cd.extend_from_slice(&0u16.to_le_bytes());
            cd.extend_from_slice(&0u16.to_le_bytes());
            cd.extend_from_slice(&0u16.to_le_bytes());
            cd.extend_from_slice(&0u16.to_le_bytes());
            cd.extend_from_slice(&0u32.to_le_bytes());
            cd.extend_from_slice(&0u32.to_le_bytes()); // overlapping offset 0!
            cd.extend_from_slice(name);
        }
        let cd_size = cd.len() as u32;
        out.extend_from_slice(&cd);
        out.extend_from_slice(&0x0605_4b50u32.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&2u16.to_le_bytes());
        out.extend_from_slice(&2u16.to_le_bytes());
        out.extend_from_slice(&cd_size.to_le_bytes());
        out.extend_from_slice(&cd_offset.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out
    }

    let overlap_zip = build_overlapping_zip();
    assert!(
        ZipArchive::open(&overlap_zip).is_err(),
        "overlapping LFH ZIP bomb must be rejected"
    );
    let overlap_audit = audit_zip_security(&overlap_zip);
    assert!(!overlap_audit.safe);

    // Build a normal ZIP with a disguised SVG inside `.txt` and a `.pdf` entry under Strict CDR.
    fn build_zip(entries: &[(&str, &[u8])]) -> Vec<u8> {
        let mut out = Vec::new();
        let mut cd = Vec::new();
        for (name, body) in entries {
            let nb = name.as_bytes();
            let offset = out.len() as u32;
            let crc = crc32(body);
            let len = body.len() as u32;
            out.extend_from_slice(&0x0403_4b50u32.to_le_bytes());
            out.extend_from_slice(&20u16.to_le_bytes());
            out.extend_from_slice(&0x0800u16.to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes());
            out.extend_from_slice(&crc.to_le_bytes());
            out.extend_from_slice(&len.to_le_bytes());
            out.extend_from_slice(&len.to_le_bytes());
            out.extend_from_slice(&(nb.len() as u16).to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes());
            out.extend_from_slice(nb);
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
            cd.extend_from_slice(&(nb.len() as u16).to_le_bytes());
            cd.extend_from_slice(&0u16.to_le_bytes());
            cd.extend_from_slice(&0u16.to_le_bytes());
            cd.extend_from_slice(&0u16.to_le_bytes());
            cd.extend_from_slice(&0u16.to_le_bytes());
            cd.extend_from_slice(&0u32.to_le_bytes());
            cd.extend_from_slice(&offset.to_le_bytes());
            cd.extend_from_slice(nb);
        }
        let cd_off = out.len() as u32;
        let cd_sz = cd.len() as u32;
        out.extend_from_slice(&cd);
        out.extend_from_slice(&0x0605_4b50u32.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&(entries.len() as u16).to_le_bytes());
        out.extend_from_slice(&(entries.len() as u16).to_le_bytes());
        out.extend_from_slice(&cd_sz.to_le_bytes());
        out.extend_from_slice(&cd_off.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out
    }

    let disguised = build_zip(&[
        (
            "disguised.txt",
            br#"<svg xmlns="http://www.w3.org/2000/svg"><script>alert(1)</script><rect width="5" height="5"/></svg>"#,
        ),
        ("hidden_pdf.txt", b"%PDF-1.7\n1 0 obj<<>>endobj"),
    ]);
    let disarmed = disarm_zip(&disguised, &DisarmOptions::strict()).expect("disarm disguised zip");
    assert!(disarmed.report.output_safe);
    assert!(
        !disarmed
            .retained_entries
            .contains(&"hidden_pdf.txt".to_owned())
    );
    assert!(
        disarmed
            .report
            .actions
            .iter()
            .any(|a| a.kind == DisarmActionKind::Blocked && a.rule_id == "CDR-ZIP-DISALLOWED-PDF")
    );
    let opened = ZipArchive::open(&disarmed.bytes).expect("repacked zip");
    let cleaned = opened
        .read_entry("disguised.txt")
        .expect("read disguised.txt")
        .expect("disguised.txt retained");
    assert!(!String::from_utf8_lossy(&cleaned).contains("<script"));

    // Corrupt a payload byte to verify CRC-32 mismatch detection.
    let mut bad_crc = build_zip(&[("a.xml", b"<ok/>")]);
    // Payload starts at offset 30 + 5 = 35
    bad_crc[36] = b'X';
    let arch = ZipArchive::open(&bad_crc).expect("headers still valid");
    assert!(
        arch.read_entry("a.xml").is_err(),
        "corrupted CRC-32 payload must be rejected"
    );
}
