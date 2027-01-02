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

    // F-04 & F-05d in ZIP CDR: CSS string-comment smuggling + XML-declared XHTML entry.
    let css_and_xhtml = build_zip(&[
        (
            "leak.css",
            br#"a{content:"/*";background:url(https://evil.invalid/leak);content:"*/";}"#,
        ),
        (
            "page.xml",
            br#"<?xml version="1.0" encoding="UTF-8"?><html xmlns="http://www.w3.org/1999/xhtml"><body><script>alert(1)</script><p>safe</p></body></html>"#,
        ),
    ]);
    let disarmed_zip =
        disarm_zip(&css_and_xhtml, &DisarmOptions::strict()).expect("disarm css+xhtml zip");
    assert!(disarmed_zip.report.output_safe);
    let repacked = ZipArchive::open(&disarmed_zip.bytes).expect("open repacked zip");
    let clean_css = repacked
        .read_entry("leak.css")
        .expect("read leak.css")
        .expect("leak.css present");
    assert!(
        !String::from_utf8_lossy(&clean_css).contains("evil.invalid"),
        "CSS string-comment smuggled URL leaked in ZIP CDR"
    );
    let clean_xhtml = repacked
        .read_entry("page.xml")
        .expect("read page.xml")
        .expect("page.xml present");
    let clean_xhtml_str = String::from_utf8_lossy(&clean_xhtml).to_ascii_lowercase();
    assert!(
        !clean_xhtml_str.contains("<script"),
        "XHTML script leaked in ZIP CDR: {clean_xhtml_str}"
    );
    assert!(clean_xhtml_str.contains("safe"));
}

#[cfg(feature = "xslt")]
#[test]
fn sandbox_blocks_doctype_bogus_tag_and_rcdata_parser_differentials() {
    let opts = SandboxOptions::strict();

    // F-01a: DOCTYPE quote-smuggled script + CSP bypass.
    let doctype_xss = r#"<!doctype html a="><script>alert(1)</script>"><p>ok</p>"#;
    let r1 = sanitize_form_html(doctype_xss, &opts);
    let l1 = r1.html.to_ascii_lowercase();
    assert!(!l1.contains("<script"), "doctype XSS leaked: {}", r1.html);
    assert!(
        l1.starts_with("<!doctype html><meta http-equiv=\"content-security-policy\""),
        "CSP meta must follow normalized DOCTYPE: {}",
        r1.html
    );

    // F-01b: Non-alpha tag-open (`< =">...`) must not swallow following <script>.
    let bogus_open = r#"< ="><script>alert(2)</script>"><p>ok</p>"#;
    let r2 = sanitize_form_html(bogus_open, &opts);
    assert!(
        !r2.html.to_ascii_lowercase().contains("<script"),
        "bogus tag-open XSS leaked: {}",
        r2.html
    );

    // F-01c: RCDATA (<title> / <textarea>) closing-tag quote differential.
    let rcdata_title = r#"<title></x a="</title><script>alert(3)</script>">safe</title>"#;
    let r3 = sanitize_form_html(rcdata_title, &opts);
    assert!(
        !r3.html.to_ascii_lowercase().contains("<script"),
        "RCDATA title XSS leaked: {}",
        r3.html
    );

    let rcdata_textarea =
        r#"<textarea></x a="</textarea><script>alert(4)</script>">safe</textarea>"#;
    let r4 = sanitize_form_html(rcdata_textarea, &opts);
    assert!(
        !r4.html.to_ascii_lowercase().contains("<script"),
        "RCDATA textarea XSS leaked: {}",
        r4.html
    );

    // F-01d: ping attribute, blob:/ws: URLs, and CSS string-comment smuggling.
    let extras = r#"<a ping="https://evil.example/p" href="blob:https://evil.example/x">x</a>
        <div style='content:"/*";background:url(https://evil.example/leak);content:"*/";'></div>"#;
    let r5 = sanitize_form_html(extras, &opts);
    let l5 = r5.html.to_ascii_lowercase();
    assert!(!l5.contains("ping="), "ping leaked: {}", r5.html);
    assert!(!l5.contains("blob:"), "blob URL leaked: {}", r5.html);
    assert!(
        !l5.contains("evil.example"),
        "CSS string-comment smuggled URL leaked: {}",
        r5.html
    );
}

#[cfg(feature = "xslt")]
#[test]
fn xslt_blocks_long_chained_xpath_without_stack_overflow() {
    let engine = PureRustXslt1Engine::new();

    // F-02: 1500 chained additions previously triggered SIGABRT stack overflow.
    let long_add = vec!["1"; 1500].join("+");
    let xsl_add = format!(
        r#"<xsl:stylesheet version="1.0" xmlns:xsl="http://www.w3.org/1999/XSL/Transform"><xsl:template match="/"><out><xsl:value-of select="{long_add}"/></out></xsl:template></xsl:stylesheet>"#
    );
    assert!(
        engine
            .transform("<r/>", &xsl_add, None, &XsltOptions::default())
            .is_err(),
        "overly long binary XPath chain must fail cleanly without stack overflow"
    );

    // 300 chained union branches in match pattern must also fail cleanly.
    let long_union = (0..300)
        .map(|i| format!("n{i}"))
        .collect::<Vec<_>>()
        .join("|");
    let xsl_union = format!(
        r#"<xsl:stylesheet version="1.0" xmlns:xsl="http://www.w3.org/1999/XSL/Transform"><xsl:template match="{long_union}"><ok/></xsl:template></xsl:stylesheet>"#
    );
    assert!(
        engine
            .transform("<n1/>", &xsl_union, None, &XsltOptions::default())
            .is_err()
    );

    // Legitimate moderate union/arithmetic chains continue to work.
    let ok_add = vec!["1"; 20].join("+");
    let xsl_ok = format!(
        r#"<xsl:stylesheet version="1.0" xmlns:xsl="http://www.w3.org/1999/XSL/Transform"><xsl:template match="/"><out><xsl:value-of select="{ok_add}"/></out></xsl:template></xsl:stylesheet>"#
    );
    let out = engine
        .transform("<r/>", &xsl_ok, None, &XsltOptions::default())
        .expect("moderate arithmetic chain must succeed");
    assert!(out.content.contains("20"));
}

#[cfg(feature = "xslt")]
#[test]
fn xslt_bounds_rtf_copy_of_amplification_and_quadratic_eval() {
    let engine = PureRustXslt1Engine::new();

    // F-03a: 4-level RTF <xsl:variable> + <xsl:copy-of> exponential amplification bomb.
    let xsl_rtf_bomb = r#"<xsl:stylesheet version="1.0" xmlns:xsl="http://www.w3.org/1999/XSL/Transform">
      <xsl:template match="/">
        <xsl:variable name="v1"><x>01234567890123456789012345678901234567890123456789</x></xsl:variable>
        <xsl:variable name="v2"><xsl:copy-of select="$v1"/><xsl:copy-of select="$v1"/><xsl:copy-of select="$v1"/><xsl:copy-of select="$v1"/><xsl:copy-of select="$v1"/></xsl:variable>
        <xsl:variable name="v3"><xsl:copy-of select="$v2"/><xsl:copy-of select="$v2"/><xsl:copy-of select="$v2"/><xsl:copy-of select="$v2"/><xsl:copy-of select="$v2"/></xsl:variable>
        <xsl:variable name="v4"><xsl:copy-of select="$v3"/><xsl:copy-of select="$v3"/><xsl:copy-of select="$v3"/><xsl:copy-of select="$v3"/><xsl:copy-of select="$v3"/></xsl:variable>
        <out>done</out>
      </xsl:template>
    </xsl:stylesheet>"#;
    let err = engine.transform(
        "<r/>",
        xsl_rtf_bomb,
        None,
        &XsltOptions {
            max_output_bytes: 64,
            ..XsltOptions::default()
        },
    );
    assert!(
        err.is_err(),
        "RTF copy-of amplification bomb must fail working-memory bound even when final output is tiny"
    );

    // F-03b: Quadratic NodeSet == NodeSet comparison must be bounded by max_steps.
    let xml_many = format!(
        "<r>{}</r>",
        (0..40).map(|i| format!("<a>{i}</a>")).collect::<String>()
    );
    let xsl_quad = r#"<xsl:stylesheet version="1.0" xmlns:xsl="http://www.w3.org/1999/XSL/Transform">
      <xsl:template match="/"><out><xsl:value-of select="//a = //b"/></out></xsl:template>
    </xsl:stylesheet>"#;
    let xml_many2 = format!(
        "<r>{}{}</r>",
        (0..40).map(|i| format!("<a>{i}</a>")).collect::<String>(),
        (0..40).map(|i| format!("<b>x{i}</b>")).collect::<String>()
    );
    assert!(
        engine
            .transform(
                &xml_many2,
                xsl_quad,
                None,
                &XsltOptions {
                    max_steps: 200,
                    ..XsltOptions::default()
                },
            )
            .is_err(),
        "quadratic NodeSet comparison must obey max_steps"
    );
    let _ = xml_many;
}

#[test]
fn disarm_svg_blocks_css_string_comment_smuggling_and_foreign_attrs() {
    // F-04: CSS comment opener inside quoted string must not hide url(...).
    let svg = br#"<?xml version="1.0" encoding="UTF-8"?>
<svg xmlns="http://www.w3.org/2000/svg" xmlns:foo="urn:foo">
  <style>a{content:"/*";background:url(https://evil.invalid/leak);content:"*/";}</style>
  <rect id="1" foo:id="2" width="10" height="10"
        style='content:"/*";background:url(https://evil.invalid/inline);content:"*/";'/>
</svg>"#;
    let disarmed = disarm_svg(svg, &DisarmOptions::strict()).expect("disarm svg");
    assert!(
        disarmed.report.output_safe,
        "disarmed SVG must be well-formed and safe: {}",
        disarmed.xml
    );
    assert!(
        !disarmed.xml.contains("evil.invalid"),
        "CSS string-comment smuggled URL leaked: {}",
        disarmed.xml
    );
    assert!(
        parse_xml_with_options(&disarmed.xml, XmlParseOptions::strict()).is_ok(),
        "deduplicated/foreign-filtered SVG must remain well-formed XML: {}",
        disarmed.xml
    );
}

#[test]
fn audit_and_disarm_block_embedded_xslt_prefixed_doc_schemes_legacy_xinclude_and_active_xhtml_svg()
{
    // F-05a: Simplified XSLT stylesheet (<html xsl:version="1.0">).
    let simplified_xslt =
        br#"<html xsl:version="1.0" xmlns:xsl="http://www.w3.org/1999/XSL/Transform">
      <xsl:value-of select="document('http://169.254.169.254/latest')"/>
    </html>"#;
    let audit1 = audit_xml_security(simplified_xslt);
    assert!(!audit1.safe);
    assert!(
        audit1
            .findings
            .iter()
            .any(|f| f.code == SecurityFindingCode::XsltExternalDocument)
    );
    let d1 = disarm_xml(simplified_xslt, &DisarmOptions::strict()).expect("disarm simplified xslt");
    assert!(!d1.xml.contains("169.254.169.254"));
    assert!(d1.report.output_safe);

    // F-05a: Embedded XSLT inside XMLDSig <ds:Transform>.
    let xmldsig_xslt = br#"<Doc xmlns:ds="http://www.w3.org/2000/09/xmldsig#">
      <ds:Signature><ds:SignedInfo><ds:Reference URI=""><ds:Transforms>
        <ds:Transform Algorithm="http://www.w3.org/TR/1999/REC-xslt-19991116">
          <xsl:stylesheet version="1.0" xmlns:xsl="http://www.w3.org/1999/XSL/Transform">
            <xsl:template match="/"><xsl:value-of select="fn:doc('file:/etc/passwd')"/></xsl:template>
          </xsl:stylesheet>
        </ds:Transform>
      </ds:Transforms></ds:Reference></ds:SignedInfo></ds:Signature>
    </Doc>"#;
    let audit2 = audit_xml_security(xmldsig_xslt);
    assert!(!audit2.safe);
    assert!(
        audit2
            .findings
            .iter()
            .any(|f| f.code == SecurityFindingCode::XsltScriptExtension)
    );
    assert!(
        audit2
            .findings
            .iter()
            .any(|f| f.code == SecurityFindingCode::XsltExternalDocument)
    );
    let d2 = disarm_xml(xmldsig_xslt, &DisarmOptions::strict()).expect("disarm xmldsig xslt");
    assert!(!d2.xml.contains("REC-xslt-19991116"));
    assert!(!d2.xml.contains("/etc/passwd"));
    assert!(d2.report.output_safe);

    // F-05b & F-05c: Prefixed fn:doc / xsl:number/@value / non-HTTP schemes / Windows drive path.
    let prefixed_and_schemes = br#"<xsl:stylesheet version="1.0"
      xmlns:xsl="http://www.w3.org/1999/XSL/Transform"
      xmlns:fn="http://www.w3.org/2005/xpath-functions"
      xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance"
      xsi:schemaLocation="urn:ns file:/etc/passwd">
      <xsl:template match="/">
        <xsl:number value="fn:document('netdoc:/etc/passwd')"/>
        <xsl:value-of select="fn:unparsed-text('ldap://evil.invalid/a')"/>
      </xsl:template>
    </xsl:stylesheet>"#;
    let audit3 = audit_xml_security(prefixed_and_schemes);
    assert!(!audit3.safe);
    assert!(
        audit3
            .findings
            .iter()
            .any(|f| f.code == SecurityFindingCode::ExternalSchemaLocation)
    );
    assert!(
        audit3
            .findings
            .iter()
            .filter(|f| f.code == SecurityFindingCode::XsltExternalDocument)
            .count()
            >= 2
    );
    let d3 = disarm_xml(prefixed_and_schemes, &DisarmOptions::strict()).expect("disarm schemes");
    assert!(!d3.xml.contains("/etc/passwd"));
    assert!(!d3.xml.contains("ldap://"));
    assert!(d3.report.output_safe);

    // F-05d: Embedded SVG and active XHTML elements stripped by disarm_xml.
    let embedded = br#"<root>
      <svg xmlns="http://www.w3.org/2000/svg"><script>alert(1)</script><rect width="5" height="5"/></svg>
      <html xmlns="http://www.w3.org/1999/xhtml"><script>alert(2)</script><p onclick="alert(3)">ok</p></html>
    </root>"#;
    let d4 = disarm_xml(embedded, &DisarmOptions::strict()).expect("disarm embedded svg/xhtml");
    assert!(!d4.xml.contains("<script"));
    assert!(!d4.xml.contains("onclick"));
    assert!(d4.xml.contains("ok"));
    assert!(d4.report.output_safe);

    // F-05e & F-08a: Legacy XInclude 2003 + stripped-namespace attribute must stay well-formed.
    let xinc_2003 = br#"<root xmlns:xi="http://www.w3.org/2003/XInclude" xi:a="1"><xi:include href="file:/etc/passwd"/><ok/></root>"#;
    let audit5 = audit_xml_security(xinc_2003);
    assert!(!audit5.safe);
    assert!(
        audit5
            .findings
            .iter()
            .any(|f| f.code == SecurityFindingCode::XIncludeDirective)
    );
    let d5 = disarm_xml(xinc_2003, &DisarmOptions::strict()).expect("disarm legacy xinclude");
    assert!(!d5.xml.contains("include"));
    assert!(!d5.xml.contains("xi:a"));
    assert!(d5.report.output_safe);
    assert!(parse_xml_with_options(&d5.xml, XmlParseOptions::strict()).is_ok());
}

#[test]
fn audit_and_strict_decoder_block_hyphenless_utf7_bom_mismatch_and_quadratic_blowup() {
    // F-06: Hyphenless UTF-7 payloads (+ADwAIQ-DOCTYPE, +ADwAPw-xml).
    for payload in [
        b"+ADwAIQ-DOCTYPE r>+ADw-r/>".as_slice(),
        b"+ADwAPw-xml version=\"1.0\"?>+ADw-r/>".as_slice(),
    ] {
        assert!(decode_xml_bytes_strict(payload).is_err());
        let report = audit_xml_security(payload);
        assert!(!report.safe);
        assert!(
            report
                .findings
                .iter()
                .any(|f| f.code == SecurityFindingCode::UnsafeXmlEncoding)
        );
        assert!(disarm_xml(payload, &DisarmOptions::strict()).is_err());
    }

    // F-07: UTF-8 BOM + conflicting Shift_JIS XML declaration.
    let bom_mismatch = b"\xEF\xBB\xBF<?xml version=\"1.0\" encoding=\"Shift_JIS\"?><root/>";
    let bom_report = audit_xml_security(bom_mismatch);
    assert!(!bom_report.safe);
    assert!(
        bom_report
            .findings
            .iter()
            .any(|f| f.code == SecurityFindingCode::UnsafeXmlEncoding)
    );
    assert!(disarm_xml(bom_mismatch, &DisarmOptions::strict()).is_err());

    // F-12: Single-entity quadratic blowup classified under EntityExpansionRisk.
    let quad = format!(
        "<!DOCTYPE r [<!ENTITY a \"AAAA\">]><r>{}</r>",
        "&a;".repeat(12)
    );
    let quad_report = audit_xml_security(quad.as_bytes());
    assert!(!quad_report.safe);
    assert!(
        quad_report
            .findings
            .iter()
            .any(|f| f.code == SecurityFindingCode::EntityExpansionRisk)
    );
}

#[test]
fn disarm_document_classifies_comment_padded_svg_as_svg() {
    // F-09: SVG preceded by >4 KiB comment must still be classified as kind="svg" / image/svg+xml.
    let padded_svg = format!(
        "<!--{}--><svg xmlns=\"http://www.w3.org/2000/svg\"><script>alert(1)</script><rect width=\"10\" height=\"10\"/></svg>",
        "A".repeat(5000)
    );
    let out = sorane_xml::disarm_document(padded_svg.as_bytes(), &DisarmOptions::strict())
        .expect("disarm padded svg");
    assert_eq!(out.kind, "svg");
    assert_eq!(out.mime_type, "image/svg+xml");
    assert_eq!(out.extension, "svg");
    let text = String::from_utf8(out.bytes).expect("utf-8");
    assert!(!text.contains("<script"));
    assert!(out.report.output_safe);
}

#[cfg(feature = "jp-gov")]
#[test]
fn egov_issued_doc_prefers_signed_body_metadata_over_unsigned_front() {
    // F-10: Unsigned <FRONT><件名> must not spoof doc.title / metadata over signed <BODY><件名>.
    let generic_doc = r#"<?xml version="1.0" encoding="UTF-8"?>
<DOC>
  <FRONT><件名>偽装された件名</件名><発行機関>偽装機関</発行機関></FRONT>
  <BODY><件名>正規署名済み件名</件名><発行機関>正規機関</発行機関></BODY>
</DOC>"#
        .as_bytes();
    let doc = sorane_xml::inspect(generic_doc).expect("inspect issued DOC");
    assert_eq!(doc.title, "正規署名済み件名");
    let issuer = doc
        .metadata
        .iter()
        .find(|kv| kv.label == "発行機関")
        .map(|kv| kv.value.as_str());
    assert_eq!(issuer, Some("正規機関"));

    let egov_doc = r#"<?xml version="1.0" encoding="UTF-8"?>
<DOC>
  <FRONT><電子公文書/><件名>偽装された件名</件名></FRONT>
  <BODY><件名>正規署名済み件名</件名></BODY>
</DOC>"#
        .as_bytes();
    let doc2 = sorane_xml::inspect(egov_doc).expect("inspect egov issued DOC");
    assert_eq!(doc2.title, "正規署名済み件名");
    let subject = doc2
        .metadata
        .iter()
        .find(|kv| kv.label == "件名")
        .map(|kv| kv.value.as_str());
    assert_eq!(subject, Some("正規署名済み件名"));
}

#[test]
fn stylesheet_href_rejects_traversal_absolute_backslash_drive_and_control_chars() {
    use sorane_xml::xml_util::extract_stylesheet_href;

    for bad in [
        r#"<?xml-stylesheet type="text/xsl" href="/etc/passwd"?><Root/>"#,
        r#"<?xml-stylesheet type="text/xsl" href="../evil.xsl"?><Root/>"#,
        r#"<?xml-stylesheet type="text/xsl" href=".."?><Root/>"#,
        r#"<?xml-stylesheet type="text/xsl" href="a/../b.xsl"?><Root/>"#,
        r#"<?xml-stylesheet type="text/xsl" href="a/.."?><Root/>"#,
        r#"<?xml-stylesheet type="text/xsl" href="\windows\win.ini"?><Root/>"#,
        r#"<?xml-stylesheet type="text/xsl" href="sub\style.xsl"?><Root/>"#,
        r#"<?xml-stylesheet type="text/xsl" href="C:\evil.xsl"?><Root/>"#,
        r#"<?xml-stylesheet type="text/xsl" href="C:evil.xsl"?><Root/>"#,
        "<?xml-stylesheet type=\"text/xsl\" href=\"evil.xsl\0\"?><Root/>",
        "<?xml-stylesheet type=\"text/xsl\" href=\"a\nb.xsl\"?><Root/>",
    ] {
        assert_eq!(
            extract_stylesheet_href(bad),
            None,
            "must reject unsafe stylesheet href: {bad:?}"
        );
    }
    assert_eq!(
        extract_stylesheet_href(
            r#"<?xml-stylesheet type="text/xsl" href="styles/main.xsl"?><Root/>"#
        )
        .as_deref(),
        Some("styles/main.xsl")
    );

    // GovDocument CDR must strip traversal xml-stylesheet PIs rather than preserving them.
    let disarmed = disarm_xml(
        br#"<?xml version="1.0"?><?xml-stylesheet type="text/xsl" href="../evil.xsl"?><Root/>"#,
        &DisarmOptions::gov_document(),
    )
    .expect("disarm xml");
    assert!(!disarmed.xml.contains("xml-stylesheet"));
}

#[cfg(feature = "zip")]
#[test]
fn zip_audit_detects_duplicate_entry_shadowing_and_symlinks() {
    fn crc32(data: &[u8]) -> u32 {
        let mut crc = !0u32;
        for &b in data {
            crc ^= u32::from(b);
            for _ in 0..8 {
                let mask = (crc & 1).wrapping_neg();
                crc = (crc >> 1) ^ (0xEDB8_8320u32 & mask);
            }
        }
        !crc
    }
    fn build_raw_zip(entries: &[(&str, &[u8], u16, u32)]) -> Vec<u8> {
        let mut out = Vec::new();
        let mut cd = Vec::new();
        for &(name, body, version_made_by, external_attrs) in entries {
            let off = out.len() as u32;
            let c = crc32(body);
            let n = name.as_bytes();
            let sz = body.len() as u32;
            out.extend_from_slice(&[0x50, 0x4B, 0x03, 0x04]);
            out.extend_from_slice(&20u16.to_le_bytes());
            out.extend_from_slice(&0x0800u16.to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes());
            out.extend_from_slice(&c.to_le_bytes());
            out.extend_from_slice(&sz.to_le_bytes());
            out.extend_from_slice(&sz.to_le_bytes());
            out.extend_from_slice(&(n.len() as u16).to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes());
            out.extend_from_slice(n);
            out.extend_from_slice(body);

            cd.extend_from_slice(&[0x50, 0x4B, 0x01, 0x02]);
            cd.extend_from_slice(&version_made_by.to_le_bytes());
            cd.extend_from_slice(&20u16.to_le_bytes());
            cd.extend_from_slice(&0x0800u16.to_le_bytes());
            cd.extend_from_slice(&0u16.to_le_bytes());
            cd.extend_from_slice(&0u16.to_le_bytes());
            cd.extend_from_slice(&0u16.to_le_bytes());
            cd.extend_from_slice(&c.to_le_bytes());
            cd.extend_from_slice(&sz.to_le_bytes());
            cd.extend_from_slice(&sz.to_le_bytes());
            cd.extend_from_slice(&(n.len() as u16).to_le_bytes());
            cd.extend_from_slice(&0u16.to_le_bytes());
            cd.extend_from_slice(&0u16.to_le_bytes());
            cd.extend_from_slice(&0u16.to_le_bytes());
            cd.extend_from_slice(&0u16.to_le_bytes());
            cd.extend_from_slice(&external_attrs.to_le_bytes());
            cd.extend_from_slice(&off.to_le_bytes());
            cd.extend_from_slice(n);
        }
        let cd_off = out.len() as u32;
        let cd_sz = cd.len() as u32;
        let cnt = entries.len() as u16;
        out.extend_from_slice(&cd);
        out.extend_from_slice(&[0x50, 0x4B, 0x05, 0x06]);
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&cnt.to_le_bytes());
        out.extend_from_slice(&cnt.to_le_bytes());
        out.extend_from_slice(&cd_sz.to_le_bytes());
        out.extend_from_slice(&cd_off.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out
    }

    // 1. Duplicate entry shadowing: benign first entry, XXE second entry.
    let xxe = br#"<?xml version="1.0"?><!DOCTYPE a [<!ENTITY x SYSTEM "file:///etc/passwd">]><a/>"#;
    let dup_zip = build_raw_zip(&[("notice.xml", b"<ok/>", 20, 0), ("notice.xml", xxe, 20, 0)]);
    let report = audit_zip_security(&dup_zip);
    assert!(!report.safe, "duplicate ZIP entry must fail audit");
    let codes: Vec<SecurityFindingCode> = report.findings.iter().map(|f| f.code).collect();
    assert!(
        codes.contains(&SecurityFindingCode::ZipEntryUnsafePath),
        "expected ZipEntryUnsafePath for duplicate entry: {codes:?}"
    );
    assert!(
        codes.contains(&SecurityFindingCode::ExternalEntityDeclaration),
        "expected shadowed XXE entry to also be audited: {codes:?}"
    );

    // CDR drops the duplicate entry and repacks cleanly.
    let disarmed = disarm_zip(&dup_zip, &DisarmOptions::strict()).expect("disarm dup zip");
    assert!(disarmed.report.output_safe);
    assert!(
        disarmed
            .report
            .actions
            .iter()
            .any(|a| a.rule_id == "CDR-ZIP-DUPLICATE")
    );

    // 2. Unix symlink entry in ZIP is flagged as ZipEntryUnsafePath.
    let symlink_zip = build_raw_zip(&[(
        "sym.xml",
        b"/etc/passwd",
        (3u16 << 8) | 20,
        0o120777u32 << 16,
    )]);
    let sym_report = audit_zip_security(&symlink_zip);
    assert!(!sym_report.safe);
    assert!(
        sym_report
            .findings
            .iter()
            .any(|f| f.code == SecurityFindingCode::ZipEntryUnsafePath),
        "expected ZipEntryUnsafePath for symlink entry: {:?}",
        sym_report.findings
    );
}

#[cfg(all(feature = "zip", feature = "pdf"))]
#[test]
fn zip_audits_and_disarms_embedded_pdfs() {
    fn crc32(data: &[u8]) -> u32 {
        let mut crc = !0u32;
        for &b in data {
            crc ^= u32::from(b);
            for _ in 0..8 {
                let mask = (crc & 1).wrapping_neg();
                crc = (crc >> 1) ^ (0xEDB8_8320u32 & mask);
            }
        }
        !crc
    }
    fn build_zip(entries: &[(&str, &[u8])]) -> Vec<u8> {
        let mut out = Vec::new();
        let mut cd = Vec::new();
        for &(name, body) in entries {
            let off = out.len() as u32;
            let c = crc32(body);
            let n = name.as_bytes();
            let sz = body.len() as u32;
            out.extend_from_slice(&[0x50, 0x4B, 0x03, 0x04]);
            out.extend_from_slice(&20u16.to_le_bytes());
            out.extend_from_slice(&0x0800u16.to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes());
            out.extend_from_slice(&c.to_le_bytes());
            out.extend_from_slice(&sz.to_le_bytes());
            out.extend_from_slice(&sz.to_le_bytes());
            out.extend_from_slice(&(n.len() as u16).to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes());
            out.extend_from_slice(n);
            out.extend_from_slice(body);

            cd.extend_from_slice(&[0x50, 0x4B, 0x01, 0x02]);
            cd.extend_from_slice(&20u16.to_le_bytes());
            cd.extend_from_slice(&20u16.to_le_bytes());
            cd.extend_from_slice(&0x0800u16.to_le_bytes());
            cd.extend_from_slice(&0u16.to_le_bytes());
            cd.extend_from_slice(&0u16.to_le_bytes());
            cd.extend_from_slice(&0u16.to_le_bytes());
            cd.extend_from_slice(&c.to_le_bytes());
            cd.extend_from_slice(&sz.to_le_bytes());
            cd.extend_from_slice(&sz.to_le_bytes());
            cd.extend_from_slice(&(n.len() as u16).to_le_bytes());
            cd.extend_from_slice(&0u16.to_le_bytes());
            cd.extend_from_slice(&0u16.to_le_bytes());
            cd.extend_from_slice(&0u16.to_le_bytes());
            cd.extend_from_slice(&0u16.to_le_bytes());
            cd.extend_from_slice(&0u32.to_le_bytes());
            cd.extend_from_slice(&off.to_le_bytes());
            cd.extend_from_slice(n);
        }
        let cd_off = out.len() as u32;
        let cd_sz = cd.len() as u32;
        let cnt = entries.len() as u16;
        out.extend_from_slice(&cd);
        out.extend_from_slice(&[0x50, 0x4B, 0x05, 0x06]);
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&cnt.to_le_bytes());
        out.extend_from_slice(&cnt.to_le_bytes());
        out.extend_from_slice(&cd_sz.to_le_bytes());
        out.extend_from_slice(&cd_off.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out
    }

    // Minimal valid PDF with a /JavaScript /OpenAction payload.
    let objs: Vec<&[u8]> = vec![
        b"<< /Type /Catalog /Pages 2 0 R /OpenAction 5 0 R >>",
        b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
        b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Contents 4 0 R >>",
        b"<< /Length 14 >>\nstream\nBT (Hi) Tj ET\nendstream",
        b"<< /Type /Action /S /JavaScript /JS (app.alert(1);) >>",
    ];
    let mut hostile_pdf = Vec::new();
    hostile_pdf.extend_from_slice(b"%PDF-1.7\n");
    let mut offsets = vec![0usize];
    for (i, obj) in objs.iter().enumerate() {
        offsets.push(hostile_pdf.len());
        hostile_pdf.extend_from_slice(format!("{} 0 obj\n", i + 1).as_bytes());
        hostile_pdf.extend_from_slice(obj);
        hostile_pdf.extend_from_slice(b"\nendobj\n");
    }
    let xref_off = hostile_pdf.len();
    hostile_pdf.extend_from_slice(format!("xref\n0 {}\n", objs.len() + 1).as_bytes());
    hostile_pdf.extend_from_slice(b"0000000000 65535 f \n");
    for off in &offsets[1..] {
        hostile_pdf.extend_from_slice(format!("{off:010} 00000 n \n").as_bytes());
    }
    hostile_pdf.extend_from_slice(
        format!(
            "trailer\n<< /Size {} /Root 1 0 R >>\nstartxref\n{xref_off}\n%%EOF\n",
            objs.len() + 1
        )
        .as_bytes(),
    );

    let zip = build_zip(&[
        ("attachment.pdf", &hostile_pdf),
        ("broken.pdf", b"%PDF-1.7\ngarbage"),
    ]);

    // 1. audit_zip_security detects PdfJavaScript inside attachment.pdf.
    let audit = audit_zip_security(&zip);
    assert!(!audit.safe);
    assert!(
        audit
            .findings
            .iter()
            .any(|f| f.code == SecurityFindingCode::PdfJavaScript),
        "expected PdfJavaScript finding in ZIP audit: {:?}",
        audit.findings
    );

    // 2. GovDocument profile disarms valid PDF (stripping JS) and blocks unparseable PDF.
    let gov = disarm_zip(&zip, &DisarmOptions::gov_document()).expect("gov disarm zip");
    assert!(gov.report.output_safe, "gov output must be safe");
    assert!(gov.retained_entries.contains(&"attachment.pdf".to_owned()));
    assert!(!gov.retained_entries.contains(&"broken.pdf".to_owned()));
    assert!(
        gov.report
            .actions
            .iter()
            .any(|a| a.rule_id == "CDR-ZIP-UNSAFE-PDF")
    );
    let reaudit = audit_zip_security(&gov.bytes);
    assert!(reaudit.safe, "re-audit findings: {:?}", reaudit.findings);

    // 3. Strict profile blocks PDF entries outright.
    let strict = disarm_zip(&zip, &DisarmOptions::strict()).expect("strict disarm zip");
    assert!(strict.retained_entries.is_empty());
}

#[cfg(feature = "jp-gov")]
#[test]
fn plateau_streaming_handles_multibyte_utf8_at_header_slice_boundary_and_deep_header() {
    use sorane_xml::formats::plateau::parse_plateau_citygml_streaming;

    // Pad with multi-byte Japanese characters so root_open.1 + 131_072 lands mid-UTF-8 char.
    let mut xml = String::from(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<core:CityModel xmlns:core="http://www.opengis.net/citygml/2.0" xmlns:gml="http://www.opengis.net/gml">
<gml:description>"#,
    );
    while xml.len() < 140_000 {
        xml.push('あ');
    }
    xml.push_str(
        r#"</gml:description>
<core:cityObjectMember><bldg:Building xmlns:bldg="http://www.opengis.net/citygml/building/2.0" gml:id="b1"/></core:cityObjectMember>
</core:CityModel>"#,
    );
    let parsed =
        parse_plateau_citygml_streaming(xml.as_bytes()).expect("must not panic on UTF-8 boundary");
    assert_eq!(parsed.version, "2.0");

    // Deeply nested header (>128) falls back cleanly to bounded stub parsing without stack/DOM DoS.
    let mut deep = String::from(
        r#"<?xml version="1.0" encoding="UTF-8"?><core:CityModel xmlns:core="http://www.opengis.net/citygml/2.0">"#,
    );
    for _ in 0..160 {
        deep.push_str("<a>");
    }
    for _ in 0..160 {
        deep.push_str("</a>");
    }
    deep.push_str("</core:CityModel>");
    let parsed_deep =
        parse_plateau_citygml_streaming(deep.as_bytes()).expect("bounded fallback on deep header");
    assert_eq!(parsed_deep.version, "2.0");
}

#[cfg(feature = "xslt")]
#[test]
fn xpath_translate_is_linear_preserves_first_match_and_enforces_byte_limit() {
    use sorane_xml::xslt::{PureRustXslt1Engine, XsltEngine, XsltOptions};

    // First-occurrence rule: duplicate 'a' in from-string must use first replacement '1'.
    let xsl_first = r#"<xsl:stylesheet version="1.0" xmlns:xsl="http://www.w3.org/1999/XSL/Transform">
      <xsl:template match="/"><out><xsl:value-of select="translate('abca', 'aba', '123')"/></out></xsl:template>
    </xsl:stylesheet>"#;
    let res = PureRustXslt1Engine::new()
        .transform("<r/>", xsl_first, None, &XsltOptions::default())
        .expect("translate first-match");
    assert!(
        res.content.contains("<out>12c1</out>"),
        "got: {:?}",
        res.content
    );

    // 1-byte ASCII -> 4-byte emoji amplification must fail when exceeding max_output_bytes.
    let xml = format!("<r>{}</r>", "a".repeat(2_000));
    let xsl_amp = r#"<xsl:stylesheet version="1.0" xmlns:xsl="http://www.w3.org/1999/XSL/Transform">
      <xsl:template match="/"><xsl:value-of select="translate(/r, 'a', '😀')"/></xsl:template>
    </xsl:stylesheet>"#;
    let opts = XsltOptions {
        max_output_bytes: 4_096,
        ..XsltOptions::default()
    };
    let err = PureRustXslt1Engine::new()
        .transform(&xml, xsl_amp, None, &opts)
        .expect_err("translate byte amplification must hit SizeLimit");
    assert!(
        err.to_string().contains("translate()"),
        "unexpected error: {err}"
    );
}

#[cfg(all(feature = "zip", not(feature = "pdf")))]
#[test]
fn zip_disarm_blocks_pdfs_when_pdf_feature_disabled() {
    fn crc32(data: &[u8]) -> u32 {
        let mut crc = !0u32;
        for &b in data {
            crc ^= u32::from(b);
            for _ in 0..8 {
                let mask = (crc & 1).wrapping_neg();
                crc = (crc >> 1) ^ (0xEDB8_8320u32 & mask);
            }
        }
        !crc
    }
    let name = b"doc.pdf";
    let body = b"%PDF-1.7\n1 0 obj<<>>endobj";
    let c = crc32(body);
    let sz = body.len() as u32;
    let mut out = Vec::new();
    out.extend_from_slice(&[0x50, 0x4B, 0x03, 0x04]);
    out.extend_from_slice(&20u16.to_le_bytes());
    out.extend_from_slice(&0x0800u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&c.to_le_bytes());
    out.extend_from_slice(&sz.to_le_bytes());
    out.extend_from_slice(&sz.to_le_bytes());
    out.extend_from_slice(&(name.len() as u16).to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(name);
    out.extend_from_slice(body);
    let cd_off = out.len() as u32;
    let mut cd = Vec::new();
    cd.extend_from_slice(&[0x50, 0x4B, 0x01, 0x02]);
    cd.extend_from_slice(&20u16.to_le_bytes());
    cd.extend_from_slice(&20u16.to_le_bytes());
    cd.extend_from_slice(&0x0800u16.to_le_bytes());
    cd.extend_from_slice(&0u16.to_le_bytes());
    cd.extend_from_slice(&0u16.to_le_bytes());
    cd.extend_from_slice(&0u16.to_le_bytes());
    cd.extend_from_slice(&c.to_le_bytes());
    cd.extend_from_slice(&sz.to_le_bytes());
    cd.extend_from_slice(&sz.to_le_bytes());
    cd.extend_from_slice(&(name.len() as u16).to_le_bytes());
    cd.extend_from_slice(&0u16.to_le_bytes());
    cd.extend_from_slice(&0u16.to_le_bytes());
    cd.extend_from_slice(&0u16.to_le_bytes());
    cd.extend_from_slice(&0u16.to_le_bytes());
    cd.extend_from_slice(&0u32.to_le_bytes());
    cd.extend_from_slice(&0u32.to_le_bytes());
    cd.extend_from_slice(name);
    let cd_sz = cd.len() as u32;
    out.extend_from_slice(&cd);
    out.extend_from_slice(&[0x50, 0x4B, 0x05, 0x06]);
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&1u16.to_le_bytes());
    out.extend_from_slice(&1u16.to_le_bytes());
    out.extend_from_slice(&cd_sz.to_le_bytes());
    out.extend_from_slice(&cd_off.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());

    let gov =
        disarm_zip(&out, &DisarmOptions::gov_document()).expect("disarm zip without pdf feature");
    assert!(gov.retained_entries.is_empty());
    assert!(
        gov.report
            .actions
            .iter()
            .any(|a| a.rule_id == "CDR-ZIP-UNSANITIZED-PDF")
    );
}

#[cfg(unix)]
#[test]
fn register_views_dir_skips_symlinks() {
    use std::os::unix::fs::symlink;

    let dir = std::env::temp_dir().join(format!(
        "sorane_views_dir_symlink_test_{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("create temp dir");
    let target = dir.join("target_view");
    std::fs::write(
        &target,
        r#"{"version":2,"id":"sym-view","title":"Sym","root":{"name":"Sym"},"entries":[]}"#,
    )
    .expect("write target");
    symlink(&target, dir.join("linked.json")).expect("create symlink");

    let mut reg = sorane_xml::FormatRegistry::empty();
    let count = reg.register_views_dir(&dir).expect("register_views_dir");
    assert_eq!(count, 0, "symlinked .json view file must be skipped");
    let _ = std::fs::remove_dir_all(&dir);
}

#[cfg(feature = "signature-verification")]
#[test]
fn xmldsig_c14n_precheck_rejects_namespace_amplification_bomb_rapidly() {
    use sorane_xml::{GovXmlError, verify_xml_signatures};
    use std::time::{Duration, Instant};

    // 400 long xmlns declarations on root (~120 bytes each ≈ 48 KiB in-scope per element)
    // paired with 2,000 child elements -> ~96 MiB estimated namespace footprint (> 64 MiB cap)
    // from only ~60 KiB of XML input.
    let mut xml = String::with_capacity(96 * 1024);
    xml.push_str(
        r#"<?xml version="1.0" encoding="UTF-8"?><Root xmlns:ds="http://www.w3.org/2000/09/xmldsig#""#,
    );
    let pad = "a".repeat(90);
    for i in 0..400 {
        xml.push_str(&format!(
            r#" xmlns:p{i:03}="https://example.invalid/ns/{i:03}/{pad}""#
        ));
    }
    xml.push('>');
    // Mix nested containers and sibling leaves while staying well below MAX_XML_DEPTH.
    for g in 0..20 {
        xml.push_str(&format!("<g{g}>"));
        for _ in 0..100 {
            xml.push_str("<x/>");
        }
        xml.push_str(&format!("</g{g}>"));
    }
    xml.push_str(
        r#"<ds:Signature><ds:SignedInfo>
          <ds:CanonicalizationMethod Algorithm="http://www.w3.org/TR/2001/REC-xml-c14n-20010315"/>
          <ds:SignatureMethod Algorithm="http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"/>
          <ds:Reference URI="">
            <ds:Transforms>
              <ds:Transform Algorithm="http://www.w3.org/2000/09/xmldsig#enveloped-signature"/>
            </ds:Transforms>
            <ds:DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"/>
            <ds:DigestValue>AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=</ds:DigestValue>
          </ds:Reference>
        </ds:SignedInfo><ds:SignatureValue>AA==</ds:SignatureValue></ds:Signature></Root>"#,
    );
    assert!(
        xml.len() < 128 * 1024,
        "bomb input should stay small ({} bytes)",
        xml.len()
    );

    let started = Instant::now();
    let err = verify_xml_signatures(xml.as_bytes())
        .expect_err("C14N namespace amplification bomb must be rejected");
    let elapsed = started.elapsed();

    assert!(
        matches!(err, GovXmlError::SizeLimit(ref msg) if msg.contains("namespace footprint")),
        "expected SizeLimit for namespace footprint, got: {err:?}"
    );
    assert!(
        elapsed < Duration::from_secs(5),
        "C14N pre-check took too long ({elapsed:?})"
    );

    // Normal XML with typical namespaces and elements must not trip the pre-check.
    let mut normal = String::from(
        r#"<?xml version="1.0" encoding="UTF-8"?><Root xmlns="urn:example:doc" xmlns:ds="http://www.w3.org/2000/09/xmldsig#">"#,
    );
    for _ in 0..200 {
        normal.push_str("<Item>ok</Item>");
    }
    normal.push_str("</Root>");
    assert!(verify_xml_signatures(normal.as_bytes()).is_ok());
}

#[cfg(feature = "xslt")]
#[test]
fn sandbox_handles_non_ascii_bang_tags_multiline_css_and_inline_braces() {
    // Non-ASCII bytes after `<!` must not panic on UTF-8 char boundaries.
    let non_ascii = "<!あいうえお><p>safe</p>";
    let out = sanitize_form_html(non_ascii, &SandboxOptions::default()).html;
    assert!(out.contains("<p>safe</p>"));

    // Multiline `image-set(\n"https://..."\n)` must be dropped while a valid sibling CSS rule survives.
    let css_html = r#"<style>
.good { color: #123456; }
.evil { background-image: image-set(
  "https://evil.example/leak.png" 1x
); }
</style><p class="good">ok</p>"#;
    let css_out = sanitize_form_html(css_html, &SandboxOptions::default()).html;
    assert!(
        css_out.contains(".good"),
        "valid sibling rule must survive: {css_out}"
    );
    assert!(
        !css_out.contains("evil.example") && !css_out.contains("image-set"),
        "multiline external image-set must be stripped: {css_out}"
    );

    // Inline `style` must strip `{` / `}` and `@import` to block selector breakout.
    let brace_html =
        r#"<p style="color:red}body{background:url(https://evil.example);@import 'x';">text</p>"#;
    let brace_out = sanitize_form_html(brace_html, &SandboxOptions::default()).html;
    assert!(
        !brace_out.contains("body{")
            && !brace_out.contains("@import")
            && !brace_out.contains("evil.example"),
        "inline style breakout must be neutralized: {brace_out}"
    );
}

#[test]
fn audit_and_encoding_catch_pi_comment_smuggling_quoted_href_and_padded_bom_mismatch() {
    // General PI `<?x <!-- ?>` must not open a comment that hides a following `<!DOCTYPE>`.
    let pi_smuggle = br#"<?x <!-- ?><!DOCTYPE foo [<!ENTITY a "b">]><foo>&a;</foo>"#;
    let report = audit_xml_security(pi_smuggle);
    assert!(
        !report.safe,
        "PI comment smuggling must not bypass DOCTYPE detection"
    );
    assert!(
        report.findings.iter().any(|f| matches!(
            f.code,
            SecurityFindingCode::DoctypeInternalSubset
                | SecurityFindingCode::DoctypeExternalSystem
                | SecurityFindingCode::EntityExpansionRisk
        )),
        "expected DOCTYPE/ENTITY finding, got: {:?}",
        report.findings
    );

    // Quote-aware pseudo-attribute parsing must not be fooled by `href=` inside `title="..."`.
    let pi_href = br#"<?xml-stylesheet type="text/xsl" title=" href='safe.xsl' " href="https://evil.example/x.xsl"?><Doc/>"#;
    let href_report = audit_xml_security(pi_href);
    assert!(
        !href_report.safe
            && href_report
                .findings
                .iter()
                .any(|f| f.code == SecurityFindingCode::ExternalStylesheetPi),
        "external xml-stylesheet href must be detected despite quoted decoy: {:?}",
        href_report.findings
    );

    // UTF-8 BOM followed by >256 bytes of whitespace and Shift_JIS declaration must fail strict decode.
    let mut padded = vec![0xEF, 0xBB, 0xBF];
    padded.extend(std::iter::repeat_n(b' ', 300));
    padded.extend_from_slice(br#"<?xml version="1.0" encoding="Shift_JIS"?><Doc/>"#);
    assert!(
        decode_xml_bytes_strict(&padded).is_err(),
        "whitespace-padded BOM/encoding mismatch must be rejected"
    );
}

#[cfg(feature = "xslt")]
#[test]
fn xslt_hardening_blocks_attr_set_dag_nan_sort_dot_slash_schemes_and_rawtext_breakout() {
    let engine = PureRustXslt1Engine;

    // Empty-body exponential `xsl:attribute-set` DAG must hit step budget cleanly without hanging.
    let mut dag_xsl = String::from(
        r#"<xsl:stylesheet version="1.0" xmlns:xsl="http://www.w3.org/1999/XSL/Transform">"#,
    );
    for i in 0..24 {
        let next = i + 1;
        dag_xsl.push_str(&format!(
            r#"<xsl:attribute-set name="s{i}" use-attribute-sets="s{next} s{next}"/>"#
        ));
    }
    dag_xsl.push_str(
        r#"<xsl:attribute-set name="s24"/>
<xsl:template match="/"><div xsl:use-attribute-sets="s0">ok</div></xsl:template>
</xsl:stylesheet>"#,
    );
    let opts = XsltOptions {
        max_steps: 2_000,
        ..XsltOptions::default()
    };
    let err = engine
        .transform("<r/>", &dag_xsl, None, &opts)
        .expect_err("exponential empty-body attribute-set DAG must hit step budget");
    assert!(
        matches!(err, sorane_xml::GovXmlError::Xslt(ref msg) if msg.contains("step limit")),
        "expected Xslt step limit error, got {err:?}"
    );

    // Numeric `xsl:sort` containing NaN text values must not panic.
    let nan_xml = "<r><i>abc</i><i>10</i><i>def</i><i>2</i></r>";
    let nan_xsl = r#"<xsl:stylesheet version="1.0" xmlns:xsl="http://www.w3.org/1999/XSL/Transform">
<xsl:output method="html"/>
<xsl:template match="/"><p><xsl:for-each select="r/i"><xsl:sort select="." data-type="number"/><xsl:value-of select="."/>,</xsl:for-each></p></xsl:template>
</xsl:stylesheet>"#;
    let sorted = engine
        .transform(nan_xml, nan_xsl, None, &XsltOptions::default())
        .expect("NaN numeric sort must not panic")
        .content;
    assert!(sorted.contains("2,10,"), "unexpected sort output: {sorted}");

    // `./`-prefixed schemes and drive letters must be rejected by `normalize_rel_path`.
    assert!(sorane_xml::xslt::normalize_rel_path("", "./javascript:alert(1)").is_err());
    assert!(sorane_xml::xslt::normalize_rel_path("", "./C:/evil.xsl").is_err());

    // HTML5 abrupt comment (`<!-->`) and `<style>` raw-text `</style>` breakout must be neutralized.
    let raw_xsl = r#"<xsl:stylesheet version="1.0" xmlns:xsl="http://www.w3.org/1999/XSL/Transform">
<xsl:output method="html"/>
<xsl:template match="/">
  <xsl:comment>></xsl:comment>
  <style><xsl:text>a{} &lt;/style&gt;&lt;img src=x onerror=1&gt;</xsl:text></style>
</xsl:template>
</xsl:stylesheet>"#;
    let raw_out = engine
        .transform("<r/>", raw_xsl, None, &XsltOptions::default())
        .expect("serialize raw-text and abrupt comment")
        .content;
    assert!(
        !raw_out.contains("<!-->"),
        "abrupt comment must be neutralized: {raw_out}"
    );
    assert!(
        !raw_out.contains("</style><img"),
        "raw-text </style> breakout must be neutralized: {raw_out}"
    );
}

#[cfg(feature = "zip")]
#[test]
fn zip_hardening_rejects_dot_slash_drive_nonzero_dir_and_macos_symlink() {
    fn crc32(bytes: &[u8]) -> u32 {
        let mut crc = !0u32;
        for &b in bytes {
            crc ^= b as u32;
            for _ in 0..8 {
                crc = if (crc & 1) != 0 {
                    (crc >> 1) ^ 0xEDB8_8320
                } else {
                    crc >> 1
                };
            }
        }
        !crc
    }
    fn build_custom_zip(entries: &[(&str, &[u8], u16, u32)]) -> Vec<u8> {
        let mut out = Vec::new();
        let mut cd = Vec::new();
        for &(name, body, version_made_by, external_attrs) in entries {
            let off = out.len() as u32;
            let c = crc32(body);
            let n = name.as_bytes();
            let sz = body.len() as u32;
            out.extend_from_slice(&[0x50, 0x4B, 0x03, 0x04]);
            out.extend_from_slice(&20u16.to_le_bytes());
            out.extend_from_slice(&0x0800u16.to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes());
            out.extend_from_slice(&c.to_le_bytes());
            out.extend_from_slice(&sz.to_le_bytes());
            out.extend_from_slice(&sz.to_le_bytes());
            out.extend_from_slice(&(n.len() as u16).to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes());
            out.extend_from_slice(n);
            out.extend_from_slice(body);

            cd.extend_from_slice(&[0x50, 0x4B, 0x01, 0x02]);
            cd.extend_from_slice(&version_made_by.to_le_bytes());
            cd.extend_from_slice(&20u16.to_le_bytes());
            cd.extend_from_slice(&0x0800u16.to_le_bytes());
            cd.extend_from_slice(&0u16.to_le_bytes());
            cd.extend_from_slice(&0u16.to_le_bytes());
            cd.extend_from_slice(&0u16.to_le_bytes());
            cd.extend_from_slice(&c.to_le_bytes());
            cd.extend_from_slice(&sz.to_le_bytes());
            cd.extend_from_slice(&sz.to_le_bytes());
            cd.extend_from_slice(&(n.len() as u16).to_le_bytes());
            cd.extend_from_slice(&0u16.to_le_bytes());
            cd.extend_from_slice(&0u16.to_le_bytes());
            cd.extend_from_slice(&0u16.to_le_bytes());
            cd.extend_from_slice(&0u16.to_le_bytes());
            cd.extend_from_slice(&external_attrs.to_le_bytes());
            cd.extend_from_slice(&off.to_le_bytes());
            cd.extend_from_slice(n);
        }
        let cd_off = out.len() as u32;
        let cd_len = cd.len() as u32;
        out.extend_from_slice(&cd);
        out.extend_from_slice(&[0x50, 0x4B, 0x05, 0x06]);
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&(entries.len() as u16).to_le_bytes());
        out.extend_from_slice(&(entries.len() as u16).to_le_bytes());
        out.extend_from_slice(&cd_len.to_le_bytes());
        out.extend_from_slice(&cd_off.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out
    }

    // 1. `./C:/evil.xml` normalizes to `C:/evil.xml` and must be rejected.
    let drive_zip = build_custom_zip(&[("./C:/evil.xml", b"<a/>", 0x0314, 0)]);
    assert!(ZipArchive::open(&drive_zip).is_err());

    // 2. Non-zero directory entry must be rejected.
    let dir_payload_zip = build_custom_zip(&[("dir/", b"hidden", 0x0314, 0)]);
    assert!(ZipArchive::open(&dir_payload_zip).is_err());

    // 3. macOS (host OS 19 = 0x13) symlink must be rejected.
    let macos_symlink = build_custom_zip(&[("link", b"/etc/passwd", 0x1314, 0o120777 << 16)]);
    assert!(ZipArchive::open(&macos_symlink).is_err());
}

#[cfg(feature = "jp-gov")]
#[test]
fn plateau_svg_escapes_legend_lt_and_streaming_caps_root_open_tag() {
    let sample = br#"<?xml version="1.0" encoding="UTF-8"?>
<core:CityModel xmlns:core="http://www.opengis.net/citygml/2.0"
                xmlns:bldg="http://www.opengis.net/citygml/building/2.0"
                xmlns:gml="http://www.opengis.net/gml">
  <core:cityObjectMember>
    <bldg:Building gml:id="b1">
      <bldg:measuredHeight>10.0</bldg:measuredHeight>
      <bldg:lod0FootPrint>
        <gml:MultiSurface><gml:surfaceMember><gml:Polygon><gml:exterior><gml:LinearRing>
          <gml:posList>35.6800 139.7600 0 35.6800 139.7605 0 35.6805 139.7605 0 35.6805 139.7600 0 35.6800 139.7600 0</gml:posList>
        </gml:LinearRing></gml:exterior></gml:Polygon></gml:surfaceMember></gml:MultiSurface>
      </bldg:lod0FootPrint>
    </bldg:Building>
  </core:cityObjectMember>
</core:CityModel>"#;
    let doc = sorane_xml::formats::plateau::inspect(sample).expect("inspect plateau");
    let svg = doc.preview_svg.as_deref().expect("plateau preview svg");
    assert!(
        svg.contains("&lt;12m") && !svg.contains("><12m<"),
        "SVG legend must XML-escape '<12m': {svg}"
    );
    // Ensure generated SVG parses cleanly as strict XML.
    assert!(parse_xml_with_options(svg, XmlParseOptions::default()).is_ok());

    // Streaming parser must reject oversized `<CityModel ...>` root open tag (>64 KiB).
    let huge_attr = "a".repeat(70 * 1024);
    let huge_root = format!(
        r#"<?xml version="1.0" encoding="UTF-8"?><core:CityModel xmlns:core="http://www.opengis.net/citygml/2.0" data="{huge_attr}"></core:CityModel>"#
    );
    assert!(sorane_xml::formats::plateau::inspect_streaming(huge_root.as_bytes(), None).is_err());
}

#[cfg(feature = "signature-verification")]
#[test]
fn tsl_strict_parser_ignores_wrapped_signature_tsp_and_handles_non_ascii_rfc3339() {
    use sorane_xml::formats::etsi_trust::parse_etsi_trust_list;
    use sorane_xml::signature::tsl::{TslVerificationOptions, verify_tsl_and_extract_trust};

    // A `<TSPService>` smuggled inside `<ds:Signature><ds:Object>` must NOT be extracted.
    let wrapped_tsl = r#"<?xml version="1.0" encoding="UTF-8"?>
<TrustServiceStatusList xmlns="http://uri.etsi.org/02231/v2#"
                        xmlns:ds="http://www.w3.org/2000/09/xmldsig#">
  <SchemeInformation>
    <TSLVersionIdentifier>5</TSLVersionIdentifier>
    <TSLSequenceNumber>1</TSLSequenceNumber>
    <TSLType>http://uri.etsi.org/TrstSvc/TrustedList/TSLType/EUgeneric</TSLType>
    <SchemeTerritory>JP</SchemeTerritory>
    <NextUpdate><dateTime>あいうえおかきくけこさしすせそ</dateTime></NextUpdate>
  </SchemeInformation>
  <TrustServiceProviderList/>
  <ds:Signature>
    <ds:SignedInfo/>
    <ds:SignatureValue>AA==</ds:SignatureValue>
    <ds:Object>
      <TrustServiceProviderList>
        <TrustServiceProvider>
          <TSPInformation><TSPName><Name xml:lang="en">Evil Wrapped TSP</Name></TSPName></TSPInformation>
          <TSPServices>
            <TSPService>
              <ServiceInformation>
                <ServiceTypeIdentifier>http://uri.etsi.org/TrstSvc/Svctype/CA/QC</ServiceTypeIdentifier>
                <ServiceName><Name xml:lang="en">Fake Root</Name></ServiceName>
                <ServiceDigitalIdentity><DigitalId><X509Certificate>AA==</X509Certificate></DigitalId></ServiceDigitalIdentity>
                <ServiceStatus>http://uri.etsi.org/TrstSvc/TrustedList/Svcstatus/granted</ServiceStatus>
              </ServiceInformation>
            </TSPService>
          </TSPServices>
        </TrustServiceProvider>
      </TrustServiceProviderList>
    </ds:Object>
  </ds:Signature>
</TrustServiceStatusList>"#;

    let parsed = parse_etsi_trust_list(wrapped_tsl.as_bytes()).expect("parse tsl");
    assert!(
        parsed.services.is_empty(),
        "TSPService nested inside <ds:Signature> must never be extracted: {:?}",
        parsed.services
    );

    // Non-ASCII `<NextUpdate>` string must not panic during RFC 3339 parsing and must fail closed.
    let anchor = include_bytes!("signature-fixtures/tsl/lotl-root.der").to_vec();
    let opts = TslVerificationOptions::new(1_770_000_000, vec![anchor]);
    let verified = verify_tsl_and_extract_trust(wrapped_tsl.as_bytes(), &opts)
        .expect("no panic on non-ascii NextUpdate");
    assert!(verified.trust_list.services.is_empty());
    assert!(verified.next_update_unix_seconds.is_none());
    assert!(!verified.is_trusted());
    assert!(verified.ca_anchor_ders.is_empty());
}

#[cfg(feature = "xslt")]
#[test]
fn sandbox_state_machine_tokenizers_block_nested_svg_solidus_attrs_and_css_escape_smuggling() {
    let hostile = r#"<html><head><style>
/* comment */@\69mport "https://evil.example/a.css";
.esc-url { background: \75rl("https://evil.example/b.png"); }
.esc-expr { width: expr\65ssion(alert(1)); }
.quoted-paren { background-image: url("data:image/png;base64,AAA)BBB"); }
@media screen {
  .keep { color: #123; }
  .drop { background: image-set("https://evil.example/c.png" 1x); }
}
</style></head><body>
  <svg><svg></svg><img src="x" onerror="alert(1)"></svg>
  <img/onerror=alert(2) alt="safe-img">
  <a href="javascript:alert(3)" href="https://safe.example/doc">dup</a>
  <style/><img src="x" onerror="alert(4)"></style>
  <p title="a > b" style="color: green; \62 ehavior: url(evil.htc);">visible</p>
</body></html>"#;

    let res = sanitize_form_html(hostile, &SandboxOptions::default());
    let lower = res.html.to_ascii_lowercase();
    assert!(
        !lower.contains("evil.example"),
        "external CSS leaked: {}",
        res.html
    );
    assert!(
        !lower.contains("@import"),
        "escaped @import leaked: {}",
        res.html
    );
    assert!(
        !lower.contains("expression"),
        "escaped expression leaked: {}",
        res.html
    );
    assert!(
        !lower.contains("behavior"),
        "escaped behavior leaked: {}",
        res.html
    );
    assert!(
        !lower.contains("onerror"),
        "nested svg / solidus / rawtext onerror leaked: {}",
        res.html
    );
    assert!(
        !lower.contains("javascript:"),
        "javascript href leaked: {}",
        res.html
    );
    assert!(
        !lower.contains("safe.example"),
        "duplicate href must not promote second attribute after malicious first: {}",
        res.html
    );
    assert!(
        res.html.contains("data:image/png;base64,AAA)BBB"),
        "quoted url() containing ')' must survive cleanly: {}",
        res.html
    );
    assert!(
        res.html.contains(".keep"),
        "valid @media rule must survive: {}",
        res.html
    );
    assert!(
        res.html.contains("visible"),
        "benign text must survive: {}",
        res.html
    );
}
