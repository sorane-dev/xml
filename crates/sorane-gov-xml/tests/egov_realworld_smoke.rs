// SPDX-License-Identifier: MIT OR Apache-2.0

#![cfg(all(feature = "xslt", feature = "zip"))]

mod common;

use encoding_rs::SHIFT_JIS;
use sorane_gov_xml::{
    PureRustXslt1Engine, SandboxOptions, XsltEngine, XsltOptions, render_official_package,
    xml_util::extract_stylesheet_href,
};

fn sjis(s: &str) -> Vec<u8> {
    SHIFT_JIS.encode(s).0.into_owned()
}

#[test]
fn realworld_egov_pension_shift_jis_package_smoke() {
    let kagami_xml = r#"<?xml version="1.0" encoding="Shift_JIS"?>
<?xml-stylesheet type="text/xsl" href="styles/kagami.xsl"?>
<DataRoot>
  <鑑情報>
    <件名>健康保険・厚生年金保険 被保険者報酬月額算定基礎届 決定通知</件名>
    <発行日>令和8年12月21日</発行日>
    <通知書リンク>02_算定基礎届_決定通知書.xml</通知書リンク>
    <返戻票リンク>03_返戻票.xml</返戻票リンク>
    <添付PDFリンク>別添_領収証.pdf</添付PDFリンク>
  </鑑情報>
</DataRoot>
"#;

    let common_xsl = r#"<?xml version="1.0" encoding="Shift_JIS"?>
<xsl:stylesheet version="1.0" xmlns:xsl="http://www.w3.org/1999/XSL/Transform">
  <xsl:attribute-set name="base-box">
    <xsl:attribute name="class">box</xsl:attribute>
    <xsl:attribute name="data-origin">common</xsl:attribute>
  </xsl:attribute-set>
  <xsl:attribute-set name="notice-box" use-attribute-sets="base-box">
    <xsl:attribute name="data-role">notice</xsl:attribute>
    <xsl:attribute name="data-origin">override</xsl:attribute>
  </xsl:attribute-set>
</xsl:stylesheet>
"#;

    let kagami_xsl = r#"<?xml version="1.0" encoding="Shift_JIS"?>
<xsl:stylesheet version="1.0" xmlns:xsl="http://www.w3.org/1999/XSL/Transform">
  <xsl:include href="common.xsl"/>
  <xsl:output method="html"/>
  <xsl:strip-space elements="*"/>
  <xsl:template match="/">
    <html>
      <head>
        <meta http-equiv="Content-Type" content="text/html; charset=Shift_JIS"/>
        <style type="text/css">
          <xsl:comment>
            @import url("https://evil.example/leak.css");
            body { font-family: "MS PGothic", sans-serif; }
            td { border: 1px solid #000; }
          </xsl:comment>
        </style>
      </head>
      <body>
        <div xsl:use-attribute-sets="notice-box">
          <h1><xsl:value-of select="/DataRoot/鑑情報/件名"/></h1>
          <p><xsl:value-of select="/DataRoot/鑑情報/発行日"/></p>
          <ul>
            <li><a href="{/DataRoot/鑑情報/通知書リンク}">決定通知書</a></li>
            <li><a href="{/DataRoot/鑑情報/返戻票リンク}">返戻票</a></li>
            <li><a href="{/DataRoot/鑑情報/添付PDFリンク}">領収証PDF</a></li>
          </ul>
        </div>
      </body>
    </html>
  </xsl:template>
</xsl:stylesheet>
"#;

    let notice_xml = r#"<?xml version="1.0" encoding="Shift_JIS"?>
<?xml-stylesheet type="text/xsl" href="styles/notice.xsl"?>
<np:NoticeRoot xmlns:np="urn:example:nenkin" xml:lang="ja-JP">
  <np:Master>
    <np:Code id="C01" name="健康保険"/>
    <np:Code id="C02" name="厚生年金"/>
  </np:Master>
  <np:Header id="HDR">算定基礎届 決定通知書</np:Header>
  <np:Rows>
    <np:Row seq="1">
      <np:CodeRef>C01</np:CodeRef>
      <np:Label>標準報酬月額A</np:Label>
      <np:Amount>300000</np:Amount>
    </np:Row>
    <np:Row seq="2">
      <np:CodeRef>C02</np:CodeRef>
      <np:Label>標準報酬月額B</np:Label>
      <np:Amount>410000</np:Amount>
    </np:Row>
  </np:Rows>
  <np:Footer>以上</np:Footer>
</np:NoticeRoot>
"#;

    let notice_xsl = r#"<?xml version="1.0" encoding="Shift_JIS"?>
<xsl:stylesheet version="1.0"
  xmlns:xsl="http://www.w3.org/1999/XSL/Transform"
  xmlns:np="urn:example:nenkin">
  <xsl:output method="html"/>
  <xsl:strip-space elements="*"/>
  <xsl:preserve-space elements="np:Footer"/>
  <xsl:decimal-format name="jp" grouping-separator="," decimal-separator="."/>
  <xsl:key name="code-by-id" match="np:Code" use="@id"/>
  <xsl:attribute-set name="cell">
    <xsl:attribute name="class">num</xsl:attribute>
    <xsl:attribute name="align">left</xsl:attribute>
  </xsl:attribute-set>
  <xsl:template match="/">
    <html>
      <body>
        <xsl:for-each select="/np:NoticeRoot/np:Header">
          <h1 data-qname="{name(/np:NoticeRoot)}" data-lang-ja="{lang('ja')}" data-lang-en="{lang('en')}">
            <xsl:value-of select="id('HDR')"/>
          </h1>
        </xsl:for-each>
        <p id="child-count"><xsl:value-of select="count(/np:NoticeRoot/np:Rows/node())"/></p>
        <table>
          <xsl:for-each select="/np:NoticeRoot/np:Rows/np:Row">
            <tr>
              <td><xsl:number format="01"/></td>
              <td><xsl:value-of select="key('code-by-id', np:CodeRef)/@name"/></td>
              <td><xsl:value-of select="np:Label/text()[1]"/></td>
              <td xsl:use-attribute-sets="cell" align="right">
                <xsl:value-of select="format-number(np:Amount, '#,##0', 'jp')"/>円
              </td>
              <td class="prev-sib"><xsl:value-of select="preceding-sibling::np:Row[1]/np:Label"/></td>
              <td class="prev-axis"><xsl:value-of select="preceding::np:Header[1]"/></td>
              <td class="next-axis"><xsl:value-of select="following::np:Footer[1]"/></td>
            </tr>
          </xsl:for-each>
        </table>
      </body>
    </html>
  </xsl:template>
</xsl:stylesheet>
"#;

    let henrei_xml = r#"<?xml version="1.0" encoding="Shift_JIS"?>
<?xml-stylesheet type="text/xsl" href="styles/henrei.xsl"?>
<Henrei id="H1">
  <Reason>添付書類不足</Reason>
</Henrei>
"#;

    let henrei_xsl = r#"<?xml version="1.0" encoding="Shift_JIS"?>
<xsl:stylesheet version="1.0" xmlns:xsl="http://www.w3.org/1999/XSL/Transform">
  <xsl:output method="html"
    doctype-public="-//W3C//DTD HTML 4.01 Transitional//EN"
    doctype-system="http://www.w3.org/TR/html4/loose.dtd"/>
  <xsl:template match="@* | node()">
    <xsl:copy>
      <xsl:apply-templates select="@* | node()"/>
    </xsl:copy>
  </xsl:template>
  <xsl:template match="Reason">
    <p class="reason"><xsl:value-of select="."/></p>
  </xsl:template>
</xsl:stylesheet>
"#;

    let entries = [
        (sjis("公文書/01_鑑.xml"), false, sjis(kagami_xml)),
        (sjis("公文書/styles/common.xsl"), false, sjis(common_xsl)),
        (sjis("公文書/styles/kagami.xsl"), false, sjis(kagami_xsl)),
        (
            sjis("公文書/02_算定基礎届_決定通知書.xml"),
            false,
            sjis(notice_xml),
        ),
        (sjis("公文書/styles/notice.xsl"), false, sjis(notice_xsl)),
        (sjis("公文書/03_返戻票.xml"), false, sjis(henrei_xml)),
        (sjis("公文書/styles/henrei.xsl"), false, sjis(henrei_xsl)),
        (
            sjis("公文書/別添_領収証.pdf"),
            false,
            b"%PDF-1.4\n%%EOF\n".to_vec(),
        ),
    ];
    let borrowed: Vec<(&[u8], bool, &[u8])> = entries
        .iter()
        .map(|(n, u, b)| (n.as_slice(), *u, b.as_slice()))
        .collect();
    let zip = common::build_zip(&borrowed);

    let engine = PureRustXslt1Engine::new();
    let pkg = render_official_package(
        &zip,
        &engine,
        &XsltOptions::default(),
        &SandboxOptions::default(),
    )
    .expect("official package renders cleanly");

    assert_eq!(pkg.documents.len(), 3);
    assert!(
        pkg.diagnostics.is_empty(),
        "unexpected diagnostics: {:?}",
        pkg.diagnostics
    );

    // 01_鑑.xml
    let kagami = pkg
        .documents
        .iter()
        .find(|d| d.path.contains("01_鑑.xml"))
        .expect("kagami document present");
    assert!(
        kagami.rendered_via_xslt,
        "kagami diags: {:?}",
        kagami.diagnostics
    );
    assert!(kagami.sanitized_html.quirks_mode);
    assert_eq!(
        kagami
            .sanitized_html
            .html
            .matches(r#"<meta charset="UTF-8">"#)
            .count(),
        1,
        "expected exactly one UTF-8 meta tag: {}",
        kagami.sanitized_html.html
    );
    assert!(
        !kagami
            .sanitized_html
            .html
            .to_ascii_lowercase()
            .contains("shift_jis")
    );
    assert!(
        kagami
            .sanitized_html
            .html
            .contains("font-family: \"MS PGothic\"")
    );
    assert!(!kagami.sanitized_html.html.contains("@import"));
    assert!(kagami.sanitized_html.html.contains(r#"class="box""#));
    assert!(kagami.sanitized_html.html.contains(r#"data-role="notice""#));
    assert!(
        kagami
            .sanitized_html
            .html
            .contains(r#"data-origin="override""#)
    );
    assert_eq!(kagami.sanitized_html.rewritten_links, 3);
    assert!(
        kagami
            .sanitized_html
            .html
            .contains(r#"data-sorane-package-href="公文書/02_算定基礎届_決定通知書.xml""#)
    );
    assert!(
        kagami
            .sanitized_html
            .html
            .contains(r#"data-sorane-package-href="公文書/03_返戻票.xml""#)
    );
    assert!(
        kagami
            .sanitized_html
            .html
            .contains(r#"data-sorane-package-href="公文書/別添_領収証.pdf""#)
    );

    // 02_算定基礎届_決定通知書.xml
    let notice = pkg
        .documents
        .iter()
        .find(|d| d.path.contains("02_算定基礎届_決定通知書.xml"))
        .expect("notice document present");
    assert!(
        notice.rendered_via_xslt,
        "notice diags: {:?}",
        notice.diagnostics
    );
    let nh = &notice.sanitized_html.html;
    assert!(nh.contains(r#"data-qname="np:NoticeRoot""#), "html: {nh}");
    assert!(nh.contains(r#"data-lang-ja="true""#), "html: {nh}");
    assert!(nh.contains(r#"data-lang-en="false""#), "html: {nh}");
    assert!(nh.contains("算定基礎届 決定通知書"), "html: {nh}");
    // With strip-space *, np:Rows has exactly 2 np:Row child nodes (no whitespace text nodes).
    assert!(nh.contains(r#"<p id="child-count">2</p>"#), "html: {nh}");
    // xsl:number 01 and 02 (with .skip(1) fix)
    assert!(nh.contains("<td>01</td>"), "html: {nh}");
    assert!(nh.contains("<td>02</td>"), "html: {nh}");
    // xsl:key + format-number
    assert!(nh.contains("<td>健康保険</td>"), "html: {nh}");
    assert!(nh.contains("<td>厚生年金</td>"), "html: {nh}");
    assert!(nh.contains("300,000円"), "html: {nh}");
    assert!(nh.contains("410,000円"), "html: {nh}");
    // Literal align="right" overrides attribute-set align="left"
    assert!(nh.contains(r#"class="num" align="right""#), "html: {nh}");
    // preceding-sibling::np:Row[1], preceding::, following::
    assert!(
        nh.contains(r#"<td class="prev-sib">標準報酬月額A</td>"#),
        "html: {nh}"
    );
    assert!(
        nh.contains(r#"<td class="prev-axis">算定基礎届 決定通知書</td>"#),
        "html: {nh}"
    );
    assert!(
        nh.contains(r#"<td class="next-axis">以上</td>"#),
        "html: {nh}"
    );

    // 03_返戻票.xml
    let henrei = pkg
        .documents
        .iter()
        .find(|d| d.path.contains("03_返戻票.xml"))
        .expect("henrei document present");
    assert!(
        henrei.rendered_via_xslt,
        "henrei diags: {:?}",
        henrei.diagnostics
    );
    let hh = &henrei.sanitized_html.html;
    assert!(!henrei.sanitized_html.quirks_mode);
    assert!(hh.starts_with(r#"<!DOCTYPE Henrei PUBLIC "-//W3C//DTD HTML 4.01 Transitional//EN" "http://www.w3.org/TR/html4/loose.dtd">"#), "html: {hh}");
    assert!(hh.contains(r#"<Henrei id="H1">"#), "html: {hh}");
    assert!(
        hh.contains(r#"<p class="reason">添付書類不足</p>"#),
        "html: {hh}"
    );
}

#[test]
fn attribute_set_cycle_is_rejected() {
    let xsl = r#"<?xml version="1.0" encoding="UTF-8"?>
<xsl:stylesheet version="1.0" xmlns:xsl="http://www.w3.org/1999/XSL/Transform">
  <xsl:attribute-set name="a" use-attribute-sets="b"/>
  <xsl:attribute-set name="b" use-attribute-sets="a"/>
  <xsl:template match="/">
    <div xsl:use-attribute-sets="a">x</div>
  </xsl:template>
</xsl:stylesheet>"#;
    let err = PureRustXslt1Engine::new()
        .transform("<root/>", xsl, None, &XsltOptions::default())
        .expect_err("cyclic attribute-set must error");
    assert!(err.to_string().contains("cyclic xsl:attribute-set"));
}

#[test]
fn extract_stylesheet_href_enforces_prolog_only_and_safe_relative_paths() {
    // Commented PI is ignored; alternate="yes" is skipped; real relative href wins.
    let xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<!-- <?xml-stylesheet type="text/xsl" href="commented.xsl"?> -->
<?xml-stylesheet type="text/xsl" href="alt.xsl" alternate="yes"?>
<?xml-stylesheet type="text/xsl" href="styles/main.xsl"?>
<Root/>"#;
    assert_eq!(
        extract_stylesheet_href(xml).as_deref(),
        Some("styles/main.xsl")
    );

    // Unsafe hrefs are rejected.
    for bad in [
        r##"<?xml-stylesheet type="text/xsl" href="#embedded"?><Root/>"##,
        r#"<?xml-stylesheet type="text/xsl" href="https://evil.example/a.xsl"?><Root/>"#,
        r#"<?xml-stylesheet type="text/xsl" href="file:///etc/passwd"?><Root/>"#,
        r#"<?xml-stylesheet type="text/xsl" href="//evil.example/a.xsl"?><Root/>"#,
    ] {
        assert_eq!(extract_stylesheet_href(bad), None, "should reject: {bad}");
    }

    // PI after root start tag is ignored.
    let after_root =
        r#"<?xml version="1.0"?><Root><?xml-stylesheet type="text/xsl" href="late.xsl"?></Root>"#;
    assert_eq!(extract_stylesheet_href(after_root), None);
}
