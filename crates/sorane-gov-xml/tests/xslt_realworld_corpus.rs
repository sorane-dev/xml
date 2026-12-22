// SPDX-License-Identifier: MIT OR Apache-2.0

#![cfg(feature = "xslt")]

#[cfg(feature = "zip")]
mod common;

use sorane_gov_xml::{MemoryResourceResolver, PureRustXslt1Engine, XsltEngine, XsltOptions};

#[test]
fn call_template_and_for_each_emit_attributes_and_copy_deduplicates() {
    let xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<Table>
  <Cell id="old" align="right" colspan="2">合計</Cell>
</Table>"#;
    let xsl = r#"<?xml version="1.0" encoding="UTF-8"?>
<xsl:stylesheet version="1.0" xmlns:xsl="http://www.w3.org/1999/XSL/Transform">
  <xsl:output method="html"/>
  <xsl:template name="cell-style">
    <xsl:param name="kind"/>
    <xsl:attribute name="class"><xsl:value-of select="$kind"/></xsl:attribute>
    <xsl:attribute name="style">text-align:right</xsl:attribute>
  </xsl:template>
  <xsl:template match="/Table">
    <html><body><table><tr>
      <xsl:for-each select="Cell">
        <xsl:copy>
          <xsl:for-each select="@*">
            <xsl:copy/>
          </xsl:for-each>
          <xsl:attribute name="id">new</xsl:attribute>
          <xsl:call-template name="cell-style">
            <xsl:with-param name="kind" select="'num'"/>
          </xsl:call-template>
          <xsl:value-of select="."/>
        </xsl:copy>
      </xsl:for-each>
    </tr></table></body></html>
  </xsl:template>
</xsl:stylesheet>"#;

    let engine = PureRustXslt1Engine::new();
    let out = engine
        .transform(xml, xsl, None, &XsltOptions::default())
        .expect("transform call-template/for-each attributes");
    assert!(out.content.contains(r#"id="new""#), "{}", out.content);
    assert!(!out.content.contains(r#"id="old""#), "{}", out.content);
    assert_eq!(out.content.matches("id=").count(), 1, "{}", out.content);
    assert!(out.content.contains(r#"align="right""#), "{}", out.content);
    assert!(out.content.contains(r#"colspan="2""#), "{}", out.content);
    assert!(out.content.contains(r#"class="num""#), "{}", out.content);
    assert!(
        out.content.contains(r#"style="text-align:right""#),
        "{}",
        out.content
    );
}

#[test]
fn rtf_variable_and_param_preserve_markup_for_copy_of() {
    let xml = r#"<Doc><Title>受付通知</Title></Doc>"#;
    let xsl = r#"<?xml version="1.0" encoding="UTF-8"?>
<xsl:stylesheet version="1.0" xmlns:xsl="http://www.w3.org/1999/XSL/Transform">
  <xsl:output method="html"/>
  <xsl:variable name="stamp"><span class="stamp">受付済</span></xsl:variable>
  <xsl:template name="box">
    <xsl:param name="badge"/>
    <div class="box"><xsl:copy-of select="$badge"/></div>
  </xsl:template>
  <xsl:template match="/Doc">
    <html><body>
      <h1><xsl:value-of select="Title"/></h1>
      <p class="plain"><xsl:value-of select="$stamp"/></p>
      <p class="rich"><xsl:copy-of select="$stamp"/></p>
      <xsl:call-template name="box">
        <xsl:with-param name="badge"><strong>完了</strong></xsl:with-param>
      </xsl:call-template>
    </body></html>
  </xsl:template>
</xsl:stylesheet>"#;

    let engine = PureRustXslt1Engine::new();
    let out = engine
        .transform(xml, xsl, None, &XsltOptions::default())
        .expect("transform RTF");
    assert!(
        out.content.contains(r#"<p class="plain">受付済</p>"#),
        "{}",
        out.content
    );
    assert!(
        out.content
            .contains(r#"<p class="rich"><span class="stamp">受付済</span></p>"#),
        "{}",
        out.content
    );
    assert!(
        out.content
            .contains(r#"<div class="box"><strong>完了</strong></div>"#),
        "{}",
        out.content
    );
}

#[test]
fn apply_imports_invokes_lower_precedence_template_and_introspection_works() {
    let xml = r#"<Doc><Item>内容A</Item></Doc>"#;
    let base_xsl = r#"<?xml version="1.0" encoding="UTF-8"?>
<xsl:stylesheet version="1.0" xmlns:xsl="http://www.w3.org/1999/XSL/Transform">
  <xsl:template match="Item"><span class="base"><xsl:value-of select="."/></span></xsl:template>
</xsl:stylesheet>"#;
    let main_xsl = r#"<?xml version="1.0" encoding="UTF-8"?>
<xsl:stylesheet version="1.0" xmlns:xsl="http://www.w3.org/1999/XSL/Transform">
  <xsl:import href="base.xsl"/>
  <xsl:output method="html"/>
  <xsl:template match="Item">
    <div class="wrapped"><xsl:apply-imports/></div>
  </xsl:template>
  <xsl:template match="/Doc">
    <html><body>
      <xsl:apply-templates select="Item"/>
      <p id="ver"><xsl:value-of select="system-property('xsl:version')"/></p>
      <p id="vendor"><xsl:value-of select="system-property('xsl:vendor')"/></p>
      <p id="fn-ok"><xsl:value-of select="function-available('format-number')"/></p>
      <p id="fn-doc"><xsl:value-of select="function-available('document')"/></p>
      <p id="el-ok"><xsl:value-of select="element-available('xsl:apply-imports')"/></p>
      <p id="el-bad"><xsl:value-of select="element-available('xsl:unknown-inst')"/></p>
    </body></html>
  </xsl:template>
</xsl:stylesheet>"#;

    let mut resolver = MemoryResourceResolver::new();
    resolver.insert("base.xsl", base_xsl);

    let engine = PureRustXslt1Engine::new();
    let out = engine
        .transform(xml, main_xsl, Some(&resolver), &XsltOptions::default())
        .expect("transform apply-imports and introspection");
    assert!(
        out.content
            .contains(r#"<div class="wrapped"><span class="base">内容A</span></div>"#),
        "{}",
        out.content
    );
    assert!(
        out.content.contains(r#"<p id="ver">1.0</p>"#),
        "{}",
        out.content
    );
    assert!(
        out.content.contains(r#"<p id="vendor">sorane-gov-xml</p>"#),
        "{}",
        out.content
    );
    assert!(
        out.content.contains(r#"<p id="fn-ok">true</p>"#),
        "{}",
        out.content
    );
    assert!(
        out.content.contains(r#"<p id="fn-doc">false</p>"#),
        "{}",
        out.content
    );
    assert!(
        out.content.contains(r#"<p id="el-ok">true</p>"#),
        "{}",
        out.content
    );
    assert!(
        out.content.contains(r#"<p id="el-bad">false</p>"#),
        "{}",
        out.content
    );
}

#[test]
fn xslt_number_supports_value_from_multiple_roman_and_japanese_affixes() {
    let xml = r#"<Book>
  <Chapter><Sec>総則</Sec><Sec>定義</Sec></Chapter>
  <Chapter><Sec>手続</Sec></Chapter>
</Book>"#;
    let xsl = r#"<?xml version="1.0" encoding="UTF-8"?>
<xsl:stylesheet version="1.0" xmlns:xsl="http://www.w3.org/1999/XSL/Transform">
  <xsl:output method="html"/>
  <xsl:template match="/Book">
    <html><body>
      <p id="val"><xsl:number value="4" format="I"/></p>
      <p id="val-low"><xsl:number value="9" format="i"/></p>
      <p id="jp"><xsl:number value="12" format="第1条"/></p>
      <p id="paren"><xsl:number value="3" format="(01)"/></p>
      <xsl:for-each select="//Sec">
        <p class="multi"><xsl:number level="multiple" count="Chapter|Sec" format="1.1"/>:<xsl:value-of select="."/></p>
      </xsl:for-each>
      <xsl:for-each select="Chapter[2]/Sec">
        <p class="from"><xsl:number level="any" from="Chapter" count="Sec" format="1"/>:<xsl:value-of select="."/></p>
      </xsl:for-each>
    </body></html>
  </xsl:template>
</xsl:stylesheet>"#;

    let engine = PureRustXslt1Engine::new();
    let out = engine
        .transform(xml, xsl, None, &XsltOptions::default())
        .expect("transform xsl:number variants");
    assert!(
        out.content.contains(r#"<p id="val">IV</p>"#),
        "{}",
        out.content
    );
    assert!(
        out.content.contains(r#"<p id="val-low">ix</p>"#),
        "{}",
        out.content
    );
    assert!(
        out.content.contains(r#"<p id="jp">第12条</p>"#),
        "{}",
        out.content
    );
    assert!(
        out.content.contains(r#"<p id="paren">(03)</p>"#),
        "{}",
        out.content
    );
    assert!(
        out.content.contains(r#"<p class="multi">1.1:総則</p>"#),
        "{}",
        out.content
    );
    assert!(
        out.content.contains(r#"<p class="multi">1.2:定義</p>"#),
        "{}",
        out.content
    );
    assert!(
        out.content.contains(r#"<p class="multi">2.1:手続</p>"#),
        "{}",
        out.content
    );
    assert!(
        out.content.contains(r#"<p class="from">1:手続</p>"#),
        "{}",
        out.content
    );
}

#[cfg(feature = "zip")]
#[test]
fn realworld_egov_and_moj_form_xsl_renders_cleanly_through_sandbox() {
    use encoding_rs::SHIFT_JIS;
    use sorane_gov_xml::{SandboxOptions, render_official_package};

    let notice_xml = r#"<?xml version="1.0" encoding="Shift_JIS"?>
<?xml-stylesheet type="text/xsl" href="form.xsl"?>
<公文書>
  <通知書名称>標準報酬月額決定通知書（テスト様式）</通知書名称>
  <到達番号>2026122200009999</到達番号>
  <明細><項目>健康保険</項目><金額>320000</金額></明細>
  <明細><項目>厚生年金</項目><金額>320000</金額></明細>
</公文書>"#;
    let (notice_sjis, _, had_errors) = SHIFT_JIS.encode(notice_xml);
    assert!(!had_errors);

    let form_xsl = r#"<?xml version="1.0" encoding="UTF-8"?>
<xsl:stylesheet version="1.0" xmlns:xsl="http://www.w3.org/1999/XSL/Transform">
  <xsl:output method="html"/>
  <xsl:variable name="badge"><span class="official-badge">電子公文書</span></xsl:variable>
  <xsl:template name="amt-cell">
    <xsl:param name="v"/>
    <xsl:attribute name="class">num</xsl:attribute>
    <xsl:value-of select="format-number($v, '#,##0')"/><xsl:text>円</xsl:text>
  </xsl:template>
  <xsl:template match="/公文書">
    <html><body>
      <header>
        <h1><xsl:value-of select="通知書名称"/></h1>
        <xsl:copy-of select="$badge"/>
      </header>
      <p>到達番号: <xsl:value-of select="到達番号"/></p>
      <table>
        <thead><tr><th>No.</th><th>項目</th><th>金額</th></tr></thead>
        <tbody>
          <xsl:for-each select="明細">
            <tr>
              <td><xsl:number value="position()" format="01"/></td>
              <td><xsl:value-of select="項目"/></td>
              <td><xsl:call-template name="amt-cell"><xsl:with-param name="v" select="金額"/></xsl:call-template></td>
            </tr>
          </xsl:for-each>
        </tbody>
      </table>
    </body></html>
  </xsl:template>
</xsl:stylesheet>"#;

    let zip_bytes = common::build_zip(&[
        (b"notice.xml", true, notice_sjis.as_ref()),
        (b"form.xsl", true, form_xsl.as_bytes()),
    ]);
    let engine = PureRustXslt1Engine::new();
    let pkg = render_official_package(
        &zip_bytes,
        &engine,
        &XsltOptions::default(),
        &SandboxOptions::default(),
    )
    .expect("render official package");
    assert_eq!(pkg.documents.len(), 1);
    let doc = &pkg.documents[0];
    assert!(doc.rendered_via_xslt);
    assert!(
        doc.diagnostics.is_empty(),
        "unexpected diagnostics: {:?}",
        doc.diagnostics
    );
    let html = &doc.sanitized_html.html;
    assert!(
        html.contains("標準報酬月額決定通知書（テスト様式）"),
        "{html}"
    );
    assert!(
        html.contains(r#"<span class="official-badge">電子公文書</span>"#),
        "{html}"
    );
    assert!(html.contains(r#"<td class="num">320,000円</td>"#), "{html}");
    assert!(html.contains("<td>01</td>"), "{html}");
    assert!(html.contains("<td>02</td>"), "{html}");
}
