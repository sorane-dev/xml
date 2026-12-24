// SPDX-License-Identifier: MIT OR Apache-2.0

#![cfg(feature = "xslt")]

#[cfg(feature = "zip")]
mod common;

use sorane_xml::{
    GovXmlError, MemoryResourceResolver, PureRustXslt1Engine, SandboxOptions, XsltEngine,
    XsltOptions, sanitize_form_html,
};

fn transform_with_opts(
    xml: &str,
    xsl: &str,
    resolver: Option<&MemoryResourceResolver>,
    opts: &XsltOptions,
) -> Result<String, GovXmlError> {
    let engine = PureRustXslt1Engine::new();
    let out = engine.transform(
        xml,
        xsl,
        resolver.map(|r| r as &dyn sorane_xml::ResourceResolver),
        opts,
    )?;
    Ok(out.content)
}

#[test]
fn xslt_import_precedence_and_mode_routing() {
    let xml = r#"<doc><item>A</item><item>B</item></doc>"#;
    let base_xsl = r#"<?xml version="1.0" encoding="UTF-8"?>
<xsl:stylesheet version="1.0" xmlns:xsl="http://www.w3.org/1999/XSL/Transform">
  <xsl:template match="item">[base:<xsl:value-of select="."/>]</xsl:template>
  <xsl:template match="item" mode="summary">(sum:<xsl:value-of select="."/>)</xsl:template>
</xsl:stylesheet>"#;
    let main_xsl = r#"<?xml version="1.0" encoding="UTF-8"?>
<xsl:stylesheet version="1.0" xmlns:xsl="http://www.w3.org/1999/XSL/Transform">
  <xsl:import href="base.xsl"/>
  <xsl:template match="/">
    <html><body>
      <p class="full"><xsl:apply-templates select="doc/item"/></p>
      <p class="sum"><xsl:apply-templates select="doc/item" mode="summary"/></p>
    </body></html>
  </xsl:template>
  <xsl:template match="item">[main:<xsl:value-of select="."/>]</xsl:template>
</xsl:stylesheet>"#;

    let mut resolver = MemoryResourceResolver::new();
    resolver.insert("base.xsl", base_xsl);

    let html = transform_with_opts(xml, main_xsl, Some(&resolver), &XsltOptions::default())
        .expect("transform import+mode");
    assert!(html.contains("[main:A][main:B]"), "got: {html}");
    assert!(html.contains("(sum:A)(sum:B)"), "got: {html}");
    assert!(
        !html.contains("[base:"),
        "import should lose to main: {html}"
    );
}

#[test]
fn xslt_nested_for_each_position_last_and_outer_variable() {
    let xml = r#"<root><g name="X"><v>1</v><v>2</v></g><g name="Y"><v>3</v></g></root>"#;
    let xsl = r#"<?xml version="1.0" encoding="UTF-8"?>
<xsl:stylesheet version="1.0" xmlns:xsl="http://www.w3.org/1999/XSL/Transform">
  <xsl:template match="/">
    <div>
      <xsl:for-each select="root/g">
        <xsl:variable name="gname" select="@name"/>
        <section>
          <xsl:for-each select="v">
            <span><xsl:value-of select="$gname"/>:<xsl:value-of select="position()"/>/<xsl:value-of select="last()"/>=<xsl:value-of select="."/></span>
          </xsl:for-each>
        </section>
      </xsl:for-each>
    </div>
  </xsl:template>
</xsl:stylesheet>"#;

    let html = transform_with_opts(xml, xsl, None, &XsltOptions::default())
        .expect("nested for-each transform");
    assert!(html.contains("X:1/2=1"), "got: {html}");
    assert!(html.contains("X:2/2=2"), "got: {html}");
    assert!(html.contains("Y:1/1=3"), "got: {html}");
}

#[test]
fn xslt_call_template_default_and_override_params() {
    let xml = r#"<root/>"#;
    let xsl = r#"<?xml version="1.0" encoding="UTF-8"?>
<xsl:stylesheet version="1.0" xmlns:xsl="http://www.w3.org/1999/XSL/Transform">
  <xsl:template name="badge">
    <xsl:param name="label">既定</xsl:param>
    <b>[<xsl:value-of select="$label"/>]</b>
  </xsl:template>
  <xsl:template match="/">
    <div>
      <xsl:call-template name="badge"/>
      <xsl:call-template name="badge"><xsl:with-param name="label">上書</xsl:with-param></xsl:call-template>
    </div>
  </xsl:template>
</xsl:stylesheet>"#;

    let html = transform_with_opts(xml, xsl, None, &XsltOptions::default())
        .expect("call-template transform");
    assert!(html.contains("[既定]"), "got: {html}");
    assert!(html.contains("[上書]"), "got: {html}");
}

#[test]
fn xslt_prefixed_namespace_and_disabled_document_fn() {
    let xml = r#"<g:doc xmlns:g="urn:example:gov"><g:title>官公庁テスト</g:title></g:doc>"#;
    let xsl = r#"<?xml version="1.0" encoding="UTF-8"?>
<xsl:stylesheet version="1.0" xmlns:xsl="http://www.w3.org/1999/XSL/Transform" xmlns:g="urn:example:gov">
  <xsl:template match="/">
    <div>
      <h1><xsl:value-of select="g:doc/g:title"/></h1>
      <p><xsl:value-of select="document('/etc/passwd')"/></p>
    </div>
  </xsl:template>
</xsl:stylesheet>"#;

    let out = transform_with_opts(xml, xsl, None, &XsltOptions::default());
    match out {
        Ok(html) => {
            assert!(html.contains("官公庁テスト"), "got: {html}");
            assert!(!html.contains("root:x:0:0"), "document() leaked: {html}");
        }
        Err(GovXmlError::Xslt(_)) => {}
        Err(other) => panic!("unexpected error: {other}"),
    }
}

#[test]
fn xslt_enforces_max_steps_and_max_output_bytes() {
    let xml = r#"<r><i/><i/><i/><i/><i/><i/><i/><i/><i/><i/></r>"#;
    let xsl = r#"<?xml version="1.0" encoding="UTF-8"?>
<xsl:stylesheet version="1.0" xmlns:xsl="http://www.w3.org/1999/XSL/Transform">
  <xsl:template match="/">
    <div><xsl:for-each select="r/i"><span>01234567890123456789</span></xsl:for-each></div>
  </xsl:template>
</xsl:stylesheet>"#;

    let step_err = transform_with_opts(
        xml,
        xsl,
        None,
        &XsltOptions {
            max_steps: 5,
            ..XsltOptions::default()
        },
    );
    assert!(matches!(step_err, Err(GovXmlError::Xslt(_))));

    let out_err = transform_with_opts(
        xml,
        xsl,
        None,
        &XsltOptions {
            max_output_bytes: 32,
            ..XsltOptions::default()
        },
    );
    assert!(matches!(out_err, Err(GovXmlError::SizeLimit(_))));
}

#[test]
fn sandbox_blocks_obfuscated_urls_links_and_css_vectors() {
    let hostile = r#"<!DOCTYPE HTML PUBLIC "-//W3C//DTD HTML 4.01 Transitional//EN">
<html>
<head>
  <link rel="stylesheet" href="https://evil.example/a.css">
  <link rel="preload" href="font.woff2">
  <style>
    body { color: #111; } @import url("https://evil.example/inline.css");
    /* comment */@import "https://evil.example/comment.css";
    .e1 { width: expression (alert(1)); }
    .e2 { behavior: url("evil.htc"); }
    .e3 { -moz-binding: url("https://evil.example/xbl.xml"); }
    .e4 { background: url("data:image/svg+xml,<svg/>"); }
    .ok { border: 1px solid #000; background-image: url("data:image/png;base64,iVBOR"); }
  </style>
</head>
<body>
  <a href="&#106;avascript:alert(1)">a1</a>
  <a href="&#x6a;avascript:alert(2)">a2</a>
  <a href="java&#x09;script:alert(3)">a3</a>
  <a href="&#106;avascript&colon;alert(4)">a4</a>
  <a href="data:text/html,&lt;script&gt;alert(5)&lt;/script&gt;">a5</a>
  <td background="https://evil.example/t.gif">bg</td>
  <img srcset="ok.png 1x, https://evil.example/track.png 2x" src="data:image/png;base64,AAAA">
  <img src="data:image/svg+xml;base64,PHN2Zz4=">
</body>
</html>"#;

    let res = sanitize_form_html(hostile, &SandboxOptions::default());
    assert!(!res.quirks_mode);
    assert!(
        res.html
            .starts_with(r#"<!DOCTYPE HTML PUBLIC "-//W3C//DTD HTML 4.01 Transitional//EN">"#)
    );
    assert!(res.html.contains(r#"<meta charset="UTF-8">"#));

    let lower = res.html.to_ascii_lowercase();
    assert!(!lower.contains("<link"), "link leaked: {}", res.html);
    assert!(!lower.contains("@import"), "@import leaked: {}", res.html);
    assert!(
        !lower.contains("expression"),
        "expression leaked: {}",
        res.html
    );
    assert!(
        !lower.contains("behavior:"),
        "behavior leaked: {}",
        res.html
    );
    assert!(
        !lower.contains("-moz-binding"),
        "moz-binding leaked: {}",
        res.html
    );
    assert!(
        !lower.contains("evil.example"),
        "external URL leaked: {}",
        res.html
    );
    assert!(!lower.contains("srcset="), "srcset leaked: {}", res.html);
    assert!(
        !lower.contains("background="),
        "background leaked: {}",
        res.html
    );
    assert!(
        !lower.contains("data:image/svg+xml"),
        "svg data URI leaked: {}",
        res.html
    );
    assert!(
        !lower.contains("data:text/html"),
        "html data URI leaked: {}",
        res.html
    );
    assert!(
        res.html.contains("data:image/png;base64,iVBOR"),
        "safe PNG data URI dropped: {}",
        res.html
    );
    assert!(
        res.html.contains("data:image/png;base64,AAAA"),
        "safe PNG img dropped: {}",
        res.html
    );
    assert!(!lower.contains("alert("), "alert() leaked: {}", res.html);
    assert!(res.stripped_elements >= 2);
    assert!(res.stripped_attributes >= 8);
}

#[cfg(feature = "jp-gov")]
#[cfg(feature = "zip")]
#[test]
fn zip_package_routes_moj_and_custom_views_through_registry() {
    use sorane_xml::{
        DocKind, FormatRegistry, XsltOptions, detect_kind, inspect,
        render_official_package_with_registry,
    };

    let moj_xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<登記完了証>
  <登記完了証名称>登記完了証（テスト）</登記完了証名称>
  <申請受付番号>77889</申請受付番号>
</登記完了証>"#;
    let moj_zip = common::build_zip(&[(b"kanryo.xml", true, moj_xml.as_bytes())]);
    assert_eq!(detect_kind(&moj_zip), Some(DocKind::EgovPackage));
    let inspected = inspect(&moj_zip).expect("inspect MOJ zip");
    assert_eq!(inspected.kind, DocKind::EgovPackage);
    assert_eq!(inspected.title, "登記完了証（テスト）");
    assert!(inspected.fields.iter().any(|f| f.value == "77889"));

    let view_json = r#"{
      "version": 2,
      "id": "pkg-custom-view",
      "title": "パッケージ独自通知",
      "root": { "name": "PkgCustom" },
      "entries": [
        { "kind": "field", "path": ["Amount"], "label": "金額", "format": "jpy", "metadata": true }
      ]
    }"#;
    let custom_xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<?xml-stylesheet type="text/xsl" href="custom.xsl"?>
<PkgCustom><Amount>42000</Amount></PkgCustom>"#;
    let custom_xsl = r#"<?xml version="1.0" encoding="UTF-8"?>
<xsl:stylesheet version="1.0" xmlns:xsl="http://www.w3.org/1999/XSL/Transform">
  <xsl:template match="/"><html><body><p><xsl:value-of select="PkgCustom/Amount"/></p></body></html></xsl:template>
</xsl:stylesheet>"#;
    let custom_zip = common::build_zip(&[
        (b"doc.xml", true, custom_xml.as_bytes()),
        (b"custom.xsl", true, custom_xsl.as_bytes()),
    ]);

    let reg = FormatRegistry::builtin()
        .with_view_json(view_json.as_bytes())
        .expect("register custom view");
    let pkg_doc = reg.inspect(&custom_zip).expect("registry inspect zip");
    assert_eq!(pkg_doc.title, "パッケージ独自通知");
    assert!(
        pkg_doc
            .metadata
            .iter()
            .any(|kv| kv.label == "金額" && kv.value == "42,000円")
    );

    let rendered = render_official_package_with_registry(
        &custom_zip,
        &PureRustXslt1Engine::new(),
        &XsltOptions::default(),
        &SandboxOptions::default(),
        &reg,
    )
    .expect("render package with registry");
    assert_eq!(rendered.documents.len(), 1);
    assert_eq!(rendered.documents[0].doc_kind, DocKind::CustomXmlView);
    assert_eq!(
        rendered.documents[0].summary.format_id.as_deref(),
        Some("pkg-custom-view")
    );
    assert!(rendered.documents[0].rendered_via_xslt);
}
