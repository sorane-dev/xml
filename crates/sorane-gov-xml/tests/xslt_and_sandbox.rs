// SPDX-License-Identifier: MIT OR Apache-2.0

#![cfg(feature = "xslt")]

#[cfg(feature = "zip")]
mod common;

use sorane_gov_xml::{
    GovXmlError, MemoryResourceResolver, OutputMethod, PureRustXslt1Engine, ResourceResolver,
    SandboxOptions, XsltEngine, XsltOptions, XsltOutput, build_sandboxed_iframe_tag,
    sanitize_form_html,
};

#[cfg(feature = "zip")]
use sorane_gov_xml::render_official_package;

#[test]
fn xslt1_supports_text_predicate_html_empty_tags_sort_format_number_and_include() {
    let xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<通知書>
  <タイトル>報酬決定通知<注記>控</注記>本文</タイトル>
  <種別>A</種別>
  <明細一覧>
    <明細 class="row-b"><番号>2</番号><名称>二番目</名称><金額>350000</金額></明細>
    <明細 class="row-a"><番号>1</番号><名称>一番目</名称><金額>1234567</金額></明細>
  </明細一覧>
</通知書>"#;

    let shared_xsl = r#"<?xml version="1.0" encoding="UTF-8"?>
<xsl:stylesheet version="1.0" xmlns:xsl="http://www.w3.org/1999/XSL/Transform">
  <xsl:template name="fmt-yen">
    <xsl:param name="amount" select="0"/>
    <xsl:value-of select="format-number($amount, '#,##0')"/>円
  </xsl:template>
</xsl:stylesheet>"#;

    let main_xsl = r#"<?xml version="1.0" encoding="UTF-8"?>
<xsl:stylesheet version="1.0" xmlns:xsl="http://www.w3.org/1999/XSL/Transform">
  <xsl:include href="shared.xsl"/>
  <xsl:output method="html"/>
  <xsl:variable name="badge">
    <xsl:choose>
      <xsl:when test="/通知書/種別 = 'A'">確定</xsl:when>
      <xsl:otherwise>仮</xsl:otherwise>
    </xsl:choose>
  </xsl:variable>
  <xsl:template match="/通知書">
    <html>
      <head><title>通知</title></head>
      <body>
        <h1><xsl:value-of select="タイトル/text()[1]"/> [<xsl:value-of select="$badge"/>]</h1>
        <span class="empty-box"></span>
        <br/>
        <hr/>
        <table>
          <xsl:for-each select="明細一覧/明細">
            <xsl:sort select="番号" data-type="number" order="ascending"/>
            <tr class="{@class}">
              <td></td>
              <td><xsl:value-of select="名称"/></td>
              <td>
                <xsl:call-template name="fmt-yen">
                  <xsl:with-param name="amount" select="金額"/>
                </xsl:call-template>
              </td>
            </tr>
          </xsl:for-each>
        </table>
      </body>
    </html>
  </xsl:template>
</xsl:stylesheet>"#;

    let mut resolver = MemoryResourceResolver::new();
    resolver.insert("shared.xsl", shared_xsl);

    let engine = PureRustXslt1Engine::new();
    let out = engine
        .transform(xml, main_xsl, Some(&resolver), &XsltOptions::default())
        .unwrap();

    assert_eq!(out.method, OutputMethod::Html);
    assert!(
        out.content.contains("報酬決定通知 [確定]"),
        "got: {}",
        out.content
    );
    assert!(out.content.contains(r#"<span class="empty-box"></span>"#));
    assert!(out.content.contains("<td></td>"));
    assert!(out.content.contains("<br>"));
    assert!(!out.content.contains("<br/>"));
    assert!(out.content.contains(r#"<tr class="row-a">"#));
    assert!(out.content.contains("1,234,567円"));
    let pos_first = out.content.find("一番目").unwrap();
    let pos_second = out.content.find("二番目").unwrap();
    assert!(pos_first < pos_second, "numeric ascending sort failed");
}

#[cfg(feature = "zip")]
#[test]
fn render_official_package_rewrites_links_sanitizes_and_falls_back() {
    let kagami_xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<?xml-stylesheet type="text/xsl" href="kagami.xsl"?>
<公文書><通知書名称>鑑文書</通知書名称></公文書>"#;
    let kagami_xsl = r#"<?xml version="1.0" encoding="UTF-8"?>
<xsl:stylesheet version="1.0" xmlns:xsl="http://www.w3.org/1999/XSL/Transform">
  <xsl:output method="html"/>
  <xsl:template match="/">
    <html>
      <head>
        <style>@import url("https://evil.example/a.css"); .ok { color: #111; }</style>
      </head>
      <body>
        <script>alert('xss')</script>
        <iframe src="https://evil.example"></iframe>
        <p onclick="evil()">鑑本文</p>
        <a href="notice.xml">決定通知書を開く</a>
        <a href="javascript:alert(1)">危険リンク</a>
        <img src="https://evil.example/tracker.png"/>
        <img src="data:image/png;base64,iVBORw0KGgo="/>
      </body>
    </html>
  </xsl:template>
</xsl:stylesheet>"#;

    let notice_xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<?xml-stylesheet type="text/xsl" href="notice.xsl"?>
<公文書><通知書名称>決定通知書</通知書名称><発行機関>日本年金機構</発行機関></公文書>"#;
    let notice_xsl = r#"<?xml version="1.0" encoding="UTF-8"?>
<xsl:stylesheet version="1.0" xmlns:xsl="http://www.w3.org/1999/XSL/Transform">
  <xsl:output method="html"/>
  <xsl:template match="/公文書">
    <html><body><h2><xsl:value-of select="通知書名称"/></h2></body></html>
  </xsl:template>
</xsl:stylesheet>"#;

    let missing_xsl_xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<?xml-stylesheet type="text/xsl" href="absent.xsl"?>
<公文書><通知書名称>スタイル無し文書</通知書名称></公文書>"#;

    let zip = common::build_zip(&[
        (b"kagami.xml", true, kagami_xml.as_bytes()),
        (b"kagami.xsl", true, kagami_xsl.as_bytes()),
        (b"notice.xml", true, notice_xml.as_bytes()),
        (b"notice.xsl", true, notice_xsl.as_bytes()),
        (b"missing.xml", true, missing_xsl_xml.as_bytes()),
    ]);

    let engine = PureRustXslt1Engine::new();
    let pkg = render_official_package(
        &zip,
        &engine,
        &XsltOptions::default(),
        &SandboxOptions::default(),
    )
    .unwrap();
    assert_eq!(pkg.documents.len(), 3);

    let kagami = pkg
        .documents
        .iter()
        .find(|d| d.path == "kagami.xml")
        .unwrap();
    assert!(kagami.rendered_via_xslt);
    assert!(kagami.sanitized_html.quirks_mode);
    assert!(
        !kagami
            .sanitized_html
            .html
            .to_ascii_lowercase()
            .contains("<!doctype")
    );
    assert!(
        kagami
            .sanitized_html
            .html
            .contains(r#"<meta charset="UTF-8">"#)
    );
    assert!(!kagami.sanitized_html.html.contains("<script"));
    assert!(!kagami.sanitized_html.html.contains("<iframe"));
    assert!(!kagami.sanitized_html.html.contains("onclick="));
    assert!(!kagami.sanitized_html.html.contains("javascript:"));
    assert!(!kagami.sanitized_html.html.contains("evil.example"));
    assert!(
        kagami
            .sanitized_html
            .html
            .contains("data:image/png;base64,iVBORw0KGgo=")
    );
    assert!(
        kagami
            .sanitized_html
            .html
            .contains(r#"data-sorane-package-href="notice.xml""#)
    );
    assert_eq!(kagami.sanitized_html.rewritten_links, 1);

    let iframe = build_sandboxed_iframe_tag(&kagami.sanitized_html, &kagami.title);
    assert!(iframe.contains(r#"sandbox="allow-same-origin allow-modals""#));
    assert!(iframe.contains(r#"data-quirks-mode="true""#));
    assert!(iframe.contains("src=\"data:text/html;charset=utf-8;base64,"));

    let missing = pkg
        .documents
        .iter()
        .find(|d| d.path == "missing.xml")
        .unwrap();
    assert!(!missing.rendered_via_xslt);
    assert!(!missing.diagnostics.is_empty());
    assert!(missing.sanitized_html.html.contains("スタイル無し文書"));
}

#[test]
fn supports_custom_xslt_engine_trait_and_guards_infinite_recursion() {
    struct MockEngine;
    impl XsltEngine for MockEngine {
        fn transform(
            &self,
            _xml: &str,
            _xsl: &str,
            _resolver: Option<&dyn ResourceResolver>,
            _options: &XsltOptions,
        ) -> Result<XsltOutput, GovXmlError> {
            Ok(XsltOutput {
                content: "<html><body>MOCKED</body></html>".into(),
                method: OutputMethod::Html,
                warnings: Vec::new(),
            })
        }
    }
    let out = MockEngine
        .transform("<a/>", "<b/>", None, &XsltOptions::default())
        .unwrap();
    let san = sanitize_form_html(&out.content, &SandboxOptions::default());
    assert!(san.html.contains("MOCKED"));

    let loop_xsl = r#"<?xml version="1.0" encoding="UTF-8"?>
<xsl:stylesheet version="1.0" xmlns:xsl="http://www.w3.org/1999/XSL/Transform">
  <xsl:template match="/"><xsl:call-template name="spin"/></xsl:template>
  <xsl:template name="spin"><xsl:call-template name="spin"/></xsl:template>
</xsl:stylesheet>"#;
    let err = PureRustXslt1Engine::new().transform(
        "<root/>",
        loop_xsl,
        None,
        &XsltOptions {
            max_depth: 16,
            max_steps: 1000,
            ..XsltOptions::default()
        },
    );
    assert!(matches!(err, Err(GovXmlError::Xslt(_))));
}

#[test]
fn sandbox_strips_target_on_rewritten_package_links() {
    let mut opts = SandboxOptions::default();
    opts.rewrite_package_links.insert("dir/notice.xml".into());
    opts.base_dir = "dir".into();

    let html = r#"<html><body><a href="notice.xml" target="_blank">通知書</a><a href="https://example.invalid/" target="_blank">外部</a></body></html>"#;
    let san = sanitize_form_html(html, &opts);

    assert_eq!(san.rewritten_links, 1);
    assert!(
        san.html
            .contains(r##"<a href="#sorane-package-link" data-sorane-package-href="dir/notice.xml">通知書</a>"##),
        "got: {}",
        san.html
    );
    assert!(
        san.html
            .contains(r#"<a href="https://example.invalid/" target="_blank">外部</a>"#),
        "got: {}",
        san.html
    );
}

#[test]
fn sandbox_normalizes_pre_wrapping_css_only_when_requested() {
    let html = r#"<html><head><style>
@media screen and (-webkit-min-device-pixel-ratio: 0) {
  _::-webkit-full-page-media, _:future, :root pre.oshirase {
    white-space: break-spaces;
  }
}
pre.oshirase {
  word-wrap: break-word;
  overflow-wrap: break-word;
  line-break: anywhere;
  font-size: 7pt;
}
pre.kyouji {
  word-wrap: break-word;
  overflow-wrap: break-word;
  line-break: anywhere
}
pre.plain {
  font-family: monospace;
}
.preview {
  word-wrap: break-word;
}
td {
  word-wrap: break-word;
}
pre.explicit {
  word-wrap: break-word;
  white-space: nowrap;
}
</style></head><body><pre style="word-wrap: break-word">wrap</pre><pre style="word-wrap: break-word; white-space: nowrap">nowrap</pre></body></html>"#;

    let san = sanitize_form_html(html, &SandboxOptions::default());

    let extract_rule = |selector: &str| {
        let start = san.html.find(selector).expect(selector);
        let open = start + san.html[start..].find('{').unwrap();
        let close = open + san.html[open..].find('}').unwrap();
        &san.html[open..=close]
    };

    assert!(
        extract_rule("\npre.oshirase")
            .contains("white-space: pre-wrap; white-space: break-spaces;"),
        "got: {}",
        san.html
    );
    assert!(
        extract_rule("\npre.kyouji").contains("white-space: pre-wrap; white-space: break-spaces;"),
        "got: {}",
        san.html
    );
    assert!(!extract_rule("\npre.plain").contains("white-space:"));
    assert!(!extract_rule("\n.preview").contains("white-space:"));
    assert!(!extract_rule("\ntd").contains("white-space:"));
    assert!(extract_rule("\npre.explicit").contains("white-space: nowrap;"));
    assert!(!extract_rule("\npre.explicit").contains("white-space: pre-wrap;"));
    assert!(
        san.html
            .contains(r#"<pre style="word-wrap: break-word; white-space: pre-wrap; white-space: break-spaces;">wrap</pre>"#),
        "got: {}",
        san.html
    );
    assert!(
        san.html
            .contains(r#"<pre style="word-wrap: break-word; white-space: nowrap">nowrap</pre>"#),
        "got: {}",
        san.html
    );
}
