// SPDX-License-Identifier: MIT OR Apache-2.0

#![cfg(feature = "sorane-mark")]

use sorane_mark::{DiagnosticKind, RenderExtensions, RenderOptions, render_with_extensions};
use sorane_xml::GovXmlFenceRenderer;

#[cfg(feature = "xslt")]
use sorane_xml::MemoryResourceResolver;

#[test]
fn renders_gov_xml_fences_via_sorane_mark_extension() {
    let md = concat!(
        "# 公文書プレビュー\n\n",
        "```egov-xml source=full\n",
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n",
        "<公文書><通知書名称>決定通知書</通知書名称><発行機関>日本年金機構</発行機関></公文書>\n",
        "```\n\n",
        "```jp-pint layout=svg\n",
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n",
        "<Invoice xmlns=\"urn:oasis:names:specification:ubl:schema:xsd:Invoice-2\" ",
        "xmlns:cbc=\"urn:oasis:names:specification:ubl:schema:xsd:CommonBasicComponents-2\">",
        "<cbc:CustomizationID>urn:peppol:pint:billing-1@jp-1</cbc:CustomizationID>",
        "<cbc:ID>INV-99</cbc:ID>",
        "<cbc:DocumentCurrencyCode>JPY</cbc:DocumentCurrencyCode>",
        "</Invoice>\n",
        "```\n\n",
        "```etax\n",
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n",
        "<DATA xmlns=\"http://xml.e-tax.nta.go.jp/XSD/kyotsu\" VR=\"1.0\"><IT/></DATA>\n",
        "```\n\n",
        "```jma-xml\n",
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n",
        "<Report xmlns=\"http://xml.kishou.go.jp/jmaxml1/\"><Control><Title>警報テスト</Title></Control></Report>\n",
        "```\n\n",
        "```rust\n",
        "fn main() {}\n",
        "```\n\n",
        "```egov-xml\n",
        "<broken>\n",
        "```\n",
    );

    let renderer = GovXmlFenceRenderer::new();
    let mut ext = RenderExtensions::new().before_builtin(renderer);
    let doc = render_with_extensions(md, &RenderOptions::default(), &mut ext).unwrap();

    assert!(doc.html.contains("sorane-gov-doc"));
    assert!(doc.html.contains("決定通知書"));
    assert!(doc.html.contains("sorane-gov-source-disclosure"));
    assert!(doc.html.contains("<figure class=\"sorane-gov-svg\"><svg "));
    assert!(doc.html.contains("INV-99"));
    assert!(doc.html.contains("e-Tax"));
    assert!(doc.html.contains("警報テスト"));
    assert!(doc.html.contains("language-rust"));
    assert!(
        doc.diagnostics
            .iter()
            .any(|d| d.kind == DiagnosticKind::InvalidFence)
    );
}

#[cfg(feature = "xslt")]
#[test]
fn renders_layout_form_as_sandboxed_iframe() {
    let mut resolver = MemoryResourceResolver::new();
    resolver.insert(
        "notice.xsl",
        r#"<?xml version="1.0" encoding="UTF-8"?>
<xsl:stylesheet version="1.0" xmlns:xsl="http://www.w3.org/1999/XSL/Transform">
  <xsl:output method="html"/>
  <xsl:template match="/公文書">
    <html><body><h1><xsl:value-of select="通知書名称"/></h1></body></html>
  </xsl:template>
</xsl:stylesheet>"#,
    );

    let md = concat!(
        "```egov-xml layout=form xsl=notice.xsl\n",
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n",
        "<公文書><通知書名称>XSLT帳票テスト</通知書名称></公文書>\n",
        "```\n",
    );

    let renderer = GovXmlFenceRenderer::new().with_resolver(&resolver);
    let mut ext = RenderExtensions::new().before_builtin(renderer);
    let doc = render_with_extensions(md, &RenderOptions::default(), &mut ext).unwrap();

    assert!(doc.diagnostics.is_empty(), "{:?}", doc.diagnostics);
    assert!(
        doc.html
            .contains(r#"<iframe class="sorane-gov-form-frame""#)
    );
    assert!(
        doc.html
            .contains(r#"sandbox="allow-same-origin allow-modals""#)
    );
    assert!(doc.html.contains(r#"data-quirks-mode="true""#));
}

#[test]
fn shared_fence_cache_reflects_registry_view_config_changes_and_caches_builtins() {
    use sorane_mark::MemoryFenceCache;
    use sorane_xml::FormatRegistry;

    let view1 = r#"{
      "version": 2,
      "id": "shared-notice",
      "title": "First View Title",
      "root": { "name": "SyntheticNotice" },
      "entries": [{ "kind": "field", "path": ["Body"], "label": "本文" }]
    }"#
    .as_bytes();
    let view2 = r#"{
      "version": 2,
      "id": "shared-notice",
      "title": "Second View Title",
      "root": { "name": "SyntheticNotice" },
      "entries": [{ "kind": "field", "path": ["Body"], "label": "本文" }]
    }"#
    .as_bytes();

    let reg1 = FormatRegistry::builtin().with_view_json(view1).unwrap();
    let reg2 = FormatRegistry::builtin().with_view_json(view2).unwrap();

    let md = concat!(
        "```gov-xml layout=table\n",
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n",
        "<SyntheticNotice><Body>payload</Body></SyntheticNotice>\n",
        "```\n\n",
        "```qr\nhttps://example.org/gov-xml-cache-test\n```\n",
    );

    let mut cache = MemoryFenceCache::new();

    // First render with reg1 populates cache for both gov-xml and built-in qr.
    {
        let mut ext = RenderExtensions::new()
            .before_builtin(GovXmlFenceRenderer::new().with_registry(&reg1))
            .with_cache(&mut cache);
        let doc1 = render_with_extensions(md, &RenderOptions::default(), &mut ext).unwrap();
        assert!(doc1.html.contains("First View Title"));
        assert!(doc1.html.contains("diagram--qr"));

        let doc1_cached = render_with_extensions(md, &RenderOptions::default(), &mut ext).unwrap();
        assert!(doc1_cached.html.contains("First View Title"));
    }
    assert_eq!(cache.len(), 2);
    assert_eq!(cache.misses(), 2);
    assert_eq!(cache.hits(), 2);

    // Switching to reg2 with the SAME cache must render Second View Title while built-in qr hits cache.
    {
        let mut ext = RenderExtensions::new()
            .before_builtin(GovXmlFenceRenderer::new().with_registry(&reg2))
            .with_cache(&mut cache);
        let doc2 = render_with_extensions(md, &RenderOptions::default(), &mut ext).unwrap();
        assert!(doc2.html.contains("Second View Title"));
        assert!(!doc2.html.contains("First View Title"));
    }
    assert_eq!(cache.len(), 3);
    assert_eq!(cache.misses(), 3);
    assert_eq!(cache.hits(), 3);

    // Switching back to reg1 hits the previously cached entry.
    {
        let mut ext = RenderExtensions::new()
            .before_builtin(GovXmlFenceRenderer::new().with_registry(&reg1))
            .with_cache(&mut cache);
        let doc1_again = render_with_extensions(md, &RenderOptions::default(), &mut ext).unwrap();
        assert!(doc1_again.html.contains("First View Title"));
    }
    assert_eq!(cache.len(), 3);
    assert_eq!(cache.misses(), 3);
    assert_eq!(cache.hits(), 5);
}

#[test]
fn opaque_custom_handler_without_fingerprint_is_not_cached_stale() {
    use sorane_mark::MemoryFenceCache;
    use sorane_xml::{
        DocKind, FormatRegistry, GovDocument, GovXmlError, ParsedXml, XmlFormatHandler,
    };

    struct OpaqueHandler(&'static str);

    impl XmlFormatHandler for OpaqueHandler {
        fn id(&self) -> &str {
            "opaque-handler"
        }
        fn label(&self) -> &str {
            "Opaque"
        }
        fn doc_kind(&self) -> DocKind {
            DocKind::CustomXmlView
        }
        fn priority(&self) -> u16 {
            10
        }
        fn matches_bytes(&self, bytes: &[u8]) -> bool {
            bytes.windows(12).any(|w| w == b"OpaqueSample")
        }
        fn inspect_parsed(&self, parsed: &ParsedXml<'_>) -> Result<GovDocument, GovXmlError> {
            let mut doc = GovDocument::new(
                DocKind::CustomXmlView,
                self.0,
                parsed.root().tag_name().name(),
            );
            doc.format_id = Some("opaque-handler".into());
            Ok(doc)
        }
    }

    let reg1 = FormatRegistry::builtin().with_handler(OpaqueHandler("Opaque Title One"));
    let reg2 = FormatRegistry::builtin().with_handler(OpaqueHandler("Opaque Title Two"));
    let md = "```gov-xml layout=table\n<OpaqueSample/>\n```\n";
    let mut cache = MemoryFenceCache::new();

    {
        let mut ext = RenderExtensions::new()
            .before_builtin(GovXmlFenceRenderer::new().with_registry(&reg1))
            .with_cache(&mut cache);
        let html = render_with_extensions(md, &RenderOptions::default(), &mut ext)
            .unwrap()
            .html;
        assert!(html.contains("Opaque Title One"));
    }
    {
        let mut ext = RenderExtensions::new()
            .before_builtin(GovXmlFenceRenderer::new().with_registry(&reg2))
            .with_cache(&mut cache);
        let html = render_with_extensions(md, &RenderOptions::default(), &mut ext)
            .unwrap()
            .html;
        assert!(html.contains("Opaque Title Two"));
        assert!(!html.contains("Opaque Title One"));
    }
    assert_eq!(cache.len(), 0);
}

#[cfg(feature = "xslt")]
#[test]
fn layout_form_with_swapped_resolver_is_not_cached_stale() {
    use sorane_mark::MemoryFenceCache;

    let mut r1 = MemoryResourceResolver::new();
    r1.insert(
        "form.xsl",
        r#"<?xml version="1.0" encoding="UTF-8"?>
<xsl:stylesheet version="1.0" xmlns:xsl="http://www.w3.org/1999/XSL/Transform">
  <xsl:output method="html"/>
  <xsl:template match="/Doc"><html><body><p>StyleOne</p></body></html></xsl:template>
</xsl:stylesheet>"#,
    );
    let mut r2 = MemoryResourceResolver::new();
    r2.insert(
        "form.xsl",
        r#"<?xml version="1.0" encoding="UTF-8"?>
<xsl:stylesheet version="1.0" xmlns:xsl="http://www.w3.org/1999/XSL/Transform">
  <xsl:output method="html"/>
  <xsl:template match="/Doc"><html><body><p>StyleTwo</p></body></html></xsl:template>
</xsl:stylesheet>"#,
    );

    let md = "```gov-xml layout=form xsl=form.xsl\n<Doc/>\n```\n";
    let mut cache = MemoryFenceCache::new();
    let decode_iframe = |html: &str| -> String {
        use base64::Engine as _;
        let marker = "src=\"data:text/html;charset=utf-8;base64,";
        let start = html.find(marker).expect("iframe data url") + marker.len();
        let end = start + html[start..].find('"').expect("closing quote");
        let bytes = base64::engine::general_purpose::STANDARD
            .decode(&html[start..end])
            .expect("valid base64 iframe payload");
        String::from_utf8(bytes).expect("utf-8 iframe payload")
    };

    {
        let mut ext = RenderExtensions::new()
            .before_builtin(GovXmlFenceRenderer::new().with_resolver(&r1))
            .with_cache(&mut cache);
        let html = render_with_extensions(md, &RenderOptions::default(), &mut ext)
            .unwrap()
            .html;
        assert!(decode_iframe(&html).contains("StyleOne"));
    }
    {
        let mut ext = RenderExtensions::new()
            .before_builtin(GovXmlFenceRenderer::new().with_resolver(&r2))
            .with_cache(&mut cache);
        let html = render_with_extensions(md, &RenderOptions::default(), &mut ext)
            .unwrap()
            .html;
        let decoded = decode_iframe(&html);
        assert!(decoded.contains("StyleTwo"));
        assert!(!decoded.contains("StyleOne"));
    }
    assert_eq!(cache.len(), 0);
}

#[test]
fn renders_examples_gov_xml_showcase_with_zero_diagnostics() {
    use std::{fs, path::Path};

    let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
    let workspace_root = manifest_dir.join("../..");
    if !workspace_root.join("Cargo.toml").is_file() {
        // Skip when unpacked outside the workspace (for example, from a crates.io tarball).
        return;
    }

    let showcase_path = workspace_root.join("examples/gov-xml-showcase.md");
    assert!(
        showcase_path.is_file(),
        "missing showcase file: {}",
        showcase_path.display()
    );

    let md = fs::read_to_string(&showcase_path).expect("read gov-xml-showcase.md");
    let renderer = GovXmlFenceRenderer::new();
    let mut ext = RenderExtensions::new().before_builtin(renderer);
    let doc = render_with_extensions(&md, &RenderOptions::default(), &mut ext)
        .expect("render gov-xml-showcase.md");

    assert!(
        doc.diagnostics.is_empty(),
        "unexpected diagnostics in examples/gov-xml-showcase.md: {:?}",
        doc.diagnostics
    );

    for expected in [
        "sorane-gov-doc",
        "sorane-gov-source-disclosure",
        r#"<figure class="sorane-gov-svg"><svg "#,
        "資格取得確認および標準報酬決定通知書（サンプル）",
        "e-Tax",
        "LIFE-2026-001",
        "登記完了証（不動産登記）",
        "INV-2026-0099",
        "処方箋（サンプル）",
        "ZEDI-20261222-001",
        "気象特別警報・警報・注意報（サンプル）",
        "架空デジタル行政手続モデル法",
        "GRANT-2026-042",
        "千代田区霞が関一丁目（サンプル）",
        "<polygon ",
        "株式会社そらねホールディングス",
        "1,250,000,000円",
    ] {
        assert!(
            doc.html.contains(expected),
            "rendered examples/gov-xml-showcase.md missing {expected:?}"
        );
    }
}

#[test]
fn gov_xml_fence_renderer_declares_capabilities_and_renders_native_blocks() {
    use sorane_mark::{
        DocumentBlock, FenceBlock, FenceCellTone, FenceDocumentMode, FenceOutputKind,
        parse_document_with_extensions,
    };

    let mut ext = RenderExtensions::new().before_builtin(GovXmlFenceRenderer::new());

    let tbl_caps = ext.fence_capabilities("etax").expect("etax caps");
    assert!(tbl_caps.is_extension);
    assert!(!tbl_caps.requires_preview);
    assert!(tbl_caps.supports_layout_attr);
    assert!(tbl_caps.supports_table_attr);
    assert_eq!(tbl_caps.output_kind, FenceOutputKind::StructuredBlocks);
    assert_eq!(
        tbl_caps.preferred_document_mode,
        FenceDocumentMode::StructuredBlocks
    );

    let svg_caps = ext
        .fence_capabilities("jp-pint layout=svg")
        .expect("svg caps");
    assert_eq!(svg_caps.output_kind, FenceOutputKind::Svg);
    assert_eq!(svg_caps.preferred_document_mode, FenceDocumentMode::Visual);
    assert!(svg_caps.produces_svg);

    let diag_caps = ext
        .fence_capabilities("kml layout=diagram table=true")
        .expect("diagram caps");
    assert_eq!(diag_caps.output_kind, FenceOutputKind::Svg);
    assert!(diag_caps.produces_svg);

    let src_caps = ext
        .fence_capabilities("etax layout=source")
        .expect("source caps");
    assert_eq!(
        src_caps.preferred_document_mode,
        FenceDocumentMode::SourceCode
    );

    let form_caps = ext
        .fence_capabilities("egov-xml layout=form")
        .expect("form caps");
    assert_eq!(form_caps.output_kind, FenceOutputKind::RasterImage);
    assert_eq!(form_caps.preferred_document_mode, FenceDocumentMode::Visual);

    // Optional require_preview aligns extension behavior with preview-only built-in fences.
    let preview_ext = RenderExtensions::new()
        .before_builtin(GovXmlFenceRenderer::new().with_require_preview(true));
    assert!(preview_ext.fence_capabilities("kml").is_none());
    let kml_preview = preview_ext
        .fence_capabilities("kml preview layout=diagram")
        .expect("kml preview caps");
    assert!(kml_preview.requires_preview);
    assert!(kml_preview.produces_svg);

    // Direct native FenceBlockDocument generation including signature status tone.
    let signed_xml = concat!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n",
        "<公文書><通知書名称>ネイティブIR通知書</通知書名称>",
        "<Signature xmlns=\"http://www.w3.org/2000/09/xmldsig#\" Id=\"sig-1\">",
        "<SignedInfo/><SignatureValue>AAAA</SignatureValue></Signature>",
        "</公文書>\n",
    );
    let block_doc = ext
        .render_fence_blocks(signed_xml, "egov-xml", None)
        .expect("egov-xml handled")
        .expect("egov-xml renders blocks");
    assert!(block_doc.blocks.iter().any(|b| matches!(
        b,
        FenceBlock::Heading { level: 3, text } if text.contains("ネイティブIR通知書")
    )));
    assert!(block_doc.blocks.iter().any(|b| matches!(
        b,
        FenceBlock::Table { caption: Some(cap), rows, .. }
            if cap == "電子署名"
                && rows[0][2].role.as_deref() == Some("status")
                && rows[0][2].tone == FenceCellTone::Warning
    )));

    // Combined layout=diagram table=true emits both SVG and structured tables.
    let combined = ext
        .render_fence_blocks(signed_xml, "egov-xml layout=diagram table=true", None)
        .expect("combined handled")
        .expect("combined renders");
    assert!(matches!(combined.blocks[0], FenceBlock::Svg { .. }));
    assert!(
        combined
            .blocks
            .iter()
            .any(|b| matches!(b, FenceBlock::Table { .. }))
    );

    // parse_document_with_extensions embeds capabilities + rendered_blocks directly.
    let md = format!("# Test\n\n```egov-xml\n{signed_xml}```\n");
    let ir = parse_document_with_extensions(&md, &RenderOptions::default(), &mut ext)
        .expect("parse_document_with_extensions ok");
    assert!(ir.blocks.iter().any(|b| matches!(
        b,
        DocumentBlock::CodeFence {
            language,
            capabilities: Some(caps),
            rendered_blocks: Some(rb),
            ..
        } if language == "egov-xml" && caps.is_extension && !rb.blocks.is_empty()
    )));
}

#[test]
fn gov_document_to_blocks_emits_fields_table_for_etax() {
    use sorane_mark::FenceBlock;

    let renderer = GovXmlFenceRenderer::new();
    let mut ext = RenderExtensions::new().before_builtin(renderer);
    let etax_xml = concat!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n",
        "<DATA xmlns=\"http://xml.e-tax.nta.go.jp/XSD/kyotsu\" VR=\"1.0\">",
        "<IT><ZEIMUSHO>麹町税務署</ZEIMUSHO></IT>",
        "</DATA>\n",
    );
    let block_doc = ext
        .render_fence_blocks(etax_xml, "etax", None)
        .expect("etax handled")
        .expect("etax renders blocks");
    assert!(
        block_doc.blocks.iter().any(|b| matches!(
            b,
            FenceBlock::Table {
                caption: Some(cap),
                headers,
                rows,
            } if cap == "XML 項目"
                && headers.len() == 2
                && headers[0].text == "項目パス"
                && headers[1].text == "値"
                && rows.iter().any(|r| r[1].text == "麹町税務署")
        )),
        "blocks={:?}",
        block_doc.blocks
    );
}

fn collect_block_text(blocks: &[sorane_mark::FenceBlock], out: &mut String) {
    use sorane_mark::FenceBlock;
    for block in blocks {
        match block {
            FenceBlock::Heading { text, .. } | FenceBlock::Paragraph { text, .. } => {
                out.push_str(text);
                out.push('\n');
            }
            FenceBlock::Table {
                caption,
                headers,
                rows,
            } => {
                if let Some(c) = caption {
                    out.push_str(c);
                    out.push('\n');
                }
                for h in headers {
                    out.push_str(&h.text);
                    out.push('\n');
                }
                for r in rows {
                    for cell in r {
                        out.push_str(&cell.text);
                        out.push('\n');
                    }
                }
            }
            FenceBlock::List { items, .. } => {
                for item in items {
                    for inline in item {
                        if let sorane_mark::FenceInline::Text { text } = inline {
                            out.push_str(text);
                            out.push('\n');
                        }
                    }
                }
            }
            FenceBlock::Callout { title, blocks, .. } => {
                if let Some(t) = title {
                    out.push_str(t);
                    out.push('\n');
                }
                collect_block_text(blocks, out);
            }
            _ => {}
        }
    }
}

#[test]
fn gov_document_to_blocks_matches_markdown_content_across_formats() {
    let cases: &[(&str, &str)] = &[
        (
            "etax",
            r#"<?xml version="1.0" encoding="UTF-8"?><DATA xmlns="http://xml.e-tax.nta.go.jp/XSD/kyotsu" VR="1.0"><IT><ZEIMUSHO>品川税務署</ZEIMUSHO></IT></DATA>"#,
        ),
        (
            "jma-xml",
            r#"<?xml version="1.0" encoding="UTF-8"?><Report xmlns="http://xml.kishou.go.jp/jmaxml1/"><Control><Title>震源情報</Title></Control><Head xmlns="http://xml.kishou.go.jp/jmaxml1/informationBasis1/"><InfoKind>震源・震度に関する情報</InfoKind></Head><Body xmlns="http://xml.kishou.go.jp/jmaxml1/body/seismology1/"><Earthquake><Hypocenter><Area><Name>相模湾</Name></Area></Hypocenter><Magnitude>5.1</Magnitude></Earthquake></Body></Report>"#,
        ),
        (
            "myna-xml",
            r#"<?xml version="1.0" encoding="UTF-8"?><ClinicalDocument xmlns="urn:hl7-org:v3"><title>退院時サマリー</title><component><structuredBody><component><section><title>経過</title><text>術後経過良好。</text></section></component></structuredBody></component></ClinicalDocument>"#,
        ),
        (
            "cyclonedx-xml",
            r#"<?xml version="1.0" encoding="UTF-8"?><bom xmlns="http://cyclonedx.org/schema/bom/1.5"><components><component type="library"><name>serde</name><version>1.0.0</version></component></components></bom>"#,
        ),
        (
            "jats-xml",
            r#"<?xml version="1.0" encoding="UTF-8"?><article><front><article-meta><title-group><article-title>論文タイトル</article-title></title-group></article-meta></front><body><sec id="s1"><title>序論</title></sec></body></article>"#,
        ),
        (
            "saml-xml",
            r#"<?xml version="1.0" encoding="UTF-8"?><EntityDescriptor xmlns="urn:oasis:names:tc:SAML:2.0:metadata" entityID="https://sp.example.jp"><SPSSODescriptor><AssertionConsumerService Binding="HTTP-POST" Location="https://sp.example.jp/acs"/></SPSSODescriptor></EntityDescriptor>"#,
        ),
    ];

    let mut ext = RenderExtensions::new().before_builtin(GovXmlFenceRenderer::new());
    for &(lang, xml) in cases {
        let doc = sorane_xml::inspect(xml.as_bytes()).expect("inspect fixture");
        let md = doc.to_markdown();
        let block_doc = ext
            .render_fence_blocks(xml, lang, None)
            .expect("language handled")
            .expect("blocks returned");
        let mut flat = String::new();
        collect_block_text(&block_doc.blocks, &mut flat);

        assert!(flat.contains(&doc.title), "{lang}: missing title in blocks");
        for kv in &doc.metadata {
            assert!(
                md.contains(&kv.value),
                "{lang}: md missing metadata {}",
                kv.value
            );
            assert!(
                flat.contains(&kv.value),
                "{lang}: blocks missing metadata {}",
                kv.value
            );
        }
        for sec in &doc.sections {
            for row in &sec.rows {
                for cell in row {
                    if !cell.is_empty() && cell != "-" {
                        assert!(
                            flat.contains(cell),
                            "{lang}: blocks missing section cell {cell:?}"
                        );
                    }
                }
            }
        }
        for f in doc.fields.iter().take(200) {
            assert!(
                flat.contains(&f.value),
                "{lang}: blocks missing field value {:?}",
                f.value
            );
        }
    }
}

#[test]
fn gov_document_to_blocks_emits_diagnostics() {
    let renderer = GovXmlFenceRenderer::new();
    let mut ext = RenderExtensions::new().before_builtin(renderer);
    let xml_with_xsl = r#"<?xml version="1.0" encoding="UTF-8"?>
<?xml-stylesheet type="text/xsl" href="form.xsl"?>
<DataRoot><Notice>申請受理通知</Notice></DataRoot>"#;
    let block_doc = ext
        .render_fence_blocks(xml_with_xsl, "egov-xml", None)
        .expect("egov-xml handled")
        .expect("blocks returned");
    let mut flat = String::new();
    collect_block_text(&block_doc.blocks, &mut flat);
    assert!(
        flat.contains("診断メッセージ"),
        "missing diagnostics callout: {flat}"
    );
    assert!(
        flat.contains("form.xsl"),
        "missing xsl diagnostic text: {flat}"
    );
}

#[test]
fn supported_fence_languages_matches_builtin_registry() {
    use sorane_xml::{FormatRegistry, SUPPORTED_FENCE_LANGUAGES};
    use std::collections::BTreeSet;

    let mut seen = BTreeSet::new();
    for &lang in SUPPORTED_FENCE_LANGUAGES {
        assert!(
            seen.insert(lang.to_owned()),
            "duplicate entry in SUPPORTED_FENCE_LANGUAGES: {lang}"
        );
    }
    let expected: BTreeSet<String> = FormatRegistry::builtin()
        .all_fence_languages()
        .into_iter()
        .collect();
    assert_eq!(seen, expected);
}

#[test]
fn fence_language_infos_cover_builtin_registry_and_lookup() {
    use sorane_xml::{DocKind, FenceLanguageInfo, FormatRegistry, SUPPORTED_FENCE_LANGUAGES};

    let registry = FormatRegistry::builtin();
    let infos: Vec<FenceLanguageInfo> = registry.fence_language_infos();
    let info_langs: Vec<&str> = infos.iter().map(|i| i.language.as_str()).collect();
    let all_langs = registry.all_fence_languages();
    let expected_langs: Vec<&str> = all_langs.iter().map(String::as_str).collect();
    assert_eq!(info_langs, expected_langs);
    assert_eq!(infos.len(), SUPPORTED_FENCE_LANGUAGES.len());

    let auto = registry
        .fence_language_info("gov-xml")
        .expect("gov-xml info");
    assert_eq!(auto.handler_id, "gov-xml");
    assert_eq!(auto.doc_kind, None);
    assert!(!auto.label.is_empty());

    let etax = registry
        .fence_language_info("ETAX")
        .expect("case-insensitive etax info");
    assert_eq!(etax.language, "etax");
    assert_eq!(etax.handler_id, "etax");
    assert_eq!(etax.doc_kind, Some(DocKind::Etax));
    assert!(!etax.label.is_empty());

    // Shared alias resolves to the highest-priority handler deterministically.
    let myna = registry
        .fence_language_info("myna-xml")
        .expect("myna-xml info");
    assert_eq!(myna.language, "myna-xml");
    assert!(matches!(
        myna.doc_kind,
        Some(DocKind::MynaHealthCheck | DocKind::MynaMedicalExpense)
    ));

    assert!(registry.fence_language_info("").is_none());
    assert!(registry.fence_language_info("not-a-xml-fence").is_none());

    // Custom declarative views surface their own fence metadata.
    let view_json = r#"{
      "version": 2,
      "id": "custom-fence-meta",
      "title": "Custom Fence Meta",
      "root": { "name": "CustomMeta" },
      "fence_languages": ["custom-meta-xml"],
      "entries": [{ "kind": "field", "path": ["Value"], "label": "値" }]
    }"#;
    let custom_reg = FormatRegistry::builtin()
        .with_view_json(view_json.as_bytes())
        .expect("register custom view");
    let custom = custom_reg
        .fence_language_info("custom-meta-xml")
        .expect("custom fence info");
    assert_eq!(custom.handler_id, "custom-fence-meta");
    assert_eq!(custom.label, "Custom Fence Meta");
    assert_eq!(custom.doc_kind, Some(DocKind::CustomXmlView));
}
