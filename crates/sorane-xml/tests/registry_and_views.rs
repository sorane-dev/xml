// SPDX-License-Identifier: MIT OR Apache-2.0

#[cfg(feature = "cli")]
mod common;

use std::{fs, path::Path};

use serde::Deserialize;
use sorane_xml::{DocKind, FormatRegistry, formats::xml_view::apply_xml_view, inspect};
#[cfg(feature = "jp-gov")]
use sorane_xml::{GovDocument, GovXmlError, ParsedXml, XmlFormatHandler};

#[derive(Deserialize)]
struct ExpectedKv {
    label: String,
    value: String,
}

#[derive(Deserialize)]
struct ExpectedField {
    path: String,
    value: String,
}

#[derive(Deserialize)]
struct ExpectedFixture {
    kind: String,
    format_id: String,
    title: String,
    stylesheet_href: Option<String>,
    #[serde(default)]
    metadata: Vec<ExpectedKv>,
    #[serde(default)]
    fields_contains: Vec<ExpectedField>,
    section_title: Option<String>,
    #[serde(default)]
    section_rows: Vec<Vec<String>>,
}

#[test]
fn fixture_driven_v2_views_match_golden_expectations() {
    let fixtures_root = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures");
    let mut dirs: Vec<_> = fs::read_dir(&fixtures_root)
        .expect("read fixtures dir")
        .map(|e| e.expect("dir entry").path())
        .filter(|p| p.is_dir())
        .collect();
    dirs.sort();
    assert!(!dirs.is_empty(), "expected at least one fixture directory");

    for dir in dirs {
        let name = dir.file_name().unwrap().to_string_lossy();
        let view_json = fs::read(dir.join("view.json")).expect("read view.json");
        let input_xml = fs::read(dir.join("input.xml")).expect("read input.xml");
        let expected: ExpectedFixture =
            serde_json::from_slice(&fs::read(dir.join("expected.json")).expect("read expected"))
                .expect("parse expected.json");

        let mut reg = FormatRegistry::builtin();
        reg.register_view_json(&view_json).expect("register view");

        assert_eq!(
            reg.detect_kind(&input_xml),
            Some(DocKind::CustomXmlView),
            "detect_kind failed for fixture '{name}'"
        );
        let doc = reg.inspect(&input_xml).expect("inspect fixture");
        assert_eq!(
            doc.kind.as_str(),
            expected.kind,
            "kind mismatch in '{name}'"
        );
        assert_eq!(
            doc.format_id.as_deref(),
            Some(expected.format_id.as_str()),
            "format_id mismatch in '{name}'"
        );
        assert_eq!(doc.title, expected.title, "title mismatch in '{name}'");
        assert_eq!(
            doc.stylesheet_href, expected.stylesheet_href,
            "stylesheet_href mismatch in '{name}'"
        );
        for kv in &expected.metadata {
            assert!(
                doc.metadata
                    .iter()
                    .any(|m| m.label == kv.label && m.value == kv.value),
                "missing metadata {:?} in '{name}': {:?}",
                (kv.label.as_str(), kv.value.as_str()),
                doc.metadata
            );
        }
        for f in &expected.fields_contains {
            assert!(
                doc.fields
                    .iter()
                    .any(|entry| entry.path == f.path && entry.value == f.value),
                "missing field {:?} in '{name}': {:?}",
                (f.path.as_str(), f.value.as_str()),
                doc.fields
            );
        }
        if let Some(sec_title) = expected.section_title.as_deref() {
            let section = doc
                .sections
                .iter()
                .find(|s| s.title == sec_title)
                .unwrap_or_else(|| panic!("missing section '{sec_title}' in '{name}'"));
            assert_eq!(section.rows, expected.section_rows);
        }

        let md = doc.to_markdown();
        assert!(md.contains(&expected.title));
        let html = doc.to_html();
        assert!(html.contains(&expected.title));
    }
}

#[test]
fn register_views_dir_loads_single_and_array_json_views() {
    let dir = std::env::temp_dir().join(format!("sorane-gov-xml-views-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();

    let single = fs::read_to_string(
        Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/municipal_allowance/view.json"),
    )
    .unwrap();
    let array = r#"[
      {
        "version": 2,
        "id": "demo-array-view",
        "title": "配列定義テスト",
        "root": { "name": "ArrayDemo" },
        "entries": [
          { "kind": "field", "path": ["Val"], "label": "値", "format": "comma-int" }
        ]
      }
    ]"#;
    fs::write(dir.join("01_single.json"), single).unwrap();
    fs::write(dir.join("02_array.json"), array).unwrap();
    fs::write(dir.join("ignored.txt"), "not json").unwrap();

    let mut reg = FormatRegistry::builtin();
    let count = reg.register_views_dir(&dir).expect("register_views_dir");
    assert_eq!(count, 2);

    let xml = b"<ArrayDemo><Val>1234567</Val></ArrayDemo>";
    let doc = reg.inspect(xml).expect("inspect ArrayDemo");
    assert_eq!(doc.format_id.as_deref(), Some("demo-array-view"));
    assert_eq!(doc.metadata[0].value, "1,234,567");

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn xml_view_v1_registers_into_format_registry_and_stays_compatible() {
    let v1_json = r#"{
      "version": 1,
      "title": "V1通知",
      "root": { "namespace": "urn:example:v1", "name": "LegacyNotice" },
      "entries": [
        { "kind": "field", "path": ["Total"], "label": "合計", "unit": "円", "group_digits": true }
      ]
    }"#
    .as_bytes();
    let xml = br#"<LegacyNotice xmlns="urn:example:v1"><Total>98765</Total></LegacyNotice>"#;

    let direct = apply_xml_view(xml, v1_json).expect("direct apply_xml_view");
    assert_eq!(direct.kind, DocKind::CustomXmlView);
    assert_eq!(direct.metadata[0].value, "98,765 円");

    let reg = FormatRegistry::builtin()
        .with_view_json(v1_json)
        .expect("register v1 view");
    let via_reg = reg.inspect(xml).expect("inspect v1 via registry");
    assert_eq!(via_reg.kind, DocKind::CustomXmlView);
    assert_eq!(via_reg.metadata[0].value, "98,765 円");
}

#[cfg(feature = "jp-gov")]
struct OverrideEtaxHandler;

#[cfg(feature = "jp-gov")]
impl XmlFormatHandler for OverrideEtaxHandler {
    fn id(&self) -> &str {
        "custom-etax-override"
    }

    fn label(&self) -> &str {
        "カスタム e-Tax 上書きハンドラ"
    }

    fn doc_kind(&self) -> DocKind {
        DocKind::CustomXmlView
    }

    fn priority(&self) -> u16 {
        10
    }

    fn fence_languages(&self) -> &[&str] {
        &["custom-etax"]
    }

    fn matches_bytes(&self, bytes: &[u8]) -> bool {
        std::str::from_utf8(bytes).is_ok_and(|s| s.contains("CustomOverride"))
    }

    fn inspect_parsed(&self, parsed: &ParsedXml<'_>) -> Result<GovDocument, GovXmlError> {
        let mut doc = GovDocument::new(
            DocKind::CustomXmlView,
            "上書き成功",
            parsed.root().tag_name().name(),
        );
        doc.format_id = Some(self.id().to_owned());
        doc.namespace = parsed.root().default_namespace().map(str::to_owned);
        doc.stylesheet_href = parsed.stylesheet_href.map(str::to_owned);
        doc.signatures = parsed.signatures();
        Ok(doc)
    }
}

#[cfg(feature = "jp-gov")]
#[test]
fn custom_rust_handler_overrides_builtin_by_priority() {
    let xml = br#"<?xml version="1.0"?>
<DATA xmlns="http://xml.e-tax.nta.go.jp/XSD/shotoku"><CustomOverride>1</CustomOverride></DATA>"#;

    let builtin_doc = inspect(xml).expect("builtin inspect");
    assert_eq!(builtin_doc.kind, DocKind::Etax);
    assert_eq!(builtin_doc.format_id.as_deref(), Some("etax"));

    let custom_reg = FormatRegistry::builtin().with_handler(OverrideEtaxHandler);
    let custom_doc = custom_reg.inspect(xml).expect("custom inspect");
    assert_eq!(custom_doc.kind, DocKind::CustomXmlView);
    assert_eq!(
        custom_doc.format_id.as_deref(),
        Some("custom-etax-override")
    );
    assert_eq!(custom_doc.title, "上書き成功");
    assert!(custom_reg.supports_fence_language("custom-etax"));
}

#[test]
fn generic_fallback_auto_extracts_title_metadata_dates_and_repeating_table() {
    let xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<?xml-stylesheet type="text/xsl" href="unknown.xsl"?>
<CustomOfficialDoc>
  <件名>未知の文書サンプル</件名>
  <発行機関>架空市役所</発行機関>
  <発行年月日>20261201</発行年月日>
  <基準日><era>5</era><yy>8</yy><mm>11</mm><dd>30</dd></基準日>
  <Records>
    <Row><項目>A</項目><数値>100</数値></Row>
    <Row><項目>B</項目><数値>200</数値></Row>
  </Records>
</CustomOfficialDoc>"#
        .as_bytes();

    let doc = inspect(xml).expect("inspect generic XML");
    assert_eq!(doc.kind, DocKind::GenericXml);
    assert_eq!(doc.format_id.as_deref(), Some("generic-xml"));
    assert_eq!(doc.title, "未知の文書サンプル");
    assert_eq!(doc.stylesheet_href.as_deref(), Some("unknown.xsl"));
    assert!(
        doc.metadata
            .iter()
            .any(|kv| kv.label == "発行機関" && kv.value == "架空市役所")
    );
    assert!(
        doc.metadata
            .iter()
            .any(|kv| kv.label == "発行年月日" && kv.value == "2026-12-01")
    );
    assert!(
        doc.fields
            .iter()
            .any(|f| f.path == "基準日" && f.value == "令和8年11月30日")
    );
    let table = doc
        .sections
        .iter()
        .find(|s| s.title == "明細一覧")
        .expect("auto-extracted repeating table");
    assert_eq!(table.rows.len(), 2);
}

#[cfg(feature = "sorane-mark")]
#[test]
fn sorane_mark_adapter_uses_custom_registry_view_and_fence_language() {
    use sorane_mark::{RenderExtensions, RenderOptions, render_with_extensions};
    use sorane_xml::GovXmlFenceRenderer;

    let view_json = fs::read(
        Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/municipal_allowance/view.json"),
    )
    .unwrap();
    let reg = FormatRegistry::builtin()
        .with_view_json(&view_json)
        .expect("register allowance view");

    let md = r#"```allowance-xml
<?xml version="1.0" encoding="UTF-8"?>
<AllowanceNotice xmlns="https://example.lg.jp/schema/allowance/v2">
  <Header><NoticeTitle>カスタムフェンステスト</NoticeTitle></Header>
  <Summary><TotalAmount>55000</TotalAmount></Summary>
</AllowanceNotice>
```
"#;

    let renderer = GovXmlFenceRenderer::new().with_registry(&reg);
    let mut ext = RenderExtensions::new().before_builtin(renderer);
    let rendered = render_with_extensions(md, &RenderOptions::default(), &mut ext)
        .expect("render custom fence");
    assert!(rendered.html.contains(r#"data-gov-kind="custom-xml-view""#));
    assert!(rendered.html.contains("カスタムフェンステスト"));
    assert!(rendered.html.contains("55,000円"));
}

#[test]
fn xml_view_schema_covers_all_fixture_keys_and_value_formats() {
    let schema_path =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../schemas/xml-view.schema.json");
    let schema_text = fs::read_to_string(&schema_path).expect("read xml-view.schema.json");
    let schema: serde_json::Value = serde_json::from_str(&schema_text).expect("parse schema JSON");

    assert_eq!(
        schema.get("$schema").and_then(|v| v.as_str()),
        Some("https://json-schema.org/draft/2020-12/schema")
    );
    let props = schema
        .get("properties")
        .and_then(|v| v.as_object())
        .expect("schema properties");
    let defs = schema
        .get("$defs")
        .and_then(|v| v.as_object())
        .expect("schema $defs");
    let root_props = defs["rootMatcher"]["properties"]
        .as_object()
        .expect("rootMatcher properties");
    let formats = defs["valueFormat"]["enum"]
        .as_array()
        .expect("valueFormat enum");
    assert_eq!(formats.len(), 4);
    for expected in ["jp-era-date", "compact-date", "jpy", "comma-int"] {
        assert!(formats.iter().any(|v| v.as_str() == Some(expected)));
    }

    let fixtures_root = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures");
    for entry in fs::read_dir(&fixtures_root).expect("read fixtures dir") {
        let dir = entry.expect("entry").path();
        if !dir.is_dir() {
            continue;
        }
        let view: serde_json::Value =
            serde_json::from_slice(&fs::read(dir.join("view.json")).expect("read view.json"))
                .expect("parse view.json");
        for key in view.as_object().expect("view obj").keys() {
            assert!(
                props.contains_key(key),
                "schema missing top-level property '{key}' from {:?}",
                dir
            );
        }
        for key in view["root"].as_object().expect("root obj").keys() {
            assert!(
                root_props.contains_key(key),
                "schema missing rootMatcher property '{key}' from {:?}",
                dir
            );
        }
    }
}

#[cfg(feature = "cli")]
#[test]
fn cli_validate_view_and_list_formats() {
    use std::process::Command;

    let bin = env!("CARGO_BIN_EXE_sorane-xml");
    let fixture =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/municipal_allowance/view.json");

    let ok_out = Command::new(bin)
        .args(["validate-view", fixture.to_str().unwrap()])
        .output()
        .expect("run validate-view");
    assert!(
        ok_out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&ok_out.stderr)
    );
    assert!(String::from_utf8_lossy(&ok_out.stdout).contains("OK: 1 view definition(s) valid"));

    let bad_path =
        std::env::temp_dir().join(format!("sorane-bad-view-{}.json", std::process::id()));
    fs::write(
        &bad_path,
        r#"{"version": 99, "title": "", "root": {}, "entries": []}"#,
    )
    .unwrap();
    let bad_out = Command::new(bin)
        .args(["validate-view", bad_path.to_str().unwrap()])
        .output()
        .expect("run validate-view on invalid file");
    let _ = fs::remove_file(&bad_path);
    assert!(!bad_out.status.success());

    let list_out = Command::new(bin)
        .args([
            "list-formats",
            "--json",
            "--view",
            fixture.to_str().unwrap(),
        ])
        .output()
        .expect("run list-formats");
    assert!(
        list_out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&list_out.stderr)
    );
    let list_json: serde_json::Value =
        serde_json::from_slice(&list_out.stdout).expect("parse list-formats JSON");
    let items = list_json.as_array().expect("formats array");
    assert!(items.iter().any(|v| v["id"] == "municipal-allowance"));
    assert!(items.iter().any(|v| v["id"] == "moj-touki"));
    assert!(items.iter().any(|v| v["id"] == "tax-deduction-cert"));
}

#[cfg(feature = "cli")]
#[test]
fn cli_render_accepts_view_flag_for_zip_and_xsl() {
    use std::process::Command;

    let bin = env!("CARGO_BIN_EXE_sorane-xml");
    let fixture_dir =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/municipal_allowance");
    let view_path = fixture_dir.join("view.json");
    let xml_path = fixture_dir.join("input.xml");
    let xml_bytes = fs::read(&xml_path).expect("read fixture XML");

    let zip_bytes = common::build_zip(&[(b"notice.xml", true, &xml_bytes)]);
    let tmp_dir = std::env::temp_dir().join(format!("sorane-cli-render-{}", std::process::id()));
    let _ = fs::remove_dir_all(&tmp_dir);
    fs::create_dir_all(&tmp_dir).unwrap();
    let zip_path = tmp_dir.join("package.zip");
    let xsl_path = tmp_dir.join("simple.xsl");
    fs::write(&zip_path, &zip_bytes).unwrap();
    fs::write(
        &xsl_path,
        r#"<?xml version="1.0" encoding="UTF-8"?>
<xsl:stylesheet version="1.0" xmlns:xsl="http://www.w3.org/1999/XSL/Transform">
  <xsl:template match="/">
    <html><body><h1>XSL出力OK</h1><script>alert(1)</script></body></html>
  </xsl:template>
</xsl:stylesheet>"#,
    )
    .unwrap();

    let zip_out = Command::new(bin)
        .args([
            "render",
            zip_path.to_str().unwrap(),
            "--view",
            view_path.to_str().unwrap(),
        ])
        .output()
        .expect("run render zip with --view");
    assert!(
        zip_out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&zip_out.stderr)
    );
    let zip_html = String::from_utf8_lossy(&zip_out.stdout);
    assert!(zip_html.contains("令和8年度 児童手当支給決定通知書"));
    assert!(zip_html.contains("120,000円"));

    let xsl_out = Command::new(bin)
        .args([
            "render",
            xml_path.to_str().unwrap(),
            "--xsl",
            xsl_path.to_str().unwrap(),
            "--view",
            view_path.to_str().unwrap(),
        ])
        .output()
        .expect("run render xml with --xsl and --view");
    assert!(
        xsl_out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&xsl_out.stderr)
    );
    let xsl_html = String::from_utf8_lossy(&xsl_out.stdout);
    assert!(xsl_html.contains("XSL出力OK"));
    assert!(!xsl_html.contains("<script"));

    let _ = fs::remove_dir_all(&tmp_dir);
}

#[test]
fn xml_view_preserves_display_labels_and_distinguishes_source_paths() {
    use sorane_xml::formats::xml_view::apply_xml_view;

    let xml = br#"<?xml version="1.0" encoding="UTF-8"?>
<Root xmlns="urn:example:default" xmlns:a="urn:example:a" xmlns:b="urn:example:b">
  <a:Value>100</a:Value>
  <b:Value>200</b:Value>
  <Value>300</Value>
  <Item>
    <Name>First</Name>
    <Name>Second</Name>
  </Item>
  <Item>
    <Name>Third</Name>
  </Item>
</Root>"#;

    let view_json = r#"{
  "version": 2,
  "id": "ns-sibling-test",
  "title": "Namespace & Sibling Path Test",
  "namespaces": {
    "a": "urn:example:a",
    "b": "urn:example:b",
    "d": "urn:example:default"
  },
  "root": { "namespace": "urn:example:default", "name": "Root" },
  "entries": [
    { "kind": "field", "path": ["a:Value"], "label": "値", "format": "jpy" },
    { "kind": "field", "path": ["b:Value"], "label": "値", "format": "jpy" },
    { "kind": "field", "path": ["d:Value"], "label": "値", "format": "jpy" },
    {
      "kind": "group",
      "path": ["Item"],
      "label": "明細",
      "entries": [
        { "kind": "field", "path": ["Name"], "label": "名称" }
      ]
    }
  ]
}"#
    .as_bytes();

    let doc = apply_xml_view(xml, view_json).expect("apply view");
    assert_eq!(doc.fields.len(), 8);

    // Display labels remain unchanged (all three mapped Value entries share label "値").
    assert_eq!(doc.fields[0].path, "値");
    assert_eq!(doc.fields[0].value, "100円");
    assert_eq!(
        doc.fields[0].source_path.as_deref(),
        Some("/{urn:example:default}Root[1]/{urn:example:a}Value[1]")
    );

    assert_eq!(doc.fields[1].path, "値");
    assert_eq!(doc.fields[1].value, "200円");
    assert_eq!(
        doc.fields[1].source_path.as_deref(),
        Some("/{urn:example:default}Root[1]/{urn:example:b}Value[1]")
    );

    assert_eq!(doc.fields[2].path, "値");
    assert_eq!(doc.fields[2].value, "300円");
    assert_eq!(
        doc.fields[2].source_path.as_deref(),
        Some("/{urn:example:default}Root[1]/{urn:example:default}Value[1]")
    );

    // Repeating groups and same-named sibling leaves are uniquely addressed.
    assert_eq!(doc.fields[3].path, "明細 1");
    assert_eq!(
        doc.fields[3].source_path.as_deref(),
        Some("/{urn:example:default}Root[1]/{urn:example:default}Item[1]")
    );
    assert_eq!(doc.fields[4].path, "名称");
    assert_eq!(doc.fields[4].value, "First");
    assert_eq!(
        doc.fields[4].source_path.as_deref(),
        Some(
            "/{urn:example:default}Root[1]/{urn:example:default}Item[1]/{urn:example:default}Name[1]"
        )
    );
    assert_eq!(doc.fields[5].path, "名称");
    assert_eq!(doc.fields[5].value, "Second");
    assert_eq!(
        doc.fields[5].source_path.as_deref(),
        Some(
            "/{urn:example:default}Root[1]/{urn:example:default}Item[1]/{urn:example:default}Name[2]"
        )
    );
    assert_eq!(doc.fields[6].path, "明細 2");
    assert_eq!(
        doc.fields[6].source_path.as_deref(),
        Some("/{urn:example:default}Root[1]/{urn:example:default}Item[2]")
    );
    assert_eq!(doc.fields[7].path, "名称");
    assert_eq!(doc.fields[7].value, "Third");
    assert_eq!(
        doc.fields[7].source_path.as_deref(),
        Some(
            "/{urn:example:default}Root[1]/{urn:example:default}Item[2]/{urn:example:default}Name[1]"
        )
    );

    // JSON keeps existing display fields and adds source_path.
    let json: serde_json::Value = serde_json::to_value(&doc).expect("serialize doc");
    assert_eq!(json["fields"][0]["path"], "値");
    assert_eq!(json["fields"][0]["value"], "100円");
    assert_eq!(
        json["fields"][0]["source_path"],
        "/{urn:example:default}Root[1]/{urn:example:a}Value[1]"
    );

    // Non-view documents omit source_path to preserve existing JSON shape.
    let non_view = sorane_xml::inspect(br#"<Plain><Item>x</Item></Plain>"#).unwrap();
    let non_view_json: serde_json::Value = serde_json::to_value(&non_view).unwrap();
    assert!(non_view_json["fields"][0].get("source_path").is_none());
}

#[test]
fn xml_view_unmapped_fields_and_no_namespace_source_paths() {
    use sorane_xml::formats::xml_view::apply_xml_view;

    let xml = br#"<Plain><Item>a</Item><Item>b</Item></Plain>"#;
    let view_json = br#"{
  "version": 2,
  "id": "unmapped-test",
  "title": "Unmapped Test",
  "include_unmapped_fields": true,
  "root": { "name": "Plain" },
  "entries": []
}"#;
    let doc = apply_xml_view(xml, view_json).expect("apply view");
    assert_eq!(doc.fields.len(), 2);
    assert_eq!(doc.fields[0].path, "Item");
    assert_eq!(
        doc.fields[0].source_path.as_deref(),
        Some("/Plain[1]/Item[1]")
    );
    assert_eq!(doc.fields[1].path, "Item");
    assert_eq!(
        doc.fields[1].source_path.as_deref(),
        Some("/Plain[1]/Item[2]")
    );
}

#[test]
fn match_views_distinguishes_none_unique_and_multiple_while_preserving_priority() {
    use sorane_xml::{
        DoctypePolicy, XmlParseOptions, XmlViewDefinition, XmlViewMatch, match_xml_views,
        match_xml_views_with_options,
    };

    let def_a: XmlViewDefinition = serde_json::from_str(
        r#"{
          "version": 2,
          "id": "shared-view-a",
          "title": "View A",
          "priority": 20,
          "root": { "name": "Notice" },
          "entries": [{ "kind": "field", "path": ["Title"], "label": "タイトル" }]
        }"#,
    )
    .unwrap();
    let def_b: XmlViewDefinition = serde_json::from_str(
        r#"{
          "version": 2,
          "id": "shared-view-b",
          "title": "View B",
          "priority": 10,
          "root": { "name": "Notice" },
          "entries": [{ "kind": "field", "path": ["Title"], "label": "タイトル" }]
        }"#,
    )
    .unwrap();
    let def_other: XmlViewDefinition = serde_json::from_str(
        r#"{
          "version": 2,
          "id": "other-view",
          "title": "Other",
          "root": { "name": "Different" },
          "entries": []
        }"#,
    )
    .unwrap();

    let xml = br#"<Notice><Title>Hello</Title></Notice>"#;
    let unmatched = br#"<Unrelated><Body>x</Body></Unrelated>"#;

    assert_eq!(
        match_xml_views(unmatched, &[def_a.clone(), def_b.clone()]).unwrap(),
        XmlViewMatch::None
    );

    match match_xml_views(xml, &[def_a.clone(), def_other.clone()]).unwrap() {
        XmlViewMatch::Unique { id, document } => {
            assert_eq!(id, "shared-view-a");
            assert_eq!(document.title, "View A");
            assert_eq!(
                document.fields[0].source_path.as_deref(),
                Some("/Notice[1]/Title[1]")
            );
        }
        other => panic!("expected unique match, got {other:?}"),
    }

    assert_eq!(
        match_xml_views(xml, &[def_a.clone(), def_b.clone(), def_other]).unwrap(),
        XmlViewMatch::Multiple {
            ids: vec!["shared-view-a".into(), "shared-view-b".into()]
        }
    );

    // FormatRegistry::match_views evaluates in dispatch order (priority 10 before 20)
    // and FormatRegistry::inspect preserves existing priority selection.
    let mut reg = FormatRegistry::builtin();
    reg.register_view(def_a).unwrap();
    reg.register_view(def_b).unwrap();
    assert_eq!(
        reg.match_views(xml).unwrap(),
        XmlViewMatch::Multiple {
            ids: vec!["shared-view-b".into(), "shared-view-a".into()]
        }
    );
    let inspected = reg.inspect(xml).unwrap();
    assert_eq!(inspected.format_id.as_deref(), Some("shared-view-b"));
    assert_eq!(inspected.title, "View B");

    // Options-aware matching enforces DOCTYPE rejection when requested.
    let xml_with_dtd =
        br#"<!DOCTYPE Notice SYSTEM "notice.dtd"><Notice><Title>Hi</Title></Notice>"#;
    let defs: Vec<XmlViewDefinition> = vec![
        serde_json::from_str(
            r#"{ "version": 2, "id": "dtd-check", "title": "DTD Check", "root": { "name": "Notice" }, "entries": [] }"#,
        )
        .unwrap(),
    ];
    assert!(
        match_xml_views_with_options(
            xml_with_dtd,
            &defs,
            XmlParseOptions::default().with_doctype_policy(DoctypePolicy::RejectAll),
        )
        .is_err()
    );
}

#[test]
fn format_registry_markdown_catalog_and_guide_freshness() {
    let reg = FormatRegistry::builtin();
    let md = reg.to_markdown_catalog();
    assert!(md.contains("## Supported XML Formats"));
    assert!(md.contains("## Supported Markdown Fence Languages"));
    assert!(md.contains("| `gov-xml` |"));
    assert!(md.contains("| `jp-pint` |"));
    assert!(md.contains("| Fallback | `generic` |"));

    let fence_count = reg.fence_language_infos().len();
    assert!(md.contains(&format!(
        "Supported Markdown fence languages: **{fence_count}**"
    )));

    // Keep docs/gov-xml-guide.md synchronized with FormatRegistry when running in the repo checkout.
    #[cfg(feature = "jp-gov")]
    {
        let guide_path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs/gov-xml-guide.md");
        if let Ok(guide) = fs::read_to_string(&guide_path) {
            assert!(
                guide.contains(&format!("registers {fence_count} language tags")),
                "docs/gov-xml-guide.md fence count is out of sync with FormatRegistry ({fence_count})"
            );
        }
    }
}

#[cfg(feature = "cli")]
#[test]
fn cli_list_formats_markdown_emits_spec_tables() {
    use std::process::Command;

    let bin = env!("CARGO_BIN_EXE_sorane-xml");
    let out = Command::new(bin)
        .args(["list-formats", "--markdown"])
        .output()
        .expect("run list-formats --markdown");
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("## Supported XML Formats"));
    assert!(stdout.contains("## Supported Markdown Fence Languages"));
    assert!(stdout.contains("| `gov-xml` |"));
}
