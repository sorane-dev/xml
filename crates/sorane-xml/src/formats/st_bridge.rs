// SPDX-License-Identifier: MIT OR Apache-2.0

//! Reader for buildingSMART Japan ST-Bridge XML (`.stb` ver. 2.0 / 2.1) structural BIM models
//! (建築構造設計・構造計算・建築確認 BIM 審査標準フォーマット).

use std::collections::BTreeMap;

use roxmltree::Node;

use crate::{
    error::GovXmlError,
    ir::{DocKind, GovDocument, KeyValue, TableSection},
    xml_util::{
        DEFAULT_MAX_FIELDS, ParsedXml, PreparedXml, collect_leaf_fields, looks_like_xml, sniff_head,
    },
};

const MAX_ROWS: usize = 200;

const STB_MEMBER_TAGS: &[(&str, &str)] = &[
    ("StbColumn", "柱 (StbColumn)"),
    ("StbPost", "間柱 (StbPost)"),
    ("StbGirder", "大梁 (StbGirder)"),
    ("StbBeam", "小梁 (StbBeam)"),
    ("StbBrace", "ブレース (StbBrace)"),
    ("StbSlab", "床スラブ (StbSlab)"),
    ("StbWall", "耐力壁・壁 (StbWall)"),
    ("StbFooting", "基礎 (StbFooting)"),
    ("StbPile", "杭 (StbPile)"),
    ("StbFoundationColumn", "基礎柱 (StbFoundationColumn)"),
];

/// Return true if bytes represent a buildingSMART Japan ST-Bridge XML (`.stb`) file.
pub fn is_st_bridge_xml(data: &[u8]) -> bool {
    if !looks_like_xml(data) {
        return false;
    }
    let head = sniff_head(data, 4096);
    head.contains("<ST_BRIDGE")
        || head.contains("building-smart.or.jp/dl")
        || (head.contains("<StbCommon") && head.contains("<StbModel"))
}

/// Inspect an ST-Bridge structural BIM XML document into a [`GovDocument`].
pub fn inspect(data: &[u8]) -> Result<GovDocument, GovXmlError> {
    let prepared = PreparedXml::from_bytes(data)?;
    let parsed = prepared.parse(data)?;
    inspect_parsed(&parsed)
}

/// Inspect a pre-parsed ST-Bridge XML document.
pub(crate) fn inspect_parsed(parsed: &ParsedXml<'_>) -> Result<GovDocument, GovXmlError> {
    let root = parsed.root();
    let root_name = root.tag_name().name();
    let namespace = root.tag_name().namespace().map(str::to_owned);
    let stylesheet_href = parsed.stylesheet_href.map(str::to_owned);
    let signatures = parsed.signatures();

    let common = root
        .descendants()
        .find(|n| n.is_element() && n.tag_name().name() == "StbCommon");
    let project_name = common
        .and_then(|c| c.attribute("project_name"))
        .map(str::to_owned);
    let version = root.attribute("version").map(str::to_owned);

    let title = match project_name.as_deref() {
        Some(p) if !p.is_empty() => format!("ST-Bridge 建築構造 BIM モデル XML（{p}）"),
        _ => "ST-Bridge 建築構造 BIM モデル XML".to_owned(),
    };

    let mut metadata = vec![KeyValue {
        label: "規格".into(),
        value: "buildingSMART Japan ST-Bridge XML".into(),
    }];
    push_kv(&mut metadata, "ST-Bridge バージョン", version);
    if let Some(c) = common {
        for (attr, label) in [
            ("project_name", "プロジェクト名"),
            ("app_name", "生成ソフト (app_name)"),
            ("strength_concrete", "コンクリート設計基準強度"),
            ("length_unit", "長さ単位"),
            ("force_unit", "力単位"),
        ] {
            push_kv(&mut metadata, label, c.attribute(attr).map(str::to_owned));
        }
    }

    let mut sections = Vec::new();

    // 1. Stories table (StbStory)
    let mut story_rows = Vec::new();
    for story in root
        .descendants()
        .filter(|n| n.is_element() && n.tag_name().name() == "StbStory")
        .take(MAX_ROWS)
    {
        let id = story.attribute("id").unwrap_or("-").to_owned();
        let name = story.attribute("name").unwrap_or("-").to_owned();
        let height = story.attribute("height").unwrap_or("-").to_owned();
        let kind = story.attribute("kind").unwrap_or("-").to_owned();
        story_rows.push(vec![id, name, height, kind]);
    }
    if !story_rows.is_empty() {
        sections.push(TableSection {
            title: "階構成一覧 (StbStories)".into(),
            headers: vec![
                "ID".into(),
                "階名".into(),
                "基準高さ".into(),
                "種別 (kind)".into(),
            ],
            rows: story_rows,
        });
    }

    // 2. Structural member counts
    let mut member_counts: BTreeMap<&str, usize> = BTreeMap::new();
    let mut total_members = 0usize;
    for el in root.descendants().filter(Node::is_element) {
        let local = el.tag_name().name();
        if let Some((_, label)) = STB_MEMBER_TAGS.iter().find(|(tag, _)| *tag == local) {
            *member_counts.entry(label).or_insert(0) += 1;
            total_members += 1;
        }
    }
    if total_members > 0 {
        push_kv(
            &mut metadata,
            "構造部材総数",
            Some(total_members.to_string()),
        );
        let rows = member_counts
            .into_iter()
            .map(|(label, count)| vec![label.to_owned(), count.to_string()])
            .collect();
        sections.push(TableSection {
            title: "構造部材集計 (StbMembers)".into(),
            headers: vec!["部材種別".into(), "本数・枚数".into()],
            rows,
        });
    }

    // 3. Cross-sections table (StbSecColumn_RC, StbSecBeam_S, etc.)
    let mut sec_rows = Vec::new();
    for sec in root
        .descendants()
        .filter(|n| n.is_element() && n.tag_name().name().starts_with("StbSec"))
        .take(MAX_ROWS)
    {
        let tag = sec.tag_name().name();
        if matches!(
            tag,
            "StbSections"
                | "StbSecSteel"
                | "StbSecRoll-H"
                | "StbSecBuild-H"
                | "StbSecRoll-BOX"
                | "StbSecFigureColumn_RC"
                | "StbSecFigureBeam_RC"
        ) {
            continue;
        }
        let Some(name) = sec.attribute("name") else {
            continue;
        };
        let id = sec.attribute("id").unwrap_or("-").to_owned();
        let floor = sec.attribute("floor").unwrap_or("-").to_owned();
        let concrete = sec
            .attribute("strength_concrete")
            .or_else(|| sec.attribute("strength"))
            .unwrap_or("-")
            .to_owned();
        sec_rows.push(vec![tag.to_owned(), id, name.to_owned(), floor, concrete]);
    }
    if !sec_rows.is_empty() {
        sections.push(TableSection {
            title: "断面符号一覧 (StbSections)".into(),
            headers: vec![
                "断面種別".into(),
                "ID".into(),
                "符号名".into(),
                "階".into(),
                "材料強度".into(),
            ],
            rows: sec_rows,
        });
    }

    let fields = collect_leaf_fields(root, DEFAULT_MAX_FIELDS, false);

    Ok(GovDocument {
        kind: DocKind::StBridgeXml,
        format_id: Some("st-bridge-xml".into()),
        title,
        root_element: root_name.to_owned(),
        namespace,
        stylesheet_href,
        metadata,
        sections,
        fields,
        package_entries: Vec::new(),
        signatures,
        preview_svg: None,
        diagnostics: Vec::new(),
    })
}

fn push_kv(meta: &mut Vec<KeyValue>, label: &str, value: Option<String>) {
    if let Some(v) = value {
        let trimmed = v.trim();
        if !trimmed.is_empty() {
            meta.push(KeyValue {
                label: label.into(),
                value: trimmed.to_owned(),
            });
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_and_inspects_st_bridge_xml() {
        let xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<ST_BRIDGE xmlns="http://www.building-smart.or.jp/dl" version="2.1.0">
  <StbCommon project_name="千代田区庁舎耐震改修" app_name="SS7" strength_concrete="Fc24" length_unit="mm" force_unit="kN"/>
  <StbModel>
    <StbStories>
      <StbStory id="1" name="1FL" height="0" kind="GENERAL"/>
      <StbStory id="2" name="2FL" height="4000" kind="GENERAL"/>
    </StbStories>
    <StbMembers>
      <StbColumns>
        <StbColumn id="101" name="C1"/>
        <StbColumn id="102" name="C2"/>
      </StbColumns>
      <StbGirders>
        <StbGirder id="201" name="G1"/>
      </StbGirders>
    </StbMembers>
    <StbSections>
      <StbSecColumn_RC id="1" name="C1" floor="1FL" strength_concrete="Fc24"/>
    </StbSections>
  </StbModel>
</ST_BRIDGE>"#
            .as_bytes();

        assert!(is_st_bridge_xml(xml));
        let doc = inspect(xml).expect("inspect st-bridge");
        assert_eq!(doc.kind, DocKind::StBridgeXml);
        assert!(doc.title.contains("千代田区庁舎耐震改修"));
        assert_eq!(doc.sections.len(), 3);
    }
}
