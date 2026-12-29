// SPDX-License-Identifier: MIT OR Apache-2.0

//! Reader for Public Education & CBT Assessment XML formats:
//! - 1EdTech IMS QTI 2.1 / 2.2 / 3.0 (`<assessmentItem>`, `<assessmentTest>`, `<qti-assessment-item>`, `<qti-assessment-test>`)
//! - SCORM / IMS Content Packaging (`<manifest>` / `imsmanifest.xml`)

use roxmltree::Node;

use crate::{
    error::GovXmlError,
    ir::{DocKind, GovDocument, KeyValue, TableSection},
    xml_util::{
        DEFAULT_MAX_FIELDS, ParsedXml, PreparedXml, collect_leaf_fields, collect_text,
        first_descendant_text, looks_like_xml, sniff_head, truncate_chars,
    },
};

const MAX_ROWS: usize = 200;

/// Return true if bytes represent an IMS QTI 2.1/2.2/3.0 or SCORM / IMS Content Packaging XML.
pub fn is_education_xml(data: &[u8]) -> bool {
    if !looks_like_xml(data) {
        return false;
    }
    let head = sniff_head(data, 4096);
    is_qti_head(&head) || is_scorm_head(&head)
}

fn is_qti_head(head: &str) -> bool {
    head.contains("imsglobal.org/xsd/imsqti")
        || head.contains("imsglobal.org/xsd/imsqtiasi")
        || head.contains("<assessmentItem")
        || head.contains("<assessmentTest")
        || head.contains("<qti-assessment-item")
        || head.contains("<qti-assessment-test")
}

fn is_scorm_head(head: &str) -> bool {
    head.contains("imsglobal.org/xsd/imscp")
        || head.contains("adlnet.org/xsd/adlcp")
        || (head.contains("<manifest")
            && (head.contains("<organizations") || head.contains("<resources")))
}

/// Inspect an IMS QTI or SCORM `imsmanifest.xml` document into a [`GovDocument`].
pub fn inspect(data: &[u8]) -> Result<GovDocument, GovXmlError> {
    let prepared = PreparedXml::from_bytes(data)?;
    let parsed = prepared.parse(data)?;
    inspect_parsed(&parsed)
}

/// Inspect a pre-parsed education XML document.
pub(crate) fn inspect_parsed(parsed: &ParsedXml<'_>) -> Result<GovDocument, GovXmlError> {
    let root = parsed.root();
    let root_name = root.tag_name().name();
    let namespace = root.tag_name().namespace().map(str::to_owned);
    let stylesheet_href = parsed.stylesheet_href.map(str::to_owned);
    let signatures = parsed.signatures();
    let head = sniff_head(parsed.bytes, 4096);

    let (title, metadata, sections) = if is_qti_head(&head) {
        inspect_qti(root)
    } else {
        inspect_scorm(root)
    };

    let fields = collect_leaf_fields(root, DEFAULT_MAX_FIELDS, false);

    Ok(GovDocument {
        kind: DocKind::EducationXml,
        format_id: Some("education-xml".into()),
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

fn inspect_qti(root: Node<'_, '_>) -> (String, Vec<KeyValue>, Vec<TableSection>) {
    let root_name = root.tag_name().name();
    let is_test = root_name.contains("Test") || root_name.contains("test");
    let item_title = root.attribute("title").map(str::to_owned);
    let ident = root.attribute("identifier").map(str::to_owned);

    let base = if is_test {
        "IMS QTI CBT テスト定義 XML"
    } else {
        "IMS QTI CBT 問題項目 XML"
    };
    let title = match item_title.as_deref() {
        Some(t) => format!("{base}（{}）", truncate_chars(t, 60)),
        None => base.to_owned(),
    };

    let mut metadata = vec![KeyValue {
        label: "規格".into(),
        value: "1EdTech IMS QTI (Question & Test Interoperability)".into(),
    }];
    push_kv(&mut metadata, "識別子 (identifier)", ident);
    push_kv(&mut metadata, "タイトル", item_title);
    push_kv(
        &mut metadata,
        "言語",
        root.attributes()
            .find(|a| a.name() == "lang")
            .map(|a| a.value().to_owned()),
    );
    push_kv(
        &mut metadata,
        "適応型 (adaptive)",
        root.attribute("adaptive").map(str::to_owned),
    );
    push_kv(
        &mut metadata,
        "時間依存 (timeDependent)",
        root.attribute("timeDependent").map(str::to_owned),
    );

    let mut sections = Vec::new();
    let mut decl_rows = Vec::new();
    for decl in root
        .descendants()
        .filter(|n| {
            n.is_element()
                && matches!(
                    n.tag_name().name(),
                    "responseDeclaration"
                        | "outcomeDeclaration"
                        | "qti-response-declaration"
                        | "qti-outcome-declaration"
                )
        })
        .take(MAX_ROWS)
    {
        let kind = if decl.tag_name().name().contains("response") {
            "解答変数 (Response)"
        } else {
            "採点変数 (Outcome)"
        };
        let id = decl.attribute("identifier").unwrap_or("-").to_owned();
        let card = decl.attribute("cardinality").unwrap_or("-").to_owned();
        let base_type = decl
            .attribute("baseType")
            .or_else(|| decl.attribute("base-type"))
            .unwrap_or("-")
            .to_owned();
        let correct =
            first_descendant_text(decl, &["value", "qti-value"]).unwrap_or_else(|| "-".into());
        decl_rows.push(vec![kind.into(), id, card, base_type, correct]);
    }
    if !decl_rows.is_empty() {
        sections.push(TableSection {
            title: "解答・採点変数定義".into(),
            headers: vec![
                "区分".into(),
                "識別子".into(),
                "多重度".into(),
                "データ型".into(),
                "正答・既定値".into(),
            ],
            rows: decl_rows,
        });
    }

    let mut choice_rows = Vec::new();
    for ch in root
        .descendants()
        .filter(|n| {
            n.is_element()
                && matches!(
                    n.tag_name().name(),
                    "simpleChoice"
                        | "qti-simple-choice"
                        | "assessmentItemRef"
                        | "qti-assessment-item-ref"
                )
        })
        .take(MAX_ROWS)
    {
        let id = ch.attribute("identifier").unwrap_or("-").to_owned();
        let text = ch.attribute("href").map(str::to_owned).unwrap_or_else(|| {
            let t = collect_text(ch);
            if t.is_empty() {
                "-".into()
            } else {
                truncate_chars(&t, 100)
            }
        });
        choice_rows.push(vec![id, text]);
    }
    if !choice_rows.is_empty() {
        sections.push(TableSection {
            title: if is_test {
                "テスト構成問題一覧 (assessmentItemRef)"
            } else {
                "選択肢一覧 (simpleChoice)"
            }
            .into(),
            headers: vec![
                "識別子".into(),
                if is_test {
                    "参照ファイル"
                } else {
                    "選択肢本文"
                }
                .into(),
            ],
            rows: choice_rows,
        });
    }

    (title, metadata, sections)
}

fn inspect_scorm(root: Node<'_, '_>) -> (String, Vec<KeyValue>, Vec<TableSection>) {
    let org_title = root
        .descendants()
        .find(|n| n.is_element() && n.tag_name().name() == "organization")
        .and_then(|o| first_descendant_text(o, &["title"]));
    let schema = first_descendant_text(root, &["schema"]);
    let schema_ver = first_descendant_text(root, &["schemaversion"]);
    let title = match org_title.as_deref() {
        Some(t) => format!(
            "SCORM / IMS 教材マニフェスト XML（{}）",
            truncate_chars(t, 60)
        ),
        None => "SCORM / IMS 教材マニフェスト XML (imsmanifest.xml)".to_owned(),
    };
    let mut metadata = vec![KeyValue {
        label: "規格".into(),
        value: match (schema.as_deref(), schema_ver.as_deref()) {
            (Some(s), Some(v)) => format!("{s} {v}"),
            (Some(s), None) => s.to_owned(),
            _ => "SCORM / IMS Content Packaging".into(),
        },
    }];
    push_kv(
        &mut metadata,
        "マニフェストID",
        root.attribute("identifier").map(str::to_owned),
    );
    push_kv(
        &mut metadata,
        "バージョン",
        root.attribute("version").map(str::to_owned),
    );
    push_kv(&mut metadata, "コース名", org_title);

    let mut sections = Vec::new();
    let mut item_rows = Vec::new();
    for item in root
        .descendants()
        .filter(|n| n.is_element() && n.tag_name().name() == "item")
        .take(MAX_ROWS)
    {
        let id = item.attribute("identifier").unwrap_or("-").to_owned();
        let ref_id = item.attribute("identifierref").unwrap_or("-").to_owned();
        let ititle = first_descendant_text(item, &["title"]).unwrap_or_else(|| "-".into());
        item_rows.push(vec![id, truncate_chars(&ititle, 80), ref_id]);
    }
    if !item_rows.is_empty() {
        sections.push(TableSection {
            title: "学習単元・構成一覧 (organizations)".into(),
            headers: vec!["項目ID".into(), "タイトル".into(), "参照リソースID".into()],
            rows: item_rows,
        });
    }

    let mut res_rows = Vec::new();
    for res in root
        .descendants()
        .filter(|n| n.is_element() && n.tag_name().name() == "resource")
        .take(MAX_ROWS)
    {
        let id = res.attribute("identifier").unwrap_or("-").to_owned();
        let rtype = res.attribute("type").unwrap_or("-").to_owned();
        let href = res.attribute("href").unwrap_or("-").to_owned();
        let files = res
            .children()
            .filter(|c| c.is_element() && c.tag_name().name() == "file")
            .count();
        res_rows.push(vec![id, rtype, href, files.to_string()]);
    }
    if !res_rows.is_empty() {
        sections.push(TableSection {
            title: "教材リソース一覧 (resources)".into(),
            headers: vec![
                "リソースID".into(),
                "種別".into(),
                "エントリパス (href)".into(),
                "ファイル数".into(),
            ],
            rows: res_rows,
        });
    }

    (title, metadata, sections)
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
    fn detects_and_inspects_qti_and_scorm() {
        let qti = r#"<?xml version="1.0" encoding="UTF-8"?>
<assessmentItem xmlns="http://www.imsglobal.org/xsd/imsqti_v2p2" identifier="MEXCBT-Q01" title="日本国憲法の基本原理" adaptive="false" timeDependent="false">
  <responseDeclaration identifier="RESPONSE" cardinality="single" baseType="identifier">
    <correctResponse><value>CHOICE_A</value></correctResponse>
  </responseDeclaration>
  <itemBody>
    <choiceInteraction responseIdentifier="RESPONSE" maxChoices="1">
      <simpleChoice identifier="CHOICE_A">国民主権・基本的人権の尊重・平和主義</simpleChoice>
      <simpleChoice identifier="CHOICE_B">三権分立のみ</simpleChoice>
    </choiceInteraction>
  </itemBody>
</assessmentItem>"#.as_bytes();
        assert!(is_education_xml(qti));
        let doc = inspect(qti).expect("inspect qti");
        assert_eq!(doc.kind, DocKind::EducationXml);
        assert!(doc.title.contains("日本国憲法の基本原理"));
        assert_eq!(doc.sections.len(), 2);
    }
}
