// SPDX-License-Identifier: MIT OR Apache-2.0

//! Reader for PMDA / CDISC Define-XML (v2.0 / v2.1) and CDISC ODM clinical trial submission XML
//! (医薬品承認申請電子データ SDTM / ADaM 定義書 `define.xml`・ODM XML).

use roxmltree::Node;

use crate::{
    error::GovXmlError,
    ir::{DocKind, GovDocument, KeyValue, TableSection},
    xml_util::{
        DEFAULT_MAX_FIELDS, ParsedXml, PreparedXml, child_text, collect_leaf_fields, collect_text,
        first_descendant_text, looks_like_xml, sniff_head,
    },
};

const MAX_ROWS: usize = 200;

/// Return true if bytes represent a CDISC Define-XML (v2.0 / v2.1) or CDISC ODM XML document.
pub fn is_cdisc_define_xml(data: &[u8]) -> bool {
    if !looks_like_xml(data) {
        return false;
    }
    let head = sniff_head(data, 4096);
    head.contains("<ODM")
        && (head.contains("http://www.cdisc.org/ns/odm/")
            || head.contains("http://www.cdisc.org/ns/def/")
            || head.contains("ODMVersion="))
}

/// Inspect a CDISC Define-XML or ODM XML document into a [`GovDocument`].
pub fn inspect(data: &[u8]) -> Result<GovDocument, GovXmlError> {
    let prepared = PreparedXml::from_bytes(data)?;
    let parsed = prepared.parse(data)?;
    inspect_parsed(&parsed)
}

/// Inspect a pre-parsed CDISC Define-XML or ODM XML document.
pub(crate) fn inspect_parsed(parsed: &ParsedXml<'_>) -> Result<GovDocument, GovXmlError> {
    let root = parsed.root();
    let root_name = root.tag_name().name();
    let namespace = root.tag_name().namespace().map(str::to_owned);
    let stylesheet_href = parsed.stylesheet_href.map(str::to_owned);
    let signatures = parsed.signatures();

    let mdv = root
        .descendants()
        .find(|n| n.is_element() && n.tag_name().name() == "MetaDataVersion");
    let define_version = mdv.and_then(|n| attr_by_local(n, "DefineVersion"));
    let is_define = define_version.is_some()
        || root
            .namespaces()
            .any(|ns| ns.uri().contains("cdisc.org/ns/def/"));

    let study_name = first_descendant_text(root, &["StudyName"]);
    let protocol_name = first_descendant_text(root, &["ProtocolName"]);
    let study_desc = first_descendant_text(root, &["StudyDescription"]);
    let mdv_name = mdv.and_then(|n| n.attribute("Name")).map(str::to_owned);
    let standard_name = mdv.and_then(|n| attr_by_local(n, "StandardName"));
    let standard_version = mdv.and_then(|n| attr_by_local(n, "StandardVersion"));

    let base_label = if is_define {
        "PMDA / CDISC Define-XML 臨床試験データ定義書"
    } else {
        "CDISC ODM 臨床試験データ XML"
    };
    let title = match (study_name.as_deref(), standard_name.as_deref()) {
        (Some(study), Some(std_name)) => format!("{base_label}（{study} / {std_name}）"),
        (Some(study), None) => format!("{base_label}（{study}）"),
        (None, Some(std_name)) => format!("{base_label}（{std_name}）"),
        (None, None) => base_label.to_owned(),
    };

    let mut metadata = Vec::new();
    push_kv(&mut metadata, "試験名 (StudyName)", study_name);
    push_kv(&mut metadata, "プロトコル名", protocol_name);
    push_kv(&mut metadata, "試験概要", study_desc);
    push_kv(&mut metadata, "MetaDataVersion", mdv_name);
    push_kv(
        &mut metadata,
        "ODM バージョン",
        root.attribute("ODMVersion").map(str::to_owned),
    );
    push_kv(&mut metadata, "Define-XML バージョン", define_version);
    if let Some(std_name) = standard_name {
        let combined = match standard_version {
            Some(ver) => format!("{std_name} {ver}"),
            None => std_name,
        };
        push_kv(&mut metadata, "準拠標準 (SDTM/ADaM)", Some(combined));
    }
    push_kv(
        &mut metadata,
        "作成日時",
        root.attribute("CreationDateTime").map(str::to_owned),
    );
    push_kv(
        &mut metadata,
        "作成元 (Originator)",
        root.attribute("Originator").map(str::to_owned),
    );

    let mut sections = Vec::new();

    // 1. Define-XML v2.1 def:Standards table
    let mut std_rows = Vec::new();
    for std_node in root
        .descendants()
        .filter(|n| n.is_element() && n.tag_name().name() == "Standard")
        .take(MAX_ROWS)
    {
        let oid = std_node.attribute("OID").unwrap_or("-").to_owned();
        let name = std_node.attribute("Name").unwrap_or("-").to_owned();
        let kind = std_node.attribute("Type").unwrap_or("-").to_owned();
        let ver = std_node.attribute("Version").unwrap_or("-").to_owned();
        let status = std_node.attribute("Status").unwrap_or("-").to_owned();
        std_rows.push(vec![oid, name, kind, ver, status]);
    }
    if !std_rows.is_empty() {
        sections.push(TableSection {
            title: "準拠標準一覧 (def:Standards)".into(),
            headers: vec![
                "OID".into(),
                "標準名".into(),
                "区分".into(),
                "バージョン".into(),
                "状態".into(),
            ],
            rows: std_rows,
        });
    }

    // 2. Datasets / ItemGroupDef table
    let mut dataset_rows = Vec::new();
    for ig in root
        .descendants()
        .filter(|n| n.is_element() && n.tag_name().name() == "ItemGroupDef")
        .take(MAX_ROWS)
    {
        let name = ig
            .attribute("Name")
            .or_else(|| ig.attribute("OID"))
            .unwrap_or("-")
            .to_owned();
        let domain = ig.attribute("Domain").unwrap_or("-").to_owned();
        let class = attr_by_local(ig, "Class")
            .or_else(|| {
                ig.children()
                    .find(|c| c.is_element() && c.tag_name().name() == "Class")
                    .and_then(|c| c.attribute("Name").map(str::to_owned))
            })
            .unwrap_or_else(|| "-".into());
        let purpose = ig.attribute("Purpose").unwrap_or("-").to_owned();
        let desc = ig
            .children()
            .find(|c| c.is_element() && c.tag_name().name() == "Description")
            .and_then(|d| child_text(d, "TranslatedText").map(str::to_owned))
            .unwrap_or_else(|| "-".into());
        let leaf = ig
            .children()
            .find(|c| c.is_element() && c.tag_name().name() == "leaf")
            .and_then(|l| attr_by_local(l, "href"))
            .unwrap_or_else(|| "-".into());
        let var_count = ig
            .children()
            .filter(|c| c.is_element() && c.tag_name().name() == "ItemRef")
            .count();
        dataset_rows.push(vec![
            name,
            domain,
            class,
            purpose,
            var_count.to_string(),
            desc,
            leaf,
        ]);
    }
    if !dataset_rows.is_empty() {
        sections.push(TableSection {
            title: "データセット定義一覧 (ItemGroupDef)".into(),
            headers: vec![
                "データセット名".into(),
                "ドメイン".into(),
                "クラス".into(),
                "目的".into(),
                "変数数".into(),
                "説明".into(),
                "ファイル参照".into(),
            ],
            rows: dataset_rows,
        });
    }

    // 3. Variables / ItemDef table (bounded)
    let mut item_rows = Vec::new();
    for item in root
        .descendants()
        .filter(|n| n.is_element() && n.tag_name().name() == "ItemDef")
        .take(MAX_ROWS)
    {
        let oid = item.attribute("OID").unwrap_or("-").to_owned();
        let name = item.attribute("Name").unwrap_or("-").to_owned();
        let dtype = item.attribute("DataType").unwrap_or("-").to_owned();
        let len = item.attribute("Length").unwrap_or("-").to_owned();
        let label = item
            .children()
            .find(|c| c.is_element() && c.tag_name().name() == "Description")
            .and_then(|d| child_text(d, "TranslatedText").map(str::to_owned))
            .unwrap_or_else(|| "-".into());
        item_rows.push(vec![oid, name, dtype, len, label]);
    }
    if !item_rows.is_empty() {
        sections.push(TableSection {
            title: "変数定義 (ItemDef)".into(),
            headers: vec![
                "OID".into(),
                "変数名".into(),
                "データ型".into(),
                "長さ".into(),
                "ラベル".into(),
            ],
            rows: item_rows,
        });
    }

    // 4. CodeLists summary table
    let mut cl_rows = Vec::new();
    for cl in root
        .descendants()
        .filter(|n| n.is_element() && n.tag_name().name() == "CodeList")
        .take(MAX_ROWS)
    {
        let oid = cl.attribute("OID").unwrap_or("-").to_owned();
        let name = cl.attribute("Name").unwrap_or("-").to_owned();
        let dtype = cl.attribute("DataType").unwrap_or("-").to_owned();
        let item_count = cl
            .children()
            .filter(|c| {
                c.is_element()
                    && matches!(
                        c.tag_name().name(),
                        "CodeListItem" | "EnumeratedItem" | "ExternalCodeList"
                    )
            })
            .count();
        cl_rows.push(vec![oid, name, dtype, item_count.to_string()]);
    }
    if !cl_rows.is_empty() {
        sections.push(TableSection {
            title: "コードリスト一覧 (CodeList)".into(),
            headers: vec![
                "OID".into(),
                "コードリスト名".into(),
                "データ型".into(),
                "項目数".into(),
            ],
            rows: cl_rows,
        });
    }

    // 5. ClinicalData subjects (for general CDISC ODM files)
    let subject_count = root
        .descendants()
        .filter(|n| n.is_element() && n.tag_name().name() == "SubjectData")
        .count();
    if subject_count > 0 {
        push_kv(
            &mut metadata,
            "被験者レコード数 (SubjectData)",
            Some(subject_count.to_string()),
        );
    }

    let method_count = root
        .descendants()
        .filter(|n| n.is_element() && n.tag_name().name() == "MethodDef")
        .count();
    let comment_count = root
        .descendants()
        .filter(|n| n.is_element() && n.tag_name().name() == "CommentDef")
        .count();
    if method_count > 0 {
        push_kv(
            &mut metadata,
            "導出アルゴリズム数 (MethodDef)",
            Some(method_count.to_string()),
        );
    }
    if comment_count > 0 {
        push_kv(
            &mut metadata,
            "コメント定義数 (CommentDef)",
            Some(comment_count.to_string()),
        );
    }

    let fields = collect_leaf_fields(root, DEFAULT_MAX_FIELDS, false);
    // Keep collect_text referenced cleanly if unused elsewhere
    let _ = collect_text;

    Ok(GovDocument {
        kind: DocKind::CdiscDefineXml,
        format_id: Some("cdisc-define-xml".into()),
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

fn attr_by_local(node: Node<'_, '_>, local: &str) -> Option<String> {
    node.attributes()
        .find(|a| a.name() == local)
        .map(|a| a.value().trim().to_owned())
        .filter(|s| !s.is_empty())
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
    fn detects_and_inspects_cdisc_define_xml_v21() {
        let xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<?xml-stylesheet type="text/xsl" href="define2-1.xsl"?>
<ODM xmlns="http://www.cdisc.org/ns/odm/v1.3"
     xmlns:xlink="http://www.w3.org/1999/xlink"
     xmlns:def="http://www.cdisc.org/ns/def/v2.1"
     ODMVersion="1.3.2"
     Originator="Sorane Pharma Co., Ltd."
     CreationDateTime="2026-10-01T09:00:00+09:00">
  <Study OID="STUDY-JP-001">
    <GlobalVariables>
      <StudyName>JP-PHASE3-001</StudyName>
      <StudyDescription>Phase III Clinical Trial</StudyDescription>
      <ProtocolName>PROTO-001</ProtocolName>
    </GlobalVariables>
    <MetaDataVersion OID="MDV.CDISC01.SDTMIG.3.4" Name="Study SDTM Metadata" def:DefineVersion="2.1.0">
      <def:Standards>
        <def:Standard OID="STD.1" Name="SDTMIG" Type="IG" Version="3.4" Status="Final"/>
      </def:Standards>
      <ItemGroupDef OID="IG.DM" Domain="DM" Name="DM" Repeating="No" Purpose="Tabulation" def:StandardOID="STD.1">
        <Description><TranslatedText xml:lang="ja">人口統計学的特性</TranslatedText></Description>
        <ItemRef ItemOID="IT.DM.USUBJID" Mandatory="Yes"/>
        <def:Class Name="SPECIAL PURPOSE"/>
        <def:leaf ID="LF.DM" xlink:href="dm.xpt"><def:title>dm.xpt</def:title></def:leaf>
      </ItemGroupDef>
      <ItemDef OID="IT.DM.USUBJID" Name="USUBJID" DataType="text" Length="24">
        <Description><TranslatedText xml:lang="ja">被験者識別コード</TranslatedText></Description>
      </ItemDef>
      <CodeList OID="CL.SEX" Name="Sex" DataType="text">
        <CodeListItem CodedValue="M"><Decode><TranslatedText xml:lang="en">Male</TranslatedText></Decode></CodeListItem>
        <CodeListItem CodedValue="F"><Decode><TranslatedText xml:lang="en">Female</TranslatedText></Decode></CodeListItem>
      </CodeList>
    </MetaDataVersion>
  </Study>
</ODM>"#.as_bytes();

        assert!(is_cdisc_define_xml(xml));
        let doc = inspect(xml).expect("inspect define-xml");
        assert_eq!(doc.kind, DocKind::CdiscDefineXml);
        assert!(doc.title.contains("JP-PHASE3-001"));
        assert_eq!(doc.stylesheet_href.as_deref(), Some("define2-1.xsl"));
        assert!(
            doc.sections
                .iter()
                .any(|s| s.title.contains("ItemGroupDef"))
        );
        assert!(doc.sections.iter().any(|s| s.title.contains("ItemDef")));
        assert!(doc.sections.iter().any(|s| s.title.contains("CodeList")));
    }
}
