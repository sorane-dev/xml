// SPDX-License-Identifier: MIT OR Apache-2.0

//! Reader for BIM/CIM IFCXML, DCAT RDF/XML catalogs, SAML 2.0 / XACML auth-policy XML,
//! and OOXML / ODF office document XML.

use std::collections::BTreeMap;

use roxmltree::Node;

use crate::{
    error::GovXmlError,
    ir::{DocKind, GovDocument, KeyValue, TableSection},
    xml_util::{
        ParsedXml, PreparedXml, child_by_local, child_text, collect_text, first_descendant_text,
        looks_like_xml, sniff_head, sniff_root_tag_and_ns, truncate_chars,
    },
};

const MAX_ROWS: usize = 120;
const SAML_MD_NS: &str = "urn:oasis:names:tc:SAML:2.0:metadata";
const OOXML_CORE_NS: &str =
    "http://schemas.openxmlformats.org/package/2006/metadata/core-properties";
const OOXML_WORD_NS: &str = "http://schemas.openxmlformats.org/wordprocessingml/2006/main";
const OOXML_SHEET_NS: &str = "http://schemas.openxmlformats.org/spreadsheetml/2006/main";
const OOXML_PRES_NS: &str = "http://schemas.openxmlformats.org/presentationml/2006/main";
const ODF_OFFICE_NS: &str = "urn:oasis:names:tc:opendocument:xmlns:office:1.0";

const IFC_KEY_ENTITIES: &[&str] = &[
    "IfcProject",
    "IfcSite",
    "IfcBuilding",
    "IfcBuildingStorey",
    "IfcSpace",
    "IfcWall",
    "IfcWallStandardCase",
    "IfcSlab",
    "IfcColumn",
    "IfcBeam",
    "IfcDoor",
    "IfcWindow",
    "IfcBridge",
    "IfcRoad",
    "IfcAlignment",
];

// ---------------------------------------------------------------------------
// BIM/CIM IFCXML
// ---------------------------------------------------------------------------

/// Return true if bytes represent a buildingSMART IFCXML or BCF (BIM Collaboration Format) XML document.
pub fn is_bim_ifc_xml(data: &[u8]) -> bool {
    if !looks_like_xml(data) {
        return false;
    }
    let head = sniff_head(data, 8192);
    let Some((root, ns)) = sniff_root_tag_and_ns(&head) else {
        return false;
    };
    let ns_str = ns.as_deref().unwrap_or("");
    if matches!(root.as_str(), "ifcXML" | "uos")
        && (ns_str.contains("buildingsmart.org/ifcXML")
            || ns_str.contains("iai-tech.org/ifcXML")
            || head.contains("buildingsmart.org/ifcXML"))
    {
        return true;
    }
    (root == "Markup" && (head.contains("<Topic") || head.contains("<Header")))
        || (root == "VisualizationInfo"
            && (head.contains("PerspectiveCamera")
                || head.contains("OrthogonalCamera")
                || head.contains("Components")))
}

/// Inspect an IFCXML or BCF XML document into a [`GovDocument`].
pub fn inspect_bim_ifc(data: &[u8]) -> Result<GovDocument, GovXmlError> {
    let prepared = PreparedXml::from_bytes(data)?;
    let parsed = prepared.parse(data)?;
    inspect_bim_ifc_parsed(&parsed)
}

pub(crate) fn inspect_bim_ifc_parsed(parsed: &ParsedXml<'_>) -> Result<GovDocument, GovXmlError> {
    let root = parsed.root();
    let root_name = root.tag_name().name();
    let root_ns = root
        .tag_name()
        .namespace()
        .or_else(|| root.default_namespace())
        .unwrap_or("");

    if matches!(root_name, "Markup" | "VisualizationInfo") {
        return Ok(inspect_bcf_parsed(parsed, root, root_name, root_ns));
    }

    let mut metadata = Vec::new();
    let mut title = "IFCXML モデル".to_owned();
    if let Some(header) = child_by_local(root, "header") {
        if let Some(name) = child_text(header, "name") {
            title = format!("IFCXML: {name}");
            push_kv(&mut metadata, "モデル名", Some(name.to_owned()));
        }
        for (tag, label) in [
            ("author", "作成者"),
            ("organization", "組織"),
            ("originating_system", "生成システム"),
            ("time_stamp", "作成日時"),
        ] {
            push_kv(
                &mut metadata,
                label,
                child_text(header, tag).map(str::to_owned),
            );
        }
    }
    if !root_ns.is_empty() {
        push_kv(&mut metadata, "スキーマ", Some(root_ns.to_owned()));
    }

    let mut counts: BTreeMap<&str, usize> = BTreeMap::new();
    let mut key_rows = Vec::new();
    for el in root.descendants().filter(Node::is_element) {
        let local = el.tag_name().name();
        if local.starts_with("Ifc") {
            *counts.entry(local).or_insert(0) += 1;
            if IFC_KEY_ENTITIES.contains(&local) && key_rows.len() < MAX_ROWS {
                let gid = el
                    .attribute("GlobalId")
                    .or_else(|| el.attribute("id"))
                    .unwrap_or("-");
                let name = el
                    .attribute("Name")
                    .or_else(|| child_text(el, "Name"))
                    .unwrap_or("-");
                let desc = el
                    .attribute("Description")
                    .or_else(|| child_text(el, "Description"))
                    .unwrap_or("-");
                key_rows.push(vec![
                    local.to_owned(),
                    gid.to_owned(),
                    name.to_owned(),
                    truncate_chars(desc, 100),
                ]);
            }
        }
    }

    let mut sections = Vec::new();
    if !counts.is_empty() {
        let rows = counts
            .into_iter()
            .take(MAX_ROWS)
            .map(|(k, v)| vec![k.to_owned(), v.to_string()])
            .collect();
        sections.push(TableSection {
            title: "IFC エンティティ構成".into(),
            headers: vec!["エンティティ種別".into(), "件数".into()],
            rows,
        });
    }
    if !key_rows.is_empty() {
        sections.push(TableSection {
            title: "主要建築・土木要素".into(),
            headers: vec![
                "種別".into(),
                "GlobalId / ID".into(),
                "名称".into(),
                "説明".into(),
            ],
            rows: key_rows,
        });
    }

    Ok(GovDocument {
        kind: DocKind::BimIfcXml,
        format_id: Some("bim-ifc-xml".into()),
        title,
        root_element: root_name.to_owned(),
        namespace: (!root_ns.is_empty()).then(|| root_ns.to_owned()),
        stylesheet_href: parsed.stylesheet_href.map(str::to_owned),
        metadata,
        sections,
        fields: Vec::new(),
        signatures: parsed.signatures(),
        package_entries: Vec::new(),
        preview_svg: None,
        diagnostics: Vec::new(),
    })
}

fn inspect_bcf_parsed(
    parsed: &ParsedXml<'_>,
    root: Node<'_, '_>,
    root_name: &str,
    root_ns: &str,
) -> GovDocument {
    let mut metadata = vec![KeyValue {
        label: "規格".into(),
        value: "buildingSMART BCF (BIM Collaboration Format) XML".into(),
    }];
    let mut sections = Vec::new();

    let title = if root_name == "Markup" {
        let topic = root
            .descendants()
            .find(|n| n.is_element() && n.tag_name().name() == "Topic");
        let topic_title = topic.and_then(|t| child_text(t, "Title").map(str::to_owned));
        if let Some(t) = topic {
            push_kv(
                &mut metadata,
                "トピック GUID",
                t.attribute("Guid").map(str::to_owned),
            );
            push_kv(
                &mut metadata,
                "種別 (TopicType)",
                t.attribute("TopicType").map(str::to_owned),
            );
            push_kv(
                &mut metadata,
                "ステータス",
                t.attribute("TopicStatus").map(str::to_owned),
            );
            push_kv(
                &mut metadata,
                "優先度",
                child_text(t, "Priority").map(str::to_owned),
            );
            push_kv(
                &mut metadata,
                "作成者",
                child_text(t, "CreationAuthor").map(str::to_owned),
            );
            push_kv(
                &mut metadata,
                "作成日時",
                child_text(t, "CreationDate").map(str::to_owned),
            );
            push_kv(
                &mut metadata,
                "担当者",
                child_text(t, "AssignedTo").map(str::to_owned),
            );
            push_kv(
                &mut metadata,
                "説明",
                child_text(t, "Description").map(|s| truncate_chars(s, 180)),
            );
        }
        let mut comment_rows = Vec::new();
        for c in root
            .descendants()
            .filter(|n| n.is_element() && n.tag_name().name() == "Comment")
            .take(MAX_ROWS)
        {
            let date = child_text(c, "Date").unwrap_or("-").to_owned();
            let author = child_text(c, "Author").unwrap_or("-").to_owned();
            let text = child_text(c, "Comment").unwrap_or("-").to_owned();
            comment_rows.push(vec![date, author, truncate_chars(&text, 120)]);
        }
        if !comment_rows.is_empty() {
            sections.push(TableSection {
                title: "BIM/CIM 照査コメント一覧 (Comment)".into(),
                headers: vec!["日時".into(), "記入者".into(), "コメント".into()],
                rows: comment_rows,
            });
        }
        match topic_title.as_deref() {
            Some(tt) => format!("BCF BIM/CIM 照査トピック（{tt}）"),
            None => "BCF BIM/CIM 照査マークアップ XML".to_owned(),
        }
    } else {
        push_kv(
            &mut metadata,
            "ビューポイント GUID",
            root.attribute("Guid").map(str::to_owned),
        );
        let mut comp_rows = Vec::new();
        for c in root
            .descendants()
            .filter(|n| n.is_element() && n.tag_name().name() == "Component")
            .take(MAX_ROWS)
        {
            let ifc_guid = c.attribute("IfcGuid").unwrap_or("-").to_owned();
            let orig = child_text(c, "OriginatingSystem").unwrap_or("-").to_owned();
            let auth_id = child_text(c, "AuthoringToolId").unwrap_or("-").to_owned();
            comp_rows.push(vec![ifc_guid, orig, auth_id]);
        }
        if !comp_rows.is_empty() {
            sections.push(TableSection {
                title: "対象 IFC コンポーネント一覧".into(),
                headers: vec![
                    "IfcGuid".into(),
                    "生成システム".into(),
                    "オーサリング ID".into(),
                ],
                rows: comp_rows,
            });
        }
        "BCF BIM/CIM ビューポイント XML (VisualizationInfo)".to_owned()
    };

    GovDocument {
        kind: DocKind::BimIfcXml,
        format_id: Some("bim-ifc-xml".into()),
        title,
        root_element: root_name.to_owned(),
        namespace: (!root_ns.is_empty()).then(|| root_ns.to_owned()),
        stylesheet_href: parsed.stylesheet_href.map(str::to_owned),
        metadata,
        sections,
        fields: Vec::new(),
        signatures: parsed.signatures(),
        package_entries: Vec::new(),
        preview_svg: None,
        diagnostics: Vec::new(),
    }
}

// ---------------------------------------------------------------------------
// DCAT / Open Data Catalog RDF/XML
// ---------------------------------------------------------------------------

/// Return true if bytes represent a DCAT RDF/XML data catalog.
pub fn is_data_catalog_xml(data: &[u8]) -> bool {
    if !looks_like_xml(data) {
        return false;
    }
    let head = sniff_head(data, 8192);
    matches!(sniff_root_tag_and_ns(&head), Some((ref root, _)) if root == "RDF")
        && head.contains("http://www.w3.org/ns/dcat")
}

/// Inspect a DCAT RDF/XML document into a [`GovDocument`].
pub fn inspect_data_catalog(data: &[u8]) -> Result<GovDocument, GovXmlError> {
    let prepared = PreparedXml::from_bytes(data)?;
    let parsed = prepared.parse(data)?;
    inspect_data_catalog_parsed(&parsed)
}

pub(crate) fn inspect_data_catalog_parsed(
    parsed: &ParsedXml<'_>,
) -> Result<GovDocument, GovXmlError> {
    let root = parsed.root();
    let root_ns = root
        .tag_name()
        .namespace()
        .or_else(|| root.default_namespace())
        .unwrap_or("");
    let catalog = root
        .descendants()
        .find(|n| n.is_element() && n.tag_name().name() == "Catalog");
    let title = catalog
        .and_then(|c| child_text(c, "title"))
        .unwrap_or("DCAT オープンデータカタログ RDF/XML")
        .to_owned();
    let mut metadata = Vec::new();
    if let Some(c) = catalog {
        for (tag, label) in [
            ("description", "説明"),
            ("publisher", "公開者"),
            ("issued", "公開日"),
            ("modified", "更新日"),
            ("language", "言語"),
        ] {
            push_kv(&mut metadata, label, first_descendant_text(c, &[tag]));
        }
    }

    let dataset_rows: Vec<Vec<String>> = root
        .descendants()
        .filter(|n| n.is_element() && n.tag_name().name() == "Dataset")
        .take(MAX_ROWS)
        .map(|ds| {
            let name = child_text(ds, "title").unwrap_or("-").to_owned();
            let pub_id = first_descendant_text(ds, &["publisher", "identifier"])
                .unwrap_or_else(|| "-".into());
            let kw = child_text(ds, "keyword")
                .or_else(|| child_text(ds, "license"))
                .unwrap_or("-")
                .to_owned();
            let desc = child_text(ds, "description")
                .map(|s| truncate_chars(&collapse_ws(s), 120))
                .unwrap_or_else(|| "-".into());
            vec![name, pub_id, kw, desc]
        })
        .collect();

    let dist_rows: Vec<Vec<String>> = root
        .descendants()
        .filter(|n| n.is_element() && n.tag_name().name() == "Distribution")
        .take(MAX_ROWS)
        .map(|d| {
            let t_or_fmt = child_text(d, "title")
                .or_else(|| child_text(d, "format"))
                .unwrap_or("-")
                .to_owned();
            let mtype = child_text(d, "mediaType").unwrap_or("-").to_owned();
            let url = child_by_local(d, "downloadURL")
                .or_else(|| child_by_local(d, "accessURL"))
                .and_then(|u| {
                    u.attributes()
                        .find(|a| a.name() == "resource")
                        .map(|a| a.value())
                        .or_else(|| u.text().map(str::trim))
                })
                .unwrap_or("-")
                .to_owned();
            vec![t_or_fmt, mtype, url]
        })
        .collect();

    let mut sections = Vec::new();
    if !dataset_rows.is_empty() {
        sections.push(TableSection {
            title: "データセット一覧 (DCAT)".into(),
            headers: vec![
                "データセット名".into(),
                "公開者 / 識別子".into(),
                "キーワード / ライセンス".into(),
                "説明".into(),
            ],
            rows: dataset_rows,
        });
    }
    if !dist_rows.is_empty() {
        sections.push(TableSection {
            title: "配布リソース一覧 (Distribution)".into(),
            headers: vec![
                "タイトル / 形式".into(),
                "メディアタイプ".into(),
                "アクセス・ダウンロード URL".into(),
            ],
            rows: dist_rows,
        });
    }

    Ok(GovDocument {
        kind: DocKind::DataCatalogXml,
        format_id: Some("data-catalog-xml".into()),
        title,
        root_element: root.tag_name().name().to_owned(),
        namespace: (!root_ns.is_empty()).then(|| root_ns.to_owned()),
        stylesheet_href: parsed.stylesheet_href.map(str::to_owned),
        metadata,
        sections,
        fields: Vec::new(),
        signatures: parsed.signatures(),
        package_entries: Vec::new(),
        preview_svg: None,
        diagnostics: Vec::new(),
    })
}

// ---------------------------------------------------------------------------
// SAML 2.0 Metadata & XACML Policy XML
// ---------------------------------------------------------------------------

/// Return true if bytes represent a SAML 2.0 metadata or XACML 2.0/3.0 policy XML document.
pub fn is_auth_policy_xml(data: &[u8]) -> bool {
    if !looks_like_xml(data) {
        return false;
    }
    let head = sniff_head(data, 8192);
    let Some((root, ns)) = sniff_root_tag_and_ns(&head) else {
        return false;
    };
    let ns_str = ns.as_deref().unwrap_or("");
    if matches!(root.as_str(), "EntityDescriptor" | "EntitiesDescriptor") && ns_str == SAML_MD_NS {
        return true;
    }
    matches!(root.as_str(), "Policy" | "PolicySet")
        && ns_str.starts_with("urn:oasis:names:tc:xacml:")
}

/// Inspect a SAML 2.0 metadata or XACML policy XML document into a [`GovDocument`].
pub fn inspect_auth_policy(data: &[u8]) -> Result<GovDocument, GovXmlError> {
    let prepared = PreparedXml::from_bytes(data)?;
    let parsed = prepared.parse(data)?;
    inspect_auth_policy_parsed(&parsed)
}

pub(crate) fn inspect_auth_policy_parsed(
    parsed: &ParsedXml<'_>,
) -> Result<GovDocument, GovXmlError> {
    let root = parsed.root();
    let root_name = root.tag_name().name();
    let root_ns = root
        .tag_name()
        .namespace()
        .or_else(|| root.default_namespace())
        .unwrap_or("");

    let (title, metadata, sections) = if root_ns == SAML_MD_NS {
        inspect_saml(root)
    } else {
        inspect_xacml(root)
    };

    Ok(GovDocument {
        kind: DocKind::AuthPolicyXml,
        format_id: Some("auth-policy-xml".into()),
        title,
        root_element: root_name.to_owned(),
        namespace: (!root_ns.is_empty()).then(|| root_ns.to_owned()),
        stylesheet_href: parsed.stylesheet_href.map(str::to_owned),
        metadata,
        sections,
        fields: Vec::new(),
        signatures: parsed.signatures(),
        package_entries: Vec::new(),
        preview_svg: None,
        diagnostics: Vec::new(),
    })
}

fn inspect_saml(root: Node<'_, '_>) -> (String, Vec<KeyValue>, Vec<TableSection>) {
    let mut metadata = Vec::new();
    let entity_id = root
        .attribute("entityID")
        .or_else(|| {
            root.descendants()
                .find(|n| n.is_element() && n.tag_name().name() == "EntityDescriptor")
                .and_then(|e| e.attribute("entityID"))
        })
        .map(str::to_owned);
    let title = entity_id
        .as_deref()
        .map(|id| format!("SAML 2.0 メタデータ: {id}"))
        .unwrap_or_else(|| "SAML 2.0 メタデータ XML".into());
    push_kv(&mut metadata, "entityID", entity_id);
    push_kv(
        &mut metadata,
        "有効期限 (validUntil)",
        root.attribute("validUntil").map(str::to_owned),
    );
    push_kv(
        &mut metadata,
        "組織名",
        first_descendant_text(root, &["OrganizationDisplayName", "OrganizationName"]),
    );

    let key_count = root
        .descendants()
        .filter(|n| n.is_element() && n.tag_name().name() == "KeyDescriptor")
        .count();
    if key_count > 0 {
        push_kv(
            &mut metadata,
            "鍵記述子 (KeyDescriptor)",
            Some(format!("{key_count} 件")),
        );
    }

    let mut endpoint_rows = Vec::new();
    for role in [
        "IDPSSODescriptor",
        "SPSSODescriptor",
        "AttributeAuthorityDescriptor",
    ] {
        for desc in root
            .descendants()
            .filter(|n| n.is_element() && n.tag_name().name() == role)
        {
            for ep in desc.children().filter(|n| {
                n.is_element()
                    && matches!(
                        n.tag_name().name(),
                        "SingleSignOnService"
                            | "SingleLogoutService"
                            | "AssertionConsumerService"
                            | "AttributeService"
                    )
            }) {
                if endpoint_rows.len() >= MAX_ROWS {
                    break;
                }
                endpoint_rows.push(vec![
                    role.to_owned(),
                    ep.tag_name().name().to_owned(),
                    ep.attribute("Binding").unwrap_or("-").to_owned(),
                    ep.attribute("Location").unwrap_or("-").to_owned(),
                ]);
            }
        }
    }

    let mut sections = Vec::new();
    if !endpoint_rows.is_empty() {
        sections.push(TableSection {
            title: "エンドポイント一覧 (SAML 2.0)".into(),
            headers: vec![
                "ロール".into(),
                "エンドポイント".into(),
                "Binding".into(),
                "Location".into(),
            ],
            rows: endpoint_rows,
        });
    }
    (title, metadata, sections)
}

fn inspect_xacml(root: Node<'_, '_>) -> (String, Vec<KeyValue>, Vec<TableSection>) {
    let mut metadata = Vec::new();
    let policy_id = root
        .attribute("PolicyId")
        .or_else(|| root.attribute("PolicySetId"))
        .map(str::to_owned);
    let title = policy_id
        .as_deref()
        .map(|id| format!("XACML ポリシー: {id}"))
        .unwrap_or_else(|| "XACML アクセス制御ポリシー XML".into());
    push_kv(&mut metadata, "ポリシーID", policy_id);
    push_kv(
        &mut metadata,
        "結合アルゴリズム",
        root.attribute("RuleCombiningAlgId")
            .or_else(|| root.attribute("PolicyCombiningAlgId"))
            .map(str::to_owned),
    );
    push_kv(
        &mut metadata,
        "説明",
        child_text(root, "Description").map(str::to_owned),
    );

    let rows: Vec<Vec<String>> = root
        .descendants()
        .filter(|n| n.is_element() && n.tag_name().name() == "Rule")
        .take(MAX_ROWS)
        .map(|r| {
            vec![
                r.attribute("RuleId").unwrap_or("-").to_owned(),
                r.attribute("Effect").unwrap_or("-").to_owned(),
                child_text(r, "Description")
                    .map(|s| truncate_chars(&collapse_ws(s), 140))
                    .unwrap_or_else(|| "-".into()),
            ]
        })
        .collect();
    let mut sections = Vec::new();
    if !rows.is_empty() {
        sections.push(TableSection {
            title: "ルール一覧 (XACML)".into(),
            headers: vec!["RuleId".into(), "Effect".into(), "説明".into()],
            rows,
        });
    }
    (title, metadata, sections)
}

// ---------------------------------------------------------------------------
// OOXML / ODF XML
// ---------------------------------------------------------------------------

/// Return true if bytes represent an OOXML or ODF document/metadata XML part.
pub fn is_office_xml(data: &[u8]) -> bool {
    if !looks_like_xml(data) {
        return false;
    }
    let head = sniff_head(data, 8192);
    let Some((root, ns)) = sniff_root_tag_and_ns(&head) else {
        return false;
    };
    let ns_str = ns.as_deref().unwrap_or("");
    matches!(
        (root.as_str(), ns_str),
        ("coreProperties", OOXML_CORE_NS)
            | ("document", OOXML_WORD_NS)
            | ("workbook", OOXML_SHEET_NS)
            | ("presentation", OOXML_PRES_NS)
            | (
                "document-meta" | "document-content" | "document",
                ODF_OFFICE_NS
            )
    )
}

/// Inspect an OOXML or ODF XML part into a [`GovDocument`].
pub fn inspect_office(data: &[u8]) -> Result<GovDocument, GovXmlError> {
    let prepared = PreparedXml::from_bytes(data)?;
    let parsed = prepared.parse(data)?;
    inspect_office_parsed(&parsed)
}

pub(crate) fn inspect_office_parsed(parsed: &ParsedXml<'_>) -> Result<GovDocument, GovXmlError> {
    let root = parsed.root();
    let root_name = root.tag_name().name();
    let root_ns = root
        .tag_name()
        .namespace()
        .or_else(|| root.default_namespace())
        .unwrap_or("");

    let mut metadata = Vec::new();
    let mut sections = Vec::new();

    for (tag, label) in [
        ("title", "タイトル"),
        ("subject", "件名"),
        ("creator", "作成者"),
        ("lastModifiedBy", "最終更新者"),
        ("created", "作成日時"),
        ("modified", "更新日時"),
        ("generator", "生成アプリ"),
    ] {
        push_kv(&mut metadata, label, first_descendant_text(root, &[tag]));
    }

    if let Some(stat) = root
        .descendants()
        .find(|n| n.is_element() && n.tag_name().name() == "document-statistic")
    {
        for (attr, label) in [
            ("page-count", "ページ数"),
            ("word-count", "単語数"),
            ("character-count", "文字数"),
            ("paragraph-count", "段落数"),
        ] {
            if let Some(v) = stat.attributes().find(|a| a.name() == attr) {
                push_kv(&mut metadata, label, Some(v.value().to_owned()));
            }
        }
    }

    let title = metadata
        .iter()
        .find(|kv| kv.label == "タイトル")
        .map(|kv| kv.value.clone())
        .unwrap_or_else(|| match (root_name, root_ns) {
            ("coreProperties", OOXML_CORE_NS) => "OOXML コアプロパティ".into(),
            ("document", OOXML_WORD_NS) => "WordprocessingML 文書本文".into(),
            ("workbook", OOXML_SHEET_NS) => "SpreadsheetML ワークブック".into(),
            ("presentation", OOXML_PRES_NS) => "PresentationML プレゼンテーション".into(),
            ("document-meta", ODF_OFFICE_NS) => "ODF メタデータ".into(),
            _ => "ODF 文書本文".into(),
        });

    match (root_name, root_ns) {
        ("workbook", OOXML_SHEET_NS) => {
            let rows: Vec<Vec<String>> = root
                .descendants()
                .filter(|n| n.is_element() && n.tag_name().name() == "sheet")
                .take(MAX_ROWS)
                .map(|s| {
                    let rid = s
                        .attributes()
                        .find(|a| a.name() == "id")
                        .map(|a| a.value())
                        .unwrap_or("-");
                    vec![
                        s.attribute("name").unwrap_or("-").to_owned(),
                        s.attribute("sheetId").unwrap_or("-").to_owned(),
                        rid.to_owned(),
                    ]
                })
                .collect();
            if !rows.is_empty() {
                sections.push(TableSection {
                    title: "ワークシート一覧".into(),
                    headers: vec!["シート名".into(), "sheetId".into(), "r:id".into()],
                    rows,
                });
            }
        }
        ("presentation", OOXML_PRES_NS) => {
            let rows: Vec<Vec<String>> = root
                .descendants()
                .filter(|n| n.is_element() && n.tag_name().name() == "sldId")
                .take(MAX_ROWS)
                .enumerate()
                .map(|(idx, s)| {
                    let rid = s
                        .attributes()
                        .find(|a| a.name() == "id" && a.namespace().is_some())
                        .map(|a| a.value())
                        .unwrap_or("-");
                    vec![
                        (idx + 1).to_string(),
                        s.attribute("id").unwrap_or("-").to_owned(),
                        rid.to_owned(),
                    ]
                })
                .collect();
            if !rows.is_empty() {
                sections.push(TableSection {
                    title: "スライド一覧".into(),
                    headers: vec!["順序".into(), "スライドID".into(), "r:id".into()],
                    rows,
                });
            }
        }
        ("document", OOXML_WORD_NS) | ("document-content" | "document", ODF_OFFICE_NS) => {
            let mut rows = Vec::new();
            for p in root
                .descendants()
                .filter(|n| n.is_element() && matches!(n.tag_name().name(), "p" | "h"))
            {
                if rows.len() >= 100 {
                    break;
                }
                let text = collapse_ws(&collect_text(p));
                if !text.is_empty() {
                    rows.push(vec![
                        (rows.len() + 1).to_string(),
                        truncate_chars(&text, 240),
                    ]);
                }
            }
            if !rows.is_empty() {
                sections.push(TableSection {
                    title: "本文抜粋".into(),
                    headers: vec!["No.".into(), "段落・見出し".into()],
                    rows,
                });
            }
        }
        _ => {}
    }

    Ok(GovDocument {
        kind: DocKind::OfficeXml,
        format_id: Some("office-xml".into()),
        title,
        root_element: root_name.to_owned(),
        namespace: (!root_ns.is_empty()).then(|| root_ns.to_owned()),
        stylesheet_href: parsed.stylesheet_href.map(str::to_owned),
        metadata,
        sections,
        fields: Vec::new(),
        signatures: parsed.signatures(),
        package_entries: Vec::new(),
        preview_svg: None,
        diagnostics: Vec::new(),
    })
}

use crate::xml_util::{collapse_ws, push_kv};
