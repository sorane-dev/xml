// SPDX-License-Identifier: MIT OR Apache-2.0

//! Reader for security SBOM, vulnerability advisory, and compliance XML formats:
//! CycloneDX XML, SPDX RDF/XML, JVN iPedia RDF/XML, and OVAL / XCCDF / SCAP XML.

use roxmltree::Node;

use crate::{
    error::GovXmlError,
    ir::{DocKind, GovDocument, KeyValue, TableSection},
    xml_util::{
        ParsedXml, PreparedXml, child_by_local, child_text, collect_text, first_descendant_text,
        looks_like_xml, sniff_head, sniff_root_tag_and_ns, truncate_chars,
    },
};

const MAX_ROWS: usize = 200;

/// Return true if bytes represent a CycloneDX XML, SPDX RDF/XML, JVN iPedia RDF/XML,
/// or OVAL / XCCDF / SCAP XML document.
pub fn is_security_xml(data: &[u8]) -> bool {
    if !looks_like_xml(data) {
        return false;
    }
    let head = sniff_head(data, 8192);
    let Some((root, ns)) = sniff_root_tag_and_ns(&head) else {
        return false;
    };
    let ns_str = ns.as_deref().unwrap_or("");
    if root == "bom" && ns_str.starts_with("http://cyclonedx.org/schema/bom/") {
        return true;
    }
    if root == "RDF" && head.contains("http://spdx.org/rdf/terms#") {
        return true;
    }
    if (root == "RDF"
        && (head.contains("http://jvndb.jvn.jp/myjvn/")
            || head.contains("http://jvn.jp/rss/mod_sec/")
            || head.contains("vuldef")))
        || root == "VULDEF-Document"
    {
        return true;
    }
    if matches!(
        root.as_str(),
        "oval_definitions" | "oval_results" | "oval_system_characteristics"
    ) && ns_str.contains("oval.mitre.org/XMLSchema")
    {
        return true;
    }
    if root == "Benchmark" && ns_str.contains("checklists.nist.gov/xccdf") {
        return true;
    }
    if root == "data-stream-collection" && ns_str.contains("scap.nist.gov/schema/scap/source") {
        return true;
    }
    if ns_str.starts_with("http://csrc.nist.gov/ns/oscal/")
        && matches!(
            root.as_str(),
            "catalog"
                | "profile"
                | "component-definition"
                | "system-security-plan"
                | "assessment-plan"
                | "assessment-results"
                | "plan-of-action-and-milestones"
        )
    {
        return true;
    }
    false
}

/// Inspect a security SBOM, vulnerability advisory, SCAP, or NIST OSCAL XML document into a [`GovDocument`].
pub fn inspect(data: &[u8]) -> Result<GovDocument, GovXmlError> {
    let prepared = PreparedXml::from_bytes(data)?;
    let parsed = prepared.parse(data)?;
    inspect_parsed(&parsed)
}

/// Inspect a pre-parsed security XML document.
pub(crate) fn inspect_parsed(parsed: &ParsedXml<'_>) -> Result<GovDocument, GovXmlError> {
    let root = parsed.root();
    let root_name = root.tag_name().name();
    let root_ns = root
        .tag_name()
        .namespace()
        .or_else(|| root.default_namespace())
        .unwrap_or("");
    let signatures = parsed.signatures();

    let (title, metadata, sections) =
        if root_name == "bom" && root_ns.starts_with("http://cyclonedx.org/schema/bom/") {
            inspect_cyclonedx(root, root_ns)
        } else if root_ns.starts_with("http://csrc.nist.gov/ns/oscal/") {
            inspect_oscal(root, root_name)
        } else if root_name == "RDF" && has_ns_uri(root, "http://spdx.org/rdf/terms#") {
            inspect_spdx(root)
        } else if root_name == "VULDEF-Document"
            || (root_name == "RDF"
                && (has_ns_prefix(root, "http://jvndb.jvn.jp/myjvn/")
                    || has_ns_prefix(root, "http://jvn.jp/rss/mod_sec/")
                    || root
                        .descendants()
                        .any(|n| n.is_element() && n.tag_name().name() == "Vulinfo")))
        {
            inspect_jvn(root)
        } else {
            inspect_scap(root)
        };

    Ok(GovDocument {
        kind: DocKind::SecurityAdvisoryXml,
        format_id: Some("security-advisory-xml".into()),
        title,
        root_element: root_name.to_owned(),
        namespace: (!root_ns.is_empty()).then(|| root_ns.to_owned()),
        stylesheet_href: parsed.stylesheet_href.map(str::to_owned),
        metadata,
        sections,
        fields: Vec::new(),
        signatures,
        package_entries: Vec::new(),
        preview_svg: None,
        diagnostics: Vec::new(),
    })
}

fn inspect_cyclonedx(
    root: Node<'_, '_>,
    root_ns: &str,
) -> (String, Vec<KeyValue>, Vec<TableSection>) {
    let mut metadata = Vec::new();
    if let Some(ver) = root_ns.strip_prefix("http://cyclonedx.org/schema/bom/") {
        push_kv(
            &mut metadata,
            "仕様バージョン",
            Some(format!("CycloneDX {ver}")),
        );
    }
    push_kv(
        &mut metadata,
        "シリアル番号",
        root.attribute("serialNumber").map(str::to_owned),
    );
    push_kv(
        &mut metadata,
        "版数 (version)",
        root.attribute("version").map(str::to_owned),
    );

    let mut subject_name = None;
    if let Some(meta) = child_by_local(root, "metadata") {
        push_kv(
            &mut metadata,
            "生成日時",
            child_text(meta, "timestamp").map(str::to_owned),
        );
        if let Some(comp) = child_by_local(meta, "component") {
            let name = child_text(comp, "name").map(str::to_owned);
            let ver = child_text(comp, "version").map(str::to_owned);
            subject_name = match (&name, &ver) {
                (Some(n), Some(v)) => Some(format!("{n} {v}")),
                (Some(n), None) => Some(n.clone()),
                _ => None,
            };
            push_kv(&mut metadata, "対象コンポーネント", subject_name.clone());
            push_kv(
                &mut metadata,
                "対象 PURL",
                child_text(comp, "purl").map(str::to_owned),
            );
        }
    }

    let mut comp_rows = Vec::new();
    if let Some(comps) = child_by_local(root, "components") {
        for c in comps
            .children()
            .filter(|n| n.is_element() && n.tag_name().name() == "component")
            .take(MAX_ROWS)
        {
            let kind = c.attribute("type").unwrap_or("-");
            let name = child_text(c, "name").unwrap_or("-");
            let ver = child_text(c, "version").unwrap_or("-");
            let purl = child_text(c, "purl").unwrap_or("-");
            let lic = child_by_local(c, "licenses")
                .and_then(|ls| first_descendant_text(ls, &["id", "name", "expression"]))
                .unwrap_or_else(|| "-".into());
            comp_rows.push(vec![
                kind.to_owned(),
                name.to_owned(),
                ver.to_owned(),
                purl.to_owned(),
                lic,
            ]);
        }
    }

    let mut vuln_rows = Vec::new();
    if let Some(vulns) = child_by_local(root, "vulnerabilities") {
        for v in vulns
            .children()
            .filter(|n| n.is_element() && n.tag_name().name() == "vulnerability")
            .take(MAX_ROWS)
        {
            let id = child_text(v, "id").unwrap_or("-");
            let severity = child_by_local(v, "ratings")
                .and_then(|rs| first_descendant_text(rs, &["severity"]))
                .unwrap_or_else(|| "-".into());
            let target = child_by_local(v, "affects")
                .and_then(|a| first_descendant_text(a, &["ref"]))
                .unwrap_or_else(|| "-".into());
            let desc = child_text(v, "description")
                .map(|s| truncate_chars(&collapse_ws(s), 140))
                .unwrap_or_else(|| "-".into());
            vuln_rows.push(vec![id.to_owned(), severity, target, desc]);
        }
    }

    let mut sections = Vec::new();
    if !comp_rows.is_empty() {
        sections.push(TableSection {
            title: "コンポーネント一覧 (CycloneDX)".into(),
            headers: vec![
                "種別".into(),
                "名称".into(),
                "バージョン".into(),
                "PURL".into(),
                "ライセンス".into(),
            ],
            rows: comp_rows,
        });
    }
    if !vuln_rows.is_empty() {
        sections.push(TableSection {
            title: "脆弱性情報 (CycloneDX)".into(),
            headers: vec!["ID".into(), "深刻度".into(), "対象".into(), "概要".into()],
            rows: vuln_rows,
        });
    }

    let title = subject_name
        .map(|s| format!("CycloneDX SBOM: {s}"))
        .unwrap_or_else(|| "CycloneDX SBOM XML".into());
    (title, metadata, sections)
}

fn inspect_spdx(root: Node<'_, '_>) -> (String, Vec<KeyValue>, Vec<TableSection>) {
    let mut metadata = Vec::new();
    let doc_node = root
        .descendants()
        .find(|n| n.is_element() && n.tag_name().name() == "SpdxDocument");
    let title = doc_node
        .and_then(|d| child_text(d, "name"))
        .map(|n| format!("SPDX SBOM: {n}"))
        .unwrap_or_else(|| "SPDX RDF/XML SBOM".into());

    if let Some(d) = doc_node {
        push_kv(
            &mut metadata,
            "SPDX バージョン",
            child_text(d, "specVersion").map(str::to_owned),
        );
        push_kv(
            &mut metadata,
            "データライセンス",
            first_attr_or_text(d, "dataLicense"),
        );
        if let Some(ci) = child_by_local(d, "creationInfo") {
            push_kv(
                &mut metadata,
                "作成日時",
                first_descendant_text(ci, &["created"]),
            );
            push_kv(
                &mut metadata,
                "作成者",
                first_descendant_text(ci, &["creator"]),
            );
        }
    }

    let mut pkg_rows = Vec::new();
    for pkg in root
        .descendants()
        .filter(|n| n.is_element() && n.tag_name().name() == "Package")
        .take(MAX_ROWS)
    {
        let name = child_text(pkg, "name").unwrap_or("-");
        let ver = child_text(pkg, "versionInfo").unwrap_or("-");
        let lic = first_attr_or_text(pkg, "licenseConcluded")
            .or_else(|| first_attr_or_text(pkg, "licenseDeclared"))
            .unwrap_or_else(|| "-".into());
        let dl = child_text(pkg, "downloadLocation").unwrap_or("-");
        pkg_rows.push(vec![name.to_owned(), ver.to_owned(), lic, dl.to_owned()]);
    }

    let mut sections = Vec::new();
    if !pkg_rows.is_empty() {
        sections.push(TableSection {
            title: "パッケージ一覧 (SPDX)".into(),
            headers: vec![
                "パッケージ名".into(),
                "バージョン".into(),
                "ライセンス".into(),
                "ダウンロードURL".into(),
            ],
            rows: pkg_rows,
        });
    }
    (title, metadata, sections)
}

fn inspect_jvn(root: Node<'_, '_>) -> (String, Vec<KeyValue>, Vec<TableSection>) {
    let mut metadata = Vec::new();
    let channel = child_by_local(root, "channel");
    let title = channel
        .and_then(|c| child_text(c, "title"))
        .map(str::to_owned)
        .or_else(|| first_descendant_text(root, &["title"]))
        .unwrap_or_else(|| "JVN iPedia 脆弱性対策情報 XML".into());

    if let Some(c) = channel {
        push_kv(
            &mut metadata,
            "フィードURL",
            child_text(c, "link").map(str::to_owned),
        );
        push_kv(
            &mut metadata,
            "更新日時",
            child_text(c, "date").map(str::to_owned),
        );
    }

    let mut rows = Vec::new();
    for item in root
        .descendants()
        .filter(|n| n.is_element() && matches!(n.tag_name().name(), "item" | "Vulinfo"))
        .take(MAX_ROWS)
    {
        let id = child_text(item, "identifier")
            .or_else(|| child_text(item, "VulinfoID"))
            .unwrap_or("-");
        let item_title = child_text(item, "title")
            .map(str::to_owned)
            .or_else(|| first_descendant_text(item, &["Title"]))
            .unwrap_or_else(|| "-".into());
        let cvss = item
            .descendants()
            .find(|n| n.is_element() && n.tag_name().name() == "cvss")
            .and_then(|cv| cv.attribute("score").or_else(|| cv.attribute("severity")))
            .map(str::to_owned)
            .or_else(|| first_descendant_text(item, &["Score", "Severity"]))
            .unwrap_or_else(|| "-".into());
        let date = child_text(item, "date")
            .or_else(|| child_text(item, "modified"))
            .or_else(|| child_text(item, "issued"))
            .unwrap_or("-");
        let desc = child_text(item, "description")
            .map(str::to_owned)
            .or_else(|| first_descendant_text(item, &["Overview"]))
            .map(|s| truncate_chars(&collapse_ws(&s), 140))
            .unwrap_or_else(|| "-".into());
        rows.push(vec![id.to_owned(), item_title, cvss, date.to_owned(), desc]);
    }

    let mut sections = Vec::new();
    if !rows.is_empty() {
        sections.push(TableSection {
            title: "脆弱性情報一覧 (JVN iPedia)".into(),
            headers: vec![
                "識別子".into(),
                "タイトル".into(),
                "CVSS".into(),
                "公開・更新日".into(),
                "概要".into(),
            ],
            rows,
        });
    }
    (title, metadata, sections)
}

fn inspect_scap(root: Node<'_, '_>) -> (String, Vec<KeyValue>, Vec<TableSection>) {
    let root_name = root.tag_name().name();
    let title = first_descendant_text(root, &["title"])
        .unwrap_or_else(|| format!("SCAP / {root_name} XML"));
    let mut metadata = Vec::new();
    push_kv(&mut metadata, "種別", Some(root_name.to_owned()));
    push_kv(&mut metadata, "ID", root.attribute("id").map(str::to_owned));
    push_kv(
        &mut metadata,
        "バージョン",
        child_text(root, "version").map(str::to_owned),
    );
    push_kv(
        &mut metadata,
        "ステータス",
        child_text(root, "status").map(str::to_owned),
    );
    if let Some(generator) = child_by_local(root, "generator") {
        push_kv(
            &mut metadata,
            "生成ツール",
            first_descendant_text(generator, &["product_name"]),
        );
        push_kv(
            &mut metadata,
            "生成日時",
            first_descendant_text(generator, &["timestamp"]),
        );
    }

    let mut rows = Vec::new();
    for entry in root
        .descendants()
        .filter(|n| n.is_element() && matches!(n.tag_name().name(), "Rule" | "definition"))
        .take(MAX_ROWS)
    {
        let id = entry.attribute("id").unwrap_or("-");
        let sev_or_class = entry
            .attribute("severity")
            .or_else(|| entry.attribute("class"))
            .unwrap_or("-");
        let item_title = first_descendant_text(entry, &["title"]).unwrap_or_else(|| "-".into());
        let desc = first_descendant_text(entry, &["description"])
            .map(|s| truncate_chars(&collapse_ws(&s), 140))
            .unwrap_or_else(|| "-".into());
        rows.push(vec![
            id.to_owned(),
            sev_or_class.to_owned(),
            item_title,
            desc,
        ]);
    }

    let mut sections = Vec::new();
    if !rows.is_empty() {
        sections.push(TableSection {
            title: "ルール・定義一覧 (OVAL / XCCDF / SCAP)".into(),
            headers: vec![
                "ID".into(),
                "重要度 / クラス".into(),
                "タイトル".into(),
                "説明".into(),
            ],
            rows,
        });
    }
    (title, metadata, sections)
}

fn inspect_oscal(
    root: Node<'_, '_>,
    root_name: &str,
) -> (String, Vec<KeyValue>, Vec<TableSection>) {
    let model_label = match root_name {
        "catalog" => "NIST OSCAL 管理策カタログ (Catalog)",
        "profile" => "NIST OSCAL ベースラインプロファイル (Profile)",
        "component-definition" => "NIST OSCAL コンポーネント定義 (Component Definition)",
        "system-security-plan" => "NIST OSCAL システムセキュリティ計画 (SSP)",
        "assessment-plan" => "NIST OSCAL セキュリティ評価計画 (AP)",
        "assessment-results" => "NIST OSCAL セキュリティ評価結果 (AR)",
        "plan-of-action-and-milestones" => "NIST OSCAL 是正計画 (POA&M)",
        _ => "NIST OSCAL セキュリティ評価 XML",
    };

    let meta_node = child_by_local(root, "metadata");
    let doc_title = meta_node.and_then(|m| child_text(m, "title").map(str::to_owned));
    let title = match doc_title.as_deref() {
        Some(t) => format!("{model_label}（{}）", truncate_chars(t, 60)),
        None => model_label.to_owned(),
    };

    let mut metadata = vec![KeyValue {
        label: "モデル種別".into(),
        value: model_label.into(),
    }];
    push_kv(
        &mut metadata,
        "UUID",
        root.attribute("uuid").map(str::to_owned),
    );
    if let Some(m) = meta_node {
        push_kv(&mut metadata, "タイトル", doc_title);
        push_kv(
            &mut metadata,
            "バージョン",
            child_text(m, "version").map(str::to_owned),
        );
        push_kv(
            &mut metadata,
            "OSCAL バージョン",
            child_text(m, "oscal-version").map(str::to_owned),
        );
        push_kv(
            &mut metadata,
            "最終更新日時",
            child_text(m, "last-modified").map(str::to_owned),
        );
        push_kv(
            &mut metadata,
            "公開日時",
            child_text(m, "published").map(str::to_owned),
        );
    }

    let mut sections = Vec::new();
    let mut ctrl_rows = Vec::new();
    for item in root
        .descendants()
        .filter(|n| {
            n.is_element()
                && matches!(
                    n.tag_name().name(),
                    "control" | "implemented-requirement" | "finding" | "risk" | "poam-item"
                )
        })
        .take(MAX_ROWS)
    {
        let kind = item.tag_name().name().to_owned();
        let id = item
            .attribute("id")
            .or_else(|| item.attribute("control-id"))
            .or_else(|| item.attribute("uuid"))
            .unwrap_or("-")
            .to_owned();
        let item_title = child_text(item, "title")
            .or_else(|| child_text(item, "description"))
            .map(|s| truncate_chars(&collapse_ws(s), 100))
            .unwrap_or_else(|| "-".into());
        let status = item
            .descendants()
            .find(|n| n.is_element() && matches!(n.tag_name().name(), "status" | "state"))
            .and_then(|s| s.attribute("state").or_else(|| s.text()))
            .unwrap_or("-")
            .trim()
            .to_owned();
        ctrl_rows.push(vec![kind, id, item_title, status]);
    }
    if !ctrl_rows.is_empty() {
        sections.push(TableSection {
            title: "OSCAL 管理策・評価結果・リスク一覧".into(),
            headers: vec![
                "種別".into(),
                "ID / Control-ID".into(),
                "タイトル / 内容".into(),
                "状態".into(),
            ],
            rows: ctrl_rows,
        });
    }

    (title, metadata, sections)
}

fn has_ns_uri(root: Node<'_, '_>, uri: &str) -> bool {
    root.namespaces().any(|ns| ns.uri() == uri)
}

fn has_ns_prefix(root: Node<'_, '_>, prefix: &str) -> bool {
    root.namespaces().any(|ns| ns.uri().starts_with(prefix))
}

fn first_attr_or_text(node: Node<'_, '_>, local: &str) -> Option<String> {
    let child = child_by_local(node, local)?;
    child
        .attributes()
        .find(|a| a.name() == "resource")
        .map(|a| a.value().to_owned())
        .or_else(|| {
            let text = collect_text(child);
            let t = text.trim();
            (!t.is_empty()).then(|| t.to_owned())
        })
}

use crate::xml_util::{collapse_ws, push_kv};
