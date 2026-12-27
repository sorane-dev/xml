// SPDX-License-Identifier: MIT OR Apache-2.0

//! Reader for Japanese Diet Minutes, Academic Repository, and National Archive XML formats:
//! - National Diet Library Diet Minutes Search API XML (国会会議録検索システム API: `<speechRecord>` / `<meetingRecord>`)
//! - JPCOAR Schema 1.0/2.0 & OAI-PMH 2.0 (機関リポジトリ標準メタデータ: `<OAI-PMH>` / `<jpcoar:jpcoar>`)
//! - National Archives of Japan EAD 2002 / EAD3 & EAC-CPF (特定歴史公文書目録: `<ead>` / `<eac-cpf>`)

use roxmltree::Node;

use crate::{
    error::GovXmlError,
    ir::{DocKind, GovDocument, KeyValue, TableSection},
    xml_util::{
        DEFAULT_MAX_FIELDS, ParsedXml, PreparedXml, child_text, collect_leaf_fields, collect_text,
        first_descendant_text, looks_like_xml, sniff_head, truncate_chars,
    },
};

/// Return true if bytes represent Diet Minutes API, JPCOAR/OAI-PMH, or EAD/EAC-CPF archival XML.
pub fn is_jp_archive_diet_xml(data: &[u8]) -> bool {
    if !looks_like_xml(data) {
        return false;
    }
    let head = sniff_head(data, 4096);
    is_diet_head(&head) || is_jpcoar_oai_head(&head) || is_ead_head(&head)
}

fn is_diet_head(head: &str) -> bool {
    head.contains("<speechRecord")
        || head.contains("<meetingRecord")
        || (head.contains("<data")
            && (head.contains("<numberOfRecords") || head.contains("<records"))
            && (head.contains("kokkai.ndl.go.jp")
                || head.contains("<nameOfHouse")
                || head.contains("<nameOfMeeting")))
}

fn is_jpcoar_oai_head(head: &str) -> bool {
    head.contains("<OAI-PMH")
        || head.contains("http://www.openarchives.org/OAI/2.0/")
        || head.contains("github.com/JPCOAR/schema")
        || head.contains("<jpcoar:jpcoar")
        || head.contains("<jpcoar ")
}

fn is_ead_head(head: &str) -> bool {
    head.contains("<ead ")
        || head.contains("<ead>")
        || head.contains("<ead\n")
        || head.contains("<eac-cpf")
        || head.contains("urn:isbn:1-931666-22-9")
        || head.contains("http://ead3.archivists.org/schema/")
        || head.contains("urn:isbn:1-931666-33-4")
}

/// Inspect a Diet Minutes, JPCOAR/OAI-PMH, or EAD/EAC-CPF XML document into a [`GovDocument`].
pub fn inspect(data: &[u8]) -> Result<GovDocument, GovXmlError> {
    let prepared = PreparedXml::from_bytes(data)?;
    let parsed = prepared.parse(data)?;
    inspect_parsed(&parsed)
}

/// Inspect a pre-parsed Diet Minutes, JPCOAR/OAI-PMH, or EAD/EAC-CPF XML document.
pub(crate) fn inspect_parsed(parsed: &ParsedXml<'_>) -> Result<GovDocument, GovXmlError> {
    let root = parsed.root();
    let stylesheet_href = parsed.stylesheet_href.map(str::to_owned);
    let signatures = parsed.signatures();
    let head = sniff_head(parsed.bytes, 4096);

    if is_diet_head(&head) {
        Ok(inspect_diet_minutes(root, stylesheet_href, signatures))
    } else if is_jpcoar_oai_head(&head) {
        Ok(inspect_jpcoar_oai(root, stylesheet_href, signatures))
    } else {
        Ok(inspect_ead(root, stylesheet_href, signatures))
    }
}

fn inspect_diet_minutes(
    root: Node<'_, '_>,
    stylesheet_href: Option<String>,
    signatures: Vec<crate::ir::SignatureSummary>,
) -> GovDocument {
    let total = first_descendant_text(root, &["numberOfRecords"]);
    let session = first_descendant_text(root, &["session"]);
    let house = first_descendant_text(root, &["nameOfHouse"]);
    let meeting = first_descendant_text(root, &["nameOfMeeting"]);
    let issue = first_descendant_text(root, &["issue"]);
    let date = first_descendant_text(root, &["date"]);

    let mut rows = Vec::new();
    for speech in root
        .descendants()
        .filter(|n| n.is_element() && n.tag_name().name() == "speechRecord")
    {
        let order = child_text(speech, "speechOrder").unwrap_or("");
        let speaker = child_text(speech, "speaker").unwrap_or("");
        let group = child_text(speech, "speakerGroup")
            .or_else(|| child_text(speech, "speakerPosition"))
            .unwrap_or("");
        let dt = child_text(speech, "date").unwrap_or("");
        let body = child_text(speech, "speech")
            .map(|s| truncate_chars(&s.split_whitespace().collect::<Vec<_>>().join(" "), 120))
            .unwrap_or_default();
        if !speaker.is_empty() || !body.is_empty() {
            rows.push(vec![
                order.to_owned(),
                dt.to_owned(),
                speaker.to_owned(),
                group.to_owned(),
                body,
            ]);
        }
    }

    let title = match (session.as_deref(), house.as_deref(), meeting.as_deref()) {
        (Some(s), Some(h), Some(m)) => format!("国会会議録（第{s}回 {h} {m}）"),
        (_, Some(h), Some(m)) => format!("国会会議録（{h} {m}）"),
        _ => "国立国会図書館 国会会議録検索 API XML".into(),
    };

    let mut metadata = vec![KeyValue {
        label: "出典".into(),
        value: "国立国会図書館 国会会議録検索システム API".into(),
    }];
    if let Some(v) = session {
        metadata.push(KeyValue {
            label: "国会回次".into(),
            value: format!("第{v}回国会"),
        });
    }
    if let Some(v) = house {
        metadata.push(KeyValue {
            label: "院名".into(),
            value: v,
        });
    }
    if let Some(v) = meeting {
        metadata.push(KeyValue {
            label: "会議名".into(),
            value: v,
        });
    }
    if let Some(v) = issue {
        metadata.push(KeyValue {
            label: "号数".into(),
            value: v,
        });
    }
    if let Some(v) = date {
        metadata.push(KeyValue {
            label: "開催日付".into(),
            value: v,
        });
    }
    if let Some(v) = total {
        metadata.push(KeyValue {
            label: "該当件数".into(),
            value: format!("{v} 件"),
        });
    }

    let mut sections = Vec::new();
    if !rows.is_empty() {
        sections.push(TableSection {
            title: "発言記録一覧".into(),
            headers: vec![
                "発言順".into(),
                "日付".into(),
                "発言者".into(),
                "所属会派・肩書".into(),
                "発言要旨".into(),
            ],
            rows,
        });
    }

    let fields = collect_leaf_fields(root, DEFAULT_MAX_FIELDS, false);
    GovDocument {
        kind: DocKind::JpArchiveDiet,
        format_id: Some("jp-archive-diet".into()),
        title,
        root_element: root.tag_name().name().to_owned(),
        namespace: root.default_namespace().map(str::to_owned),
        stylesheet_href,
        metadata,
        sections,
        fields,
        signatures,
        package_entries: Vec::new(),
        preview_svg: None,
        diagnostics: Vec::new(),
    }
}

fn inspect_jpcoar_oai(
    root: Node<'_, '_>,
    stylesheet_href: Option<String>,
    signatures: Vec<crate::ir::SignatureSummary>,
) -> GovDocument {
    let response_date = first_descendant_text(root, &["responseDate"]);
    let oai_request = root
        .descendants()
        .find(|n| n.is_element() && n.tag_name().name() == "request");
    let verb = oai_request
        .and_then(|n| n.attribute("verb"))
        .map(str::to_owned);
    let prefix = oai_request
        .and_then(|n| n.attribute("metadataPrefix"))
        .map(str::to_owned);

    let mut rows = Vec::new();
    let mut first_title: Option<String> = None;

    let mut records: Vec<Node<'_, '_>> = root
        .descendants()
        .filter(|n| n.is_element() && n.tag_name().name() == "jpcoar")
        .collect();
    if records.is_empty() {
        records = root
            .descendants()
            .filter(|n| n.is_element() && n.tag_name().name() == "record")
            .collect();
    }

    for rec in records {
        let title_str = first_descendant_text(rec, &["title"]).unwrap_or_default();
        if first_title.is_none() && !title_str.is_empty() {
            first_title = Some(title_str.clone());
        }
        let creator = first_descendant_text(rec, &["creatorName", "creator"]).unwrap_or_default();
        let rtype = first_descendant_text(rec, &["type"]).unwrap_or_default();
        let ident = first_descendant_text(rec, &["identifier", "identifierRegistration"])
            .unwrap_or_default();
        let date = first_descendant_text(rec, &["date", "datestamp"]).unwrap_or_default();
        let rights = first_descendant_text(rec, &["accessRights", "rights"]).unwrap_or_default();
        if !title_str.is_empty() || !ident.is_empty() {
            rows.push(vec![title_str, creator, rtype, ident, date, rights]);
        }
    }

    let title = match (first_title.as_deref(), rows.len()) {
        (Some(t), 1) => format!("JPCOAR / OAI-PMH メタデータ（{t}）"),
        (Some(t), n) => format!("JPCOAR / OAI-PMH メタデータ（{t} ほか全 {n} 件）"),
        _ => "JPCOAR 2.0 / OAI-PMH 機関リポジトリ XML".into(),
    };

    let mut metadata = vec![KeyValue {
        label: "スキーマ".into(),
        value: "JPCOAR / OAI-PMH 2.0".into(),
    }];
    if let Some(v) = verb {
        metadata.push(KeyValue {
            label: "OAI-PMH Verb".into(),
            value: v,
        });
    }
    if let Some(p) = prefix {
        metadata.push(KeyValue {
            label: "metadataPrefix".into(),
            value: p,
        });
    }
    if let Some(d) = response_date {
        metadata.push(KeyValue {
            label: "応答日時".into(),
            value: d,
        });
    }
    metadata.push(KeyValue {
        label: "収録レコード数".into(),
        value: format!("{} 件", rows.len()),
    });

    let mut sections = Vec::new();
    if !rows.is_empty() {
        sections.push(TableSection {
            title: "リポジトリ収録文献一覧".into(),
            headers: vec![
                "タイトル".into(),
                "作成者".into(),
                "資源タイプ".into(),
                "識別子 (DOI/CRID等)".into(),
                "日付".into(),
                "権利・アクセス".into(),
            ],
            rows,
        });
    }

    let fields = collect_leaf_fields(root, DEFAULT_MAX_FIELDS, false);
    GovDocument {
        kind: DocKind::JpArchiveDiet,
        format_id: Some("jp-archive-diet".into()),
        title,
        root_element: root.tag_name().name().to_owned(),
        namespace: root.default_namespace().map(str::to_owned),
        stylesheet_href,
        metadata,
        sections,
        fields,
        signatures,
        package_entries: Vec::new(),
        preview_svg: None,
        diagnostics: Vec::new(),
    }
}

fn inspect_ead(
    root: Node<'_, '_>,
    stylesheet_href: Option<String>,
    signatures: Vec<crate::ir::SignatureSummary>,
) -> GovDocument {
    let is_eac = root.tag_name().name() == "eac-cpf";
    let archive_title = first_descendant_text(root, &["titleproper", "unittitle", "nameEntry"]);
    let unit_id = first_descendant_text(root, &["eadid", "unitid", "recordId"]);
    let repository = first_descendant_text(root, &["repository", "agencyName", "publisher"]);
    let unit_date = first_descendant_text(root, &["unitdate", "unitdatestructured", "existDates"]);
    let origination = first_descendant_text(root, &["origination", "corpname", "persname"]);

    let kind_label = if is_eac {
        "公文書典拠記録 EAC-CPF XML"
    } else {
        "公文書目録 EAD XML (国立公文書館等)"
    };
    let title = match archive_title.as_deref() {
        Some(t) => format!("{kind_label}（{t}）"),
        None => kind_label.to_owned(),
    };

    let mut metadata = vec![KeyValue {
        label: "アーカイブ規格".into(),
        value: kind_label.into(),
    }];
    if let Some(v) = unit_id {
        metadata.push(KeyValue {
            label: "請求番号・識別子".into(),
            value: v,
        });
    }
    if let Some(v) = repository {
        metadata.push(KeyValue {
            label: "所蔵機関".into(),
            value: v,
        });
    }
    if let Some(v) = origination {
        metadata.push(KeyValue {
            label: "作成機関・作成者".into(),
            value: v,
        });
    }
    if let Some(v) = unit_date {
        metadata.push(KeyValue {
            label: "作成年代".into(),
            value: v,
        });
    }

    // Archival component inventory (<c>, <c01>..<c04>)
    let mut rows = Vec::new();
    for comp in root.descendants().filter(|n| {
        n.is_element() && matches!(n.tag_name().name(), "c" | "c01" | "c02" | "c03" | "c04")
    }) {
        let level = comp.attribute("level").unwrap_or("");
        let cid = first_descendant_text(comp, &["unitid"]).unwrap_or_default();
        let ctitle = first_descendant_text(comp, &["unittitle"]).unwrap_or_default();
        let cdate = first_descendant_text(comp, &["unitdate"]).unwrap_or_default();
        let scope = comp
            .children()
            .find(|n| n.is_element() && n.tag_name().name() == "scopecontent")
            .map(|n| {
                truncate_chars(
                    &collect_text(n)
                        .split_whitespace()
                        .collect::<Vec<_>>()
                        .join(" "),
                    80,
                )
            })
            .unwrap_or_default();
        if !ctitle.is_empty() || !cid.is_empty() {
            rows.push(vec![level.to_owned(), cid, ctitle, cdate, scope]);
        }
    }

    let mut sections = Vec::new();
    if !rows.is_empty() {
        sections.push(TableSection {
            title: "階層目録 (DSC)".into(),
            headers: vec![
                "階層レベル".into(),
                "請求番号".into(),
                "資料名".into(),
                "年代".into(),
                "内容摘要".into(),
            ],
            rows,
        });
    }

    let fields = collect_leaf_fields(root, DEFAULT_MAX_FIELDS, false);
    GovDocument {
        kind: DocKind::JpArchiveDiet,
        format_id: Some("jp-archive-diet".into()),
        title,
        root_element: root.tag_name().name().to_owned(),
        namespace: root.default_namespace().map(str::to_owned),
        stylesheet_href,
        metadata,
        sections,
        fields,
        signatures,
        package_entries: Vec::new(),
        preview_svg: None,
        diagnostics: Vec::new(),
    }
}
