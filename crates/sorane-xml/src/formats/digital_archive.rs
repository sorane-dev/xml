// SPDX-License-Identifier: MIT OR Apache-2.0

//! Reader for Digital Archive, Long-Term Preservation, Cultural Heritage, and Library Search XML:
//! - METS (Metadata Encoding and Transmission Standard: `<mets>`)
//! - PREMIS (Preservation Metadata Implementation Strategies v2 / v3: `<premis>`)
//! - LIDO (Lightweight Information Describing Objects / Japan Search: `<lidoWrap>` / `<lido>`)
//! - SRU (`<searchRetrieveResponse>`), MODS (`<mods>` / `<modsCollection>`), and MARCXML (`<record>` / `<collection>`)

use roxmltree::Node;

use crate::{
    error::GovXmlError,
    ir::{DocKind, GovDocument, KeyValue, TableSection},
    xml_util::{
        DEFAULT_MAX_FIELDS, ParsedXml, PreparedXml, child_text, collect_leaf_fields, collect_text,
        first_descendant_text, looks_like_xml, sniff_head, truncate_chars,
    },
};

const MAX_ROWS: usize = 200;

/// Return true if bytes represent a METS, PREMIS, LIDO, SRU, MODS, or MARCXML document.
pub fn is_digital_archive_xml(data: &[u8]) -> bool {
    if !looks_like_xml(data) {
        return false;
    }
    let head = sniff_head(data, 4096);
    is_mets_head(&head)
        || is_premis_head(&head)
        || is_lido_head(&head)
        || is_sru_head(&head)
        || is_mods_head(&head)
        || is_marcxml_head(&head)
}

fn is_mets_head(head: &str) -> bool {
    head.contains("http://www.loc.gov/METS/")
        || head.contains("<mets:mets")
        || (head.contains("<mets") && head.contains("metsHdr"))
}

fn is_premis_head(head: &str) -> bool {
    head.contains("http://www.loc.gov/premis/")
        || head.contains("info:lc/xmlns/premis")
        || head.contains("<premis:premis")
        || (head.contains("<premis") && head.contains("objectIdentifier"))
}

fn is_lido_head(head: &str) -> bool {
    head.contains("http://www.lido-schema.org")
        || head.contains("<lido:lidoWrap")
        || head.contains("<lidoWrap")
        || head.contains("<lido:lido")
}

fn is_sru_head(head: &str) -> bool {
    head.contains("http://www.loc.gov/zing/srw/")
        || head.contains("http://docs.oasis-open.org/ns/search-ws/sruResponse")
        || head.contains("<searchRetrieveResponse")
        || head.contains(":searchRetrieveResponse")
}

fn is_mods_head(head: &str) -> bool {
    head.contains("http://www.loc.gov/mods/")
        || head.contains("<mods:mods")
        || head.contains("<modsCollection")
}

fn is_marcxml_head(head: &str) -> bool {
    head.contains("http://www.loc.gov/MARC21/slim")
        || head.contains("<marc:record")
        || head.contains("<marc:collection")
}

/// Inspect a digital archive / preservation / bibliographic XML document into a [`GovDocument`].
pub fn inspect(data: &[u8]) -> Result<GovDocument, GovXmlError> {
    let prepared = PreparedXml::from_bytes(data)?;
    let parsed = prepared.parse(data)?;
    inspect_parsed(&parsed)
}

/// Inspect a pre-parsed digital archive XML document.
pub(crate) fn inspect_parsed(parsed: &ParsedXml<'_>) -> Result<GovDocument, GovXmlError> {
    let root = parsed.root();
    let root_name = root.tag_name().name();
    let namespace = root.tag_name().namespace().map(str::to_owned);
    let stylesheet_href = parsed.stylesheet_href.map(str::to_owned);
    let signatures = parsed.signatures();
    let head = sniff_head(parsed.bytes, 4096);

    let (title, metadata, sections) = if is_mets_head(&head) {
        inspect_mets(root)
    } else if is_premis_head(&head) {
        inspect_premis(root)
    } else if is_lido_head(&head) {
        inspect_lido(root)
    } else if is_sru_head(&head) {
        inspect_sru(root)
    } else if is_mods_head(&head) {
        inspect_mods(root)
    } else {
        inspect_marcxml(root)
    };

    let fields = collect_leaf_fields(root, DEFAULT_MAX_FIELDS, false);

    Ok(GovDocument {
        kind: DocKind::DigitalArchiveXml,
        format_id: Some("digital-archive-xml".into()),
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

fn inspect_mets(root: Node<'_, '_>) -> (String, Vec<KeyValue>, Vec<TableSection>) {
    let label = root
        .attribute("LABEL")
        .map(str::to_owned)
        .or_else(|| first_descendant_text(root, &["title"]));
    let obj_id = root.attribute("OBJID").map(str::to_owned);
    let title = match label.as_deref() {
        Some(l) => format!("METS デジタルアーカイブパッケージ（{l}）"),
        None => "METS デジタルアーカイブパッケージ XML".to_owned(),
    };
    let mut metadata = Vec::new();
    push_kv(
        &mut metadata,
        "規格",
        Some("METS (Metadata Encoding and Transmission Standard)".into()),
    );
    push_kv(&mut metadata, "オブジェクトID (OBJID)", obj_id);
    push_kv(
        &mut metadata,
        "種別 (TYPE)",
        root.attribute("TYPE").map(str::to_owned),
    );
    push_kv(
        &mut metadata,
        "プロファイル",
        root.attribute("PROFILE").map(str::to_owned),
    );
    if let Some(hdr) = root
        .descendants()
        .find(|n| n.is_element() && n.tag_name().name() == "metsHdr")
    {
        push_kv(
            &mut metadata,
            "作成日時",
            hdr.attribute("CREATEDATE").map(str::to_owned),
        );
        push_kv(
            &mut metadata,
            "最終更新日時",
            hdr.attribute("LASTMODDATE").map(str::to_owned),
        );
        push_kv(
            &mut metadata,
            "作成機関 (agent)",
            first_descendant_text(hdr, &["name"]),
        );
    }

    let mut sections = Vec::new();
    let mut file_rows = Vec::new();
    for file in root
        .descendants()
        .filter(|n| n.is_element() && n.tag_name().name() == "file")
        .take(MAX_ROWS)
    {
        let id = file.attribute("ID").unwrap_or("-").to_owned();
        let mime = file.attribute("MIMETYPE").unwrap_or("-").to_owned();
        let size = file.attribute("SIZE").unwrap_or("-").to_owned();
        let checksum_type = file.attribute("CHECKSUMTYPE").unwrap_or("");
        let checksum = file.attribute("CHECKSUM").unwrap_or("-");
        let fixity = if checksum_type.is_empty() {
            checksum.to_owned()
        } else {
            format!("{checksum_type}: {}", truncate_chars(checksum, 24))
        };
        let href = file
            .children()
            .find(|c| c.is_element() && c.tag_name().name() == "FLocat")
            .and_then(|fl| {
                fl.attributes()
                    .find(|a| a.name() == "href")
                    .map(|a| a.value().to_owned())
            })
            .unwrap_or_else(|| "-".into());
        file_rows.push(vec![id, mime, size, fixity, href]);
    }
    if !file_rows.is_empty() {
        sections.push(TableSection {
            title: "収録ファイル一覧 (fileSec)".into(),
            headers: vec![
                "ID".into(),
                "MIME 型".into(),
                "サイズ".into(),
                "チェックサム".into(),
                "参照パス (FLocat)".into(),
            ],
            rows: file_rows,
        });
    }

    (title, metadata, sections)
}

fn inspect_premis(root: Node<'_, '_>) -> (String, Vec<KeyValue>, Vec<TableSection>) {
    let version = root.attribute("version").map(str::to_owned);
    let title = match version.as_deref() {
        Some(v) => format!("PREMIS デジタル長期保存メタデータ XML（v{v}）"),
        None => "PREMIS デジタル長期保存メタデータ XML".to_owned(),
    };
    let mut metadata = Vec::new();
    push_kv(
        &mut metadata,
        "規格",
        Some("PREMIS (Preservation Metadata)".into()),
    );
    push_kv(&mut metadata, "バージョン", version);

    let mut sections = Vec::new();

    let mut obj_rows = Vec::new();
    for obj in root
        .descendants()
        .filter(|n| n.is_element() && n.tag_name().name() == "object")
        .take(MAX_ROWS)
    {
        let id =
            first_descendant_text(obj, &["objectIdentifierValue"]).unwrap_or_else(|| "-".into());
        let orig = first_descendant_text(obj, &["originalName"]).unwrap_or_else(|| "-".into());
        let format = first_descendant_text(obj, &["formatName"]).unwrap_or_else(|| "-".into());
        let alg = first_descendant_text(obj, &["messageDigestAlgorithm"]).unwrap_or_default();
        let digest = first_descendant_text(obj, &["messageDigest"]).unwrap_or_else(|| "-".into());
        let fixity = if alg.is_empty() {
            truncate_chars(&digest, 24)
        } else {
            format!("{alg}: {}", truncate_chars(&digest, 20))
        };
        obj_rows.push(vec![id, orig, format, fixity]);
    }
    if !obj_rows.is_empty() {
        sections.push(TableSection {
            title: "保存対象オブジェクト一覧 (object)".into(),
            headers: vec![
                "オブジェクトID".into(),
                "原本ファイル名".into(),
                "フォーマット".into(),
                "完全性検証値 (Fixity)".into(),
            ],
            rows: obj_rows,
        });
    }

    let mut event_rows = Vec::new();
    for ev in root
        .descendants()
        .filter(|n| n.is_element() && n.tag_name().name() == "event")
        .take(MAX_ROWS)
    {
        let id = first_descendant_text(ev, &["eventIdentifierValue"]).unwrap_or_else(|| "-".into());
        let ev_type = first_descendant_text(ev, &["eventType"]).unwrap_or_else(|| "-".into());
        let dt = first_descendant_text(ev, &["eventDateTime"]).unwrap_or_else(|| "-".into());
        let outcome = first_descendant_text(ev, &["eventOutcome"]).unwrap_or_else(|| "-".into());
        event_rows.push(vec![id, ev_type, dt, outcome]);
    }
    if !event_rows.is_empty() {
        sections.push(TableSection {
            title: "保存処理・検証イベント履歴 (event)".into(),
            headers: vec![
                "イベントID".into(),
                "処理種別".into(),
                "実行日時".into(),
                "結果 (outcome)".into(),
            ],
            rows: event_rows,
        });
    }

    (title, metadata, sections)
}

fn inspect_lido(root: Node<'_, '_>) -> (String, Vec<KeyValue>, Vec<TableSection>) {
    let mut rows = Vec::new();
    for rec in root
        .descendants()
        .filter(|n| n.is_element() && n.tag_name().name() == "lido")
        .take(MAX_ROWS)
    {
        let id = first_descendant_text(rec, &["lidoRecID"]).unwrap_or_else(|| "-".into());
        let work_type = rec
            .descendants()
            .find(|n| n.is_element() && n.tag_name().name() == "objectWorkType")
            .and_then(|n| first_descendant_text(n, &["term"]))
            .unwrap_or_else(|| "-".into());
        let obj_title = rec
            .descendants()
            .find(|n| n.is_element() && n.tag_name().name() == "titleSet")
            .and_then(|n| first_descendant_text(n, &["appellationValue"]))
            .unwrap_or_else(|| "-".into());
        let repo = rec
            .descendants()
            .find(|n| n.is_element() && n.tag_name().name() == "repositoryName")
            .and_then(|n| first_descendant_text(n, &["appellationValue"]))
            .unwrap_or_else(|| "-".into());
        rows.push(vec![id, obj_title, work_type, repo]);
    }

    let first_title = rows.first().and_then(|r| r.get(1)).cloned();
    let title = match first_title.as_deref() {
        Some(t) if t != "-" => format!("LIDO 文化財・博物館メタデータ XML（{t}）"),
        _ => "LIDO 文化財・博物館メタデータ XML".to_owned(),
    };
    let mut metadata = vec![KeyValue {
        label: "規格".into(),
        value: "LIDO (Lightweight Information Describing Objects)".into(),
    }];
    push_kv(
        &mut metadata,
        "収録レコード数",
        Some(rows.len().to_string()),
    );

    let mut sections = Vec::new();
    if !rows.is_empty() {
        sections.push(TableSection {
            title: "文化財・資料レコード一覧 (lido)".into(),
            headers: vec![
                "レコードID".into(),
                "資料名".into(),
                "種別 (objectWorkType)".into(),
                "所蔵機関".into(),
            ],
            rows,
        });
    }
    (title, metadata, sections)
}

fn inspect_sru(root: Node<'_, '_>) -> (String, Vec<KeyValue>, Vec<TableSection>) {
    let total = first_descendant_text(root, &["numberOfRecords"]);
    let version = first_descendant_text(root, &["version"]);
    let title = match total.as_deref() {
        Some(n) => format!("SRU 図書館横断検索レスポンス XML（{n} 件）"),
        None => "SRU 図書館横断検索レスポンス XML".to_owned(),
    };
    let mut metadata = vec![KeyValue {
        label: "プロトコル".into(),
        value: "SRU (Search/Retrieve via URL)".into(),
    }];
    push_kv(&mut metadata, "バージョン", version);
    push_kv(&mut metadata, "該当件数 (numberOfRecords)", total);
    push_kv(
        &mut metadata,
        "次回開始位置",
        first_descendant_text(root, &["nextRecordPosition"]),
    );

    let mut rows = Vec::new();
    for rec in root
        .descendants()
        .filter(|n| n.is_element() && n.tag_name().name() == "record")
        .take(MAX_ROWS)
    {
        let pos = first_descendant_text(rec, &["recordPosition"]).unwrap_or_else(|| "-".into());
        let schema = first_descendant_text(rec, &["recordSchema"]).unwrap_or_else(|| "-".into());
        let rec_title = first_descendant_text(rec, &["title"]).unwrap_or_else(|| "-".into());
        let creator =
            first_descendant_text(rec, &["creator", "author"]).unwrap_or_else(|| "-".into());
        rows.push(vec![pos, schema, truncate_chars(&rec_title, 80), creator]);
    }
    let mut sections = Vec::new();
    if !rows.is_empty() {
        sections.push(TableSection {
            title: "検索結果レコード一覧".into(),
            headers: vec![
                "位置".into(),
                "スキーマ".into(),
                "タイトル".into(),
                "著者・作成者".into(),
            ],
            rows,
        });
    }
    (title, metadata, sections)
}

fn inspect_mods(root: Node<'_, '_>) -> (String, Vec<KeyValue>, Vec<TableSection>) {
    let main_title = first_descendant_text(root, &["title"]);
    let title = match main_title.as_deref() {
        Some(t) => format!("MODS 書誌メタデータ XML（{t}）"),
        None => "MODS 書誌メタデータ XML".to_owned(),
    };
    let mut metadata = vec![KeyValue {
        label: "規格".into(),
        value: "MODS (Metadata Object Description Schema)".into(),
    }];
    push_kv(
        &mut metadata,
        "バージョン",
        root.attribute("version").map(str::to_owned),
    );
    push_kv(&mut metadata, "タイトル", main_title);
    push_kv(
        &mut metadata,
        "著者・関与者",
        first_descendant_text(root, &["namePart"]),
    );
    push_kv(
        &mut metadata,
        "出版者",
        first_descendant_text(root, &["publisher"]),
    );
    push_kv(
        &mut metadata,
        "発行年",
        first_descendant_text(root, &["dateIssued"]),
    );
    push_kv(
        &mut metadata,
        "識別子",
        first_descendant_text(root, &["identifier"]),
    );

    let mut rows = Vec::new();
    for mods in root
        .descendants()
        .filter(|n| n.is_element() && n.tag_name().name() == "mods")
        .take(MAX_ROWS)
    {
        let t = first_descendant_text(mods, &["title"]).unwrap_or_else(|| "-".into());
        let author = first_descendant_text(mods, &["namePart"]).unwrap_or_else(|| "-".into());
        let date = first_descendant_text(mods, &["dateIssued"]).unwrap_or_else(|| "-".into());
        let id = first_descendant_text(mods, &["identifier"]).unwrap_or_else(|| "-".into());
        rows.push(vec![truncate_chars(&t, 80), author, date, id]);
    }
    let mut sections = Vec::new();
    if !rows.is_empty() {
        sections.push(TableSection {
            title: "MODS 書誌レコード一覧".into(),
            headers: vec![
                "タイトル".into(),
                "著者・関与者".into(),
                "発行年".into(),
                "識別子".into(),
            ],
            rows,
        });
    }
    (title, metadata, sections)
}

fn inspect_marcxml(root: Node<'_, '_>) -> (String, Vec<KeyValue>, Vec<TableSection>) {
    let mut rows = Vec::new();
    let mut first_title = None;
    for rec in root
        .descendants()
        .filter(|n| n.is_element() && n.tag_name().name() == "record")
        .take(MAX_ROWS)
    {
        let mut ctrl_id = String::new();
        let mut rec_title = String::new();
        let mut creator = String::new();
        let mut isbn = String::new();

        for cf in rec
            .children()
            .filter(|n| n.is_element() && n.tag_name().name() == "controlfield")
        {
            if cf.attribute("tag") == Some("001") {
                ctrl_id = collect_text(cf);
            }
        }
        for df in rec
            .children()
            .filter(|n| n.is_element() && n.tag_name().name() == "datafield")
        {
            match df.attribute("tag") {
                Some("245") => {
                    rec_title = join_subfields(df, &["a", "b"]);
                }
                Some("100" | "110" | "700") if creator.is_empty() => {
                    creator = join_subfields(df, &["a"]);
                }
                Some("020") if isbn.is_empty() => {
                    isbn = join_subfields(df, &["a"]);
                }
                _ => {}
            }
        }
        if first_title.is_none() && !rec_title.is_empty() {
            first_title = Some(rec_title.clone());
        }
        rows.push(vec![
            if ctrl_id.is_empty() {
                "-".into()
            } else {
                ctrl_id
            },
            if rec_title.is_empty() {
                "-".into()
            } else {
                truncate_chars(&rec_title, 80)
            },
            if creator.is_empty() {
                "-".into()
            } else {
                creator
            },
            if isbn.is_empty() { "-".into() } else { isbn },
        ]);
    }
    let title = match first_title.as_deref() {
        Some(t) => format!("MARCXML 書誌レコード（{t}）"),
        None => "MARCXML 書誌レコード".to_owned(),
    };
    let mut metadata = vec![KeyValue {
        label: "規格".into(),
        value: "MARC 21 XML (MARCXML)".into(),
    }];
    push_kv(&mut metadata, "レコード数", Some(rows.len().to_string()));
    if let Some(leader) = child_text(root, "leader").or_else(|| {
        root.descendants()
            .find(|n| n.is_element() && n.tag_name().name() == "leader")
            .and_then(|n| n.text())
    }) {
        push_kv(
            &mut metadata,
            "リーダー (Leader)",
            Some(leader.trim().to_owned()),
        );
    }

    let mut sections = Vec::new();
    if !rows.is_empty() {
        sections.push(TableSection {
            title: "MARCXML 書誌一覧".into(),
            headers: vec![
                "制御番号 (001)".into(),
                "書名 (245)".into(),
                "著者 (100/700)".into(),
                "ISBN (020)".into(),
            ],
            rows,
        });
    }
    (title, metadata, sections)
}

fn join_subfields(df: Node<'_, '_>, codes: &[&str]) -> String {
    let mut parts = Vec::new();
    for sf in df
        .children()
        .filter(|n| n.is_element() && n.tag_name().name() == "subfield")
    {
        if let Some(code) = sf.attribute("code")
            && codes.contains(&code)
        {
            let txt = collect_text(sf);
            if !txt.is_empty() {
                parts.push(txt);
            }
        }
    }
    parts.join(" ")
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
    fn detects_and_inspects_mets_and_premis() {
        let mets = r#"<?xml version="1.0" encoding="UTF-8"?>
<mets:mets xmlns:mets="http://www.loc.gov/METS/" xmlns:xlink="http://www.w3.org/1999/xlink" OBJID="NDL-2026-001" LABEL="令和8年度公文書保存パッケージ">
  <mets:metsHdr CREATEDATE="2026-12-01T00:00:00Z">
    <mets:agent ROLE="CREATOR"><mets:name>国立公文書館</mets:name></mets:agent>
  </mets:metsHdr>
  <mets:fileSec>
    <mets:fileGrp USE="ARCHIVE">
      <mets:file ID="F1" MIMETYPE="application/pdf" SIZE="102400" CHECKSUMTYPE="SHA-256" CHECKSUM="abcdef0123456789">
        <mets:FLocat LOCTYPE="URL" xlink:href="files/doc001.pdf"/>
      </mets:file>
    </mets:fileGrp>
  </mets:fileSec>
</mets:mets>"#.as_bytes();
        assert!(is_digital_archive_xml(mets));
        let doc = inspect(mets).expect("inspect mets");
        assert_eq!(doc.kind, DocKind::DigitalArchiveXml);
        assert!(doc.title.contains("令和8年度公文書保存パッケージ"));
        assert_eq!(doc.sections[0].rows[0][0], "F1");

        let premis = r#"<?xml version="1.0" encoding="UTF-8"?>
<premis xmlns="http://www.loc.gov/premis/v3" version="3.0">
  <object>
    <objectIdentifier><objectIdentifierValue>OBJ-001</objectIdentifierValue></objectIdentifier>
    <objectCharacteristics>
      <fixity><messageDigestAlgorithm>SHA-256</messageDigestAlgorithm><messageDigest>deadbeef1234</messageDigest></fixity>
      <format><formatDesignation><formatName>PDF/A-2b</formatName></formatDesignation></format>
    </objectCharacteristics>
    <originalName>kanpo-2026.pdf</originalName>
  </object>
  <event>
    <eventIdentifier><eventIdentifierValue>EV-001</eventIdentifierValue></eventIdentifier>
    <eventType>fixity check</eventType>
    <eventDateTime>2026-12-28T00:00:00Z</eventDateTime>
    <eventOutcomeInformation><eventOutcome>pass</eventOutcome></eventOutcomeInformation>
  </event>
</premis>"#.as_bytes();
        assert!(is_digital_archive_xml(premis));
        let pdoc = inspect(premis).expect("inspect premis");
        assert_eq!(pdoc.sections.len(), 2);
        assert_eq!(pdoc.sections[0].rows[0][1], "kanpo-2026.pdf");
    }
}
