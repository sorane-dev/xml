// SPDX-License-Identifier: MIT OR Apache-2.0

//! Reader for GLEIF Legal Entity Identifier (LEI) XML formats:
//! - LEI-CDF v2.1 / v3.1 (`<LEIData>` / `<LEIRecord>`, `http://www.gleif.org/data/schema/leidata/2016`)
//! - RR-CDF v1.1 / v2.1 (`<RelationshipData>` / `<RelationshipRecord>`, `http://www.gleif.org/data/schema/rrdata/2016`)
//! - Includes ISO 17442 mod-97 check-digit verification ([`verify_lei_code`]).

use roxmltree::Node;

use crate::{
    error::GovXmlError,
    ir::{DocKind, GovDocument, KeyValue, TableSection},
    xml_util::{
        DEFAULT_MAX_FIELDS, ParsedXml, PreparedXml, collect_leaf_fields, first_descendant_text,
        looks_like_xml, sniff_head,
    },
};

const MAX_ROWS: usize = 200;

/// Validate a 20-character ISO 17442 Legal Entity Identifier (LEI) using the ISO 7064 MOD 97-10 check.
pub fn verify_lei_code(raw: &str) -> bool {
    let s = raw.trim();
    if s.len() != 20 {
        return false;
    }
    let bytes = s.as_bytes();
    if !bytes[..18].iter().all(u8::is_ascii_alphanumeric)
        || !bytes[18..20].iter().all(u8::is_ascii_digit)
    {
        return false;
    }
    let mut rem: u32 = 0;
    for &b in bytes {
        let upper = b.to_ascii_uppercase();
        if upper.is_ascii_digit() {
            rem = (rem * 10 + u32::from(upper - b'0')) % 97;
        } else if upper.is_ascii_uppercase() {
            let val = u32::from(upper - b'A') + 10;
            rem = (rem * 100 + val) % 97;
        } else {
            return false;
        }
    }
    rem == 1
}

/// Return true if bytes represent a GLEIF LEI-CDF or RR-CDF XML document.
pub fn is_gleif_lei_xml(data: &[u8]) -> bool {
    if !looks_like_xml(data) {
        return false;
    }
    let head = sniff_head(data, 4096);
    head.contains("gleif.org/data/schema/leidata")
        || head.contains("gleif.org/data/schema/rrdata")
        || head.contains("<LEIData")
        || head.contains(":LEIData")
        || (head.contains("<RelationshipData") && head.contains("RelationshipRecord"))
}

/// Inspect a GLEIF LEI-CDF or RR-CDF XML document into a [`GovDocument`].
pub fn inspect(data: &[u8]) -> Result<GovDocument, GovXmlError> {
    let prepared = PreparedXml::from_bytes(data)?;
    let parsed = prepared.parse(data)?;
    inspect_parsed(&parsed)
}

/// Inspect a pre-parsed GLEIF LEI-CDF or RR-CDF XML document.
pub(crate) fn inspect_parsed(parsed: &ParsedXml<'_>) -> Result<GovDocument, GovXmlError> {
    let root = parsed.root();
    let root_name = root.tag_name().name();
    let namespace = root.tag_name().namespace().map(str::to_owned);
    let stylesheet_href = parsed.stylesheet_href.map(str::to_owned);
    let signatures = parsed.signatures();

    let is_rr = root_name == "RelationshipData"
        || root
            .namespaces()
            .any(|ns| ns.uri().contains("gleif.org/data/schema/rrdata"));

    let (title, metadata, sections) = if is_rr {
        inspect_rr_cdf(root)
    } else {
        inspect_lei_cdf(root)
    };

    let fields = collect_leaf_fields(root, DEFAULT_MAX_FIELDS, false);

    Ok(GovDocument {
        kind: DocKind::GleifLeiXml,
        format_id: Some("gleif-lei-xml".into()),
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

fn inspect_lei_cdf(root: Node<'_, '_>) -> (String, Vec<KeyValue>, Vec<TableSection>) {
    let content_date = first_descendant_text(root, &["ContentDate"]);
    let originator = first_descendant_text(root, &["Originator"]);
    let record_count = first_descendant_text(root, &["RecordCount"]);

    let mut rows = Vec::new();
    let mut valid_count = 0usize;
    let mut invalid_count = 0usize;
    for rec in root
        .descendants()
        .filter(|n| n.is_element() && n.tag_name().name() == "LEIRecord")
        .take(MAX_ROWS)
    {
        let lei = first_descendant_text(rec, &["LEI"]).unwrap_or_else(|| "-".into());
        let check = if lei != "-" && verify_lei_code(&lei) {
            valid_count += 1;
            "正当 (ISO 17442)"
        } else if lei != "-" {
            invalid_count += 1;
            "チェックディジット不正"
        } else {
            "-"
        };
        let name = first_descendant_text(rec, &["LegalName"]).unwrap_or_else(|| "-".into());
        let jur = first_descendant_text(rec, &["LegalJurisdiction"]).unwrap_or_else(|| "-".into());
        let ent_status =
            first_descendant_text(rec, &["EntityStatus"]).unwrap_or_else(|| "-".into());
        let reg_status =
            first_descendant_text(rec, &["RegistrationStatus"]).unwrap_or_else(|| "-".into());
        rows.push(vec![lei, check.into(), name, jur, ent_status, reg_status]);
    }

    let title = format!("GLEIF LEI-CDF 国際取引主体識別子 XML（{} 件）", rows.len());
    let mut metadata = vec![KeyValue {
        label: "規格".into(),
        value: "GLEIF LEI-CDF (ISO 17442)".into(),
    }];
    push_kv(&mut metadata, "基準日時 (ContentDate)", content_date);
    push_kv(&mut metadata, "発行元 (Originator)", originator);
    push_kv(&mut metadata, "宣言件数 (RecordCount)", record_count);
    if valid_count > 0 || invalid_count > 0 {
        push_kv(
            &mut metadata,
            "LEI チェックディジット検証",
            Some(format!("正当 {valid_count} 件 / 不正 {invalid_count} 件")),
        );
    }

    let mut sections = Vec::new();
    if !rows.is_empty() {
        sections.push(TableSection {
            title: "LEI レコード一覧 (LEIRecord)".into(),
            headers: vec![
                "LEI コード".into(),
                "検証結果".into(),
                "正式法人名 (LegalName)".into(),
                "法域".into(),
                "法人状態".into(),
                "登録状態".into(),
            ],
            rows,
        });
    }
    (title, metadata, sections)
}

fn inspect_rr_cdf(root: Node<'_, '_>) -> (String, Vec<KeyValue>, Vec<TableSection>) {
    let content_date = first_descendant_text(root, &["ContentDate"]);
    let record_count = first_descendant_text(root, &["RecordCount"]);

    let mut rows = Vec::new();
    for rec in root
        .descendants()
        .filter(|n| n.is_element() && n.tag_name().name() == "RelationshipRecord")
        .take(MAX_ROWS)
    {
        let start = rec
            .descendants()
            .find(|n| n.is_element() && n.tag_name().name() == "StartNode")
            .and_then(|n| first_descendant_text(n, &["NodeID"]))
            .unwrap_or_else(|| "-".into());
        let end = rec
            .descendants()
            .find(|n| n.is_element() && n.tag_name().name() == "EndNode")
            .and_then(|n| first_descendant_text(n, &["NodeID"]))
            .unwrap_or_else(|| "-".into());
        let rel_type =
            first_descendant_text(rec, &["RelationshipType"]).unwrap_or_else(|| "-".into());
        let rel_status =
            first_descendant_text(rec, &["RelationshipStatus"]).unwrap_or_else(|| "-".into());
        rows.push(vec![start, rel_type, end, rel_status]);
    }

    let title = format!("GLEIF RR-CDF 親会社関係性データ XML（{} 件）", rows.len());
    let mut metadata = vec![KeyValue {
        label: "規格".into(),
        value: "GLEIF RR-CDF (Level 2 Relationship Record)".into(),
    }];
    push_kv(&mut metadata, "基準日時 (ContentDate)", content_date);
    push_kv(&mut metadata, "宣言件数 (RecordCount)", record_count);

    let mut sections = Vec::new();
    if !rows.is_empty() {
        sections.push(TableSection {
            title: "法人関係性レコード一覧 (RelationshipRecord)".into(),
            headers: vec![
                "子会社 LEI (StartNode)".into(),
                "関係種別".into(),
                "親会社 LEI (EndNode)".into(),
                "状態".into(),
            ],
            rows,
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
    fn validates_iso17442_lei_check_digits() {
        // GLEIF's own official LEI: 506700GE1G29325QX363
        assert!(verify_lei_code("506700GE1G29325QX363"));
        assert!(!verify_lei_code("506700GE1G29325QX364"));
        assert!(!verify_lei_code("SHORT"));
    }

    #[test]
    fn detects_and_inspects_gleif_lei_cdf() {
        let xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<lei:LEIData xmlns:lei="http://www.gleif.org/data/schema/leidata/2016">
  <lei:LEIHeader><lei:ContentDate>2026-12-28T00:00:00Z</lei:ContentDate><lei:RecordCount>1</lei:RecordCount></lei:LEIHeader>
  <lei:LEIRecords>
    <lei:LEIRecord>
      <lei:LEI>506700GE1G29325QX363</lei:LEI>
      <lei:Entity><lei:LegalName>Global Legal Entity Identifier Foundation</lei:LegalName><lei:LegalJurisdiction>CH</lei:LegalJurisdiction><lei:EntityStatus>ACTIVE</lei:EntityStatus></lei:Entity>
      <lei:Registration><lei:RegistrationStatus>ISSUED</lei:RegistrationStatus></lei:Registration>
    </lei:LEIRecord>
  </lei:LEIRecords>
</lei:LEIData>"#
            .as_bytes();
        assert!(is_gleif_lei_xml(xml));
        let doc = inspect(xml).expect("inspect lei");
        assert_eq!(doc.kind, DocKind::GleifLeiXml);
        assert!(doc.sections[0].rows[0][1].contains("正当"));
    }
}
