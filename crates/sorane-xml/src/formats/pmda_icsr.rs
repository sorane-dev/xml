// SPDX-License-Identifier: MIT OR Apache-2.0

//! Reader for ICH E2B(R3) / PMDA Individual Case Safety Report (ICSR) XML
//! (医薬品・治験 副作用等報告 / 個別症例安全性報告 HL7 v3 XML).

use roxmltree::Node;

use crate::{
    error::GovXmlError,
    ir::{DocKind, FieldEntry, GovDocument, KeyValue, TableSection},
    xml_util::{
        DEFAULT_MAX_FIELDS, ParsedXml, PreparedXml, collect_text, looks_like_xml, sniff_head,
    },
};

/// Return true if bytes represent an ICH E2B(R3) / PMDA ICSR XML document.
pub fn is_pmda_icsr_xml(data: &[u8]) -> bool {
    if !looks_like_xml(data) {
        return false;
    }
    let head = sniff_head(data, 4096);
    head.contains("urn:hl7-org:v3")
        && (head.contains("<MCCI_IN200100UV01")
            || head.contains("<PORR_IN049016UV")
            || head.contains("PORR_MT049016UV")
            || head.contains("MCCI_IN200101UV01"))
}

/// Inspect an ICH E2B(R3) / PMDA ICSR XML document into a [`GovDocument`].
pub fn inspect(data: &[u8]) -> Result<GovDocument, GovXmlError> {
    let prepared = PreparedXml::from_bytes(data)?;
    let parsed = prepared.parse(data)?;
    inspect_parsed(&parsed)
}

/// Inspect a pre-parsed ICH E2B(R3) / PMDA ICSR XML document.
pub(crate) fn inspect_parsed(parsed: &ParsedXml<'_>) -> Result<GovDocument, GovXmlError> {
    let root = parsed.root();
    let stylesheet_href = parsed.stylesheet_href.map(str::to_owned);
    let signatures = parsed.signatures();

    let batch_id = find_attr_by_tag_chain(root, &["id"], "extension");
    let creation_time = find_attr_by_tag_chain(root, &["creationTime"], "value");
    let report_id = find_icsr_report_id(root);
    let sender_org = find_sender_name(root);
    let receiver_org = find_receiver_name(root);
    let report_count = root
        .descendants()
        .filter(|n| n.is_element() && n.tag_name().name() == "PORR_IN049016UV")
        .count()
        .max(usize::from(root.tag_name().name() == "PORR_IN049016UV"));

    let is_pmda = parsed.text.contains("2.16.840.1.113883.3.989.5.1.1")
        || parsed.text.contains("PMDA")
        || parsed.text.contains("1.2.392.");

    let base_title = if is_pmda {
        "PMDA 個別症例安全性報告 (ICH E2B(R3) ICSR)"
    } else {
        "ICH E2B(R3) 個別症例安全性報告 (ICSR)"
    };
    let title = match report_id.as_deref().or(batch_id.as_deref()) {
        Some(id) => format!("{base_title} — {id}"),
        None => base_title.to_owned(),
    };

    let mut metadata = Vec::new();
    if let Some(id) = report_id {
        metadata.push(KeyValue {
            label: "安全性報告識別子 (C.1.1)".into(),
            value: id,
        });
    }
    if let Some(bid) = batch_id {
        metadata.push(KeyValue {
            label: "バッチ識別子 (N.1.2)".into(),
            value: bid,
        });
    }
    if let Some(ct) = creation_time {
        metadata.push(KeyValue {
            label: "作成日時 (N.1.5 / C.1.2)".into(),
            value: ct,
        });
    }
    if let Some(sender) = sender_org {
        metadata.push(KeyValue {
            label: "送信者".into(),
            value: sender,
        });
    }
    if let Some(receiver) = receiver_org {
        metadata.push(KeyValue {
            label: "受信者".into(),
            value: receiver,
        });
    }
    metadata.push(KeyValue {
        label: "症例メッセージ数".into(),
        value: report_count.to_string(),
    });

    let mut sections = Vec::new();
    collect_reactions_table(root, &mut sections);
    collect_drugs_table(root, &mut sections);

    let mut fields = Vec::new();
    collect_leaf_fields(root, "", &mut fields, DEFAULT_MAX_FIELDS);

    Ok(GovDocument {
        kind: DocKind::PmdaIcsr,
        format_id: Some("pmda-icsr".into()),
        title,
        root_element: root.tag_name().name().to_owned(),
        namespace: root.tag_name().namespace().map(str::to_owned),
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

fn find_attr_by_tag_chain(root: Node<'_, '_>, tags: &[&str], attr: &str) -> Option<String> {
    for node in root.descendants().filter(|n| n.is_element()) {
        if tags.contains(&node.tag_name().name())
            && let Some(val) = node.attribute(attr)
            && !val.trim().is_empty()
        {
            return Some(val.trim().to_owned());
        }
    }
    None
}

fn find_icsr_report_id(root: Node<'_, '_>) -> Option<String> {
    for node in root
        .descendants()
        .filter(|n| n.is_element() && n.tag_name().name() == "investigationEvent")
    {
        for child in node
            .children()
            .filter(|n| n.is_element() && n.tag_name().name() == "id")
        {
            if let Some(ext) = child.attribute("extension")
                && !ext.trim().is_empty()
            {
                return Some(ext.trim().to_owned());
            }
        }
    }
    None
}

fn find_sender_name(root: Node<'_, '_>) -> Option<String> {
    for node in root
        .descendants()
        .filter(|n| n.is_element() && n.tag_name().name() == "sender")
    {
        if let Some(name_node) = node
            .descendants()
            .find(|n| n.is_element() && n.tag_name().name() == "name")
        {
            let name = collect_text(name_node);
            if !name.is_empty() {
                return Some(name);
            }
        }
        if let Some(ext) = node
            .descendants()
            .find(|n| n.is_element() && n.tag_name().name() == "id")
            .and_then(|n| n.attribute("extension"))
            && !ext.trim().is_empty()
        {
            return Some(ext.trim().to_owned());
        }
    }
    None
}

fn find_receiver_name(root: Node<'_, '_>) -> Option<String> {
    for node in root
        .descendants()
        .filter(|n| n.is_element() && n.tag_name().name() == "receiver")
    {
        if let Some(name_node) = node
            .descendants()
            .find(|n| n.is_element() && n.tag_name().name() == "name")
        {
            let name = collect_text(name_node);
            if !name.is_empty() {
                return Some(name);
            }
        }
        if let Some(ext) = node
            .descendants()
            .find(|n| n.is_element() && n.tag_name().name() == "id")
            .and_then(|n| n.attribute("extension"))
            && !ext.trim().is_empty()
        {
            return Some(ext.trim().to_owned());
        }
    }
    None
}

fn collect_reactions_table(root: Node<'_, '_>, sections: &mut Vec<TableSection>) {
    let mut rows = Vec::new();
    for obs in root
        .descendants()
        .filter(|n| n.is_element() && n.tag_name().name() == "observation")
    {
        let is_reaction = obs.children().any(|c| {
            c.is_element() && c.tag_name().name() == "code" && c.attribute("code") == Some("29")
        });
        if !is_reaction {
            continue;
        }
        let val_node = obs
            .children()
            .find(|c| c.is_element() && c.tag_name().name() == "value");
        let meddra_code = val_node
            .and_then(|v| v.attribute("code"))
            .unwrap_or_default()
            .to_owned();
        let meddra_ver = val_node
            .and_then(|v| v.attribute("codeSystemVersion"))
            .unwrap_or_default()
            .to_owned();
        let original_text = val_node
            .and_then(|v| {
                v.children()
                    .find(|c| c.is_element() && c.tag_name().name() == "originalText")
            })
            .map(collect_text)
            .unwrap_or_default();
        let onset = obs
            .descendants()
            .find(|c| c.is_element() && c.tag_name().name() == "low")
            .and_then(|n| n.attribute("value"))
            .unwrap_or_default()
            .to_owned();
        if !meddra_code.is_empty() || !original_text.is_empty() {
            rows.push(vec![original_text, meddra_code, meddra_ver, onset]);
        }
    }
    if !rows.is_empty() {
        sections.push(TableSection {
            title: "副作用 / 有害事象 (Section E)".into(),
            headers: vec![
                "報告された事象名".into(),
                "MedDRA コード".into(),
                "MedDRA Ver".into(),
                "発現日".into(),
            ],
            rows,
        });
    }
}

fn collect_drugs_table(root: Node<'_, '_>, sections: &mut Vec<TableSection>) {
    let mut rows = Vec::new();
    for kind_node in root
        .descendants()
        .filter(|n| n.is_element() && n.tag_name().name() == "kindOfProduct")
    {
        let name = kind_node
            .descendants()
            .find(|n| n.is_element() && n.tag_name().name() == "name")
            .map(collect_text)
            .unwrap_or_default();
        let code = kind_node
            .children()
            .find(|n| n.is_element() && n.tag_name().name() == "code")
            .and_then(|n| n.attribute("code"))
            .unwrap_or_default()
            .to_owned();
        if !name.is_empty() || !code.is_empty() {
            rows.push(vec![name, code]);
        }
    }
    if !rows.is_empty() {
        sections.push(TableSection {
            title: "被疑薬 / 併用薬 (Section G)".into(),
            headers: vec!["医薬品名".into(), "医薬品コード".into()],
            rows,
        });
    }
}

fn collect_leaf_fields(
    node: Node<'_, '_>,
    prefix: &str,
    fields: &mut Vec<FieldEntry>,
    max_fields: usize,
) {
    if fields.len() >= max_fields {
        return;
    }
    for child in node.children().filter(|n| n.is_element()) {
        if fields.len() >= max_fields {
            break;
        }
        let name = child.tag_name().name();
        if name == "Signature" {
            continue;
        }
        let path = if prefix.is_empty() {
            name.to_owned()
        } else {
            format!("{prefix}/{name}")
        };
        let has_elem_children = child.children().any(|c| c.is_element());
        if has_elem_children {
            collect_leaf_fields(child, &path, fields, max_fields);
        } else {
            let val = collect_text(child);
            if !val.is_empty() {
                fields.push(FieldEntry::new(path, val));
            } else if let Some(attr_val) = child
                .attribute("value")
                .or_else(|| child.attribute("extension"))
            {
                let trimmed = attr_val.trim();
                if !trimmed.is_empty() {
                    fields.push(FieldEntry::new(path, trimmed));
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_and_inspects_pmda_e2b_r3_icsr() {
        let xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<MCCI_IN200100UV01 xmlns="urn:hl7-org:v3" ITSVersion="XML_1.0">
  <id root="2.16.840.1.113883.3.989.2.1.3.22" extension="BATCH-2026-0001"/>
  <creationTime value="20261201103000+0900"/>
  <PORR_IN049016UV>
    <controlActProcess>
      <subject>
        <investigationEvent>
          <id root="2.16.840.1.113883.3.989.2.1.3.1" extension="JP-SORANE-2026-001"/>
          <component>
            <adverseEventAssessment>
              <subject1>
                <primaryRole>
                  <subjectOf2>
                    <observation>
                      <code code="29" codeSystem="2.16.840.1.113883.3.989.2.1.1.19"/>
                      <effectiveTime><low value="20261128"/></effectiveTime>
                      <value code="10019211" codeSystem="2.16.840.1.113883.6.163" codeSystemVersion="27.1">
                        <originalText>肝機能異常</originalText>
                      </value>
                    </observation>
                  </subjectOf2>
                </primaryRole>
              </subject1>
            </adverseEventAssessment>
          </component>
          <subjectOf>
            <substanceAdministration>
              <consumable>
                <instanceOfKind>
                  <kindOfProduct>
                    <code code="YJ-1234567"/>
                    <name>ソラネ錠10mg</name>
                  </kindOfProduct>
                </instanceOfKind>
              </consumable>
            </substanceAdministration>
          </subjectOf>
        </investigationEvent>
      </subject>
    </controlActProcess>
  </PORR_IN049016UV>
</MCCI_IN200100UV01>"#
        .as_bytes();

        assert!(is_pmda_icsr_xml(xml));
        let doc = inspect(xml).expect("inspect e2b r3");
        assert_eq!(doc.kind, DocKind::PmdaIcsr);
        assert!(doc.title.contains("JP-SORANE-2026-001"));
        assert_eq!(doc.sections.len(), 2);
        assert_eq!(doc.sections[0].rows[0][0], "肝機能異常");
        assert_eq!(doc.sections[1].rows[0][0], "ソラネ錠10mg");
    }
}
