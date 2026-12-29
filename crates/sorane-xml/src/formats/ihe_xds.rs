// SPDX-License-Identifier: MIT OR Apache-2.0

//! Reader for IHE XDS.b / ebXML Registry Information Model (RegRep 3.0) clinical document
//! sharing metadata XML (地域医療連携ネットワーク・厚労省標準規格 IHE XDS.b メタデータ).

use roxmltree::Node;

use crate::{
    error::GovXmlError,
    ir::{DocKind, GovDocument, KeyValue, TableSection},
    xml_util::{
        DEFAULT_MAX_FIELDS, ParsedXml, PreparedXml, collect_leaf_fields, collect_text,
        first_descendant_text, looks_like_xml, sniff_head,
    },
};

const MAX_ROWS: usize = 200;

/// Return true if bytes represent an IHE XDS.b / ebXML RegRep 3.0 metadata XML document.
pub fn is_ihe_xds_xml(data: &[u8]) -> bool {
    if !looks_like_xml(data) {
        return false;
    }
    let head = sniff_head(data, 4096);
    head.contains("urn:oasis:names:tc:ebxml-regrep:xsd:rim")
        || head.contains("urn:oasis:names:tc:ebxml-regrep:xsd:lcm")
        || head.contains("urn:oasis:names:tc:ebxml-regrep:xsd:query")
        || head.contains("urn:ihe:iti:xds-b:")
        || (head.contains("<SubmitObjectsRequest") && head.contains("RegistryObjectList"))
        || (head.contains("<RegistryObjectList") && head.contains("ExtrinsicObject"))
}

/// Inspect an IHE XDS.b / ebXML RegRep metadata XML into a [`GovDocument`].
pub fn inspect(data: &[u8]) -> Result<GovDocument, GovXmlError> {
    let prepared = PreparedXml::from_bytes(data)?;
    let parsed = prepared.parse(data)?;
    inspect_parsed(&parsed)
}

/// Inspect a pre-parsed IHE XDS.b metadata XML document.
pub(crate) fn inspect_parsed(parsed: &ParsedXml<'_>) -> Result<GovDocument, GovXmlError> {
    let root = parsed.root();
    let root_name = root.tag_name().name();
    let namespace = root.tag_name().namespace().map(str::to_owned);
    let stylesheet_href = parsed.stylesheet_href.map(str::to_owned);
    let signatures = parsed.signatures();

    let sub_pkg = root
        .descendants()
        .find(|n| n.is_element() && n.tag_name().name() == "RegistryPackage");
    let sub_title = sub_pkg.and_then(extract_rim_name);
    let title = match sub_title.as_deref() {
        Some(t) => format!("IHE XDS.b 医療文書連携メタデータ XML（{t}）"),
        None => "IHE XDS.b 医療文書連携メタデータ XML (ebXML RegRep)".to_owned(),
    };

    let mut metadata = vec![KeyValue {
        label: "規格".into(),
        value: "IHE XDS.b / OASIS ebXML RegRep 3.0".into(),
    }];
    if let Some(pkg) = sub_pkg {
        push_kv(&mut metadata, "提出セット名", sub_title);
        push_kv(
            &mut metadata,
            "提出日時 (submissionTime)",
            slot_value(pkg, "submissionTime"),
        );
        push_kv(
            &mut metadata,
            "提出元ID (sourceId)",
            external_id_value(pkg, "sourceId"),
        );
        push_kv(
            &mut metadata,
            "提出セット固有ID (uniqueId)",
            external_id_value(pkg, "uniqueId"),
        );
        push_kv(
            &mut metadata,
            "患者ID (patientId)",
            external_id_value(pkg, "patientId"),
        );
    }

    let mut sections = Vec::new();
    let mut doc_rows = Vec::new();
    for eo in root
        .descendants()
        .filter(|n| n.is_element() && n.tag_name().name() == "ExtrinsicObject")
        .take(MAX_ROWS)
    {
        let doc_id = external_id_value(eo, "uniqueId")
            .or_else(|| eo.attribute("id").map(str::to_owned))
            .unwrap_or_else(|| "-".into());
        let name = extract_rim_name(eo).unwrap_or_else(|| "-".into());
        let mime = eo.attribute("mimeType").unwrap_or("-").to_owned();
        let created = slot_value(eo, "creationTime").unwrap_or_else(|| "-".into());
        let size = slot_value(eo, "size").unwrap_or_else(|| "-".into());
        let hash = slot_value(eo, "hash").unwrap_or_else(|| "-".into());
        doc_rows.push(vec![doc_id, name, mime, created, size, hash]);
    }
    if !doc_rows.is_empty() {
        push_kv(
            &mut metadata,
            "登録文書数",
            Some(doc_rows.len().to_string()),
        );
        sections.push(TableSection {
            title: "共有医療文書エントリ一覧 (ExtrinsicObject)".into(),
            headers: vec![
                "文書固有ID".into(),
                "文書タイトル".into(),
                "MIME 型".into(),
                "作成日時".into(),
                "サイズ".into(),
                "ハッシュ".into(),
            ],
            rows: doc_rows,
        });
    }

    let fields = collect_leaf_fields(root, DEFAULT_MAX_FIELDS, false);

    Ok(GovDocument {
        kind: DocKind::IheXdsMetadata,
        format_id: Some("ihe-xds-metadata".into()),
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

fn extract_rim_name(node: Node<'_, '_>) -> Option<String> {
    let name_el = node
        .children()
        .find(|n| n.is_element() && n.tag_name().name() == "Name")?;
    name_el
        .descendants()
        .find(|n| n.is_element() && n.tag_name().name() == "LocalizedString")
        .and_then(|ls| ls.attribute("value").map(str::to_owned))
        .or_else(|| {
            let t = collect_text(name_el);
            (!t.is_empty()).then_some(t)
        })
}

fn slot_value(node: Node<'_, '_>, slot_name: &str) -> Option<String> {
    node.children()
        .find(|n| {
            n.is_element()
                && n.tag_name().name() == "Slot"
                && n.attribute("name") == Some(slot_name)
        })
        .and_then(|slot| first_descendant_text(slot, &["Value"]))
}

fn external_id_value(node: Node<'_, '_>, hint: &str) -> Option<String> {
    let lower_hint = hint.to_ascii_lowercase();
    for ext in node
        .children()
        .filter(|n| n.is_element() && n.tag_name().name() == "ExternalIdentifier")
    {
        let label = extract_rim_name(ext)
            .unwrap_or_default()
            .to_ascii_lowercase();
        let scheme = ext
            .attribute("identificationScheme")
            .unwrap_or("")
            .to_ascii_lowercase();
        let matched = label.contains(&lower_hint)
            || (lower_hint == "uniqueid"
                && (scheme.contains("2e82c1f6") || scheme.contains("96fdda7c")))
            || (lower_hint == "patientid"
                && (scheme.contains("58a6f841") || scheme.contains("6b5aea1a")))
            || (lower_hint == "sourceid" && scheme.contains("554ac39e"));
        if matched
            && let Some(v) = ext
                .attribute("value")
                .map(str::to_owned)
                .filter(|s| !s.is_empty())
        {
            return Some(v);
        }
    }
    None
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
    fn detects_and_inspects_ihe_xds_submit_objects_request() {
        let xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<lcm:SubmitObjectsRequest xmlns:lcm="urn:oasis:names:tc:ebxml-regrep:xsd:lcm:3.0"
                          xmlns:rim="urn:oasis:names:tc:ebxml-regrep:xsd:rim:3.0">
  <rim:RegistryObjectList>
    <rim:RegistryPackage id="SS01">
      <rim:Slot name="submissionTime"><rim:ValueList><rim:Value>20261228103000</rim:Value></rim:ValueList></rim:Slot>
      <rim:Name><rim:LocalizedString value="紹介状提出セット"/></rim:Name>
      <rim:ExternalIdentifier identificationScheme="urn:uuid:96fdda7c-d067-4183-912e-bf5ee74998a8" value="1.2.392.200119.1.1"/>
    </rim:RegistryPackage>
    <rim:ExtrinsicObject id="Doc01" mimeType="text/xml">
      <rim:Slot name="creationTime"><rim:ValueList><rim:Value>20261228100000</rim:Value></rim:ValueList></rim:Slot>
      <rim:Slot name="size"><rim:ValueList><rim:Value>14280</rim:Value></rim:ValueList></rim:Slot>
      <rim:Name><rim:LocalizedString value="診療情報提供書 (HL7 CDA)"/></rim:Name>
      <rim:ExternalIdentifier identificationScheme="urn:uuid:2e82c1f6-a085-4c72-9da3-8640a32e42ab" value="1.2.392.200119.4.1001"/>
    </rim:ExtrinsicObject>
  </rim:RegistryObjectList>
</lcm:SubmitObjectsRequest>"#
            .as_bytes();

        assert!(is_ihe_xds_xml(xml));
        let doc = inspect(xml).expect("inspect xds");
        assert_eq!(doc.kind, DocKind::IheXdsMetadata);
        assert!(doc.title.contains("紹介状提出セット"));
        assert_eq!(doc.sections[0].rows[0][0], "1.2.392.200119.4.1001");
    }
}
