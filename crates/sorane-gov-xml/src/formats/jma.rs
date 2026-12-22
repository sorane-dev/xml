// SPDX-License-Identifier: MIT OR Apache-2.0

//! Reader for JMA disaster prevention XML and L-Alert / Public Information Commons EDXL XML.

use crate::{
    error::GovXmlError,
    ir::{DocKind, GovDocument, KeyValue, TableSection},
    xml_util::{
        DEFAULT_MAX_FIELDS, ParsedXml, PreparedXml, child_by_local, child_text,
        first_descendant_text, looks_like_xml, sniff_head,
    },
};

const JMA_NS_PREFIX: &str = "http://xml.kishou.go.jp/jmaxml1/";
const EDXL_NS: &str = "urn:oasis:names:tc:emergency:EDXL:DE:1.0";
const COMMONS_NS_PREFIX: &str = "http://xml.public-commons.jp/";

/// Return true if bytes represent a JMA Disaster Prevention Information XML document.
pub fn is_jma_xml(data: &[u8]) -> bool {
    if !looks_like_xml(data) {
        return false;
    }
    sniff_head(data, 4096).contains(JMA_NS_PREFIX)
}

/// Return true if bytes represent an L-Alert / Public Information Commons EDXL XML document.
pub fn is_l_alert_xml(data: &[u8]) -> bool {
    if !looks_like_xml(data) {
        return false;
    }
    let head = sniff_head(data, 4096);
    head.contains(EDXL_NS) || head.contains(COMMONS_NS_PREFIX)
}

/// Inspect a JMA or L-Alert XML document into a [`GovDocument`].
pub fn inspect(data: &[u8]) -> Result<GovDocument, GovXmlError> {
    let prepared = PreparedXml::from_bytes(data)?;
    let parsed = prepared.parse(data)?;
    inspect_parsed(&parsed)
}

/// Inspect a pre-parsed JMA or L-Alert XML document.
pub(crate) fn inspect_parsed(parsed: &ParsedXml<'_>) -> Result<GovDocument, GovXmlError> {
    let root = parsed.root();
    let signatures = parsed.signatures();

    if is_jma_xml(parsed.bytes) {
        let control = child_by_local(root, "Control");
        let head = child_by_local(root, "Head");

        let title = control
            .and_then(|c| child_text(c, "Title"))
            .or_else(|| head.and_then(|h| child_text(h, "Title")))
            .unwrap_or("気象庁防災情報 XML")
            .to_owned();

        let mut metadata = Vec::new();
        if let Some(c) = control {
            for (tag, label) in [
                ("DateTime", "発表日時"),
                ("Status", "運用種別"),
                ("PublishingOffice", "発表官署"),
            ] {
                if let Some(v) = child_text(c, tag) {
                    metadata.push(KeyValue {
                        label: label.into(),
                        value: v.to_owned(),
                    });
                }
            }
        }
        if let Some(h) = head {
            if let Some(v) = child_text(h, "ReportDateTime") {
                metadata.push(KeyValue {
                    label: "報告日時".into(),
                    value: v.to_owned(),
                });
            }
            if let Some(v) = first_descendant_text(h, &["Text"]) {
                metadata.push(KeyValue {
                    label: "見出し".into(),
                    value: v,
                });
            }
        }

        let mut area_rows = Vec::new();
        for item in root
            .descendants()
            .filter(|n| n.is_element() && n.tag_name().name() == "Item")
        {
            if area_rows.len() >= DEFAULT_MAX_FIELDS {
                break;
            }
            let kind_name = child_by_local(item, "Kind")
                .and_then(|k| child_text(k, "Name"))
                .unwrap_or("-");
            let area_name = first_descendant_text(item, &["Name"]).unwrap_or_else(|| "-".into());
            if kind_name != "-" || area_name != "-" {
                area_rows.push(vec![area_name, kind_name.to_owned()]);
            }
        }

        let mut sections = Vec::new();
        if !area_rows.is_empty() {
            sections.push(TableSection {
                title: "対象区域・警報等".into(),
                headers: vec!["名称".into(), "種別".into()],
                rows: area_rows,
            });
        }

        Ok(GovDocument {
            kind: DocKind::JmaDisaster,
            format_id: Some("jma-disaster".into()),
            title,
            root_element: root.tag_name().name().to_owned(),
            namespace: root.default_namespace().map(str::to_owned),
            stylesheet_href: None,
            metadata,
            sections,
            fields: Vec::new(),
            signatures,
            package_entries: Vec::new(),
            preview_svg: None,
            diagnostics: Vec::new(),
        })
    } else {
        let title = first_descendant_text(root, &["Title", "Headline", "EventName"])
            .unwrap_or_else(|| "Lアラート / 公共情報コモンズ".into());
        let mut metadata = Vec::new();
        for (tag, label) in [
            ("distributionID", "配信ID"),
            ("senderID", "発信元ID"),
            ("dateTimeSent", "配信日時"),
            ("distributionStatus", "ステータス"),
            ("distributionType", "種別"),
        ] {
            if let Some(v) = first_descendant_text(root, &[tag]) {
                metadata.push(KeyValue {
                    label: label.into(),
                    value: v,
                });
            }
        }
        Ok(GovDocument {
            kind: DocKind::LAlertCommons,
            format_id: Some("l-alert-commons".into()),
            title,
            root_element: root.tag_name().name().to_owned(),
            namespace: root.default_namespace().map(str::to_owned),
            stylesheet_href: None,
            metadata,
            sections: Vec::new(),
            fields: Vec::new(),
            signatures,
            package_entries: Vec::new(),
            preview_svg: None,
            diagnostics: Vec::new(),
        })
    }
}
