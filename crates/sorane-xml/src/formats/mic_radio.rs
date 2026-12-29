// SPDX-License-Identifier: MIT OR Apache-2.0

//! Reader for MIC (総務省) Radio Use Portal Web-API & Electronic Application XML:
//! - 無線局等情報検索 Web-API XML (`<musenInformation>`, `<musen>`, `<listInfo>`, `<detailInfo>`)
//! - 電波利用電子申請 無線局情報 XML (`<無線局情報>`, `<無線局事項書>`, `<工事設計書>`)

use crate::{
    error::GovXmlError,
    ir::{DocKind, GovDocument, KeyValue, TableSection},
    xml_util::{
        DEFAULT_MAX_FIELDS, ParsedXml, PreparedXml, collect_leaf_fields, first_descendant_text,
        looks_like_xml, sniff_head,
    },
};

const MAX_ROWS: usize = 200;

const MIC_RADIO_MARKERS: &[&str] = &[
    "tele.soumu.go.jp",
    "denpa.soumu.go.jp",
    "<musenInformation",
    "<無線局情報",
    "<無線局事項書",
    "<工事設計書",
    "<無線局免許状",
];

/// Return true if bytes represent a MIC Radio Use Web-API or radio station license XML.
pub fn is_mic_radio_xml(data: &[u8]) -> bool {
    if !looks_like_xml(data) {
        return false;
    }
    let head = sniff_head(data, 4096);
    if MIC_RADIO_MARKERS.iter().any(|m| head.contains(m)) {
        return true;
    }
    head.contains("<musen")
        && (head.contains("<listInfo")
            || head.contains("<detailInfo")
            || head.contains("<callSign")
            || head.contains("<identificationSignals"))
}

/// Inspect a MIC radio station license or Web-API XML into a [`GovDocument`].
pub fn inspect(data: &[u8]) -> Result<GovDocument, GovXmlError> {
    let prepared = PreparedXml::from_bytes(data)?;
    let parsed = prepared.parse(data)?;
    inspect_parsed(&parsed)
}

/// Inspect a pre-parsed MIC radio station XML document.
pub(crate) fn inspect_parsed(parsed: &ParsedXml<'_>) -> Result<GovDocument, GovXmlError> {
    let root = parsed.root();
    let root_name = root.tag_name().name();
    let namespace = root.tag_name().namespace().map(str::to_owned);
    let stylesheet_href = parsed.stylesheet_href.map(str::to_owned);
    let signatures = parsed.signatures();

    let is_webapi = root_name == "musenInformation"
        || root
            .descendants()
            .any(|n| n.is_element() && matches!(n.tag_name().name(), "musen" | "detailInfo"));

    let station_name = first_descendant_text(
        root,
        &[
            "name",
            "免許人名称",
            "申請者氏名又は名称",
            "無線局の種別",
            "radioStationPurpose",
        ],
    );
    let call_sign = first_descendant_text(
        root,
        &["identificationSignals", "callSign", "呼出符号", "識別信号"],
    );
    let base_label = if is_webapi {
        "総務省 電波利用 Web-API 無線局等情報 XML"
    } else {
        "総務省 電波利用電子申請 無線局情報 XML"
    };
    let title = match (call_sign.as_deref(), station_name.as_deref()) {
        (Some(cs), _) => format!("{base_label}（{cs}）"),
        (None, Some(name)) => format!("{base_label}（{name}）"),
        (None, None) => base_label.to_owned(),
    };

    let mut metadata = Vec::new();
    for (tags, label) in [
        (
            &["lastUpdateDate", "更新年月日", "作成年月日"][..],
            "更新・作成日",
        ),
        (&["totalCount", "件数"][..], "該当件数"),
        (
            &["name", "免許人名称", "申請者氏名又は名称"][..],
            "免許人・申請者",
        ),
        (
            &["identificationSignals", "callSign", "呼出符号", "識別信号"][..],
            "識別信号 / 呼出符号",
        ),
        (&["licenseNumber", "免許番号"][..], "免許番号"),
        (
            &["radioStationPurpose", "無線局の目的", "無線局の種別"][..],
            "無線局の種別・目的",
        ),
        (&["licenseDate", "免許の年月日"][..], "免許年月日"),
        (
            &["validTerms", "免許の有効期間", "有効期限"][..],
            "有効期間",
        ),
        (
            &[
                "radioEuipmentLocation",
                "radioEquipmentLocation",
                "無線設備の設置場所",
                "常置場所",
            ][..],
            "設置・常置場所",
        ),
        (
            &["radioSpec1", "電波の型式周波数及び空中線電力", "周波数"][..],
            "電波型式・周波数・出力",
        ),
    ] {
        if let Some(val) = first_descendant_text(root, tags) {
            metadata.push(KeyValue {
                label: label.into(),
                value: val,
            });
        }
    }

    let mut sections = Vec::new();
    let mut rows = Vec::new();
    for item in root
        .descendants()
        .filter(|n| {
            n.is_element()
                && matches!(
                    n.tag_name().name(),
                    "musen" | "detailInfo" | "無線局" | "装置情報" | "送信機"
                )
        })
        .take(MAX_ROWS)
    {
        if item.tag_name().name() == "musen"
            && item
                .children()
                .any(|c| c.is_element() && c.tag_name().name() == "detailInfo")
        {
            continue;
        }
        let cs = first_descendant_text(
            item,
            &[
                "identificationSignals",
                "callSign",
                "呼出符号",
                "識別信号",
                "装置番号",
            ],
        )
        .unwrap_or_else(|| "-".into());
        let licensee = first_descendant_text(item, &["name", "免許人名称", "電波の型式"])
            .unwrap_or_else(|| "-".into());
        let spec = first_descendant_text(
            item,
            &["radioSpec1", "周波数", "空中線電力", "radioStationPurpose"],
        )
        .unwrap_or_else(|| "-".into());
        let loc = first_descendant_text(
            item,
            &[
                "radioEuipmentLocation",
                "radioEquipmentLocation",
                "tdfkCd",
                "設置場所",
            ],
        )
        .unwrap_or_else(|| "-".into());
        let valid = first_descendant_text(item, &["validTerms", "licenseDate", "有効期限"])
            .unwrap_or_else(|| "-".into());
        if cs != "-" || licensee != "-" || spec != "-" {
            rows.push(vec![cs, licensee, spec, loc, valid]);
        }
    }
    if !rows.is_empty() {
        sections.push(TableSection {
            title: "無線局・設備一覧".into(),
            headers: vec![
                "呼出符号 / ID".into(),
                "免許人 / 電波型式".into(),
                "周波数・出力・種別".into(),
                "設置場所".into(),
                "免許日・有効期限".into(),
            ],
            rows,
        });
    }

    let fields = collect_leaf_fields(root, DEFAULT_MAX_FIELDS, false);

    Ok(GovDocument {
        kind: DocKind::MicRadioLicense,
        format_id: Some("mic-radio-license".into()),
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_and_inspects_mic_radio_webapi_xml() {
        let xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<musenInformation>
  <lastUpdateDate>2026-12-28</lastUpdateDate>
  <musen>
    <listInfo>
      <name>ソラネ防災無線局</name>
      <tdfkCd>東京都千代田区</tdfkCd>
    </listInfo>
    <detailInfo>
      <name>ソラネ防災無線局</name>
      <identificationSignals>JQ1SRN</identificationSignals>
      <licenseNumber>関第123456号</licenseNumber>
      <radioStationPurpose>防災行政用</radioStationPurpose>
      <radioSpec1>F3E 68.505MHz 10W</radioSpec1>
      <radioEquipmentLocation>東京都千代田区紀尾井町</radioEquipmentLocation>
      <validTerms>2031-11-30</validTerms>
    </detailInfo>
  </musen>
</musenInformation>"#
            .as_bytes();

        assert!(is_mic_radio_xml(xml));
        let doc = inspect(xml).expect("inspect mic radio");
        assert_eq!(doc.kind, DocKind::MicRadioLicense);
        assert!(doc.title.contains("JQ1SRN"));
        assert_eq!(doc.sections.len(), 1);
        assert_eq!(doc.sections[0].rows[0][0], "JQ1SRN");
    }
}
