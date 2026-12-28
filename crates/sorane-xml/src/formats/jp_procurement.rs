// SPDX-License-Identifier: MIT OR Apache-2.0

//! Reader for Japanese Domestic Public Procurement & Electronic Bidding XML formats:
//! - Digital Agency Procurement Portal / GEPS (調達ポータル・政府電子調達システム XML)
//! - JACIC Electronic Bidding Core System (電子入札コアシステム: 入札書・工事費内訳書・競争参加資格確認申請書 XML)

use roxmltree::Node;

use crate::{
    error::GovXmlError,
    ir::{DocKind, GovDocument, KeyValue, TableSection},
    xml_util::{
        DEFAULT_MAX_FIELDS, ParsedXml, PreparedXml, child_text, collect_leaf_fields,
        first_descendant_text, format_yen_if_integer, looks_like_xml, sniff_head,
    },
};

const PROCUREMENT_MARKERS: &[&str] = &[
    "p-portal.go.jp",
    "geps.go.jp",
    "jacic.or.jp",
    "<ProcurementInfo",
    "<ProcurementNotice",
    "<AwardResult",
    "<BidNotice",
    "<WinningBid",
    "<CalsBid",
    "<調達案件情報",
    "<入札公告情報",
    "<落札結果情報",
    "<工事費内訳書",
    "<競争参加資格確認申請書",
    "<電子入札",
];

/// Return true if bytes represent a Japanese GEPS procurement or JACIC electronic bidding XML.
pub fn is_jp_procurement_xml(data: &[u8]) -> bool {
    if !looks_like_xml(data) {
        return false;
    }
    let head = sniff_head(data, 4096);
    if PROCUREMENT_MARKERS.iter().any(|m| head.contains(m)) {
        return true;
    }
    if head.contains("<入札書")
        && (head.contains("入札金額") || head.contains("工事名") || head.contains("調達案件"))
    {
        return true;
    }
    (head.contains("調達機関") || head.contains("発注機関"))
        && (head.contains("落札金額") || head.contains("予定価格") || head.contains("入札方式"))
}

/// Inspect a Japanese procurement or electronic bidding XML into a [`GovDocument`].
pub fn inspect(data: &[u8]) -> Result<GovDocument, GovXmlError> {
    let prepared = PreparedXml::from_bytes(data)?;
    let parsed = prepared.parse(data)?;
    inspect_parsed(&parsed)
}

/// Inspect a pre-parsed Japanese procurement or electronic bidding XML.
pub(crate) fn inspect_parsed(parsed: &ParsedXml<'_>) -> Result<GovDocument, GovXmlError> {
    let root = parsed.root();
    let stylesheet_href = parsed.stylesheet_href.map(str::to_owned);
    let signatures = parsed.signatures();

    let subtype = detect_subtype(root);
    let case_name = first_descendant_text(
        root,
        &[
            "ProcurementName",
            "ProjectName",
            "Subject",
            "調達案件名称",
            "件名",
            "工事名",
            "業務名",
        ],
    );
    let case_id = first_descendant_text(
        root,
        &[
            "ProcurementId",
            "CaseNumber",
            "NoticeId",
            "調達案件番号",
            "案件番号",
            "公告番号",
        ],
    );
    let agency = first_descendant_text(
        root,
        &[
            "ProcuringEntity",
            "ContractingAuthority",
            "OrganizationName",
            "調達機関名称",
            "調達機関",
            "発注機関名",
            "発注者",
        ],
    );
    let bid_method = first_descendant_text(
        root,
        &[
            "BiddingMethod",
            "ProcedureType",
            "入札方式",
            "契約方式",
            "調達方式",
        ],
    );
    let notice_date = first_descendant_text(
        root,
        &[
            "NoticeDate",
            "AnnouncementDate",
            "ContractDate",
            "BidDate",
            "公告日",
            "契約日",
            "開札日",
            "提出年月日",
        ],
    );
    let deadline = first_descendant_text(
        root,
        &[
            "BidDeadline",
            "SubmissionDeadline",
            "入札書受領期限",
            "提出期限",
        ],
    );
    let amount = first_descendant_text(
        root,
        &[
            "AwardAmount",
            "ContractAmount",
            "BidAmount",
            "TotalAmount",
            "落札金額",
            "契約金額",
            "入札金額",
            "工事価格合計",
        ],
    );
    let supplier = first_descendant_text(
        root,
        &[
            "WinningBidder",
            "SupplierName",
            "BidderName",
            "ContractorName",
            "落札者名称",
            "契約相手方",
            "商号又は名称",
            "入札者",
        ],
    );
    let supplier_cn = first_descendant_text(
        root,
        &[
            "SupplierCorporateNumber",
            "CorporateNumber",
            "法人番号",
            "落札者法人番号",
        ],
    );

    let title = match case_name.as_deref() {
        Some(name) => format!("{subtype}（{name}）"),
        None => subtype.to_owned(),
    };

    let mut metadata = vec![KeyValue {
        label: "文書種別".into(),
        value: subtype.into(),
    }];
    if let Some(id) = case_id {
        metadata.push(KeyValue {
            label: "調達案件番号".into(),
            value: id,
        });
    }
    if let Some(a) = agency {
        metadata.push(KeyValue {
            label: "調達・発注機関".into(),
            value: a,
        });
    }
    if let Some(m) = bid_method {
        metadata.push(KeyValue {
            label: "入札・契約方式".into(),
            value: m,
        });
    }
    if let Some(d) = notice_date {
        metadata.push(KeyValue {
            label: "公告・契約・開札日".into(),
            value: d,
        });
    }
    if let Some(dl) = deadline {
        metadata.push(KeyValue {
            label: "提出・受領期限".into(),
            value: dl,
        });
    }
    if let Some(s) = supplier {
        metadata.push(KeyValue {
            label: "相手方・入札者".into(),
            value: s,
        });
    }
    if let Some(cn) = supplier_cn {
        metadata.push(KeyValue {
            label: "法人番号".into(),
            value: cn,
        });
    }
    if let Some(amt) = amount {
        metadata.push(KeyValue {
            label: "金額".into(),
            value: format_yen_if_integer(&amt),
        });
    }

    let mut sections = Vec::new();

    // 1. Multi-record procurement / award listings (GEPS bulk export)
    let mut record_rows = Vec::new();
    for node in root.descendants().filter(|n| {
        n.is_element()
            && matches!(
                n.tag_name().name(),
                "Procurement" | "Award" | "BidRecord" | "案件" | "調達案件" | "落札情報"
            )
    }) {
        let id = first_descendant_text(
            node,
            &["ProcurementId", "CaseNumber", "調達案件番号", "案件番号"],
        )
        .unwrap_or_default();
        let name = first_descendant_text(
            node,
            &[
                "ProcurementName",
                "Subject",
                "調達案件名称",
                "件名",
                "工事名",
            ],
        )
        .unwrap_or_default();
        let org = first_descendant_text(node, &["ProcuringEntity", "調達機関名称", "発注機関名"])
            .unwrap_or_default();
        let winner = first_descendant_text(
            node,
            &["WinningBidder", "SupplierName", "落札者名称", "契約相手方"],
        )
        .unwrap_or_default();
        let val = first_descendant_text(
            node,
            &[
                "AwardAmount",
                "ContractAmount",
                "EstimatedPrice",
                "落札金額",
                "契約金額",
                "予定価格",
            ],
        )
        .map(|s| format_yen_if_integer(&s))
        .unwrap_or_default();
        if !name.is_empty() || !id.is_empty() {
            record_rows.push(vec![id, name, org, winner, val]);
        }
    }
    if !record_rows.is_empty() {
        sections.push(TableSection {
            title: "調達案件・落札一覧".into(),
            headers: vec![
                "案件番号".into(),
                "件名".into(),
                "調達機関".into(),
                "相手方".into(),
                "金額".into(),
            ],
            rows: record_rows,
        });
    }

    // 2. Cost breakdown / line items (工事費内訳書・品目明細)
    let mut item_rows = Vec::new();
    for node in root.descendants().filter(|n| {
        n.is_element()
            && matches!(
                n.tag_name().name(),
                "CostItem" | "LineItem" | "Item" | "内訳明細" | "工種" | "費目" | "明細"
            )
    }) {
        let name = child_text(node, "ItemName")
            .or_else(|| child_text(node, "Name"))
            .or_else(|| child_text(node, "名称"))
            .or_else(|| child_text(node, "工種名"))
            .or_else(|| child_text(node, "費目名"))
            .unwrap_or("");
        let spec = child_text(node, "Specification")
            .or_else(|| child_text(node, "規格"))
            .or_else(|| child_text(node, "摘要"))
            .unwrap_or("");
        let qty = child_text(node, "Quantity")
            .or_else(|| child_text(node, "数量"))
            .unwrap_or("");
        let unit = child_text(node, "Unit")
            .or_else(|| child_text(node, "単位"))
            .unwrap_or("");
        let price = child_text(node, "Amount")
            .or_else(|| child_text(node, "金額"))
            .or_else(|| child_text(node, "価格"))
            .map(format_yen_if_integer)
            .unwrap_or_default();
        if !name.is_empty() || !price.is_empty() {
            item_rows.push(vec![
                name.to_owned(),
                spec.to_owned(),
                if unit.is_empty() {
                    qty.to_owned()
                } else {
                    format!("{qty} {unit}")
                },
                price,
            ]);
        }
    }
    if !item_rows.is_empty() {
        sections.push(TableSection {
            title: "工事費内訳・品目明細".into(),
            headers: vec![
                "費目・品目名".into(),
                "規格・摘要".into(),
                "数量・単位".into(),
                "金額".into(),
            ],
            rows: item_rows,
        });
    }

    let fields = collect_leaf_fields(root, DEFAULT_MAX_FIELDS, false);
    Ok(GovDocument {
        kind: DocKind::JpProcurement,
        format_id: Some("jp-procurement".into()),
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
    })
}

fn detect_subtype(root: Node<'_, '_>) -> &'static str {
    let name = root.tag_name().name();
    match name {
        "工事費内訳書" => "電子入札 工事費内訳書 (JACIC)",
        "入札書" => "電子入札 入札書 (JACIC)",
        "競争参加資格確認申請書" => "競争参加資格確認申請書 (JACIC)",
        "AwardResult" | "WinningBid" | "落札結果情報" => "調達ポータル 落札結果情報 (GEPS)",
        "ProcurementNotice" | "BidNotice" | "入札公告情報" => {
            "調達ポータル 入札公告情報 (GEPS)"
        }
        _ => {
            if root.descendants().any(|n| {
                n.is_element()
                    && matches!(
                        n.tag_name().name(),
                        "落札金額" | "AwardAmount" | "WinningBidder"
                    )
            }) {
                "国内公共調達 落札結果情報 (GEPS)"
            } else if root.descendants().any(|n| {
                n.is_element() && matches!(n.tag_name().name(), "内訳明細" | "CostItem" | "工種")
            }) {
                "電子入札 工事費内訳書 (JACIC)"
            } else {
                "国内公共調達・電子入札 XML (GEPS / JACIC)"
            }
        }
    }
}
