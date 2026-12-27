// SPDX-License-Identifier: MIT OR Apache-2.0

//! Reader for Japanese Research Grant, Long-Term Care / Intractable Disease, and Election Results XML:
//! - e-Rad / KAKENHI Research Grant Application & Report XML (府省共通研究開発管理システム・科研費)
//! - Long-Term Care LIFE & Designated Intractable Disease Clinical Record XML (科学的介護 LIFE・難病/小慢 臨床調査個人票)
//! - Election Commission Vote Counting Bulletin XML (選挙管理委員会 投開票速報 XML)

use roxmltree::Node;

use crate::{
    error::GovXmlError,
    ir::{DocKind, GovDocument, KeyValue, TableSection},
    xml_util::{
        DEFAULT_MAX_FIELDS, ParsedXml, PreparedXml, collect_leaf_fields, first_descendant_text,
        format_yen_if_integer, looks_like_xml, sniff_head,
    },
};

/// Return true if bytes represent e-Rad/KAKENHI, Care LIFE/Intractable Disease, or Election Result XML.
pub fn is_jp_research_welfare_election_xml(data: &[u8]) -> bool {
    if !looks_like_xml(data) {
        return false;
    }
    let head = sniff_head(data, 4096);
    is_research_head(&head) || is_welfare_head(&head) || is_election_head(&head)
}

fn is_research_head(head: &str) -> bool {
    head.contains("e-rad.go.jp")
        || head.contains("kaken.nii.ac.jp")
        || head.contains("<KakenhiApplication")
        || head.contains("<KakenhiReport")
        || head.contains("<eRad")
        || head.contains("<科研費")
        || head.contains("<研究課題")
}

fn is_welfare_head(head: &str) -> bool {
    head.contains("<KaigoLife")
        || head.contains("<科学的介護")
        || head.contains("<介護給付費")
        || head.contains("<臨床調査個人票")
        || head.contains("<小児慢性特定疾病")
        || head.contains("<IntractableDisease")
}

fn is_election_head(head: &str) -> bool {
    head.contains("<ElectionResult")
        || head.contains("<ElectionReport")
        || head.contains("<開票速報")
        || head.contains("<投開票結果")
        || head.contains("<選挙結果")
}

/// Inspect an e-Rad/KAKENHI, Care LIFE/Intractable Disease, or Election Result XML into a [`GovDocument`].
pub fn inspect(data: &[u8]) -> Result<GovDocument, GovXmlError> {
    let prepared = PreparedXml::from_bytes(data)?;
    let parsed = prepared.parse(data)?;
    inspect_parsed(&parsed)
}

/// Inspect a pre-parsed e-Rad/KAKENHI, Care LIFE/Intractable Disease, or Election Result XML.
pub(crate) fn inspect_parsed(parsed: &ParsedXml<'_>) -> Result<GovDocument, GovXmlError> {
    let root = parsed.root();
    let stylesheet_href = parsed.stylesheet_href.map(str::to_owned);
    let signatures = parsed.signatures();
    let head = sniff_head(parsed.bytes, 4096);

    if is_research_head(&head) {
        Ok(inspect_research(root, stylesheet_href, signatures))
    } else if is_welfare_head(&head) {
        Ok(inspect_welfare(root, stylesheet_href, signatures))
    } else {
        Ok(inspect_election(root, stylesheet_href, signatures))
    }
}

fn inspect_research(
    root: Node<'_, '_>,
    stylesheet_href: Option<String>,
    signatures: Vec<crate::ir::SignatureSummary>,
) -> GovDocument {
    let project_id = first_descendant_text(
        root,
        &["研究課題番号", "課題番号", "ProjectId", "GrantNumber"],
    );
    let project_title =
        first_descendant_text(root, &["研究課題名", "課題名", "ProjectTitle", "Title"]);
    let category = first_descendant_text(root, &["研究種目", "種目", "GrantCategory"]);
    let pi = first_descendant_text(root, &["研究代表者", "代表者氏名", "PrincipalInvestigator"]);
    let inst = first_descendant_text(root, &["研究機関", "所属研究機関", "Institution"]);
    let period = first_descendant_text(root, &["研究期間", "ResearchPeriod"]);

    let title = match (project_title.as_deref(), project_id.as_deref()) {
        (Some(t), Some(id)) => format!("科研費 / e-Rad 研究課題（{id}: {t}）"),
        (Some(t), None) => format!("科研費 / e-Rad 研究課題（{t}）"),
        _ => "e-Rad / 科学研究費助成事業 XML".into(),
    };

    let mut metadata = vec![KeyValue {
        label: "制度".into(),
        value: "e-Rad / 科学研究費助成事業 (KAKENHI)".into(),
    }];
    if let Some(v) = project_id {
        metadata.push(KeyValue {
            label: "研究課題番号".into(),
            value: v,
        });
    }
    if let Some(v) = category {
        metadata.push(KeyValue {
            label: "研究種目".into(),
            value: v,
        });
    }
    if let Some(v) = pi {
        metadata.push(KeyValue {
            label: "研究代表者".into(),
            value: v,
        });
    }
    if let Some(v) = inst {
        metadata.push(KeyValue {
            label: "所属研究機関".into(),
            value: v,
        });
    }
    if let Some(v) = period {
        metadata.push(KeyValue {
            label: "研究期間".into(),
            value: v,
        });
    }

    let mut rows = Vec::new();
    for item in root.descendants().filter(|n| {
        n.is_element()
            && matches!(
                n.tag_name().name(),
                "年度配分" | "予算明細" | "BudgetYear" | "AwardAmount"
            )
    }) {
        let fy = first_descendant_text(item, &["年度", "FiscalYear"]).unwrap_or_default();
        let direct = first_descendant_text(item, &["直接経費", "DirectCost"])
            .map(|s| format_yen_if_integer(&s))
            .unwrap_or_default();
        let indirect = first_descendant_text(item, &["間接経費", "IndirectCost"])
            .map(|s| format_yen_if_integer(&s))
            .unwrap_or_default();
        let total = first_descendant_text(item, &["合計", "TotalCost"])
            .map(|s| format_yen_if_integer(&s))
            .unwrap_or_default();
        if !fy.is_empty() || !direct.is_empty() || !total.is_empty() {
            rows.push(vec![fy, direct, indirect, total]);
        }
    }

    let mut sections = Vec::new();
    if !rows.is_empty() {
        sections.push(TableSection {
            title: "年度別配分額・経費明細".into(),
            headers: vec![
                "年度".into(),
                "直接経費".into(),
                "間接経費".into(),
                "合計".into(),
            ],
            rows,
        });
    }

    let fields = collect_leaf_fields(root, DEFAULT_MAX_FIELDS, false);
    GovDocument {
        kind: DocKind::JpResearchWelfareElection,
        format_id: Some("jp-research-welfare-election".into()),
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

fn inspect_welfare(
    root: Node<'_, '_>,
    stylesheet_href: Option<String>,
    signatures: Vec<crate::ir::SignatureSummary>,
) -> GovDocument {
    let is_disease = root.tag_name().name().contains("臨床調査個人票")
        || root.tag_name().name().contains("小児慢性")
        || root.tag_name().name().contains("IntractableDisease");
    let kind_label = if is_disease {
        "指定難病・小慢 臨床調査個人票 XML"
    } else {
        "介護保険・科学的介護 (LIFE) データ XML"
    };

    let subject = first_descendant_text(
        root,
        &["患者氏名", "利用者氏名", "被保険者氏名", "SubjectName"],
    );
    let disease = first_descendant_text(root, &["告示病名", "指定難病名", "病名", "DiseaseName"]);
    let disease_no = first_descendant_text(root, &["告示番号", "病名番号", "DiseaseCode"]);
    let severity =
        first_descendant_text(root, &["重症度分類", "要介護度", "Severity", "CareLevel"]);
    let facility = first_descendant_text(root, &["医療機関名", "事業所名", "FacilityName"]);
    let date = first_descendant_text(
        root,
        &["記載年月日", "評価日", "サービス提供年月", "AssessmentDate"],
    );

    let title = match disease.as_deref().or(facility.as_deref()) {
        Some(d) => format!("{kind_label}（{d}）"),
        None => kind_label.to_owned(),
    };

    let mut metadata = vec![KeyValue {
        label: "文書種別".into(),
        value: kind_label.into(),
    }];
    if let Some(v) = subject {
        metadata.push(KeyValue {
            label: "対象者氏名".into(),
            value: v,
        });
    }
    if let Some(v) = disease {
        let label = match disease_no {
            Some(no) => format!("{v}（告示番号 {no}）"),
            None => v,
        };
        metadata.push(KeyValue {
            label: "病名".into(),
            value: label,
        });
    }
    if let Some(v) = severity {
        metadata.push(KeyValue {
            label: "要介護度・重症度".into(),
            value: v,
        });
    }
    if let Some(v) = facility {
        metadata.push(KeyValue {
            label: "医療機関・事業所".into(),
            value: v,
        });
    }
    if let Some(v) = date {
        metadata.push(KeyValue {
            label: "記載・評価日".into(),
            value: v,
        });
    }

    let mut rows = Vec::new();
    for item in root.descendants().filter(|n| {
        n.is_element()
            && matches!(
                n.tag_name().name(),
                "評価項目" | "臨床所見" | "AssessmentItem" | "Finding"
            )
    }) {
        let name = first_descendant_text(item, &["項目名", "所見名", "Name"]).unwrap_or_default();
        let val =
            first_descendant_text(item, &["評価値", "結果", "スコア", "Value"]).unwrap_or_default();
        let note = first_descendant_text(item, &["備考", "所見", "Note"]).unwrap_or_default();
        if !name.is_empty() || !val.is_empty() {
            rows.push(vec![name, val, note]);
        }
    }

    let mut sections = Vec::new();
    if !rows.is_empty() {
        sections.push(TableSection {
            title: "評価項目・臨床所見".into(),
            headers: vec!["項目".into(), "評価・結果".into(), "備考".into()],
            rows,
        });
    }

    let fields = collect_leaf_fields(root, DEFAULT_MAX_FIELDS, false);
    GovDocument {
        kind: DocKind::JpResearchWelfareElection,
        format_id: Some("jp-research-welfare-election".into()),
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

fn inspect_election(
    root: Node<'_, '_>,
    stylesheet_href: Option<String>,
    signatures: Vec<crate::ir::SignatureSummary>,
) -> GovDocument {
    let election_name = first_descendant_text(root, &["選挙名", "ElectionName"]);
    let district = first_descendant_text(root, &["選挙区", "開票区", "Constituency"]);
    let counting_rate = first_descendant_text(root, &["開票率", "CountingRate"]);
    let turnout = first_descendant_text(root, &["投票率", "VoterTurnout"]);
    let reported_at = first_descendant_text(root, &["発表日時", "集計時刻", "ReportedAt"]);

    let title = match (election_name.as_deref(), district.as_deref()) {
        (Some(e), Some(d)) => format!("選挙投開票速報（{e}・{d}）"),
        (Some(e), None) => format!("選挙投開票速報（{e}）"),
        _ => "選挙管理委員会 投開票速報 XML".into(),
    };

    let mut metadata = vec![KeyValue {
        label: "文書種別".into(),
        value: "選挙管理委員会 投開票速報 XML".into(),
    }];
    if let Some(v) = election_name {
        metadata.push(KeyValue {
            label: "選挙名".into(),
            value: v,
        });
    }
    if let Some(v) = district {
        metadata.push(KeyValue {
            label: "選挙区・開票区".into(),
            value: v,
        });
    }
    if let Some(v) = counting_rate {
        metadata.push(KeyValue {
            label: "開票率".into(),
            value: v,
        });
    }
    if let Some(v) = turnout {
        metadata.push(KeyValue {
            label: "投票率".into(),
            value: v,
        });
    }
    if let Some(v) = reported_at {
        metadata.push(KeyValue {
            label: "発表・集計時刻".into(),
            value: v,
        });
    }

    let mut rows = Vec::new();
    for cand in root.descendants().filter(|n| {
        n.is_element()
            && matches!(
                n.tag_name().name(),
                "候補者" | "政党" | "Candidate" | "PartyResult"
            )
    }) {
        let name = first_descendant_text(cand, &["氏名", "候補者名", "政党名", "Name"])
            .unwrap_or_default();
        let party = first_descendant_text(cand, &["党派", "所属政党", "Party"]).unwrap_or_default();
        let votes = first_descendant_text(cand, &["得票数", "Votes"]).unwrap_or_default();
        let status =
            first_descendant_text(cand, &["当落", "当選区分", "Status"]).unwrap_or_default();
        if !name.is_empty() || !votes.is_empty() {
            rows.push(vec![name, party, votes, status]);
        }
    }

    let mut sections = Vec::new();
    if !rows.is_empty() {
        sections.push(TableSection {
            title: "候補者・政党別得票数".into(),
            headers: vec![
                "候補者・政党".into(),
                "所属党派".into(),
                "得票数".into(),
                "当落".into(),
            ],
            rows,
        });
    }

    let fields = collect_leaf_fields(root, DEFAULT_MAX_FIELDS, false);
    GovDocument {
        kind: DocKind::JpResearchWelfareElection,
        format_id: Some("jp-research-welfare-election".into()),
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
