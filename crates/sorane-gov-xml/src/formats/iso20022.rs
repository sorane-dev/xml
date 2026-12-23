// SPDX-License-Identifier: MIT OR Apache-2.0

//! Reader for ISO 20022 / Zengin EDI (ZEDI) financial XML messages
//! (`pain.001`, `pain.002`, `camt.052`, `camt.053`, `camt.054`).

use roxmltree::Node;

use crate::{
    error::GovXmlError,
    ir::{DocKind, GovDocument, KeyValue, TableSection},
    xml_util::{
        DEFAULT_MAX_FIELDS, ParsedXml, PreparedXml, child_by_local, child_text, collect_text,
        format_yen_if_integer, group_integer_digits, looks_like_xml, sniff_head,
    },
};

const ISO20022_NS_PREFIX: &str = "urn:iso:std:iso:20022:tech:xsd:";

fn contains_tag_at_boundary(haystack: &str, tag: &str) -> bool {
    let mut start = 0;
    while let Some(rel) = haystack[start..].find(tag) {
        let end = start + rel + tag.len();
        if matches!(
            haystack.as_bytes().get(end),
            Some(b' ' | b'\t' | b'\r' | b'\n' | b'>' | b'/')
        ) {
            return true;
        }
        start = end;
    }
    false
}

/// Return true if bytes look like an ISO 20022 / Zengin EDI XML document.
pub fn is_iso20022_xml(data: &[u8]) -> bool {
    if !looks_like_xml(data) {
        return false;
    }
    let head = sniff_head(data, 4096);
    head.contains(ISO20022_NS_PREFIX) && contains_tag_at_boundary(&head, "<Document")
}

/// Inspect an ISO 20022 XML document into a [`GovDocument`].
pub fn inspect(data: &[u8]) -> Result<GovDocument, GovXmlError> {
    let prepared = PreparedXml::from_bytes(data)?;
    let parsed = prepared.parse(data)?;
    inspect_parsed(&parsed)
}

/// Inspect a pre-parsed ISO 20022 XML document.
pub(crate) fn inspect_parsed(parsed: &ParsedXml<'_>) -> Result<GovDocument, GovXmlError> {
    let root = parsed.root();
    let stylesheet_href = parsed.stylesheet_href.map(str::to_owned);
    let signatures = parsed.signatures();
    let ns = root
        .default_namespace()
        .or_else(|| root.tag_name().namespace())
        .unwrap_or("");

    let title = if ns.contains("pain.001") {
        "ISO 20022 振込・送金依頼 (pain.001)"
    } else if ns.contains("pain.002") {
        "ISO 20022 支払ステータス報告 (pain.002)"
    } else if ns.contains("pacs.008") {
        "ISO 20022 金融機関間顧客送金 (pacs.008)"
    } else if ns.contains("camt.052") {
        "ISO 20022 口座入出金速報 (camt.052)"
    } else if ns.contains("camt.053") {
        "ISO 20022 口座取引明細表 (camt.053)"
    } else if ns.contains("camt.054") {
        "ISO 20022 入出金通知 (camt.054)"
    } else {
        "ISO 20022 金融電文 XML"
    };

    let mut metadata = Vec::new();
    if let Some(grp_hdr) = root
        .descendants()
        .find(|n| n.is_element() && n.tag_name().name() == "GrpHdr")
    {
        for (tag, label) in [
            ("MsgId", "電文ID"),
            ("CreDtTm", "作成日時"),
            ("NbOfTxs", "取引件数"),
        ] {
            if let Some(val) = child_text(grp_hdr, tag) {
                metadata.push(KeyValue {
                    label: label.into(),
                    value: val.to_owned(),
                });
            }
        }
        if let Some(ctrl_sum) = child_text(grp_hdr, "CtrlSum") {
            metadata.push(KeyValue {
                label: "合計金額".into(),
                value: format_number_str(ctrl_sum),
            });
        }
        if let Some(initg) = child_by_local(grp_hdr, "InitgPty")
            && let Some(nm) = child_text(initg, "Nm")
        {
            metadata.push(KeyValue {
                label: "依頼人".into(),
                value: nm.to_owned(),
            });
        }
        if let Some(rcpt) = child_by_local(grp_hdr, "MsgRcpt")
            && let Some(nm) = child_text(rcpt, "Nm")
        {
            metadata.push(KeyValue {
                label: "受信者".into(),
                value: nm.to_owned(),
            });
        }
    }

    if ns.contains("camt.") {
        if let Some(acct) = root
            .descendants()
            .find(|n| n.is_element() && n.tag_name().name() == "Acct")
        {
            let acct_id = child_by_local(acct, "Id").and_then(|id| {
                child_text(id, "IBAN")
                    .or_else(|| child_by_local(id, "Othr").and_then(|o| child_text(o, "Id")))
            });
            if let Some(id) = acct_id {
                metadata.push(KeyValue {
                    label: "口座番号".into(),
                    value: id.to_owned(),
                });
            }
            if let Some(ccy) = child_text(acct, "Ccy") {
                metadata.push(KeyValue {
                    label: "通貨".into(),
                    value: ccy.to_owned(),
                });
            }
        }
        for bal in root
            .descendants()
            .filter(|n| n.is_element() && n.tag_name().name() == "Bal")
            .take(4)
        {
            let code = child_by_local(bal, "Tp")
                .and_then(|tp| child_by_local(tp, "CdOrPrtry"))
                .and_then(|cp| child_text(cp, "Cd").or_else(|| child_text(cp, "Prtry")));
            let label = match code {
                Some("OPBD") | Some("ITBD") => "期首・開始残高",
                Some("CLBD") | Some("CLAV") => "期末・現在残高",
                _ => continue,
            };
            if let Some(amt) = child_by_local(bal, "Amt") {
                metadata.push(KeyValue {
                    label: label.into(),
                    value: format_iso_amount(amt),
                });
            }
        }
    }

    let mut sections = Vec::new();

    let transfer_rows = collect_credit_transfers(root);
    if !transfer_rows.is_empty() {
        sections.push(TableSection {
            title: "振込明細 (CdtTrfTxInf)".into(),
            headers: vec![
                "取引ID".into(),
                "振込先".into(),
                "金額".into(),
                "指定日".into(),
                "摘要 / EDI情報".into(),
            ],
            rows: transfer_rows,
        });
    }

    let entry_rows = collect_statement_entries(root);
    if !entry_rows.is_empty() {
        sections.push(TableSection {
            title: "入出金明細 (Ntry)".into(),
            headers: vec![
                "記帳日".into(),
                "区分".into(),
                "金額".into(),
                "相手先".into(),
                "摘要 / EDI情報".into(),
            ],
            rows: entry_rows,
        });
    }

    let status_rows = collect_payment_statuses(root);
    if !status_rows.is_empty() {
        sections.push(TableSection {
            title: "支払ステータス明細 (TxInfAndSts)".into(),
            headers: vec!["元取引ID".into(), "ステータス".into(), "理由".into()],
            rows: status_rows,
        });
    }

    Ok(GovDocument {
        kind: DocKind::Iso20022,
        format_id: Some("iso20022".into()),
        title: title.to_owned(),
        root_element: root.tag_name().name().to_owned(),
        namespace: (!ns.is_empty()).then(|| ns.to_owned()),
        stylesheet_href,
        metadata,
        sections,
        fields: Vec::new(),
        signatures,
        package_entries: Vec::new(),
        preview_svg: None,
        diagnostics: Vec::new(),
    })
}

fn format_number_str(raw: &str) -> String {
    let trimmed = raw.trim();
    if let Some((int_part, frac_part)) = trimmed.split_once('.') {
        format!("{}.{frac_part}", group_integer_digits(int_part))
    } else {
        group_integer_digits(trimmed)
    }
}

fn format_iso_amount(node: Node<'_, '_>) -> String {
    let raw = collect_text(node);
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return "-".into();
    }
    let ccy = node.attribute("Ccy").unwrap_or("");
    if ccy.eq_ignore_ascii_case("JPY") && trimmed.bytes().all(|b| b.is_ascii_digit()) {
        return format_yen_if_integer(trimmed);
    }
    let formatted = format_number_str(trimmed);
    if ccy.is_empty() {
        formatted
    } else {
        format!("{formatted} {ccy}")
    }
}

fn extract_remittance(node: Node<'_, '_>) -> Option<String> {
    let rmt = child_by_local(node, "RmtInf")?;
    if let Some(u) = child_text(rmt, "Ustrd") {
        return Some(u.to_owned());
    }
    rmt.descendants()
        .find(|n| n.is_element() && n.tag_name().name() == "Ref")
        .map(collect_text)
        .filter(|s| !s.trim().is_empty())
        .map(|s| s.trim().to_owned())
}

fn collect_credit_transfers(root: Node<'_, '_>) -> Vec<Vec<String>> {
    let mut rows = Vec::new();
    for pmt_inf in root
        .descendants()
        .filter(|n| n.is_element() && n.tag_name().name() == "PmtInf")
    {
        let exec_dt = child_by_local(pmt_inf, "ReqdExctnDt")
            .and_then(|d| {
                child_text(d, "Dt").or_else(|| d.text().map(str::trim).filter(|s| !s.is_empty()))
            })
            .unwrap_or("-");

        for tx in pmt_inf
            .children()
            .filter(|n| n.is_element() && n.tag_name().name() == "CdtTrfTxInf")
        {
            if rows.len() >= DEFAULT_MAX_FIELDS {
                return rows;
            }
            let e2e_id = child_by_local(tx, "PmtId")
                .and_then(|p| child_text(p, "EndToEndId"))
                .unwrap_or("-");
            let creditor = child_by_local(tx, "Cdtr")
                .and_then(|c| child_text(c, "Nm"))
                .unwrap_or("-");
            let amount = child_by_local(tx, "Amt")
                .and_then(|a| child_by_local(a, "InstdAmt"))
                .map(format_iso_amount)
                .unwrap_or_else(|| "-".into());
            let rmt = extract_remittance(tx).unwrap_or_else(|| "-".into());
            rows.push(vec![
                e2e_id.to_owned(),
                creditor.to_owned(),
                amount,
                exec_dt.to_owned(),
                rmt,
            ]);
        }
    }
    for fi in root
        .descendants()
        .filter(|n| n.is_element() && n.tag_name().name() == "FIToFICstmrCdtTrf")
    {
        for tx in fi
            .children()
            .filter(|n| n.is_element() && n.tag_name().name() == "CdtTrfTxInf")
        {
            if rows.len() >= DEFAULT_MAX_FIELDS {
                return rows;
            }
            let pmt_id = child_by_local(tx, "PmtId");
            let id = pmt_id
                .and_then(|p| child_text(p, "EndToEndId").or_else(|| child_text(p, "TxId")))
                .unwrap_or("-");
            let creditor = child_by_local(tx, "Cdtr")
                .and_then(|c| child_text(c, "Nm"))
                .unwrap_or("-");
            let debtor = child_by_local(tx, "Dbtr")
                .and_then(|d| child_text(d, "Nm"));
            let party = match debtor {
                Some(d) => format!("{d} → {creditor}"),
                None => creditor.to_owned(),
            };
            let amount = child_by_local(tx, "IntrBkSttlmAmt")
                .map(format_iso_amount)
                .unwrap_or_else(|| "-".into());
            let sttlm_dt = child_text(tx, "IntrBkSttlmDt").unwrap_or("-");
            let rmt = extract_remittance(tx).unwrap_or_else(|| "-".into());
            rows.push(vec![id.to_owned(), party, amount, sttlm_dt.to_owned(), rmt]);
        }
    }
    rows
}

fn collect_statement_entries(root: Node<'_, '_>) -> Vec<Vec<String>> {
    let mut rows = Vec::new();
    for ntry in root
        .descendants()
        .filter(|n| n.is_element() && n.tag_name().name() == "Ntry")
    {
        if rows.len() >= DEFAULT_MAX_FIELDS {
            break;
        }
        let date = child_by_local(ntry, "BookgDt")
            .and_then(|d| child_text(d, "Dt"))
            .or_else(|| child_by_local(ntry, "ValDt").and_then(|d| child_text(d, "Dt")))
            .unwrap_or("-");
        let ind = match child_text(ntry, "CdtDbtInd") {
            Some("CRDT") => "入金",
            Some("DBIT") => "出金",
            Some(other) => other,
            None => "-",
        };
        let amount = child_by_local(ntry, "Amt")
            .map(format_iso_amount)
            .unwrap_or_else(|| "-".into());
        let party = ntry
            .descendants()
            .find(|n| n.is_element() && n.tag_name().name() == "RltdPties")
            .and_then(|rp| {
                child_by_local(rp, "Dbtr")
                    .or_else(|| child_by_local(rp, "Cdtr"))
                    .and_then(|p| child_text(p, "Nm"))
            })
            .unwrap_or("-");
        let rmt = child_by_local(ntry, "NtryDtls")
            .and_then(|d| {
                d.descendants()
                    .find(|n| n.is_element() && n.tag_name().name() == "TxDtls")
            })
            .and_then(extract_remittance)
            .or_else(|| child_text(ntry, "AddtlNtryInf").map(str::to_owned))
            .unwrap_or_else(|| "-".into());

        rows.push(vec![
            date.to_owned(),
            ind.to_owned(),
            amount,
            party.to_owned(),
            rmt,
        ]);
    }
    rows
}

fn collect_payment_statuses(root: Node<'_, '_>) -> Vec<Vec<String>> {
    let mut rows = Vec::new();
    for tx in root
        .descendants()
        .filter(|n| n.is_element() && n.tag_name().name() == "TxInfAndSts")
    {
        if rows.len() >= DEFAULT_MAX_FIELDS {
            break;
        }
        let orig_id = child_text(tx, "OrgnlEndToEndId").unwrap_or("-");
        let status = child_text(tx, "TxSts").unwrap_or("-");
        let reason = child_by_local(tx, "StsRsnInf")
            .and_then(|info| {
                info.descendants()
                    .find(|n| n.is_element() && n.tag_name().name() == "Cd")
                    .and_then(|n| n.text())
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .or_else(|| child_text(info, "AddtlInf"))
            })
            .unwrap_or("-");
        rows.push(vec![
            orig_id.to_owned(),
            status.to_owned(),
            reason.to_owned(),
        ]);
    }
    rows
}
