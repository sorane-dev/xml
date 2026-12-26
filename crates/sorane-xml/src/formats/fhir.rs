// SPDX-License-Identifier: MIT OR Apache-2.0

//! Reader for HL7 FHIR R4 / JP Core clinical XML documents (`http://hl7.org/fhir`).

use roxmltree::Node;

use crate::{
    error::GovXmlError,
    ir::{DocKind, GovDocument, KeyValue, TableSection},
    xml_util::{
        DEFAULT_MAX_FIELDS, ParsedXml, PreparedXml, child_by_local, looks_like_xml, sniff_head,
        truncate_chars,
    },
};

const FHIR_NS: &str = "http://hl7.org/fhir";
const FHIR_ROOT_TAGS: &[(&str, &str)] = &[
    ("Bundle", "HL7 FHIR 医療文書バンドル"),
    ("Composition", "HL7 FHIR 診療文書"),
    ("MedicationRequest", "HL7 FHIR 処方指示"),
    ("DiagnosticReport", "HL7 FHIR 検査結果報告"),
    ("Observation", "HL7 FHIR 観察・検査結果"),
    ("Patient", "HL7 FHIR 患者情報"),
    ("DocumentReference", "HL7 FHIR 文書参照"),
];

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

/// Return true if bytes look like an HL7 FHIR R4 / JP Core clinical XML document.
pub fn is_fhir_xml(data: &[u8]) -> bool {
    if !looks_like_xml(data) {
        return false;
    }
    let head = sniff_head(data, 4096);
    if !head.contains(FHIR_NS) {
        return false;
    }
    FHIR_ROOT_TAGS
        .iter()
        .any(|&(tag, _)| contains_tag_at_boundary(&head, &format!("<{tag}")))
}

/// Inspect an HL7 FHIR XML document into a [`GovDocument`].
pub fn inspect(data: &[u8]) -> Result<GovDocument, GovXmlError> {
    let prepared = PreparedXml::from_bytes(data)?;
    let parsed = prepared.parse(data)?;
    inspect_parsed(&parsed)
}

/// Inspect a pre-parsed HL7 FHIR XML document.
pub(crate) fn inspect_parsed(parsed: &ParsedXml<'_>) -> Result<GovDocument, GovXmlError> {
    let root = parsed.root();
    let stylesheet_href = parsed.stylesheet_href.map(str::to_owned);
    let signatures = parsed.signatures();

    let composition = find_resource(root, "Composition");
    let patient = find_resource(root, "Patient");
    let organization = find_resource(root, "Organization");
    let practitioner = find_resource(root, "Practitioner");

    let root_name = root.tag_name().name();
    let default_title = FHIR_ROOT_TAGS
        .iter()
        .find(|&&(t, _)| t == root_name)
        .map(|&(_, label)| label)
        .unwrap_or("HL7 FHIR 医療文書");
    let title = composition
        .and_then(|c| fhir_val(c, "title"))
        .map(str::to_owned)
        .unwrap_or_else(|| default_title.to_owned());

    let mut metadata = Vec::new();
    if root_name == "Bundle"
        && let Some(btype) = fhir_val(root, "type")
    {
        metadata.push(KeyValue {
            label: "バンドル種別".into(),
            value: btype.to_owned(),
        });
    }
    if let Some(ts) =
        fhir_val(root, "timestamp").or_else(|| composition.and_then(|c| fhir_val(c, "date")))
    {
        metadata.push(KeyValue {
            label: "作成日時".into(),
            value: ts.to_owned(),
        });
    }
    if let Some(doc_type) = composition
        .and_then(|c| child_by_local(c, "type"))
        .and_then(codeable_concept_label)
    {
        metadata.push(KeyValue {
            label: "文書種別".into(),
            value: doc_type,
        });
    }
    if let Some(p) = patient {
        if let Some(name) = extract_human_name(p) {
            metadata.push(KeyValue {
                label: "患者氏名".into(),
                value: name,
            });
        }
        if let Some(birth) = fhir_val(p, "birthDate") {
            metadata.push(KeyValue {
                label: "生年月日".into(),
                value: birth.to_owned(),
            });
        }
        if let Some(gender) = fhir_val(p, "gender") {
            metadata.push(KeyValue {
                label: "性別".into(),
                value: gender.to_owned(),
            });
        }
    }
    if let Some(org) = organization.and_then(|o| fhir_val(o, "name")) {
        metadata.push(KeyValue {
            label: "医療機関".into(),
            value: org.to_owned(),
        });
    }
    if let Some(prac) = practitioner.and_then(extract_human_name) {
        metadata.push(KeyValue {
            label: "医師・作成者".into(),
            value: prac,
        });
    }
    if let Some(clins_profile) = detect_jp_clins_profile(root) {
        metadata.push(KeyValue {
            label: "JP-CLINS プロファイル".into(),
            value: clins_profile,
        });
    }

    let mut sections = Vec::new();

    let cond_rows = collect_conditions(root);
    if !cond_rows.is_empty() {
        sections.push(TableSection {
            title: "傷病名 (Condition)".into(),
            headers: vec![
                "傷病名・コード".into(),
                "臨床状態".into(),
                "発症日・記録日".into(),
            ],
            rows: cond_rows,
        });
    }

    let allergy_rows = collect_allergies(root);
    if !allergy_rows.is_empty() {
        sections.push(TableSection {
            title: "アレルギー・禁忌情報 (AllergyIntolerance)".into(),
            headers: vec![
                "アレルゲン・コード".into(),
                "区分・重要度".into(),
                "臨床状態".into(),
            ],
            rows: allergy_rows,
        });
    }

    let med_rows = collect_medication_requests(root);
    if !med_rows.is_empty() {
        sections.push(TableSection {
            title: "処方内容 (MedicationRequest)".into(),
            headers: vec![
                "薬品・コード".into(),
                "用法・用量".into(),
                "ステータス".into(),
            ],
            rows: med_rows,
        });
    }

    let obs_rows = collect_observations(root);
    if !obs_rows.is_empty() {
        sections.push(TableSection {
            title: "検査・観察結果 (Observation)".into(),
            headers: vec!["項目".into(), "測定値".into(), "ステータス".into()],
            rows: obs_rows,
        });
    }

    if let Some(comp) = composition {
        let comp_rows = collect_composition_sections(comp);
        if !comp_rows.is_empty() {
            sections.push(TableSection {
                title: "文書セクション (Composition)".into(),
                headers: vec!["セクション".into(), "コード".into(), "概要".into()],
                rows: comp_rows,
            });
        }
    }

    Ok(GovDocument {
        kind: DocKind::FhirDocument,
        format_id: Some("fhir-document".into()),
        title,
        root_element: root_name.to_owned(),
        namespace: root.default_namespace().map(str::to_owned),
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

fn fhir_val<'a>(node: Node<'a, '_>, child_local: &str) -> Option<&'a str> {
    child_by_local(node, child_local)?
        .attribute("value")
        .filter(|s| !s.trim().is_empty())
}

fn find_resource<'a, 'i>(root: Node<'a, 'i>, name: &str) -> Option<Node<'a, 'i>> {
    if root.tag_name().name() == name {
        return Some(root);
    }
    root.descendants()
        .find(|n| n.is_element() && n.tag_name().name() == name)
}

fn extract_human_name(resource: Node<'_, '_>) -> Option<String> {
    let name_node = child_by_local(resource, "name")?;
    if let Some(text) = fhir_val(name_node, "text") {
        return Some(text.to_owned());
    }
    let family = fhir_val(name_node, "family");
    let given = fhir_val(name_node, "given");
    match (family, given) {
        (Some(f), Some(g)) => Some(format!("{f} {g}")),
        (Some(f), None) => Some(f.to_owned()),
        (None, Some(g)) => Some(g.to_owned()),
        (None, None) => None,
    }
}

fn codeable_concept_label(cc: Node<'_, '_>) -> Option<String> {
    if let Some(text) = fhir_val(cc, "text") {
        return Some(text.to_owned());
    }
    let coding = child_by_local(cc, "coding")?;
    let display = fhir_val(coding, "display");
    let code = fhir_val(coding, "code");
    match (display, code) {
        (Some(d), Some(c)) => Some(format!("{d} ({c})")),
        (Some(d), None) => Some(d.to_owned()),
        (None, Some(c)) => Some(c.to_owned()),
        (None, None) => None,
    }
}

fn detect_jp_clins_profile(root: Node<'_, '_>) -> Option<String> {
    let mut profiles: Vec<&str> = Vec::new();
    for node in root
        .descendants()
        .filter(|n| n.is_element() && n.tag_name().name() == "profile")
    {
        if let Some(val) = node.attribute("value") {
            let lower = val.to_ascii_lowercase();
            if lower.contains("jpfhir.jp/fhir/clins") || lower.contains("clins") {
                if lower.contains("referral") {
                    profiles.push("診療情報提供書 (JP-CLINS eReferral)");
                } else if lower.contains("discharge") {
                    profiles.push("退院時サマリー (JP-CLINS eDischargeSummary)");
                } else if lower.contains("checkup") {
                    profiles.push("健診結果報告書 (JP-CLINS eCheckup)");
                } else if lower.contains("patient") || lower.contains("6info") {
                    profiles.push("電子カルテ情報共有 6情報 (JP-CLINS)");
                } else {
                    profiles.push("電子カルテ情報共有サービス (JP-CLINS)");
                }
            }
        }
    }
    profiles.sort_unstable();
    profiles.dedup();
    if profiles.is_empty() {
        None
    } else {
        Some(profiles.join(" / "))
    }
}

fn collect_conditions(root: Node<'_, '_>) -> Vec<Vec<String>> {
    let mut rows = Vec::new();
    for cond in root
        .descendants()
        .filter(|n| n.is_element() && n.tag_name().name() == "Condition")
    {
        if rows.len() >= DEFAULT_MAX_FIELDS {
            break;
        }
        let code = child_by_local(cond, "code")
            .and_then(codeable_concept_label)
            .unwrap_or_default();
        let status = child_by_local(cond, "clinicalStatus")
            .and_then(codeable_concept_label)
            .unwrap_or_default();
        let date = fhir_val(cond, "onsetDateTime")
            .or_else(|| fhir_val(cond, "recordedDate"))
            .unwrap_or("")
            .to_owned();
        if !code.is_empty() || !status.is_empty() {
            rows.push(vec![code, status, date]);
        }
    }
    rows
}

fn collect_allergies(root: Node<'_, '_>) -> Vec<Vec<String>> {
    let mut rows = Vec::new();
    for al in root
        .descendants()
        .filter(|n| n.is_element() && n.tag_name().name() == "AllergyIntolerance")
    {
        if rows.len() >= DEFAULT_MAX_FIELDS {
            break;
        }
        let substance = child_by_local(al, "code")
            .and_then(codeable_concept_label)
            .unwrap_or_default();
        let category = fhir_val(al, "category").unwrap_or("");
        let criticality = fhir_val(al, "criticality").unwrap_or("");
        let severity = match (category, criticality) {
            ("", "") => String::new(),
            (c, "") => c.to_owned(),
            ("", k) => k.to_owned(),
            (c, k) => format!("{c} / {k}"),
        };
        let status = child_by_local(al, "clinicalStatus")
            .and_then(codeable_concept_label)
            .unwrap_or_default();
        if !substance.is_empty() || !severity.is_empty() {
            rows.push(vec![substance, severity, status]);
        }
    }
    rows
}

fn collect_medication_requests(root: Node<'_, '_>) -> Vec<Vec<String>> {
    let mut rows = Vec::new();
    for mr in root
        .descendants()
        .filter(|n| n.is_element() && n.tag_name().name() == "MedicationRequest")
    {
        if rows.len() >= DEFAULT_MAX_FIELDS {
            break;
        }
        let med = child_by_local(mr, "medicationCodeableConcept")
            .and_then(codeable_concept_label)
            .unwrap_or_else(|| "-".into());
        let dosage = child_by_local(mr, "dosageInstruction")
            .and_then(|d| fhir_val(d, "text"))
            .unwrap_or("-");
        let status = fhir_val(mr, "status").unwrap_or("-");
        rows.push(vec![med, dosage.to_owned(), status.to_owned()]);
    }
    rows
}

fn collect_observations(root: Node<'_, '_>) -> Vec<Vec<String>> {
    let mut rows = Vec::new();
    for obs in root
        .descendants()
        .filter(|n| n.is_element() && n.tag_name().name() == "Observation")
    {
        if rows.len() >= DEFAULT_MAX_FIELDS {
            break;
        }
        let item = child_by_local(obs, "code")
            .and_then(codeable_concept_label)
            .unwrap_or_else(|| "-".into());
        let value = if let Some(q) = child_by_local(obs, "valueQuantity") {
            let num = fhir_val(q, "value").unwrap_or("-");
            match fhir_val(q, "unit") {
                Some(u) => format!("{num} {u}"),
                None => num.to_owned(),
            }
        } else if let Some(s) = fhir_val(obs, "valueString") {
            s.to_owned()
        } else if let Some(cc) = child_by_local(obs, "valueCodeableConcept") {
            codeable_concept_label(cc).unwrap_or_else(|| "-".into())
        } else {
            "-".into()
        };
        let status = fhir_val(obs, "status").unwrap_or("-");
        rows.push(vec![item, value, status.to_owned()]);
    }
    rows
}

fn collect_composition_sections(comp: Node<'_, '_>) -> Vec<Vec<String>> {
    let mut rows = Vec::new();
    for sec in comp
        .children()
        .filter(|n| n.is_element() && n.tag_name().name() == "section")
    {
        if rows.len() >= DEFAULT_MAX_FIELDS {
            break;
        }
        let title = fhir_val(sec, "title").unwrap_or("-");
        let code = child_by_local(sec, "code")
            .and_then(|c| child_by_local(c, "coding"))
            .and_then(|cd| fhir_val(cd, "code"))
            .unwrap_or("-");
        let summary = child_by_local(sec, "text")
            .and_then(|t| child_by_local(t, "div"))
            .map(|d| {
                d.descendants()
                    .filter(|n| n.is_text())
                    .filter_map(|n| n.text())
                    .collect::<Vec<_>>()
                    .join(" ")
            })
            .map(|s| s.split_whitespace().collect::<Vec<_>>().join(" "))
            .filter(|s| !s.is_empty())
            .map(|s| truncate_chars(&s, 120))
            .unwrap_or_else(|| "-".into());
        rows.push(vec![title.to_owned(), code.to_owned(), summary]);
    }
    rows
}

// ---------------------------------------------------------------------------
// Multilingual FHIR (Ja/En), FHIR JSON, HL7 v2.x & Authenticity/Signature API
// ---------------------------------------------------------------------------

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::ir::SignatureSummary;

/// Output display locale for clinical document summaries (`FHIR` / `HL7 v2.x`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Locale {
    #[default]
    Ja,
    En,
}

/// Return true if raw bytes appear to be a FHIR JSON resource object.
pub fn is_fhir_json(data: &[u8]) -> bool {
    let Ok(text) = std::str::from_utf8(data) else {
        return false;
    };
    let trimmed = text.trim_start();
    if !trimmed.starts_with('{') {
        return false;
    }
    let Ok(val) = serde_json::from_str::<Value>(trimmed) else {
        return false;
    };
    val.get("resourceType")
        .and_then(Value::as_str)
        .is_some_and(|rt| {
            matches!(
                rt,
                "Bundle"
                    | "Composition"
                    | "MedicationRequest"
                    | "DiagnosticReport"
                    | "Observation"
                    | "Patient"
                    | "DocumentReference"
                    | "Provenance"
            )
        })
}

/// Return true if raw bytes appear to be an HL7 v2.x pipe-delimited message starting with `MSH`.
pub fn is_hl7_v2(data: &[u8]) -> bool {
    let Ok(text) = std::str::from_utf8(data) else {
        return false;
    };
    let trimmed = text.trim_start_matches('\u{feff}').trim_start();
    let bytes = trimmed.as_bytes();
    bytes.len() >= 8 && &bytes[..3] == b"MSH" && (bytes[3] == b'|' || bytes[4..8].contains(&b'~'))
}

/// Inspect a FHIR XML, FHIR JSON, or HL7 v2.x clinical document using the specified [`Locale`].
pub fn inspect_with_locale(data: &[u8], locale: Locale) -> Result<GovDocument, GovXmlError> {
    if is_fhir_json(data) {
        return inspect_fhir_json(data, locale);
    }
    if is_hl7_v2(data) {
        return inspect_hl7_v2(data, locale);
    }
    let mut doc = inspect(data)?;
    if locale == Locale::En {
        localize_fhir_document_en(&mut doc);
    }
    // Check FHIR XML <signature> metadata inside Bundle/Provenance
    if let Ok(prepared) = PreparedXml::from_bytes(data)
        && let Ok(parsed) = prepared.parse(data)
    {
        for sig in parsed
            .root()
            .descendants()
            .filter(|n| n.is_element() && n.tag_name().name() == "signature")
        {
            let when = fhir_val(sig, "when").map(str::to_owned);
            let who = child_by_local(sig, "who")
                .and_then(|w| fhir_val(w, "display").or_else(|| fhir_val(w, "reference")))
                .map(str::to_owned);
            let sig_fmt = fhir_val(sig, "sigFormat").map(str::to_owned);
            doc.signatures.push(SignatureSummary {
                id: None,
                c14n_method: None,
                signature_method: sig_fmt,
                references: Vec::new(),
                x509_subject_name: who,
                has_x509_certificate: false,
                x509_cert: None,
                has_xades: false,
                xades_signing_time: when,
                xades_has_signing_certificate: false,
                xades_has_timestamp: false,
                verified: false,
                verification: None,
            });
        }
    }
    Ok(doc)
}

/// Inspect a FHIR XML/JSON or HL7 v2.x document with locale and optional cryptographic verification.
pub fn inspect_fhir_with_options(
    data: &[u8],
    locale: Locale,
    options: &crate::formats::InspectOptions,
) -> Result<GovDocument, GovXmlError> {
    #[cfg_attr(not(feature = "signature-verification"), allow(unused_mut))]
    let mut doc = inspect_with_locale(data, locale)?;
    #[cfg(feature = "signature-verification")]
    if let Some(ref verify) = options.verify
        && !is_fhir_json(data)
        && !is_hl7_v2(data)
    {
        crate::signature::apply_xml_verifications(&mut doc, data, verify)?;
    }
    let _ = options;
    Ok(doc)
}

fn localize_fhir_document_en(doc: &mut GovDocument) {
    let label_map = |s: &str| -> &'static str {
        match s {
            "バンドル種別" => "Bundle Type",
            "作成日時" => "Timestamp",
            "文書種別" => "Document Type",
            "患者氏名" => "Patient Name",
            "生年月日" => "Birth Date",
            "性別" => "Gender",
            "医療機関" => "Organization",
            "医師・作成者" => "Practitioner",
            "処方内容 (MedicationRequest)" => "Medications (MedicationRequest)",
            "検査・観察結果 (Observation)" => "Observations (Observation)",
            "文書セクション (Composition)" => "Sections (Composition)",
            "薬品・コード" => "Medication / Code",
            "用法・用量" => "Dosage",
            "ステータス" => "Status",
            "検査項目" => "Observation",
            "値" => "Value",
            "タイトル" => "Title",
            "コード" => "Code",
            "要約" => "Summary",
            _ => "",
        }
    };
    if doc.title.starts_with("HL7 FHIR ") {
        doc.title = format!("HL7 FHIR {}", doc.root_element);
    }
    for kv in &mut doc.metadata {
        let m = label_map(&kv.label);
        if !m.is_empty() {
            kv.label = m.to_owned();
        }
    }
    for sec in &mut doc.sections {
        let m = label_map(&sec.title);
        if !m.is_empty() {
            sec.title = m.to_owned();
        }
        for h in &mut sec.headers {
            let hm = label_map(h);
            if !hm.is_empty() {
                *h = hm.to_owned();
            }
        }
    }
}

fn inspect_fhir_json(data: &[u8], locale: Locale) -> Result<GovDocument, GovXmlError> {
    let root: Value = serde_json::from_slice(data)
        .map_err(|e| GovXmlError::XmlParse(format!("invalid FHIR JSON: {e}")))?;
    let rt = root["resourceType"].as_str().unwrap_or("Bundle");
    let tr = |ja: &str, en: &str| match locale {
        Locale::Ja => ja.to_owned(),
        Locale::En => en.to_owned(),
    };

    // Collect resources (top-level + Bundle.entry[].resource)
    let mut resources: Vec<&Value> = vec![&root];
    if let Some(entries) = root["entry"].as_array() {
        for e in entries {
            if let Some(r) = e.get("resource") {
                resources.push(r);
            }
        }
    }

    let mut metadata = Vec::new();
    let mut signatures = Vec::new();
    let mut med_rows = Vec::new();
    let mut obs_rows = Vec::new();

    if let Some(bt) = root["type"].as_str() {
        metadata.push(KeyValue {
            label: tr("バンドル種別", "Bundle Type"),
            value: bt.to_owned(),
        });
    }
    if let Some(ts) = root["timestamp"].as_str() {
        metadata.push(KeyValue {
            label: tr("作成日時", "Timestamp"),
            value: ts.to_owned(),
        });
    }

    let mut title = tr(
        &format!("HL7 FHIR JSON ({rt})"),
        &format!("HL7 FHIR JSON ({rt})"),
    );

    for res in &resources {
        let kind = res["resourceType"].as_str().unwrap_or("");
        match kind {
            "Composition" => {
                if let Some(t) = res["title"].as_str() {
                    title = t.to_owned();
                }
            }
            "Patient" => {
                if let Some(name) = res["name"].as_array().and_then(|arr| arr.first()) {
                    let text = name["text"].as_str().map(str::to_owned).unwrap_or_else(|| {
                        let fam = name["family"].as_str().unwrap_or("");
                        let giv = name["given"]
                            .as_array()
                            .and_then(|a| a.first())
                            .and_then(Value::as_str)
                            .unwrap_or("");
                        format!("{fam} {giv}").trim().to_owned()
                    });
                    if !text.is_empty() {
                        metadata.push(KeyValue {
                            label: tr("患者氏名", "Patient Name"),
                            value: text,
                        });
                    }
                }
                if let Some(bd) = res["birthDate"].as_str() {
                    metadata.push(KeyValue {
                        label: tr("生年月日", "Birth Date"),
                        value: bd.to_owned(),
                    });
                }
                if let Some(g) = res["gender"].as_str() {
                    metadata.push(KeyValue {
                        label: tr("性別", "Gender"),
                        value: g.to_owned(),
                    });
                }
            }
            "MedicationRequest" => {
                let med = json_cc_label(&res["medicationCodeableConcept"]);
                let dosage = res["dosageInstruction"]
                    .as_array()
                    .and_then(|a| a.first())
                    .and_then(|d| d["text"].as_str())
                    .unwrap_or("-");
                let status = res["status"].as_str().unwrap_or("-");
                med_rows.push(vec![med, dosage.to_owned(), status.to_owned()]);
            }
            "Observation" => {
                let code = json_cc_label(&res["code"]);
                let value = if let Some(q) = res.get("valueQuantity") {
                    let v = q["value"].to_string();
                    match q["unit"].as_str() {
                        Some(u) => format!("{v} {u}"),
                        None => v,
                    }
                } else if let Some(s) = res["valueString"].as_str() {
                    s.to_owned()
                } else {
                    "-".into()
                };
                let status = res["status"].as_str().unwrap_or("-");
                obs_rows.push(vec![code, value, status.to_owned()]);
            }
            _ => {}
        }

        // Extract Bundle.signature or Provenance.signature
        if let Some(sig) = res.get("signature") {
            let list: Vec<&Value> = if let Some(arr) = sig.as_array() {
                arr.iter().collect()
            } else if sig.is_object() {
                vec![sig]
            } else {
                Vec::new()
            };
            for s in list {
                let when = s["when"].as_str().map(str::to_owned);
                let who = s["who"]["display"]
                    .as_str()
                    .or_else(|| s["who"]["reference"].as_str())
                    .map(str::to_owned);
                let sig_fmt = s["sigFormat"].as_str().map(str::to_owned);
                let has_data = s["data"].as_str().is_some_and(|d| !d.is_empty());
                if has_data || when.is_some() || who.is_some() {
                    signatures.push(SignatureSummary {
                        id: None,
                        c14n_method: None,
                        signature_method: sig_fmt,
                        references: Vec::new(),
                        x509_subject_name: who,
                        has_x509_certificate: false,
                        x509_cert: None,
                        has_xades: false,
                        xades_signing_time: when,
                        xades_has_signing_certificate: false,
                        xades_has_timestamp: false,
                        verified: false,
                        verification: None,
                    });
                }
            }
        }
    }

    let mut sections = Vec::new();
    if !med_rows.is_empty() {
        sections.push(TableSection {
            title: tr(
                "処方内容 (MedicationRequest)",
                "Medications (MedicationRequest)",
            ),
            headers: vec![
                tr("薬品・コード", "Medication / Code"),
                tr("用法・用量", "Dosage"),
                tr("ステータス", "Status"),
            ],
            rows: med_rows,
        });
    }
    if !obs_rows.is_empty() {
        sections.push(TableSection {
            title: tr("検査・観察結果 (Observation)", "Observations (Observation)"),
            headers: vec![
                tr("検査項目", "Observation"),
                tr("値", "Value"),
                tr("ステータス", "Status"),
            ],
            rows: obs_rows,
        });
    }

    Ok(GovDocument {
        kind: DocKind::FhirDocument,
        format_id: Some("fhir-json".into()),
        title,
        root_element: rt.to_owned(),
        namespace: Some(FHIR_NS.to_owned()),
        stylesheet_href: None,
        metadata,
        sections,
        fields: Vec::new(),
        signatures,
        package_entries: Vec::new(),
        preview_svg: None,
        diagnostics: Vec::new(),
    })
}

fn json_cc_label(cc: &Value) -> String {
    if let Some(t) = cc["text"].as_str() {
        return t.to_owned();
    }
    if let Some(coding) = cc["coding"].as_array().and_then(|a| a.first()) {
        if let Some(d) = coding["display"].as_str() {
            return d.to_owned();
        }
        if let Some(c) = coding["code"].as_str() {
            return c.to_owned();
        }
    }
    "-".into()
}

fn inspect_hl7_v2(data: &[u8], locale: Locale) -> Result<GovDocument, GovXmlError> {
    let text = std::str::from_utf8(data)
        .map_err(|e| GovXmlError::XmlParse(format!("invalid UTF-8 HL7 v2 message: {e}")))?;
    let tr = |ja: &str, en: &str| match locale {
        Locale::Ja => ja.to_owned(),
        Locale::En => en.to_owned(),
    };

    let mut metadata = Vec::new();
    let mut obs_rows = Vec::new();
    let mut rx_rows = Vec::new();
    let mut msg_type = String::new();

    for raw_line in text.trim_start_matches('\u{feff}').split(['\r', '\n']) {
        let line = raw_line.trim();
        if line.is_empty() {
            continue;
        }
        let seg: Vec<&str> = line.split('|').collect();
        match seg.first().copied().unwrap_or("") {
            "MSH" => {
                if let Some(mt) = seg.get(8).filter(|s| !s.is_empty()) {
                    msg_type = (*mt).to_owned();
                    metadata.push(KeyValue {
                        label: tr("メッセージ種別", "Message Type"),
                        value: msg_type.clone(),
                    });
                }
                if let Some(dt) = seg.get(6).filter(|s| !s.is_empty()) {
                    metadata.push(KeyValue {
                        label: tr("送信日時", "Timestamp"),
                        value: (*dt).to_owned(),
                    });
                }
                if let Some(ver) = seg.get(11).filter(|s| !s.is_empty()) {
                    metadata.push(KeyValue {
                        label: tr("HL7 バージョン", "HL7 Version"),
                        value: (*ver).to_owned(),
                    });
                }
            }
            "PID" => {
                if let Some(name) = seg.get(5).filter(|s| !s.is_empty()) {
                    metadata.push(KeyValue {
                        label: tr("患者氏名", "Patient Name"),
                        value: name.replace('^', " ").trim().to_owned(),
                    });
                }
                if let Some(dob) = seg.get(7).filter(|s| !s.is_empty()) {
                    metadata.push(KeyValue {
                        label: tr("生年月日", "Birth Date"),
                        value: (*dob).to_owned(),
                    });
                }
                if let Some(sex) = seg.get(8).filter(|s| !s.is_empty()) {
                    metadata.push(KeyValue {
                        label: tr("性別", "Gender"),
                        value: (*sex).to_owned(),
                    });
                }
            }
            "OBX" => {
                let code = seg.get(3).copied().unwrap_or("-").replace('^', " ");
                let val = seg.get(5).copied().unwrap_or("-");
                let unit = seg.get(6).copied().unwrap_or("");
                let value = if unit.is_empty() {
                    val.to_owned()
                } else {
                    format!("{val} {unit}")
                };
                let status = seg.get(11).copied().unwrap_or("-");
                obs_rows.push(vec![code.trim().to_owned(), value, status.to_owned()]);
            }
            "RXE" | "RXO" => {
                let med = seg.get(2).copied().unwrap_or("-").replace('^', " ");
                let dose = seg.get(3).copied().unwrap_or("-");
                let unit = seg.get(5).copied().unwrap_or("");
                rx_rows.push(vec![
                    med.trim().to_owned(),
                    format!("{dose} {unit}").trim().to_owned(),
                ]);
            }
            _ => {}
        }
    }

    let mut sections = Vec::new();
    if !obs_rows.is_empty() {
        sections.push(TableSection {
            title: tr("検査結果 (OBX)", "Observations (OBX)"),
            headers: vec![
                tr("検査項目", "Observation"),
                tr("値", "Value"),
                tr("ステータス", "Status"),
            ],
            rows: obs_rows,
        });
    }
    if !rx_rows.is_empty() {
        sections.push(TableSection {
            title: tr("処方情報 (RXE/RXO)", "Medications (RXE/RXO)"),
            headers: vec![tr("薬剤", "Medication"), tr("用量", "Dose")],
            rows: rx_rows,
        });
    }

    let title = if msg_type.is_empty() {
        tr("HL7 v2.x 医療電文", "HL7 v2.x Message")
    } else {
        tr(
            &format!("HL7 v2.x 医療電文 ({msg_type})"),
            &format!("HL7 v2.x Message ({msg_type})"),
        )
    };
    Ok(GovDocument {
        kind: DocKind::FhirDocument,
        format_id: Some("hl7-v2".into()),
        title,
        root_element: "MSH".into(),
        namespace: None,
        stylesheet_href: None,
        metadata,
        sections,
        fields: Vec::new(),
        signatures: Vec::new(),
        package_entries: Vec::new(),
        preview_svg: None,
        diagnostics: Vec::new(),
    })
}
