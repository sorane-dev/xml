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

    let mut sections = Vec::new();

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
