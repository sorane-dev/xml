// SPDX-License-Identifier: MIT OR Apache-2.0

//! Contract tests verifying that real `sorane-xml` serialized outputs conform to the
//! official Draft 2020-12 JSON Schemas in `schemas/`.

use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};

use serde_json::Value;
use sorane_xml::{
    DisarmOptions, DocKind, FormatRegistry, LtvEvidenceBundle, SecurityFindingCode,
    build_ltv_upgrade_request, diff_xml, disarm_xml, inspect,
};

fn schemas_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../schemas")
}

fn load_schema(filename: &str) -> Value {
    let path = schemas_dir().join(filename);
    let raw = fs::read_to_string(&path)
        .unwrap_or_else(|e| panic!("failed to read schema {}: {e}", path.display()));
    let schema: Value = serde_json::from_str(&raw)
        .unwrap_or_else(|e| panic!("failed to parse schema {}: {e}", path.display()));
    assert_eq!(
        schema.get("$schema").and_then(Value::as_str),
        Some("https://json-schema.org/draft/2020-12/schema"),
        "{filename} must declare Draft 2020-12"
    );
    let id = schema
        .get("$id")
        .and_then(Value::as_str)
        .unwrap_or_default();
    assert!(
        id.starts_with("https://sorane.dev/schemas/") && id.ends_with(".schema.json"),
        "{filename} has invalid $id: {id}"
    );
    schema
}

fn resolve_ref<'a>(root: &'a Value, reference: &str) -> &'a Value {
    let pointer = reference
        .strip_prefix("#/")
        .unwrap_or_else(|| panic!("unsupported $ref: {reference}"));
    let mut node = root;
    for part in pointer.split('/') {
        node = node
            .get(part)
            .unwrap_or_else(|| panic!("unresolved $ref {reference} at {part}"));
    }
    node
}

fn matches_type(value: &Value, expected: &str) -> bool {
    match expected {
        "null" => value.is_null(),
        "boolean" => value.is_boolean(),
        "integer" => value.as_i64().is_some() || value.as_u64().is_some(),
        "number" => value.is_number(),
        "string" => value.is_string(),
        "array" => value.is_array(),
        "object" => value.is_object(),
        other => panic!("unsupported JSON Schema type: {other}"),
    }
}

fn validate(value: &Value, schema: &Value, root: &Value, path: &str, errors: &mut Vec<String>) {
    if let Some(reference) = schema.get("$ref").and_then(Value::as_str) {
        validate(value, resolve_ref(root, reference), root, path, errors);
        return;
    }

    if let Some(one_of) = schema.get("oneOf").and_then(Value::as_array) {
        let mut matched = 0usize;
        for branch in one_of {
            let mut sub_errors = Vec::new();
            validate(value, branch, root, path, &mut sub_errors);
            if sub_errors.is_empty() {
                matched += 1;
            }
        }
        if matched != 1 {
            errors.push(format!(
                "{path}: expected value to match exactly 1 oneOf branch, matched {matched}"
            ));
        }
        return;
    }

    if let Some(any_of) = schema.get("anyOf").and_then(Value::as_array) {
        let matched = any_of.iter().any(|branch| {
            let mut sub_errors = Vec::new();
            validate(value, branch, root, path, &mut sub_errors);
            sub_errors.is_empty()
        });
        if !matched {
            errors.push(format!(
                "{path}: expected value to match at least 1 anyOf branch"
            ));
        }
        return;
    }

    if let Some(expected_const) = schema.get("const")
        && value != expected_const
    {
        errors.push(format!(
            "{path}: expected const {expected_const}, got {value}"
        ));
    }

    if let Some(enum_values) = schema.get("enum").and_then(Value::as_array)
        && !enum_values.contains(value)
    {
        errors.push(format!("{path}: value {value} not in enum"));
    }

    if let Some(type_decl) = schema.get("type") {
        let allowed: Vec<&str> = match type_decl {
            Value::String(s) => vec![s.as_str()],
            Value::Array(arr) => arr
                .iter()
                .map(|v| v.as_str().expect("type array entries must be strings"))
                .collect(),
            other => panic!("unexpected type declaration: {other}"),
        };
        if !allowed.iter().any(|t| matches_type(value, t)) {
            errors.push(format!(
                "{path}: expected type {}, got {value}",
                allowed.join("|")
            ));
            return;
        }
    }

    if let Some(s) = value.as_str() {
        if let Some(min_len) = schema.get("minLength").and_then(Value::as_u64)
            && (s.chars().count() as u64) < min_len
        {
            errors.push(format!("{path}: string shorter than minLength {min_len}"));
        }
        if let Some(pattern) = schema.get("pattern").and_then(Value::as_str) {
            if pattern == "^[0-9a-f]{64}$"
                && (s.len() != 64
                    || !s
                        .bytes()
                        .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)))
            {
                errors.push(format!("{path}: {s:?} is not 64-char lowercase hex"));
            } else if pattern == "^[A-Za-z0-9+/=\\r\\n]+$"
                && (s.is_empty()
                    || !s.bytes().all(|b| {
                        b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'=' | b'\r' | b'\n')
                    }))
            {
                errors.push(format!("{path}: {s:?} is not valid base64 characters"));
            }
        }
    }

    if let Some(n) = value.as_f64() {
        if let Some(min) = schema.get("minimum").and_then(Value::as_f64)
            && n < min
        {
            errors.push(format!("{path}: {n} < minimum {min}"));
        }
        if let Some(max) = schema.get("maximum").and_then(Value::as_f64)
            && n > max
        {
            errors.push(format!("{path}: {n} > maximum {max}"));
        }
    }

    if let Some(arr) = value.as_array() {
        if let Some(min_items) = schema.get("minItems").and_then(Value::as_u64)
            && (arr.len() as u64) < min_items
        {
            errors.push(format!("{path}: array length < minItems {min_items}"));
        }
        if let Some(max_items) = schema.get("maxItems").and_then(Value::as_u64)
            && (arr.len() as u64) > max_items
        {
            errors.push(format!("{path}: array length > maxItems {max_items}"));
        }
        if let Some(item_schema) = schema.get("items") {
            for (idx, item) in arr.iter().enumerate() {
                validate(item, item_schema, root, &format!("{path}[{idx}]"), errors);
            }
        }
    }

    if let Some(obj) = value.as_object() {
        if let Some(required) = schema.get("required").and_then(Value::as_array) {
            for req in required {
                let req_key = req.as_str().expect("required key must be string");
                if !obj.contains_key(req_key) {
                    errors.push(format!("{path}: missing required property {req_key:?}"));
                }
            }
        }
        let props = schema.get("properties").and_then(Value::as_object);
        let addl = schema.get("additionalProperties");
        for (k, v) in obj {
            if let Some(prop_schema) = props.and_then(|p| p.get(k)) {
                validate(v, prop_schema, root, &format!("{path}.{k}"), errors);
            } else if addl == Some(&Value::Bool(false)) {
                errors.push(format!("{path}: unexpected additional property {k:?}"));
            } else if let Some(addl_schema) = addl.filter(|v| v.is_object()) {
                validate(v, addl_schema, root, &format!("{path}.{k}"), errors);
            }
        }
    }
}

fn assert_conforms(value: &Value, schema: &Value, label: &str) {
    let mut errors = Vec::new();
    validate(value, schema, schema, "$", &mut errors);
    assert!(
        errors.is_empty(),
        "{label} failed schema validation:\n{}\nserialized value:\n{}",
        errors.join("\n"),
        serde_json::to_string_pretty(value).unwrap()
    );
}

#[test]
fn all_eight_schemas_exist_and_have_canonical_metadata() {
    let expected = [
        "cdr-disarm-report.schema.json",
        "font-bundle-manifest.schema.json",
        "gov-document.schema.json",
        "ltv-evidence-bundle.schema.json",
        "render-envelope.schema.json",
        "semantic-diff.schema.json",
        "verification-report.schema.json",
        "xml-view.schema.json",
        "xsl-catalog-manifest.schema.json",
    ];
    for name in expected {
        let _ = load_schema(name);
    }
}

#[test]
fn gov_document_schema_matches_all_doc_kinds_and_real_outputs() {
    let schema = load_schema("gov-document.schema.json");

    let all_kinds = [
        DocKind::EgovOfficial,
        DocKind::EgovPackage,
        DocKind::Etax,
        DocKind::TaxDeductionCert,
        DocKind::Eltax,
        DocKind::MojTouki,
        DocKind::MynaHealthCheck,
        DocKind::MynaMedicalExpense,
        DocKind::JpPintInvoice,
        DocKind::JmaDisaster,
        DocKind::LAlertCommons,
        DocKind::JpoPatent,
        DocKind::CalsEc,
        DocKind::EgovLaw,
        DocKind::FhirDocument,
        DocKind::Iso20022,
        DocKind::MojCadastralMap,
        DocKind::EdinetXbrl,
        DocKind::PmdaPackageInsert,
        DocKind::LandXml,
        DocKind::GsiGml,
        DocKind::PlateauCityGml,
        DocKind::BoringLog,
        DocKind::GeoXml,
        DocKind::SecurityAdvisoryXml,
        DocKind::AcademicPublicationXml,
        DocKind::WebFeedXml,
        DocKind::BimIfcXml,
        DocKind::DataCatalogXml,
        DocKind::AuthPolicyXml,
        DocKind::OfficeXml,
        DocKind::TaxCertificateOrPoa,
        DocKind::PoliticalFundsReport,
        DocKind::VehicleInspectionCert,
        DocKind::EstatSdmx,
        DocKind::SocialInsuranceNotice,
        DocKind::EegsEnvReport,
        DocKind::PmdaIcsr,
        DocKind::OecdTaxExchange,
        DocKind::NdlDcndl,
        DocKind::EuEforms,
        DocKind::UncefactCii,
        DocKind::AkomaNtoso,
        DocKind::NtaPublicApi,
        DocKind::JpProcurement,
        DocKind::MynaPersonalRecord,
        DocKind::BuildingConfirmation,
        DocKind::JpArchiveDiet,
        DocKind::PmdaEctd,
        DocKind::JpTradeCustoms,
        DocKind::JpEnvMonitoring,
        DocKind::JpInfraAviation,
        DocKind::JpResearchWelfareElection,
        DocKind::CdiscDefineXml,
        DocKind::EtsiTrustList,
        DocKind::OcctoPowerPlan,
        DocKind::DigitalArchiveXml,
        DocKind::GeoMetadataOgc,
        DocKind::TransitItsXml,
        DocKind::EducationXml,
        DocKind::MicRadioLicense,
        DocKind::StBridgeXml,
        DocKind::IheXdsMetadata,
        DocKind::QuakeStationXml,
        DocKind::CriticalInfraXml,
        DocKind::GleifLeiXml,
        DocKind::CustomXmlView,
        DocKind::PdfDocument,
        DocKind::GenericXml,
    ];

    for kind in &all_kinds {
        let serialized = serde_json::to_value(kind).unwrap();
        assert_eq!(
            serialized.as_str(),
            Some(kind.as_str()),
            "DocKind::{kind:?} serde name must match as_str()"
        );
        let parsed: DocKind = serde_json::from_value(serialized).unwrap();
        assert_eq!(parsed, *kind);
    }
    // Legacy kebab-case aliases remain accepted during deserialization.
    for (legacy, expected) in [
        ("pmda-package-insert", DocKind::PmdaPackageInsert),
        ("land-xml", DocKind::LandXml),
        ("plateau-city-gml", DocKind::PlateauCityGml),
        ("geo-xml", DocKind::GeoXml),
        ("tax-certificate-or-poa", DocKind::TaxCertificateOrPoa),
        ("political-funds-report", DocKind::PoliticalFundsReport),
        ("vehicle-inspection-cert", DocKind::VehicleInspectionCert),
        ("social-insurance-notice", DocKind::SocialInsuranceNotice),
    ] {
        let parsed: DocKind = serde_json::from_str(&format!("\"{legacy}\"")).unwrap();
        assert_eq!(parsed, expected);
    }

    let rust_serialized: BTreeSet<String> = all_kinds
        .iter()
        .map(|k| {
            serde_json::to_value(k)
                .unwrap()
                .as_str()
                .unwrap()
                .to_string()
        })
        .collect();
    let schema_enum: BTreeSet<String> = schema["$defs"]["docKind"]["enum"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap().to_string())
        .collect();
    assert_eq!(
        rust_serialized, schema_enum,
        "gov-document.schema.json docKind enum drifted from Rust DocKind serde serialization"
    );

    // 1. Generic XML document
    let generic = inspect(br#"<?xml version="1.0" encoding="UTF-8"?><Notice><Title>Test</Title><Amount>1000</Amount></Notice>"#).unwrap();
    assert_conforms(
        &serde_json::to_value(&generic).unwrap(),
        &schema,
        "generic GovDocument",
    );

    // 2. Declarative xml_view document (populates format_id + metadata)
    let view_json = br#"{
      "version": 2,
      "id": "contract-demo",
      "title": "Contract Demo",
      "root": { "name": "Demo" },
      "entries": [
        { "kind": "field", "path": ["Amount"], "label": "Amount", "format": "jpy" }
      ]
    }"#;
    let registry = FormatRegistry::builtin().with_view_json(view_json).unwrap();
    let custom = registry
        .inspect(br#"<Demo><Amount>25000</Amount></Demo>"#)
        .unwrap();
    assert_conforms(
        &serde_json::to_value(&custom).unwrap(),
        &schema,
        "custom xml_view GovDocument",
    );

    // 3. International UBL / JP PINT invoice (populates table sections)
    let invoice_xml = br#"<?xml version="1.0" encoding="UTF-8"?>
    <Invoice xmlns="urn:oasis:names:specification:ubl:schema:xsd:Invoice-2"
             xmlns:cbc="urn:oasis:names:specification:ubl:schema:xsd:CommonBasicComponents-2"
             xmlns:cac="urn:oasis:names:specification:ubl:schema:xsd:CommonAggregateComponents-2">
      <cbc:ID>INV-2026-001</cbc:ID>
      <cbc:IssueDate>2026-12-27</cbc:IssueDate>
      <cbc:DocumentCurrencyCode>JPY</cbc:DocumentCurrencyCode>
      <cac:LegalMonetaryTotal>
        <cbc:PayableAmount currencyID="JPY">11000</cbc:PayableAmount>
      </cac:LegalMonetaryTotal>
    </Invoice>"#;
    let invoice = inspect(invoice_xml).unwrap();
    assert_conforms(
        &serde_json::to_value(&invoice).unwrap(),
        &schema,
        "UBL Invoice GovDocument",
    );
}

#[test]
fn cdr_disarm_report_schema_matches_all_finding_codes_and_real_outputs() {
    let schema = load_schema("cdr-disarm-report.schema.json");

    let all_codes = [
        SecurityFindingCode::DoctypeExternalSystem,
        SecurityFindingCode::DoctypeInternalSubset,
        SecurityFindingCode::ExternalEntityDeclaration,
        SecurityFindingCode::ParameterEntityDeclaration,
        SecurityFindingCode::EntityExpansionRisk,
        SecurityFindingCode::XIncludeDirective,
        SecurityFindingCode::ExternalSchemaLocation,
        SecurityFindingCode::ExternalStylesheetPi,
        SecurityFindingCode::ExternalXmlBase,
        SecurityFindingCode::ExternalXlinkReference,
        SecurityFindingCode::XsltExternalDocument,
        SecurityFindingCode::XsltScriptExtension,
        SecurityFindingCode::DuplicateIdAttribute,
        SecurityFindingCode::SignatureWrappingRisk,
        SecurityFindingCode::UnsafeXmlEncoding,
        SecurityFindingCode::InputSizeLimitExceeded,
        SecurityFindingCode::MalformedXml,
        SecurityFindingCode::ZipEntryUnsafePath,
        SecurityFindingCode::ZipBombRisk,
        SecurityFindingCode::PdfJavaScript,
        SecurityFindingCode::PdfActiveAction,
        SecurityFindingCode::PdfXfaForm,
        SecurityFindingCode::PdfExternalUri,
        SecurityFindingCode::PdfEmbeddedFile,
        SecurityFindingCode::PdfEncrypted,
        SecurityFindingCode::PdfShadowUpdateRisk,
        SecurityFindingCode::MalformedPdf,
    ];
    let rust_codes: BTreeSet<String> = all_codes
        .iter()
        .map(|c| {
            serde_json::to_value(c)
                .unwrap()
                .as_str()
                .unwrap()
                .to_string()
        })
        .collect();
    let schema_codes: BTreeSet<String> =
        schema["$defs"]["securityFinding"]["properties"]["code"]["enum"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v.as_str().unwrap().to_string())
            .collect();
    assert_eq!(
        rust_codes, schema_codes,
        "cdr-disarm-report.schema.json SecurityFindingCode enum drifted from Rust"
    );

    let hostile = br#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE notice SYSTEM "https://evil.example/xxe.dtd">
<?xml-stylesheet type="text/xsl" href="https://evil.example/evil.xsl"?>
<Notice><Body>Safe body</Body></Notice>"#;
    let disarmed = disarm_xml(hostile, &DisarmOptions::default()).unwrap();
    assert_conforms(
        &serde_json::to_value(&disarmed.report).unwrap(),
        &schema,
        "DisarmReport",
    );
}

#[test]
fn semantic_diff_schema_matches_real_diff_output() {
    let schema = load_schema("semantic-diff.schema.json");
    let before =
        br#"<Notice><Title>v1</Title><OldField>gone</OldField><Amount>100</Amount></Notice>"#;
    let after =
        br#"<Notice><Title>v2</Title><Amount>200</Amount><NewField>added</NewField></Notice>"#;
    let report = diff_xml(before, after).unwrap();
    assert!(report.total_changes >= 3);
    assert_conforms(
        &serde_json::to_value(&report).unwrap(),
        &schema,
        "XmlDiffReport",
    );
}

#[test]
fn ltv_evidence_bundle_schema_matches_real_request_and_bundle() {
    let schema = load_schema("ltv-evidence-bundle.schema.json");
    let xml =
        br#"<?xml version="1.0" encoding="UTF-8"?><Notice><Body>Signed payload</Body></Notice>"#;
    let req = build_ltv_upgrade_request(xml).unwrap();
    assert_conforms(
        &serde_json::to_value(&req).unwrap(),
        &schema,
        "LtvUpgradeRequest",
    );

    let bundle = LtvEvidenceBundle {
        version: 1,
        document_sha256: req.document_sha256.clone(),
        assembled_at_unix: 1_798_329_600,
        tsa_id: Some("jp-tsa".to_string()),
        tsa_responses_base64: vec!["MAMBAAE=".to_string()],
        crls_base64: Vec::new(),
        ocsp_responses_base64: Vec::new(),
        intermediates_base64: Vec::new(),
    };
    assert_conforms(
        &serde_json::to_value(&bundle).unwrap(),
        &schema,
        "LtvEvidenceBundle",
    );
}

#[cfg(feature = "signature-verification")]
#[test]
fn verification_report_schema_matches_real_xml_signature_output() {
    use sorane_xml::verify_xml_signatures;

    let schema = load_schema("verification-report.schema.json");

    // Unsigned XML -> empty array []
    let empty = verify_xml_signatures(br#"<Notice><Body>plain</Body></Notice>"#).unwrap();
    assert!(empty.is_empty());
    assert_conforms(
        &serde_json::to_value(&empty).unwrap(),
        &schema,
        "empty XmlSignatureVerification list",
    );

    // Document with a minimal <ds:Signature> block -> exercises XmlSignatureVerification fields
    let signed_like = br##"<?xml version="1.0" encoding="UTF-8"?>
<Notice Id="doc-1">
  <Body>Hello</Body>
  <ds:Signature xmlns:ds="http://www.w3.org/2000/09/xmldsig#" Id="sig-1">
    <ds:SignedInfo>
      <ds:CanonicalizationMethod Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/>
      <ds:SignatureMethod Algorithm="http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"/>
      <ds:Reference URI="#doc-1">
        <ds:Transforms>
          <ds:Transform Algorithm="http://www.w3.org/2000/09/xmldsig#enveloped-signature"/>
        </ds:Transforms>
        <ds:DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"/>
        <ds:DigestValue>AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=</ds:DigestValue>
      </ds:Reference>
    </ds:SignedInfo>
    <ds:SignatureValue>AQID</ds:SignatureValue>
  </ds:Signature>
</Notice>"##;
    let results = verify_xml_signatures(signed_like).unwrap();
    assert_eq!(results.len(), 1);
    assert_conforms(
        &serde_json::to_value(&results).unwrap(),
        &schema,
        "non-empty XmlSignatureVerification list",
    );
}

#[cfg(feature = "ooxml")]
#[test]
fn render_envelope_schema_matches_real_ooxml_output() {
    use sorane_xml::{
        OoxmlKind, RenderOutputFormat, RenderTrustState, audit_ooxml, build_render_envelope,
        canonical_options_sha256,
    };

    let schema = load_schema("render-envelope.schema.json");
    let raw = b"not-a-zip-synthetic-input";
    let audit = audit_ooxml(raw);
    let opts_sha = canonical_options_sha256(&sorane_xml::OoxmlRenderOptions::default()).unwrap();
    let envelope = build_render_envelope(
        raw,
        OoxmlKind::Docx,
        opts_sha,
        RenderOutputFormat::StrictCspHtml,
        b"<article></article>",
        true,
        RenderTrustState::ServerVerified,
        &audit,
        Vec::new(),
    );
    assert_conforms(
        &serde_json::to_value(&envelope).unwrap(),
        &schema,
        "RenderEnvelope",
    );
}
