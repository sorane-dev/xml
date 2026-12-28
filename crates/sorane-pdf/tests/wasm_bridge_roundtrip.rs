// SPDX-License-Identifier: MIT OR Apache-2.0

//! Host-side tests exercising every JSON & WebCrypto bridge entry point in
//! `sorane_pdf::wasm_bridge` (which directly backs `@sorane/pdf` on `wasm32`).

use lopdf::{Dictionary, Document, Object, Stream, content::Content, content::Operation};
use sorane_pdf::wasm_bridge;

fn build_sample_pdf() -> Vec<u8> {
    let mut doc = Document::with_version("1.7");
    let pages_id = doc.new_object_id();
    let font_id = doc.add_object(Dictionary::from_iter([
        ("Type", Object::Name(b"Font".to_vec())),
        ("Subtype", Object::Name(b"Type1".to_vec())),
        ("BaseFont", Object::Name(b"Helvetica".to_vec())),
    ]));
    let resources_id = doc.add_object(Dictionary::from_iter([(
        "Font",
        Object::Dictionary(Dictionary::from_iter([("F1", Object::Reference(font_id))])),
    )]));
    let content = Content {
        operations: vec![
            Operation::new("BT", vec![]),
            Operation::new("Tf", vec![Object::Name(b"F1".to_vec()), 12.into()]),
            Operation::new("Td", vec![50.into(), 700.into()]),
            Operation::new("Tj", vec![Object::string_literal("Sorane PDF Wasm Bridge")]),
            Operation::new("ET", vec![]),
        ],
    };
    let content_id = doc.add_object(Stream::new(Dictionary::new(), content.encode().unwrap()));
    let page_id = doc.add_object(Dictionary::from_iter([
        ("Type", Object::Name(b"Page".to_vec())),
        ("Parent", Object::Reference(pages_id)),
        ("Resources", Object::Reference(resources_id)),
        (
            "MediaBox",
            Object::Array(vec![0.into(), 0.into(), 595.into(), 842.into()]),
        ),
        ("Contents", Object::Reference(content_id)),
    ]));
    doc.objects.insert(
        pages_id,
        Object::Dictionary(Dictionary::from_iter([
            ("Type", Object::Name(b"Pages".to_vec())),
            ("Kids", Object::Array(vec![Object::Reference(page_id)])),
            ("Count", Object::Integer(1)),
        ])),
    );
    let catalog_id = doc.add_object(Dictionary::from_iter([
        ("Type", Object::Name(b"Catalog".to_vec())),
        ("Pages", Object::Reference(pages_id)),
    ]));
    doc.trailer.set("Root", Object::Reference(catalog_id));
    let mut out = Vec::new();
    doc.save_to(&mut out).expect("save PDF");
    out
}

#[test]
fn wasm_bridge_core_inspect_render_audit_disarm_and_embed() {
    let pdf = build_sample_pdf();

    let info_json = wasm_bridge::inspect_pdf_json(&pdf).expect("inspect JSON");
    let info: serde_json::Value = serde_json::from_str(&info_json).expect("parse inspect JSON");
    assert_eq!(info["page_count"], 1);

    let svg = wasm_bridge::render_pdf_page_svg_str(&pdf, 1).expect("render page 1 SVG");
    assert!(svg.starts_with("<svg"));
    assert!(svg.contains("Sorane PDF Wasm Bridge"));
    assert!(!svg.contains("style="));

    let pages_json = wasm_bridge::render_pdf_pages_svg_json(&pdf, Some(4)).expect("render pages");
    let pages: serde_json::Value = serde_json::from_str(&pages_json).expect("parse pages");
    assert_eq!(pages.as_array().unwrap().len(), 1);

    let html = wasm_bridge::render_pdf_pages_html_str(&pdf, Some(4)).expect("render HTML");
    assert!(html.contains("<svg"));

    let audit_json = wasm_bridge::audit_pdf_security_json(&pdf, None).expect("audit JSON");
    let audit: serde_json::Value = serde_json::from_str(&audit_json).expect("parse audit");
    assert_eq!(audit["safe"], true);

    let disarm_json =
        wasm_bridge::disarm_pdf_json(&pdf, Some(r#"{"strict":true}"#)).expect("disarm JSON");
    let disarmed: serde_json::Value = serde_json::from_str(&disarm_json).expect("parse disarm");
    assert_eq!(disarmed["report"]["output_safe"], true);
    assert!(!disarmed["disarmed_pdf_base64"].as_str().unwrap().is_empty());

    let disarmed_raw =
        wasm_bridge::disarm_pdf_bytes(&pdf, Some(r#"{"strict":false}"#)).expect("disarm bytes");
    assert!(disarmed_raw.starts_with(b"%PDF-"));

    let xmp = br#"<?xpacket begin="" id="W5M0MpCehiHzreSzNTczkc9d"?><x:xmpmeta xmlns:x="adobe:ns:meta/"><rdf:RDF xmlns:rdf="http://www.w3.org/1999/02/22-rdf-syntax-ns#"/></x:xmpmeta><?xpacket end="w"?>"#;
    let hybrid = wasm_bridge::embed_pdf_a3_hybrid_bytes(
        &pdf,
        b"<Invoice><ID>INV-001</ID></Invoice>",
        Some(xmp),
        r#"{"filename":"factur-x.xml","mime_type":"application/xml","relationship":"alternative","description":"Hybrid invoice"}"#,
    )
    .expect("embed PDF/A-3 hybrid");
    let hybrid_info: serde_json::Value =
        serde_json::from_str(&wasm_bridge::inspect_pdf_json(&hybrid).unwrap()).unwrap();
    let embedded = hybrid_info["embedded_files"].as_array().unwrap();
    assert_eq!(embedded.len(), 1);
    assert_eq!(embedded[0]["name"], "factur-x.xml");
    assert!(
        hybrid_info["xmp_metadata_xml"]
            .as_str()
            .unwrap()
            .contains("x:xmpmeta")
    );

    let presets_json = wasm_bridge::trust_presets_json().expect("trust presets JSON");
    let presets: serde_json::Value = serde_json::from_str(&presets_json).unwrap();
    assert!(presets.is_array());
    #[cfg(feature = "jp-trust-anchors")]
    assert!(!presets.as_array().unwrap().is_empty());
}

#[test]
fn ecdsa_p1363_to_der_handles_high_bit_and_leading_zeros() {
    // r has high bit set (needs 0x00 prefix), s has leading zeros (must strip)
    let mut raw = [0u8; 64];
    raw[0] = 0x80;
    raw[31] = 0x01;
    raw[63] = 0x7F;
    let der = wasm_bridge::ecdsa_p1363_to_der(&raw).expect("convert P1363 to DER");
    // Expected: 30 <len> 02 21 00 80 ... 01 02 01 7F
    assert_eq!(der[0], 0x30);
    assert_eq!(der[2], 0x02);
    assert_eq!(der[3], 33); // 32 + 1 sign pad byte
    assert_eq!(der[4], 0x00);
    assert_eq!(der[5], 0x80);
    let s_pos = 2 + 2 + 33;
    assert_eq!(der[s_pos], 0x02);
    assert_eq!(der[s_pos + 1], 1);
    assert_eq!(der[s_pos + 2], 0x7F);

    // Invalid lengths rejected
    assert!(wasm_bridge::ecdsa_p1363_to_der(&[]).is_err());
    assert!(wasm_bridge::ecdsa_p1363_to_der(&[1, 2, 3]).is_err());
}

#[cfg(feature = "pades")]
mod pades_webcrypto_bridge_tests {
    use super::*;
    use p256::ecdsa::{DerSignature, Signature, SigningKey, signature::Signer};

    fn der_tlv(tag: u8, body: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(4 + body.len());
        out.push(tag);
        let len = body.len();
        if len < 0x80 {
            out.push(len as u8);
        } else if len <= 0xFF {
            out.push(0x81);
            out.push(len as u8);
        } else {
            out.push(0x82);
            out.extend_from_slice(&(len as u16).to_be_bytes());
        }
        out.extend_from_slice(body);
        out
    }

    fn der_seq(items: &[Vec<u8>]) -> Vec<u8> {
        let mut body = Vec::new();
        for item in items {
            body.extend_from_slice(item);
        }
        der_tlv(0x30, &body)
    }

    fn der_set(items: &[Vec<u8>]) -> Vec<u8> {
        let mut body = Vec::new();
        for item in items {
            body.extend_from_slice(item);
        }
        der_tlv(0x31, &body)
    }

    fn der_oid(content: &[u8]) -> Vec<u8> {
        der_tlv(0x06, content)
    }

    fn der_bit_string(bytes: &[u8]) -> Vec<u8> {
        let mut body = Vec::with_capacity(1 + bytes.len());
        body.push(0);
        body.extend_from_slice(bytes);
        der_tlv(0x03, &body)
    }

    fn der_name(cn: &str) -> Vec<u8> {
        let rdn = der_set(&[der_seq(&[
            der_oid(&[0x55, 0x04, 0x03]),
            der_tlv(0x0C, cn.as_bytes()),
        ])]);
        der_seq(&[rdn])
    }

    fn issue_p256_cert(
        serial: u8,
        issuer_cn: &str,
        subject_cn: &str,
        subject_key: &SigningKey,
        issuer_key: &SigningKey,
        is_ca: bool,
    ) -> Vec<u8> {
        let sig_alg = der_seq(&[der_oid(&[0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x04, 0x03, 0x02])]);
        let ec_alg = der_seq(&[
            der_oid(&[0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x02, 0x01]),
            der_oid(&[0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07]),
        ]);
        let pub_point = subject_key.verifying_key().to_sec1_point(false);
        let spki = der_seq(&[ec_alg, der_bit_string(pub_point.as_bytes())]);
        let validity = der_seq(&[
            der_tlv(0x17, b"250101000000Z"),
            der_tlv(0x17, b"350101000000Z"),
        ]);
        let bc_val = if is_ca {
            der_seq(&[der_tlv(0x01, &[0xFF])])
        } else {
            der_seq(&[])
        };
        let bc = der_seq(&[
            der_oid(&[0x55, 0x1D, 0x13]),
            der_tlv(0x01, &[0xFF]),
            der_tlv(0x04, &bc_val),
        ]);
        let ku_bits = if is_ca {
            vec![0x01, 0x06]
        } else {
            vec![0x06, 0xC0]
        };
        let ku = der_seq(&[
            der_oid(&[0x55, 0x1D, 0x0F]),
            der_tlv(0x01, &[0xFF]),
            der_tlv(0x04, &der_tlv(0x03, &ku_bits)),
        ]);
        let tbs = der_seq(&[
            der_tlv(0xA0, &der_tlv(0x02, &[0x02])), // v3
            der_tlv(0x02, &[serial]),
            sig_alg.clone(),
            der_name(issuer_cn),
            validity,
            der_name(subject_cn),
            spki,
            der_tlv(0xA3, &der_seq(&[bc, ku])),
        ]);
        let sig: DerSignature = issuer_key.sign(&tbs);
        der_seq(&[tbs, sig_alg, der_bit_string(sig.as_bytes())])
    }

    #[test]
    fn webcrypto_p1363_two_phase_pades_sign_verify_dss_and_docts_roundtrip() {
        let pdf = build_sample_pdf();
        let ca_key = SigningKey::from_bytes(&[0x11u8; 32].into()).expect("valid CA P-256 key");
        let leaf_key = SigningKey::from_bytes(&[0x42u8; 32].into()).expect("valid leaf P-256 key");
        let ca_cert_der = issue_p256_cert(
            1,
            "Sorane WebCrypto Test Root CA",
            "Sorane WebCrypto Test Root CA",
            &ca_key,
            &ca_key,
            true,
        );
        let cert_der = issue_p256_cert(
            2,
            "Sorane WebCrypto Test Root CA",
            "Sorane WebCrypto Test Signer",
            &leaf_key,
            &ca_key,
            false,
        );

        let opts_json = r#"{
            "digest_algorithm": "sha256",
            "signature_algorithm": "ecdsa-sha256",
            "field_name": "WebCryptoSig1",
            "signer_name": "WebCrypto Alice",
            "reason": "Browser PAdES Test",
            "location": "Tokyo, JP",
            "signing_time_unix_seconds": 1767225600,
            "doc_mdp_permission": 2,
            "visible_signature": {
                "page_number": 1,
                "rect": [36, 36, 260, 112],
                "title": "Signed via WebCrypto"
            }
        }"#;

        let prepared =
            wasm_bridge::prepare_pades_signature_from_json(&pdf, &cert_der, &[], Some(opts_json))
                .expect("prepare PAdES signature");

        // Simulate browser WebCrypto crypto.subtle.sign({ name: "ECDSA", hash: "SHA-256" })
        // which outputs raw 64-byte IEEE P1363 (r || s).
        let raw_p1363: Signature = leaf_key.sign(prepared.signed_attrs_der());
        let p1363_bytes = raw_p1363.to_bytes();
        assert_eq!(p1363_bytes.len(), 64);

        let der_sig = wasm_bridge::ecdsa_p1363_to_der(&p1363_bytes).expect("P1363 -> DER");
        let signed_pdf = prepared
            .finalize(&der_sig, None)
            .expect("finalize PAdES PDF");

        // 1. Verify signature integrity via JSON bridge
        let verify_json =
            wasm_bridge::verify_pdf_signatures_json(&signed_pdf).expect("verify JSON");
        let results: serde_json::Value = serde_json::from_str(&verify_json).unwrap();
        let list = results.as_array().unwrap();
        assert_eq!(list.len(), 1);
        assert_eq!(list[0]["check"]["status"], "match");
        assert_eq!(list[0]["signer_name"], "WebCrypto Alice");
        assert_eq!(list[0]["doc_mdp_permission"], 2);

        // 2. Verify with explicit offline trust anchor (at 2026-01-01T00:00:00Z = 1767225600)
        let trust_json = wasm_bridge::verify_pdf_signatures_with_trust_json(
            &signed_pdf,
            vec![ca_cert_der],
            vec![],
            vec![],
            vec![],
            1_767_225_600,
            false,
        )
        .expect("verify with trust JSON");
        let trust_results: serde_json::Value = serde_json::from_str(&trust_json).unwrap();
        assert_eq!(trust_results[0]["signer_trust"], "path_validated");

        // 3. Render page 1 and confirm the visible WebCrypto signature stamp appears in SVG
        let svg = wasm_bridge::render_pdf_page_svg_str(&signed_pdf, 1).expect("render signed SVG");
        assert!(svg.contains("Signed via WebCrypto"));
        assert!(svg.contains("WebCrypto Alice"));
        assert!(!svg.contains("style="));

        // 4. Append /DSS (PAdES-B-LT) and prepare DocTimeStamp (PAdES-B-LTA)
        let lt_pdf = wasm_bridge::append_pdf_dss_from_parts(
            &signed_pdf,
            vec![cert_der.clone()],
            vec![],
            vec![],
            None,
        )
        .expect("append DSS");
        let lt_verify: serde_json::Value =
            serde_json::from_str(&wasm_bridge::verify_pdf_signatures_json(&lt_pdf).unwrap())
                .unwrap();
        assert_eq!(lt_verify[0]["check"]["status"], "match");
        assert_eq!(lt_verify[0]["post_signature_update"], "ltv_only");
        assert_eq!(lt_verify[0]["pades_ltv"]["dss_certs_count"], 1);

        let prepared_ts = wasm_bridge::prepare_pdf_doc_timestamp_from_json(
            &lt_pdf,
            Some(r#"{"field_name":"WebCryptoDocTS"}"#),
        )
        .expect("prepare DocTimeStamp");
        let req_der = prepared_ts
            .timestamp_req_der(sorane_trust::DigestAlgorithm::Sha256)
            .expect("build TimeStampReq DER");
        assert_eq!(req_der[0], 0x30); // DER SEQUENCE
    }
}
