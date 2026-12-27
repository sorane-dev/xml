// SPDX-License-Identifier: MIT OR Apache-2.0

//! Adversarial & deterministic mutation fuzzing tests for `sorane-xml` v1.0 readiness.
//!
//! Verifies zero panics and bounded execution across XML, XSLT, CDR, diff, IVS, PII,
//! LTV bundle, ZIP, and PDF/XML signature verifiers under malformed and hostile inputs.

use sorane_xml::{
    DisarmOptions, FormatRegistry, LtvEvidenceBundle, ProcessDocumentOptions, RedactionMode,
    analyze_ivs_xml, audit_xml_security, build_ltv_upgrade_request, detect_pii_in_document,
    diff_xml, disarm_svg, disarm_xml, extract_font_coverage_xml, inspect, process_document,
    redact_document,
};

struct XorShift64(u64);

impl XorShift64 {
    fn next_u64(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }

    fn next_usize(&mut self, bound: usize) -> usize {
        if bound == 0 {
            0
        } else {
            (self.next_u64() as usize) % bound
        }
    }

    fn mutate(&mut self, seed: &[u8]) -> Vec<u8> {
        let mut out = seed.to_vec();
        let ops = 1 + self.next_usize(6);
        for _ in 0..ops {
            let mode = self.next_usize(5);
            match mode {
                0 if !out.is_empty() => {
                    let i = self.next_usize(out.len());
                    out[i] ^= (1u8 << (self.next_usize(8) as u8)) | 0x01;
                }
                1 if out.len() > 2 => {
                    let i = self.next_usize(out.len());
                    let j = (i + 1 + self.next_usize(8)).min(out.len());
                    out.drain(i..j);
                }
                2 if out.len() < 4096 => {
                    let i = self.next_usize(out.len() + 1);
                    let specials: &[&[u8]] = &[
                        b"<!DOCTYPE x [<!ENTITY a \"&a;&a;\">]>",
                        b"<xi:include href=\"file:///etc/passwd\"/>",
                        b"\x00\xff\xfe",
                        b"<?xml-stylesheet href=\"../../evil.xsl\"?>",
                        b"&amp;#x10ffff;",
                        b"<![CDATA[",
                        b"]]>",
                    ];
                    let chunk = specials[self.next_usize(specials.len())];
                    out.splice(i..i, chunk.iter().copied());
                }
                3 if !out.is_empty() => {
                    let new_len = self.next_usize(out.len());
                    out.truncate(new_len);
                }
                4 if out.len() < 4096 => {
                    let b = (self.next_u64() & 0xff) as u8;
                    out.push(b);
                }
                _ => {}
            }
        }
        out
    }
}

#[test]
fn deeply_nested_xml_is_bounded_and_never_panics() {
    let depth = 512;
    let mut xml = String::with_capacity(depth * 7 + 64);
    xml.push_str(r#"<?xml version="1.0" encoding="UTF-8"?>"#);
    for _ in 0..depth {
        xml.push_str("<a>");
    }
    xml.push_str("leaf");
    for _ in 0..depth {
        xml.push_str("</a>");
    }
    let bytes = xml.as_bytes();
    let _ = audit_xml_security(bytes);
    let _ = inspect(bytes);
    let _ = disarm_xml(bytes, &DisarmOptions::default());
    let _ = diff_xml(bytes, b"<a/>");
    let _ = analyze_ivs_xml(bytes);
    let _ = extract_font_coverage_xml(bytes);
    let _ = build_ltv_upgrade_request(bytes);
}

#[test]
fn hostile_encoding_and_bom_polyglots_never_panic() {
    let payloads: &[&[u8]] = &[
        b"+ADw-script+AD4-alert(1)+ADw-/script+AD4-",
        b"<?xml version=\"1.0\" encoding=\"utf-7\"?><a/>",
        b"\xef\xbb\xbf\xff\xfe\x00\x00<Notice/>",
        b"\xff\xfe<\x00N\x00o\x00t\x00i\x00c\x00e\x00/\x00>\x00",
        b"\xfe\xff\x00<\x00N\x00o\x00t\x00i\x00c\x00e\x00/\x00>",
        b"<?xml version=\"1.0\" encoding=\"shift_jis\"?><Notice>\x81\x40\xff\xff</Notice>",
        b"<?xml version=\"1.0\" encoding=\"euc-jp\"?><Notice>\xa4\xa2\x8f\xff</Notice>",
        b"\x00\x00\x00\x00",
        b"",
    ];
    for payload in payloads {
        let audit = audit_xml_security(payload);
        if payload.starts_with(b"+ADw-")
            || payload.windows(5).any(|w| w.eq_ignore_ascii_case(b"utf-7"))
        {
            assert!(!audit.safe, "UTF-7 payload must be flagged unsafe");
        }
        let _ = inspect(payload);
        let _ = disarm_xml(payload, &DisarmOptions::default());
        let _ = disarm_svg(payload, &DisarmOptions::default());
        let _ = process_document(payload, &ProcessDocumentOptions::default());
        let _ = analyze_ivs_xml(payload);
        let _ = extract_font_coverage_xml(payload);
    }
}

#[test]
fn ltv_evidence_bundle_rejects_adversarial_inputs_cleanly() {
    // 1. Oversized array (> 32 entries)
    let too_many: Vec<String> = (0..40).map(|_| "MAMBAAE=".to_string()).collect();
    let json = serde_json::json!({
        "version": 1,
        "document_sha256": "a".repeat(64),
        "assembled_at_unix": 1798329600u64,
        "tsa_id": "test",
        "tsa_responses_base64": too_many,
        "crls_base64": [],
        "ocsp_responses_base64": [],
        "intermediates_base64": [],
    });
    let err = LtvEvidenceBundle::from_json_bytes(json.to_string().as_bytes());
    assert!(err.is_err(), "bundle with >32 entries must be rejected");

    // 2. Wrong version
    let bad_ver = serde_json::json!({
        "version": 99,
        "document_sha256": "a".repeat(64),
        "assembled_at_unix": 1798329600u64,
        "tsa_id": null,
        "tsa_responses_base64": [],
        "crls_base64": [],
        "ocsp_responses_base64": [],
        "intermediates_base64": [],
    });
    assert!(LtvEvidenceBundle::from_json_bytes(bad_ver.to_string().as_bytes()).is_err());

    // 3. Invalid SHA-256 hex
    let bad_hash = serde_json::json!({
        "version": 1,
        "document_sha256": "not-a-sha256",
        "assembled_at_unix": 1798329600u64,
        "tsa_id": null,
        "tsa_responses_base64": [],
        "crls_base64": [],
        "ocsp_responses_base64": [],
        "intermediates_base64": [],
    });
    assert!(LtvEvidenceBundle::from_json_bytes(bad_hash.to_string().as_bytes()).is_err());

    // 4. Garbage JSON
    assert!(LtvEvidenceBundle::from_json_bytes(b"{not json\x00").is_err());
}

#[cfg(feature = "xslt")]
#[test]
fn recursive_xslt_and_hostile_xpath_are_bounded() {
    use sorane_xml::{PureRustXslt1Engine, SandboxOptions, XsltOptions, render_xml_with_xsl};

    let xml = br#"<Root><Item>1</Item></Root>"#;
    let infinite_xsl = br#"<?xml version="1.0" encoding="UTF-8"?>
<xsl:stylesheet version="1.0" xmlns:xsl="http://www.w3.org/1999/XSL/Transform">
  <xsl:template name="boom">
    <xsl:call-template name="boom"/>
  </xsl:template>
  <xsl:template match="/">
    <xsl:call-template name="boom"/>
  </xsl:template>
</xsl:stylesheet>"#;
    let res = render_xml_with_xsl(
        xml,
        infinite_xsl,
        None,
        &PureRustXslt1Engine,
        &XsltOptions::default(),
        &SandboxOptions::default(),
    );
    assert!(
        res.is_err(),
        "infinite XSLT recursion must terminate with an error"
    );

    let evil_xpath = br#"<?xml version="1.0" encoding="UTF-8"?>
<xsl:stylesheet version="1.0" xmlns:xsl="http://www.w3.org/1999/XSL/Transform">
  <xsl:template match="/">
    <xsl:value-of select="document('file:///etc/passwd')"/>
  </xsl:template>
</xsl:stylesheet>"#;
    let _ = render_xml_with_xsl(
        xml,
        evil_xpath,
        None,
        &PureRustXslt1Engine,
        &XsltOptions::default(),
        &SandboxOptions::default(),
    );
}

#[cfg(feature = "zip")]
#[test]
fn adversarial_zip_mutations_never_panic() {
    use sorane_xml::{audit_zip_security, disarm_zip, inspect_zip};

    let mut rng = XorShift64(0x50a4_0123_4567_89ab);
    // Minimal synthetic ZIP EOCD + LFH seeds
    let seeds: &[&[u8]] = &[
        b"PK\x03\x04\x14\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x10\x00\x00\x00../../etc/passwdPK\x05\x06\x00\x00\x00\x00\x01\x00\x01\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00",
        b"PK\x05\x06\x00\x00\x00\x00\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\x00\x00",
        b"PK\x03\x04\xff\xff\xff\xff",
    ];
    for _ in 0..96 {
        let seed = seeds[rng.next_usize(seeds.len())];
        let mutated = rng.mutate(seed);
        let _ = audit_zip_security(&mutated);
        let _ = inspect_zip(&mutated);
        let _ = disarm_zip(&mutated, &DisarmOptions::default());
    }
}

#[cfg(feature = "pdf-signature-verification")]
#[test]
fn adversarial_pdf_and_xml_signature_mutations_never_panic() {
    use sorane_xml::{
        signature::{SignatureValidation, pdf::verify_pdf_signatures},
        verify_xml_signatures,
    };

    let mut rng = XorShift64(0xdead_beef_cafe_1234);
    let pdf_seeds: &[&[u8]] = &[
        b"%PDF-1.7\n1 0 obj<</Type/Sig/SubFilter/ETSI.CAdES.detached/ByteRange[0 999999999 -1 5]/Contents<308006092a864886f70d010702a080308000000000>>>endobj\ntrailer<</Prev 0>>\n%%EOF",
        b"%PDF-2.0\n\x00\xff\xfe/ByteRange [0 1 2 3] /Contents (\\(abc) startxref 99999999 %%EOF",
    ];
    for _ in 0..64 {
        let seed = pdf_seeds[rng.next_usize(pdf_seeds.len())];
        let mutated = rng.mutate(seed);
        let _ = verify_pdf_signatures(&mutated, SignatureValidation::default());
    }

    let sig_seed = br##"<Doc Id="a"><ds:Signature xmlns:ds="http://www.w3.org/2000/09/xmldsig#"><ds:SignedInfo><ds:Reference URI="#a"><ds:DigestValue>AAAA</ds:DigestValue></ds:Reference></ds:SignedInfo><ds:SignatureValue>AQID</ds:SignatureValue><ds:KeyInfo><ds:X509Data><ds:X509Certificate>MII=</ds:X509Certificate></ds:X509Data></ds:KeyInfo></ds:Signature></Doc>"##;
    for _ in 0..64 {
        let mutated = rng.mutate(sig_seed);
        let _ = verify_xml_signatures(&mutated);
    }
}

#[test]
fn deterministic_xml_svg_and_view_mutation_fuzzer_never_panics() {
    let mut rng = XorShift64(0x1234_5678_9abc_def0);
    let xml_seeds: &[&[u8]] = &[
        br#"<?xml version="1.0" encoding="UTF-8"?><Notice><Title>Test</Title><MyNumber>123456789012</MyNumber></Notice>"#,
        br#"<svg xmlns="http://www.w3.org/2000/svg" onload="alert(1)"><script>x</script><a href="javascript:alert(1)"><rect width="10" height="10"/></a></svg>"#,
        r#"<Law><LawBody><Article Num="1"><ArticleTitle>第一条</ArticleTitle><Paragraph Num="1"><ParagraphSentence><Sentence>辺&#xE0101;テスト</Sentence></ParagraphSentence></Paragraph></Article></LawBody></Law>"#.as_bytes(),
    ];
    let view_seed = br#"{"version":2,"id":"fuzz","title":"Fuzz","root":{"name":"Notice"},"entries":[{"kind":"field","path":["Title"],"label":"Title"}]}"#;

    for _ in 0..160 {
        let seed = xml_seeds[rng.next_usize(xml_seeds.len())];
        let mutated = rng.mutate(seed);
        let _ = audit_xml_security(&mutated);
        if let Ok(doc) = inspect(&mutated) {
            let _ = detect_pii_in_document(&doc);
            let _ = redact_document(&doc, RedactionMode::Pseudonymize);
        }
        let _ = disarm_xml(&mutated, &DisarmOptions::default());
        let _ = disarm_svg(&mutated, &DisarmOptions::default());
        let _ = analyze_ivs_xml(&mutated);
        let _ = extract_font_coverage_xml(&mutated);

        let mutated_view = rng.mutate(view_seed);
        let _ = FormatRegistry::builtin().with_view_json(&mutated_view);
    }
}
