// SPDX-License-Identifier: MIT OR Apache-2.0

#![cfg(feature = "pdf-signature-verification")]

use sorane_xml::signature::{
    SignatureCheck, SignatureValidation, SignerTrust,
    pdf::{PdfCoverage, verify_pdf_signatures},
    pki::{
        CertificateValidationOptions, CertificateValidator, RevocationStatus, TimestampValidator,
    },
};

const PDF: &[u8] = include_bytes!("signature-fixtures/timestamp/signed.pdf");
const INCREMENT: &[u8] = include_bytes!("signature-fixtures/timestamp/signed-pdf-increment.bin");
const ROOT: &[u8] = include_bytes!("signature-fixtures/timestamp/root.der");
const CRL: &[u8] = include_bytes!("signature-fixtures/timestamp/root.crl");

fn trust() -> CertificateValidationOptions {
    let time = include_str!("signature-fixtures/timestamp/timestamp-time.txt")
        .trim()
        .parse()
        .unwrap();
    let mut trust = CertificateValidationOptions::new(time, vec![ROOT.to_vec()]);
    trust.crls.push(CRL.to_vec());
    trust
}

#[test]
fn checks_pades_cms_and_signer_using_its_signature_timestamp() {
    let trust = trust();
    let signer = CertificateValidator::new(&trust).unwrap();
    let tsa = TimestampValidator::new(&trust).unwrap();
    let reports = verify_pdf_signatures(
        PDF,
        SignatureValidation {
            signer: Some(&signer),
            tsa: Some(&tsa),
        },
    )
    .unwrap();
    let [report] = reports.as_slice() else {
        panic!("expected one PDF signature");
    };
    assert_eq!(report.coverage, PdfCoverage::CurrentRevision);
    assert_eq!(report.signed_revision_end, Some(PDF.len()));
    assert_eq!(report.check, SignatureCheck::Match);
    assert_eq!(report.signer_trust, SignerTrust::PathValidated);
    let (_, latest) = report
        .timestamp
        .as_ref()
        .unwrap()
        .trusted_interval()
        .unwrap();
    let path = report.certificate_path.as_ref().unwrap();
    assert_eq!(path.verification_time_unix_seconds, latest);
    assert_eq!(path.revocation, RevocationStatus::Good);
}

#[test]
fn distinguishes_the_original_signature_from_a_later_document_timestamp() {
    let updated = [PDF, INCREMENT].concat();
    let tsa = TimestampValidator::new(&trust()).unwrap();
    let reports = verify_pdf_signatures(
        &updated,
        SignatureValidation {
            signer: None,
            tsa: Some(&tsa),
        },
    )
    .unwrap();
    let [earlier, latest] = reports.as_slice() else {
        panic!("expected two PDF signatures");
    };
    assert_eq!(earlier.check, SignatureCheck::Match);
    assert_eq!(earlier.coverage, PdfCoverage::EarlierRevision);
    assert_eq!(earlier.signed_revision_end, Some(PDF.len()));
    assert!(!earlier.document_timestamp);
    assert_eq!(latest.check, SignatureCheck::Match);
    assert_eq!(latest.coverage, PdfCoverage::CurrentRevision);
    assert_eq!(latest.signed_revision_end, Some(updated.len()));
    assert!(latest.document_timestamp);
    assert!(
        latest
            .timestamp
            .as_ref()
            .unwrap()
            .trusted_interval()
            .is_some()
    );
}

#[test]
fn reports_changes_to_signed_bytes_and_incorrect_contents_ranges() {
    let mut changed = PDF.to_vec();
    let text = b"Example";
    let position = changed
        .windows(text.len())
        .position(|part| part == text)
        .unwrap();
    changed[position..position + text.len()].copy_from_slice(b"Changed");
    let reports = verify_pdf_signatures(&changed, SignatureValidation::default()).unwrap();
    assert_eq!(reports[0].coverage, PdfCoverage::CurrentRevision);
    assert_eq!(reports[0].check, SignatureCheck::Mismatch);

    let mut changed = PDF.to_vec();
    let keyword = b"/ByteRange [";
    let position = changed
        .windows(keyword.len())
        .position(|part| part == keyword)
        .unwrap()
        + keyword.len()
        + 11;
    changed[position] = b'1';
    let reports = verify_pdf_signatures(&changed, SignatureValidation::default()).unwrap();
    assert_eq!(reports[0].coverage, PdfCoverage::Unverified);
    assert!(matches!(reports[0].check, SignatureCheck::Unavailable(_)));
}

#[cfg(feature = "cli")]
#[test]
fn cli_checks_pdf_via_the_verify_command() {
    let signed = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/signature-fixtures/timestamp/signed.pdf");
    let output = std::process::Command::new(env!("CARGO_BIN_EXE_sorane-xml"))
        .arg("verify")
        .arg(signed)
        .output()
        .unwrap();
    assert!(output.status.success(), "{output:?}");
    let result: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(result[0]["coverage"], "current_revision");
}

fn find_pdf_contents_hex_span(pdf: &[u8]) -> (usize, usize) {
    let marker = b"/Contents";
    let mut pos = 0;
    while let Some(rel) = pdf[pos..].windows(marker.len()).position(|w| w == marker) {
        let mut cursor = pos + rel + marker.len();
        while cursor < pdf.len() && pdf[cursor].is_ascii_whitespace() {
            cursor += 1;
        }
        if pdf.get(cursor) == Some(&b'<') {
            let start = cursor + 1;
            let end = start + pdf[start..].iter().position(|&b| b == b'>').unwrap();
            return (start, end);
        }
        pos += rel + marker.len();
    }
    panic!("missing /Contents <...> hex string in PDF fixture");
}

fn der_split_tlv(input: &[u8]) -> (&[u8], &[u8], usize) {
    let tag_len = 1usize;
    let len_byte = input[1];
    let (body_len, header_len) = if len_byte < 0x80 {
        (len_byte as usize, tag_len + 1)
    } else {
        let count = (len_byte & 0x7f) as usize;
        let mut val = 0usize;
        for &b in &input[2..2 + count] {
            val = (val << 8) | (b as usize);
        }
        (val, tag_len + 1 + count)
    };
    let end = header_len + body_len;
    (&input[..tag_len], &input[header_len..end], end)
}

#[test]
fn verifies_ber_indefinite_length_cms_in_pdf() {
    let mut ber_pdf = PDF.to_vec();
    let (hex_start, hex_end) = find_pdf_contents_hex_span(&ber_pdf);
    let raw_cms = hex::decode(&ber_pdf[hex_start..hex_end]).unwrap();

    // Rewrite outer ContentInfo SEQUENCE (0x30) and [0] EXPLICIT SignedData (0xA0)
    // to BER indefinite-length encoding (0x80 ... 0x00 0x00) as produced by many
    // real-world PDF signers (Adobe Acrobat, iText, BouncyCastle).
    let (ci_tag, ci_body, _) = der_split_tlv(&raw_cms);
    assert_eq!(ci_tag, [0x30]);
    let (oid_tag, _oid_body, oid_consumed) = der_split_tlv(ci_body);
    assert_eq!(oid_tag, [0x06]);
    let oid_tlv = &ci_body[..oid_consumed];
    let (ctx_tag, ctx_body, _) = der_split_tlv(&ci_body[oid_consumed..]);
    assert_eq!(ctx_tag, [0xa0]);
    let (sd_tag, sd_body, _) = der_split_tlv(ctx_body);
    assert_eq!(sd_tag, [0x30]);

    let mut ber_cms = Vec::new();
    ber_cms.extend_from_slice(&[0x30, 0x80]); // ContentInfo indefinite
    ber_cms.extend_from_slice(oid_tlv);
    ber_cms.extend_from_slice(&[0xa0, 0x80]); // [0] EXPLICIT indefinite
    ber_cms.extend_from_slice(&[0x30, 0x80]); // SignedData indefinite
    ber_cms.extend_from_slice(sd_body);
    ber_cms.extend_from_slice(&[0x00, 0x00, 0x00, 0x00, 0x00, 0x00]); // 3 EOCs

    let slot_bytes = (hex_end - hex_start) / 2;
    assert!(ber_cms.len() <= slot_bytes);
    ber_cms.resize(slot_bytes, 0);
    let hex_encoded = hex::encode(&ber_cms);
    ber_pdf[hex_start..hex_end].copy_from_slice(hex_encoded.as_bytes());

    let trust = trust();
    let signer = CertificateValidator::new(&trust).unwrap();
    let tsa = TimestampValidator::new(&trust).unwrap();
    let reports = verify_pdf_signatures(
        &ber_pdf,
        SignatureValidation {
            signer: Some(&signer),
            tsa: Some(&tsa),
        },
    )
    .unwrap();
    let [report] = reports.as_slice() else {
        panic!("expected one PDF signature");
    };
    assert_eq!(report.coverage, PdfCoverage::CurrentRevision);
    assert_eq!(report.check, SignatureCheck::Match);
    assert_eq!(report.signer_trust, SignerTrust::PathValidated);
}

#[test]
fn verifies_pdf_with_signature_reachable_only_via_page_annots() {
    // Append an incremental update that replaces the catalog (object 1) without /AcroForm,
    // leaving the signature widget reachable solely through Page 3's /Annots array.
    let mut updated = PDF.to_vec();
    let prev_xref = 8824usize;
    let obj1_offset = updated.len();
    updated.extend_from_slice(b"\n1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n");
    let xref_offset = updated.len();
    let xref_entry = format!("{:010} 00000 n \n", obj1_offset + 1);
    updated.extend_from_slice(b"xref\n1 1\n");
    updated.extend_from_slice(xref_entry.as_bytes());
    updated.extend_from_slice(
        format!(
            "trailer\n<< /Root 1 0 R /Size 8 /Prev {prev_xref} >>\nstartxref\n{xref_offset}\n%%EOF\n"
        )
        .as_bytes(),
    );

    let reports = verify_pdf_signatures(&updated, SignatureValidation::default()).unwrap();
    let [report] = reports.as_slice() else {
        panic!("expected signature to be discovered via page /Annots");
    };
    assert_eq!(report.coverage, PdfCoverage::EarlierRevision);
    assert_eq!(report.signed_revision_end, Some(PDF.len()));
    assert_eq!(report.check, SignatureCheck::Match);
}

#[test]
fn verifies_permission_protected_empty_password_encrypted_pdf_and_rejects_user_password() {
    use lopdf::{Dictionary, Document, EncryptionVersion, Object, Permissions, Stream};

    fn make_encrypted_pdf(user_password: &str) -> Vec<u8> {
        let mut doc = Document::with_version("1.5");
        let pages_id = doc.new_object_id();
        let content_id = doc.add_object(Stream::new(Dictionary::new(), b"q Q".to_vec()));
        let page_id = doc.add_object(Dictionary::from_iter(vec![
            ("Type", Object::Name(b"Page".to_vec())),
            ("Parent", Object::Reference(pages_id)),
            (
                "MediaBox",
                Object::Array(vec![0.into(), 0.into(), 200.into(), 200.into()]),
            ),
            ("Contents", Object::Reference(content_id)),
        ]));
        doc.objects.insert(
            pages_id,
            Object::Dictionary(Dictionary::from_iter(vec![
                ("Type", Object::Name(b"Pages".to_vec())),
                ("Kids", Object::Array(vec![Object::Reference(page_id)])),
                ("Count", Object::Integer(1)),
            ])),
        );
        let catalog_id = doc.add_object(Dictionary::from_iter(vec![
            ("Type", Object::Name(b"Catalog".to_vec())),
            ("Pages", Object::Reference(pages_id)),
        ]));
        doc.trailer.set("Root", Object::Reference(catalog_id));
        doc.trailer.set(
            "ID",
            Object::Array(vec![
                Object::String(
                    b"0123456789abcdef".to_vec(),
                    lopdf::StringFormat::Hexadecimal,
                ),
                Object::String(
                    b"0123456789abcdef".to_vec(),
                    lopdf::StringFormat::Hexadecimal,
                ),
            ]),
        );
        let version = EncryptionVersion::V2 {
            document: &doc,
            owner_password: "owner-secret",
            user_password,
            key_length: 128,
            permissions: Permissions::PRINTABLE,
        };
        doc.encrypt(&lopdf::EncryptionState::try_from(version).unwrap())
            .unwrap();
        let mut buf = Vec::new();
        doc.save_to(&mut buf).unwrap();
        buf
    }

    // Empty user password (permission-protected public document PDF) should load and verify cleanly.
    let perm_protected = make_encrypted_pdf("");
    let reports = verify_pdf_signatures(&perm_protected, SignatureValidation::default()).unwrap();
    assert!(reports.is_empty());

    // Permission-protected empty-password PDF with an embedded signature dictionary must
    // verify end-to-end (including Contents binding while other strings remain encrypted).
    let signed_enc = {
        use der::Encode;
        use p256::ecdsa::{DerSignature, SigningKey, signature::Signer};
        use sha2::{Digest, Sha256};

        let mut doc = Document::load_mem(&perm_protected).unwrap();
        let pages_id = doc
            .catalog()
            .unwrap()
            .get(b"Pages")
            .unwrap()
            .as_reference()
            .unwrap();
        let page_id = doc
            .get_dictionary(pages_id)
            .unwrap()
            .get(b"Kids")
            .unwrap()
            .as_array()
            .unwrap()[0]
            .as_reference()
            .unwrap();
        let sig_id = doc.new_object_id();
        let widget_id = doc.add_object(Dictionary::from_iter(vec![
            ("Type", Object::Name(b"Annot".to_vec())),
            ("Subtype", Object::Name(b"Widget".to_vec())),
            ("P", Object::Reference(page_id)),
            ("FT", Object::Name(b"Sig".to_vec())),
            (
                "T",
                Object::String(b"EncSig".to_vec(), lopdf::StringFormat::Literal),
            ),
            (
                "Rect",
                Object::Array(vec![0.into(), 0.into(), 0.into(), 0.into()]),
            ),
            ("V", Object::Reference(sig_id)),
        ]));
        let slot_bytes = 2048usize;
        doc.objects.insert(
            sig_id,
            Object::Dictionary(Dictionary::from_iter(vec![
                ("Type", Object::Name(b"Sig".to_vec())),
                ("Filter", Object::Name(b"Adobe.PPKLite".to_vec())),
                ("SubFilter", Object::Name(b"adbe.pkcs7.detached".to_vec())),
                (
                    "Reason",
                    Object::String(b"Official Seal".to_vec(), lopdf::StringFormat::Literal),
                ),
                (
                    "ByteRange",
                    Object::Array(vec![
                        Object::Integer(0),
                        Object::Integer(1_000_000_000),
                        Object::Integer(1_000_000_000),
                        Object::Integer(1_000_000_000),
                    ]),
                ),
                (
                    "Contents",
                    Object::String(vec![0u8; slot_bytes], lopdf::StringFormat::Hexadecimal),
                ),
            ])),
        );
        let acro_id = doc.add_object(Dictionary::from_iter(vec![
            ("Fields", Object::Array(vec![Object::Reference(widget_id)])),
            ("SigFlags", Object::Integer(3)),
        ]));
        doc.catalog_mut()
            .unwrap()
            .set("AcroForm", Object::Reference(acro_id));
        doc.get_dictionary_mut(page_id)
            .unwrap()
            .set("Annots", Object::Array(vec![Object::Reference(widget_id)]));
        let version = EncryptionVersion::V2 {
            document: &doc,
            owner_password: "owner-secret",
            user_password: "",
            key_length: 128,
            permissions: Permissions::PRINTABLE,
        };
        doc.encrypt(&lopdf::EncryptionState::try_from(version).unwrap())
            .unwrap();
        let mut buf = Vec::new();
        doc.save_to(&mut buf).unwrap();

        let (hex_start, hex_end) = find_pdf_contents_hex_span(&buf);
        let gap_start = hex_start - 1;
        let gap_end = hex_end + 1;
        let tail_len = buf.len() - gap_end;
        let br_marker = b"[0 1000000000 1000000000 1000000000]";
        let br_pos = buf
            .windows(br_marker.len())
            .position(|w| w == br_marker)
            .unwrap();
        let mut replacement = format!("[0 {gap_start} {gap_end} {tail_len}]").into_bytes();
        assert!(replacement.len() <= br_marker.len());
        replacement.resize(br_marker.len(), b' ');
        buf[br_pos..br_pos + br_marker.len()].copy_from_slice(&replacement);

        let mut hasher = Sha256::new();
        hasher.update(&buf[..gap_start]);
        hasher.update(&buf[gap_end..]);
        let doc_digest = hasher.finalize();

        let signing_key = SigningKey::from_bytes(&[0x55u8; 32].into()).unwrap();
        let pub_point = signing_key.verifying_key().to_sec1_point(false);
        let tlv = |tag: u8, body: &[u8]| -> Vec<u8> {
            let mut out = vec![tag];
            if body.len() < 0x80 {
                out.push(body.len() as u8);
            } else if body.len() <= 0xff {
                out.push(0x81);
                out.push(body.len() as u8);
            } else {
                out.push(0x82);
                out.extend_from_slice(&(body.len() as u16).to_be_bytes());
            }
            out.extend_from_slice(body);
            out
        };
        let oid = |s: &str| der::asn1::ObjectIdentifier::new_unwrap(s).to_der().unwrap();
        let alg = |s: &str| tlv(0x30, &oid(s));
        let name = tlv(
            0x30,
            &tlv(
                0x31,
                &tlv(0x30, &[oid("2.5.4.3"), tlv(0x0c, b"Enc Signer")].concat()),
            ),
        );
        let validity = tlv(
            0x30,
            &[tlv(0x17, b"250101000000Z"), tlv(0x17, b"350101000000Z")].concat(),
        );
        let spki = tlv(
            0x30,
            &[
                tlv(
                    0x30,
                    &[oid("1.2.840.10045.2.1"), oid("1.2.840.10045.3.1.7")].concat(),
                ),
                tlv(0x03, &[&[0x00u8][..], pub_point.as_bytes()].concat()),
            ]
            .concat(),
        );
        let serial = tlv(0x02, &[0x02]);
        let sig_alg = alg("1.2.840.10045.4.3.2");
        let tbs = tlv(
            0x30,
            &[
                tlv(0xa0, &tlv(0x02, &[0x02])),
                serial.clone(),
                sig_alg.clone(),
                name.clone(),
                validity,
                name.clone(),
                spki,
            ]
            .concat(),
        );
        let cert_sig: DerSignature = signing_key.sign(&tbs);
        let cert_der = tlv(
            0x30,
            &[
                tbs,
                sig_alg.clone(),
                tlv(0x03, &[&[0x00u8][..], cert_sig.as_bytes()].concat()),
            ]
            .concat(),
        );

        let mut attrs = [
            tlv(
                0x30,
                &[
                    oid("1.2.840.113549.1.9.3"),
                    tlv(0x31, &oid("1.2.840.113549.1.7.1")),
                ]
                .concat(),
            ),
            tlv(
                0x30,
                &[
                    oid("1.2.840.113549.1.9.4"),
                    tlv(0x31, &tlv(0x04, &doc_digest)),
                ]
                .concat(),
            ),
        ];
        attrs.sort();
        let attrs_body = attrs.concat();
        let sig_val: DerSignature = signing_key.sign(&tlv(0x31, &attrs_body));
        let sha256_alg = alg("2.16.840.1.101.3.4.2.1");
        let si = tlv(
            0x30,
            &[
                tlv(0x02, &[0x01]),
                tlv(0x30, &[name, serial].concat()),
                sha256_alg.clone(),
                tlv(0xa0, &attrs_body),
                sig_alg,
                tlv(0x04, sig_val.as_bytes()),
            ]
            .concat(),
        );
        let sd = tlv(
            0x30,
            &[
                tlv(0x02, &[0x01]),
                tlv(0x31, &sha256_alg),
                tlv(0x30, &oid("1.2.840.113549.1.7.1")),
                tlv(0xa0, &cert_der),
                tlv(0x31, &si),
            ]
            .concat(),
        );
        let mut cms = tlv(
            0x30,
            &[oid("1.2.840.113549.1.7.2"), tlv(0xa0, &sd)].concat(),
        );
        assert!(cms.len() <= slot_bytes);
        cms.resize(slot_bytes, 0);
        buf[hex_start..hex_end].copy_from_slice(hex::encode(&cms).as_bytes());
        buf
    };
    let enc_reports = verify_pdf_signatures(&signed_enc, SignatureValidation::default()).unwrap();
    let [enc_report] = enc_reports.as_slice() else {
        panic!("expected one signature in empty-password encrypted PDF");
    };
    assert_eq!(enc_report.coverage, PdfCoverage::CurrentRevision);
    assert_eq!(enc_report.check, SignatureCheck::Match);

    // Non-empty user password should return a clear password-protected error.
    let user_locked = make_encrypted_pdf("secret-user-password");
    let err = verify_pdf_signatures(&user_locked, SignatureValidation::default()).unwrap_err();
    assert!(
        err.to_string().contains("password-protected"),
        "expected password-protected error, got: {err}"
    );
}

#[test]
fn verifies_non_canonical_signed_attrs_and_coexisting_signing_cert_v1_v2() {
    use der::{Decode, Encode, asn1::ObjectIdentifier};
    use p256::ecdsa::{DerSignature, SigningKey, signature::Signer};
    use sha2::{Digest, Sha256};

    fn der_tlv(tag: u8, body: &[u8]) -> Vec<u8> {
        let mut out = vec![tag];
        if body.len() < 0x80 {
            out.push(body.len() as u8);
        } else if body.len() <= 0xff {
            out.push(0x81);
            out.push(body.len() as u8);
        } else {
            out.push(0x82);
            out.extend_from_slice(&(body.len() as u16).to_be_bytes());
        }
        out.extend_from_slice(body);
        out
    }

    fn der_oid(s: &str) -> Vec<u8> {
        ObjectIdentifier::new_unwrap(s).to_der().unwrap()
    }

    fn der_alg(oid: &str, with_null: bool) -> Vec<u8> {
        let mut body = der_oid(oid);
        if with_null {
            body.extend_from_slice(&[0x05, 0x00]);
        }
        der_tlv(0x30, &body)
    }

    // Build a self-signed P-256 X.509 certificate in pure Rust.
    let signing_key = SigningKey::from_bytes(&[0x42u8; 32].into()).unwrap();
    let verifying_key = signing_key.verifying_key();
    let pub_point = verifying_key.to_sec1_point(false);

    let name = der_tlv(
        0x30,
        &der_tlv(
            0x31,
            &der_tlv(
                0x30,
                &[der_oid("2.5.4.3"), der_tlv(0x0c, b"Test P256 Signer")].concat(),
            ),
        ),
    );
    let validity = der_tlv(
        0x30,
        &[
            der_tlv(0x17, b"250101000000Z"),
            der_tlv(0x17, b"350101000000Z"),
        ]
        .concat(),
    );
    let spki = der_tlv(
        0x30,
        &[
            der_tlv(
                0x30,
                &[der_oid("1.2.840.10045.2.1"), der_oid("1.2.840.10045.3.1.7")].concat(),
            ),
            der_tlv(0x03, &[&[0x00u8][..], pub_point.as_ref()].concat()),
        ]
        .concat(),
    );
    let serial = der_tlv(0x02, &[0x01]);
    let sig_alg_ecdsa_sha256 = der_alg("1.2.840.10045.4.3.2", false);
    let tbs_cert = der_tlv(
        0x30,
        &[
            der_tlv(0xa0, &der_tlv(0x02, &[0x02])), // v3
            serial.clone(),
            sig_alg_ecdsa_sha256.clone(),
            name.clone(),
            validity,
            name.clone(),
            spki,
        ]
        .concat(),
    );
    let cert_sig: DerSignature = signing_key.sign(&tbs_cert);
    let cert_der = der_tlv(
        0x30,
        &[
            tbs_cert,
            sig_alg_ecdsa_sha256.clone(),
            der_tlv(0x03, &[&[0x00u8][..], cert_sig.as_bytes()].concat()),
        ]
        .concat(),
    );
    assert!(x509_cert::Certificate::from_der(&cert_der).is_ok());

    // Build a minimal PDF template with a placeholder hex /Contents slot.
    let slot_hex_len = 8192usize;
    let mut pdf = Vec::new();
    let header = b"%PDF-1.7\n%\xa1\xa2\xa3\xa4\n";
    pdf.extend_from_slice(header);
    let off1 = pdf.len();
    pdf.extend_from_slice(b"1 0 obj\n<< /Type /Catalog /Pages 2 0 R /AcroForm 5 0 R >>\nendobj\n");
    let off2 = pdf.len();
    pdf.extend_from_slice(b"2 0 obj\n<< /Type /Pages /Count 1 /Kids [3 0 R] >>\nendobj\n");
    let off3 = pdf.len();
    pdf.extend_from_slice(
        b"3 0 obj\n<< /Type /Page /Parent 2 0 R /MediaBox [0 0 200 200] /Contents 4 0 R /Annots [6 0 R] >>\nendobj\n",
    );
    let off4 = pdf.len();
    pdf.extend_from_slice(b"4 0 obj\n<< /Length 3 >>\nstream\nq Q\nendstream\nendobj\n");
    let off5 = pdf.len();
    pdf.extend_from_slice(b"5 0 obj\n<< /Fields [6 0 R] /SigFlags 3 >>\nendobj\n");
    let off6 = pdf.len();
    pdf.extend_from_slice(
        b"6 0 obj\n<< /Type /Annot /Subtype /Widget /P 3 0 R /FT /Sig /T (Sig1) /Rect [0 0 0 0] /V 7 0 R >>\nendobj\n",
    );
    let off7 = pdf.len();
    let prefix = b"7 0 obj\n<< /Type /Sig /Filter /Adobe.PPKLite /SubFilter /ETSI.CAdES.detached /ByteRange [0 ";
    pdf.extend_from_slice(prefix);
    let br_placeholder_pos = pdf.len();
    pdf.extend_from_slice(b"0000000000 0000000000 0000000000] /Contents <");
    let gap_start = pdf.len() - 1; // points to '<'
    pdf.extend(std::iter::repeat_n(b'0', slot_hex_len));
    pdf.extend_from_slice(b"> >>\nendobj\n");
    let gap_end = gap_start + 1 + slot_hex_len + 1; // right after '>'
    let xref_offset = pdf.len();
    pdf.extend_from_slice(b"xref\n0 8\n0000000000 65535 f \n");
    for off in [off1, off2, off3, off4, off5, off6, off7] {
        pdf.extend_from_slice(format!("{off:010} 00000 n \n").as_bytes());
    }
    pdf.extend_from_slice(
        format!("trailer\n<< /Root 1 0 R /Size 8 >>\nstartxref\n{xref_offset}\n%%EOF\n").as_bytes(),
    );
    let tail_len = pdf.len() - gap_end;
    let br_text = format!("{gap_start:010} {gap_end:010} {tail_len:010}");
    pdf[br_placeholder_pos..br_placeholder_pos + br_text.len()].copy_from_slice(br_text.as_bytes());

    let mut hasher = Sha256::new();
    hasher.update(&pdf[..gap_start]);
    hasher.update(&pdf[gap_end..]);
    let doc_digest = hasher.finalize();

    // Construct signedAttrs in intentionally NON-CANONICAL DER order and include BOTH
    // legacy signingCertificate (v1) and signingCertificateV2 (v2).
    let attr_v2 = der_tlv(
        0x30,
        &[
            der_oid("1.2.840.113549.1.9.16.2.47"),
            der_tlv(
                0x31,
                &der_tlv(
                    0x30,
                    &der_tlv(
                        0x30,
                        &der_tlv(0x30, &der_tlv(0x04, &Sha256::digest(&cert_der))),
                    ),
                ),
            ),
        ]
        .concat(),
    );
    let attr_v1 = der_tlv(
        0x30,
        &[
            der_oid("1.2.840.113549.1.9.16.2.12"),
            der_tlv(
                0x31,
                &der_tlv(
                    0x30,
                    &der_tlv(0x30, &der_tlv(0x30, &der_tlv(0x04, &[0x11u8; 20]))),
                ),
            ),
        ]
        .concat(),
    );
    let attr_digest = der_tlv(
        0x30,
        &[
            der_oid("1.2.840.113549.1.9.4"),
            der_tlv(0x31, &der_tlv(0x04, &doc_digest)),
        ]
        .concat(),
    );
    let attr_content_type = der_tlv(
        0x30,
        &[
            der_oid("1.2.840.113549.1.9.3"),
            der_tlv(0x31, &der_oid("1.2.840.113549.1.7.1")),
        ]
        .concat(),
    );
    // Reverse order (largest-first) so it differs from canonical DER SET OF ordering!
    let mut attrs_list = [attr_v2, attr_v1, attr_digest, attr_content_type];
    attrs_list.sort();
    attrs_list.reverse();
    let raw_attrs_body: Vec<u8> = attrs_list.concat();
    let signed_attrs_as_set = der_tlv(0x31, &raw_attrs_body);
    let sig_val: DerSignature = signing_key.sign(&signed_attrs_as_set);

    let sha256_alg = der_alg("2.16.840.1.101.3.4.2.1", false);
    // Use ecPublicKey OID as signatureAlgorithm (testing real-world ECDSA alias compatibility).
    let ec_pub_alg = der_alg("1.2.840.10045.2.1", false);
    let signer_info = der_tlv(
        0x30,
        &[
            der_tlv(0x02, &[0x01]), // v1
            der_tlv(0x30, &[name, serial].concat()),
            sha256_alg.clone(),
            der_tlv(0xa0, &raw_attrs_body), // [0] IMPLICIT non-canonical order
            ec_pub_alg,
            der_tlv(0x04, sig_val.as_bytes()),
        ]
        .concat(),
    );
    let signed_data = der_tlv(
        0x30,
        &[
            der_tlv(0x02, &[0x01]), // v1
            der_tlv(0x31, &sha256_alg),
            der_tlv(0x30, &der_oid("1.2.840.113549.1.7.1")), // detached data
            der_tlv(0xa0, &cert_der),
            der_tlv(0x31, &signer_info),
        ]
        .concat(),
    );
    let mut cms = der_tlv(
        0x30,
        &[der_oid("1.2.840.113549.1.7.2"), der_tlv(0xa0, &signed_data)].concat(),
    );
    let slot_bytes = slot_hex_len / 2;
    assert!(cms.len() <= slot_bytes);
    cms.resize(slot_bytes, 0);
    let hex_cms = hex::encode(&cms);
    pdf[gap_start + 1..gap_end - 1].copy_from_slice(hex_cms.as_bytes());

    let reports = verify_pdf_signatures(&pdf, SignatureValidation::default()).unwrap();
    let [report] = reports.as_slice() else {
        panic!("expected one PDF signature");
    };
    assert_eq!(report.coverage, PdfCoverage::CurrentRevision);
    assert_eq!(report.check, SignatureCheck::Match);
    assert_eq!(report.sub_filter, "ETSI.CAdES.detached");
}
