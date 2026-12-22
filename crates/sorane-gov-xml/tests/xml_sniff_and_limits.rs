// SPDX-License-Identifier: MIT OR Apache-2.0

use sorane_gov_xml::{
    DoctypePolicy, GovXmlError, PreparedXml, XmlParseOptions, looks_like_xml,
    parse_xml_with_options, sniff_head, xml_util::parse_xml_safe,
};

fn encode_utf16_le(s: &str, with_bom: bool) -> Vec<u8> {
    let mut out = Vec::new();
    if with_bom {
        out.extend_from_slice(&[0xFF, 0xFE]);
    }
    for u in s.encode_utf16() {
        out.extend_from_slice(&u.to_le_bytes());
    }
    out
}

fn encode_utf16_be(s: &str, with_bom: bool) -> Vec<u8> {
    let mut out = Vec::new();
    if with_bom {
        out.extend_from_slice(&[0xFE, 0xFF]);
    }
    for u in s.encode_utf16() {
        out.extend_from_slice(&u.to_be_bytes());
    }
    out
}

#[test]
fn looks_like_xml_handles_boms_whitespace_utf16_and_non_xml() {
    assert!(looks_like_xml(b"<Root/>"));
    assert!(looks_like_xml(b"  \r\n\t<?xml version=\"1.0\"?><Root/>"));
    assert!(looks_like_xml(b"\xEF\xBB\xBF\n  <Root/>"));
    assert!(looks_like_xml(&encode_utf16_le("  <Root/>", true)));
    assert!(looks_like_xml(&encode_utf16_be("\n<Root/>", true)));
    assert!(looks_like_xml(&encode_utf16_le(
        "<?xml version=\"1.0\"?><R/>",
        false
    )));
    assert!(looks_like_xml(&encode_utf16_be(
        "<?xml version=\"1.0\"?><R/>",
        false
    )));

    let (iso, _, _) =
        encoding_rs::ISO_2022_JP.encode("<?xml version=\"1.0\" encoding=\"ISO-2022-JP\"?><文書/>");
    assert!(looks_like_xml(&iso));

    assert!(!looks_like_xml(b""));
    assert!(!looks_like_xml(b"   \t\n  "));
    assert!(!looks_like_xml(br#"{"json": true}"#));
    assert!(!looks_like_xml(b"PK\x03\x04\x14\x00"));
    assert!(!looks_like_xml(&encode_utf16_le("not xml", true)));
}

#[test]
fn sniff_head_handles_utf8_boundaries_utf16_cp932_and_iso_2022_jp() {
    // 3-byte Japanese char ("あ" = E3 81 82) split at max_bytes boundaries.
    let utf8_jp = "<文書>あいうえお</文書>".as_bytes();
    for cut in 1..=utf8_jp.len() {
        let head = sniff_head(utf8_jp, cut);
        assert!(
            !head.contains('\u{FFFD}'),
            "unexpected replacement at cut={cut}: {head:?}"
        );
    }
    assert!(sniff_head(utf8_jp, 12).starts_with("<文書>"));

    // 4-byte emoji split across max_bytes.
    let utf8_emoji = "<r>😀</r>".as_bytes();
    assert_eq!(sniff_head(utf8_emoji, 4), "<r>");
    assert_eq!(sniff_head(utf8_emoji, 5), "<r>");
    assert_eq!(sniff_head(utf8_emoji, 6), "<r>");
    assert_eq!(sniff_head(utf8_emoji, 7), "<r>😀");

    // UTF-16LE / UTF-16BE (with BOM and BOM-less <?).
    let xml = "<?xml version=\"1.0\" encoding=\"UTF-16\"?><公文書><名称>通知</名称></公文書>";
    assert!(sniff_head(&encode_utf16_le(xml, true), 48).contains("公文書"));
    assert!(sniff_head(&encode_utf16_be(xml, true), 48).contains("公文書"));
    assert!(sniff_head(&encode_utf16_le(xml, false), 48).contains("公文書"));
    assert!(sniff_head(&encode_utf16_be(xml, false), 48).contains("公文書"));

    // CP932 / Shift_JIS with and without XML encoding declaration.
    let (sjis_decl, _, _) = encoding_rs::SHIFT_JIS
        .encode("<?xml version=\"1.0\" encoding=\"Shift_JIS\"?><通知>テスト金額</通知>");
    assert!(sniff_head(&sjis_decl, 64).contains("通知"));

    let (cp932_decl, _, _) = encoding_rs::SHIFT_JIS
        .encode("<?xml version=\"1.0\" encoding=\"CP932\"?><控除>生命保険料</控除>");
    assert!(sniff_head(&cp932_decl, 64).contains("控除"));

    let (sjis_raw, _, _) = encoding_rs::SHIFT_JIS.encode("<通知>漢字データ</通知>");
    assert!(sniff_head(&sjis_raw, 64).contains("漢字"));

    // ISO-2022-JP with and without XML encoding declaration.
    let (iso_decl, _, _) = encoding_rs::ISO_2022_JP
        .encode("<?xml version=\"1.0\" encoding=\"ISO-2022-JP\"?><通知>日本</通知>");
    assert!(sniff_head(&iso_decl, 80).contains("通知"));
    assert!(sniff_head(&iso_decl, 80).contains("日本"));

    let (iso_raw, _, _) = encoding_rs::ISO_2022_JP.encode("<通知>電子</通知>");
    assert!(sniff_head(&iso_raw, 80).contains("電子"));
}

#[test]
fn xml_parse_options_enforce_byte_and_node_limits() {
    let xml = b"<Root><A>1</A><B>2</B><C>3</C></Root>";

    let tight_bytes = XmlParseOptions::new(16, 64);
    assert!(matches!(
        PreparedXml::from_bytes_with_options(xml, tight_bytes),
        Err(GovXmlError::SizeLimit(_))
    ));
    assert!(matches!(
        parse_xml_with_options(std::str::from_utf8(xml).unwrap(), tight_bytes),
        Err(GovXmlError::SizeLimit(_))
    ));

    let tight_nodes = XmlParseOptions::new(1024, 3);
    let prepared = PreparedXml::from_bytes_with_options(xml, tight_nodes).unwrap();
    assert!(matches!(
        prepared.parse_with_options(xml, tight_nodes),
        Err(GovXmlError::XmlParse(_))
    ));
    assert!(matches!(
        parse_xml_with_options(std::str::from_utf8(xml).unwrap(), tight_nodes),
        Err(GovXmlError::XmlParse(_))
    ));

    let generous = XmlParseOptions::new(1024, 64);
    let parsed = prepared.parse_with_options(xml, generous).unwrap();
    assert_eq!(parsed.root().tag_name().name(), "Root");

    // Verify parse_with_options enforces caller max_bytes even when lower than prepared buffer.
    assert!(matches!(
        prepared.parse_with_options(xml, XmlParseOptions::new(10, 64)),
        Err(GovXmlError::SizeLimit(_))
    ));
}

#[test]
fn xml_parse_options_support_strip_external_and_reject_all_doctype_policies() {
    let external_dtd = br#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE Notice SYSTEM "notice.dtd">
<Notice><Title>OK</Title></Notice>"#;
    let internal_dtd = br#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE Notice [<!ENTITY x "expanded">]>
<Notice><Title>&x;</Title></Notice>"#;

    // Default StripExternal behavior accepts external-only DOCTYPE and rejects internal subset.
    let strip_opts = XmlParseOptions::default().with_doctype_policy(DoctypePolicy::StripExternal);
    let prep_strip = PreparedXml::from_bytes_with_options(external_dtd, strip_opts).unwrap();
    let parsed = prep_strip
        .parse_with_options(external_dtd, strip_opts)
        .unwrap();
    assert_eq!(parsed.root().tag_name().name(), "Notice");

    let prep_default = PreparedXml::from_bytes(external_dtd).unwrap();
    assert_eq!(
        prep_default
            .parse(external_dtd)
            .unwrap()
            .root()
            .tag_name()
            .name(),
        "Notice"
    );

    // RejectAll rejects external-only DOCTYPE even if PreparedXml used default StripExternal.
    let reject_opts = XmlParseOptions::default().with_doctype_policy(DoctypePolicy::RejectAll);
    assert!(matches!(
        prep_default.parse_with_options(external_dtd, reject_opts),
        Err(GovXmlError::XmlParse(_))
    ));

    // RejectAll prepared buffer also rejects when parse() is called with default options.
    let prep_reject = PreparedXml::from_bytes_with_options(external_dtd, reject_opts).unwrap();
    assert!(matches!(
        prep_reject.parse(external_dtd),
        Err(GovXmlError::XmlParse(_))
    ));
    assert!(matches!(
        parse_xml_with_options(std::str::from_utf8(external_dtd).unwrap(), reject_opts),
        Err(GovXmlError::XmlParse(_))
    ));

    // Internal DTD subset is ALWAYS rejected in both modes and existing parse_xml_safe.
    let prep_int_strip = PreparedXml::from_bytes_with_options(internal_dtd, strip_opts).unwrap();
    assert!(matches!(
        prep_int_strip.parse_with_options(internal_dtd, strip_opts),
        Err(GovXmlError::XmlParse(_))
    ));
    let prep_int_reject = PreparedXml::from_bytes_with_options(internal_dtd, reject_opts).unwrap();
    assert!(matches!(
        prep_int_reject.parse_with_options(internal_dtd, reject_opts),
        Err(GovXmlError::XmlParse(_))
    ));
    assert!(parse_xml_safe(std::str::from_utf8(internal_dtd).unwrap(), 64).is_err());
}
