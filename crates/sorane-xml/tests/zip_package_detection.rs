// SPDX-License-Identifier: MIT OR Apache-2.0

#![cfg(feature = "zip")]

mod common;

use common::{build_zip, build_zip_with_declared_size};
use sorane_xml::{
    DocKind, GovXmlError, ZipPackageKind, classify_zip_package, detect_kind,
    formats::egov::{is_configuration_xml, is_egov_issued_xml},
    is_egov_zip, is_excluded_container_entry, is_official_xml_package_zip,
};

type ZipEntrySpec<'a> = (&'a [u8], bool, &'a [u8]);
type CustomZipEntry<'a> = (&'a [u8], u16, &'a [u8], Option<u32>);

fn build_zip_custom(entries: &[CustomZipEntry<'_>]) -> Vec<u8> {
    fn crc32(data: &[u8]) -> u32 {
        let mut crc: u32 = 0xFFFF_FFFF;
        for &b in data {
            crc ^= u32::from(b);
            for _ in 0..8 {
                let mask = (crc & 1).wrapping_neg();
                crc = (crc >> 1) ^ (0xEDB8_8320 & mask);
            }
        }
        !crc
    }

    let mut out = Vec::new();
    let mut cd = Vec::new();
    for &(name, flags, body, declared_uncompressed) in entries {
        let offset = out.len() as u32;
        let crc = crc32(body);
        let name_len = name.len() as u16;
        let comp_size = body.len() as u32;
        let uncomp_size = declared_uncompressed.unwrap_or(comp_size);

        out.extend_from_slice(&[0x50, 0x4B, 0x03, 0x04]);
        out.extend_from_slice(&20u16.to_le_bytes());
        out.extend_from_slice(&flags.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&crc.to_le_bytes());
        out.extend_from_slice(&comp_size.to_le_bytes());
        out.extend_from_slice(&uncomp_size.to_le_bytes());
        out.extend_from_slice(&name_len.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(name);
        out.extend_from_slice(body);

        cd.extend_from_slice(&[0x50, 0x4B, 0x01, 0x02]);
        cd.extend_from_slice(&20u16.to_le_bytes());
        cd.extend_from_slice(&20u16.to_le_bytes());
        cd.extend_from_slice(&flags.to_le_bytes());
        cd.extend_from_slice(&0u16.to_le_bytes());
        cd.extend_from_slice(&0u16.to_le_bytes());
        cd.extend_from_slice(&0u16.to_le_bytes());
        cd.extend_from_slice(&crc.to_le_bytes());
        cd.extend_from_slice(&comp_size.to_le_bytes());
        cd.extend_from_slice(&uncomp_size.to_le_bytes());
        cd.extend_from_slice(&name_len.to_le_bytes());
        cd.extend_from_slice(&0u16.to_le_bytes());
        cd.extend_from_slice(&0u16.to_le_bytes());
        cd.extend_from_slice(&0u16.to_le_bytes());
        cd.extend_from_slice(&0u16.to_le_bytes());
        cd.extend_from_slice(&0u32.to_le_bytes());
        cd.extend_from_slice(&offset.to_le_bytes());
        cd.extend_from_slice(name);
    }

    let cd_offset = out.len() as u32;
    let cd_size = cd.len() as u32;
    out.extend_from_slice(&cd);
    let count = entries.len() as u16;
    out.extend_from_slice(&[0x50, 0x4B, 0x05, 0x06]);
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&count.to_le_bytes());
    out.extend_from_slice(&count.to_le_bytes());
    out.extend_from_slice(&cd_size.to_le_bytes());
    out.extend_from_slice(&cd_offset.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out
}

#[test]
fn excludes_known_non_official_containers_even_with_xml_and_xsl() {
    let egov_xml =
        r#"<?xml version="1.0" encoding="UTF-8"?><公文書><通知書名称>通知</通知書名称></公文書>"#
            .as_bytes();
    let xsl = br#"<?xml version="1.0" encoding="UTF-8"?><xsl:stylesheet version="1.0" xmlns:xsl="http://www.w3.org/1999/XSL/Transform"/>"#;

    let containers: &[(&str, &[ZipEntrySpec<'_>])] = &[
        (
            "ooxml-docx",
            &[
                (b"[Content_Types].xml", true, b"<Types/>"),
                (b"_rels/.rels", true, b"<Relationships/>"),
                (b"word/document.xml", true, b"<w:document/>"),
                (b"customXml/egov.xml", true, egov_xml),
                (b"customXml/style.xsl", true, xsl),
            ],
        ),
        (
            "broken-ooxml-docx",
            &[
                (b"_rels/.rels", true, b"<Relationships/>"),
                (b"word/document.xml", true, b"<w:document/>"),
            ],
        ),
        (
            "broken-ooxml-xlsx",
            &[(b"xl/workbook.xml", true, b"<workbook/>")],
        ),
        (
            "broken-ooxml-pptx",
            &[(b"ppt/presentation.xml", true, b"<presentation/>")],
        ),
        (
            "odf-mimetype",
            &[
                (
                    b"mimetype",
                    true,
                    b"application/vnd.oasis.opendocument.text",
                ),
                (b"content.xml", true, b"<office:document-content/>"),
                (b"style.xsl", true, xsl),
            ],
        ),
        (
            "ofd",
            &[
                (b"OFD.xml", true, b"<ofd:OFD/>"),
                (b"Doc_0/Document.xml", true, b"<ofd:Document/>"),
            ],
        ),
        (
            "epub-container",
            &[
                (b"META-INF/container.xml", true, b"<container/>"),
                (b"OEBPS/content.xml", true, egov_xml),
            ],
        ),
        (
            "edinet-manifest",
            &[
                (
                    b"XBRL/PublicDoc/manifest_PublicDoc.xml",
                    true,
                    b"<manifest/>",
                ),
                (b"XBRL/PublicDoc/doc.xml", true, egov_xml),
            ],
        ),
        (
            "prefixed-case-insensitive-content-types",
            &[
                (b"./[CONTENT_TYPES].XML", true, b"<Types/>"),
                (b"doc.xml", true, egov_xml),
            ],
        ),
    ];

    for (label, entries) in containers {
        let zip = build_zip(entries);
        assert_eq!(
            classify_zip_package(&zip),
            Ok(ZipPackageKind::ExcludedContainer),
            "expected ExcludedContainer for {label}"
        );
        assert!(!is_egov_zip(&zip), "is_egov_zip must be false for {label}");
        assert!(
            !is_official_xml_package_zip(&zip),
            "is_official_xml_package_zip must be false for {label}"
        );
        assert_eq!(
            detect_kind(&zip),
            None,
            "detect_kind must return None for {label}"
        );
    }

    assert!(is_excluded_container_entry("[Content_Types].xml"));
    assert!(is_excluded_container_entry("./word\\document.xml"));
    assert!(is_excluded_container_entry(
        "XBRL/PublicDoc/manifest_PublicDoc.xml"
    ));
    assert!(!is_excluded_container_entry("kousei.xml"));
    assert!(!is_excluded_container_entry("nested/[Content_Types].xml"));
}

#[test]
fn detects_xsl_less_egov_configuration_issued_and_nested_zips() {
    let kousei_xml = br#"<?xml version="1.0" encoding="UTF-8"?><DATA><Item>1</Item></DATA>"#;
    let app_zip = build_zip(&[
        (b"kousei.xml", true, kousei_xml),
        (b"form.pdf", true, b"%PDF-1.4\n"),
    ]);
    assert_eq!(
        classify_zip_package(&app_zip),
        Ok(ZipPackageKind::EgovOfficial)
    );
    assert!(is_egov_zip(&app_zip));
    assert!(is_official_xml_package_zip(&app_zip));
    assert_eq!(detect_kind(&app_zip), Some(DocKind::EgovPackage));

    let kousei_ts_zip = build_zip(&[(b"filing/kousei20261225010203004.xml", true, kousei_xml)]);
    assert!(is_egov_zip(&kousei_ts_zip));
    assert_eq!(detect_kind(&kousei_ts_zip), Some(DocKind::EgovPackage));

    let kousei_fixture = include_bytes!("signature-fixtures/egov-configuration.xml");
    let cfg_fixture_zip = build_zip(&[(b"kousei.xml", true, kousei_fixture)]);
    assert!(is_egov_zip(&cfg_fixture_zip));
    assert_eq!(detect_kind(&cfg_fixture_zip), Some(DocKind::EgovPackage));

    let issued_fixture = include_bytes!("signature-fixtures/egov-issued-cover.xml");
    let issued_fixture_zip = build_zip(&[
        (b"documents/notice.xml", true, issued_fixture),
        (b"documents/attach.pdf", true, b"%PDF-1.4\n"),
    ]);
    assert_eq!(
        classify_zip_package(&issued_fixture_zip),
        Ok(ZipPackageKind::EgovOfficial)
    );
    assert!(is_egov_zip(&issued_fixture_zip));
    assert_eq!(detect_kind(&issued_fixture_zip), Some(DocKind::EgovPackage));

    let minimal_doc = br#"<?xml version="1.0" encoding="UTF-8"?>
<DOC>
  <DATA><Notice>Issued Record</Notice></DATA>
  <Signature xmlns="http://www.w3.org/2000/09/xmldsig#"/>
</DOC>"#;
    let issued_zip = build_zip(&[(b"issued.xml", true, minimal_doc)]);
    assert!(is_egov_zip(&issued_zip));
    assert_eq!(detect_kind(&issued_zip), Some(DocKind::EgovPackage));

    let nested_issued = build_zip(&[(b"bulk/issued.ZiP", true, &issued_zip)]);
    assert!(is_egov_zip(&nested_issued));
    assert_eq!(detect_kind(&nested_issued), Some(DocKind::EgovPackage));

    let nested_app = build_zip(&[(b"inner/app.zip", true, &app_zip)]);
    assert!(is_egov_zip(&nested_app));
    assert_eq!(detect_kind(&nested_app), Some(DocKind::EgovPackage));

    // Helper boundary checks
    assert!(is_configuration_xml("kousei.xml"));
    assert!(is_configuration_xml("filing/kousei20261225010203004.xml"));
    assert!(is_configuration_xml("KOUSEI.XML"));
    assert!(!is_configuration_xml("kousei123.xml"));
    assert!(!is_configuration_xml("my_kousei.xml"));
    assert!(!is_configuration_xml("kousei.txt"));

    assert!(is_egov_issued_xml(minimal_doc));
    assert!(is_egov_issued_xml(b"<DOC/>"));
    assert!(!is_egov_issued_xml(b"<Document><Item>1</Item></Document>"));
    assert!(!is_egov_issued_xml(b"not xml <DOC>"));

    // Non-XML bytes named kousei.xml must not classify as e-Gov official
    let fake_kousei_zip = build_zip(&[(b"kousei.xml", true, b"not actually xml")]);
    assert_eq!(
        classify_zip_package(&fake_kousei_zip),
        Ok(ZipPackageKind::NonXmlZip)
    );
    assert!(!is_egov_zip(&fake_kousei_zip));
}

#[cfg(feature = "jp-gov")]
#[test]
fn detects_jp_gov_formats_and_xtx_without_xsl_while_preserving_specialist_zips() {
    let etax_xtx = br#"<?xml version="1.0" encoding="UTF-8"?>
<DATA xmlns="http://xml.e-tax.nta.go.jp/XSD/shotoku">
  <IT><ZEIMUSHO>Test Tax Office</ZEIMUSHO></IT>
</DATA>"#;
    let etax_zip = build_zip(&[(b"return.xtx", true, etax_xtx)]);
    assert!(is_egov_zip(&etax_zip));
    assert_eq!(detect_kind(&etax_zip), Some(DocKind::EgovPackage));

    let eltax_xml = br#"<?xml version="1.0" encoding="UTF-8"?>
<SHINKOKU xmlns="http://www.eltax.jp/XSD/2025/test"><Item>1</Item></SHINKOKU>"#;
    let eltax_zip = build_zip(&[(b"local_tax.xml", true, eltax_xml)]);
    assert!(is_egov_zip(&eltax_zip));
    assert_eq!(detect_kind(&eltax_zip), Some(DocKind::EgovPackage));

    let medical_xml = "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\
<医療費通知><受診年月>2026-01</受診年月><医療機関等名称>テスト診療所</医療機関等名称></医療費通知>"
        .as_bytes();
    let medical_zip = build_zip(&[(b"medical.xml", true, medical_xml)]);
    assert!(is_egov_zip(&medical_zip));
    assert_eq!(detect_kind(&medical_zip), Some(DocKind::EgovPackage));

    let jpo_xml = br#"<?xml version="1.0" encoding="UTF-8"?>
<jp-official-gazette xmlns:pat="http://www.wipo.int/standards/XMLSchema/ST96/Patent">
  <invention-title>Test Invention</invention-title>
</jp-official-gazette>"#;
    let jpo_zip = build_zip(&[(b"patent.xml", true, jpo_xml)]);
    assert!(is_egov_zip(&jpo_zip));
    assert_eq!(detect_kind(&jpo_zip), Some(DocKind::EgovPackage));

    let pmda_xml = br#"<?xml version="1.0" encoding="UTF-8"?>
<PackIns xmlns="http://info.pmda.go.jp/namespace/prescription_drugs/package_insert/1.0">
  <GenericName>Test Drug</GenericName>
</PackIns>"#;
    let pmda_zip = build_zip(&[(b"packins.xml", true, pmda_xml)]);
    assert!(is_egov_zip(&pmda_zip));
    assert_eq!(detect_kind(&pmda_zip), Some(DocKind::EgovPackage));

    let law_xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<Law LawType="Act"><LawNum>令和八年法律第一号</LawNum><LawBody/></Law>"#
        .as_bytes();
    let law_zip = build_zip(&[(b"law.xml", true, law_xml)]);
    assert!(is_egov_zip(&law_zip));
    assert_eq!(detect_kind(&law_zip), Some(DocKind::EgovPackage));

    let cals_xml = r#"<?xml version="1.0" encoding="UTF-8"?><INDEX_D><工事名称>テスト工事</工事名称></INDEX_D>"#
        .as_bytes();
    let cals_zip = build_zip(&[(b"INDEX_D.XML", true, cals_xml)]);
    assert!(is_egov_zip(&cals_zip));
    assert_eq!(detect_kind(&cals_zip), Some(DocKind::EgovPackage));

    let jma_xml = br#"<?xml version="1.0" encoding="UTF-8"?>
<Report xmlns="http://xml.kishou.go.jp/jmaxml1/"><Head><Title>Test</Title></Head></Report>"#;
    let jma_zip = build_zip(&[(b"jma.xml", true, jma_xml)]);
    assert!(is_egov_zip(&jma_zip));
    assert_eq!(detect_kind(&jma_zip), Some(DocKind::EgovPackage));

    // HL7 CDA 特定健診 ZIPs remain GenericXmlPackage so downstream specialist routing (myna-zip) wins.
    let kenshin_xml = "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\
<ClinicalDocument xmlns=\"urn:hl7-org:v3\"><title>特定健康診査結果</title></ClinicalDocument>"
        .as_bytes();
    let kenshin_zip = build_zip(&[(b"DATA/ix08_001.xml", true, kenshin_xml)]);
    assert_eq!(
        classify_zip_package(&kenshin_zip),
        Ok(ZipPackageKind::GenericXmlPackage)
    );
    assert!(!is_egov_zip(&kenshin_zip));
    assert!(is_official_xml_package_zip(&kenshin_zip));
    assert_eq!(detect_kind(&kenshin_zip), None);

    // Plain generic XML ZIP without XSL classifies as GenericXmlPackage, not EgovOfficial.
    let generic_xml = br#"<?xml version="1.0" encoding="UTF-8"?><Notice><Item>1</Item></Notice>"#;
    let generic_zip = build_zip(&[(b"notice.xml", true, generic_xml)]);
    assert_eq!(
        classify_zip_package(&generic_zip),
        Ok(ZipPackageKind::GenericXmlPackage)
    );
    assert!(!is_egov_zip(&generic_zip));
    assert!(is_official_xml_package_zip(&generic_zip));
    assert_eq!(detect_kind(&generic_zip), None);

    // Non-XML ZIP classifies as NonXmlZip.
    let plain_zip = build_zip(&[(b"readme.txt", true, b"hello")]);
    assert_eq!(
        classify_zip_package(&plain_zip),
        Ok(ZipPackageKind::NonXmlZip)
    );
    assert!(!is_egov_zip(&plain_zip));
    assert!(!is_official_xml_package_zip(&plain_zip));
}

#[test]
fn classify_zip_package_preserves_zip_errors_while_excluding_oversized_containers() {
    // 1. >256 entries in a non-excluded ZIP returns Err(SizeLimit)
    let names: Vec<String> = (0..260).map(|i| format!("item_{i:03}.xml")).collect();
    let entries: Vec<(&[u8], bool, &[u8])> = names
        .iter()
        .map(|n| (n.as_bytes(), true, b"<Item/>".as_slice()))
        .collect();
    let too_many_zip = build_zip(&entries);
    assert!(matches!(
        classify_zip_package(&too_many_zip),
        Err(GovXmlError::SizeLimit(_))
    ));
    assert!(!is_egov_zip(&too_many_zip));

    // 2. >256 entries in an OOXML container still resolves to ExcludedContainer
    let mut ooxml_entries: Vec<(&[u8], bool, &[u8])> =
        vec![(b"[Content_Types].xml", true, b"<Types/>")];
    ooxml_entries.extend(entries.iter().copied());
    let large_ooxml = build_zip(&ooxml_entries);
    assert_eq!(
        classify_zip_package(&large_ooxml),
        Ok(ZipPackageKind::ExcludedContainer)
    );
    assert!(!is_egov_zip(&large_ooxml));

    // 3. >16 MiB declared entry returns Err(SizeLimit) for non-excluded ZIP,
    //    and ExcludedContainer when paired with [Content_Types].xml
    let huge_entry_zip = build_zip_with_declared_size(b"huge.xml", b"<a/>", 20 * 1024 * 1024);
    assert!(matches!(
        classify_zip_package(&huge_entry_zip),
        Err(GovXmlError::SizeLimit(_))
    ));

    let huge_ooxml = build_zip_custom(&[
        (b"[Content_Types].xml", 0x0800, b"<Types/>", None),
        (b"ppt/media/video.bin", 0x0800, b"x", Some(20 * 1024 * 1024)),
    ]);
    assert_eq!(
        classify_zip_package(&huge_ooxml),
        Ok(ZipPackageKind::ExcludedContainer)
    );

    // 4. Encrypted entry returns Err(Unsupported) for non-excluded ZIP,
    //    and ExcludedContainer for excluded containers
    let encrypted_zip = build_zip_custom(&[(b"kousei.xml", 0x0801, b"<DATA/>", None)]);
    assert!(matches!(
        classify_zip_package(&encrypted_zip),
        Err(GovXmlError::Unsupported(_))
    ));
    assert!(!is_egov_zip(&encrypted_zip));

    let encrypted_ooxml = build_zip_custom(&[
        (b"[Content_Types].xml", 0x0800, b"<Types/>", None),
        (b"word/document.xml", 0x0801, b"<w:document/>", None),
    ]);
    assert_eq!(
        classify_zip_package(&encrypted_ooxml),
        Ok(ZipPackageKind::ExcludedContainer)
    );

    // 5. Nested ZIP limit / encryption errors propagate from classify_zip_package
    let nested_huge = build_zip(&[(b"inner.zip", true, &huge_entry_zip)]);
    assert!(matches!(
        classify_zip_package(&nested_huge),
        Err(GovXmlError::SizeLimit(_))
    ));
    let nested_encrypted = build_zip(&[(b"inner.zip", true, &encrypted_zip)]);
    assert!(matches!(
        classify_zip_package(&nested_encrypted),
        Err(GovXmlError::Unsupported(_))
    ));

    // 6. Non-ZIP bytes return Err(Zip)
    assert!(matches!(
        classify_zip_package(b"<Root/>"),
        Err(GovXmlError::Zip(_))
    ));
}
