// SPDX-License-Identifier: MIT OR Apache-2.0

//! e-Gov / Japanese official form XSLT 1.0 compatibility, 16 MiB XML signature limit,
//! and XAdES / PAdES-LTV (`/DSS`) offline validation tests.

#[cfg(all(feature = "zip", feature = "xslt"))]
mod common;

#[cfg(all(feature = "zip", feature = "xslt"))]
use sorane_xml::{PureRustXslt1Engine, SandboxOptions, XsltOptions, render_official_package};

#[cfg(all(feature = "zip", feature = "xslt"))]
fn make_zip(entries: &[(&str, &[u8])]) -> Vec<u8> {
    let raw: Vec<(&[u8], bool, &[u8])> = entries
        .iter()
        .map(|(name, body)| (name.as_bytes(), true, *body))
        .collect();
    common::build_zip(&raw)
}

#[cfg(all(feature = "zip", feature = "xslt"))]
#[test]
fn jps_shift_jis_form_with_key_document_self_format_number_and_pre_wrap() {
    // Representative Japan Pension Service (日本年金機構) official notice pattern:
    // Shift_JIS / CP932 XML + XSL with xsl:key / key(), document('') inline code table,
    // format-number() yen formatting, substring() date slicing, and fixed-width <pre> wrapping.
    let xml_utf8 = r#"<?xml version="1.0" encoding="Shift_JIS"?>
<?xml-stylesheet type="text/xsl" href="jps_notice.xsl"?>
<Koubunsho>
  <Header>
    <OfficeCode>1301</OfficeCode>
    <IssueDate>20260401</IssueDate>
    <Company>株式会社そらね製作所</Company>
  </Header>
  <Items>
    <Item><Kind>01</Kind><Amount>1234567</Amount></Item>
    <Item><Kind>02</Kind><Amount>89000</Amount></Item>
  </Items>
  <Oshirase>社会保険料の口座振替および標準報酬月額決定通知書に関する重要なお知らせ本文が折り返し幅を超えて連続して記載されています。</Oshirase>
</Koubunsho>"#;

    let xsl_utf8 = r#"<?xml version="1.0" encoding="Shift_JIS"?>
<xsl:stylesheet version="1.0"
  xmlns:xsl="http://www.w3.org/1999/XSL/Transform"
  xmlns:tbl="urn:sorane:jps-codes"
  exclude-result-prefixes="tbl">
  <xsl:output method="html" encoding="Shift_JIS"/>
  <xsl:key name="items-by-kind" match="/Koubunsho/Items/Item" use="Kind"/>
  <tbl:codes>
    <tbl:entry code="01">健康保険料</tbl:entry>
    <tbl:entry code="02">厚生年金保険料</tbl:entry>
  </tbl:codes>
  <xsl:template match="/">
    <html>
      <head>
        <style>
          table { table-layout: fixed; width: 640px; }
          pre.oshirase { word-wrap: break-word; }
        </style>
      </head>
      <body>
        <h1>標準報酬月額決定通知書</h1>
        <p id="company"><xsl:value-of select="/Koubunsho/Header/Company"/></p>
        <p id="date">
          <xsl:value-of select="substring(/Koubunsho/Header/IssueDate, 1, 4)"/>年
          <xsl:value-of select="substring(/Koubunsho/Header/IssueDate, 5, 2)"/>月
          <xsl:value-of select="substring(/Koubunsho/Header/IssueDate, 7, 2)"/>日
        </p>
        <table>
          <xsl:for-each select="/Koubunsho/Items/Item">
            <xsl:variable name="k" select="Kind"/>
            <tr>
              <td><xsl:value-of select="document('')/*/tbl:codes/tbl:entry[@code=$k]"/></td>
              <td><xsl:value-of select="format-number(Amount, '#,##0')"/>円</td>
            </tr>
          </xsl:for-each>
        </table>
        <p id="key-check"><xsl:value-of select="key('items-by-kind', '02')/Amount"/></p>
        <pre class="oshirase"><xsl:value-of select="/Koubunsho/Oshirase"/></pre>
      </body>
    </html>
  </xsl:template>
</xsl:stylesheet>"#;

    let (xml_sjis, _, xml_unmapped) = encoding_rs::SHIFT_JIS.encode(xml_utf8);
    let (xsl_sjis, _, xsl_unmapped) = encoding_rs::SHIFT_JIS.encode(xsl_utf8);
    assert!(!xml_unmapped && !xsl_unmapped);

    let archive = make_zip(&[("notice.xml", &xml_sjis), ("jps_notice.xsl", &xsl_sjis)]);
    let engine = PureRustXslt1Engine::new();
    let package = render_official_package(
        &archive,
        &engine,
        &XsltOptions::default(),
        &SandboxOptions::default(),
    )
    .expect("JPS Shift_JIS package should render");

    assert_eq!(package.documents.len(), 1);
    let doc = &package.documents[0];
    assert!(
        doc.rendered_via_xslt,
        "expected XSLT rendering for JPS notice"
    );
    let html = &doc.sanitized_html.html;
    assert!(html.contains("株式会社そらね製作所"));
    assert!(html.contains("2026年"));
    assert!(html.contains("健康保険料"));
    assert!(html.contains("厚生年金保険料"));
    assert!(html.contains("1,234,567円"));
    assert!(html.contains("89,000円"));
    assert!(
        html.contains("89000"),
        "xsl:key lookup should resolve Amount"
    );
    // Legacy JPS <pre class="oshirase"> CSS wrapping normalization.
    assert!(
        html.contains("white-space:break-spaces") || html.contains("white-space: break-spaces"),
        "expected sandbox pre wrapping normalization in {html}"
    );
    // Quirks-mode preservation: legacy JPS HTML without doctype must not have <!DOCTYPE html> forced.
    assert!(
        !html
            .trim_start()
            .to_ascii_lowercase()
            .starts_with("<!doctype")
    );
}

#[cfg(all(feature = "zip", feature = "xslt"))]
#[test]
fn hellowork_msxsl_and_exsl_node_set_with_translate_renders_cleanly() {
    // Representative Hello Work (ハローワーク) Employment Insurance notice pattern:
    // uses msxsl:node-set() / exsl:node-set() for two-pass sorting/grouping + translate().
    let xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<?xml-stylesheet type="text/xsl" href="hw.xsl"?>
<EmploymentNotice>
  <InsuredNumber>１２３４－５６７８９０－１</InsuredNumber>
  <Entry><Seq>2</Seq><Name>佐藤花子</Name></Entry>
  <Entry><Seq>1</Seq><Name>山田太郎</Name></Entry>
</EmploymentNotice>"#;

    let xsl = r#"<?xml version="1.0" encoding="UTF-8"?>
<xsl:stylesheet version="1.0"
  xmlns:xsl="http://www.w3.org/1999/XSL/Transform"
  xmlns:msxsl="urn:schemas-microsoft-com:xslt"
  xmlns:exsl="http://exslt.org/common"
  exclude-result-prefixes="msxsl exsl">
  <xsl:output method="html"/>
  <xsl:template match="/">
    <xsl:variable name="sorted-rtf">
      <xsl:for-each select="/EmploymentNotice/Entry">
        <xsl:sort select="Seq" data-type="number"/>
        <Row><xsl:value-of select="Seq"/>:<xsl:value-of select="Name"/></Row>
      </xsl:for-each>
    </xsl:variable>
    <html>
      <body>
        <p id="norm"><xsl:value-of select="translate(/EmploymentNotice/InsuredNumber, '０１２３４５６７８９－', '0123456789-')"/></p>
        <ol id="msxsl-list">
          <xsl:for-each select="msxsl:node-set($sorted-rtf)/Row">
            <li><xsl:value-of select="."/></li>
          </xsl:for-each>
        </ol>
        <p id="exsl-count"><xsl:value-of select="count(exsl:node-set($sorted-rtf)/Row)"/></p>
      </body>
    </html>
  </xsl:template>
</xsl:stylesheet>"#;

    let archive = make_zip(&[("notice.xml", xml.as_bytes()), ("hw.xsl", xsl.as_bytes())]);
    let engine = PureRustXslt1Engine::new();
    let package = render_official_package(
        &archive,
        &engine,
        &XsltOptions::default(),
        &SandboxOptions::default(),
    )
    .expect("Hello Work XSLT package should render");

    let html = &package.documents[0].sanitized_html.html;
    assert!(html.contains("1234-567890-1"));
    let first = html.find("1:山田太郎").expect("sorted first entry missing");
    let second = html
        .find("2:佐藤花子")
        .expect("sorted second entry missing");
    assert!(
        first < second,
        "entries should be sorted via msxsl:node-set()"
    );
    assert!(html.contains(">2<"));
}

#[cfg(all(feature = "zip", feature = "xslt"))]
#[test]
fn egov_cover_nested_zip_and_include_traversal_protection() {
    let inner_cover_xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<?xml-stylesheet type="text/xsl" href="cover.xsl"?>
<DOC>
  <FRONT><TITLE>公文書鑑</TITLE></FRONT>
  <BODY><ATTACHMENT href="detail.xml">別紙通知書</ATTACHMENT></BODY>
</DOC>"#;
    let inner_cover_xsl = r#"<?xml version="1.0" encoding="UTF-8"?>
<xsl:stylesheet version="1.0" xmlns:xsl="http://www.w3.org/1999/XSL/Transform">
  <xsl:include href="common.xsl"/>
  <xsl:output method="html"/>
  <xsl:template match="/">
    <html><body>
      <xsl:call-template name="render-title"/>
      <a href="{/DOC/BODY/ATTACHMENT/@href}" target="_blank"><xsl:value-of select="/DOC/BODY/ATTACHMENT"/></a>
    </body></html>
  </xsl:template>
</xsl:stylesheet>"#;
    let traversal_xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<?xml-stylesheet type="text/xsl" href="evil.xsl"?>
<DOC><FRONT><TITLE>検証</TITLE></FRONT></DOC>"#;
    let traversal_xsl = r#"<?xml version="1.0" encoding="UTF-8"?>
<xsl:stylesheet version="1.0" xmlns:xsl="http://www.w3.org/1999/XSL/Transform">
  <xsl:include href="../secret.xsl"/>
  <xsl:output method="html"/>
  <xsl:template match="/"><html><body><xsl:call-template name="render-title"/></body></html></xsl:template>
</xsl:stylesheet>"#;
    let common_xsl = r#"<?xml version="1.0" encoding="UTF-8"?>
<xsl:stylesheet version="1.0" xmlns:xsl="http://www.w3.org/1999/XSL/Transform">
  <xsl:template name="render-title"><h1><xsl:value-of select="/DOC/FRONT/TITLE"/></h1></xsl:template>
</xsl:stylesheet>"#;
    let detail_xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<Detail><Message>別紙の内容</Message></Detail>"#;
    let secret_xsl = r#"<?xml version="1.0" encoding="UTF-8"?>
<xsl:stylesheet version="1.0" xmlns:xsl="http://www.w3.org/1999/XSL/Transform">
  <xsl:template name="render-title"><h1>LEAKED_TRAVERSAL</h1></xsl:template>
</xsl:stylesheet>"#;

    let inner_zip = make_zip(&[
        ("docs/cover.xml", inner_cover_xml.as_bytes()),
        ("docs/cover.xsl", inner_cover_xsl.as_bytes()),
        ("docs/common.xsl", common_xsl.as_bytes()),
        ("docs/detail.xml", detail_xml.as_bytes()),
        ("docs/traversal.xml", traversal_xml.as_bytes()),
        ("docs/evil.xsl", traversal_xsl.as_bytes()),
        ("secret.xsl", secret_xsl.as_bytes()),
    ]);
    let outer_zip = make_zip(&[("delivery.zip", &inner_zip)]);

    let engine = PureRustXslt1Engine::new();
    let package = render_official_package(
        &outer_zip,
        &engine,
        &XsltOptions::default(),
        &SandboxOptions::default(),
    )
    .expect("nested e-Gov ZIP should render");

    let cover = package
        .documents
        .iter()
        .find(|d| d.path.ends_with("cover.xml"))
        .expect("cover.xml should be rendered");
    assert!(cover.rendered_via_xslt);
    let html = &cover.sanitized_html.html;
    assert!(html.contains("公文書鑑"));
    assert!(
        html.contains("data-sorane-package-href=\"delivery/docs/detail.xml\""),
        "attachment href must be rewritten to in-package link: {html}"
    );

    let traversal = package
        .documents
        .iter()
        .find(|d| d.path.ends_with("traversal.xml"))
        .expect("traversal.xml should safely fall back");
    assert!(
        !traversal.rendered_via_xslt,
        "../secret.xsl traversal must reject XSLT execution and fall back"
    );
    assert!(
        !traversal.sanitized_html.html.contains("LEAKED_TRAVERSAL"),
        "../secret.xsl content must never leak"
    );
}

#[cfg(feature = "signature-verification")]
mod ltv_and_size_limit_tests {
    #[cfg(feature = "pdf-signature-verification")]
    use sorane_xml::signature::SignatureCheck;
    use sorane_xml::{
        GovXmlError,
        signature::{
            SignatureValidation, SignerTrust,
            pki::{
                CertificateValidationOptions, CertificateValidator, RevocationStatus,
                TimestampValidator,
            },
            xml::{
                MAX_XML_SIGNATURE_INPUT_BYTES, verify_xml_signatures,
                verify_xml_signatures_with_policy,
            },
        },
    };

    const SIGNED_XML: &[u8] = include_bytes!("signature-fixtures/timestamp/signed.xml");
    const ROOT_DER: &[u8] = include_bytes!("signature-fixtures/timestamp/root.der");
    const ROOT_CRL: &[u8] = include_bytes!("signature-fixtures/timestamp/root.crl");
    const TIMESTAMP_TIME_STR: &str =
        include_str!("signature-fixtures/timestamp/timestamp-time.txt");

    fn b64_encode(bytes: &[u8]) -> String {
        const TABLE: &[u8; 64] =
            b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
        for chunk in bytes.chunks(3) {
            let b0 = chunk[0];
            let b1 = *chunk.get(1).unwrap_or(&0);
            let b2 = *chunk.get(2).unwrap_or(&0);
            out.push(TABLE[(b0 >> 2) as usize] as char);
            out.push(TABLE[(((b0 & 0x03) << 4) | (b1 >> 4)) as usize] as char);
            if chunk.len() > 1 {
                out.push(TABLE[(((b1 & 0x0f) << 2) | (b2 >> 6)) as usize] as char);
            } else {
                out.push('=');
            }
            if chunk.len() > 2 {
                out.push(TABLE[(b2 & 0x3f) as usize] as char);
            } else {
                out.push('=');
            }
        }
        out
    }

    fn base_trust_options() -> CertificateValidationOptions {
        let now = TIMESTAMP_TIME_STR.trim().parse().unwrap();
        CertificateValidationOptions::new(now, vec![ROOT_DER.to_vec()])
    }

    #[test]
    fn xml_signature_limit_accepts_5_mib_and_rejects_over_16_mib() {
        assert_eq!(MAX_XML_SIGNATURE_INPUT_BYTES, 16 * 1024 * 1024);
        let base_str = std::str::from_utf8(SIGNED_XML).unwrap();
        let padding = "A".repeat(5 * 1024 * 1024);
        let five_mib_xml =
            base_str.replace("</Notice>", &format!("<Bulk>{padding}</Bulk></Notice>"));
        assert!(five_mib_xml.len() > 5 * 1024 * 1024);
        let reports = verify_xml_signatures(five_mib_xml.as_bytes())
            .expect("5 MiB signed XML must verify under the 16 MiB limit");
        assert_eq!(reports.len(), 1);
        assert!(reports[0].integrity_matches());

        let over_limit = vec![b' '; MAX_XML_SIGNATURE_INPUT_BYTES + 1];
        let err = verify_xml_signatures(&over_limit).unwrap_err();
        assert!(matches!(err, GovXmlError::SizeLimit(_)));
    }

    #[test]
    fn xades_ltv_detects_profiles_and_harvests_embedded_revocation_offline() {
        // Baseline fixture is XAdES-T (SignedProperties + SignatureTimeStamp).
        let baseline = verify_xml_signatures(SIGNED_XML).unwrap();
        let baseline_ltv = baseline[0]
            .xades_ltv
            .as_ref()
            .expect("expected XAdES-T info");
        assert_eq!(baseline_ltv.profile, "XAdES-T");
        assert_eq!(baseline_ltv.crl_values_count, 0);
        assert_eq!(baseline_ltv.archive_timestamps_count, 0);

        // Inject XAdES-XL CertificateValues + RevocationValues (containing real root.crl)
        // inside UnsignedSignatureProperties without touching signed data.
        let xml_str = std::str::from_utf8(SIGNED_XML).unwrap();
        let xl_fragment = format!(
            "<xades:CertificateValues><xades:EncapsulatedX509Certificate>{}</xades:EncapsulatedX509Certificate></xades:CertificateValues>\
             <xades:RevocationValues><xades:CRLValues><xades:EncapsulatedCRLValue>{}</xades:EncapsulatedCRLValue></xades:CRLValues></xades:RevocationValues>",
            b64_encode(ROOT_DER),
            b64_encode(ROOT_CRL),
        );
        let xl_xml = xml_str.replace(
            "</xades:UnsignedSignatureProperties>",
            &format!("{xl_fragment}</xades:UnsignedSignatureProperties>"),
        );

        // Notice: caller supplies NO external CRL — only the root CA anchor!
        let trust = base_trust_options();
        let signer = CertificateValidator::new(&trust).unwrap();
        let tsa = TimestampValidator::new(&trust).unwrap();
        let xl_reports = verify_xml_signatures_with_policy(
            xl_xml.as_bytes(),
            SignatureValidation {
                signer: Some(&signer),
                tsa: Some(&tsa),
            },
        )
        .unwrap();
        let xl = &xl_reports[0];
        assert!(xl.integrity_matches());
        let ltv = xl.xades_ltv.as_ref().expect("expected XAdES-XL info");
        assert_eq!(ltv.profile, "XAdES-XL");
        assert_eq!(ltv.certificate_values_count, 1);
        assert_eq!(ltv.crl_values_count, 1);
        assert_eq!(ltv.ocsp_values_count, 0);
        assert_eq!(ltv.archive_timestamps_count, 0);
        // Embedded CRL allows historical validation at TSA time to succeed offline!
        assert_eq!(xl.signer_trust, SignerTrust::PathValidated);
        assert_eq!(
            xl.historical_certificate_path.as_ref().unwrap().revocation,
            RevocationStatus::Good
        );

        // Adding a XAdES 1.4.1 ArchiveTimeStamp upgrades detected profile to XAdES-A.
        let xa_xml = xl_xml.replace(
            "</xades:UnsignedSignatureProperties>",
            "<xades141:ArchiveTimeStamp xmlns:xades141=\"http://uri.etsi.org/01903/v1.4.1#\"><xades:EncapsulatedTimeStamp>AA==</xades:EncapsulatedTimeStamp></xades141:ArchiveTimeStamp></xades:UnsignedSignatureProperties>",
        );
        let xa_reports = verify_xml_signatures(xa_xml.as_bytes()).unwrap();
        let xa_ltv = xa_reports[0]
            .xades_ltv
            .as_ref()
            .expect("expected XAdES-A info");
        assert_eq!(xa_ltv.profile, "XAdES-A");
        assert_eq!(xa_ltv.archive_timestamps_count, 1);
    }

    #[cfg(feature = "pdf-signature-verification")]
    #[test]
    fn pades_dss_detects_lt_profile_and_harvests_embedded_crl_offline() {
        use sorane_xml::signature::pdf::{PdfCoverage, verify_pdf_signatures};

        const SIGNED_PDF: &[u8] = include_bytes!("signature-fixtures/timestamp/signed.pdf");

        // Without external CRL or /DSS, expired signer fails validation at post-expiry clock.
        let trust = base_trust_options();
        let signer = CertificateValidator::new(&trust).unwrap();
        let tsa = TimestampValidator::new(&trust).unwrap();
        let base_reports = verify_pdf_signatures(
            SIGNED_PDF,
            SignatureValidation {
                signer: Some(&signer),
                tsa: Some(&tsa),
            },
        )
        .unwrap();
        assert_eq!(base_reports[0].check, SignatureCheck::Match);
        assert_eq!(base_reports[0].signer_trust, SignerTrust::Rejected);
        assert_eq!(
            base_reports[0].pades_ltv.as_ref().unwrap().profile,
            "PAdES-T"
        );

        // Append a valid PDF incremental update adding Catalog /DSS with /Certs, /CRLs (root.crl), and /VRI.
        let mut ltv_pdf = SIGNED_PDF.to_vec();
        if !ltv_pdf.ends_with(b"\n") {
            ltv_pdf.push(b'\n');
        }
        let off1 = ltv_pdf.len();
        ltv_pdf.extend_from_slice(
            b"1 0 obj\n<< /Type /Catalog /Pages 2 0 R /AcroForm 5 0 R /DSS 8 0 R >>\nendobj\n",
        );
        let off8 = ltv_pdf.len();
        ltv_pdf.extend_from_slice(
            b"8 0 obj\n<< /Certs [10 0 R] /CRLs [9 0 R] /VRI << /ABCDEF01 << /CRL [9 0 R] >> >> >>\nendobj\n",
        );
        let off9 = ltv_pdf.len();
        ltv_pdf.extend_from_slice(
            format!("9 0 obj\n<< /Length {} >>\nstream\n", ROOT_CRL.len()).as_bytes(),
        );
        ltv_pdf.extend_from_slice(ROOT_CRL);
        ltv_pdf.extend_from_slice(b"\nendstream\nendobj\n");
        let off10 = ltv_pdf.len();
        ltv_pdf.extend_from_slice(
            format!("10 0 obj\n<< /Length {} >>\nstream\n", ROOT_DER.len()).as_bytes(),
        );
        ltv_pdf.extend_from_slice(ROOT_DER);
        ltv_pdf.extend_from_slice(b"\nendstream\nendobj\n");
        let xref_off = ltv_pdf.len();
        ltv_pdf.extend_from_slice(
            format!(
                "xref\n\
                 1 1\n\
                 {off1:010} 00000 n \n\
                 8 3\n\
                 {off8:010} 00000 n \n\
                 {off9:010} 00000 n \n\
                 {off10:010} 00000 n \n\
                 trailer\n\
                 << /Size 11 /Root 1 0 R /Prev 8824 >>\n\
                 startxref\n\
                 {xref_off}\n\
                 %%EOF\n"
            )
            .as_bytes(),
        );

        let ltv_reports = verify_pdf_signatures(
            &ltv_pdf,
            SignatureValidation {
                signer: Some(&signer),
                tsa: Some(&tsa),
            },
        )
        .unwrap();
        let report = &ltv_reports[0];
        assert_eq!(report.check, SignatureCheck::Match);
        assert_eq!(report.coverage, PdfCoverage::EarlierRevision);
        let pades = report.pades_ltv.as_ref().expect("expected PAdES-LT info");
        assert_eq!(pades.profile, "PAdES-LT");
        assert_eq!(pades.dss_certs_count, 1);
        assert_eq!(pades.dss_crls_count, 1);
        assert_eq!(pades.dss_ocsps_count, 0);
        assert_eq!(pades.dss_vri_count, 1);
        // Embedded /DSS CRL enables offline historical verification without external CRL!
        assert_eq!(report.signer_trust, SignerTrust::PathValidated);
        assert_eq!(
            report
                .historical_certificate_path
                .as_ref()
                .unwrap()
                .revocation,
            RevocationStatus::Good
        );
    }
}
