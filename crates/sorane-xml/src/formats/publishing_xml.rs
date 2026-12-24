// SPDX-License-Identifier: MIT OR Apache-2.0

//! Reader for academic/publishing XML (JATS/BITS, EPUB OPF/NCX, TEI P5)
//! and unified web syndication feeds (RSS 2.0, Atom 1.0, RSS 1.0 RDF).

use roxmltree::Node;

use crate::{
    error::GovXmlError,
    ir::{DocKind, GovDocument, KeyValue, TableSection},
    xml_util::{
        ParsedXml, PreparedXml, child_by_local, child_text, collect_text, first_descendant_text,
        looks_like_xml, sniff_head, sniff_root_tag_and_ns, truncate_chars,
    },
};

const MAX_ROWS: usize = 100;
const OPF_NS: &str = "http://www.idpf.org/2007/opf";
const NCX_NS: &str = "http://www.daisy.org/z3986/2005/ncx/";
const TEI_NS: &str = "http://www.tei-c.org/ns/1.0";
const ATOM_NS: &str = "http://www.w3.org/2005/Atom";

/// Return true if bytes represent a JATS/BITS article/book, EPUB OPF/NCX, or TEI P5 XML document.
pub fn is_academic_publication_xml(data: &[u8]) -> bool {
    if !looks_like_xml(data) {
        return false;
    }
    let head = sniff_head(data, 8192);
    let Some((root, ns)) = sniff_root_tag_and_ns(&head) else {
        return false;
    };
    let ns_str = ns.as_deref().unwrap_or("");
    if matches!(root.as_str(), "article" | "book")
        && (head.contains("jats.nlm.nih.gov")
            || head.contains("JATS")
            || head.contains("<article-meta")
            || head.contains("<book-meta"))
    {
        return true;
    }
    if (root == "package" && ns_str == OPF_NS) || (root == "ncx" && ns_str == NCX_NS) {
        return true;
    }
    matches!(root.as_str(), "TEI" | "teiCorpus") && ns_str == TEI_NS
}

/// Return true if bytes represent a generic RSS 2.0, Atom 1.0, or RSS 1.0 RDF feed.
///
/// Explicitly excludes JMA Disaster Atom feeds and security RDF/XML feeds (SPDX / JVN iPedia).
pub fn is_web_feed_xml(data: &[u8]) -> bool {
    if !looks_like_xml(data) {
        return false;
    }
    #[cfg(feature = "jp-gov")]
    if crate::formats::jma::is_jma_xml(data) {
        return false;
    }
    if crate::formats::security_xml::is_security_xml(data) {
        return false;
    }
    let head = sniff_head(data, 8192);
    let Some((root, ns)) = sniff_root_tag_and_ns(&head) else {
        return false;
    };
    let ns_str = ns.as_deref().unwrap_or("");
    if root == "rss" {
        return true;
    }
    if root == "feed" && ns_str == ATOM_NS {
        return true;
    }
    root == "RDF" && head.contains("http://purl.org/rss/1.0/")
}

/// Inspect an academic/publishing XML document into a [`GovDocument`].
pub fn inspect_academic(data: &[u8]) -> Result<GovDocument, GovXmlError> {
    let prepared = PreparedXml::from_bytes(data)?;
    let parsed = prepared.parse(data)?;
    inspect_academic_parsed(&parsed)
}

/// Inspect a pre-parsed academic/publishing XML document.
pub(crate) fn inspect_academic_parsed(parsed: &ParsedXml<'_>) -> Result<GovDocument, GovXmlError> {
    let root = parsed.root();
    let root_name = root.tag_name().name();
    let root_ns = root
        .tag_name()
        .namespace()
        .or_else(|| root.default_namespace())
        .unwrap_or("");

    let (title, metadata, sections) = match (root_name, root_ns) {
        ("package", OPF_NS) => inspect_epub_opf(root),
        ("ncx", NCX_NS) => inspect_epub_ncx(root),
        ("TEI" | "teiCorpus", TEI_NS) => inspect_tei(root),
        _ => inspect_jats(root),
    };

    Ok(GovDocument {
        kind: DocKind::AcademicPublicationXml,
        format_id: Some("academic-publication-xml".into()),
        title,
        root_element: root_name.to_owned(),
        namespace: (!root_ns.is_empty()).then(|| root_ns.to_owned()),
        stylesheet_href: parsed.stylesheet_href.map(str::to_owned),
        metadata,
        sections,
        fields: Vec::new(),
        signatures: parsed.signatures(),
        package_entries: Vec::new(),
        preview_svg: None,
        diagnostics: Vec::new(),
    })
}

/// Inspect a generic RSS 2.0, Atom 1.0, or RSS 1.0 RDF feed into a [`GovDocument`].
pub fn inspect_feed(data: &[u8]) -> Result<GovDocument, GovXmlError> {
    let prepared = PreparedXml::from_bytes(data)?;
    let parsed = prepared.parse(data)?;
    inspect_feed_parsed(&parsed)
}

/// Inspect a pre-parsed RSS / Atom web feed XML document.
pub(crate) fn inspect_feed_parsed(parsed: &ParsedXml<'_>) -> Result<GovDocument, GovXmlError> {
    let root = parsed.root();
    let root_name = root.tag_name().name();
    let root_ns = root
        .tag_name()
        .namespace()
        .or_else(|| root.default_namespace())
        .unwrap_or("");

    let (title, metadata, sections) = if root_name == "feed" && root_ns == ATOM_NS {
        inspect_atom_feed(root)
    } else {
        inspect_rss_feed(root)
    };

    Ok(GovDocument {
        kind: DocKind::WebFeedXml,
        format_id: Some("web-feed-xml".into()),
        title,
        root_element: root_name.to_owned(),
        namespace: (!root_ns.is_empty()).then(|| root_ns.to_owned()),
        stylesheet_href: parsed.stylesheet_href.map(str::to_owned),
        metadata,
        sections,
        fields: Vec::new(),
        signatures: parsed.signatures(),
        package_entries: Vec::new(),
        preview_svg: None,
        diagnostics: Vec::new(),
    })
}

fn inspect_jats(root: Node<'_, '_>) -> (String, Vec<KeyValue>, Vec<TableSection>) {
    let mut metadata = Vec::new();
    let title = first_descendant_text(root, &["article-title", "book-title"])
        .unwrap_or_else(|| "JATS 学術論文 XML".into());
    push_kv(
        &mut metadata,
        "誌名・シリーズ",
        first_descendant_text(root, &["journal-title"]),
    );
    let doi = root
        .descendants()
        .find(|n| {
            n.is_element()
                && n.tag_name().name() == "article-id"
                && n.attribute("pub-id-type") == Some("doi")
        })
        .map(collect_text)
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty());
    push_kv(&mut metadata, "DOI", doi);

    if let Some(pd) = root
        .descendants()
        .find(|n| n.is_element() && n.tag_name().name() == "pub-date")
    {
        let y = child_text(pd, "year").unwrap_or("");
        let m = child_text(pd, "month").unwrap_or("");
        let d = child_text(pd, "day").unwrap_or("");
        let parts: Vec<&str> = [y, m, d].into_iter().filter(|s| !s.is_empty()).collect();
        if !parts.is_empty() {
            push_kv(&mut metadata, "出版日", Some(parts.join("-")));
        }
    }

    let mut authors = Vec::new();
    for contrib in root
        .descendants()
        .filter(|n| n.is_element() && n.tag_name().name() == "contrib")
        .take(20)
    {
        if let Some(s) = first_descendant_text(contrib, &["string-name"]) {
            authors.push(s);
        } else {
            let surname = first_descendant_text(contrib, &["surname"]).unwrap_or_default();
            let given = first_descendant_text(contrib, &["given-names"]).unwrap_or_default();
            let full = format!("{surname} {given}").trim().to_owned();
            if !full.is_empty() {
                authors.push(full);
            }
        }
    }
    if !authors.is_empty() {
        push_kv(&mut metadata, "著者", Some(authors.join(", ")));
    }
    if let Some(abs) = root
        .descendants()
        .find(|n| n.is_element() && n.tag_name().name() == "abstract")
    {
        let text = collapse_ws(&collect_text(abs));
        if !text.is_empty() {
            push_kv(&mut metadata, "要旨", Some(truncate_chars(&text, 240)));
        }
    }

    let mut sections = Vec::new();
    if let Some(body) = child_by_local(root, "body") {
        let mut sec_rows = Vec::new();
        for sec in body
            .descendants()
            .filter(|n| n.is_element() && n.tag_name().name() == "sec")
            .take(MAX_ROWS)
        {
            let id = sec.attribute("id").unwrap_or("-");
            let stitle = child_by_local(sec, "title")
                .map(collect_text)
                .map(|s| collapse_ws(&s))
                .unwrap_or_else(|| "-".into());
            sec_rows.push(vec![id.to_owned(), stitle]);
        }
        if !sec_rows.is_empty() {
            sections.push(TableSection {
                title: "本文セクション構成 (JATS)".into(),
                headers: vec!["ID".into(), "見出し".into()],
                rows: sec_rows,
            });
        }
    }
    if let Some(refs) = root
        .descendants()
        .find(|n| n.is_element() && n.tag_name().name() == "ref-list")
    {
        let mut ref_rows = Vec::new();
        for r in refs
            .children()
            .filter(|n| n.is_element() && n.tag_name().name() == "ref")
            .take(MAX_ROWS)
        {
            let id = r.attribute("id").unwrap_or("-");
            let text = collapse_ws(&collect_text(r));
            ref_rows.push(vec![id.to_owned(), truncate_chars(&text, 200)]);
        }
        if !ref_rows.is_empty() {
            sections.push(TableSection {
                title: "参考文献 (JATS)".into(),
                headers: vec!["ID".into(), "書誌情報".into()],
                rows: ref_rows,
            });
        }
    }
    (title, metadata, sections)
}

fn inspect_epub_opf(root: Node<'_, '_>) -> (String, Vec<KeyValue>, Vec<TableSection>) {
    let mut metadata = Vec::new();
    let meta_node = child_by_local(root, "metadata");
    let title = meta_node
        .and_then(|m| child_text(m, "title"))
        .unwrap_or("EPUB パッケージ (OPF)")
        .to_owned();
    if let Some(m) = meta_node {
        for (tag, label) in [
            ("creator", "著者・作成者"),
            ("language", "言語"),
            ("identifier", "識別子"),
            ("publisher", "出版社"),
            ("date", "発行日"),
        ] {
            push_kv(&mut metadata, label, child_text(m, tag).map(str::to_owned));
        }
    }
    let mut sections = Vec::new();
    if let Some(manifest) = child_by_local(root, "manifest") {
        let rows: Vec<Vec<String>> = manifest
            .children()
            .filter(|n| n.is_element() && n.tag_name().name() == "item")
            .take(MAX_ROWS)
            .map(|it| {
                vec![
                    it.attribute("id").unwrap_or("-").to_owned(),
                    it.attribute("href").unwrap_or("-").to_owned(),
                    it.attribute("media-type").unwrap_or("-").to_owned(),
                ]
            })
            .collect();
        if !rows.is_empty() {
            sections.push(TableSection {
                title: "マニフェスト (EPUB OPF)".into(),
                headers: vec!["ID".into(), "パス (href)".into(), "メディアタイプ".into()],
                rows,
            });
        }
    }
    if let Some(spine) = child_by_local(root, "spine") {
        let rows: Vec<Vec<String>> = spine
            .children()
            .filter(|n| n.is_element() && n.tag_name().name() == "itemref")
            .take(MAX_ROWS)
            .enumerate()
            .map(|(idx, it)| {
                vec![
                    (idx + 1).to_string(),
                    it.attribute("idref").unwrap_or("-").to_owned(),
                    it.attribute("linear").unwrap_or("yes").to_owned(),
                ]
            })
            .collect();
        if !rows.is_empty() {
            sections.push(TableSection {
                title: "閲覧順 (spine)".into(),
                headers: vec!["順序".into(), "IDREF".into(), "linear".into()],
                rows,
            });
        }
    }
    (title, metadata, sections)
}

fn inspect_epub_ncx(root: Node<'_, '_>) -> (String, Vec<KeyValue>, Vec<TableSection>) {
    let title = child_by_local(root, "docTitle")
        .and_then(|t| child_text(t, "text"))
        .unwrap_or("EPUB 目次 (NCX)")
        .to_owned();
    let mut metadata = Vec::new();
    if let Some(author) = child_by_local(root, "docAuthor").and_then(|a| child_text(a, "text")) {
        push_kv(&mut metadata, "著者", Some(author.to_owned()));
    }
    let rows: Vec<Vec<String>> = root
        .descendants()
        .filter(|n| n.is_element() && n.tag_name().name() == "navPoint")
        .take(MAX_ROWS)
        .enumerate()
        .map(|(idx, np)| {
            let order = np
                .attribute("playOrder")
                .map(str::to_owned)
                .unwrap_or_else(|| (idx + 1).to_string());
            let label = child_by_local(np, "navLabel")
                .and_then(|l| child_text(l, "text"))
                .unwrap_or("-")
                .to_owned();
            let src = child_by_local(np, "content")
                .and_then(|c| c.attribute("src"))
                .unwrap_or("-")
                .to_owned();
            vec![order, label, src]
        })
        .collect();
    let mut sections = Vec::new();
    if !rows.is_empty() {
        sections.push(TableSection {
            title: "目次 (EPUB NCX)".into(),
            headers: vec!["順序".into(), "見出し".into(), "リンク".into()],
            rows,
        });
    }
    (title, metadata, sections)
}

fn inspect_tei(root: Node<'_, '_>) -> (String, Vec<KeyValue>, Vec<TableSection>) {
    let header = child_by_local(root, "teiHeader");
    let title = header
        .and_then(|h| first_descendant_text(h, &["title"]))
        .unwrap_or_else(|| "TEI P5 文書".into());
    let mut metadata = Vec::new();
    if let Some(h) = header {
        for (tag, label) in [
            ("author", "著者"),
            ("publisher", "発行者"),
            ("date", "日付"),
            ("idno", "識別子"),
        ] {
            push_kv(&mut metadata, label, first_descendant_text(h, &[tag]));
        }
    }
    let mut sections = Vec::new();
    if let Some(body) = root
        .descendants()
        .find(|n| n.is_element() && n.tag_name().name() == "body")
    {
        let rows: Vec<Vec<String>> = body
            .descendants()
            .filter(|n| n.is_element() && n.tag_name().name() == "div")
            .take(MAX_ROWS)
            .map(|d| {
                let dtype = d.attribute("type").unwrap_or("div").to_owned();
                let head = child_by_local(d, "head")
                    .map(collect_text)
                    .map(|s| collapse_ws(&s))
                    .unwrap_or_else(|| "-".into());
                let excerpt = truncate_chars(&collapse_ws(&collect_text(d)), 160);
                vec![dtype, head, excerpt]
            })
            .collect();
        if !rows.is_empty() {
            sections.push(TableSection {
                title: "本文構成 (TEI)".into(),
                headers: vec!["種別".into(), "見出し".into(), "本文抜粋".into()],
                rows,
            });
        }
    }
    (title, metadata, sections)
}

fn inspect_atom_feed(root: Node<'_, '_>) -> (String, Vec<KeyValue>, Vec<TableSection>) {
    let title = child_text(root, "title")
        .unwrap_or("Atom フィード")
        .to_owned();
    let mut metadata = Vec::new();
    push_kv(
        &mut metadata,
        "説明",
        child_text(root, "subtitle").map(str::to_owned),
    );
    push_kv(
        &mut metadata,
        "最終更新日時",
        child_text(root, "updated").map(str::to_owned),
    );
    let link = root
        .children()
        .find(|n| n.is_element() && n.tag_name().name() == "link")
        .and_then(|l| l.attribute("href"))
        .map(str::to_owned);
    push_kv(&mut metadata, "リンク", link);
    push_kv(
        &mut metadata,
        "ID",
        child_text(root, "id").map(str::to_owned),
    );

    let rows: Vec<Vec<String>> = root
        .children()
        .filter(|n| n.is_element() && n.tag_name().name() == "entry")
        .take(MAX_ROWS)
        .map(|entry| {
            let dt = child_text(entry, "updated")
                .or_else(|| child_text(entry, "published"))
                .unwrap_or("-")
                .to_owned();
            let etitle = child_text(entry, "title").unwrap_or("-").to_owned();
            let author = child_by_local(entry, "author")
                .and_then(|a| child_text(a, "name"))
                .unwrap_or("-")
                .to_owned();
            let link_or_sum = entry
                .children()
                .find(|n| n.is_element() && n.tag_name().name() == "link")
                .and_then(|l| l.attribute("href"))
                .map(str::to_owned)
                .or_else(|| {
                    child_text(entry, "summary").map(|s| truncate_chars(&collapse_ws(s), 120))
                })
                .unwrap_or_else(|| "-".into());
            vec![dt, etitle, author, link_or_sum]
        })
        .collect();

    let mut sections = Vec::new();
    if !rows.is_empty() {
        sections.push(TableSection {
            title: "エントリー一覧 (Atom)".into(),
            headers: vec![
                "日時".into(),
                "タイトル".into(),
                "著者".into(),
                "リンク / 概要".into(),
            ],
            rows,
        });
    }
    (title, metadata, sections)
}

fn inspect_rss_feed(root: Node<'_, '_>) -> (String, Vec<KeyValue>, Vec<TableSection>) {
    let channel = child_by_local(root, "channel");
    let title = channel
        .and_then(|c| child_text(c, "title"))
        .unwrap_or("RSS フィード")
        .to_owned();
    let mut metadata = Vec::new();
    if let Some(c) = channel {
        for (tag, label) in [
            ("description", "説明"),
            ("link", "リンク"),
            ("lastBuildDate", "最終更新日時"),
            ("pubDate", "公開日時"),
            ("language", "言語"),
        ] {
            push_kv(&mut metadata, label, child_text(c, tag).map(str::to_owned));
        }
    }

    let rows: Vec<Vec<String>> = root
        .descendants()
        .filter(|n| n.is_element() && n.tag_name().name() == "item")
        .take(MAX_ROWS)
        .map(|item| {
            let dt = child_text(item, "pubDate")
                .or_else(|| child_text(item, "date"))
                .unwrap_or("-")
                .to_owned();
            let ititle = child_text(item, "title").unwrap_or("-").to_owned();
            let author_or_cat = child_text(item, "author")
                .or_else(|| child_text(item, "creator"))
                .or_else(|| child_text(item, "category"))
                .unwrap_or("-")
                .to_owned();
            let link_or_desc = child_text(item, "link")
                .map(str::to_owned)
                .or_else(|| {
                    child_text(item, "description").map(|s| truncate_chars(&collapse_ws(s), 120))
                })
                .unwrap_or_else(|| "-".into());
            vec![dt, ititle, author_or_cat, link_or_desc]
        })
        .collect();

    let mut sections = Vec::new();
    if !rows.is_empty() {
        sections.push(TableSection {
            title: "記事一覧 (RSS)".into(),
            headers: vec![
                "日時".into(),
                "タイトル".into(),
                "著者 / カテゴリ".into(),
                "リンク / 概要".into(),
            ],
            rows,
        });
    }
    (title, metadata, sections)
}

fn push_kv(out: &mut Vec<KeyValue>, label: &str, value: Option<String>) {
    if let Some(v) = value.map(|s| s.trim().to_owned()).filter(|s| !s.is_empty()) {
        out.push(KeyValue {
            label: label.into(),
            value: v,
        });
    }
}

fn collapse_ws(s: &str) -> String {
    s.split_whitespace().collect::<Vec<_>>().join(" ")
}
