// SPDX-License-Identifier: MIT OR Apache-2.0

//! Semantic XML Diff for comparing revisions of Japanese official XML documents
//! (e.g., amended laws, revised e-Tax returns, updated corporate registrations).

use std::collections::BTreeMap;
use std::fmt::Write as _;

use serde::{Deserialize, Serialize};

use crate::{
    error::GovXmlError,
    formats::inspect_with_options,
    ir::DocKind,
    xml_util::{PreparedXml, XmlParseOptions, escape_html},
};

/// Change classification for a semantic XML diff entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DiffChangeKind {
    /// Element or metadata entry exists only in the new document.
    Added,
    /// Element or metadata entry existed only in the previous document.
    Removed,
    /// Element or metadata entry value changed between documents.
    Changed,
}

/// One semantic difference between two XML documents.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct XmlDiffEntry {
    /// Canonical XML element path or metadata key.
    pub path: String,
    /// Type of modification.
    pub kind: DiffChangeKind,
    /// Previous value, if present.
    pub before: Option<String>,
    /// New value, if present.
    pub after: Option<String>,
}

/// Full semantic diff report comparing two XML documents.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct XmlDiffReport {
    /// Detected document kind of the base document.
    pub before_kind: DocKind,
    /// Detected document kind of the target document.
    pub after_kind: DocKind,
    /// Title of the base document.
    pub before_title: String,
    /// Title of the target document.
    pub after_title: String,
    /// Total number of differences found.
    pub total_changes: usize,
    /// Number of added paths.
    pub added_count: usize,
    /// Number of removed paths.
    pub removed_count: usize,
    /// Number of modified paths.
    pub changed_count: usize,
    /// Structured metadata differences.
    pub metadata_changes: Vec<XmlDiffEntry>,
    /// Canonical XML leaf-node differences.
    pub element_changes: Vec<XmlDiffEntry>,
}

impl XmlDiffReport {
    /// Return `true` when both documents are semantically identical.
    pub fn is_identical(&self) -> bool {
        self.total_changes == 0
    }

    /// Render the semantic diff report as Markdown.
    pub fn to_markdown(&self) -> String {
        let mut out = String::new();
        let _ = writeln!(
            out,
            "# XML セマンティック差分レポート\n\n- **比較元**: {} (`{}`)\n- **比較先**: {} (`{}`)\n- **変更件数**: 合計 {} 件（追加 {} / 削除 {} / 変更 {}）\n",
            self.before_title,
            self.before_kind.as_str(),
            self.after_title,
            self.after_kind.as_str(),
            self.total_changes,
            self.added_count,
            self.removed_count,
            self.changed_count,
        );

        if !self.metadata_changes.is_empty() {
            out.push_str("## メタデータ差分\n\n| 種別 | 項目 | 変更前 | 変更後 |\n| --- | --- | --- | --- |\n");
            for item in &self.metadata_changes {
                let kind = match item.kind {
                    DiffChangeKind::Added => "追加",
                    DiffChangeKind::Removed => "削除",
                    DiffChangeKind::Changed => "変更",
                };
                let _ = writeln!(
                    out,
                    "| {} | {} | {} | {} |",
                    kind,
                    escape_md(&item.path),
                    escape_md(item.before.as_deref().unwrap_or("—")),
                    escape_md(item.after.as_deref().unwrap_or("—")),
                );
            }
            out.push('\n');
        }

        if !self.element_changes.is_empty() {
            out.push_str(
                "## XML 要素差分\n\n| 種別 | パス | 変更前 | 変更後 |\n| --- | --- | --- | --- |\n",
            );
            for item in &self.element_changes {
                let kind = match item.kind {
                    DiffChangeKind::Added => "追加",
                    DiffChangeKind::Removed => "削除",
                    DiffChangeKind::Changed => "変更",
                };
                let _ = writeln!(
                    out,
                    "| {} | `{}` | {} | {} |",
                    kind,
                    escape_md(&item.path),
                    escape_md(item.before.as_deref().unwrap_or("—")),
                    escape_md(item.after.as_deref().unwrap_or("—")),
                );
            }
        }
        out
    }

    /// Render the semantic diff report as sanitized HTML.
    pub fn to_html(&self) -> String {
        let mut out = String::from("<article class=\"sorane-xml-diff\">");
        let _ = write!(
            out,
            "<h2>XML セマンティック差分</h2><p><strong>比較元:</strong> {} → <strong>比較先:</strong> {}（計 {} 件: +{} / -{} / ~{}）</p>",
            escape_html(&self.before_title),
            escape_html(&self.after_title),
            self.total_changes,
            self.added_count,
            self.removed_count,
            self.changed_count,
        );
        if !self.element_changes.is_empty() {
            out.push_str("<table><thead><tr><th>種別</th><th>パス</th><th>変更前</th><th>変更後</th></tr></thead><tbody>");
            for item in &self.element_changes {
                let (cls, label) = match item.kind {
                    DiffChangeKind::Added => ("diff-added", "追加"),
                    DiffChangeKind::Removed => ("diff-removed", "削除"),
                    DiffChangeKind::Changed => ("diff-changed", "変更"),
                };
                let _ = write!(
                    out,
                    "<tr class=\"{cls}\"><td>{label}</td><td><code>{}</code></td><td>{}</td><td>{}</td></tr>",
                    escape_html(&item.path),
                    escape_html(item.before.as_deref().unwrap_or("—")),
                    escape_html(item.after.as_deref().unwrap_or("—")),
                );
            }
            out.push_str("</tbody></table>");
        }
        out.push_str("</article>");
        out
    }
}

fn escape_md(s: &str) -> String {
    crate::xml_util::escape_md_cell(s)
}

fn extract_canonical_leaves(
    xml_bytes: &[u8],
    options: XmlParseOptions,
) -> Result<BTreeMap<String, String>, GovXmlError> {
    use std::fmt::Write as _;

    let prepared = PreparedXml::from_bytes_with_options(xml_bytes, options)?;
    let parsed = prepared.parse_with_options(xml_bytes, options)?;
    let mut leaves = BTreeMap::new();
    let mut path_buf = String::new();

    fn walk<'a>(
        parent: roxmltree::Node<'a, '_>,
        path_buf: &mut String,
        leaves: &mut BTreeMap<String, String>,
    ) {
        let mut sibling_counts: BTreeMap<(Option<&'a str>, &'a str), usize> = BTreeMap::new();
        for node in parent.children().filter(roxmltree::Node::is_element) {
            let tag = node.tag_name();
            let ns = tag.namespace().filter(|u| !u.is_empty());
            let local = tag.name();
            let pos = {
                let count = sibling_counts.entry((ns, local)).or_insert(0);
                *count += 1;
                *count
            };
            if local == "Signature" {
                continue;
            }
            let prev_len = path_buf.len();
            path_buf.push('/');
            if let Some(uri) = ns {
                path_buf.push('{');
                path_buf.push_str(uri);
                path_buf.push('}');
            }
            let _ = write!(path_buf, "{local}[{pos}]");

            let has_elem_child = node.children().any(|c| c.is_element());
            if has_elem_child {
                walk(node, path_buf, leaves);
            } else {
                let text = node.text().map(str::trim).unwrap_or("");
                if !text.is_empty() {
                    leaves.insert(path_buf.clone(), text.to_owned());
                }
            }
            path_buf.truncate(prev_len);
        }
    }

    walk(parsed.doc.root(), &mut path_buf, &mut leaves);
    Ok(leaves)
}

fn diff_maps(
    before: &BTreeMap<String, String>,
    after: &BTreeMap<String, String>,
) -> Vec<XmlDiffEntry> {
    let mut entries = Vec::new();
    for (k, v_before) in before {
        match after.get(k) {
            None => entries.push(XmlDiffEntry {
                path: k.clone(),
                kind: DiffChangeKind::Removed,
                before: Some(v_before.clone()),
                after: None,
            }),
            Some(v_after) if v_after != v_before => entries.push(XmlDiffEntry {
                path: k.clone(),
                kind: DiffChangeKind::Changed,
                before: Some(v_before.clone()),
                after: Some(v_after.clone()),
            }),
            _ => {}
        }
    }
    for (k, v_after) in after {
        if !before.contains_key(k) {
            entries.push(XmlDiffEntry {
                path: k.clone(),
                kind: DiffChangeKind::Added,
                before: None,
                after: Some(v_after.clone()),
            });
        }
    }
    entries.sort_by(|a, b| a.path.cmp(&b.path));
    entries
}

/// Compare two XML documents semantically using default bounded parsing options.
pub fn diff_xml(before_bytes: &[u8], after_bytes: &[u8]) -> Result<XmlDiffReport, GovXmlError> {
    diff_xml_with_options(before_bytes, after_bytes, XmlParseOptions::default())
}

/// Compare two XML documents semantically using explicit [`XmlParseOptions`].
pub fn diff_xml_with_options(
    before_bytes: &[u8],
    after_bytes: &[u8],
    options: XmlParseOptions,
) -> Result<XmlDiffReport, GovXmlError> {
    let doc_before = inspect_with_options(before_bytes, options)?;
    let doc_after = inspect_with_options(after_bytes, options)?;

    let meta_before: BTreeMap<String, String> = doc_before
        .metadata
        .iter()
        .map(|kv| (kv.label.clone(), kv.value.clone()))
        .collect();
    let meta_after: BTreeMap<String, String> = doc_after
        .metadata
        .iter()
        .map(|kv| (kv.label.clone(), kv.value.clone()))
        .collect();
    let metadata_changes = diff_maps(&meta_before, &meta_after);

    let leaves_before = extract_canonical_leaves(before_bytes, options)?;
    let leaves_after = extract_canonical_leaves(after_bytes, options)?;
    let element_changes = diff_maps(&leaves_before, &leaves_after);

    let mut added_count = 0;
    let mut removed_count = 0;
    let mut changed_count = 0;
    for entry in &element_changes {
        match entry.kind {
            DiffChangeKind::Added => added_count += 1,
            DiffChangeKind::Removed => removed_count += 1,
            DiffChangeKind::Changed => changed_count += 1,
        }
    }

    Ok(XmlDiffReport {
        before_kind: doc_before.kind,
        after_kind: doc_after.kind,
        before_title: doc_before.title,
        after_title: doc_after.title,
        total_changes: element_changes.len(),
        added_count,
        removed_count,
        changed_count,
        metadata_changes,
        element_changes,
    })
}
