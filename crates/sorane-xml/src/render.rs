// SPDX-License-Identifier: MIT OR Apache-2.0

//! Markdown, semantic HTML, and summary SVG emitters for [`GovDocument`].

use std::fmt::Write as _;

use crate::{
    ir::{GovDocument, SignatureSummary, SignatureVerificationSummary},
    xml_util::{escape_html, escape_md_cell, escape_xml, short_algorithm_name, truncate_chars},
};

/// Default CSS Paged Media stylesheet used by [`GovDocument::to_printable_html`] and compatible
/// with deterministic PDF engines such as `sorane-typeset`.
pub const DEFAULT_PRINT_CSS: &str = r#"@page { size: A4; margin: 18mm; }
body { font-family: "BIZ UDPGothic", "Hiragino Sans", "Hiragino Kaku Gothic ProN", "Yu Gothic UI", "Yu Gothic", "Meiryo", "Noto Sans CJK JP", "IPAexGothic", system-ui, -apple-system, BlinkMacSystemFont, sans-serif; font-size: 9.5pt; line-height: 1.5; color: #0f172a; margin: 0; text-rendering: optimizeLegibility; font-kerning: normal; font-optical-sizing: auto; font-variant-numeric: tabular-nums; }
.sorane-gov-doc { max-width: 100%; }
.sorane-gov-header { border-bottom: 1.5pt solid #0f172a; padding-bottom: 6pt; margin-bottom: 10pt; }
.sorane-gov-header h3 { font-size: 14pt; margin: 4pt 0 0 0; }
.sorane-gov-kind { display: inline-block; font-size: 8pt; font-weight: bold; color: #1e293b; background: #e2e8f0; padding: 1.5pt 6pt; border-radius: 3pt; margin-right: 6pt; }
.sorane-gov-sig { display: inline-block; font-size: 8pt; font-weight: bold; padding: 1.5pt 6pt; border-radius: 3pt; }
.sorane-gov-sig-none { color: #475569; background: #f1f5f9; }
.sorane-gov-sig-present { color: #92400e; background: #fef3c7; }
.sorane-gov-meta { display: block; border: 0.75pt solid #cbd5e1; background: #f8fafc; padding: 6pt 10pt; margin: 8pt 0; }
.sorane-gov-meta dt { font-weight: bold; font-size: 8.5pt; color: #334155; margin-top: 3pt; }
.sorane-gov-meta dd { margin: 0 0 2pt 8pt; color: #0f172a; }
.sorane-gov-preview-svg { margin: 10pt 0; text-align: center; page-break-inside: avoid; break-inside: avoid; }
.sorane-gov-preview-svg svg { max-width: 100%; height: auto; border: 0.5pt solid #cbd5e1; text-rendering: geometricPrecision; shape-rendering: geometricPrecision; }
.sorane-gov-preview-svg svg text { font-family: inherit; text-rendering: geometricPrecision; }
.sorane-gov-section { margin-top: 12pt; }
.sorane-gov-section h4 { font-size: 11pt; margin: 0 0 4pt 0; border-left: 3pt solid #1d4ed8; padding-left: 6pt; }
.sorane-gov-section h5 { font-size: 9.5pt; margin: 6pt 0 3pt 0; }
table { border-collapse: collapse; width: 100%; margin: 4pt 0 8pt 0; font-size: 8.5pt; }
thead { display: table-header-group; }
tr { page-break-inside: avoid; break-inside: avoid; }
th, td { border: 0.5pt solid #94a3b8; padding: 3pt 5pt; text-align: left; vertical-align: top; }
th { background: #e2e8f0; color: #0f172a; font-weight: bold; }
code { font-family: "BIZ UDGothic", "Cascadia Mono", "SFMono-Regular", Consolas, "Menlo", "Noto Sans Mono CJK JP", ui-monospace, monospace; font-size: 8.5pt; }
.sorane-gov-diagnostics { margin-top: 8pt; padding-left: 16pt; color: #475569; font-size: 8.5pt; }
"#;

impl GovDocument {
    /// Render this document as clean GitHub-flavored Markdown.
    pub fn to_markdown(&self) -> String {
        let mut md = String::new();
        let _ = writeln!(md, "# {}\n", self.title);
        let _ = writeln!(md, "- 種別: {}", self.kind.label());
        let _ = writeln!(md, "- ルート要素: `{}`", self.root_element);
        if let Some(ns) = self.namespace.as_deref().filter(|s| !s.is_empty()) {
            let _ = writeln!(md, "- 名前空間: `{ns}`");
        }
        if let Some(href) = self.stylesheet_href.as_deref().filter(|s| !s.is_empty()) {
            let _ = writeln!(md, "- 参照スタイルシート (XSL): `{href}`");
        }
        if !self.signatures.is_empty() {
            let has_verification = self.signatures.iter().any(|s| s.verification.is_some());
            if has_verification {
                let all_ok = self.signatures.iter().all(|s| s.verified);
                let status = if all_ok {
                    "暗号検証一致"
                } else {
                    "検証不一致または一部未検証"
                };
                let _ = writeln!(
                    md,
                    "- 電子署名 (XMLDSig): {} 件（{status}）",
                    self.signatures.len()
                );
            } else {
                let _ = writeln!(
                    md,
                    "- 電子署名 (XMLDSig): {} 件（メタデータのみ・暗号検証は未実施）",
                    self.signatures.len()
                );
            }
        }

        if !self.metadata.is_empty() {
            md.push_str("\n## 主要メタデータ\n\n| 項目 | 値 |\n| --- | --- |\n");
            for kv in &self.metadata {
                let _ = writeln!(
                    md,
                    "| {} | {} |",
                    escape_md_cell(&kv.label),
                    escape_md_cell(&kv.value)
                );
            }
        }

        if !self.package_entries.is_empty() {
            md.push_str(
                "\n## 同梱ファイル一覧\n\n| パス | 種別 | サイズ (bytes) |\n| --- | --- | ---: |\n",
            );
            for entry in &self.package_entries {
                let _ = writeln!(
                    md,
                    "| `{}` | {} | {} |",
                    escape_md_cell(&entry.path),
                    escape_md_cell(&entry.kind_hint),
                    entry.size_bytes
                );
            }
        }

        for section in &self.sections {
            if section.headers.is_empty() {
                continue;
            }
            let _ = writeln!(md, "\n## {}\n", section.title);
            let _ = writeln!(
                md,
                "| {} |",
                section
                    .headers
                    .iter()
                    .map(|h| escape_md_cell(h))
                    .collect::<Vec<_>>()
                    .join(" | ")
            );
            let _ = writeln!(
                md,
                "| {} |",
                section
                    .headers
                    .iter()
                    .map(|_| "---")
                    .collect::<Vec<_>>()
                    .join(" | ")
            );
            for row in &section.rows {
                let _ = writeln!(
                    md,
                    "| {} |",
                    row.iter()
                        .map(|c| escape_md_cell(c))
                        .collect::<Vec<_>>()
                        .join(" | ")
                );
            }
        }

        if !self.signatures.is_empty() {
            let has_verification = self.signatures.iter().any(|s| s.verification.is_some());
            if has_verification {
                md.push_str("\n## 電子署名・検証結果 (XMLDSig / XAdES)\n\n");
            } else {
                md.push_str("\n## 電子署名メタデータ (XMLDSig / XAdES)\n\n");
                md.push_str("> この表示は署名メタデータです。元のXMLファイルは `sorane-xml verify` で照合できます。\n\n");
            }
            for (idx, sig) in self.signatures.iter().enumerate() {
                let _ = writeln!(md, "### 署名 {}\n", idx + 1);
                md.push_str("| 項目 | 値 |\n| --- | --- |\n");
                if let Some(v) = sig.verification.as_ref() {
                    let _ = writeln!(
                        md,
                        "| 暗号検証 | {} |",
                        if v.integrity_matches {
                            "検証一致"
                        } else {
                            "不一致"
                        }
                    );
                    let _ = writeln!(
                        md,
                        "| 署名値ステータス | `{}` |",
                        escape_md_cell(&v.signature_value_status)
                    );
                    let _ = writeln!(
                        md,
                        "| 署名者の信頼 | `{}` |",
                        escape_md_cell(&v.signer_trust)
                    );
                    if let Some(preset) = v.matched_preset_label.as_deref() {
                        let _ =
                            writeln!(md, "| 一致したCAプリセット | {} |", escape_md_cell(preset));
                    }
                    if let Some(rev) = v.revocation_status.as_deref() {
                        let _ = writeln!(md, "| 失効状態 | `{}` |", escape_md_cell(rev));
                    }
                    let SignatureVerificationSummary {
                        certificate_chain: chain,
                        ..
                    } = v;
                    let chain_depth = chain.len();
                    if chain_depth > 0 {
                        let _ = writeln!(md, "| 証明書チェーン | {chain_depth} 段 |");
                    }
                }
                if let Some(id) = sig.id.as_deref() {
                    let _ = writeln!(md, "| ID | `{}` |", escape_md_cell(id));
                }
                if let Some(m) = sig.signature_method.as_deref() {
                    let _ = writeln!(
                        md,
                        "| 署名アルゴリズム | `{}` |",
                        escape_md_cell(short_algorithm_name(m))
                    );
                }
                if let Some(c) = sig.c14n_method.as_deref() {
                    let _ = writeln!(
                        md,
                        "| 正規化 (C14N) | `{}` |",
                        escape_md_cell(short_algorithm_name(c))
                    );
                }
                if let Some(sub) = sig.x509_subject_name.as_deref() {
                    let _ = writeln!(md, "| X.509 Subject | {} |", escape_md_cell(sub));
                }
                let SignatureSummary {
                    has_x509_certificate: x509_present,
                    ..
                } = sig;
                let _ = writeln!(
                    md,
                    "| X.509 証明書同梱 | {} |",
                    if *x509_present { "あり" } else { "なし" }
                );
                if let Some(cert) = sig.x509_cert.as_ref() {
                    if let Some(hint) = cert.authority_hint.as_deref() {
                        let _ = writeln!(md, "| 認証局種別 | {} |", escape_md_cell(hint));
                    }
                    if let Some(subject) = cert.subject.as_deref() {
                        let _ =
                            writeln!(md, "| 証明書主体 (Subject) | {} |", escape_md_cell(subject));
                    }
                    if let Some(issuer) = cert.issuer.as_deref() {
                        let _ =
                            writeln!(md, "| 証明書発行者 (Issuer) | {} |", escape_md_cell(issuer));
                    }
                    if let Some(serial) = cert.serial_number.as_deref() {
                        let _ = writeln!(md, "| シリアル番号 | `{}` |", escape_md_cell(serial));
                    }
                    if cert.not_before.is_some() || cert.not_after.is_some() {
                        let _ = writeln!(
                            md,
                            "| 有効期間 | {} 〜 {} |",
                            escape_md_cell(cert.not_before.as_deref().unwrap_or("-")),
                            escape_md_cell(cert.not_after.as_deref().unwrap_or("-"))
                        );
                    }
                    if let Some(alg) = cert.signature_algorithm.as_deref() {
                        let _ =
                            writeln!(md, "| 証明書署名アルゴリズム | `{}` |", escape_md_cell(alg));
                    }
                }
                if sig.has_xades {
                    let _ = writeln!(
                        md,
                        "| XAdES | あり（署名時刻: {} / タイムスタンプ: {}） |",
                        escape_md_cell(sig.xades_signing_time.as_deref().unwrap_or("-")),
                        if sig.xades_has_timestamp {
                            "あり"
                        } else {
                            "なし"
                        }
                    );
                }
                if !sig.references.is_empty() {
                    let refs = sig
                        .references
                        .iter()
                        .map(|r| r.uri.as_deref().unwrap_or("(文書全体)"))
                        .collect::<Vec<_>>()
                        .join(", ");
                    let _ = writeln!(md, "| 参照 (Reference) | `{}` |", escape_md_cell(&refs));
                }
                md.push('\n');
            }
        }

        if !self.fields.is_empty() {
            md.push_str("\n## 記載項目一覧\n\n| パス | 値 |\n| --- | --- |\n");
            for field in &self.fields {
                let _ = writeln!(
                    md,
                    "| `{}` | {} |",
                    escape_md_cell(&field.path),
                    escape_md_cell(&field.value)
                );
            }
        }

        if !self.diagnostics.is_empty() {
            md.push_str("\n## 注記\n\n");
            for diag in &self.diagnostics {
                let _ = writeln!(md, "- {diag}");
            }
        }

        md
    }

    /// Render a standalone print-ready HTML document embedding [`DEFAULT_PRINT_CSS`].
    pub fn to_printable_html(&self) -> String {
        self.printable_html(true)
    }

    pub(crate) fn printable_html(&self, show_signature_metadata: bool) -> String {
        format!(
            "<!doctype html><html lang=\"ja\"><head><meta charset=\"UTF-8\"><title>{}</title><style>{DEFAULT_PRINT_CSS}</style></head><body>{}</body></html>",
            escape_html(&self.title),
            self.html_fragment(show_signature_metadata)
        )
    }

    /// Render this document as a self-contained semantic HTML fragment (`<section class="sorane-gov-doc">`).
    pub fn to_html(&self) -> String {
        self.html_fragment(true)
    }

    fn html_fragment(&self, show_signature_metadata: bool) -> String {
        let mut html = String::new();
        let _ = write!(
            html,
            r#"<section class="sorane-gov-doc" data-gov-kind="{}">"#,
            escape_html(self.kind.as_str())
        );
        html.push_str(r#"<header class="sorane-gov-header">"#);
        let _ = write!(
            html,
            r#"<span class="sorane-gov-kind">{}</span>"#,
            escape_html(self.kind.label())
        );
        if show_signature_metadata {
            let sig_badge = if self.signatures.is_empty() {
                r#"<span class="sorane-gov-sig sorane-gov-sig-none">XML署名なし</span>"#.to_owned()
            } else if self.signatures.iter().any(|s| s.verification.is_some()) {
                let all_ok = self.signatures.iter().all(|s| s.verified);
                let label = if all_ok { "検証一致" } else { "不一致" };
                format!(
                    r#"<span class="sorane-gov-sig sorane-gov-sig-present">XML署名 {}件（{label}）</span>"#,
                    self.signatures.len()
                )
            } else {
                format!(
                    r#"<span class="sorane-gov-sig sorane-gov-sig-present">XML署名 {}件（未検証）</span>"#,
                    self.signatures.len()
                )
            };
            html.push_str(&sig_badge);
        }
        let _ = write!(html, "<h3>{}</h3>", escape_html(&self.title));
        html.push_str("</header>");

        if !self.metadata.is_empty() {
            html.push_str(r#"<dl class="sorane-gov-meta">"#);
            for kv in &self.metadata {
                let _ = write!(
                    html,
                    "<dt>{}</dt><dd>{}</dd>",
                    escape_html(&kv.label),
                    escape_html(&kv.value)
                );
            }
            html.push_str("</dl>");
        }

        if let Some(svg) = self.preview_svg.as_deref() {
            let _ = write!(
                html,
                r#"<figure class="sorane-gov-preview-svg">{svg}</figure>"#
            );
        }

        if !self.package_entries.is_empty() {
            html.push_str(r#"<section class="sorane-gov-section"><h4>同梱ファイル一覧</h4><table><thead><tr><th>パス</th><th>種別</th><th>サイズ</th></tr></thead><tbody>"#);
            for entry in &self.package_entries {
                let _ = write!(
                    html,
                    "<tr><td><code>{}</code></td><td>{}</td><td>{}</td></tr>",
                    escape_html(&entry.path),
                    escape_html(&entry.kind_hint),
                    entry.size_bytes
                );
            }
            html.push_str("</tbody></table></section>");
        }

        for section in &self.sections {
            if section.headers.is_empty() {
                continue;
            }
            let _ = write!(
                html,
                r#"<section class="sorane-gov-section"><h4>{}</h4><table><thead><tr>"#,
                escape_html(&section.title)
            );
            for h in &section.headers {
                let _ = write!(html, "<th>{}</th>", escape_html(h));
            }
            html.push_str("</tr></thead><tbody>");
            for row in &section.rows {
                html.push_str("<tr>");
                for cell in row {
                    let _ = write!(html, "<td>{}</td>", escape_html(cell));
                }
                html.push_str("</tr>");
            }
            html.push_str("</tbody></table></section>");
        }

        if !self.fields.is_empty() {
            html.push_str(r#"<section class="sorane-gov-section"><h4>記載項目一覧</h4><table><thead><tr><th>パス</th><th>値</th></tr></thead><tbody>"#);
            for field in &self.fields {
                let _ = write!(
                    html,
                    "<tr><td><code>{}</code></td><td>{}</td></tr>",
                    escape_html(&field.path),
                    escape_html(&field.value)
                );
            }
            html.push_str("</tbody></table></section>");
        }

        if show_signature_metadata && !self.signatures.is_empty() {
            html.push_str(
                r#"<section class="sorane-gov-section sorane-gov-signatures"><h4>電子署名・証明書メタデータ</h4>"#,
            );
            for (idx, sig) in self.signatures.iter().enumerate() {
                let heading_status = match sig.verification.as_ref() {
                    Some(v) if v.integrity_matches => "検証一致",
                    Some(_) => "不一致",
                    None => "未検証",
                };
                let _ = write!(html, "<h5>署名 {}（{heading_status}）</h5>", idx + 1);
                html.push_str(r#"<dl class="sorane-gov-sig-meta">"#);
                if let Some(v) = sig.verification.as_ref() {
                    let _ = write!(
                        html,
                        "<dt>署名者の信頼</dt><dd><code>{}</code></dd>",
                        escape_html(&v.signer_trust)
                    );
                    if let Some(preset) = v.matched_preset_label.as_deref() {
                        let _ = write!(
                            html,
                            "<dt>一致したCAプリセット</dt><dd>{}</dd>",
                            escape_html(preset)
                        );
                    }
                    if let Some(rev) = v.revocation_status.as_deref() {
                        let _ = write!(
                            html,
                            "<dt>失効状態</dt><dd><code>{}</code></dd>",
                            escape_html(rev)
                        );
                    }
                }
                if let Some(m) = sig.signature_method.as_deref() {
                    let _ = write!(
                        html,
                        "<dt>署名アルゴリズム</dt><dd><code>{}</code></dd>",
                        escape_html(short_algorithm_name(m))
                    );
                }
                if let Some(c) = sig.c14n_method.as_deref() {
                    let _ = write!(
                        html,
                        "<dt>正規化 (C14N)</dt><dd><code>{}</code></dd>",
                        escape_html(short_algorithm_name(c))
                    );
                }
                if let Some(cert) = sig.x509_cert.as_ref() {
                    if let Some(hint) = cert.authority_hint.as_deref() {
                        let _ = write!(html, "<dt>認証局種別</dt><dd>{}</dd>", escape_html(hint));
                    }
                    if let Some(subject) = cert.subject.as_deref() {
                        let _ = write!(
                            html,
                            "<dt>証明書主体 (Subject)</dt><dd>{}</dd>",
                            escape_html(subject)
                        );
                    }
                    if let Some(issuer) = cert.issuer.as_deref() {
                        let _ = write!(
                            html,
                            "<dt>証明書発行者 (Issuer)</dt><dd>{}</dd>",
                            escape_html(issuer)
                        );
                    }
                    if let Some(serial) = cert.serial_number.as_deref() {
                        let _ = write!(
                            html,
                            "<dt>シリアル番号</dt><dd><code>{}</code></dd>",
                            escape_html(serial)
                        );
                    }
                    if cert.not_before.is_some() || cert.not_after.is_some() {
                        let _ = write!(
                            html,
                            "<dt>有効期間</dt><dd>{} 〜 {}</dd>",
                            escape_html(cert.not_before.as_deref().unwrap_or("-")),
                            escape_html(cert.not_after.as_deref().unwrap_or("-"))
                        );
                    }
                } else if let Some(sub) = sig.x509_subject_name.as_deref() {
                    let _ = write!(html, "<dt>X.509 Subject</dt><dd>{}</dd>", escape_html(sub));
                }
                if sig.has_xades {
                    let _ = write!(
                        html,
                        "<dt>XAdES</dt><dd>あり（署名時刻: {} / タイムスタンプ: {}）</dd>",
                        escape_html(sig.xades_signing_time.as_deref().unwrap_or("-")),
                        if sig.xades_has_timestamp {
                            "あり"
                        } else {
                            "なし"
                        }
                    );
                }
                html.push_str("</dl>");
            }
            html.push_str("</section>");
        }

        if !self.diagnostics.is_empty() {
            html.push_str(r#"<ul class="sorane-gov-diagnostics">"#);
            for diag in &self.diagnostics {
                let _ = write!(html, "<li>{}</li>", escape_html(diag));
            }
            html.push_str("</ul>");
        }

        html.push_str("</section>");
        html
    }

    /// Render a clean, self-contained 800px-wide structured summary SVG card,
    /// or return the format-specific [`Self::preview_svg`] when present.
    pub fn to_summary_svg(&self) -> String {
        if let Some(svg) = self.preview_svg.as_deref() {
            return svg.to_owned();
        }
        let visible_meta: Vec<_> = self.metadata.iter().take(4).collect();
        let visible_fields: Vec<_> = self.fields.iter().take(16).collect();
        let rows = visible_fields.len().max(1);
        let width = 800.0_f64;
        let header_h = 44.0_f64;
        let card_top = 58.0_f64;
        let card_h = 108.0_f64;
        let table_top = card_top + card_h + 18.0;
        let row_h = 28.0_f64;
        let footer_h = 28.0_f64;
        let height = (table_top + 26.0 + rows as f64 * row_h + footer_h).max(300.0);

        let (badge_bg, badge_label) = if self.signatures.is_empty() {
            ("#475569", "XML署名なし".to_owned())
        } else if self.signatures.iter().any(|s| s.verification.is_some()) {
            let all_ok = self.signatures.iter().all(|s| s.verified);
            if all_ok {
                (
                    "#15803d",
                    format!("XML署名 {}件 (検証一致)", self.signatures.len()),
                )
            } else {
                (
                    "#b91c1c",
                    format!("XML署名 {}件 (不一致)", self.signatures.len()),
                )
            }
        } else {
            (
                "#b45309",
                format!("XML署名 {}件 (未検証)", self.signatures.len()),
            )
        };

        let mut svg = String::new();
        let _ = writeln!(
            svg,
            r#"<svg xmlns="http://www.w3.org/2000/svg" width="{width:.0}" height="{height:.0}" viewBox="0 0 {width:.0} {height:.0}" role="img" font-family="{}" text-rendering="geometricPrecision" shape-rendering="geometricPrecision">"#,
            crate::formats::geo_svg::SVG_FONT_SANS
        );
        let _ = writeln!(svg, "<title>{}</title>", escape_xml(&self.title));
        let _ = writeln!(
            svg,
            r##"<rect width="{width:.0}" height="{height:.0}" fill="#f8fafc"/>"##
        );
        let _ = writeln!(
            svg,
            r##"<rect width="{width:.0}" height="{header_h:.0}" fill="#0f172a"/>"##
        );
        let _ = writeln!(
            svg,
            r##"<text x="20" y="27" fill="#f8fafc" font-size="14" font-weight="bold">{}</text>"##,
            escape_xml(&truncate_chars(self.kind.label(), 36))
        );
        let _ = writeln!(
            svg,
            r#"<rect x="606" y="10" width="174" height="24" rx="12" fill="{badge_bg}"/>"#
        );
        let _ = writeln!(
            svg,
            r##"<text x="693" y="26" text-anchor="middle" fill="#ffffff" font-size="11" font-weight="bold">{}</text>"##,
            escape_xml(&badge_label)
        );

        let _ = writeln!(
            svg,
            r##"<rect x="20" y="{card_top:.0}" width="760" height="{card_h:.0}" rx="6" fill="#ffffff" stroke="#cbd5e1" stroke-width="1"/>"##
        );
        let _ = writeln!(
            svg,
            r##"<text x="36" y="{:.0}" fill="#0f172a" font-size="16" font-weight="bold">{}</text>"##,
            card_top + 28.0,
            escape_xml(&truncate_chars(&self.title, 44))
        );

        for (i, kv) in visible_meta.iter().enumerate() {
            let x = if i % 2 == 0 { 36.0 } else { 412.0 };
            let y = card_top + 54.0 + (i / 2) as f64 * 22.0;
            let line = format!("{}: {}", kv.label, kv.value);
            let _ = writeln!(
                svg,
                r##"<text x="{x:.0}" y="{y:.0}" fill="#334155" font-size="12">{}</text>"##,
                escape_xml(&truncate_chars(&line, 32))
            );
        }

        let sub = match self.stylesheet_href.as_deref() {
            Some(xsl) => format!(
                "ルート: <{}> / 参照XSL: {xsl} / 項目: {}件",
                self.root_element,
                self.fields.len()
            ),
            None => format!(
                "ルート: <{}> / 項目: {}件",
                self.root_element,
                self.fields.len()
            ),
        };
        let _ = writeln!(
            svg,
            r##"<text x="36" y="{:.0}" fill="#64748b" font-size="11">{}</text>"##,
            card_top + 96.0,
            escape_xml(&truncate_chars(&sub, 72))
        );

        let _ = writeln!(
            svg,
            r##"<rect x="20" y="{table_top:.0}" width="760" height="26" fill="#e2e8f0"/>"##
        );
        let _ = writeln!(
            svg,
            r##"<text x="32" y="{:.0}" fill="#1e293b" font-size="11" font-weight="bold">項目パス</text>"##,
            table_top + 17.0
        );
        let _ = writeln!(
            svg,
            r##"<text x="320" y="{:.0}" fill="#1e293b" font-size="11" font-weight="bold">記載値</text>"##,
            table_top + 17.0
        );

        if visible_fields.is_empty() {
            let y = table_top + 26.0;
            let _ = writeln!(
                svg,
                r##"<rect x="20" y="{y:.0}" width="760" height="{row_h:.0}" fill="#ffffff" stroke="#e2e8f0" stroke-width="1"/>"##
            );
            let _ = writeln!(
                svg,
                r##"<text x="32" y="{:.0}" fill="#64748b" font-size="11">(表示可能な記載項目がありません)</text>"##,
                y + 18.0
            );
        } else {
            for (idx, field) in visible_fields.iter().enumerate() {
                let y = table_top + 26.0 + idx as f64 * row_h;
                let fill = if idx % 2 == 0 { "#ffffff" } else { "#f8fafc" };
                let _ = writeln!(
                    svg,
                    r##"<rect x="20" y="{y:.0}" width="760" height="{row_h:.0}" fill="{fill}" stroke="#e2e8f0" stroke-width="1"/>"##
                );
                let _ = writeln!(
                    svg,
                    r##"<text x="32" y="{:.0}" fill="#475569" font-family="{}" font-size="11">{}</text>"##,
                    y + 18.0,
                    crate::formats::geo_svg::SVG_FONT_MONO,
                    escape_xml(&truncate_chars(&field.path, 36))
                );
                let _ = writeln!(
                    svg,
                    r##"<text x="320" y="{:.0}" fill="#0f172a" font-size="11">{}</text>"##,
                    y + 18.0,
                    escape_xml(&truncate_chars(&field.value, 44))
                );
            }
        }

        svg.push_str("</svg>\n");
        svg
    }
}
