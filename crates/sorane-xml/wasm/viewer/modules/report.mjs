// SPDX-License-Identifier: MIT OR Apache-2.0

import {
  card,
  checkRow,
  checks,
  coverage,
  element,
  fmt,
  listDetails,
  pill,
  revocation,
  row,
  securitySeverity,
  trust,
  when,
} from "./dom.mjs";

const usageNames = {
  "1.3.6.1.5.5.7.3.3": "コード署名",
  "1.3.6.1.5.5.7.3.4": "メール保護",
  "1.3.6.1.5.5.7.3.8": "タイムスタンプ",
  "1.3.6.1.5.5.7.3.9": "OCSP署名",
  "1.3.6.1.5.5.7.3.36": "文書署名",
};
const keyAlgorithms = {
  "1.2.840.113549.1.1.1": "RSA",
  "1.2.840.10045.2.1": "EC",
  "1.3.101.112": "Ed25519",
  "1.3.101.113": "Ed448",
  "2.16.840.1.101.3.4.3.17": "ML-DSA-44",
  "2.16.840.1.101.3.4.3.18": "ML-DSA-65",
  "2.16.840.1.101.3.4.3.19": "ML-DSA-87",
  "2.16.840.1.101.3.4.3.20": "SLH-DSA-SHA2-128s",
  "2.16.840.1.101.3.4.3.21": "SLH-DSA-SHA2-128f",
  "2.16.840.1.101.3.4.3.22": "SLH-DSA-SHA2-192s",
  "2.16.840.1.101.3.4.3.23": "SLH-DSA-SHA2-192f",
  "2.16.840.1.101.3.4.3.24": "SLH-DSA-SHA2-256s",
  "2.16.840.1.101.3.4.3.25": "SLH-DSA-SHA2-256f",
  "2.16.840.1.101.3.4.3.26": "SLH-DSA-SHAKE-128s",
  "2.16.840.1.101.3.4.3.27": "SLH-DSA-SHAKE-128f",
  "2.16.840.1.101.3.4.3.28": "SLH-DSA-SHAKE-192s",
  "2.16.840.1.101.3.4.3.29": "SLH-DSA-SHAKE-192f",
  "2.16.840.1.101.3.4.3.30": "SLH-DSA-SHAKE-256s",
  "2.16.840.1.101.3.4.3.31": "SLH-DSA-SHAKE-256f",
  "1.3.6.1.5.5.7.6.45": "MLDSA65-ECDSA-P256-SHA512",
};

function identifier(oid, labels) {
  return labels[oid] ? `${labels[oid]}（${oid}）` : oid;
}

export function certificateDetails(root, certificates = [], selected, prefix = "") {
  for (const cert of certificates) {
    const info = cert.identity;
    const role = cert.sha256 === selected
      ? "署名者"
      : cert.matching_key ? "署名鍵が一致" : "同梱";
    const title = info.subject_cn || info.subject_org || info.subject;
    const details = element("details", null, "result-details cert-details");
    const label = `${prefix}証明書の属性（${role}）`;
    details.append(element("summary", title ? `${label} · ${title}` : label));
    const table = element("dl", null, "result-rows");
    const fields = [
      ["主体", info.subject],
      ["発行者", info.issuer],
      ["主体の組織", info.subject_org],
      ["発行者の組織", info.issuer_org],
      ["有効期間", [info.not_before, info.not_after].filter(Boolean).join(" ～ ")],
      ["CA証明書", cert.ca == null ? null : cert.ca ? "はい" : "いいえ"],
      ["主体名と発行者名", cert.self_issued ? "同一" : "異なる"],
      ["鍵用途", cert.key_usage?.join(", ")],
      ["拡張鍵用途", cert.extended_key_usage.map((oid) => identifier(oid, usageNames)).join(", ")],
      ["証明書ポリシー", cert.policies.join(", ")],
      ["公開鍵の方式", identifier(cert.public_key_algorithm, keyAlgorithms)],
      ["証明書の署名方式", info.signature_algorithm],
      ["シリアル番号", info.serial_number],
      ["主体鍵識別子", cert.subject_key_identifier],
      ["発行者鍵識別子", cert.authority_key_identifier],
      ["SHA-256", cert.sha256],
    ];
    for (const [name, value] of fields) if (value) row(table, name, value);
    details.append(table);
    if (/^DemoMin[0-9]+$/i.test(info.issuer_org ?? "")) {
      details.append(element("p", `発行者に検証環境の名称（${info.issuer_org}）が記載されています。`, "cert-hint"));
    }
    root.append(details);
  }
}

export function timestampRow(view, stamp) {
  const path = stamp.certificate_path;
  const rejected = path?.status === "rejected" || path?.revocation === "revoked";
  const trusted = stamp.check.status === "match" && path?.status === "validated" && path.revocation === "good";
  const time = stamp.generation_time_unix_seconds;
  row(
    view.table, "タイムスタンプ",
    pill(
      trusted
        ? ["時刻を確認済み", "ok"]
        : rejected
          ? ["信頼不可", "bad"]
          : stamp.check.status === "match"
            ? ["信頼未確定", "unknown"]
            : checks[stamp.check.status],
    ),
    [time != null ? when.format(time * 1000) : "", stamp.check.reason, path?.reason].filter(Boolean).join("　"),
  );
  certificateDetails(view.result, stamp.embedded_certificates, undefined, "タイムスタンプ局の");
}

export function signerRows(view, signature) {
  const path = signature.certificate_path;
  row(view.table, "署名者の信頼", pill(trust[signature.signer_trust]), path?.reason);
  if (path) {
    row(view.table, "署名者の失効状態", pill(revocation[path.revocation]));
    row(view.table, "証明書の評価日時", when.format(path.verification_time_unix_seconds * 1000));
    if (path.chain.length) listDetails(view.result, "証明書パス", path.chain, (li, cert) => {
      li.textContent = cert.subject;
      li.title = cert.sha256;
    });
  }
  certificateDetails(view.result, signature.embedded_certificates, signature.matching_certificate_sha256);
  if (!signature.embedded_certificates?.length && signature.matching_certificate_sha256) {
    row(view.table, "署名証明書 SHA-256", element("code", signature.matching_certificate_sha256));
  }
}

export function xmlSignature(report, title) {
  const view = card(title);
  checkRow(view.table, "署名値", report.signature_value);
  const digests = report.references.map((reference) => reference.digest.status);
  const invalid = ["mismatch", "unavailable", "unsupported"].find((status) => digests.includes(status));
  const referenceStatus = invalid ?? (digests.length ? "match" : "unavailable");
  row(view.table, "参照データ", pill(checks[referenceStatus]));

  if (report.xades_signer_certificate) {
    checkRow(view.table, "XAdES証明書の結合", report.xades_signer_certificate);
  }
  if (report.xades_ltv) {
    const ltv = report.xades_ltv;
    const isLtv = ltv.profile === "XAdES-A" || ltv.profile === "XAdES-XL";
    const summaryParts = [];
    if (ltv.certificate_values_count) summaryParts.push(`証明書値 ${fmt.format(ltv.certificate_values_count)}`);
    if (ltv.crl_values_count) summaryParts.push(`CRL ${fmt.format(ltv.crl_values_count)}`);
    if (ltv.ocsp_values_count) summaryParts.push(`OCSP ${fmt.format(ltv.ocsp_values_count)}`);
    if (ltv.archive_timestamps_count) summaryParts.push(`保管タイムスタンプ ${fmt.format(ltv.archive_timestamps_count)}`);
    row(view.table, "XAdESプロファイル", pill([ltv.profile, isLtv ? "ok" : ""]), summaryParts.join("・") || undefined);
  }
  signerRows(view, report);
  for (const stamp of report.timestamps ?? []) timestampRow(view, stamp);
  listDetails(view.result, "参照先とダイジェスト", report.references, (li, ref) => {
    const target = ref.target;
    const label = target?.kind === "document"
      ? "XML文書全体"
      : target?.kind === "package_entry"
        ? target.name
        : ref.uri || "参照先を特定できず";
    li.append(pill(checks[ref.digest.status]), element("span", label));
    if (target?.local_name) li.append(element("span", `（${target.local_name}）`));
    if (ref.excludes_containing_signature) li.append(element("span", "（署名要素を除く）"));
    if (ref.digest.reason) li.append(element("div", ref.digest.reason, "message"));
  }, true);
  return view.result;
}

const docMdpLabels = {
  1: "変更不可（P=1）",
  2: "フォーム入力・署名のみ許可（P=2）",
  3: "注釈・フォーム入力・署名を許可（P=3）",
};

const postUpdateBadges = {
  none: ["追加改訂なし", "ok"],
  ltv_only: ["LTV / タイムスタンプ追加のみ", "ok"],
  content_modified: ["署名後に文書内容の変更あり（Shadow Attack 注意）", "bad"],
  unknown: ["署名後の改訂内容を特定できず", "unknown"],
};

export function pdfSignature(report, titlePrefix = "") {
  const base = `${report.document_timestamp ? "文書タイムスタンプ" : "PDF署名"} · オブジェクト ${report.object_id.join(" ")}`;
  const view = card(titlePrefix ? `${titlePrefix} · ${base}` : base);
  checkRow(view.table, "署名と改訂データ", report.check);
  row(view.table, "署名の対象範囲", pill(coverage[report.coverage]));
  if (report.post_signature_update && report.post_signature_update !== "none") {
    const badge = postUpdateBadges[report.post_signature_update] ?? [report.post_signature_update, "unknown"];
    row(view.table, "署名後の増分更新", pill(badge));
  }
  if (report.signed_revision_end != null) {
    row(view.table, "署名された改訂の末尾", `${fmt.format(report.signed_revision_end)} バイト`);
  }
  if (report.byte_range) row(view.table, "ByteRange", element("code", report.byte_range.join(" ")));
  if (report.sub_filter) row(view.table, "署名形式", report.sub_filter);
  if (report.signer_name) row(view.table, "申告署名者名", report.signer_name);
  if (report.signing_time) row(view.table, "申告署名日時", report.signing_time);
  if (report.reason) row(view.table, "署名の理由", report.reason);
  if (report.location) row(view.table, "署名の場所", report.location);
  if (report.doc_mdp_permission != null) {
    row(view.table, "文書変更許可", docMdpLabels[report.doc_mdp_permission] ?? `P=${report.doc_mdp_permission}`);
  }
  if (report.pades_ltv) {
    const ltv = report.pades_ltv;
    const isLtv = ltv.profile === "PAdES-LTA" || ltv.profile === "PAdES-LT";
    const summaryParts = [];
    if (ltv.dss_certs_count) summaryParts.push(`証明書 ${fmt.format(ltv.dss_certs_count)}`);
    if (ltv.dss_crls_count) summaryParts.push(`CRL ${fmt.format(ltv.dss_crls_count)}`);
    if (ltv.dss_ocsps_count) summaryParts.push(`OCSP ${fmt.format(ltv.dss_ocsps_count)}`);
    if (ltv.dss_vri_count) summaryParts.push(`VRI ${fmt.format(ltv.dss_vri_count)}`);
    const note = summaryParts.length ? `/DSS ${summaryParts.join("・")}` : undefined;
    row(view.table, "PAdESプロファイル", pill([ltv.profile, isLtv ? "ok" : ""]), note);
  }
  if (!report.document_timestamp) signerRows(view, report);
  if (report.timestamp) timestampRow(view, report.timestamp);
  return view.result;
}

export function securityAuditCard(audit) {
  const view = card("文書のセキュリティ監査");
  const findings = audit.findings ?? [];
  const state = audit.safe
    ? (findings.length ? ["注意（参考情報あり）", "unknown"] : ["今回の検査で指摘なし", "ok"])
    : ["注意（確認が必要）", "unknown"];
  row(view.table, "静的監査", pill(state), audit.detected_encoding ? `文字コード: ${audit.detected_encoding}` : undefined);
  row(view.table, "検出件数", `${fmt.format(findings.length)} 件`);
  if (findings.length) {
    listDetails(view.result, "検出された項目", findings, (li, finding) => {
      const badge = securitySeverity[finding.severity] ?? [finding.severity || "情報", ""];
      li.append(pill(badge), element("strong", `${finding.code} `), element("span", finding.message));
      if (finding.location) li.append(element("div", `場所: ${finding.location}`, "message"));
      if (finding.snippet) li.append(element("code", finding.snippet, "audit-snippet"));
    }, !audit.safe);
  }
  return view.result;
}

export function buildDisarmCard(report) {
  const view = card("無害化（CDR）結果");
  row(view.table, "プロファイル", report.profile);
  row(view.table, "出力の安全性", pill(report.output_safe ? ["安全を確認済み", "ok"] : ["要確認", "bad"]));
  row(view.table, "処理アクション", `${fmt.format((report.actions ?? []).length)} 件`);
  row(view.table, "元ファイル SHA-256", element("code", report.input_sha256));
  row(view.table, "無害化後 SHA-256", element("code", report.output_sha256));
  if (report.signature_invalidated) {
    view.result.append(element(
      "p",
      "元の電子署名（XMLDSig / PAdES）はCDR再構築により無効化されました。原本の署名検証結果と併せて保管してください。",
      "cert-hint",
    ));
  }
  if (report.actions?.length) {
    listDetails(view.result, "除去・変換された項目", report.actions, (li, action) => {
      li.append(element("strong", `${action.rule_id} `), element("span", action.detail));
      if (action.location) li.append(element("div", `場所: ${action.location}`, "message"));
    });
  }
  return view.result;
}

export function asicCmsSignature(report) {
  const view = card(`${report.name} · CAdES/CMS 署名`);
  checkRow(view.table, "署名と対象データ", report.check);
  if (report.target_entry) row(view.table, "署名対象ファイル", report.target_entry);
  if (report.cades_level) row(view.table, "CAdESプロファイル", report.cades_level);
  signerRows(view, report);
  if (report.timestamp) timestampRow(view, report.timestamp);
  return view.result;
}

export function asicTimestampCard(report) {
  const view = card(`${report.name} · RFC 3161 タイムスタンプ`);
  if (report.target_entry) row(view.table, "対象ファイル", report.target_entry);
  if (report.evidence) timestampRow(view, report.evidence);
  return view.result;
}

export function asicManifestCard(manifest) {
  const view = card(`${manifest.name} · ASiCManifest`);
  row(
    view.table,
    "署名による保護",
    pill(manifest.covered_by_signature ? ["署名で保護済み", "ok"] : ["署名保護を確認できず", "unknown"]),
  );
  listDetails(view.result, "マニフェスト参照とダイジェスト", manifest.entries ?? [], (li, entry) => {
    const label = entry.resolved_entry || entry.uri || "参照先不明";
    li.append(pill(checks[entry.digest.status]), element("span", label));
    if (entry.digest.reason) li.append(element("div", entry.digest.reason, "message"));
  }, true);
  return view.result;
}

function escapeReportHtml(value) {
  return String(value ?? "")
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;");
}

const reportStatusLabels = {
  ok: "検証成功（署名の真正性を確認）",
  warn: "要確認（警告または未確定項目あり）",
  bad: "検証失敗（改ざん・失効・エラーの可能性）",
  "": "署名なし／未検証",
};

const PRINTABLE_REPORT_CSS = '@page{size:A4 portrait;margin:14mm;}body{font:400 11pt/1.55 "Noto Sans JP","Hiragino Sans","BIZ UDPGothic","Yu Gothic",sans-serif;color:#1a1a1a;margin:0;}h1{font-size:15pt;margin:0 0 10px;padding-bottom:6px;border-bottom:2px solid #0017c1;}h3{font-size:11.5pt;margin:14px 0 6px;padding-bottom:4px;border-bottom:1px solid #ccc;}table.meta{width:100%;border-collapse:collapse;margin:0 0 14px;font-size:10pt;}table.meta th,table.meta td{border:1px solid #ccc;padding:5px 8px;text-align:left;vertical-align:top;overflow-wrap:anywhere;}table.meta th{width:24%;background:#f2f2f2;font-weight:700;}code{font-family:ui-monospace,Consolas,monospace;font-size:9pt;overflow-wrap:anywhere;}.result-card{border:1px solid #ccc;border-radius:6px;padding:10px 12px;margin:10px 0;break-inside:avoid;}.result-rows{display:grid;gap:4px;margin:0;}.result-row{display:grid;grid-template-columns:12em 1fr;gap:8px;}.result-row dt{font-weight:700;color:#4d4d4d;}.result-row dd{margin:0;}.pill{display:inline-block;padding:1px 6px;border:1px solid #999;border-radius:3px;font-size:9pt;font-weight:700;margin-right:6px;}.pill[data-state="ok"]{background:#e6f5ec;border-color:#259d63;color:#115a36;}.pill[data-state="bad"]{background:#fdeeee;border-color:#ec0000;color:#a90000;}.pill[data-state="unknown"]{background:#fbf5e0;border-color:#b78f00;color:#6e5600;}.message{color:#555;font-size:9.5pt;}.alert{border:1px solid #ec0000;border-left:4px solid #ec0000;padding:6px 10px;background:#fdeeee;color:#a90000;font-weight:700;}details{margin-top:6px;}summary{font-weight:700;}footer{margin-top:18px;padding-top:6px;border-top:1px solid #ddd;font-size:8.5pt;color:#666;}';

export function buildPrintableReportHtml({
  fileName,
  formatLabel,
  fileSize,
  sha256,
  status,
  verifiedAt,
  reportInnerHtml,
  createStyleUrl = null,
}) {
  const statusText = reportStatusLabels[status ?? ""] ?? reportStatusLabels[""];
  const metaRows = [
    ["対象ファイル", fileName],
    ["形式", formatLabel],
    ["サイズ", fileSize != null ? `${fmt.format(fileSize)} バイト` : ""],
    ["SHA-256", sha256 ? `<code>${escapeReportHtml(sha256)}</code>` : ""],
    ["検証日時", verifiedAt],
    ["総合判定", `<strong>${escapeReportHtml(statusText)}</strong>`],
  ].filter(([, v]) => v);
  const metaHtml = metaRows
    .map(([k, v]) => `<tr><th>${escapeReportHtml(k)}</th><td>${k === "SHA-256" || k === "総合判定" ? v : escapeReportHtml(v)}</td></tr>`)
    .join("");
  const styleHead = typeof createStyleUrl === "function"
    ? `<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src blob:; base-uri 'none'; form-action 'none'"><link rel="stylesheet" href="${escapeReportHtml(createStyleUrl(PRINTABLE_REPORT_CSS))}">`
    : `<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'"><style>${PRINTABLE_REPORT_CSS}</style>`;
  return `<!doctype html><html lang="ja"><head><meta charset="utf-8">${styleHead}<title>電子署名検証レポート - ${escapeReportHtml(fileName)}</title></head><body><h1>電子署名検証レポート</h1><table class="meta">${metaHtml}</table><section>${reportInnerHtml}</section><footer>公文書ビューア（sorane-xml）によりローカルブラウザ内で生成</footer></body></html>`;
}
