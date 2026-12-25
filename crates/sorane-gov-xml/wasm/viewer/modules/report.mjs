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
  const trusted = stamp.check.status === "match" && path?.status === "validated" && path.revocation === "good";
  const time = stamp.generation_time_unix_seconds;
  row(
    view.table, "タイムスタンプ",
    pill(trusted ? ["時刻を確認済み", "ok"] : stamp.check.status === "match" ? ["信頼未確定", "unknown"] : checks[stamp.check.status]),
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

export function pdfSignature(report) {
  const view = card(`${report.document_timestamp ? "文書タイムスタンプ" : "PDF署名"} · オブジェクト ${report.object_id.join(" ")}`);
  checkRow(view.table, "署名と改訂データ", report.check);
  row(view.table, "署名の対象範囲", pill(coverage[report.coverage]));
  if (report.signed_revision_end != null) {
    row(view.table, "署名された改訂の末尾", `${fmt.format(report.signed_revision_end)} バイト`);
  }
  if (report.byte_range) row(view.table, "ByteRange", element("code", report.byte_range.join(" ")));
  if (report.sub_filter) row(view.table, "署名形式", report.sub_filter);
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
  const view = card("セキュリティ監査（XXE / XInclude / XSLT / ZIP）");
  const findings = audit.findings ?? [];
  const state = audit.safe
    ? (findings.length ? ["注意（参考情報あり）", "unknown"] : ["安全（リスク未検出）", "ok"])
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
      "元のXMLDSig電子署名はCDR再構築により無効化されました。原本の署名検証結果と併せて保管してください。",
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
