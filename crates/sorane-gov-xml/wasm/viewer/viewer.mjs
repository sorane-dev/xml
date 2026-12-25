// SPDX-License-Identifier: MIT OR Apache-2.0

const $ = (id) => document.getElementById(id);
const publicTrust = JSON.parse($("public-trust").textContent);
const fmt = new Intl.NumberFormat("ja-JP");
const when = new Intl.DateTimeFormat("ja-JP", { dateStyle: "medium", timeStyle: "long" });
const types = { xml: "XML", zip: "ZIP", pdf: "PDF" };
const checks = {
  match: ["一致", "ok"],
  mismatch: ["不一致", "bad"],
  unsupported: ["未対応", "unknown"],
  unavailable: ["確認できず", "unknown"],
};
const trust = {
  path_validated: ["パス検証済み", "ok"],
  rejected: ["信頼できず", "bad"],
  indeterminate: ["判定保留", "unknown"],
  not_evaluated: ["未評価", ""],
};
const revocation = {
  good: ["失効なし", "ok"],
  revoked: ["失効", "bad"],
  unknown: ["状態不明", "unknown"],
  not_checked: ["未確認", ""],
};
const coverage = {
  current_revision: ["現在のPDF改訂", ""],
  earlier_revision: ["過去の改訂（後続データあり）", "unknown"],
  unverified: ["範囲を確認できず", "unknown"],
};

let currentFile;
let generation = 0;
let worker;
let workerUrl;
let documents = [];
let hasPreview = false;
let pdfUrl;
let reportUrl;
let dragDepth = 0;

function element(tag, text, className) {
  const node = document.createElement(tag);
  if (text != null) node.textContent = text;
  if (className) node.className = className;
  return node;
}

function pill([text, state]) {
  const result = element("span", text, "pill");
  result.dataset.state = state;
  return result;
}

function row(table, name, value, note) {
  const result = element("div", null, "result-row");
  const description = element("dd");
  description.append(value);
  if (note) description.append(element("span", note, "message"));
  result.append(element("dt", name), description);
  table.append(result);
}

function checkRow(table, name, check) {
  row(table, name, pill(checks[check.status]), check.reason);
}

function card(title) {
  const result = element("article", null, "result-card");
  const table = element("dl", null, "result-rows");
  result.append(element("h3", title), table);
  return { result, table };
}

function listDetails(root, title, items, render, expanded = false) {
  const details = element("details", null, "result-details");
  details.open = expanded;
  const list = element("ul");
  for (const item of items) {
    const li = element("li");
    render(li, item);
    list.append(li);
  }
  details.append(element("summary", `${title}（${items.length}）`));
  if (items.length) details.append(list);
  root.append(details);
}

function timestampRow(view, stamp) {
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

function certificateDetails(root, certificates = [], selected, prefix = "") {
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

function signerRows(view, signature) {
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

function xmlSignature(report, title) {
  const view = card(title);
  checkRow(view.table, "署名値", report.signature_value);
  const digests = report.references.map((reference) => reference.digest.status);
  const invalid = ["mismatch", "unavailable", "unsupported"].find((status) => digests.includes(status));
  const referenceStatus = invalid ?? (digests.length ? "match" : "unavailable");
  row(view.table, "参照データ", pill(checks[referenceStatus]));

  if (report.xades_signer_certificate) {
    checkRow(view.table, "XAdES証明書の結合", report.xades_signer_certificate);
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

function pdfSignature(report) {
  const view = card(`${report.document_timestamp ? "文書タイムスタンプ" : "PDF署名"} · オブジェクト ${report.object_id.join(" ")}`);
  checkRow(view.table, "署名と改訂データ", report.check);
  row(view.table, "署名の対象範囲", pill(coverage[report.coverage]));
  if (report.signed_revision_end != null) {
    row(view.table, "署名された改訂の末尾", `${fmt.format(report.signed_revision_end)} バイト`);
  }
  if (report.byte_range) row(view.table, "ByteRange", element("code", report.byte_range.join(" ")));
  if (report.sub_filter) row(view.table, "署名形式", report.sub_filter);
  if (!report.document_timestamp) signerRows(view, report);
  if (report.timestamp) timestampRow(view, report.timestamp);
  return view.result;
}

const severityOrder = { "": 0, ok: 1, warn: 2, bad: 3 };
const detailsStates = {
  "": { label: "詳細" },
  ok: {
    label: "詳細",
    title: "電子署名の検証に成功しました（詳細を表示）",
    ariaLabel: "詳細（署名検証済み）",
  },
  warn: {
    label: "問題点の表示",
    title: "署名検証に確認が必要な項目があります",
    ariaLabel: "問題点の表示（署名検証に確認が必要）",
  },
  bad: {
    label: "問題点の表示",
    title: "署名検証で問題が検出されました",
    ariaLabel: "問題点の表示（署名検証に失敗）",
  },
};

function worseStatus(a, b) {
  return severityOrder[b] > severityOrder[a] ? b : a;
}

function checkStatus(check) {
  if (check?.status === "match") return "ok";
  if (check?.status === "mismatch") return "bad";
  return "warn";
}

function timestampStatus(stamp, standalone) {
  if (stamp.check?.status === "mismatch") return "bad";
  if (stamp.certificate_path?.status === "rejected" || stamp.certificate_path?.revocation === "revoked") {
    return "bad";
  }
  if (stamp.check?.status !== "match") return "warn";
  if (standalone) {
    return stamp.certificate_path?.status === "validated" && stamp.certificate_path?.revocation === "good"
      ? "ok"
      : "warn";
  }
  return "ok";
}

function signerStatus(signature) {
  if (signature.signer_trust === "rejected" || signature.certificate_path?.revocation === "revoked") {
    return "bad";
  }
  return signature.signer_trust === "path_validated" ? "ok" : "warn";
}

function xmlSignatureStatus(signature) {
  let status = checkStatus(signature.signature_value);
  if (!signature.references?.length) {
    status = worseStatus(status, "warn");
  } else {
    for (const ref of signature.references) status = worseStatus(status, checkStatus(ref.digest));
  }
  if (signature.xades_signer_certificate) {
    status = worseStatus(status, checkStatus(signature.xades_signer_certificate));
  }
  status = worseStatus(status, signerStatus(signature));
  for (const stamp of signature.timestamps ?? []) {
    status = worseStatus(status, timestampStatus(stamp, false));
  }
  return status;
}

function pdfSignatureStatus(signature) {
  let status = checkStatus(signature.check);
  if (signature.coverage !== "current_revision") status = worseStatus(status, "warn");
  if (signature.document_timestamp) {
    status = worseStatus(status, signature.timestamp ? timestampStatus(signature.timestamp, true) : "warn");
  } else {
    status = worseStatus(status, signerStatus(signature));
    if (signature.timestamp) status = worseStatus(status, timestampStatus(signature.timestamp, false));
  }
  return status;
}

function verificationStatus(result) {
  if (result.verificationError) return "bad";
  if (result.verificationSkipped) return "warn";
  const signatures = result.kind === "zip"
    ? (result.report?.sources ?? []).flatMap((source) => source.signatures ?? [])
    : (result.report ?? []);
  if (!signatures.length) return "";
  let status = "ok";
  for (const signature of signatures) {
    status = worseStatus(status, result.kind === "pdf" ? pdfSignatureStatus(signature) : xmlSignatureStatus(signature));
  }
  return status;
}

function svgNode(tag, attrs) {
  const node = document.createElementNS("http://www.w3.org/2000/svg", tag);
  for (const [key, value] of Object.entries(attrs)) node.setAttribute(key, value);
  return node;
}

function statusIconSvg(status) {
  const svg = svgNode("svg", { viewBox: "0 0 16 16", width: "16", height: "16", "aria-hidden": "true" });
  if (status === "ok") {
    svg.append(
      svgNode("circle", { cx: "8", cy: "8", r: "6.5", fill: "none", stroke: "currentColor", "stroke-width": "1.6" }),
      svgNode("path", { d: "M5 8.2l2 2 4-4.2", fill: "none", stroke: "currentColor", "stroke-width": "1.7", "stroke-linecap": "round", "stroke-linejoin": "round" }),
    );
  } else if (status === "warn") {
    svg.append(
      svgNode("path", { d: "M8 2L14.5 13.5H1.5Z", fill: "none", stroke: "currentColor", "stroke-width": "1.5", "stroke-linejoin": "round" }),
      svgNode("path", { d: "M8 6.1v3.4", stroke: "currentColor", "stroke-width": "1.6", "stroke-linecap": "round" }),
      svgNode("circle", { cx: "8", cy: "11.6", r: "0.9", fill: "currentColor" }),
    );
  } else if (status === "bad") {
    svg.append(
      svgNode("circle", { cx: "8", cy: "8", r: "6.5", fill: "none", stroke: "currentColor", "stroke-width": "1.6" }),
      svgNode("path", { d: "M8 4.6v4.1", stroke: "currentColor", "stroke-width": "1.7", "stroke-linecap": "round" }),
      svgNode("circle", { cx: "8", cy: "11.4", r: "1", fill: "currentColor" }),
    );
  }
  return svg;
}

function setDetailsStatus(status) {
  const button = $("toggle-details");
  const icon = $("toggle-details-icon");
  const label = $("toggle-details-label");
  const config = detailsStates[status] ?? detailsStates[""];
  if (status) {
    button.dataset.status = status;
    button.title = config.title;
    button.setAttribute("aria-label", config.ariaLabel);
    icon.replaceChildren(statusIconSvg(status));
    icon.hidden = false;
  } else {
    delete button.dataset.status;
    button.removeAttribute("title");
    button.removeAttribute("aria-label");
    icon.replaceChildren();
    icon.hidden = true;
  }
  label.textContent = config.label;
}

function showReport(result) {
  setDetailsStatus(verificationStatus(result));
  const body = $("report");
  if (result.verificationSkipped) {
    body.append(element("p", "署名検証を省略しました。", "info-note"),
      element("p", result.verificationSkipped, "message"));
    return;
  }
  if (result.verificationError) {
    body.append(element("p", "署名検証を実行できませんでした。", "alert"),
      element("p", result.verificationError, "message"));
    return;
  }
  if (result.activePresets?.length) {
    body.append(element("p", `署名者の信頼設定　${result.activePresets.map((p) => p.label).join("・")}`, "message"));
  }
  const report = result.report;
  if (result.kind === "zip") {
    const signatures = report.sources.flatMap(({ name, issued_document, signatures }) =>
      signatures.map((signature, index) => xmlSignature(signature,
        `${name} · ${issued_document ? "鑑XMLの署名" : "署名"} ${index + 1}`)));
    const scope = card("ZIP内のファイル");
    scope.table.remove();
    listDetails(scope.result, "署名との照合が一致したファイル", report.covered_entries,
      (li, file) => { li.textContent = file; }, true);
    listDetails(scope.result, "一致を確認していないファイル", report.uncovered_entries,
      (li, file) => { li.textContent = file; });
    body.append(scope.result, ...signatures);
    if (!signatures.length) body.append(element("p", "申請の構成情報XMLや、公文書の鑑XMLに検証対象の署名が見つかりませんでした。", "message"));
  } else {
    if (!report.length) body.append(element("p", "検証対象の署名が見つかりませんでした。", "message"));
    body.append(...report.map((signature, index) =>
      result.kind === "pdf" ? pdfSignature(signature) : xmlSignature(signature, signature.id || `XML署名 ${index + 1}`)));
  }
  const output = { file: currentFile.name, format: result.kind, report };
  if (result.usesPublicTrust) {
    output.trust_anchor_preset = {
      id: publicTrust.id,
      anchors: publicTrust.anchors.map(({ label, sha256, source }) => ({ label, sha256, source })),
      intermediates: (publicTrust.intermediates ?? []).map(({ label, sha256, source }) => ({ label, sha256, source })),
    };
  }
  if (result.activePresets?.length) {
    output.trust_anchor_presets = result.activePresets.map(({ id, label, anchors, intermediates }) => ({
      id,
      label,
      anchors: anchors.map(({ label, sha256, source }) => ({ label, sha256, source })),
      intermediates: (intermediates ?? []).map(({ label, sha256, source }) => ({ label, sha256, source })),
    }));
  }
  const download = new Blob([JSON.stringify(output, null, 2)], { type: "application/json" });
  reportUrl = URL.createObjectURL(download);
  $("export-report").href = reportUrl;
  $("export-report").hidden = false;
}

function currentDocumentTitle() {
  const selected = documents[Number($("preview-select").value)];
  const rawName = selected?.path || currentFile?.name || "";
  const fileName = rawName.split("/").pop() || rawName;
  return fileName.replace(/\.[^.]+$/, "") || fileName || document.title;
}

function showSelectedPreview() {
  const selected = documents[Number($("preview-select").value)];
  if (!selected?.html) return;
  const html = selected.html;
  const doctype = /^\s*<!doctype [^>]*>/i.exec(html)?.[0] ?? "";
  const policy = `<meta http-equiv="Content-Security-Policy" content="default-src 'none'; img-src data:; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'">`;
  const zoom = Number($("preview-zoom")?.value || "100") / 100;
  const zoomRule = zoom !== 1 ? `html { zoom: ${zoom}; }` : "";
  const overrideXsltFonts = $("override-xslt-fonts")?.checked ?? false;
  const xsltFontOverride = overrideXsltFonts
    ? `body,table,th,td,div,p,span,li,dt,dd,a,caption{font-family:"BIZ UDPGothic","Hiragino Sans","Hiragino Kaku Gothic ProN","Yu Gothic UI","Yu Gothic","Meiryo","Noto Sans CJK JP","IPAexGothic",sans-serif!important;}pre,code,tt{font-family:"BIZ UDGothic","Cascadia Mono","SFMono-Regular",Consolas,"Menlo","Noto Sans Mono CJK JP",monospace!important;}`
    : "";
  const layout = selected.structured
    ? `<style>@media screen {
        ${zoomRule}
        body { padding: clamp(8px, 2vw, 24px); background: #e7ebef; font-size: 14px; line-height: 1.62; }
        .sorane-gov-doc { box-sizing: border-box; max-width: 1240px; margin: auto; min-height: calc(100vh - clamp(16px, 4vw, 48px)); padding: clamp(13px, 4vw, 45px); background: white; box-shadow: 0 1px 3px #26364435; }
        .sorane-gov-kind { display: none !important; }
        .sorane-gov-header h3 { font-size: 1.35rem; }
        .sorane-gov-section h4 { font-size: 1.08rem; }
        table { font-size: 13px; }
        code { font-size: 12.5px; }
        .sorane-gov-preview-svg { overflow: auto; }
        .sorane-gov-preview-svg svg { display: block; margin: auto; }
        td, dd { overflow-wrap: anywhere; }
      }</style>`
    : `<style>html,body{text-rendering:optimizeLegibility;font-optical-sizing:auto;}${xsltFontOverride}@media screen{${zoomRule}}@media print{body{-webkit-print-color-adjust:exact;print-color-adjust:exact;}}</style>`;
  $("preview-frame").srcdoc = doctype + policy + layout + html.slice(doctype.length);
  $("preview-frame").hidden = false;
  $("print-document").hidden = false;
}

function showPreview(result) {
  const message = $("preview-message");
  if (result.previewError) {
    message.textContent = `文書を表示できませんでした。 ${result.previewError}`;
    return;
  }
  if (result.kind === "pdf") {
    pdfUrl = URL.createObjectURL(new Blob([currentFile], { type: "application/pdf" }));
    $("pdf-open").href = pdfUrl;
    $("pdf-open").hidden = false;
    $("save-pdf").href = pdfUrl;
    $("save-pdf").download = currentFile.name;
    $("save-pdf").hidden = false;
    if (navigator.pdfViewerEnabled) {
      $("pdf-frame").src = `${pdfUrl}#pagemode=none&view=FitH`;
      $("pdf-frame").hidden = false;
    } else {
      message.textContent = "「PDFを別タブで開く」から文書を表示できます。";
    }
    return;
  }
  documents = result.preview?.documents ?? [];
  if (!documents.length) {
    message.textContent = "表示できるXML文書がありません。";
    return;
  }
  $("preview-select").replaceChildren(...documents.map((doc, index) => {
    const option = element("option", doc.path || currentFile.name);
    option.value = String(index);
    return option;
  }));
  const cover = result.report?.sources?.find((source) => source.issued_document && source.signatures.length);
  if (cover) {
    const index = documents.findIndex((doc) => doc.path === cover.name);
    if (index >= 0) $("preview-select").value = String(index);
  }
  $("preview-picker").hidden = documents.length < 2;
  showSelectedPreview();
}

function showMetadata(result) {
  const table = $("metadata");
  row(table, "ファイル名", currentFile.name);
  row(table, "形式", types[result.kind]);
  row(table, "サイズ", `${fmt.format(currentFile.size)} バイト`);
  if (result.kind === "zip") row(table, "表示できる文書", fmt.format(documents.length));
  for (const diagnostic of result.preview?.diagnostics ?? []) row(table, "診断", diagnostic);
  $("document-information").hidden = false;
}

function clearReport() {
  setDetailsStatus("");
  if (reportUrl) URL.revokeObjectURL(reportUrl);
  reportUrl = undefined;
  $("export-report").removeAttribute("href");
  $("export-report").hidden = true;
  $("report").replaceChildren();
}

function clearPreview() {
  if (pdfUrl) URL.revokeObjectURL(pdfUrl);
  pdfUrl = undefined;
  hasPreview = false;
  $("pdf-open").removeAttribute("href");
  $("save-pdf").removeAttribute("href");
  $("save-pdf").removeAttribute("download");
  $("pdf-frame").removeAttribute("src");
  $("preview-frame").removeAttribute("srcdoc");
  for (const key of ["pdf-open", "pdf-frame", "preview-picker", "preview-frame", "print-document", "save-pdf", "document-information"]) $(key).hidden = true;
  $("preview-message").replaceChildren();
  $("metadata").replaceChildren();
  documents = [];
}

function setStatus(text, visible = true) {
  $("status").classList.toggle("visually-hidden", !visible);
  $("status").textContent = text;
}

function setDetails(open) {
  $("workspace").toggleAttribute("data-details", open);
  $("details-panel").hidden = !open;
  $("toggle-details").setAttribute("aria-expanded", String(open));
}

function trustFiles(id) {
  return Array.from($(id).querySelectorAll('input[type="file"]'), (input) => Array.from(input.files));
}

const MiB = 1024 * 1024;
const limits = { xml: 16 * MiB, zip: 64 * MiB, pdf: 32 * MiB };
const labels = ["CERTIFICATE", "CERTIFICATE", "X509 CRL", "OCSP RESPONSE"];
const inputSizes = [64 * 1024, 64 * 1024, 16 * MiB, 16 * MiB];

function kindOf(bytes) {
  if (bytes[0] === 0x50 && bytes[1] === 0x4b
      && ((bytes[2] === 3 && bytes[3] === 4) || (bytes[2] === 5 && bytes[3] === 6))) return "zip";
  if (bytes.length === 5 && new TextDecoder().decode(bytes) === "%PDF-") return "pdf";
  return "xml";
}

async function readTrust(groups, budget, anchors = [], intermediates = []) {
  if (anchors.length === 0 && intermediates.length === 0 && groups.every((files) => files.length === 0)) return undefined;
  if (anchors.length + groups[0].length === 0) throw new Error("信頼設定には信頼アンカーが必要です。");
  const result = [];
  for (const [index, files] of groups.entries()) {
    const presetItems = index === 0 ? anchors : index === 1 ? intermediates : [];
    const group = presetItems.map((entry) => fromBase64(entry.der));
    if (files.length + group.length > 32) throw new Error("信頼設定のファイルは各項目32件までです。");
    for (const der of group) budget.remaining -= der.length;
    for (const file of files) {
      const limit = Math.min(inputSizes[index], budget.remaining);
      if (!file.size || file.size > limit * 2 + 256) {
        throw new Error(`「${file.name}」は信頼設定のサイズ上限を超えています。`);
      }
      let bytes = new Uint8Array(await file.arrayBuffer());
      if (new TextDecoder().decode(bytes.subarray(0, 11)) === "-----BEGIN ") {
        const pem = new TextDecoder().decode(bytes).trim();
        const start = `-----BEGIN ${labels[index]}-----`;
        const end = `-----END ${labels[index]}-----`;
        if (!pem.startsWith(start) || !pem.endsWith(end)) {
          throw new Error(`「${file.name}」のPEM形式は ${labels[index]} が必要です。`);
        }
        bytes = fromBase64(pem.slice(start.length, -end.length).replace(/\s/g, ""));
      }
      if (!bytes.length || bytes.length > limit) {
        throw new Error(`「${file.name}」は信頼設定のサイズ上限を超えています。`);
      }
      budget.remaining -= bytes.length;
      group.push(bytes);
    }
    result.push(group);
  }
  return result;
}

function fromBase64(text) {
  return typeof Uint8Array.fromBase64 === "function"
    ? Uint8Array.fromBase64(text)
    : Uint8Array.from(atob(text), (char) => char.charCodeAt(0));
}

function stopWorker() {
  generation++;
  worker?.terminate();
  worker = undefined;
  if (workerUrl) URL.revokeObjectURL(workerUrl);
  workerUrl = undefined;
  $("cancel").hidden = true;
  $("verify").disabled = !currentFile;
}

function activeTrustPresets() {
  const active = [];
  if ($("use-public-trust").checked) {
    active.push(publicTrust);
  }
  for (const preset of publicTrust.optional_presets ?? []) {
    if ($(`use-preset-${preset.id}`)?.checked) {
      active.push(preset);
    }
  }
  return active;
}

async function verificationInput(file, time) {
  const signerFiles = trustFiles("signer-inputs");
  const tsaFiles = trustFiles("tsa-inputs");
  const requireRevocation = $("require-revocation").checked;
  const usesPublicTrust = $("use-public-trust").checked;
  const activePresets = activeTrustPresets();
  const presetAnchors = activePresets.flatMap((preset) => preset.anchors ?? []);
  const presetIntermediates = activePresets.flatMap((preset) => preset.intermediates ?? []);
  const kind = kindOf(new Uint8Array(await file.slice(0, 5).arrayBuffer()));
  if (!file.size || file.size > limits[kind]) {
    throw new Error(file.size ? `ファイルの上限は ${limits[kind] / MiB} MiB です。` : "ファイルが空です。");
  }
  const bytes = new Uint8Array(await file.arrayBuffer());
  const input = {
    bytes,
    kind,
    time,
    requireRevocation,
    usesPublicTrust,
    activePresets: activePresets.map(({ id, label, anchors, intermediates }) => ({
      id,
      label,
      anchors: (anchors ?? []).map(({ label, sha256, source }) => ({ label, sha256, source })),
      intermediates: (intermediates ?? []).map(({ label, sha256, source }) => ({ label, sha256, source })),
    })),
  };
  try {
    const budget = { remaining: 32 * MiB };
    const signer = await readTrust(signerFiles, budget, presetAnchors, presetIntermediates);
    const tsa = await readTrust(tsaFiles, budget);
    if (requireRevocation && !signer) {
      throw new Error("失効確認には文書署名者の信頼アンカーが必要です。");
    }
    Object.assign(input, { signer, tsa });
  } catch (error) {
    input.trustError = error.message;
  }
  return input;
}

async function verify() {
  stopWorker();
  clearReport();
  const previewNeeded = !hasPreview;
  const revision = generation;
  const requestedTime = $("verification-time").value;
  const time = Math.floor((requestedTime ? new Date(requestedTime).getTime() : Date.now()) / 1000);
  if (!Number.isSafeInteger(time) || time <= 0) {
    setStatus("検証日時は1970年以降の有効な日時を指定してください。");
    return;
  }

  setStatus("文書を読み込み、署名を確認しています…");
  $("cancel").hidden = false;
  $("verify").disabled = true;
  try {
    const input = await verificationInput(currentFile, time);
    if (generation !== revision) return;
    const workerCode = [
      $("engine").textContent, '\nconst embeddedWasm = "',
      $("engine-bytes").textContent.trim(), '";\n', $("engine-worker").textContent,
    ];
    workerUrl = URL.createObjectURL(new Blob(workerCode, { type: "text/javascript" }));
    worker = new Worker(workerUrl);
    worker.onmessage = ({ data: result }) => {
      if (generation !== revision) return;
      stopWorker();
      if (result.fatalError) {
        setStatus(result.fatalError);
        return;
      }
      showReport(result);
      if (previewNeeded) {
        showPreview(result);
        showMetadata(result);
        hasPreview = true;
      }
      if (result.verificationError) {
        setStatus("署名検証を実行できませんでした。", true);
      } else if (result.verificationSkipped) {
        setStatus("署名検証を省略し、プレビューを表示しました。", true);
      } else {
        setStatus("処理が完了しました。", false);
      }
    };
    worker.onerror = (error) => {
      if (generation !== revision) return;
      stopWorker();
      setStatus(`検証エンジンが処理を完了できませんでした。 ${error.message}`);
    };
    const transfer = [input.bytes, ...(input.signer ?? []).flat(), ...(input.tsa ?? []).flat()];
    worker.postMessage({ ...input, previewNeeded }, transfer.map((bytes) => bytes.buffer));
  } catch (error) {
    if (generation !== revision) return;
    stopWorker();
    setStatus(error.message);
  }
}

function openFile(file) {
  if (!file) return;
  clearPreview();
  currentFile = file;
  $("file-name").textContent = file.name;
  $("file-name").title = file.name;
  $("file-name").hidden = false;
  $("empty-state").hidden = true;
  verify();
}

function appendPresetCertItem(anchor, suffix = "") {
  const item = element("li", `${anchor.label}${suffix}`);
  for (const [label, url] of [["証明書", anchor.source], ["公表フィンガープリント", anchor.fingerprint_source]]) {
    const link = element("a", label);
    link.href = url;
    link.rel = "noopener noreferrer";
    link.target = "_blank";
    item.append(link);
  }
  item.append(element("code", anchor.sha256));
  $("preset-anchors").append(item);
}

function updateTrustSummary() {
  const active = activeTrustPresets();
  $("trust-summary").textContent = active.length ? active.map((p) => p.label).join("・") : "手動入力";
}

for (const anchor of publicTrust.anchors) appendPresetCertItem(anchor);
for (const intermediate of publicTrust.intermediates ?? []) appendPresetCertItem(intermediate, "（中間CA）");

for (const preset of publicTrust.optional_presets ?? []) {
  const toggle = element("label", null, "preset-toggle");
  const checkbox = element("input");
  checkbox.id = `use-preset-${preset.id}`;
  checkbox.type = "checkbox";
  checkbox.checked = false;
  checkbox.addEventListener("change", () => {
    updateTrustSummary();
    if (currentFile) verify();
  });
  toggle.append(checkbox, `${preset.label}を使用`);
  $("optional-preset-toggles").append(toggle);
  for (const anchor of preset.anchors ?? []) appendPresetCertItem(anchor, `（${preset.label}）`);
  for (const intermediate of preset.intermediates ?? []) appendPresetCertItem(intermediate, `（${preset.label}・中間CA）`);
}
updateTrustSummary();
$("use-public-trust").addEventListener("change", () => {
  updateTrustSummary();
  if (currentFile) verify();
});

$("toggle-details").addEventListener("click", () => setDetails($("details-panel").hidden));
$("close-details").addEventListener("click", () => {
  setDetails(false);
  $("toggle-details").focus();
});
document.addEventListener("keydown", (event) => {
  if (event.key === "Escape" && !$("details-panel").hidden) {
    setDetails(false);
    $("toggle-details").focus();
  }
});

$("document-file").addEventListener("change", ({ target }) => {
  openFile(target.files[0]);
  target.value = "";
});
$("verify").addEventListener("click", verify);
$("cancel").addEventListener("click", () => {
  stopWorker();
  setStatus("処理を中止しました。");
});
$("preview-select").addEventListener("change", showSelectedPreview);
$("override-xslt-fonts").addEventListener("change", () => { if (documents.length) showSelectedPreview(); });
$("preview-zoom").addEventListener("change", () => { if (documents.length) showSelectedPreview(); });

$("preview-frame").addEventListener("load", () => {
  const doc = $("preview-frame").contentDocument;
  if (!doc) return;
  if (!doc.title?.trim()) doc.title = currentDocumentTitle();
  for (const link of doc.querySelectorAll("a[href]")) {
    if (link.hasAttribute("data-sorane-package-href")) {
      link.removeAttribute("target");
    } else if (/^https?:\/\//i.test(link.getAttribute("href")?.trim() ?? "")) {
      link.setAttribute("target", "_blank");
      link.setAttribute("rel", "noopener noreferrer");
    }
  }
  doc.addEventListener("click", (event) => {
    const link = event.target?.closest?.("a[data-sorane-package-href]");
    if (!link) return;
    event.preventDefault();
    const targetPath = link.getAttribute("data-sorane-package-href");
    const index = documents.findIndex((item) => item.path === targetPath);
    if (index >= 0) {
      $("preview-select").value = String(index);
      showSelectedPreview();
      $("preview-frame").focus();
    } else {
      setStatus(`ZIP内の「${targetPath}」はプレビューに表示できません。`);
    }
  });
});

$("print-document").addEventListener("click", () => {
  const frame = $("preview-frame");
  if (frame.hidden || !frame.contentWindow) return;
  const previousTitle = document.title;
  try {
    document.title = frame.contentDocument?.title?.trim() || currentDocumentTitle();
    frame.contentWindow.focus();
    frame.contentWindow.print();
  } finally {
    document.title = previousTitle;
  }
});

const drop = $("drop-zone");
drop.addEventListener("dragenter", (event) => {
  event.preventDefault();
  if (++dragDepth === 1) drop.dataset.drag = "";
});
drop.addEventListener("dragleave", () => {
  if (--dragDepth <= 0) delete drop.dataset.drag;
});
document.addEventListener("dragover", (event) => {
  if (event.dataTransfer.types.includes("Files")) event.preventDefault();
});
document.addEventListener("drop", (event) => {
  if (!event.dataTransfer.files.length) return;
  event.preventDefault();
  dragDepth = 0;
  delete drop.dataset.drag;
  if (event.dataTransfer.files.length === 1) {
    openFile(event.dataTransfer.files[0]);
  } else {
    setStatus("一度に開ける文書は1件です。");
  }
});
