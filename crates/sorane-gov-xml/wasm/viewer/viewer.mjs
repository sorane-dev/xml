// SPDX-License-Identifier: MIT OR Apache-2.0

import {
  $,
  card,
  element,
  fmt,
  fromBase64,
  listDetails,
  row,
  statusIconSvg,
  types,
} from "./modules/dom.mjs";
import { applyPrintFit, buildPreviewSrcdoc } from "./modules/print-fit.mjs";
import {
  buildDisarmCard,
  pdfSignature,
  securityAuditCard,
  xmlSignature,
} from "./modules/report.mjs";
import { detailsStates, verificationStatus } from "./modules/status.mjs";
import {
  FILE_SIZE_LIMITS,
  activeTrustPresets,
  kindOf,
  readTrust,
  renderTrustPresets,
  setupRevocationProxy,
  trustFiles,
  updateTrustSummary,
} from "./modules/trust.mjs";
import { registerWebMcpTools } from "./modules/webmcp.mjs";
import {
  VIEWER_MIB,
  collectDroppedEntries,
  packageFileEntries,
} from "./modules/zip-drop.mjs";

const isStrictCspMode = document.documentElement?.dataset?.viewerMode === "strict-csp";
const inlineTrustText = $("public-trust")?.textContent?.trim();
let publicTrust = inlineTrustText
  ? JSON.parse(inlineTrustText)
  : { id: "jp-public-documents", label: "", anchors: [], intermediates: [], optional_presets: [] };

const WORKER_TIMEOUT_MS = 60_000;

let currentFile;
let currentKind;
let currentSha256;
let generation = 0;
let worker;
let workerUrl;
let workerTimeoutId;
let disarmWorker;
let disarmWorkerUrl;
let disarmTimeoutId;
let disarmGeneration = 0;
let documents = [];
let hasPreview = false;
let lastResult;
let lastSecurityAudit;
let lastDisarm;
let pdfUrl;
let reportUrl;
let disarmUrl;
let disarmJsonUrl;
let disarmSarifUrl;
let markdownUrl;
let dragDepth = 0;
let proxyRevocationEvidence = { crls: [], ocsp: [] };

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
  lastResult = result;
  lastSecurityAudit = result.securityAudit ?? result.preview?.security_audit ?? null;
  if (result.preview?.sha256) currentSha256 = result.preview.sha256;
  setDetailsStatus(verificationStatus(result));
  const body = $("report");
  const appendAudit = () => {
    if (lastSecurityAudit) body.append(securityAuditCard(lastSecurityAudit));
  };
  if (result.verificationSkipped) {
    body.append(element("p", "署名検証を省略しました。", "info-note"),
      element("p", result.verificationSkipped, "message"));
    appendAudit();
    return;
  }
  if (result.verificationError) {
    body.append(element("p", "署名検証を実行できませんでした。", "alert"),
      element("p", result.verificationError, "message"));
    appendAudit();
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
  appendAudit();
  const output = { file: currentFile.name, format: result.kind, report };
  if (currentSha256) output.sha256 = currentSha256;
  if (lastSecurityAudit) output.security_audit = lastSecurityAudit;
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

function updateMarkdownDownload() {
  if (markdownUrl) URL.revokeObjectURL(markdownUrl);
  markdownUrl = undefined;
  const link = $("download-markdown");
  if (!link) return;
  const selected = documents[Number($("preview-select").value)];
  if (!selected?.markdown) {
    link.removeAttribute("href");
    link.hidden = true;
    return;
  }
  markdownUrl = URL.createObjectURL(new Blob([selected.markdown], { type: "text/markdown;charset=utf-8" }));
  link.href = markdownUrl;
  link.download = `${currentDocumentTitle()}.md`;
  link.hidden = false;
}

function showSelectedPreview() {
  const selected = documents[Number($("preview-select").value)];
  updateMarkdownDownload();
  if (!selected?.html) return;
  $("preview-frame").srcdoc = buildPreviewSrcdoc(selected, {
    zoomPercent: $("preview-zoom")?.value || "100",
    overrideXsltFonts: $("override-xslt-fonts")?.checked ?? false,
  });
  $("preview-frame").hidden = false;
  $("print-document").hidden = false;
}

function showPreview(result) {
  currentKind = result.kind;
  const message = $("preview-message");
  const cdrTools = $("cdr-ai-tools");
  const runDisarmBtn = $("run-disarm");
  if (cdrTools) cdrTools.hidden = result.kind === "pdf";
  if (runDisarmBtn) runDisarmBtn.disabled = result.kind === "pdf" || !currentFile;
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
  if (currentSha256) row(table, "SHA-256", element("code", currentSha256));
  if (result.kind === "zip") row(table, "表示できる文書", fmt.format(documents.length));
  for (const diagnostic of result.preview?.diagnostics ?? []) row(table, "診断", diagnostic);
  $("document-information").hidden = false;
}

function clearDisarm() {
  stopDisarmWorker();
  lastDisarm = undefined;
  if (disarmUrl) URL.revokeObjectURL(disarmUrl);
  if (disarmJsonUrl) URL.revokeObjectURL(disarmJsonUrl);
  if (disarmSarifUrl) URL.revokeObjectURL(disarmSarifUrl);
  disarmUrl = undefined;
  disarmJsonUrl = undefined;
  disarmSarifUrl = undefined;
  for (const key of ["download-disarmed", "download-disarm-json", "download-disarm-sarif"]) {
    const node = $(key);
    if (node) {
      node.removeAttribute("href");
      node.hidden = true;
    }
  }
  const resultNode = $("disarm-result");
  if (resultNode) resultNode.replaceChildren();
}

function clearReport() {
  setDetailsStatus("");
  lastResult = undefined;
  lastSecurityAudit = undefined;
  if (reportUrl) URL.revokeObjectURL(reportUrl);
  reportUrl = undefined;
  $("export-report").removeAttribute("href");
  $("export-report").hidden = true;
  $("report").replaceChildren();
}

function clearPreview() {
  clearDisarm();
  if (pdfUrl) URL.revokeObjectURL(pdfUrl);
  if (markdownUrl) URL.revokeObjectURL(markdownUrl);
  pdfUrl = undefined;
  markdownUrl = undefined;
  currentKind = undefined;
  currentSha256 = undefined;
  hasPreview = false;
  $("pdf-open").removeAttribute("href");
  $("save-pdf").removeAttribute("href");
  $("save-pdf").removeAttribute("download");
  $("pdf-frame").removeAttribute("src");
  $("preview-frame").removeAttribute("srcdoc");
  const mdLink = $("download-markdown");
  if (mdLink) {
    mdLink.removeAttribute("href");
    mdLink.hidden = true;
  }
  const runDisarmBtn = $("run-disarm");
  if (runDisarmBtn) runDisarmBtn.disabled = true;
  for (const key of ["pdf-open", "pdf-frame", "preview-picker", "preview-frame", "print-document", "save-pdf", "document-information", "cdr-ai-tools"]) {
    const node = $(key);
    if (node) node.hidden = true;
  }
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

function createEngineWorker() {
  if (isStrictCspMode) {
    return { worker: new Worker("./worker.js"), url: undefined };
  }
  const workerCode = [
    $("engine").textContent, '\nconst embeddedWasm = "',
    $("engine-bytes").textContent.trim(), '";\n', $("engine-worker").textContent,
  ];
  const url = URL.createObjectURL(new Blob(workerCode, { type: "text/javascript" }));
  return { worker: new Worker(url), url };
}

function stopWorker() {
  generation++;
  if (workerTimeoutId) clearTimeout(workerTimeoutId);
  workerTimeoutId = undefined;
  worker?.terminate();
  worker = undefined;
  if (workerUrl) URL.revokeObjectURL(workerUrl);
  workerUrl = undefined;
  $("cancel").hidden = true;
  $("verify").disabled = !currentFile;
}

function stopDisarmWorker() {
  disarmGeneration++;
  if (disarmTimeoutId) clearTimeout(disarmTimeoutId);
  disarmTimeoutId = undefined;
  disarmWorker?.terminate();
  disarmWorker = undefined;
  if (disarmWorkerUrl) URL.revokeObjectURL(disarmWorkerUrl);
  disarmWorkerUrl = undefined;
  const runBtn = $("run-disarm");
  if (runBtn) runBtn.disabled = !currentFile || currentKind === "pdf";
}

async function verificationInput(file, time) {
  await trustReady;
  const signerFiles = trustFiles("signer-inputs");
  const tsaFiles = trustFiles("tsa-inputs");
  const requireRevocation = $("require-revocation").checked;
  const usesPublicTrust = $("use-public-trust").checked;
  const activePresets = activeTrustPresets(publicTrust);
  const presetAnchors = activePresets.flatMap((preset) => preset.anchors ?? []);
  const presetIntermediates = activePresets.flatMap((preset) => preset.intermediates ?? []);
  const kind = kindOf(new Uint8Array(await file.slice(0, 1024).arrayBuffer()));
  if (!file.size || file.size > FILE_SIZE_LIMITS[kind]) {
    throw new Error(file.size ? `ファイルの上限は ${FILE_SIZE_LIMITS[kind] / VIEWER_MIB} MiB です。` : "ファイルが空です。");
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
    const budget = { remaining: 32 * VIEWER_MIB };
    const signer = await readTrust(
      signerFiles,
      budget,
      presetAnchors,
      presetIntermediates,
      proxyRevocationEvidence.crls,
      proxyRevocationEvidence.ocsp,
    );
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
    currentKind = input.kind;
    const spawned = createEngineWorker();
    worker = spawned.worker;
    workerUrl = spawned.url;
    workerTimeoutId = setTimeout(() => {
      if (generation !== revision) return;
      stopWorker();
      setStatus("処理がタイムアウトしました（60秒）。", true);
    }, WORKER_TIMEOUT_MS);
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
        setDetails(true);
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

function renderDisarmResult(disarm) {
  const container = $("disarm-result");
  if (!container) return;
  container.replaceChildren(buildDisarmCard(disarm.report));

  if (disarmUrl) URL.revokeObjectURL(disarmUrl);
  if (disarmJsonUrl) URL.revokeObjectURL(disarmJsonUrl);
  if (disarmSarifUrl) URL.revokeObjectURL(disarmSarifUrl);
  const stem = (currentFile?.name || "document").replace(/\.[^.]+$/, "") || "document";
  const disarmedBytes = fromBase64(disarm.output_base64);
  disarmUrl = URL.createObjectURL(new Blob([disarmedBytes], { type: disarm.mime_type || "application/octet-stream" }));
  const fileLink = $("download-disarmed");
  if (fileLink) {
    fileLink.href = disarmUrl;
    fileLink.download = `${stem}-disarmed.${disarm.extension || "xml"}`;
    fileLink.hidden = false;
  }
  disarmJsonUrl = URL.createObjectURL(new Blob([JSON.stringify(disarm.report, null, 2)], { type: "application/json" }));
  const jsonLink = $("download-disarm-json");
  if (jsonLink) {
    jsonLink.href = disarmJsonUrl;
    jsonLink.download = `${stem}-cdr-report.json`;
    jsonLink.hidden = false;
  }
  if (disarm.sarif_json) {
    disarmSarifUrl = URL.createObjectURL(new Blob([disarm.sarif_json], { type: "application/sarif+json" }));
    const sarifLink = $("download-disarm-sarif");
    if (sarifLink) {
      sarifLink.href = disarmSarifUrl;
      sarifLink.download = `${stem}-cdr-report.sarif.json`;
      sarifLink.hidden = false;
    }
  }
}

async function disarmCurrentDocument(profile = $("disarm-profile")?.value || "gov_document") {
  if (!currentFile) throw new Error("文書が開かれていません。");
  const kind = currentKind || kindOf(new Uint8Array(await currentFile.slice(0, 1024).arrayBuffer()));
  if (kind === "pdf") throw new Error("PDF形式はCDR再構築の対象外です（XML / SVG / ZIP に対応しています）。");
  if ($("disarm-profile")) $("disarm-profile").value = profile;

  stopDisarmWorker();
  const revision = disarmGeneration;
  const runBtn = $("run-disarm");
  if (runBtn) runBtn.disabled = true;
  const container = $("disarm-result");
  if (container) container.replaceChildren(element("p", "無害化（CDR）を実行しています…", "message"));

  const bytes = new Uint8Array(await currentFile.arrayBuffer());
  if (disarmGeneration !== revision) throw new Error("無害化処理がキャンセルされました。");

  return new Promise((resolve, reject) => {
    const spawned = createEngineWorker();
    disarmWorker = spawned.worker;
    disarmWorkerUrl = spawned.url;
    disarmTimeoutId = setTimeout(() => {
      if (disarmGeneration !== revision) return;
      stopDisarmWorker();
      const err = new Error("無害化処理がタイムアウトしました（60秒）。");
      if (container) container.replaceChildren(element("p", err.message, "alert"));
      reject(err);
    }, WORKER_TIMEOUT_MS);
    disarmWorker.onmessage = ({ data }) => {
      if (disarmGeneration !== revision) return;
      stopDisarmWorker();
      if (data.fatalError || data.disarmError) {
        const message = data.disarmError || data.fatalError;
        if (container) container.replaceChildren(element("p", `無害化できませんでした: ${message}`, "alert"));
        reject(new Error(message));
        return;
      }
      lastDisarm = data.disarm;
      renderDisarmResult(data.disarm);
      resolve(data.disarm);
    };
    disarmWorker.onerror = (error) => {
      if (disarmGeneration !== revision) return;
      stopDisarmWorker();
      const message = error.message || "無害化エンジンでエラーが発生しました。";
      if (container) container.replaceChildren(element("p", message, "alert"));
      reject(new Error(message));
    };
    disarmWorker.postMessage({ mode: "disarm", bytes, kind, profile }, [bytes.buffer]);
  });
}

function openFile(file) {
  if (!file) return;
  clearPreview();
  proxyRevocationEvidence = { crls: [], ocsp: [] };
  const proxyStatus = $("revocation-proxy-status");
  if (proxyStatus) {
    proxyStatus.textContent = "";
    proxyStatus.hidden = true;
  }
  currentFile = file;
  $("file-name").textContent = file.name;
  $("file-name").title = file.name;
  $("file-name").hidden = false;
  $("empty-state").hidden = true;
  const proxyBtn = $("fetch-revocation-proxy");
  if (proxyBtn) proxyBtn.disabled = false;
  verify();
}

async function openFileEntries(entries, fallbackLabel) {
  const packaged = await packageFileEntries(entries, fallbackLabel);
  if (packaged.error) {
    setStatus(packaged.error);
    return;
  }
  openFile(packaged.file);
}

const onPresetChange = () => {
  if (currentFile) verify();
};

let trustReady = Promise.resolve();
if (inlineTrustText) {
  renderTrustPresets(publicTrust, onPresetChange);
} else if (typeof fetch === "function") {
  trustReady = fetch("./public-trust.json", { credentials: "same-origin" })
    .then((response) => {
      if (!response.ok) throw new Error(`信頼アンカーの読み込みに失敗しました (HTTP ${response.status})`);
      return response.json();
    })
    .then((loaded) => {
      publicTrust = loaded;
      renderTrustPresets(publicTrust, onPresetChange);
    })
    .catch((error) => {
      setStatus(error instanceof Error ? error.message : String(error));
    });
}

setupRevocationProxy({
  isStrictCspMode,
  getCurrentFile: () => currentFile,
  getLastResult: () => lastResult,
  setEvidence: (evidence) => { proxyRevocationEvidence = evidence; },
  onVerify: verify,
});

$("use-public-trust").addEventListener("change", () => {
  updateTrustSummary(publicTrust);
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

$("document-file").addEventListener("change", async ({ target }) => {
  const files = Array.from(target.files ?? []);
  target.value = "";
  if (!files.length) return;
  await openFileEntries(files.map((file) => ({ path: file.name, file, fromFolder: false })));
});
$("document-folder")?.addEventListener("change", async ({ target }) => {
  const files = Array.from(target.files ?? []);
  target.value = "";
  if (!files.length) return;
  await openFileEntries(files.map((file) => ({
    path: file.webkitRelativePath || file.name,
    file,
    fromFolder: true,
  })));
});
$("verify").addEventListener("click", verify);
$("cancel").addEventListener("click", () => {
  stopWorker();
  setStatus("処理を中止しました。");
});
$("preview-select").addEventListener("change", showSelectedPreview);
$("override-xslt-fonts").addEventListener("change", () => { if (documents.length) showSelectedPreview(); });
$("preview-zoom").addEventListener("change", () => { if (documents.length) showSelectedPreview(); });
$("print-layout")?.addEventListener("change", () => {
  const frame = $("preview-frame");
  if (frame && !frame.hidden) applyPrintFit(frame);
});

$("preview-frame").addEventListener("load", () => {
  const frame = $("preview-frame");
  const doc = frame.contentDocument;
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
  doc.addEventListener("dragenter", (event) => {
    if (!hasDraggedFiles(event)) return;
    event.preventDefault();
    drop.dataset.drag = "";
  });
  doc.addEventListener("dragover", (event) => {
    if (!hasDraggedFiles(event)) return;
    event.preventDefault();
    if (event.dataTransfer) event.dataTransfer.dropEffect = "copy";
    drop.dataset.drag = "";
  });
  doc.addEventListener("drop", handleFileDrop);
  applyPrintFit(frame);
});

$("print-document").addEventListener("click", () => {
  const frame = $("preview-frame");
  if (frame.hidden || !frame.contentWindow) return;
  applyPrintFit(frame);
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
function hasDraggedFiles(event) {
  const typesList = event.dataTransfer?.types;
  return Boolean(typesList && Array.from(typesList).includes("Files"));
}
function resetDragState() {
  dragDepth = 0;
  delete drop.dataset.drag;
}
async function handleFileDrop(event) {
  if (!event.dataTransfer?.files?.length && !event.dataTransfer?.items?.length) return;
  event.preventDefault();
  resetDragState();
  try {
    const entries = await collectDroppedEntries(event.dataTransfer);
    await openFileEntries(entries);
  } catch (error) {
    setStatus(`ファイルの読み込みに失敗しました: ${error instanceof Error ? error.message : String(error)}`);
  }
}
document.addEventListener("dragenter", (event) => {
  if (!hasDraggedFiles(event)) return;
  event.preventDefault();
  if (++dragDepth === 1) drop.dataset.drag = "";
});
document.addEventListener("dragleave", () => {
  dragDepth = Math.max(0, dragDepth - 1);
  if (dragDepth === 0) delete drop.dataset.drag;
});
document.addEventListener("dragover", (event) => {
  if (!hasDraggedFiles(event)) return;
  event.preventDefault();
  if (event.dataTransfer) event.dataTransfer.dropEffect = "copy";
  drop.dataset.drag = "";
});
document.addEventListener("drop", handleFileDrop);
document.addEventListener("dragend", resetDragState);
if (typeof window !== "undefined" && typeof window.addEventListener === "function") {
  window.addEventListener("blur", resetDragState);
}

const cdrForm = $("cdr-disarm-form");
if (cdrForm) {
  cdrForm.addEventListener("submit", (event) => {
    event.preventDefault();
    const profile = $("disarm-profile")?.value || "gov_document";
    const task = disarmCurrentDocument(profile).then((disarm) => ({
      ok: true,
      kind: disarm.kind,
      mime_type: disarm.mime_type,
      extension: disarm.extension,
      report: disarm.report,
    })).catch((error) => ({
      ok: false,
      error: error instanceof Error ? error.message : String(error),
    }));
    if (event.agentInvoked && typeof event.respondWith === "function") {
      event.respondWith(task);
    }
  });
}

registerWebMcpTools({
  getCurrentFile: () => currentFile,
  getCurrentKind: () => currentKind,
  getCurrentSha256: () => currentSha256,
  getDocuments: () => documents,
  getLastResult: () => lastResult,
  getLastSecurityAudit: () => lastSecurityAudit,
  getLastDisarm: () => lastDisarm,
  selectDocument: (targetIndex) => {
    $("preview-select").value = String(targetIndex);
    showSelectedPreview();
  },
  disarmCurrentDocument,
});
