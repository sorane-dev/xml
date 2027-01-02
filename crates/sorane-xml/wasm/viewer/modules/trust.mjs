// SPDX-License-Identifier: MIT OR Apache-2.0

import { $, element, fromBase64 } from "./dom.mjs";
import { VIEWER_MIB } from "./zip-drop.mjs";

export const FILE_SIZE_LIMITS = { xml: 16 * VIEWER_MIB, zip: 64 * VIEWER_MIB, pdf: 32 * VIEWER_MIB, ooxml: 64 * VIEWER_MIB };
export const PLATEAU_GML_LIMIT = 64 * VIEWER_MIB;
export const TRUST_PEM_LABELS = ["CERTIFICATE", "CERTIFICATE", "X509 CRL", "OCSP RESPONSE"];
export const TRUST_INPUT_SIZES = [64 * 1024, 64 * 1024, 16 * VIEWER_MIB, 16 * VIEWER_MIB];

const OOXML_EXT_RE = /\.(?:docx|docm|dotx|dotm|xlsx|xlsm|xltx|xltm|pptx|pptm|potx|potm|ppsx|ppsm)$/i;

function headContainsAscii(bytes, needle) {
  const limit = Math.min(bytes.length, 4096);
  const nLen = needle.length;
  for (let i = 0; i + nLen <= limit; i++) {
    let ok = true;
    for (let j = 0; j < nLen; j++) {
      if (bytes[i + j] !== needle.charCodeAt(j)) {
        ok = false;
        break;
      }
    }
    if (ok) return true;
  }
  return false;
}

export function kindOf(bytes, filename = "") {
  // CFB container (password-protected OOXML EncryptedPackage or legacy Office)
  if (bytes.length >= 8
      && bytes[0] === 0xd0 && bytes[1] === 0xcf && bytes[2] === 0x11 && bytes[3] === 0xe0
      && bytes[4] === 0xa1 && bytes[5] === 0xb1 && bytes[6] === 0x1a && bytes[7] === 0xe1) {
    return "ooxml";
  }
  if (bytes[0] === 0x50 && bytes[1] === 0x4b
      && ((bytes[2] === 3 && bytes[3] === 4) || (bytes[2] === 5 && bytes[3] === 6))) {
    if ((typeof filename === "string" && OOXML_EXT_RE.test(filename.trim()))
        || headContainsAscii(bytes, "[Content_Types].xml")) {
      return "ooxml";
    }
    return "zip";
  }
  const limit = Math.min(bytes.length, 1024);
  for (let i = 0; i + 5 <= limit; i++) {
    if (bytes[i] === 0x3c) break;
    if (bytes[i] === 0x25 && bytes[i + 1] === 0x50 && bytes[i + 2] === 0x44
        && bytes[i + 3] === 0x46 && bytes[i + 4] === 0x2d) {
      return "pdf";
    }
  }
  return "xml";
}

export function trustFiles(id) {
  return Array.from($(id).querySelectorAll('input[type="file"]'), (input) => Array.from(input.files));
}

export async function readTrust(
  groups,
  budget,
  anchors = [],
  intermediates = [],
  extraCrls = [],
  extraOcsp = [],
  extraIntermediates = [],
) {
  const hasExtra = extraCrls.length > 0 || extraOcsp.length > 0 || extraIntermediates.length > 0;
  if (anchors.length === 0 && intermediates.length === 0 && !hasExtra && groups.every((files) => files.length === 0)) return undefined;
  if (anchors.length + groups[0].length === 0) throw new Error("信頼設定には信頼アンカーが必要です。");
  const result = [];
  for (const [index, files] of groups.entries()) {
    const presetItems = index === 0 ? anchors : index === 1 ? intermediates : [];
    const group = presetItems.map((entry) => fromBase64(entry.der));
    const extraRaw = index === 1 ? extraIntermediates : index === 2 ? extraCrls : index === 3 ? extraOcsp : [];
    for (const raw of extraRaw) group.push(raw.slice());
    if (files.length + group.length > 32) throw new Error("信頼設定のファイルは各項目32件までです。");
    for (const der of group) budget.remaining -= der.length;
    for (const file of files) {
      const limit = Math.min(TRUST_INPUT_SIZES[index], budget.remaining);
      if (!file.size || file.size > limit * 2 + 256) {
        throw new Error(`「${file.name}」は信頼設定のサイズ上限を超えています。`);
      }
      let bytes = new Uint8Array(await file.arrayBuffer());
      if (new TextDecoder().decode(bytes.subarray(0, 11)) === "-----BEGIN ") {
        const pem = new TextDecoder().decode(bytes).trim();
        const start = `-----BEGIN ${TRUST_PEM_LABELS[index]}-----`;
        const end = `-----END ${TRUST_PEM_LABELS[index]}-----`;
        if (!pem.startsWith(start) || !pem.endsWith(end)) {
          throw new Error(`「${file.name}」のPEM形式は ${TRUST_PEM_LABELS[index]} が必要です。`);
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

export function activeTrustPresets(publicTrust) {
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

export function activeTsaTrustPresets(publicTrust) {
  const active = [];
  for (const preset of publicTrust.tsa_presets ?? []) {
    if ($(`use-tsa-preset-${preset.id}`)?.checked) {
      active.push(preset);
    }
  }
  return active;
}

export function appendPresetCertItem(anchor, suffix = "") {
  const item = element("li", `${anchor.label}${suffix}`);
  for (const [label, url] of [["証明書", anchor.source], ["公表フィンガープリント", anchor.fingerprint_source]]) {
    let parsed;
    try {
      parsed = new URL(url);
    } catch {
      continue;
    }
    if (parsed.protocol !== "https:" && parsed.protocol !== "http:") continue;
    const link = element("a", label);
    link.href = parsed.href;
    link.rel = "noopener noreferrer";
    link.target = "_blank";
    item.append(link);
  }
  item.append(element("code", anchor.sha256));
  $("preset-anchors").append(item);
}

export function updateTrustSummary(publicTrust) {
  const active = activeTrustPresets(publicTrust);
  $("trust-summary").textContent = active.length ? active.map((p) => p.label).join("・") : "手動入力";
}

export function renderTrustPresets(publicTrust, onPresetChange) {
  $("preset-anchors")?.replaceChildren();
  $("optional-preset-toggles")?.replaceChildren();
  $("tsa-preset-toggles")?.replaceChildren();
  for (const anchor of publicTrust.anchors ?? []) appendPresetCertItem(anchor);
  for (const intermediate of publicTrust.intermediates ?? []) appendPresetCertItem(intermediate, "（中間CA）");

  for (const preset of publicTrust.optional_presets ?? []) {
    const toggle = element("label", null, "preset-toggle");
    const checkbox = element("input");
    checkbox.id = `use-preset-${preset.id}`;
    checkbox.type = "checkbox";
    checkbox.checked = false;
    checkbox.addEventListener("change", () => {
      updateTrustSummary(publicTrust);
      onPresetChange();
    });
    toggle.append(checkbox, `${preset.label}を使用`);
    $("optional-preset-toggles").append(toggle);
    for (const anchor of preset.anchors ?? []) appendPresetCertItem(anchor, `（${preset.label}）`);
    for (const intermediate of preset.intermediates ?? []) appendPresetCertItem(intermediate, `（${preset.label}・中間CA）`);
  }
  for (const preset of publicTrust.tsa_presets ?? []) {
    const toggle = element("label", null, "preset-toggle");
    const checkbox = element("input");
    checkbox.id = `use-tsa-preset-${preset.id}`;
    checkbox.type = "checkbox";
    checkbox.checked = false;
    checkbox.addEventListener("change", () => onPresetChange());
    toggle.append(checkbox, `${preset.label}を使用`);
    $("tsa-preset-toggles")?.append(toggle);
    for (const anchor of preset.anchors ?? []) appendPresetCertItem(anchor, `（TSA・${preset.label}）`);
    for (const intermediate of preset.intermediates ?? []) appendPresetCertItem(intermediate, `（TSA・${preset.label}・中間CA）`);
  }
  updateTrustSummary(publicTrust);
}

export function setupRevocationProxy({ isStrictCspMode, getCurrentFile, getLastResult, setEvidence, onVerify }) {
  const rawEndpoint = document.documentElement?.dataset?.revocationProxy?.trim();
  const box = $("revocation-proxy-box");
  const button = $("fetch-revocation-proxy");
  const statusEl = $("revocation-proxy-status");
  if (!rawEndpoint || !box || !button || !isStrictCspMode || typeof window === "undefined") return;
  let endpointUrl;
  try {
    endpointUrl = new URL(rawEndpoint, window.location.href);
  } catch {
    return;
  }
  // Enforce strict same-origin policy: never send document metadata to a third-party origin.
  if (endpointUrl.origin !== window.location.origin || !/^https?:$/.test(endpointUrl.protocol)) {
    return;
  }
  box.hidden = false;
  button.addEventListener("click", async () => {
    if (!getCurrentFile()) return;
    const lastResult = getLastResult();
    const signatures = lastResult?.kind === "zip"
      ? [
          ...(lastResult.report?.sources ?? []).flatMap((s) => s.signatures ?? []),
          ...(lastResult.report?.cms_sources ?? []),
        ]
      : (Array.isArray(lastResult?.report) ? lastResult.report : []);
    const certHashes = Array.from(new Set(
      signatures.flatMap((sig) => (sig.embedded_certificates ?? []).map((c) => c.sha256)).filter(Boolean),
    ));
    button.disabled = true;
    if (statusEl) {
      statusEl.textContent = "ポータルから失効情報（CRL/OCSP）を取得しています…";
      statusEl.hidden = false;
    }
    try {
      const response = await fetch(endpointUrl.href, {
        method: "POST",
        credentials: "same-origin",
        headers: { "Content-Type": "application/json", Accept: "application/json" },
        body: JSON.stringify({ certificates_sha256: certHashes }),
      });
      if (!response.ok) throw new Error(`HTTP ${response.status}`);
      const payload = await response.json();
      const decodeList = (items) => (Array.isArray(items) ? items.slice(0, 32) : [])
        .filter((item) => typeof item === "string" && item.length > 0)
        .map((item) => fromBase64(item));
      const crls = decodeList(payload.crls);
      const ocsp = decodeList(payload.ocsp_responses);
      setEvidence({ crls, ocsp });
      if (statusEl) {
        statusEl.textContent = `失効情報を取得しました（CRL ${crls.length} 件・OCSP ${ocsp.length} 件）。再検証します。`;
        statusEl.hidden = false;
      }
      onVerify();
    } catch (error) {
      if (statusEl) {
        statusEl.textContent = `失効情報の取得に失敗しました: ${error instanceof Error ? error.message : String(error)}`;
        statusEl.hidden = false;
      }
    } finally {
      button.disabled = !getCurrentFile();
    }
  });
}
