// SPDX-License-Identifier: MIT OR Apache-2.0

function fromBase64(text) {
  return typeof Uint8Array.fromBase64 === "function"
    ? Uint8Array.fromBase64(text)
    : Uint8Array.from(atob(text), (char) => char.charCodeAt(0));
}

function errorText(error) {
  return error instanceof Error ? error.message : String(error);
}

function preview(bytes, kind) {
  if (kind === "pdf") return null;
  return JSON.parse(wasm_bindgen.preview_local_document_json(bytes, kind));
}

function auditSecurity(bytes, kind) {
  if (kind === "pdf" || typeof wasm_bindgen.audit_xml_security_json !== "function") return null;
  return JSON.parse(wasm_bindgen.audit_xml_security_json(bytes));
}

let engineReady;
function ensureEngine() {
  if (!engineReady) {
    if (typeof wasm_bindgen !== "function") {
      importScripts("./sorane_xml.js");
    }
    const source = typeof embeddedWasm === "string"
      ? fromBase64(embeddedWasm)
      : "./sorane_xml_bg.wasm";
    engineReady = wasm_bindgen({ module_or_path: source });
  }
  return engineReady;
}

const MAX_XML_SIGNATURE_BYTES = 16 * 1024 * 1024;

self.onmessage = async ({ data }) => {
  const {
    mode,
    bytes,
    kind,
    profile,
    signer,
    tsa,
    time,
    requireRevocation,
    trustError,
    usesPublicTrust,
    activePresets,
    previewNeeded,
  } = data;
  try {
    await ensureEngine();
    if (mode === "extract_entry") {
      try {
        if (typeof wasm_bindgen.extract_local_zip_entry_bytes !== "function") {
          throw new Error("このビルドにはZIP添付ファイル抽出機能が含まれていません。");
        }
        const extracted = wasm_bindgen.extract_local_zip_entry_bytes(bytes, data.entryPath);
        const copy = new Uint8Array(extracted);
        self.postMessage({ mode: "extract_entry", entryPath: data.entryPath, bytes: copy }, [copy.buffer]);
      } catch (error) {
        self.postMessage({ mode: "extract_entry", entryPath: data.entryPath, extractError: errorText(error) });
      }
      return;
    }
    if (mode === "disarm") {
      try {
        if (typeof wasm_bindgen.disarm_local_document_json !== "function") {
          throw new Error("このビルドには無害化（CDR）エンジンが含まれていません。");
        }
        const disarm = JSON.parse(
          wasm_bindgen.disarm_local_document_json(bytes, kind, profile || "gov_document"),
        );
        self.postMessage({ mode: "disarm", disarm });
      } catch (error) {
        self.postMessage({ mode: "disarm", disarmError: errorText(error) });
      }
      return;
    }
    const result = { kind, usesPublicTrust, activePresets };
    try {
      result.securityAudit = auditSecurity(bytes, kind);
    } catch (error) {
      result.auditError = errorText(error);
    }
    try {
      if (trustError) throw new Error(trustError);
      if (kind === "xml" && bytes.length > MAX_XML_SIGNATURE_BYTES) {
        result.verificationSkipped = "16 MiB を超える XML のため署名検証を省略しました（プレビューのみ表示）。";
      } else {
        result.report = JSON.parse(wasm_bindgen.verify_local_document_json(
          bytes, kind, signer, tsa, BigInt(time), requireRevocation,
        ));
      }
    } catch (error) {
      result.verificationError = errorText(error);
    }
    try {
      if (previewNeeded) result.preview = preview(bytes, kind);
    } catch (error) {
      result.previewError = errorText(error);
    }
    self.postMessage(result);
  } catch (error) {
    self.postMessage({ mode, fatalError: errorText(error) });
  }
};
