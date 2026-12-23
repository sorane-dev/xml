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

self.onmessage = async ({ data }) => {
  const { bytes, kind, signer, tsa, time, requireRevocation, trustError, usesPublicTrust, activePresets, previewNeeded } = data;
  try {
    await wasm_bindgen({ module_or_path: fromBase64(embeddedWasm) });
    const result = { kind, usesPublicTrust, activePresets };
    try {
      if (trustError) throw new Error(trustError);
      if (kind === "xml" && bytes.length > 4 * 1024 * 1024) {
        result.verificationSkipped = "4 MiB を超える XML のため署名検証を省略しました（プレビューのみ表示）。";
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
    self.postMessage({ fatalError: errorText(error) });
  }
};
