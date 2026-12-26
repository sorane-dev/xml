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
    if (mode === "diff") {
      try {
        if (typeof wasm_bindgen.diff_xml_json !== "function") {
          throw new Error("このビルドにはセマンティック XML Diff 機能が含まれていません。");
        }
        const diff = JSON.parse(wasm_bindgen.diff_xml_json(data.beforeBytes, data.afterBytes));
        self.postMessage({ mode: "diff", diff });
      } catch (error) {
        self.postMessage({ mode: "diff", diffError: errorText(error) });
      }
      return;
    }
    if (mode === "render_with_xsl") {
      try {
        let rendered;
        if (data.artifactKind === "xml_view") {
          if (typeof wasm_bindgen.inspect_xml_with_views_html !== "function") {
            throw new Error("このビルドにはカスタム xml_view レンダリング機能が含まれていません。");
          }
          const viewsJson = new TextDecoder("utf-8").decode(data.artifactBytes);
          const html = wasm_bindgen.inspect_xml_with_views_html(bytes, viewsJson);
          rendered = { html, structured: true, rendered_via_xslt: false };
        } else {
          if (typeof wasm_bindgen.render_xml_with_xsl_json !== "function") {
            throw new Error("このビルドには XSLT レンダリング機能が含まれていません。");
          }
          const out = JSON.parse(wasm_bindgen.render_xml_with_xsl_json(bytes, data.artifactBytes));
          rendered = { ...out, structured: !out.rendered_via_xslt };
        }
        self.postMessage({ mode: "render_with_xsl", rendered });
      } catch (error) {
        self.postMessage({ mode: "render_with_xsl", renderError: errorText(error) });
      }
      return;
    }
    if (mode === "ltv_request") {
      try {
        if (typeof wasm_bindgen.build_ltv_upgrade_request_json !== "function") {
          throw new Error("このビルドには LTV 要求生成機能が含まれていません。");
        }
        const ltvRequest = JSON.parse(wasm_bindgen.build_ltv_upgrade_request_json(bytes));
        self.postMessage({ mode: "ltv_request", ltvRequest });
      } catch (error) {
        self.postMessage({ mode: "ltv_request", ltvError: errorText(error) });
      }
      return;
    }
    if (mode === "redact_document") {
      try {
        if (typeof wasm_bindgen.redact_document_json !== "function") {
          throw new Error("このビルドには PII 仮名化機能が含まれていません。");
        }
        const redacted = JSON.parse(
          wasm_bindgen.redact_document_json(bytes, data.redactionMode || "mask"),
        );
        self.postMessage({ mode: "redact_document", redacted });
      } catch (error) {
        self.postMessage({ mode: "redact_document", redactError: errorText(error) });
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
