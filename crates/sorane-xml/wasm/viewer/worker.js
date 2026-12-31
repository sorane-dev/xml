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
  return JSON.parse(wasm_bindgen.preview_local_document_json(bytes, kind));
}

function auditSecurity(bytes, kind, filename) {
  if (kind === "ooxml" && typeof wasm_bindgen.audit_ooxml_json === "function") {
    return JSON.parse(wasm_bindgen.audit_ooxml_json(bytes, filename || undefined));
  }
  if (kind === "pdf" && typeof wasm_bindgen.audit_pdf_security_json === "function") {
    return JSON.parse(wasm_bindgen.audit_pdf_security_json(bytes));
  }
  if (typeof wasm_bindgen.audit_xml_security_json !== "function") return null;
  return JSON.parse(wasm_bindgen.audit_xml_security_json(bytes));
}

const SHA384_SRI_RE = /^sha384-[A-Za-z0-9+/]{64}$/;

function bytesToBase64Worker(bytes) {
  let binary = "";
  const step = 0x8000;
  for (let i = 0; i < bytes.length; i += step) {
    binary += String.fromCharCode(...bytes.subarray(i, i + step));
  }
  return btoa(binary);
}

async function fetchVerifiedWasmModule(expectedSri) {
  if (typeof expectedSri !== "string" || !SHA384_SRI_RE.test(expectedSri)) {
    throw new Error("Missing or invalid SHA-384 integrity pin for sorane_xml_bg.wasm");
  }
  const subtle = self.crypto?.subtle;
  if (!subtle) {
    throw new Error("SubtleCrypto is required to verify WebAssembly integrity");
  }
  const response = await fetch("./sorane_xml_bg.wasm", {
    integrity: expectedSri,
    mode: "same-origin",
    credentials: "same-origin",
    redirect: "error",
  });
  if (!response.ok) {
    throw new Error(`Failed to fetch sorane_xml_bg.wasm (HTTP ${response.status})`);
  }
  const bytes = new Uint8Array(await response.arrayBuffer());
  const digest = new Uint8Array(await subtle.digest("SHA-384", bytes));
  const actual = `sha384-${bytesToBase64Worker(digest)}`;
  if (actual !== expectedSri) {
    throw new Error(`sorane_xml_bg.wasm SHA-384 mismatch (expected ${expectedSri}, got ${actual})`);
  }
  return WebAssembly.compile(bytes);
}

let engineReady;
let pinnedWasmIntegrity = null;
function ensureEngine(wasmIntegrity) {
  if (typeof embeddedWasm !== "string" && pinnedWasmIntegrity && wasmIntegrity && wasmIntegrity !== pinnedWasmIntegrity) {
    return Promise.reject(new Error("Conflicting wasmIntegrity digest passed to engine worker"));
  }
  if (!engineReady) {
    if (typeof wasm_bindgen !== "function") {
      importScripts("./sorane_xml.js");
    }
    if (typeof embeddedWasm === "string") {
      engineReady = wasm_bindgen({ module_or_path: fromBase64(embeddedWasm) });
    } else {
      pinnedWasmIntegrity = wasmIntegrity ?? null;
      engineReady = fetchVerifiedWasmModule(wasmIntegrity)
        .then((module) => wasm_bindgen({ module_or_path: module }))
        .catch((err) => {
          engineReady = undefined;
          pinnedWasmIntegrity = null;
          throw err;
        });
    }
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
    sampleTrustLabel,
    previewNeeded,
    wasmIntegrity,
  } = data;
  try {
    await ensureEngine(wasmIntegrity);
    if (mode === "extract_entry") {
      try {
        let extracted;
        if (data.source === "pdf") {
          if (typeof wasm_bindgen.extract_local_pdf_embedded_bytes !== "function") {
            throw new Error("このビルドにはPDF埋込ファイル抽出機能が含まれていません。");
          }
          extracted = wasm_bindgen.extract_local_pdf_embedded_bytes(bytes, data.entryPath);
        } else {
          if (typeof wasm_bindgen.extract_local_zip_entry_bytes !== "function") {
            throw new Error("このビルドにはZIP添付ファイル抽出機能が含まれていません。");
          }
          extracted = wasm_bindgen.extract_local_zip_entry_bytes(bytes, data.entryPath);
        }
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
    if (mode === "plateau_3d_scene" || mode === "scene_3d") {
      try {
        let rawJson;
        if (typeof wasm_bindgen.inspect_3d_scene_json === "function") {
          rawJson = wasm_bindgen.inspect_3d_scene_json(bytes);
        } else if (typeof wasm_bindgen.inspect_plateau_3d_scene_json === "function") {
          rawJson = wasm_bindgen.inspect_plateau_3d_scene_json(bytes);
        } else {
          throw new Error("このビルドには 3D シーン解析機能が含まれていません。");
        }
        const scene = JSON.parse(rawJson);
        self.postMessage({ mode, scene });
      } catch (error) {
        self.postMessage({ mode, plateauError: errorText(error) });
      }
      return;
    }
    if (mode === "plateau_export" || mode === "export_3d") {
      try {
        const format = data.exportFormat;
        if (format === "svg") {
          if (typeof wasm_bindgen.render_plateau_isometric_svg !== "function") {
            throw new Error("このビルドには PLATEAU 3D SVG 出力機能が含まれていません。");
          }
          const text = wasm_bindgen.render_plateau_isometric_svg(
            bytes,
            data.options ? JSON.stringify(data.options) : undefined,
          );
          self.postMessage({ mode, exportFormat: "svg", text });
        } else if (format === "geojson") {
          if (typeof wasm_bindgen.export_plateau_geojson !== "function") {
            throw new Error("このビルドには PLATEAU GeoJSON 出力機能が含まれていません。");
          }
          const text = wasm_bindgen.export_plateau_geojson(bytes);
          self.postMessage({ mode, exportFormat: "geojson", text });
        } else if (format === "obj") {
          const fn = wasm_bindgen.export_3d_obj || wasm_bindgen.export_plateau_obj;
          if (typeof fn !== "function") {
            throw new Error("このビルドには 3D OBJ 出力機能が含まれていません。");
          }
          const text = fn(bytes);
          self.postMessage({ mode, exportFormat: "obj", text });
        } else if (format === "glb") {
          const fn = wasm_bindgen.export_3d_glb || wasm_bindgen.export_plateau_glb;
          if (typeof fn !== "function") {
            throw new Error("このビルドには 3D GLB 出力機能が含まれていません。");
          }
          const raw = fn(bytes, data.options?.color_mode || undefined);
          const copy = new Uint8Array(raw);
          self.postMessage({ mode, exportFormat: "glb", bytes: copy }, [copy.buffer]);
        } else {
          throw new Error(`未対応の 3D 出力形式です: ${format}`);
        }
      } catch (error) {
        self.postMessage({ mode, exportError: errorText(error) });
      }
      return;
    }
    if (mode === "preview_pdf") {
      try {
        const pdfPreview = preview(bytes, "pdf");
        self.postMessage({ mode, preview: pdfPreview });
      } catch (error) {
        self.postMessage({ mode, previewError: errorText(error) });
      }
      return;
    }
    if (mode === "preview_ooxml") {
      try {
        const ooxmlPreview = preview(bytes, "ooxml");
        self.postMessage({ mode, preview: ooxmlPreview });
      } catch (error) {
        self.postMessage({ mode, previewError: errorText(error) });
      }
      return;
    }
    if (mode === "render_pdf_page") {
      try {
        if (typeof wasm_bindgen.render_pdf_page_svg !== "function") {
          throw new Error("このビルドには PDF ページ描画機能が含まれていません。");
        }
        const pageNumber = Number(data.pageNumber) || 1;
        const svg = wasm_bindgen.render_pdf_page_svg(bytes, pageNumber);
        self.postMessage({ mode, pageNumber, svg });
      } catch (error) {
        self.postMessage({ mode, pageNumber: data.pageNumber, renderError: errorText(error) });
      }
      return;
    }
    if (mode === "export_render") {
      try {
        const format = data.format || "strict-csp-html";
        if (kind !== "ooxml") {
          throw new Error("export_render は現在 OOXML (.docx/.xlsx/.pptx) 添付ファイルに対応しています。");
        }
        let parsed;
        let payloadText;
        if (format === "strict-csp-svg") {
          if (typeof wasm_bindgen.render_pptx_slides_svg_json !== "function") {
            throw new Error("このビルドには PPTX SVG レンダリング機能が含まれていません。");
          }
          parsed = JSON.parse(wasm_bindgen.render_pptx_slides_svg_json(bytes));
          payloadText = parsed.combined_svg;
        } else if (format === "ir-json") {
          if (typeof wasm_bindgen.render_ooxml_ir_json !== "function") {
            throw new Error("このビルドには OOXML IR JSON 出力機能が含まれていません。");
          }
          parsed = JSON.parse(wasm_bindgen.render_ooxml_ir_json(bytes));
          payloadText = parsed.ir_json;
        } else {
          if (typeof wasm_bindgen.render_ooxml_html_json !== "function") {
            throw new Error("このビルドには OOXML HTML レンダリング機能が含まれていません。");
          }
          parsed = JSON.parse(wasm_bindgen.render_ooxml_html_json(bytes));
          payloadText = parsed.document_html;
        }
        const encoded = new TextEncoder().encode(payloadText);
        self.postMessage(
          { mode: "export_render", envelope: parsed.envelope, bytes: encoded },
          [encoded.buffer],
        );
      } catch (error) {
        self.postMessage({ mode: "export_render", renderExportError: errorText(error) });
      }
      return;
    }
    const result = { kind, usesPublicTrust, activePresets, sampleTrustLabel };
    try {
      result.securityAudit = auditSecurity(bytes, kind, data.fileName);
    } catch (error) {
      result.auditError = errorText(error);
    }
    try {
      if (trustError) throw new Error(trustError);
      if (kind === "ooxml") {
        result.verificationSkipped = "OOXML 添付ファイルのため電子署名検証は対象外です（セキュリティ監査・Strict-CSP プレビューを実行しました）。";
      } else if (kind === "xml" && bytes.length > MAX_XML_SIGNATURE_BYTES) {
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
