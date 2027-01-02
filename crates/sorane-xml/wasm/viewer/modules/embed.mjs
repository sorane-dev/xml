// SPDX-License-Identifier: MIT OR Apache-2.0

/**
 * Viewer-side strict-origin `postMessage` & Protocol v2 `MessageChannel` bridge for Embeddable Viewer SDK.
 * Remains completely inactive unless `data-embed-parent-origin` is explicitly pinned at build time.
 *
 * Protocol v1: strict-origin `window.postMessage` (fully preserved for backward compatibility).
 * Protocol v2: dedicated `MessageChannel` (`sorane:connect` -> `sorane:connected`), `sessionNonce`
 * binding, `expected_wasm_sha384` enforcement, incoming `input_sha384` verification, and
 * `viewer_attestation` metadata attached to `sorane:loaded` / `sorane:disarmed` / `sorane:handoff`.
 */

export function setupEmbedBridge({
  isStrictCspMode,
  onLoadFile,
  onSelectDocument,
  onDisarm,
  onExportHandoff,
  onExportRender,
  onSetRedaction,
  onPrint,
} = {}) {
  const rawOrigin = document.documentElement?.dataset?.embedParentOrigin?.trim();
  if (!rawOrigin || !isStrictCspMode || typeof window === "undefined" || window.parent === window) {
    return { enabled: false, emitLoaded() {}, emitDisarmed() {}, emitError() {} };
  }
  let allowedOrigin;
  try {
    const parsed = new URL(rawOrigin);
    if (parsed.protocol !== "https:" && parsed.protocol !== "http:") {
      return { enabled: false, emitLoaded() {}, emitDisarmed() {}, emitError() {} };
    }
    allowedOrigin = parsed.origin;
  } catch {
    return { enabled: false, emitLoaded() {}, emitDisarmed() {}, emitError() {} };
  }

  const wasmSha384 = document.documentElement?.dataset?.wasmIntegrity?.trim() || "";
  const publicTrustSha384 = document.documentElement?.dataset?.publicTrustIntegrity?.trim() || "";

  let activePort = null;
  let activeProtocol = 1;
  let activeSessionNonce = null;
  let pendingLoadRequestId = null;
  let pendingLoadInputSha384 = null;

  function toBase64(bytes) {
    let binary = "";
    const step = 0x8000;
    for (let i = 0; i < bytes.length; i += step) {
      binary += String.fromCharCode(...bytes.subarray(i, i + step));
    }
    return btoa(binary);
  }

  async function computeSha384Sri(bytes) {
    const subtle = globalThis.crypto?.subtle;
    if (!subtle) return null;
    const digest = new Uint8Array(await subtle.digest("SHA-384", bytes));
    return `sha384-${toBase64(digest)}`;
  }

  function buildAttestation(extra = {}) {
    return {
      protocol: activeProtocol,
      mode: "strict-csp",
      wasm_sha384: wasmSha384 || null,
      public_trust_sha384: publicTrustSha384 || null,
      ...(activeSessionNonce ? { session_nonce: activeSessionNonce } : {}),
      ...extra,
    };
  }

  function attachAttestation(payload, extra = {}) {
    if (!payload || typeof payload !== "object" || Array.isArray(payload)) {
      return payload;
    }
    return {
      ...payload,
      viewer_attestation: buildAttestation(extra),
    };
  }

  function postToHost(type, payload, requestId = undefined, error = undefined, forceWindow = false, transfer = []) {
    const msg = { protocol: forceWindow ? 1 : activeProtocol, type, payload };
    if (requestId) msg.requestId = requestId;
    if (error) msg.error = error;
    if (!forceWindow && activePort) {
      activePort.postMessage(msg, transfer);
    } else {
      window.parent.postMessage(msg, allowedOrigin, transfer);
    }
  }

  async function handleCommand(msg, ports = [], isFromPort = false) {
    if (!msg || typeof msg !== "object" || (msg.protocol !== 1 && msg.protocol !== 2) || typeof msg.type !== "string") {
      return;
    }
    // Once a dedicated Protocol v2 MessageChannel is established, ignore window.postMessage
    // commands so the channel cannot be silently hijacked or rebound.
    if (activePort && !isFromPort) {
      return;
    }
    const reqId = typeof msg.requestId === "string" ? msg.requestId : undefined;
    try {
      switch (msg.type) {
        case "sorane:connect": {
          if (activePort || isFromPort) {
            postToHost("sorane:error", null, reqId, "Protocol v2 channel is already established");
            return;
          }
          const port = ports[0];
          if (!port || typeof port.postMessage !== "function") {
            postToHost("sorane:error", null, reqId, "Missing MessagePort for sorane:connect", true);
            return;
          }
          const expectedWasm = typeof msg.payload?.expected_wasm_sha384 === "string"
            ? msg.payload.expected_wasm_sha384.trim()
            : "";
          if (expectedWasm && (!wasmSha384 || expectedWasm !== wasmSha384)) {
            postToHost(
              "sorane:error",
              null,
              reqId,
              `WASM SHA-384 mismatch (expected ${expectedWasm}, viewer has ${wasmSha384 || "none"})`,
              true,
            );
            return;
          }
          const nonce = typeof msg.payload?.sessionNonce === "string" && msg.payload.sessionNonce.trim()
            ? msg.payload.sessionNonce.trim()
            : null;
          activePort = port;
          activeProtocol = 2;
          activeSessionNonce = nonce;
          activePort.onmessage = (portEvent) => {
            void handleCommand(portEvent.data, portEvent.ports ? [...portEvent.ports] : [], true);
          };
          activePort.start?.();
          postToHost(
            "sorane:connected",
            {
              protocol: 2,
              mode: "strict-csp",
              sessionNonce: nonce,
              wasm_sha384: wasmSha384 || null,
              public_trust_sha384: publicTrustSha384 || null,
            },
            reqId,
          );
          break;
        }
        case "sorane:load": {
          const buf = msg.payload?.buffer;
          if (!(buf instanceof ArrayBuffer)) {
            postToHost("sorane:error", null, reqId, "Missing ArrayBuffer payload for sorane:load");
            return;
          }
          const expectedWasm = typeof msg.payload?.expected_wasm_sha384 === "string"
            ? msg.payload.expected_wasm_sha384.trim()
            : "";
          if (expectedWasm && (!wasmSha384 || expectedWasm !== wasmSha384)) {
            postToHost(
              "sorane:error",
              null,
              reqId,
              `WASM SHA-384 mismatch (expected ${expectedWasm}, viewer has ${wasmSha384 || "none"})`,
            );
            return;
          }
          const bytes = new Uint8Array(buf);
          const actualInputSha384 = await computeSha384Sri(bytes);
          if (activeProtocol >= 2 && !actualInputSha384) {
            postToHost(
              "sorane:error",
              null,
              reqId,
              "SubtleCrypto is required to attest input Blob SHA-384 in Protocol v2",
            );
            return;
          }
          const expectedInputSha384 = typeof msg.payload?.input_sha384 === "string"
            ? msg.payload.input_sha384.trim()
            : "";
          if (expectedInputSha384 && (!actualInputSha384 || expectedInputSha384 !== actualInputSha384)) {
            postToHost(
              "sorane:error",
              null,
              reqId,
              `Input Blob SHA-384 mismatch (expected ${expectedInputSha384}, got ${actualInputSha384 || "unavailable"})`,
            );
            return;
          }
          const filename = typeof msg.payload?.filename === "string" && msg.payload.filename.trim()
            ? msg.payload.filename.trim()
            : "document.xml";
          pendingLoadRequestId = reqId ?? null;
          pendingLoadInputSha384 = actualInputSha384;
          if (typeof msg.payload?.options?.redaction === "boolean") {
            onSetRedaction?.(msg.payload.options.redaction);
          }
          const file = new File([buf], filename);
          onLoadFile?.(file);
          break;
        }
        case "sorane:select-document":
          onSelectDocument?.(msg.payload?.target);
          break;
        case "sorane:disarm": {
          const result = await onDisarm?.(msg.payload?.profile || "gov_document");
          postToHost("sorane:disarmed", attachAttestation(result), reqId);
          break;
        }
        case "sorane:export-handoff": {
          const handoff = await onExportHandoff?.(msg.payload || {});
          postToHost("sorane:handoff", attachAttestation(handoff), reqId);
          break;
        }
        case "sorane:export-render": {
          if (typeof onExportRender !== "function") {
            postToHost("sorane:error", null, reqId, "Render export is not enabled in this viewer build");
            break;
          }
          const exported = await onExportRender(msg.payload || {});
          const transfer = exported?.payload instanceof ArrayBuffer ? [exported.payload] : [];
          postToHost("sorane:render-exported", attachAttestation(exported), reqId, undefined, false, transfer);
          break;
        }
        case "sorane:set-redaction":
          onSetRedaction?.(Boolean(msg.payload?.enabled));
          break;
        case "sorane:print":
          onPrint?.();
          break;
        default:
          break;
      }
    } catch (err) {
      postToHost("sorane:error", null, reqId, err instanceof Error ? err.message : String(err));
    }
  }

  window.addEventListener("message", (event) => {
    if (event.origin !== allowedOrigin || event.source !== window.parent) return;
    void handleCommand(event.data, event.ports ? [...event.ports] : [], false);
  });

  postToHost(
    "sorane:ready",
    {
      protocol: 1,
      supported_protocols: [1, 2],
      mode: "strict-csp",
      wasm_sha384: wasmSha384 || null,
      public_trust_sha384: publicTrustSha384 || null,
    },
    undefined,
    undefined,
    true,
  );

  return {
    enabled: true,
    emitLoaded(payload) {
      const reqId = pendingLoadRequestId ?? undefined;
      const inputSha384 = pendingLoadInputSha384;
      pendingLoadRequestId = null;
      pendingLoadInputSha384 = null;
      postToHost(
        "sorane:loaded",
        attachAttestation(payload, inputSha384 ? { input_sha384: inputSha384 } : {}),
        reqId,
      );
    },
    emitDisarmed(payload) {
      postToHost("sorane:disarmed", attachAttestation(payload));
    },
    emitError(error) {
      const reqId = pendingLoadRequestId ?? undefined;
      pendingLoadRequestId = null;
      pendingLoadInputSha384 = null;
      postToHost("sorane:error", null, reqId, String(error));
    },
  };
}
