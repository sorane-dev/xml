// SPDX-License-Identifier: MIT OR Apache-2.0

/**
 * Embeddable Viewer SDK for safely hosting `sorane-xml` Strict-CSP Public Document Viewer
 * inside a sandboxed `<iframe>` via strict-origin `postMessage` (Protocol v1) or dedicated
 * `MessageChannel` with SHA-384 Blob & WASM attestation binding (Protocol v2).
 */

export const EMBED_PROTOCOL_VERSION = 1;
export const EMBED_PROTOCOL_V2 = 2;

export const EMBED_MESSAGES = Object.freeze({
  // Host -> Viewer
  CONNECT: "sorane:connect",
  LOAD: "sorane:load",
  SELECT_DOCUMENT: "sorane:select-document",
  DISARM: "sorane:disarm",
  EXPORT_HANDOFF: "sorane:export-handoff",
  EXPORT_RENDER: "sorane:export-render",
  SET_REDACTION: "sorane:set-redaction",
  PRINT: "sorane:print",
  // Viewer -> Host
  READY: "sorane:ready",
  CONNECTED: "sorane:connected",
  LOADED: "sorane:loaded",
  DISARMED: "sorane:disarmed",
  HANDOFF: "sorane:handoff",
  RENDER_EXPORTED: "sorane:render-exported",
  ERROR: "sorane:error",
});

function sdkBytesToBase64(bytes) {
  if (typeof Buffer !== "undefined") {
    return Buffer.from(bytes.buffer, bytes.byteOffset, bytes.byteLength).toString("base64");
  }
  let binary = "";
  const step = 0x8000;
  for (let i = 0; i < bytes.length; i += step) {
    binary += String.fromCharCode(...bytes.subarray(i, i + step));
  }
  return btoa(binary);
}

async function sdkComputeSha384Sri(bytes) {
  const subtle = globalThis.crypto?.subtle;
  if (!subtle) return undefined;
  const digest = new Uint8Array(await subtle.digest("SHA-384", bytes));
  return `sha384-${sdkBytesToBase64(digest)}`;
}

function createSessionNonce() {
  if (globalThis.crypto?.randomUUID) return globalThis.crypto.randomUUID();
  return `nonce-${Date.now()}-${Math.random().toString(16).slice(2)}`;
}

/**
 * Normalize and validate an explicit target origin (`https://...` or `http://localhost:...`).
 */
export function normalizeTargetOrigin(origin) {
  if (typeof origin !== "string" || !origin.trim() || origin.trim() === "*") {
    throw new Error("Embeddable Viewer SDK requires an explicit targetOrigin (wildcard '*' is forbidden).");
  }
  const parsed = new URL(origin);
  if (parsed.protocol !== "https:" && parsed.protocol !== "http:") {
    throw new Error(`Unsupported targetOrigin protocol: ${parsed.protocol}`);
  }
  return parsed.origin;
}

/**
 * Create a typed controller for an embedded `sorane-xml` viewer iframe.
 */
export function createEmbeddedViewer(
  iframe,
  {
    targetOrigin,
    timeoutMs = 30_000,
    expectedWasmSha384,
    onReady,
    onConnected,
    onLoaded,
    onDisarmed,
    onHandoff,
    onRenderExported,
    onError,
    eventTarget = typeof window !== "undefined" ? window : undefined,
  } = {},
) {
  if (!iframe || !iframe.contentWindow) {
    throw new Error("createEmbeddedViewer requires a mounted iframe with contentWindow.");
  }
  const origin = normalizeTargetOrigin(targetOrigin);
  let pinnedWasmSha384 = typeof expectedWasmSha384 === "string" && expectedWasmSha384.trim()
    ? expectedWasmSha384.trim()
    : undefined;
  let seq = 0;
  let destroyed = false;
  let activePort = null;
  let activeProtocol = EMBED_PROTOCOL_VERSION;
  let sessionNonce = null;
  const pending = new Map();

  function verifyAttestation(payload, expectedInputSha384) {
    const att = payload?.viewer_attestation;
    const requireAttestation = activeProtocol >= EMBED_PROTOCOL_V2 || Boolean(pinnedWasmSha384);
    if (!att || typeof att !== "object") {
      if (requireAttestation) {
        return "Missing required viewer_attestation in embedded viewer response";
      }
      return null;
    }
    if (pinnedWasmSha384 && (!att.wasm_sha384 || att.wasm_sha384 !== pinnedWasmSha384)) {
      return `Viewer attestation WASM SHA-384 mismatch (expected ${pinnedWasmSha384}, got ${String(att.wasm_sha384 ?? "missing")})`;
    }
    if (expectedInputSha384) {
      if (!att.input_sha384 && requireAttestation) {
        return `Missing required viewer attestation input_sha384 (expected ${expectedInputSha384})`;
      }
      if (att.input_sha384 && att.input_sha384 !== expectedInputSha384) {
        return `Viewer attestation input Blob SHA-384 mismatch (expected ${expectedInputSha384}, got ${att.input_sha384})`;
      }
    }
    if (sessionNonce && (!att.session_nonce || att.session_nonce !== sessionNonce)) {
      return "Viewer attestation session nonce mismatch or missing";
    }
    return null;
  }

  const ATTESTED_REPLY_TYPES = new Set([
    EMBED_MESSAGES.LOADED,
    EMBED_MESSAGES.DISARMED,
    EMBED_MESSAGES.HANDOFF,
    EMBED_MESSAGES.RENDER_EXPORTED,
  ]);

  function dispatchMessage(msg) {
    if (destroyed) return;
    if (!msg || typeof msg !== "object" || typeof msg.type !== "string") return;

    let handledPending = false;
    if (msg.requestId && pending.has(msg.requestId)) {
      handledPending = true;
      const entry = pending.get(msg.requestId);
      pending.delete(msg.requestId);
      clearTimeout(entry.timer);
      if (msg.type === EMBED_MESSAGES.ERROR) {
        entry.reject(new Error(msg.error || "Embedded viewer error"));
      } else if (entry.expectedType && msg.type !== entry.expectedType) {
        entry.reject(
          new Error(`Unexpected embedded viewer reply type '${msg.type}' (expected '${entry.expectedType}')`),
        );
        return;
      } else {
        const payload = msg.payload ?? msg;
        const attErr = msg.type === EMBED_MESSAGES.CONNECTED
          ? null
          : verifyAttestation(payload, entry.expectedInputSha384);
        if (attErr) {
          entry.reject(new Error(attErr));
          return;
        }
        entry.resolve(payload);
      }
    } else if (ATTESTED_REPLY_TYPES.has(msg.type)) {
      const payload = msg.payload ?? msg;
      const attErr = verifyAttestation(payload, undefined);
      if (attErr) {
        onError?.(attErr, payload);
        return;
      }
    }

    switch (msg.type) {
      case EMBED_MESSAGES.READY:
        onReady?.(msg.payload ?? {});
        break;
      case EMBED_MESSAGES.CONNECTED:
        onConnected?.(msg.payload ?? {});
        break;
      case EMBED_MESSAGES.LOADED:
        onLoaded?.(msg.payload ?? {});
        break;
      case EMBED_MESSAGES.DISARMED:
        onDisarmed?.(msg.payload ?? {});
        break;
      case EMBED_MESSAGES.HANDOFF:
        onHandoff?.(msg.payload ?? {});
        break;
      case EMBED_MESSAGES.RENDER_EXPORTED:
        onRenderExported?.(msg.payload ?? {});
        break;
      case EMBED_MESSAGES.ERROR:
        onError?.(msg.error || "Embedded viewer error", msg.payload);
        break;
      default:
        void handledPending;
        break;
    }
  }

  function handleWindowMessage(event) {
    if (destroyed) return;
    if (event.origin !== origin || event.source !== iframe.contentWindow) return;
    // Once Protocol v2 MessageChannel is active, reject non-handshake window.postMessage replies.
    if (activePort && event.data?.type !== EMBED_MESSAGES.READY) return;
    dispatchMessage(event.data);
  }

  eventTarget?.addEventListener("message", handleWindowMessage);

  function sendCommand(
    type,
    payload = {},
    { expectReply = false, expectedType, transfer = [], expectedInputSha384, forceWindow = false, protocolOverride } = {},
  ) {
    if (destroyed) {
      return Promise.reject(new Error("Embedded viewer controller has been destroyed."));
    }
    const requestId = `sorane-${++seq}`;
    const envelope = {
      protocol: protocolOverride ?? activeProtocol,
      type,
      requestId,
      payload,
    };
    const post = () => {
      if (!forceWindow && activePort) {
        activePort.postMessage(envelope, transfer);
      } else {
        iframe.contentWindow.postMessage(envelope, origin, transfer);
      }
    };
    if (!expectReply) {
      post();
      return Promise.resolve();
    }
    return new Promise((resolve, reject) => {
      const timer = setTimeout(() => {
        pending.delete(requestId);
        reject(new Error(`Embedded viewer command '${type}' timed out after ${timeoutMs}ms`));
      }, timeoutMs);
      pending.set(requestId, { resolve, reject, timer, expectedInputSha384, expectedType });
      post();
    });
  }

  return {
    origin,
    get protocol() {
      return activeProtocol;
    },
    /**
     * Upgrade the bridge to Protocol v2 using a dedicated `MessageChannel` bound to a fresh
     * `sessionNonce` and optional `expectedWasmSha384`.
     */
    async connectChannel(options = {}) {
      if (destroyed) {
        throw new Error("Embedded viewer controller has been destroyed.");
      }
      if (typeof MessageChannel === "undefined") {
        throw new Error("MessageChannel is unavailable in this environment.");
      }
      const expected = typeof options.expectedWasmSha384 === "string" && options.expectedWasmSha384.trim()
        ? options.expectedWasmSha384.trim()
        : pinnedWasmSha384;
      const nonce = createSessionNonce();
      const channel = new MessageChannel();
      channel.port1.onmessage = (portEvent) => dispatchMessage(portEvent.data);
      channel.port1.start?.();
      try {
        const res = await sendCommand(
          EMBED_MESSAGES.CONNECT,
          {
            sessionNonce: nonce,
            ...(expected ? { expected_wasm_sha384: expected } : {}),
          },
          {
            expectReply: true,
            expectedType: EMBED_MESSAGES.CONNECTED,
            transfer: [channel.port2],
            forceWindow: true,
            protocolOverride: EMBED_PROTOCOL_V2,
          },
        );
        if (res.sessionNonce !== nonce) {
          throw new Error("Embedded viewer connectChannel sessionNonce mismatch");
        }
        if (expected && (!res.wasm_sha384 || res.wasm_sha384 !== expected)) {
          throw new Error(`Embedded viewer WASM SHA-384 mismatch (expected ${expected}, got ${String(res.wasm_sha384 ?? "missing")})`);
        }
        if (activePort) {
          activePort.onmessage = null;
          activePort.close?.();
        }
        activePort = channel.port1;
        activeProtocol = EMBED_PROTOCOL_V2;
        sessionNonce = nonce;
        if (expected) {
          pinnedWasmSha384 = expected;
        }
        return res;
      } catch (err) {
        channel.port1.onmessage = null;
        channel.port1.close?.();
        throw err;
      }
    },
    /**
     * Load raw XML / ZIP / PDF bytes into the viewer using Transferable ArrayBuffer
     * with SHA-384 input digest binding.
     */
    async loadBytes(bytes, filename = "document.xml", options = {}) {
      const u8 = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
      const inputSha384 = await sdkComputeSha384Sri(u8);
      if (activeProtocol >= EMBED_PROTOCOL_V2 && !inputSha384) {
        throw new Error("SubtleCrypto is required for Protocol v2 input SHA-384 attestation");
      }
      const copy = new Uint8Array(u8.byteLength);
      copy.set(u8);
      return sendCommand(
        EMBED_MESSAGES.LOAD,
        {
          filename,
          buffer: copy.buffer,
          ...(inputSha384 ? { input_sha384: inputSha384 } : {}),
          ...(pinnedWasmSha384 ? { expected_wasm_sha384: pinnedWasmSha384 } : {}),
          options,
        },
        {
          expectReply: true,
          expectedType: EMBED_MESSAGES.LOADED,
          transfer: [copy.buffer],
          expectedInputSha384: inputSha384,
        },
      );
    },
    selectDocument(indexOrPath) {
      return sendCommand(EMBED_MESSAGES.SELECT_DOCUMENT, { target: indexOrPath });
    },
    disarm(profile = "gov_document") {
      return sendCommand(
        EMBED_MESSAGES.DISARM,
        { profile },
        { expectReply: true, expectedType: EMBED_MESSAGES.DISARMED },
      );
    },
    exportHandoff(options = {}) {
      return sendCommand(
        EMBED_MESSAGES.EXPORT_HANDOFF,
        options,
        { expectReply: true, expectedType: EMBED_MESSAGES.HANDOFF },
      );
    },
    exportRender(options = {}) {
      const normalized = {
        format: options.format || "strict-csp-html",
        include_envelope: options.include_envelope !== false,
        ...(options.show_track_changes !== undefined
          ? { show_track_changes: Boolean(options.show_track_changes) }
          : {}),
        ...(options.include_hidden_sheets !== undefined
          ? { include_hidden_sheets: Boolean(options.include_hidden_sheets) }
          : {}),
        ...(options.include_hidden_slides !== undefined
          ? { include_hidden_slides: Boolean(options.include_hidden_slides) }
          : {}),
      };
      return sendCommand(
        EMBED_MESSAGES.EXPORT_RENDER,
        normalized,
        { expectReply: true, expectedType: EMBED_MESSAGES.RENDER_EXPORTED },
      );
    },
    setRedaction(enabled) {
      return sendCommand(EMBED_MESSAGES.SET_REDACTION, { enabled: Boolean(enabled) });
    },
    print() {
      return sendCommand(EMBED_MESSAGES.PRINT, {});
    },
    destroy() {
      destroyed = true;
      eventTarget?.removeEventListener("message", handleWindowMessage);
      if (activePort) {
        activePort.onmessage = null;
        activePort.close?.();
        activePort = null;
      }
      for (const [, entry] of pending) {
        clearTimeout(entry.timer);
        entry.reject(new Error("Embedded viewer controller destroyed"));
      }
      pending.clear();
    },
  };
}
