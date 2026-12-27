// SPDX-License-Identifier: MIT OR Apache-2.0

/**
 * Embeddable Viewer SDK for safely hosting `sorane-xml` Strict-CSP Public Document Viewer
 * inside a sandboxed `<iframe>` via strict-origin `postMessage`.
 */

export const EMBED_PROTOCOL_VERSION = 1;

export const EMBED_MESSAGES = Object.freeze({
  // Host -> Viewer
  LOAD: "sorane:load",
  SELECT_DOCUMENT: "sorane:select-document",
  DISARM: "sorane:disarm",
  EXPORT_HANDOFF: "sorane:export-handoff",
  SET_REDACTION: "sorane:set-redaction",
  PRINT: "sorane:print",
  // Viewer -> Host
  READY: "sorane:ready",
  LOADED: "sorane:loaded",
  DISARMED: "sorane:disarmed",
  HANDOFF: "sorane:handoff",
  ERROR: "sorane:error",
});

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
    onReady,
    onLoaded,
    onDisarmed,
    onHandoff,
    onError,
    eventTarget = typeof window !== "undefined" ? window : undefined,
  } = {},
) {
  if (!iframe || !iframe.contentWindow) {
    throw new Error("createEmbeddedViewer requires a mounted iframe with contentWindow.");
  }
  const origin = normalizeTargetOrigin(targetOrigin);
  let seq = 0;
  let destroyed = false;
  const pending = new Map();

  function handleMessage(event) {
    if (destroyed) return;
    if (event.origin !== origin || event.source !== iframe.contentWindow) return;
    const msg = event.data;
    if (!msg || typeof msg !== "object" || typeof msg.type !== "string") return;

    if (msg.requestId && pending.has(msg.requestId)) {
      const entry = pending.get(msg.requestId);
      pending.delete(msg.requestId);
      clearTimeout(entry.timer);
      if (msg.type === EMBED_MESSAGES.ERROR) {
        entry.reject(new Error(msg.error || "Embedded viewer error"));
      } else {
        entry.resolve(msg.payload ?? msg);
      }
    }

    switch (msg.type) {
      case EMBED_MESSAGES.READY:
        onReady?.(msg.payload ?? {});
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
      case EMBED_MESSAGES.ERROR:
        onError?.(msg.error || "Embedded viewer error", msg.payload);
        break;
      default:
        break;
    }
  }

  eventTarget?.addEventListener("message", handleMessage);

  function sendCommand(type, payload = {}, { expectReply = false, transfer = [] } = {}) {
    if (destroyed) {
      return Promise.reject(new Error("Embedded viewer controller has been destroyed."));
    }
    const requestId = `sorane-${++seq}`;
    const envelope = {
      protocol: EMBED_PROTOCOL_VERSION,
      type,
      requestId,
      payload,
    };
    if (!expectReply) {
      iframe.contentWindow.postMessage(envelope, origin, transfer);
      return Promise.resolve();
    }
    return new Promise((resolve, reject) => {
      const timer = setTimeout(() => {
        pending.delete(requestId);
        reject(new Error(`Embedded viewer command '${type}' timed out after ${timeoutMs}ms`));
      }, timeoutMs);
      pending.set(requestId, { resolve, reject, timer });
      iframe.contentWindow.postMessage(envelope, origin, transfer);
    });
  }

  return {
    origin,
    /**
     * Load raw XML / ZIP / PDF bytes into the viewer using Transferable ArrayBuffer.
     */
    loadBytes(bytes, filename = "document.xml", options = {}) {
      const u8 = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
      const copy = new Uint8Array(u8.byteLength);
      copy.set(u8);
      return sendCommand(
        EMBED_MESSAGES.LOAD,
        { filename, buffer: copy.buffer, options },
        { expectReply: true, transfer: [copy.buffer] },
      );
    },
    selectDocument(indexOrPath) {
      return sendCommand(EMBED_MESSAGES.SELECT_DOCUMENT, { target: indexOrPath });
    },
    disarm(profile = "gov_document") {
      return sendCommand(EMBED_MESSAGES.DISARM, { profile }, { expectReply: true });
    },
    exportHandoff(options = {}) {
      return sendCommand(EMBED_MESSAGES.EXPORT_HANDOFF, options, { expectReply: true });
    },
    setRedaction(enabled) {
      return sendCommand(EMBED_MESSAGES.SET_REDACTION, { enabled: Boolean(enabled) });
    },
    print() {
      return sendCommand(EMBED_MESSAGES.PRINT, {});
    },
    destroy() {
      destroyed = true;
      eventTarget?.removeEventListener("message", handleMessage);
      for (const [, entry] of pending) {
        clearTimeout(entry.timer);
        entry.reject(new Error("Embedded viewer controller destroyed"));
      }
      pending.clear();
    },
  };
}
