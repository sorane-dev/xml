// SPDX-License-Identifier: MIT OR Apache-2.0

/**
 * Viewer-side strict-origin `postMessage` bridge for Embeddable Viewer SDK.
 * Remains completely inactive unless `data-embed-parent-origin` is explicitly pinned at build time.
 */

export function setupEmbedBridge({
  isStrictCspMode,
  onLoadFile,
  onSelectDocument,
  onDisarm,
  onExportHandoff,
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
    if (parsed.protocol !== "https:" && parsed.protocol !== "http:") return { enabled: false, emitLoaded() {}, emitDisarmed() {}, emitError() {} };
    allowedOrigin = parsed.origin;
  } catch {
    return { enabled: false, emitLoaded() {}, emitDisarmed() {}, emitError() {} };
  }

  let pendingLoadRequestId = null;

  function postToParent(type, payload, requestId = undefined, error = undefined) {
    const msg = { protocol: 1, type, payload };
    if (requestId) msg.requestId = requestId;
    if (error) msg.error = error;
    window.parent.postMessage(msg, allowedOrigin);
  }

  window.addEventListener("message", async (event) => {
    if (event.origin !== allowedOrigin || event.source !== window.parent) return;
    const msg = event.data;
    if (!msg || typeof msg !== "object" || msg.protocol !== 1 || typeof msg.type !== "string") return;
    const reqId = typeof msg.requestId === "string" ? msg.requestId : undefined;
    try {
      switch (msg.type) {
        case "sorane:load": {
          const buf = msg.payload?.buffer;
          if (!(buf instanceof ArrayBuffer)) {
            postToParent("sorane:error", null, reqId, "Missing ArrayBuffer payload for sorane:load");
            return;
          }
          const filename = typeof msg.payload?.filename === "string" && msg.payload.filename.trim()
            ? msg.payload.filename.trim()
            : "document.xml";
          pendingLoadRequestId = reqId ?? null;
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
          postToParent("sorane:disarmed", result, reqId);
          break;
        }
        case "sorane:export-handoff": {
          const handoff = await onExportHandoff?.(msg.payload || {});
          postToParent("sorane:handoff", handoff, reqId);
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
      postToParent("sorane:error", null, reqId, err instanceof Error ? err.message : String(err));
    }
  });

  postToParent("sorane:ready", { protocol: 1, mode: "strict-csp" });

  return {
    enabled: true,
    emitLoaded(payload) {
      const reqId = pendingLoadRequestId ?? undefined;
      pendingLoadRequestId = null;
      postToParent("sorane:loaded", payload, reqId);
    },
    emitDisarmed(payload) {
      postToParent("sorane:disarmed", payload);
    },
    emitError(error) {
      const reqId = pendingLoadRequestId ?? undefined;
      pendingLoadRequestId = null;
      postToParent("sorane:error", null, reqId, String(error));
    },
  };
}
