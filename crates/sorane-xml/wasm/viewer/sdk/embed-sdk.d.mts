// SPDX-License-Identifier: MIT OR Apache-2.0

export const EMBED_PROTOCOL_VERSION: 1;

export const EMBED_MESSAGES: Readonly<{
  LOAD: "sorane:load";
  SELECT_DOCUMENT: "sorane:select-document";
  DISARM: "sorane:disarm";
  EXPORT_HANDOFF: "sorane:export-handoff";
  SET_REDACTION: "sorane:set-redaction";
  PRINT: "sorane:print";
  READY: "sorane:ready";
  LOADED: "sorane:loaded";
  DISARMED: "sorane:disarmed";
  HANDOFF: "sorane:handoff";
  ERROR: "sorane:error";
}>;

export interface EmbeddedViewerLoadedPayload {
  file: string;
  kind: "xml" | "zip" | "pdf";
  sha256?: string;
  verificationStatus: string;
  securityAuditSafe?: boolean;
  documentCount: number;
  ivsCount?: number;
  piiCount?: number;
}

export interface EmbeddedViewerDisarmedPayload {
  profile: "gov_document" | "strict" | "ai_ingest";
  input_sha256: string;
  output_sha256: string;
  output_safe: boolean;
  signature_invalidated: boolean;
}

export interface EmbeddedViewerHandoffOptions {
  index?: number;
  include_markdown?: boolean;
  include_summary?: boolean;
  include_disarmed_base64?: boolean;
  disarm_profile?: "gov_document" | "strict" | "ai_ingest";
  redact_pii?: "none" | "mask" | "pseudonymize";
}

export interface EmbeddedViewerHandoffPayload {
  ok: boolean;
  schema: "sorane.handoff.v1";
  trust_boundary: "UNTRUSTED_DOCUMENT_CONTENT";
  trusted_metadata: Record<string, unknown>;
  security_audit: unknown;
  verification_report: unknown;
  disarm: unknown;
  untrusted_content: {
    markdown: string | null;
    summary: unknown;
    documents: Array<Record<string, unknown>>;
    attachments: Array<Record<string, unknown>>;
  };
}

export interface EmbeddedViewerOptions {
  targetOrigin: string;
  timeoutMs?: number;
  onReady?: (payload: { protocol: number; mode: string }) => void;
  onLoaded?: (payload: EmbeddedViewerLoadedPayload) => void;
  onDisarmed?: (payload: EmbeddedViewerDisarmedPayload) => void;
  onHandoff?: (payload: EmbeddedViewerHandoffPayload) => void;
  onError?: (error: string, payload?: unknown) => void;
  eventTarget?: Pick<Window, "addEventListener" | "removeEventListener">;
}

export interface EmbeddedViewerController {
  readonly origin: string;
  loadBytes(
    bytes: Uint8Array | ArrayBuffer,
    filename?: string,
    options?: { redaction?: boolean },
  ): Promise<EmbeddedViewerLoadedPayload>;
  selectDocument(indexOrPath: number | string): Promise<void>;
  disarm(profile?: "gov_document" | "strict" | "ai_ingest"): Promise<EmbeddedViewerDisarmedPayload>;
  exportHandoff(options?: EmbeddedViewerHandoffOptions): Promise<EmbeddedViewerHandoffPayload>;
  setRedaction(enabled: boolean): Promise<void>;
  print(): Promise<void>;
  destroy(): void;
}

export function normalizeTargetOrigin(origin: string): string;

export function createEmbeddedViewer(
  iframe: HTMLIFrameElement,
  options: EmbeddedViewerOptions,
): EmbeddedViewerController;
