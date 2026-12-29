// SPDX-License-Identifier: MIT OR Apache-2.0

export const EMBED_PROTOCOL_VERSION: 1;
export const EMBED_PROTOCOL_V2: 2;

export const EMBED_MESSAGES: Readonly<{
  CONNECT: "sorane:connect";
  LOAD: "sorane:load";
  SELECT_DOCUMENT: "sorane:select-document";
  DISARM: "sorane:disarm";
  EXPORT_HANDOFF: "sorane:export-handoff";
  SET_REDACTION: "sorane:set-redaction";
  PRINT: "sorane:print";
  READY: "sorane:ready";
  CONNECTED: "sorane:connected";
  LOADED: "sorane:loaded";
  DISARMED: "sorane:disarmed";
  HANDOFF: "sorane:handoff";
  ERROR: "sorane:error";
}>;

export interface EmbeddedViewerAttestation {
  protocol: number;
  mode: string;
  wasm_sha384: string | null;
  public_trust_sha384: string | null;
  session_nonce?: string;
  input_sha384?: string;
}

export interface EmbeddedViewerReadyPayload {
  protocol: number;
  supported_protocols?: readonly number[];
  mode: string;
  wasm_sha384?: string | null;
  public_trust_sha384?: string | null;
}

export interface EmbeddedViewerConnectedPayload {
  protocol: 2;
  mode: string;
  sessionNonce: string | null;
  wasm_sha384: string | null;
  public_trust_sha384: string | null;
}

export interface EmbeddedViewerLoadedPayload {
  file: string;
  kind: "xml" | "zip" | "pdf";
  sha256?: string;
  verificationStatus: string;
  securityAuditSafe?: boolean;
  documentCount: number;
  ivsCount?: number;
  piiCount?: number;
  viewer_attestation?: EmbeddedViewerAttestation;
}

export interface EmbeddedViewerDisarmedPayload {
  profile: "gov_document" | "strict" | "ai_ingest";
  input_sha256: string;
  output_sha256: string;
  output_safe: boolean;
  signature_invalidated: boolean;
  viewer_attestation?: EmbeddedViewerAttestation;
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
  viewer_attestation?: EmbeddedViewerAttestation;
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
  expectedWasmSha384?: string;
  onReady?: (payload: EmbeddedViewerReadyPayload) => void;
  onConnected?: (payload: EmbeddedViewerConnectedPayload) => void;
  onLoaded?: (payload: EmbeddedViewerLoadedPayload) => void;
  onDisarmed?: (payload: EmbeddedViewerDisarmedPayload) => void;
  onHandoff?: (payload: EmbeddedViewerHandoffPayload) => void;
  onError?: (error: string, payload?: unknown) => void;
  eventTarget?: Pick<Window, "addEventListener" | "removeEventListener">;
}

export interface EmbeddedViewerController {
  readonly origin: string;
  readonly protocol: number;
  connectChannel(options?: { expectedWasmSha384?: string }): Promise<EmbeddedViewerConnectedPayload>;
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
