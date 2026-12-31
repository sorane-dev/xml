// SPDX-License-Identifier: MIT OR Apache-2.0

export const EMBED_PROTOCOL_VERSION: 1;
export const EMBED_PROTOCOL_V2: 2;

export const EMBED_MESSAGES: Readonly<{
  CONNECT: "sorane:connect";
  LOAD: "sorane:load";
  SELECT_DOCUMENT: "sorane:select-document";
  DISARM: "sorane:disarm";
  EXPORT_HANDOFF: "sorane:export-handoff";
  EXPORT_RENDER: "sorane:export-render";
  SET_REDACTION: "sorane:set-redaction";
  PRINT: "sorane:print";
  READY: "sorane:ready";
  CONNECTED: "sorane:connected";
  LOADED: "sorane:loaded";
  DISARMED: "sorane:disarmed";
  HANDOFF: "sorane:handoff";
  RENDER_EXPORTED: "sorane:render-exported";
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
  kind: "xml" | "zip" | "pdf" | "ooxml";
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

export type RenderOutputFormat =
  | "strict-csp-html"
  | "strict-csp-svg"
  | "ir-json"
  | "thumbnail-png"
  | "thumbnail-webp"
  | "pdf-a";

export type RenderTrustState =
  | "client_supplied"
  | "server_verified"
  | "verification_mismatch"
  | "staff_cached"
  | "applicant_signed_render";

export interface EmbeddedViewerExportRenderOptions {
  format?: RenderOutputFormat;
  include_envelope?: boolean;
  show_track_changes?: boolean;
  include_hidden_sheets?: boolean;
  include_hidden_slides?: boolean;
}

export interface RenderEnvelopeJson {
  schema_version: "1.0";
  input_sha256: string;
  input_kind: string;
  renderer: {
    engine: string;
    version: string;
    options_sha256: string;
  };
  output: {
    format: RenderOutputFormat;
    sha256: string;
    byte_len: number;
    deterministic: boolean;
  };
  trust_state: RenderTrustState;
  audit_summary: Record<string, unknown>;
  unrendered_objects: Array<{ part: string; kind: string; reason: string }>;
}

export interface EmbeddedViewerRenderExportedPayload {
  envelope: RenderEnvelopeJson;
  payload: ArrayBuffer | Uint8Array;
  viewer_attestation?: EmbeddedViewerAttestation;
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
  onRenderExported?: (payload: EmbeddedViewerRenderExportedPayload) => void;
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
  exportRender(options?: EmbeddedViewerExportRenderOptions): Promise<EmbeddedViewerRenderExportedPayload>;
  setRedaction(enabled: boolean): Promise<void>;
  print(): Promise<void>;
  destroy(): void;
}

export function normalizeTargetOrigin(origin: string): string;

export function createEmbeddedViewer(
  iframe: HTMLIFrameElement,
  options: EmbeddedViewerOptions,
): EmbeddedViewerController;
