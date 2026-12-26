// SPDX-License-Identifier: MIT OR Apache-2.0
// Generated from scripts/sync-wasm-loaders.mjs — do not edit by hand.

export type XmlVariant = "full" | "compact";

export type XmlInput = Uint8Array | ArrayBuffer | ArrayBufferView | string;

export interface InitXmlOptions {
  variant?: XmlVariant;
  moduleUrl?: string | URL;
  wasmUrl?: string | URL;
  wasmBytes?: Uint8Array | ArrayBuffer | WebAssembly.Module;
}

export function initXml(options?: InitXmlOptions): Promise<unknown>;

export function auditXmlSecurityJson(
  input: XmlInput,
  options?: InitXmlOptions,
): Promise<string>;

export type DisarmProfile = "strict" | "gov_document" | "ai_ingest";

export interface DisarmRequestOptions {
  profile?: DisarmProfile;
  include_output_base64?: boolean;
  include_sarif?: boolean;
  preserve_comments?: boolean;
  allow_local_xslt_pi?: boolean;
  allow_nested_zip?: boolean;
}

export interface DisarmDocumentOptions extends InitXmlOptions {
  disarm?: DisarmRequestOptions | string;
}

export function disarmDocumentJson(
  input: XmlInput,
  options?: DisarmDocumentOptions,
): Promise<string>;

export interface ProcessDocumentPipelineOptions {
  disarm?: boolean;
  disarm_profile?: DisarmProfile;
  include_disarmed_base64?: boolean;
  include_sarif?: boolean;
  include_markdown?: boolean;
  include_html?: boolean;
  include_ir?: boolean;
  max_bytes?: number;
  max_depth?: number;
  max_nodes?: number;
}

export interface ProcessDocumentOptions extends InitXmlOptions {
  pipeline?: ProcessDocumentPipelineOptions | string;
}

export function processDocumentJson(
  input: XmlInput,
  options?: ProcessDocumentOptions,
): Promise<string>;

export function inspectXmlJson(
  input: XmlInput,
  options?: InitXmlOptions,
): Promise<string>;

export type XmlDerInput = Uint8Array | ArrayBuffer | ArrayBufferView;

export interface CertificateValidationOptions {
  trustAnchors: XmlDerInput[];
  intermediates?: XmlDerInput[];
  crls?: XmlDerInput[];
  ocspResponses?: XmlDerInput[];
  verificationTimeUnixSeconds?: number;
  requireRevocation?: boolean;
}

export interface VerifyXmlSignaturesOptions extends InitXmlOptions {
  trust?: CertificateValidationOptions;
}

export function verifyXmlSignaturesJson(
  input: XmlDerInput,
  options?: VerifyXmlSignaturesOptions,
): Promise<string>;

export function inspectXmlMarkdown(
  input: XmlInput,
  options?: InitXmlOptions,
): Promise<string>;

export function inspectXmlHtml(
  input: XmlInput,
  options?: InitXmlOptions,
): Promise<string>;

export function inspectXmlPrintableHtml(
  input: XmlInput,
  options?: InitXmlOptions,
): Promise<string>;

export function inspectXmlSvg(
  input: XmlInput,
  options?: InitXmlOptions,
): Promise<string>;

export type XmlViewsInput =
  | string
  | Record<string, unknown>
  | Array<Record<string, unknown>>;

export function inspectXmlWithViewsJson(
  input: XmlInput,
  views: XmlViewsInput,
  options?: InitXmlOptions,
): Promise<string>;

export function inspectXmlWithViewsMarkdown(
  input: XmlInput,
  views: XmlViewsInput,
  options?: InitXmlOptions,
): Promise<string>;

export function inspectXmlWithViewsHtml(
  input: XmlInput,
  views: XmlViewsInput,
  options?: InitXmlOptions,
): Promise<string>;

export function inspectXmlWithViewsPrintableHtml(
  input: XmlInput,
  views: XmlViewsInput,
  options?: InitXmlOptions,
): Promise<string>;

export interface ListFormatsOptions extends InitXmlOptions {
  views?: XmlViewsInput;
}

export function listFormatsJson(
  options?: ListFormatsOptions,
): Promise<string>;

export function validateViewJson(
  views: XmlViewsInput,
  options?: InitXmlOptions,
): Promise<string>;

export function matchViewsJson(
  input: XmlInput,
  views: XmlViewsInput,
  options?: InitXmlOptions,
): Promise<string>;

export function renderXmlWithXslJson(
  xmlInput: XmlInput,
  xslInput: XmlInput,
  options?: InitXmlOptions,
): Promise<string>;

export function renderXmlWithXslWithViewsJson(
  xmlInput: XmlInput,
  xslInput: XmlInput,
  views: XmlViewsInput,
  options?: InitXmlOptions,
): Promise<string>;

export function renderPackageJson(
  zipBytes: XmlInput,
  options?: InitXmlOptions,
): Promise<string>;

export function renderPackageWithViewsJson(
  zipBytes: XmlInput,
  views: XmlViewsInput,
  options?: InitXmlOptions,
): Promise<string>;

export function extractFontCoverageXmlJson(
  input: XmlInput,
  options?: InitXmlOptions,
): Promise<string>;

export function extractFontCoverageHtmlJson(
  html: string,
  options?: InitXmlOptions,
): Promise<string>;

export type RedactionMode = "mask" | "pseudonymize";

export interface RedactDocumentOptions extends InitXmlOptions {
  mode?: RedactionMode;
}

export function redactDocumentJson(
  input: XmlInput,
  options?: RedactDocumentOptions,
): Promise<string>;

export function diffXmlJson(
  beforeInput: XmlInput,
  afterInput: XmlInput,
  options?: InitXmlOptions,
): Promise<string>;

export function buildLtvUpgradeRequestJson(
  input: XmlInput,
  options?: InitXmlOptions,
): Promise<string>;
