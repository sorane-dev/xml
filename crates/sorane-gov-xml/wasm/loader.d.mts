// SPDX-License-Identifier: MIT OR Apache-2.0
// Generated from scripts/sync-wasm-loaders.mjs — do not edit by hand.

export type GovXmlVariant = "full" | "compact";

export type GovXmlInput = Uint8Array | ArrayBuffer | ArrayBufferView | string;

export interface InitGovXmlOptions {
  variant?: GovXmlVariant;
  moduleUrl?: string | URL;
  wasmUrl?: string | URL;
  wasmBytes?: Uint8Array | ArrayBuffer | WebAssembly.Module;
}

export function initGovXml(options?: InitGovXmlOptions): Promise<unknown>;

export function auditXmlSecurityJson(
  input: GovXmlInput,
  options?: InitGovXmlOptions,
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

export interface DisarmDocumentOptions extends InitGovXmlOptions {
  disarm?: DisarmRequestOptions | string;
}

export function disarmDocumentJson(
  input: GovXmlInput,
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

export interface ProcessDocumentOptions extends InitGovXmlOptions {
  pipeline?: ProcessDocumentPipelineOptions | string;
}

export function processDocumentJson(
  input: GovXmlInput,
  options?: ProcessDocumentOptions,
): Promise<string>;

export function inspectXmlJson(
  input: GovXmlInput,
  options?: InitGovXmlOptions,
): Promise<string>;

export type GovXmlDerInput = Uint8Array | ArrayBuffer | ArrayBufferView;

export interface CertificateValidationOptions {
  trustAnchors: GovXmlDerInput[];
  intermediates?: GovXmlDerInput[];
  crls?: GovXmlDerInput[];
  ocspResponses?: GovXmlDerInput[];
  verificationTimeUnixSeconds?: number;
  requireRevocation?: boolean;
}

export interface VerifyXmlSignaturesOptions extends InitGovXmlOptions {
  trust?: CertificateValidationOptions;
}

export function verifyXmlSignaturesJson(
  input: GovXmlDerInput,
  options?: VerifyXmlSignaturesOptions,
): Promise<string>;

export function inspectXmlMarkdown(
  input: GovXmlInput,
  options?: InitGovXmlOptions,
): Promise<string>;

export function inspectXmlHtml(
  input: GovXmlInput,
  options?: InitGovXmlOptions,
): Promise<string>;

export function inspectXmlPrintableHtml(
  input: GovXmlInput,
  options?: InitGovXmlOptions,
): Promise<string>;

export function inspectXmlSvg(
  input: GovXmlInput,
  options?: InitGovXmlOptions,
): Promise<string>;

export type XmlViewsInput =
  | string
  | Record<string, unknown>
  | Array<Record<string, unknown>>;

export function inspectXmlWithViewsJson(
  input: GovXmlInput,
  views: XmlViewsInput,
  options?: InitGovXmlOptions,
): Promise<string>;

export function inspectXmlWithViewsMarkdown(
  input: GovXmlInput,
  views: XmlViewsInput,
  options?: InitGovXmlOptions,
): Promise<string>;

export function inspectXmlWithViewsHtml(
  input: GovXmlInput,
  views: XmlViewsInput,
  options?: InitGovXmlOptions,
): Promise<string>;

export function inspectXmlWithViewsPrintableHtml(
  input: GovXmlInput,
  views: XmlViewsInput,
  options?: InitGovXmlOptions,
): Promise<string>;

export interface ListFormatsOptions extends InitGovXmlOptions {
  views?: XmlViewsInput;
}

export function listFormatsJson(
  options?: ListFormatsOptions,
): Promise<string>;

export function validateViewJson(
  views: XmlViewsInput,
  options?: InitGovXmlOptions,
): Promise<string>;

export function matchViewsJson(
  input: GovXmlInput,
  views: XmlViewsInput,
  options?: InitGovXmlOptions,
): Promise<string>;

export function renderXmlWithXslJson(
  xmlInput: GovXmlInput,
  xslInput: GovXmlInput,
  options?: InitGovXmlOptions,
): Promise<string>;

export function renderXmlWithXslWithViewsJson(
  xmlInput: GovXmlInput,
  xslInput: GovXmlInput,
  views: XmlViewsInput,
  options?: InitGovXmlOptions,
): Promise<string>;

export function renderPackageJson(
  zipBytes: GovXmlInput,
  options?: InitGovXmlOptions,
): Promise<string>;

export function renderPackageWithViewsJson(
  zipBytes: GovXmlInput,
  views: XmlViewsInput,
  options?: InitGovXmlOptions,
): Promise<string>;
