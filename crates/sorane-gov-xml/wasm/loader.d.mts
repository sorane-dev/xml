// SPDX-License-Identifier: MIT OR Apache-2.0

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

export type GovXmlViewsInput =
  | string
  | Record<string, unknown>
  | Array<Record<string, unknown>>;

export function inspectXmlWithViewsJson(
  input: GovXmlInput,
  views: GovXmlViewsInput,
  options?: InitGovXmlOptions,
): Promise<string>;

export function inspectXmlWithViewsMarkdown(
  input: GovXmlInput,
  views: GovXmlViewsInput,
  options?: InitGovXmlOptions,
): Promise<string>;

export function inspectXmlWithViewsHtml(
  input: GovXmlInput,
  views: GovXmlViewsInput,
  options?: InitGovXmlOptions,
): Promise<string>;

export function inspectXmlWithViewsPrintableHtml(
  input: GovXmlInput,
  views: GovXmlViewsInput,
  options?: InitGovXmlOptions,
): Promise<string>;

export interface ListFormatsOptions extends InitGovXmlOptions {
  views?: GovXmlViewsInput;
}

export function listFormatsJson(
  options?: ListFormatsOptions,
): Promise<string>;

export function validateViewJson(
  views: GovXmlViewsInput,
  options?: InitGovXmlOptions,
): Promise<string>;

export function matchViewsJson(
  input: GovXmlInput,
  views: GovXmlViewsInput,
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
  views: GovXmlViewsInput,
  options?: InitGovXmlOptions,
): Promise<string>;

export function renderPackageJson(
  zipBytes: GovXmlInput,
  options?: InitGovXmlOptions,
): Promise<string>;

export function renderPackageWithViewsJson(
  zipBytes: GovXmlInput,
  views: GovXmlViewsInput,
  options?: InitGovXmlOptions,
): Promise<string>;
