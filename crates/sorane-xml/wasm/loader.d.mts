// SPDX-License-Identifier: MIT OR Apache-2.0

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
