// SPDX-License-Identifier: MIT OR Apache-2.0
// Generated from scripts/sync-wasm-loaders.mjs — do not edit by hand.

export type XmlVariant = "full" | "compact";

export type XmlInput = Uint8Array | ArrayBuffer | ArrayBufferView | string;

export interface InitXmlOptions {
  variant?: XmlVariant;
  moduleUrl?: string | URL;
  moduleIntegrity?: string;
  wasmUrl?: string | URL;
  wasmBytes?: Uint8Array | ArrayBuffer | WebAssembly.Module;
  wasmModule?: WebAssembly.Module;
  wasmIntegrity?: string;
  manifestUrl?: string | URL;
  allowUnverified?: boolean;
}

export function computeBytesSha384Sri(input: XmlInput): Promise<string>;

export function verifyBytesSha384(
  input: XmlInput,
  expectedSri: string,
  label?: string,
): Promise<string>;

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

export type Scene3dColorMode =
  | "height_and_risk"
  | "height"
  | "disaster_risk"
  | "usage"
  | "elevation"
  | "slope"
  | "surface";

export interface Export3dGlbOptions extends InitXmlOptions {
  colorMode?: Scene3dColorMode | string;
}

export interface PlateauCameraOptions {
  azimuth_deg?: number;
  elevation_deg?: number;
  color_mode?: Scene3dColorMode | string;
  use_true_elevation?: boolean;
  use_lod2_surfaces?: boolean;
  max_height_m?: number;
}

export interface RenderPlateauSvgOptions extends InitXmlOptions {
  camera?: PlateauCameraOptions | string;
}

export function inspect3dSceneJson(
  input: XmlInput,
  options?: InitXmlOptions,
): Promise<string>;

export function export3dObj(
  input: XmlInput,
  options?: InitXmlOptions,
): Promise<string>;

export function export3dGlb(
  input: XmlInput,
  options?: Export3dGlbOptions,
): Promise<Uint8Array>;

export function inspectPlateau3dSceneJson(
  input: XmlInput,
  options?: InitXmlOptions,
): Promise<string>;

export function renderPlateauIsometricSvg(
  input: XmlInput,
  options?: RenderPlateauSvgOptions,
): Promise<string>;

export function exportPlateauGeojson(
  input: XmlInput,
  options?: InitXmlOptions,
): Promise<string>;

export function exportPlateauObj(
  input: XmlInput,
  options?: InitXmlOptions,
): Promise<string>;

export function exportPlateauGlb(
  input: XmlInput,
  options?: Export3dGlbOptions,
): Promise<Uint8Array>;

export interface RenderPdfPagesSvgOptions extends InitXmlOptions {
  maxPages?: number;
}

export function auditPdfSecurityJson(
  input: XmlDerInput,
  options?: InitXmlOptions,
): Promise<string>;

export function inspectPdfJson(
  input: XmlDerInput,
  options?: InitXmlOptions,
): Promise<string>;

export function renderPdfPagesSvgJson(
  input: XmlDerInput,
  options?: RenderPdfPagesSvgOptions,
): Promise<string>;

export function renderPdfPageSvg(
  input: XmlDerInput,
  pageNumber?: number,
  options?: InitXmlOptions,
): Promise<string>;

export function verifyPdfSignaturesJson(
  input: XmlDerInput,
  options?: VerifyXmlSignaturesOptions,
): Promise<string>;

export interface AuditOoxmlOptions extends InitXmlOptions {
  filename?: string;
}

export function auditOoxmlJson(
  input: XmlDerInput,
  options?: AuditOoxmlOptions,
): Promise<string>;

export function inspectOoxmlJson(
  input: XmlDerInput,
  options?: InitXmlOptions,
): Promise<string>;

export function renderOoxmlHtmlJson(
  input: XmlDerInput,
  options?: InitXmlOptions,
): Promise<string>;

export function renderPptxSlidesSvgJson(
  input: XmlDerInput,
  options?: InitXmlOptions,
): Promise<string>;

export function renderOoxmlIrJson(
  input: XmlDerInput,
  options?: InitXmlOptions,
): Promise<string>;
