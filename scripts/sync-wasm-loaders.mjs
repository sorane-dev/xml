#!/usr/bin/env node
// SPDX-License-Identifier: MIT OR Apache-2.0
// Single-source generator and drift checker for @sorane/xml
// WebAssembly JS loader (loader.mjs) and TypeScript declarations (loader.d.mts).
//
// Usage:
//   node scripts/sync-wasm-loaders.mjs          # regenerate loader files in place
//   node scripts/sync-wasm-loaders.mjs --check  # fail if any loader file is out of sync

import { readFile, writeFile } from "node:fs/promises";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const repoRoot = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const checkOnly = process.argv.includes("--check");

const TARGETS = [
  {
    dir: "crates/sorane-xml/wasm",
    pkgName: "@sorane/xml",
    cliName: "sorane-xml",
    wasmStem: "sorane_xml",
    initFn: "initXml",
    variantType: "XmlVariant",
    inputType: "XmlInput",
    derType: "XmlDerInput",
    initOptionsType: "InitXmlOptions",
    docLabel: "document summary",
  },
];

function renderLoaderMjs(t) {
  return `// SPDX-License-Identifier: MIT OR Apache-2.0
// Generated from scripts/sync-wasm-loaders.mjs — do not edit by hand.

const loaded = new Map();
const textEncoder = new TextEncoder();

function resolveVariant(variant) {
  const name = variant ?? "full";
  if (name !== "full" && name !== "compact") {
    throw new Error(\`Unknown ${t.pkgName} variant: \${name} (expected "full" or "compact")\`);
  }
  return name;
}

function toBytes(input) {
  if (input instanceof Uint8Array) return input;
  if (input instanceof ArrayBuffer) return new Uint8Array(input);
  if (ArrayBuffer.isView(input)) {
    return new Uint8Array(input.buffer, input.byteOffset, input.byteLength);
  }
  if (typeof input === "string") return textEncoder.encode(input);
  throw new TypeError("input must be a Uint8Array, ArrayBuffer, ArrayBufferView, or string");
}

/**
 * Initialize and cache the \`${t.pkgName}\` WebAssembly module.
 * Works in both browsers (\`fetch\`) and Node.js (\`file://\`).
 */
export async function ${t.initFn}(options = {}) {
  const variant = resolveVariant(options.variant);
  const customKey =
    options.moduleUrl || options.wasmUrl || options.wasmBytes
      ? \`\${variant}:\${String(options.moduleUrl ?? "")}:\${String(options.wasmUrl ?? "")}:\${options.wasmBytes ? "bytes" : ""}\`
      : variant;

  const existing = loaded.get(customKey);
  if (existing && !options.wasmBytes) return existing;

  const ready = (async () => {
    const moduleTarget = options.moduleUrl ?? new URL(\`./\${variant}/${t.wasmStem}.js\`, import.meta.url);
    const mod = await import(typeof moduleTarget === "string" ? moduleTarget : moduleTarget.href);

    if (options.wasmBytes) {
      await mod.default({ module_or_path: options.wasmBytes });
    } else {
      const wasmTarget = options.wasmUrl ?? new URL(\`./\${variant}/${t.wasmStem}_bg.wasm\`, import.meta.url);
      const url = typeof wasmTarget === "string" ? new URL(wasmTarget, import.meta.url) : wasmTarget;
      if (url.protocol === "file:" && typeof process !== "undefined" && process.versions?.node) {
        const { readFile } = await import("node:fs/promises");
        await mod.default({ module_or_path: await readFile(url) });
      } else {
        await mod.default({ module_or_path: url });
      }
    }
    return mod;
  })();

  if (!options.wasmBytes) {
    loaded.set(customKey, ready);
    ready.catch(() => {
      if (loaded.get(customKey) === ready) loaded.delete(customKey);
    });
  }
  return ready;
}

/**
 * Statically audit raw XML, XSL, SVG, or ZIP bytes for XXE, XInclude, XSLT,
 * encoding, ZIP, and XML Signature Wrapping (XSW) risks.
 */
export async function auditXmlSecurityJson(input, options = {}) {
  const mod = await ${t.initFn}(options);
  return mod.audit_xml_security_json(toBytes(input));
}

function serializeOptionalJson(value) {
  if (value === undefined || value === null) return undefined;
  return typeof value === "string" ? value : JSON.stringify(value);
}

/**
 * Disarm and reconstruct raw XML, SVG, or ZIP bytes using Content Disarm & Reconstruction (CDR).
 */
export async function disarmDocumentJson(input, options = {}) {
  const mod = await ${t.initFn}(options);
  return mod.disarm_document_json(toBytes(input), serializeOptionalJson(options.disarm));
}

/**
 * Run the unified one-shot security audit, structured IR/Markdown extraction, and CDR pipeline.
 */
export async function processDocumentJson(input, options = {}) {
  const mod = await ${t.initFn}(options);
  return mod.process_document_json(toBytes(input), serializeOptionalJson(options.pipeline));
}

/**
 * Inspect raw XML or ZIP bytes and return a JSON-serialized ${t.docLabel}.
 */
export async function inspectXmlJson(input, options = {}) {
  const mod = await ${t.initFn}(options);
  return mod.inspect_xml_json(toBytes(input));
}

/**
 * Verify XMLDSig signature values and same-document reference digests.
 * Pass the original file bytes. Requires the full variant.
 */
export async function verifyXmlSignaturesJson(input, options = {}) {
  if (typeof input === "string") {
    throw new TypeError("XMLDSig verification requires the original file bytes");
  }
  const mod = await ${t.initFn}(options);
  if (typeof mod.verify_xml_signatures_json !== "function") {
    throw new Error('verifyXmlSignaturesJson requires the ${t.pkgName} "full" variant');
  }
  const bytes = toBytes(input);
  if (options.trust === undefined) {
    return mod.verify_xml_signatures_json(bytes);
  }
  const {
    trustAnchors,
    intermediates = [],
    crls = [],
    ocspResponses = [],
    verificationTimeUnixSeconds = Math.floor(Date.now() / 1000),
    requireRevocation = false,
  } = options.trust;
  if (!Number.isSafeInteger(verificationTimeUnixSeconds) || verificationTimeUnixSeconds <= 0) {
    throw new TypeError("verificationTimeUnixSeconds must be a positive safe integer");
  }
  return mod.verify_xml_signatures_with_trust_json(
    bytes,
    toDerArray(trustAnchors),
    toDerArray(intermediates),
    toDerArray(crls),
    toDerArray(ocspResponses),
    BigInt(verificationTimeUnixSeconds),
    requireRevocation,
  );
}

function toDerArray(input) {
  if (!Array.isArray(input)) throw new TypeError("expected an array of DER byte buffers");
  return input.map((item) => {
    if (typeof item === "string") throw new TypeError("trust inputs require DER bytes");
    return toBytes(item);
  });
}

/**
 * Inspect raw XML or ZIP bytes and return rendered Markdown.
 */
export async function inspectXmlMarkdown(input, options = {}) {
  const mod = await ${t.initFn}(options);
  return mod.inspect_xml_markdown(toBytes(input));
}

/**
 * Inspect raw XML or ZIP bytes and return rendered HTML summary markup.
 */
export async function inspectXmlHtml(input, options = {}) {
  const mod = await ${t.initFn}(options);
  return mod.inspect_xml_html(toBytes(input));
}

/**
 * Inspect raw XML or ZIP bytes and return a standalone printable HTML document.
 */
export async function inspectXmlPrintableHtml(input, options = {}) {
  const mod = await ${t.initFn}(options);
  return mod.inspect_xml_printable_html(toBytes(input));
}

/**
 * Inspect raw XML or ZIP bytes and return a summary SVG card.
 */
export async function inspectXmlSvg(input, options = {}) {
  const mod = await ${t.initFn}(options);
  return mod.inspect_xml_svg(toBytes(input));
}

function serializeViews(views) {
  if (typeof views === "string") return views;
  if (views && typeof views === "object") return JSON.stringify(views);
  throw new TypeError("views must be a JSON string, view object, or array of view objects");
}

/**
 * Inspect raw XML or ZIP bytes with custom JSON view definitions and return JSON.
 */
export async function inspectXmlWithViewsJson(input, views, options = {}) {
  const mod = await ${t.initFn}(options);
  return mod.inspect_xml_with_views_json(toBytes(input), serializeViews(views));
}

/**
 * Inspect raw XML or ZIP bytes with custom JSON view definitions and return rendered Markdown.
 */
export async function inspectXmlWithViewsMarkdown(input, views, options = {}) {
  const mod = await ${t.initFn}(options);
  return mod.inspect_xml_with_views_markdown(toBytes(input), serializeViews(views));
}

/**
 * Inspect raw XML or ZIP bytes with custom JSON view definitions and return rendered HTML summary markup.
 */
export async function inspectXmlWithViewsHtml(input, views, options = {}) {
  const mod = await ${t.initFn}(options);
  return mod.inspect_xml_with_views_html(toBytes(input), serializeViews(views));
}

/**
 * Inspect raw XML or ZIP bytes with custom JSON view definitions and return a standalone printable HTML document.
 */
export async function inspectXmlWithViewsPrintableHtml(input, views, options = {}) {
  const mod = await ${t.initFn}(options);
  return mod.inspect_xml_with_views_printable_html(toBytes(input), serializeViews(views));
}

/**
 * List registered format handlers (optionally including custom JSON view definitions)
 * as a JSON array matching \`${t.cliName} list-formats --json\`.
 */
export async function listFormatsJson(options = {}) {
  const mod = await ${t.initFn}(options);
  const viewsJson = options.views !== undefined ? serializeViews(options.views) : undefined;
  return mod.list_formats_json(viewsJson);
}

/**
 * Validate one or more declarative JSON view definitions (object, array, or JSON string)
 * and return \`{ valid: true, count, ids }\` as JSON.
 */
export async function validateViewJson(views, options = {}) {
  const mod = await ${t.initFn}(options);
  return mod.validate_view_json(serializeViews(views));
}

/**
 * Match raw XML bytes against declarative JSON view definitions, returning a discriminated
 * JSON object with \`status\` set to \`"none"\`, \`"unique"\`, or \`"multiple"\`.
 */
export async function matchViewsJson(input, views, options = {}) {
  const mod = await ${t.initFn}(options);
  return mod.match_views_json(toBytes(input), serializeViews(views));
}

/**
 * Transform a single XML document using an explicit XSL stylesheet and return a JSON summary.
 * Requires the \`"full"\` variant.
 */
export async function renderXmlWithXslJson(xmlInput, xslInput, options = {}) {
  const variant = resolveVariant(options.variant);
  const mod = await ${t.initFn}({ ...options, variant });
  if (typeof mod.render_xml_with_xsl_json !== "function") {
    throw new Error(
      \`renderXmlWithXslJson requires the ${t.pkgName} "full" variant (loaded "\${variant}")\`,
    );
  }
  return mod.render_xml_with_xsl_json(toBytes(xmlInput), toBytes(xslInput));
}

/**
 * Transform a single XML document using an explicit XSL stylesheet and custom JSON view
 * definitions, returning a JSON summary. Requires the \`"full"\` variant.
 */
export async function renderXmlWithXslWithViewsJson(xmlInput, xslInput, views, options = {}) {
  const variant = resolveVariant(options.variant);
  const mod = await ${t.initFn}({ ...options, variant });
  if (typeof mod.render_xml_with_xsl_with_views_json !== "function") {
    throw new Error(
      \`renderXmlWithXslWithViewsJson requires the ${t.pkgName} "full" variant (loaded "\${variant}")\`,
    );
  }
  return mod.render_xml_with_xsl_with_views_json(
    toBytes(xmlInput),
    toBytes(xslInput),
    serializeViews(views),
  );
}

/**
 * Transform and sanitize an official document ZIP package and return a JSON summary object.
 * Requires the \`"full"\` variant.
 */
export async function renderPackageJson(zipBytes, options = {}) {
  const variant = resolveVariant(options.variant);
  const mod = await ${t.initFn}({ ...options, variant });
  if (typeof mod.render_package_json !== "function") {
    throw new Error(
      \`renderPackageJson requires the ${t.pkgName} "full" variant (loaded "\${variant}")\`,
    );
  }
  return mod.render_package_json(toBytes(zipBytes));
}

/**
 * Transform and sanitize an official document ZIP package using custom JSON view definitions
 * and return a JSON summary object. Requires the \`"full"\` variant.
 */
export async function renderPackageWithViewsJson(zipBytes, views, options = {}) {
  const variant = resolveVariant(options.variant);
  const mod = await ${t.initFn}({ ...options, variant });
  if (typeof mod.render_package_with_views_json !== "function") {
    throw new Error(
      \`renderPackageWithViewsJson requires the ${t.pkgName} "full" variant (loaded "\${variant}")\`,
    );
  }
  return mod.render_package_with_views_json(toBytes(zipBytes), serializeViews(views));
}

/**
 * Extract full-document character and IVS coverage from raw XML bytes (for unified Bunsen Mincho
 * static WOFF2 chunk selection or dynamic \`sorane-font\` subsetting).
 */
export async function extractFontCoverageXmlJson(input, options = {}) {
  const mod = await ${t.initFn}(options);
  return mod.extract_font_coverage_xml_json(toBytes(input));
}

/**
 * Extract full-document character and IVS coverage from rendered HTML.
 */
export async function extractFontCoverageHtmlJson(html, options = {}) {
  const mod = await ${t.initFn}(options);
  return mod.extract_font_coverage_html_json(String(html));
}

/**
 * Detect and redact or pseudonymize PII in an inspected XML document (\`mode\`: \`"mask"\` | \`"pseudonymize"\`).
 */
export async function redactDocumentJson(input, options = {}) {
  const mod = await ${t.initFn}(options);
  return mod.redact_document_json(toBytes(input), options.mode ?? undefined);
}

/**
 * Compute a semantic XML diff comparing two XML documents.
 */
export async function diffXmlJson(beforeInput, afterInput, options = {}) {
  const mod = await ${t.initFn}(options);
  return mod.diff_xml_json(toBytes(beforeInput), toBytes(afterInput));
}

/**
 * Build a zero-upload LTV upgrade request (SHA-256 digests and RFC 3161 TimeStampReq DER only).
 */
export async function buildLtvUpgradeRequestJson(input, options = {}) {
  const mod = await ${t.initFn}(options);
  return mod.build_ltv_upgrade_request_json(toBytes(input));
}
`;
}

function renderLoaderDts(t) {
  return `// SPDX-License-Identifier: MIT OR Apache-2.0
// Generated from scripts/sync-wasm-loaders.mjs — do not edit by hand.

export type ${t.variantType} = "full" | "compact";

export type ${t.inputType} = Uint8Array | ArrayBuffer | ArrayBufferView | string;

export interface ${t.initOptionsType} {
  variant?: ${t.variantType};
  moduleUrl?: string | URL;
  wasmUrl?: string | URL;
  wasmBytes?: Uint8Array | ArrayBuffer | WebAssembly.Module;
}

export function ${t.initFn}(options?: ${t.initOptionsType}): Promise<unknown>;

export function auditXmlSecurityJson(
  input: ${t.inputType},
  options?: ${t.initOptionsType},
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

export interface DisarmDocumentOptions extends ${t.initOptionsType} {
  disarm?: DisarmRequestOptions | string;
}

export function disarmDocumentJson(
  input: ${t.inputType},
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

export interface ProcessDocumentOptions extends ${t.initOptionsType} {
  pipeline?: ProcessDocumentPipelineOptions | string;
}

export function processDocumentJson(
  input: ${t.inputType},
  options?: ProcessDocumentOptions,
): Promise<string>;

export function inspectXmlJson(
  input: ${t.inputType},
  options?: ${t.initOptionsType},
): Promise<string>;

export type ${t.derType} = Uint8Array | ArrayBuffer | ArrayBufferView;

export interface CertificateValidationOptions {
  trustAnchors: ${t.derType}[];
  intermediates?: ${t.derType}[];
  crls?: ${t.derType}[];
  ocspResponses?: ${t.derType}[];
  verificationTimeUnixSeconds?: number;
  requireRevocation?: boolean;
}

export interface VerifyXmlSignaturesOptions extends ${t.initOptionsType} {
  trust?: CertificateValidationOptions;
}

export function verifyXmlSignaturesJson(
  input: ${t.derType},
  options?: VerifyXmlSignaturesOptions,
): Promise<string>;

export function inspectXmlMarkdown(
  input: ${t.inputType},
  options?: ${t.initOptionsType},
): Promise<string>;

export function inspectXmlHtml(
  input: ${t.inputType},
  options?: ${t.initOptionsType},
): Promise<string>;

export function inspectXmlPrintableHtml(
  input: ${t.inputType},
  options?: ${t.initOptionsType},
): Promise<string>;

export function inspectXmlSvg(
  input: ${t.inputType},
  options?: ${t.initOptionsType},
): Promise<string>;

export type XmlViewsInput =
  | string
  | Record<string, unknown>
  | Array<Record<string, unknown>>;

export function inspectXmlWithViewsJson(
  input: ${t.inputType},
  views: XmlViewsInput,
  options?: ${t.initOptionsType},
): Promise<string>;

export function inspectXmlWithViewsMarkdown(
  input: ${t.inputType},
  views: XmlViewsInput,
  options?: ${t.initOptionsType},
): Promise<string>;

export function inspectXmlWithViewsHtml(
  input: ${t.inputType},
  views: XmlViewsInput,
  options?: ${t.initOptionsType},
): Promise<string>;

export function inspectXmlWithViewsPrintableHtml(
  input: ${t.inputType},
  views: XmlViewsInput,
  options?: ${t.initOptionsType},
): Promise<string>;

export interface ListFormatsOptions extends ${t.initOptionsType} {
  views?: XmlViewsInput;
}

export function listFormatsJson(
  options?: ListFormatsOptions,
): Promise<string>;

export function validateViewJson(
  views: XmlViewsInput,
  options?: ${t.initOptionsType},
): Promise<string>;

export function matchViewsJson(
  input: ${t.inputType},
  views: XmlViewsInput,
  options?: ${t.initOptionsType},
): Promise<string>;

export function renderXmlWithXslJson(
  xmlInput: ${t.inputType},
  xslInput: ${t.inputType},
  options?: ${t.initOptionsType},
): Promise<string>;

export function renderXmlWithXslWithViewsJson(
  xmlInput: ${t.inputType},
  xslInput: ${t.inputType},
  views: XmlViewsInput,
  options?: ${t.initOptionsType},
): Promise<string>;

export function renderPackageJson(
  zipBytes: ${t.inputType},
  options?: ${t.initOptionsType},
): Promise<string>;

export function renderPackageWithViewsJson(
  zipBytes: ${t.inputType},
  views: XmlViewsInput,
  options?: ${t.initOptionsType},
): Promise<string>;

export function extractFontCoverageXmlJson(
  input: ${t.inputType},
  options?: ${t.initOptionsType},
): Promise<string>;

export function extractFontCoverageHtmlJson(
  html: string,
  options?: ${t.initOptionsType},
): Promise<string>;

export type RedactionMode = "mask" | "pseudonymize";

export interface RedactDocumentOptions extends ${t.initOptionsType} {
  mode?: RedactionMode;
}

export function redactDocumentJson(
  input: ${t.inputType},
  options?: RedactDocumentOptions,
): Promise<string>;

export function diffXmlJson(
  beforeInput: ${t.inputType},
  afterInput: ${t.inputType},
  options?: ${t.initOptionsType},
): Promise<string>;

export function buildLtvUpgradeRequestJson(
  input: ${t.inputType},
  options?: ${t.initOptionsType},
): Promise<string>;
`;
}

let drifted = [];
for (const target of TARGETS) {
  const outputs = [
    [`${target.dir}/loader.mjs`, renderLoaderMjs(target)],
    [`${target.dir}/loader.d.mts`, renderLoaderDts(target)],
  ];
  for (const [relPath, expected] of outputs) {
    const absPath = resolve(repoRoot, relPath);
    let actual = "";
    try {
      actual = await readFile(absPath, "utf8");
    } catch {
      actual = "";
    }
    if (checkOnly) {
      if (actual !== expected) drifted.push(relPath);
    } else if (actual !== expected) {
      await writeFile(absPath, expected);
      console.log(`Updated ${relPath}`);
    }
  }
}

if (checkOnly) {
  if (drifted.length > 0) {
    console.error(
      `Wasm loader files are out of sync with scripts/sync-wasm-loaders.mjs:\n  - ${drifted.join("\n  - ")}\nRun \`node scripts/sync-wasm-loaders.mjs\` to regenerate.`,
    );
    process.exit(1);
  }
  console.log(`Wasm loader files are in sync (${TARGETS.length * 2} files verified).`);
}
