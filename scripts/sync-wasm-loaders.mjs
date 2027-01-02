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

const SHA384_SRI_RE = /^sha384-[A-Za-z0-9+/]{64}$/;

function bytesToBase64(bytes) {
  if (typeof Buffer !== "undefined") {
    return Buffer.from(bytes.buffer, bytes.byteOffset, bytes.byteLength).toString("base64");
  }
  let binary = "";
  const step = 0x8000;
  for (let i = 0; i < bytes.length; i += step) {
    binary += String.fromCharCode(...bytes.subarray(i, i + step));
  }
  return btoa(binary);
}

/**
 * Compute a CNSA 2.0 compliant SHA-384 SRI digest (\`sha384-<base64>\`) for raw bytes.
 */
export async function computeBytesSha384Sri(input) {
  const subtle = globalThis.crypto?.subtle;
  if (!subtle) {
    throw new Error("SubtleCrypto is required to verify WebAssembly integrity");
  }
  const bytes = toBytes(input);
  const digest = new Uint8Array(await subtle.digest("SHA-384", bytes));
  return \`sha384-\${bytesToBase64(digest)}\`;
}

/**
 * Verify raw bytes against an expected SHA-384 SRI digest (\`sha384-<64 base64 chars>\`).
 * Fails closed on invalid digest format or mismatch.
 */
export async function verifyBytesSha384(input, expectedSri, label = "WebAssembly artifact") {
  if (typeof expectedSri !== "string" || !SHA384_SRI_RE.test(expectedSri)) {
    throw new Error(\`Invalid SHA-384 SRI digest for \${label}: \${String(expectedSri)}\`);
  }
  const actual = await computeBytesSha384Sri(input);
  if (actual !== expectedSri) {
    throw new Error(\`SHA-384 integrity mismatch for \${label} (expected \${expectedSri}, got \${actual})\`);
  }
  return actual;
}

const BUILTIN_WASM_INTEGRITY = /* @WASM_INTEGRITY_MAP@ */ null;
const manifestCache = new Map();

async function readManifestIntegrity(manifestUrl, key) {
  const url = typeof manifestUrl === "string" ? new URL(manifestUrl, import.meta.url) : manifestUrl;
  let pending = manifestCache.get(url.href);
  if (!pending) {
    pending = (async () => {
      if (url.protocol === "file:" && typeof process !== "undefined" && process.versions?.node) {
        const { readFile } = await import("node:fs/promises");
        return JSON.parse(await readFile(url, "utf8"));
      }
      const res = await fetch(url, { credentials: "same-origin", redirect: "error" });
      if (!res.ok) {
        throw new Error(\`Failed to fetch ${t.pkgName} manifest (\${res.status}): \${url.href}\`);
      }
      return res.json();
    })();
    manifestCache.set(url.href, pending);
    pending.catch(() => {
      if (manifestCache.get(url.href) === pending) manifestCache.delete(url.href);
    });
  }
  const manifest = await pending;
  const entry = manifest?.files?.[key];
  const sri = typeof entry?.integrity === "string"
    ? entry.integrity
    : typeof entry?.sha384 === "string"
      ? entry.sha384
      : null;
  if (!sri || !SHA384_SRI_RE.test(sri)) {
    throw new Error(\`Missing or invalid SHA-384 integrity entry for "\${key}" in \${url.href}\`);
  }
  return sri;
}

async function resolveExpectedIntegrity(options, variant) {
  if (options.wasmIntegrity !== undefined && options.wasmIntegrity !== null) {
    if (typeof options.wasmIntegrity !== "string" || !SHA384_SRI_RE.test(options.wasmIntegrity)) {
      throw new Error(\`Invalid SHA-384 SRI digest for ${t.pkgName}: \${String(options.wasmIntegrity)}\`);
    }
    return options.wasmIntegrity;
  }
  if (options.allowUnverified === true) {
    return null;
  }
  if (options.wasmBytes !== undefined || options.wasmUrl !== undefined) {
    throw new Error(
      "Missing required SHA-384 wasmIntegrity for custom ${t.pkgName} Wasm input; pass options.wasmIntegrity or explicitly set allowUnverified: true",
    );
  }
  const key = \`\${variant}/${t.wasmStem}_bg.wasm\`;
  const builtin = BUILTIN_WASM_INTEGRITY && typeof BUILTIN_WASM_INTEGRITY === "object"
    ? BUILTIN_WASM_INTEGRITY[key]
    : undefined;
  if (typeof builtin === "string" && SHA384_SRI_RE.test(builtin)) {
    return builtin;
  }
  const manifestTarget = options.manifestUrl ?? new URL("./manifest.json", import.meta.url);
  return readManifestIntegrity(manifestTarget, key);
}

async function resolveExpectedModuleIntegrity(options, variant) {
  if (options.moduleIntegrity !== undefined && options.moduleIntegrity !== null) {
    if (typeof options.moduleIntegrity !== "string" || !SHA384_SRI_RE.test(options.moduleIntegrity)) {
      throw new Error(\`Invalid SHA-384 SRI digest for ${t.pkgName} JS glue: \${String(options.moduleIntegrity)}\`);
    }
    return options.moduleIntegrity;
  }
  if (options.allowUnverified === true) {
    return null;
  }
  if (options.moduleUrl !== undefined) {
    throw new Error(
      "Missing required SHA-384 moduleIntegrity for custom ${t.pkgName} moduleUrl; pass options.moduleIntegrity or explicitly set allowUnverified: true",
    );
  }
  const key = \`\${variant}/${t.wasmStem}.js\`;
  const builtin = BUILTIN_WASM_INTEGRITY && typeof BUILTIN_WASM_INTEGRITY === "object"
    ? BUILTIN_WASM_INTEGRITY[key]
    : undefined;
  if (typeof builtin === "string" && SHA384_SRI_RE.test(builtin)) {
    return builtin;
  }
  const manifestTarget = options.manifestUrl ?? new URL("./manifest.json", import.meta.url);
  return readManifestIntegrity(manifestTarget, key);
}

async function verifyModuleTargetIntegrity(moduleTarget, expectedSri) {
  if (!expectedSri) return;
  const url = typeof moduleTarget === "string" ? new URL(moduleTarget, import.meta.url) : moduleTarget;
  if (url.protocol === "file:" && typeof process !== "undefined" && process.versions?.node) {
    const { readFile } = await import("node:fs/promises");
    const bytes = await readFile(url);
    await verifyBytesSha384(bytes, expectedSri, url.href);
    return;
  }
  const res = await fetch(url, {
    integrity: expectedSri,
    credentials: "same-origin",
    redirect: "error",
  });
  if (!res.ok) {
    throw new Error(\`Failed to fetch ${t.pkgName} JS glue (\${res.status}): \${url.href}\`);
  }
  const bytes = new Uint8Array(await res.arrayBuffer());
  await verifyBytesSha384(bytes, expectedSri, url.href);
}

/**
 * Initialize and cache the \`${t.pkgName}\` WebAssembly module.
 * Works in both browsers (\`fetch\`) and Node.js (\`file://\`).
 * Fails closed without verified SHA-384 SRI digests for both the JS glue and Wasm binary
 * unless \`allowUnverified: true\` is passed.
 */
export async function ${t.initFn}(options = {}) {
  const variant = resolveVariant(options.variant);
  const hasEphemeralInput = Boolean(options.wasmBytes || options.wasmModule);
  const customKey =
    options.moduleUrl || options.moduleIntegrity || options.wasmUrl || options.wasmIntegrity || options.manifestUrl || options.allowUnverified || hasEphemeralInput
      ? \`\${variant}:\${String(options.moduleUrl ?? "")}:\${String(options.moduleIntegrity ?? "")}:\${String(options.wasmUrl ?? "")}:\${String(options.wasmIntegrity ?? "")}:\${String(options.manifestUrl ?? "")}:\${Boolean(options.allowUnverified)}:\${hasEphemeralInput ? "direct" : ""}\`
      : variant;

  const existing = loaded.get(customKey);
  if (existing && !hasEphemeralInput) return existing;

  const ready = (async () => {
    const moduleTarget = options.moduleUrl ?? new URL(\`./\${variant}/${t.wasmStem}.js\`, import.meta.url);
    let wasmInitArg;

    if (options.wasmModule) {
      if (options.wasmIntegrity !== undefined && options.wasmIntegrity !== null) {
        throw new Error(
          "Cannot verify SHA-384 wasmIntegrity on a precompiled WebAssembly.Module for ${t.pkgName}; pass wasmBytes or wasmUrl instead",
        );
      }
      if (options.allowUnverified !== true) {
        throw new Error(
          "Precompiled wasmModule cannot be SHA-384 verified for ${t.pkgName}; pass wasmBytes/wasmUrl with wasmIntegrity or explicitly set allowUnverified: true",
        );
      }
      wasmInitArg = options.wasmModule;
    } else if (options.wasmBytes) {
      const expectedSri = await resolveExpectedIntegrity(options, variant);
      const bytes = toBytes(options.wasmBytes);
      if (expectedSri) {
        await verifyBytesSha384(bytes, expectedSri, "${t.pkgName} Wasm bytes");
        wasmInitArg = await WebAssembly.compile(bytes);
      } else {
        wasmInitArg = bytes;
      }
    } else {
      const expectedSri = await resolveExpectedIntegrity(options, variant);
      const wasmTarget = options.wasmUrl ?? new URL(\`./\${variant}/${t.wasmStem}_bg.wasm\`, import.meta.url);
      const url = typeof wasmTarget === "string" ? new URL(wasmTarget, import.meta.url) : wasmTarget;
      if (url.protocol === "file:" && typeof process !== "undefined" && process.versions?.node) {
        const { readFile } = await import("node:fs/promises");
        const bytes = await readFile(url);
        if (expectedSri) {
          await verifyBytesSha384(bytes, expectedSri, url.href);
          wasmInitArg = await WebAssembly.compile(bytes);
        } else {
          wasmInitArg = bytes;
        }
      } else if (expectedSri) {
        const res = await fetch(url, {
          integrity: expectedSri,
          credentials: "same-origin",
          redirect: "error",
        });
        if (!res.ok) {
          throw new Error(\`Failed to fetch ${t.pkgName} Wasm (\${res.status}): \${url.href}\`);
        }
        const bytes = new Uint8Array(await res.arrayBuffer());
        await verifyBytesSha384(bytes, expectedSri, url.href);
        wasmInitArg = await WebAssembly.compile(bytes);
      } else {
        wasmInitArg = url;
      }
    }

    const expectedModuleSri = await resolveExpectedModuleIntegrity(options, variant);
    await verifyModuleTargetIntegrity(moduleTarget, expectedModuleSri);
    const mod = await import(typeof moduleTarget === "string" ? moduleTarget : moduleTarget.href);
    await mod.default({ module_or_path: wasmInitArg });
    return mod;
  })();

  if (!hasEphemeralInput) {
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
  return mod.verify_xml_signatures_with_trust_json(bytes, ...parseTrustOptions(options.trust));
}

function parseTrustOptions(trust) {
  const {
    trustAnchors,
    intermediates = [],
    crls = [],
    ocspResponses = [],
    verificationTimeUnixSeconds = Math.floor(Date.now() / 1000),
    requireRevocation = false,
  } = trust;
  if (!Number.isSafeInteger(verificationTimeUnixSeconds) || verificationTimeUnixSeconds <= 0) {
    throw new TypeError("verificationTimeUnixSeconds must be a positive safe integer");
  }
  return [
    toDerArray(trustAnchors),
    toDerArray(intermediates),
    toDerArray(crls),
    toDerArray(ocspResponses),
    BigInt(verificationTimeUnixSeconds),
    requireRevocation,
  ];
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

/**
 * Auto-detect PLATEAU CityGML, LandXML, or GSI DEM (XML/ZIP) and return a unified tagged 3D scene JSON.
 */
export async function inspect3dSceneJson(input, options = {}) {
  const mod = await ${t.initFn}(options);
  return mod.inspect_3d_scene_json(toBytes(input));
}

/**
 * Auto-detect PLATEAU CityGML, LandXML, or GSI DEM (XML/ZIP) and export as Wavefront OBJ.
 */
export async function export3dObj(input, options = {}) {
  const mod = await ${t.initFn}(options);
  return mod.export_3d_obj(toBytes(input));
}

/**
 * Auto-detect PLATEAU CityGML, LandXML, or GSI DEM (XML/ZIP) and export as Binary glTF 2.0 (GLB).
 */
export async function export3dGlb(input, options = {}) {
  const mod = await ${t.initFn}(options);
  return mod.export_3d_glb(toBytes(input), options.colorMode ?? undefined);
}

/**
 * Extract a compact local-metric 3D building scene JSON for a PLATEAU CityGML document.
 */
export async function inspectPlateau3dSceneJson(input, options = {}) {
  const mod = await ${t.initFn}(options);
  return mod.inspect_plateau_3d_scene_json(toBytes(input));
}

/**
 * Render an isometric 3D SVG for a PLATEAU CityGML document.
 */
export async function renderPlateauIsometricSvg(input, options = {}) {
  const mod = await ${t.initFn}(options);
  return mod.render_plateau_isometric_svg(toBytes(input), serializeOptionalJson(options.camera));
}

/**
 * Export a PLATEAU CityGML document as an RFC 7946 GeoJSON FeatureCollection string.
 */
export async function exportPlateauGeojson(input, options = {}) {
  const mod = await ${t.initFn}(options);
  return mod.export_plateau_geojson(toBytes(input));
}

/**
 * Export a PLATEAU CityGML document as a Wavefront OBJ 3D mesh string.
 */
export async function exportPlateauObj(input, options = {}) {
  const mod = await ${t.initFn}(options);
  return mod.export_plateau_obj(toBytes(input));
}

/**
 * Export a PLATEAU CityGML document as a Binary glTF 2.0 (GLB) byte buffer.
 */
export async function exportPlateauGlb(input, options = {}) {
  const mod = await ${t.initFn}(options);
  return mod.export_plateau_glb(toBytes(input), options.colorMode ?? undefined);
}

/**
 * Statically audit raw PDF bytes for JS, active actions, XFA, URIs, embedded files, and Shadow Attacks.
 */
export async function auditPdfSecurityJson(input, options = {}) {
  const mod = await ${t.initFn}(options);
  return mod.audit_pdf_security_json(toBytes(input));
}

/**
 * Inspect raw PDF bytes and return structured metadata, XMP, text, and embedded file list as JSON.
 */
export async function inspectPdfJson(input, options = {}) {
  const mod = await ${t.initFn}(options);
  return mod.inspect_pdf_json(toBytes(input));
}

/**
 * Render up to \`maxPages\` (default 16) PDF pages into pure-Rust Strict-CSP-safe SVG markup as JSON.
 */
export async function renderPdfPagesSvgJson(input, options = {}) {
  const mod = await ${t.initFn}(options);
  return mod.render_pdf_pages_svg_json(toBytes(input), options.maxPages ?? undefined);
}

/**
 * Render a single 1-indexed PDF page into a pure-Rust Strict-CSP-safe SVG string.
 */
export async function renderPdfPageSvg(input, pageNumber = 1, options = {}) {
  const mod = await ${t.initFn}(options);
  return mod.render_pdf_page_svg(toBytes(input), pageNumber);
}

/**
 * Verify PDF / PAdES signatures (ByteRange, CMS/CAdES, RFC 3161 DocTimeStamp, Shadow Attack check).
 * Pass the original PDF bytes. Requires the full variant.
 */
export async function verifyPdfSignaturesJson(input, options = {}) {
  if (typeof input === "string") {
    throw new TypeError("PDF signature verification requires the original PDF bytes");
  }
  const mod = await ${t.initFn}(options);
  if (typeof mod.verify_pdf_signatures_json !== "function") {
    throw new Error('verifyPdfSignaturesJson requires the ${t.pkgName} "full" variant');
  }
  const bytes = toBytes(input);
  if (options.trust === undefined) {
    return mod.verify_pdf_signatures_json(bytes);
  }
  return mod.verify_pdf_signatures_with_trust_json(bytes, ...parseTrustOptions(options.trust));
}

/**
 * Statically audit raw OOXML (.docx / .xlsx / .pptx) bytes for macros, active external links,
 * DDE, OLE/ActiveX, XXE, Zip Slip, encrypted containers, and review disclosures.
 * Requires the full variant.
 */
export async function auditOoxmlJson(input, options = {}) {
  const mod = await ${t.initFn}(options);
  if (typeof mod.audit_ooxml_json !== "function") {
    throw new Error('auditOoxmlJson requires the ${t.pkgName} "full" variant');
  }
  return mod.audit_ooxml_json(toBytes(input), options.filename ?? undefined);
}

/**
 * Inspect an OOXML attachment's OPC metadata, structure, media assets, and unrendered objects as JSON.
 * Requires the full variant.
 */
export async function inspectOoxmlJson(input, options = {}) {
  const mod = await ${t.initFn}(options);
  if (typeof mod.inspect_ooxml_json !== "function") {
    throw new Error('inspectOoxmlJson requires the ${t.pkgName} "full" variant');
  }
  return mod.inspect_ooxml_json(toBytes(input));
}

/**
 * Render an OOXML attachment (DOCX / XLSX / PPTX) into deterministic Strict-CSP HTML5 + CSS Paged Media
 * together with its Mode A RenderEnvelope as JSON. Requires the full variant.
 */
export async function renderOoxmlHtmlJson(input, options = {}) {
  const mod = await ${t.initFn}(options);
  if (typeof mod.render_ooxml_html_json !== "function") {
    throw new Error('renderOoxmlHtmlJson requires the ${t.pkgName} "full" variant');
  }
  return mod.render_ooxml_html_json(toBytes(input));
}

/**
 * Render a PPTX attachment into deterministic Strict-CSP SVGs together with its Mode A RenderEnvelope as JSON.
 * Requires the full variant.
 */
export async function renderPptxSlidesSvgJson(input, options = {}) {
  const mod = await ${t.initFn}(options);
  if (typeof mod.render_pptx_slides_svg_json !== "function") {
    throw new Error('renderPptxSlidesSvgJson requires the ${t.pkgName} "full" variant');
  }
  return mod.render_pptx_slides_svg_json(toBytes(input));
}

/**
 * Render an OOXML attachment into deterministic Lane C IR JSON together with its Mode A RenderEnvelope as JSON.
 * Requires the full variant.
 */
export async function renderOoxmlIrJson(input, options = {}) {
  const mod = await ${t.initFn}(options);
  if (typeof mod.render_ooxml_ir_json !== "function") {
    throw new Error('renderOoxmlIrJson requires the ${t.pkgName} "full" variant');
  }
  return mod.render_ooxml_ir_json(toBytes(input));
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
  moduleIntegrity?: string;
  wasmUrl?: string | URL;
  wasmBytes?: Uint8Array | ArrayBuffer | ArrayBufferView;
  wasmModule?: WebAssembly.Module;
  wasmIntegrity?: string;
  manifestUrl?: string | URL;
  allowUnverified?: boolean;
}

export function computeBytesSha384Sri(input: ${t.inputType}): Promise<string>;

export function verifyBytesSha384(
  input: ${t.inputType},
  expectedSri: string,
  label?: string,
): Promise<string>;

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

export type Scene3dColorMode =
  | "height_and_risk"
  | "height"
  | "disaster_risk"
  | "usage"
  | "elevation"
  | "slope"
  | "surface";

export interface Export3dGlbOptions extends ${t.initOptionsType} {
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

export interface RenderPlateauSvgOptions extends ${t.initOptionsType} {
  camera?: PlateauCameraOptions | string;
}

export function inspect3dSceneJson(
  input: ${t.inputType},
  options?: ${t.initOptionsType},
): Promise<string>;

export function export3dObj(
  input: ${t.inputType},
  options?: ${t.initOptionsType},
): Promise<string>;

export function export3dGlb(
  input: ${t.inputType},
  options?: Export3dGlbOptions,
): Promise<Uint8Array>;

export function inspectPlateau3dSceneJson(
  input: ${t.inputType},
  options?: ${t.initOptionsType},
): Promise<string>;

export function renderPlateauIsometricSvg(
  input: ${t.inputType},
  options?: RenderPlateauSvgOptions,
): Promise<string>;

export function exportPlateauGeojson(
  input: ${t.inputType},
  options?: ${t.initOptionsType},
): Promise<string>;

export function exportPlateauObj(
  input: ${t.inputType},
  options?: ${t.initOptionsType},
): Promise<string>;

export function exportPlateauGlb(
  input: ${t.inputType},
  options?: Export3dGlbOptions,
): Promise<Uint8Array>;

export interface RenderPdfPagesSvgOptions extends ${t.initOptionsType} {
  maxPages?: number;
}

export function auditPdfSecurityJson(
  input: ${t.derType},
  options?: ${t.initOptionsType},
): Promise<string>;

export function inspectPdfJson(
  input: ${t.derType},
  options?: ${t.initOptionsType},
): Promise<string>;

export function renderPdfPagesSvgJson(
  input: ${t.derType},
  options?: RenderPdfPagesSvgOptions,
): Promise<string>;

export function renderPdfPageSvg(
  input: ${t.derType},
  pageNumber?: number,
  options?: ${t.initOptionsType},
): Promise<string>;

export function verifyPdfSignaturesJson(
  input: ${t.derType},
  options?: VerifyXmlSignaturesOptions,
): Promise<string>;

export interface AuditOoxmlOptions extends ${t.initOptionsType} {
  filename?: string;
}

export function auditOoxmlJson(
  input: ${t.derType},
  options?: AuditOoxmlOptions,
): Promise<string>;

export function inspectOoxmlJson(
  input: ${t.derType},
  options?: ${t.initOptionsType},
): Promise<string>;

export function renderOoxmlHtmlJson(
  input: ${t.derType},
  options?: ${t.initOptionsType},
): Promise<string>;

export function renderPptxSlidesSvgJson(
  input: ${t.derType},
  options?: ${t.initOptionsType},
): Promise<string>;

export function renderOoxmlIrJson(
  input: ${t.derType},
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
