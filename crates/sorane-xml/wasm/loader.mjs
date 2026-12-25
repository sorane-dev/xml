// SPDX-License-Identifier: MIT OR Apache-2.0

const loaded = new Map();
const textEncoder = new TextEncoder();

function resolveVariant(variant) {
  const name = variant ?? "full";
  if (name !== "full" && name !== "compact") {
    throw new Error(`Unknown @sorane/xml variant: ${name} (expected "full" or "compact")`);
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
 * Initialize and cache the `@sorane/xml` WebAssembly module.
 * Works in both browsers (`fetch`) and Node.js (`file://`).
 */
export async function initXml(options = {}) {
  const variant = resolveVariant(options.variant);
  const customKey =
    options.moduleUrl || options.wasmUrl || options.wasmBytes
      ? `${variant}:${String(options.moduleUrl ?? "")}:${String(options.wasmUrl ?? "")}:${options.wasmBytes ? "bytes" : ""}`
      : variant;

  const existing = loaded.get(customKey);
  if (existing && !options.wasmBytes) return existing;

  const ready = (async () => {
    const moduleTarget = options.moduleUrl ?? new URL(`./${variant}/sorane_xml.js`, import.meta.url);
    const mod = await import(typeof moduleTarget === "string" ? moduleTarget : moduleTarget.href);

    if (options.wasmBytes) {
      await mod.default({ module_or_path: options.wasmBytes });
    } else {
      const wasmTarget = options.wasmUrl ?? new URL(`./${variant}/sorane_xml_bg.wasm`, import.meta.url);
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
  const mod = await initXml(options);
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
  const mod = await initXml(options);
  return mod.disarm_document_json(toBytes(input), serializeOptionalJson(options.disarm));
}

/**
 * Run the unified one-shot security audit, structured IR/Markdown extraction, and CDR pipeline.
 */
export async function processDocumentJson(input, options = {}) {
  const mod = await initXml(options);
  return mod.process_document_json(toBytes(input), serializeOptionalJson(options.pipeline));
}

/**
 * Inspect raw XML or ZIP bytes and return a JSON-serialized document summary.
 */
export async function inspectXmlJson(input, options = {}) {
  const mod = await initXml(options);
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
  const mod = await initXml(options);
  if (typeof mod.verify_xml_signatures_json !== "function") {
    throw new Error('verifyXmlSignaturesJson requires the @sorane/xml "full" variant');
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

export async function inspectXmlMarkdown(input, options = {}) {
  const mod = await initXml(options);
  return mod.inspect_xml_markdown(toBytes(input));
}

export async function inspectXmlHtml(input, options = {}) {
  const mod = await initXml(options);
  return mod.inspect_xml_html(toBytes(input));
}

export async function inspectXmlPrintableHtml(input, options = {}) {
  const mod = await initXml(options);
  return mod.inspect_xml_printable_html(toBytes(input));
}

export async function inspectXmlSvg(input, options = {}) {
  const mod = await initXml(options);
  return mod.inspect_xml_svg(toBytes(input));
}

function serializeViews(views) {
  if (typeof views === "string") return views;
  if (views && typeof views === "object") return JSON.stringify(views);
  throw new TypeError("views must be a JSON string, view object, or array of view objects");
}

export async function inspectXmlWithViewsJson(input, views, options = {}) {
  const mod = await initXml(options);
  return mod.inspect_xml_with_views_json(toBytes(input), serializeViews(views));
}

export async function inspectXmlWithViewsMarkdown(input, views, options = {}) {
  const mod = await initXml(options);
  return mod.inspect_xml_with_views_markdown(toBytes(input), serializeViews(views));
}

export async function inspectXmlWithViewsHtml(input, views, options = {}) {
  const mod = await initXml(options);
  return mod.inspect_xml_with_views_html(toBytes(input), serializeViews(views));
}

export async function inspectXmlWithViewsPrintableHtml(input, views, options = {}) {
  const mod = await initXml(options);
  return mod.inspect_xml_with_views_printable_html(toBytes(input), serializeViews(views));
}

export async function listFormatsJson(options = {}) {
  const mod = await initXml(options);
  const viewsJson = options.views !== undefined ? serializeViews(options.views) : undefined;
  return mod.list_formats_json(viewsJson);
}

export async function validateViewJson(views, options = {}) {
  const mod = await initXml(options);
  return mod.validate_view_json(serializeViews(views));
}

export async function matchViewsJson(input, views, options = {}) {
  const mod = await initXml(options);
  return mod.match_views_json(toBytes(input), serializeViews(views));
}

export async function renderXmlWithXslJson(xmlInput, xslInput, options = {}) {
  const variant = resolveVariant(options.variant);
  const mod = await initXml({ ...options, variant });
  if (typeof mod.render_xml_with_xsl_json !== "function") {
    throw new Error(
      `renderXmlWithXslJson requires the @sorane/xml "full" variant (loaded "${variant}")`,
    );
  }
  return mod.render_xml_with_xsl_json(toBytes(xmlInput), toBytes(xslInput));
}

export async function renderXmlWithXslWithViewsJson(xmlInput, xslInput, views, options = {}) {
  const variant = resolveVariant(options.variant);
  const mod = await initXml({ ...options, variant });
  if (typeof mod.render_xml_with_xsl_with_views_json !== "function") {
    throw new Error(
      `renderXmlWithXslWithViewsJson requires the @sorane/xml "full" variant (loaded "${variant}")`,
    );
  }
  return mod.render_xml_with_xsl_with_views_json(
    toBytes(xmlInput),
    toBytes(xslInput),
    serializeViews(views),
  );
}

export async function renderPackageJson(zipBytes, options = {}) {
  const variant = resolveVariant(options.variant);
  const mod = await initXml({ ...options, variant });
  if (typeof mod.render_package_json !== "function") {
    throw new Error(
      `renderPackageJson requires the @sorane/xml "full" variant (loaded "${variant}")`,
    );
  }
  return mod.render_package_json(toBytes(zipBytes));
}

export async function renderPackageWithViewsJson(zipBytes, views, options = {}) {
  const variant = resolveVariant(options.variant);
  const mod = await initXml({ ...options, variant });
  if (typeof mod.render_package_with_views_json !== "function") {
    throw new Error(
      `renderPackageWithViewsJson requires the @sorane/xml "full" variant (loaded "${variant}")`,
    );
  }
  return mod.render_package_with_views_json(toBytes(zipBytes), serializeViews(views));
}
