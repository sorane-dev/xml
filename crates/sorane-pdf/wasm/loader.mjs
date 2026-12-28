// SPDX-License-Identifier: MIT OR Apache-2.0

const loaded = new Map();
const textEncoder = new TextEncoder();

function resolveVariant(variant) {
  const name = variant ?? "full";
  if (name !== "full" && name !== "compact") {
    throw new Error(`Unknown @sorane/pdf variant: ${name} (expected "full" or "compact")`);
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

function toDerArray(items) {
  if (items === undefined || items === null) return [];
  if (!Array.isArray(items)) {
    throw new TypeError("expected an array of DER byte buffers");
  }
  return items.map((item) => toBytes(item));
}

function serializeOptionalJson(value) {
  if (value === undefined || value === null) return undefined;
  return typeof value === "string" ? value : JSON.stringify(value);
}

/**
 * Initialize and cache the `@sorane/pdf` WebAssembly module.
 * Works in both browsers (`fetch`) and Node.js (`file://`).
 */
export async function initPdf(options = {}) {
  const variant = resolveVariant(options.variant);
  const customKey =
    options.moduleUrl || options.wasmUrl || options.wasmBytes
      ? `${variant}:${String(options.moduleUrl ?? "")}:${String(options.wasmUrl ?? "")}:${options.wasmBytes ? "bytes" : ""}`
      : variant;

  const existing = loaded.get(customKey);
  if (existing && !options.wasmBytes) return existing;

  const ready = (async () => {
    const moduleTarget = options.moduleUrl ?? new URL(`./${variant}/sorane_pdf.js`, import.meta.url);
    const mod = await import(typeof moduleTarget === "string" ? moduleTarget : moduleTarget.href);

    if (options.wasmBytes) {
      await mod.default({ module_or_path: options.wasmBytes });
    } else {
      const wasmTarget = options.wasmUrl ?? new URL(`./${variant}/sorane_pdf_bg.wasm`, import.meta.url);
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
 * Inspect raw PDF bytes and return a JSON string describing metadata, XMP, text, and embedded files.
 */
export async function inspectPdfJson(input, options = {}) {
  const mod = await initPdf(options);
  return mod.inspect_pdf_json(toBytes(input));
}

/**
 * Inspect raw PDF bytes and return the parsed inspection object.
 */
export async function inspectPdf(input, options = {}) {
  return JSON.parse(await inspectPdfJson(input, options));
}

/**
 * Render a single 1-indexed PDF page into a Strict-CSP-safe standalone SVG document.
 */
export async function renderPdfPageSvg(input, pageNumber, options = {}) {
  const mod = await initPdf(options);
  return mod.render_pdf_page_svg(toBytes(input), pageNumber);
}

/**
 * Render up to `options.maxPages` (default 16) PDF pages into Strict-CSP-safe SVG records as JSON.
 */
export async function renderPdfPagesSvgJson(input, options = {}) {
  const mod = await initPdf(options);
  return mod.render_pdf_pages_svg_json(toBytes(input), options.maxPages);
}

/**
 * Render up to `options.maxPages` (default 16) PDF pages into Strict-CSP-safe SVG page objects.
 */
export async function renderPdfPagesSvg(input, options = {}) {
  return JSON.parse(await renderPdfPagesSvgJson(input, options));
}

/**
 * Render up to `options.maxPages` (default 16) PDF pages into a Strict-CSP-safe HTML fragment.
 */
export async function renderPdfPagesHtml(input, options = {}) {
  const mod = await initPdf(options);
  return mod.render_pdf_pages_html(toBytes(input), options.maxPages);
}

/**
 * Statically audit raw PDF bytes for active content, XFA, URIs, embedded files, and Shadow Attacks.
 */
export async function auditPdfSecurityJson(input, options = {}) {
  const mod = await initPdf(options);
  return mod.audit_pdf_security_json(toBytes(input), serializeOptionalJson(options.audit));
}

/**
 * Statically audit raw PDF bytes and return the parsed audit report object.
 */
export async function auditPdfSecurity(input, options = {}) {
  return JSON.parse(await auditPdfSecurityJson(input, options));
}

/**
 * Disarm active PDF content (CDR) and return JSON `{ report, disarmed_pdf_base64 }`.
 */
export async function disarmPdfJson(input, options = {}) {
  const mod = await initPdf(options);
  return mod.disarm_pdf_json(toBytes(input), serializeOptionalJson(options.disarm));
}

/**
 * Disarm active PDF content (CDR) and return reconstructed PDF bytes (`Uint8Array`).
 */
export async function disarmPdfBytes(input, options = {}) {
  const mod = await initPdf(options);
  return mod.disarm_pdf_bytes(toBytes(input), serializeOptionalJson(options.disarm));
}

/**
 * Embed one PDF/A-3 Associated File attachment via an incremental update.
 */
export async function embedPdfAttachment(pdfBytes, payload, attachmentOptions, options = {}) {
  const mod = await initPdf(options);
  return mod.embed_pdf_attachment(
    toBytes(pdfBytes),
    toBytes(payload),
    serializeOptionalJson(attachmentOptions) ?? "{}",
  );
}

/**
 * Embed uncompressed XMP metadata XML into Catalog `/Metadata` via an incremental update.
 */
export async function embedPdfXmp(pdfBytes, xmpBytes, options = {}) {
  const mod = await initPdf(options);
  return mod.embed_pdf_xmp(toBytes(pdfBytes), toBytes(xmpBytes));
}

/**
 * Embed one PDF/A-3 Associated File and optional XMP metadata in a single incremental update.
 */
export async function embedPdfA3Hybrid(pdfBytes, payload, attachmentOptions, options = {}) {
  const mod = await initPdf(options);
  const xmp = options.xmp !== undefined && options.xmp !== null ? toBytes(options.xmp) : undefined;
  return mod.embed_pdf_a3_hybrid(
    toBytes(pdfBytes),
    toBytes(payload),
    xmp,
    serializeOptionalJson(attachmentOptions) ?? "{}",
  );
}

/**
 * Return bundled Japanese public-document CA trust presets (empty in `compact` variant).
 */
export async function trustPresets(options = {}) {
  const mod = await initPdf(options);
  return JSON.parse(mod.trust_presets_json());
}

/**
 * Convert an IEEE P1363 raw ECDSA signature (`r || s`, e.g. from `crypto.subtle.sign`) to ASN.1 DER.
 */
export async function ecdsaP1363ToDer(rawSignature, options = {}) {
  const mod = await initPdf(options);
  return mod.ecdsa_p1363_to_der(toBytes(rawSignature));
}

/**
 * Verify PDF / PAdES signatures and optional offline certificate paths. Requires the `full` variant.
 */
export async function verifyPdfSignaturesJson(input, options = {}) {
  if (typeof input === "string") {
    throw new TypeError("PAdES verification requires original PDF bytes");
  }
  const mod = await initPdf(options);
  if (typeof mod.verify_pdf_signatures_json !== "function") {
    throw new Error('verifyPdfSignaturesJson requires the @sorane/pdf "full" variant');
  }
  const bytes = toBytes(input);
  if (options.trust === undefined) {
    return mod.verify_pdf_signatures_json(bytes);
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
  return mod.verify_pdf_signatures_with_trust_json(
    bytes,
    toDerArray(trustAnchors),
    toDerArray(intermediates),
    toDerArray(crls),
    toDerArray(ocspResponses),
    BigInt(verificationTimeUnixSeconds),
    Boolean(requireRevocation),
  );
}

/**
 * Verify PDF / PAdES signatures and return parsed verification objects. Requires the `full` variant.
 */
export async function verifyPdfSignatures(input, options = {}) {
  return JSON.parse(await verifyPdfSignaturesJson(input, options));
}

/**
 * Prepare a two-phase PAdES-B-B / PAdES-B-T signature handle for WebCrypto, HSM, or KMS signing.
 * Call `handle.finalize(signatureDer, tsaTokenDer?)` or `handle.free()` when finished.
 */
export async function preparePadesSignature(
  pdfBytes,
  signerCertDer,
  signOptions = {},
  options = {},
) {
  const mod = await initPdf(options);
  if (typeof mod.prepare_pades_signature !== "function") {
    throw new Error('preparePadesSignature requires the @sorane/pdf "full" variant');
  }
  const chain = toDerArray(options.chainCertsDer ?? signOptions.chainCertsDer ?? []);
  const handle = mod.prepare_pades_signature(
    toBytes(pdfBytes),
    toBytes(signerCertDer),
    chain,
    serializeOptionalJson(signOptions),
  );
  return {
    signedAttrsDer() {
      return handle.signed_attrs_der();
    },
    byteRange() {
      return Array.from(handle.byte_range());
    },
    finalize(signatureDer, signatureTimestampTokenDer) {
      try {
        return handle.finalize(
          toBytes(signatureDer),
          signatureTimestampTokenDer ? toBytes(signatureTimestampTokenDer) : undefined,
        );
      } finally {
        handle.free();
      }
    },
    free() {
      handle.free();
    },
  };
}

/**
 * Sign a PDF using browser/Node WebCrypto (`crypto.subtle.sign`), automatically converting
 * ECDSA IEEE P1363 `(r || s)` output to ASN.1 DER `ECDSA-Sig-Value`.
 */
export async function signPdfPadesWebCrypto(pdfBytes, params, options = {}) {
  const {
    privateKey,
    signerCertDer,
    chainCertsDer = [],
    signatureTimestampTokenDer,
    subtle = globalThis.crypto?.subtle,
    signOptions = {},
  } = params ?? {};
  if (!subtle) {
    throw new Error("WebCrypto SubtleCrypto is not available in this environment");
  }
  if (!privateKey) {
    throw new TypeError("params.privateKey (CryptoKey) is required");
  }

  const keyAlg = privateKey.algorithm?.name;
  const namedCurve = privateKey.algorithm?.namedCurve;
  const hashName =
    params.hash ??
    privateKey.algorithm?.hash?.name ??
    (namedCurve === "P-384" ? "SHA-384" : namedCurve === "P-521" ? "SHA-512" : "SHA-256");

  const digestMap = {
    "SHA-256": "sha256",
    "SHA-384": "sha384",
    "SHA-512": "sha512",
  };
  const digestAlg = signOptions.digest_algorithm ?? digestMap[hashName];
  if (!digestAlg) {
    throw new Error(`Unsupported WebCrypto hash algorithm: ${String(hashName)}`);
  }

  let sigAlg = signOptions.signature_algorithm;
  let webCryptoAlg;
  let isEcdsa = false;
  if (keyAlg === "ECDSA") {
    isEcdsa = true;
    sigAlg ??= `ecdsa-${digestAlg}`;
    webCryptoAlg = { name: "ECDSA", hash: { name: hashName } };
  } else if (keyAlg === "RSASSA-PKCS1-v1_5") {
    sigAlg ??= `rsa-pkcs1v15-${digestAlg}`;
    webCryptoAlg = { name: "RSASSA-PKCS1-v1_5" };
  } else {
    throw new Error(`Unsupported WebCrypto key algorithm for PAdES: ${String(keyAlg)}`);
  }

  const prepared = await preparePadesSignature(
    pdfBytes,
    signerCertDer,
    {
      ...signOptions,
      digest_algorithm: digestAlg,
      signature_algorithm: sigAlg,
    },
    { ...options, chainCertsDer },
  );

  let finalized = false;
  try {
    const attrs = prepared.signedAttrsDer();
    const rawSig = new Uint8Array(await subtle.sign(webCryptoAlg, privateKey, attrs));
    const cmsSig = isEcdsa ? await ecdsaP1363ToDer(rawSig, options) : rawSig;
    finalized = true;
    return prepared.finalize(cmsSig, signatureTimestampTokenDer);
  } finally {
    if (!finalized) {
      prepared.free();
    }
  }
}

/**
 * Append a `/DSS` (Document Security Store) incremental update (PAdES-B-LT).
 */
export async function appendPdfDss(pdfBytes, dss, options = {}) {
  const mod = await initPdf(options);
  if (typeof mod.append_pdf_dss !== "function") {
    throw new Error('appendPdfDss requires the @sorane/pdf "full" variant');
  }
  return mod.append_pdf_dss(
    toBytes(pdfBytes),
    toDerArray(dss?.certs),
    toDerArray(dss?.crls),
    toDerArray(dss?.ocsps),
    serializeOptionalJson(dss?.vri),
  );
}

/**
 * Prepare a two-phase `ETSI.RFC3161` Document TimeStamp (`PAdES-B-LTA`).
 */
export async function preparePdfDocTimestamp(pdfBytes, docTsOptions = {}, options = {}) {
  const mod = await initPdf(options);
  if (typeof mod.prepare_pdf_doc_timestamp !== "function") {
    throw new Error('preparePdfDocTimestamp requires the @sorane/pdf "full" variant');
  }
  const handle = mod.prepare_pdf_doc_timestamp(
    toBytes(pdfBytes),
    serializeOptionalJson(docTsOptions),
  );
  return {
    byteRange() {
      return Array.from(handle.byte_range());
    },
    timestampReqDer(digestAlgorithm = "sha256") {
      return handle.timestamp_req_der(digestAlgorithm);
    },
    finalize(timestampTokenDer) {
      try {
        return handle.finalize(toBytes(timestampTokenDer));
      } finally {
        handle.free();
      }
    },
    free() {
      handle.free();
    },
  };
}
