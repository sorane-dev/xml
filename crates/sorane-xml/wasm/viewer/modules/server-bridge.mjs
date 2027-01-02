// SPDX-License-Identifier: MIT OR Apache-2.0

/**
 * Same-Origin Server Cooperation Bridge for `viewer-strict`:
 *   1. Signed Official XSL / `xml_view` Catalog (`--xsl-catalog`) — resolves missing stylesheets
 *      by form/root ID without ever uploading XML document contents.
 *   2. Zero-Content Audit Telemetry (`--audit-telemetry`) — emits SHA-256 + verification status
 *      + audit finding codes only (never document text or PII) to same-origin SIEM endpoints.
 *   3. Zero-Upload LTV Upgrade (`--tsa-proxy` + `--revocation-proxy`) — transmits only SHA-256
 *      digests / RFC 3161 TimeStampReq DER and builds a verifiable offline LTV evidence bundle.
 */

function assertSameOriginEndpoint(rawUrl, baseHref) {
  if (typeof rawUrl !== "string" || !rawUrl.trim()) return null;
  const base = new URL(baseHref);
  const resolved = new URL(rawUrl, base);
  if (resolved.origin !== base.origin || !/^https?:$/.test(resolved.protocol)) {
    throw new Error(`Cross-origin server-bridge endpoint rejected: ${resolved.href}`);
  }
  return resolved.href;
}

function bytesToBase64Local(bytes) {
  let binary = "";
  const step = 0x8000;
  for (let i = 0; i < bytes.length; i += step) {
    binary += String.fromCharCode(...bytes.subarray(i, i + step));
  }
  return btoa(binary);
}

async function verifyIntegritySha384(bytes, expected, subtle = globalThis.crypto?.subtle) {
  if (!expected) {
    throw new Error("Signed catalog entry must declare a sha384 integrity hash.");
  }
  if (!expected.startsWith("sha384-")) {
    throw new Error(`Unsupported catalog integrity prefix: ${expected}`);
  }
  if (!subtle) {
    throw new Error("SubtleCrypto is required to verify catalog artifact integrity.");
  }
  const digest = new Uint8Array(await subtle.digest("SHA-384", bytes));
  const actual = `sha384-${bytesToBase64Local(digest)}`;
  if (actual !== expected) {
    throw new Error(`Catalog artifact SHA-384 mismatch (expected ${expected}, got ${actual})`);
  }
  return true;
}

/**
 * Create a client for a same-origin signed XSL / `xml_view` catalog (`--xsl-catalog`).
 * Matches by `{ rootTag, namespace, formId, stylesheetHref }` without sending document body.
 */
export function createXslCatalogClient({
  catalogUrl,
  baseHref = typeof window !== "undefined" ? window.location.href : "https://localhost/",
  fetcher = typeof fetch === "function" ? fetch.bind(globalThis) : undefined,
  subtle = globalThis.crypto?.subtle,
} = {}) {
  const manifestHref = assertSameOriginEndpoint(catalogUrl, baseHref);
  let manifestPromise;
  const artifactCache = new Map();

  async function loadManifest() {
    if (!manifestHref || !fetcher) return null;
    if (!manifestPromise) {
      manifestPromise = fetcher(manifestHref, {
        credentials: "same-origin",
        redirect: "error",
        headers: { Accept: "application/json" },
      }).then((res) => {
        if (!res.ok) throw new Error(`XSL catalog manifest HTTP ${res.status}`);
        return res.json();
      });
      manifestPromise.catch(() => {
        manifestPromise = undefined;
      });
    }
    return manifestPromise;
  }

  return {
    enabled: Boolean(manifestHref),
    async resolveForMetadata({ rootTag = "", namespace = "", formId = "", stylesheetHref = "" } = {}) {
      const manifest = await loadManifest();
      const entries = Array.isArray(manifest?.entries) ? manifest.entries : [];
      const match = entries.find((entry) => {
        if (entry.form_id && formId && entry.form_id === formId) return true;
        if (entry.stylesheet_href && stylesheetHref && stylesheetHref.endsWith(entry.stylesheet_href)) return true;
        if (entry.root_tag && rootTag && entry.root_tag === rootTag) {
          if (!entry.namespace || entry.namespace === namespace) return true;
        }
        return false;
      });
      if (!match) return null;

      const artifactHref = assertSameOriginEndpoint(match.url, baseHref);
      const cacheKey = `${artifactHref}#${match.sha384 || ""}`;
      if (!artifactCache.has(cacheKey)) {
        const res = await fetcher(artifactHref, { credentials: "same-origin", redirect: "error" });
        if (!res.ok) throw new Error(`XSL catalog artifact HTTP ${res.status} (${match.id})`);
        const bytes = new Uint8Array(await res.arrayBuffer());
        await verifyIntegritySha384(bytes, match.sha384, subtle);
        artifactCache.set(cacheKey, bytes);
      }
      return {
        id: match.id,
        kind: match.kind === "xml_view" ? "xml_view" : "xsl",
        label: match.label || match.id,
        bytes: artifactCache.get(cacheKey),
      };
    },
  };
}

/**
 * Send strictly zero-content audit telemetry metadata to a same-origin SIEM endpoint.
 * Document text, filenames containing PII, and raw XML are never included.
 */
export async function sendZeroContentAuditTelemetry(
  {
    endpointUrl,
    baseHref = typeof window !== "undefined" ? window.location.href : "https://localhost/",
    fetcher = typeof fetch === "function" ? fetch.bind(globalThis) : undefined,
  },
  {
    sha256,
    format,
    docKind = "unknown",
    verificationStatus = "unknown",
    securityAuditSafe = true,
    findingCodes = [],
    ivsCount = 0,
    piiCount = 0,
  },
) {
  const href = assertSameOriginEndpoint(endpointUrl, baseHref);
  if (!href || !fetcher) return { sent: false };
  const payload = {
    schema: "sorane.audit_telemetry.v1",
    timestamp: new Date().toISOString(),
    sha256: typeof sha256 === "string" && /^[0-9a-f]{64}$/i.test(sha256) ? sha256.toLowerCase() : null,
    format: String(format || "unknown"),
    doc_kind: String(docKind),
    verification_status: String(verificationStatus),
    security_audit_safe: Boolean(securityAuditSafe),
    finding_codes: Array.isArray(findingCodes) ? findingCodes.map(String).slice(0, 64) : [],
    ivs_count: Number(ivsCount) || 0,
    pii_count: Number(piiCount) || 0,
  };
  const response = await fetcher(href, {
    method: "POST",
    credentials: "same-origin",
    redirect: "error",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(payload),
  });
  return { sent: response.ok, status: response.status, payload };
}

/**
 * Assemble a zero-upload LTV evidence bundle by sending ONLY hashes / RFC 3161 TimeStampReq DER
 * to the same-origin `/api/tsa` and `/api/revocation` proxies.
 */
export async function upgradeToLtvBundle({
  ltvRequest,
  tsaProxyUrl = "",
  tsaId = "",
  revocationProxyUrl = "",
  baseHref = typeof window !== "undefined" ? window.location.href : "https://localhost/",
  fetcher = typeof fetch === "function" ? fetch.bind(globalThis) : undefined,
} = {}) {
  if (!ltvRequest?.document_sha256 || !fetcher) {
    throw new Error("upgradeToLtvBundle requires an ltvRequest and fetch implementation.");
  }
  const tsaResponses = [];
  if (tsaProxyUrl && tsaId && ltvRequest.document_tsq_der_base64) {
    const tsaHref = assertSameOriginEndpoint(tsaProxyUrl, baseHref);
    const res = await fetcher(tsaHref, {
      method: "POST",
      credentials: "same-origin",
      redirect: "error",
      headers: { "Content-Type": "application/json", Accept: "application/json" },
      body: JSON.stringify({
        tsa_id: tsaId,
        tsq_der_base64: ltvRequest.document_tsq_der_base64,
      }),
    });
    if (!res.ok) throw new Error(`TSA proxy HTTP ${res.status}`);
    const body = await res.json();
    if (body?.tsr_der_base64) tsaResponses.push(body.tsr_der_base64);
  }

  let crls = [];
  let ocsp = [];
  let intermediates = [];
  if (revocationProxyUrl && Array.isArray(ltvRequest.certificate_sha256s) && ltvRequest.certificate_sha256s.length) {
    const revHref = assertSameOriginEndpoint(revocationProxyUrl, baseHref);
    const res = await fetcher(revHref, {
      method: "POST",
      credentials: "same-origin",
      redirect: "error",
      headers: { "Content-Type": "application/json", Accept: "application/json" },
      body: JSON.stringify({
        certificates_sha256: ltvRequest.certificate_sha256s,
        include_server_time: true,
      }),
    });
    if (res.ok) {
      const body = await res.json();
      crls = Array.isArray(body.crls) ? body.crls : [];
      ocsp = Array.isArray(body.ocsp_responses) ? body.ocsp_responses : [];
      intermediates = Array.isArray(body.intermediates) ? body.intermediates : [];
    }
  }

  return {
    version: 1,
    document_sha256: ltvRequest.document_sha256,
    assembled_at_unix: Math.floor(Date.now() / 1000),
    tsa_id: tsaId || null,
    tsa_responses_base64: tsaResponses,
    crls_base64: crls,
    ocsp_responses_base64: ocsp,
    intermediates_base64: intermediates,
  };
}

/**
 * Submit a sanitized static handoff bundle (`sorane.handoff.v1`) to a same-origin backend
 * ingestion endpoint (`--ingest-endpoint` / `data-ingest-endpoint`).
 * Rejects any cross-origin URL and transmits only the pre-audited / CDR-reconstructed bundle.
 */
export async function submitHandoffToServer({
  endpointUrl,
  handoff,
  baseHref = typeof window !== "undefined" ? window.location.href : "https://localhost/",
  fetcher = typeof fetch === "function" ? fetch.bind(globalThis) : undefined,
} = {}) {
  const href = assertSameOriginEndpoint(endpointUrl, baseHref);
  if (!href || !fetcher) {
    throw new Error("submitHandoffToServer requires a same-origin endpointUrl and fetch implementation.");
  }
  if (!handoff || handoff.schema !== "sorane.handoff.v1") {
    throw new Error("submitHandoffToServer requires a valid sorane.handoff.v1 bundle.");
  }
  const response = await fetcher(href, {
    method: "POST",
    credentials: "same-origin",
    redirect: "error",
    headers: {
      "Content-Type": "application/json",
      Accept: "application/json",
    },
    body: JSON.stringify(handoff),
  });
  let body = null;
  try {
    body = await response.json();
  } catch {
    body = null;
  }
  return { ok: response.ok, status: response.status, body };
}
