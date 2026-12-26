// SPDX-License-Identifier: MIT OR Apache-2.0
// Reference same-origin revocation, AIA, and hash-only TSA proxy for `sorane-xml`
// Strict-CSP viewer (`build.sh --strict-csp --revocation-proxy /api/revocation`).
//
// Contract (see docs/egov-adoption-readiness.md & docs/roadmap-v0.14-v1.0.md):
//   POST /api/revocation
//   Request : {
//     "certificates_sha256": ["<64-hex-lowercase>", ...],
//     "ocsp_requests": [{ "responder_id": "<allowlisted-id>", "request_der_base64": "<base64>" }],
//     "aia_issuers": ["<allowlisted-issuer-id>", ...],
//     "include_server_time": true
//   }
//   Response: {
//     "crls": ["<base64-der>", ...],
//     "ocsp_responses": ["<base64-der>", ...],
//     "intermediates": ["<base64-der>", ...],
//     "server_time": { "unix_seconds": 1798243200, "iso8601": "2026-12-26T00:00:00.000Z" }
//   }
//
//   POST /api/tsa (optional hash-only RFC 3161 timestamp proxy for zero-upload LTV upgrade)
//   Request : { "tsa_id": "<allowlisted-tsa-id>", "tsq_der_base64": "<base64>" }
//   Response: { "tsr_der_base64": "<base64>", "tsa_id": "<allowlisted-tsa-id>" }
//
// Security invariants:
// - Zero SSRF: clients NEVER supply raw URLs. Every upstream URL is resolved strictly
//   from operator-pinned allowlists/maps with `redirect: "error"` and strict byte caps.
// - Zero document upload: only certificate hashes, OCSP/TSA DER queries (hashes/serials),
//   and allowlisted IDs are sent.
// - Zero trust in proxy: all returned DER blobs are cryptographically verified inside
//   the browser's Rust/Wasm engine against the configured trust anchors.

const MAX_CERT_HASHES = 32;
const MAX_OCSP_REQUESTS = 16;
const MAX_AIA_ISSUERS = 16;
const MAX_CRL_BYTES = 16 * 1024 * 1024;
const MAX_OCSP_REQ_BYTES = 8 * 1024;
const MAX_OCSP_RESP_BYTES = 64 * 1024;
const MAX_AIA_CERT_BYTES = 64 * 1024;
const MAX_TSA_REQ_BYTES = 8 * 1024;
const MAX_TSA_RESP_BYTES = 256 * 1024;
const CACHE_TTL_SECONDS = 300;
const HEX_64_RE = /^[0-9a-f]{64}$/;
const ALLOWLIST_ID_RE = /^[a-z0-9][a-z0-9._-]{0,63}$/;

export const DEFAULT_CRL_ALLOWLIST = [
  // Example entries (uncomment and pin to the CAs accepted by your portal):
  // "https://www.gpki.go.jp/jgca/jgrootca.crl",
  // "https://www.gpki.go.jp/osca/OSCA.crl",
  // "https://www.lgpki.go.jp/CRL/ocar2.crl",
];

function bytesToBase64(bytes) {
  let binary = "";
  const chunk = 0x8000;
  for (let i = 0; i < bytes.length; i += chunk) {
    binary += String.fromCharCode(...bytes.subarray(i, i + chunk));
  }
  return btoa(binary);
}

function base64ToBytes(b64, maxBytes) {
  if (typeof b64 !== "string" || !b64.length || b64.length > Math.ceil((maxBytes * 4) / 3) + 8) {
    throw new Error("Base64 payload missing or exceeds limit");
  }
  const binary = atob(b64);
  if (!binary.length || binary.length > maxBytes) {
    throw new Error("Decoded payload size out of bounds");
  }
  const out = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) {
    out[i] = binary.charCodeAt(i);
  }
  return out;
}

function validateUpstreamUrl(url) {
  const parsed = new URL(url);
  if (parsed.protocol !== "https:" && parsed.protocol !== "http:") {
    throw new Error(`Disallowed upstream scheme: ${parsed.protocol}`);
  }
  return parsed.href;
}

async function fetchAllowlistedBinary(url, maxBytes, fetcher = fetch) {
  const href = validateUpstreamUrl(url);
  const response = await fetcher(href, {
    method: "GET",
    redirect: "error",
    cf: { cacheTtl: CACHE_TTL_SECONDS, cacheEverything: true },
  });
  if (!response.ok) {
    throw new Error(`Upstream GET failed (${response.status})`);
  }
  const buf = new Uint8Array(await response.arrayBuffer());
  if (!buf.length || buf.length > maxBytes) {
    throw new Error(`Upstream binary size out of bounds (${buf.length} bytes)`);
  }
  return bytesToBase64(buf);
}

async function postAllowlistedDer(url, bodyBytes, contentType, acceptType, maxRespBytes, fetcher = fetch) {
  const href = validateUpstreamUrl(url);
  const response = await fetcher(href, {
    method: "POST",
    redirect: "error",
    headers: {
      "Content-Type": contentType,
      Accept: acceptType,
    },
    body: bodyBytes,
  });
  if (!response.ok) {
    throw new Error(`Upstream POST failed (${response.status})`);
  }
  const buf = new Uint8Array(await response.arrayBuffer());
  if (!buf.length || buf.length > maxRespBytes) {
    throw new Error(`Upstream DER response size out of bounds (${buf.length} bytes)`);
  }
  return bytesToBase64(buf);
}

function jsonResponse(body, status = 200, extraHeaders = {}) {
  return new Response(JSON.stringify(body), {
    status,
    headers: {
      "Content-Type": "application/json",
      "X-Content-Type-Options": "nosniff",
      ...extraHeaders,
    },
  });
}

function lookupMap(mapOrObj, key) {
  if (!mapOrObj || typeof key !== "string" || !ALLOWLIST_ID_RE.test(key)) return undefined;
  if (mapOrObj instanceof Map) return mapOrObj.get(key);
  return Object.prototype.hasOwnProperty.call(mapOrObj, key) ? mapOrObj[key] : undefined;
}

/**
 * Create a Fetch API handler for `/api/revocation` (CRL + OCSP + AIA + server time).
 * Compatible with Cloudflare Workers, Deno, Bun, and Node 22.
 */
export function createRevocationProxyHandler({
  crlUrls = DEFAULT_CRL_ALLOWLIST,
  crlUrlsByCertHash = {},
  ocspResponders = {},
  aiaIssuers = {},
  fetcher = fetch,
  now = () => new Date(),
} = {}) {
  return async function handleRevocationRequest(request) {
    if (request.method !== "POST") {
      return jsonResponse({ error: "Method Not Allowed" }, 405, { Allow: "POST" });
    }
    let payload;
    try {
      payload = await request.json();
    } catch {
      return jsonResponse({ error: "Invalid JSON body" }, 400);
    }

    const hashes = Array.isArray(payload?.certificates_sha256)
      ? payload.certificates_sha256
        .slice(0, MAX_CERT_HASHES)
        .filter((h) => typeof h === "string" && HEX_64_RE.test(h))
      : [];
    const ocspReqs = Array.isArray(payload?.ocsp_requests)
      ? payload.ocsp_requests.slice(0, MAX_OCSP_REQUESTS)
      : [];
    const aiaIds = Array.isArray(payload?.aia_issuers)
      ? payload.aia_issuers
        .slice(0, MAX_AIA_ISSUERS)
        .filter((id) => typeof id === "string" && ALLOWLIST_ID_RE.test(id))
      : [];

    const currentDate = now();
    const serverTime = {
      unix_seconds: Math.floor(currentDate.getTime() / 1000),
      iso8601: currentDate.toISOString(),
    };

    if (!hashes.length && !ocspReqs.length && !aiaIds.length) {
      return jsonResponse(
        { crls: [], ocsp_responses: [], intermediates: [], server_time: serverTime },
        200,
        { "Cache-Control": "no-store" },
      );
    }

    // 1. Resolve CRL URLs: prefer per-certificate-hash pinned routing when configured.
    const resolvedCrlUrls = new Set();
    for (const hash of hashes) {
      const mapped = crlUrlsByCertHash instanceof Map
        ? crlUrlsByCertHash.get(hash)
        : (Object.prototype.hasOwnProperty.call(crlUrlsByCertHash, hash)
          ? crlUrlsByCertHash[hash]
          : undefined);
      if (Array.isArray(mapped)) {
        for (const u of mapped) resolvedCrlUrls.add(u);
      } else if (typeof mapped === "string") {
        resolvedCrlUrls.add(mapped);
      }
    }
    if (resolvedCrlUrls.size === 0 && hashes.length > 0) {
      for (const u of crlUrls.slice(0, 16)) resolvedCrlUrls.add(u);
    }

    const crls = [];
    for (const url of Array.from(resolvedCrlUrls).slice(0, 16)) {
      try {
        crls.push(await fetchAllowlistedBinary(url, MAX_CRL_BYTES, fetcher));
      } catch {
        // Individual upstream failure should not hide other valid revocation sources.
      }
    }

    // 2. Proxy RFC 6960 OCSP queries to operator-allowlisted responders only.
    const ocspResponses = [];
    for (const item of ocspReqs) {
      const responderUrl = lookupMap(ocspResponders, item?.responder_id);
      if (!responderUrl) continue;
      try {
        const reqDer = base64ToBytes(item.request_der_base64, MAX_OCSP_REQ_BYTES);
        ocspResponses.push(
          await postAllowlistedDer(
            responderUrl,
            reqDer,
            "application/ocsp-request",
            "application/ocsp-response",
            MAX_OCSP_RESP_BYTES,
            fetcher,
          ),
        );
      } catch {
        // Client verifier explicitly marks missing OCSP as unknown/indeterminate.
      }
    }

    // 3. Fetch allowlisted AIA intermediate CA DER certificates.
    const intermediates = [];
    for (const issuerId of new Set(aiaIds)) {
      const issuerUrl = lookupMap(aiaIssuers, issuerId);
      if (!issuerUrl) continue;
      try {
        intermediates.push(await fetchAllowlistedBinary(issuerUrl, MAX_AIA_CERT_BYTES, fetcher));
      } catch {
        // Ignore individual issuer fetch failures.
      }
    }

    return jsonResponse(
      {
        crls,
        ocsp_responses: ocspResponses,
        intermediates,
        server_time: serverTime,
      },
      200,
      { "Cache-Control": `private, max-age=${CACHE_TTL_SECONDS}` },
    );
  };
}

/**
 * Create a Fetch API handler for `/api/tsa` (hash-only RFC 3161 TimeStampReq proxy
 * for zero-upload client-side LTV evidence upgrading).
 */
export function createTsaProxyHandler({
  tsaResponders = {},
  fetcher = fetch,
} = {}) {
  return async function handleTsaRequest(request) {
    if (request.method !== "POST") {
      return jsonResponse({ error: "Method Not Allowed" }, 405, { Allow: "POST" });
    }
    let payload;
    try {
      payload = await request.json();
    } catch {
      return jsonResponse({ error: "Invalid JSON body" }, 400);
    }
    const tsaId = payload?.tsa_id;
    const tsaUrl = lookupMap(tsaResponders, tsaId);
    if (!tsaUrl) {
      return jsonResponse({ error: "Unknown or unallowlisted TSA responder ID" }, 400);
    }
    let reqDer;
    try {
      reqDer = base64ToBytes(payload?.tsq_der_base64, MAX_TSA_REQ_BYTES);
    } catch (error) {
      return jsonResponse({ error: error.message }, 400);
    }
    try {
      const tsrBase64 = await postAllowlistedDer(
        tsaUrl,
        reqDer,
        "application/timestamp-query",
        "application/timestamp-reply",
        MAX_TSA_RESP_BYTES,
        fetcher,
      );
      return jsonResponse({ tsa_id: tsaId, tsr_der_base64: tsrBase64 }, 200, {
        "Cache-Control": "no-store",
      });
    } catch (error) {
      return jsonResponse(
        { error: `Upstream TSA request failed: ${error instanceof Error ? error.message : String(error)}` },
        502,
      );
    }
  };
}

function parseJsonEnv(raw) {
  if (typeof raw !== "string" || !raw.trim()) return {};
  try {
    const parsed = JSON.parse(raw);
    return parsed && typeof parsed === "object" ? parsed : {};
  } catch {
    return {};
  }
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    if (url.pathname === "/api/revocation") {
      const configured = typeof env?.REVOCATION_CRL_URLS === "string"
        ? env.REVOCATION_CRL_URLS.split(",").map((s) => s.trim()).filter(Boolean)
        : DEFAULT_CRL_ALLOWLIST;
      return createRevocationProxyHandler({
        crlUrls: configured,
        crlUrlsByCertHash: parseJsonEnv(env?.REVOCATION_CRL_MAP_JSON),
        ocspResponders: parseJsonEnv(env?.OCSP_RESPONDERS_JSON),
        aiaIssuers: parseJsonEnv(env?.AIA_ISSUERS_JSON),
      })(request);
    }
    if (url.pathname === "/api/tsa") {
      return createTsaProxyHandler({
        tsaResponders: parseJsonEnv(env?.TSA_RESPONDERS_JSON),
      })(request);
    }
    return new Response("Not Found", { status: 404 });
  },
};
