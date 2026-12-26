// SPDX-License-Identifier: MIT OR Apache-2.0
// Reference same-origin revocation proxy for `sorane-xml` Strict-CSP viewer
// (`build.sh --strict-csp --revocation-proxy /api/revocation`).
//
// Contract (see docs/egov-adoption-readiness.md section 4.3):
//   POST /api/revocation
//   Request : { "certificates_sha256": ["<64-hex-lowercase>", ...] }
//   Response: { "crls": ["<base64-der>", ...], "ocsp_responses": ["<base64-der>", ...] }
//
// Security notes:
// - Only allowlisted, pinned CRL URLs are fetched (prevents SSRF).
// - All returned DER bytes are cryptographically verified inside the browser's
//   Rust/Wasm engine; this proxy cannot forge revocation status.

const MAX_CERT_HASHES = 32;
const MAX_CRL_BYTES = 16 * 1024 * 1024;
const CACHE_TTL_SECONDS = 300;
const HEX_64_RE = /^[0-9a-f]{64}$/;

/**
 * Configure your portal's allowlisted CRL distribution points here.
 * Operators may map specific issuer/leaf SHA-256 fingerprints or supply default
 * public CA CRL URLs relevant to their portal (GPKI, LGPKI, MOJ CRCA, JPKI, TSA).
 */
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

async function fetchAllowlistedCrl(url, fetcher = fetch) {
  const parsed = new URL(url);
  if (parsed.protocol !== "https:" && parsed.protocol !== "http:") {
    throw new Error(`Disallowed CRL scheme: ${parsed.protocol}`);
  }
  const response = await fetcher(parsed.href, {
    method: "GET",
    redirect: "error",
    cf: { cacheTtl: CACHE_TTL_SECONDS, cacheEverything: true },
  });
  if (!response.ok) {
    throw new Error(`Upstream CRL fetch failed (${response.status})`);
  }
  const buf = new Uint8Array(await response.arrayBuffer());
  if (!buf.length || buf.length > MAX_CRL_BYTES) {
    throw new Error(`CRL size out of bounds (${buf.length} bytes)`);
  }
  return bytesToBase64(buf);
}

/**
 * Create a Fetch API handler (compatible with Cloudflare Workers, Deno, Bun, and Node 22).
 */
export function createRevocationProxyHandler({
  crlUrls = DEFAULT_CRL_ALLOWLIST,
  fetcher = fetch,
} = {}) {
  return async function handleRevocationRequest(request) {
    if (request.method !== "POST") {
      return new Response(JSON.stringify({ error: "Method Not Allowed" }), {
        status: 405,
        headers: { "Content-Type": "application/json", Allow: "POST" },
      });
    }
    let payload;
    try {
      payload = await request.json();
    } catch {
      return new Response(JSON.stringify({ error: "Invalid JSON body" }), {
        status: 400,
        headers: { "Content-Type": "application/json" },
      });
    }
    const hashes = Array.isArray(payload?.certificates_sha256)
      ? payload.certificates_sha256
        .slice(0, MAX_CERT_HASHES)
        .filter((h) => typeof h === "string" && HEX_64_RE.test(h))
      : [];
    if (!hashes.length) {
      return new Response(JSON.stringify({ crls: [], ocsp_responses: [] }), {
        status: 200,
        headers: { "Content-Type": "application/json", "Cache-Control": "no-store" },
      });
    }

    const crls = [];
    for (const url of crlUrls.slice(0, 16)) {
      try {
        crls.push(await fetchAllowlistedCrl(url, fetcher));
      } catch {
        // Individual upstream failure should not block other CRL sources;
        // the client verifier reports missing/unknown revocation explicitly.
      }
    }
    return new Response(JSON.stringify({ crls, ocsp_responses: [] }), {
      status: 200,
      headers: {
        "Content-Type": "application/json",
        "Cache-Control": `private, max-age=${CACHE_TTL_SECONDS}`,
        "X-Content-Type-Options": "nosniff",
      },
    });
  };
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    if (url.pathname !== "/api/revocation") {
      return new Response("Not Found", { status: 404 });
    }
    const configured = typeof env?.REVOCATION_CRL_URLS === "string"
      ? env.REVOCATION_CRL_URLS.split(",").map((s) => s.trim()).filter(Boolean)
      : DEFAULT_CRL_ALLOWLIST;
    return createRevocationProxyHandler({ crlUrls: configured })(request);
  },
};
