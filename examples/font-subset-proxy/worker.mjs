// SPDX-License-Identifier: MIT OR Apache-2.0
// Reference Same-Origin Font Subset & Signed XSL Catalog Worker for `sorane-xml`
// Strict-CSP Public Document Viewer.
//
// Endpoints:
//   POST /api/font-subset
//     Request : { "family": "Bunsen Mincho", "scope": "full_document", "codepoints": ["3042", ...], "sequences": ["908A-E0101", ...] }
//     Response: `font/woff2` binary (or JSON `{ "woff2_base64": "...", "missing": [] }`)
//
//   GET /api/xsl-catalog/manifest.json
//     Response: Signed catalog listing allowlisted official `.xsl` and `xml_view` v2 artifacts with SHA-384 SRI hashes.
//
// Security invariants:
// - Full-document character sets are sorted & deduplicated by the client (no XML structure or document order sent).
// - Strict upper bounds on codepoint & sequence array lengths prevent CPU/memory DoS on the subsetter.
// - Catalog artifacts carry SHA-384 integrity hashes verified inside the browser before XSLT execution.

const MAX_CODEPOINTS = 8_192;
const MAX_SEQUENCES = 2_048;
const HEX_CP_RE = /^[0-9A-Fa-f]{4,6}$/;
const HEX_SEQ_RE = /^[0-9A-Fa-f]{4,6}-[0-9A-Fa-f]{4,6}$/;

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

/**
 * Create a Fetch API handler for `POST /api/font-subset` backed by `sorane-font`.
 *
 * `subsetter`: async `({ family, codepoints, sequences, uniqueText }) => { woff2Bytes: Uint8Array, missing?: string[] }`
 */
export function createFontSubsetProxyHandler({
  allowedFamilies = ["Bunsen Mincho", "bunsen-mincho"],
  subsetter,
} = {}) {
  if (typeof subsetter !== "function") {
    throw new Error("createFontSubsetProxyHandler requires a subsetter callback (e.g., sorane-font).");
  }
  const familySet = new Set(allowedFamilies.map((f) => f.toLowerCase()));

  return async function handleFontSubset(request) {
    if (request.method !== "POST") {
      return jsonResponse({ error: "Method Not Allowed" }, 405, { Allow: "POST" });
    }
    let payload;
    try {
      payload = await request.json();
    } catch {
      return jsonResponse({ error: "Invalid JSON body" }, 400);
    }

    const family = typeof payload?.family === "string" ? payload.family.trim() : "Bunsen Mincho";
    if (!familySet.has(family.toLowerCase())) {
      return jsonResponse({ error: `Disallowed font family: ${family}` }, 400);
    }

    const codepoints = Array.isArray(payload?.codepoints)
      ? Array.from(
        new Set(
          payload.codepoints
            .slice(0, MAX_CODEPOINTS)
            .filter((cp) => typeof cp === "string" && HEX_CP_RE.test(cp))
            .map((cp) => cp.toUpperCase()),
        ),
      ).sort()
      : [];
    const sequences = Array.isArray(payload?.sequences)
      ? Array.from(
        new Set(
          payload.sequences
            .slice(0, MAX_SEQUENCES)
            .filter((seq) => typeof seq === "string" && HEX_SEQ_RE.test(seq))
            .map((seq) => seq.toUpperCase()),
        ),
      ).sort()
      : [];

    if (!codepoints.length && !sequences.length) {
      return jsonResponse({ error: "Empty codepoints and sequences" }, 400);
    }

    let uniqueText = "";
    for (const cp of codepoints) {
      const val = Number.parseInt(cp, 16);
      if (val <= 0x10ffff) uniqueText += String.fromCodePoint(val);
    }
    for (const seq of sequences) {
      const [b, s] = seq.split("-");
      const bv = Number.parseInt(b, 16);
      const sv = Number.parseInt(s, 16);
      if (bv <= 0x10ffff && sv <= 0x10ffff) uniqueText += String.fromCodePoint(bv, sv);
    }

    const result = await subsetter({ family, codepoints, sequences, uniqueText });
    const bytes = result?.woff2Bytes;
    if (!(bytes instanceof Uint8Array) || !bytes.length) {
      return jsonResponse({ error: "Subsetter produced empty WOFF2 output" }, 500);
    }

    return new Response(bytes, {
      status: 200,
      headers: {
        "Content-Type": "font/woff2",
        "Cache-Control": "private, max-age=3600",
        "X-Content-Type-Options": "nosniff",
      },
    });
  };
}
