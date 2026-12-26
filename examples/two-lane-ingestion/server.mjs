// SPDX-License-Identifier: MIT OR Apache-2.0
// Reference Zero-Trust Two-Lane Document Ingestion Handler for `sorane-xml`.
//
// Architecture:
//   Client (Browser Web Worker + @sorane/xml WASM):
//     1. Verifies XMLDSig / XAdES / PAdES on original bytes (because CDR invalidates signatures)
//     2. Runs `processDocumentJson(bytes, { pipeline: { profile: "strict", include_disarm_output_base64: true, include_sarif: true } })`
//     3. Submits `{ original_base64, disarmed_base64, manifest: { input_sha256, output_sha256, doc_kind, sarif_json } }`
//
//   Server (Zero-Trust — NEVER trusts client claims alone):
//     - Lane A (Original Legal Evidence WORM Lane):
//         * Computes SHA-256 of `original_base64` and verifies it matches `manifest.input_sha256`.
//         * NEVER passes raw `original_base64` to an unsafe XML/XSLT parser (eliminating XXE / SSRF).
//         * Persists opaque original bytes + hash into WORM evidence storage.
//     - Lane B (Business Data / Downstream Ingestion Lane):
//         * Runs server-side `sorane-xml` (native Rust or WASM) `auditXmlSecurity` + `disarmDocument`
//           on `original_base64` (or verifies `disarmed_base64` against server-reconstructed bytes).
//         * Rejects if `audit` / `disarm` reports unsafe output or SHA-256 mismatch.
//         * Stores only server-verified clean bytes / structured IR for downstream DB & AI pipelines.

import { createHash } from "node:crypto";

const MAX_PAYLOAD_BYTES = 16 * 1024 * 1024;
const HEX_64_RE = /^[0-9a-f]{64}$/;

function sha256Hex(bytes) {
  return createHash("sha256").update(bytes).digest("hex");
}

function decodeBase64Bounded(b64, maxBytes) {
  if (typeof b64 !== "string" || !b64.length) {
    throw new Error("Missing base64 payload");
  }
  const buf = Buffer.from(b64, "base64");
  if (!buf.length || buf.length > maxBytes) {
    throw new Error(`Decoded payload size out of bounds (${buf.length} bytes)`);
  }
  return new Uint8Array(buf);
}

/**
 * Create a Fetch API handler implementing the Zero-Trust Two-Lane Ingestion pattern.
 *
 * `serverDisarm`: async `(originalBytes: Uint8Array) => { outputBytes: Uint8Array, outputSha256: string, outputSafe: boolean, document?: object }`
 * `wormStore`: async `({ sha256, bytes, metadata }) => { evidenceId: string }`
 * `businessStore`: async `({ inputSha256, outputSha256, cleanBytes, document }) => { recordId: string }`
 */
export function createTwoLaneIngestionHandler({
  serverDisarm,
  wormStore,
  businessStore,
  maxBytes = MAX_PAYLOAD_BYTES,
}) {
  if (typeof serverDisarm !== "function") {
    throw new Error("createTwoLaneIngestionHandler requires a server-side serverDisarm verifier.");
  }

  return async function handleIngest(request) {
    if (request.method !== "POST") {
      return new Response(JSON.stringify({ error: "Method Not Allowed" }), {
        status: 405,
        headers: { "Content-Type": "application/json", Allow: "POST" },
      });
    }

    let body;
    try {
      body = await request.json();
    } catch {
      return new Response(JSON.stringify({ error: "Invalid JSON body" }), {
        status: 400,
        headers: { "Content-Type": "application/json" },
      });
    }

    const declaredInputSha = body?.manifest?.input_sha256;
    const declaredOutputSha = body?.manifest?.output_sha256;
    if (!HEX_64_RE.test(String(declaredInputSha || ""))) {
      return new Response(JSON.stringify({ error: "manifest.input_sha256 must be 64-char hex" }), {
        status: 400,
        headers: { "Content-Type": "application/json" },
      });
    }

    let originalBytes;
    try {
      originalBytes = decodeBase64Bounded(body?.original_base64, maxBytes);
    } catch (err) {
      return new Response(JSON.stringify({ error: err.message }), {
        status: 400,
        headers: { "Content-Type": "application/json" },
      });
    }

    // Lane A: Verify cryptographic binding of original bytes WITHOUT running any legacy XML parser.
    const actualInputSha = sha256Hex(originalBytes);
    if (actualInputSha !== declaredInputSha) {
      return new Response(
        JSON.stringify({
          error: "Original payload SHA-256 does not match client manifest.input_sha256",
          expected: declaredInputSha,
          actual: actualInputSha,
        }),
        { status: 422, headers: { "Content-Type": "application/json" } },
      );
    }

    // Lane B: Zero-Trust server-side re-disarm & re-audit (never trust client CDR alone).
    const verified = await serverDisarm(originalBytes);
    if (!verified?.outputSafe || !(verified.outputBytes instanceof Uint8Array)) {
      return new Response(
        JSON.stringify({ error: "Server-side CDR verification rejected payload as unsafe" }),
        { status: 422, headers: { "Content-Type": "application/json" } },
      );
    }
    const serverOutputSha = verified.outputSha256 || sha256Hex(verified.outputBytes);
    const clientOutputMatched = !declaredOutputSha || declaredOutputSha === serverOutputSha;

    const evidence = wormStore
      ? await wormStore({
        sha256: actualInputSha,
        bytes: originalBytes,
        metadata: {
          doc_kind: body?.manifest?.doc_kind || "unknown",
          received_at: new Date().toISOString(),
        },
      })
      : { evidenceId: `worm-${actualInputSha.slice(0, 12)}` };

    const record = businessStore
      ? await businessStore({
        inputSha256: actualInputSha,
        outputSha256: serverOutputSha,
        cleanBytes: verified.outputBytes,
        document: verified.document ?? null,
      })
      : { recordId: `rec-${serverOutputSha.slice(0, 12)}` };

    return new Response(
      JSON.stringify({
        status: "accepted",
        lane_a_evidence: {
          evidence_id: evidence.evidenceId,
          input_sha256: actualInputSha,
        },
        lane_b_business: {
          record_id: record.recordId,
          output_sha256: serverOutputSha,
          client_cdr_hash_matched: clientOutputMatched,
          output_safe: true,
        },
      }),
      {
        status: 200,
        headers: {
          "Content-Type": "application/json",
          "Cache-Control": "no-store",
          "X-Content-Type-Options": "nosniff",
        },
      },
    );
  };
}
