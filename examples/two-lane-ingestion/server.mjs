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

function jsonResponse(payload, status = 200, extraHeaders = {}) {
  return new Response(JSON.stringify(payload), {
    status,
    headers: {
      "Content-Type": "application/json",
      "Cache-Control": "no-store",
      "X-Content-Type-Options": "nosniff",
      ...extraHeaders,
    },
  });
}

/**
 * Create a Fetch API handler implementing ADR-003 Lane C (Browser-to-Server Render Submission).
 *
 * Supports all 3 trust modes while enforcing zero-trust sanitization on every client payload:
 * - `"mode_a"` (primary): Applicant submits `{ original_base64, rendered_base64, envelope }`.
 *   Server sanitizes `rendered_base64`, verifies `input_sha256` & `output.sha256`, and recomputes
 *   deterministically from `original_base64` via `serverRecompute`. Only bit-identical deterministic
 *   matches are promoted to `trust_state: "server_verified"`.
 * - `"mode_b"`: Authenticated staff browser submits `{ rendered_base64, envelope }` for an existing
 *   Lane A `input_sha256`. Requires `authorizeStaff(request) === true` and `serverSanitize`.
 * - `"mode_c"`: Applicant signs the rendered payload as the legal original (`{ rendered_base64, envelope, signature }`).
 *   Requires `verifyApplicantSignature(...) === true` and `serverSanitize`.
 */
export function createRenderSubmissionHandler({
  mode = "mode_a",
  serverSanitize,
  serverRecompute,
  authorizeStaff,
  verifyApplicantSignature,
  wormStore,
  presentationStore,
  maxBytes = MAX_PAYLOAD_BYTES,
} = {}) {
  if (typeof serverSanitize !== "function") {
    throw new Error("createRenderSubmissionHandler requires a server-side serverSanitize function.");
  }
  if (mode === "mode_a" && typeof serverRecompute !== "function") {
    throw new Error("Mode A requires a deterministic serverRecompute(originalBytes, envelope) verifier.");
  }
  if (mode === "mode_b" && typeof authorizeStaff !== "function") {
    throw new Error("Mode B requires an authorizeStaff(request) verifier.");
  }
  if (mode === "mode_c" && typeof verifyApplicantSignature !== "function") {
    throw new Error("Mode C requires a verifyApplicantSignature({ renderedBytes, envelope, signature }) verifier.");
  }

  return async function handleRenderSubmit(request) {
    if (request.method !== "POST") {
      return jsonResponse({ error: "Method Not Allowed" }, 405, { Allow: "POST" });
    }
    if (mode === "mode_b") {
      const authorized = await authorizeStaff(request);
      if (!authorized) {
        return jsonResponse({ error: "Staff authentication required for Mode B render cache" }, 403);
      }
    }

    let body;
    try {
      body = await request.json();
    } catch {
      return jsonResponse({ error: "Invalid JSON body" }, 400);
    }

    const envelope = body?.envelope;
    const declaredInputSha = envelope?.input_sha256;
    const declaredOutputSha = envelope?.output?.sha256;
    const declaredByteLen = envelope?.output?.byte_len;
    const outputFormat = envelope?.output?.format;
    if (
      !envelope ||
      !HEX_64_RE.test(String(declaredInputSha || "")) ||
      !HEX_64_RE.test(String(declaredOutputSha || "")) ||
      typeof outputFormat !== "string"
    ) {
      return jsonResponse(
        { error: "Valid ADR-003 RenderEnvelope with 64-char hex input_sha256 and output.sha256 is required" },
        400,
      );
    }

    let renderedBytes;
    try {
      renderedBytes = decodeBase64Bounded(body?.rendered_base64, maxBytes);
    } catch (err) {
      return jsonResponse({ error: err.message }, 400);
    }

    const actualOutputSha = sha256Hex(renderedBytes);
    if (
      actualOutputSha !== declaredOutputSha ||
      (typeof declaredByteLen === "number" && declaredByteLen !== renderedBytes.length)
    ) {
      return jsonResponse(
        {
          error: "Supplied rendered payload does not match envelope.output digest/length",
          trust_state: "verification_mismatch",
        },
        422,
      );
    }

    // Zero-Trust rule: ALWAYS sanitize client-supplied rendered payloads server-side.
    const sanitized = await serverSanitize(renderedBytes, outputFormat);
    if (!sanitized?.safe || !(sanitized.cleanBytes instanceof Uint8Array)) {
      return jsonResponse(
        {
          error: "Server-side sanitization rejected supplied rendered payload",
          trust_state: "verification_mismatch",
        },
        422,
      );
    }

    if (mode === "mode_a") {
      let originalBytes;
      try {
        originalBytes = decodeBase64Bounded(body?.original_base64, maxBytes);
      } catch (err) {
        return jsonResponse({ error: err.message }, 400);
      }
      const actualInputSha = sha256Hex(originalBytes);
      if (actualInputSha !== declaredInputSha) {
        return jsonResponse(
          {
            error: "Original bytes SHA-256 does not match envelope.input_sha256",
            trust_state: "verification_mismatch",
          },
          422,
        );
      }
      if (envelope.output?.deterministic !== true) {
        return jsonResponse(
          {
            error: "Mode A server_verified promotion requires deterministic === true",
            trust_state: "client_supplied",
          },
          422,
        );
      }
      const recomputed = await serverRecompute(originalBytes, envelope);
      const recomputedBytes = recomputed?.outputBytes;
      const recomputedOptionsSha = recomputed?.optionsSha256;
      if (!(recomputedBytes instanceof Uint8Array)) {
        return jsonResponse(
          { error: "Server recomputation failed", trust_state: "verification_mismatch" },
          422,
        );
      }
      const recomputedSha = sha256Hex(recomputedBytes);
      const optionsMatched =
        !recomputedOptionsSha || recomputedOptionsSha === envelope?.renderer?.options_sha256;
      if (recomputedSha !== actualOutputSha || !optionsMatched) {
        return jsonResponse(
          {
            error: "Split-View / spoofing guard: server recomputed output does not match client render",
            trust_state: "verification_mismatch",
            expected_output_sha256: recomputedSha,
            supplied_output_sha256: actualOutputSha,
          },
          422,
        );
      }

      const evidence = wormStore
        ? await wormStore({
          sha256: actualInputSha,
          bytes: originalBytes,
          metadata: { input_kind: envelope.input_kind, received_at: new Date().toISOString() },
        })
        : { evidenceId: `worm-${actualInputSha.slice(0, 12)}` };

      const presentation = presentationStore
        ? await presentationStore({
          inputSha256: actualInputSha,
          outputSha256: actualOutputSha,
          format: outputFormat,
          trustState: "server_verified",
          bytes: sanitized.cleanBytes,
          envelope: { ...envelope, trust_state: "server_verified" },
        })
        : { presentationId: `pres-${actualOutputSha.slice(0, 12)}` };

      return jsonResponse({
        status: "accepted",
        mode: "mode_a",
        trust_state: "server_verified",
        lane_a_evidence: { evidence_id: evidence.evidenceId, input_sha256: actualInputSha },
        lane_c_presentation: {
          presentation_id: presentation.presentationId,
          output_sha256: actualOutputSha,
          format: outputFormat,
        },
      });
    }

    if (mode === "mode_b") {
      const presentation = presentationStore
        ? await presentationStore({
          inputSha256: declaredInputSha,
          outputSha256: actualOutputSha,
          format: outputFormat,
          trustState: "staff_cached",
          bytes: sanitized.cleanBytes,
          envelope: { ...envelope, trust_state: "staff_cached" },
        })
        : { presentationId: `staff-${actualOutputSha.slice(0, 12)}` };

      return jsonResponse({
        status: "accepted",
        mode: "mode_b",
        trust_state: "staff_cached",
        lane_c_presentation: {
          presentation_id: presentation.presentationId,
          input_sha256: declaredInputSha,
          output_sha256: actualOutputSha,
          format: outputFormat,
        },
      });
    }

    // Mode C: Applicant-signed render as legal original.
    const sigOk = await verifyApplicantSignature({
      renderedBytes,
      envelope,
      signature: body?.signature,
    });
    if (!sigOk) {
      return jsonResponse(
        { error: "Applicant signature verification failed", trust_state: "verification_mismatch" },
        422,
      );
    }
    const evidence = wormStore
      ? await wormStore({
        sha256: actualOutputSha,
        bytes: renderedBytes,
        metadata: {
          input_kind: envelope.input_kind,
          source_input_sha256: declaredInputSha,
          signed_render_as_original: true,
        },
      })
      : { evidenceId: `signed-${actualOutputSha.slice(0, 12)}` };

    return jsonResponse({
      status: "accepted",
      mode: "mode_c",
      trust_state: "applicant_signed_render",
      lane_a_evidence: { evidence_id: evidence.evidenceId, output_sha256: actualOutputSha },
    });
  };
}

const CLI_FORMAT_MAP = {
  "strict-csp-html": { flag: "html", ext: "html" },
  "strict-csp-svg": { flag: "svg", ext: "svg" },
  "ir-json": { flag: "ir-json", ext: "json" },
};

/**
 * Create a Node.js `serverRecompute` adapter backed by the native `sorane-xml` CLI binary
 * (`sorane-xml render-ooxml`). Plug directly into `createRenderSubmissionHandler({ mode: "mode_a", ... })`.
 *
 * Uses `execFile` without a shell and isolated `0o700` temporary directories cleaned up in `finally`.
 */
export function createSoraneCliRenderRecomputer({
  binPath = "sorane-xml",
  showTrackChanges = false,
  includeHidden = false,
  timeoutMs = 30_000,
} = {}) {
  return async function serverRecompute(originalBytes, envelope) {
    const fmt = CLI_FORMAT_MAP[envelope?.output?.format];
    if (!fmt) {
      throw new Error(`Unsupported deterministic render format for CLI recompute: ${envelope?.output?.format}`);
    }
    const [{ execFile }, { mkdtemp, readFile, rm, writeFile }, { tmpdir }, { join }] = await Promise.all([
      import("node:child_process"),
      import("node:fs/promises"),
      import("node:os"),
      import("node:path"),
    ]);
    const dir = await mkdtemp(join(tmpdir(), "sorane-recompute-"));
    try {
      const origPath = join(dir, "original.bin");
      const outPath = join(dir, `recomputed.${fmt.ext}`);
      const envPath = join(dir, "envelope.json");
      await writeFile(origPath, originalBytes, { mode: 0o600 });

      const args = ["render-ooxml", "--format", fmt.flag, "--out", outPath, "--envelope-out", envPath];
      if (showTrackChanges) args.push("--show-track-changes");
      if (includeHidden) args.push("--include-hidden");
      args.push(origPath);

      await new Promise((resolve, reject) => {
        execFile(binPath, args, { timeout: timeoutMs, maxBuffer: 4 * 1024 * 1024 }, (err, _stdout, stderr) => {
          if (err) {
            reject(new Error(`sorane-xml render-ooxml failed: ${stderr || err.message}`));
            return;
          }
          resolve();
        });
      });

      const [outputBuf, recomputedEnvRaw] = await Promise.all([
        readFile(outPath),
        readFile(envPath, "utf8"),
      ]);
      const recomputedEnv = JSON.parse(recomputedEnvRaw);
      return {
        outputBytes: new Uint8Array(outputBuf),
        optionsSha256: recomputedEnv?.renderer?.options_sha256,
      };
    } finally {
      await rm(dir, { recursive: true, force: true });
    }
  };
}

/**
 * Create a standalone Mode A verifier backed by `sorane-xml verify-render --json`.
 *
 * Returns `{ verified: boolean, trustState: string, report: object }`.
 */
export function createSoraneCliRenderVerifier({
  binPath = "sorane-xml",
  showTrackChanges = false,
  includeHidden = false,
  timeoutMs = 30_000,
} = {}) {
  return async function verifyRender({ originalBytes, envelope, renderedBytes }) {
    const [{ execFile }, { mkdtemp, rm, writeFile }, { tmpdir }, { join }] = await Promise.all([
      import("node:child_process"),
      import("node:fs/promises"),
      import("node:os"),
      import("node:path"),
    ]);
    const dir = await mkdtemp(join(tmpdir(), "sorane-verify-render-"));
    try {
      const origPath = join(dir, "original.bin");
      const envPath = join(dir, "envelope.json");
      const renderedPath = join(dir, "rendered.bin");
      await Promise.all([
        writeFile(origPath, originalBytes, { mode: 0o600 }),
        writeFile(envPath, JSON.stringify(envelope), { mode: 0o600 }),
        writeFile(renderedPath, renderedBytes, { mode: 0o600 }),
      ]);

      const args = ["verify-render", "--json"];
      if (showTrackChanges) args.push("--show-track-changes");
      if (includeHidden) args.push("--include-hidden");
      args.push(origPath, envPath, renderedPath);

      const stdout = await new Promise((resolve, reject) => {
        execFile(binPath, args, { timeout: timeoutMs, maxBuffer: 4 * 1024 * 1024 }, (err, out, stderr) => {
          if (out && out.trim().startsWith("{")) {
            resolve(out);
            return;
          }
          reject(new Error(`sorane-xml verify-render failed: ${stderr || err?.message}`));
        });
      });

      const report = JSON.parse(stdout);
      return {
        verified: report.resulting_trust_state === "server_verified",
        trustState: report.resulting_trust_state,
        report,
      };
    } finally {
      await rm(dir, { recursive: true, force: true });
    }
  };
}
