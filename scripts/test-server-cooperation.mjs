#!/usr/bin/env node
// SPDX-License-Identifier: MIT OR Apache-2.0
// Unit tests for Browser x Server Zero-Trust Cooperation modules:
// - Revocation Proxy v2 (CRL routing, OCSP proxy, AIA intermediates, server time, /api/tsa)
// - Unified Full-Document Font Provider (static WOFF2 chunk manifest, dynamic subset API, local font, SRI check)
// - Signed XSL Catalog, Zero-Content Audit Telemetry, and Zero-Upload LTV Bundle
// - Embeddable Viewer SDK (strict origin validation, postMessage roundtrip)
// - Two-Lane Zero-Trust Ingestion Server

import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { createRevocationProxyHandler, createTsaProxyHandler } from "../examples/revocation-proxy/worker.mjs";
import { createFontSubsetProxyHandler } from "../examples/font-subset-proxy/worker.mjs";
import { createTwoLaneIngestionHandler } from "../examples/two-lane-ingestion/server.mjs";
import {
  createFontProvider,
  extractDocumentFontCoverage,
  selectChunksForCoverage,
} from "../crates/sorane-xml/wasm/viewer/modules/font-provider.mjs";
import {
  createXslCatalogClient,
  sendZeroContentAuditTelemetry,
  upgradeToLtvBundle,
} from "../crates/sorane-xml/wasm/viewer/modules/server-bridge.mjs";
import {
  EMBED_MESSAGES,
  createEmbeddedViewer,
  normalizeTargetOrigin,
} from "../crates/sorane-xml/wasm/viewer/sdk/embed-sdk.mjs";

function sri384(buf) {
  return `sha384-${createHash("sha384").update(buf).digest("base64")}`;
}

function sha256Hex(buf) {
  return createHash("sha256").update(buf).digest("hex");
}

// 1. Revocation Proxy v2 + Hash-only TSA Proxy
{
  const certHash = "a".repeat(64);
  const fetchedUrls = [];
  const mockFetch = async (url, init) => {
    fetchedUrls.push({ url, method: init?.method });
    if (url.endsWith("pinned.crl")) return new Response(new Uint8Array([0x30, 0x03, 0x01, 0x01, 0xff]));
    if (url.endsWith("/ocsp")) return new Response(new Uint8Array([0x30, 0x02, 0x05, 0x00]));
    if (url.endsWith("subca.cer")) return new Response(new Uint8Array([0x30, 0x04, 0x02, 0x02, 0x01, 0x02]));
    if (url.endsWith("/tsa")) return new Response(new Uint8Array([0x30, 0x05, 0x02, 0x01, 0x00, 0x05, 0x00]));
    return new Response("not found", { status: 404 });
  };

  const handler = createRevocationProxyHandler({
    crlUrlsByCertHash: { [certHash]: ["https://ca.example.go.jp/pinned.crl"] },
    ocspResponders: { gpki: "https://ocsp.example.go.jp/ocsp" },
    aiaIssuers: { ossubca: "https://ca.example.go.jp/subca.cer" },
    fetcher: mockFetch,
    now: () => new Date("2026-12-26T00:00:00Z"),
  });

  const req = new Request("https://portal.example.go.jp/api/revocation", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      certificates_sha256: [certHash],
      ocsp_requests: [
        { responder_id: "gpki", request_der_base64: Buffer.from([0x30, 0x01, 0x00]).toString("base64") },
        { responder_id: "https://evil.invalid/ssrf", request_der_base64: "MAEA" },
      ],
      aia_issuers: ["ossubca", "../traversal"],
      include_server_time: true,
    }),
  });
  const res = await handler(req);
  assert.equal(res.status, 200);
  const body = await res.json();
  assert.equal(body.crls.length, 1);
  assert.equal(body.ocsp_responses.length, 1);
  assert.equal(body.intermediates.length, 1);
  assert.equal(body.server_time.iso8601, "2026-12-26T00:00:00.000Z");
  assert.equal(fetchedUrls.length, 3); // SSRF/unallowlisted entries never fetched

  const tsaHandler = createTsaProxyHandler({
    tsaResponders: { jp_tsa: "https://tsa.example.go.jp/tsa" },
    fetcher: mockFetch,
  });
  const tsaRes = await tsaHandler(
    new Request("https://portal.example.go.jp/api/tsa", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        tsa_id: "jp_tsa",
        tsq_der_base64: Buffer.from([0x30, 0x03, 0x02, 0x01, 0x01]).toString("base64"),
      }),
    }),
  );
  assert.equal(tsaRes.status, 200);
  const tsaBody = await tsaRes.json();
  assert.equal(tsaBody.tsa_id, "jp_tsa");
  assert.ok(tsaBody.tsr_der_base64.length > 0);
}

// 2. Unified Full-Document Font Provider (Static WOFF2 Chunks + Dynamic Subset Proxy + Local)
{
  const html = "<style>.ignore{font:12px}</style><p>渡邊\u{E0101} 通知書 123</p>";
  const cov = extractDocumentFontCoverage(html, { isHtml: true });
  assert.equal(cov.ivs_analysis.total_occurrences, 1);
  assert.ok(cov.unique_variation_sequences.includes("908A-E0101"));
  assert.ok(cov.unique_codepoints_hex.includes("6E21")); // 渡
  assert.ok(cov.unique_codepoints_hex.includes("901A")); // 通
  assert.ok(!cov.unique_codepoints_hex.includes("0069")); // 'i' from .ignore excluded

  const chunk0Bytes = new Uint8Array([0x77, 0x4f, 0x46, 0x32, 0x00, 0x01]);
  const chunk1Bytes = new Uint8Array([0x77, 0x4f, 0x46, 0x32, 0x00, 0x02]);
  const manifest = {
    family: "Bunsen Mincho",
    chunks: [
      { id: "ascii", url: "/fonts/bunsen-00.woff2", sha384: sri384(chunk0Bytes), unicode_range: "U+0030-0039" },
      { id: "kanji-ivs", url: "/fonts/bunsen-01.woff2", sha384: sri384(chunk1Bytes), unicode_range: "U+6E00-9100", bases: ["908A"] },
      { id: "unused", url: "/fonts/bunsen-99.woff2", sha384: sri384(chunk0Bytes), unicode_range: "U+3040-309F" },
    ],
  };
  assert.equal(selectChunksForCoverage(manifest, cov).length, 2);

  const staticProvider = createFontProvider({
    fontBundleUrl: "/fonts/bunsen-manifest.json",
    baseHref: "https://sorane.dev/viewer/",
    fetcher: async (url) => {
      if (url.endsWith("bunsen-manifest.json")) return new Response(JSON.stringify(manifest));
      if (url.endsWith("bunsen-00.woff2")) return new Response(chunk0Bytes);
      if (url.endsWith("bunsen-01.woff2")) return new Response(chunk1Bytes);
      return new Response("not found", { status: 404 });
    },
  });
  const staticResolved = await staticProvider.resolveCssForHtml(html);
  assert.equal(staticResolved.mode, "static-woff2-bundle");
  assert.equal(staticResolved.chunksLoaded, 2);
  assert.ok(staticResolved.css.includes('font-family: "Bunsen Mincho"'));
  assert.ok(staticResolved.css.includes("body, table, th, td"));
  assert.ok(staticResolved.css.includes("data:font/woff2;base64,"));

  // Dynamic subset proxy paired with examples/font-subset-proxy/worker.mjs
  const subsetWorker = createFontSubsetProxyHandler({
    subsetter: async ({ codepoints, sequences }) => {
      assert.ok(codepoints.includes("908A"));
      assert.ok(sequences.includes("908A-E0101"));
      return { woff2Bytes: chunk1Bytes };
    },
  });
  const dynamicProvider = createFontProvider({
    fontProxyUrl: "/api/font-subset",
    baseHref: "https://sorane.dev/viewer/",
    fetcher: (url, init) => subsetWorker(new Request(url, init)),
  });
  const dynResolved = await dynamicProvider.resolveCssForHtml(html);
  assert.equal(dynResolved.mode, "dynamic-subset-proxy");
  assert.equal(dynResolved.chunksLoaded, 1);
  assert.ok(dynResolved.css.includes("data:font/woff2;base64,"));

  // Local font file override works 100% offline without any fetcher
  const offlineProvider = createFontProvider({});
  offlineProvider.setLocalFontBytes(chunk0Bytes, "BunsenMincho.woff2");
  const localResolved = await offlineProvider.resolveCssForHtml(html);
  assert.equal(localResolved.mode, "local");
  assert.ok(localResolved.css.includes("data:font/woff2;base64,"));
}

// 3. Signed XSL Catalog, Zero-Content Telemetry & Zero-Upload LTV Bundle
{
  const xslBytes = Buffer.from("<xsl:stylesheet version='1.0'/>", "utf8");
  const catalogClient = createXslCatalogClient({
    catalogUrl: "/api/xsl-catalog/manifest.json",
    baseHref: "https://portal.example.go.jp/viewer/",
    fetcher: async (url) => {
      if (url.endsWith("manifest.json")) {
        return new Response(JSON.stringify({
          entries: [
            { id: "teg800", form_id: "TEG800", kind: "xsl", url: "/api/xsl-catalog/teg800.xsl", sha384: sri384(xslBytes) },
          ],
        }));
      }
      return new Response(xslBytes);
    },
  });
  const resolvedXsl = await catalogClient.resolveForMetadata({ formId: "TEG800" });
  assert.equal(resolvedXsl.id, "teg800");
  assert.equal(Buffer.from(resolvedXsl.bytes).toString("utf8"), "<xsl:stylesheet version='1.0'/>");

  let telemetryBody = null;
  const telRes = await sendZeroContentAuditTelemetry(
    {
      endpointUrl: "/api/audit-telemetry",
      baseHref: "https://portal.example.go.jp/viewer/",
      fetcher: async (_url, init) => {
        telemetryBody = JSON.parse(init.body);
        return new Response("ok", { status: 202 });
      },
    },
    {
      sha256: "b".repeat(64),
      format: "xml",
      docKind: "political-funds",
      verificationStatus: "ok",
      securityAuditSafe: true,
      findingCodes: [],
      ivsCount: 2,
    },
  );
  assert.equal(telRes.sent, true);
  assert.equal(telemetryBody.schema, "sorane.audit_telemetry.v1");
  assert.equal(telemetryBody.ivs_count, 2);

  const ltvBundle = await upgradeToLtvBundle({
    ltvRequest: {
      document_sha256: "c".repeat(64),
      certificate_sha256s: ["d".repeat(64)],
      document_tsq_der_base64: "MAUCAQEA",
    },
    tsaProxyUrl: "/api/tsa",
    tsaId: "jp_tsa",
    revocationProxyUrl: "/api/revocation",
    baseHref: "https://portal.example.go.jp/viewer/",
    fetcher: async (url) => {
      if (url.endsWith("/api/tsa")) return new Response(JSON.stringify({ tsr_der_base64: "T1M=" }));
      return new Response(JSON.stringify({ crls: ["Q1JM"], ocsp_responses: ["T0NTUA=="], intermediates: [] }));
    },
  });
  assert.equal(ltvBundle.version, 1);
  assert.equal(ltvBundle.tsa_responses_base64.length, 1);
  assert.equal(ltvBundle.crls_base64.length, 1);
  assert.equal(ltvBundle.ocsp_responses_base64.length, 1);
}

// 4. Embeddable Viewer SDK
{
  assert.throws(() => normalizeTargetOrigin("*"));
  assert.equal(normalizeTargetOrigin("https://viewer.example.go.jp/app"), "https://viewer.example.go.jp");

  const listeners = new Set();
  const mockWindow = {
    addEventListener: (_type, fn) => listeners.add(fn),
    removeEventListener: (_type, fn) => listeners.delete(fn),
  };
  const posted = [];
  const mockIframe = {
    contentWindow: {
      postMessage: (msg, origin) => {
        posted.push({ msg, origin });
        if (msg.type === EMBED_MESSAGES.LOAD) {
          for (const fn of listeners) {
            fn({
              origin: "https://viewer.example.go.jp",
              source: mockIframe.contentWindow,
              data: {
                protocol: 1,
                type: EMBED_MESSAGES.LOADED,
                requestId: msg.requestId,
                payload: { file: msg.payload.filename, kind: "xml", documentCount: 1, verificationStatus: "ok" },
              },
            });
          }
        }
      },
    },
  };
  const controller = createEmbeddedViewer(mockIframe, {
    targetOrigin: "https://viewer.example.go.jp",
    eventTarget: mockWindow,
  });
  const loaded = await controller.loadBytes(new TextEncoder().encode("<Doc/>"), "sample.xml");
  assert.equal(loaded.file, "sample.xml");
  assert.equal(posted[0].origin, "https://viewer.example.go.jp");
  assert.match(posted[0].msg.payload.input_sha384, /^sha384-[A-Za-z0-9+/]{64}$/);
  controller.destroy();
  assert.equal(listeners.size, 0);

  // 4b. Embeddable Viewer SDK Protocol v2 (MessageChannel + sessionNonce + viewer_attestation)
  const expectedWasmSri = sri384(Buffer.from([0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00]));
  let viewerPort = null;
  const v2Iframe = {
    contentWindow: {
      postMessage: (msg, _origin, transfer = []) => {
        if (msg.type === EMBED_MESSAGES.CONNECT) {
          viewerPort = transfer[0];
          const nonce = msg.payload.sessionNonce;
          viewerPort.onmessage = (ev) => {
            const cmd = ev.data;
            if (cmd.type === EMBED_MESSAGES.LOAD) {
              const actualInputSri = sri384(Buffer.from(cmd.payload.buffer));
              viewerPort.postMessage({
                protocol: 2,
                type: EMBED_MESSAGES.LOADED,
                requestId: cmd.requestId,
                payload: {
                  file: cmd.payload.filename,
                  kind: "xml",
                  documentCount: 1,
                  verificationStatus: "ok",
                  viewer_attestation: {
                    protocol: 2,
                    mode: "strict-csp",
                    wasm_sha384: expectedWasmSri,
                    public_trust_sha384: null,
                    session_nonce: nonce,
                    input_sha384: actualInputSri,
                  },
                },
              });
            }
          };
          viewerPort.postMessage({
            protocol: 2,
            type: EMBED_MESSAGES.CONNECTED,
            requestId: msg.requestId,
            payload: {
              protocol: 2,
              mode: "strict-csp",
              sessionNonce: nonce,
              wasm_sha384: expectedWasmSri,
              public_trust_sha384: null,
            },
          });
        }
      },
    },
  };
  const v2Controller = createEmbeddedViewer(v2Iframe, {
    targetOrigin: "https://viewer.example.go.jp",
    expectedWasmSha384: expectedWasmSri,
    eventTarget: mockWindow,
  });
  const connected = await v2Controller.connectChannel();
  assert.equal(connected.protocol, 2);
  assert.equal(connected.wasm_sha384, expectedWasmSri);
  assert.equal(v2Controller.protocol, 2);
  const v2Loaded = await v2Controller.loadBytes(new TextEncoder().encode("<Doc v='2'/>"), "v2.xml");
  assert.equal(v2Loaded.file, "v2.xml");
  assert.equal(v2Loaded.viewer_attestation.wasm_sha384, expectedWasmSri);
  assert.equal(v2Loaded.viewer_attestation.input_sha384, sri384(Buffer.from("<Doc v='2'/>", "utf8")));
  v2Controller.destroy();
  viewerPort?.close?.();

  // Mismatched expectedWasmSha384 fails closed during connectChannel.
  const badWasmController = createEmbeddedViewer(v2Iframe, {
    targetOrigin: "https://viewer.example.go.jp",
    expectedWasmSha384: `sha384-${"B".repeat(64)}`,
    eventTarget: mockWindow,
  });
  await assert.rejects(() => badWasmController.connectChannel(), /WASM SHA-384 mismatch/);
  badWasmController.destroy();

  // Fail-closed: connectChannel rejects null/missing wasm_sha384 when expectedWasmSha384 is pinned (#72).
  let nullWasmPort = null;
  const nullWasmIframe = {
    contentWindow: {
      postMessage: (msg, _origin, transfer = []) => {
        if (msg.type === EMBED_MESSAGES.CONNECT) {
          nullWasmPort = transfer[0];
          nullWasmPort.postMessage({
            protocol: 2,
            type: EMBED_MESSAGES.CONNECTED,
            requestId: msg.requestId,
            payload: { protocol: 2, mode: "strict-csp", sessionNonce: msg.payload.sessionNonce, wasm_sha384: null },
          });
        }
      },
    },
  };
  const nullWasmController = createEmbeddedViewer(nullWasmIframe, {
    targetOrigin: "https://viewer.example.go.jp",
    expectedWasmSha384: expectedWasmSri,
    eventTarget: mockWindow,
  });
  await assert.rejects(() => nullWasmController.connectChannel(), /WASM SHA-384 mismatch/);
  nullWasmController.destroy();
  nullWasmPort?.close?.();

  // Fail-closed: Protocol v2 LOADED response omitting viewer_attestation or input_sha384 must be rejected (#72).
  let omitAttPort = null;
  const omitAttIframe = {
    contentWindow: {
      postMessage: (msg, _origin, transfer = []) => {
        if (msg.type === EMBED_MESSAGES.CONNECT) {
          omitAttPort = transfer[0];
          const nonce = msg.payload.sessionNonce;
          omitAttPort.onmessage = (ev) => {
            if (ev.data.type === EMBED_MESSAGES.LOAD) {
              omitAttPort.postMessage({
                protocol: 2,
                type: EMBED_MESSAGES.LOADED,
                requestId: ev.data.requestId,
                payload: { file: "doc.xml", kind: "xml" },
              });
            }
          };
          omitAttPort.postMessage({
            protocol: 2,
            type: EMBED_MESSAGES.CONNECTED,
            requestId: msg.requestId,
            payload: { protocol: 2, mode: "strict-csp", sessionNonce: nonce, wasm_sha384: expectedWasmSri },
          });
        }
      },
    },
  };
  const omitAttController = createEmbeddedViewer(omitAttIframe, {
    targetOrigin: "https://viewer.example.go.jp",
    expectedWasmSha384: expectedWasmSri,
    eventTarget: mockWindow,
  });
  await omitAttController.connectChannel();
  await assert.rejects(
    () => omitAttController.loadBytes(new TextEncoder().encode("<Doc/>"), "doc.xml"),
    /Missing required viewer_attestation/,
  );
  omitAttController.destroy();
  omitAttPort?.close?.();

  // Fail-closed: font-provider rejects missing chunk.sha384, invalid unicode_range, and invalid proxy base64 (#72).
  const missingShaProvider = createFontProvider({
    fontBundleUrl: "/fonts/manifest.json",
    baseHref: "https://sorane.dev/viewer/",
    fetcher: async (url) => {
      if (url.endsWith("manifest.json")) {
        return new Response(JSON.stringify({
          family: "Bunsen Mincho",
          chunks: [{ id: "no-sri", url: "/fonts/chunk.woff2", unicode_range: "U+0030-0039" }],
        }));
      }
      return new Response(new Uint8Array([0x77, 0x4f, 0x46, 0x32]));
    },
  });
  await assert.rejects(() => missingShaProvider.resolveCssForHtml("<p>123</p>"), /requires a valid sha384 SRI hash/);

  const chunkBytesForCssTest = new Uint8Array([0x77, 0x4f, 0x46, 0x32]);
  const badRangeProvider = createFontProvider({
    fontBundleUrl: "/fonts/manifest.json",
    baseHref: "https://sorane.dev/viewer/",
    fetcher: async (url) => {
      if (url.endsWith("manifest.json")) {
        return new Response(JSON.stringify({
          family: 'Bunsen"; } body { background: url(https://evil.invalid) }',
          chunks: [{
            id: "bad-range",
            url: "/fonts/chunk.woff2",
            sha384: sri384(chunkBytesForCssTest),
            unicode_range: "U+0030-0039; } body { color: red }",
            bases: ["0031"],
          }],
        }));
      }
      return new Response(chunkBytesForCssTest);
    },
  });
  await assert.rejects(() => badRangeProvider.resolveCssForHtml("<p>1</p>"), /Invalid CSS unicode-range/);

  const badBase64Provider = createFontProvider({
    fontProxyUrl: "/api/font-subset",
    baseHref: "https://sorane.dev/viewer/",
    fetcher: async () => new Response(
      JSON.stringify({ woff2_base64: 'AAA"); } body { background: url(https://evil.invalid); }' }),
      { headers: { "Content-Type": "application/json" } },
    ),
  });
  await assert.rejects(() => badBase64Provider.resolveCssForHtml("<p>1</p>"), /Invalid base64 font payload/);
}

// 5. Zero-Trust Two-Lane Ingestion Server
{
  const original = new TextEncoder().encode("<Doc><Body>Clean</Body></Doc>");
  const disarmed = new TextEncoder().encode("<Doc><Body>Clean</Body></Doc>");
  const ingestHandler = createTwoLaneIngestionHandler({
    serverDisarm: async (bytes) => ({
      outputBytes: disarmed,
      outputSha256: sha256Hex(bytes),
      outputSafe: true,
    }),
  });
  const okRes = await ingestHandler(
    new Request("https://portal.example.go.jp/api/ingest", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        original_base64: Buffer.from(original).toString("base64"),
        manifest: {
          input_sha256: sha256Hex(original),
          output_sha256: sha256Hex(disarmed),
          doc_kind: "egov-official",
        },
      }),
    }),
  );
  assert.equal(okRes.status, 200);
  const okJson = await okRes.json();
  assert.equal(okJson.lane_a_evidence.input_sha256, sha256Hex(original));
  assert.equal(okJson.lane_b_business.output_safe, true);

  // Tampered manifest hash is rejected
  const badRes = await ingestHandler(
    new Request("https://portal.example.go.jp/api/ingest", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        original_base64: Buffer.from(original).toString("base64"),
        manifest: { input_sha256: "0".repeat(64) },
      }),
    }),
  );
  assert.equal(badRes.status, 422);
}

// 6. Signed XSL / xml_view catalog manifest builder
{
  const { mkdtemp, readFile, rm, writeFile } = await import("node:fs/promises");
  const { tmpdir } = await import("node:os");
  const { join } = await import("node:path");
  const { buildXslCatalogManifest } = await import("./build-xsl-catalog.mjs");

  const dir = await mkdtemp(join(tmpdir(), "sorane-xsl-catalog-"));
  try {
    const xslBody = '<xsl:stylesheet version="1.0" xmlns:xsl="http://www.w3.org/1999/XSL/Transform"/>';
    const viewBody = JSON.stringify({
      version: 2,
      id: "municipal-grant",
      title: "補助金決定通知書",
      root: { name: "GrantNotice", namespace: "https://example.go.jp/grant" },
      entries: [],
    });
    await writeFile(join(dir, "sample.xsl"), xslBody, "utf8");
    await writeFile(
      join(dir, "sample.meta.json"),
      JSON.stringify({ id: "sample-form", label: "サンプル様式", root_tag: "SampleDoc", form_id: "FORM-01" }),
      "utf8",
    );
    await writeFile(join(dir, "grant.json"), viewBody, "utf8");

    const manifest = await buildXslCatalogManifest({ dir, baseUrl: "/api/xsl-catalog" });
    assert.equal(manifest.version, 1);
    assert.equal(manifest.entries.length, 2);
    const client = createXslCatalogClient({
      catalogUrl: "/api/xsl-catalog/manifest.json",
      baseHref: "https://portal.example.go.jp/",
      fetcher: async (url) => {
        if (url.endsWith("/manifest.json")) {
          return new Response(JSON.stringify(manifest), { status: 200, headers: { "Content-Type": "application/json" } });
        }
        const name = url.split("/").pop();
        return new Response(await readFile(join(dir, name)), { status: 200 });
      },
    });
    const xslHit = await client.resolveForMetadata({ rootTag: "SampleDoc" });
    assert.equal(xslHit.kind, "xsl");
    assert.equal(xslHit.label, "サンプル様式");
    const viewHit = await client.resolveForMetadata({ rootTag: "GrantNotice", namespace: "https://example.go.jp/grant" });
    assert.equal(viewHit.kind, "xml_view");
    assert.equal(viewHit.id, "municipal-grant");
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
}

// 7. ADR-003 Phase 3: Embeddable SDK exportRender + Lane C Browser-to-Server Render Submission (Modes A / B / C)
{
  const { createRenderSubmissionHandler } = await import("../examples/two-lane-ingestion/server.mjs");

  // 7a. Embeddable SDK `exportRender` round-trip
  const hostOrigin = "https://viewer.example.go.jp";
  const listeners = new Set();
  const fakeEventTarget = {
    addEventListener(type, fn) {
      if (type === "message") listeners.add(fn);
    },
    removeEventListener(type, fn) {
      if (type === "message") listeners.delete(fn);
    },
  };
  let lastPosted = null;
  const fakeContentWindow = {
    postMessage(msg, origin) {
      lastPosted = { msg, origin };
      if (msg.type === EMBED_MESSAGES.EXPORT_RENDER) {
        const reply = {
          type: EMBED_MESSAGES.RENDER_EXPORTED,
          requestId: msg.requestId,
          payload: {
            envelope: {
              schema_version: "1.0",
              input_sha256: "a".repeat(64),
              input_kind: "ooxml-docx",
              renderer: { engine: "sorane-ooxml", version: "0.1.0", options_sha256: "b".repeat(64) },
              output: { format: msg.payload.format, sha256: "c".repeat(64), byte_len: 12, deterministic: true },
              trust_state: "client_supplied",
              audit_summary: { safe: true },
              unrendered_objects: [],
            },
            payload: new Uint8Array([60, 112, 62, 79, 75, 60, 47, 112, 62]).buffer,
          },
        };
        for (const fn of listeners) {
          fn({ origin: hostOrigin, source: fakeContentWindow, data: reply });
        }
      }
    },
  };
  let callbackSeen = null;
  const ctrl = createEmbeddedViewer(
    { contentWindow: fakeContentWindow },
    {
      targetOrigin: hostOrigin,
      eventTarget: fakeEventTarget,
      onRenderExported: (p) => {
        callbackSeen = p;
      },
    },
  );
  const exported = await ctrl.exportRender({ format: "strict-csp-html", show_track_changes: true });
  assert.equal(lastPosted.msg.type, EMBED_MESSAGES.EXPORT_RENDER);
  assert.equal(lastPosted.msg.payload.show_track_changes, true);
  assert.equal(exported.envelope.output.format, "strict-csp-html");
  assert.equal(callbackSeen.envelope.input_kind, "ooxml-docx");
  ctrl.destroy();

  // 7b. Lane C Mode A: Honest deterministic submission -> server_verified; spoofed -> 422
  const origBytes = new TextEncoder().encode("SYNTHETIC_DOCX_BYTES");
  const renderedHtml = new TextEncoder().encode("<article class=\"ooxml-doc\"><p>OK</p></article>");
  const optionsSha = sha256Hex(new TextEncoder().encode("default-opts"));
  const modeAHandler = createRenderSubmissionHandler({
    mode: "mode_a",
    serverSanitize: async (bytes) => ({ safe: true, cleanBytes: bytes }),
    serverRecompute: async () => ({ outputBytes: renderedHtml, optionsSha256: optionsSha }),
  });

  const honestEnvelope = {
    schema_version: "1.0",
    input_sha256: sha256Hex(origBytes),
    input_kind: "ooxml-docx",
    renderer: { engine: "sorane-ooxml", version: "0.1.0", options_sha256: optionsSha },
    output: {
      format: "strict-csp-html",
      sha256: sha256Hex(renderedHtml),
      byte_len: renderedHtml.length,
      deterministic: true,
    },
    trust_state: "client_supplied",
    audit_summary: { safe: true },
    unrendered_objects: [],
  };

  const modeAOk = await modeAHandler(
    new Request("https://portal.example.go.jp/api/render-submit", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        original_base64: Buffer.from(origBytes).toString("base64"),
        rendered_base64: Buffer.from(renderedHtml).toString("base64"),
        envelope: honestEnvelope,
      }),
    }),
  );
  assert.equal(modeAOk.status, 200);
  const modeAJson = await modeAOk.json();
  assert.equal(modeAJson.trust_state, "server_verified");

  // Split-View spoofing: attacker sends forged HTML matching envelope.output.sha256, but serverRecompute catches it!
  const spoofedHtml = new TextEncoder().encode("<article><p>FAKE</p></article>");
  const spoofedRes = await modeAHandler(
    new Request("https://portal.example.go.jp/api/render-submit", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        original_base64: Buffer.from(origBytes).toString("base64"),
        rendered_base64: Buffer.from(spoofedHtml).toString("base64"),
        envelope: {
          ...honestEnvelope,
          output: {
            ...honestEnvelope.output,
            sha256: sha256Hex(spoofedHtml),
            byte_len: spoofedHtml.length,
          },
        },
      }),
    }),
  );
  assert.equal(spoofedRes.status, 422);
  assert.equal((await spoofedRes.json()).trust_state, "verification_mismatch");

  // 7c. Lane C Mode B (staff cache): unauthorized -> 403, authorized -> staff_cached
  const modeBHandler = createRenderSubmissionHandler({
    mode: "mode_b",
    authorizeStaff: async (req) => req.headers.get("X-Staff-Role") === "reviewer",
    serverSanitize: async (bytes) => ({ safe: true, cleanBytes: bytes }),
  });
  const unauthB = await modeBHandler(
    new Request("https://portal.example.go.jp/api/staff-cache", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ rendered_base64: Buffer.from(renderedHtml).toString("base64"), envelope: honestEnvelope }),
    }),
  );
  assert.equal(unauthB.status, 403);
  const authB = await modeBHandler(
    new Request("https://portal.example.go.jp/api/staff-cache", {
      method: "POST",
      headers: { "Content-Type": "application/json", "X-Staff-Role": "reviewer" },
      body: JSON.stringify({ rendered_base64: Buffer.from(renderedHtml).toString("base64"), envelope: honestEnvelope }),
    }),
  );
  assert.equal(authB.status, 200);
  assert.equal((await authB.json()).trust_state, "staff_cached");

  // 7d. Lane C Mode C (applicant-signed render): valid signature -> applicant_signed_render
  const modeCHandler = createRenderSubmissionHandler({
    mode: "mode_c",
    serverSanitize: async (bytes) => ({ safe: true, cleanBytes: bytes }),
    verifyApplicantSignature: async ({ signature }) => signature === "VALID_SIG",
  });
  const modeCOk = await modeCHandler(
    new Request("https://portal.example.go.jp/api/signed-render", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        rendered_base64: Buffer.from(renderedHtml).toString("base64"),
        envelope: honestEnvelope,
        signature: "VALID_SIG",
      }),
    }),
  );
  assert.equal(modeCOk.status, 200);
  assert.equal((await modeCOk.json()).trust_state, "applicant_signed_render");
}

// 8. Viewer OOXML file-type detection (modules/trust.mjs)
{
  const { kindOf, FILE_SIZE_LIMITS } = await import(
    "../crates/sorane-xml/wasm/viewer/modules/trust.mjs"
  );
  assert.ok(FILE_SIZE_LIMITS.ooxml >= 64 * 1024 * 1024);

  const zipHead = new Uint8Array([0x50, 0x4b, 0x03, 0x04, 0x14, 0x00, 0x00, 0x00]);
  assert.equal(kindOf(zipHead, "attachment.docx"), "ooxml");
  assert.equal(kindOf(zipHead, "sheet.XLSX"), "ooxml");
  assert.equal(kindOf(zipHead, "deck.pptx"), "ooxml");
  assert.equal(kindOf(zipHead, "macro.docm"), "ooxml");
  assert.equal(kindOf(zipHead, "archive.zip"), "zip");

  // Extensionless ZIP whose header mentions [Content_Types].xml is detected as OOXML.
  const sniffBytes = new Uint8Array([
    0x50, 0x4b, 0x03, 0x04, 0x14, 0x00, 0x00, 0x00,
    ...new TextEncoder().encode("[Content_Types].xml"),
  ]);
  assert.equal(kindOf(sniffBytes, "upload.bin"), "ooxml");

  // CFB encrypted OOXML magic header
  const cfbBytes = new Uint8Array([0xd0, 0xcf, 0x11, 0xe0, 0xa1, 0xb1, 0x1a, 0xe1, 0x00]);
  assert.equal(kindOf(cfbBytes, "secret.docx"), "ooxml");
  assert.equal(kindOf(cfbBytes, "unknown.bin"), "ooxml");

  // PDF and XML remain unaffected
  assert.equal(kindOf(new TextEncoder().encode("%PDF-1.7\n"), "doc.pdf"), "pdf");
  assert.equal(kindOf(new TextEncoder().encode("<?xml version=\"1.0\"?><Doc/>"), "doc.xml"), "xml");
}

// 9. Viewer OOXML RenderEnvelope export panel & Real sorane-xml CLI Mode A E2E
{
  const { existsSync } = await import("node:fs");
  const { mkdtemp, readFile, rm, writeFile } = await import("node:fs/promises");
  const { execFile } = await import("node:child_process");
  const { tmpdir } = await import("node:os");
  const { join, resolve } = await import("node:path");
  const {
    createRenderSubmissionHandler,
    createSoraneCliRenderRecomputer,
    createSoraneCliRenderVerifier,
  } = await import("../examples/two-lane-ingestion/server.mjs");
  const { buildStoredZip } = await import(
    "../crates/sorane-xml/wasm/viewer/modules/zip-drop.mjs"
  );

  // 9a. Verify viewer.html exposes the Strict-CSP OOXML RenderEnvelope export controls.
  const viewerHtml = await readFile(
    resolve("crates/sorane-xml/wasm/viewer/viewer.html"),
    "utf8",
  );
  for (const id of [
    "ooxml-render-tools",
    "ooxml-export-format",
    "run-ooxml-export",
    "download-ooxml-render",
    "download-ooxml-envelope",
    "submit-ooxml-render",
    "ooxml-export-status",
  ]) {
    assert.ok(viewerHtml.includes(`id="${id}"`), `viewer.html missing #${id}`);
  }
  assert.ok(!/\son[a-z]+\s*=/i.test(viewerHtml), "viewer.html must remain free of inline event handlers");

  // 9b. Real end-to-end Mode A test against native `sorane-xml` CLI binary (when built).
  const candidateBins = [
    process.env.SORANE_XML_BIN,
    resolve("target/debug/sorane-xml"),
    resolve("target/release/sorane-xml"),
  ].filter(Boolean);
  const binPath = candidateBins.find((p) => existsSync(p));

  if (binPath) {
    const enc = new TextEncoder();
    const docxBytes = buildStoredZip([
      {
        path: "[Content_Types].xml",
        bytes: enc.encode(`<?xml version="1.0" encoding="UTF-8"?>
<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">
  <Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>
  <Default Extension="xml" ContentType="application/xml"/>
  <Override PartName="/word/document.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"/>
</Types>`),
      },
      {
        path: "_rels/.rels",
        bytes: enc.encode(`<?xml version="1.0" encoding="UTF-8"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
  <Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="word/document.xml"/>
</Relationships>`),
      },
      {
        path: "word/document.xml",
        bytes: enc.encode(`<?xml version="1.0" encoding="UTF-8"?>
<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">
  <w:body><w:p><w:r><w:t>実CLI往復モードA検証ドキュメント</w:t></w:r></w:p></w:body>
</w:document>`),
      },
    ]);

    const tmpDir = await mkdtemp(join(tmpdir(), "sorane-mode-a-e2e-"));
    try {
      const docxPath = join(tmpDir, "attachment.docx");
      const htmlPath = join(tmpDir, "rendered.html");
      const htmlEnvPath = join(tmpDir, "html-envelope.json");
      const irPath = join(tmpDir, "rendered.ir.json");
      const irEnvPath = join(tmpDir, "ir-envelope.json");
      await writeFile(docxPath, docxBytes);

      const runCli = (args) =>
        new Promise((res, rej) =>
          execFile(binPath, args, (err, stdout, stderr) =>
            err ? rej(new Error(stderr || err.message)) : res(stdout),
          ),
        );

      // Produce client-side Strict-CSP HTML + RenderEnvelope AND IR JSON + RenderEnvelope.
      await runCli([
        "render-ooxml", "--format", "html",
        "--out", htmlPath, "--envelope-out", htmlEnvPath, docxPath,
      ]);
      await runCli([
        "render-ooxml", "--format", "ir-json",
        "--out", irPath, "--envelope-out", irEnvPath, docxPath,
      ]);

      const [renderedHtmlBytes, htmlEnvelope, renderedIrBytes, irEnvelope] = await Promise.all([
        readFile(htmlPath),
        readFile(htmlEnvPath, "utf8").then(JSON.parse),
        readFile(irPath),
        readFile(irEnvPath, "utf8").then(JSON.parse),
      ]);

      const realModeAHandler = createRenderSubmissionHandler({
        mode: "mode_a",
        serverSanitize: async (bytes) => ({ safe: true, cleanBytes: bytes }),
        serverRecompute: createSoraneCliRenderRecomputer({ binPath }),
      });

      // Honest HTML submission -> 200 server_verified
      const okHtml = await realModeAHandler(
        new Request("https://portal.example.go.jp/api/render-submit", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            original_base64: Buffer.from(docxBytes).toString("base64"),
            rendered_base64: renderedHtmlBytes.toString("base64"),
            envelope: htmlEnvelope,
          }),
        }),
      );
      assert.equal(okHtml.status, 200);
      const okHtmlBody = await okHtml.json();
      assert.equal(okHtmlBody.trust_state, "server_verified");
      assert.equal(okHtmlBody.lane_c_presentation.format, "strict-csp-html");

      // Honest IR JSON submission -> 200 server_verified
      const okIr = await realModeAHandler(
        new Request("https://portal.example.go.jp/api/render-submit", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            original_base64: Buffer.from(docxBytes).toString("base64"),
            rendered_base64: renderedIrBytes.toString("base64"),
            envelope: irEnvelope,
          }),
        }),
      );
      assert.equal(okIr.status, 200);
      const okIrBody = await okIr.json();
      assert.equal(okIrBody.trust_state, "server_verified");
      assert.equal(okIrBody.lane_c_presentation.format, "ir-json");

      // Split-View spoofing attack: mutate rendered HTML AND forge matching envelope.output.sha256
      const spoofedHtmlBytes = Buffer.from(
        renderedHtmlBytes.toString("utf8").replace("実CLI往復モードA検証ドキュメント", "改ざんされた申請内容"),
        "utf8",
      );
      const forgedEnv = {
        ...htmlEnvelope,
        output: {
          ...htmlEnvelope.output,
          sha256: sha256Hex(spoofedHtmlBytes),
          byte_len: spoofedHtmlBytes.length,
        },
      };
      const spoofedRes = await realModeAHandler(
        new Request("https://portal.example.go.jp/api/render-submit", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            original_base64: Buffer.from(docxBytes).toString("base64"),
            rendered_base64: spoofedHtmlBytes.toString("base64"),
            envelope: forgedEnv,
          }),
        }),
      );
      assert.equal(spoofedRes.status, 422);
      assert.equal((await spoofedRes.json()).trust_state, "verification_mismatch");

      // Standalone CLI verifier adapter check (honest + tampered)
      const verifyRender = createSoraneCliRenderVerifier({ binPath });
      const vOk = await verifyRender({
        originalBytes: docxBytes,
        envelope: htmlEnvelope,
        renderedBytes: renderedHtmlBytes,
      });
      assert.equal(vOk.verified, true);
      assert.equal(vOk.trustState, "server_verified");

      const vBad = await verifyRender({
        originalBytes: docxBytes,
        envelope: forgedEnv,
        renderedBytes: spoofedHtmlBytes,
      });
      assert.equal(vBad.verified, false);
      assert.equal(vBad.trustState, "verification_mismatch");
    } finally {
      await rm(tmpDir, { recursive: true, force: true });
    }
  }
}

// 10. Security hardening regressions: Embed SDK v2 reply-type & unsolicited attestation, WYSIWYS status, print-fit CSS
{
  const { evaluatePresentationCoverage, xmlSignatureStatus } = await import(
    "../crates/sorane-xml/wasm/viewer/modules/status.mjs"
  );
  const { buildPreviewSrcdoc } = await import(
    "../crates/sorane-xml/wasm/viewer/modules/print-fit.mjs"
  );

  // 10a. Embed SDK v2 rejects spoofed reply message type and unsolicited sorane:loaded without viewer_attestation.
  const expectedSri = "sha384-" + Buffer.alloc(48, 0x22).toString("base64");
  const mockListeners = new Set();
  const mockTarget = {
    addEventListener(type, fn) {
      if (type === "message") mockListeners.add(fn);
    },
    removeEventListener(type, fn) {
      if (type === "message") mockListeners.delete(fn);
    },
  };
  let spoofPort = null;
  let unsolicitedCount = 0;
  let errorCount = 0;
  const spoofIframe = {
    contentWindow: {
      postMessage: (msg, _origin, transfer = []) => {
        if (msg.type === EMBED_MESSAGES.CONNECT) {
          spoofPort = transfer[0];
          const nonce = msg.payload.sessionNonce;
          spoofPort.onmessage = (ev) => {
            if (ev.data.type === EMBED_MESSAGES.LOAD) {
              // Reply with wrong message type (CONNECTED instead of LOADED) reusing requestId.
              spoofPort.postMessage({
                protocol: 2,
                type: EMBED_MESSAGES.CONNECTED,
                requestId: ev.data.requestId,
                payload: { protocol: 2, mode: "strict-csp", sessionNonce: nonce, wasm_sha384: expectedSri },
              });
            }
          };
          spoofPort.postMessage({
            protocol: 2,
            type: EMBED_MESSAGES.CONNECTED,
            requestId: msg.requestId,
            payload: { protocol: 2, mode: "strict-csp", sessionNonce: nonce, wasm_sha384: expectedSri },
          });
        }
      },
    },
  };
  const spoofCtrl = createEmbeddedViewer(spoofIframe, {
    targetOrigin: "https://viewer.example.go.jp",
    eventTarget: mockTarget,
    onLoaded: () => {
      unsolicitedCount += 1;
    },
    onError: () => {
      errorCount += 1;
    },
  });
  // Pin expectedWasmSha384 via connectChannel options and verify it persists.
  await spoofCtrl.connectChannel({ expectedWasmSha384: expectedSri });
  await assert.rejects(
    () => spoofCtrl.loadBytes(new TextEncoder().encode("<Doc/>"), "doc.xml"),
    /Unexpected embedded viewer reply type/,
  );
  // Unsolicited LOADED event lacking viewer_attestation must be rejected, not passed to onLoaded.
  spoofPort.postMessage({
    protocol: 2,
    type: EMBED_MESSAGES.LOADED,
    payload: { file: "unsolicited.xml", kind: "xml" },
  });
  await new Promise((r) => setTimeout(r, 20));
  assert.equal(unsolicitedCount, 0, "unsolicited LOADED without attestation must not invoke onLoaded");
  assert.ok(errorCount >= 1, "unsolicited LOADED without attestation must invoke onError");
  spoofCtrl.destroy();
  spoofPort?.close?.();

  // 10b. WYSIWYS coverage & xmlSignatureStatus fail closed on bad signature_value and PDF content_modified.
  const partialBadSig = {
    signature_value: { status: "mismatch" },
    signer_trust: "path_validated",
    covers_issued_body: true,
    references: [{ digest: { status: "match" }, target: { kind: "document" } }],
  };
  assert.equal(xmlSignatureStatus(partialBadSig), "bad");
  const xmlCov = evaluatePresentationCoverage({ kind: "xml", report: [partialBadSig] });
  assert.ok(xmlCov.codes.includes("partial_xml_signature"));

  const partialOnlySig = {
    signature_value: { status: "match" },
    signer_trust: "path_validated",
    covers_issued_body: false,
    references: [{ digest: { status: "match" }, target: { kind: "element" } }],
  };
  assert.equal(xmlSignatureStatus(partialOnlySig), "ok");
  assert.ok(
    evaluatePresentationCoverage({ kind: "xml", report: [partialOnlySig] }).codes.includes("partial_xml_signature"),
  );
  assert.equal(
    xmlSignatureStatus({ ...partialOnlySig, xades_signer_certificate: { status: "mismatch" } }),
    "bad",
  );

  const zipCov = evaluatePresentationCoverage({
    kind: "zip",
    report: {
      covered_entries: [],
      sources: [],
      pdf_sources: [
        {
          name: "doc.pdf",
          signatures: [{ check: { status: "match" }, post_signature_update: "content_modified" }],
        },
      ],
    },
    selectedAttachment: { path: "doc.pdf" },
  });
  assert.ok(
    zipCov.codes.includes("uncovered_zip_entry"),
    "PDF with post_signature_update=content_modified must not be treated as covered",
  );

  // 10c. print-fit Strict-CSP inline style extractor strips `{`/`}` and merges multiple style attributes.
  let capturedCss = "";
  const srcdoc = buildPreviewSrcdoc(
    {
      html: `<p style="color:red}body{background:url(x)" style="font-weight:bold">Hi</p>`,
      structured: false,
    },
    {
      createStyleUrl: (css) => {
        capturedCss = css;
        return "blob:test-style";
      },
    },
  );
  assert.ok(!srcdoc.includes("style="), "all style attributes must be extracted");
  assert.ok(
    !capturedCss.includes("color:red}")
      && !capturedCss.includes("body{background:")
      && capturedCss.includes("font-weight:bold"),
    `braces must be stripped and duplicate style attrs merged: ${capturedCss}`,
  );

  // 10d. print-fit HTML5/CSS state-machine tokenizer handles '>' inside attrs, unquoted styles,
  // RCDATA preservation, and CSS escape/at-import smuggling.
  let tokCss = "";
  const tokSrcdoc = buildPreviewSrcdoc(
    {
      html: `<style>@\\69mport "https://evil.example/a.css"; .ok{color:teal;}</style>`
        + `<p title="a > b" style="color:green; \\7d body{background:url(https://evil.example/b.png)}">gt</p>`
        + `<span style=color:blue>uq</span>`
        + `<textarea><style>keep-rcdata</style><b style="keep:1">txt</b></textarea>`,
      structured: false,
    },
    {
      createStyleUrl: (css) => {
        tokCss = css;
        return "blob:test-tok";
      },
    },
  );
  assert.ok(tokSrcdoc.includes('title="a &gt; b"'), `attr containing '>' must stay intact: ${tokSrcdoc}`);
  assert.ok(tokSrcdoc.includes("<textarea><style>keep-rcdata</style>"), `RCDATA textarea body must not be mutated: ${tokSrcdoc}`);
  assert.ok(!tokCss.includes("evil.example") && !tokCss.includes("@import"), `CSS escape smuggling must be blocked: ${tokCss}`);
  assert.ok(tokCss.includes(".ok{color:teal;}") && tokCss.includes("color:green;") && tokCss.includes("color:blue;"), `valid styles must be extracted: ${tokCss}`);
}

console.log("All browser-server cooperation, font provider, Embeddable SDK, two-lane ingestion, OOXML viewer detection, and real Mode A E2E tests passed.");

