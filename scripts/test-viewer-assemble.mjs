#!/usr/bin/env node
// SPDX-License-Identifier: MIT OR Apache-2.0
// Verifies both offline single-file viewer assembly and --strict-csp split bundle assembly (SRI, CSP, checksums).

import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import { mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { headers, policies, prepare, readBundle } from "../deployment/viewer/prepare.mjs";
import { verify } from "../deployment/viewer/verify.mjs";
import fallback from "../deployment/viewer/fallback.mjs";

const repoRoot = resolve(new URL("..", import.meta.url).pathname);
const assembleScript = join(repoRoot, "crates/sorane-xml/wasm/viewer/assemble.mjs");

const workDir = await mkdtemp(join(tmpdir(), "sorane-viewer-assemble-test-"));
try {
  const scratch = join(workDir, "scratch");
  await writeFile(join(workDir, ".keep"), "");
  const { mkdir } = await import("node:fs/promises");
  await mkdir(scratch, { recursive: true });
  await writeFile(join(scratch, "sorane_xml.js"), "function wasm_bindgen() { return Promise.resolve(); }\n");
  await writeFile(join(scratch, "sorane_xml_bg.wasm"), Buffer.from([0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00]));

  // 1. Offline single-file viewer.html
  const standaloneOut = join(workDir, "viewer.html");
  execFileSync(process.execPath, [assembleScript, scratch, standaloneOut], { stdio: "pipe" });
  const standaloneHtml = await readFile(standaloneOut, "utf8");
  function checkOfflineScriptPolicy(html) {
    const script = html.match(/<script type="module">([\s\S]*?)<\/script>/)?.[1];
    assert.ok(script);
    const hash = createHash("sha384").update(script.replace(/\r\n?/g, "\n")).digest("base64");
    assert.ok(html.includes(`script-src 'sha384-${hash}' 'wasm-unsafe-eval';`));
    assert.ok(!html.includes("@APP_HASH@"));
  }
  checkOfflineScriptPolicy(standaloneHtml);
  assert.doesNotMatch(standaloneHtml, /soraneViewerTools|registerWebMcpTools|toolautosubmit|toolname=/);
  assert.match(standaloneHtml, /id="preview-frame"[^>]*sandbox="allow-same-origin allow-modals"/);
  assert.ok(standaloneHtml.includes("connect-src 'none'"), "offline viewer.html must enforce connect-src 'none'");
  assert.ok(!/<!-- @[A-Z]+@ -->/.test(standaloneHtml), "no unreplaced placeholder may remain in viewer.html");
  assert.ok(standaloneHtml.includes('id="document-folder"'), "folder input must be present");
  assert.ok(standaloneHtml.includes('id="print-layout"'), "print-layout selector must be present");
  assert.ok(standaloneHtml.includes('class="skip-link"'), "skip-link must be present");

  // 2. Strict-CSP split bundle with same-origin revocation proxy
  const strictDir = join(workDir, "viewer-strict");
  execFileSync(
    process.execPath,
    [assembleScript, "--strict-csp", "--revocation-proxy", "/api/revocation", scratch, strictDir],
    { stdio: "pipe" },
  );
  const indexHtml = await readFile(join(strictDir, "index.html"), "utf8");
  assert.ok(!indexHtml.includes("unsafe-inline"), "strict-CSP index.html must contain zero unsafe-inline");
  assert.ok(indexHtml.includes('data-viewer-mode="strict-csp"'), "strict-CSP mode attribute required");
  assert.ok(indexHtml.includes('data-revocation-proxy="/api/revocation"'), "revocation proxy attribute required");
  assert.ok(indexHtml.includes("script-src 'self';"), "only the worker runs WebAssembly");
  assert.ok(indexHtml.includes("frame-src 'self';"), "hosted PDF viewing uses a separate tab");
  assert.ok(!indexHtml.includes("@APP_HASH@"));
  assert.match(indexHtml, /設定されたサービス/);
  assert.ok(indexHtml.includes("worker-src 'self'"), "strict worker-src required");
  assert.ok(indexHtml.includes("style-src 'self'"), "strict style-src required");
  assert.ok(!/<style[\s>]/i.test(indexHtml), "strict-CSP index.html must not contain inline <style>");

  const css = await readFile(join(strictDir, "viewer.css"));
  const ui = await readFile(join(strictDir, "viewer.mjs"));
  const uiText = ui.toString("utf8");
  assert.doesNotMatch(indexHtml + uiText, /soraneViewerTools|registerWebMcpTools|toolautosubmit|toolname=/);
  assert.match(indexHtml, /id="preview-frame"[^>]*sandbox="allow-same-origin allow-modals"/);
  assert.ok(!/^(?:import|export)\s/m.test(uiText), "bundled viewer.mjs must not contain raw import/export statements");
  execFileSync(process.execPath, ["--check", join(strictDir, "viewer.mjs")], { stdio: "pipe" });
  const expectedCssSri = `sha384-${createHash("sha384").update(css).digest("base64")}`;
  const expectedUiSri = `sha384-${createHash("sha384").update(ui).digest("base64")}`;
  assert.ok(indexHtml.includes(`integrity="${expectedCssSri}"`), "viewer.css SRI mismatch");
  assert.ok(indexHtml.includes(`integrity="${expectedUiSri}"`), "viewer.mjs SRI mismatch");

  const manifest = JSON.parse(await readFile(join(strictDir, "manifest.json"), "utf8"));
  assert.equal(manifest.mode, "strict-csp");
  assert.equal(manifest.webmcp, false);
  assert.equal(manifest.revocation_proxy, "/api/revocation");
  assert.equal(manifest.files["viewer.css"].integrity, expectedCssSri);
  assert.equal(manifest.files["viewer.mjs"].integrity, expectedUiSri);
  assert.ok(indexHtml.includes(`data-public-trust-integrity="${manifest.files["public-trust.json"].integrity}"`));

  const sums = (await readFile(join(strictDir, "SHA256SUMS.txt"), "utf8")).trim().split("\n");
  assert.equal(sums.length, 9, "expected 8 bundle files + manifest.json in SHA256SUMS.txt");
  for (const line of sums) {
    const [hash, file] = line.split("  ");
    const actual = createHash("sha256").update(await readFile(join(strictDir, file))).digest("hex");
    assert.equal(actual, hash, `SHA-256 mismatch for ${file}`);
  }

  // 3. Reject cross-origin --revocation-proxy at build time
  assert.throws(() => {
    execFileSync(
      process.execPath,
      [assembleScript, "--strict-csp", "--revocation-proxy", "https://evil.example/api", scratch, join(workDir, "bad")],
      { stdio: "pipe" },
    );
  });

  // 4. Both formats include the document tools only on request.
  for (const strict of [false, true]) {
    const dest = join(workDir, strict ? "tools-strict" : "tools.html");
    execFileSync(process.execPath, [
      assembleScript, "--webmcp", ...(strict ? ["--strict-csp"] : []), scratch, dest,
    ], { stdio: "pipe" });
    const page = await readFile(strict ? join(dest, "index.html") : dest, "utf8");
    const code = strict ? await readFile(join(dest, "viewer.mjs"), "utf8") : page;
    assert.match(page, /WebMCP 連携版/);
    assert.match(code, /globalThis\.soraneViewerTools/);
    assert.match(code, /disarm_current_document_form/);
    if (strict) assert.equal(JSON.parse(await readFile(join(dest, "manifest.json"), "utf8")).webmcp, true);
    else checkOfflineScriptPolicy(page);
  }

  // 5. Public static bundle defaults must be independent of portal options.
  const defaults = join(workDir, "static");
  execFileSync(process.execPath, [assembleScript, "--strict-csp", scratch, defaults]);
  const config = JSON.parse(await readFile(join(defaults, "manifest.json"), "utf8"));
  assert.equal(config.webmcp, false);
  for (const key of ["revocation_proxy", "tsa_proxy", "font_bundle", "font_proxy",
    "xsl_catalog", "audit_telemetry", "embed_parent_origin"]) {
    assert.equal(config[key], null, key);
  }
  const publicPage = await readFile(join(defaults, "index.html"), "utf8");
  assert.match(publicPage, /<html lang="ja" data-viewer-mode="strict-csp" data-public-trust-integrity="sha384-[^"]+">/);
  assert.doesNotMatch(publicPage, /WebMCP 連携版|設定されたサービス/);

  // 6. Only the verified standalone bundle can be staged for the public route.
  const origin = "https://docs.example";
  const staged = join(workDir, "staged");
  const pin = async (dir) => createHash("sha256").update(await readFile(join(dir, "SHA256SUMS.txt"))).digest("hex");
  const approved = await pin(defaults);
  prepare(defaults, staged, origin, approved);
  assert.equal(await pin(join(staged, "viewer")), approved);
  assert.equal(await readFile(join(staged, "viewer", "index.html"), "utf8"), publicPage);
  const rules = await readFile(join(staged, "_headers"), "utf8");
  assert.equal(rules, headers(origin));
  const [, pageRule, workerRule] = rules.split("\n\n");
  assert.ok(pageRule.includes(`script-src ${origin}/viewer/viewer.mjs;`));
  assert.ok(pageRule.includes(`connect-src ${origin}/viewer/public-trust.json;`));
  assert.match(pageRule, /frame-ancestors 'none'/);
  assert.doesNotMatch(pageRule, /unsafe-/);
  assert.match(workerRule, /'wasm-unsafe-eval'/);
  assert.ok(workerRule.includes(`connect-src ${origin}/viewer/sorane_xml_bg.wasm;`));
  assert.throws(() => headers("http://docs.example"));
  assert.throws(() => headers(origin + "/path"));
  assert.throws(() => readBundle(defaults, "0".repeat(64)), /Unapproved/);
  const portalPin = await pin(strictDir);
  assert.throws(() => readBundle(strictDir, portalPin), /Unexpected integration/);
  const responseFor = async (url, options) => {
    assert.equal(options.redirect, "manual");
    assert.equal(options.credentials, "omit");
    assert.equal(new URL(url).origin, origin);
    const path = new URL(url).pathname;
    if (!path.startsWith("/viewer/")) return fallback.fetch(new Request(url));
    const name = path.slice("/viewer/".length) || "index.html";
    const { page, worker } = policies(origin);
    const responseHeaders = new Headers({
      "referrer-policy": "no-referrer", "x-content-type-options": "nosniff",
      "cross-origin-resource-policy": "same-origin", "cross-origin-opener-policy": "same-origin",
      "x-frame-options": "DENY", "cache-control": "no-transform, no-cache",
    });
    if (name.endsWith(".wasm")) responseHeaders.set("content-type", "application/wasm");
    if (name.endsWith("js")) responseHeaders.set("content-type", "text/javascript");
    if (name === "index.html") responseHeaders.set("content-security-policy", page);
    if (name === "worker.js") responseHeaders.set("content-security-policy", worker);
    return new Response(await readFile(join(staged, "viewer", name)), { headers: responseHeaders });
  };
  assert.equal(await verify(defaults, origin, approved, responseFor), 10);
  await assert.rejects(verify(defaults, origin, approved, async (...args) => {
    const response = await responseFor(...args);
    if (args[0].endsWith("worker.js")) response.headers.delete("content-security-policy");
    return response;
  }), /worker\.js/);
  await writeFile(join(staged, "viewer", "viewer.css"), "stale");
  await assert.rejects(verify(defaults, origin, approved, responseFor), /Content differs/);
  await writeFile(join(defaults, "worker.js"), "changed");
  assert.throws(() => prepare(defaults, staged, origin, approved), /checksums differ/);
  assert.notEqual(await readFile(join(staged, "viewer", "worker.js"), "utf8"), "changed");

  for (const path of ["/viewer", "/viewer.html"]) {
    const response = fallback.fetch(new Request(origin + path + "?v=1"));
    assert.equal(response.status, 302);
    assert.equal(response.headers.get("Location"), "/viewer/");
    assert.equal(response.headers.get("Referrer-Policy"), "no-referrer");
    assert.equal(fallback.fetch(new Request(origin + path, { method: "POST" })).status, 405);
  }
  assert.equal(fallback.fetch(new Request(origin + "/viewer/missing")).status, 404);

  console.log("Viewer assembly self-test passed (offline, strict CSP, integrity, integration defaults, deployment).");
} finally {
  await rm(workDir, { recursive: true, force: true });
}
