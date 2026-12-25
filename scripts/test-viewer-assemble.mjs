#!/usr/bin/env node
// SPDX-License-Identifier: MIT OR Apache-2.0
// Verifies both offline single-file viewer assembly and --strict-csp split bundle assembly (SRI, CSP, checksums).

import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import { mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";

const repoRoot = resolve(new URL("..", import.meta.url).pathname);
const assembleScript = join(repoRoot, "crates/sorane-gov-xml/wasm/viewer/assemble.mjs");

const workDir = await mkdtemp(join(tmpdir(), "sorane-viewer-assemble-test-"));
try {
  const scratch = join(workDir, "scratch");
  await writeFile(join(workDir, ".keep"), "");
  const { mkdir } = await import("node:fs/promises");
  await mkdir(scratch, { recursive: true });
  await writeFile(join(scratch, "sorane_gov_xml.js"), "function wasm_bindgen() { return Promise.resolve(); }\n");
  await writeFile(join(scratch, "sorane_gov_xml_bg.wasm"), Buffer.from([0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00]));

  // 1. Offline single-file viewer.html
  const standaloneOut = join(workDir, "viewer.html");
  execFileSync(process.execPath, [assembleScript, scratch, standaloneOut], { stdio: "pipe" });
  const standaloneHtml = await readFile(standaloneOut, "utf8");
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
  assert.ok(indexHtml.includes("script-src 'self' 'wasm-unsafe-eval'"), "strict script-src required");
  assert.ok(indexHtml.includes("worker-src 'self'"), "strict worker-src required");
  assert.ok(indexHtml.includes("style-src 'self'"), "strict style-src required");
  assert.ok(!/<style[\s>]/i.test(indexHtml), "strict-CSP index.html must not contain inline <style>");

  const css = await readFile(join(strictDir, "viewer.css"));
  const ui = await readFile(join(strictDir, "viewer.mjs"));
  const uiText = ui.toString("utf8");
  assert.ok(!/^(?:import|export)\s/m.test(uiText), "bundled viewer.mjs must not contain raw import/export statements");
  execFileSync(process.execPath, ["--check", join(strictDir, "viewer.mjs")], { stdio: "pipe" });
  const expectedCssSri = `sha384-${createHash("sha384").update(css).digest("base64")}`;
  const expectedUiSri = `sha384-${createHash("sha384").update(ui).digest("base64")}`;
  assert.ok(indexHtml.includes(`integrity="${expectedCssSri}"`), "viewer.css SRI mismatch");
  assert.ok(indexHtml.includes(`integrity="${expectedUiSri}"`), "viewer.mjs SRI mismatch");

  const manifest = JSON.parse(await readFile(join(strictDir, "manifest.json"), "utf8"));
  assert.equal(manifest.mode, "strict-csp");
  assert.equal(manifest.revocation_proxy, "/api/revocation");
  assert.equal(manifest.files["viewer.css"].integrity, expectedCssSri);
  assert.equal(manifest.files["viewer.mjs"].integrity, expectedUiSri);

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

  console.log("Viewer assembly self-test passed (offline + strict-CSP + SRI + SHA256SUMS).");
} finally {
  await rm(workDir, { recursive: true, force: true });
}
