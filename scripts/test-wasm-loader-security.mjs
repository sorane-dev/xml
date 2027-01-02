// SPDX-License-Identifier: MIT OR Apache-2.0

import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { createHash, createPublicKey, generateKeyPairSync, verify as cryptoVerify } from "node:crypto";
import { copyFileSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { pathToFileURL } from "node:url";

const repoRoot = resolve(import.meta.dirname, "..");
const srcLoader = join(repoRoot, "crates/sorane-xml/wasm/loader.mjs");
const emitScript = join(repoRoot, "crates/sorane-xml/wasm/emit-manifest.mjs");
const MIN_WASM = Buffer.from([0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00]);
const STUB_JS = "export default async function init({ module_or_path }) { globalThis.__lastXmlWasmArg = module_or_path; }\n";

const work = mkdtempSync(join(tmpdir(), "sorane-xml-loader-sec-"));
try {
  // 1. Unstamped loader without manifest.json must fail closed
  const bareDir = join(work, "bare");
  mkdirSync(join(bareDir, "full"), { recursive: true });
  copyFileSync(srcLoader, join(bareDir, "loader.mjs"));
  writeFileSync(join(bareDir, "full/sorane_xml.js"), STUB_JS);
  writeFileSync(join(bareDir, "full/sorane_xml_bg.wasm"), MIN_WASM);

  const bareLoader = await import(pathToFileURL(join(bareDir, "loader.mjs")).href);
  await assert.rejects(() => bareLoader.initXml({ variant: "full" }), /manifest/i);
  await assert.rejects(
    () => bareLoader.initXml({ variant: "full", wasmBytes: MIN_WASM }),
    /Missing required SHA-384 wasmIntegrity/,
  );
  await assert.rejects(
    () => bareLoader.initXml({ variant: "full", wasmUrl: pathToFileURL(join(bareDir, "full/sorane_xml_bg.wasm")) }),
    /Missing required SHA-384 wasmIntegrity/,
  );
  await assert.rejects(
    () => bareLoader.initXml({ variant: "full", wasmBytes: MIN_WASM, wasmIntegrity: `sha384-${"A".repeat(64)}` }),
    /SHA-384 integrity mismatch/,
  );
  await bareLoader.initXml({ variant: "full", allowUnverified: true });
  assert.ok(globalThis.__lastXmlWasmArg instanceof Buffer || globalThis.__lastXmlWasmArg instanceof Uint8Array);

  // 2. Emit manifest + signatures (Ed25519 + ML-DSA-87) and verify stamped auto-pin
  const bundleDir = join(work, "bundle");
  mkdirSync(join(bundleDir, "full"), { recursive: true });
  mkdirSync(join(bundleDir, "compact"), { recursive: true });
  copyFileSync(srcLoader, join(bundleDir, "loader.mjs"));
  writeFileSync(join(bundleDir, "full/sorane_xml.js"), STUB_JS);
  writeFileSync(join(bundleDir, "full/sorane_xml_bg.wasm"), MIN_WASM);
  writeFileSync(join(bundleDir, "compact/sorane_xml.js"), STUB_JS);
  writeFileSync(join(bundleDir, "compact/sorane_xml_bg.wasm"), MIN_WASM);

  const ed = generateKeyPairSync("ed25519");
  const ml = generateKeyPairSync("ml-dsa-87");
  const edPrivPath = join(work, "ed25519.pem");
  const mlPrivPath = join(work, "mldsa87.pem");
  writeFileSync(edPrivPath, ed.privateKey.export({ type: "pkcs8", format: "pem" }));
  writeFileSync(mlPrivPath, ml.privateKey.export({ type: "pkcs8", format: "pem" }));

  execFileSync(process.execPath, [
    emitScript,
    bundleDir,
    "--sign-key", edPrivPath, "--sign-key-id", "ed-xml-1",
    "--sign-key", mlPrivPath, "--sign-key-id", "ml-xml-1",
  ]);

  const manifestBytes = readFileSync(join(bundleDir, "manifest.json"));
  const manifest = JSON.parse(manifestBytes.toString("utf8"));
  assert.equal(manifest.schema, "sorane-viewer-manifest/1");
  assert.equal(manifest.viewer_id, "@sorane/xml");
  const expectedSri = `sha384-${createHash("sha384").update(MIN_WASM).digest("base64")}`;
  assert.equal(manifest.files["full/sorane_xml_bg.wasm"].integrity, expectedSri);
  assert.equal(manifest.files["compact/sorane_xml_bg.wasm"].integrity, expectedSri);
  assert.ok(manifest.files["loader.mjs"]?.integrity?.startsWith("sha384-"));

  const sums = readFileSync(join(bundleDir, "SHA256SUMS.txt"), "utf8").trim().split("\n");
  assert.equal(sums.length, 6);
  for (const line of sums) {
    const [hash, file] = line.split("  ");
    assert.equal(createHash("sha256").update(readFileSync(join(bundleDir, file))).digest("hex"), hash);
  }

  const sigEnv = JSON.parse(readFileSync(join(bundleDir, "manifest.json.sig.json"), "utf8"));
  assert.equal(sigEnv.schema, "sorane-viewer-signature/1");
  assert.equal(sigEnv.signatures.length, 2);
  const manifestSri = `sha384-${createHash("sha384").update(manifestBytes).digest("base64")}`;
  const payload = Buffer.concat([
    Buffer.from(`sorane-viewer-signature/1\n${manifestSri}\n`, "utf8"),
    manifestBytes,
  ]);
  for (const entry of sigEnv.signatures) {
    const pub = createPublicKey({
      key: Buffer.from(entry.public_key_spki_b64, "base64"),
      format: "der",
      type: "spki",
    });
    assert.equal(cryptoVerify(null, payload, pub, Buffer.from(entry.signature_b64, "base64")), true);
  }

  // Stamped loader auto-verifies via BUILTIN_WASM_INTEGRITY without manifest.json
  const stampedOnly = join(work, "stamped-only");
  mkdirSync(join(stampedOnly, "full"), { recursive: true });
  copyFileSync(join(bundleDir, "loader.mjs"), join(stampedOnly, "loader.mjs"));
  writeFileSync(join(stampedOnly, "full/sorane_xml.js"), STUB_JS);
  writeFileSync(join(stampedOnly, "full/sorane_xml_bg.wasm"), MIN_WASM);
  const stampedLoader = await import(pathToFileURL(join(stampedOnly, "loader.mjs")).href);
  globalThis.__lastXmlWasmArg = null;
  await stampedLoader.initXml({ variant: "full" });
  assert.ok(globalThis.__lastXmlWasmArg instanceof WebAssembly.Module);

  // Tampered Wasm fails closed
  const tamperedDir = join(work, "tampered");
  mkdirSync(join(tamperedDir, "full"), { recursive: true });
  copyFileSync(join(bundleDir, "loader.mjs"), join(tamperedDir, "loader.mjs"));
  writeFileSync(join(tamperedDir, "full/sorane_xml.js"), STUB_JS);
  const badWasm = Buffer.from(MIN_WASM);
  badWasm[7] = 0x03;
  writeFileSync(join(tamperedDir, "full/sorane_xml_bg.wasm"), badWasm);
  const tamperedLoader = await import(pathToFileURL(join(tamperedDir, "loader.mjs")).href);
  await assert.rejects(() => tamperedLoader.initXml({ variant: "full" }), /SHA-384 integrity mismatch/);

  // Tampered JS glue fails closed before dynamic import (#73)
  const tamperedGlueDir = join(work, "tampered-glue");
  mkdirSync(join(tamperedGlueDir, "full"), { recursive: true });
  copyFileSync(join(bundleDir, "loader.mjs"), join(tamperedGlueDir, "loader.mjs"));
  writeFileSync(
    join(tamperedGlueDir, "full/sorane_xml.js"),
    "globalThis.__tamperedGlueRan = true; export default async function init() {}\n",
  );
  writeFileSync(join(tamperedGlueDir, "full/sorane_xml_bg.wasm"), MIN_WASM);
  const tamperedGlueLoader = await import(pathToFileURL(join(tamperedGlueDir, "loader.mjs")).href);
  globalThis.__tamperedGlueRan = false;
  await assert.rejects(() => tamperedGlueLoader.initXml({ variant: "full" }), /SHA-384 integrity mismatch/);
  assert.equal(globalThis.__tamperedGlueRan, false, "tampered sorane_xml.js must never be executed");

  // Custom moduleUrl without moduleIntegrity fails closed (#73)
  await assert.rejects(
    () => stampedLoader.initXml({
      variant: "full",
      moduleUrl: pathToFileURL(join(stampedOnly, "full/sorane_xml.js")),
    }),
    /Missing required SHA-384 moduleIntegrity/,
  );

  // Manifest fallback (verifies both JS glue and Wasm from manifest.json)
  const manifestFallback = join(work, "manifest-fallback");
  mkdirSync(join(manifestFallback, "full"), { recursive: true });
  copyFileSync(srcLoader, join(manifestFallback, "loader.mjs"));
  copyFileSync(join(bundleDir, "manifest.json"), join(manifestFallback, "manifest.json"));
  writeFileSync(join(manifestFallback, "full/sorane_xml.js"), STUB_JS);
  writeFileSync(join(manifestFallback, "full/sorane_xml_bg.wasm"), MIN_WASM);
  const fallbackLoader = await import(pathToFileURL(join(manifestFallback, "loader.mjs")).href);
  globalThis.__lastXmlWasmArg = null;
  await fallbackLoader.initXml({ variant: "full" });
  assert.ok(globalThis.__lastXmlWasmArg instanceof WebAssembly.Module);

  console.log("[@sorane/xml] Wasm loader security & signed manifest tests passed.");
} finally {
  rmSync(work, { recursive: true, force: true });
}
