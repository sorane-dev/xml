// SPDX-License-Identifier: MIT OR Apache-2.0
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { lstatSync, mkdirSync, readFileSync, readdirSync, rmSync, writeFileSync } from "node:fs";
import { join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const hash = (bytes) => createHash("sha256").update(bytes).digest("hex");
const names = [
  "index.html", "viewer.css", "viewer.mjs", "worker.js", "sorane_xml.js",
  "sorane_xml_bg.wasm", "public-trust.json", "licenses.txt", "manifest.json",
];
const sumsName = "SHA256SUMS.txt";
const sigName = "manifest.json.sig.json";
const pagePolicy = "default-src 'none'; script-src 'self'; worker-src 'self'; connect-src 'self'; " +
  "style-src 'self' blob:; font-src data:; img-src data:; frame-src 'self'; object-src 'none'; " +
  "base-uri 'none'; form-action 'none'";

export function readBundle(source, expected) {
  assert.match(expected, /^[0-9a-f]{64}$/, "Provide the approved SHA-256 of SHA256SUMS.txt");
  const actualEntries = readdirSync(source).sort();
  const hasSig = actualEntries.includes(sigName);
  const expectedEntries = [...names, sumsName, ...(hasSig ? [sigName] : [])].sort();
  assert.deepEqual(actualEntries, expectedEntries, "Unexpected bundle contents");
  const files = new Map();
  for (const name of expectedEntries) {
    const file = join(source, name);
    assert.ok(lstatSync(file).isFile(), "Expected a regular file: " + name);
    files.set(name, readFileSync(file));
  }
  if (hasSig) {
    const manifestSri = "sha384-" + createHash("sha384").update(files.get("manifest.json")).digest("base64");
    const sigEnv = JSON.parse(files.get(sigName).toString("utf8"));
    assert.equal(sigEnv.schema, "sorane-viewer-signature/1", "Invalid signature envelope schema");
    assert.equal(sigEnv.manifest_schema, "sorane-viewer-manifest/1", "Invalid manifest_schema in signature");
    assert.equal(sigEnv.manifest_sha384, manifestSri, "Signature manifest_sha384 mismatch");
    assert.ok(Array.isArray(sigEnv.signatures) && sigEnv.signatures.length > 0, "Empty signature envelope");
    for (const entry of sigEnv.signatures) {
      assert.ok(
        entry && ["Ed25519", "ML-DSA-65", "ML-DSA-87"].includes(entry.alg),
        `Unsupported signature algorithm: ${String(entry?.alg)}`,
      );
      assert.ok(typeof entry.key_id === "string" && entry.key_id.length > 0, "Missing signature key_id");
      assert.ok(typeof entry.public_key_spki_b64 === "string" && entry.public_key_spki_b64.length > 0, "Missing public_key_spki_b64");
      assert.ok(typeof entry.signature_b64 === "string" && entry.signature_b64.length > 0, "Missing signature_b64");
    }
  }
  const sums = files.get(sumsName);
  assert.equal(hash(sums), expected, "Unapproved viewer checksums");
  assert.deepEqual(sums.toString().trimEnd().split("\n").sort(),
    names.map((name) => hash(files.get(name)) + "  " + name).sort(), "Bundle checksums differ");
  const manifest = JSON.parse(files.get("manifest.json"));
  assert.equal(manifest.mode, "strict-csp");
  assert.equal(manifest.webmcp, false);
  for (const name of ["revocation_proxy", "tsa_proxy", "font_bundle", "font_proxy",
    "xsl_catalog", "audit_telemetry", "ingest_endpoint", "embed_parent_origin"]) {
    assert.equal(manifest[name] ?? null, null, "Unexpected integration: " + name);
  }
  assert.equal(manifest.csp, pagePolicy);
  const page = files.get("index.html").toString();
  assert.ok(!/data-(?:ingest|render)-endpoint\s*=/.test(page), "Unexpected endpoint data attribute in index.html");
  assert.ok(page.includes(`<meta http-equiv="Content-Security-Policy" content="${pagePolicy}">`));
  for (const name of ["viewer.css", "viewer.mjs", "public-trust.json", "sorane_xml_bg.wasm", "worker.js"]) {
    const sri = "sha384-" + createHash("sha384").update(files.get(name)).digest("base64");
    assert.equal(manifest.files[name].integrity, sri);
    assert.ok(page.includes(`integrity="${sri}"`), "Missing integrity for " + name);
  }
  return files;
}

export function policies(origin) {
  const url = new URL(origin);
  assert.equal(url.origin, origin, "Expected a canonical origin without a path");
  assert.ok(/^https:\/\/[a-z0-9.-]+$/.test(origin) || /^http:\/\/127\.0\.0\.1:\d+$/.test(origin));
  const base = origin + "/viewer/";
  // Restrict same-origin resources to the deployed files, even on a shared host.
  const page = `default-src 'none'; script-src ${base}viewer.mjs; worker-src ${base}worker.js; ` +
    `connect-src ${base}public-trust.json ${base}worker.js; style-src ${base}viewer.css blob:; font-src data:; ` +
    "img-src data:; frame-src 'self'; object-src 'none'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'";
  const worker = `default-src 'none'; script-src 'wasm-unsafe-eval'; ` +
    `connect-src ${base}sorane_xml_bg.wasm; worker-src 'none'; base-uri 'none'`;
  return { page, worker };
}

export function headers(origin) {
  const { page, worker } = policies(origin);
  return `/viewer/*
  ! Access-Control-Allow-Origin
  Strict-Transport-Security: max-age=63072000; includeSubDomains; preload
  X-Content-Type-Options: nosniff
  X-Frame-Options: DENY
  Referrer-Policy: no-referrer
  Cross-Origin-Opener-Policy: same-origin
  Cross-Origin-Resource-Policy: same-origin
  Permissions-Policy: accelerometer=(), camera=(), geolocation=(), microphone=(), payment=(), usb=(), display-capture=()
  Cache-Control: no-cache

/viewer/
  Cache-Control: no-transform
  Content-Security-Policy: ${page}

/viewer/worker.js
  Content-Security-Policy: ${worker}

/viewer/index.html
  Cache-Control: no-transform
  Content-Security-Policy: ${page}
`;
}

export function prepare(source, output, origin, expected) {
  const rules = headers(origin);
  const files = readBundle(source, expected);
  // Only the dedicated staging directory is published. Never include the build tree.
  rmSync(output, { force: true, recursive: true });
  mkdirSync(join(output, "viewer"), { recursive: true });
  for (const [name, bytes] of files) writeFileSync(join(output, "viewer", name), bytes);
  writeFileSync(join(output, "_headers"), rules);
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const target = fileURLToPath(new URL("../../target/", import.meta.url));
  const [, , origin, expected] = process.argv;
  prepare(join(target, "viewer-strict"), join(target, "cloudflare-viewer"), origin, expected);
  console.log("Prepared the verified standalone viewer for " + origin + "/viewer/");
}
