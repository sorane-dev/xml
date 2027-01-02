#!/usr/bin/env node
// SPDX-License-Identifier: MIT OR Apache-2.0
// Emit sorane-viewer-manifest/1 (`manifest.json`), `SHA256SUMS.txt`, optional
// detached `sorane-viewer-signature/1` (`manifest.json.sig.json`), and stamp
// `BUILTIN_WASM_INTEGRITY` into the staged `loader.mjs` copy (never the repo source).

import { createHash, createPrivateKey, createPublicKey, sign as cryptoSign } from "node:crypto";
import { existsSync, readFileSync, writeFileSync } from "node:fs";
import { join, resolve } from "node:path";

const VIEWER_MANIFEST_SCHEMA = "sorane-viewer-manifest/1";
const VIEWER_SIGNATURE_SCHEMA = "sorane-viewer-signature/1";
const PLACEHOLDER = "const BUILTIN_WASM_INTEGRITY = /* @WASM_INTEGRITY_MAP@ */ null;";
const SAFE_KEY_ID_RE = /^[A-Za-z0-9._:@/-]{1,128}$/;

const CANDIDATE_FILES = [
  "full/sorane_xml.js",
  "full/sorane_xml_bg.wasm",
  "compact/sorane_xml.js",
  "compact/sorane_xml_bg.wasm",
];

function sha256Hex(bytes) {
  return createHash("sha256").update(bytes).digest("hex");
}

function sha384Sri(bytes) {
  return `sha384-${createHash("sha384").update(bytes).digest("base64")}`;
}

function detectAlg(privKey, overrideAlg) {
  const keyType = privKey.asymmetricKeyType;
  const detected =
    keyType === "ed25519" ? "Ed25519"
    : keyType === "ml-dsa-65" ? "ML-DSA-65"
    : keyType === "ml-dsa-87" ? "ML-DSA-87"
    : null;
  if (!detected) {
    throw new Error(`Unsupported signing key type: ${String(keyType)} (expected ed25519, ml-dsa-65, or ml-dsa-87)`);
  }
  if (overrideAlg && overrideAlg !== detected) {
    throw new Error(`Declared --sign-alg ${overrideAlg} does not match private key type ${detected}`);
  }
  return detected;
}

function parseArgs(argv) {
  let bundleDir = "";
  const signers = [];
  let pendingKeyPath = null;
  let pendingKeyId = null;
  let pendingAlg = null;

  const flushSigner = () => {
    if (pendingKeyPath === null) return;
    signers.push({
      keyPath: pendingKeyPath,
      keyId: pendingKeyId ?? `key-${signers.length + 1}`,
      alg: pendingAlg,
    });
    pendingKeyPath = null;
    pendingKeyId = null;
    pendingAlg = null;
  };

  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === "--sign-key") {
      flushSigner();
      pendingKeyPath = argv[++i] ?? "";
      if (!pendingKeyPath) throw new Error("--sign-key requires a PKCS#8 PEM path");
    } else if (arg === "--sign-key-id") {
      pendingKeyId = argv[++i] ?? "";
      if (!pendingKeyId) throw new Error("--sign-key-id requires a value");
    } else if (arg === "--sign-alg") {
      pendingAlg = argv[++i] ?? "";
      if (!pendingAlg) throw new Error("--sign-alg requires a value");
    } else if (arg.startsWith("--")) {
      throw new Error(`Unknown option: ${arg}`);
    } else if (!bundleDir) {
      bundleDir = arg;
    } else {
      throw new Error(`Unexpected positional argument: ${arg}`);
    }
  }
  flushSigner();

  if (!bundleDir) {
    throw new Error("Usage: node emit-manifest.mjs <bundle-dir> [--sign-key <pem> [--sign-key-id <id>] [--sign-alg <alg>]]...");
  }
  if (signers.length === 0 && process.env.SORANE_VIEWER_SIGN_KEY) {
    signers.push({
      keyPath: process.env.SORANE_VIEWER_SIGN_KEY,
      keyId: process.env.SORANE_VIEWER_SIGN_KEY_ID || "env-key-1",
      alg: process.env.SORANE_VIEWER_SIGN_ALG || null,
    });
  }
  return { bundleDir: resolve(bundleDir), signers };
}

function main() {
  const { bundleDir, signers } = parseArgs(process.argv.slice(2));
  const files = {};
  const wasmMap = {};
  const builtinIntegrityMap = {};
  const checksumLines = [];

  for (const rel of CANDIDATE_FILES.slice().sort()) {
    const fullPath = join(bundleDir, rel);
    if (!existsSync(fullPath)) continue;
    const bytes = readFileSync(fullPath);
    const sha256 = sha256Hex(bytes);
    const integrity = sha384Sri(bytes);
    files[rel] = { bytes: bytes.byteLength, sha256, integrity };
    builtinIntegrityMap[rel] = integrity;
    if (rel.endsWith(".wasm")) {
      wasmMap[rel] = integrity;
    }
    checksumLines.push(`${sha256}  ${rel}`);
  }

  if (Object.keys(wasmMap).length === 0) {
    throw new Error(`No .wasm artifacts found in ${bundleDir}`);
  }

  const loaderPath = join(bundleDir, "loader.mjs");
  if (existsSync(loaderPath)) {
    const loaderSrc = readFileSync(loaderPath, "utf8");
    if (!loaderSrc.includes(PLACEHOLDER)) {
      throw new Error(`Expected placeholder not found in ${loaderPath}`);
    }
    const stamped = loaderSrc.replace(
      PLACEHOLDER,
      () => `const BUILTIN_WASM_INTEGRITY = Object.freeze(${JSON.stringify(builtinIntegrityMap)});`,
    );
    writeFileSync(loaderPath, stamped, "utf8");
    const loaderBytes = Buffer.from(stamped, "utf8");
    const loaderSha256 = sha256Hex(loaderBytes);
    files["loader.mjs"] = {
      bytes: loaderBytes.byteLength,
      sha256: loaderSha256,
      integrity: sha384Sri(loaderBytes),
    };
    checksumLines.push(`${loaderSha256}  loader.mjs`);
  }

  const primaryWasm = files["full/sorane_xml_bg.wasm"]
    ? "full/sorane_xml_bg.wasm"
    : Object.keys(wasmMap)[0];

  const manifest = {
    schema: VIEWER_MANIFEST_SCHEMA,
    viewer_id: "@sorane/xml",
    mode: "strict-csp",
    protocol_version: 1,
    wasm_file: primaryWasm,
    wasm_sha384: wasmMap[primaryWasm],
    files,
  };
  const manifestJson = `${JSON.stringify(manifest, null, 2)}\n`;
  const manifestBytes = Buffer.from(manifestJson, "utf8");
  writeFileSync(join(bundleDir, "manifest.json"), manifestBytes);
  checksumLines.push(`${sha256Hex(manifestBytes)}  manifest.json`);
  writeFileSync(join(bundleDir, "SHA256SUMS.txt"), `${checksumLines.join("\n")}\n`);

  if (signers.length > 0) {
    const manifestSha384 = sha384Sri(manifestBytes);
    const prefix = Buffer.from(`${VIEWER_SIGNATURE_SCHEMA}\n${manifestSha384}\n`, "utf8");
    const payload = Buffer.concat([prefix, manifestBytes]);
    const signatures = signers.map(({ keyPath, keyId, alg }) => {
      if (!SAFE_KEY_ID_RE.test(keyId)) {
        throw new Error(`Invalid signer keyId: ${keyId}`);
      }
      const privKey = createPrivateKey(readFileSync(resolve(keyPath), "utf8"));
      const resolvedAlg = detectAlg(privKey, alg);
      const pubKey = createPublicKey(privKey);
      const spkiDer = pubKey.export({ type: "spki", format: "der" });
      const sigBytes = cryptoSign(null, payload, privKey);
      return {
        alg: resolvedAlg,
        key_id: keyId,
        public_key_spki_b64: Buffer.from(spkiDer).toString("base64"),
        signature_b64: Buffer.from(sigBytes).toString("base64"),
      };
    });
    const envelope = {
      schema: VIEWER_SIGNATURE_SCHEMA,
      manifest_schema: VIEWER_MANIFEST_SCHEMA,
      manifest_sha384: manifestSha384,
      signed_at: new Date().toISOString(),
      signatures,
    };
    writeFileSync(
      join(bundleDir, "manifest.json.sig.json"),
      `${JSON.stringify(envelope, null, 2)}\n`,
      "utf8",
    );
  }
}

main();
