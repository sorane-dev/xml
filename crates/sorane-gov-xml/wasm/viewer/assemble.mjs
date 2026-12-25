// SPDX-License-Identifier: MIT OR Apache-2.0

import { createHash } from "node:crypto";
import { mkdir, readFile, writeFile } from "node:fs/promises";
import { dirname, join, resolve } from "node:path";

const args = process.argv.slice(2);
let strictCsp = false;
let revocationProxy = "";
const positional = [];
for (let i = 0; i < args.length; i++) {
  if (args[i] === "--strict-csp") {
    strictCsp = true;
  } else if (args[i] === "--revocation-proxy") {
    revocationProxy = args[++i] ?? "";
    if (!revocationProxy.startsWith("/") || revocationProxy.startsWith("//") || /["'<>]/.test(revocationProxy)) {
      throw new Error(`--revocation-proxy must be a safe same-origin absolute path starting with '/', got: ${revocationProxy}`);
    }
  } else {
    positional.push(args[i]);
  }
}

const [scratch, dest] = positional;
if (!scratch || !dest) {
  throw new Error("Usage: assemble.mjs [--strict-csp] [--revocation-proxy /path] <scratch-dir> <dest>");
}

const source = (name) => readFile(new URL(name, import.meta.url), "utf8");
const [html, css, ui, worker, glue, wasm, mit, apache] = await Promise.all([
  source("viewer.html"), source("viewer.css"), source("viewer.mjs"), source("worker.js"),
  readFile(join(scratch, "sorane_gov_xml.js"), "utf8"),
  readFile(join(scratch, "sorane_gov_xml_bg.wasm")),
  source("../../../../LICENSE-MIT"), source("../../../../LICENSE-APACHE"),
]);

async function loadCerts(list = []) {
  return Promise.all(list.map(async (entry) => {
    const der = await readFile(new URL(`../../../sorane-xml/assets/trust_anchors/${entry.file}`, import.meta.url));
    if (createHash("sha256").update(der).digest("hex") !== entry.sha256) {
      throw new Error(`Trust-anchor fingerprint mismatch for ${entry.file}`);
    }
    return { ...entry, der: der.toString("base64") };
  }));
}

const preset = JSON.parse(await source("../../../sorane-xml/assets/trust_anchors/public-documents.json"));
const anchors = await loadCerts(preset.anchors);
const intermediates = await loadCerts(preset.intermediates ?? []);
const optional_presets = await Promise.all((preset.optional_presets ?? []).map(async (opt) => ({
  ...opt,
  anchors: await loadCerts(opt.anchors),
  intermediates: await loadCerts(opt.intermediates ?? []),
})));
const trustRaw = JSON.stringify({ ...preset, anchors, intermediates, optional_presets });
const trustEmbedded = trustRaw.replaceAll("<", "\\u003c");
const licenses = `${mit}\n${apache}`;

function sha256Hex(data) {
  return createHash("sha256").update(data).digest("hex");
}

function sriSha384(data) {
  return `sha384-${createHash("sha384").update(data).digest("base64")}`;
}

if (strictCsp) {
  const outDir = resolve(dest);
  await mkdir(outDir, { recursive: true });
  const strictCspPolicy = "default-src 'none'; script-src 'self' 'wasm-unsafe-eval'; worker-src 'self'; connect-src 'self'; style-src 'self'; img-src 'self' data:; frame-src 'self' blob:; object-src 'none'; base-uri 'none'; form-action 'none'";
  const cssSri = sriSha384(css);
  const uiSri = sriSha384(ui);
  const proxyAttr = revocationProxy ? ` data-revocation-proxy="${revocationProxy}"` : "";

  let indexHtml = html
    .replace('<html lang="ja">', `<html lang="ja" data-viewer-mode="strict-csp"${proxyAttr}>`)
    .replace(
      /<meta http-equiv="Content-Security-Policy" content="[^"]*">/,
      `<meta http-equiv="Content-Security-Policy" content="${strictCspPolicy}">`,
    )
    .replace(
      "<style><!-- @STYLE@ --></style>",
      `<link rel="stylesheet" href="./viewer.css" integrity="${cssSri}" crossorigin="anonymous">`,
    )
    .replace(
      /\s*<script id="public-trust"[\s\S]*?<script type="text\/plain" id="licenses"><!-- @LICENSES@ --><\/script>/,
      `\n  <script type="module" src="./viewer.mjs" integrity="${uiSri}" crossorigin="anonymous"></script>`,
    );

  if (indexHtml.includes("unsafe-inline")) {
    throw new Error("Strict-CSP index.html must not contain unsafe-inline");
  }
  if (/<!-- @[A-Z]+@ -->/.test(indexHtml)) {
    throw new Error("Unreplaced template placeholder remains in strict-CSP index.html");
  }

  const assets = [
    ["index.html", Buffer.from(indexHtml, "utf8")],
    ["viewer.css", Buffer.from(css, "utf8")],
    ["viewer.mjs", Buffer.from(ui, "utf8")],
    ["worker.js", Buffer.from(worker, "utf8")],
    ["sorane_gov_xml.js", Buffer.from(glue, "utf8")],
    ["sorane_gov_xml_bg.wasm", wasm],
    ["public-trust.json", Buffer.from(trustRaw, "utf8")],
    ["licenses.txt", Buffer.from(licenses, "utf8")],
  ];

  const manifestFiles = {};
  const checksumLines = [];
  for (const [name, content] of assets) {
    await writeFile(join(outDir, name), content);
    const sha256 = sha256Hex(content);
    manifestFiles[name] = {
      bytes: content.length,
      sha256,
      integrity: sriSha384(content),
    };
    checksumLines.push(`${sha256}  ${name}`);
  }

  const manifest = `${JSON.stringify({
    mode: "strict-csp",
    csp: strictCspPolicy,
    revocation_proxy: revocationProxy || null,
    files: manifestFiles,
  }, null, 2)}\n`;
  await writeFile(join(outDir, "manifest.json"), manifest);
  checksumLines.push(`${sha256Hex(manifest)}  manifest.json`);
  await writeFile(join(outDir, "SHA256SUMS.txt"), `${checksumLines.join("\n")}\n`);
  console.log(outDir);
} else {
  const embed = new Map([
    ["STYLE", css], ["APP", ui], ["WORKER", worker], ["BINDINGS", glue],
    ["WASM", wasm.toString("base64")], ["TRUST", trustEmbedded], ["LICENSES", licenses],
  ]);
  for (const key of ["APP", "WORKER", "BINDINGS"]) {
    if (/<\/script[\s>/]/i.test(embed.get(key))) {
      throw new Error(`Unsafe script end tag in ${key}`);
    }
  }
  const standalone = html.replace(/<!-- @([A-Z]+)@ -->/g, (_, key) => {
    if (!embed.has(key)) throw new Error(`Unknown viewer asset ${key}`);
    return embed.get(key);
  });
  await mkdir(dirname(resolve(dest)), { recursive: true });
  await writeFile(dest, standalone);
  console.log(resolve(dest));
}
