// SPDX-License-Identifier: MIT OR Apache-2.0

import { execFileSync } from "node:child_process";
import { createHash, createPrivateKey, createPublicKey, sign as cryptoSign } from "node:crypto";
import { existsSync } from "node:fs";
import { mkdir, readFile, writeFile } from "node:fs/promises";
import { dirname, join, relative, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const viewerDir = dirname(fileURLToPath(import.meta.url));
let cachedCargoPackages = null;

function resolveCrateDir(crateName, localRelPath) {
  const localDir = resolve(viewerDir, localRelPath);
  if (existsSync(localDir)) {
    return localDir;
  }
  if (!cachedCargoPackages) {
    const repoRoot = resolve(viewerDir, "../../../..");
    const raw = execFileSync("cargo", ["metadata", "--locked", "--format-version", "1"], {
      cwd: repoRoot,
      encoding: "utf8",
    });
    cachedCargoPackages = JSON.parse(raw).packages ?? [];
  }
  const pkg = cachedCargoPackages.find((p) => p.name === crateName);
  if (!pkg?.manifest_path) {
    throw new Error(`Could not locate crate '${crateName}' in local workspace or cargo metadata`);
  }
  return dirname(pkg.manifest_path);
}
const STATIC_IMPORT_RE = /^import\s+[\s\S]*?\s+from\s+["'](\.[^"']+)["'];?\r?\n/gm;
const TOP_LEVEL_DECL_RE = /^(?:async\s+)?function\s+([A-Za-z_$][\w$]*)|^(?:const|let|var|class)\s+([A-Za-z_$][\w$]*)/gm;

/**
 * Deterministically bundles viewer ES modules rooted at `entryPath` into a single
 * self-contained script with zero external bundler dependencies.
 */
export async function bundleViewerScript(entryPath = join(viewerDir, "viewer.mjs")) {
  const resolvedEntry = resolve(entryPath);
  const visited = new Set();
  const visiting = new Set();
  const ordered = [];

  async function visit(filePath) {
    if (visited.has(filePath)) return;
    if (visiting.has(filePath)) {
      throw new Error(`Circular viewer module dependency detected at ${filePath}`);
    }
    visiting.add(filePath);
    const raw = await readFile(filePath, "utf8");
    const deps = [];
    for (const match of raw.matchAll(STATIC_IMPORT_RE)) {
      deps.push(resolve(dirname(filePath), match[1]));
    }
    for (const dep of deps) {
      await visit(dep);
    }
    visiting.delete(filePath);
    visited.add(filePath);
    ordered.push({ filePath, raw });
  }

  await visit(resolvedEntry);

  const seenDecls = new Map();
  const chunks = ["// SPDX-License-Identifier: MIT OR Apache-2.0\n"];
  for (const { filePath, raw } of ordered) {
    const label = relative(viewerDir, filePath).replaceAll("\\", "/");
    let body = raw
      .replace(/^\/\/\s*SPDX-License-Identifier:.*\r?\n+/m, "")
      .replace(STATIC_IMPORT_RE, "")
      .replace(/^export\s+(?=(?:async\s+)?function\b|const\b|let\b|var\b|class\b)/gm, "")
      .trim();

    if (/^(?:import|export)\s/m.test(body)) {
      throw new Error(`Unsupported import/export syntax remaining in ${label}`);
    }
    for (const match of body.matchAll(TOP_LEVEL_DECL_RE)) {
      const name = match[1] ?? match[2];
      if (seenDecls.has(name)) {
        throw new Error(
          `Duplicate top-level identifier '${name}' across viewer modules (${seenDecls.get(name)} and ${label})`,
        );
      }
      seenDecls.set(name, label);
    }
    chunks.push(`// --- ${label} ---\n${body}\n`);
  }

  const bundled = chunks.join("\n");
  if (/<\/script[\s>/]/i.test(bundled)) {
    throw new Error("Unsafe script end tag in bundled viewer script");
  }
  return bundled;
}

function validateSameOriginPath(flag, value) {
  if (!value || !value.startsWith("/") || value.startsWith("//") || /["'<>]/.test(value)) {
    throw new Error(`${flag} must be a safe same-origin absolute path starting with '/', got: ${value}`);
  }
  return value;
}

function validateOrigin(flag, value) {
  if (!value || value === "*" || /["'<>]/.test(value)) {
    throw new Error(`${flag} must be an explicit http(s) origin (wildcard '*' is forbidden), got: ${value}`);
  }
  const parsed = new URL(value);
  if (parsed.protocol !== "https:" && parsed.protocol !== "http:") {
    throw new Error(`${flag} must use https:// or http://, got: ${value}`);
  }
  return parsed.origin;
}

async function runCli(argv) {
  let strictCsp = false;
  let webMcp = false;
  let revocationProxy = "";
  let tsaProxy = "";
  let fontBundle = "";
  let fontProxy = "";
  let embedFontPath = "";
  let xslCatalog = "";
  let auditTelemetry = "";
  let embedParentOrigin = "";
  let ingestEndpoint = "";
  const signers = [];
  let pendingSignKey = null;
  let pendingSignKeyId = null;
  let pendingSignAlg = null;
  const flushSigner = () => {
    if (pendingSignKey === null) return;
    signers.push({
      keyPath: pendingSignKey,
      keyId: pendingSignKeyId ?? `viewer-key-${signers.length + 1}`,
      alg: pendingSignAlg,
    });
    pendingSignKey = null;
    pendingSignKeyId = null;
    pendingSignAlg = null;
  };
  const positional = [];
  for (let i = 0; i < argv.length; i++) {
    if (argv[i] === "--strict-csp") {
      strictCsp = true;
    } else if (argv[i] === "--webmcp") {
      webMcp = true;
    } else if (argv[i] === "--sign-key") {
      flushSigner();
      pendingSignKey = argv[++i] ?? "";
      if (!pendingSignKey) throw new Error("--sign-key requires a PKCS#8 PEM path");
    } else if (argv[i] === "--sign-key-id") {
      pendingSignKeyId = argv[++i] ?? "";
      if (!pendingSignKeyId) throw new Error("--sign-key-id requires a value");
    } else if (argv[i] === "--sign-alg") {
      pendingSignAlg = argv[++i] ?? "";
      if (!pendingSignAlg) throw new Error("--sign-alg requires a value");
    } else if (argv[i] === "--revocation-proxy") {
      revocationProxy = validateSameOriginPath("--revocation-proxy", argv[++i] ?? "");
    } else if (argv[i] === "--tsa-proxy") {
      tsaProxy = validateSameOriginPath("--tsa-proxy", argv[++i] ?? "");
    } else if (argv[i] === "--font-bundle") {
      fontBundle = validateSameOriginPath("--font-bundle", argv[++i] ?? "");
    } else if (argv[i] === "--font-proxy") {
      fontProxy = validateSameOriginPath("--font-proxy", argv[++i] ?? "");
    } else if (argv[i] === "--embed-font") {
      embedFontPath = argv[++i] ?? "";
    } else if (argv[i] === "--xsl-catalog") {
      xslCatalog = validateSameOriginPath("--xsl-catalog", argv[++i] ?? "");
    } else if (argv[i] === "--audit-telemetry") {
      auditTelemetry = validateSameOriginPath("--audit-telemetry", argv[++i] ?? "");
    } else if (argv[i] === "--embed-parent-origin") {
      embedParentOrigin = validateOrigin("--embed-parent-origin", argv[++i] ?? "");
    } else if (argv[i] === "--ingest-endpoint") {
      ingestEndpoint = validateSameOriginPath("--ingest-endpoint", argv[++i] ?? "");
    } else if (argv[i].startsWith("--")) {
      throw new Error(`Unknown viewer option: ${argv[i]}`);
    } else {
      positional.push(argv[i]);
    }
  }
  flushSigner();
  if (signers.length === 0 && process.env.SORANE_VIEWER_SIGN_KEY) {
    signers.push({
      keyPath: process.env.SORANE_VIEWER_SIGN_KEY,
      keyId: process.env.SORANE_VIEWER_SIGN_KEY_ID || "env-viewer-key-1",
      alg: process.env.SORANE_VIEWER_SIGN_ALG || null,
    });
  }
  if (signers.length > 0 && !strictCsp) {
    throw new Error("--sign-key requires --strict-csp (offline single-file viewer does not emit manifest.json)");
  }

  const [scratch, dest] = positional;
  if (!scratch || !dest || positional.length !== 2) {
    throw new Error(
      "Usage: assemble.mjs [--strict-csp] [--webmcp] [--revocation-proxy /path] [--tsa-proxy /path] [--font-bundle /path] [--font-proxy /path] [--embed-font file.woff2] [--xsl-catalog /path] [--audit-telemetry /path] [--ingest-endpoint /path] [--embed-parent-origin https://...] <scratch-dir> <dest>",
    );
  }

  const source = (name) => readFile(new URL(name, import.meta.url), "utf8");
  const pdfCrateDir = resolveCrateDir("sorane-pdf", "../../../sorane-pdf");
  const trustCrateDir = resolveCrateDir("sorane-trust", "../../../sorane-trust");
  const [template, css, ui, worker, glue, wasm, mit, apache, adobeCmap] = await Promise.all([
    source("viewer.html"),
    source("viewer.css"),
    bundleViewerScript(webMcp ? join(viewerDir, "viewer-webmcp.mjs") : undefined),
    source("worker.js"),
    readFile(join(scratch, "sorane_xml.js"), "utf8"),
    readFile(join(scratch, "sorane_xml_bg.wasm")),
    source("../../../../LICENSE-MIT"),
    source("../../../../LICENSE-APACHE"),
    readFile(join(pdfCrateDir, "assets/cmap/LICENSE-Adobe-CMap.txt"), "utf8"),
  ]);
  const portal = strictCsp && (revocationProxy || tsaProxy || fontBundle || fontProxy
    || xslCatalog || auditTelemetry || ingestEndpoint || embedParentOrigin);
  const html = template
    .replace("<!-- @PRIVACY@ -->", portal
      ? "文書はブラウザ内で処理します。設定されたサービスとの通信やデータの受け渡しがあります。"
      : "文書はブラウザ内で処理します。ビューアは原本をサーバーに送信しません。")
    .replace("<!-- @WEBMCP@ -->", webMcp
      ? '<span class="empty-note">WebMCP 連携版です。ブラウザのエージェントが文書の内容を読み取れます。</span>'
      : "");

  let embeddedFontBase64 = "";
  let embeddedFontFormat = "woff2";
  if (embedFontPath) {
    const fontBytes = await readFile(resolve(embedFontPath));
    embeddedFontBase64 = fontBytes.toString("base64");
    const lower = embedFontPath.toLowerCase();
    embeddedFontFormat = lower.endsWith(".ttf") ? "ttf" : lower.endsWith(".otf") ? "otf" : "woff2";
  }

  async function loadCerts(list = []) {
    return Promise.all(list.map(async (entry) => {
      const der = await readFile(join(trustCrateDir, "assets/trust_anchors", entry.file));
      if (createHash("sha256").update(der).digest("hex") !== entry.sha256) {
        throw new Error(`Trust-anchor fingerprint mismatch for ${entry.file}`);
      }
      return { ...entry, der: der.toString("base64") };
    }));
  }

  const preset = JSON.parse(await readFile(join(trustCrateDir, "assets/trust_anchors/public-documents.json"), "utf8"));
  const anchors = await loadCerts(preset.anchors);
  const intermediates = await loadCerts(preset.intermediates ?? []);
  const optional_presets = await Promise.all((preset.optional_presets ?? []).map(async (opt) => ({
    ...opt,
    anchors: await loadCerts(opt.anchors),
    intermediates: await loadCerts(opt.intermediates ?? []),
  })));
  const tsa_presets = await Promise.all((preset.tsa_presets ?? []).map(async (opt) => ({
    ...opt,
    anchors: await loadCerts(opt.anchors),
    intermediates: await loadCerts(opt.intermediates ?? []),
  })));
  const trustRaw = JSON.stringify({ ...preset, anchors, intermediates, optional_presets, tsa_presets });
  const trustEmbedded = trustRaw.replaceAll("<", "\\u003c");
  const licenses = `${mit}\n${apache}\n${adobeCmap}`;

  function sha256Hex(data) {
    return createHash("sha256").update(data).digest("hex");
  }

  function sriSha384(data) {
    return `sha384-${createHash("sha384").update(data).digest("base64")}`;
  }

  if (strictCsp) {
    const outDir = resolve(dest);
    await mkdir(outDir, { recursive: true });
    // The hosted worker has its own response policy and runs the Wasm engine.
    const strictCspPolicy = "default-src 'none'; script-src 'self'; worker-src 'self'; connect-src 'self'; style-src 'self' blob:; font-src data:; img-src data:; frame-src 'self'; object-src 'none'; base-uri 'none'; form-action 'none'";
    const strictWorker = `${glue}\n${worker}`;
    const cssSri = sriSha384(css);
    const uiSri = sriSha384(ui);
    const workerSri = sriSha384(strictWorker);
    const dataAttrs = [
      'data-viewer-mode="strict-csp"',
      `data-public-trust-integrity="${sriSha384(trustRaw)}"`,
      `data-wasm-integrity="${sriSha384(wasm)}"`,
      `data-worker-integrity="${workerSri}"`,
      revocationProxy ? `data-revocation-proxy="${revocationProxy}"` : "",
      tsaProxy ? `data-tsa-proxy="${tsaProxy}"` : "",
      fontBundle ? `data-font-bundle="${fontBundle}"` : "",
      fontProxy ? `data-font-proxy="${fontProxy}"` : "",
      xslCatalog ? `data-xsl-catalog="${xslCatalog}"` : "",
      auditTelemetry ? `data-audit-telemetry="${auditTelemetry}"` : "",
      ingestEndpoint ? `data-ingest-endpoint="${ingestEndpoint}"` : "",
      embedParentOrigin ? `data-embed-parent-origin="${embedParentOrigin}"` : "",
    ].filter(Boolean).join(" ");

    let indexHtml = html
      .replace('<html lang="ja">', () => `<html lang="ja" ${dataAttrs}>`)
      .replace(
        /<meta http-equiv="Content-Security-Policy" content="[^"]*">/,
        () => `<meta http-equiv="Content-Security-Policy" content="${strictCspPolicy}">`,
      )
      .replace(
        "<style><!-- @STYLE@ --></style>",
        () => `<link rel="stylesheet" href="./viewer.css" integrity="${cssSri}" crossorigin="anonymous">`,
      )
      .replace(
        /\s*<script id="public-trust"[\s\S]*?<script type="text\/plain" id="licenses"><!-- @LICENSES@ --><\/script>/,
        () => `\n  <script type="module" src="./viewer.mjs" integrity="${uiSri}" crossorigin="anonymous"></script>`,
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
      ["worker.js", Buffer.from(strictWorker, "utf8")],
      ["sorane_xml.js", Buffer.from(glue, "utf8")],
      ["sorane_xml_bg.wasm", wasm],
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
      schema: "sorane-viewer-manifest/1",
      viewer_id: "sorane-xml-viewer",
      mode: "strict-csp",
      protocol_version: 1,
      wasm_file: "sorane_xml_bg.wasm",
      wasm_sha384: manifestFiles["sorane_xml_bg.wasm"].integrity,
      csp: strictCspPolicy,
      revocation_proxy: revocationProxy || null,
      tsa_proxy: tsaProxy || null,
      font_bundle: fontBundle || null,
      font_proxy: fontProxy || null,
      xsl_catalog: xslCatalog || null,
      audit_telemetry: auditTelemetry || null,
      ingest_endpoint: ingestEndpoint || null,
      embed_parent_origin: embedParentOrigin || null,
      webmcp: webMcp,
      files: manifestFiles,
    }, null, 2)}\n`;
    const manifestBytes = Buffer.from(manifest, "utf8");
    await writeFile(join(outDir, "manifest.json"), manifestBytes);
    checksumLines.push(`${sha256Hex(manifestBytes)}  manifest.json`);
    await writeFile(join(outDir, "SHA256SUMS.txt"), `${checksumLines.join("\n")}\n`);

    if (signers.length > 0) {
      const VIEWER_SIGNATURE_SCHEMA = "sorane-viewer-signature/1";
      const VIEWER_MANIFEST_SCHEMA = "sorane-viewer-manifest/1";
      const SAFE_KEY_ID_RE = /^[A-Za-z0-9._:@/-]{1,128}$/;
      const manifestSha384 = sriSha384(manifestBytes);
      const payload = Buffer.concat([
        Buffer.from(`${VIEWER_SIGNATURE_SCHEMA}\n${manifestSha384}\n`, "utf8"),
        manifestBytes,
      ]);
      const signatures = [];
      for (const { keyPath, keyId, alg } of signers) {
        if (!SAFE_KEY_ID_RE.test(keyId)) {
          throw new Error(`Invalid signer keyId: ${keyId}`);
        }
        const pem = await readFile(resolve(keyPath), "utf8");
        const privKey = createPrivateKey(pem);
        const keyType = privKey.asymmetricKeyType;
        const detected =
          keyType === "ed25519" ? "Ed25519"
          : keyType === "ml-dsa-65" ? "ML-DSA-65"
          : keyType === "ml-dsa-87" ? "ML-DSA-87"
          : null;
        if (!detected) {
          throw new Error(`Unsupported signing key type: ${String(keyType)} (expected ed25519, ml-dsa-65, or ml-dsa-87)`);
        }
        if (alg && alg !== detected) {
          throw new Error(`Declared --sign-alg ${alg} does not match private key type ${detected}`);
        }
        const pubKey = createPublicKey(privKey);
        const spkiDer = pubKey.export({ type: "spki", format: "der" });
        const sigBytes = cryptoSign(null, payload, privKey);
        signatures.push({
          alg: detected,
          key_id: keyId,
          public_key_spki_b64: Buffer.from(spkiDer).toString("base64"),
          signature_b64: Buffer.from(sigBytes).toString("base64"),
        });
      }
      const envelope = {
        schema: VIEWER_SIGNATURE_SCHEMA,
        manifest_schema: VIEWER_MANIFEST_SCHEMA,
        manifest_sha384: manifestSha384,
        signed_at: new Date().toISOString(),
        signatures,
      };
      await writeFile(join(outDir, "manifest.json.sig.json"), `${JSON.stringify(envelope, null, 2)}\n`, "utf8");
    }
    console.log(outDir);
  } else {
    const embed = new Map([
      ["STYLE", css], ["APP", ui], ["WORKER", worker], ["BINDINGS", glue],
      ["WASM", wasm.toString("base64")], ["TRUST", trustEmbedded], ["LICENSES", licenses],
    ]);
    for (const key of ["APP", "WORKER", "BINDINGS", "LICENSES"]) {
      if (/<\/script[\s>/]/i.test(embed.get(key))) {
        throw new Error(`Unsafe script end tag in ${key}`);
      }
    }
    if (/<\/style[\s>/]/i.test(embed.get("STYLE"))) {
      throw new Error("Unsafe style end tag in STYLE");
    }
    // Browsers normalize line endings before hashing inline script text.
    const scriptHash = sriSha384(ui.replace(/\r\n?/g, "\n"));
    let standalone = html.replace("@APP_HASH@", () => scriptHash).replace(/<!-- @([A-Z]+)@ -->/g, (_, key) => {
      if (!embed.has(key)) throw new Error(`Unknown viewer asset ${key}`);
      return embed.get(key);
    });
    if (embeddedFontBase64) {
      standalone = standalone.replace(
        '<html lang="ja">',
        () => `<html lang="ja" data-embedded-font-format="${embeddedFontFormat}">`,
      ).replace(
        "</body>",
        () => `  <script type="text/plain" id="embedded-font">${embeddedFontBase64}</script>\n</body>`,
      );
    }
    await mkdir(dirname(resolve(dest)), { recursive: true });
    await writeFile(dest, standalone);
    console.log(resolve(dest));
  }
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  await runCli(process.argv.slice(2));
}
