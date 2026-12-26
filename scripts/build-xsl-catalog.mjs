#!/usr/bin/env node
// SPDX-License-Identifier: MIT OR Apache-2.0
// Build a deterministic SHA-384 integrity manifest (`manifest.json`) for a directory of
// official `.xsl`/`.xslt` stylesheets (with optional `<stem>.meta.json` sidecars) and
// declarative `xml_view` v2 JSON definitions for use with `--xsl-catalog`.

import { createHash } from "node:crypto";
import { readdir, readFile, stat, writeFile } from "node:fs/promises";
import { basename, extname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

/**
 * Compute an SRI-compatible SHA-384 integrity string (`sha384-<base64>`).
 */
export function computeSha384Sri(bytes) {
  return `sha384-${createHash("sha384").update(bytes).digest("base64")}`;
}

/**
 * Scan `dir` deterministically and construct an XSL / `xml_view` catalog manifest
 * compatible with `createXslCatalogClient`.
 */
export async function buildXslCatalogManifest({ dir, baseUrl = "/api/xsl-catalog" } = {}) {
  if (!dir) throw new Error("buildXslCatalogManifest requires a directory path.");
  const absDir = resolve(dir);
  const normalizedBase = baseUrl.endsWith("/") ? baseUrl.slice(0, -1) : baseUrl;
  const names = (await readdir(absDir)).sort();
  const nameSet = new Set(names);
  const entries = [];

  for (const name of names) {
    if (name === "manifest.json" || name.endsWith(".meta.json")) continue;
    const filePath = join(absDir, name);
    const info = await stat(filePath);
    if (!info.isFile()) continue;

    const ext = extname(name).toLowerCase();
    const stem = basename(name, extname(name));
    const bytes = await readFile(filePath);
    const sha384 = computeSha384Sri(bytes);

    if (ext === ".json") {
      const view = JSON.parse(bytes.toString("utf8"));
      const rootTag = view?.root?.name || (Array.isArray(view?.root?.names) ? view.root.names[0] : "") || "";
      const namespace = view?.root?.namespace || "";
      const id = String(view?.id || stem);
      entries.push({
        id,
        kind: "xml_view",
        label: String(view?.title || id),
        url: `${normalizedBase}/${name}`,
        sha384,
        form_id: id,
        ...(rootTag ? { root_tag: String(rootTag) } : {}),
        ...(namespace ? { namespace: String(namespace) } : {}),
      });
    } else if (ext === ".xsl" || ext === ".xslt") {
      let meta = {};
      const sidecar = `${stem}.meta.json`;
      if (nameSet.has(sidecar)) {
        meta = JSON.parse(await readFile(join(absDir, sidecar), "utf8"));
      }
      const id = String(meta.id || stem);
      entries.push({
        id,
        kind: "xsl",
        label: String(meta.label || id),
        url: `${normalizedBase}/${name}`,
        sha384,
        stylesheet_href: String(meta.stylesheet_href || name),
        ...(meta.form_id ? { form_id: String(meta.form_id) } : {}),
        ...(meta.root_tag ? { root_tag: String(meta.root_tag) } : {}),
        ...(meta.namespace ? { namespace: String(meta.namespace) } : {}),
      });
    }
  }

  return { version: 1, entries };
}

async function main() {
  const argv = process.argv.slice(2);
  let dir = "";
  let baseUrl = "/api/xsl-catalog";
  let outPath = "";
  for (let i = 0; i < argv.length; i++) {
    if (argv[i] === "--base-url") {
      baseUrl = argv[++i] ?? baseUrl;
    } else if (argv[i] === "--out") {
      outPath = argv[++i] ?? "";
    } else if (argv[i] === "-h" || argv[i] === "--help") {
      console.log("Usage: node scripts/build-xsl-catalog.mjs <dir> [--base-url /api/xsl-catalog] [--out manifest.json]");
      return;
    } else if (!dir) {
      dir = argv[i];
    } else {
      throw new Error(`Unexpected argument: ${argv[i]}`);
    }
  }
  if (!dir) {
    throw new Error("Usage: node scripts/build-xsl-catalog.mjs <dir> [--base-url /api/xsl-catalog] [--out manifest.json]");
  }
  const manifest = await buildXslCatalogManifest({ dir, baseUrl });
  const json = `${JSON.stringify(manifest, null, 2)}\n`;
  if (outPath) {
    await writeFile(resolve(outPath), json, "utf8");
    console.log(`Wrote ${manifest.entries.length} catalog entries to ${outPath}`);
  } else {
    process.stdout.write(json);
  }
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  main().catch((err) => {
    console.error(err instanceof Error ? err.message : String(err));
    process.exit(1);
  });
}
