#!/usr/bin/env node
// SPDX-License-Identifier: MIT OR Apache-2.0
// Zero-dependency CycloneDX 1.6 JSON SBOM generator from `cargo metadata --locked`.

import { execFileSync } from "node:child_process";
import { mkdir, writeFile } from "node:fs/promises";
import { dirname, resolve } from "node:path";

const output = process.argv[2] ?? "target/sorane-mark.cdx.json";
const repoRoot = resolve(new URL("..", import.meta.url).pathname);

const raw = execFileSync(
  "cargo",
  ["metadata", "--locked", "--format-version", "1"],
  { cwd: repoRoot, encoding: "utf8", maxBuffer: 64 * 1024 * 1024 },
);
const meta = JSON.parse(raw);

const workspaceIds = new Set(meta.workspace_members ?? []);
const pkgById = new Map((meta.packages ?? []).map((pkg) => [pkg.id, pkg]));

function purlFor(pkg) {
  const name = encodeURIComponent(pkg.name);
  const version = encodeURIComponent(pkg.version);
  return `pkg:cargo/${name}@${version}`;
}

function licensesFor(pkg) {
  if (!pkg.license) return undefined;
  return [{ expression: pkg.license }];
}

function componentFor(pkg) {
  const purl = purlFor(pkg);
  const comp = {
    type: "library",
    "bom-ref": purl,
    name: pkg.name,
    version: pkg.version,
    purl,
  };
  if (pkg.description) comp.description = pkg.description;
  const licenses = licensesFor(pkg);
  if (licenses) comp.licenses = licenses;
  if (pkg.repository) {
    comp.externalReferences = [{ type: "vcs", url: pkg.repository }];
  }
  return comp;
}

const rootPkg = (meta.packages ?? []).find((p) => p.name === "sorane-mark") ?? meta.packages?.[0];
const rootRef = rootPkg ? purlFor(rootPkg) : "pkg:cargo/sorane-mark@0.0.0";

const components = (meta.packages ?? [])
  .filter((pkg) => !rootPkg || pkg.id !== rootPkg.id)
  .map((pkg) => ({
    ...componentFor(pkg),
    scope: workspaceIds.has(pkg.id) ? "required" : "required",
  }))
  .sort((a, b) => a["bom-ref"].localeCompare(b["bom-ref"]));

const dependencies = (meta.resolve?.nodes ?? [])
  .map((node) => {
    const pkg = pkgById.get(node.id);
    if (!pkg) return null;
    const dependsOn = (node.deps ?? [])
      .map((dep) => pkgById.get(dep.pkg))
      .filter(Boolean)
      .map(purlFor)
      .sort();
    return {
      ref: purlFor(pkg),
      dependsOn: Array.from(new Set(dependsOn)),
    };
  })
  .filter(Boolean)
  .sort((a, b) => a.ref.localeCompare(b.ref));

const sbom = {
  $schema: "http://cyclonedx.org/schema/bom-1.6.schema.json",
  bomFormat: "CycloneDX",
  specVersion: "1.6",
  version: 1,
  metadata: {
    timestamp: new Date().toISOString(),
    tools: {
      components: [
        {
          type: "application",
          name: "sorane-generate-sbom",
          version: rootPkg?.version ?? "0.0.0",
        },
      ],
    },
    component: rootPkg
      ? {
          ...componentFor(rootPkg),
          type: "application",
        }
      : {
          type: "application",
          "bom-ref": rootRef,
          name: "sorane-mark",
        },
  },
  components,
  dependencies,
};

const resolvedOut = resolve(repoRoot, output);
await mkdir(dirname(resolvedOut), { recursive: true });
await writeFile(resolvedOut, `${JSON.stringify(sbom, null, 2)}\n`);
console.log(`${resolvedOut} (${components.length + 1} components, ${dependencies.length} dependency nodes)`);
