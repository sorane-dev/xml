#!/usr/bin/env node
// SPDX-License-Identifier: MIT OR Apache-2.0
// Zero-dependency CycloneDX 1.6 JSON SBOM generator from `cargo metadata --locked`.
//
// Usage:
//   node scripts/generate-sbom.mjs [options] [output-path]
//
// Options:
//   --package <name>        Scope SBOM to a single workspace package (default: sorane-xml)
//   --workspace             Emit all packages resolved in the workspace (legacy wide mode)
//   --features <list>       Comma-separated Cargo features to enable for --package
//   --no-default-features   Disable default features for --package
//   --all-features          Enable all features for --package
//   --target <triple>       Filter target-specific dependencies via --filter-platform
//   --include-dev           Include dev-dependencies in the dependency closure

import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import { mkdir, writeFile } from "node:fs/promises";
import { dirname, resolve } from "node:path";

const repoRoot = resolve(new URL("..", import.meta.url).pathname);

function parseArgs(argv) {
  const opts = {
    packageName: "sorane-xml",
    workspaceMode: false,
    features: "",
    noDefaultFeatures: false,
    allFeatures: false,
    target: "",
    includeDev: false,
    output: "",
  };

  const positional = [];
  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === "--package" || arg === "-p") {
      opts.packageName = argv[++i] ?? "";
      if (!opts.packageName) throw new Error(`${arg} requires a package name`);
    } else if (arg === "--workspace") {
      opts.workspaceMode = true;
    } else if (arg === "--features") {
      opts.features = argv[++i] ?? "";
      if (!opts.features) throw new Error("--features requires a value");
    } else if (arg === "--no-default-features") {
      opts.noDefaultFeatures = true;
    } else if (arg === "--all-features") {
      opts.allFeatures = true;
    } else if (arg === "--target") {
      opts.target = argv[++i] ?? "";
      if (!opts.target) throw new Error("--target requires a target triple");
    } else if (arg === "--include-dev") {
      opts.includeDev = true;
    } else if (arg === "--help" || arg === "-h") {
      console.log(
        "Usage: generate-sbom.mjs [--package <name>|--workspace] [--features <f1,f2>] [--no-default-features] [--all-features] [--target <triple>] [--include-dev] [output-path]",
      );
      process.exit(0);
    } else if (arg.startsWith("-")) {
      throw new Error(`Unknown option: ${arg}`);
    } else {
      positional.push(arg);
    }
  }

  if (positional.length > 1) {
    throw new Error(`Unexpected extra arguments: ${positional.slice(1).join(" ")}`);
  }
  opts.output = positional[0] ?? `target/${opts.packageName}.cdx.json`;
  return opts;
}

function runCargoMetadata(args) {
  const raw = execFileSync("cargo", ["metadata", "--locked", "--format-version", "1", ...args], {
    cwd: repoRoot,
    encoding: "utf8",
    maxBuffer: 64 * 1024 * 1024,
  });
  return JSON.parse(raw);
}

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

function isIncludedDepEdge(dep, includeDev) {
  const kinds = (dep.dep_kinds ?? []).map((dk) => dk.kind ?? null);
  if (kinds.length === 0) return true;
  if (includeDev) return true;
  return kinds.some((kind) => kind === null || kind === "build");
}

function collectReachableIds(rootId, nodeById, includeDev) {
  const seen = new Set();
  const stack = [rootId];
  while (stack.length > 0) {
    const id = stack.pop();
    if (seen.has(id)) continue;
    seen.add(id);
    const node = nodeById.get(id);
    if (!node) continue;
    for (const dep of node.deps ?? []) {
      if (isIncludedDepEdge(dep, includeDev) && !seen.has(dep.pkg)) {
        stack.push(dep.pkg);
      }
    }
  }
  return seen;
}

const opts = parseArgs(process.argv.slice(2));

const noDepsMeta = runCargoMetadata(["--no-deps"]);
const workspaceMemberIds = new Set(noDepsMeta.workspace_members ?? []);
const targetPkgInfo = (noDepsMeta.packages ?? []).find(
  (pkg) => workspaceMemberIds.has(pkg.id) && pkg.name === opts.packageName,
);
if (!targetPkgInfo) {
  const available = (noDepsMeta.packages ?? [])
    .filter((pkg) => workspaceMemberIds.has(pkg.id))
    .map((pkg) => pkg.name)
    .sort()
    .join(", ");
  throw new Error(`Workspace package '${opts.packageName}' not found (available: ${available})`);
}

const metaArgs = [];
if (!opts.workspaceMode) {
  metaArgs.push("--manifest-path", targetPkgInfo.manifest_path);
}
if (opts.noDefaultFeatures) metaArgs.push("--no-default-features");
if (opts.allFeatures) metaArgs.push("--all-features");
if (opts.features) metaArgs.push("--features", opts.features);
if (opts.target) metaArgs.push("--filter-platform", opts.target);

const meta = runCargoMetadata(metaArgs);
const pkgById = new Map((meta.packages ?? []).map((pkg) => [pkg.id, pkg]));
const nodeById = new Map((meta.resolve?.nodes ?? []).map((node) => [node.id, node]));
const rootPkg = pkgById.get(targetPkgInfo.id) ??
  (meta.packages ?? []).find((pkg) => pkg.name === opts.packageName);
if (!rootPkg) {
  throw new Error(`Resolved metadata does not contain root package '${opts.packageName}'`);
}

const includedIds = opts.workspaceMode
  ? new Set(pkgById.keys())
  : collectReachableIds(rootPkg.id, nodeById, opts.includeDev);

const components = Array.from(includedIds)
  .filter((id) => id !== rootPkg.id)
  .map((id) => pkgById.get(id))
  .filter(Boolean)
  .map((pkg) => ({
    ...componentFor(pkg),
    scope: "required",
  }))
  .sort((a, b) => a["bom-ref"].localeCompare(b["bom-ref"]));

const dependencies = Array.from(includedIds)
  .map((id) => {
    const pkg = pkgById.get(id);
    const node = nodeById.get(id);
    if (!pkg || !node) return null;
    const dependsOn = (node.deps ?? [])
      .filter((dep) => isIncludedDepEdge(dep, opts.includeDev) && includedIds.has(dep.pkg))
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

const properties = [
  { name: "sorane:scope", value: opts.workspaceMode ? "workspace" : "package" },
  { name: "sorane:package", value: rootPkg.name },
];
if (opts.features) properties.push({ name: "sorane:features", value: opts.features });
if (opts.noDefaultFeatures) properties.push({ name: "sorane:no-default-features", value: "true" });
if (opts.allFeatures) properties.push({ name: "sorane:all-features", value: "true" });
if (opts.target) properties.push({ name: "sorane:target", value: opts.target });
if (opts.includeDev) properties.push({ name: "sorane:include-dev", value: "true" });

function deterministicSerialNumber(payload) {
  const bytes = createHash("sha256").update(JSON.stringify(payload)).digest().subarray(0, 16);
  bytes[6] = (bytes[6] & 0x0f) | 0x50; // RFC 4122 version 5
  bytes[8] = (bytes[8] & 0x3f) | 0x80; // RFC 4122 variant
  const hex = bytes.toString("hex");
  return `urn:uuid:${hex.slice(0, 8)}-${hex.slice(8, 12)}-${hex.slice(12, 16)}-${hex.slice(16, 20)}-${hex.slice(20, 32)}`;
}

const serialNumber = deterministicSerialNumber({
  root: purlFor(rootPkg),
  properties,
  components: components.map((c) => c["bom-ref"]),
  dependencies,
});

const sbom = {
  $schema: "http://cyclonedx.org/schema/bom-1.6.schema.json",
  bomFormat: "CycloneDX",
  specVersion: "1.6",
  serialNumber,
  version: 1,
  metadata: {
    timestamp: new Date().toISOString(),
    tools: {
      components: [
        {
          type: "application",
          name: "sorane-generate-sbom",
          version: rootPkg.version,
        },
      ],
    },
    component: {
      ...componentFor(rootPkg),
      type: "application",
    },
    properties,
  },
  components,
  dependencies,
};

const resolvedOut = resolve(repoRoot, opts.output);
await mkdir(dirname(resolvedOut), { recursive: true });
await writeFile(resolvedOut, `${JSON.stringify(sbom, null, 2)}\n`);
console.log(
  `${resolvedOut} (root=${rootPkg.name}@${rootPkg.version}, ${components.length + 1} components, ${dependencies.length} dependency nodes)`,
);
