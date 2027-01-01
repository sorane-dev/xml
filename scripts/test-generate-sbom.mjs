#!/usr/bin/env node
// SPDX-License-Identifier: MIT OR Apache-2.0
// Verifies package-scoped CycloneDX 1.6 SBOM generation and dependency graph integrity.

import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { mkdtemp, readFile, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";

const repoRoot = resolve(new URL("..", import.meta.url).pathname);
const sbomScript = join(repoRoot, "scripts/generate-sbom.mjs");

function assertGraphConsistent(sbom) {
  assert.equal(sbom.bomFormat, "CycloneDX");
  assert.equal(sbom.specVersion, "1.6");
  assert.match(
    sbom.serialNumber,
    /^urn:uuid:[0-9a-f]{8}-[0-9a-f]{4}-5[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/,
    "CycloneDX SBOM must include a valid RFC 4122 serialNumber URN for actions/attest",
  );
  const knownRefs = new Set([
    sbom.metadata.component["bom-ref"],
    ...sbom.components.map((c) => c["bom-ref"]),
  ]);
  for (const dep of sbom.dependencies) {
    assert.ok(knownRefs.has(dep.ref), `dependency ref missing from components: ${dep.ref}`);
    for (const target of dep.dependsOn) {
      assert.ok(knownRefs.has(target), `dependsOn target missing from components: ${target}`);
    }
  }
}

const workDir = await mkdtemp(join(tmpdir(), "sorane-xml-sbom-test-"));
try {
  // 1. sorane-xml local-viewer Wasm SBOM must exclude optional sorane-mark adapter crates.
  const viewerOut = join(workDir, "sorane-xml-viewer.cdx.json");
  execFileSync(
    process.execPath,
    [
      sbomScript,
      "--package",
      "sorane-xml",
      "--features",
      "local-viewer",
      "--target",
      "wasm32-unknown-unknown",
      viewerOut,
    ],
    { stdio: "pipe" },
  );
  const viewerSbom = JSON.parse(await readFile(viewerOut, "utf8"));
  assertGraphConsistent(viewerSbom);
  assert.equal(viewerSbom.metadata.component.name, "sorane-xml");
  const viewerNames = new Set(viewerSbom.components.map((c) => c.name));
  assert.ok(viewerNames.has("roxmltree"), "sorane-xml SBOM must include roxmltree");
  for (const forbidden of ["sorane-mark", "sorane-typeset", "charts-rs", "oxmaid", "krilla", "typst"]) {
    assert.ok(!viewerNames.has(forbidden), `sorane-xml SBOM must not include unrelated crate ${forbidden}`);
  }

  // 2. sorane-xml CLI SBOM must be rooted at sorane-xml and exclude sorane-mark.
  const xmlOut = join(workDir, "sorane-xml.cdx.json");
  execFileSync(
    process.execPath,
    [sbomScript, "--package", "sorane-xml", "--features", "cli", xmlOut],
    { stdio: "pipe" },
  );
  const xmlSbom = JSON.parse(await readFile(xmlOut, "utf8"));
  assertGraphConsistent(xmlSbom);
  assert.equal(xmlSbom.metadata.component.name, "sorane-xml");
  const xmlNames = new Set(xmlSbom.components.map((c) => c.name));
  assert.ok(!xmlNames.has("sorane-mark"), "sorane-xml CLI SBOM must not include sorane-mark");

  // 3. Default invocation defaults to sorane-xml in sorane-dev/xml.
  const defaultOut = join(workDir, "default.cdx.json");
  execFileSync(process.execPath, [sbomScript, defaultOut], { stdio: "pipe" });
  const defaultSbom = JSON.parse(await readFile(defaultOut, "utf8"));
  assertGraphConsistent(defaultSbom);
  assert.equal(defaultSbom.metadata.component.name, "sorane-xml");

  // 4. Reject unknown package names cleanly.
  assert.throws(() => {
    execFileSync(process.execPath, [sbomScript, "--package", "nonexistent-crate", join(workDir, "err.json")], {
      stdio: "pipe",
    });
  });

  console.log(
    `SBOM self-test passed (xml-viewer-wasm=${viewerSbom.components.length + 1}, xml-cli=${xmlSbom.components.length + 1}, default=${defaultSbom.components.length + 1} components).`,
  );
} finally {
  await rm(workDir, { recursive: true, force: true });
}
