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

const workDir = await mkdtemp(join(tmpdir(), "sorane-sbom-test-"));
try {
  // 1. sorane-gov-xml local-viewer Wasm SBOM must exclude unrelated sorane-mark/typeset crates.
  const govOut = join(workDir, "sorane-gov-xml.cdx.json");
  execFileSync(
    process.execPath,
    [
      sbomScript,
      "--package",
      "sorane-gov-xml",
      "--features",
      "local-viewer",
      "--target",
      "wasm32-unknown-unknown",
      govOut,
    ],
    { stdio: "pipe" },
  );
  const govSbom = JSON.parse(await readFile(govOut, "utf8"));
  assertGraphConsistent(govSbom);
  assert.equal(govSbom.metadata.component.name, "sorane-gov-xml");
  const govNames = new Set(govSbom.components.map((c) => c.name));
  assert.ok(govNames.has("sorane-xml"), "sorane-gov-xml SBOM must include sorane-xml");
  assert.ok(govNames.has("roxmltree"), "sorane-gov-xml SBOM must include roxmltree");
  for (const forbidden of ["sorane-mark", "sorane-typeset", "charts-rs", "oxmaid", "krilla", "typst"]) {
    assert.ok(!govNames.has(forbidden), `sorane-gov-xml SBOM must not include unrelated crate ${forbidden}`);
  }

  // 2. sorane-xml CLI SBOM must be rooted at sorane-xml and exclude sorane-mark/sorane-gov-xml.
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
  assert.ok(!xmlNames.has("sorane-gov-xml"), "sorane-xml CLI SBOM must not include sorane-gov-xml");

  // 3. Default invocation stays backward-compatible (rooted at sorane-mark) and excludes XML crates.
  const markOut = join(workDir, "sorane-mark.cdx.json");
  execFileSync(process.execPath, [sbomScript, markOut], { stdio: "pipe" });
  const markSbom = JSON.parse(await readFile(markOut, "utf8"));
  assertGraphConsistent(markSbom);
  assert.equal(markSbom.metadata.component.name, "sorane-mark");
  const markNames = new Set(markSbom.components.map((c) => c.name));
  assert.ok(markNames.has("pulldown-cmark"), "sorane-mark SBOM must include pulldown-cmark");
  assert.ok(!markNames.has("sorane-gov-xml"), "sorane-mark SBOM must not include sorane-gov-xml");

  // 4. Reject unknown package names cleanly.
  assert.throws(() => {
    execFileSync(process.execPath, [sbomScript, "--package", "nonexistent-crate", join(workDir, "err.json")], {
      stdio: "pipe",
    });
  });

  console.log(
    `SBOM self-test passed (gov-xml=${govSbom.components.length + 1}, xml=${xmlSbom.components.length + 1}, mark=${markSbom.components.length + 1} components).`,
  );
} finally {
  await rm(workDir, { recursive: true, force: true });
}
