// SPDX-License-Identifier: MIT OR Apache-2.0

import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { readFileSync } from "node:fs";
import { mkdtemp, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { pathToFileURL } from "node:url";
import { brotliCompressSync, gzipSync } from "node:zlib";

const [buildDir, ...rest] = process.argv.slice(2);
const flags = new Set();
let nativeBinary = null;
for (const arg of rest) {
  if (arg === "--compact") {
    flags.add(arg);
  } else if (!arg.startsWith("-") && nativeBinary === null) {
    nativeBinary = arg;
  } else {
    throw new Error(
      "Usage: node scripts/test-xml-wasm.mjs XML_WASM_DIR [NATIVE_BINARY] [--compact]",
    );
  }
}
assert.ok(buildDir, "Usage: node scripts/test-xml-wasm.mjs XML_WASM_DIR [NATIVE_BINARY] [--compact]");

const compact = flags.has("--compact");
const variant = compact ? "compact" : "full";
const loaderPath = resolve(buildDir, "loader.mjs");
const wasmPath = resolve(buildDir, variant, "sorane_xml_bg.wasm");
const wasmBytes = readFileSync(wasmPath);

const fmtKb = (n) => `${(n / 1024).toFixed(1)} KiB`;
console.log(
  `[${variant}] sorane_xml_bg.wasm: raw=${fmtKb(wasmBytes.length)} (${wasmBytes.length} B), ` +
    `gzip=${fmtKb(gzipSync(wasmBytes).length)}, brotli=${fmtKb(brotliCompressSync(wasmBytes).length)}`,
);

if (compact) {
  // Compact @sorane/xml (--no-default-features --features wasm) must not embed Japanese CA DERs.
  const wasmText = wasmBytes.toString("latin1");
  for (const forbidden of [
    "gpki-jgca-root-2023",
    "lgpki-organization-r2-2023",
    "moj-crca-root-2026",
    "jpki-sign-ca-2023",
    "d7a5514d93f7d53bd27de2051f8e1ff71ca0ac78facfe46a8bcca4589984ae64",
  ]) {
    assert.ok(!wasmText.includes(forbidden), `unexpected JP CA artifact in compact sorane_xml_bg.wasm: ${forbidden}`);
  }
} else {
  const viewerHtml = readFileSync(resolve(buildDir, "viewer.html"), "utf8");
  assert.ok(viewerHtml.includes("<title>公文書ビューア</title>"), "viewer.html must be packaged in @sorane/xml");
}

const {
  auditXmlSecurityJson,
  disarmDocumentJson,
  processDocumentJson,
  inspectXmlJson,
  verifyXmlSignaturesJson,
  inspectXmlMarkdown,
  inspectXmlHtml,
  inspectXmlPrintableHtml,
  inspectXmlSvg,
  inspectXmlWithViewsJson,
  listFormatsJson,
  validateViewJson,
  matchViewsJson,
  renderXmlWithXslJson,
} = await import(pathToFileURL(loaderPath).href);

const formats = JSON.parse(await listFormatsJson({ variant }));
const formatIds = new Set(formats.map((f) => f.id));
assert.ok(formatIds.has("iso20022"), "iso20022 should be registered in @sorane/xml");
assert.ok(formatIds.has("security-advisory-xml"), "security-advisory-xml should be registered");
if (compact) {
  assert.ok(!formatIds.has("etax"), "etax must not be registered in compact variant");
  assert.ok(!formatIds.has("moj-touki"), "moj-touki must not be registered in compact variant");
  assert.ok(!formatIds.has("egov-official"), "egov-official must not be registered in compact variant");
} else {
  assert.ok(formatIds.has("etax"), "etax should be registered in full @sorane/xml");
  assert.ok(formatIds.has("moj-touki"), "moj-touki should be registered in full @sorane/xml");
  assert.ok(formatIds.has("egov-official"), "egov-official should be registered in full @sorane/xml");
}

// Security audit checks + CLI parity.
const xxeXml = Buffer.from(
  '<!DOCTYPE root [<!ENTITY xxe SYSTEM "file:///etc/passwd">]><root>&xxe;</root>',
  "utf8",
);
const auditRaw = await auditXmlSecurityJson(xxeXml, { variant });
const audit = JSON.parse(auditRaw);
assert.equal(audit.safe, false);
assert.ok(audit.findings.some((f) => f.code === "external_entity_declaration"));

const safeXml = Buffer.from(
  `<?xml version="1.0" encoding="UTF-8"?>
<Document xmlns="urn:iso:std:iso:20022:tech:xsd:pain.001.001.09">
  <CstmrCdtTrfInitn><GrpHdr><MsgId>MSG-001</MsgId><NbOfTxs>1</NbOfTxs></GrpHdr></CstmrCdtTrfInitn>
</Document>`,
  "utf8",
);
assert.equal(JSON.parse(await auditXmlSecurityJson(safeXml, { variant })).safe, true);

const disarmed = JSON.parse(await disarmDocumentJson(safeXml, { variant, disarm: { profile: "strict" } }));
assert.equal(disarmed.kind, "xml");
assert.equal(disarmed.report.output_safe, true);
assert.ok(typeof disarmed.output_base64 === "string" && disarmed.output_base64.length > 0);

const processed = JSON.parse(await processDocumentJson(safeXml, {
  variant,
  pipeline: { profile: "ai_ingest", include_markdown: true },
}));
assert.equal(processed.kind, "xml");
assert.equal(processed.security_audit.safe, true);
assert.ok(processed.markdown.includes("MSG-001"));
assert.equal(processed.disarm_report.output_safe, true);

const doc = JSON.parse(await inspectXmlJson(safeXml, { variant }));
assert.equal(doc.kind, "iso20022");
assert.ok((await inspectXmlMarkdown(safeXml, { variant })).includes("MSG-001"));
assert.ok((await inspectXmlHtml(safeXml, { variant })).includes("MSG-001"));
assert.ok((await inspectXmlPrintableHtml(safeXml, { variant })).includes("@page"));
assert.ok((await inspectXmlSvg(safeXml, { variant })).includes("<svg"));

const viewDef = {
  version: 2,
  id: "custom-order",
  title: "Custom Order",
  root: { name: "Order" },
  entries: [{ kind: "field", path: ["Total"], label: "Total", format: "comma-int" }],
};
const orderXml = Buffer.from("<Order><Total>12500</Total></Order>", "utf8");
assert.equal(JSON.parse(await validateViewJson(viewDef, { variant })).valid, true);
assert.equal(JSON.parse(await matchViewsJson(orderXml, [viewDef], { variant })).status, "unique");
const viewDoc = JSON.parse(await inspectXmlWithViewsJson(orderXml, viewDef, { variant }));
assert.equal(viewDoc.format_id, "custom-order");

if (nativeBinary) {
  const tmp = await mkdtemp(join(tmpdir(), "sorane-xml-wasm-"));
  try {
    const xxePath = join(tmp, "xxe.xml");
    await writeFile(xxePath, xxeXml);
    const cli = spawnSync(nativeBinary, ["audit", xxePath, "--json"], { encoding: "utf8" });
    assert.equal(cli.status, 1, "CLI audit must exit 1 on unsafe XML");
    assert.deepEqual(audit, JSON.parse(cli.stdout), "WASM and CLI audit reports must match");
  } finally {
    await rm(tmp, { recursive: true, force: true });
  }
}

if (compact) {
  await assert.rejects(() => verifyXmlSignaturesJson(safeXml, { variant }));
  await assert.rejects(() => renderXmlWithXslJson(orderXml, "<x/>", { variant }));
} else {
  const sigXml = readFileSync(
    new URL("../crates/sorane-xml/tests/signature-fixtures/exclusive-id-fragment.xml", import.meta.url),
  );
  const sigReport = JSON.parse(await verifyXmlSignaturesJson(sigXml, { variant }));
  assert.ok(Array.isArray(sigReport) && sigReport.length > 0);
  const xsl = `<?xml version="1.0" encoding="UTF-8"?>
<xsl:stylesheet version="1.0" xmlns:xsl="http://www.w3.org/1999/XSL/Transform">
  <xsl:output method="html"/>
  <xsl:template match="/"><p><xsl:value-of select="/Order/Total"/></p></xsl:template>
</xsl:stylesheet>`;
  const rendered = JSON.parse(await renderXmlWithXslJson(orderXml, xsl, { variant }));
  assert.ok(rendered.html.includes("12500"));
}

console.log(`[${variant}] @sorane/xml checks passed.`);
