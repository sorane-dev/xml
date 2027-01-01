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
  extractFontCoverageXmlJson,
  extractFontCoverageHtmlJson,
  redactDocumentJson,
  diffXmlJson,
  buildLtvUpgradeRequestJson,
  auditOoxmlJson,
  inspectOoxmlJson,
  renderOoxmlHtmlJson,
  renderOoxmlIrJson,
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
  for (const id of [
    "etax",
    "moj-touki",
    "egov-official",
    "tax-cert-poa",
    "political-funds",
    "vehicle-inspection",
    "estat-sdmx",
    "jp-social-insurance",
    "fhir-document",
  ]) {
    assert.ok(formatIds.has(id), `${id} should be registered in full @sorane/xml`);
  }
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
  await assert.rejects(() => auditOoxmlJson(new Uint8Array([0x50, 0x4b, 0x03, 0x04]), { variant }));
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

  // Verify OOXML Wasm APIs in the full variant.
  const crc32 = (buf) => {
    let crc = 0xffffffff;
    for (const b of buf) {
      crc ^= b;
      for (let k = 0; k < 8; k += 1) crc = (crc >>> 1) ^ (0xedb88320 & -(crc & 1));
    }
    return (crc ^ 0xffffffff) >>> 0;
  };
  const makeZip = (entries) => {
    const locals = [];
    const centrals = [];
    let offset = 0;
    for (const [name, text] of entries) {
      const nb = Buffer.from(name, "utf8");
      const db = Buffer.from(text, "utf8");
      const crc = crc32(db);
      const lh = Buffer.alloc(30);
      lh.writeUInt32LE(0x04034b50, 0);
      lh.writeUInt16LE(20, 4);
      lh.writeUInt16LE(0x0800, 6);
      lh.writeUInt32LE(crc, 14);
      lh.writeUInt32LE(db.length, 18);
      lh.writeUInt32LE(db.length, 22);
      lh.writeUInt16LE(nb.length, 26);
      locals.push(lh, nb, db);

      const ch = Buffer.alloc(46);
      ch.writeUInt32LE(0x02014b50, 0);
      ch.writeUInt16LE(20, 4);
      ch.writeUInt16LE(20, 6);
      ch.writeUInt16LE(0x0800, 8);
      ch.writeUInt32LE(crc, 16);
      ch.writeUInt32LE(db.length, 20);
      ch.writeUInt32LE(db.length, 24);
      ch.writeUInt16LE(nb.length, 28);
      ch.writeUInt32LE(offset, 42);
      centrals.push(ch, nb);
      offset += lh.length + nb.length + db.length;
    }
    const cd = Buffer.concat(centrals);
    const eocd = Buffer.alloc(22);
    eocd.writeUInt32LE(0x06054b50, 0);
    eocd.writeUInt16LE(entries.length, 8);
    eocd.writeUInt16LE(entries.length, 10);
    eocd.writeUInt32LE(cd.length, 12);
    eocd.writeUInt32LE(offset, 16);
    return Buffer.concat([...locals, cd, eocd]);
  };
  const sampleDocx = makeZip([
    [
      "[Content_Types].xml",
      '<?xml version="1.0" encoding="UTF-8"?><Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"><Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/><Default Extension="xml" ContentType="application/xml"/><Override PartName="/word/document.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"/></Types>',
    ],
    [
      "_rels/.rels",
      '<?xml version="1.0" encoding="UTF-8"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="word/document.xml"/></Relationships>',
    ],
    [
      "word/document.xml",
      '<?xml version="1.0" encoding="UTF-8"?><w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"><w:body><w:p><w:r><w:t>Wasm OOXML 検証</w:t></w:r></w:p></w:body></w:document>',
    ],
  ]);
  const ooxmlAudit = JSON.parse(await auditOoxmlJson(sampleDocx, { variant, filename: "sample.docx" }));
  assert.equal(ooxmlAudit.safe, true);
  assert.equal(ooxmlAudit.kind, "ooxml-docx");
  const ooxmlInspected = JSON.parse(await inspectOoxmlJson(sampleDocx, { variant }));
  assert.ok(ooxmlInspected.extracted_text.includes("Wasm OOXML 検証"));
  const ooxmlHtml = JSON.parse(await renderOoxmlHtmlJson(sampleDocx, { variant }));
  assert.ok(ooxmlHtml.document_html.includes("Wasm OOXML 検証"));
  assert.equal(ooxmlHtml.envelope.output.format, "strict-csp-html");
  const ooxmlIr = JSON.parse(await renderOoxmlIrJson(sampleDocx, { variant }));
  assert.equal(ooxmlIr.envelope.output.format, "ir-json");

  const embedSdk = await import(pathToFileURL(resolve(buildDir, "embed-sdk.mjs")).href);
  assert.equal(embedSdk.EMBED_PROTOCOL_VERSION, 1);
  assert.equal(typeof embedSdk.createEmbeddedViewer, "function");
  assert.equal(
    embedSdk.normalizeTargetOrigin("https://portal.example.go.jp/path"),
    "https://portal.example.go.jp",
  );
}

// New v0.14 WASM APIs (available in both full and compact variants).
const makeValidMyNumber = (prefix11) => {
  let sum = 0;
  for (let n = 1; n <= 11; n++) {
    const p = Number(prefix11[11 - n]);
    const q = n <= 6 ? n + 1 : n - 5;
    sum += p * q;
  }
  const rem = sum % 11;
  return `${prefix11}${rem <= 1 ? 0 : 11 - rem}`;
};
const validMyNumber = makeValidMyNumber("12345678901");
const ivsXml = Buffer.from(
  `<?xml version="1.0" encoding="UTF-8"?><Notice><Name>渡邊\u{E0101}</Name><MyNumber>${validMyNumber}</MyNumber><Email>taro@example.go.jp</Email><Amount>10000</Amount></Notice>`,
  "utf8",
);
const xmlCov = JSON.parse(await extractFontCoverageXmlJson(ivsXml, { variant }));
assert.ok(xmlCov.total_chars > 0);
assert.ok(xmlCov.unique_variation_sequences.includes("908A-E0101"));

const htmlCov = JSON.parse(await extractFontCoverageHtmlJson("<p>渡邊\u{E0101}</p>", { variant }));
assert.ok(htmlCov.unique_variation_sequences.includes("908A-E0101"));

const redacted = JSON.parse(await redactDocumentJson(ivsXml, { variant, mode: "pseudonymize" }));
assert.ok(redacted.markdown.includes("[MYNUMBER_1]"));
assert.ok(redacted.markdown.includes("[EMAIL_1]"));
assert.ok(!redacted.markdown.includes(validMyNumber));

const afterXml = Buffer.from(
  `<?xml version="1.0" encoding="UTF-8"?><Notice><Name>渡邊\u{E0101}</Name><MyNumber>${validMyNumber}</MyNumber><Email>taro@example.go.jp</Email><Amount>20000</Amount><Note>追加</Note></Notice>`,
  "utf8",
);
const diff = JSON.parse(await diffXmlJson(ivsXml, afterXml, { variant }));
assert.ok(diff.total_changes >= 2);

const ltvReq = JSON.parse(await buildLtvUpgradeRequestJson(ivsXml, { variant }));
assert.match(ltvReq.document_sha256, /^[0-9a-f]{64}$/);
assert.ok(typeof ltvReq.document_tsq_der_base64 === "string" && ltvReq.document_tsq_der_base64.length > 0);

console.log(`[${variant}] @sorane/xml checks passed.`);
