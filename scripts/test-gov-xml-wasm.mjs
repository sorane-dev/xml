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
      "Usage: node scripts/test-gov-xml-wasm.mjs GOV_XML_WASM_DIR [NATIVE_BINARY] [--compact]",
    );
  }
}
assert.ok(
  buildDir,
  "Usage: node scripts/test-gov-xml-wasm.mjs GOV_XML_WASM_DIR [NATIVE_BINARY] [--compact]",
);

const compact = flags.has("--compact");
const variant = compact ? "compact" : "full";
const loaderPath = resolve(buildDir, "loader.mjs");
const wasmPath = resolve(buildDir, variant, "sorane_gov_xml_bg.wasm");
const wasmBytes = readFileSync(wasmPath);

const fmtKb = (n) => `${(n / 1024).toFixed(1)} KiB`;
console.log(
  `[${variant}] sorane_gov_xml_bg.wasm: raw=${fmtKb(wasmBytes.length)} (${wasmBytes.length} B), ` +
    `gzip=${fmtKb(gzipSync(wasmBytes).length)}, brotli=${fmtKb(brotliCompressSync(wasmBytes).length)}`,
);

const {
  auditXmlSecurityJson,
  inspectXmlJson,
  verifyXmlSignaturesJson,
  inspectXmlMarkdown,
  inspectXmlHtml,
  inspectXmlPrintableHtml,
  inspectXmlSvg,
  inspectXmlWithViewsJson,
  inspectXmlWithViewsMarkdown,
  inspectXmlWithViewsHtml,
  inspectXmlWithViewsPrintableHtml,
  listFormatsJson,
  validateViewJson,
  matchViewsJson,
  renderXmlWithXslJson,
  renderXmlWithXslWithViewsJson,
  renderPackageJson,
  renderPackageWithViewsJson,
} = await import(pathToFileURL(loaderPath).href);

const sampleXml = `<?xml version="1.0" encoding="UTF-8"?>
<?xml-stylesheet type="text/xsl" href="notice.xsl"?>
<DataRoot>
  <通知書名称>決定通知書</通知書名称>
  <IssueDate>2026-12-21</IssueDate>
  <ApplicantName>sorane</ApplicantName>
  <Amount>125000</Amount>
</DataRoot>
`;

const sampleXsl = `<?xml version="1.0" encoding="UTF-8"?>
<xsl:stylesheet version="1.0" xmlns:xsl="http://www.w3.org/1999/XSL/Transform">
  <xsl:output method="html"/>
  <xsl:template match="/">
    <html>
      <head><title><xsl:value-of select="/DataRoot/通知書名称"/></title></head>
      <body>
        <h1><xsl:value-of select="/DataRoot/通知書名称"/></h1>
        <p><xsl:value-of select="/DataRoot/ApplicantName"/>: <xsl:value-of select="format-number(/DataRoot/Amount, '#,##0')"/>円</p>
        <script>alert("strip")</script>
      </body>
    </html>
  </xsl:template>
</xsl:stylesheet>
`;

function crc32(buf) {
  let crc = 0xffffffff;
  for (let i = 0; i < buf.length; i++) {
    crc ^= buf[i];
    for (let j = 0; j < 8; j++) {
      const mask = -(crc & 1);
      crc = (crc >>> 1) ^ (0xedb88320 & mask);
    }
  }
  return (crc ^ 0xffffffff) >>> 0;
}

function buildStoredZip(entries) {
  const localParts = [];
  const cdParts = [];
  let offset = 0;
  for (const { name, body } of entries) {
    const nameBuf = Buffer.from(name, "utf8");
    const bodyBuf = Buffer.isBuffer(body) ? body : Buffer.from(body, "utf8");
    const crc = crc32(bodyBuf);
    const local = Buffer.alloc(30);
    local.writeUInt32LE(0x04034b50, 0);
    local.writeUInt16LE(20, 4);
    local.writeUInt16LE(0x0800, 6);
    local.writeUInt16LE(0, 8);
    local.writeUInt32LE(crc, 14);
    local.writeUInt32LE(bodyBuf.length, 18);
    local.writeUInt32LE(bodyBuf.length, 22);
    local.writeUInt16LE(nameBuf.length, 26);
    localParts.push(local, nameBuf, bodyBuf);

    const cd = Buffer.alloc(46);
    cd.writeUInt32LE(0x02014b50, 0);
    cd.writeUInt16LE(20, 4);
    cd.writeUInt16LE(20, 6);
    cd.writeUInt16LE(0x0800, 8);
    cd.writeUInt16LE(0, 10);
    cd.writeUInt32LE(crc, 16);
    cd.writeUInt32LE(bodyBuf.length, 20);
    cd.writeUInt32LE(bodyBuf.length, 24);
    cd.writeUInt16LE(nameBuf.length, 28);
    cd.writeUInt32LE(offset, 42);
    cdParts.push(cd, nameBuf);

    offset += local.length + nameBuf.length + bodyBuf.length;
  }
  const cdBuf = Buffer.concat(cdParts);
  const eocd = Buffer.alloc(22);
  eocd.writeUInt32LE(0x06054b50, 0);
  eocd.writeUInt16LE(entries.length, 8);
  eocd.writeUInt16LE(entries.length, 10);
  eocd.writeUInt32LE(cdBuf.length, 12);
  eocd.writeUInt32LE(offset, 16);
  return new Uint8Array(Buffer.concat([...localParts, cdBuf, eocd]));
}

function runNative(args) {
  const res = spawnSync(nativeBinary, args, { encoding: "utf8" });
  assert.equal(res.status, 0, `native CLI failed (${args.join(" ")}): ${res.stderr}`);
  return res.stdout;
}

const xmlJson = await inspectXmlJson(sampleXml, { variant });
const parsedDoc = JSON.parse(xmlJson);
assert.equal(parsedDoc.title, "決定通知書");
const xmlMd = await inspectXmlMarkdown(sampleXml, { variant });
const xmlHtml = await inspectXmlHtml(sampleXml, { variant });
const xmlPrintHtml = await inspectXmlPrintableHtml(sampleXml, { variant });
const xmlSvg = await inspectXmlSvg(sampleXml, { variant });
assert.ok(xmlMd.includes("決定通知書"), `${variant} markdown missing title`);
assert.ok(xmlHtml.includes("決定通知書"), `${variant} html missing title`);
assert.ok(xmlPrintHtml.startsWith("<!doctype html>"), `${variant} print html missing doctype`);
assert.ok(xmlPrintHtml.includes("@page"), `${variant} print html missing @page CSS`);
assert.ok(xmlPrintHtml.includes("sorane-gov-doc"), `${variant} print html missing sorane-gov-doc`);
assert.ok(xmlPrintHtml.includes("決定通知書"), `${variant} print html missing title`);
assert.ok(xmlSvg.includes("<svg"), `${variant} svg missing <svg`);

const viewXml = `<?xml version="1.0" encoding="UTF-8"?>
<BenefitNotice xmlns="urn:example:benefit">
  <Recipient>テスト 花子</Recipient>
  <Row><Kind>1</Kind><Amount>50000</Amount></Row>
</BenefitNotice>`;
const viewDef = {
  version: 2,
  id: "example-benefit",
  title: "給付金通知書",
  root: { namespace_prefix: "urn:example:benefit", names: ["BenefitNotice"] },
  entries: [
    { kind: "field", path: ["Recipient"], label: "受給者" },
    {
      kind: "table",
      path: ["Row"],
      title: "内訳",
      columns: [
        { path: ["Kind"], label: "区分", code_map: { "1": "基本給付" } },
        { path: ["Amount"], label: "金額", format: "jpy" },
      ],
    },
  ],
};
const viewed = JSON.parse(await inspectXmlWithViewsJson(viewXml, viewDef, { variant }));
assert.equal(viewed.kind, "custom-xml-view", `${variant} custom view kind mismatch`);
assert.equal(viewed.format_id, "example-benefit", `${variant} custom view format_id mismatch`);
assert.equal(viewed.sections[0]?.rows[0]?.[0], "基本給付", `${variant} code_map mismatch`);
assert.equal(viewed.sections[0]?.rows[0]?.[1], "50,000円", `${variant} jpy format mismatch`);
const viewedMd = await inspectXmlWithViewsMarkdown(viewXml, viewDef, { variant });
const viewedHtml = await inspectXmlWithViewsHtml(viewXml, viewDef, { variant });
const viewedPrintHtml = await inspectXmlWithViewsPrintableHtml(viewXml, viewDef, { variant });
assert.ok(viewedMd.includes("基本給付"), `${variant} custom view markdown missing code_map`);
assert.ok(viewedHtml.includes("50,000円"), `${variant} custom view html missing jpy`);
assert.ok(viewedPrintHtml.startsWith("<!doctype html>"), `${variant} custom view print html missing doctype`);
assert.ok(viewedPrintHtml.includes("@page"), `${variant} custom view print html missing @page CSS`);
assert.ok(viewedPrintHtml.includes("50,000円"), `${variant} custom view print html missing jpy`);

// Format listing, view validation, and multi-match inspection
const builtinFormats = JSON.parse(await listFormatsJson({ variant }));
for (const expectedId of [
  "egov-law",
  "fhir-document",
  "iso20022",
  "tax-deduction-cert",
  "moj-cadastral-map",
  "edinet-xbrl",
  "pmda-packins",
  "landxml",
  "gsi-gml",
  "plateau-citygml",
  "boring-log",
  "kml-gpx",
]) {
  assert.ok(
    builtinFormats.some((entry) => entry.id === expectedId),
    `${variant} listFormatsJson missing built-in id '${expectedId}'`,
  );
}
const customFormats = JSON.parse(await listFormatsJson({ variant, views: [viewDef] }));
assert.ok(
  customFormats.some((entry) => entry.id === "example-benefit"),
  `${variant} listFormatsJson missing custom view id 'example-benefit'`,
);

const validation = JSON.parse(await validateViewJson(viewDef, { variant }));
assert.equal(validation.valid, true);
assert.equal(validation.count, 1);
assert.deepEqual(validation.ids, ["example-benefit"]);
await assert.rejects(() => validateViewJson({ version: 99, title: "" }, { variant }));

const noMatch = JSON.parse(await matchViewsJson("<Unrelated/>", [viewDef], { variant }));
assert.equal(noMatch.status, "none");

const uniqueMatch = JSON.parse(await matchViewsJson(viewXml, [viewDef], { variant }));
assert.equal(uniqueMatch.status, "unique");
assert.equal(uniqueMatch.id, "example-benefit");
assert.equal(uniqueMatch.document?.fields?.[0]?.path, "受給者");
assert.equal(
  uniqueMatch.document?.fields?.[0]?.source_path,
  "/{urn:example:benefit}BenefitNotice[1]/{urn:example:benefit}Recipient[1]",
);

const viewDefAlt = { ...viewDef, id: "example-benefit-alt", title: "別定義" };
const multiMatch = JSON.parse(await matchViewsJson(viewXml, [viewDef, viewDefAlt], { variant }));
assert.equal(multiMatch.status, "multiple");
assert.deepEqual(multiMatch.ids, ["example-benefit", "example-benefit-alt"]);

// Verify loader.mjs and loader.d.mts export identical function names
const loaderMjsSrc = readFileSync(loaderPath, "utf8");
const loaderDtsSrc = readFileSync(resolve(buildDir, "loader.d.mts"), "utf8");
const mjsExports = [...loaderMjsSrc.matchAll(/^export\s+(?:async\s+)?function\s+(\w+)/gm)]
  .map((m) => m[1])
  .sort();
const dtsExports = [...loaderDtsSrc.matchAll(/^export\s+function\s+(\w+)/gm)]
  .map((m) => m[1])
  .sort();
assert.deepEqual(mjsExports, dtsExports, "loader.mjs and loader.d.mts function exports drifted");

const tmpDir = await mkdtemp(join(tmpdir(), "sorane-gov-xml-wasm-"));
try {
  const xmlFile = join(tmpDir, "notice.xml");
  const xslFile = join(tmpDir, "notice.xsl");
  const outDir = join(tmpDir, "rendered");
  await writeFile(xmlFile, sampleXml, "utf8");
  await writeFile(xslFile, sampleXsl, "utf8");

  const xxePayload = `<?xml version="1.0"?><!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]><foo>&xxe;</foo>`;
  const xxeReport = JSON.parse(await auditXmlSecurityJson(xxePayload, { variant }));
  assert.equal(xxeReport.safe, false, `${variant} audit should flag classic XXE`);
  assert.equal(xxeReport.blocked_by_strict_parser, true);
  assert.ok(xxeReport.findings.some((f) => f.code === "external_entity_declaration"));
  const cleanReport = JSON.parse(await auditXmlSecurityJson(sampleXml, { variant }));
  assert.equal(cleanReport.safe, true, `${variant} audit should accept clean XML`);
  if (nativeBinary) {
    const xxeFile = join(tmpDir, "xxe.xml");
    await writeFile(xxeFile, xxePayload, "utf8");
    const cliUnsafe = spawnSync(nativeBinary, ["audit", xxeFile, "--json"], { encoding: "utf8" });
    assert.equal(cliUnsafe.status, 1);
    assert.deepEqual(xxeReport, JSON.parse(cliUnsafe.stdout), `${variant} audit parity mismatch`);
    const cliSafe = spawnSync(nativeBinary, ["audit", xmlFile, "--json"], { encoding: "utf8" });
    assert.equal(cliSafe.status, 0, cliSafe.stderr);
    assert.deepEqual(cleanReport, JSON.parse(cliSafe.stdout), `${variant} clean audit parity mismatch`);
  }

  if (nativeBinary) {
    assert.deepEqual(
      builtinFormats,
      JSON.parse(runNative(["list-formats", "--json"])),
      `${variant} list-formats JSON parity mismatch`,
    );
    assert.deepEqual(
      JSON.parse(xmlJson),
      JSON.parse(runNative(["inspect", xmlFile, "--json"])),
      `${variant} inspect JSON parity mismatch`,
    );
    assert.equal(
      xmlMd.trimEnd(),
      runNative(["inspect", xmlFile, "--markdown"]).trimEnd(),
      `${variant} inspect Markdown parity mismatch`,
    );
    assert.equal(
      xmlHtml.trimEnd(),
      runNative(["inspect", xmlFile, "--html"]).trimEnd(),
      `${variant} inspect HTML parity mismatch`,
    );
    assert.equal(
      xmlPrintHtml.trimEnd(),
      runNative(["inspect", xmlFile, "--print-html"]).trimEnd(),
      `${variant} inspect print HTML parity mismatch`,
    );
    assert.equal(
      xmlSvg.trimEnd(),
      runNative(["inspect", xmlFile, "--svg"]).trimEnd(),
      `${variant} inspect SVG parity mismatch`,
    );
  }

  const realworldDir = new URL("../crates/sorane-gov-xml/tests/realworld-fixtures/", import.meta.url);
  const realworldCases = [
    { file: "pmda_packins.xml", kind: "pmda-package-insert", formatId: "pmda-packins", expectSvg: false },
    { file: "gsi_fgd_buildings.gml", kind: "gsi-gml", formatId: "gsi-gml", expectSvg: true },
    { file: "plateau_citygml_bldg.gml", kind: "plateau-city-gml", formatId: "plateau-citygml", expectSvg: true },
    { file: "jlandxml_road.landxml", kind: "land-xml", formatId: "landxml", expectSvg: true },
    { file: "boring_log.xml", kind: "boring-log", formatId: "boring-log", expectSvg: true },
    { file: "kml_shelter.kml", kind: "geo-xml", formatId: "kml-gpx", expectSvg: true },
    { file: "jma_cap_alert.xml", kind: "l-alert-commons", formatId: "l-alert-commons", expectSvg: true },
    { file: "iso20022_pacs008.xml", kind: "iso20022", formatId: "iso20022", expectSvg: false },
  ];
  for (const tc of realworldCases) {
    const fixtureUrl = new URL(tc.file, realworldDir);
    const bytes = readFileSync(fixtureUrl);
    const parsed = JSON.parse(await inspectXmlJson(bytes, { variant }));
    assert.equal(parsed.kind, tc.kind, `${variant} ${tc.file} kind mismatch`);
    assert.equal(parsed.format_id, tc.formatId, `${variant} ${tc.file} format_id mismatch`);
    assert.ok(parsed.title && parsed.title.trim().length > 0, `${variant} ${tc.file} missing title`);
    if (tc.expectSvg) {
      assert.ok(parsed.preview_svg?.includes("<svg"), `${variant} ${tc.file} missing preview_svg`);
      const svgOut = await inspectXmlSvg(bytes, { variant });
      assert.ok(svgOut.includes("<svg"), `${variant} ${tc.file} inspectXmlSvg missing <svg`);
    }
    if (nativeBinary) {
      const fixtureFsPath = join(tmpDir, tc.file);
      await writeFile(fixtureFsPath, bytes);
      assert.deepEqual(
        parsed,
        JSON.parse(runNative(["inspect", fixtureFsPath, "--json"])),
        `${variant} ${tc.file} JSON parity mismatch vs native CLI`,
      );
    }
  }

  if (compact) {
    await assert.rejects(
      () => verifyXmlSignaturesJson(new TextEncoder().encode(sampleXml), { variant }),
      /"full" variant/,
    );
    await assert.rejects(
      () => renderXmlWithXslJson(sampleXml, sampleXsl, { variant }),
      /"full" variant/,
    );
    await assert.rejects(
      () => renderXmlWithXslWithViewsJson(sampleXml, sampleXsl, viewDef, { variant }),
      /"full" variant/,
    );
    await assert.rejects(
      () => renderPackageJson(new Uint8Array([1, 2, 3]), { variant }),
      /"full" variant/,
    );
    await assert.rejects(
      () => renderPackageWithViewsJson(new Uint8Array([1, 2, 3]), viewDef, { variant }),
      /"full" variant/,
    );
    console.log("[compact] inspection, formats, views, and full-variant guards OK");
  } else {
    const signedXmlPath = new URL(
      "../crates/sorane-gov-xml/tests/signature-fixtures/exclusive-id-fragment.xml",
      import.meta.url,
    );
    const signedXml = readFileSync(signedXmlPath);
    const signatures = JSON.parse(await verifyXmlSignaturesJson(signedXml, { variant }));
    assert.equal(signatures.length, 1);
    const [signature] = signatures;
    assert.equal(signature.signature_value.status, "match");
    assert.equal(signature.references[0].digest.status, "match");
    assert.equal(signature.references[0].target.id, "構成情報");
    assert.equal(signature.signer_trust, "not_evaluated");
    const changedXml = Buffer.from(signedXml.toString("utf8").replace("申請書", "変更後"));
    const changedSignatures = JSON.parse(await verifyXmlSignaturesJson(changedXml, { variant }));
    assert.equal(changedSignatures[0].signature_value.status, "match");
    assert.equal(changedSignatures[0].references[0].digest.status, "mismatch");

    if (nativeBinary) {
      const signedXmlFile = join(tmpDir, "signed-notice.xml");
      await writeFile(signedXmlFile, signedXml);
      assert.deepEqual(signatures, JSON.parse(runNative(["verify", signedXmlFile])));
      await writeFile(signedXmlFile, changedXml);
      const invalid = spawnSync(nativeBinary, ["verify", signedXmlFile], { encoding: "utf8" });
      assert.equal(invalid.status, 1, invalid.stderr);
      assert.deepEqual(changedSignatures, JSON.parse(invalid.stdout));
    }

    const pkiFixtures = new URL(
      "../crates/sorane-gov-xml/tests/signature-fixtures/pki/",
      import.meta.url,
    );
    const fixture = (name) => readFileSync(new URL(name, pkiFixtures));
    const trustedInput = fixture("xades-bound.xml");
    const trust = {
      trustAnchors: [fixture("root.der")],
      crls: [fixture("root.crl")],
      ocspResponses: [fixture("good.ocsp")],
      verificationTimeUnixSeconds: Number(fixture("time.txt").toString("utf8").trim()),
      requireRevocation: true,
    };
    const verified = JSON.parse(await verifyXmlSignaturesJson(trustedInput, { variant, trust }));
    assert.equal(verified[0].xades_signer_certificate.status, "match");
    assert.equal(verified[0].signer_trust, "path_validated");
    assert.equal(verified[0].certificate_path.chain.length, 3);
    assert.equal(verified[0].certificate_path.revocation, "good");
    const revokedTrust = { ...trust, ocspResponses: [fixture("revoked.ocsp")] };
    const revoked = JSON.parse(await verifyXmlSignaturesJson(trustedInput, { variant, trust: revokedTrust }));
    assert.equal(revoked[0].signature_value.status, "match");
    assert.equal(revoked[0].signer_trust, "rejected");
    assert.equal(revoked[0].certificate_path.revocation, "revoked");

    if (nativeBinary) {
      const inputPath = join(tmpDir, "xades-bound.xml");
      const rootPath = join(tmpDir, "root.der");
      const crlPath = join(tmpDir, "root.crl");
      const ocspPath = join(tmpDir, "signer.ocsp");
      await writeFile(inputPath, trustedInput);
      await writeFile(rootPath, trust.trustAnchors[0]);
      await writeFile(crlPath, trust.crls[0]);
      await writeFile(ocspPath, trust.ocspResponses[0]);
      const verifyArgs = [
        "verify", inputPath, "--trust-anchor", rootPath, "--crl", crlPath,
        "--ocsp", ocspPath, "--at", new Date(trust.verificationTimeUnixSeconds * 1000).toISOString(),
        "--require-revocation",
      ];
      assert.deepEqual(verified, JSON.parse(runNative(verifyArgs)));
      await writeFile(ocspPath, revokedTrust.ocspResponses[0]);
      const nativeRevoked = spawnSync(nativeBinary, verifyArgs, { encoding: "utf8" });
      assert.equal(nativeRevoked.status, 1, nativeRevoked.stderr);
      assert.deepEqual(revoked, JSON.parse(nativeRevoked.stdout));
    }

    const rendered = JSON.parse(await renderXmlWithXslJson(sampleXml, sampleXsl, { variant }));
    assert.equal(rendered.rendered_via_xslt, true);
    assert.equal(rendered.quirks_mode, true);
    assert.ok(rendered.stripped_elements >= 1, "expected <script> to be stripped");
    assert.ok(rendered.html.includes("125,000円"), "expected formatted amount");
    assert.ok(!rendered.html.includes("<script"), "script tag leaked into sanitized HTML");

    if (nativeBinary) {
      runNative(["render", xmlFile, "--xsl", xslFile, "--out-dir", outDir]);
      const nativeHtml = readFileSync(join(outDir, "index.html"), "utf8");
      assert.equal(rendered.html, nativeHtml, "full XSLT rendered HTML parity mismatch");
    }

    const viewXsl = `<?xml version="1.0" encoding="UTF-8"?>
<xsl:stylesheet version="1.0" xmlns:xsl="http://www.w3.org/1999/XSL/Transform">
  <xsl:output method="html"/>
  <xsl:template match="/">
    <html><body><p>XSL出力OK</p><script>alert(1)</script></body></html>
  </xsl:template>
</xsl:stylesheet>`;
    const renderedWithView = JSON.parse(
      await renderXmlWithXslWithViewsJson(viewXml, viewXsl, viewDef, { variant }),
    );
    assert.equal(renderedWithView.doc_kind, "custom-xml-view");
    assert.equal(renderedWithView.title, "給付金通知書");
    assert.equal(renderedWithView.rendered_via_xslt, true);
    assert.ok(renderedWithView.html.includes("XSL出力OK"));
    assert.ok(!renderedWithView.html.includes("<script"));

    const zipBytes = buildStoredZip([
      { name: "notice.xml", body: sampleXml },
      { name: "notice.xsl", body: sampleXsl },
    ]);
    const pkg = JSON.parse(await renderPackageJson(zipBytes, { variant }));
    assert.equal(pkg.documents.length, 1);
    assert.equal(pkg.documents[0].rendered_via_xslt, true);
    assert.ok(pkg.documents[0].html.includes("125,000円"));

    const viewZipBytes = buildStoredZip([{ name: "benefit.xml", body: viewXml }]);
    const viewPkg = JSON.parse(await renderPackageWithViewsJson(viewZipBytes, viewDef, { variant }));
    assert.equal(viewPkg.documents.length, 1);
    assert.equal(viewPkg.documents[0].doc_kind, "custom-xml-view");
    assert.equal(viewPkg.documents[0].title, "給付金通知書");
    assert.ok(viewPkg.documents[0].html.includes("50,000円"));
    assert.ok(viewPkg.documents[0].html.includes("基本給付"));
    console.log("[full] inspection, formats, views, XMLDSig and PKI, XSLT, and ZIP package parity OK");
  }
} finally {
  await rm(tmpDir, { recursive: true, force: true });
}
