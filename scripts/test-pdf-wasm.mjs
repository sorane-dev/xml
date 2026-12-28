// SPDX-License-Identifier: MIT OR Apache-2.0

import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { pathToFileURL } from "node:url";
import { brotliCompressSync, gzipSync } from "node:zlib";

const [buildDir, ...rest] = process.argv.slice(2);
const compact = rest.includes("--compact");
assert.ok(buildDir, "Usage: node scripts/test-pdf-wasm.mjs PDF_WASM_DIR [--compact]");

const variant = compact ? "compact" : "full";
const loaderPath = resolve(buildDir, "loader.mjs");
const wasmPath = resolve(buildDir, variant, "sorane_pdf_bg.wasm");
const wasmBytes = readFileSync(wasmPath);

const fmtKb = (n) => `${(n / 1024).toFixed(1)} KiB`;
console.log(
  `[${variant}] sorane_pdf_bg.wasm: raw=${fmtKb(wasmBytes.length)} (${wasmBytes.length} B), ` +
    `gzip=${fmtKb(gzipSync(wasmBytes).length)}, brotli=${fmtKb(brotliCompressSync(wasmBytes).length)}`,
);

if (compact) {
  const wasmText = wasmBytes.toString("latin1");
  for (const forbidden of [
    "gpki-jgca-root-2023",
    "lgpki-organization-r2-2023",
    "moj-crca-root-2026",
    "jpki-sign-ca-2023",
  ]) {
    assert.ok(
      !wasmText.includes(forbidden),
      `unexpected JP CA artifact in compact sorane_pdf_bg.wasm: ${forbidden}`,
    );
  }
}

const pdfMod = await import(pathToFileURL(loaderPath).href);
const opts = { variant };

// Build a minimal valid single-page PDF with an Axial Shading (ShadingType 2)
function buildMinimalPdfBytes() {
  const streamBody =
    "q 0 0 200 100 re W n /Sh1 sh Q BT /F1 12 Tf 20 50 Td (Hello Sorane PDF) Tj ET";
  const objects = [
    "1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n",
    "2 0 obj\n<< /Type /Pages /Kids [3 0 R] /Count 1 >>\nendobj\n",
    "3 0 obj\n<< /Type /Page /Parent 2 0 R /MediaBox [0 0 200 100] /Resources << /Font << /F1 4 0 R >> /Shading << /Sh1 6 0 R >> >> /Contents 5 0 R >>\nendobj\n",
    "4 0 obj\n<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>\nendobj\n",
    `5 0 obj\n<< /Length ${Buffer.byteLength(streamBody, "latin1")} >>\nstream\n${streamBody}\nendstream\nendobj\n`,
    "6 0 obj\n<< /ShadingType 2 /ColorSpace /DeviceRGB /Coords [0 0 200 100] /Function << /FunctionType 2 /Domain [0 1] /C0 [1 0 0] /C1 [0 0 1] /N 1 >> >>\nendobj\n",
  ];
  let out = "%PDF-1.7\n";
  const offsets = [0];
  for (const obj of objects) {
    offsets.push(Buffer.byteLength(out, "latin1"));
    out += obj;
  }
  const xrefPos = Buffer.byteLength(out, "latin1");
  out += `xref\n0 ${objects.length + 1}\n0000000000 65535 f \n`;
  for (let i = 1; i < offsets.length; i += 1) {
    out += `${String(offsets[i]).padStart(10, "0")} 00000 n \n`;
  }
  out += `trailer\n<< /Size ${objects.length + 1} /Root 1 0 R >>\nstartxref\n${xrefPos}\n%%EOF\n`;
  return new Uint8Array(Buffer.from(out, "latin1"));
}

const samplePdf = buildMinimalPdfBytes();

// 1. Inspect
const inspected = await pdfMod.inspectPdf(samplePdf, opts);
assert.equal(inspected.page_count, 1);

// 2. Render SVG (with Axial Shading, Strict-CSP check) & HTML
const svg = await pdfMod.renderPdfPageSvg(samplePdf, 1, opts);
assert.ok(svg.startsWith("<svg"), "expected SVG output");
assert.ok(svg.includes("Hello Sorane PDF"), "expected text in rendered SVG");
assert.ok(svg.includes("<linearGradient"), "expected axial shading linearGradient");
assert.ok(!svg.includes("style="), "SVG must never emit inline style=");

const html = await pdfMod.renderPdfPagesHtml(samplePdf, opts);
assert.ok(html.includes("<svg"));

// 3. Static security audit & CDR
const audit = await pdfMod.auditPdfSecurity(samplePdf, opts);
assert.equal(audit.safe, true);

const disarmed = await pdfMod.disarmPdfBytes(samplePdf, { ...opts, disarm: { strict: true } });
assert.ok(disarmed instanceof Uint8Array && disarmed.length > 0);

// 4. PDF/A-3 hybrid attachment + XMP embedding
const xmp =
  '<?xpacket begin="" id="W5M0MpCehiHzreSzNTczkc9d"?><x:xmpmeta xmlns:x="adobe:ns:meta/"><rdf:RDF xmlns:rdf="http://www.w3.org/1999/02/22-rdf-syntax-ns#"/></x:xmpmeta><?xpacket end="w"?>';
const hybridPdf = await pdfMod.embedPdfA3Hybrid(
  samplePdf,
  "<Invoice><ID>WASM-1</ID></Invoice>",
  { filename: "factur-x.xml", mime_type: "application/xml", relationship: "alternative" },
  { ...opts, xmp },
);
const hybridInfo = await pdfMod.inspectPdf(hybridPdf, opts);
assert.equal(hybridInfo.embedded_files.length, 1);
assert.equal(hybridInfo.embedded_files[0].name, "factur-x.xml");
assert.ok(hybridInfo.xmp_metadata_xml.includes("x:xmpmeta"));

// 5. IEEE P1363 -> DER ECDSA helper
const p1363 = new Uint8Array(64);
p1363[0] = 0x80;
p1363[31] = 0x01;
p1363[63] = 0x7f;
const derSig = await pdfMod.ecdsaP1363ToDer(p1363, opts);
assert.equal(derSig[0], 0x30);

// 6. Variant-specific checks
const presets = await pdfMod.trustPresets(opts);
if (compact) {
  assert.equal(presets.length, 0, "compact variant must not bundle JP trust presets");
  await assert.rejects(() => pdfMod.verifyPdfSignatures(samplePdf, opts));
} else {
  assert.ok(presets.length > 0, "full variant must bundle JP trust presets");

  // Full WebCrypto ECDSA P-256 PAdES signing + verification roundtrip!
  const { subtle } = globalThis.crypto;
  const caKp = await subtle.generateKey(
    { name: "ECDSA", namedCurve: "P-256" },
    true,
    ["sign", "verify"],
  );
  const leafKp = await subtle.generateKey(
    { name: "ECDSA", namedCurve: "P-256" },
    true,
    ["sign", "verify"],
  );

  // Minimal DER helpers to build a real CA -> leaf X.509 v3 chain
  const tlv = (tag, body) => {
    const len = body.length;
    const hdr =
      len < 0x80
        ? [tag, len]
        : len <= 0xff
          ? [tag, 0x81, len]
          : [tag, 0x82, (len >> 8) & 0xff, len & 0xff];
    const out = new Uint8Array(hdr.length + len);
    out.set(hdr, 0);
    out.set(body, hdr.length);
    return out;
  };
  const concat = (...arrs) => {
    const total = arrs.reduce((s, a) => s + a.length, 0);
    const out = new Uint8Array(total);
    let off = 0;
    for (const a of arrs) {
      out.set(a, off);
      off += a.length;
    }
    return out;
  };
  const seq = (...items) => tlv(0x30, concat(...items));
  const set = (...items) => tlv(0x31, concat(...items));
  const oid = (bytes) => tlv(0x06, new Uint8Array(bytes));
  const bitStr = (bytes) => tlv(0x03, concat(new Uint8Array([0]), bytes));
  const enc = new TextEncoder();
  const name = (cn) => seq(set(seq(oid([0x55, 0x04, 0x03]), tlv(0x0c, enc.encode(cn)))));
  const sigAlg = seq(oid([0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02]));
  const validity = seq(
    tlv(0x17, enc.encode("250101000000Z")),
    tlv(0x17, enc.encode("350101000000Z")),
  );

  async function issueCert(serial, issuerCn, subjectCn, subjectPubKey, issuerPrivKey, isCa) {
    const spkiDer = new Uint8Array(await subtle.exportKey("spki", subjectPubKey));
    const bcVal = isCa ? seq(tlv(0x01, new Uint8Array([0xff]))) : seq();
    const bc = seq(oid([0x55, 0x1d, 0x13]), tlv(0x01, new Uint8Array([0xff])), tlv(0x04, bcVal));
    const kuBits = isCa ? new Uint8Array([0x01, 0x06]) : new Uint8Array([0x06, 0xc0]);
    const ku = seq(
      oid([0x55, 0x1d, 0x0f]),
      tlv(0x01, new Uint8Array([0xff])),
      tlv(0x04, tlv(0x03, kuBits)),
    );
    const tbs = seq(
      tlv(0xa0, tlv(0x02, new Uint8Array([0x02]))),
      tlv(0x02, new Uint8Array([serial])),
      sigAlg,
      name(issuerCn),
      validity,
      name(subjectCn),
      spkiDer,
      tlv(0xa3, seq(bc, ku)),
    );
    const rawSig = new Uint8Array(
      await subtle.sign({ name: "ECDSA", hash: { name: "SHA-256" } }, issuerPrivKey, tbs),
    );
    const derSig = await pdfMod.ecdsaP1363ToDer(rawSig, opts);
    return seq(tbs, sigAlg, bitStr(derSig));
  }

  const caCertDer = await issueCert(
    1,
    "Sorane Wasm WebCrypto Root CA",
    "Sorane Wasm WebCrypto Root CA",
    caKp.publicKey,
    caKp.privateKey,
    true,
  );
  const leafCertDer = await issueCert(
    2,
    "Sorane Wasm WebCrypto Root CA",
    "Sorane Wasm WebCrypto Signer",
    leafKp.publicKey,
    caKp.privateKey,
    false,
  );

  const signedPdf = await pdfMod.signPdfPadesWebCrypto(
    samplePdf,
    {
      privateKey: leafKp.privateKey,
      signerCertDer: leafCertDer,
      signOptions: {
        signer_name: "Node WebCrypto Signer",
        reason: "CI Wasm PAdES Test",
        signing_time_unix_seconds: 1767225600,
        visible_signature: {
          page_number: 1,
          rect: [10, 10, 180, 45],
          title: "WebCrypto Signed",
        },
      },
    },
    opts,
  );

  const verified = await pdfMod.verifyPdfSignatures(signedPdf, {
    ...opts,
    trust: {
      trustAnchors: [caCertDer],
      verificationTimeUnixSeconds: 1767225600,
      requireRevocation: false,
    },
  });
  assert.equal(verified.length, 1);
  assert.equal(verified[0].check.status, "match");
  assert.equal(verified[0].signer_trust, "path_validated");

  const signedSvg = await pdfMod.renderPdfPageSvg(signedPdf, 1, opts);
  assert.ok(signedSvg.includes("WebCrypto Signed"));

  // DSS + DocTimeStamp preparation check
  const ltPdf = await pdfMod.appendPdfDss(signedPdf, { certs: [leafCertDer, caCertDer] }, opts);
  const tsHandle = await pdfMod.preparePdfDocTimestamp(ltPdf, {}, opts);
  const reqDer = tsHandle.timestampReqDer("sha256");
  assert.equal(reqDer[0], 0x30);
  tsHandle.free();
}

console.log(`[@sorane/pdf ${variant}] all Wasm checks passed!`);
