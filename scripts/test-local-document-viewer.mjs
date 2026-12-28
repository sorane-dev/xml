// SPDX-License-Identifier: MIT OR Apache-2.0

import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import { resolve } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { parseArgs } from "node:util";
import { crc32 } from "node:zlib";
import { chromium, expect, firefox, webkit } from "@playwright/test";

const { values, positionals } = parseArgs({
  allowPositionals: true,
  options: {
    browser: { type: "string", default: "chromium" },
    webmcp: { type: "boolean", default: false },
  },
});
const engines = { chromium, firefox, webkit };
assert.ok(Object.hasOwn(engines, values.browser), "Choose chromium, firefox or webkit");
assert.ok(positionals.length <= 1, "Expected at most one viewer path");
const webMcp = values.webmcp;
const target = positionals[0] ?? (webMcp ? "target/viewer-tools.html" : "target/viewer.html");
const hosted = /^https?:/.test(target);
const viewer = hosted ? new URL(target) : pathToFileURL(resolve(target));
const fixtures = new URL("../crates/sorane-xml/tests/signature-fixtures/", import.meta.url);
const fixture = (path) => fileURLToPath(new URL(path, fixtures));

function storedZip(entries) {
  const localRecords = [];
  const directory = [];
  let offset = 0;
  for (const [path, body] of entries) {
    const name = Buffer.from(path);
    const checksum = crc32(body);
    const local = Buffer.alloc(30);
    local.writeUInt32LE(0x04034b50, 0);
    local.writeUInt16LE(20, 4);
    local.writeUInt16LE(0x0800, 6);
    local.writeUInt32LE(checksum, 14);
    local.writeUInt32LE(body.length, 18);
    local.writeUInt32LE(body.length, 22);
    local.writeUInt16LE(name.length, 26);

    const entry = Buffer.alloc(46);
    entry.writeUInt32LE(0x02014b50, 0);
    entry.writeUInt16LE(20, 4);
    local.copy(entry, 6, 4, 30);
    entry.writeUInt32LE(offset, 42);
    offset += local.length + name.length + body.length;
    localRecords.push(local, name, body);
    directory.push(entry, name);
  }
  const directoryBytes = Buffer.concat(directory);
  const footer = Buffer.alloc(22);
  footer.writeUInt32LE(0x06054b50, 0);
  footer.writeUInt16LE(entries.length, 8);
  footer.writeUInt16LE(entries.length, 10);
  footer.writeUInt32LE(directoryBytes.length, 12);
  footer.writeUInt32LE(offset, 16);
  return Buffer.concat([...localRecords, directoryBytes, footer]);
}

const launchOptions =
  values.browser === "chromium" && process.env.PLAYWRIGHT_CHROMIUM_EXECUTABLE_PATH
    ? { executablePath: process.env.PLAYWRIGHT_CHROMIUM_EXECUTABLE_PATH }
    : {};
const browser = await engines[values.browser].launch(launchOptions);
try {
  const context = await browser.newContext({ offline: !hosted, timezoneId: "UTC" });
  const requests = [];
  context.on("request", (request) => requests.push(request.url()));
  const page = await context.newPage();
  const errors = [];
  page.on("pageerror", (error) => errors.push(error.message));
  page.on("console", (message) => {
    if (message.type() === "error") errors.push(message.text());
  });
  const response = await page.goto(viewer.href);
  if (hosted) {
    assert.ok(response?.ok(), `Viewer returned HTTP ${response?.status()}`);
    requests.length = 0;
    await context.setOffline(true);
  }
  await expect(page).toHaveTitle("公文書ビューア");
  await expect(page.locator("#preview-frame")).toHaveAttribute("sandbox", "allow-same-origin allow-modals");
  const hasTools = () => page.evaluate(() => "soraneViewerTools" in globalThis);
  assert.equal(await hasTools(), webMcp);
  await expect(page.locator("form[toolname]")).toHaveCount(webMcp ? 1 : 0);
  const favicon = page.locator('link[rel="icon"]');
  await expect(favicon).toHaveAttribute("type", "image/svg+xml");
  await expect(favicon).toHaveAttribute("href", /^data:image\/svg\+xml,/);
  const dadsTheme = await page.evaluate(() => {
    const rootStyle = getComputedStyle(globalThis.document.documentElement);
    const openBtn = globalThis.document.querySelector(".file-button");
    return {
      key900: rootStyle.getPropertyValue("--color-key-900").trim().toLowerCase(),
      openBg: openBtn ? getComputedStyle(openBtn).backgroundColor : "",
    };
  });
  assert.equal(dadsTheme.key900, "#0017c1", `expected DADS --color-key-900 token, got ${dadsTheme.key900}`);
  assert.equal(dadsTheme.openBg, "rgb(0, 23, 193)", `expected DADS primary solid-fill open button, got ${dadsTheme.openBg}`);
  await expect(page.locator("#pdf-open")).toHaveCount(0);
  await expect(page.locator("#save-pdf")).toHaveCount(0);
  await expect(page.locator("#print-document")).toBeHidden();
  await expect(page.locator("#download-original-pdf")).toBeHidden();
  const detailsBtn = page.locator("#toggle-details");
  const detailsLabel = page.locator("#toggle-details-label");
  const detailsIcon = page.locator("#toggle-details-icon");
  const assertDetailsState = async (status, label, expectedBg) => {
    if (status) {
      await expect(detailsBtn).toHaveAttribute("data-status", status);
      await expect(detailsIcon).toBeVisible();
    } else {
      await expect(detailsBtn).not.toHaveAttribute("data-status", /.+/);
      await expect(detailsIcon).toBeHidden();
    }
    await expect(detailsLabel).toHaveText(label);
    if (expectedBg) {
      await expect(detailsBtn).toHaveCSS("background-color", expectedBg);
    }
  };
  await assertDetailsState("", "詳細");
  await expect(page.locator("#report-heading")).toHaveText("詳細");
  const initialDetailsBox = await detailsBtn.boundingBox();
  const initialRightEdge = initialDetailsBox.x + initialDetailsBox.width;
  const input = page.locator("#document-file");
  const report = page.locator("#report");
  const document = page.frameLocator("#preview-frame").locator("body");
  const done = () => expect(page.locator("#status")).toHaveText("処理が完了しました。");

  await input.setInputFiles(fixture("timestamp/signed.xml"));
  await done();
  await assertDetailsState("warn", "問題点の表示", "rgb(255, 212, 61)");
  await expect(page.locator("#print-document")).toBeVisible();
  await expect(page.locator("#download-original-pdf")).toBeHidden();
  const detailsBtnBox = await detailsBtn.boundingBox();
  const printBtnBox = await page.locator("#print-document").boundingBox();
  assert.ok(printBtnBox.x + printBtnBox.width <= detailsBtnBox.x, "expected print button to the left of 詳細");
  assert.ok(
    Math.abs((detailsBtnBox.x + detailsBtnBox.width) - initialRightEdge) <= 1,
    `expected 詳細 right edge not to shift: initial=${initialRightEdge} after=${detailsBtnBox.x + detailsBtnBox.width}`,
  );
  const printedXml = await page.evaluate(() => {
    const frame = globalThis.document.getElementById("preview-frame");
    let called = false;
    frame.contentWindow.print = () => { called = true; };
    globalThis.document.getElementById("print-document").click();
    return called;
  });
  assert.equal(printedXml, true, "expected #print-document to invoke iframe contentWindow.print()");
  await expect(page.locator("#details-panel")).toBeHidden();
  await expect(page.getByText("文書プレビュー", { exact: true })).toHaveCount(0);
  const canvas = await page.locator("#preview-frame").boundingBox();
  const viewport = page.viewportSize();
  assert.equal(canvas.width, viewport.width);
  assert.ok(canvas.height >= viewport.height - 60);
  await page.locator("#toggle-details").click();
  await expect(page.locator("#details-panel")).toBeVisible();
  assert.ok((await page.locator("#preview-frame").boundingBox()).width < canvas.width);
  const identity = report.locator(".cert-details").filter({
    has: page.getByText("証明書の属性（署名者） · Synthetic signer", { exact: true }),
  });
  await expect(identity.locator("dl")).toBeHidden();
  await identity.locator("summary").click();
  await expect(identity).toContainText("Synthetic signature root");
  await expect(identity).toContainText("digitalSignature");
  await page.locator("#document-information summary").click();
  await expect(page.locator("#metadata")).toContainText("signed.xml");
  await page.locator("#close-details").click();
  await expect(page.locator("#details-panel")).toBeHidden();
  assert.equal((await page.locator("#preview-frame").boundingBox()).width, viewport.width);
  await page.locator("#toggle-details").click();
  await expect(report).toContainText("信頼未確定");
  await expect(document).toContainText("Synthetic timestamped document");
  await expect(report).toContainText("文書のセキュリティ監査");
  await expect(document).not.toContainText("未検証");
  await expect(document).not.toContainText("XML署名なし");

  await expect(report).toContainText("署名者の信頼設定　公文書（GPKI・日本政府ルートCA・LGPKI）");
  await expect(report).toContainText("判定保留");
  const presetDownload = page.waitForEvent("download");
  await page.locator("#export-report").click();
  const presetOutput = JSON.parse(await readFile(await (await presetDownload).path(), "utf8"));
  assert.equal(presetOutput.trust_anchor_preset.id, "jp-public-documents");
  assert.equal(presetOutput.trust_anchor_preset.anchors.length, 5);
  assert.equal(presetOutput.trust_anchor_preset.intermediates.length, 2);
  assert.equal(presetOutput.report[0].certificate_path.status, "indeterminate");
  assert.equal(presetOutput.report[0].certificate_path.revocation, "not_checked");

  const settings = page.locator("#trust-settings > summary");
  await settings.click();
  await page.locator("#use-preset-jp-moj-crca").check();
  await done();
  await expect(report).toContainText("商業登記電子証明書（法務省 電子認証登記所）");
  await page.locator("#use-preset-jp-jpki-sign").check();
  await done();
  await expect(report).toContainText("マイナンバーカード署名用（JPKI）");
  await page.locator("#use-preset-jp-moj-crca").uncheck();
  await page.locator("#use-preset-jp-jpki-sign").uncheck();
  await page.locator("#use-public-trust").uncheck();
  await done();
  await expect(report).toContainText("未評価");
  await assertDetailsState("warn", "問題点の表示");
  const cert = await readFile(fixture("timestamp/root.der"));
  const root = {
    name: "root.pem",
    mimeType: "application/x-pem-file",
    buffer: Buffer.from(`-----BEGIN CERTIFICATE-----\n${cert.toString("base64")}\n-----END CERTIFICATE-----\n`),
  };
  const time = Number((await readFile(fixture("timestamp/timestamp-time.txt"), "utf8")).trim());
  const signerInputs = page.locator("#signer-inputs input[type=file]");
  await signerInputs.nth(0).setInputFiles(root);
  await signerInputs.nth(2).setInputFiles(fixture("timestamp/root.crl"));

  // Within signer certificate validity, unconfigured TSA keeps an otherwise valid signature green (ok).
  await page.locator("#verification-time").fill(new Date((time - 36 * 3600) * 1000).toISOString().slice(0, 19));
  await page.locator("#verify").click();
  await done();
  await expect(report).toContainText("パス検証済み");
  await expect(report).toContainText("信頼未確定");
  await assertDetailsState("ok", "詳細", "rgb(17, 90, 54)");

  // After signer certificate expiry without trusted TSA, signature validation turns red (bad).
  await page.locator("#verification-time").fill(new Date(time * 1000).toISOString().slice(0, 19));
  await page.locator("#verify").click();
  await done();
  await expect(report).toContainText("信頼できず");
  await assertDetailsState("bad", "問題点の表示");

  // Supplying the TSA anchor & CRL restores historical validation and turns the button green (ok).
  const tsaInputs = page.locator("#tsa-inputs input[type=file]");
  await tsaInputs.nth(0).setInputFiles(root);
  await tsaInputs.nth(2).setInputFiles(fixture("timestamp/root.crl"));
  await page.locator("#verify").click();
  await done();
  await expect(report).toContainText("時刻を確認済み");
  await expect(report).toContainText("パス検証済み");
  await assertDetailsState("ok", "詳細", "rgb(17, 90, 54)");

  const downloadPromise = page.waitForEvent("download");
  await page.locator("#export-report").click();
  const download = await downloadPromise;
  const output = JSON.parse(await readFile(await download.path(), "utf8"));
  assert.equal(output.report[0].historical_certificate_path.revocation, "good");
  assert.equal(output.report[0].embedded_certificates[0].identity.issuer_cn, "Synthetic signature root");
  assert.equal(output.trust_anchor_preset, undefined);

  const pdf = await readFile(fixture("timestamp/signed.pdf"));
  await input.setInputFiles(fixture("timestamp/signed.pdf"));
  await done();
  await expect(report).toContainText("現在のPDF改訂");
  await expect(report).toContainText("パス検証済み");
  await assertDetailsState("ok", "詳細");
  await expect(page.locator("#pdf-open")).toHaveCount(0);
  await expect(page.locator("#save-pdf")).toHaveCount(0);
  await expect(page.locator("#print-document")).toBeVisible();
  const pdfDetailsBox = await detailsBtn.boundingBox();
  const pdfPrintBox = await page.locator("#print-document").boundingBox();
  assert.ok(pdfPrintBox.x + pdfPrintBox.width <= pdfDetailsBox.x, "expected print button to the left of 詳細");
  assert.ok(
    Math.abs((pdfDetailsBox.x + pdfDetailsBox.width) - initialRightEdge) <= 1,
    `expected 詳細 right edge not to shift on PDF: initial=${initialRightEdge} after=${pdfDetailsBox.x + pdfDetailsBox.width}`,
  );
  await expect(page.locator("#preview-frame")).toBeVisible();
  await page.waitForFunction(() => {
    const doc = globalThis.document.getElementById("preview-frame")?.contentDocument;
    return Boolean(doc?.querySelector("svg"));
  });
  await page.locator("#cdr-ai-tools > summary").click();
  await expect(page.locator("#download-original-pdf")).toBeVisible();
  await expect(page.locator("#download-original-pdf")).toHaveAttribute("download", "signed.pdf");
  const pdfDownloadPromise = page.waitForEvent("download");
  await page.locator("#download-original-pdf").click();
  const pdfDownload = await pdfDownloadPromise;
  assert.equal(pdfDownload.suggestedFilename(), "signed.pdf");
  assert.deepEqual(await readFile(await pdfDownload.path()), pdf);
  await page.locator("#cdr-ai-tools > summary").click();
  await page.setViewportSize({ width: 320, height: 568 });
  for (const selector of ["#print-document", "#toggle-details"]) {
    await expect(page.locator(selector)).toBeInViewport({ ratio: 0.99 });
  }
  await page.setViewportSize(viewport);

  await input.setInputFiles({
    name: "updated.pdf", mimeType: "application/pdf",
    buffer: Buffer.concat([pdf, await readFile(fixture("timestamp/signed-pdf-increment.bin"))]),
  });
  await done();
  await expect(report).toContainText("過去の改訂");
  await expect(report).toContainText("文書タイムスタンプ");
  await assertDetailsState("warn", "問題点の表示");

  for (const input of await page.locator(".trust-grid input[type=file]").all()) {
    await input.setInputFiles([]);
  }
  await settings.click();
  await input.setInputFiles({
    name: "application.zip", mimeType: "application/zip",
    buffer: storedZip([
      ["kousei.xml", await readFile(fixture("egov-configuration.xml"))],
      ["application.xml", Buffer.from("<Application>Example</Application>\r\n")],
      ["添付.txt", Buffer.from("Attachment\r\n")],
      ["unsigned.txt", Buffer.from("Unsigned")],
    ]),
  });
  await done();
  await assertDetailsState("warn", "問題点の表示");
  await expect(report).toContainText("署名との照合が一致したファイル（2）");
  await expect(report).toContainText("添付.txt");
  await page.locator("#preview-select").selectOption({ label: "kousei.xml" });
  await expect(document).toContainText("合成申請");
  await page.locator("#preview-select").selectOption({ label: "添付.txt" });
  await expect(document.locator("pre")).toContainText("Attachment");
  await page.locator("#preview-select").selectOption({ label: "application.xml" });
  await expect(document).toContainText("Example");

  // ZIP-attached PDF renders inline via Pure-Rust SVG without browser PDF plugin or toolbar PDF buttons.
  await input.setInputFiles({
    name: "with-pdf.zip", mimeType: "application/zip",
    buffer: storedZip([
      ["notice.xml", Buffer.from("<Notice>ZipWithPdf</Notice>")],
      ["attachments/signed.pdf", pdf],
    ]),
  });
  await done();
  await expect(document).toContainText("ZipWithPdf");
  await page.locator("#preview-select").selectOption({ label: "attachments/signed.pdf" });
  await expect(page.locator("#pdf-frame")).toBeHidden();
  await expect(page.locator("#preview-frame")).toBeVisible();
  await expect(page.locator("#print-document")).toBeVisible();
  await page.waitForFunction(() => {
    const doc = globalThis.document.getElementById("preview-frame")?.contentDocument;
    return Boolean(doc?.querySelector("svg"));
  });
  await expect(page.locator("#download-original-pdf")).toHaveAttribute("download", "signed.pdf");

  await input.setInputFiles({
    name: "issued.zip", mimeType: "application/zip",
    buffer: storedZip([
      ["delivery.zip", storedZip([
        ["documents/cover.xml", await readFile(fixture("egov-issued-cover.xml"))],
        ["documents/添付.txt", Buffer.from("Different attachment")],
      ])],
    ]),
  });
  await done();
  await assertDetailsState("bad", "問題点の表示");
  await page.locator("#close-details").click();
  await assertDetailsState("bad", "問題点の表示", "rgb(236, 0, 0)");
  await page.locator("#toggle-details").click();
  await expect(report).toContainText("delivery/documents/cover.xml · 鑑XMLの署名");
  await expect(report).toContainText("不一致");
  await expect(report).toContainText("署名との照合が一致したファイル（0）");
  await expect(document).toContainText("合成した鑑XML");

  // A different document must replace both the signature result and the preview.
  const xml = await readFile(fixture("timestamp/signed.xml"), "utf8");
  await input.setInputFiles({
    name: "changed.xml", mimeType: "text/xml",
    buffer: Buffer.from(xml.replace("Synthetic timestamped document", "Changed document")),
  });
  await done();
  await assertDetailsState("bad", "問題点の表示");
  await expect(report).toContainText("不一致");
  await expect(document).toContainText("Changed document");

  const realworld = new URL("../crates/sorane-xml/tests/realworld-fixtures/", import.meta.url);
  const realworldPath = (name) => fileURLToPath(new URL(name, realworld));

  await input.setInputFiles(realworldPath("gsi_fgd_buildings.gml"));
  await done();
  await assertDetailsState("", "詳細");
  await expect(document).toContainText("基盤地図情報");
  await expect(document.locator("svg").first()).toBeVisible();

  await input.setInputFiles(realworldPath("jlandxml_road.landxml"));
  await done();
  await assertDetailsState("", "詳細");
  await expect(document).toContainText("国道サンプルバイパスICT土工");
  await expect(document.locator("svg").first()).toBeVisible();

  await input.setInputFiles(realworldPath("kml_shelter.kml"));
  await done();
  await assertDetailsState("", "詳細");
  await expect(document).toContainText("防災避難所");
  await expect(document.locator("svg").first()).toBeVisible();

  const fgdGml = await readFile(realworldPath("gsi_fgd_buildings.gml"), "utf8");
  const largeFgd = fgdGml.replace("</Dataset>", `<!-- ${"x".repeat(4 * 1024 * 1024 + 65536)} --></Dataset>`);
  await input.setInputFiles({
    name: "large-fgd.gml",
    mimeType: "application/xml",
    buffer: Buffer.from(largeFgd),
  });
  await done();
  await assertDetailsState("", "詳細");
  await expect(document.locator("svg").first()).toBeVisible();

  // Multi-file selection (XML + XSL together, matching e-Gov official viewer workflow without server upload).
  await input.setInputFiles([
    {
      name: "multi-form.xml",
      mimeType: "application/xml",
      buffer: Buffer.from('<?xml version="1.0" encoding="UTF-8"?><?xml-stylesheet type="text/xsl" href="multi-form.xsl"?><Doc><Title>複数ファイル同時選択テスト</Title></Doc>'),
    },
    {
      name: "multi-form.xsl",
      mimeType: "application/xml",
      buffer: Buffer.from('<?xml version="1.0" encoding="UTF-8"?><xsl:stylesheet version="1.0" xmlns:xsl="http://www.w3.org/1999/XSL/Transform"><xsl:output method="html"/><xsl:template match="/"><html><body><table style="width:1200px"><tr><td><xsl:value-of select="/Doc/Title"/></td></tr></table></body></html></xsl:template></xsl:stylesheet>'),
    },
  ]);
  await done();
  await expect(document).toContainText("複数ファイル同時選択テスト");
  await expect(page.locator("a.skip-link")).toHaveAttribute("href", "#drop-zone");
  await expect(page.locator("#preview-frame")).toHaveAttribute("data-print-orientation", "landscape");
  const autoScale = Number(await page.locator("#preview-frame").getAttribute("data-print-scale"));
  assert.ok(autoScale > 0 && autoScale < 1, `expected landscape auto-fit scale < 1 for 1200px table, got ${autoScale}`);

  await input.setInputFiles({
    name: "xslt-font-check.zip",
    mimeType: "application/zip",
    buffer: storedZip([
      [
        "form.xml",
        Buffer.from('<?xml version="1.0" encoding="UTF-8"?><?xml-stylesheet type="text/xsl" href="form.xsl"?><Doc><Title>様式フォント検証</Title></Doc>'),
      ],
      [
        "form.xsl",
        Buffer.from('<?xml version="1.0" encoding="UTF-8"?><xsl:stylesheet version="1.0" xmlns:xsl="http://www.w3.org/1999/XSL/Transform"><xsl:output method="html"/><xsl:template match="/"><html><head><style>body{font-family:"MS PGothic",sans-serif;}</style></head><body><h1><xsl:value-of select="/Doc/Title"/></h1></body></html></xsl:template></xsl:stylesheet>'),
      ],
    ]),
  });
  await done();
  await assertDetailsState("", "詳細");
  await expect(document).toContainText("様式フォント検証");
  let srcdoc = await page.locator("#preview-frame").getAttribute("srcdoc");
  assert.ok(!srcdoc?.includes("BIZ UDPGothic"), "expected original XSLT font by default");

  await page.locator("#display-settings > summary").click();
  await page.locator("#override-xslt-fonts").check();
  srcdoc = await page.locator("#preview-frame").getAttribute("srcdoc");
  assert.ok(srcdoc?.includes("BIZ UDPGothic"), "expected XSLT outline font override when checked");
  await expect(document).toContainText("様式フォント検証");

  await page.locator("#override-xslt-fonts").uncheck();
  srcdoc = await page.locator("#preview-frame").getAttribute("srcdoc");
  assert.ok(!srcdoc?.includes("BIZ UDPGothic"), "expected original XSLT font when unchecked");
  await page.locator("#preview-zoom").selectOption("130");
  srcdoc = await page.locator("#preview-frame").getAttribute("srcdoc");
  assert.ok(srcdoc?.includes("zoom: 1.3"), "expected zoom: 1.3 in preview srcdoc");
  await page.locator("#print-layout").selectOption("a4-portrait");
  await expect(page.locator("#preview-frame")).toHaveAttribute("data-print-orientation", "portrait");
  await page.locator("#print-layout").selectOption("original");
  await expect(page.locator("#preview-frame")).toHaveAttribute("data-print-orientation", "original");
  await page.locator("#print-layout").selectOption("auto-a4");

  await page.locator("#preview-zoom").selectOption("100");
  await input.setInputFiles({
    name: "package-links-and-wrap.zip",
    mimeType: "application/zip",
    buffer: storedZip([
      [
        "cover.xml",
        Buffer.from('<?xml version="1.0" encoding="UTF-8"?><?xml-stylesheet type="text/xsl" href="cover.xsl"?><Doc><Title>鑑</Title></Doc>'),
      ],
      [
        "cover.xsl",
        Buffer.from('<?xml version="1.0" encoding="UTF-8"?><xsl:stylesheet version="1.0" xmlns:xsl="http://www.w3.org/1999/XSL/Transform"><xsl:output method="html"/><xsl:template match="/"><html><body><a id="pkg-link" href="notice.xml" target="_blank">通知書を開く</a><a id="ext-link" href="https://example.invalid/info">外部案内</a></body></html></xsl:template></xsl:stylesheet>'),
      ],
      [
        "notice.xml",
        Buffer.from(`<?xml version="1.0" encoding="UTF-8"?><?xml-stylesheet type="text/xsl" href="notice.xsl"?><Notice><Body>${"折り返し表示確認".repeat(20)}</Body></Notice>`),
      ],
      [
        "notice.xsl",
        Buffer.from('<?xml version="1.0" encoding="UTF-8"?><xsl:stylesheet version="1.0" xmlns:xsl="http://www.w3.org/1999/XSL/Transform"><xsl:output method="html"/><xsl:template match="/"><html><head><style>table{table-layout:fixed;width:250px;}pre.oshirase{word-wrap:break-word;overflow-wrap:break-word;line-break:anywhere;}</style></head><body><table><tr><td><pre class="oshirase"><xsl:value-of select="/Notice/Body"/></pre></td></tr></table></body></html></xsl:template></xsl:stylesheet>'),
      ],
    ]),
  });
  await done();
  await page.locator("#preview-select").selectOption({ label: "cover.xml" });
  // Inspect links from the parent so the test does not inject event helpers
  // into a document whose sandbox intentionally disallows scripts.
  const previewFrame = page.locator("#preview-frame");
  const focusPreviewLink = async (id, popup = null) => {
    await expect.poll(() => previewFrame.evaluate((frame, id) => {
      const doc = frame.contentDocument;
      if (doc?.readyState !== "complete") return null;
      const link = doc.getElementById(id);
      if (!link) return null;
      link.focus();
      return [doc.activeElement === link, link.getAttribute("aria-haspopup"), link.getAttribute("href")];
    }, id)).toEqual([true, popup, "#"]);
  };
  await focusPreviewLink("ext-link", "dialog");
  await page.keyboard.press("Enter");
  const confirmLink = page.getByRole("dialog", { name: "外部サイトを開きますか？" });
  await expect(confirmLink).toBeVisible();
  await expect(page.locator("#external-link-url")).toHaveText("https://example.invalid/info");
  await expect(page.locator("#external-link-open")).toHaveAttribute("href", "https://example.invalid/info");
  await expect(page.locator("#external-link-open")).toHaveAttribute("rel", "noopener noreferrer");
  await expect(page.locator("#external-link-cancel")).toBeFocused();
  assert.equal(context.pages().length, 1);
  await page.setViewportSize({ width: 320, height: 568 });
  for (const selector of ["#external-link-url", "#external-link-cancel", "#external-link-open"]) {
    await expect(page.locator(selector)).toBeInViewport({ ratio: 0.99 });
  }
  await page.setViewportSize(viewport);
  await page.locator("#external-link-cancel").click();
  await expect(confirmLink).toBeHidden();
  await expect(page.locator("#external-link-open")).not.toHaveAttribute("href");
  await expect(page.locator("#external-link-url")).toBeEmpty();
  await focusPreviewLink("ext-link", "dialog");
  await page.keyboard.press("Enter");
  await expect(confirmLink).toBeVisible();
  await page.keyboard.press("Escape");
  await expect(confirmLink).toBeHidden();
  await expect(page.locator("#external-link-open")).not.toHaveAttribute("href");
  assert.deepEqual(requests.filter((url) => /^https?:/.test(url)), []);

  await focusPreviewLink("pkg-link");
  await page.keyboard.press("Enter");
  await expect(page.locator("#preview-select")).toHaveValue("1");
  const wrapMetrics = await document.locator("pre.oshirase").evaluate((el) => ({
    scrollWidth: el.scrollWidth,
    clientWidth: el.clientWidth,
    whiteSpace: getComputedStyle(el).whiteSpace,
  }));
  assert.equal(wrapMetrics.whiteSpace, "break-spaces");
  assert.ok(wrapMetrics.scrollWidth <= wrapMetrics.clientWidth, `expected wrapped pre, got ${JSON.stringify(wrapMetrics)}`);
  const printedZip = await page.evaluate(() => {
    const frame = globalThis.document.getElementById("preview-frame");
    let called = false;
    frame.contentWindow.print = () => { called = true; };
    globalThis.document.getElementById("print-document").click();
    return called;
  });
  assert.equal(printedZip, true, "expected #print-document to invoke iframe contentWindow.print() for ZIP");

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
  const ensureDetailsOpen = async (selector) => {
    const loc = page.locator(selector);
    if (!(await loc.evaluate((el) => el.open))) {
      await page.locator(`${selector} > summary`).click();
    }
  };
  const validMyNumber = makeValidMyNumber("12345678901");
  const baseXml = `<?xml version="1.0" encoding="UTF-8"?><Notice><Name>渡邊\u{E0101}</Name><MyNumber>${validMyNumber}</MyNumber><Email>taro@example.go.jp</Email><Amount>10000</Amount></Notice>`;
  const revisedXml = `<?xml version="1.0" encoding="UTF-8"?><Notice><Name>渡邊\u{E0101}</Name><MyNumber>${validMyNumber}</MyNumber><Email>taro@example.go.jp</Email><Amount>20000</Amount><Note>改定追記</Note></Notice>`;

  await input.setInputFiles({
    name: "pii-ivs-diff.xml",
    mimeType: "application/xml",
    buffer: Buffer.from(baseXml, "utf8"),
  });
  await done();
  if (await page.locator("#details-panel").isHidden()) {
    await detailsBtn.click();
  }
  await expect(page.locator("#details-panel")).toBeVisible();

  await ensureDetailsOpen("#display-settings");
  await page.locator("#redact-pii-preview").check();
  await expect(document).toContainText("████████████");
  await expect(document).not.toContainText(validMyNumber);
  await page.locator("#redact-pii-preview").uncheck();
  await expect(document).toContainText(validMyNumber);

  await page.locator("#unify-bunsen-font").check();
  await expect(page.locator("#preview-frame")).toHaveAttribute(
    "srcdoc",
    /sorane-unified-font[\s\S]*Bunsen Mincho/,
  );
  await page.locator("#unify-bunsen-font").uncheck();

  await ensureDetailsOpen("#document-information");
  await expect(page.locator("#metadata")).toContainText("行政事務標準文字 / IVS");

  await ensureDetailsOpen("#diff-tools");
  await page.locator("#diff-target-file").setInputFiles({
    name: "pii-ivs-diff-v2.xml",
    mimeType: "application/xml",
    buffer: Buffer.from(revisedXml, "utf8"),
  });
  await page.locator("#run-diff").click();
  const diffResult = page.locator("#diff-result");
  await expect(diffResult.locator(".diff-table")).toBeVisible();
  await expect(diffResult).toContainText("10000");
  await expect(diffResult).toContainText("20000");
  await expect(diffResult).toContainText("改定追記");
  await expect(page.locator("#download-diff-json")).toBeVisible();
  await expect(page.locator("#download-diff-md")).toBeVisible();

  await ensureDetailsOpen("#trust-settings");
  await page.locator("#export-ltv-request").click();
  await expect(page.locator("#download-ltv-request")).toBeVisible();
  const ltvDownloadPromise = page.waitForEvent("download");
  await page.locator("#download-ltv-request").click();
  const ltvDownload = await ltvDownloadPromise;
  const ltvRaw = await readFile(await ltvDownload.path(), "utf8");
  const ltvJson = JSON.parse(ltvRaw);
  assert.match(ltvJson.document_sha256, /^[0-9a-f]{64}$/);
  assert.ok(typeof ltvJson.document_tsq_der_base64 === "string" && ltvJson.document_tsq_der_base64.length > 0);
  assert.ok(!ltvRaw.includes(validMyNumber), "LTV request must not contain My Number plaintext");
  assert.ok(!ltvRaw.includes("渡邊"), "LTV request must not contain document plaintext");

  await ensureDetailsOpen("#cdr-ai-tools");
  await page.locator("#run-disarm").click();
  await expect(page.locator("#download-disarm-json")).toBeVisible();
  await expect(page.locator("#download-disarmed")).toBeVisible();
  assert.equal(await hasTools(), webMcp);
  if (webMcp) {
    const webMcpMd = await page.evaluate(() =>
      globalThis.soraneViewerTools.invokeTool("get_document_markdown", { redact_pii: "pseudonymize" }),
    );
    assert.equal(webMcpMd.ok, true);
    assert.equal(webMcpMd.trusted_metadata.pii_redacted, "pseudonymize");
    assert.ok(webMcpMd.untrusted_content.includes("[MYNUMBER_1]"));
    assert.ok(!webMcpMd.untrusted_content.includes(validMyNumber));

    const webMcpFont = await page.evaluate(() =>
      globalThis.soraneViewerTools.invokeTool("get_font_coverage"),
    );
    assert.equal(webMcpFont.ok, true);
    assert.ok(webMcpFont.total_chars > 0);
    assert.ok(Array.isArray(webMcpFont.unique_variation_sequences) && webMcpFont.unique_variation_sequences.length >= 1);
  }

  // 1-click built-in sample demos from fresh empty state (jma-disaster, moj-map & law-diff)
  await page.reload();
  await page.waitForSelector('#sample-demos [data-sample-id="jma-disaster"]');
  await page.click('#sample-demos [data-sample-id="jma-disaster"]');
  await page.waitForFunction(() => document.getElementById("file-name")?.textContent === "jma-20261227-vxse53.xml");
  await page.waitForFunction(() => {
    const text = document.getElementById("preview-frame")?.contentDocument?.body?.textContent ?? "";
    return text.includes("震源・震度に関する情報") && text.includes("岩手県内陸南部");
  });

  await page.reload();
  await page.waitForSelector('#sample-demos [data-sample-id="moj-map"]');
  await page.click('#sample-demos [data-sample-id="moj-map"]');
  await page.waitForFunction(() => document.getElementById("file-name")?.textContent === "13101-0100-6-kioicho1.xml");
  await page.waitForFunction(() => {
    const text = document.getElementById("preview-frame")?.contentDocument?.body?.textContent ?? "";
    return text.includes("紀尾井町");
  });

  await page.reload();
  await page.waitForSelector('#sample-demos [data-sample-id="plateau-kioicho"]');
  await page.click('#sample-demos [data-sample-id="plateau-kioicho"]');
  await page.waitForFunction(() => document.getElementById("file-name")?.textContent === "53394518-kioicho-plateau-excerpt.gml");
  await page.waitForFunction(() => {
    const panel = document.getElementById("plateau-3d-panel");
    const stats = document.getElementById("plateau-3d-stats")?.textContent ?? "";
    return panel && !panel.hidden && stats.includes("14棟") && stats.includes("LOD2:");
  });
  await page.click("#plateau-mode-2d");
  await page.waitForFunction(() => {
    const frame = document.getElementById("preview-frame");
    const text = frame?.contentDocument?.body?.textContent ?? "";
    return frame && !frame.hidden && text.includes("紀尾井町");
  });

  await page.reload();
  await page.waitForSelector('#sample-demos [data-sample-id="jlandxml-kioizaka"]');
  await page.click('#sample-demos [data-sample-id="jlandxml-kioizaka"]');
  await page.waitForFunction(() => document.getElementById("file-name")?.textContent === "kioizaka-jlandxml-1.2.xml");
  await page.waitForFunction(() => {
    const panel = document.getElementById("plateau-3d-panel");
    const stats = document.getElementById("plateau-3d-stats")?.textContent ?? "";
    return panel && !panel.hidden && stats.includes("J-LandXML") && stats.includes("線形:1本");
  });

  await page.reload();
  await page.waitForSelector('#sample-demos [data-sample-id="gsi-dem-fuji"]');
  await page.click('#sample-demos [data-sample-id="gsi-dem-fuji"]');
  await page.waitForFunction(() => document.getElementById("file-name")?.textContent === "FG-GML-5338-05-DEM10B-fuji.xml");
  await page.waitForFunction(() => {
    const panel = document.getElementById("plateau-3d-panel");
    const stats = document.getElementById("plateau-3d-stats")?.textContent ?? "";
    return panel && !panel.hidden && stats.includes("基盤地図情報 DEM") && stats.includes("面");
  });

  await page.reload();
  await page.waitForSelector('#sample-demos [data-sample-id="law-diff"]');
  await page.click('#sample-demos [data-sample-id="law-diff"]');
  await page.waitForFunction(() => {
    const diffText = document.getElementById("diff-result")?.textContent ?? "";
    return diffText.includes("防災庁") && (diffText.includes("変更") || diffText.includes("差分"));
  });

  await page.reload();
  await page.waitForSelector('#sample-demos [data-sample-id="hybrid-pdf-invoice"]');
  await page.click('#sample-demos [data-sample-id="hybrid-pdf-invoice"]');
  await page.waitForFunction(() => document.getElementById("file-name")?.textContent === "inv-2026-kioi-001-hybrid-pdfa3.pdf");
  await page.waitForFunction(() => {
    const doc = document.getElementById("preview-frame")?.contentDocument;
    return Boolean(doc?.querySelector("svg")) && (doc?.body?.textContent ?? "").includes("INV-2026-KIOI-001");
  });
  // Switch to embedded JP PINT XML inside the hybrid PDF
  await page.locator("#preview-select").selectOption({ index: 2 });
  await page.waitForFunction(() => {
    const text = document.getElementById("preview-frame")?.contentDocument?.body?.textContent ?? "";
    return text.includes("INV-2026-KIOI-001") && text.includes("T1010001000001") && text.includes("165000");
  });

  await page.reload();
  await page.waitForSelector('#sample-demos [data-sample-id="pqc-mldsa65-pdf"]');
  await page.click('#sample-demos [data-sample-id="pqc-mldsa65-pdf"]');
  await page.waitForFunction(() => document.getElementById("file-name")?.textContent === "mldsa65-pades-t.pdf");
  await page.waitForFunction(() => {
    const doc = document.getElementById("preview-frame")?.contentDocument;
    return Boolean(doc?.querySelector("svg")) && (doc?.body?.textContent ?? "").includes("POST-QUANTUM PDF SIGNATURE DEMO");
  });
  await page.waitForFunction(() => {
    const text = document.getElementById("report")?.textContent ?? "";
    return text.includes("ETSI.CAdES.detached")
      && text.includes("ML-DSA-65（2.16.840.1.101.3.4.3.18）")
      && text.includes("PAdES-T")
      && text.includes("時刻を確認済み")
      && text.includes("Sorane PQC Demo Root CA");
  });

  assert.deepEqual(requests.filter((url) => /^https?:/.test(url)), []);
  assert.deepEqual(errors, []);
  console.log("Offline file viewer: XML, ZIP, PDF (Pure-Rust SVG + hybrid XML), GML/LandXML/KML, >4 MiB verification, multi-file XML+XSL, A4 print fit, TSA trust, coverage, PII masking, Bunsen Mincho unification, diff UI, LTV request, CDR, tool settings, 1-click sample demos, and export passed.");
} finally {
  await browser.close();
}
