// SPDX-License-Identifier: MIT OR Apache-2.0

import { createHash } from "node:crypto";
import { mkdir, readFile, writeFile } from "node:fs/promises";
import { dirname, join, resolve } from "node:path";

const [scratch, dest] = process.argv.slice(2);
const source = (name) => readFile(new URL(name, import.meta.url), "utf8");
const [html, css, ui, worker, glue, wasm, mit, apache] = await Promise.all([
  source("viewer.html"), source("viewer.css"), source("viewer.mjs"), source("worker.js"),
  readFile(join(scratch, "sorane_gov_xml.js"), "utf8"),
  readFile(join(scratch, "sorane_gov_xml_bg.wasm")),
  source("../../../../LICENSE-MIT"), source("../../../../LICENSE-APACHE"),
]);

const preset = JSON.parse(await source("anchors/public-documents.json"));
const anchors = await Promise.all(preset.anchors.map(async (anchor) => {
  const der = await readFile(new URL(`anchors/${anchor.file}`, import.meta.url));
  if (createHash("sha256").update(der).digest("hex") !== anchor.sha256) {
    throw new Error(`Trust-anchor fingerprint mismatch for ${anchor.file}`);
  }
  return { ...anchor, der: der.toString("base64") };
}));
const trust = JSON.stringify({ ...preset, anchors }).replaceAll("<", "\\u003c");

const embed = new Map([
  ["STYLE", css], ["APP", ui], ["WORKER", worker], ["BINDINGS", glue],
  ["WASM", wasm.toString("base64")], ["TRUST", trust], ["LICENSES", `${mit}\n${apache}`],
]);
for (const key of ["APP", "WORKER", "BINDINGS"]) {
  if (/<\/script[\s>/]/i.test(embed.get(key))) {
    throw new Error(`Unsafe script end tag in ${key}`);
  }
}
const standalone = html.replace(/<!-- @([A-Z]+)@ -->/g, (_, key) => {
  if (!embed.has(key)) throw new Error(`Unknown viewer asset ${key}`);
  return embed.get(key);
});
await mkdir(dirname(resolve(dest)), { recursive: true });
await writeFile(dest, standalone);
console.log(resolve(dest));
