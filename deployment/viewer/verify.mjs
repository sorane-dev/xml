// SPDX-License-Identifier: MIT OR Apache-2.0
import assert from "node:assert/strict";
import { resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { policies, readBundle } from "./prepare.mjs";

// Compare only this release's public paths. Never follow a redirect or send a document.
export async function verify(source, origin, expected, request = fetch) {
  const { page, worker } = policies(origin);
  const files = readBundle(source, expected);
  const get = (path) => request(origin + path, {
    credentials: "omit", redirect: "manual", cache: "no-cache", signal: AbortSignal.timeout(30_000),
  });
  for (const alias of ["/viewer", "/viewer.html"]) {
    const response = await get(alias);
    await response.body?.cancel();
    assert.equal(response.status, 302, alias);
    const location = response.headers.get("location");
    assert.ok(location && new URL(location, origin).href === origin + "/viewer/", alias);
    assert.equal(response.headers.get("referrer-policy"), "no-referrer", alias);
  }
  for (const [name, bytes] of files) {
    const path = name === "index.html" ? "/viewer/" : "/viewer/" + name;
    const { status, headers, body } = await get(path);
    assert.equal(status, 200, path);
    assert.equal(headers.get("referrer-policy"), "no-referrer", path);
    assert.equal(headers.get("x-content-type-options"), "nosniff", path);
    assert.equal(headers.get("cross-origin-resource-policy"), "same-origin", path);
    assert.equal(headers.get("access-control-allow-origin"), null, path);
    const cache = headers.get("cache-control")?.split(/,\s*/);
    assert.ok(cache?.includes("no-cache"), path);
    if (name === "index.html") {
      assert.equal(headers.get("content-security-policy"), page, path);
      assert.equal(headers.get("cross-origin-opener-policy"), "same-origin", path);
      assert.equal(headers.get("x-frame-options"), "DENY", path);
      assert.ok(cache.includes("no-transform"), path);
    }
    if (name === "worker.js") assert.equal(headers.get("content-security-policy"), worker, path);
    if (name.endsWith(".wasm")) assert.equal(headers.get("content-type"), "application/wasm", path);
    if (name.endsWith("js")) assert.match(headers.get("content-type"), /^(text|application)\/javascript\b/, path);
    let offset = 0;
    for await (const chunk of body) {
      assert.ok(bytes.subarray(offset, offset + chunk.length).equals(chunk), "Content differs at " + path);
      offset += chunk.length;
    }
    assert.equal(offset, bytes.length, "Incomplete response at " + path);
  }
  return files.size;
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const source = fileURLToPath(new URL("../../target/viewer-strict/", import.meta.url));
  const count = await verify(source, process.argv[2], process.argv[3]);
  console.log(`Verified ${count} release files, both entry URLs and response policies.`);
}
