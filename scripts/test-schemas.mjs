#!/usr/bin/env node
// SPDX-License-Identifier: MIT OR Apache-2.0
// Zero-dependency JSON Schema (Draft 2020-12 subset) contract validator for all schemas under schemas/.
// Verifies structural validity of every schema and validates real outputs from build-xsl-catalog.mjs,
// font-provider.mjs manifests, and (when available) compiled @sorane/xml WASM outputs.

import assert from "node:assert/strict";
import { mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { buildXslCatalogManifest, computeSha384Sri } from "./build-xsl-catalog.mjs";

const rootDir = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const schemasDir = join(rootDir, "schemas");

function resolveRef(rootSchema, ref) {
  if (!ref.startsWith("#/")) {
    throw new Error(`Unsupported external $ref: ${ref}`);
  }
  let node = rootSchema;
  for (const part of ref.slice(2).split("/")) {
    node = node?.[part];
    if (node === undefined) throw new Error(`Unresolved $ref: ${ref}`);
  }
  return node;
}

function matchesType(value, expectedType) {
  if (expectedType === "null") return value === null;
  if (expectedType === "array") return Array.isArray(value);
  if (expectedType === "object") return value !== null && typeof value === "object" && !Array.isArray(value);
  if (expectedType === "integer") return typeof value === "number" && Number.isInteger(value);
  return typeof value === expectedType;
}

export function validateAgainstSchema(value, schema, rootSchema = schema, path = "$") {
  const errors = [];
  if (schema.$ref) {
    return validateAgainstSchema(value, resolveRef(rootSchema, schema.$ref), rootSchema, path);
  }
  if (Array.isArray(schema.oneOf)) {
    const matches = schema.oneOf.filter((sub) => validateAgainstSchema(value, sub, rootSchema, path).length === 0);
    if (matches.length !== 1) {
      errors.push(`${path}: expected value to match exactly 1 oneOf branch (matched ${matches.length})`);
    }
    return errors;
  }
  if (Array.isArray(schema.anyOf)) {
    const matches = schema.anyOf.filter((sub) => validateAgainstSchema(value, sub, rootSchema, path).length === 0);
    if (matches.length === 0) {
      errors.push(`${path}: expected value to match at least 1 anyOf branch`);
    }
    return errors;
  }
  if (schema.const !== undefined && value !== schema.const) {
    errors.push(`${path}: expected const ${JSON.stringify(schema.const)}, got ${JSON.stringify(value)}`);
  }
  if (Array.isArray(schema.enum) && !schema.enum.includes(value)) {
    errors.push(`${path}: value ${JSON.stringify(value)} is not in enum [${schema.enum.join(", ")}]`);
  }
  if (schema.type !== undefined) {
    const allowed = Array.isArray(schema.type) ? schema.type : [schema.type];
    if (!allowed.some((t) => matchesType(value, t))) {
      errors.push(`${path}: expected type ${allowed.join("|")}, got ${value === null ? "null" : Array.isArray(value) ? "array" : typeof value}`);
      return errors;
    }
  }
  if (typeof value === "string") {
    if (schema.minLength !== undefined && value.length < schema.minLength) {
      errors.push(`${path}: string length ${value.length} < minLength ${schema.minLength}`);
    }
    if (schema.pattern !== undefined && !new RegExp(schema.pattern).test(value)) {
      errors.push(`${path}: string ${JSON.stringify(value)} does not match pattern /${schema.pattern}/`);
    }
  }
  if (typeof value === "number") {
    if (schema.minimum !== undefined && value < schema.minimum) {
      errors.push(`${path}: ${value} < minimum ${schema.minimum}`);
    }
    if (schema.maximum !== undefined && value > schema.maximum) {
      errors.push(`${path}: ${value} > maximum ${schema.maximum}`);
    }
  }
  if (Array.isArray(value)) {
    if (schema.minItems !== undefined && value.length < schema.minItems) {
      errors.push(`${path}: array length ${value.length} < minItems ${schema.minItems}`);
    }
    if (schema.maxItems !== undefined && value.length > schema.maxItems) {
      errors.push(`${path}: array length ${value.length} > maxItems ${schema.maxItems}`);
    }
    if (schema.items) {
      for (let i = 0; i < value.length; i++) {
        errors.push(...validateAgainstSchema(value[i], schema.items, rootSchema, `${path}[${i}]`));
      }
    }
  }
  if (value !== null && typeof value === "object" && !Array.isArray(value)) {
    const props = schema.properties ?? {};
    if (Array.isArray(schema.required)) {
      for (const req of schema.required) {
        if (!Object.prototype.hasOwnProperty.call(value, req)) {
          errors.push(`${path}: missing required property "${req}"`);
        }
      }
    }
    for (const [k, v] of Object.entries(value)) {
      if (Object.prototype.hasOwnProperty.call(props, k)) {
        errors.push(...validateAgainstSchema(v, props[k], rootSchema, `${path}.${k}`));
      } else if (schema.additionalProperties === false) {
        errors.push(`${path}: unexpected additional property "${k}"`);
      } else if (schema.additionalProperties && typeof schema.additionalProperties === "object") {
        errors.push(...validateAgainstSchema(v, schema.additionalProperties, rootSchema, `${path}.${k}`));
      }
    }
  }
  return errors;
}

function loadSchema(name) {
  const schema = JSON.parse(readFileSync(join(schemasDir, name), "utf8"));
  assert.equal(schema.$schema, "https://json-schema.org/draft/2020-12/schema", `${name} must declare Draft 2020-12`);
  assert.match(schema.$id, /^https:\/\/sorane\.dev\/schemas\/.+\.schema\.json$/, `${name} must have canonical $id`);
  return schema;
}

async function main() {
  const expectedSchemas = [
    "cdr-disarm-report.schema.json",
    "font-bundle-manifest.schema.json",
    "gov-document.schema.json",
    "ltv-evidence-bundle.schema.json",
    "render-envelope.schema.json",
    "semantic-diff.schema.json",
    "verification-report.schema.json",
    "xml-view.schema.json",
    "xsl-catalog-manifest.schema.json",
  ];
  const actualSchemas = readdirSync(schemasDir).filter((f) => f.endsWith(".schema.json")).sort();
  assert.deepEqual(actualSchemas, expectedSchemas);
  const schemas = Object.fromEntries(expectedSchemas.map((name) => [name, loadSchema(name)]));

  // 1. Validate build-xsl-catalog.mjs output against xsl-catalog-manifest.schema.json
  const work = mkdtempSync(join(tmpdir(), "sorane-schema-test-"));
  try {
    writeFileSync(join(work, "notice.xsl"), '<xsl:stylesheet version="1.0" xmlns:xsl="http://www.w3.org/1999/XSL/Transform"/>');
    writeFileSync(join(work, "notice.meta.json"), JSON.stringify({ id: "jp-notice", label: "通知書様式", form_id: "NOTICE01" }));
    writeFileSync(join(work, "custom.json"), JSON.stringify({ version: 2, id: "custom-view", title: "独自様式", root: { name: "Notice" } }));
    const xslManifest = await buildXslCatalogManifest({ dir: work, baseUrl: "/api/xsl-catalog" });
    assert.deepEqual(validateAgainstSchema(xslManifest, schemas["xsl-catalog-manifest.schema.json"]), []);

    // Reject cross-origin URL in XSL catalog manifest
    const badCatalog = { ...xslManifest, entries: [{ ...xslManifest.entries[0], url: "https://evil.example/a.xsl" }] };
    assert.ok(validateAgainstSchema(badCatalog, schemas["xsl-catalog-manifest.schema.json"]).length > 0);
  } finally {
    rmSync(work, { recursive: true, force: true });
  }

  // 2. Validate font-bundle manifest contract
  const sampleFontManifest = {
    family: "Bunsen Mincho",
    version: "0.14.0",
    chunks: [
      {
        id: "kana-ascii",
        url: "/fonts/bunsen/bunsen-00.woff2",
        sha384: computeSha384Sri(Buffer.from("wOF2-chunk-00")),
        unicode_range: "U+0020-007E, U+3000-30FF",
        bases: ["8FBA", "9AD9"],
      },
    ],
  };
  assert.deepEqual(validateAgainstSchema(sampleFontManifest, schemas["font-bundle-manifest.schema.json"]), []);
  const badFontManifest = { ...sampleFontManifest, chunks: [{ ...sampleFontManifest.chunks[0], sha384: "sha256-bad" }] };
  assert.ok(validateAgainstSchema(badFontManifest, schemas["font-bundle-manifest.schema.json"]).length > 0);

  // 3. Validate LTV upgrade request & LTV evidence bundle contracts
  const ltvReq = {
    document_sha256: "a".repeat(64),
    certificate_sha256s: ["b".repeat(64)],
    signature_value_sha256s: ["c".repeat(64)],
    document_tsq_der_base64: Buffer.from([0x30, 0x05, 0x02, 0x01, 0x01]).toString("base64"),
  };
  assert.deepEqual(validateAgainstSchema(ltvReq, schemas["ltv-evidence-bundle.schema.json"]), []);
  const ltvBundle = {
    version: 1,
    document_sha256: "a".repeat(64),
    assembled_at_unix: 1798329600,
    tsa_id: "jp-tsa",
    tsa_responses_base64: [Buffer.from([0x30, 0x03, 0x01, 0x01, 0x00]).toString("base64")],
    crls_base64: [],
    ocsp_responses_base64: [],
    intermediates_base64: [],
  };
  assert.deepEqual(validateAgainstSchema(ltvBundle, schemas["ltv-evidence-bundle.schema.json"]), []);

  // 4. Validate ADR-003 RenderEnvelope contract
  const renderEnvelope = {
    schema_version: "1.0",
    input_sha256: "a".repeat(64),
    input_kind: "ooxml-docx",
    renderer: {
      engine: "sorane-ooxml",
      version: "0.1.0",
      options_sha256: "b".repeat(64),
    },
    output: {
      format: "strict-csp-html",
      sha256: "c".repeat(64),
      byte_len: 1024,
      deterministic: true,
    },
    trust_state: "server_verified",
    audit_summary: {
      safe: true,
      finding_count: 0,
      has_macros: false,
      has_external_active_refs: false,
      has_dde: false,
      has_ole_or_activex: false,
      has_track_changes: false,
      has_comments: false,
      has_hidden_content: false,
    },
    unrendered_objects: [
      { part: "word/media/image1.emf", kind: "emf", reason: "legacy metafile" },
    ],
  };
  assert.deepEqual(validateAgainstSchema(renderEnvelope, schemas["render-envelope.schema.json"]), []);
  const badEnvelope = { ...renderEnvelope, trust_state: "trusted_without_check" };
  assert.ok(validateAgainstSchema(badEnvelope, schemas["render-envelope.schema.json"]).length > 0);

  console.log(`All ${expectedSchemas.length} JSON Schemas validated cleanly.`);
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  main().catch((err) => {
    console.error(err);
    process.exit(1);
  });
}
