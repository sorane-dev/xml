// SPDX-License-Identifier: MIT OR Apache-2.0

/**
 * Unified Full-Document Font Provider for Administrative Standard Characters (MJ+ / IVS)
 * and Bunsen Mincho (文選明朝).
 *
 * Design principle: NEVER mix a variant-only font span with a different surrounding body font.
 * Instead, apply the resolved font family uniformly across the entire rendered document via:
 *   1. Explicit single-file embedded font (`--embed-font`, opt-in for air-gapped LGWAN)
 *   2. User-loaded local font file (`.woff2` / `.ttf` / `.otf`) in offline `viewer.html`
 *   3. Static base-grouped WOFF2 chunk manifest (`--font-bundle /fonts/bunsen-manifest.json`)
 *   4. Dynamic full-document + IVS `sorane-font` subset API (`--font-proxy /api/font-subset`)
 *   5. OS-installed `local("Bunsen Mincho")` / `local("文選明朝")` / `local("IPAmjMincho")`
 */

const MAX_FONT_BYTES = 24 * 1024 * 1024;
const MAX_CHUNKS_PER_DOCUMENT = 64;

function isIvsCodePoint(cp) {
  return cp >= 0xe0100 && cp <= 0xe01ef;
}

function isSvsCodePoint(cp) {
  return cp >= 0xfe00 && cp <= 0xfe0f;
}

function isCjkExtensionOrCompat(cp) {
  return (cp >= 0x20000 && cp <= 0x3ffff)
    || (cp >= 0xf900 && cp <= 0xfaff)
    || (cp >= 0x2f800 && cp <= 0x2fa1f);
}

function stripTagBlocks(input, tagName) {
  const openToken = `<${tagName}`;
  const closeToken = `</${tagName}`;
  const lower = input.toLowerCase();
  let out = "";
  let pos = 0;
  while (pos < input.length) {
    const start = lower.indexOf(openToken, pos);
    if (start === -1) {
      out += input.slice(pos);
      break;
    }
    const afterOpen = lower[start + openToken.length];
    if (afterOpen && !/[\s/>]/.test(afterOpen)) {
      out += input.slice(pos, start + openToken.length);
      pos = start + openToken.length;
      continue;
    }
    const openEnd = input.indexOf(">", start + openToken.length);
    if (openEnd === -1) {
      out += input.slice(pos, start);
      break;
    }
    out += input.slice(pos, start) + " ";
    let search = openEnd + 1;
    let closeEnd = -1;
    while (search < input.length) {
      const closeStart = lower.indexOf(closeToken, search);
      if (closeStart === -1) break;
      const afterClose = lower[closeStart + closeToken.length];
      if (!afterClose || /[\s/>]/.test(afterClose)) {
        const gt = input.indexOf(">", closeStart + closeToken.length);
        closeEnd = gt === -1 ? input.length : gt + 1;
        break;
      }
      search = closeStart + closeToken.length;
    }
    pos = closeEnd === -1 ? input.length : closeEnd;
  }
  return out;
}

function stripHtmlToVisibleText(html) {
  if (!html) return "";
  const namedEntities = {
    amp: "&",
    lt: "<",
    gt: ">",
    quot: '"',
    apos: "'",
    nbsp: " ",
  };
  let cleaned = String(html);
  let prev;
  do {
    prev = cleaned;
    cleaned = stripTagBlocks(stripTagBlocks(cleaned, "style"), "script")
      .replace(/<!--[\s\S]*?-->/g, " ")
      .replace(/<[^>]+>/g, " ");
  } while (cleaned !== prev);
  return cleaned.replace(
    /&(#x[0-9a-fA-F]{1,6}|#[0-9]{1,7}|amp|lt|gt|quot|apos|nbsp);/g,
    (match, entity) => {
      if (entity[0] === "#") {
        const cp = entity[1] === "x"
          ? Number.parseInt(entity.slice(2), 16)
          : Number.parseInt(entity.slice(1), 10);
        return Number.isFinite(cp) && cp <= 0x10ffff ? String.fromCodePoint(cp) : "";
      }
      return namedEntities[entity] ?? match;
    },
  );
}

/**
 * Extract full-document character and IVS coverage from rendered HTML or plain text.
 * Mirrors Rust `sorane_xml::ivs::extract_font_coverage_html`.
 */
export function extractDocumentFontCoverage(htmlOrText, { isHtml = true } = {}) {
  const text = isHtml ? stripHtmlToVisibleText(htmlOrText) : String(htmlOrText || "");
  const codepoints = new Set();
  const variationSequences = new Set();
  const ivsCounts = new Map();
  let totalChars = 0;

  const scalars = Array.from(text);
  for (let i = 0; i < scalars.length; i++) {
    const ch = scalars[i];
    const cp = ch.codePointAt(0);
    if (cp === undefined) continue;
    const next = scalars[i + 1];
    const nextCp = next ? next.codePointAt(0) : undefined;

    if (nextCp !== undefined && (isIvsCodePoint(nextCp) || isSvsCodePoint(nextCp))) {
      i += 1;
      totalChars += 1;
      codepoints.add(cp);
      const baseHex = cp.toString(16).toUpperCase().padStart(4, "0");
      const selHex = nextCp.toString(16).toUpperCase().padStart(4, "0");
      const seqId = `${baseHex}-${selHex}`;
      variationSequences.add(seqId);
      const entry = ivsCounts.get(seqId) ?? {
        text: ch + next,
        code_id: seqId,
        base_hex: baseHex,
        selector_hex: selHex,
        count: 0,
      };
      entry.count += 1;
      ivsCounts.set(seqId, entry);
      continue;
    }

    if (cp > 0x20 && !(cp >= 0x7f && cp <= 0x9f)) {
      totalChars += 1;
      codepoints.add(cp);
    }
    if (isCjkExtensionOrCompat(cp)) {
      const hex = cp.toString(16).toUpperCase().padStart(4, "0");
      const entry = ivsCounts.get(hex) ?? {
        text: ch,
        code_id: hex,
        base_hex: hex,
        selector_hex: null,
        count: 0,
      };
      entry.count += 1;
      ivsCounts.set(hex, entry);
    }
  }

  const sortedCodepoints = Array.from(codepoints).sort((a, b) => a - b);
  const uniqueCodepointsHex = sortedCodepoints.map((cp) => cp.toString(16).toUpperCase().padStart(4, "0"));
  const uniqueVariationSequences = Array.from(variationSequences).sort();
  let uniqueText = "";
  for (const cp of sortedCodepoints) uniqueText += String.fromCodePoint(cp);
  for (const seqId of uniqueVariationSequences) {
    const [b, s] = seqId.split("-");
    uniqueText += String.fromCodePoint(Number.parseInt(b, 16), Number.parseInt(s, 16));
  }

  const ivsSequences = Array.from(ivsCounts.values()).sort((a, b) => a.code_id.localeCompare(b.code_id));
  const ivsTotal = ivsSequences.reduce((sum, item) => sum + item.count, 0);

  return {
    total_chars: totalChars,
    codepoints_numeric: sortedCodepoints,
    unique_codepoints_hex: uniqueCodepointsHex,
    unique_variation_sequences: uniqueVariationSequences,
    unique_text: uniqueText,
    ivs_analysis: {
      total_occurrences: ivsTotal,
      sequences: ivsSequences,
    },
  };
}

/**
 * Parse a CSS `unicode-range` string (e.g. `"U+0020-007E, U+4E00-5200, U+8FBA"`) into `[start, end]` pairs.
 */
export function parseUnicodeRange(rangeStr) {
  if (typeof rangeStr !== "string" || !rangeStr.trim()) return [];
  const ranges = [];
  for (const part of rangeStr.split(",")) {
    const trimmed = part.trim().toUpperCase();
    if (!trimmed.startsWith("U+")) continue;
    const spec = trimmed.slice(2);
    if (spec.includes("-")) {
      const [lo, hi] = spec.split("-");
      const start = Number.parseInt(lo, 16);
      const end = Number.parseInt(hi, 16);
      if (Number.isFinite(start) && Number.isFinite(end) && start <= end) {
        ranges.push([start, end]);
      }
    } else if (spec.includes("?")) {
      const start = Number.parseInt(spec.replaceAll("?", "0"), 16);
      const end = Number.parseInt(spec.replaceAll("?", "F"), 16);
      if (Number.isFinite(start) && Number.isFinite(end)) {
        ranges.push([start, end]);
      }
    } else {
      const cp = Number.parseInt(spec, 16);
      if (Number.isFinite(cp)) ranges.push([cp, cp]);
    }
  }
  return ranges;
}

/**
 * Select static WOFF2 chunks whose `unicode_range` or `bases` cover any codepoint in `coverage`.
 */
export function selectChunksForCoverage(manifest, coverage) {
  const chunks = Array.isArray(manifest?.chunks) ? manifest.chunks : [];
  if (!chunks.length || !coverage?.codepoints_numeric?.length) return [];
  const hexSet = new Set(coverage.unique_codepoints_hex);
  const selected = [];

  for (const chunk of chunks) {
    if (selected.length >= MAX_CHUNKS_PER_DOCUMENT) break;
    let matched = false;
    if (Array.isArray(chunk.bases)) {
      for (const base of chunk.bases) {
        if (hexSet.has(String(base).toUpperCase())) {
          matched = true;
          break;
        }
      }
    }
    if (!matched && chunk.unicode_range) {
      const ranges = parseUnicodeRange(chunk.unicode_range);
      outer: for (const cp of coverage.codepoints_numeric) {
        for (const [lo, hi] of ranges) {
          if (cp >= lo && cp <= hi) {
            matched = true;
            break outer;
          }
        }
      }
    }
    if (matched) selected.push(chunk);
  }
  return selected;
}

function uint8ToBase64(bytes) {
  let binary = "";
  const step = 0x8000;
  for (let i = 0; i < bytes.length; i += step) {
    binary += String.fromCharCode(...bytes.subarray(i, i + step));
  }
  return btoa(binary);
}

const FONT_SHA384_SRI_RE = /^sha384-[A-Za-z0-9+/]{64}$/;
const FONT_UNICODE_RANGE_RE = /^U\+[0-9A-Fa-f?]{1,6}(?:-[0-9A-Fa-f]{1,6})?(?:\s*,\s*U\+[0-9A-Fa-f?]{1,6}(?:-[0-9A-Fa-f]{1,6})?)*$/;
const FONT_BASE64_RE = /^[A-Za-z0-9+/]+={0,2}$/;

function sanitizeFontFamilyName(family) {
  const cleaned = String(family || "Bunsen Mincho")
    .replace(/["'\\;{}\r\n<>]/g, "")
    .trim();
  return cleaned || "Bunsen Mincho";
}

function validateFontUnicodeRange(raw) {
  const trimmed = String(raw ?? "").trim();
  if (!trimmed) return "";
  if (!FONT_UNICODE_RANGE_RE.test(trimmed)) {
    throw new Error(`Invalid CSS unicode-range in font manifest: ${trimmed}`);
  }
  return trimmed;
}

function validateFontBase64(raw) {
  const compact = String(raw ?? "").replace(/\s+/g, "");
  const maxBase64Len = Math.ceil((MAX_FONT_BYTES * 4) / 3) + 4;
  if (!compact || compact.length > maxBase64Len || !FONT_BASE64_RE.test(compact)) {
    throw new Error("Invalid base64 font payload from font subset proxy");
  }
  return compact;
}

async function verifySha384Integrity(bytes, expectedIntegrity, subtle = globalThis.crypto?.subtle) {
  if (typeof expectedIntegrity !== "string" || !FONT_SHA384_SRI_RE.test(expectedIntegrity)) {
    throw new Error(`Font chunk manifest entry requires a valid sha384 SRI hash (got ${String(expectedIntegrity ?? "missing")})`);
  }
  if (!subtle) {
    throw new Error("Web Crypto SubtleCrypto is required to verify font chunk integrity.");
  }
  const digest = new Uint8Array(await subtle.digest("SHA-384", bytes));
  const actual = `sha384-${uint8ToBase64(digest)}`;
  if (actual !== expectedIntegrity) {
    throw new Error(`Font chunk SHA-384 integrity mismatch (expected ${expectedIntegrity}, got ${actual})`);
  }
  return true;
}

function assertSameOrigin(rawUrl, baseHref) {
  const base = new URL(baseHref);
  const resolved = new URL(rawUrl, base);
  if (resolved.origin !== base.origin || !/^https?:$/.test(resolved.protocol)) {
    throw new Error(`Cross-origin font URL blocked: ${resolved.href}`);
  }
  return resolved.href;
}

/**
 * Build unified full-document CSS applying `family` across all document elements
 * (eliminating mixed-glyph mismatches between body text and IVS/MJ+ characters).
 */
export function buildUnifiedDocumentFontCss(family, fontFaceRules = []) {
  const safeFamily = sanitizeFontFamilyName(family);
  const faces = fontFaceRules.join("\n");
  return `${faces}
body, table, th, td, div, p, span, li, dt, dd, a, caption, h1, h2, h3, h4, h5, h6 {
  font-family: "${safeFamily}", "文選明朝", "IPAmjMincho", "Hiragino Mincho ProN", "Yu Mincho", serif !important;
}`;
}

/**
 * Create a unified font provider that supports static WOFF2 chunk bundles, dynamic
 * `sorane-font` subset proxies, embedded single-file fonts, and user-dropped local fonts.
 */
export function createFontProvider({
  family = "Bunsen Mincho",
  fontBundleUrl = "",
  fontProxyUrl = "",
  embeddedFontBase64 = "",
  embeddedFontFormat = "woff2",
  baseHref = typeof window !== "undefined" ? window.location.href : "https://localhost/",
  fetcher = typeof fetch === "function" ? fetch.bind(globalThis) : undefined,
  subtle = globalThis.crypto?.subtle,
} = {}) {
  let manifestPromise;
  let localFont = embeddedFontBase64
    ? { base64: embeddedFontBase64, format: embeddedFontFormat, source: "embedded" }
    : null;
  const chunkCache = new Map();
  const subsetCache = new Map();

  function formatMime(fmt) {
    if (fmt === "ttf" || fmt === "truetype") return { mime: "font/ttf", cssFormat: "truetype" };
    if (fmt === "otf" || fmt === "opentype") return { mime: "font/otf", cssFormat: "opentype" };
    return { mime: "font/woff2", cssFormat: "woff2" };
  }

  async function loadManifest() {
    if (!fontBundleUrl || !fetcher) return null;
    if (!manifestPromise) {
      const href = assertSameOrigin(fontBundleUrl, baseHref);
      manifestPromise = fetcher(href, {
        credentials: "same-origin",
        redirect: "error",
        headers: { Accept: "application/json" },
      })
        .then((res) => {
          if (!res.ok) throw new Error(`Font bundle manifest HTTP ${res.status}`);
          return res.json();
        });
      manifestPromise.catch(() => {
        manifestPromise = undefined;
      });
    }
    return manifestPromise;
  }

  return {
    family,
    mode() {
      if (localFont?.source === "local") return "local-file";
      if (localFont?.source === "embedded") return "embedded";
      if (fontProxyUrl) return "dynamic-subset-proxy";
      if (fontBundleUrl) return "static-woff2-bundle";
      return "system-local";
    },
    setLocalFontBytes(bytes, filename = "custom.woff2") {
      const u8 = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
      if (!u8.length || u8.length > MAX_FONT_BYTES) {
        throw new Error(`Font file size out of bounds (${u8.length} bytes)`);
      }
      const lower = String(filename).toLowerCase();
      const format = lower.endsWith(".ttf") ? "ttf" : lower.endsWith(".otf") ? "otf" : "woff2";
      localFont = { base64: uint8ToBase64(u8), format, source: "local" };
    },
    clearLocalFont() {
      localFont = embeddedFontBase64
        ? { base64: embeddedFontBase64, format: embeddedFontFormat, source: "embedded" }
        : null;
    },
    /**
     * Resolve unified full-document `@font-face` CSS for the given HTML document.
     */
    async resolveCssForHtml(html) {
      const coverage = extractDocumentFontCoverage(html, { isHtml: true });

      const safeFamily = sanitizeFontFamilyName(family);

      // 1. User-dropped local font or explicitly embedded font (works 100% offline)
      if (localFont) {
        const { mime, cssFormat } = formatMime(localFont.format);
        const safeBase64 = validateFontBase64(localFont.base64);
        const face = `@font-face { font-family: "${safeFamily}"; src: url("data:${mime};base64,${safeBase64}") format("${cssFormat}"); font-display: swap; }`;
        return {
          mode: localFont.source,
          coverage,
          chunksLoaded: 1,
          css: buildUnifiedDocumentFontCss(safeFamily, [face]),
        };
      }

      // 2. Dynamic full-document + IVS subset API (`sorane-font` server cooperation)
      if (fontProxyUrl && fetcher && coverage.unique_codepoints_hex.length > 0) {
        const href = assertSameOrigin(fontProxyUrl, baseHref);
        const cacheKey = `${coverage.unique_codepoints_hex.join(",")}|${coverage.unique_variation_sequences.join(",")}`;
        let base64 = subsetCache.get(cacheKey);
        if (!base64) {
          const response = await fetcher(href, {
            method: "POST",
            credentials: "same-origin",
            redirect: "error",
            headers: { "Content-Type": "application/json", Accept: "font/woff2, application/json" },
            body: JSON.stringify({
              family: safeFamily,
              scope: "full_document",
              codepoints: coverage.unique_codepoints_hex,
              sequences: coverage.unique_variation_sequences,
            }),
          });
          if (!response.ok) throw new Error(`Dynamic font subset proxy HTTP ${response.status}`);
          const contentType = response.headers.get("content-type") || "";
          if (contentType.includes("application/json")) {
            const payload = await response.json();
            if (typeof payload.woff2_base64 !== "string" || !payload.woff2_base64) {
              throw new Error("Font subset proxy returned empty woff2_base64");
            }
            base64 = validateFontBase64(payload.woff2_base64);
          } else {
            const bytes = new Uint8Array(await response.arrayBuffer());
            if (!bytes.length || bytes.length > MAX_FONT_BYTES) {
              throw new Error("Font subset response size out of bounds");
            }
            base64 = uint8ToBase64(bytes);
          }
          subsetCache.set(cacheKey, base64);
        }
        const face = `@font-face { font-family: "${safeFamily}"; src: url("data:font/woff2;base64,${base64}") format("woff2"); font-display: swap; }`;
        return {
          mode: "dynamic-subset-proxy",
          coverage,
          chunksLoaded: 1,
          css: buildUnifiedDocumentFontCss(safeFamily, [face]),
        };
      }

      // 3. Static base-grouped WOFF2 chunk bundle (`--font-bundle`)
      if (fontBundleUrl && fetcher && coverage.unique_codepoints_hex.length > 0) {
        const manifest = await loadManifest();
        const targetFamily = sanitizeFontFamilyName(manifest?.family || safeFamily);
        const needed = selectChunksForCoverage(manifest, coverage);
        const faceRules = [];
        for (const chunk of needed) {
          const chunkHref = assertSameOrigin(chunk.url, baseHref);
          const chunkCacheKey = `${chunkHref}#${chunk.sha384 || ""}`;
          let b64 = chunkCache.get(chunkCacheKey);
          if (!b64) {
            const res = await fetcher(chunkHref, { credentials: "same-origin", redirect: "error" });
            if (!res.ok) throw new Error(`Font chunk HTTP ${res.status} (${chunk.id})`);
            const bytes = new Uint8Array(await res.arrayBuffer());
            if (!bytes.length || bytes.length > MAX_FONT_BYTES) {
              throw new Error(`Font chunk size out of bounds (${chunk.id})`);
            }
            await verifySha384Integrity(bytes, chunk.sha384, subtle);
            b64 = uint8ToBase64(bytes);
            chunkCache.set(chunkCacheKey, b64);
          }
          const validatedRange = chunk.unicode_range ? validateFontUnicodeRange(chunk.unicode_range) : "";
          const rangeDecl = validatedRange ? ` unicode-range: ${validatedRange};` : "";
          faceRules.push(
            `@font-face { font-family: "${targetFamily}"; src: url("data:font/woff2;base64,${b64}") format("woff2"); font-display: swap;${rangeDecl} }`,
          );
        }
        return {
          mode: "static-woff2-bundle",
          coverage,
          chunksLoaded: faceRules.length,
          css: buildUnifiedDocumentFontCss(targetFamily, faceRules),
        };
      }

      // 4. Pure offline system fallback (prefers locally installed Bunsen Mincho / IPAmjMincho)
      return {
        mode: "system-local",
        coverage,
        chunksLoaded: 0,
        css: buildUnifiedDocumentFontCss(safeFamily, []),
      };
    },
  };
}
