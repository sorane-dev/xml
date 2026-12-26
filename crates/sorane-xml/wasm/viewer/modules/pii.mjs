// SPDX-License-Identifier: MIT OR Apache-2.0

/**
 * Shared client-side PII detection, visual masking (墨塗り), and deterministic
 * pseudonymization for preview HTML and WebMCP AI content boundaries.
 */

const PII_SENSITIVE_KEY_HINTS = [
  "個人番号",
  "マイナンバー",
  "基礎年金番号",
  "被保険者番号",
  "患者氏名",
  "被保険者氏名",
  "納税者氏名",
  "口座番号",
  "生年月日",
  "住所",
  "所有者住所",
  "使用者住所",
  "電話番号",
];

/**
 * Verify official 12-digit Japanese My Number (個人番号) check digit (平成26年総務省令第85号).
 */
export function isValidJapaneseMyNumber(digits) {
  if (!/^\d{12}$/.test(digits) || /^(\d)\1{11}$/.test(digits)) return false;
  let sum = 0;
  for (let n = 1; n <= 11; n++) {
    const p = Number(digits[11 - n]);
    const q = n <= 6 ? n + 1 : n - 5;
    sum += p * q;
  }
  const rem = sum % 11;
  const check = rem <= 1 ? 0 : 11 - rem;
  return check === Number(digits[11]);
}

function createPiiReplacer(mode = "mask") {
  const counters = new Map();
  const tokens = new Map();
  let count = 0;

  function replace(kind, raw) {
    count += 1;
    if (mode !== "pseudonymize") {
      if (kind === "MYNUMBER") return "████████████";
      if (kind === "PENSION_NO") return "████-██████";
      if (kind === "EMAIL") return "[REDACTED_EMAIL]";
      if (kind === "PHONE") return "███-████-████";
      return "██████";
    }
    const key = `${kind}:${raw}`;
    if (tokens.has(key)) return tokens.get(key);
    const next = (counters.get(kind) ?? 0) + 1;
    counters.set(kind, next);
    const token = `[${kind}_${next}]`;
    tokens.set(key, token);
    return token;
  }

  function redactString(text) {
    if (!text) return text;
    return String(text)
      .replace(/\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b/g, (m) => replace("EMAIL", m))
      .replace(/\b0\d{1,3}-\d{2,4}-\d{4}\b/g, (m) => replace("PHONE", m))
      .replace(/\b\d{4}-\d{6}\b/g, (m) => replace("PENSION_NO", m))
      .replace(/\b(\d{4}-?\d{4}-?\d{4})\b/g, (full) => {
        const digits = full.replaceAll("-", "");
        return isValidJapaneseMyNumber(digits) ? replace("MYNUMBER", digits) : full;
      });
  }

  return {
    redactString,
    replaceFieldValue(label, value) {
      if (!value || !String(value).trim()) return value;
      const key = String(label || "");
      if (PII_SENSITIVE_KEY_HINTS.some((hint) => key.includes(hint))) {
        return replace("PII", String(value).trim());
      }
      return redactString(String(value));
    },
    getCount: () => count,
  };
}

/**
 * Redact PII in plain text or Markdown using `"mask"` or `"pseudonymize"` mode.
 */
export function redactPiiText(text, mode = "mask") {
  if (!mode || mode === "none") return { text, findingCount: 0 };
  const replacer = createPiiReplacer(mode);
  return { text: replacer.redactString(text), findingCount: replacer.getCount() };
}

/**
 * Redact PII in HTML text nodes while leaving tags, attributes, comments, `<style>`,
 * and `<script>` blocks intact.
 */
export function redactPiiHtml(html, mode = "mask") {
  if (!html || !mode || mode === "none") return { html, findingCount: 0 };
  const replacer = createPiiReplacer(mode);
  const redacted = String(html).replace(
    /(<style\b[^>]*>[\s\S]*?<\/style>|<script\b[^>]*>[\s\S]*?<\/script>|<!--[\s\S]*?-->|<[^>]+>)|([^<]+)/gi,
    (_match, tag, text) => (tag ? tag : replacer.redactString(text)),
  );
  return { html: redacted, findingCount: replacer.getCount() };
}

/**
 * Redact PII inside structured `query_document_fields` results (`metadata`, `fields`, `sections`).
 */
export function redactQueryResult(data, mode = "mask") {
  if (!data || !mode || mode === "none") return { data, findingCount: 0 };
  const replacer = createPiiReplacer(mode);
  const metadata = (data.metadata ?? []).map((entry) => ({
    ...entry,
    value: replacer.replaceFieldValue(entry.key ?? entry.label, entry.value),
  }));
  const fields = (data.fields ?? []).map((entry) => ({
    ...entry,
    value: replacer.replaceFieldValue(entry.path ?? entry.source_path, entry.value),
  }));
  const sections = (data.sections ?? []).map((sec) => {
    const headers = sec.headers ?? [];
    return {
      ...sec,
      rows: (sec.rows ?? []).map((cells) =>
        cells.map((cell, colIdx) => replacer.replaceFieldValue(headers[colIdx] ?? "", cell)),
      ),
    };
  });
  return {
    data: { ...data, metadata, fields, sections },
    findingCount: replacer.getCount(),
  };
}
