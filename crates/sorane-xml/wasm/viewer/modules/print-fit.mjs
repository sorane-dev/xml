// SPDX-License-Identifier: MIT OR Apache-2.0

import { $ } from "./dom.mjs";

const RAWTEXT_PASSTHROUGH_TAGS = new Set(["script", "xmp", "noembed", "noframes"]);
const RCDATA_TAGS = new Set(["title", "textarea"]);
const DANGEROUS_CSS_FUNCS = new Set([
  "image-set",
  "-webkit-image-set",
  "cross-fade",
  "image",
  "src",
]);

function decodeStyleAttrEntities(raw) {
  const s = String(raw ?? "");
  if (!s.includes("&")) return s;
  return s.replace(/&(#x[0-9a-fA-F]{1,6}|#[0-9]{1,7}|quot|apos|lt|gt|amp|colon|tab|newline);/gi, (m, ent) => {
    const low = ent.toLowerCase();
    if (low === "quot") return '"';
    if (low === "apos") return "'";
    if (low === "lt") return "<";
    if (low === "gt") return ">";
    if (low === "amp") return "&";
    if (low === "colon") return ":";
    if (low === "tab") return "\t";
    if (low === "newline") return "\n";
    let code = -1;
    if (low.startsWith("#x")) code = Number.parseInt(low.slice(2), 16);
    else if (low.startsWith("#")) code = Number.parseInt(low.slice(1), 10);
    if (Number.isFinite(code) && code > 0 && code <= 0x10ffff) {
      try {
        return String.fromCodePoint(code);
      } catch {
        return "";
      }
    }
    return m;
  });
}

function escapeHtmlAttr(val) {
  return String(val)
    .replaceAll("&", "&amp;")
    .replaceAll('"', "&quot;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;");
}

function isAsciiWs(ch) {
  return ch === " " || ch === "\t" || ch === "\n" || ch === "\r" || ch === "\f";
}

function isAsciiAlpha(ch) {
  const c = ch.charCodeAt(0);
  return (c >= 65 && c <= 90) || (c >= 97 && c <= 122);
}

function isTagNameChar(ch) {
  const c = ch.charCodeAt(0);
  return (
    (c >= 65 && c <= 90)
    || (c >= 97 && c <= 122)
    || (c >= 48 && c <= 57)
    || ch === "-"
    || ch === "_"
    || ch === ":"
  );
}

function isHexChar(ch) {
  const c = ch.charCodeAt(0);
  return (c >= 48 && c <= 57) || (c >= 65 && c <= 70) || (c >= 97 && c <= 102);
}

function isCssIdentChar(ch) {
  const c = ch.charCodeAt(0);
  return (
    (c >= 65 && c <= 90)
    || (c >= 97 && c <= 122)
    || (c >= 48 && c <= 57)
    || ch === "_"
    || ch === "-"
    || c >= 0x80
  );
}

function isCssIdentStart(str, pos) {
  if (pos >= str.length) return false;
  const ch = str[pos];
  const c = ch.charCodeAt(0);
  if ((c >= 65 && c <= 90) || (c >= 97 && c <= 122) || ch === "_" || c >= 0x80) return true;
  if (ch === "-") {
    if (pos + 1 >= str.length) return false;
    const next = str[pos + 1];
    if (next === "-") return true;
    const nc = next.charCodeAt(0);
    if ((nc >= 65 && nc <= 90) || (nc >= 97 && nc <= 122) || next === "_" || nc >= 0x80) return true;
    return next === "\\" && pos + 2 < str.length && !/[\n\r\f]/.test(str[pos + 2]);
  }
  return ch === "\\" && pos + 1 < str.length && !/[\n\r\f]/.test(str[pos + 1]);
}

function isSafeCssUrl(rawTarget) {
  const compact = decodeStyleAttrEntities(String(rawTarget ?? ""))
    .toLowerCase()
    .replace(/[\s\u0000-\u001f\u007f]+/g, "");
  if (compact.startsWith("data:")) {
    return (
      compact.startsWith("data:image/png")
      || compact.startsWith("data:image/jpeg")
      || compact.startsWith("data:image/jpg")
      || compact.startsWith("data:image/gif")
      || compact.startsWith("data:image/webp")
    );
  }
  return !(
    compact.startsWith("http://")
    || compact.startsWith("https://")
    || compact.startsWith("//")
    || compact.startsWith("ftp://")
    || compact.startsWith("ws://")
    || compact.startsWith("wss://")
    || compact.startsWith("file:")
    || compact.startsWith("blob:")
    || compact.startsWith("javascript:")
    || compact.startsWith("vbscript:")
  );
}

function hasDangerousCssText(s) {
  const compact = String(s).toLowerCase().replace(/[\s\u0000-\u001f\u007f]+/g, "");
  return (
    compact.includes("javascript:")
    || compact.includes("vbscript:")
    || compact.includes("expression(")
  );
}

function escapeCssString(s) {
  let out = "";
  for (const ch of s) {
    if (ch === '"') out += '\\"';
    else if (ch === "\\") out += "\\\\";
    else if (ch === "\n") out += "\\a ";
    else if (ch !== "\r" && ch !== "\f" && ch !== "\0") out += ch;
  }
  return out;
}

function escapeCssIdent(ident) {
  let out = "";
  for (const ch of ident) {
    if (isCssIdentChar(ch)) out += ch;
    else if (ch.charCodeAt(0) >= 0x20 && ch.charCodeAt(0) !== 0x7f) out += `\\${ch}`;
  }
  return out;
}

// Single-pass CSS Syntax Level 3 tokenizer.
function tokenizeCss(input) {
  const s = String(input ?? "");
  const tokens = [];
  let i = 0;

  const consumeEscape = () => {
    i += 1; // skip '\'
    let hex = "";
    while (hex.length < 6 && i < s.length && isHexChar(s[i])) {
      hex += s[i++];
    }
    if (hex.length > 0) {
      if (s[i] === "\r" && s[i + 1] === "\n") i += 2;
      else if (i < s.length && isAsciiWs(s[i])) i += 1;
      const cp = Number.parseInt(hex, 16);
      if (!Number.isFinite(cp) || cp === 0 || cp > 0x10ffff) return "\uFFFD";
      return String.fromCodePoint(cp);
    }
    if (i < s.length) return s[i++];
    return "";
  };

  const consumeIdent = () => {
    let out = "";
    while (i < s.length) {
      if (s[i] === "\\" && i + 1 < s.length && !/[\n\r\f]/.test(s[i + 1])) {
        const c = consumeEscape();
        if (c && c !== "\0") out += c;
        continue;
      }
      if (isCssIdentChar(s[i])) {
        const c = s[i++];
        if (c !== "\0") out += c;
      } else {
        break;
      }
    }
    return out;
  };

  const consumeString = (quote) => {
    i += 1;
    let out = "";
    while (i < s.length) {
      const ch = s[i];
      if (ch === quote) {
        i += 1;
        return { type: "string", value: out };
      }
      if (ch === "\n" || ch === "\r" || ch === "\f") return { type: "bad-string" };
      if (ch === "\\") {
        if (i + 1 >= s.length) {
          i += 1;
          return { type: "string", value: out };
        }
        if (s[i + 1] === "\r" && s[i + 2] === "\n") {
          i += 3;
          continue;
        }
        if (s[i + 1] === "\n" || s[i + 1] === "\r" || s[i + 1] === "\f") {
          i += 2;
          continue;
        }
        const c = consumeEscape();
        if (c && c !== "\0") out += c;
        continue;
      }
      if (ch !== "\0") out += ch;
      i += 1;
    }
    return { type: "bad-string" };
  };

  const consumeBadUrlRemnants = () => {
    while (i < s.length) {
      if (s[i] === ")") {
        i += 1;
        return;
      }
      if (s[i] === "\\" && i + 1 < s.length && !/[\n\r\f]/.test(s[i + 1])) {
        consumeEscape();
      } else {
        i += 1;
      }
    }
  };

  const consumeUnquotedUrl = () => {
    while (i < s.length && isAsciiWs(s[i])) i += 1;
    let out = "";
    while (i < s.length) {
      const ch = s[i];
      if (ch === ")") {
        i += 1;
        return { type: "url", value: out };
      }
      if (isAsciiWs(ch)) {
        while (i < s.length && isAsciiWs(s[i])) i += 1;
        if (s[i] === ")") {
          i += 1;
          return { type: "url", value: out };
        }
        consumeBadUrlRemnants();
        return { type: "bad-url" };
      }
      const code = ch.charCodeAt(0);
      if (ch === '"' || ch === "'" || ch === "(" || code <= 0x08 || code === 0x0b || (code >= 0x0e && code <= 0x1f) || code === 0x7f) {
        consumeBadUrlRemnants();
        return { type: "bad-url" };
      }
      if (ch === "\\") {
        if (i + 1 < s.length && !/[\n\r\f]/.test(s[i + 1])) {
          const c = consumeEscape();
          if (c && c !== "\0") out += c;
          continue;
        }
        consumeBadUrlRemnants();
        return { type: "bad-url" };
      }
      if (ch !== "\0") out += ch;
      i += 1;
    }
    return { type: "bad-url" };
  };

  while (i < s.length) {
    const ch = s[i];
    if (ch === "\0") {
      i += 1;
      continue;
    }
    if (ch === "/" && s[i + 1] === "*") {
      const end = s.indexOf("*/", i + 2);
      i = end === -1 ? s.length : end + 2;
      tokens.push({ type: "ws", value: " " });
      continue;
    }
    if (s.startsWith("<!--", i)) {
      i += 4;
      continue;
    }
    if (s.startsWith("-->", i)) {
      i += 3;
      continue;
    }
    if (isAsciiWs(ch)) {
      while (i < s.length && isAsciiWs(s[i])) i += 1;
      tokens.push({ type: "ws", value: " " });
      continue;
    }
    if (ch === '"' || ch === "'") {
      tokens.push(consumeString(ch));
      continue;
    }
    if (ch === ":" || ch === ";" || ch === "," || ch === "(" || ch === ")" || ch === "[" || ch === "]" || ch === "{" || ch === "}") {
      tokens.push({ type: ch, value: ch });
      i += 1;
      continue;
    }
    if (ch === "@" && isCssIdentStart(s, i + 1)) {
      i += 1;
      tokens.push({ type: "at", value: consumeIdent() });
      continue;
    }
    if (ch === "#" && i + 1 < s.length && (isCssIdentChar(s[i + 1]) || (s[i + 1] === "\\" && i + 2 < s.length))) {
      i += 1;
      tokens.push({ type: "hash", value: consumeIdent() });
      continue;
    }
    if (isCssIdentStart(s, i)) {
      const ident = consumeIdent();
      if (s[i] === "(") {
        i += 1;
        if (ident.toLowerCase() === "url") {
          let look = i;
          while (look < s.length && isAsciiWs(s[look])) look += 1;
          if (s[look] === '"' || s[look] === "'") {
            tokens.push({ type: "func", value: ident });
          } else {
            tokens.push(consumeUnquotedUrl());
          }
        } else {
          tokens.push({ type: "func", value: ident });
        }
      } else {
        tokens.push({ type: "ident", value: ident });
      }
      continue;
    }
    tokens.push({ type: "delim", value: ch });
    i += 1;
  }

  return tokens;
}

function findMatchingParenToken(tokens, start) {
  let depth = 1;
  let i = start;
  while (i < tokens.length && depth > 0) {
    if (tokens[i].type === "(" || tokens[i].type === "func") depth += 1;
    else if (tokens[i].type === ")") depth -= 1;
    i += 1;
  }
  return depth === 0 ? [i - 1, i] : [tokens.length, tokens.length];
}

function serializeCssValueTokens(tokens) {
  let out = "";
  for (let i = 0; i < tokens.length; ) {
    const tok = tokens[i];
    if (tok.type === "bad-string" || tok.type === "bad-url" || tok.type === "at" || tok.type === "{" || tok.type === "}") {
      return null;
    }
    if (tok.type === "url") {
      out += isSafeCssUrl(tok.value) ? `url("${escapeCssString(tok.value)}")` : "none";
      i += 1;
      continue;
    }
    if (tok.type === "func") {
      const low = tok.value.toLowerCase();
      if (low === "expression") return null;
      const [argsEnd, nextI] = findMatchingParenToken(tokens, i + 1);
      const args = tokens.slice(i + 1, argsEnd);
      if (low === "url") {
        let target = null;
        for (const a of args) {
          if (a.type === "ws") continue;
          if (a.type === "string" && target === null) target = a.value;
          else return null;
        }
        if (target === null) return null;
        out += isSafeCssUrl(target) ? `url("${escapeCssString(target)}")` : "none";
        i = nextI;
        continue;
      }
      if (DANGEROUS_CSS_FUNCS.has(low)) {
        for (const a of args) {
          if (a.type === "bad-url" || a.type === "bad-string") return null;
          if ((a.type === "url" || a.type === "string") && !isSafeCssUrl(a.value)) return null;
        }
      }
      const inner = serializeCssValueTokens(args);
      if (inner === null) return null;
      out += `${escapeCssIdent(tok.value)}(${inner})`;
      i = nextI;
      continue;
    }
    if (tok.type === "ident") {
      if (hasDangerousCssText(tok.value)) return null;
      let look = i + 1;
      while (look < tokens.length && tokens[look].type === "ws") look += 1;
      if (look < tokens.length && tokens[look].type === "(") {
        const low = tok.value.toLowerCase();
        if (low === "expression") return null;
        if (low === "url" || DANGEROUS_CSS_FUNCS.has(low)) {
          const [argsEnd, nextI] = findMatchingParenToken(tokens, look + 1);
          const args = tokens.slice(look + 1, argsEnd);
          if (low === "url") {
            let target = null;
            for (const a of args) {
              if (a.type === "ws") continue;
              if (a.type === "string" && target === null) target = a.value;
              else return null;
            }
            if (target === null) return null;
            out += isSafeCssUrl(target) ? `url("${escapeCssString(target)}")` : "none";
            i = nextI;
            continue;
          }
          for (const a of args) {
            if (a.type === "bad-url" || a.type === "bad-string") return null;
            if ((a.type === "url" || a.type === "string") && !isSafeCssUrl(a.value)) return null;
          }
        }
      }
      out += escapeCssIdent(tok.value);
      i += 1;
      continue;
    }
    if (tok.type === "string") {
      if (hasDangerousCssText(tok.value)) return null;
      out += `"${escapeCssString(tok.value)}"`;
      i += 1;
      continue;
    }
    if (tok.type === "hash") out += `#${escapeCssIdent(tok.value)}`;
    else out += tok.value;
    i += 1;
  }
  return out;
}

function sanitizeInlineCssDeclarations(rawCss) {
  const tokens = tokenizeCss(decodeStyleAttrEntities(rawCss));
  const decls = [];
  let cur = [];
  let parenDepth = 0;
  let bracketDepth = 0;

  const flushDecl = () => {
    let start = 0;
    while (start < cur.length && cur[start].type === "ws") start += 1;
    let end = cur.length;
    while (end > start && cur[end - 1].type === "ws") end -= 1;
    const slice = cur.slice(start, end);
    cur = [];
    if (slice.length === 0 || slice[0].type !== "ident") return;
    const prop = slice[0].value;
    const propLow = prop.toLowerCase();
    if (propLow === "behavior" || propLow === "-moz-binding") return;
    let idx = 1;
    while (idx < slice.length && slice[idx].type === "ws") idx += 1;
    if (idx >= slice.length || slice[idx].type !== ":") return;
    idx += 1;
    while (idx < slice.length && slice[idx].type === "ws") idx += 1;
    if (idx >= slice.length) return;
    const valStr = serializeCssValueTokens(slice.slice(idx));
    if (valStr && valStr.trim()) {
      decls.push(`${escapeCssIdent(prop)}:${valStr.trim()};`);
    }
  };

  for (const tok of tokens) {
    if (tok.type === "{" || tok.type === "}") continue;
    if (tok.type === "(" || tok.type === "func") {
      parenDepth += 1;
      cur.push(tok);
    } else if (tok.type === ")") {
      parenDepth = Math.max(0, parenDepth - 1);
      cur.push(tok);
    } else if (tok.type === "[") {
      bracketDepth += 1;
      cur.push(tok);
    } else if (tok.type === "]") {
      bracketDepth = Math.max(0, bracketDepth - 1);
      cur.push(tok);
    } else if (tok.type === ";" && parenDepth === 0 && bracketDepth === 0) {
      flushDecl();
    } else {
      cur.push(tok);
    }
  }
  if (cur.length > 0) flushDecl();
  return decls.join("");
}

function sanitizeStylesheetCss(rawCss, depth = 0) {
  if (depth > 24) return "";
  const tokens = Array.isArray(rawCss) ? rawCss : tokenizeCss(rawCss);
  const outRules = [];

  const consumeRule = (start) => {
    let i = start;
    let paren = 0;
    let bracket = 0;
    while (i < tokens.length) {
      const t = tokens[i].type;
      if (t === "(" || t === "func") paren += 1;
      else if (t === ")") paren = Math.max(0, paren - 1);
      else if (t === "[") bracket += 1;
      else if (t === "]") bracket = Math.max(0, bracket - 1);
      else if (t === ";" && paren === 0 && bracket === 0) return [i, null, i + 1];
      else if (t === "{" && paren === 0 && bracket === 0) {
        const blkStart = i + 1;
        let brace = 1;
        let j = blkStart;
        while (j < tokens.length && brace > 0) {
          if (tokens[j].type === "{") brace += 1;
          else if (tokens[j].type === "}") brace -= 1;
          j += 1;
        }
        const blkEnd = brace === 0 ? j - 1 : j;
        return [i, [blkStart, blkEnd], j];
      }
      i += 1;
    }
    return [tokens.length, null, tokens.length];
  };

  let i = 0;
  while (i < tokens.length) {
    while (i < tokens.length && (tokens[i].type === "ws" || tokens[i].type === ";")) i += 1;
    if (i >= tokens.length) break;

    if (tokens[i].type === "at") {
      const atName = tokens[i].value;
      const atLow = atName.toLowerCase();
      const [preEnd, blk, nextI] = consumeRule(i + 1);
      const prelude = tokens.slice(i + 1, preEnd);
      i = nextI;
      if (atLow === "import" || atLow === "charset" || atLow === "namespace" || !blk) continue;
      const preText = serializeCssValueTokens(prelude);
      if (preText === null) continue;
      const innerTokens = tokens.slice(blk[0], blk[1]);
      let innerCss = "";
      if (atLow === "media" || atLow === "supports" || atLow === "layer" || atLow === "container" || atLow === "scope" || atLow === "keyframes" || atLow === "-webkit-keyframes") {
        innerCss = sanitizeStylesheetCss(innerTokens, depth + 1);
      } else if (atLow === "page" || atLow === "font-face" || atLow === "counter-style") {
        innerCss = sanitizeInlineCssDeclarationsFromTokens(innerTokens);
      } else {
        continue;
      }
      if (innerCss.trim()) {
        outRules.push(`@${escapeCssIdent(atName)}${preText}{${innerCss.trim()}}`);
      }
      continue;
    }

    const [preEnd, blk, nextI] = consumeRule(i);
    const prelude = tokens.slice(i, preEnd);
    i = nextI;
    if (!blk) continue;
    const selText = serializeCssValueTokens(prelude);
    if (!selText || !selText.trim()) continue;
    const declCss = sanitizeInlineCssDeclarationsFromTokens(tokens.slice(blk[0], blk[1]));
    if (declCss.trim()) {
      outRules.push(`${selText.trim()}{${declCss.trim()}}`);
    }
  }
  return outRules.join("\n").replaceAll("</", "<\\/");
}

function sanitizeInlineCssDeclarationsFromTokens(tokens) {
  const decls = [];
  let cur = [];
  let parenDepth = 0;
  let bracketDepth = 0;
  let braceDepth = 0;

  const flushDecl = () => {
    let start = 0;
    while (start < cur.length && cur[start].type === "ws") start += 1;
    let end = cur.length;
    while (end > start && cur[end - 1].type === "ws") end -= 1;
    const slice = cur.slice(start, end);
    cur = [];
    if (slice.length === 0 || slice[0].type !== "ident") return;
    const prop = slice[0].value;
    const propLow = prop.toLowerCase();
    if (propLow === "behavior" || propLow === "-moz-binding") return;
    let idx = 1;
    while (idx < slice.length && slice[idx].type === "ws") idx += 1;
    if (idx >= slice.length || slice[idx].type !== ":") return;
    idx += 1;
    while (idx < slice.length && slice[idx].type === "ws") idx += 1;
    if (idx >= slice.length) return;
    const valStr = serializeCssValueTokens(slice.slice(idx));
    if (valStr && valStr.trim()) {
      decls.push(`${escapeCssIdent(prop)}:${valStr.trim()};`);
    }
  };

  for (const tok of tokens) {
    if (tok.type === "{") {
      braceDepth += 1;
      cur.push(tok);
    } else if (tok.type === "}") {
      braceDepth = Math.max(0, braceDepth - 1);
      cur.push(tok);
    } else if (tok.type === "(" || tok.type === "func") {
      parenDepth += 1;
      cur.push(tok);
    } else if (tok.type === ")") {
      parenDepth = Math.max(0, parenDepth - 1);
      cur.push(tok);
    } else if (tok.type === "[") {
      bracketDepth += 1;
      cur.push(tok);
    } else if (tok.type === "]") {
      bracketDepth = Math.max(0, bracketDepth - 1);
      cur.push(tok);
    } else if (tok.type === ";" && parenDepth === 0 && bracketDepth === 0 && braceDepth === 0) {
      flushDecl();
    } else {
      cur.push(tok);
    }
  }
  if (cur.length > 0) flushDecl();
  return decls.join("");
}

// HTML5 §13.2.5.32-40 tag attribute state machine.
function parseHtmlTagTail(html, start) {
  let i = start;
  let state = "before-name";
  const attrs = [];
  let curName = "";
  let curVal = "";
  let hasValue = false;

  while (i < html.length) {
    const ch = html[i];
    if (state === "before-name") {
      if (isAsciiWs(ch)) i += 1;
      else if (ch === "/") {
        state = "self-closing";
        i += 1;
      } else if (ch === ">") {
        return { attrs, selfClosing: false, nextPos: i + 1 };
      } else {
        curName = "";
        curVal = "";
        hasValue = false;
        state = "attr-name";
      }
    } else if (state === "attr-name") {
      if (isAsciiWs(ch)) {
        state = "after-name";
        i += 1;
      } else if (ch === "=") {
        hasValue = true;
        state = "before-val";
        i += 1;
      } else if (ch === "/") {
        if (curName) attrs.push({ name: curName, value: "", hasValue: false });
        state = "self-closing";
        i += 1;
      } else if (ch === ">") {
        if (curName) attrs.push({ name: curName, value: "", hasValue: false });
        return { attrs, selfClosing: false, nextPos: i + 1 };
      } else {
        curName += ch;
        i += 1;
      }
    } else if (state === "after-name") {
      if (isAsciiWs(ch)) i += 1;
      else if (ch === "=") {
        hasValue = true;
        state = "before-val";
        i += 1;
      } else if (ch === "/") {
        if (curName) attrs.push({ name: curName, value: "", hasValue: false });
        state = "self-closing";
        i += 1;
      } else if (ch === ">") {
        if (curName) attrs.push({ name: curName, value: "", hasValue: false });
        return { attrs, selfClosing: false, nextPos: i + 1 };
      } else {
        if (curName) attrs.push({ name: curName, value: "", hasValue: false });
        curName = "";
        curVal = "";
        hasValue = false;
        state = "attr-name";
      }
    } else if (state === "before-val") {
      if (isAsciiWs(ch)) i += 1;
      else if (ch === '"') {
        state = "val-dq";
        i += 1;
      } else if (ch === "'") {
        state = "val-sq";
        i += 1;
      } else if (ch === ">") {
        if (curName) attrs.push({ name: curName, value: "", hasValue });
        return { attrs, selfClosing: false, nextPos: i + 1 };
      } else {
        state = "val-unquoted";
      }
    } else if (state === "val-dq") {
      if (ch === '"') {
        if (curName) attrs.push({ name: curName, value: curVal, hasValue: true });
        state = "after-quoted";
        i += 1;
      } else {
        curVal += ch;
        i += 1;
      }
    } else if (state === "val-sq") {
      if (ch === "'") {
        if (curName) attrs.push({ name: curName, value: curVal, hasValue: true });
        state = "after-quoted";
        i += 1;
      } else {
        curVal += ch;
        i += 1;
      }
    } else if (state === "val-unquoted") {
      if (isAsciiWs(ch)) {
        if (curName) attrs.push({ name: curName, value: curVal, hasValue: true });
        state = "before-name";
        i += 1;
      } else if (ch === ">") {
        if (curName) attrs.push({ name: curName, value: curVal, hasValue: true });
        return { attrs, selfClosing: false, nextPos: i + 1 };
      } else {
        curVal += ch;
        i += 1;
      }
    } else if (state === "after-quoted") {
      if (isAsciiWs(ch)) {
        state = "before-name";
        i += 1;
      } else if (ch === "/") {
        state = "self-closing";
        i += 1;
      } else if (ch === ">") {
        return { attrs, selfClosing: false, nextPos: i + 1 };
      } else {
        state = "before-name";
      }
    } else if (state === "self-closing") {
      if (ch === ">") {
        return { attrs, selfClosing: true, nextPos: i + 1 };
      }
      state = "before-name";
    }
  }
  return null;
}

function findRawtextEnd(html, from, tagLower) {
  const lower = html.toLowerCase();
  const needle = `</${tagLower}`;
  let pos = from;
  while (pos < html.length) {
    const idx = lower.indexOf(needle, pos);
    if (idx === -1) return { bodyEnd: html.length, nextPos: html.length };
    const after = idx + needle.length;
    if (after < html.length && (isAsciiWs(html[after]) || html[after] === ">" || html[after] === "/")) {
      const tail = parseHtmlTagTail(html, after);
      return { bodyEnd: idx, nextPos: tail ? tail.nextPos : html.length };
    }
    pos = after;
  }
  return { bodyEnd: html.length, nextPos: html.length };
}

function findHtmlCommentEnd(html, start) {
  for (let i = start; i + 2 < html.length; i += 1) {
    if (html[i] === "-" && html[i + 1] === "-") {
      if (html[i + 2] === ">") return i + 3;
      if (i + 3 < html.length && html[i + 2] === "!" && html[i + 3] === ">") return i + 4;
    }
  }
  return html.length;
}

function extractInlineStylesForStrictCsp(rawHtml) {
  const html = String(rawHtml ?? "");
  const rules = [];
  let seq = 0;
  let out = "";
  let i = 0;

  while (i < html.length) {
    const lt = html.indexOf("<", i);
    if (lt === -1) {
      out += html.slice(i);
      break;
    }
    out += html.slice(i, lt);

    // HTML comment (`<!-- ... -->`, `<!-->`, `<!--->`).
    if (html.startsWith("<!--", lt)) {
      const end = html.startsWith("<!-->", lt)
        ? lt + 5
        : html.startsWith("<!--->", lt)
          ? lt + 6
          : findHtmlCommentEnd(html, lt + 4);
      out += html.slice(lt, end);
      i = end;
      continue;
    }

    // Doctype / bogus comment / PI (`<!...>`, `<?...>`).
    if (html.startsWith("<!", lt) || html.startsWith("<?", lt)) {
      const gt = html.indexOf(">", lt + 2);
      const end = gt === -1 ? html.length : gt + 1;
      out += html.slice(lt, end);
      i = end;
      continue;
    }

    if (lt + 1 >= html.length) {
      out += "<";
      break;
    }

    // End tag (`</...>`).
    if (html[lt + 1] === "/") {
      const gt = html.indexOf(">", lt + 2);
      const end = gt === -1 ? html.length : gt + 1;
      out += html.slice(lt, end);
      i = end;
      continue;
    }

    // Not a start tag.
    if (!isAsciiAlpha(html[lt + 1])) {
      out += "<";
      i = lt + 1;
      continue;
    }

    let nameEnd = lt + 1;
    while (nameEnd < html.length && isTagNameChar(html[nameEnd])) nameEnd += 1;
    const tagName = html.slice(lt + 1, nameEnd);
    const tagLower = tagName.toLowerCase();
    const tail = parseHtmlTagTail(html, nameEnd);
    if (!tail) {
      out += html.slice(lt);
      break;
    }

    // `<style>` block -> extract & sanitize into Blob stylesheet, strip from HTML.
    if (tagLower === "style") {
      const { bodyEnd, nextPos } = findRawtextEnd(html, tail.nextPos, "style");
      const safeCss = sanitizeStylesheetCss(html.slice(tail.nextPos, bodyEnd));
      if (safeCss.trim()) rules.push(safeCss.trim());
      i = nextPos;
      continue;
    }

    // Promote any inline `style` attributes on start tags into `.sorane-isp-N{...}` rules.
    const extractedDecls = [];
    let hadStyleAttr = false;
    const keptAttrs = [];
    for (const attr of tail.attrs) {
      if (attr.name.toLowerCase() === "style") {
        hadStyleAttr = true;
        const safeDecl = sanitizeInlineCssDeclarations(attr.value);
        if (safeDecl) extractedDecls.push(safeDecl);
      } else {
        keptAttrs.push(attr);
      }
    }

    if (!hadStyleAttr) {
      out += html.slice(lt, tail.nextPos);
    } else {
      if (extractedDecls.length > 0) {
        const cls = `sorane-isp-${++seq}`;
        rules.push(`.${cls}{${extractedDecls.join("")}}`);
        let merged = false;
        for (const attr of keptAttrs) {
          if (attr.name.toLowerCase() === "class") {
            const existing = attr.value.trim();
            attr.value = existing ? `${existing} ${cls}` : cls;
            attr.hasValue = true;
            merged = true;
            break;
          }
        }
        if (!merged) {
          keptAttrs.push({ name: "class", value: cls, hasValue: true });
        }
      }
      let tagOut = `<${tagName}`;
      for (const attr of keptAttrs) {
        tagOut += attr.hasValue
          ? ` ${attr.name}="${escapeHtmlAttr(attr.value)}"`
          : ` ${attr.name}`;
      }
      tagOut += tail.selfClosing ? "/>" : ">";
      out += tagOut;
    }

    // For RCDATA (`<title>`, `<textarea>`) and passthrough RAWTEXT (`<script>`, `<xmp>`, ...),
    // preserve their body verbatim so inner text is never mistaken for HTML tags/styles.
    if (RCDATA_TAGS.has(tagLower) || RAWTEXT_PASSTHROUGH_TAGS.has(tagLower)) {
      const { nextPos } = findRawtextEnd(html, tail.nextPos, tagLower);
      out += html.slice(tail.nextPos, nextPos);
      i = nextPos;
      continue;
    }

    i = tail.nextPos;
  }

  return { cleanedHtml: out, extractedCss: rules.join("\n") };
}

export function buildPreviewSrcdoc(
  selected,
  { zoomPercent = 100, overrideXsltFonts = false, unifiedFontCss = "", createStyleUrl = null } = {},
) {
  const html = selected.html;
  const doctype = /^\s*<!doctype [^>]*>/i.exec(html)?.[0] ?? "";
  const zoom = Number(zoomPercent || "100") / 100;
  const zoomRule = zoom !== 1 ? `html { zoom: ${zoom}; }` : "";
  const xsltFontOverride = overrideXsltFonts
    ? `body,table,th,td,div,p,span,li,dt,dd,a,caption{font-family:"BIZ UDPGothic","Hiragino Sans","Hiragino Kaku Gothic ProN","Yu Gothic UI","Yu Gothic","Meiryo","Noto Sans CJK JP","IPAexGothic",sans-serif!important;}pre,code,tt{font-family:"BIZ UDGothic","Cascadia Mono","SFMono-Regular",Consolas,"Menlo","Noto Sans Mono CJK JP",monospace!important;}`
    : "";
  const layoutCss = selected.structured
    ? `@media screen {
        ${zoomRule}
        body { padding: clamp(8px, 2vw, 24px); background: #e7ebef; font-size: 14px; line-height: 1.62; }
        .sorane-gov-doc { box-sizing: border-box; max-width: 1240px; margin: auto; min-height: calc(100vh - clamp(16px, 4vw, 48px)); padding: clamp(13px, 4vw, 45px); background: white; box-shadow: 0 1px 3px #26364435; }
        .sorane-gov-kind { display: none !important; }
        .sorane-gov-header h3 { font-size: 1.35rem; }
        .sorane-gov-section h4 { font-size: 1.08rem; }
        table { font-size: 13px; }
        code { font-size: 12.5px; }
        .sorane-gov-preview-svg { overflow: auto; }
        .sorane-gov-preview-svg svg { display: block; margin: auto; }
        td, dd { overflow-wrap: anywhere; }
      }`
    : `html,body{text-rendering:optimizeLegibility;font-optical-sizing:auto;}${xsltFontOverride}@media screen{${zoomRule}}@media print{body{-webkit-print-color-adjust:exact;print-color-adjust:exact;}}`;

  if (typeof createStyleUrl === "function") {
    const policy = `<meta http-equiv="Content-Security-Policy" content="default-src 'none'; img-src data:; font-src data:; style-src blob:; base-uri 'none'; form-action 'none'">`;
    const { cleanedHtml, extractedCss } = extractInlineStylesForStrictCsp(html.slice(doctype.length));
    const fontCss = unifiedFontCss && !overrideXsltFonts ? unifiedFontCss : "";
    const combinedCss = [layoutCss, extractedCss, fontCss].filter(Boolean).join("\n");
    const href = createStyleUrl(combinedCss);
    return `${doctype}${policy}<link id="sorane-preview-styles" rel="stylesheet" href="${href}">${cleanedHtml}`;
  }

  const policy = `<meta http-equiv="Content-Security-Policy" content="default-src 'none'; img-src data:; font-src data:; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'">`;
  const unifiedFontStyle = unifiedFontCss && !overrideXsltFonts
    ? `<style id="sorane-unified-font">${unifiedFontCss}</style>`
    : "";
  const layout = `<style>${layoutCss}</style>${unifiedFontStyle}`;
  return doctype + policy + layout + html.slice(doctype.length);
}

export function applyPrintFit(frame, { createStyleUrl = null } = {}) {
  const doc = frame?.contentDocument;
  if (!doc) return;
  const mode = $("print-layout")?.value || "auto-a4";
  let styleEl = doc.querySelector?.("style#sorane-print-fit, link#sorane-print-fit") ?? null;
  if (mode === "original") {
    styleEl?.remove();
    if (typeof createStyleUrl === "function") createStyleUrl(null);
    frame.dataset.printOrientation = "original";
    frame.dataset.printScale = "1";
    return;
  }
  const A4_PORTRAIT_PX = 718;
  const A4_LANDSCAPE_PX = 1047;
  let contentWidth = Math.max(
    doc.documentElement?.scrollWidth ?? 0,
    doc.body?.scrollWidth ?? 0,
  );
  for (const table of doc.querySelectorAll?.("table") ?? []) {
    const rect = table.getBoundingClientRect?.();
    if (rect?.width > contentWidth) contentWidth = Math.ceil(rect.width);
  }
  const orientation = mode === "a4-landscape"
    ? "landscape"
    : mode === "a4-portrait"
      ? "portrait"
      : (contentWidth > 760 ? "landscape" : "portrait");
  const targetWidth = orientation === "landscape" ? A4_LANDSCAPE_PX : A4_PORTRAIT_PX;
  const scale = contentWidth > targetWidth
    ? Math.max(0.45, Math.min(1, targetWidth / contentWidth))
    : 1;
  const scaleRule = scale < 0.999 ? `html { zoom: ${scale.toFixed(4)}; }` : "";
  const printCss = `@media print { @page { size: A4 ${orientation}; margin: 10mm; } ${scaleRule} body { -webkit-print-color-adjust: exact; print-color-adjust: exact; } }`;

  const mount = doc.head || doc.documentElement;
  if (!mount) return;
  if (typeof createStyleUrl === "function") {
    const href = createStyleUrl(printCss);
    if (!styleEl || styleEl.tagName?.toUpperCase() !== "LINK") {
      styleEl?.remove();
      styleEl = doc.createElement("link");
      styleEl.id = "sorane-print-fit";
      styleEl.rel = "stylesheet";
      styleEl.href = href;
      mount.append(styleEl);
    } else {
      styleEl.href = href;
    }
  } else if (!styleEl) {
    styleEl = doc.createElement("style");
    styleEl.id = "sorane-print-fit";
    styleEl.textContent = printCss;
    mount.append(styleEl);
  } else {
    styleEl.textContent = printCss;
  }
  frame.dataset.printOrientation = orientation;
  frame.dataset.printScale = scale.toFixed(3);
}
