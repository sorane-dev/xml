// SPDX-License-Identifier: MIT OR Apache-2.0

import { $ } from "./dom.mjs";

function decodeStyleAttrEntities(css) {
  return String(css)
    .replaceAll("&quot;", '"')
    .replaceAll("&#34;", '"')
    .replaceAll("&#39;", "'")
    .replaceAll("&lt;", "<")
    .replaceAll("&gt;", ">")
    .replaceAll("&amp;", "&");
}

function extractInlineStylesForStrictCsp(html) {
  const rules = [];
  let seq = 0;
  let cleaned = String(html);
  let prev;
  do {
    prev = cleaned;
    cleaned = cleaned.replace(/<style\b[^>]*>([\s\S]*?)<\/style\b[^>]*>/gi, (_match, css) => {
      const trimmed = String(css ?? "").trim();
      if (trimmed) rules.push(trimmed);
      return "";
    });
  } while (cleaned !== prev);

  cleaned = cleaned.replace(/<([a-zA-Z][\w:-]*)(\s[^<>]*?)?(\/?)>/g, (full, tag, attrs = "", selfClose = "") => {
    if (!attrs) return full;
    let extractedStyle = null;
    const withoutStyle = attrs.replace(
      /\sstyle\s*=\s*(?:"([^"]*)"|'([^']*)')/i,
      (_m, dVal, sVal) => {
        extractedStyle = decodeStyleAttrEntities(dVal ?? sVal ?? "").trim();
        return "";
      },
    );
    if (extractedStyle === null) return full;
    if (!extractedStyle) return `<${tag}${withoutStyle}${selfClose}>`;

    const cls = `sorane-isp-${++seq}`;
    rules.push(`.${cls}{${extractedStyle}}`);
    let mergedClass = false;
    const withClass = withoutStyle.replace(
      /\sclass\s*=\s*(?:"([^"]*)"|'([^']*)')/i,
      (_m, dCls, sCls) => {
        mergedClass = true;
        const quote = dCls !== undefined ? '"' : "'";
        const existing = (dCls ?? sCls ?? "").trim();
        return ` class=${quote}${existing ? `${existing} ${cls}` : cls}${quote}`;
      },
    );
    const finalAttrs = mergedClass ? withClass : `${withoutStyle} class="${cls}"`;
    return `<${tag}${finalAttrs}${selfClose}>`;
  });

  return { cleanedHtml: cleaned, extractedCss: rules.join("\n") };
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
  let styleEl = doc.getElementById("sorane-print-fit");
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
