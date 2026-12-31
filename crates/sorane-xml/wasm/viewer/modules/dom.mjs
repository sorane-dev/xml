// SPDX-License-Identifier: MIT OR Apache-2.0

export const $ = (id) => document.getElementById(id);
export const fmt = new Intl.NumberFormat("ja-JP");
export const when = new Intl.DateTimeFormat("ja-JP", { dateStyle: "medium", timeStyle: "long" });

export const types = { xml: "XML", zip: "ZIP", pdf: "PDF", ooxml: "OOXML" };
export const checks = {
  match: ["一致", "ok"],
  mismatch: ["不一致", "bad"],
  unsupported: ["未対応", "unknown"],
  unavailable: ["確認できず", "unknown"],
};
export const trust = {
  path_validated: ["パス検証済み", "ok"],
  rejected: ["信頼できず", "bad"],
  indeterminate: ["判定保留", "unknown"],
  not_evaluated: ["未評価", ""],
};
export const revocation = {
  good: ["失効なし", "ok"],
  revoked: ["失効", "bad"],
  unknown: ["状態不明", "unknown"],
  not_checked: ["未確認", ""],
};
export const coverage = {
  current_revision: ["現在のPDF改訂", ""],
  earlier_revision: ["過去の改訂（後続データあり）", "unknown"],
  unverified: ["範囲を確認できず", "unknown"],
};
export const securitySeverity = {
  critical: ["重大", "bad"],
  high: ["高", "bad"],
  medium: ["中", "unknown"],
  low: ["低", ""],
};

export function element(tag, text, className) {
  const node = document.createElement(tag);
  if (text != null) node.textContent = text;
  if (className) node.className = className;
  return node;
}

export function pill([text, state]) {
  const result = element("span", text, "pill");
  result.dataset.state = state;
  return result;
}

export function row(table, name, value, note) {
  const result = element("div", null, "result-row");
  const description = element("dd");
  description.append(value);
  if (note) description.append(element("span", note, "message"));
  result.append(element("dt", name), description);
  table.append(result);
}

export function checkRow(table, name, check) {
  row(table, name, pill(checks[check.status]), check.reason);
}

export function card(title) {
  const result = element("article", null, "result-card");
  const table = element("dl", null, "result-rows");
  result.append(element("h3", title), table);
  return { result, table };
}

export function listDetails(root, title, items, render, expanded = false) {
  const details = element("details", null, "result-details");
  details.open = expanded;
  const list = element("ul");
  for (const item of items) {
    const li = element("li");
    render(li, item);
    list.append(li);
  }
  details.append(element("summary", `${title}（${items.length}）`));
  if (items.length) details.append(list);
  root.append(details);
}

export function svgNode(tag, attrs) {
  const node = document.createElementNS("http://www.w3.org/2000/svg", tag);
  for (const [key, value] of Object.entries(attrs)) node.setAttribute(key, value);
  return node;
}

export function statusIconSvg(status) {
  const svg = svgNode("svg", { viewBox: "0 0 16 16", width: "16", height: "16", "aria-hidden": "true" });
  if (status === "ok") {
    svg.append(
      svgNode("circle", { cx: "8", cy: "8", r: "6.5", fill: "none", stroke: "currentColor", "stroke-width": "1.6" }),
      svgNode("path", { d: "M5 8.2l2 2 4-4.2", fill: "none", stroke: "currentColor", "stroke-width": "1.7", "stroke-linecap": "round", "stroke-linejoin": "round" }),
    );
  } else if (status === "warn") {
    svg.append(
      svgNode("path", { d: "M8 2L14.5 13.5H1.5Z", fill: "none", stroke: "currentColor", "stroke-width": "1.5", "stroke-linejoin": "round" }),
      svgNode("path", { d: "M8 6.1v3.4", stroke: "currentColor", "stroke-width": "1.6", "stroke-linecap": "round" }),
      svgNode("circle", { cx: "8", cy: "11.6", r: "0.9", fill: "currentColor" }),
    );
  } else if (status === "bad") {
    svg.append(
      svgNode("circle", { cx: "8", cy: "8", r: "6.5", fill: "none", stroke: "currentColor", "stroke-width": "1.6" }),
      svgNode("path", { d: "M8 4.6v4.1", stroke: "currentColor", "stroke-width": "1.7", "stroke-linecap": "round" }),
      svgNode("circle", { cx: "8", cy: "11.4", r: "1", fill: "currentColor" }),
    );
  }
  return svg;
}

export function fromBase64(text) {
  return typeof Uint8Array.fromBase64 === "function"
    ? Uint8Array.fromBase64(text)
    : Uint8Array.from(atob(text), (char) => char.charCodeAt(0));
}
