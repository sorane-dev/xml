// SPDX-License-Identifier: MIT OR Apache-2.0

/**
 * Pure DOM / Markdown helpers for Semantic Diff and CDR panel rendering.
 */
import { element } from "./dom.mjs";

export function diffKindLabel(kind) {
  if (kind === "added") return "追加";
  if (kind === "removed") return "削除";
  return "変更";
}

export function formatDiffMarkdown(diff) {
  const lines = [
    "# XML セマンティック差分レポート",
    "",
    `- **比較元**: ${diff.before_title} (\`${diff.before_kind}\`)`,
    `- **比較先**: ${diff.after_title} (\`${diff.after_kind}\`)`,
    `- **変更件数**: 合計 ${diff.total_changes} 件（追加 ${diff.added_count} / 削除 ${diff.removed_count} / 変更 ${diff.changed_count}）`,
    "",
  ];
  const esc = (s) => String(s ?? "—").replaceAll("|", "\\|").replaceAll("\n", " ");
  if (Array.isArray(diff.element_changes) && diff.element_changes.length) {
    lines.push("## XML 要素差分", "", "| 種別 | パス | 変更前 | 変更後 |", "| --- | --- | --- | --- |");
    for (const item of diff.element_changes) {
      lines.push(`| ${diffKindLabel(item.kind)} | \`${esc(item.path)}\` | ${esc(item.before)} | ${esc(item.after)} |`);
    }
  }
  return `${lines.join("\n")}\n`;
}

export function buildDiffResultNodes(diff, fmt) {
  const nodes = [];
  const summary = element(
    "p",
    `合計 ${fmt.format(diff.total_changes)} 件の差分（追加 ${fmt.format(diff.added_count)} / 削除 ${fmt.format(diff.removed_count)} / 変更 ${fmt.format(diff.changed_count)}）`,
    diff.total_changes ? "info-note" : "message",
  );
  nodes.push(summary);

  const changes = Array.isArray(diff.element_changes) ? diff.element_changes : [];
  if (changes.length) {
    const table = element("table", null, "diff-table");
    const thead = element("thead");
    const hrow = element("tr");
    for (const h of ["種別", "パス", "変更前", "変更後"]) {
      hrow.append(element("th", h));
    }
    thead.append(hrow);
    const tbody = element("tbody");
    for (const item of changes) {
      const cls = item.kind === "added" ? "diff-added" : item.kind === "removed" ? "diff-removed" : "diff-changed";
      const tr = element("tr", null, cls);
      tr.append(element("td", diffKindLabel(item.kind)));
      const pathCell = element("td");
      pathCell.append(element("code", item.path));
      tr.append(pathCell);
      tr.append(element("td", item.before ?? "—"));
      tr.append(element("td", item.after ?? "—"));
      tbody.append(tr);
    }
    table.append(thead, tbody);
    nodes.push(table);
  }
  return nodes;
}
