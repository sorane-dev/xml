// SPDX-License-Identifier: MIT OR Apache-2.0

export const VIEWER_MIB = 1024 * 1024;
export const MAX_VIRTUAL_ZIP_FILES = 512;
export const MAX_VIRTUAL_ZIP_BYTES = 64 * VIEWER_MIB;
export const MAX_DROP_DEPTH = 8;

let crcTable;
function getCrcTable() {
  if (!crcTable) {
    crcTable = new Array(256);
    for (let i = 0; i < 256; i++) {
      let c = i;
      for (let k = 0; k < 8; k++) c = (c & 1) ? (0xedb88320 ^ (c >>> 1)) : (c >>> 1);
      crcTable[i] = c >>> 0;
    }
  }
  return crcTable;
}

export function crc32Bytes(bytes) {
  const table = getCrcTable();
  let crc = 0xffffffff;
  for (let i = 0; i < bytes.length; i++) {
    crc = table[(crc ^ bytes[i]) & 0xff] ^ (crc >>> 8);
  }
  return (crc ^ 0xffffffff) >>> 0;
}

export function normalizeVirtualPath(raw) {
  const parts = String(raw || "")
    .replaceAll("\\", "/")
    .split("/")
    .filter((seg) => seg && seg !== "." && seg !== "..");
  return parts.join("/");
}

export function buildStoredZip(entries) {
  const encoder = new TextEncoder();
  const localParts = [];
  const centralParts = [];
  let offset = 0;
  for (const { path, bytes } of entries) {
    const name = encoder.encode(path);
    const checksum = crc32Bytes(bytes);
    const local = new Uint8Array(30);
    const lv = new DataView(local.buffer);
    lv.setUint32(0, 0x04034b50, true);
    lv.setUint16(4, 20, true);
    lv.setUint16(6, 0x0800, true);
    lv.setUint16(8, 0, true);
    lv.setUint32(14, checksum, true);
    lv.setUint32(18, bytes.length, true);
    lv.setUint32(22, bytes.length, true);
    lv.setUint16(26, name.length, true);

    const central = new Uint8Array(46);
    const cv = new DataView(central.buffer);
    cv.setUint32(0, 0x02014b50, true);
    cv.setUint16(4, 20, true);
    central.set(local.subarray(4, 30), 6);
    cv.setUint32(42, offset, true);

    offset += local.length + name.length + bytes.length;
    localParts.push(local, name, bytes);
    centralParts.push(central, name);
  }
  let centralSize = 0;
  for (const part of centralParts) centralSize += part.length;
  const eocd = new Uint8Array(22);
  const ev = new DataView(eocd.buffer);
  ev.setUint32(0, 0x06054b50, true);
  ev.setUint16(8, entries.length, true);
  ev.setUint16(10, entries.length, true);
  ev.setUint32(12, centralSize, true);
  ev.setUint32(16, offset, true);

  const out = new Uint8Array(offset + centralSize + eocd.length);
  let pos = 0;
  for (const part of [...localParts, ...centralParts, eocd]) {
    out.set(part, pos);
    pos += part.length;
  }
  return out;
}

export async function packageFileEntries(entries, fallbackLabel) {
  const filtered = entries.filter(({ path }) => {
    const base = path.split("/").pop() || "";
    return base && base !== ".DS_Store" && base !== "Thumbs.db";
  });
  if (!filtered.length) {
    return { error: "開けるファイルが見つかりませんでした。" };
  }
  if (filtered.length === 1) {
    return { file: filtered[0].file };
  }
  if (filtered.length > MAX_VIRTUAL_ZIP_FILES) {
    return { error: `一度に開けるファイルは最大 ${MAX_VIRTUAL_ZIP_FILES} 件までです。` };
  }
  const normalized = filtered.map((entry) => ({
    ...entry,
    normPath: normalizeVirtualPath(entry.path || entry.file.name),
  })).filter((entry) => entry.normPath);
  if (!normalized.length) {
    return { error: "有効なファイルパスが見つかりませんでした。" };
  }

  let archiveStem = fallbackLabel || "";
  const firstSegments = new Set(normalized.map((e) => (e.normPath.includes("/") ? e.normPath.split("/")[0] : "")));
  if (firstSegments.size === 1) {
    const [commonRoot] = firstSegments;
    if (commonRoot) {
      archiveStem = commonRoot;
      for (const entry of normalized) {
        entry.normPath = entry.normPath.slice(commonRoot.length + 1);
      }
    }
  }
  if (!archiveStem) {
    const xmlEntry = normalized.find((e) => /\.xml$/i.test(e.normPath)) || normalized[0];
    const base = xmlEntry.normPath.split("/").pop() || "documents";
    archiveStem = `${base.replace(/\.[^.]+$/, "") || "documents"}-bundle`;
  }

  const seenPaths = new Set();
  const zipEntries = [];
  let totalBytes = 0;
  for (const entry of normalized) {
    if (!entry.normPath || seenPaths.has(entry.normPath)) continue;
    totalBytes += entry.file.size;
    if (totalBytes > MAX_VIRTUAL_ZIP_BYTES) {
      return { error: `選択したファイルの合計サイズは ${MAX_VIRTUAL_ZIP_BYTES / VIEWER_MIB} MiB 以内にしてください。` };
    }
    seenPaths.add(entry.normPath);
    zipEntries.push({
      path: entry.normPath,
      bytes: new Uint8Array(await entry.file.arrayBuffer()),
    });
  }
  const zipBytes = buildStoredZip(zipEntries);
  return {
    file: new File([zipBytes], `${archiveStem}.zip`, { type: "application/zip" }),
  };
}

function readDirectoryEntries(reader) {
  return new Promise((resolve, reject) => {
    const all = [];
    const next = () => {
      reader.readEntries((batch) => {
        if (!batch.length) resolve(all);
        else {
          all.push(...batch);
          next();
        }
      }, reject);
    };
    next();
  });
}

async function traverseEntry(entry, prefix, depth, out) {
  if (!entry || depth > MAX_DROP_DEPTH || out.length >= MAX_VIRTUAL_ZIP_FILES) return;
  if (entry.isFile) {
    const file = await new Promise((resolve, reject) => entry.file(resolve, reject));
    out.push({ path: prefix ? `${prefix}/${entry.name}` : entry.name, file, fromFolder: Boolean(prefix) });
  } else if (entry.isDirectory) {
    const nextPrefix = prefix ? `${prefix}/${entry.name}` : entry.name;
    const children = await readDirectoryEntries(entry.createReader());
    for (const child of children) {
      if (out.length >= MAX_VIRTUAL_ZIP_FILES) break;
      await traverseEntry(child, nextPrefix, depth + 1, out);
    }
  }
}

export async function collectDroppedEntries(dataTransfer) {
  const items = Array.from(dataTransfer.items ?? []);
  const webkitEntries = items
    .map((item) => (typeof item.webkitGetAsEntry === "function" ? item.webkitGetAsEntry() : null))
    .filter(Boolean);
  if (webkitEntries.length) {
    const collected = [];
    for (const entry of webkitEntries) {
      await traverseEntry(entry, "", 0, collected);
    }
    return collected;
  }
  return Array.from(dataTransfer.files ?? []).map((file) => ({
    path: file.webkitRelativePath || file.name,
    file,
    fromFolder: Boolean(file.webkitRelativePath),
  }));
}
