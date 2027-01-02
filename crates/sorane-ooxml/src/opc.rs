// SPDX-License-Identifier: MIT OR Apache-2.0

//! Bounded Open Packaging Conventions (OPC / ISO/IEC 29500-2) ZIP container,
//! `[Content_Types].xml`, `.rels` resolver, and CFB encrypted OOXML detector.

use std::collections::{BTreeMap, BTreeSet};

use encoding_rs::{SHIFT_JIS, UTF_16BE, UTF_16LE, WINDOWS_1252};
use miniz_oxide::inflate::decompress_to_vec_with_limit;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::error::OoxmlError;

/// Default maximum number of ZIP entries allowed in an OPC package.
pub const MAX_OPC_ENTRIES: usize = 1024;
/// Default maximum uncompressed size allowed for a single OPC part (16 MiB).
pub const MAX_OPC_ENTRY_BYTES: usize = 16 * 1024 * 1024;
/// Default maximum cumulative uncompressed bytes allowed across an OPC package (64 MiB).
pub const MAX_OPC_TOTAL_BYTES: usize = 64 * 1024 * 1024;
/// Default maximum XML nodes permitted when parsing an individual OPC XML part.
pub const MAX_OPC_XML_NODES: usize = 250_000;
/// Default maximum XML element nesting depth permitted when parsing an individual OPC XML part.
pub const MAX_OPC_XML_DEPTH: usize = 128;
/// Default maximum uncompressed-to-compressed ratio permitted for deflated OPC entries (`100:1`).
pub const MAX_OPC_COMPRESSION_RATIO: usize = 100;
const OPC_COMPRESSION_RATIO_MIN_UNCOMPRESSED_BYTES: usize = 64 * 1024;

const fn default_max_xml_depth() -> usize {
    MAX_OPC_XML_DEPTH
}

const fn default_max_compression_ratio() -> usize {
    MAX_OPC_COMPRESSION_RATIO
}

const EOCD_SIG: [u8; 4] = [0x50, 0x4B, 0x05, 0x06];
const CD_SIG: [u8; 4] = [0x50, 0x4B, 0x01, 0x02];
const LFH_SIG: [u8; 4] = [0x50, 0x4B, 0x03, 0x04];
const CFB_MAGIC: [u8; 8] = [0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1];
const UTF8_FLAG: u16 = 0x0800;

// UTF-16LE encodings of CFB stream names present in password-protected OOXML packages.
const UTF16LE_ENCRYPTED_PACKAGE: &[u8] = b"E\0n\0c\0r\0y\0p\0t\0e\0d\0P\0a\0c\0k\0a\0g\0e\0";
const UTF16LE_ENCRYPTION_INFO: &[u8] = b"E\0n\0c\0r\0y\0p\0t\0i\0o\0n\0I\0n\0f\0o\0";

/// Resource limits applied while opening and reading an OPC/OOXML package.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OpcLimits {
    /// Maximum number of entries in the ZIP Central Directory.
    pub max_entries: usize,
    /// Maximum uncompressed byte size of any single part.
    pub max_entry_bytes: usize,
    /// Maximum cumulative uncompressed byte size across all parts read.
    pub max_total_bytes: usize,
    /// Maximum XML DOM node count per XML part.
    pub max_xml_nodes: usize,
    /// Maximum XML element nesting depth per XML part.
    #[serde(default = "default_max_xml_depth")]
    pub max_xml_depth: usize,
    /// Maximum uncompressed-to-compressed ratio for deflated entries >= 64 KiB (`0` disables ratio limit).
    #[serde(default = "default_max_compression_ratio")]
    pub max_compression_ratio: usize,
}

impl Default for OpcLimits {
    fn default() -> Self {
        Self {
            max_entries: MAX_OPC_ENTRIES,
            max_entry_bytes: MAX_OPC_ENTRY_BYTES,
            max_total_bytes: MAX_OPC_TOTAL_BYTES,
            max_xml_nodes: MAX_OPC_XML_NODES,
            max_xml_depth: MAX_OPC_XML_DEPTH,
            max_compression_ratio: MAX_OPC_COMPRESSION_RATIO,
        }
    }
}

/// High-level OOXML document classification.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OoxmlKind {
    /// WordprocessingML package (`.docx`, `.docm`, `.dotx`, `.dotm`).
    Docx,
    /// SpreadsheetML package (`.xlsx`, `.xlsm`, `.xltx`, `.xltm`).
    Xlsx,
    /// PresentationML package (`.pptx`, `.pptm`, `.potx`, `.potm`, `.ppsx`, `.ppsm`).
    Pptx,
    /// Generic OPC ZIP package with `[Content_Types].xml` whose primary Office type is unknown.
    UnknownOpc,
}

impl OoxmlKind {
    /// Stable ASCII identifier used in JSON schemas and [`crate::RenderEnvelope`].
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Docx => "ooxml-docx",
            Self::Xlsx => "ooxml-xlsx",
            Self::Pptx => "ooxml-pptx",
            Self::UnknownOpc => "ooxml-unknown",
        }
    }

    /// Human-readable Japanese label for official/e-filing displays.
    pub const fn label(self) -> &'static str {
        match self {
            Self::Docx => "Word 文書 (OOXML / .docx)",
            Self::Xlsx => "Excel ブック (OOXML / .xlsx)",
            Self::Pptx => "PowerPoint プレゼンテーション (OOXML / .pptx)",
            Self::UnknownOpc => "OOXML / OPC パッケージ",
        }
    }
}

/// Compute lowercase hex SHA-256 digest of `bytes`.
pub fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    hex::encode(digest)
}

/// Return `true` if `data` starts with the OLE2 Compound File Binary (CFB) magic header.
pub fn is_cfb_container(data: &[u8]) -> bool {
    data.starts_with(&CFB_MAGIC)
}

/// Return `true` if `data` is a password-protected / encrypted OOXML package wrapped in CFB.
pub fn is_cfb_encrypted_ooxml(data: &[u8]) -> bool {
    if !is_cfb_container(data) {
        return false;
    }
    let scan_len = data.len().min(512 * 1024);
    let head = &data[..scan_len];
    contains_subslice(head, UTF16LE_ENCRYPTED_PACKAGE)
        || contains_subslice(head, UTF16LE_ENCRYPTION_INFO)
}

/// Return `true` if `data` looks like an OOXML package (either encrypted CFB OOXML or OPC ZIP
/// containing `[Content_Types].xml`).
pub fn is_ooxml_bytes(data: &[u8]) -> bool {
    if is_cfb_encrypted_ooxml(data) {
        return true;
    }
    if !data.starts_with(&LFH_SIG) {
        return false;
    }
    OpcPackage::open(data, &OpcLimits::default())
        .map(|pkg| pkg.has_part("[Content_Types].xml"))
        .unwrap_or(false)
}

/// Metadata for a single validated ZIP entry inside an [`OpcPackage`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OpcEntryInfo {
    /// Normalized forward-slash relative path inside the archive.
    pub path: String,
    /// Compression method (`0` = stored, `8` = deflate).
    pub method: u16,
    /// Compressed byte size from the Central Directory.
    pub compressed_size: usize,
    /// Uncompressed byte size from the Central Directory.
    pub uncompressed_size: usize,
    crc32: u32,
    local_header_offset: usize,
    is_dir: bool,
}

/// Parsed `[Content_Types].xml` registry.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ContentTypes {
    /// Lowercased file extension -> MIME content type.
    pub defaults: BTreeMap<String, String>,
    /// Lowercased normalized part path (no leading `/`) -> MIME content type.
    pub overrides: BTreeMap<String, String>,
}

impl ContentTypes {
    /// Resolve the declared content type for an OPC part path.
    pub fn content_type_for(&self, path: &str) -> Option<&str> {
        let lower = path.trim_start_matches('/').to_ascii_lowercase();
        if let Some(ct) = self.overrides.get(&lower) {
            return Some(ct.as_str());
        }
        let ext = lower
            .rsplit('.')
            .next()
            .filter(|e| *e != lower && !e.contains('/'))?;
        self.defaults.get(ext).map(String::as_str)
    }

    /// Return `true` if any declared content type indicates VBA macros or macro-enabled OOXML.
    pub fn has_macro_content_type(&self) -> bool {
        self.defaults
            .values()
            .chain(self.overrides.values())
            .any(|ct| {
                let low = ct.to_ascii_lowercase();
                low.contains("vbaproject")
                    || low.contains("macroenabled")
                    || low.contains("macrosheet")
                    || low.contains("ms-office.activex")
            })
    }
}

/// A single `<Relationship>` record parsed from an OPC `.rels` part.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OpcRelationship {
    /// Relationship `Id` attribute (e.g. `rId1`).
    pub id: String,
    /// Relationship `Type` URI.
    pub rel_type: String,
    /// Raw `Target` attribute value.
    pub target: String,
    /// Whether `TargetMode="External"` was declared.
    pub target_mode_external: bool,
    /// Resolved normalized package path when internal and valid.
    pub resolved_target: Option<String>,
}

/// Read-only bounded OPC (ZIP) archive backed by an in-memory byte slice.
#[derive(Debug, Clone)]
pub struct OpcPackage<'a> {
    data: &'a [u8],
    limits: OpcLimits,
    entries: Vec<OpcEntryInfo>,
    /// Case-insensitive path index -> index into `entries` (first occurrence).
    index_by_lower: BTreeMap<String, usize>,
    /// Normalized paths that collided (exact or ASCII case-insensitive) in the Central Directory.
    duplicate_paths: Vec<String>,
}

impl<'a> OpcPackage<'a> {
    /// Open and validate the Central Directory of an OPC ZIP package.
    pub fn open(data: &'a [u8], limits: &OpcLimits) -> Result<Self, OoxmlError> {
        if is_cfb_encrypted_ooxml(data) {
            return Err(OoxmlError::EncryptedPackage(
                "password-protected OOXML CFB container (EncryptedPackage) detected".into(),
            ));
        }
        if is_cfb_container(data) {
            return Err(OoxmlError::Unsupported(
                "legacy binary OLE2/CFB Office file is not supported; OOXML (.docx/.xlsx/.pptx) is required".into(),
            ));
        }
        if !data.starts_with(&LFH_SIG) && !data.starts_with(&EOCD_SIG) {
            return Err(OoxmlError::InvalidPackage(
                "missing ZIP/OPC magic bytes".into(),
            ));
        }
        let eocd_pos = find_eocd(data)
            .ok_or_else(|| OoxmlError::Zip("end-of-central-directory record not found".into()))?;
        if eocd_pos + 22 > data.len() {
            return Err(OoxmlError::Zip("truncated EOCD record".into()));
        }

        let disk_number = read_u16(data, eocd_pos + 4)?;
        let cd_disk = read_u16(data, eocd_pos + 6)?;
        let disk_entries = read_u16(data, eocd_pos + 8)?;
        let total_entries = read_u16(data, eocd_pos + 10)?;
        if disk_number == 0xFFFF
            || cd_disk == 0xFFFF
            || disk_entries == 0xFFFF
            || total_entries == 0xFFFF
        {
            return Err(OoxmlError::SizeLimit(
                "ZIP64 archive exceeds bounded OPC limits".into(),
            ));
        }
        if disk_number != 0 || cd_disk != 0 || disk_entries != total_entries {
            return Err(OoxmlError::Zip(
                "multi-disk or inconsistent ZIP EOCD rejected".into(),
            ));
        }
        let total_entries = usize::from(total_entries);
        if total_entries > limits.max_entries {
            return Err(OoxmlError::SizeLimit(format!(
                "OPC package contains {total_entries} entries (limit {})",
                limits.max_entries
            )));
        }

        let cd_size_raw = read_u32(data, eocd_pos + 12)?;
        let cd_offset_raw = read_u32(data, eocd_pos + 16)?;
        if cd_size_raw == 0xFFFF_FFFF || cd_offset_raw == 0xFFFF_FFFF {
            return Err(OoxmlError::SizeLimit(
                "ZIP64 central directory exceeds bounded OPC limits".into(),
            ));
        }
        let cd_size = cd_size_raw as usize;
        let cd_offset = cd_offset_raw as usize;
        let cd_end = cd_offset
            .checked_add(cd_size)
            .ok_or_else(|| OoxmlError::Zip("central directory offset overflow".into()))?;
        if cd_end > eocd_pos || cd_end > data.len() {
            return Err(OoxmlError::Zip("central directory out of bounds".into()));
        }

        let mut entries = Vec::with_capacity(total_entries);
        let mut lfh_spans: Vec<(usize, usize)> = Vec::with_capacity(total_entries);
        let mut index_by_lower = BTreeMap::new();
        let mut duplicate_paths = Vec::new();
        let mut seen_dups = BTreeSet::new();
        let mut pos = cd_offset;
        let mut declared_total_uncompressed: usize = 0;

        for _ in 0..total_entries {
            if pos + 46 > cd_end {
                return Err(OoxmlError::Zip("truncated central directory entry".into()));
            }
            if data.get(pos..pos + 4) != Some(&CD_SIG[..]) {
                return Err(OoxmlError::Zip(
                    "invalid central directory signature".into(),
                ));
            }
            let version_made_by = read_u16(data, pos + 4)?;
            let flags = read_u16(data, pos + 8)?;
            if (flags & 1) != 0 {
                return Err(OoxmlError::EncryptedPackage(
                    "encrypted ZIP entry inside OPC package is not supported".into(),
                ));
            }
            let method = read_u16(data, pos + 10)?;
            let crc32 = read_u32(data, pos + 16)?;
            let compressed_size_raw = read_u32(data, pos + 20)?;
            let uncompressed_size_raw = read_u32(data, pos + 24)?;
            if compressed_size_raw == 0xFFFF_FFFF || uncompressed_size_raw == 0xFFFF_FFFF {
                return Err(OoxmlError::SizeLimit(
                    "ZIP64 entry size exceeds bounded OPC limits".into(),
                ));
            }
            let compressed_size = compressed_size_raw as usize;
            let uncompressed_size = uncompressed_size_raw as usize;
            let name_len = usize::from(read_u16(data, pos + 28)?);
            let extra_len = usize::from(read_u16(data, pos + 30)?);
            let comment_len = usize::from(read_u16(data, pos + 32)?);
            let external_attrs = read_u32(data, pos + 38)?;
            let local_header_offset = read_u32(data, pos + 42)? as usize;

            let name_start = pos + 46;
            let name_end = name_start
                .checked_add(name_len)
                .ok_or_else(|| OoxmlError::Zip("entry name length overflow".into()))?;
            let next_pos = name_end
                .checked_add(extra_len)
                .and_then(|v| v.checked_add(comment_len))
                .ok_or_else(|| OoxmlError::Zip("entry header length overflow".into()))?;
            if next_pos > cd_end {
                return Err(OoxmlError::Zip(
                    "central directory entry extends past central directory".into(),
                ));
            }

            // Reject Unix/macOS symlinks & special files, and Windows NTFS reparse points.
            let host_os = version_made_by >> 8;
            if matches!(host_os, 3 | 19) {
                let mode_type = (external_attrs >> 16) & 0o170000;
                if matches!(
                    mode_type,
                    0o120000 | 0o010000 | 0o020000 | 0o060000 | 0o140000
                ) {
                    return Err(OoxmlError::Zip(
                        "symbolic link or special file entry inside OPC archive rejected".into(),
                    ));
                }
            } else if matches!(host_os, 0 | 10 | 11 | 14) && (external_attrs & 0x0400) != 0 {
                return Err(OoxmlError::Zip(
                    "reparse point entry inside OPC archive rejected".into(),
                ));
            }

            let raw_name = data
                .get(name_start..name_end)
                .ok_or_else(|| OoxmlError::Zip("entry name out of bounds".into()))?;
            let decoded_name = decode_zip_name(raw_name, (flags & UTF8_FLAG) != 0);
            let is_dir = decoded_name.ends_with('/') || decoded_name.ends_with('\\');
            let normalized = normalize_opc_path(&decoded_name)?;

            if local_header_offset >= cd_offset {
                return Err(OoxmlError::Zip(format!(
                    "OPC entry '{normalized}' local header offset out of bounds"
                )));
            }

            if is_dir {
                if compressed_size != 0 || uncompressed_size != 0 {
                    return Err(OoxmlError::Zip(format!(
                        "directory OPC entry '{normalized}' must not carry payload bytes"
                    )));
                }
            } else {
                if uncompressed_size > limits.max_entry_bytes {
                    return Err(OoxmlError::SizeLimit(format!(
                        "OPC entry '{normalized}' uncompressed size {uncompressed_size} exceeds limit {}",
                        limits.max_entry_bytes
                    )));
                }
                if method == 0 && compressed_size != uncompressed_size {
                    return Err(OoxmlError::Zip(format!(
                        "stored OPC entry '{normalized}' has mismatched compressed ({compressed_size}) and uncompressed ({uncompressed_size}) sizes"
                    )));
                }
                if method != 0
                    && uncompressed_size >= OPC_COMPRESSION_RATIO_MIN_UNCOMPRESSED_BYTES
                    && limits.max_compression_ratio > 0
                    && (compressed_size == 0
                        || uncompressed_size
                            > compressed_size.saturating_mul(limits.max_compression_ratio))
                {
                    return Err(OoxmlError::SizeLimit(format!(
                        "OPC entry '{normalized}' compression ratio exceeds limit ({}:1; compressed={compressed_size}, uncompressed={uncompressed_size})",
                        limits.max_compression_ratio
                    )));
                }
                declared_total_uncompressed = declared_total_uncompressed
                    .checked_add(uncompressed_size)
                    .ok_or_else(|| OoxmlError::SizeLimit("cumulative OPC size overflow".into()))?;
                if declared_total_uncompressed > limits.max_total_bytes {
                    return Err(OoxmlError::SizeLimit(format!(
                        "OPC cumulative uncompressed size {declared_total_uncompressed} exceeds limit {}",
                        limits.max_total_bytes
                    )));
                }

                // Validate LFH span and CD/LFH consistency to defeat overlapping-LFH bombs and
                // header-mismatch smuggling.
                let lfh_end = local_header_offset
                    .checked_add(30)
                    .ok_or_else(|| OoxmlError::Zip("local header offset overflow".into()))?;
                if lfh_end > cd_offset
                    || data.get(local_header_offset..local_header_offset + 4) != Some(&LFH_SIG[..])
                {
                    return Err(OoxmlError::Zip(format!(
                        "invalid local file header for OPC entry '{normalized}'"
                    )));
                }
                let lfh_flags = read_u16(data, local_header_offset + 6)?;
                if (lfh_flags & 1) != 0 {
                    return Err(OoxmlError::EncryptedPackage(format!(
                        "encrypted OPC local header for '{normalized}' is not supported"
                    )));
                }
                let lfh_method = read_u16(data, local_header_offset + 8)?;
                let lfh_crc32 = read_u32(data, local_header_offset + 14)?;
                let lfh_comp = read_u32(data, local_header_offset + 18)? as usize;
                let lfh_uncomp = read_u32(data, local_header_offset + 22)? as usize;
                let lfh_name_len = usize::from(read_u16(data, local_header_offset + 26)?);
                let lfh_extra_len = usize::from(read_u16(data, local_header_offset + 28)?);
                let lfh_name_end = lfh_end
                    .checked_add(lfh_name_len)
                    .ok_or_else(|| OoxmlError::Zip("local header name length overflow".into()))?;
                let payload_start = lfh_name_end
                    .checked_add(lfh_extra_len)
                    .ok_or_else(|| OoxmlError::Zip("local header extra length overflow".into()))?;
                let payload_end = payload_start
                    .checked_add(compressed_size)
                    .ok_or_else(|| OoxmlError::Zip("compressed payload length overflow".into()))?;
                if payload_end > cd_offset {
                    return Err(OoxmlError::Zip(format!(
                        "OPC entry '{normalized}' payload overlaps central directory"
                    )));
                }
                let lfh_raw_name = data
                    .get(lfh_end..lfh_name_end)
                    .ok_or_else(|| OoxmlError::Zip("local header name out of bounds".into()))?;
                if lfh_method != method || lfh_raw_name != raw_name {
                    return Err(OoxmlError::Zip(format!(
                        "inconsistent OPC local/central headers for '{normalized}'"
                    )));
                }
                if (lfh_flags & 0x08) == 0
                    && (lfh_crc32 != crc32
                        || lfh_comp != compressed_size
                        || lfh_uncomp != uncompressed_size)
                {
                    return Err(OoxmlError::Zip(format!(
                        "inconsistent OPC local/central header metadata for '{normalized}'"
                    )));
                }
                lfh_spans.push((local_header_offset, payload_end));
            }

            let idx = entries.len();
            if !is_dir && !normalized.is_empty() {
                let lower = normalized.to_ascii_lowercase();
                match index_by_lower.entry(lower.clone()) {
                    std::collections::btree_map::Entry::Occupied(_) => {
                        if seen_dups.insert(lower) {
                            duplicate_paths.push(normalized.clone());
                        }
                    }
                    std::collections::btree_map::Entry::Vacant(slot) => {
                        slot.insert(idx);
                    }
                }
            }

            entries.push(OpcEntryInfo {
                path: normalized,
                method,
                compressed_size,
                uncompressed_size,
                crc32,
                local_header_offset,
                is_dir,
            });
            pos = next_pos;
        }

        if pos != cd_end {
            return Err(OoxmlError::Zip(
                "trailing unparsed bytes in OPC central directory".into(),
            ));
        }

        lfh_spans.sort_unstable();
        for pair in lfh_spans.windows(2) {
            if pair[0].1 > pair[1].0 {
                return Err(OoxmlError::SizeLimit(
                    "overlapping OPC entry payloads detected (ZIP bomb risk)".into(),
                ));
            }
        }

        duplicate_paths.sort();

        Ok(Self {
            data,
            limits: limits.clone(),
            entries,
            index_by_lower,
            duplicate_paths,
        })
    }

    /// Return all non-directory entry paths in deterministic sorted order.
    pub fn part_paths_sorted(&self) -> Vec<String> {
        let mut paths: Vec<String> = self
            .entries
            .iter()
            .filter(|e| !e.is_dir && !e.path.is_empty())
            .map(|e| e.path.clone())
            .collect();
        paths.sort();
        paths.dedup();
        paths
    }

    /// Return all Central Directory entries in archive order.
    pub fn entries(&self) -> &[OpcEntryInfo] {
        &self.entries
    }

    /// Return normalized paths that had duplicate (exact or ASCII case-insensitive) entries.
    pub fn duplicate_paths(&self) -> &[String] {
        &self.duplicate_paths
    }

    /// Return configured [`OpcLimits`].
    pub fn limits(&self) -> &OpcLimits {
        &self.limits
    }

    /// Return `true` if a part exists (case-insensitive per ISO/IEC 29500-2).
    pub fn has_part(&self, path: &str) -> bool {
        let key = path.trim_start_matches('/').to_ascii_lowercase();
        self.index_by_lower.contains_key(&key)
    }

    /// Lookup entry metadata by case-insensitive OPC part name.
    pub fn entry(&self, path: &str) -> Option<&OpcEntryInfo> {
        let key = path.trim_start_matches('/').to_ascii_lowercase();
        self.index_by_lower
            .get(&key)
            .and_then(|&idx| self.entries.get(idx))
    }

    /// Decompress and verify CRC32 for a named OPC part, deducting from `remaining_budget`.
    pub fn read_part_with_budget(
        &self,
        path: &str,
        remaining_budget: &mut usize,
    ) -> Result<Vec<u8>, OoxmlError> {
        let entry = self
            .entry(path)
            .ok_or_else(|| OoxmlError::InvalidPackage(format!("missing OPC part '{path}'")))?;
        self.read_entry_with_budget(entry, remaining_budget)
    }

    /// Decompress and verify CRC32 for a specific [`OpcEntryInfo`].
    pub fn read_entry_with_budget(
        &self,
        entry: &OpcEntryInfo,
        remaining_budget: &mut usize,
    ) -> Result<Vec<u8>, OoxmlError> {
        if entry.is_dir {
            return Ok(Vec::new());
        }
        let lfh = entry.local_header_offset;
        if lfh + 30 > self.data.len() {
            return Err(OoxmlError::Zip(format!(
                "truncated local file header for '{}'",
                entry.path
            )));
        }
        if self.data.get(lfh..lfh + 4) != Some(&LFH_SIG[..]) {
            return Err(OoxmlError::Zip(format!(
                "invalid local file header signature for '{}'",
                entry.path
            )));
        }
        let lfh_name_len = usize::from(read_u16(self.data, lfh + 26)?);
        let lfh_extra_len = usize::from(read_u16(self.data, lfh + 28)?);
        let payload_start = lfh
            .checked_add(30)
            .and_then(|v| v.checked_add(lfh_name_len))
            .and_then(|v| v.checked_add(lfh_extra_len))
            .ok_or_else(|| OoxmlError::Zip("local header offset overflow".into()))?;
        let payload_end = payload_start
            .checked_add(entry.compressed_size)
            .ok_or_else(|| OoxmlError::Zip("compressed payload length overflow".into()))?;
        let compressed = self.data.get(payload_start..payload_end).ok_or_else(|| {
            OoxmlError::Zip(format!(
                "compressed payload out of bounds for '{}'",
                entry.path
            ))
        })?;

        let budget_cap = self.limits.max_entry_bytes.min(*remaining_budget);
        if entry.uncompressed_size > budget_cap {
            return Err(OoxmlError::SizeLimit(format!(
                "OPC part '{}' exceeds remaining decompression budget ({budget_cap} bytes)",
                entry.path
            )));
        }
        let max_allowed = entry.uncompressed_size.min(budget_cap);
        let out = match entry.method {
            0 => {
                if compressed.len() > max_allowed {
                    *remaining_budget = remaining_budget.saturating_sub(max_allowed);
                    return Err(OoxmlError::SizeLimit(format!(
                        "OPC part '{}' exceeds remaining decompression budget ({max_allowed} bytes)",
                        entry.path
                    )));
                }
                compressed.to_vec()
            }
            8 => decompress_to_vec_with_limit(compressed, max_allowed).map_err(|err| {
                *remaining_budget = remaining_budget.saturating_sub(max_allowed.max(1));
                let msg = format!("{err:?}");
                if msg.contains("OutputTooLarge") {
                    OoxmlError::SizeLimit(format!(
                        "OPC part '{}' inflated beyond limit ({max_allowed} bytes)",
                        entry.path
                    ))
                } else {
                    OoxmlError::Zip(format!(
                        "deflate decompression failed for '{}': {msg}",
                        entry.path
                    ))
                }
            })?,
            other => {
                return Err(OoxmlError::Unsupported(format!(
                    "unsupported ZIP compression method {other} for '{}'",
                    entry.path
                )));
            }
        };

        *remaining_budget = remaining_budget.saturating_sub(out.len());

        let computed_crc = crc32_ieee(&out);
        if computed_crc != entry.crc32 {
            return Err(OoxmlError::Zip(format!(
                "CRC32 mismatch for '{}' (expected {:#010x}, got {:#010x})",
                entry.path, entry.crc32, computed_crc
            )));
        }
        if out.len() != entry.uncompressed_size {
            return Err(OoxmlError::SizeLimit(format!(
                "OPC part '{}' decompressed size ({}) does not match declared size ({})",
                entry.path,
                out.len(),
                entry.uncompressed_size
            )));
        }
        if entry.method != 0
            && out.len() >= OPC_COMPRESSION_RATIO_MIN_UNCOMPRESSED_BYTES
            && self.limits.max_compression_ratio > 0
            && (entry.compressed_size == 0
                || out.len()
                    > entry
                        .compressed_size
                        .saturating_mul(self.limits.max_compression_ratio))
        {
            return Err(OoxmlError::SizeLimit(format!(
                "OPC part '{}' compression ratio exceeds limit ({}:1)",
                entry.path, self.limits.max_compression_ratio
            )));
        }

        Ok(out)
    }

    /// Parse `[Content_Types].xml`.
    pub fn parse_content_types(
        &self,
        remaining_budget: &mut usize,
    ) -> Result<ContentTypes, OoxmlError> {
        let bytes = self.read_part_with_budget("[Content_Types].xml", remaining_budget)?;
        let text = decode_xml_strict(&bytes)?;
        let doc = parse_roxml_bounded_with_depth(
            &text,
            self.limits.max_xml_nodes,
            self.limits.max_xml_depth,
        )?;
        let mut ct = ContentTypes::default();
        for node in doc.descendants().filter(|n| n.is_element()) {
            match node.tag_name().name() {
                "Default" => {
                    if let (Some(ext), Some(mime)) =
                        (node.attribute("Extension"), node.attribute("ContentType"))
                    {
                        ct.defaults
                            .insert(ext.trim().to_ascii_lowercase(), mime.trim().to_owned());
                    }
                }
                "Override" => {
                    if let (Some(part), Some(mime)) =
                        (node.attribute("PartName"), node.attribute("ContentType"))
                    {
                        let norm = part.trim().trim_start_matches('/').to_ascii_lowercase();
                        ct.overrides.insert(norm, mime.trim().to_owned());
                    }
                }
                _ => {}
            }
        }
        Ok(ct)
    }

    /// Parse an OPC `.rels` file and resolve internal targets relative to `source_part_dir`.
    pub fn parse_rels(
        &self,
        rels_path: &str,
        remaining_budget: &mut usize,
    ) -> Result<Vec<OpcRelationship>, OoxmlError> {
        if !self.has_part(rels_path) {
            return Ok(Vec::new());
        }
        let bytes = self.read_part_with_budget(rels_path, remaining_budget)?;
        let text = decode_xml_strict(&bytes)?;
        let doc = parse_roxml_bounded_with_depth(
            &text,
            self.limits.max_xml_nodes,
            self.limits.max_xml_depth,
        )?;
        let base_dir = rels_source_base_dir(rels_path);

        let mut rels = Vec::new();
        for node in doc
            .descendants()
            .filter(|n| n.is_element() && n.tag_name().name() == "Relationship")
        {
            let id = node.attribute("Id").unwrap_or("").trim().to_owned();
            let rel_type = node.attribute("Type").unwrap_or("").trim().to_owned();
            let target = node.attribute("Target").unwrap_or("").trim().to_owned();
            let target_mode_external = node
                .attribute("TargetMode")
                .is_some_and(|m| m.trim().eq_ignore_ascii_case("External"));
            let resolved_target = if target_mode_external {
                None
            } else {
                resolve_opc_target(&base_dir, &target)
            };
            rels.push(OpcRelationship {
                id,
                rel_type,
                target,
                target_mode_external,
                resolved_target,
            });
        }
        Ok(rels)
    }

    /// Classify the [`OoxmlKind`] and return the resolved primary officeDocument part path (if any).
    pub fn classify(
        &self,
        content_types: &ContentTypes,
        root_rels: &[OpcRelationship],
    ) -> (OoxmlKind, Option<String>) {
        let main_target = root_rels
            .iter()
            .find(|r| {
                !r.target_mode_external
                    && (r.rel_type.ends_with("/officeDocument")
                        || r.rel_type
                            == "http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument"
                        || r.rel_type
                            == "http://purl.oclc.org/ooxml/officeDocument/relationships/officeDocument")
            })
            .and_then(|r| r.resolved_target.clone());

        if let Some(ref target) = main_target
            && let Some(ct) = content_types.content_type_for(target)
        {
            let kind = classify_content_type(ct);
            if kind != OoxmlKind::UnknownOpc {
                return (kind, Some(target.clone()));
            }
        }

        // Fallback: inspect all override content types deterministically.
        for (part, ct) in &content_types.overrides {
            let kind = classify_content_type(ct);
            if kind != OoxmlKind::UnknownOpc {
                return (kind, main_target.or_else(|| Some(part.clone())));
            }
        }

        // Path-based fallback when `[Content_Types].xml` uses minimal defaults.
        if self.has_part("word/document.xml") {
            return (OoxmlKind::Docx, Some("word/document.xml".into()));
        }
        if self.has_part("xl/workbook.xml") {
            return (OoxmlKind::Xlsx, Some("xl/workbook.xml".into()));
        }
        if self.has_part("ppt/presentation.xml") {
            return (OoxmlKind::Pptx, Some("ppt/presentation.xml".into()));
        }

        (OoxmlKind::UnknownOpc, main_target)
    }
}

/// Compute the companion `.rels` path for an OPC part (e.g. `word/document.xml` -> `word/_rels/document.xml.rels`).
pub fn rels_path_for_part(part_path: &str) -> String {
    let clean = part_path.trim_start_matches('/');
    match clean.rsplit_once('/') {
        Some((dir, file)) => format!("{dir}/_rels/{file}.rels"),
        None => format!("_rels/{clean}.rels"),
    }
}

/// Return `true` when raw bytes start with an UTF-7 BOM or UTF-7 shifted `<` prefix.
pub(crate) fn has_utf7_prefix(bytes: &[u8]) -> bool {
    if bytes.starts_with(b"+/v8")
        || bytes.starts_with(b"+/v9")
        || bytes.starts_with(b"+/v+")
        || bytes.starts_with(b"+/v/")
    {
        return true;
    }
    let head = &bytes[..bytes.len().min(64)];
    let trimmed = head.trim_ascii_start();
    trimmed.starts_with(b"+ADw")
        || trimmed.starts_with(b"+ADx")
        || trimmed.starts_with(b"+ADy")
        || trimmed.starts_with(b"+ADz")
}

/// Return `true` if raw bytes appear to be XML (UTF-8, UTF-16 BOM/BOM-less, or UTF-7 XML).
pub(crate) fn looks_like_xml_or_utf7(bytes: &[u8]) -> bool {
    if bytes.is_empty() {
        return false;
    }
    if has_utf7_prefix(bytes) {
        return true;
    }
    // UTF-32 BOMs (`FF FE 00 00` / `00 00 FE FF`)
    if bytes.starts_with(&[0xFF, 0xFE, 0x00, 0x00]) || bytes.starts_with(&[0x00, 0x00, 0xFE, 0xFF])
    {
        return true;
    }
    // UTF-16 BOMs or BOM-less UTF-16 leading `<` (`<?`, `<!`, `<tag`)
    if let Some(rest) = bytes.strip_prefix(&[0xFF, 0xFE]) {
        return rest
            .as_chunks::<2>()
            .0
            .iter()
            .copied()
            .take(64)
            .find(|&u| !matches!(u, [b' ' | b'\t' | b'\r' | b'\n', 0]))
            .is_some_and(|u| u == [b'<', 0]);
    }
    if let Some(rest) = bytes.strip_prefix(&[0xFE, 0xFF]) {
        return rest
            .as_chunks::<2>()
            .0
            .iter()
            .copied()
            .take(64)
            .find(|&u| !matches!(u, [0, b' ' | b'\t' | b'\r' | b'\n']))
            .is_some_and(|u| u == [0, b'<']);
    }
    if bytes.len() >= 4 {
        let is_utf16le_lt = bytes[0] == b'<'
            && bytes[1] == 0
            && (bytes[2].is_ascii_alphabetic() || matches!(bytes[2], b'?' | b'!'))
            && bytes[3] == 0;
        let is_utf16be_lt = bytes[0] == 0
            && bytes[1] == b'<'
            && bytes[2] == 0
            && (bytes[3].is_ascii_alphabetic() || matches!(bytes[3], b'?' | b'!'));
        if is_utf16le_lt || is_utf16be_lt {
            return true;
        }
    }
    let rest = bytes.strip_prefix(&[0xEF, 0xBB, 0xBF]).unwrap_or(bytes);
    rest.iter()
        .take(256)
        .copied()
        .find(|b| !b.is_ascii_whitespace())
        .is_some_and(|b| b == b'<')
}

/// Decode XML bytes safely (rejecting UTF-7 and UTF-32) into a UTF-8 `String`.
pub(crate) fn decode_xml_strict(bytes: &[u8]) -> Result<String, OoxmlError> {
    if bytes.is_empty() {
        return Err(OoxmlError::XmlParse("empty XML part".into()));
    }
    if has_utf7_prefix(bytes) {
        return Err(OoxmlError::XmlParse(
            "disallowed UTF-7 encoded XML part".into(),
        ));
    }
    if bytes.starts_with(&[0xFF, 0xFE, 0x00, 0x00]) || bytes.starts_with(&[0x00, 0x00, 0xFE, 0xFF])
    {
        return Err(OoxmlError::XmlParse(
            "unsupported UTF-32 encoded XML part".into(),
        ));
    }
    if let Some(rest) = bytes.strip_prefix(&[0xEF, 0xBB, 0xBF]) {
        let s = std::str::from_utf8(rest)
            .map_err(|e| OoxmlError::XmlParse(format!("invalid UTF-8 XML: {e}")))?;
        if declares_utf7(s) {
            return Err(OoxmlError::XmlParse(
                "disallowed UTF-7 encoding declaration".into(),
            ));
        }
        return Ok(s.to_owned());
    }
    if let Some(rest) = bytes.strip_prefix(&[0xFF, 0xFE]) {
        let (decoded, _, had_errors) = UTF_16LE.decode(rest);
        if had_errors {
            return Err(OoxmlError::XmlParse("invalid UTF-16LE XML".into()));
        }
        if declares_utf7(&decoded) {
            return Err(OoxmlError::XmlParse(
                "disallowed UTF-7 encoding declaration".into(),
            ));
        }
        return Ok(decoded.into_owned());
    }
    if let Some(rest) = bytes.strip_prefix(&[0xFE, 0xFF]) {
        let (decoded, _, had_errors) = UTF_16BE.decode(rest);
        if had_errors {
            return Err(OoxmlError::XmlParse("invalid UTF-16BE XML".into()));
        }
        if declares_utf7(&decoded) {
            return Err(OoxmlError::XmlParse(
                "disallowed UTF-7 encoding declaration".into(),
            ));
        }
        return Ok(decoded.into_owned());
    }
    if bytes.starts_with(&[0x3C, 0x00, 0x3F, 0x00]) {
        let (decoded, _, had_errors) = UTF_16LE.decode(bytes);
        if had_errors {
            return Err(OoxmlError::XmlParse("invalid UTF-16LE XML".into()));
        }
        return Ok(decoded.into_owned());
    }
    if bytes.starts_with(&[0x00, 0x3C, 0x00, 0x3F]) {
        let (decoded, _, had_errors) = UTF_16BE.decode(bytes);
        if had_errors {
            return Err(OoxmlError::XmlParse("invalid UTF-16BE XML".into()));
        }
        return Ok(decoded.into_owned());
    }

    if let Ok(s) = std::str::from_utf8(bytes) {
        if declares_utf7(s) {
            return Err(OoxmlError::XmlParse(
                "disallowed UTF-7 encoding declaration".into(),
            ));
        }
        return Ok(s.to_owned());
    }

    // Check ASCII prolog for Shift_JIS / Windows-1252 declaration.
    let head = String::from_utf8_lossy(&bytes[..bytes.len().min(256)]).to_ascii_lowercase();
    if head.contains("utf-7") {
        return Err(OoxmlError::XmlParse(
            "disallowed UTF-7 encoding declaration".into(),
        ));
    }
    if head.contains("shift_jis") || head.contains("shift-jis") || head.contains("cp932") {
        let (decoded, _, had_errors) = SHIFT_JIS.decode(bytes);
        if !had_errors {
            return Ok(decoded.into_owned());
        }
    }
    if head.contains("iso-8859-1") || head.contains("windows-1252") {
        let (decoded, _, _) = WINDOWS_1252.decode(bytes);
        return Ok(decoded.into_owned());
    }

    Err(OoxmlError::XmlParse(
        "XML part is not valid UTF-8 or a supported declared encoding".into(),
    ))
}

/// Lexical XML security issues detected before DOM parsing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct XmlLexicalRisk {
    pub(crate) kind: &'static str,
    pub(crate) detail: String,
}

/// Scan raw XML text for XXE / DTD / XInclude / UTF-7 / external xml-stylesheet constructs.
pub(crate) fn scan_xml_lexical_risks(text: &str) -> Vec<XmlLexicalRisk> {
    let mut risks = Vec::new();
    let lower = text.to_ascii_lowercase();
    if declares_utf7(text) || has_utf7_prefix(text.as_bytes()) {
        risks.push(XmlLexicalRisk {
            kind: "utf7_encoding",
            detail: "disallowed UTF-7 encoding in XML part".into(),
        });
    }
    if lower.contains("<!doctype") {
        risks.push(XmlLexicalRisk {
            kind: "doctype_declaration",
            detail: "DOCTYPE declaration detected inside OOXML XML part (XXE/DTD risk)".into(),
        });
    }
    if lower.contains("<!entity") {
        risks.push(XmlLexicalRisk {
            kind: "entity_declaration",
            detail: "ENTITY declaration detected inside OOXML XML part (XXE/Billion Laughs risk)"
                .into(),
        });
    }
    if lower.contains("http://www.w3.org/2001/xinclude")
        || lower.contains("http://www.w3.org/2003/xinclude")
        || lower.contains("<xi:include")
    {
        risks.push(XmlLexicalRisk {
            kind: "xinclude_directive",
            detail: "XInclude directive detected inside OOXML XML part".into(),
        });
    }
    if has_external_stylesheet_pi(text) {
        risks.push(XmlLexicalRisk {
            kind: "external_stylesheet_pi",
            detail: "external or traversal <?xml-stylesheet?> PI detected inside OOXML XML part"
                .into(),
        });
    }
    risks
}

/// Parse an XML string with `roxmltree`, rejecting DTDs and enforcing strict node count and
/// default element nesting depth (`MAX_OPC_XML_DEPTH`) bounds.
pub(crate) fn parse_roxml_bounded(
    text: &str,
    max_nodes: usize,
) -> Result<roxmltree::Document<'_>, OoxmlError> {
    parse_roxml_bounded_with_depth(text, max_nodes, MAX_OPC_XML_DEPTH)
}

/// Parse an XML string with `roxmltree`, rejecting DTDs and enforcing explicit node count and
/// iterative element nesting depth bounds.
pub(crate) fn parse_roxml_bounded_with_depth(
    text: &str,
    max_nodes: usize,
    max_depth: usize,
) -> Result<roxmltree::Document<'_>, OoxmlError> {
    let opts = roxmltree::ParsingOptions {
        allow_dtd: false,
        nodes_limit: u32::try_from(max_nodes).unwrap_or(u32::MAX),
        ..roxmltree::ParsingOptions::default()
    };
    let doc = roxmltree::Document::parse_with_options(text, opts)
        .map_err(|e| OoxmlError::XmlParse(e.to_string()))?;
    check_max_xml_depth(&doc, max_depth)?;
    Ok(doc)
}

fn check_max_xml_depth(doc: &roxmltree::Document<'_>, max_depth: usize) -> Result<(), OoxmlError> {
    let mut stack: Vec<(roxmltree::Node<'_, '_>, usize)> = vec![(doc.root(), 0)];
    while let Some((node, depth)) = stack.pop() {
        if depth > max_depth {
            return Err(OoxmlError::SizeLimit(format!(
                "XML nesting depth exceeds limit ({max_depth})"
            )));
        }
        let next_depth = depth + 1;
        for child in node.children() {
            if child.is_element() {
                stack.push((child, next_depth));
            }
        }
    }
    Ok(())
}

pub(crate) fn decode_xml_char_refs(input: &str) -> String {
    if !input.contains('&') {
        return input.to_owned();
    }
    let mut out = String::with_capacity(input.len());
    let mut rest = input;
    while let Some(amp) = rest.find('&') {
        out.push_str(&rest[..amp]);
        let after = &rest[amp + 1..];
        if let Some(semi) = after.as_bytes().iter().take(12).position(|&b| b == b';') {
            let ent = &after[..semi];
            let decoded = match ent {
                "amp" => Some('&'),
                "lt" => Some('<'),
                "gt" => Some('>'),
                "quot" => Some('"'),
                "apos" => Some('\''),
                _ if ent.starts_with("#x") || ent.starts_with("#X") => {
                    u32::from_str_radix(&ent[2..], 16)
                        .ok()
                        .and_then(char::from_u32)
                }
                _ if ent.starts_with('#') => ent[1..].parse::<u32>().ok().and_then(char::from_u32),
                _ => None,
            };
            if let Some(ch) = decoded {
                out.push(ch);
                rest = &after[semi + 1..];
                continue;
            }
        }
        out.push('&');
        rest = after;
    }
    out.push_str(rest);
    out
}

pub(crate) fn decode_percent_ascii_for_check(input: &str) -> String {
    if !input.contains('%') {
        return input.to_owned();
    }
    let bytes = input.as_bytes();
    let mut out = String::with_capacity(input.len());
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && let (Some(hi), Some(lo)) = (hex_nibble(bytes[i + 1]), hex_nibble(bytes[i + 2]))
        {
            let val = (hi << 4) | lo;
            if val <= 0x7F {
                out.push(char::from(val));
                i += 3;
                continue;
            }
        }
        let Some(ch) = input[i..].chars().next() else {
            break;
        };
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn is_external_or_traversal_uri_single(uri: &str) -> bool {
    let trimmed = uri.trim();
    if trimmed.is_empty() {
        return false;
    }
    if uri.chars().any(char::is_control)
        || trimmed.starts_with("//")
        || trimmed.starts_with('/')
        || trimmed.starts_with('\\')
        || trimmed.split(['/', '\\']).any(|seg| seg == "..")
    {
        return true;
    }
    let b = trimmed.as_bytes();
    if b.len() >= 3 && b[0].is_ascii_alphabetic() && b[1] == b':' && matches!(b[2], b'/' | b'\\') {
        return true;
    }
    let compact: String = trimmed
        .chars()
        .filter(|c| !c.is_whitespace() && !c.is_control())
        .collect();
    if let Some((scheme, _)) = compact.split_once(':') {
        let sb = scheme.as_bytes();
        if !sb.is_empty()
            && sb[0].is_ascii_alphabetic()
            && sb[1..]
                .iter()
                .all(|&ch| ch.is_ascii_alphanumeric() || matches!(ch, b'+' | b'-' | b'.'))
        {
            return true;
        }
    }
    false
}

pub(crate) fn is_external_or_traversal_uri(uri: &str) -> bool {
    let pct = decode_percent_ascii_for_check(uri);
    is_external_or_traversal_uri_single(uri) || is_external_or_traversal_uri_single(&pct)
}

pub(crate) fn is_dangerous_xlink_scheme(uri: &str) -> bool {
    let pct = decode_percent_ascii_for_check(uri);
    [uri, pct.as_str()].into_iter().any(|candidate| {
        let compact: String = candidate
            .to_ascii_lowercase()
            .chars()
            .filter(|c| !c.is_whitespace() && !c.is_control())
            .collect();
        compact.starts_with("javascript:")
            || compact.starts_with("vbscript:")
            || compact.starts_with("file:")
            || compact.starts_with("data:")
            || compact.starts_with("blob:")
            || compact.starts_with("gopher:")
            || compact.starts_with("php:")
            || compact.starts_with("expect:")
            || compact.starts_with("jar:")
            || compact.starts_with("netdoc:")
            || compact.starts_with("ldap:")
            || compact.starts_with("ldaps:")
            || compact.starts_with("dict:")
            || compact.starts_with("smb:")
    })
}

fn has_external_stylesheet_pi(xml: &str) -> bool {
    let bytes = xml.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i..].starts_with(b"<!--") {
            if let Some(end) = bytes[i + 4..].windows(3).position(|w| w == b"-->") {
                i += 4 + end + 3;
                continue;
            }
            break;
        }
        if bytes[i..].starts_with(b"<![CDATA[") {
            if let Some(end) = bytes[i + 9..].windows(3).position(|w| w == b"]]>") {
                i += 9 + end + 3;
                continue;
            }
            break;
        }
        if bytes.len() - i >= 16 && bytes[i..i + 16].eq_ignore_ascii_case(b"<?xml-stylesheet") {
            let end = bytes[i + 2..]
                .windows(2)
                .position(|w| w == b"?>")
                .map_or(bytes.len(), |p| i + 2 + p + 2);
            let pi = &xml[i..end];
            if let Some(raw_href) = extract_pseudo_attr(pi, "href") {
                let decoded = decode_xml_char_refs(&raw_href);
                if decoded.chars().any(char::is_control) || is_external_or_traversal_uri(&decoded) {
                    return true;
                }
            }
            i = end;
            continue;
        }
        i += 1;
    }
    false
}

fn extract_pseudo_attr(pi: &str, name: &str) -> Option<String> {
    let bytes = pi.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        let start = i;
        while i < bytes.len()
            && (bytes[i].is_ascii_alphanumeric() || matches!(bytes[i], b'-' | b'_' | b':'))
        {
            i += 1;
        }
        if i == start {
            i += 1;
            continue;
        }
        let key = &pi[start..i];
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if bytes.get(i) != Some(&b'=') {
            continue;
        }
        i += 1;
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        let Some(&q @ (b'"' | b'\'')) = bytes.get(i) else {
            continue;
        };
        i += 1;
        let vstart = i;
        while i < bytes.len() && bytes[i] != q {
            i += 1;
        }
        if key.eq_ignore_ascii_case(name) {
            return Some(pi[vstart..i].to_owned());
        }
        if i < bytes.len() {
            i += 1;
        }
    }
    None
}

/// Read, strictly decode, and lexically vet an OPC XML part without parsing the DOM twice.
///
/// Callers must pass the returned XML text to [`parse_roxml_bounded`].
pub(crate) fn read_safe_xml_text(
    pkg: &OpcPackage<'_>,
    path: &str,
    remaining_budget: &mut usize,
) -> Result<String, OoxmlError> {
    let bytes = pkg.read_part_with_budget(path, remaining_budget)?;
    let text = decode_xml_strict(&bytes)?;
    let risks = scan_xml_lexical_risks(&text);
    if let Some(first) = risks.first() {
        return Err(OoxmlError::XmlParse(format!(
            "rejected unsafe XML part '{path}': {}",
            first.detail
        )));
    }
    Ok(text)
}

/// Sniff media asset MIME type from magic bytes and return `(mime, is_safe_web_image)`.
pub fn sniff_media_mime(bytes: &[u8]) -> (&'static str, bool) {
    if bytes.starts_with(&[0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A]) {
        return ("image/png", true);
    }
    if bytes.starts_with(&[0xFF, 0xD8, 0xFF]) {
        return ("image/jpeg", true);
    }
    if bytes.starts_with(b"GIF87a") || bytes.starts_with(b"GIF89a") {
        return ("image/gif", true);
    }
    if bytes.len() >= 12 && bytes.starts_with(b"RIFF") && &bytes[8..12] == b"WEBP" {
        return ("image/webp", true);
    }
    if bytes.starts_with(b"BM") {
        return ("image/bmp", false);
    }
    if bytes.starts_with(b"II*\0") || bytes.starts_with(b"MM\0*") {
        return ("image/tiff", false);
    }
    // Windows Enhanced Metafile (EMF): record type 1 + " EMF" at offset 40.
    if bytes.len() >= 44
        && bytes.starts_with(&[0x01, 0x00, 0x00, 0x00])
        && &bytes[40..44] == b" EMF"
    {
        return ("image/x-emf", false);
    }
    // Aldus Placeable WMF or standard WMF.
    if bytes.starts_with(&[0xD7, 0xCD, 0xC6, 0x9A])
        || bytes.starts_with(&[0x01, 0x00, 0x09, 0x00])
        || bytes.starts_with(&[0x02, 0x00, 0x09, 0x00])
    {
        return ("image/x-wmf", false);
    }
    // SVG (not auto-safe without CDR sanitization; still identified as image/svg+xml).
    let head = String::from_utf8_lossy(&bytes[..bytes.len().min(512)]).to_ascii_lowercase();
    if head.contains("<svg") {
        return ("image/svg+xml", false);
    }
    if is_cfb_container(bytes) {
        return ("application/x-ole-storage", false);
    }
    ("application/octet-stream", false)
}

fn classify_content_type(ct: &str) -> OoxmlKind {
    let low = ct.to_ascii_lowercase();
    if low.contains("wordprocessingml.document.main")
        || low.contains("wordprocessingml.template.main")
        || low.contains("ms-word.document.macroenabled.main")
        || low.contains("ms-word.template.macroenabledtemplate.main")
    {
        return OoxmlKind::Docx;
    }
    if low.contains("spreadsheetml.sheet.main")
        || low.contains("spreadsheetml.template.main")
        || low.contains("ms-excel.sheet.macroenabled.main")
        || low.contains("ms-excel.template.macroenabled.main")
        || low.contains("ms-excel.addin.macroenabled.main")
    {
        return OoxmlKind::Xlsx;
    }
    if low.contains("presentationml.presentation.main")
        || low.contains("presentationml.template.main")
        || low.contains("presentationml.slideshow.main")
        || low.contains("ms-powerpoint.presentation.macroenabled.main")
        || low.contains("ms-powerpoint.slideshow.macroenabled.main")
        || low.contains("ms-powerpoint.template.macroenabled.main")
    {
        return OoxmlKind::Pptx;
    }
    OoxmlKind::UnknownOpc
}

fn rels_source_base_dir(rels_path: &str) -> String {
    let clean = rels_path.trim_start_matches('/');
    if let Some((prefix, _)) = clean.rsplit_once("/_rels/") {
        prefix.to_owned()
    } else if clean.starts_with("_rels/") {
        String::new()
    } else if let Some((dir, _)) = clean.rsplit_once('/') {
        dir.to_owned()
    } else {
        String::new()
    }
}

pub(crate) fn resolve_opc_target(base_dir: &str, target: &str) -> Option<String> {
    let cleaned = target.split('#').next().unwrap_or(target).trim();
    if cleaned.is_empty() || cleaned.contains('\0') {
        return None;
    }
    let normalized = cleaned.replace('\\', "/");
    let combined = if let Some(rooted) = normalized.strip_prefix('/') {
        rooted.to_owned()
    } else if base_dir.is_empty() {
        normalized
    } else {
        format!("{base_dir}/{normalized}")
    };

    let mut stack: Vec<&str> = Vec::new();
    for seg in combined.split('/') {
        match seg {
            "" | "." => {}
            ".." => {
                stack.pop()?;
            }
            part => stack.push(part),
        }
    }
    if stack.is_empty() {
        None
    } else {
        Some(stack.join("/"))
    }
}

fn normalize_opc_path(raw: &str) -> Result<String, OoxmlError> {
    if raw.contains('\0') {
        return Err(OoxmlError::Zip("NUL byte in ZIP entry path".into()));
    }
    let replaced = raw.replace('\\', "/");
    let trimmed = replaced.trim_end_matches('/');
    if trimmed.is_empty() {
        return Ok(String::new());
    }
    if trimmed.starts_with('/') {
        return Err(OoxmlError::Zip(format!(
            "absolute ZIP entry path rejected: '{raw}'"
        )));
    }
    let bytes = trimmed.as_bytes();
    if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
        return Err(OoxmlError::Zip(format!(
            "drive-letter ZIP entry path rejected: '{raw}'"
        )));
    }

    let mut segments = Vec::new();
    for seg in trimmed.split('/') {
        if seg.is_empty() || seg == "." {
            continue;
        }
        if seg == ".." {
            return Err(OoxmlError::Zip(format!(
                "path traversal in ZIP entry rejected: '{raw}'"
            )));
        }
        if seg.chars().any(|c| c.is_control()) {
            return Err(OoxmlError::Zip(format!(
                "control character in ZIP entry path rejected: '{raw}'"
            )));
        }
        segments.push(seg);
    }
    Ok(segments.join("/"))
}

fn decode_zip_name(raw: &[u8], utf8_flag: bool) -> String {
    if utf8_flag || std::str::from_utf8(raw).is_ok() {
        return String::from_utf8_lossy(raw).into_owned();
    }
    let (decoded, _, _) = SHIFT_JIS.decode(raw);
    decoded.into_owned()
}

fn find_eocd(data: &[u8]) -> Option<usize> {
    if data.len() < 22 {
        return None;
    }
    let min_pos = data.len().saturating_sub(22 + 65_535);
    let mut pos = data.len() - 22;
    loop {
        if data.get(pos..pos + 4) == Some(&EOCD_SIG[..])
            && let Ok(comment_len) = read_u16(data, pos + 20)
            && pos + 22 + usize::from(comment_len) == data.len()
        {
            return Some(pos);
        }
        if pos == min_pos {
            return None;
        }
        pos -= 1;
    }
}

fn read_u16(data: &[u8], offset: usize) -> Result<u16, OoxmlError> {
    let slice = data
        .get(offset..offset + 2)
        .ok_or_else(|| OoxmlError::Zip("unexpected EOF reading u16".into()))?;
    Ok(u16::from_le_bytes([slice[0], slice[1]]))
}

fn read_u32(data: &[u8], offset: usize) -> Result<u32, OoxmlError> {
    let slice = data
        .get(offset..offset + 4)
        .ok_or_else(|| OoxmlError::Zip("unexpected EOF reading u32".into()))?;
    Ok(u32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]]))
}

fn declares_utf7(s: &str) -> bool {
    let head: String = s.chars().take(256).collect();
    if let Some(enc) = extract_pseudo_attr(&head, "encoding")
        && enc.trim().eq_ignore_ascii_case("utf-7")
    {
        return true;
    }
    let lower = head.to_ascii_lowercase();
    lower.contains("utf-7\"") || lower.contains("utf-7'")
}

fn contains_subslice(haystack: &[u8], needle: &[u8]) -> bool {
    if needle.is_empty() || haystack.len() < needle.len() {
        return false;
    }
    haystack.windows(needle.len()).any(|w| w == needle)
}

const CRC32_IEEE_TABLE: [u32; 256] = {
    let mut table = [0u32; 256];
    let mut i = 0u32;
    while i < 256 {
        let mut crc = i;
        let mut bit = 0;
        while bit < 8 {
            if (crc & 1) != 0 {
                crc = (crc >> 1) ^ 0xEDB8_8320;
            } else {
                crc >>= 1;
            }
            bit += 1;
        }
        table[i as usize] = crc;
        i += 1;
    }
    table
};

/// Standard IEEE 802.3 CRC32 (matches ZIP Central Directory CRC-32).
pub(crate) fn crc32_ieee(bytes: &[u8]) -> u32 {
    let mut crc: u32 = 0xFFFF_FFFF;
    for &b in bytes {
        crc = (crc >> 8) ^ CRC32_IEEE_TABLE[((crc ^ u32::from(b)) & 0xFF) as usize];
    }
    !crc
}
