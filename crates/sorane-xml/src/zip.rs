// SPDX-License-Identifier: MIT OR Apache-2.0

//! Pure-Rust bounded ZIP reader using the Central Directory, with CP932/Shift_JIS
//! filename decoding, Zip-Slip protection, and bounded nested-ZIP expansion.

use std::collections::{BTreeMap, BTreeSet};

use encoding_rs::SHIFT_JIS;
use miniz_oxide::inflate::decompress_to_vec_with_limit;

use crate::error::GovXmlError;

/// Maximum number of entries allowed in a single ZIP archive.
pub const MAX_ZIP_ENTRIES: usize = 256;
/// Maximum uncompressed size allowed for a single ZIP entry (16 MiB).
pub const MAX_ENTRY_BYTES: usize = 16 * 1024 * 1024;
/// Maximum cumulative uncompressed bytes allowed across an archive (64 MiB).
pub const MAX_TOTAL_BYTES: usize = 64 * 1024 * 1024;
/// Maximum allowed uncompressed-to-compressed ratio for deflated ZIP entries (`100:1`).
pub const MAX_COMPRESSION_RATIO: usize = 100;
/// Minimum uncompressed size (64 KiB) before enforcing [`MAX_COMPRESSION_RATIO`],
/// avoiding false positives on tiny repetitive XML/XSD entries.
const COMPRESSION_RATIO_MIN_UNCOMPRESSED_BYTES: usize = 64 * 1024;

const EOCD_SIG: [u8; 4] = [0x50, 0x4B, 0x05, 0x06];
const CD_SIG: [u8; 4] = [0x50, 0x4B, 0x01, 0x02];
const LFH_SIG: [u8; 4] = [0x50, 0x4B, 0x03, 0x04];
const UTF8_FLAG: u16 = 0x0800;

/// Metadata for a single file entry inside a [`ZipArchive`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ZipEntryInfo {
    /// Normalized forward-slash relative path within the archive.
    pub name: String,
    /// Compression method (`0` = stored, `8` = deflate).
    pub method: u16,
    /// Compressed byte length declared in the Central Directory.
    pub compressed_size: usize,
    /// Uncompressed byte length declared in the Central Directory.
    pub uncompressed_size: usize,
    crc32: u32,
    local_header_offset: usize,
    #[cfg(feature = "signature-verification")]
    flags: u16,
    #[cfg(feature = "signature-verification")]
    name_range: std::ops::Range<usize>,
    is_dir: bool,
}

/// Expanded ZIP entries preserving duplicates along with any duplicate normalized paths detected.
pub(crate) struct ExpandedZipEntries {
    pub(crate) entries: Vec<(String, Vec<u8>)>,
    pub(crate) duplicate_paths: Vec<String>,
}

/// Bounded read-only ZIP archive backed by an in-memory byte slice.
#[derive(Debug, Clone)]
pub struct ZipArchive<'a> {
    data: &'a [u8],
    entries: Vec<ZipEntryInfo>,
}

impl<'a> ZipArchive<'a> {
    /// Parse the Central Directory of a ZIP archive and validate all entry paths and limits.
    pub fn open(data: &'a [u8]) -> Result<Self, GovXmlError> {
        if !data.starts_with(&LFH_SIG) && !data.starts_with(&EOCD_SIG) {
            return Err(GovXmlError::Zip("missing ZIP magic bytes".into()));
        }
        let eocd_pos = find_eocd(data)
            .ok_or_else(|| GovXmlError::Zip("end-of-central-directory record not found".into()))?;
        if eocd_pos + 22 > data.len() {
            return Err(GovXmlError::Zip("truncated EOCD record".into()));
        }
        let disk_number = read_u16(data, eocd_pos + 4);
        let cd_disk = read_u16(data, eocd_pos + 6);
        let disk_entries = read_u16(data, eocd_pos + 8) as usize;
        let total_entries = read_u16(data, eocd_pos + 10) as usize;
        if disk_number != 0 || cd_disk != 0 || disk_entries != total_entries {
            return Err(GovXmlError::Zip(
                "multi-disk or inconsistent ZIP EOCD rejected".into(),
            ));
        }
        if total_entries > MAX_ZIP_ENTRIES {
            return Err(GovXmlError::SizeLimit(format!(
                "ZIP contains {total_entries} entries (limit {MAX_ZIP_ENTRIES})"
            )));
        }
        let cd_size = read_u32(data, eocd_pos + 12) as usize;
        let cd_offset = read_u32(data, eocd_pos + 16) as usize;
        let cd_end = cd_offset
            .checked_add(cd_size)
            .ok_or_else(|| GovXmlError::Zip("central directory offset overflow".into()))?;
        if cd_end > eocd_pos || cd_end > data.len() {
            return Err(GovXmlError::Zip("central directory out of bounds".into()));
        }

        let mut entries = Vec::with_capacity(total_entries);
        let mut lfh_spans: Vec<(usize, usize)> = Vec::with_capacity(total_entries);
        let mut pos = cd_offset;
        let mut total_uncompressed: usize = 0;
        let mut total_deflated_uncompressed: usize = 0;
        let mut total_deflated_compressed: usize = 0;

        for _ in 0..total_entries {
            if pos + 46 > cd_end {
                return Err(GovXmlError::Zip("truncated central directory entry".into()));
            }
            if data[pos..pos + 4] != CD_SIG {
                return Err(GovXmlError::Zip(
                    "invalid central directory signature".into(),
                ));
            }
            let version_made_by = read_u16(data, pos + 4);
            let flags = read_u16(data, pos + 8);
            if (flags & 1) != 0 {
                return Err(GovXmlError::Unsupported(
                    "encrypted ZIP entries are not supported".into(),
                ));
            }
            let method = read_u16(data, pos + 10);
            let crc32 = read_u32(data, pos + 16);
            let compressed_size = read_u32(data, pos + 20) as usize;
            let uncompressed_size = read_u32(data, pos + 24) as usize;
            let name_len = read_u16(data, pos + 28) as usize;
            let extra_len = read_u16(data, pos + 30) as usize;
            let comment_len = read_u16(data, pos + 32) as usize;
            let external_attrs = read_u32(data, pos + 38);
            let local_header_offset = read_u32(data, pos + 42) as usize;

            let meta_end = pos + 46;
            let name_end = meta_end
                .checked_add(name_len)
                .ok_or_else(|| GovXmlError::Zip("entry name length overflow".into()))?;
            let next_pos = name_end
                .checked_add(extra_len)
                .and_then(|v| v.checked_add(comment_len))
                .ok_or_else(|| GovXmlError::Zip("entry record overflow".into()))?;
            if next_pos > cd_end {
                return Err(GovXmlError::Zip("central directory entry overflows".into()));
            }

            let raw_name = &data[meta_end..name_end];
            let decoded_name = decode_entry_name(raw_name, (flags & UTF8_FLAG) != 0);
            let is_dir = decoded_name.ends_with('/') || decoded_name.ends_with('\\');
            let name = normalize_entry_path(&decoded_name, is_dir)?;

            // Reject Unix/macOS symlinks and special device/FIFO/socket files, as well as Windows
            // NTFS reparse points (`FILE_ATTRIBUTE_REPARSE_POINT == 0x0400`).
            let host_os = version_made_by >> 8;
            if matches!(host_os, 3 | 19) {
                let mode_type = (external_attrs >> 16) & 0o170000;
                if matches!(
                    mode_type,
                    0o120000 | 0o010000 | 0o020000 | 0o060000 | 0o140000
                ) {
                    return Err(GovXmlError::Zip(format!(
                        "unsafe ZIP symlink or special file entry rejected: '{name}'"
                    )));
                }
            } else if matches!(host_os, 0 | 10 | 11 | 14) && (external_attrs & 0x0400) != 0 {
                return Err(GovXmlError::Zip(format!(
                    "unsafe ZIP reparse point entry rejected: '{name}'"
                )));
            }

            if is_dir {
                if compressed_size != 0 || uncompressed_size != 0 {
                    return Err(GovXmlError::Zip(format!(
                        "directory ZIP entry '{name}' must not carry payload bytes"
                    )));
                }
            } else {
                if uncompressed_size > MAX_ENTRY_BYTES {
                    return Err(GovXmlError::SizeLimit(format!(
                        "ZIP entry '{name}' declares {uncompressed_size} bytes (limit {MAX_ENTRY_BYTES})"
                    )));
                }
                if method == 0 && compressed_size != uncompressed_size {
                    return Err(GovXmlError::Zip(format!(
                        "stored ZIP entry '{name}' has mismatched compressed ({compressed_size}) and uncompressed ({uncompressed_size}) sizes"
                    )));
                }
                if method != 0 {
                    if uncompressed_size >= COMPRESSION_RATIO_MIN_UNCOMPRESSED_BYTES
                        && (compressed_size == 0
                            || uncompressed_size
                                > compressed_size.saturating_mul(MAX_COMPRESSION_RATIO))
                    {
                        return Err(GovXmlError::SizeLimit(format!(
                            "ZIP entry '{name}' compression ratio exceeds limit ({MAX_COMPRESSION_RATIO}:1; compressed={compressed_size}, uncompressed={uncompressed_size})"
                        )));
                    }
                    total_deflated_uncompressed =
                        total_deflated_uncompressed.saturating_add(uncompressed_size);
                    total_deflated_compressed =
                        total_deflated_compressed.saturating_add(compressed_size);
                }
                total_uncompressed = total_uncompressed
                    .checked_add(uncompressed_size)
                    .ok_or_else(|| GovXmlError::SizeLimit("ZIP total size overflow".into()))?;
                if total_uncompressed > MAX_TOTAL_BYTES {
                    return Err(GovXmlError::SizeLimit(format!(
                        "ZIP total uncompressed size exceeds {MAX_TOTAL_BYTES} bytes"
                    )));
                }
                // Validate Local File Header span and CD/LFH consistency to defeat overlapping-LFH
                // ZIP bombs and header-mismatch smuggling.
                let span_end = lfh_data_span_checked(
                    data,
                    local_header_offset,
                    method,
                    crc32,
                    compressed_size,
                    uncompressed_size,
                    raw_name,
                    &name,
                )?
                .1;
                if span_end > cd_offset {
                    return Err(GovXmlError::Zip(format!(
                        "ZIP entry '{name}' overlaps central directory"
                    )));
                }
                lfh_spans.push((local_header_offset, span_end));
            }

            entries.push(ZipEntryInfo {
                name,
                method,
                compressed_size,
                uncompressed_size,
                crc32,
                local_header_offset,
                #[cfg(feature = "signature-verification")]
                flags,
                #[cfg(feature = "signature-verification")]
                name_range: meta_end..name_end,
                is_dir,
            });
            pos = next_pos;
        }

        if pos != cd_end {
            return Err(GovXmlError::Zip(
                "trailing unparsed bytes in ZIP central directory".into(),
            ));
        }

        if total_deflated_uncompressed >= COMPRESSION_RATIO_MIN_UNCOMPRESSED_BYTES
            && (total_deflated_compressed == 0
                || total_deflated_uncompressed
                    > total_deflated_compressed.saturating_mul(MAX_COMPRESSION_RATIO))
        {
            return Err(GovXmlError::SizeLimit(format!(
                "ZIP archive cumulative compression ratio exceeds limit ({MAX_COMPRESSION_RATIO}:1)"
            )));
        }

        lfh_spans.sort_unstable();
        for pair in lfh_spans.windows(2) {
            if pair[0].1 > pair[1].0 {
                return Err(GovXmlError::SizeLimit(
                    "overlapping ZIP entry payloads detected (ZIP bomb risk)".into(),
                ));
            }
        }

        Ok(Self { data, entries })
    }

    /// Return metadata for all non-directory entries in archive order.
    pub fn entries(&self) -> impl Iterator<Item = &ZipEntryInfo> {
        self.entries.iter().filter(|e| !e.is_dir)
    }

    /// Return sorted non-directory entry paths.
    pub fn names(&self) -> Vec<String> {
        let mut names: Vec<String> = self.entries().map(|e| e.name.clone()).collect();
        names.sort();
        names
    }

    /// Extract and decompress a single entry by its normalized path.
    pub fn read_entry(&self, name: &str) -> Result<Option<Vec<u8>>, GovXmlError> {
        let mut budget = MAX_ENTRY_BYTES;
        self.read_entry_with_budget(name, &mut budget)
    }

    /// Extract and decompress a single entry by name while enforcing a caller-tracked cumulative
    /// byte budget, verifying declared uncompressed size and IEEE CRC-32.
    pub(crate) fn read_entry_with_budget(
        &self,
        name: &str,
        remaining_budget: &mut usize,
    ) -> Result<Option<Vec<u8>>, GovXmlError> {
        let Some(entry) = self.entries.iter().find(|e| !e.is_dir && e.name == name) else {
            return Ok(None);
        };
        self.read_entry_info_with_budget(entry, remaining_budget)
            .map(Some)
    }

    /// Extract and decompress a specific [`ZipEntryInfo`] directly from its `local_header_offset`
    /// while enforcing a caller-tracked cumulative byte budget, verifying declared uncompressed
    /// size and IEEE CRC-32.
    pub(crate) fn read_entry_info_with_budget(
        &self,
        entry: &ZipEntryInfo,
        remaining_budget: &mut usize,
    ) -> Result<Vec<u8>, GovXmlError> {
        let name = &entry.name;
        let (data_start, data_end) = lfh_data_span(
            self.data,
            entry.local_header_offset,
            entry.compressed_size,
            name,
        )?;
        let compressed = &self.data[data_start..data_end];
        let max_allowed = MAX_ENTRY_BYTES.min(*remaining_budget);
        if entry.uncompressed_size > max_allowed {
            return Err(GovXmlError::SizeLimit(format!(
                "ZIP entry '{name}' exceeds remaining byte budget ({max_allowed} bytes)"
            )));
        }
        let limit = entry
            .uncompressed_size
            .min(MAX_ENTRY_BYTES)
            .min(*remaining_budget);
        let bytes = match entry.method {
            0 => {
                if compressed.len() > limit {
                    return Err(GovXmlError::SizeLimit(format!(
                        "ZIP entry '{name}' exceeds remaining byte budget ({limit} bytes)"
                    )));
                }
                compressed.to_vec()
            }
            8 => decompress_to_vec_with_limit(compressed, limit).map_err(|err| {
                GovXmlError::SizeLimit(format!(
                    "deflate decompression failed or exceeded limit for '{name}': {err:?}"
                ))
            })?,
            other => {
                return Err(GovXmlError::Unsupported(format!(
                    "unsupported ZIP compression method {other} for '{name}'"
                )));
            }
        };
        if bytes.len() != entry.uncompressed_size {
            return Err(GovXmlError::SizeLimit(format!(
                "ZIP entry '{name}' decompressed size ({}) does not match declared size ({})",
                bytes.len(),
                entry.uncompressed_size
            )));
        }
        if entry.method != 0
            && bytes.len() >= COMPRESSION_RATIO_MIN_UNCOMPRESSED_BYTES
            && (entry.compressed_size == 0
                || bytes.len() > entry.compressed_size.saturating_mul(MAX_COMPRESSION_RATIO))
        {
            return Err(GovXmlError::SizeLimit(format!(
                "ZIP entry '{name}' compression ratio exceeds limit ({MAX_COMPRESSION_RATIO}:1)"
            )));
        }
        if crc32_ieee(&bytes) != entry.crc32 {
            return Err(GovXmlError::Zip(format!(
                "ZIP entry '{name}' CRC-32 checksum mismatch"
            )));
        }
        *remaining_budget = remaining_budget.saturating_sub(bytes.len());
        Ok(bytes)
    }

    /// Read an entry for signature verification, requiring consistent ZIP headers.
    #[cfg(feature = "signature-verification")]
    pub(crate) fn read_signed_entry(&self, entry: &ZipEntryInfo) -> Result<Vec<u8>, GovXmlError> {
        let invalid = || GovXmlError::Zip(format!("inconsistent ZIP headers for '{}'", entry.name));
        let offset = entry.local_header_offset;
        let header = self
            .data
            .get(offset..offset.saturating_add(30))
            .ok_or_else(invalid)?;
        let flags = read_u16(header, 6);
        let length = usize::from(read_u16(header, 26));
        let name_start = offset + header.len();
        let local_name = self
            .data
            .get(name_start..name_start.saturating_add(length))
            .ok_or_else(invalid)?;
        if header[..4] != LFH_SIG
            || flags & 1 != 0
            || flags != entry.flags
            || read_u16(header, 8) != entry.method
            || local_name != &self.data[entry.name_range.clone()]
        {
            return Err(invalid());
        }
        let mut budget = MAX_ENTRY_BYTES;
        let bytes = self.read_entry_info_with_budget(entry, &mut budget)?;
        if bytes.len() != entry.uncompressed_size {
            return Err(invalid());
        }
        Ok(bytes)
    }

    /// Expand all entries into a sorted map, recursively expanding nested `.zip` archives
    /// up to `max_depth` levels (for e-Gov bulk download double-ZIPs).
    pub fn expand_nested_zips(
        &self,
        max_depth: usize,
    ) -> Result<BTreeMap<String, Vec<u8>>, GovXmlError> {
        let mut out = BTreeMap::new();
        let mut seen = BTreeSet::new();
        let mut remaining_budget: usize = MAX_TOTAL_BYTES;
        let mut file_count: usize = 0;
        self.expand_into(
            "",
            max_depth,
            &mut out,
            &mut seen,
            &mut remaining_budget,
            &mut file_count,
        )?;
        Ok(out)
    }

    /// Expand every entry directly by local header offset (preserving duplicate entries rather
    /// than overwriting them) and collect any duplicate normalized paths detected at any level.
    pub(crate) fn expand_nested_zips_all(
        &self,
        max_depth: usize,
    ) -> Result<ExpandedZipEntries, GovXmlError> {
        let mut entries = Vec::new();
        let mut duplicate_paths = Vec::new();
        let mut seen = BTreeSet::new();
        let mut remaining_budget: usize = MAX_TOTAL_BYTES;
        let mut file_count: usize = 0;
        self.expand_all_into(
            "",
            max_depth,
            &mut entries,
            &mut duplicate_paths,
            &mut seen,
            &mut remaining_budget,
            &mut file_count,
        )?;
        Ok(ExpandedZipEntries {
            entries,
            duplicate_paths,
        })
    }

    fn expand_into(
        &self,
        prefix: &str,
        remaining_depth: usize,
        out: &mut BTreeMap<String, Vec<u8>>,
        seen: &mut BTreeSet<String>,
        remaining_budget: &mut usize,
        file_count: &mut usize,
    ) -> Result<(), GovXmlError> {
        for entry in self.entries() {
            let bytes = self.read_entry_info_with_budget(entry, remaining_budget)?;
            let virtual_path = if prefix.is_empty() {
                entry.name.clone()
            } else {
                format!("{prefix}/{}", entry.name)
            };
            if !seen.insert(virtual_path.clone()) {
                return Err(GovXmlError::Zip(format!(
                    "duplicate ZIP entry '{virtual_path}' rejected"
                )));
            }

            if remaining_depth > 0
                && is_zip_bytes(&bytes)
                && let Some(stem) = nested_zip_stem(&virtual_path)
            {
                let inner = ZipArchive::open(&bytes)?;
                inner.expand_into(
                    stem,
                    remaining_depth - 1,
                    out,
                    seen,
                    remaining_budget,
                    file_count,
                )?;
                continue;
            }

            *file_count += 1;
            if *file_count > MAX_ZIP_ENTRIES {
                return Err(GovXmlError::SizeLimit(format!(
                    "expanded archive exceeds {MAX_ZIP_ENTRIES} files"
                )));
            }
            out.insert(virtual_path, bytes);
        }
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    fn expand_all_into(
        &self,
        prefix: &str,
        remaining_depth: usize,
        out: &mut Vec<(String, Vec<u8>)>,
        duplicates: &mut Vec<String>,
        seen: &mut BTreeSet<String>,
        remaining_budget: &mut usize,
        file_count: &mut usize,
    ) -> Result<(), GovXmlError> {
        for entry in self.entries() {
            let bytes = self.read_entry_info_with_budget(entry, remaining_budget)?;
            let virtual_path = if prefix.is_empty() {
                entry.name.clone()
            } else {
                format!("{prefix}/{}", entry.name)
            };
            if !seen.insert(virtual_path.clone()) {
                duplicates.push(virtual_path.clone());
            }

            if remaining_depth > 0
                && is_zip_bytes(&bytes)
                && let Some(stem) = nested_zip_stem(&virtual_path)
            {
                let inner = ZipArchive::open(&bytes)?;
                inner.expand_all_into(
                    stem,
                    remaining_depth - 1,
                    out,
                    duplicates,
                    seen,
                    remaining_budget,
                    file_count,
                )?;
                continue;
            }

            *file_count += 1;
            if *file_count > MAX_ZIP_ENTRIES {
                return Err(GovXmlError::SizeLimit(format!(
                    "expanded archive exceeds {MAX_ZIP_ENTRIES} files"
                )));
            }
            out.push((virtual_path, bytes));
        }
        Ok(())
    }
}

/// Returns true if bytes start with a ZIP local file header magic.
pub fn is_zip_bytes(data: &[u8]) -> bool {
    data.starts_with(&LFH_SIG)
}

/// Scan Central Directory entry names without enforcing entry/size/encryption limits
/// or decompressing payloads, returning `true` if any non-directory entry matches `predicate`.
///
/// Returns `false` if the input is not a valid ZIP or its Central Directory is truncated/malformed.
pub(crate) fn cd_has_entry(data: &[u8], mut predicate: impl FnMut(&str) -> bool) -> bool {
    if !data.starts_with(&LFH_SIG) && !data.starts_with(&EOCD_SIG) {
        return false;
    }
    let Some(eocd_pos) = find_eocd(data) else {
        return false;
    };
    if eocd_pos + 22 > data.len() {
        return false;
    }
    let disk_number = read_u16(data, eocd_pos + 4);
    let cd_disk = read_u16(data, eocd_pos + 6);
    let disk_entries = read_u16(data, eocd_pos + 8) as usize;
    let total_entries = read_u16(data, eocd_pos + 10) as usize;
    if disk_number != 0 || cd_disk != 0 || disk_entries != total_entries {
        return false;
    }
    let cd_size = read_u32(data, eocd_pos + 12) as usize;
    let cd_offset = read_u32(data, eocd_pos + 16) as usize;
    let Some(cd_end) = cd_offset.checked_add(cd_size) else {
        return false;
    };
    if cd_end > eocd_pos || cd_end > data.len() {
        return false;
    }

    let mut pos = cd_offset;
    for _ in 0..total_entries {
        if pos + 46 > cd_end || data[pos..pos + 4] != CD_SIG {
            return false;
        }
        let flags = read_u16(data, pos + 8);
        let name_len = read_u16(data, pos + 28) as usize;
        let extra_len = read_u16(data, pos + 30) as usize;
        let comment_len = read_u16(data, pos + 32) as usize;
        let meta_end = pos + 46;
        let Some(name_end) = meta_end.checked_add(name_len) else {
            return false;
        };
        let Some(next_pos) = name_end
            .checked_add(extra_len)
            .and_then(|v| v.checked_add(comment_len))
        else {
            return false;
        };
        if next_pos > cd_end {
            return false;
        }
        let raw_name = &data[meta_end..name_end];
        let decoded = decode_entry_name(raw_name, (flags & UTF8_FLAG) != 0);
        let is_dir = decoded.ends_with('/') || decoded.ends_with('\\');
        if !is_dir {
            let normalized = normalize_entry_path(&decoded, false).unwrap_or(decoded);
            if predicate(&normalized) {
                return true;
            }
        }
        pos = next_pos;
    }
    false
}

pub(crate) fn nested_zip_stem(path: &str) -> Option<&str> {
    let (stem, extension) = path.rsplit_once('.')?;
    if !extension.eq_ignore_ascii_case("zip") || stem.is_empty() || stem.ends_with('/') {
        return None;
    }
    Some(stem)
}

#[allow(clippy::too_many_arguments)]
fn lfh_data_span_checked(
    data: &[u8],
    lfh_offset: usize,
    cd_method: u16,
    cd_crc32: u32,
    cd_compressed_size: usize,
    cd_uncompressed_size: usize,
    cd_raw_name: &[u8],
    name: &str,
) -> Result<(usize, usize), GovXmlError> {
    let (data_start, data_end) = lfh_data_span(data, lfh_offset, cd_compressed_size, name)?;
    let lfh_flags = read_u16(data, lfh_offset + 6);
    let lfh_method = read_u16(data, lfh_offset + 8);
    let lfh_crc32 = read_u32(data, lfh_offset + 14);
    let lfh_comp = read_u32(data, lfh_offset + 18) as usize;
    let lfh_uncomp = read_u32(data, lfh_offset + 22) as usize;
    let lfh_name_len = read_u16(data, lfh_offset + 26) as usize;
    let lfh_name_start = lfh_offset + 30;
    let lfh_name_end = lfh_name_start
        .checked_add(lfh_name_len)
        .ok_or_else(|| GovXmlError::Zip(format!("ZIP local header name overflow for '{name}'")))?;
    let lfh_raw_name = data
        .get(lfh_name_start..lfh_name_end)
        .ok_or_else(|| GovXmlError::Zip(format!("truncated ZIP local header name for '{name}'")))?;
    if lfh_method != cd_method || lfh_raw_name != cd_raw_name {
        return Err(GovXmlError::Zip(format!(
            "inconsistent ZIP local/central headers for '{name}'"
        )));
    }
    // When bit 3 (data descriptor) is clear, LFH CRC/sizes must match the Central Directory.
    if (lfh_flags & 0x08) == 0
        && (lfh_crc32 != cd_crc32
            || lfh_comp != cd_compressed_size
            || lfh_uncomp != cd_uncompressed_size)
    {
        return Err(GovXmlError::Zip(format!(
            "inconsistent ZIP local/central header metadata for '{name}'"
        )));
    }
    Ok((data_start, data_end))
}

fn lfh_data_span(
    data: &[u8],
    lfh_offset: usize,
    compressed_size: usize,
    name: &str,
) -> Result<(usize, usize), GovXmlError> {
    let header_end = lfh_offset
        .checked_add(30)
        .ok_or_else(|| GovXmlError::Zip(format!("ZIP local header overflow for '{name}'")))?;
    if header_end > data.len() || data[lfh_offset..lfh_offset + 4] != LFH_SIG {
        return Err(GovXmlError::Zip(format!(
            "invalid local file header for '{name}'"
        )));
    }
    let flags = read_u16(data, lfh_offset + 6);
    if (flags & 1) != 0 {
        return Err(GovXmlError::Unsupported(format!(
            "encrypted ZIP entry '{name}' is not supported"
        )));
    }
    let name_len = read_u16(data, lfh_offset + 26) as usize;
    let extra_len = read_u16(data, lfh_offset + 28) as usize;
    let data_start = header_end
        .checked_add(name_len)
        .and_then(|v| v.checked_add(extra_len))
        .ok_or_else(|| GovXmlError::Zip(format!("ZIP data offset overflow for '{name}'")))?;
    let data_end = data_start
        .checked_add(compressed_size)
        .ok_or_else(|| GovXmlError::Zip(format!("ZIP data length overflow for '{name}'")))?;
    if data_end > data.len() {
        return Err(GovXmlError::Zip(format!("truncated ZIP entry '{name}'")));
    }
    Ok((data_start, data_end))
}

pub(crate) use crate::xml_util::crc32_ieee;

fn find_eocd(data: &[u8]) -> Option<usize> {
    if data.len() < 22 {
        return None;
    }
    let search_start = data.len().saturating_sub(22 + 65_535);
    let mut i = data.len() - 22;
    loop {
        if data[i..i + 4] == EOCD_SIG {
            let comment_len = read_u16(data, i + 20) as usize;
            if i + 22 + comment_len == data.len() {
                return Some(i);
            }
        }
        if i == search_start {
            break;
        }
        i -= 1;
    }
    None
}

fn decode_entry_name(raw: &[u8], utf8_flag: bool) -> String {
    if utf8_flag {
        return String::from_utf8_lossy(raw).into_owned();
    }
    if let Ok(s) = std::str::from_utf8(raw) {
        return s.to_owned();
    }
    SHIFT_JIS.decode(raw).0.into_owned()
}

fn normalize_entry_path(raw: &str, is_dir: bool) -> Result<String, GovXmlError> {
    if raw.is_empty() || raw.chars().any(|c| c.is_control()) {
        return Err(GovXmlError::Zip(format!("unsafe ZIP entry path: {raw:?}")));
    }
    let normalized = raw.replace('\\', "/");
    if normalized.starts_with('/') {
        return Err(GovXmlError::Zip(format!(
            "absolute ZIP entry path rejected: {raw:?}"
        )));
    }
    let bytes = normalized.as_bytes();
    if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
        return Err(GovXmlError::Zip(format!(
            "drive-prefixed ZIP entry path rejected: {raw:?}"
        )));
    }
    let trimmed = normalized.trim_end_matches('/');
    if trimmed.is_empty() {
        if is_dir {
            return Ok(String::new());
        }
        return Err(GovXmlError::Zip("empty ZIP entry path".into()));
    }
    let mut clean_parts = Vec::new();
    for seg in trimmed.split('/') {
        match seg {
            "" | "." => {}
            ".." => {
                return Err(GovXmlError::Zip(format!(
                    "parent traversal ZIP entry rejected: {raw:?}"
                )));
            }
            other => clean_parts.push(other),
        }
    }
    if clean_parts.is_empty() {
        return Err(GovXmlError::Zip(format!("empty ZIP entry path: {raw:?}")));
    }
    let first_bytes = clean_parts[0].as_bytes();
    if first_bytes.len() >= 2 && first_bytes[0].is_ascii_alphabetic() && first_bytes[1] == b':' {
        return Err(GovXmlError::Zip(format!(
            "drive-prefixed ZIP entry path rejected: {raw:?}"
        )));
    }
    Ok(clean_parts.join("/"))
}

fn read_u16(data: &[u8], offset: usize) -> u16 {
    u16::from_le_bytes([data[offset], data[offset + 1]])
}

fn read_u32(data: &[u8], offset: usize) -> u32 {
    u32::from_le_bytes([
        data[offset],
        data[offset + 1],
        data[offset + 2],
        data[offset + 3],
    ])
}

#[cfg(test)]
mod tests {
    use super::*;

    fn crc32(data: &[u8]) -> u32 {
        crc32_ieee(data)
    }

    fn build_zip(entries: &[(&[u8], bool, &[u8])]) -> Vec<u8> {
        let mut out = Vec::new();
        let mut cd = Vec::new();
        for &(name, utf8, body) in entries {
            let offset = out.len() as u32;
            let crc = crc32(body);
            let flags: u16 = if utf8 { UTF8_FLAG } else { 0 };
            let name_len = name.len() as u16;
            let size = body.len() as u32;
            out.extend_from_slice(&LFH_SIG);
            out.extend_from_slice(&20u16.to_le_bytes());
            out.extend_from_slice(&flags.to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes());
            out.extend_from_slice(&crc.to_le_bytes());
            out.extend_from_slice(&size.to_le_bytes());
            out.extend_from_slice(&size.to_le_bytes());
            out.extend_from_slice(&name_len.to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes());
            out.extend_from_slice(name);
            out.extend_from_slice(body);

            cd.extend_from_slice(&CD_SIG);
            cd.extend_from_slice(&20u16.to_le_bytes());
            cd.extend_from_slice(&20u16.to_le_bytes());
            cd.extend_from_slice(&flags.to_le_bytes());
            cd.extend_from_slice(&0u16.to_le_bytes());
            cd.extend_from_slice(&0u16.to_le_bytes());
            cd.extend_from_slice(&0u16.to_le_bytes());
            cd.extend_from_slice(&crc.to_le_bytes());
            cd.extend_from_slice(&size.to_le_bytes());
            cd.extend_from_slice(&size.to_le_bytes());
            cd.extend_from_slice(&name_len.to_le_bytes());
            cd.extend_from_slice(&0u16.to_le_bytes());
            cd.extend_from_slice(&0u16.to_le_bytes());
            cd.extend_from_slice(&0u16.to_le_bytes());
            cd.extend_from_slice(&0u16.to_le_bytes());
            cd.extend_from_slice(&0u32.to_le_bytes());
            cd.extend_from_slice(&offset.to_le_bytes());
            cd.extend_from_slice(name);
        }
        let cd_offset = out.len() as u32;
        let cd_size = cd.len() as u32;
        out.extend_from_slice(&cd);
        let count = entries.len() as u16;
        out.extend_from_slice(&EOCD_SIG);
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&count.to_le_bytes());
        out.extend_from_slice(&count.to_le_bytes());
        out.extend_from_slice(&cd_size.to_le_bytes());
        out.extend_from_slice(&cd_offset.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out
    }

    #[test]
    fn rejects_zip_slip_paths() {
        let zip = build_zip(&[(b"../evil.xml", true, b"<x/>")]);
        assert!(matches!(ZipArchive::open(&zip), Err(GovXmlError::Zip(_))));
    }

    #[test]
    fn decodes_cp932_filenames() {
        let (encoded, _, _) = SHIFT_JIS.encode("通知書.xml");
        let zip = build_zip(&[(encoded.as_ref(), false, b"<notice/>")]);
        let archive = ZipArchive::open(&zip).unwrap();
        assert_eq!(archive.names(), vec!["通知書.xml"]);
        assert_eq!(
            archive.read_entry("通知書.xml").unwrap().as_deref(),
            Some(b"<notice/>".as_slice())
        );
    }

    #[test]
    fn rejects_unix_symlink_entries() {
        let mut zip = build_zip(&[(b"link.xml", true, b"/etc/passwd")]);
        // Locate Central Directory signature PK\x01\x02 and set Unix host OS (3) + S_IFLNK (0o120777).
        let cd_pos = zip
            .windows(4)
            .position(|w| w == CD_SIG)
            .expect("central directory header");
        let version_made_by: u16 = (3u16 << 8) | 20;
        let external_attrs: u32 = 0o120777u32 << 16;
        zip[cd_pos + 4..cd_pos + 6].copy_from_slice(&version_made_by.to_le_bytes());
        zip[cd_pos + 38..cd_pos + 42].copy_from_slice(&external_attrs.to_le_bytes());
        let err = ZipArchive::open(&zip).expect_err("Unix symlink entry must be rejected");
        assert!(
            err.to_string().contains("symlink"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn tightens_deflate_limit_to_declared_uncompressed_size() {
        let real_payload = vec![b'A'; 65_536];
        let deflated = miniz_oxide::deflate::compress_to_vec(&real_payload, 6);
        let name = b"bomb.xml";
        let crc = crc32(&real_payload);
        let declared_uncompressed: u32 = 8; // lies about uncompressed size
        let comp_len = deflated.len() as u32;
        let name_len = name.len() as u16;

        let mut out = Vec::new();
        out.extend_from_slice(&LFH_SIG);
        out.extend_from_slice(&20u16.to_le_bytes());
        out.extend_from_slice(&UTF8_FLAG.to_le_bytes());
        out.extend_from_slice(&8u16.to_le_bytes()); // deflate
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&crc.to_le_bytes());
        out.extend_from_slice(&comp_len.to_le_bytes());
        out.extend_from_slice(&declared_uncompressed.to_le_bytes());
        out.extend_from_slice(&name_len.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(name);
        out.extend_from_slice(&deflated);

        let cd_offset = out.len() as u32;
        let mut cd = Vec::new();
        cd.extend_from_slice(&CD_SIG);
        cd.extend_from_slice(&20u16.to_le_bytes());
        cd.extend_from_slice(&20u16.to_le_bytes());
        cd.extend_from_slice(&UTF8_FLAG.to_le_bytes());
        cd.extend_from_slice(&8u16.to_le_bytes());
        cd.extend_from_slice(&0u16.to_le_bytes());
        cd.extend_from_slice(&0u16.to_le_bytes());
        cd.extend_from_slice(&crc.to_le_bytes());
        cd.extend_from_slice(&comp_len.to_le_bytes());
        cd.extend_from_slice(&declared_uncompressed.to_le_bytes());
        cd.extend_from_slice(&name_len.to_le_bytes());
        cd.extend_from_slice(&0u16.to_le_bytes());
        cd.extend_from_slice(&0u16.to_le_bytes());
        cd.extend_from_slice(&0u16.to_le_bytes());
        cd.extend_from_slice(&0u16.to_le_bytes());
        cd.extend_from_slice(&0u32.to_le_bytes());
        cd.extend_from_slice(&0u32.to_le_bytes());
        cd.extend_from_slice(name);
        let cd_size = cd.len() as u32;
        out.extend_from_slice(&cd);

        out.extend_from_slice(&EOCD_SIG);
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&1u16.to_le_bytes());
        out.extend_from_slice(&1u16.to_le_bytes());
        out.extend_from_slice(&cd_size.to_le_bytes());
        out.extend_from_slice(&cd_offset.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());

        let archive = ZipArchive::open(&out).expect("headers valid");
        let err = archive
            .read_entry("bomb.xml")
            .expect_err("deflate stream exceeding declared uncompressed_size must fail");
        assert!(matches!(err, GovXmlError::SizeLimit(_)), "err={err:?}");
    }

    #[test]
    fn duplicate_entries_read_distinct_payloads_and_are_flagged() {
        let zip = build_zip(&[(b"doc.xml", true, b"<ok/>"), (b"doc.xml", true, b"<evil/>")]);
        let archive = ZipArchive::open(&zip).expect("open duplicate zip");
        let expanded = archive.expand_nested_zips_all(1).expect("expand all");
        assert_eq!(expanded.duplicate_paths, vec!["doc.xml".to_string()]);
        assert_eq!(expanded.entries.len(), 2);
        assert_eq!(expanded.entries[0].1, b"<ok/>");
        assert_eq!(expanded.entries[1].1, b"<evil/>");
        assert!(
            archive.expand_nested_zips(1).is_err(),
            "expand_nested_zips must reject duplicate paths"
        );
    }

    #[test]
    fn rejects_high_compression_ratio_zip_bomb_below_entry_byte_limit() {
        // 2 MiB of zeros (well below 16 MiB MAX_ENTRY_BYTES) compresses to ~2 KiB (> 100:1 ratio).
        let raw = vec![0u8; 2 * 1024 * 1024];
        let deflated = miniz_oxide::deflate::compress_to_vec(&raw, 6);
        assert!(
            raw.len() > deflated.len() * MAX_COMPRESSION_RATIO,
            "test fixture should exceed MAX_COMPRESSION_RATIO"
        );
        let name = b"ratio-bomb.xml";
        let crc = crc32(&raw);
        let comp_len = deflated.len() as u32;
        let uncomp_len = raw.len() as u32;
        let name_len = name.len() as u16;

        let mut out = Vec::new();
        out.extend_from_slice(&LFH_SIG);
        out.extend_from_slice(&20u16.to_le_bytes());
        out.extend_from_slice(&UTF8_FLAG.to_le_bytes());
        out.extend_from_slice(&8u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&crc.to_le_bytes());
        out.extend_from_slice(&comp_len.to_le_bytes());
        out.extend_from_slice(&uncomp_len.to_le_bytes());
        out.extend_from_slice(&name_len.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(name);
        out.extend_from_slice(&deflated);

        let cd_offset = out.len() as u32;
        let mut cd = Vec::new();
        cd.extend_from_slice(&CD_SIG);
        cd.extend_from_slice(&20u16.to_le_bytes());
        cd.extend_from_slice(&20u16.to_le_bytes());
        cd.extend_from_slice(&UTF8_FLAG.to_le_bytes());
        cd.extend_from_slice(&8u16.to_le_bytes());
        cd.extend_from_slice(&0u16.to_le_bytes());
        cd.extend_from_slice(&0u16.to_le_bytes());
        cd.extend_from_slice(&crc.to_le_bytes());
        cd.extend_from_slice(&comp_len.to_le_bytes());
        cd.extend_from_slice(&uncomp_len.to_le_bytes());
        cd.extend_from_slice(&name_len.to_le_bytes());
        cd.extend_from_slice(&0u16.to_le_bytes());
        cd.extend_from_slice(&0u16.to_le_bytes());
        cd.extend_from_slice(&0u16.to_le_bytes());
        cd.extend_from_slice(&0u16.to_le_bytes());
        cd.extend_from_slice(&0u32.to_le_bytes());
        cd.extend_from_slice(&0u32.to_le_bytes());
        cd.extend_from_slice(name);
        let cd_size = cd.len() as u32;
        out.extend_from_slice(&cd);

        out.extend_from_slice(&EOCD_SIG);
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&1u16.to_le_bytes());
        out.extend_from_slice(&1u16.to_le_bytes());
        out.extend_from_slice(&cd_size.to_le_bytes());
        out.extend_from_slice(&cd_offset.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());

        let err = ZipArchive::open(&out).expect_err("high-ratio ZIP bomb must fail");
        assert!(matches!(err, GovXmlError::SizeLimit(_)), "err={err:?}");

        let audit = crate::audit_zip_security(&out);
        assert!(!audit.safe);
        assert!(
            audit
                .findings
                .iter()
                .any(|f| f.code == crate::SecurityFindingCode::ZipBombRisk)
        );
    }
}
