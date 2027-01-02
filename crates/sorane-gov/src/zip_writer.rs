// SPDX-License-Identifier: MIT OR Apache-2.0

//! Pure-Rust, `#![forbid(unsafe_code)]` ZIP writer using `miniz_oxide` (Deflate)
//! with UTF-8 filename flag (`0x0800`) for Japanese filing archives.

use std::collections::BTreeSet;

use miniz_oxide::deflate::compress_to_vec;

/// General-purpose bit flag bit 11 (UTF-8 filename & comment encoding).
const FLAG_UTF8: u16 = 0x0800;
/// Deflate compression method.
const METHOD_DEFLATE: u16 = 8;
/// Stored (uncompressed) method.
const METHOD_STORE: u16 = 0;

/// Metadata for a ZIP archive entry.
#[derive(Debug, Clone, Copy, Default)]
pub struct EntryMeta {
    /// Store uncompressed bytes instead of Deflate.
    pub store: bool,
}

impl EntryMeta {
    /// Create default entry metadata (Deflate compression).
    pub fn new() -> Self {
        Self { store: false }
    }
}

struct RecordedEntry {
    name: Vec<u8>,
    crc32: u32,
    compressed_size: u32,
    uncompressed_size: u32,
    method: u16,
    local_header_offset: u32,
}

/// Deterministic pure-Rust ZIP archive writer (non-ZIP64, up to 4 GiB).
#[derive(Default)]
pub struct ZipWriter {
    buf: Vec<u8>,
    entries: Vec<RecordedEntry>,
    seen_names: BTreeSet<String>,
}

fn validate_zip_entry_name(name: &str) -> Result<(), String> {
    if name.is_empty() {
        return Err("ZIP entry name must not be empty".into());
    }
    if name.chars().any(|c| c.is_control()) {
        return Err(format!(
            "ZIP entry name contains control characters: {name:?}"
        ));
    }
    if name.starts_with('/') || name.contains('\\') {
        return Err(format!("unsafe ZIP entry name rejected: {name:?}"));
    }
    let bytes = name.as_bytes();
    if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
        return Err(format!("drive-prefixed ZIP entry name rejected: {name:?}"));
    }
    if name
        .split('/')
        .any(|seg| seg.is_empty() || seg == "." || seg == "..")
    {
        return Err(format!(
            "ZIP entry name contains invalid path segment: {name:?}"
        ));
    }
    Ok(())
}

impl ZipWriter {
    /// Create an empty ZIP writer.
    pub fn new() -> Self {
        Self::default()
    }

    /// Add a file entry with UTF-8 path `name` and raw payload `data`.
    pub fn add(&mut self, name: &str, meta: EntryMeta, data: &[u8]) -> Result<(), String> {
        validate_zip_entry_name(name)?;
        if self.seen_names.contains(name) {
            return Err(format!("duplicate ZIP entry name rejected: '{name}'"));
        }
        let name_bytes = name.as_bytes();
        if name_bytes.len() > u16::MAX as usize {
            return Err("ZIP entry name exceeds 65535 bytes".into());
        }
        let uncompressed_size = u32::try_from(data.len())
            .map_err(|_| "ZIP entry exceeds 4 GiB non-ZIP64 limit".to_string())?;
        let local_header_offset = u32::try_from(self.buf.len())
            .map_err(|_| "ZIP archive exceeds 4 GiB non-ZIP64 limit".to_string())?;
        if self.entries.len() >= u16::MAX as usize {
            return Err("ZIP entry count exceeds 65535 limit".into());
        }

        let crc = crc32_ieee(data);
        let (method, compressed_cow): (u16, std::borrow::Cow<'_, [u8]>) =
            if meta.store || data.is_empty() {
                (METHOD_STORE, std::borrow::Cow::Borrowed(data))
            } else {
                let deflated = compress_to_vec(data, 6);
                if deflated.len() < data.len() {
                    (METHOD_DEFLATE, std::borrow::Cow::Owned(deflated))
                } else {
                    (METHOD_STORE, std::borrow::Cow::Borrowed(data))
                }
            };
        let compressed_size = u32::try_from(compressed_cow.len())
            .map_err(|_| "compressed ZIP entry exceeds 4 GiB limit".to_string())?;

        // Local file header
        self.buf.extend_from_slice(&0x0403_4b50u32.to_le_bytes());
        self.buf.extend_from_slice(&20u16.to_le_bytes()); // version needed
        self.buf.extend_from_slice(&FLAG_UTF8.to_le_bytes());
        self.buf.extend_from_slice(&method.to_le_bytes());
        self.buf.extend_from_slice(&0u16.to_le_bytes()); // mod time (deterministic)
        self.buf.extend_from_slice(&0x0021u16.to_le_bytes()); // mod date (1980-01-01)
        self.buf.extend_from_slice(&crc.to_le_bytes());
        self.buf.extend_from_slice(&compressed_size.to_le_bytes());
        self.buf.extend_from_slice(&uncompressed_size.to_le_bytes());
        self.buf
            .extend_from_slice(&(name_bytes.len() as u16).to_le_bytes());
        self.buf.extend_from_slice(&0u16.to_le_bytes()); // extra len
        self.buf.extend_from_slice(name_bytes);
        self.buf.extend_from_slice(&compressed_cow);

        self.seen_names.insert(name.to_string());
        self.entries.push(RecordedEntry {
            name: name_bytes.to_vec(),
            crc32: crc,
            compressed_size,
            uncompressed_size,
            method,
            local_header_offset,
        });
        Ok(())
    }

    /// Finalize the central directory and return the complete ZIP archive bytes.
    pub fn finish(mut self) -> Result<Vec<u8>, String> {
        let cd_offset = u32::try_from(self.buf.len())
            .map_err(|_| "ZIP central directory offset exceeds 4 GiB limit".to_string())?;

        for entry in &self.entries {
            self.buf.extend_from_slice(&0x0201_4b50u32.to_le_bytes());
            self.buf.extend_from_slice(&20u16.to_le_bytes()); // version made by
            self.buf.extend_from_slice(&20u16.to_le_bytes()); // version needed
            self.buf.extend_from_slice(&FLAG_UTF8.to_le_bytes());
            self.buf.extend_from_slice(&entry.method.to_le_bytes());
            self.buf.extend_from_slice(&0u16.to_le_bytes()); // mod time
            self.buf.extend_from_slice(&0x0021u16.to_le_bytes()); // mod date
            self.buf.extend_from_slice(&entry.crc32.to_le_bytes());
            self.buf
                .extend_from_slice(&entry.compressed_size.to_le_bytes());
            self.buf
                .extend_from_slice(&entry.uncompressed_size.to_le_bytes());
            self.buf
                .extend_from_slice(&(entry.name.len() as u16).to_le_bytes());
            self.buf.extend_from_slice(&0u16.to_le_bytes()); // extra len
            self.buf.extend_from_slice(&0u16.to_le_bytes()); // comment len
            self.buf.extend_from_slice(&0u16.to_le_bytes()); // disk number
            self.buf.extend_from_slice(&0u16.to_le_bytes()); // internal attrs
            self.buf.extend_from_slice(&0u32.to_le_bytes()); // external attrs
            self.buf
                .extend_from_slice(&entry.local_header_offset.to_le_bytes());
            self.buf.extend_from_slice(&entry.name);
        }

        let cd_size = u32::try_from(self.buf.len().saturating_sub(cd_offset as usize))
            .map_err(|_| "ZIP central directory exceeds 4 GiB limit".to_string())?;
        let count = self.entries.len() as u16;

        // End of central directory record
        self.buf.extend_from_slice(&0x0605_4b50u32.to_le_bytes());
        self.buf.extend_from_slice(&0u16.to_le_bytes()); // disk number
        self.buf.extend_from_slice(&0u16.to_le_bytes()); // disk with CD
        self.buf.extend_from_slice(&count.to_le_bytes());
        self.buf.extend_from_slice(&count.to_le_bytes());
        self.buf.extend_from_slice(&cd_size.to_le_bytes());
        self.buf.extend_from_slice(&cd_offset.to_le_bytes());
        self.buf.extend_from_slice(&0u16.to_le_bytes()); // comment len

        Ok(self.buf)
    }
}

const CRC32_IEEE_TABLE: [u32; 256] = {
    let mut table = [0u32; 256];
    let mut i = 0u32;
    while i < 256 {
        let mut crc = i;
        let mut bit = 0;
        while bit < 8 {
            if (crc & 1) != 0 {
                crc = (crc >> 1) ^ 0xedb8_8320;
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

/// Compute standard IEEE 802.3 CRC-32 checksum.
pub(crate) fn crc32_ieee(data: &[u8]) -> u32 {
    let mut crc = !0u32;
    for &byte in data {
        crc = (crc >> 8) ^ CRC32_IEEE_TABLE[((crc ^ u32::from(byte)) & 0xff) as usize];
    }
    !crc
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_unsafe_paths_and_duplicates() {
        let mut w = ZipWriter::new();
        let meta = EntryMeta::new();
        for bad in [
            "",
            "/abs.xml",
            "dir\\file.xml",
            "../escape.xml",
            "a/../b.xml",
            ".",
            "a/./b.xml",
            "C:evil.xml",
            "C:/evil.xml",
            "bad\0name.xml",
            "bad\nname.xml",
            "trailing/",
        ] {
            assert!(
                w.add(bad, meta, b"x").is_err(),
                "ZipWriter::add must reject unsafe path: {bad:?}"
            );
        }
        w.add("ok/file.xml", meta, b"<ok/>").expect("valid path");
        assert!(
            w.add("ok/file.xml", meta, b"<dup/>").is_err(),
            "duplicate entry path must be rejected"
        );
        let zip = w.finish().expect("finish");
        assert!(zip.starts_with(b"PK\x03\x04"));
    }
}
