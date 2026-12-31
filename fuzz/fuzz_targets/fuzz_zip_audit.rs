// SPDX-License-Identifier: MIT OR Apache-2.0

#![no_main]

use libfuzzer_sys::fuzz_target;
use sorane_xml::{DisarmOptions, audit_zip_security, disarm_zip, zip::ZipArchive};

fuzz_target!(|data: &[u8]| {
    let _ = audit_zip_security(data);
    let _ = disarm_zip(data, &DisarmOptions::strict());
    if let Ok(archive) = ZipArchive::open(data) {
        for name in archive.names().into_iter().take(16) {
            let _ = archive.read_entry(&name);
        }
    }
});
