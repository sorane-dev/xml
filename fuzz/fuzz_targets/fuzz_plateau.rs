// SPDX-License-Identifier: MIT OR Apache-2.0

#![no_main]

use libfuzzer_sys::fuzz_target;
use sorane_xml::{parse_plateau_citygml, parse_plateau_citygml_streaming};

fuzz_target!(|data: &[u8]| {
    let _ = parse_plateau_citygml_streaming(data);
    let _ = parse_plateau_citygml(data);
});
