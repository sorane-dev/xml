// SPDX-License-Identifier: MIT OR Apache-2.0

#![no_main]

use libfuzzer_sys::fuzz_target;
use sorane_xml::{
    DisarmOptions, audit_xml_security, disarm_svg, disarm_xml, verify_xml_signatures,
};

fuzz_target!(|data: &[u8]| {
    let _ = audit_xml_security(data);
    let _ = disarm_xml(data, &DisarmOptions::strict());
    let _ = disarm_svg(data, &DisarmOptions::strict());
    let _ = verify_xml_signatures(data);
});
