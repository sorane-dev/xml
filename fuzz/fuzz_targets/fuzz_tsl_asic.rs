// SPDX-License-Identifier: MIT OR Apache-2.0

#![no_main]

use libfuzzer_sys::fuzz_target;
use sorane_xml::formats::etsi_trust::parse_etsi_trust_list;
use sorane_xml::signature::{
    asic::verify_asic_zip,
    egov::verify_egov_zip,
    tsl::{TslVerificationOptions, verify_tsl_and_extract_trust},
    xml::verify_xml_signatures,
};

const SYNTHETIC_LOTL_ROOT: &[u8] =
    include_bytes!("../../crates/sorane-xml/tests/signature-fixtures/tsl/lotl-root.der");

fuzz_target!(|data: &[u8]| {
    if data.len() > 256 * 1024 {
        return;
    }

    // 1. ETSI TS 119 612 TSL/LOTL parsing & fail-closed verification.
    let _ = parse_etsi_trust_list(data);
    let tsl_opts = TslVerificationOptions::new(1_770_000_000, vec![SYNTHETIC_LOTL_ROOT.to_vec()]);
    if let Ok(verified) = verify_tsl_and_extract_trust(data, &tsl_opts) {
        if !verified.is_trusted() {
            assert!(verified.ca_anchor_ders.is_empty());
            assert!(verified.tsa_anchor_ders.is_empty());
        }
    }

    // 2. XMLDSig / XAdES verification.
    let _ = verify_xml_signatures(data);

    // 3. ASiC-E / ASiC-S and Japanese e-Gov ZIP verification.
    let _ = verify_asic_zip(data, None);
    let _ = verify_egov_zip(data, None);
});
