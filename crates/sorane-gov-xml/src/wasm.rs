// SPDX-License-Identifier: MIT OR Apache-2.0

//! WebAssembly entry points for `sorane-gov-xml` (thin wrappers over `sorane_xml::wasm_api`).

sorane_xml::define_wasm_bindgen_exports!(sorane_xml::wasm_api);
