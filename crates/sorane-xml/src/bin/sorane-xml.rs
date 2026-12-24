// SPDX-License-Identifier: MIT OR Apache-2.0

//! Thin CLI entry point for `sorane-xml`.

fn main() -> std::process::ExitCode {
    sorane_xml::cli::run_cli("sorane-xml")
}
