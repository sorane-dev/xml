#!/usr/bin/env bash
# SPDX-License-Identifier: MIT OR Apache-2.0
set -euo pipefail

repo=$(cd "$(dirname "$0")/../../../.." && pwd)
viewer="$repo/crates/sorane-gov-xml/wasm/viewer"
output=${1:-"$repo/target/viewer.html"}
target=${2:-${CARGO_TARGET_DIR:-"$repo/target"}}
scratch=$(mktemp -d)
trap 'rm -r "$scratch"' EXIT

cargo build --locked --manifest-path "$repo/Cargo.toml" -p sorane-gov-xml \
  --target-dir "$target" --target wasm32-unknown-unknown --profile wasm-release \
  --lib --features local-viewer
wasm-bindgen --target no-modules --no-typescript --out-dir "$scratch" \
  "$target/wasm32-unknown-unknown/wasm-release/sorane_gov_xml.wasm"
if command -v wasm-opt >/dev/null 2>&1; then
  wasm-opt -Oz --enable-bulk-memory --enable-sign-ext --enable-mutable-globals \
    --enable-nontrapping-float-to-int "$scratch/sorane_gov_xml_bg.wasm" \
    -o "$scratch/sorane_gov_xml_bg.wasm"
fi
node "$viewer/assemble.mjs" "$scratch" "$output"
