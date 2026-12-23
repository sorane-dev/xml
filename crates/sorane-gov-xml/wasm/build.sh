#!/usr/bin/env bash
# SPDX-License-Identifier: MIT OR Apache-2.0
set -euo pipefail

output=${1:?Usage: crates/sorane-gov-xml/wasm/build.sh OUTPUT_DIRECTORY [CARGO_TARGET_DIRECTORY]}
repo=$(cd "$(dirname "$0")/../../.." && pwd)
target=${2:-${CARGO_TARGET_DIR:-"$repo/target"}}
scratch=$(mktemp -d)
trap 'rm -rf "$scratch"' EXIT

build_variant() {
  local variant=$1
  shift
  cargo build --locked --manifest-path "$repo/Cargo.toml" -p sorane-gov-xml \
    --target-dir "$target" --target wasm32-unknown-unknown --profile wasm-release --lib "$@"
  wasm-bindgen --target web --out-dir "$scratch/$variant" \
    "$target/wasm32-unknown-unknown/wasm-release/sorane_gov_xml.wasm"
  if command -v wasm-opt >/dev/null 2>&1; then
    wasm-opt -Oz --enable-bulk-memory --enable-sign-ext --enable-mutable-globals --enable-nontrapping-float-to-int \
      "$scratch/$variant/sorane_gov_xml_bg.wasm" -o "$scratch/$variant/sorane_gov_xml_bg.wasm"
  fi
}

build_variant full --features wasm,signature-verification
build_variant compact --no-default-features --features wasm
"$repo/crates/sorane-gov-xml/wasm/viewer/build.sh" "$scratch/viewer.html" "$target"

cp "$repo/crates/sorane-gov-xml/wasm/loader.mjs" \
  "$repo/crates/sorane-gov-xml/wasm/loader.d.mts" \
  "$repo/crates/sorane-gov-xml/wasm/README.md" \
  "$repo/LICENSE-APACHE" "$repo/LICENSE-MIT" "$scratch/"

version=$(sed -n 's/^version = "\([^"]*\)"/\1/p' "$repo/crates/sorane-gov-xml/Cargo.toml" | head -n 1)
cat > "$scratch/package.json" <<EOF
{
  "name": "@sorane/gov-xml",
  "version": "${version:-0.1.0}",
  "description": "Clean-room Japanese official XML reader and pure-Rust XSLT 1.0 form renderer compiled to WebAssembly",
  "homepage": "https://sorane.dev",
  "repository": {
    "type": "git",
    "url": "https://github.com/sorane-dev/mark.git"
  },
  "keywords": [
    "egov",
    "xml",
    "xslt",
    "japanese",
    "wasm",
    "etax",
    "myna"
  ],
  "license": "MIT OR Apache-2.0",
  "type": "module",
  "sideEffects": false,
  "main": "./loader.mjs",
  "types": "./loader.d.mts",
  "files": [
    "viewer.html",
    "loader.mjs",
    "loader.d.mts",
    "README.md",
    "LICENSE-APACHE",
    "LICENSE-MIT",
    "full/",
    "compact/"
  ],
  "exports": {
    ".": {
      "types": "./loader.d.mts",
      "import": "./loader.mjs"
    },
    "./loader": {
      "types": "./loader.d.mts",
      "import": "./loader.mjs"
    },
    "./viewer.html": "./viewer.html",
    "./full/*": "./full/*",
    "./compact/*": "./compact/*"
  }
}
EOF

mkdir -p "$output"
cp -R "$scratch/." "$output/"
