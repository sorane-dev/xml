#!/usr/bin/env bash
# SPDX-License-Identifier: MIT OR Apache-2.0
set -euo pipefail

output=${1:?Usage: crates/sorane-xml/wasm/build.sh OUTPUT_DIRECTORY [CARGO_TARGET_DIRECTORY]}
repo=$(cd "$(dirname "$0")/../../.." && pwd)
target=${2:-${CARGO_TARGET_DIR:-"$repo/target"}}
scratch=$(mktemp -d)
trap 'rm -rf "$scratch"' EXIT

build_variant() {
  local variant=$1
  shift
  cargo build --locked --manifest-path "$repo/Cargo.toml" -p sorane-xml \
    --target-dir "$target" --target wasm32-unknown-unknown --profile wasm-release --lib "$@"
  wasm-bindgen --target web --out-dir "$scratch/$variant" \
    "$target/wasm32-unknown-unknown/wasm-release/sorane_xml.wasm"
  if command -v wasm-opt >/dev/null 2>&1; then
    wasm-opt -Oz --enable-bulk-memory --enable-sign-ext --enable-mutable-globals --enable-nontrapping-float-to-int \
      "$scratch/$variant/sorane_xml_bg.wasm" -o "$scratch/$variant/sorane_xml_bg.wasm"
  fi
}

build_variant full --features wasm,pdf-signature-verification,ooxml
build_variant compact --no-default-features --features wasm
"$repo/crates/sorane-xml/wasm/viewer/build.sh" "$scratch/viewer.html" "$target"

cp "$repo/crates/sorane-xml/wasm/loader.mjs" \
  "$repo/crates/sorane-xml/wasm/loader.d.mts" \
  "$repo/crates/sorane-xml/wasm/viewer/sdk/embed-sdk.mjs" \
  "$repo/crates/sorane-xml/wasm/viewer/sdk/embed-sdk.d.mts" \
  "$repo/crates/sorane-xml/wasm/README.md" \
  "$repo/LICENSE-APACHE" "$repo/LICENSE-MIT" "$scratch/"

node "$repo/crates/sorane-xml/wasm/emit-manifest.mjs" "$scratch"

version=$(sed -n 's/^version = "\([^"]*\)"/\1/p' "$repo/crates/sorane-xml/Cargo.toml" | head -n 1)
cat > "$scratch/package.json" <<EOF
{
  "name": "@sorane/xml",
  "version": "${version:-0.1.0}",
  "description": "Clean-room XML & OOXML security auditor, format reader (ISO 20022, UBL, e-Gov, e-Tax, MynaPortal, MOJ, JMA, DOCX/XLSX/PPTX), pure-Rust XSLT 1.0 renderer, XMLDSig/PAdES verifier, and offline public-document viewer compiled to WebAssembly",
  "homepage": "https://sorane.dev",
  "repository": {
    "type": "git",
    "url": "https://github.com/sorane-dev/xml.git"
  },
  "keywords": [
    "xml",
    "ooxml",
    "docx",
    "xlsx",
    "pptx",
    "xslt",
    "xxe",
    "security",
    "xmldsig",
    "egov",
    "etax",
    "myna",
    "iso20022",
    "ubl",
    "wasm"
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
    "manifest.json",
    "SHA256SUMS.txt",
    "embed-sdk.mjs",
    "embed-sdk.d.mts",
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
    "./manifest.json": "./manifest.json",
    "./embed-sdk": {
      "types": "./embed-sdk.d.mts",
      "import": "./embed-sdk.mjs"
    },
    "./viewer.html": "./viewer.html",
    "./full/*": "./full/*",
    "./compact/*": "./compact/*"
  }
}
EOF

mkdir -p "$output"
cp -R "$scratch/." "$output/"
