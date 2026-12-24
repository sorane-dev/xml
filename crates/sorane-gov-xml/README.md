# sorane-gov-xml

Japanese public-document distribution and backward-compatible facade for [`sorane-xml`](../sorane-xml/README.md).

`sorane-gov-xml` re-exports all public APIs of `sorane-xml` with the `jp-gov` and `jp-trust-anchors` features enabled, providing:

- Japanese agency XML readers (e-Gov, e-Tax/eLTAX, NTA deduction certificates, MOJ online registration & cadastral maps, MynaPortal HL7 CDA, PMDA electronic package inserts, JMA/L-Alert, e-Gov Law XML, JPO patents, CALS/EC, GSI FGD/DEM/KSJ GML, PLATEAU/CityGML, borehole logs)
- Bundled official Japanese CA DER certificates (`GPKI`, `LGPKI`, `MOJ CRCA`, `JPKI`) via `sorane_gov_xml::trust_anchors`
- Static XXE / XInclude / XSLT / encoding / ZIP / XSW security auditing (`audit_xml_security`, `audit_zip_security`, `sorane-gov-xml audit`)
- Pure-Rust XSLT 1.0 form rendering and sandboxed HTML output
- XMLDSig / XAdES / RFC 3161 / PDF signature verification (`verify`)
- Standalone offline public document viewer (`viewer.html` / 公文書ビューア) in `@sorane/gov-xml`

For general-purpose international XML usage without Japanese agency formats or bundled Japanese CA certificates, depend on [`sorane-xml`](../sorane-xml/README.md) (`@sorane/xml`) directly.

## CLI Usage

```sh
cargo run --locked -p sorane-gov-xml --features cli -- inspect notice.xml
cargo run --locked -p sorane-gov-xml --features cli -- audit untrusted.xml --json
cargo run --locked -p sorane-gov-xml --features cli -- audit package.zip
cargo run --locked -p sorane-gov-xml --features cli -- verify signed-notice.xml --trust-anchor root.pem
cargo run --locked -p sorane-gov-xml --features cli -- render package.zip --out-dir dist/
cargo run --locked -p sorane-gov-xml --features cli -- list-formats --json
```

## Standalone Local Viewer

```sh
rustup run 1.96.0 bash crates/sorane-gov-xml/wasm/viewer/build.sh
```

See [docs/gov-xml-guide.md](../../docs/gov-xml-guide.md) for the complete reference.

## WebAssembly (`@sorane/gov-xml`)

```sh
crates/sorane-gov-xml/wasm/build.sh target/gov-xml-wasm
```

See [wasm/README.md](wasm/README.md) for usage.

## License

Licensed under either the [MIT license](https://github.com/sorane-dev/mark/blob/main/LICENSE-MIT) or the [Apache License, Version 2.0](https://github.com/sorane-dev/mark/blob/main/LICENSE-APACHE), at your option.
