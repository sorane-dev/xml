# sorane-gov

Clean-room, `#![forbid(unsafe_code)]`, Sans-IO, `MIT OR Apache-2.0` Rust library for Japanese public-sector electronic filing and statutory APIs. Runs identically on native targets and `wasm32-unknown-unknown` with zero network/filesystem I/O inside the crate.

## Modules

- **`client` / `catalog`**: e-Gov electronic filing API v2 Sans-IO client, OAuth 2.0 PKCE helpers, and built-in procedure profiles.
- **`package` / `zip_writer`**: `DataRoot` ZIP packager (`miniz_oxide`, UTF-8 filename flag `0x0800`) and submission size/path validation.
- **`xmldsig_sign`**: Pure-Rust enveloped / `#Id`-targeted XML-DSig signer (Inclusive C14N + RSA-SHA256) backed by `bergshamra-xml` / `bergshamra-c14n`, interoperable with `sorane-xml` verification.
- **`skeleton_form` / `xsd` / `preflight` / `mapping`**: Dynamic XML form IR, XSD override extraction, submission preflight, and Japanese era/full-width claim mapping.
- **`cals` / `jpo` / `moj` / `pmda`**: Domain builders & preflight checks for CALS/EC, Japan Patent Office, Ministry of Justice registration, and PMDA eCTD packages.
- **`etax`**: NTA e-Tax (`.xtx`) envelope builder, eLTAX helpers, deduction certificate XML parsers, and validators.
- **`law`**: Sans-IO e-Gov Law API v2 client for searching historical statutes and decoding XML bodies.

## License

Dual-licensed under either [MIT](../../LICENSE-MIT) or [Apache-2.0](../../LICENSE-APACHE), at your option.
