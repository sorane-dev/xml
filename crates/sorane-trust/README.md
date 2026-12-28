# sorane-trust

Clean-room, `#![forbid(unsafe_code)]`, Sans-IO Rust foundation for:

- X.509 certificate metadata inspection (`parse_x509_der`, `parse_x509_base64`)
- Explicit PKI path & revocation validation (`CertificateValidator`, `TimestampValidator`, experimental PQC ML-DSA / SLH-DSA)
- CMS `SignedData` verification and Sans-IO detached CMS signing (`CmsSigner`, `PreparedCmsSignature`, `sign_detached_cms`, `prepare_detached_cms`)
- RFC 3161 timestamp request building & token verification (`build_timestamp_req_der`, `verify_timestamp_token`)
- Zero-upload LTV evidence bundles (`LtvEvidenceBundle`, `LtvUpgradeRequest`)
- Bundled Japanese public-document CA trust anchors (`jp-trust-anchors`: GPKI / LGPKI / MOJ CRCA / JPKI)

Shared by `sorane-pdf` (PAdES) and `sorane-xml` (XMLDSig / XAdES), with zero dependency on XML or PDF parsers.

## License

Licensed under either the [MIT license](../../LICENSE-MIT) or the [Apache License, Version 2.0](../../LICENSE-APACHE), at your option.
