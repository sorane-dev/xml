# Post-Quantum Cryptography (PQC) PDF Signature Demo Fixtures

Offline-verifiable PAdES (`ETSI.CAdES.detached`) PDF samples signed with NIST / IETF Post-Quantum digital signature algorithms, generated with `sorane-xml` (`examples/generate_pqc_demo_pdfs.rs`) for live demonstrations and cross-implementation testing.

> **Note**: All certificates and CRLs in this directory are synthetic, self-issued demo PKI artifacts valid from `2026-01-01` to `2036-01-01` for testing and interoperability demonstrations only.

## Files

| File | Algorithm & OID | CMS / TSA Digest | Profile | Trust Anchor / Revocation |
|---|---|---|---|---|
| `mldsa65-pades-t.pdf` | **ML-DSA-65** (`2.16.840.1.101.3.4.3.18`, FIPS 204 / RFC 9881 / RFC 9882) | SHA-512 CMS + **SHA3-512** RFC 3161 signature timestamp (ML-DSA-65 TSA) | PAdES-T (`CurrentRevision`) | `mldsa65-root.der`, `mldsa65-root.crl` |
| `slhdsa-sha2-128f-pades-b.pdf` | **SLH-DSA-SHA2-128f** (`2.16.840.1.101.3.4.3.21`, FIPS 205 / RFC 9909 / RFC 9814) | **SHA3-256** (`2.16.840.1.101.3.4.2.8`) | PAdES-B (`CurrentRevision`) | `slhdsa-sha2-128f-root.der` |
| `composite-mldsa65-ecdsa-p256-pades-b.pdf` | **Composite ML-DSA-65 + ECDSA-P256-SHA512** (`1.3.6.1.5.5.7.6.45`, RFC 10073 / RFC 10082) | SHA-512 (`2.16.840.1.101.3.4.2.3`) | PAdES-B (`CurrentRevision`) | `composite-mldsa65-ecdsa-p256-root.der` |

All signatures include ESS `SigningCertificateV2` (RFC 5035) and `CMSAlgorithmProtection` (RFC 6211).

## Quick Verification with `sorane-xml`

Build or run the CLI with PQC support enabled (`experimental-pqc`):

```bash
# 1. ML-DSA-65 PAdES-T + ML-DSA-65 CRL revocation + ML-DSA-65 RFC 3161 SHA3-512 timestamp
cargo run --package sorane-xml --bin sorane-xml \
  --features cli,experimental-pqc,pdf-signature-verification -- \
  verify examples/pqc-pdf-demo/mldsa65-pades-t.pdf \
  --trust-anchor examples/pqc-pdf-demo/mldsa65-root.der \
  --crl examples/pqc-pdf-demo/mldsa65-root.crl \
  --tsa-trust-anchor examples/pqc-pdf-demo/mldsa65-root.der \
  --tsa-crl examples/pqc-pdf-demo/mldsa65-root.crl \
  --require-revocation --format summary

# 2. SLH-DSA-SHA2-128f + SHA3-256 PAdES-B
cargo run --package sorane-xml --bin sorane-xml \
  --features cli,experimental-pqc,pdf-signature-verification -- \
  verify examples/pqc-pdf-demo/slhdsa-sha2-128f-pades-b.pdf \
  --trust-anchor examples/pqc-pdf-demo/slhdsa-sha2-128f-root.der \
  --format summary

# 3. Composite ML-DSA-65 + ECDSA-P256-SHA512 PAdES-B
cargo run --package sorane-xml --bin sorane-xml \
  --features cli,experimental-pqc,pdf-signature-verification -- \
  verify examples/pqc-pdf-demo/composite-mldsa65-ecdsa-p256-pades-b.pdf \
  --trust-anchor examples/pqc-pdf-demo/composite-mldsa65-ecdsa-p256-root.der \
  --format summary
```

## Regenerating

```bash
cargo run --package sorane-xml --example generate_pqc_demo_pdfs \
  --features experimental-pqc,pdf-signature-verification -- examples/pqc-pdf-demo
```

## Cross-Implementation Interoperability Fixtures

For third-party PQC PDFs generated independently on .NET 10 / OpenSSL 3.5+ (with embedded `/DSS` PQC-signed CRLs), see `crates/sorane-xml/tests/signature-fixtures/pqc-interop/` (imported from `io7/FreePDF`, MIT License).
