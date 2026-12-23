// SPDX-License-Identifier: MIT OR Apache-2.0

//! Zero-dependency, bounded pure-Rust X.509 DER/ASN.1 certificate metadata reader.
//!
//! Extracts display metadata only (subject, issuer, Japanese CA hint, serial number,
//! validity period, and signature algorithm). Does **not** perform cryptographic
//! signature verification or trust-chain validation.

use std::fmt::Write as _;

use crate::ir::X509CertSummary;

/// Maximum decoded DER certificate size accepted (64 KiB).
pub const MAX_CERT_DER_BYTES: usize = 64 * 1024;

/// Parse Base64-encoded X.509 DER bytes (ignoring ASCII whitespace) into [`X509CertSummary`].
///
/// Returns `None` on invalid Base64, oversized input, or malformed ASN.1 DER structure.
pub fn parse_x509_base64(raw_b64: &str) -> Option<X509CertSummary> {
    let der = decode_base64_bounded(raw_b64, MAX_CERT_DER_BYTES)?;
    parse_x509_der(&der)
}

/// Parse raw X.509 v1/v2/v3 DER certificate bytes into [`X509CertSummary`].
///
/// Returns `None` on oversized input or malformed ASN.1 DER structure.
pub fn parse_x509_der(der: &[u8]) -> Option<X509CertSummary> {
    if der.is_empty() || der.len() > MAX_CERT_DER_BYTES {
        return None;
    }
    let (cert_tag, cert_val, _) = read_tlv(der)?;
    if cert_tag != 0x30 {
        return None;
    }
    let (tbs_tag, mut tbs, _) = read_tlv(cert_val)?;
    if tbs_tag != 0x30 {
        return None;
    }

    // Optional explicit [0] version
    if let Some((tag, _, rest)) = read_tlv(tbs)
        && tag == 0xA0
    {
        tbs = rest;
    }

    // serialNumber INTEGER
    let (serial_tag, serial_val, rest) = read_tlv(tbs)?;
    if serial_tag != 0x02 {
        return None;
    }
    let serial_number = format_serial_hex(serial_val);
    tbs = rest;

    // signature AlgorithmIdentifier SEQUENCE
    let (sig_tag, sig_val, rest) = read_tlv(tbs)?;
    if sig_tag != 0x30 {
        return None;
    }
    let signature_algorithm = parse_algorithm_identifier(sig_val);
    tbs = rest;

    // issuer Name SEQUENCE
    let (issuer_tag, issuer_val, rest) = read_tlv(tbs)?;
    if issuer_tag != 0x30 {
        return None;
    }
    let issuer_name = parse_name(issuer_val)?;
    tbs = rest;

    // validity SEQUENCE { notBefore, notAfter }
    let (val_tag, val_body, rest) = read_tlv(tbs)?;
    if val_tag != 0x30 {
        return None;
    }
    let (nb_tag, nb_val, after_nb) = read_tlv(val_body)?;
    let (na_tag, na_val, _) = read_tlv(after_nb)?;
    let not_before = parse_time(nb_tag, nb_val);
    let not_after = parse_time(na_tag, na_val);
    tbs = rest;

    // subject Name SEQUENCE
    let (subj_tag, subj_val, _) = read_tlv(tbs)?;
    if subj_tag != 0x30 {
        return None;
    }
    let subject_name = parse_name(subj_val)?;

    let authority_hint =
        detect_japanese_authority_hint(issuer_name.dn.as_deref(), subject_name.dn.as_deref());

    Some(X509CertSummary {
        serial_number,
        subject: subject_name.dn,
        subject_cn: subject_name.cn,
        subject_org: subject_name.org,
        issuer: issuer_name.dn,
        issuer_cn: issuer_name.cn,
        issuer_org: issuer_name.org,
        authority_hint,
        not_before,
        not_after,
        signature_algorithm,
    })
}

/// Infer a human-readable Japanese government / public CA label from DN strings.
pub fn detect_japanese_authority_hint(
    issuer: Option<&str>,
    subject: Option<&str>,
) -> Option<String> {
    let combined = format!("{} {}", issuer.unwrap_or(""), subject.unwrap_or(""));
    let lower = combined.to_ascii_lowercase();

    if lower.contains("jpki")
        || lower.contains("japanese public key infrastructure")
        || lower.contains("japan agency for local authority information systems")
        || combined.contains("地方公共団体情報システム機構")
    {
        return Some("公的個人認証サービス (JPKI)".to_owned());
    }
    if lower.contains("commercial registration")
        || lower.contains("legal affairs bureau")
        || lower.contains("ministry of justice")
        || combined.contains("商業登記")
        || combined.contains("法務局")
    {
        return Some("法務省 登記官 / 商業登記認証局".to_owned());
    }
    if lower.contains("lgpki")
        || lower.contains("local government public key infrastructure")
        || combined.contains("総合行政ネットワーク")
    {
        return Some("地方公共団体組織認証基盤 (LGPKI)".to_owned());
    }
    if lower.contains("gpki")
        || lower.contains("government public key infrastructure")
        || lower.contains("japanese government root ca")
        || lower.contains("officialstatus sub ca")
        || lower.contains("organization sub ca")
        || lower.contains("ntrjp-8000012010038")
        || lower.contains("applicationca")
        || lower.contains("bridgeca")
        || combined.contains("政府認証基盤")
    {
        return Some("政府認証基盤 (GPKI)".to_owned());
    }
    if lower.contains("national tax agency") || combined.contains("国税庁") {
        return Some("国税庁認証局 (e-Tax)".to_owned());
    }
    if lower.contains("japan pension service") || combined.contains("日本年金機構") {
        return Some("日本年金機構".to_owned());
    }
    if lower.contains("notary") || combined.contains("公証人") {
        return Some("電子公証認証局".to_owned());
    }
    None
}

struct ParsedName {
    dn: Option<String>,
    cn: Option<String>,
    org: Option<String>,
}

fn parse_name(mut body: &[u8]) -> Option<ParsedName> {
    let mut parts = Vec::new();
    let mut cn = None;
    let mut org = None;

    while !body.is_empty() {
        let (set_tag, mut set_body, next_set) = read_tlv(body)?;
        if set_tag != 0x31 {
            return None;
        }
        body = next_set;

        while !set_body.is_empty() {
            let (seq_tag, seq_body, next_attr) = read_tlv(set_body)?;
            if seq_tag != 0x30 {
                return None;
            }
            set_body = next_attr;

            let (oid_tag, oid_val, after_oid) = read_tlv(seq_body)?;
            if oid_tag != 0x06 {
                return None;
            }
            let (val_tag, val_bytes, _) = read_tlv(after_oid)?;
            let oid = decode_oid(oid_val)?;
            let label = match oid.as_str() {
                "2.5.4.3" => "CN",
                "2.5.4.6" => "C",
                "2.5.4.7" => "L",
                "2.5.4.8" => "ST",
                "2.5.4.10" => "O",
                "2.5.4.11" => "OU",
                "2.5.4.5" => "serialNumber",
                "2.5.4.9" => "street",
                "2.5.4.97" => "organizationIdentifier",
                "1.2.840.113549.1.9.1" => "emailAddress",
                other => other,
            };
            let value = decode_asn1_string(val_tag, val_bytes)?;
            if cn.is_none() && oid == "2.5.4.3" {
                cn = Some(value.clone());
            }
            if org.is_none() && oid == "2.5.4.10" {
                org = Some(value.clone());
            }
            parts.push(format!("{label}={value}"));
        }
    }

    let dn = (!parts.is_empty()).then(|| parts.join(", "));
    Some(ParsedName { dn, cn, org })
}

fn parse_algorithm_identifier(body: &[u8]) -> Option<String> {
    let (oid_tag, oid_val, _) = read_tlv(body)?;
    if oid_tag != 0x06 {
        return None;
    }
    let oid = decode_oid(oid_val)?;
    let name = match oid.as_str() {
        "1.2.840.113549.1.1.5" => "sha1WithRSAEncryption",
        "1.2.840.113549.1.1.10" => "rsassaPss",
        "1.2.840.113549.1.1.11" => "sha256WithRSAEncryption",
        "1.2.840.113549.1.1.12" => "sha384WithRSAEncryption",
        "1.2.840.113549.1.1.13" => "sha512WithRSAEncryption",
        "1.2.840.10045.4.3.2" => "ecdsa-with-SHA256",
        "1.2.840.10045.4.3.3" => "ecdsa-with-SHA384",
        "1.2.840.10045.4.3.4" => "ecdsa-with-SHA512",
        other => other,
    };
    Some(name.to_owned())
}

fn decode_oid(bytes: &[u8]) -> Option<String> {
    let &first = bytes.first()?;
    let (arc0, arc1) = if first < 40 {
        (0u64, u64::from(first))
    } else if first < 80 {
        (1u64, u64::from(first - 40))
    } else {
        (2u64, u64::from(first - 80))
    };
    let mut out = format!("{arc0}.{arc1}");
    let mut i = 1usize;
    while i < bytes.len() {
        let mut val: u128 = 0;
        let mut terminated = false;
        while i < bytes.len() {
            let b = bytes[i];
            i += 1;
            val = val.checked_shl(7)?.checked_add(u128::from(b & 0x7F))?;
            if b & 0x80 == 0 {
                terminated = true;
                break;
            }
        }
        if !terminated {
            return None;
        }
        let _ = write!(out, ".{val}");
    }
    Some(out)
}

fn decode_asn1_string(tag: u8, bytes: &[u8]) -> Option<String> {
    match tag {
        // UTF8String, PrintableString, IA5String
        0x0C | 0x13 | 0x16 => std::str::from_utf8(bytes).ok().map(str::to_owned),
        // TeletexString (T61String): prefer UTF-8, otherwise Latin-1
        0x14 => match std::str::from_utf8(bytes) {
            Ok(s) => Some(s.to_owned()),
            Err(_) => Some(bytes.iter().map(|&b| char::from(b)).collect()),
        },
        // BMPString (UTF-16BE), heavily used by Japanese GPKI/JPKI/MOJ certificates
        0x1E => {
            if !bytes.len().is_multiple_of(2) {
                return None;
            }
            let units = bytes
                .as_chunks::<2>()
                .0
                .iter()
                .map(|c| u16::from_be_bytes([c[0], c[1]]));
            let s: String = char::decode_utf16(units)
                .map(|r| r.unwrap_or(char::REPLACEMENT_CHARACTER))
                .collect();
            Some(s)
        }
        // Fallback for uncommon string tags if valid UTF-8
        _ => std::str::from_utf8(bytes).ok().map(str::to_owned),
    }
}

fn parse_time(tag: u8, bytes: &[u8]) -> Option<String> {
    let raw = std::str::from_utf8(bytes).ok()?;
    match tag {
        // UTCTime: YYMMDDHHMMSSZ
        0x17 if raw.len() >= 13 && raw.ends_with('Z') => {
            let yy: u32 = raw.get(0..2)?.parse().ok()?;
            let year = if yy >= 50 { 1900 + yy } else { 2000 + yy };
            let mm = raw.get(2..4)?;
            let dd = raw.get(4..6)?;
            let hh = raw.get(6..8)?;
            let mi = raw.get(8..10)?;
            let ss = raw.get(10..12)?;
            if !validate_date_parts(mm, dd, hh, mi, ss) {
                return None;
            }
            Some(format!("{year:04}-{mm}-{dd}T{hh}:{mi}:{ss}Z"))
        }
        // GeneralizedTime: YYYYMMDDHHMMSSZ
        0x18 if raw.len() >= 15 && raw.ends_with('Z') => {
            let year = raw.get(0..4)?;
            if !year.bytes().all(|b| b.is_ascii_digit()) {
                return None;
            }
            let mm = raw.get(4..6)?;
            let dd = raw.get(6..8)?;
            let hh = raw.get(8..10)?;
            let mi = raw.get(10..12)?;
            let ss = raw.get(12..14)?;
            if !validate_date_parts(mm, dd, hh, mi, ss) {
                return None;
            }
            Some(format!("{year}-{mm}-{dd}T{hh}:{mi}:{ss}Z"))
        }
        _ => None,
    }
}

fn validate_date_parts(mm: &str, dd: &str, hh: &str, mi: &str, ss: &str) -> bool {
    let (Ok(m), Ok(d), Ok(h), Ok(n), Ok(s)) = (
        mm.parse::<u8>(),
        dd.parse::<u8>(),
        hh.parse::<u8>(),
        mi.parse::<u8>(),
        ss.parse::<u8>(),
    ) else {
        return false;
    };
    (1..=12).contains(&m) && (1..=31).contains(&d) && h <= 23 && n <= 59 && s <= 60
}

fn format_serial_hex(bytes: &[u8]) -> Option<String> {
    if bytes.is_empty() {
        return None;
    }
    let slice = if bytes.len() > 1 && bytes[0] == 0x00 {
        &bytes[1..]
    } else {
        bytes
    };
    let mut out = String::with_capacity(slice.len() * 3);
    for (idx, &b) in slice.iter().enumerate() {
        if idx > 0 {
            out.push(':');
        }
        let _ = write!(out, "{b:02X}");
    }
    Some(out)
}

/// Read one definite-length ASN.1 DER TLV returning `(tag, value, rest)`.
fn read_tlv(data: &[u8]) -> Option<(u8, &[u8], &[u8])> {
    let &tag = data.first()?;
    let &len_byte = data.get(1)?;
    let (len, header_len) = if len_byte < 0x80 {
        (usize::from(len_byte), 2usize)
    } else {
        let count = usize::from(len_byte & 0x7F);
        // Reject indefinite length (0) and overly wide lengths (>4 bytes).
        if count == 0 || count > 4 {
            return None;
        }
        let len_bytes = data.get(2..2 + count)?;
        let mut val = 0usize;
        for &b in len_bytes {
            val = val.checked_shl(8)?.checked_add(usize::from(b))?;
        }
        (val, 2 + count)
    };
    let end = header_len.checked_add(len)?;
    let value = data.get(header_len..end)?;
    let rest = data.get(end..)?;
    Some((tag, value, rest))
}

/// Bounded RFC 4648 standard Base64 decoder ignoring ASCII whitespace.
fn decode_base64_bounded(input: &str, max_bytes: usize) -> Option<Vec<u8>> {
    let mut clean = Vec::with_capacity(input.len());
    for b in input.bytes() {
        if b.is_ascii_whitespace() {
            continue;
        }
        clean.push(b);
        // Reject absurdly large inputs before allocating decoded buffer.
        if (clean.len() / 4) * 3 > max_bytes.saturating_add(3) {
            return None;
        }
    }
    if clean.is_empty() || !clean.len().is_multiple_of(4) {
        return None;
    }

    let mut out = Vec::with_capacity((clean.len() / 4) * 3);
    for chunk in clean.as_chunks::<4>().0 {
        let a = b64_val(chunk[0])?;
        let b = b64_val(chunk[1])?;
        let c_pad = chunk[2] == b'=';
        let d_pad = chunk[3] == b'=';
        if c_pad && !d_pad {
            return None;
        }
        let c = if c_pad { 0 } else { b64_val(chunk[2])? };
        let d = if d_pad { 0 } else { b64_val(chunk[3])? };

        let n = (u32::from(a) << 18) | (u32::from(b) << 12) | (u32::from(c) << 6) | u32::from(d);
        out.push(((n >> 16) & 0xFF) as u8);
        if !c_pad {
            out.push(((n >> 8) & 0xFF) as u8);
        }
        if !d_pad {
            out.push((n & 0xFF) as u8);
        }
        if out.len() > max_bytes {
            return None;
        }
    }
    Some(out)
}

fn b64_val(b: u8) -> Option<u8> {
    match b {
        b'A'..=b'Z' => Some(b - b'A'),
        b'a'..=b'z' => Some(b - b'a' + 26),
        b'0'..=b'9' => Some(b - b'0' + 52),
        b'+' => Some(62),
        b'/' => Some(63),
        _ => None,
    }
}
