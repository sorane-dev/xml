// SPDX-License-Identifier: MIT OR Apache-2.0

pub(super) fn format_xslt_number(nums: &[usize], fmt: &str) -> String {
    let mut tokens: Vec<&str> = Vec::new();
    let mut seps: Vec<&str> = Vec::new();
    let mut suffix = "";

    let is_fmt_char = |c: char| matches!(c, '0'..='9' | 'a' | 'A' | 'i' | 'I');
    let mut idx = 0usize;
    let bytes = fmt.as_bytes();
    while idx < bytes.len() {
        let ch = fmt[idx..].chars().next().unwrap();
        if is_fmt_char(ch) {
            break;
        }
        idx += ch.len_utf8();
    }
    let prefix = &fmt[..idx];

    while idx < bytes.len() {
        let tok_start = idx;
        while idx < bytes.len() {
            let ch = fmt[idx..].chars().next().unwrap();
            if !is_fmt_char(ch) {
                break;
            }
            idx += ch.len_utf8();
        }
        tokens.push(&fmt[tok_start..idx]);
        let sep_start = idx;
        while idx < bytes.len() {
            let ch = fmt[idx..].chars().next().unwrap();
            if is_fmt_char(ch) {
                break;
            }
            idx += ch.len_utf8();
        }
        if idx < bytes.len() {
            seps.push(&fmt[sep_start..idx]);
        } else {
            suffix = &fmt[sep_start..idx];
        }
    }

    if tokens.is_empty() {
        tokens.push("1");
    }

    let mut out = String::from(prefix);
    for (i, &n) in nums.iter().enumerate() {
        if i > 0 {
            let sep = if i - 1 < seps.len() {
                seps[i - 1]
            } else {
                seps.last().copied().unwrap_or(".")
            };
            out.push_str(sep);
        }
        let tok = tokens
            .get(i)
            .or_else(|| tokens.last())
            .copied()
            .unwrap_or("1");
        out.push_str(&format_single_token(n, tok));
    }
    out.push_str(suffix);
    out
}

fn format_single_token(n: usize, tok: &str) -> String {
    if tok.starts_with('0') && tok.bytes().all(|b| b == b'0' || b == b'1') {
        return format!("{n:0>width$}", width = tok.len());
    }
    match tok {
        "a" if (1..=26).contains(&n) => ((b'a' + (n as u8 - 1)) as char).to_string(),
        "A" if (1..=26).contains(&n) => ((b'A' + (n as u8 - 1)) as char).to_string(),
        "i" if (1..=3999).contains(&n) => to_roman(n, false),
        "I" if (1..=3999).contains(&n) => to_roman(n, true),
        _ => n.to_string(),
    }
}

fn to_roman(mut n: usize, uppercase: bool) -> String {
    const TABLE: &[(usize, &str, &str)] = &[
        (1000, "M", "m"),
        (900, "CM", "cm"),
        (500, "D", "d"),
        (400, "CD", "cd"),
        (100, "C", "c"),
        (90, "XC", "xc"),
        (50, "L", "l"),
        (40, "XL", "xl"),
        (10, "X", "x"),
        (9, "IX", "ix"),
        (5, "V", "v"),
        (4, "IV", "iv"),
        (1, "I", "i"),
    ];
    let mut out = String::new();
    for &(val, up, low) in TABLE {
        while n >= val {
            out.push_str(if uppercase { up } else { low });
            n -= val;
        }
    }
    out
}
