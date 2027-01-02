// SPDX-License-Identifier: MIT OR Apache-2.0

use crate::error::GovXmlError;

const MAX_NUMBER_PAD_WIDTH: usize = 64;

pub(super) fn format_xslt_number(
    nums: &[usize],
    fmt: &str,
    max_bytes: usize,
) -> Result<String, GovXmlError> {
    let mut tokens: Vec<&str> = Vec::new();
    let mut seps: Vec<&str> = Vec::new();
    let mut suffix = "";

    let is_fmt_char = |c: char| {
        matches!(
            c,
            '0'..='9'
                | 'a'
                | 'A'
                | 'i'
                | 'I'
                | 'あ'
                | 'ア'
                | 'い'
                | 'イ'
                | '一'
                | '①'
                | '１'
                | '０'
        )
    };
    let mut idx = 0usize;
    let bytes = fmt.as_bytes();
    while let Some(ch) = fmt[idx..].chars().next() {
        if is_fmt_char(ch) {
            break;
        }
        idx += ch.len_utf8();
    }
    let prefix = &fmt[..idx];

    while idx < bytes.len() {
        let tok_start = idx;
        while let Some(ch) = fmt[idx..].chars().next() {
            if !is_fmt_char(ch) {
                break;
            }
            idx += ch.len_utf8();
        }
        tokens.push(&fmt[tok_start..idx]);
        let sep_start = idx;
        while let Some(ch) = fmt[idx..].chars().next() {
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

    let push_bounded = |out: &mut String, part: &str| -> Result<(), GovXmlError> {
        if out.len().saturating_add(part.len()) > max_bytes {
            return Err(GovXmlError::SizeLimit(format!(
                "xsl:number output exceeds {max_bytes} bytes"
            )));
        }
        out.push_str(part);
        Ok(())
    };

    let mut out = String::new();
    push_bounded(&mut out, prefix)?;
    for (i, &n) in nums.iter().enumerate() {
        if i > 0 {
            let sep = if i - 1 < seps.len() {
                seps[i - 1]
            } else {
                seps.last().copied().unwrap_or(".")
            };
            push_bounded(&mut out, sep)?;
        }
        let tok = tokens
            .get(i)
            .or_else(|| tokens.last())
            .copied()
            .unwrap_or("1");
        let piece = format_single_token(n, tok);
        push_bounded(&mut out, &piece)?;
    }
    push_bounded(&mut out, suffix)?;
    Ok(out)
}

const HIRAGANA_GOJUON: &[char] = &[
    'あ', 'い', 'う', 'え', 'お', 'か', 'き', 'く', 'け', 'こ', 'さ', 'し', 'す', 'せ', 'そ', 'た',
    'ち', 'つ', 'て', 'と', 'な', 'に', 'ぬ', 'ね', 'の', 'は', 'ひ', 'ふ', 'へ', 'ほ', 'ま', 'み',
    'む', 'め', 'も', 'や', 'ゆ', 'よ', 'ら', 'り', 'る', 'れ', 'ろ', 'わ', 'を', 'ん',
];

const KATAKANA_GOJUON: &[char] = &[
    'ア', 'イ', 'ウ', 'エ', 'オ', 'カ', 'キ', 'ク', 'ケ', 'コ', 'サ', 'シ', 'ス', 'セ', 'ソ', 'タ',
    'チ', 'ツ', 'テ', 'ト', 'ナ', 'ニ', 'ヌ', 'ネ', 'ノ', 'ハ', 'ヒ', 'フ', 'ヘ', 'ホ', 'マ', 'ミ',
    'ム', 'メ', 'モ', 'ヤ', 'ユ', 'ヨ', 'ラ', 'リ', 'ル', 'レ', 'ロ', 'ワ', 'ヲ', 'ン',
];

const HIRAGANA_IROHA: &[char] = &[
    'い', 'ろ', 'は', 'に', 'ほ', 'へ', 'と', 'ち', 'り', 'ぬ', 'る', 'を', 'わ', 'か', 'よ', 'た',
    'れ', 'そ', 'つ', 'ね', 'な', 'ら', 'む', 'う', 'ゐ', 'の', 'お', 'く', 'や', 'ま', 'け', 'ふ',
    'こ', 'え', 'て', 'あ', 'さ', 'き', 'ゆ', 'め', 'み', 'し', 'ゑ', 'ひ', 'も', 'せ', 'す',
];

const KATAKANA_IROHA: &[char] = &[
    'イ', 'ロ', 'ハ', 'ニ', 'ホ', 'ヘ', 'ト', 'チ', 'リ', 'ヌ', 'ル', 'ヲ', 'ワ', 'カ', 'ヨ', 'タ',
    'レ', 'ソ', 'ツ', 'ネ', 'ナ', 'ラ', 'ム', 'ウ', 'ヰ', 'ノ', 'オ', 'ク', 'ヤ', 'マ', 'ケ', 'フ',
    'コ', 'エ', 'テ', 'ア', 'サ', 'キ', 'ユ', 'メ', 'ミ', 'シ', 'ヱ', 'ヒ', 'モ', 'セ', 'ス',
];

fn format_single_token(n: usize, tok: &str) -> String {
    if tok.starts_with('0') && tok.bytes().all(|b| b == b'0' || b == b'1') {
        let width = tok.len().min(MAX_NUMBER_PAD_WIDTH);
        return format!("{n:0>width$}");
    }
    if tok.chars().all(|c| c == '０' || c == '１') && !tok.is_empty() {
        let width = tok.chars().count().min(MAX_NUMBER_PAD_WIDTH);
        let ascii = format!("{n:0>width$}");
        return ascii
            .chars()
            .map(|c| char::from_u32(c as u32 - '0' as u32 + '０' as u32).unwrap_or(c))
            .collect();
    }
    match tok {
        "a" if (1..=26).contains(&n) => ((b'a' + (n as u8 - 1)) as char).to_string(),
        "A" if (1..=26).contains(&n) => ((b'A' + (n as u8 - 1)) as char).to_string(),
        "i" if (1..=3999).contains(&n) => to_roman(n, false),
        "I" if (1..=3999).contains(&n) => to_roman(n, true),
        "あ" if (1..=HIRAGANA_GOJUON.len()).contains(&n) => HIRAGANA_GOJUON[n - 1].to_string(),
        "ア" if (1..=KATAKANA_GOJUON.len()).contains(&n) => KATAKANA_GOJUON[n - 1].to_string(),
        "い" if (1..=HIRAGANA_IROHA.len()).contains(&n) => HIRAGANA_IROHA[n - 1].to_string(),
        "イ" if (1..=KATAKANA_IROHA.len()).contains(&n) => KATAKANA_IROHA[n - 1].to_string(),
        "①" if (1..=20).contains(&n) => {
            char::from_u32(0x2460 + (n as u32 - 1)).map_or_else(|| n.to_string(), |c| c.to_string())
        }
        "一" if (1..=99_999_999).contains(&n) => to_kanji(n),
        _ => n.to_string(),
    }
}

fn to_kanji(n: usize) -> String {
    const DIGITS: &[char] = &['〇', '一', '二', '三', '四', '五', '六', '七', '八', '九'];
    fn under_man(mut v: usize) -> String {
        let mut out = String::new();
        for &(unit, ch) in &[(1000usize, '千'), (100, '百'), (10, '十')] {
            let d = v / unit;
            v %= unit;
            if d > 0 {
                if d > 1 {
                    out.push(DIGITS[d]);
                }
                out.push(ch);
            }
        }
        if v > 0 {
            out.push(DIGITS[v]);
        }
        out
    }
    let man = n / 10_000;
    let rem = n % 10_000;
    let mut out = String::new();
    if man > 0 {
        out.push_str(&under_man(man));
        out.push('万');
    }
    if rem > 0 {
        out.push_str(&under_man(rem));
    }
    out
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
