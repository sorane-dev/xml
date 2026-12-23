// SPDX-License-Identifier: MIT OR Apache-2.0

use crate::error::GovXmlError;

#[derive(Debug, Clone, PartialEq)]
pub(super) enum Tok {
    Name(String),
    Literal(String),
    Number(f64),
    Slash,
    DoubleSlash,
    Dot,
    DoubleDot,
    At,
    ColonColon,
    LParen,
    RParen,
    LBracket,
    RBracket,
    Comma,
    Pipe,
    Plus,
    Minus,
    Star,
    Eq,
    Neq,
    Lt,
    Le,
    Gt,
    Ge,
    Dollar,
}

pub(super) fn tokenize(input: &str) -> Result<Vec<Tok>, GovXmlError> {
    let mut toks = Vec::new();
    let bytes = input.as_bytes();
    let mut i = 0;

    while i < bytes.len() {
        let ch = bytes[i];
        if ch.is_ascii_whitespace() {
            i += 1;
            continue;
        }
        match ch {
            b'/' => {
                if bytes.get(i + 1) == Some(&b'/') {
                    toks.push(Tok::DoubleSlash);
                    i += 2;
                } else {
                    toks.push(Tok::Slash);
                    i += 1;
                }
            }
            b'.' => {
                if bytes.get(i + 1) == Some(&b'.') {
                    toks.push(Tok::DoubleDot);
                    i += 2;
                } else if bytes.get(i + 1).is_some_and(|b| b.is_ascii_digit()) {
                    let start = i;
                    i += 1;
                    while i < bytes.len() && bytes[i].is_ascii_digit() {
                        i += 1;
                    }
                    let num = input[start..i].parse::<f64>().map_err(|_| {
                        GovXmlError::Xslt(format!("invalid number in XPath: {input}"))
                    })?;
                    toks.push(Tok::Number(num));
                } else {
                    toks.push(Tok::Dot);
                    i += 1;
                }
            }
            b'@' => {
                toks.push(Tok::At);
                i += 1;
            }
            b':' if bytes.get(i + 1) == Some(&b':') => {
                toks.push(Tok::ColonColon);
                i += 2;
            }
            b'(' => {
                toks.push(Tok::LParen);
                i += 1;
            }
            b')' => {
                toks.push(Tok::RParen);
                i += 1;
            }
            b'[' => {
                toks.push(Tok::LBracket);
                i += 1;
            }
            b']' => {
                toks.push(Tok::RBracket);
                i += 1;
            }
            b',' => {
                toks.push(Tok::Comma);
                i += 1;
            }
            b'|' => {
                toks.push(Tok::Pipe);
                i += 1;
            }
            b'+' => {
                toks.push(Tok::Plus);
                i += 1;
            }
            b'-' => {
                toks.push(Tok::Minus);
                i += 1;
            }
            b'*' => {
                toks.push(Tok::Star);
                i += 1;
            }
            b'=' => {
                toks.push(Tok::Eq);
                i += 1;
            }
            b'!' if bytes.get(i + 1) == Some(&b'=') => {
                toks.push(Tok::Neq);
                i += 2;
            }
            b'<' => {
                if bytes.get(i + 1) == Some(&b'=') {
                    toks.push(Tok::Le);
                    i += 2;
                } else {
                    toks.push(Tok::Lt);
                    i += 1;
                }
            }
            b'>' => {
                if bytes.get(i + 1) == Some(&b'=') {
                    toks.push(Tok::Ge);
                    i += 2;
                } else {
                    toks.push(Tok::Gt);
                    i += 1;
                }
            }
            b'$' => {
                toks.push(Tok::Dollar);
                i += 1;
            }
            b'\'' | b'"' => {
                let q = ch;
                i += 1;
                let start = i;
                while i < bytes.len() && bytes[i] != q {
                    i += 1;
                }
                if i >= bytes.len() {
                    return Err(GovXmlError::Xslt(format!(
                        "unterminated string literal in XPath: {input}"
                    )));
                }
                toks.push(Tok::Literal(input[start..i].to_owned()));
                i += 1;
            }
            b'0'..=b'9' => {
                let start = i;
                while i < bytes.len() && bytes[i].is_ascii_digit() {
                    i += 1;
                }
                if bytes.get(i) == Some(&b'.') {
                    i += 1;
                    while i < bytes.len() && bytes[i].is_ascii_digit() {
                        i += 1;
                    }
                }
                let num = input[start..i]
                    .parse::<f64>()
                    .map_err(|_| GovXmlError::Xslt(format!("invalid number in XPath: {input}")))?;
                toks.push(Tok::Number(num));
            }
            _ => {
                let rest = &input[i..];
                let mut chars = rest.char_indices();
                let Some((_, first)) = chars.next() else {
                    break;
                };
                if !is_name_start(first) {
                    return Err(GovXmlError::Xslt(format!(
                        "unexpected character '{first}' in XPath: {input}"
                    )));
                }
                let mut len = first.len_utf8();
                let tail = &rest[len..];
                let mut iter = tail.char_indices().peekable();
                while let Some(&(rel, c)) = iter.peek() {
                    if c == ':' {
                        // Stop before `::` axis separator!
                        if tail[rel..].starts_with("::") {
                            break;
                        }
                        // Allow prefix:name and prefix:* QName tokens.
                        let after_colon = &tail[rel + 1..];
                        if after_colon.starts_with('*') {
                            len += 2;
                            iter.next();
                            iter.next();
                            break;
                        }
                        if after_colon.chars().next().is_some_and(is_name_start) {
                            len += 1;
                            iter.next();
                            continue;
                        }
                        break;
                    }
                    if is_name_char(c) {
                        len += c.len_utf8();
                        iter.next();
                    } else {
                        break;
                    }
                }
                toks.push(Tok::Name(rest[..len].to_owned()));
                i += len;
            }
        }
    }
    Ok(toks)
}

pub(super) fn is_name_start(c: char) -> bool {
    c == '_' || c.is_alphabetic()
}

pub(super) fn is_name_char(c: char) -> bool {
    c == '_' || c == '-' || c == '.' || c.is_alphanumeric()
}

// ---------------------------------------------------------------------------
// Parser
// ---------------------------------------------------------------------------
