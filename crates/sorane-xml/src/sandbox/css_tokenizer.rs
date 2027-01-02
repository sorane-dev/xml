// SPDX-License-Identifier: MIT OR Apache-2.0

//! Clean-room CSS Syntax Module Level 3 (§4.3) state-machine tokenizer and token-stream
//! sanitizer for [`super::sanitize_form_html`].
//!
//! Comments (`/* ... */`), CDO/CDC (`<!--` / `-->`), strings, backslash escapes,
//! `url(...)` tokens, function tokens, and `@at-keywords` are all resolved in a single
//! lexical pass so escape-comment smuggling, multiline `image-set(...)` bypasses, and
//! selector `{`/`}` breakouts cannot occur.

use super::{
    SandboxOptions, compact_decoded_url, decode_html_entities, is_allowed_data_image,
    is_external_url,
};

const MAX_CSS_NESTING_DEPTH: usize = 32;

/// CSS Syntax Level 3 lexical token.
#[derive(Debug, Clone, PartialEq, Eq)]
enum CssToken {
    Whitespace(String),
    Ident(String),
    Function(String),
    AtKeyword(String),
    Hash(String),
    String(String),
    BadString,
    Url(String),
    BadUrl,
    NumberOrDim(String),
    Colon,
    Semicolon,
    Comma,
    LeftParen,
    RightParen,
    LeftBracket,
    RightBracket,
    LeftBrace,
    RightBrace,
    Delim(char),
}

struct CssLexer<'a> {
    input: &'a str,
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> CssLexer<'a> {
    fn new(input: &'a str) -> Self {
        Self {
            input,
            bytes: input.as_bytes(),
            pos: 0,
        }
    }

    fn tokenize(mut self) -> Vec<CssToken> {
        let mut tokens = Vec::new();
        while self.pos < self.bytes.len() {
            if let Some(tok) = self.next_token() {
                tokens.push(tok);
            }
        }
        tokens
    }

    fn peek_byte(&self, offset: usize) -> Option<u8> {
        self.bytes.get(self.pos + offset).copied()
    }

    fn peek_char(&self) -> Option<char> {
        self.input[self.pos..].chars().next()
    }

    fn next_char(&mut self) -> Option<char> {
        let ch = self.input[self.pos..].chars().next()?;
        self.pos += ch.len_utf8();
        Some(ch)
    }

    fn starts_valid_escape(&self, offset: usize) -> bool {
        self.peek_byte(offset) == Some(b'\\')
            && !matches!(
                self.peek_byte(offset + 1),
                None | Some(b'\n' | b'\r' | b'\x0C')
            )
    }

    fn starts_ident_at(&self, offset: usize) -> bool {
        let Some(b) = self.peek_byte(offset) else {
            return false;
        };
        match b {
            b'-' => match self.peek_byte(offset + 1) {
                Some(b'-') => true,
                Some(c) if is_ident_start_byte(c) => true,
                _ => self.starts_valid_escape(offset + 1),
            },
            c if is_ident_start_byte(c) => true,
            b'\\' => self.starts_valid_escape(offset),
            _ => false,
        }
    }

    fn consume_escape(&mut self) -> Option<char> {
        // Caller already checked `\` and that the next char is not newline.
        self.pos += 1; // consume '\'
        let mut hex = String::new();
        while hex.len() < 6 && self.peek_byte(0).is_some_and(|b| b.is_ascii_hexdigit()) {
            if let Some(c) = self.next_char() {
                hex.push(c);
            }
        }
        if !hex.is_empty() {
            // CSS §4.3.7: consume a single optional whitespace after hex escape (CRLF counts as one).
            if self.peek_byte(0) == Some(b'\r') && self.peek_byte(1) == Some(b'\n') {
                self.pos += 2;
            } else if matches!(
                self.peek_byte(0),
                Some(b' ' | b'\t' | b'\n' | b'\r' | b'\x0C')
            ) {
                self.pos += 1;
            }
            let code = u32::from_str_radix(&hex, 16).ok()?;
            if code == 0 || code > 0x10_FFFF {
                return Some('\u{FFFD}');
            }
            return char::from_u32(code).or(Some('\u{FFFD}'));
        }
        self.next_char()
    }

    fn consume_ident(&mut self) -> String {
        let mut out = String::new();
        while self.pos < self.bytes.len() {
            if self.starts_valid_escape(0) {
                if let Some(ch) = self.consume_escape()
                    && ch != '\0'
                {
                    out.push(ch);
                }
                continue;
            }
            let Some(ch) = self.peek_char() else {
                break;
            };
            if is_ident_char(ch) {
                self.pos += ch.len_utf8();
                if ch != '\0' {
                    out.push(ch);
                }
            } else {
                break;
            }
        }
        out
    }

    fn consume_string(&mut self, quote: u8) -> CssToken {
        self.pos += 1; // opening quote
        let mut out = String::new();
        while self.pos < self.bytes.len() {
            let b = self.bytes[self.pos];
            if b == quote {
                self.pos += 1;
                return CssToken::String(out);
            }
            if matches!(b, b'\n' | b'\r' | b'\x0C') {
                return CssToken::BadString;
            }
            if b == b'\\' {
                match self.peek_byte(1) {
                    None => {
                        self.pos += 1;
                        return CssToken::String(out);
                    }
                    Some(b'\r') if self.peek_byte(2) == Some(b'\n') => {
                        self.pos += 3;
                    }
                    Some(b'\n' | b'\r' | b'\x0C') => {
                        self.pos += 2;
                    }
                    Some(_) => {
                        if let Some(ch) = self.consume_escape()
                            && ch != '\0'
                        {
                            out.push(ch);
                        }
                    }
                }
                continue;
            }
            if let Some(ch) = self.next_char()
                && ch != '\0'
            {
                out.push(ch);
            }
        }
        CssToken::BadString
    }

    /// CSS §4.3.6: consume an unquoted `url(...)` token (caller already consumed `url(`).
    fn consume_unquoted_url(&mut self) -> CssToken {
        while self.peek_byte(0).is_some_and(is_css_ws) {
            self.pos += 1;
        }
        let mut out = String::new();
        while self.pos < self.bytes.len() {
            let b = self.bytes[self.pos];
            if b == b')' {
                self.pos += 1;
                return CssToken::Url(out);
            }
            if is_css_ws(b) {
                while self.peek_byte(0).is_some_and(is_css_ws) {
                    self.pos += 1;
                }
                if self.peek_byte(0) == Some(b')') {
                    self.pos += 1;
                    return CssToken::Url(out);
                }
                self.consume_bad_url_remnants();
                return CssToken::BadUrl;
            }
            if matches!(b, b'"' | b'\'' | b'(') || is_non_printable_url_byte(b) {
                self.consume_bad_url_remnants();
                return CssToken::BadUrl;
            }
            if b == b'\\' {
                if self.starts_valid_escape(0) {
                    if let Some(ch) = self.consume_escape()
                        && ch != '\0'
                    {
                        out.push(ch);
                    }
                    continue;
                }
                self.consume_bad_url_remnants();
                return CssToken::BadUrl;
            }
            if let Some(ch) = self.next_char()
                && ch != '\0'
            {
                out.push(ch);
            }
        }
        CssToken::BadUrl
    }

    fn consume_bad_url_remnants(&mut self) {
        while self.pos < self.bytes.len() {
            let b = self.bytes[self.pos];
            if b == b')' {
                self.pos += 1;
                return;
            }
            if self.starts_valid_escape(0) {
                let _ = self.consume_escape();
            } else {
                let _ = self.next_char();
            }
        }
    }

    fn consume_number_or_dim(&mut self) -> CssToken {
        let start = self.pos;
        if matches!(self.peek_byte(0), Some(b'+' | b'-')) {
            self.pos += 1;
        }
        while self.peek_byte(0).is_some_and(|b| b.is_ascii_digit()) {
            self.pos += 1;
        }
        if self.peek_byte(0) == Some(b'.') && self.peek_byte(1).is_some_and(|b| b.is_ascii_digit())
        {
            self.pos += 2;
            while self.peek_byte(0).is_some_and(|b| b.is_ascii_digit()) {
                self.pos += 1;
            }
        }
        if matches!(self.peek_byte(0), Some(b'e' | b'E')) {
            let exp_off = if matches!(self.peek_byte(1), Some(b'+' | b'-')) {
                2
            } else {
                1
            };
            if self.peek_byte(exp_off).is_some_and(|b| b.is_ascii_digit()) {
                self.pos += exp_off + 1;
                while self.peek_byte(0).is_some_and(|b| b.is_ascii_digit()) {
                    self.pos += 1;
                }
            }
        }
        let mut raw = self.input[start..self.pos].to_owned();
        if self.peek_byte(0) == Some(b'%') {
            self.pos += 1;
            raw.push('%');
        } else if self.starts_ident_at(0) {
            raw.push_str(&self.consume_ident());
        }
        CssToken::NumberOrDim(raw)
    }

    fn next_token(&mut self) -> Option<CssToken> {
        let b = self.peek_byte(0)?;

        // Strip NUL bytes cleanly.
        if b == 0 {
            self.pos += 1;
            return None;
        }

        // CSS comments (`/* ... */`) are discarded during lexing and emit a single space separator
        // if needed so adjacent tokens cannot merge.
        if b == b'/' && self.peek_byte(1) == Some(b'*') {
            self.pos += 2;
            while self.pos + 1 < self.bytes.len()
                && !(self.bytes[self.pos] == b'*' && self.bytes[self.pos + 1] == b'/')
            {
                self.pos += 1;
            }
            if self.pos + 1 < self.bytes.len() {
                self.pos += 2;
            } else {
                self.pos = self.bytes.len();
            }
            return Some(CssToken::Whitespace(" ".to_owned()));
        }

        // CDO (`<!--`) and CDC (`-->`) are dropped cleanly.
        if self.bytes[self.pos..].starts_with(b"<!--") {
            self.pos += 4;
            return None;
        }
        if self.bytes[self.pos..].starts_with(b"-->") {
            self.pos += 3;
            return None;
        }

        // Whitespace.
        if is_css_ws(b) {
            let start = self.pos;
            while self.peek_byte(0).is_some_and(is_css_ws) {
                self.pos += 1;
            }
            return Some(CssToken::Whitespace(self.input[start..self.pos].to_owned()));
        }

        // Strings.
        if b == b'"' || b == b'\'' {
            return Some(self.consume_string(b));
        }

        // Punctuation.
        match b {
            b':' => {
                self.pos += 1;
                return Some(CssToken::Colon);
            }
            b';' => {
                self.pos += 1;
                return Some(CssToken::Semicolon);
            }
            b',' => {
                self.pos += 1;
                return Some(CssToken::Comma);
            }
            b'(' => {
                self.pos += 1;
                return Some(CssToken::LeftParen);
            }
            b')' => {
                self.pos += 1;
                return Some(CssToken::RightParen);
            }
            b'[' => {
                self.pos += 1;
                return Some(CssToken::LeftBracket);
            }
            b']' => {
                self.pos += 1;
                return Some(CssToken::RightBracket);
            }
            b'{' => {
                self.pos += 1;
                return Some(CssToken::LeftBrace);
            }
            b'}' => {
                self.pos += 1;
                return Some(CssToken::RightBrace);
            }
            _ => {}
        }

        // Hash (`#name` or `#hex`).
        if b == b'#'
            && (self
                .peek_byte(1)
                .is_some_and(|c| is_ident_start_byte(c) || c.is_ascii_digit() || c == b'-')
                || self.starts_valid_escape(1))
        {
            self.pos += 1;
            let name = self.consume_ident();
            return Some(CssToken::Hash(name));
        }

        // At-keyword (`@import`, `@media`, ...).
        if b == b'@' && self.starts_ident_at(1) {
            self.pos += 1;
            let name = self.consume_ident();
            return Some(CssToken::AtKeyword(name));
        }

        // Numbers / dimensions / percentages.
        if starts_number(self.bytes, self.pos) {
            return Some(self.consume_number_or_dim());
        }

        // Identifiers, functions, and unquoted `url(...)`.
        if self.starts_ident_at(0) {
            let ident = self.consume_ident();
            if self.peek_byte(0) == Some(b'(') {
                self.pos += 1;
                if ident.eq_ignore_ascii_case("url") {
                    // Look ahead past optional whitespace: if next byte is `"` or `'`, emit
                    // `Function("url")` so quoted URLs go through string tokenization; otherwise
                    // consume an unquoted URL token per CSS Syntax Level 3 §4.3.4.
                    let mut look = self.pos;
                    while self.bytes.get(look).copied().is_some_and(is_css_ws) {
                        look += 1;
                    }
                    if matches!(self.bytes.get(look), Some(b'"' | b'\'')) {
                        return Some(CssToken::Function(ident));
                    }
                    return Some(self.consume_unquoted_url());
                }
                return Some(CssToken::Function(ident));
            }
            return Some(CssToken::Ident(ident));
        }

        // Single delimiter char.
        let ch = self.next_char()?;
        Some(CssToken::Delim(ch))
    }
}

fn is_css_ws(b: u8) -> bool {
    matches!(b, b' ' | b'\t' | b'\n' | b'\r' | b'\x0C')
}

fn is_ident_start_byte(b: u8) -> bool {
    b.is_ascii_alphabetic() || b == b'_' || b >= 0x80
}

fn is_ident_char(ch: char) -> bool {
    ch.is_ascii_alphanumeric() || ch == '_' || ch == '-' || !ch.is_ascii()
}

fn is_non_printable_url_byte(b: u8) -> bool {
    b <= 0x08 || b == 0x0B || (0x0E..=0x1F).contains(&b) || b == 0x7F
}

fn starts_number(bytes: &[u8], pos: usize) -> bool {
    match bytes.get(pos) {
        Some(b) if b.is_ascii_digit() => true,
        Some(b'.') => bytes.get(pos + 1).is_some_and(u8::is_ascii_digit),
        Some(b'+' | b'-') => match bytes.get(pos + 1) {
            Some(d) if d.is_ascii_digit() => true,
            Some(b'.') => bytes.get(pos + 2).is_some_and(u8::is_ascii_digit),
            _ => false,
        },
        _ => false,
    }
}

/// Sanitize a `<style>` stylesheet block via single-pass CSS tokenization and rule-level filtering.
pub(super) fn sanitize_stylesheet_tokens(css: &str, options: &SandboxOptions) -> String {
    let tokens = CssLexer::new(css).tokenize();
    let mut out = String::with_capacity(css.len());
    sanitize_rule_list(&tokens, options, 0, &mut out);
    // Neutralize any raw `</` sequence inside `<style>` RAWTEXT so `</style>` breakout is impossible.
    out.replace("</", "<\\/")
}

/// Sanitize an HTML `style="..."` attribute via single-pass CSS tokenization.
///
/// Inline styles cannot contain `{`/`}` blocks or `@at-rules`; any such tokens are rejected.
pub(super) fn sanitize_inline_style_tokens(raw_attr_val: &str, options: &SandboxOptions) -> String {
    let decoded = decode_html_entities(raw_attr_val);
    let tokens = CssLexer::new(&decoded).tokenize();
    let mut sanitized_decls: Vec<String> = Vec::new();

    // Split on top-level semicolons; reject any `{` / `}` / `@at-rule` tokens.
    let mut cur: Vec<&CssToken> = Vec::new();
    let mut paren_depth = 0usize;
    let mut bracket_depth = 0usize;
    for tok in &tokens {
        match tok {
            CssToken::LeftBrace | CssToken::RightBrace => {
                // Drop block delimiters completely so selector breakout is impossible.
                continue;
            }
            CssToken::LeftParen | CssToken::Function(_) => {
                paren_depth += 1;
                cur.push(tok);
            }
            CssToken::RightParen => {
                paren_depth = paren_depth.saturating_sub(1);
                cur.push(tok);
            }
            CssToken::LeftBracket => {
                bracket_depth += 1;
                cur.push(tok);
            }
            CssToken::RightBracket => {
                bracket_depth = bracket_depth.saturating_sub(1);
                cur.push(tok);
            }
            CssToken::Semicolon if paren_depth == 0 && bracket_depth == 0 => {
                if let Some(decl) = sanitize_declaration(&cur, options) {
                    sanitized_decls.push(decl);
                }
                cur.clear();
            }
            _ => cur.push(tok),
        }
    }
    let has_trailing_semi = tokens
        .iter()
        .rev()
        .find(|t| !matches!(t, CssToken::Whitespace(_)))
        .is_some_and(|t| matches!(t, CssToken::Semicolon));
    if !cur.is_empty()
        && let Some(decl) = sanitize_declaration(&cur, options)
    {
        sanitized_decls.push(decl);
    }

    if sanitized_decls.is_empty() {
        return String::new();
    }
    let mut out = sanitized_decls.join("; ");
    if has_trailing_semi {
        out.push(';');
    }
    out
}

fn sanitize_rule_list(
    tokens: &[CssToken],
    options: &SandboxOptions,
    depth: usize,
    out: &mut String,
) {
    if depth > MAX_CSS_NESTING_DEPTH {
        return;
    }
    let mut i = 0usize;
    while i < tokens.len() {
        // Skip leading whitespace and stray semicolons.
        while i < tokens.len() && matches!(tokens[i], CssToken::Whitespace(_) | CssToken::Semicolon)
        {
            i += 1;
        }
        if i >= tokens.len() {
            break;
        }

        // At-rule (`@import`, `@media`, `@font-face`, `@keyframes`, ...).
        if let CssToken::AtKeyword(ref at_name) = tokens[i] {
            let at_lower = at_name.to_ascii_lowercase();
            let prelude_start = i + 1;
            let (prelude_end, block_range, next_i) = consume_rule_parts(tokens, prelude_start);
            i = next_i;

            // Always drop `@import`, `@charset`, `@namespace`.
            if matches!(at_lower.as_str(), "import" | "charset" | "namespace") {
                continue;
            }
            let prelude = &tokens[prelude_start..prelude_end];
            if !prelude_is_safe(prelude, options) {
                continue;
            }
            let Some((blk_start, blk_end)) = block_range else {
                continue;
            };
            let body_tokens = &tokens[blk_start..blk_end];
            let mut inner_out = String::new();
            let is_nested_rule_at = matches!(
                at_lower.as_str(),
                "media"
                    | "supports"
                    | "layer"
                    | "container"
                    | "scope"
                    | "keyframes"
                    | "-webkit-keyframes"
            );
            if is_nested_rule_at {
                sanitize_rule_list(body_tokens, options, depth + 1, &mut inner_out);
            } else if matches!(at_lower.as_str(), "page" | "font-face" | "counter-style") {
                sanitize_declaration_block(body_tokens, options, &mut inner_out);
            } else {
                continue;
            }
            if inner_out.trim().is_empty() {
                continue;
            }
            if !out.is_empty() && !out.ends_with('\n') {
                out.push('\n');
            }
            out.push('@');
            out.push_str(&escape_css_ident(at_name));
            serialize_safe_tokens(prelude, options, out);
            out.push_str(" {\n");
            out.push_str(inner_out.trim());
            out.push_str("\n}\n");
            continue;
        }

        // Qualified rule (`selector { declarations }`).
        let prelude_start = i;
        let (prelude_end, block_range, next_i) = consume_rule_parts(tokens, prelude_start);
        i = next_i;
        let Some((blk_start, blk_end)) = block_range else {
            continue;
        };
        let prelude = &tokens[prelude_start..prelude_end];
        if !prelude_is_safe(prelude, options) {
            continue;
        }
        let body_tokens = &tokens[blk_start..blk_end];
        let mut decls_out = String::new();
        sanitize_declaration_block(body_tokens, options, &mut decls_out);
        if decls_out.trim().is_empty() {
            continue;
        }
        if !out.is_empty() && !out.ends_with('\n') {
            out.push('\n');
        }
        let mut sel_buf = String::new();
        serialize_safe_tokens(prelude, options, &mut sel_buf);
        let sel_trimmed = sel_buf.trim();
        if sel_trimmed.is_empty() {
            continue;
        }
        out.push_str(sel_trimmed);
        out.push_str(" { ");
        out.push_str(decls_out.trim());
        out.push_str(" }\n");
    }
}

/// Scan from `start` until either a top-level `{ ... }` block or a top-level `;` (or EOF).
fn consume_rule_parts(tokens: &[CssToken], start: usize) -> (usize, Option<(usize, usize)>, usize) {
    let mut i = start;
    let mut paren_depth = 0usize;
    let mut bracket_depth = 0usize;
    while i < tokens.len() {
        match tokens[i] {
            CssToken::LeftParen | CssToken::Function(_) => paren_depth += 1,
            CssToken::RightParen => paren_depth = paren_depth.saturating_sub(1),
            CssToken::LeftBracket => bracket_depth += 1,
            CssToken::RightBracket => bracket_depth = bracket_depth.saturating_sub(1),
            CssToken::Semicolon if paren_depth == 0 && bracket_depth == 0 => {
                return (i, None, i + 1);
            }
            CssToken::LeftBrace if paren_depth == 0 && bracket_depth == 0 => {
                let blk_start = i + 1;
                let mut brace_depth = 1usize;
                let mut j = blk_start;
                while j < tokens.len() && brace_depth > 0 {
                    match tokens[j] {
                        CssToken::LeftBrace => brace_depth += 1,
                        CssToken::RightBrace => brace_depth -= 1,
                        _ => {}
                    }
                    j += 1;
                }
                let blk_end = if brace_depth == 0 { j - 1 } else { j };
                return (i, Some((blk_start, blk_end)), j);
            }
            _ => {}
        }
        i += 1;
    }
    (tokens.len(), None, tokens.len())
}

fn sanitize_declaration_block(tokens: &[CssToken], options: &SandboxOptions, out: &mut String) {
    let mut cur: Vec<&CssToken> = Vec::new();
    let mut paren_depth = 0usize;
    let mut bracket_depth = 0usize;
    let mut brace_depth = 0usize;
    let mut emitted = Vec::new();

    for tok in tokens {
        match tok {
            CssToken::LeftBrace => {
                brace_depth += 1;
                cur.push(tok);
            }
            CssToken::RightBrace => {
                brace_depth = brace_depth.saturating_sub(1);
                cur.push(tok);
            }
            CssToken::LeftParen | CssToken::Function(_) => {
                paren_depth += 1;
                cur.push(tok);
            }
            CssToken::RightParen => {
                paren_depth = paren_depth.saturating_sub(1);
                cur.push(tok);
            }
            CssToken::LeftBracket => {
                bracket_depth += 1;
                cur.push(tok);
            }
            CssToken::RightBracket => {
                bracket_depth = bracket_depth.saturating_sub(1);
                cur.push(tok);
            }
            CssToken::Semicolon if paren_depth == 0 && bracket_depth == 0 && brace_depth == 0 => {
                if let Some(decl) = sanitize_declaration(&cur, options) {
                    emitted.push(decl);
                }
                cur.clear();
            }
            _ => cur.push(tok),
        }
    }
    if !cur.is_empty()
        && let Some(decl) = sanitize_declaration(&cur, options)
    {
        emitted.push(decl);
    }

    for (idx, decl) in emitted.iter().enumerate() {
        if idx > 0 {
            out.push(' ');
        }
        out.push_str(decl);
        out.push(';');
    }
}

fn prelude_is_safe(prelude: &[CssToken], options: &SandboxOptions) -> bool {
    for tok in prelude {
        match tok {
            CssToken::BadString | CssToken::BadUrl | CssToken::AtKeyword(_) => return false,
            CssToken::Url(u) if !is_safe_css_url(u, options) => return false,
            CssToken::Function(name) => {
                let low = name.to_ascii_lowercase();
                if low == "expression" || low == "url" {
                    return false;
                }
            }
            CssToken::String(s) if has_dangerous_scheme_in_text(s) => return false,
            _ => {}
        }
    }
    true
}

/// Sanitize a single CSS declaration (`property: value`). Returns `None` if dropped.
fn sanitize_declaration(tokens: &[&CssToken], options: &SandboxOptions) -> Option<String> {
    // Trim leading/trailing whitespace.
    let mut start = 0;
    while start < tokens.len() && matches!(tokens[start], CssToken::Whitespace(_)) {
        start += 1;
    }
    let mut end = tokens.len();
    while end > start && matches!(tokens[end - 1], CssToken::Whitespace(_)) {
        end -= 1;
    }
    let slice = &tokens[start..end];
    if slice.is_empty() {
        return None;
    }

    // Declaration must begin with an `Ident` property name followed by optional whitespace and `:`.
    let CssToken::Ident(prop_name) = slice[0] else {
        return None;
    };
    let prop_lower = prop_name.to_ascii_lowercase();
    if matches!(prop_lower.as_str(), "behavior" | "-moz-binding") {
        return None;
    }

    let mut idx = 1;
    while idx < slice.len() && matches!(slice[idx], CssToken::Whitespace(_)) {
        idx += 1;
    }
    if idx >= slice.len() || !matches!(slice[idx], CssToken::Colon) {
        return None;
    }
    idx += 1;
    while idx < slice.len() && matches!(slice[idx], CssToken::Whitespace(_)) {
        idx += 1;
    }
    let val_tokens = &slice[idx..];
    if val_tokens.is_empty() {
        return None;
    }

    let mut val_out = String::new();
    if !sanitize_value_tokens(val_tokens, options, &mut val_out) {
        return None;
    }
    let val_trimmed = val_out.trim();
    if val_trimmed.is_empty() {
        return None;
    }

    Some(format!("{}: {}", escape_css_ident(prop_name), val_trimmed))
}

/// Sanitize a declaration value token slice. Returns `false` if the entire declaration must be dropped.
fn sanitize_value_tokens(tokens: &[&CssToken], options: &SandboxOptions, out: &mut String) -> bool {
    let mut i = 0usize;
    while i < tokens.len() {
        match tokens[i] {
            CssToken::BadString
            | CssToken::BadUrl
            | CssToken::AtKeyword(_)
            | CssToken::LeftBrace
            | CssToken::RightBrace => return false,
            CssToken::Url(target) => {
                if is_safe_css_url(target, options) {
                    out.push_str("url(\"");
                    out.push_str(&escape_css_string(target));
                    out.push_str("\")");
                } else {
                    out.push_str("none");
                }
                i += 1;
            }
            CssToken::Function(name) => {
                let low = name.to_ascii_lowercase();
                if low == "expression" {
                    return false;
                }
                let (args_end, next_i) = find_matching_paren(tokens, i + 1);
                let args = &tokens[i + 1..args_end];

                if low == "url" {
                    // Quoted `url("...")` function call.
                    let mut target: Option<&str> = None;
                    for a in args {
                        match a {
                            CssToken::Whitespace(_) => {}
                            CssToken::String(s) if target.is_none() => target = Some(s.as_str()),
                            _ => return false,
                        }
                    }
                    let Some(url_str) = target else {
                        return false;
                    };
                    if is_safe_css_url(url_str, options) {
                        out.push_str("url(\"");
                        out.push_str(&escape_css_string(url_str));
                        out.push_str("\")");
                    } else {
                        out.push_str("none");
                    }
                    i = next_i;
                    continue;
                }

                if matches!(
                    low.as_str(),
                    "image-set" | "-webkit-image-set" | "cross-fade" | "image" | "src"
                ) {
                    // Any external or disallowed URL/string inside image-set/cross-fade/image/src
                    // drops the entire declaration cleanly.
                    if args_have_unsafe_url_or_ref(args, options) {
                        return false;
                    }
                }

                out.push_str(&escape_css_ident(name));
                out.push('(');
                if !sanitize_value_tokens(args, options, out) {
                    return false;
                }
                out.push(')');
                i = next_i;
            }
            CssToken::String(s) => {
                if has_dangerous_scheme_in_text(s) {
                    return false;
                }
                out.push('"');
                out.push_str(&escape_css_string(s));
                out.push('"');
                i += 1;
            }
            CssToken::Ident(id) => {
                if has_dangerous_scheme_in_text(id) {
                    return false;
                }
                // Catch legacy space-separated function syntax such as `expression (alert(1))`
                // or `image-set ("https://...")`.
                let mut look = i + 1;
                while look < tokens.len() && matches!(tokens[look], CssToken::Whitespace(_)) {
                    look += 1;
                }
                if look < tokens.len() && matches!(tokens[look], CssToken::LeftParen) {
                    let low = id.to_ascii_lowercase();
                    if low == "expression" {
                        return false;
                    }
                    if matches!(
                        low.as_str(),
                        "url" | "image-set" | "-webkit-image-set" | "cross-fade" | "image" | "src"
                    ) {
                        let (args_end, next_i) = find_matching_paren(tokens, look + 1);
                        let args = &tokens[look + 1..args_end];
                        if low == "url" {
                            let mut target: Option<&str> = None;
                            for a in args {
                                match a {
                                    CssToken::Whitespace(_) => {}
                                    CssToken::String(s) if target.is_none() => {
                                        target = Some(s.as_str())
                                    }
                                    _ => return false,
                                }
                            }
                            let Some(url_str) = target else {
                                return false;
                            };
                            if is_safe_css_url(url_str, options) {
                                out.push_str("url(\"");
                                out.push_str(&escape_css_string(url_str));
                                out.push_str("\")");
                            } else {
                                out.push_str("none");
                            }
                            i = next_i;
                            continue;
                        }
                        if args_have_unsafe_url_or_ref(args, options) {
                            return false;
                        }
                    }
                }
                out.push_str(&escape_css_ident(id));
                i += 1;
            }
            other => {
                serialize_single_token(other, out);
                i += 1;
            }
        }
    }
    true
}

fn find_matching_paren(tokens: &[&CssToken], start: usize) -> (usize, usize) {
    let mut depth = 1usize;
    let mut i = start;
    while i < tokens.len() && depth > 0 {
        match tokens[i] {
            CssToken::LeftParen | CssToken::Function(_) => depth += 1,
            CssToken::RightParen => depth -= 1,
            _ => {}
        }
        i += 1;
    }
    if depth == 0 {
        (i - 1, i)
    } else {
        (tokens.len(), tokens.len())
    }
}

fn args_have_unsafe_url_or_ref(args: &[&CssToken], options: &SandboxOptions) -> bool {
    for tok in args {
        match tok {
            CssToken::BadUrl | CssToken::BadString => return true,
            CssToken::Url(u) if !is_safe_css_url(u, options) => return true,
            CssToken::String(s) if !is_safe_css_url(s, options) => return true,
            _ => {}
        }
    }
    false
}

fn is_safe_css_url(raw_target: &str, options: &SandboxOptions) -> bool {
    let compact = compact_decoded_url(raw_target.trim());
    if compact.starts_with("data:") {
        is_allowed_data_image(&compact, options)
    } else {
        !is_external_url(&compact)
            && !compact.starts_with("file:")
            && !compact.starts_with("javascript:")
            && !compact.starts_with("vbscript:")
    }
}

fn has_dangerous_scheme_in_text(s: &str) -> bool {
    let compact: String = s
        .to_ascii_lowercase()
        .chars()
        .filter(|c| !c.is_whitespace() && !c.is_control())
        .collect();
    compact.contains("javascript:")
        || compact.contains("vbscript:")
        || compact.contains("expression(")
}

fn serialize_safe_tokens(tokens: &[CssToken], _options: &SandboxOptions, out: &mut String) {
    for tok in tokens {
        serialize_single_token(tok, out);
    }
}

fn serialize_single_token(tok: &CssToken, out: &mut String) {
    match tok {
        CssToken::Whitespace(w) => {
            if !w.is_empty() {
                out.push(' ');
            }
        }
        CssToken::Ident(s) => out.push_str(&escape_css_ident(s)),
        CssToken::Function(s) => {
            out.push_str(&escape_css_ident(s));
            out.push('(');
        }
        CssToken::AtKeyword(s) => {
            out.push('@');
            out.push_str(&escape_css_ident(s));
        }
        CssToken::Hash(s) => {
            out.push('#');
            out.push_str(&escape_css_ident(s));
        }
        CssToken::String(s) => {
            out.push('"');
            out.push_str(&escape_css_string(s));
            out.push('"');
        }
        CssToken::Url(u) => {
            out.push_str("url(\"");
            out.push_str(&escape_css_string(u));
            out.push_str("\")");
        }
        CssToken::NumberOrDim(n) => out.push_str(n),
        CssToken::Colon => out.push(':'),
        CssToken::Semicolon => out.push(';'),
        CssToken::Comma => out.push(','),
        CssToken::LeftParen => out.push('('),
        CssToken::RightParen => out.push(')'),
        CssToken::LeftBracket => out.push('['),
        CssToken::RightBracket => out.push(']'),
        CssToken::LeftBrace => out.push('{'),
        CssToken::RightBrace => out.push('}'),
        CssToken::Delim(c) => out.push(*c),
        CssToken::BadString | CssToken::BadUrl => {}
    }
}

fn escape_css_ident(ident: &str) -> String {
    let mut out = String::with_capacity(ident.len());
    for ch in ident.chars() {
        if is_ident_char(ch) {
            out.push(ch);
        } else if !ch.is_control() {
            out.push('\\');
            out.push(ch);
        }
    }
    out
}

fn escape_css_string(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\a "),
            '\r' | '\x0C' | '\0' => {}
            _ => out.push(ch),
        }
    }
    out
}
