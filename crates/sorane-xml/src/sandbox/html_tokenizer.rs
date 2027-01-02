// SPDX-License-Identifier: MIT OR Apache-2.0

//! Clean-room HTML5 (§13.2.5) state-machine tokenizer for [`super::sanitize_form_html`].
//!
//! Performs single-pass tokenization of markup declarations, comments (including abrupt
//! `<!-->` / `<!--->` and `--!>` endings), start/end tags with HTML5-accurate attribute
//! states, RAWTEXT (`<style>`, `<script>`, `<xmp>`, etc.), RCDATA (`<title>`, `<textarea>`),
//! and nested active-block containers (`<svg>`, `<math>`, `<template>`, etc.) so that
//! start-tag scanning and attribute parsing can never disagree.

/// Rawtext dropped tags whose body runs until the first matching `</tag>` end tag.
const DROPPED_RAWTEXT_TAGS: &[&str] =
    &["script", "iframe", "noscript", "noframes", "noembed", "xmp"];

/// Nestable dropped container tags (e.g., `<svg><svg></svg>...</svg>`).
const DROPPED_NESTABLE_TAGS: &[&str] = &[
    "object",
    "applet",
    "template",
    "foreignobject",
    "math",
    "svg",
    "frame",
    "frameset",
    "portal",
    "animate",
    "set",
    "handler",
    "listener",
];

/// Active void/empty tags dropped immediately without consuming a body.
pub(super) const DROPPED_EMPTY_TAGS: &[&str] = &["embed", "base"];

/// Returns `true` if `lower` is any dropped block tag (including `plaintext`).
pub(super) fn is_dropped_block_tag(lower: &str) -> bool {
    lower == "plaintext"
        || DROPPED_RAWTEXT_TAGS.contains(&lower)
        || DROPPED_NESTABLE_TAGS.contains(&lower)
}

/// Token emitted by [`HtmlTokenizer`].
#[derive(Debug, PartialEq, Eq)]
pub(super) enum HtmlToken<'a> {
    /// Character data between markup tokens.
    Text(&'a str),
    /// A stray `<` that does not initiate a valid HTML5 tag or declaration (escaped to `&lt;`).
    LiteralLt,
    /// A `<!DOCTYPE ...>` declaration slice.
    Doctype(&'a str),
    /// An HTML comment (`<!-- ... -->`, `<!-->`, `<!--->`, `--!>`).
    Comment,
    /// A bogus comment (`<?...>`, `<!...>`, `</non-alpha...>`, or unclosed tag at EOF).
    BogusComment { counts_as_stripped_element: bool },
    /// A parsed start tag with HTML5-tokenized attributes.
    StartTag {
        name: &'a str,
        lower_name: String,
        attrs: Vec<(String, String)>,
        self_closing: bool,
    },
    /// A parsed end tag (trailing bogus attributes discarded per HTML5 §13.2.5.8).
    EndTag { name: &'a str, lower_name: String },
    /// A `<style>` RAWTEXT element with its parsed attributes and raw body.
    StyleElement {
        attrs: Vec<(String, String)>,
        body: &'a str,
    },
    /// An RCDATA element (`<title>`, `<textarea>`) with its parsed attributes and raw body.
    RcDataElement {
        name: &'a str,
        lower_name: String,
        attrs: Vec<(String, String)>,
        body: &'a str,
    },
    /// A dropped active/mXSS block element (entire body consumed and discarded).
    DroppedBlock,
}

/// Streaming HTML5 tokenizer over an input slice.
pub(super) struct HtmlTokenizer<'a> {
    input: &'a str,
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> HtmlTokenizer<'a> {
    pub(super) fn new(input: &'a str) -> Self {
        Self {
            input,
            bytes: input.as_bytes(),
            pos: 0,
        }
    }

    pub(super) fn next_token(&mut self) -> Option<HtmlToken<'a>> {
        if self.pos >= self.bytes.len() {
            return None;
        }
        if self.bytes[self.pos] != b'<' {
            let start = self.pos;
            match self.bytes[start..].iter().position(|&b| b == b'<') {
                Some(rel) => {
                    self.pos = start + rel;
                    return Some(HtmlToken::Text(&self.input[start..self.pos]));
                }
                None => {
                    self.pos = self.bytes.len();
                    return Some(HtmlToken::Text(&self.input[start..]));
                }
            }
        }

        let lt = self.pos;
        // Comments: `<!-- ... -->`, `<!-->`, `<!--->`, `--!>`
        if self.bytes[lt..].starts_with(b"<!--") {
            self.pos = if self.bytes[lt..].starts_with(b"<!-->") {
                lt + 5
            } else if self.bytes[lt..].starts_with(b"<!--->") {
                lt + 6
            } else {
                find_html_comment_end(self.bytes, lt + 4)
            };
            return Some(HtmlToken::Comment);
        }

        // Markup declarations (`<!DOCTYPE ...>` and HTML5 bogus comments `<!...>`).
        if self.bytes[lt..].starts_with(b"<!") {
            let end = self.bytes[lt + 2..]
                .iter()
                .position(|&b| b == b'>')
                .map_or(self.bytes.len(), |p| lt + 2 + p + 1);
            let decl = &self.input[lt..end];
            self.pos = end;
            if decl
                .as_bytes()
                .get(..9)
                .is_some_and(|b| b.eq_ignore_ascii_case(b"<!doctype"))
                && decl
                    .as_bytes()
                    .get(9)
                    .is_some_and(|b| b.is_ascii_whitespace())
            {
                return Some(HtmlToken::Doctype(decl));
            }
            return Some(HtmlToken::BogusComment {
                counts_as_stripped_element: false,
            });
        }

        // Processing instructions (`<?...>`): HTML5 enters bogus comment state until first `>`.
        if self.bytes[lt..].starts_with(b"<?") {
            self.pos = self.bytes[lt + 2..]
                .iter()
                .position(|&b| b == b'>')
                .map_or(self.bytes.len(), |p| lt + 2 + p + 1);
            return Some(HtmlToken::BogusComment {
                counts_as_stripped_element: false,
            });
        }

        let Some(&next_b) = self.bytes.get(lt + 1) else {
            self.pos = self.bytes.len();
            return Some(HtmlToken::LiteralLt);
        };

        // End tag (`</...>`).
        if next_b == b'/' {
            if !self.bytes.get(lt + 2).is_some_and(u8::is_ascii_alphabetic) {
                self.pos = self.bytes[lt + 2..]
                    .iter()
                    .position(|&b| b == b'>')
                    .map_or(self.bytes.len(), |p| lt + 2 + p + 1);
                return Some(HtmlToken::BogusComment {
                    counts_as_stripped_element: true,
                });
            }
            return Some(self.lex_end_tag(lt + 2));
        }

        // HTML5 §13.2.5.6: `<` followed by non-ASCII-letter is literal text; escape to `&lt;`.
        if !next_b.is_ascii_alphabetic() {
            self.pos = lt + 1;
            return Some(HtmlToken::LiteralLt);
        }

        Some(self.lex_start_tag(lt + 1))
    }

    fn lex_end_tag(&mut self, name_start: usize) -> HtmlToken<'a> {
        let name_end = scan_tag_name_end(self.bytes, name_start);
        let name = &self.input[name_start..name_end];
        let Some((_attrs, _self_closing, after_gt)) = parse_tag_tail(self.input, name_end) else {
            self.pos = self.bytes.len();
            return HtmlToken::BogusComment {
                counts_as_stripped_element: true,
            };
        };
        self.pos = after_gt;
        HtmlToken::EndTag {
            name,
            lower_name: name.to_ascii_lowercase(),
        }
    }

    fn lex_start_tag(&mut self, name_start: usize) -> HtmlToken<'a> {
        let name_end = scan_tag_name_end(self.bytes, name_start);
        let name = &self.input[name_start..name_end];
        if name.is_empty() {
            self.pos = name_start;
            return HtmlToken::LiteralLt;
        }
        let Some((attrs, self_closing, after_gt)) = parse_tag_tail(self.input, name_end) else {
            self.pos = self.bytes.len();
            return HtmlToken::BogusComment {
                counts_as_stripped_element: true,
            };
        };
        self.pos = after_gt;
        let lower_name = name.to_ascii_lowercase();

        // `<plaintext>` has no closing tag in HTML5 and consumes to EOF.
        if lower_name == "plaintext" {
            self.pos = self.bytes.len();
            return HtmlToken::DroppedBlock;
        }

        // HTML5 RAWTEXT dropped elements (`<script>`, `<iframe>`, `<noscript>`, `<xmp>`, ...).
        // Per HTML5, `<script/>` is NOT self-closing in HTML parsing mode; only treat self-closing
        // as empty for XML-style void embeds, NOT for rawtext tags that browsers keep open!
        if DROPPED_RAWTEXT_TAGS.contains(&lower_name.as_str()) {
            let (_, next_i) = find_rawtext_closing_tag(self.input, after_gt, &lower_name);
            self.pos = next_i;
            return HtmlToken::DroppedBlock;
        }

        // Nestable dropped container elements (`<svg>`, `<math>`, `<template>`, `<object>`, ...).
        if DROPPED_NESTABLE_TAGS.contains(&lower_name.as_str()) {
            if !self_closing {
                self.pos = skip_nested_block(self.input, after_gt, &lower_name);
            }
            return HtmlToken::DroppedBlock;
        }

        // `<style>` RAWTEXT element.
        if lower_name == "style" {
            let (body_end, next_i) = find_rawtext_closing_tag(self.input, after_gt, "style");
            self.pos = next_i;
            return HtmlToken::StyleElement {
                attrs,
                body: &self.input[after_gt..body_end],
            };
        }

        // RCDATA elements (`<title>`, `<textarea>`).
        if matches!(lower_name.as_str(), "title" | "textarea") {
            let (body_end, next_i) = find_rawtext_closing_tag(self.input, after_gt, &lower_name);
            self.pos = next_i;
            return HtmlToken::RcDataElement {
                name,
                lower_name,
                attrs,
                body: &self.input[after_gt..body_end],
            };
        }

        HtmlToken::StartTag {
            name,
            lower_name,
            attrs,
            self_closing,
        }
    }
}

/// Scan the end of an HTML tag name (stops at ASCII whitespace, `/`, or `>`).
fn scan_tag_name_end(bytes: &[u8], start: usize) -> usize {
    let mut i = start;
    while i < bytes.len()
        && (bytes[i].is_ascii_alphanumeric() || matches!(bytes[i], b'-' | b'_' | b':'))
    {
        i += 1;
    }
    i
}

/// HTML5 §13.2.5.32–13.2.5.40 attribute & tag-end state machine.
///
/// Returns `(attrs, self_closing, next_pos_after_gt)` or `None` if EOF is reached before `>`.
type ParsedTagTail = (Vec<(String, String)>, bool, usize);

fn parse_tag_tail(input: &str, start: usize) -> Option<ParsedTagTail> {
    #[derive(Clone, Copy, PartialEq, Eq)]
    enum State {
        BeforeAttrName,
        AttrName,
        AfterAttrName,
        BeforeAttrVal,
        AttrValDoubleQuoted,
        AttrValSingleQuoted,
        AttrValUnquoted,
        AfterAttrValQuoted,
        SelfClosingStartTag,
    }

    let bytes = input.as_bytes();
    let mut i = start;
    let mut state = State::BeforeAttrName;
    let mut attrs: Vec<(String, String)> = Vec::new();
    let mut cur_name = String::new();
    let mut cur_val = String::new();

    while i < bytes.len() {
        let b = bytes[i];
        match state {
            State::BeforeAttrName => {
                if b.is_ascii_whitespace() {
                    i += 1;
                } else if b == b'/' {
                    state = State::SelfClosingStartTag;
                    i += 1;
                } else if b == b'>' {
                    return Some((attrs, false, i + 1));
                } else {
                    cur_name.clear();
                    cur_val.clear();
                    state = State::AttrName;
                    // Reconsume current byte in AttrName.
                }
            }
            State::AttrName => {
                if b.is_ascii_whitespace() {
                    state = State::AfterAttrName;
                    i += 1;
                } else if b == b'=' {
                    state = State::BeforeAttrVal;
                    i += 1;
                } else if b == b'/' {
                    if !cur_name.is_empty() {
                        attrs.push((std::mem::take(&mut cur_name), String::new()));
                    }
                    state = State::SelfClosingStartTag;
                    i += 1;
                } else if b == b'>' {
                    if !cur_name.is_empty() {
                        attrs.push((std::mem::take(&mut cur_name), String::new()));
                    }
                    return Some((attrs, false, i + 1));
                } else {
                    let ch = input[i..].chars().next()?;
                    if ch != '\0' {
                        cur_name.push(ch);
                    }
                    i += ch.len_utf8();
                }
            }
            State::AfterAttrName => {
                if b.is_ascii_whitespace() {
                    i += 1;
                } else if b == b'=' {
                    state = State::BeforeAttrVal;
                    i += 1;
                } else if b == b'/' {
                    if !cur_name.is_empty() {
                        attrs.push((std::mem::take(&mut cur_name), String::new()));
                    }
                    state = State::SelfClosingStartTag;
                    i += 1;
                } else if b == b'>' {
                    if !cur_name.is_empty() {
                        attrs.push((std::mem::take(&mut cur_name), String::new()));
                    }
                    return Some((attrs, false, i + 1));
                } else {
                    if !cur_name.is_empty() {
                        attrs.push((std::mem::take(&mut cur_name), String::new()));
                    }
                    cur_val.clear();
                    state = State::AttrName;
                    // Reconsume current byte as start of next attribute name.
                }
            }
            State::BeforeAttrVal => {
                if b.is_ascii_whitespace() {
                    i += 1;
                } else if b == b'"' {
                    state = State::AttrValDoubleQuoted;
                    i += 1;
                } else if b == b'\'' {
                    state = State::AttrValSingleQuoted;
                    i += 1;
                } else if b == b'>' {
                    if !cur_name.is_empty() {
                        attrs.push((std::mem::take(&mut cur_name), String::new()));
                    }
                    return Some((attrs, false, i + 1));
                } else {
                    state = State::AttrValUnquoted;
                    // Reconsume current byte in AttrValUnquoted.
                }
            }
            State::AttrValDoubleQuoted => {
                if b == b'"' {
                    if !cur_name.is_empty() {
                        attrs.push((std::mem::take(&mut cur_name), std::mem::take(&mut cur_val)));
                    }
                    state = State::AfterAttrValQuoted;
                    i += 1;
                } else {
                    let ch = input[i..].chars().next()?;
                    if ch != '\0' {
                        cur_val.push(ch);
                    }
                    i += ch.len_utf8();
                }
            }
            State::AttrValSingleQuoted => {
                if b == b'\'' {
                    if !cur_name.is_empty() {
                        attrs.push((std::mem::take(&mut cur_name), std::mem::take(&mut cur_val)));
                    }
                    state = State::AfterAttrValQuoted;
                    i += 1;
                } else {
                    let ch = input[i..].chars().next()?;
                    if ch != '\0' {
                        cur_val.push(ch);
                    }
                    i += ch.len_utf8();
                }
            }
            State::AttrValUnquoted => {
                if b.is_ascii_whitespace() {
                    if !cur_name.is_empty() {
                        attrs.push((std::mem::take(&mut cur_name), std::mem::take(&mut cur_val)));
                    }
                    state = State::BeforeAttrName;
                    i += 1;
                } else if b == b'>' {
                    if !cur_name.is_empty() {
                        attrs.push((std::mem::take(&mut cur_name), std::mem::take(&mut cur_val)));
                    }
                    return Some((attrs, false, i + 1));
                } else {
                    let ch = input[i..].chars().next()?;
                    if ch != '\0' {
                        cur_val.push(ch);
                    }
                    i += ch.len_utf8();
                }
            }
            State::AfterAttrValQuoted => {
                if b.is_ascii_whitespace() {
                    state = State::BeforeAttrName;
                    i += 1;
                } else if b == b'/' {
                    state = State::SelfClosingStartTag;
                    i += 1;
                } else if b == b'>' {
                    return Some((attrs, false, i + 1));
                } else {
                    // HTML5 §13.2.5.39: missing whitespace between attributes; reconsume in BeforeAttrName.
                    state = State::BeforeAttrName;
                }
            }
            State::SelfClosingStartTag => {
                if b == b'>' {
                    return Some((attrs, true, i + 1));
                }
                // HTML5 §13.2.5.40: unexpected solidus in tag; reconsume in BeforeAttrName.
                state = State::BeforeAttrName;
            }
        }
    }

    None
}

fn find_html_comment_end(bytes: &[u8], start: usize) -> usize {
    let mut i = start;
    while i + 2 < bytes.len() {
        if bytes[i] == b'-' && bytes[i + 1] == b'-' {
            if bytes[i + 2] == b'>' {
                return i + 3;
            }
            if i + 3 < bytes.len() && bytes[i + 2] == b'!' && bytes[i + 3] == b'>' {
                return i + 4;
            }
        }
        i += 1;
    }
    bytes.len()
}

pub(super) fn find_ascii_ci_bytes(haystack: &[u8], needle_lower: &[u8]) -> Option<usize> {
    if needle_lower.is_empty() || needle_lower.len() > haystack.len() {
        return None;
    }
    let first = needle_lower[0];
    let mut pos = 0usize;
    let limit = haystack.len() - needle_lower.len();
    while pos <= limit {
        if haystack[pos].eq_ignore_ascii_case(&first)
            && haystack[pos..pos + needle_lower.len()].eq_ignore_ascii_case(needle_lower)
        {
            return Some(pos);
        }
        pos += 1;
    }
    None
}

/// HTML5 §13.2.5.14 / §13.2.5.17 RAWTEXT / RCDATA end-tag matcher.
///
/// Matches `</tag` (case-insensitive) followed by ASCII whitespace, `/`, or `>`,
/// then advances past the closing `>` using the HTML5 tag-tail state machine.
fn find_rawtext_closing_tag(html: &str, from: usize, tag_lower: &str) -> (usize, usize) {
    let bytes = html.as_bytes();
    let needle = format!("</{tag_lower}");
    let needle_bytes = needle.as_bytes();
    let mut pos = from;
    while let Some(rel) = find_ascii_ci_bytes(&bytes[pos..], needle_bytes) {
        let abs = pos + rel;
        let after = abs + needle_bytes.len();
        let valid_end = bytes
            .get(after)
            .is_some_and(|&b| b.is_ascii_whitespace() || b == b'>' || b == b'/');
        if valid_end {
            if let Some((_, _, after_gt)) = parse_tag_tail(html, after) {
                return (abs, after_gt);
            }
            return (abs, html.len());
        }
        pos = after;
    }
    (html.len(), html.len())
}

/// Skip a nestable dropped block (`<svg>`, `<math>`, `<template>`, etc.), tracking nested
/// open/close tags of the same name while honoring comments and HTML5 attribute quoting.
fn skip_nested_block(html: &str, from: usize, tag_lower: &str) -> usize {
    let bytes = html.as_bytes();
    let mut i = from;
    let mut depth: usize = 1;
    while i < bytes.len() && depth > 0 {
        let Some(rel_lt) = bytes[i..].iter().position(|&b| b == b'<') else {
            return bytes.len();
        };
        let lt = i + rel_lt;
        if bytes[lt..].starts_with(b"<!--") {
            i = if bytes[lt..].starts_with(b"<!-->") {
                lt + 5
            } else if bytes[lt..].starts_with(b"<!--->") {
                lt + 6
            } else {
                find_html_comment_end(bytes, lt + 4)
            };
            continue;
        }
        if bytes.get(lt + 1) == Some(&b'/') {
            if !bytes.get(lt + 2).is_some_and(u8::is_ascii_alphabetic) {
                i = bytes[lt + 2..]
                    .iter()
                    .position(|&b| b == b'>')
                    .map_or(bytes.len(), |p| lt + 2 + p + 1);
                continue;
            }
            let name_end = scan_tag_name_end(bytes, lt + 2);
            let name = &html[lt + 2..name_end];
            let Some((_, _, after_gt)) = parse_tag_tail(html, name_end) else {
                return bytes.len();
            };
            if name.eq_ignore_ascii_case(tag_lower) {
                depth = depth.saturating_sub(1);
            }
            i = after_gt;
            continue;
        }
        if bytes.get(lt + 1).is_some_and(u8::is_ascii_alphabetic) {
            let name_end = scan_tag_name_end(bytes, lt + 1);
            let name = &html[lt + 1..name_end];
            let Some((_, self_closing, after_gt)) = parse_tag_tail(html, name_end) else {
                return bytes.len();
            };
            if name.eq_ignore_ascii_case(tag_lower) && !self_closing {
                depth = depth.saturating_add(1);
            }
            i = after_gt;
            continue;
        }
        i = lt + 1;
    }
    i
}
