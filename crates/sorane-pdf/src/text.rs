// SPDX-License-Identifier: MIT OR Apache-2.0

//! Bounded pure-Rust PDF page text extraction supporting `/ToUnicode` CMaps,
//! `Adobe-Japan1-UCS2` CID-keyed fonts (`Identity-H` / `Identity-V`), predefined Unicode CMaps,
//! vertical Japanese layout line breaks, and nested Form XObjects.

use std::collections::BTreeMap;

use lopdf::{Dictionary, Document, Object, ObjectId, content::Content};

use super::cmap::FontTextDecoder;

const MAX_PAGE_CONTENT_BYTES: usize = 4 * 1024 * 1024;
const MAX_CMAP_BYTES: usize = 4 * 1024 * 1024;
const MAX_OPS_PER_PAGE: usize = 150_000;
const MAX_FORM_DEPTH: usize = 8;

/// Extract bounded Unicode text from a single PDF page.
pub(crate) fn extract_page_text(doc: &Document, page_id: ObjectId, max_chars: usize) -> String {
    if max_chars == 0 {
        return String::new();
    }
    let Ok(content_bytes) = doc.get_page_content_with_limit(page_id, MAX_PAGE_CONTENT_BYTES) else {
        return String::new();
    };
    let page_resources = resolve_page_resources(doc, page_id);
    let page_fonts = build_font_decoders(doc, page_resources);

    let mut extractor = TextExtractor {
        doc,
        out: String::new(),
        chars_written: 0,
        max_chars,
        ops_executed: 0,
        cur_font_key: Vec::new(),
        font_size: 12.0,
        text_leading: 0.0,
        state_stack: Vec::new(),
        in_text: false,
        tx: 0.0,
        ty: 0.0,
        line_x: 0.0,
        line_y: 0.0,
        has_prev_pos: false,
        prev_x: 0.0,
        prev_y: 0.0,
        prev_vertical: false,
    };

    extractor.run_stream(&content_bytes, page_resources, &page_fonts, 0);
    extractor.out
}

struct SavedState {
    font_key: Vec<u8>,
    font_size: f64,
    text_leading: f64,
}

struct TextExtractor<'a> {
    doc: &'a Document,
    out: String,
    chars_written: usize,
    max_chars: usize,
    ops_executed: usize,
    cur_font_key: Vec<u8>,
    font_size: f64,
    text_leading: f64,
    state_stack: Vec<SavedState>,
    in_text: bool,
    tx: f64,
    ty: f64,
    line_x: f64,
    line_y: f64,
    has_prev_pos: bool,
    prev_x: f64,
    prev_y: f64,
    prev_vertical: bool,
}

impl<'a> TextExtractor<'a> {
    fn run_stream(
        &mut self,
        stream_bytes: &[u8],
        resources: Option<&'a Dictionary>,
        fonts: &BTreeMap<Vec<u8>, FontTextDecoder<'a>>,
        depth: usize,
    ) {
        if depth > MAX_FORM_DEPTH || self.chars_written >= self.max_chars {
            return;
        }
        let Ok(content) = Content::decode(stream_bytes) else {
            return;
        };

        for op in &content.operations {
            if self.ops_executed >= MAX_OPS_PER_PAGE || self.chars_written >= self.max_chars {
                break;
            }
            self.ops_executed += 1;

            match op.operator.as_str() {
                "q" => {
                    if self.state_stack.len() < 64 {
                        self.state_stack.push(SavedState {
                            font_key: self.cur_font_key.clone(),
                            font_size: self.font_size,
                            text_leading: self.text_leading,
                        });
                    }
                }
                "Q" => {
                    if let Some(prev) = self.state_stack.pop() {
                        self.cur_font_key = prev.font_key;
                        self.font_size = prev.font_size;
                        self.text_leading = prev.text_leading;
                    }
                }
                "BT" => {
                    self.in_text = true;
                    self.tx = 0.0;
                    self.ty = 0.0;
                    self.line_x = 0.0;
                    self.line_y = 0.0;
                }
                "ET" => {
                    self.in_text = false;
                }
                "Tf" => {
                    if let Some(Ok(name)) = op.operands.first().map(Object::as_name) {
                        self.cur_font_key = name.to_vec();
                    }
                    if let Some(sz) = op.operands.get(1).and_then(obj_f64)
                        && sz.is_finite()
                        && sz.abs() > 0.0
                    {
                        self.font_size = sz.abs();
                    }
                }
                "TL" => {
                    if let Some(tl) = op.operands.first().and_then(obj_f64)
                        && tl.is_finite()
                    {
                        self.text_leading = tl;
                    }
                }
                "Tm" => {
                    if op.operands.len() >= 6
                        && let (Some(a), Some(d), Some(e), Some(f)) = (
                            obj_f64(&op.operands[0]),
                            obj_f64(&op.operands[3]),
                            obj_f64(&op.operands[4]),
                            obj_f64(&op.operands[5]),
                        )
                    {
                        let scale = a.abs().max(d.abs());
                        if scale > 0.0 && (self.font_size - 1.0).abs() < 1e-3 {
                            // Common Distiller idiom: `/C0_0 1 Tf` followed by `9 0 0 9 x y Tm`.
                            self.font_size = scale;
                        }
                        self.line_x = e;
                        self.line_y = f;
                        self.tx = e;
                        self.ty = f;
                    }
                }
                "Td" => {
                    if let (Some(dx), Some(dy)) = (
                        op.operands.first().and_then(obj_f64),
                        op.operands.get(1).and_then(obj_f64),
                    ) {
                        self.line_x += dx;
                        self.line_y += dy;
                        self.tx = self.line_x;
                        self.ty = self.line_y;
                    }
                }
                "TD" => {
                    if let (Some(dx), Some(dy)) = (
                        op.operands.first().and_then(obj_f64),
                        op.operands.get(1).and_then(obj_f64),
                    ) {
                        self.text_leading = -dy;
                        self.line_x += dx;
                        self.line_y += dy;
                        self.tx = self.line_x;
                        self.ty = self.line_y;
                    }
                }
                "T*" => {
                    self.line_y -= self.text_leading;
                    self.tx = self.line_x;
                    self.ty = self.line_y;
                    self.push_newline_if_needed();
                }
                "Tj" => {
                    if let Some(Object::String(bytes, _)) = op.operands.first() {
                        self.emit_text_run(bytes, fonts);
                    }
                }
                "'" => {
                    self.line_y -= self.text_leading;
                    self.tx = self.line_x;
                    self.ty = self.line_y;
                    self.push_newline_if_needed();
                    if let Some(Object::String(bytes, _)) = op.operands.first() {
                        self.emit_text_run(bytes, fonts);
                    }
                }
                "\"" => {
                    self.line_y -= self.text_leading;
                    self.tx = self.line_x;
                    self.ty = self.line_y;
                    self.push_newline_if_needed();
                    if let Some(Object::String(bytes, _)) = op.operands.get(2) {
                        self.emit_text_run(bytes, fonts);
                    }
                }
                "TJ" => {
                    if let Some(Object::Array(items)) = op.operands.first() {
                        self.emit_tj_array(items, fonts);
                    }
                }
                "Do" => {
                    if depth < MAX_FORM_DEPTH
                        && let Some(Ok(xobj_name)) = op.operands.first().map(Object::as_name)
                    {
                        self.run_form_xobject(xobj_name, resources, fonts, depth + 1);
                    }
                }
                _ => {}
            }
        }
    }

    fn emit_text_run(&mut self, bytes: &[u8], fonts: &BTreeMap<Vec<u8>, FontTextDecoder<'a>>) {
        let Some(decoder) = fonts.get(&self.cur_font_key) else {
            return;
        };
        let mut chunk = String::new();
        if !decoder.decode_into(bytes, &mut chunk) || chunk.is_empty() {
            return;
        }
        self.apply_position_separator(decoder.is_vertical);
        self.append_bounded(&chunk);
        self.prev_x = self.tx;
        self.prev_y = self.ty;
        self.prev_vertical = decoder.is_vertical;
        self.has_prev_pos = true;
    }

    fn emit_tj_array(&mut self, items: &[Object], fonts: &BTreeMap<Vec<u8>, FontTextDecoder<'a>>) {
        let Some(decoder) = fonts.get(&self.cur_font_key) else {
            return;
        };
        let mut chunk = String::new();
        for item in items {
            match item {
                Object::String(bytes, _) => {
                    decoder.decode_into(bytes, &mut chunk);
                }
                other
                    if obj_f64(other).is_some_and(|adj| adj <= -250.0)
                        && !chunk.is_empty()
                        && !chunk.ends_with([' ', '\n']) =>
                {
                    chunk.push(' ');
                }
                _ => {}
            }
        }
        if chunk.is_empty() {
            return;
        }
        self.apply_position_separator(decoder.is_vertical);
        self.append_bounded(&chunk);
        self.prev_x = self.tx;
        self.prev_y = self.ty;
        self.prev_vertical = decoder.is_vertical;
        self.has_prev_pos = true;
    }

    fn apply_position_separator(&mut self, cur_vertical: bool) {
        if !self.has_prev_pos || self.out.is_empty() || self.out.ends_with('\n') {
            return;
        }
        let step = self.font_size.clamp(4.0, 48.0);
        let dx = self.tx - self.prev_x;
        let dy = self.ty - self.prev_y;

        if cur_vertical && self.prev_vertical {
            // Vertical Japanese typesetting flows top-to-bottom (dy < 0) within a column,
            // then right-to-left (dx < 0) to the next column.
            if dx.abs() > step * 0.5 || dy > step * 0.6 {
                self.push_newline_if_needed();
            }
        } else if !cur_vertical && !self.prev_vertical {
            // Horizontal writing flows left-to-right (dx > 0); significant vertical move is a new line.
            if dy.abs() > step * 0.5 {
                self.push_newline_if_needed();
            } else if dx > step * 2.5 && !self.out.ends_with(' ') {
                self.append_bounded(" ");
            }
        } else if dx.abs() > step * 0.8 || dy.abs() > step * 0.8 {
            // Transition between horizontal header/tate-chu-yoko and vertical body at a distinct position.
            self.push_newline_if_needed();
        }
    }

    fn push_newline_if_needed(&mut self) {
        if !self.out.is_empty() && !self.out.ends_with('\n') && self.chars_written < self.max_chars
        {
            self.out.push('\n');
            self.chars_written += 1;
        }
    }

    fn append_bounded(&mut self, s: &str) {
        let remaining = self.max_chars.saturating_sub(self.chars_written);
        if remaining == 0 {
            return;
        }
        for ch in s.chars().take(remaining) {
            self.out.push(ch);
            self.chars_written += 1;
        }
    }

    fn run_form_xobject(
        &mut self,
        xobj_name: &[u8],
        resources: Option<&'a Dictionary>,
        parent_fonts: &BTreeMap<Vec<u8>, FontTextDecoder<'a>>,
        depth: usize,
    ) {
        let Some(res) = resources else {
            return;
        };
        let Ok(xobjs) = res
            .get_deref(b"XObject", self.doc)
            .and_then(Object::as_dict)
        else {
            return;
        };
        let Ok(stream) = xobjs
            .get_deref(xobj_name, self.doc)
            .and_then(Object::as_stream)
        else {
            return;
        };
        if !stream
            .dict
            .get_deref(b"Subtype", self.doc)
            .and_then(Object::as_name)
            .is_ok_and(|s| s == b"Form")
        {
            return;
        }
        let Ok(form_bytes) = stream.decompressed_content_with_limit(MAX_PAGE_CONTENT_BYTES) else {
            return;
        };
        let form_res = stream
            .dict
            .get_deref(b"Resources", self.doc)
            .and_then(Object::as_dict)
            .ok()
            .or(resources);
        if form_res.is_some_and(|fr| fr.has(b"Font")) {
            let form_fonts = build_font_decoders(self.doc, form_res);
            self.run_stream(&form_bytes, form_res, &form_fonts, depth);
        } else {
            self.run_stream(&form_bytes, form_res, parent_fonts, depth);
        }
    }
}

fn resolve_page_resources(doc: &Document, page_id: ObjectId) -> Option<&Dictionary> {
    let mut cur_id = page_id;
    for _ in 0..16 {
        let dict = doc.get_dictionary(cur_id).ok()?;
        if let Ok(res) = dict.get_deref(b"Resources", doc).and_then(Object::as_dict) {
            return Some(res);
        }
        let Ok(parent_id) = dict.get(b"Parent").and_then(Object::as_reference) else {
            break;
        };
        cur_id = parent_id;
    }
    None
}

fn build_font_decoders<'a>(
    doc: &'a Document,
    resources: Option<&'a Dictionary>,
) -> BTreeMap<Vec<u8>, FontTextDecoder<'a>> {
    let mut map = BTreeMap::new();
    let Some(res) = resources else {
        return map;
    };
    let Ok(font_dict) = res.get_deref(b"Font", doc).and_then(Object::as_dict) else {
        return map;
    };
    for (name, obj) in font_dict.iter() {
        let dict = match obj {
            Object::Reference(id) => doc.get_dictionary(*id).ok(),
            Object::Dictionary(d) => Some(d),
            _ => None,
        };
        if let Some(d) = dict {
            map.insert(
                name.clone(),
                FontTextDecoder::from_font_dict(doc, d, MAX_CMAP_BYTES),
            );
        }
    }
    map
}

fn obj_f64(obj: &Object) -> Option<f64> {
    match obj {
        Object::Integer(i) => Some(*i as f64),
        Object::Real(r) if r.is_finite() => Some(*r),
        _ => None,
    }
}
