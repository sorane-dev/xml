// SPDX-License-Identifier: MIT OR Apache-2.0

//! Pure-Rust, zero-dependency PDF-to-SVG page renderer built directly on `lopdf`.
//!
//! Interprets PDF page content streams (graphics state stack, affine CTM transforms,
//! RGB/Gray/CMYK colors, lines/rectangles/cubic Bézier paths, clipping paths, text state
//! with font encoding / ToUnicode CMap decoding, Form XObjects, and JPEG / FlateDecode
//! Image XObjects) and emits Strict-CSP-safe standalone SVG pages with zero scripts and
//! zero external network or plugin dependencies.

use std::{collections::BTreeMap, fmt::Write as _};

use lopdf::{Dictionary, Document, Encoding, Object, ObjectId, Stream, content::Content};
use serde::{Deserialize, Serialize};

use crate::xml_util::escape_xml;

const MAX_PAGE_CONTENT_BYTES: usize = 8 * 1024 * 1024;
const MAX_IMAGE_BYTES: usize = 4 * 1024 * 1024;
const MAX_OPS_PER_PAGE: usize = 50_000;
const MAX_FORM_DEPTH: usize = 8;
const MAX_RENDER_PAGES: usize = 32;
const MAX_SVG_BYTES: usize = 2 * 1024 * 1024;

/// A single PDF page rendered to Strict-CSP-safe vector SVG.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PdfRenderedPage {
    /// 1-based page number.
    pub page_number: u32,
    /// Page width in PDF points (1/72 inch).
    pub width_pt: f64,
    /// Page height in PDF points (1/72 inch).
    pub height_pt: f64,
    /// Standalone Strict-CSP-safe `<svg>...</svg>` document.
    pub svg: String,
    /// Non-fatal rendering diagnostics (e.g. unsupported shading or exotic image filter).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub diagnostics: Vec<String>,
}

/// 2D affine matrix `[a, b, c, d, e, f]` matching PDF `cm` / `Tm` convention:
/// `x' = a*x + c*y + e`, `y' = b*x + d*y + f`.
#[derive(Debug, Clone, Copy)]
struct Mat([f64; 6]);

impl Mat {
    const fn identity() -> Self {
        Self([1.0, 0.0, 0.0, 1.0, 0.0, 0.0])
    }

    /// Post-multiply `self * other` (matching PDF `other cm` applying `other` in current user space).
    fn mul(self, other: Self) -> Self {
        let [a1, b1, c1, d1, e1, f1] = self.0;
        let [a2, b2, c2, d2, e2, f2] = other.0;
        Self([
            a1 * a2 + c1 * b2,
            b1 * a2 + d1 * b2,
            a1 * c2 + c1 * d2,
            b1 * c2 + d1 * d2,
            a1 * e2 + c1 * f2 + e1,
            b1 * e2 + d1 * f2 + f1,
        ])
    }

    fn apply(self, x: f64, y: f64) -> (f64, f64) {
        let [a, b, c, d, e, f] = self.0;
        (a * x + c * y + e, b * x + d * y + f)
    }

    fn scale_mag(self) -> f64 {
        let [a, b, c, d, _, _] = self.0;
        ((a.hypot(b) + c.hypot(d)) * 0.5).max(1e-4)
    }
}

#[derive(Debug, Clone)]
struct GraphicsState {
    ctm: Mat,
    fill_rgb: [u8; 3],
    stroke_rgb: [u8; 3],
    line_width: f64,
    line_cap: u8,
    line_join: u8,
    dash_array: Vec<f64>,
    dash_phase: f64,
    fill_alpha: f64,
    stroke_alpha: f64,
    font_key: Vec<u8>,
    font_size: f64,
    char_spacing: f64,
    word_spacing: f64,
    horiz_scale: f64,
    text_leading: f64,
    text_rise: f64,
    render_mode: i64,
    clip_id: Option<String>,
}

impl Default for GraphicsState {
    fn default() -> Self {
        Self {
            ctm: Mat::identity(),
            fill_rgb: [0, 0, 0],
            stroke_rgb: [0, 0, 0],
            line_width: 1.0,
            line_cap: 0,
            line_join: 0,
            dash_array: Vec::new(),
            dash_phase: 0.0,
            fill_alpha: 1.0,
            stroke_alpha: 1.0,
            font_key: Vec::new(),
            font_size: 12.0,
            char_spacing: 0.0,
            word_spacing: 0.0,
            horiz_scale: 100.0,
            text_leading: 0.0,
            text_rise: 0.0,
            render_mode: 0,
            clip_id: None,
        }
    }
}

struct FontInfo<'a> {
    encoding: Option<Encoding<'a>>,
    css_family: &'static str,
    bold: bool,
    italic: bool,
    is_cid: bool,
}

struct PageRenderer<'a> {
    doc: &'a Document,
    width_pt: f64,
    height_pt: f64,
    box_x0: f64,
    box_y0: f64,
    body: String,
    defs: String,
    diagnostics: Vec<String>,
    ops_executed: usize,
    clip_seq: usize,
    state: GraphicsState,
    stack: Vec<GraphicsState>,
    path: String,
    path_has_point: bool,
    cur_pt: (f64, f64),
    subpath_start: (f64, f64),
    in_text: bool,
    text_mat: Mat,
    text_line_mat: Mat,
    pending_clip_rule: Option<&'static str>,
}

impl<'a> PageRenderer<'a> {
    fn new(doc: &'a Document, box_x0: f64, box_y0: f64, width_pt: f64, height_pt: f64) -> Self {
        Self {
            doc,
            width_pt,
            height_pt,
            box_x0,
            box_y0,
            body: String::with_capacity(4096),
            defs: String::new(),
            diagnostics: Vec::new(),
            ops_executed: 0,
            clip_seq: 0,
            state: GraphicsState::default(),
            stack: Vec::new(),
            path: String::new(),
            path_has_point: false,
            cur_pt: (0.0, 0.0),
            subpath_start: (0.0, 0.0),
            in_text: false,
            text_mat: Mat::identity(),
            text_line_mat: Mat::identity(),
            pending_clip_rule: None,
        }
    }

    fn note(&mut self, msg: impl Into<String>) {
        let msg = msg.into();
        if self.diagnostics.len() < 16 && !self.diagnostics.contains(&msg) {
            self.diagnostics.push(msg);
        }
    }

    /// Map PDF user-space point `(x, y)` through current CTM to SVG viewport coordinates (Y-down).
    fn to_svg(&self, x: f64, y: f64) -> (f64, f64) {
        let (px, py) = self.state.ctm.apply(x, y);
        (px - self.box_x0, self.height_pt - (py - self.box_y0))
    }

    fn run_stream(
        &mut self,
        stream_bytes: &[u8],
        resources: Option<&'a Dictionary>,
        fonts: &BTreeMap<Vec<u8>, FontInfo<'a>>,
        depth: usize,
    ) {
        if depth > MAX_FORM_DEPTH || self.body.len() >= MAX_SVG_BYTES {
            return;
        }
        let Ok(content) = Content::decode(stream_bytes) else {
            self.note("一部コンテンツストリームのデコードをスキップしました");
            return;
        };

        for op in &content.operations {
            if self.ops_executed >= MAX_OPS_PER_PAGE || self.body.len() >= MAX_SVG_BYTES {
                self.note("描画命令数の上限に達したため以降を省略しました");
                break;
            }
            self.ops_executed += 1;
            let args = &op.operands;
            match op.operator.as_str() {
                "q" => {
                    if self.stack.len() < 64 {
                        self.stack.push(self.state.clone());
                    }
                }
                "Q" => {
                    if let Some(prev) = self.stack.pop() {
                        self.state = prev;
                    }
                }
                "cm" => {
                    if let Some(m) = operands_mat(args) {
                        self.state.ctm = self.state.ctm.mul(m);
                    }
                }
                "w" => {
                    if let Some(w) = arg_f64(args, 0) {
                        self.state.line_width = w.max(0.0);
                    }
                }
                "J" => {
                    if let Some(cap) = arg_i64(args, 0) {
                        self.state.line_cap = cap.clamp(0, 2) as u8;
                    }
                }
                "j" => {
                    if let Some(join) = arg_i64(args, 0) {
                        self.state.line_join = join.clamp(0, 2) as u8;
                    }
                }
                "d" => {
                    if let Some(Object::Array(arr)) = args.first() {
                        self.state.dash_array = arr.iter().filter_map(obj_f64).collect();
                    }
                    if let Some(phase) = arg_f64(args, 1) {
                        self.state.dash_phase = phase;
                    }
                }
                "gs" => {
                    if let Some(name) = args.first().and_then(|o| o.as_name().ok()) {
                        self.apply_ext_gstate(resources, name);
                    }
                }
                "rg" => {
                    if let Some(rgb) = operands_rgb(args) {
                        self.state.fill_rgb = rgb;
                    }
                }
                "RG" => {
                    if let Some(rgb) = operands_rgb(args) {
                        self.state.stroke_rgb = rgb;
                    }
                }
                "g" => {
                    if let Some(v) = arg_f64(args, 0) {
                        let c = unit_to_u8(v);
                        self.state.fill_rgb = [c, c, c];
                    }
                }
                "G" => {
                    if let Some(v) = arg_f64(args, 0) {
                        let c = unit_to_u8(v);
                        self.state.stroke_rgb = [c, c, c];
                    }
                }
                "k" => {
                    if let Some(rgb) = operands_cmyk(args) {
                        self.state.fill_rgb = rgb;
                    }
                }
                "K" => {
                    if let Some(rgb) = operands_cmyk(args) {
                        self.state.stroke_rgb = rgb;
                    }
                }
                "sc" | "scn" => {
                    if let Some(rgb) = operands_auto_color(args) {
                        self.state.fill_rgb = rgb;
                    }
                }
                "SC" | "SCN" => {
                    if let Some(rgb) = operands_auto_color(args) {
                        self.state.stroke_rgb = rgb;
                    }
                }
                // Path construction
                "m" => {
                    if let (Some(x), Some(y)) = (arg_f64(args, 0), arg_f64(args, 1)) {
                        let (sx, sy) = self.to_svg(x, y);
                        let _ = write!(self.path, "M{sx:.2} {sy:.2} ");
                        self.cur_pt = (x, y);
                        self.subpath_start = (x, y);
                        self.path_has_point = true;
                    }
                }
                "l" => {
                    if let (Some(x), Some(y)) = (arg_f64(args, 0), arg_f64(args, 1)) {
                        let (sx, sy) = self.to_svg(x, y);
                        let _ = write!(self.path, "L{sx:.2} {sy:.2} ");
                        self.cur_pt = (x, y);
                        self.path_has_point = true;
                    }
                }
                "c" => {
                    if let (Some(x1), Some(y1), Some(x2), Some(y2), Some(x3), Some(y3)) = (
                        arg_f64(args, 0),
                        arg_f64(args, 1),
                        arg_f64(args, 2),
                        arg_f64(args, 3),
                        arg_f64(args, 4),
                        arg_f64(args, 5),
                    ) {
                        let (s1x, s1y) = self.to_svg(x1, y1);
                        let (s2x, s2y) = self.to_svg(x2, y2);
                        let (s3x, s3y) = self.to_svg(x3, y3);
                        let _ = write!(
                            self.path,
                            "C{s1x:.2} {s1y:.2} {s2x:.2} {s2y:.2} {s3x:.2} {s3y:.2} "
                        );
                        self.cur_pt = (x3, y3);
                        self.path_has_point = true;
                    }
                }
                "v" => {
                    if let (Some(x2), Some(y2), Some(x3), Some(y3)) = (
                        arg_f64(args, 0),
                        arg_f64(args, 1),
                        arg_f64(args, 2),
                        arg_f64(args, 3),
                    ) {
                        let (s1x, s1y) = self.to_svg(self.cur_pt.0, self.cur_pt.1);
                        let (s2x, s2y) = self.to_svg(x2, y2);
                        let (s3x, s3y) = self.to_svg(x3, y3);
                        let _ = write!(
                            self.path,
                            "C{s1x:.2} {s1y:.2} {s2x:.2} {s2y:.2} {s3x:.2} {s3y:.2} "
                        );
                        self.cur_pt = (x3, y3);
                        self.path_has_point = true;
                    }
                }
                "y" => {
                    if let (Some(x1), Some(y1), Some(x3), Some(y3)) = (
                        arg_f64(args, 0),
                        arg_f64(args, 1),
                        arg_f64(args, 2),
                        arg_f64(args, 3),
                    ) {
                        let (s1x, s1y) = self.to_svg(x1, y1);
                        let (s3x, s3y) = self.to_svg(x3, y3);
                        let _ = write!(
                            self.path,
                            "C{s1x:.2} {s1y:.2} {s3x:.2} {s3y:.2} {s3x:.2} {s3y:.2} "
                        );
                        self.cur_pt = (x3, y3);
                        self.path_has_point = true;
                    }
                }
                "h" => {
                    if self.path_has_point {
                        self.path.push_str("Z ");
                        self.cur_pt = self.subpath_start;
                    }
                }
                "re" => {
                    if let (Some(x), Some(y), Some(w), Some(h)) = (
                        arg_f64(args, 0),
                        arg_f64(args, 1),
                        arg_f64(args, 2),
                        arg_f64(args, 3),
                    ) {
                        let (p0x, p0y) = self.to_svg(x, y);
                        let (p1x, p1y) = self.to_svg(x + w, y);
                        let (p2x, p2y) = self.to_svg(x + w, y + h);
                        let (p3x, p3y) = self.to_svg(x, y + h);
                        let _ = write!(
                            self.path,
                            "M{p0x:.2} {p0y:.2} L{p1x:.2} {p1y:.2} L{p2x:.2} {p2y:.2} L{p3x:.2} {p3y:.2} Z "
                        );
                        self.cur_pt = (x, y);
                        self.subpath_start = (x, y);
                        self.path_has_point = true;
                    }
                }
                "W" => self.pending_clip_rule = Some("nonzero"),
                "W*" => self.pending_clip_rule = Some("evenodd"),
                "S" => self.paint_path(false, true, false, "nonzero"),
                "s" => self.paint_path(false, true, true, "nonzero"),
                "f" | "F" => self.paint_path(true, false, false, "nonzero"),
                "f*" => self.paint_path(true, false, false, "evenodd"),
                "B" => self.paint_path(true, true, false, "nonzero"),
                "B*" => self.paint_path(true, true, false, "evenodd"),
                "b" => self.paint_path(true, true, true, "nonzero"),
                "b*" => self.paint_path(true, true, true, "evenodd"),
                "n" => self.paint_path(false, false, false, "nonzero"),

                // Text operators
                "BT" => {
                    self.in_text = true;
                    self.text_mat = Mat::identity();
                    self.text_line_mat = Mat::identity();
                }
                "ET" => {
                    self.in_text = false;
                }
                "Tf" => {
                    if let Some(name) = args.first().and_then(|o| o.as_name().ok()) {
                        self.state.font_key = name.to_vec();
                    }
                    if let Some(sz) = arg_f64(args, 1) {
                        self.state.font_size = sz;
                    }
                }
                "Tc" => {
                    if let Some(v) = arg_f64(args, 0) {
                        self.state.char_spacing = v;
                    }
                }
                "Tw" => {
                    if let Some(v) = arg_f64(args, 0) {
                        self.state.word_spacing = v;
                    }
                }
                "Tz" => {
                    if let Some(v) = arg_f64(args, 0) {
                        self.state.horiz_scale = v.clamp(1.0, 1000.0);
                    }
                }
                "TL" => {
                    if let Some(v) = arg_f64(args, 0) {
                        self.state.text_leading = v;
                    }
                }
                "Ts" => {
                    if let Some(v) = arg_f64(args, 0) {
                        self.state.text_rise = v;
                    }
                }
                "Tr" => {
                    if let Some(v) = arg_i64(args, 0) {
                        self.state.render_mode = v;
                    }
                }
                "Tm" => {
                    if let Some(m) = operands_mat(args) {
                        self.text_mat = m;
                        self.text_line_mat = m;
                    }
                }
                "Td" => {
                    if let (Some(tx), Some(ty)) = (arg_f64(args, 0), arg_f64(args, 1)) {
                        self.text_line_mat =
                            self.text_line_mat.mul(Mat([1.0, 0.0, 0.0, 1.0, tx, ty]));
                        self.text_mat = self.text_line_mat;
                    }
                }
                "TD" => {
                    if let (Some(tx), Some(ty)) = (arg_f64(args, 0), arg_f64(args, 1)) {
                        self.state.text_leading = -ty;
                        self.text_line_mat =
                            self.text_line_mat.mul(Mat([1.0, 0.0, 0.0, 1.0, tx, ty]));
                        self.text_mat = self.text_line_mat;
                    }
                }
                "T*" => {
                    let ty = -self.state.text_leading;
                    self.text_line_mat = self.text_line_mat.mul(Mat([1.0, 0.0, 0.0, 1.0, 0.0, ty]));
                    self.text_mat = self.text_line_mat;
                }
                "Tj" => {
                    if let Some(Object::String(bytes, _)) = args.first() {
                        self.draw_text_bytes(bytes, fonts);
                    }
                }
                "'" => {
                    let ty = -self.state.text_leading;
                    self.text_line_mat = self.text_line_mat.mul(Mat([1.0, 0.0, 0.0, 1.0, 0.0, ty]));
                    self.text_mat = self.text_line_mat;
                    if let Some(Object::String(bytes, _)) = args.first() {
                        self.draw_text_bytes(bytes, fonts);
                    }
                }
                "\"" => {
                    if let Some(aw) = arg_f64(args, 0) {
                        self.state.word_spacing = aw;
                    }
                    if let Some(ac) = arg_f64(args, 1) {
                        self.state.char_spacing = ac;
                    }
                    let ty = -self.state.text_leading;
                    self.text_line_mat = self.text_line_mat.mul(Mat([1.0, 0.0, 0.0, 1.0, 0.0, ty]));
                    self.text_mat = self.text_line_mat;
                    if let Some(Object::String(bytes, _)) = args.get(2) {
                        self.draw_text_bytes(bytes, fonts);
                    }
                }
                "TJ" => {
                    if let Some(Object::Array(items)) = args.first() {
                        self.draw_tj_array(items, fonts);
                    }
                }
                // XObject (Form or Image)
                "Do" => {
                    if let Some(name) = args.first().and_then(|o| o.as_name().ok()) {
                        self.draw_xobject(resources, name, fonts, depth);
                    }
                }
                "sh" => {
                    self.note("グラデーション塗潰し (/Shading) は簡略表示されています");
                }
                _ => {}
            }
        }
    }

    fn apply_ext_gstate(&mut self, resources: Option<&Dictionary>, name: &[u8]) {
        let Some(res) = resources else {
            return;
        };
        let Ok(gs_dict) = res
            .get_deref(b"ExtGState", self.doc)
            .and_then(Object::as_dict)
        else {
            return;
        };
        let Ok(entry) = gs_dict.get_deref(name, self.doc).and_then(Object::as_dict) else {
            return;
        };
        if let Some(ca) = entry.get(b"ca").ok().and_then(obj_f64) {
            self.state.fill_alpha = ca.clamp(0.0, 1.0);
        }
        if let Some(ca) = entry.get(b"CA").ok().and_then(obj_f64) {
            self.state.stroke_alpha = ca.clamp(0.0, 1.0);
        }
        if let Some(lw) = entry.get(b"LW").ok().and_then(obj_f64) {
            self.state.line_width = lw.max(0.0);
        }
    }

    fn paint_path(&mut self, do_fill: bool, do_stroke: bool, close: bool, fill_rule: &str) {
        if self.path_has_point && close {
            self.path.push_str("Z ");
        }
        let d = std::mem::take(&mut self.path);
        let had_point = self.path_has_point;
        self.path_has_point = false;

        if let Some(clip_rule) = self.pending_clip_rule.take()
            && had_point
            && !d.trim().is_empty()
        {
            self.clip_seq += 1;
            let cid = format!("cp{}", self.clip_seq);
            let _ = writeln!(
                self.defs,
                r#"<clipPath id="{cid}"><path d="{}" clip-rule="{clip_rule}"/></clipPath>"#,
                d.trim()
            );
            self.state.clip_id = Some(cid);
        }

        if !had_point || d.trim().is_empty() || (!do_fill && !do_stroke) {
            return;
        }

        let fill_attr = if do_fill {
            let [r, g, b] = self.state.fill_rgb;
            format!("rgb({r},{g},{b})")
        } else {
            "none".to_owned()
        };
        let stroke_attr = if do_stroke {
            let [r, g, b] = self.state.stroke_rgb;
            format!("rgb({r},{g},{b})")
        } else {
            "none".to_owned()
        };
        let sw = (self.state.line_width * self.state.ctm.scale_mag()).max(0.25);

        let _ = write!(
            self.body,
            r#"<path d="{}" fill="{fill_attr}" stroke="{stroke_attr}""#,
            d.trim()
        );
        if do_fill {
            if fill_rule == "evenodd" {
                self.body.push_str(r#" fill-rule="evenodd""#);
            }
            if self.state.fill_alpha < 0.999 {
                let _ = write!(self.body, r#" fill-opacity="{:.3}""#, self.state.fill_alpha);
            }
        }
        if do_stroke {
            let _ = write!(self.body, r#" stroke-width="{sw:.2}""#);
            if self.state.stroke_alpha < 0.999 {
                let _ = write!(
                    self.body,
                    r#" stroke-opacity="{:.3}""#,
                    self.state.stroke_alpha
                );
            }
            let cap = match self.state.line_cap {
                1 => "round",
                2 => "square",
                _ => "butt",
            };
            if cap != "butt" {
                let _ = write!(self.body, r#" stroke-linecap="{cap}""#);
            }
            let join = match self.state.line_join {
                1 => "round",
                2 => "bevel",
                _ => "miter",
            };
            if join != "miter" {
                let _ = write!(self.body, r#" stroke-linejoin="{join}""#);
            }
            if !self.state.dash_array.is_empty() {
                let scale = self.state.ctm.scale_mag();
                let dash_str: Vec<String> = self
                    .state
                    .dash_array
                    .iter()
                    .map(|v| format!("{:.2}", (v * scale).max(0.1)))
                    .collect();
                let _ = write!(self.body, r#" stroke-dasharray="{}""#, dash_str.join(","));
                if self.state.dash_phase.abs() > 1e-3 {
                    let _ = write!(
                        self.body,
                        r#" stroke-dashoffset="{:.2}""#,
                        self.state.dash_phase * scale
                    );
                }
            }
        }
        if let Some(ref cid) = self.state.clip_id {
            let _ = write!(self.body, r#" clip-path="url(#{cid})""#);
        }
        self.body.push_str("/>\n");
    }

    fn draw_tj_array(&mut self, items: &[Object], fonts: &BTreeMap<Vec<u8>, FontInfo<'a>>) {
        let mut combined = String::new();
        let mut start_tm = self.text_mat;
        let font = fonts.get(&self.state.font_key);
        let h_scale = self.state.horiz_scale / 100.0;
        let font_sz = self.state.font_size.abs().max(1.0);

        for item in items {
            match item {
                Object::String(bytes, _) => {
                    let text = decode_pdf_run(bytes, font);
                    let adv =
                        estimate_text_advance(&text, font_sz, h_scale, self.state.char_spacing);
                    combined.push_str(&text);
                    self.text_mat = self.text_mat.mul(Mat([1.0, 0.0, 0.0, 1.0, adv, 0.0]));
                }
                Object::Integer(n) => {
                    let shift = -(*n as f64) / 1000.0 * font_sz * h_scale;
                    if *n < -220 {
                        // Large negative kerning acts like an explicit space or tab gap: flush run
                        if !combined.is_empty() {
                            self.emit_svg_text(&combined, start_tm, font);
                            combined.clear();
                        }
                        self.text_mat = self.text_mat.mul(Mat([1.0, 0.0, 0.0, 1.0, shift, 0.0]));
                        start_tm = self.text_mat;
                    } else {
                        self.text_mat = self.text_mat.mul(Mat([1.0, 0.0, 0.0, 1.0, shift, 0.0]));
                    }
                }
                Object::Real(n) => {
                    let shift = -(*n) / 1000.0 * font_sz * h_scale;
                    if *n < -220.0 {
                        if !combined.is_empty() {
                            self.emit_svg_text(&combined, start_tm, font);
                            combined.clear();
                        }
                        self.text_mat = self.text_mat.mul(Mat([1.0, 0.0, 0.0, 1.0, shift, 0.0]));
                        start_tm = self.text_mat;
                    } else {
                        self.text_mat = self.text_mat.mul(Mat([1.0, 0.0, 0.0, 1.0, shift, 0.0]));
                    }
                }
                _ => {}
            }
        }
        if !combined.is_empty() {
            self.emit_svg_text(&combined, start_tm, font);
        }
    }

    fn draw_text_bytes(&mut self, bytes: &[u8], fonts: &BTreeMap<Vec<u8>, FontInfo<'a>>) {
        let font = fonts.get(&self.state.font_key);
        let text = decode_pdf_run(bytes, font);
        if text.is_empty() {
            return;
        }
        let start_tm = self.text_mat;
        let h_scale = self.state.horiz_scale / 100.0;
        let adv = estimate_text_advance(
            &text,
            self.state.font_size.abs().max(1.0),
            h_scale,
            self.state.char_spacing,
        );
        self.emit_svg_text(&text, start_tm, font);
        self.text_mat = self.text_mat.mul(Mat([1.0, 0.0, 0.0, 1.0, adv, 0.0]));
    }

    fn emit_svg_text(&mut self, text: &str, tm: Mat, font: Option<&FontInfo<'a>>) {
        if self.state.render_mode == 3 || text.trim().is_empty() {
            // Render mode 3 = invisible text (e.g. OCR overlay)
            return;
        }
        let trm = self.state.ctm.mul(tm);
        let (px, py) = trm.apply(0.0, self.state.text_rise);
        let sx = px - self.box_x0;
        let sy = self.height_pt - (py - self.box_y0);

        let raw_size = (self.state.font_size * trm.scale_mag()).abs();
        let eff_size = raw_size.clamp(2.0, 400.0);
        let [r, g, b] = self.state.fill_rgb;
        let family = font.map_or(
            r#""Bunsen Mincho", "Hiragino Mincho ProN", "Yu Mincho", serif"#,
            |f| f.css_family,
        );
        let weight = if font.is_some_and(|f| f.bold) {
            r#" font-weight="700""#
        } else {
            ""
        };
        let style = if font.is_some_and(|f| f.italic) {
            r#" font-style="italic""#
        } else {
            ""
        };
        let opacity = if self.state.fill_alpha < 0.999 {
            format!(r#" fill-opacity="{:.3}""#, self.state.fill_alpha)
        } else {
            String::new()
        };
        let clip_attr = match &self.state.clip_id {
            Some(cid) => format!(r#" clip-path="url(#{cid})""#),
            None => String::new(),
        };

        // Check for text rotation
        let angle_rad = trm.0[1].atan2(trm.0[0]);
        let transform_attr = if angle_rad.abs() > 0.01 {
            let deg = -angle_rad.to_degrees();
            format!(r#" transform="rotate({deg:.2} {sx:.2} {sy:.2})""#)
        } else {
            String::new()
        };

        let _ = writeln!(
            self.body,
            r#"<text x="{sx:.2}" y="{sy:.2}" font-size="{eff_size:.2}" font-family='{family}'{weight}{style} fill="rgb({r},{g},{b})"{opacity}{transform_attr}{clip_attr} xml:space="preserve">{}</text>"#,
            escape_xml(text)
        );
    }

    fn draw_xobject(
        &mut self,
        resources: Option<&'a Dictionary>,
        name: &[u8],
        parent_fonts: &BTreeMap<Vec<u8>, FontInfo<'a>>,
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
        let Ok(stream) = xobjs.get_deref(name, self.doc).and_then(Object::as_stream) else {
            return;
        };
        let subtype = stream
            .dict
            .get_deref(b"Subtype", self.doc)
            .and_then(Object::as_name)
            .ok();

        match subtype {
            Some(b"Form") => {
                let saved = self.state.clone();
                if let Ok(mat_arr) = stream
                    .dict
                    .get_deref(b"Matrix", self.doc)
                    .and_then(Object::as_array)
                    && let Some(m) = operands_mat(mat_arr)
                {
                    self.state.ctm = self.state.ctm.mul(m);
                }
                let own_res = stream
                    .dict
                    .get_deref(b"Resources", self.doc)
                    .and_then(Object::as_dict)
                    .ok();
                let form_res = own_res.or(resources);
                if let Ok(bytes) = stream.decompressed_content_with_limit(MAX_PAGE_CONTENT_BYTES) {
                    if let Some(own) = own_res {
                        let mut merged = build_font_map(self.doc, resources);
                        for (k, v) in build_font_map(self.doc, Some(own)) {
                            merged.insert(k, v);
                        }
                        self.run_stream(&bytes, form_res, &merged, depth + 1);
                    } else {
                        self.run_stream(&bytes, form_res, parent_fonts, depth + 1);
                    }
                }
                self.state = saved;
            }
            Some(b"Image") => {
                self.draw_image_xobject(stream);
            }
            _ => {}
        }
    }

    fn draw_image_xobject(&mut self, stream: &Stream) {
        // PDF images occupy the unit square [0,0]..[1,1] in current CTM user space
        let (x0, y0) = self.to_svg(0.0, 1.0);
        let (x1, y1) = self.to_svg(1.0, 0.0);
        let rx = x0.min(x1);
        let ry = y0.min(y1);
        let rw = (x1 - x0).abs();
        let rh = (y1 - y0).abs();
        if rw < 0.5 || rh < 0.5 {
            return;
        }

        let filters = stream.filters().unwrap_or_default();
        let data_uri = if filters.iter().any(|f| f == b"DCTDecode") {
            if stream.content.len() <= MAX_IMAGE_BYTES {
                Some(format!(
                    "data:image/jpeg;base64,{}",
                    encode_base64(&stream.content)
                ))
            } else {
                None
            }
        } else {
            raster_stream_to_png_data_uri(self.doc, stream)
        };

        let Some(href) = data_uri else {
            self.note("一部画像形式（JPX/JBIG2/特殊色空間等）はプレースホルダ表示となります");
            let _ = writeln!(
                self.body,
                r##"<rect x="{rx:.2}" y="{ry:.2}" width="{rw:.2}" height="{rh:.2}" fill="#f1f5f9" stroke="#cbd5e1" stroke-width="0.75"/>"##
            );
            return;
        };

        let clip_attr = match &self.state.clip_id {
            Some(cid) => format!(r#" clip-path="url(#{cid})""#),
            None => String::new(),
        };
        let _ = writeln!(
            self.body,
            r#"<image x="{rx:.2}" y="{ry:.2}" width="{rw:.2}" height="{rh:.2}" preserveAspectRatio="none" href="{href}"{clip_attr}/>"#
        );
    }

    fn finish(self, page_number: u32) -> PdfRenderedPage {
        let mut svg = String::with_capacity(self.defs.len() + self.body.len() + 256);
        let _ = writeln!(
            svg,
            r#"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {:.2} {:.2}" width="{:.2}" height="{:.2}" role="img" aria-label="PDF Page {page_number}">"#,
            self.width_pt, self.height_pt, self.width_pt, self.height_pt
        );
        if !self.defs.is_empty() {
            svg.push_str("<defs>\n");
            svg.push_str(&self.defs);
            svg.push_str("</defs>\n");
        }
        let _ = writeln!(
            svg,
            r##"<rect x="0" y="0" width="{:.2}" height="{:.2}" fill="#ffffff"/>"##,
            self.width_pt, self.height_pt
        );
        svg.push_str(&self.body);
        svg.push_str("</svg>");
        PdfRenderedPage {
            page_number,
            width_pt: self.width_pt,
            height_pt: self.height_pt,
            svg,
            diagnostics: self.diagnostics,
        }
    }
}

/// Render up to `max_pages` (capped at 32) of a loaded `lopdf::Document` to standalone SVGs.
pub(crate) fn render_document_pages_svg(doc: &Document, max_pages: usize) -> Vec<PdfRenderedPage> {
    let cap = max_pages.clamp(1, MAX_RENDER_PAGES);
    let pages = doc.get_pages();
    let mut out = Vec::with_capacity(pages.len().min(cap));
    for (page_num, page_id) in pages.into_iter().take(cap) {
        if let Some(rendered) = render_single_page(doc, page_num, page_id) {
            out.push(rendered);
        }
    }
    out
}

/// Render a single 1-based page from a loaded `lopdf::Document` to a standalone SVG.
pub(crate) fn render_single_page(
    doc: &Document,
    page_num: u32,
    page_id: ObjectId,
) -> Option<PdfRenderedPage> {
    let (x0, y0, x1, y1) = page_media_box(doc, page_id).unwrap_or((0.0, 0.0, 595.28, 841.89));
    let w = (x1 - x0).abs().clamp(36.0, 4096.0);
    let h = (y1 - y0).abs().clamp(36.0, 4096.0);
    let content_bytes = doc
        .get_page_content_with_limit(page_id, MAX_PAGE_CONTENT_BYTES)
        .unwrap_or_default();
    let (res_dict, _) = doc
        .get_page_resources(page_id)
        .unwrap_or((None, Vec::new()));
    let fonts = build_font_map_for_page(doc, page_id);

    let mut renderer = PageRenderer::new(doc, x0.min(x1), y0.min(y1), w, h);
    renderer.run_stream(&content_bytes, res_dict, &fonts, 0);
    Some(renderer.finish(page_num))
}

pub(crate) fn page_media_box(doc: &Document, page_id: ObjectId) -> Option<(f64, f64, f64, f64)> {
    let mut current = Some(page_id);
    let mut hops = 0usize;
    while let Some(id) = current {
        if hops >= 16 {
            break;
        }
        hops += 1;
        let dict = doc.get_dictionary(id).ok()?;
        for key in [b"CropBox".as_slice(), b"MediaBox".as_slice()] {
            if let Ok(arr) = dict.get_deref(key, doc).and_then(Object::as_array)
                && arr.len() == 4
                && let (Some(x0), Some(y0), Some(x1), Some(y1)) = (
                    obj_f64(&arr[0]),
                    obj_f64(&arr[1]),
                    obj_f64(&arr[2]),
                    obj_f64(&arr[3]),
                )
            {
                return Some((x0, y0, x1, y1));
            }
        }
        current = dict.get(b"Parent").and_then(Object::as_reference).ok();
    }
    None
}

fn build_font_map_for_page<'a>(
    doc: &'a Document,
    page_id: ObjectId,
) -> BTreeMap<Vec<u8>, FontInfo<'a>> {
    let mut map = BTreeMap::new();
    if let Ok(page_fonts) = doc.get_page_fonts(page_id) {
        for (name, dict) in page_fonts {
            map.insert(name, classify_font(doc, dict));
        }
    }
    map
}

fn build_font_map<'a>(
    doc: &'a Document,
    resources: Option<&'a Dictionary>,
) -> BTreeMap<Vec<u8>, FontInfo<'a>> {
    let mut map = BTreeMap::new();
    let Some(res) = resources else {
        return map;
    };
    let Ok(font_dict) = res.get_deref(b"Font", doc).and_then(Object::as_dict) else {
        return map;
    };
    for (name, val) in font_dict.iter() {
        let resolved = match val {
            Object::Reference(id) => doc.get_dictionary(*id).ok(),
            Object::Dictionary(d) => Some(d),
            _ => None,
        };
        if let Some(d) = resolved {
            map.insert(name.clone(), classify_font(doc, d));
        }
    }
    map
}

fn classify_font<'a>(doc: &'a Document, dict: &'a Dictionary) -> FontInfo<'a> {
    let base = dict
        .get_deref(b"BaseFont", doc)
        .and_then(Object::as_name)
        .map(|b| String::from_utf8_lossy(b).to_ascii_lowercase())
        .unwrap_or_default();
    let subtype = dict
        .get_deref(b"Subtype", doc)
        .and_then(Object::as_name)
        .unwrap_or_default();
    let is_cid = subtype == b"Type0";
    let bold = base.contains("bold") || base.contains("black") || base.contains("heavy");
    let italic = base.contains("italic") || base.contains("oblique");
    let css_family = if base.contains("courier") || base.contains("mono") {
        r#""SFMono-Regular", ui-monospace, Consolas, monospace"#
    } else if base.contains("helvetica")
        || base.contains("arial")
        || base.contains("gothic")
        || base.contains("sans")
        || base.contains("meiryo")
        || base.contains("hirakaku")
    {
        r#""Noto Sans JP", "Hiragino Sans", "Yu Gothic", sans-serif"#
    } else {
        r#""Bunsen Mincho", "Hiragino Mincho ProN", "Yu Mincho", Georgia, serif"#
    };
    let encoding = dict.get_font_encoding(doc).ok();
    FontInfo {
        encoding,
        css_family,
        bold,
        italic,
        is_cid,
    }
}

fn decode_pdf_run(bytes: &[u8], font: Option<&FontInfo<'_>>) -> String {
    if let Some(f) = font
        && let Some(ref enc) = f.encoding
        && let Ok(decoded) = Document::decode_text(enc, bytes)
        && !decoded.is_empty()
    {
        return strip_control_chars(&decoded);
    }
    // Fallback: UTF-16BE with BOM or 2-byte CID UCS-2, else UTF-8 / Latin-1
    if bytes.starts_with(&[0xFE, 0xFF]) && bytes.len() >= 4 {
        let units: Vec<u16> = bytes[2..]
            .as_chunks::<2>()
            .0
            .iter()
            .map(|&c| u16::from_be_bytes(c))
            .collect();
        return strip_control_chars(&String::from_utf16_lossy(&units));
    }
    if font.is_some_and(|f| f.is_cid) && bytes.len() >= 2 && bytes.len().is_multiple_of(2) {
        let units: Vec<u16> = bytes
            .as_chunks::<2>()
            .0
            .iter()
            .map(|&c| u16::from_be_bytes(c))
            .collect();
        let s = String::from_utf16_lossy(&units);
        if s.chars().all(|c| !c.is_control() || c == ' ') {
            return strip_control_chars(&s);
        }
    }
    match std::str::from_utf8(bytes) {
        Ok(s) => strip_control_chars(s),
        Err(_) => {
            let s: String = bytes.iter().map(|&b| char::from(b)).collect();
            strip_control_chars(&s)
        }
    }
}

fn strip_control_chars(s: &str) -> String {
    s.chars()
        .filter(|&c| !c.is_control() || c == ' ' || c == '\t')
        .collect()
}

fn estimate_text_advance(text: &str, font_size: f64, h_scale: f64, char_spacing: f64) -> f64 {
    let mut adv = 0.0;
    for ch in text.chars() {
        let em = if ch.is_ascii() { 0.54 } else { 1.0 };
        adv += (font_size * em + char_spacing) * h_scale;
    }
    adv
}

fn obj_f64(o: &Object) -> Option<f64> {
    match o {
        Object::Integer(i) => Some(*i as f64),
        Object::Real(f) if f.is_finite() => Some(*f),
        _ => None,
    }
}

fn arg_f64(args: &[Object], idx: usize) -> Option<f64> {
    args.get(idx).and_then(obj_f64)
}

fn arg_i64(args: &[Object], idx: usize) -> Option<i64> {
    match args.get(idx) {
        Some(Object::Integer(i)) => Some(*i),
        Some(Object::Real(f)) if f.is_finite() => Some(*f as i64),
        _ => None,
    }
}

fn operands_mat(args: &[Object]) -> Option<Mat> {
    Some(Mat([
        arg_f64(args, 0)?,
        arg_f64(args, 1)?,
        arg_f64(args, 2)?,
        arg_f64(args, 3)?,
        arg_f64(args, 4)?,
        arg_f64(args, 5)?,
    ]))
}

fn unit_to_u8(v: f64) -> u8 {
    (v.clamp(0.0, 1.0) * 255.0).round() as u8
}

fn operands_rgb(args: &[Object]) -> Option<[u8; 3]> {
    Some([
        unit_to_u8(arg_f64(args, 0)?),
        unit_to_u8(arg_f64(args, 1)?),
        unit_to_u8(arg_f64(args, 2)?),
    ])
}

fn operands_cmyk(args: &[Object]) -> Option<[u8; 3]> {
    let c = arg_f64(args, 0)?.clamp(0.0, 1.0);
    let m = arg_f64(args, 1)?.clamp(0.0, 1.0);
    let y = arg_f64(args, 2)?.clamp(0.0, 1.0);
    let k = arg_f64(args, 3)?.clamp(0.0, 1.0);
    Some([
        unit_to_u8((1.0 - c) * (1.0 - k)),
        unit_to_u8((1.0 - m) * (1.0 - k)),
        unit_to_u8((1.0 - y) * (1.0 - k)),
    ])
}

fn operands_auto_color(args: &[Object]) -> Option<[u8; 3]> {
    let nums: Vec<f64> = args.iter().filter_map(obj_f64).collect();
    match nums.as_slice() {
        [g] => {
            let c = unit_to_u8(*g);
            Some([c, c, c])
        }
        [r, g, b] => Some([unit_to_u8(*r), unit_to_u8(*g), unit_to_u8(*b)]),
        [c, m, y, k] => Some([
            unit_to_u8((1.0 - c.clamp(0.0, 1.0)) * (1.0 - k.clamp(0.0, 1.0))),
            unit_to_u8((1.0 - m.clamp(0.0, 1.0)) * (1.0 - k.clamp(0.0, 1.0))),
            unit_to_u8((1.0 - y.clamp(0.0, 1.0)) * (1.0 - k.clamp(0.0, 1.0))),
        ]),
        _ => None,
    }
}

// ---------------------------------------------------------------------------
// Zero-dependency pure-Rust PNG encoder for PDF FlateDecode / raw Image XObjects
// ---------------------------------------------------------------------------

fn raster_stream_to_png_data_uri(doc: &Document, stream: &Stream) -> Option<String> {
    let width = stream
        .dict
        .get_deref(b"Width", doc)
        .and_then(Object::as_i64)
        .ok()
        .filter(|&v| v > 0 && v <= 4096)? as u32;
    let height = stream
        .dict
        .get_deref(b"Height", doc)
        .and_then(Object::as_i64)
        .ok()
        .filter(|&v| v > 0 && v <= 4096)? as u32;
    let bpc = stream
        .dict
        .get_deref(b"BitsPerComponent", doc)
        .and_then(Object::as_i64)
        .unwrap_or(8);
    if bpc != 8 {
        return None;
    }
    let cs = stream
        .dict
        .get_deref(b"ColorSpace", doc)
        .and_then(Object::as_name)
        .ok()?;
    let (channels, png_color_type): (usize, u8) = match cs {
        b"DeviceRGB" => (3, 2),
        b"DeviceGray" => (1, 0),
        _ => return None,
    };

    let raw = stream
        .decompressed_content_with_limit(MAX_IMAGE_BYTES)
        .ok()?;
    let row_bytes = (width as usize).checked_mul(channels)?;
    let expected = row_bytes.checked_mul(height as usize)?;
    if raw.len() < expected {
        return None;
    }

    let png = encode_minimal_png(width, height, png_color_type, row_bytes, &raw[..expected]);
    Some(format!("data:image/png;base64,{}", encode_base64(&png)))
}

fn encode_minimal_png(
    width: u32,
    height: u32,
    color_type: u8,
    row_bytes: usize,
    pixels: &[u8],
) -> Vec<u8> {
    let mut scanlines = Vec::with_capacity((row_bytes + 1) * height as usize);
    for y in 0..height as usize {
        scanlines.push(0u8); // Filter type 0 (None)
        scanlines.extend_from_slice(&pixels[y * row_bytes..(y + 1) * row_bytes]);
    }
    let idat = zlib_compress(&scanlines);

    let mut png = Vec::with_capacity(64 + idat.len());
    png.extend_from_slice(&[137, 80, 78, 71, 13, 10, 26, 10]);

    let mut ihdr = [0u8; 13];
    ihdr[0..4].copy_from_slice(&width.to_be_bytes());
    ihdr[4..8].copy_from_slice(&height.to_be_bytes());
    ihdr[8] = 8; // bit depth
    ihdr[9] = color_type;
    write_png_chunk(&mut png, b"IHDR", &ihdr);
    write_png_chunk(&mut png, b"IDAT", &idat);
    write_png_chunk(&mut png, b"IEND", &[]);
    png
}

fn write_png_chunk(out: &mut Vec<u8>, chunk_type: &[u8; 4], data: &[u8]) {
    out.extend_from_slice(&(data.len() as u32).to_be_bytes());
    out.extend_from_slice(chunk_type);
    out.extend_from_slice(data);
    let crc = crc32_ieee(chunk_type, data);
    out.extend_from_slice(&crc.to_be_bytes());
}

fn crc32_ieee(prefix: &[u8], data: &[u8]) -> u32 {
    let mut crc = 0xFFFF_FFFFu32;
    for &b in prefix.iter().chain(data.iter()) {
        crc ^= u32::from(b);
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0xEDB8_8320 & mask);
        }
    }
    !crc
}

#[cfg(feature = "zip")]
fn zlib_compress(data: &[u8]) -> Vec<u8> {
    miniz_oxide::deflate::compress_to_vec_zlib(data, 6)
}

#[cfg(not(feature = "zip"))]
fn zlib_compress(data: &[u8]) -> Vec<u8> {
    // Uncompressed RFC 1950 zlib wrapper (stored DEFLATE blocks) when zip/miniz_oxide is disabled
    let mut out = Vec::with_capacity(data.len() + 16);
    out.push(0x78);
    out.push(0x01);
    let mut offset = 0usize;
    while offset < data.len() || offset == 0 {
        let end = (offset + 65_535).min(data.len());
        let chunk = &data[offset..end];
        let is_final = end == data.len();
        out.push(u8::from(is_final));
        let len = chunk.len() as u16;
        out.extend_from_slice(&len.to_le_bytes());
        out.extend_from_slice(&(!len).to_le_bytes());
        out.extend_from_slice(chunk);
        offset = end;
        if is_final {
            break;
        }
    }
    // Adler-32 checksum
    let mut s1 = 1u32;
    let mut s2 = 0u32;
    for &b in data {
        s1 = (s1 + u32::from(b)) % 65_521;
        s2 = (s2 + s1) % 65_521;
    }
    let adler = (s2 << 16) | s1;
    out.extend_from_slice(&adler.to_be_bytes());
    out
}

fn encode_base64(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    let (chunks, rem) = input.as_chunks::<3>();
    for c in chunks {
        let n = (u32::from(c[0]) << 16) | (u32::from(c[1]) << 8) | u32::from(c[2]);
        out.push(char::from(TABLE[((n >> 18) & 63) as usize]));
        out.push(char::from(TABLE[((n >> 12) & 63) as usize]));
        out.push(char::from(TABLE[((n >> 6) & 63) as usize]));
        out.push(char::from(TABLE[(n & 63) as usize]));
    }
    if rem.len() == 1 {
        let n = u32::from(rem[0]) << 16;
        out.push(char::from(TABLE[((n >> 18) & 63) as usize]));
        out.push(char::from(TABLE[((n >> 12) & 63) as usize]));
        out.push('=');
        out.push('=');
    } else if rem.len() == 2 {
        let n = (u32::from(rem[0]) << 16) | (u32::from(rem[1]) << 8);
        out.push(char::from(TABLE[((n >> 18) & 63) as usize]));
        out.push(char::from(TABLE[((n >> 12) & 63) as usize]));
        out.push(char::from(TABLE[((n >> 6) & 63) as usize]));
        out.push('=');
    }
    out
}
