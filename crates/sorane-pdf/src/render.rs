// SPDX-License-Identifier: MIT OR Apache-2.0

//! Pure-Rust, zero-dependency PDF-to-SVG page renderer built directly on `lopdf`.
//!
//! Interprets PDF page content streams (graphics state stack, affine CTM transforms,
//! RGB/Gray/CMYK colors, lines/rectangles/cubic Bézier paths, clipping paths, text state
//! with font encoding / ToUnicode CMap decoding, Form XObjects, and JPEG / FlateDecode
//! Image XObjects) and emits Strict-CSP-safe standalone SVG pages with zero scripts and
//! zero external network or plugin dependencies.

use std::{collections::BTreeMap, fmt::Write as _};

use lopdf::{Dictionary, Document, Object, ObjectId, Stream, content::Content};
use serde::{Deserialize, Serialize};

use super::{
    ccitt::{CcittParams, decode_ccitt_to_1bit},
    cff::CffFont,
    cmap::FontTextDecoder,
};
use crate::util::escape_xml;

const MAX_PAGE_CONTENT_BYTES: usize = 8 * 1024 * 1024;
const MAX_IMAGE_BYTES: usize = 24 * 1024 * 1024;
const MAX_CFF_BYTES: usize = 8 * 1024 * 1024;
const MAX_OPS_PER_PAGE: usize = 150_000;
const MAX_FORM_DEPTH: usize = 8;
const MAX_RENDER_PAGES: usize = 64;
const MAX_SVG_BYTES: usize = 4 * 1024 * 1024;
const MAX_IMAGE_DIM_BEFORE_DOWNSAMPLE: u32 = 1600;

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
    decoder: FontTextDecoder<'a>,
    css_family: &'static str,
    bold: bool,
    italic: bool,
    is_cid: bool,
    is_vertical: bool,
    is_identity_cid: bool,
    cff_obj_id: Option<ObjectId>,
    default_w0: f64,
    w0: BTreeMap<u16, f64>,
    default_vy: f64,
    default_w1: f64,
    w2: BTreeMap<u16, (f64, f64, f64)>,
}

impl FontInfo<'_> {
    fn horiz_width(&self, code: u16, cff_width: Option<f64>) -> f64 {
        if let Some(&w) = self.w0.get(&code) {
            w
        } else if let Some(w) = cff_width
            && w > 0.0
        {
            w
        } else {
            self.default_w0
        }
    }

    fn vert_metrics(&self, code: u16, cff_width: Option<f64>) -> (f64, f64, f64) {
        if let Some(&(w1, vx, vy)) = self.w2.get(&code) {
            (w1, vx, vy)
        } else {
            let w0 = self.horiz_width(code, cff_width);
            (self.default_w1, w0 * 0.5, self.default_vy)
        }
    }
}

struct PageRenderer<'a, 'c> {
    doc: &'a Document,
    cff_fonts: &'c BTreeMap<ObjectId, CffFont<'c>>,
    width_pt: f64,
    height_pt: f64,
    box_x0: f64,
    box_y0: f64,
    body: String,
    defs: String,
    glyph_defs: BTreeMap<(ObjectId, usize), String>,
    glyph_seq: usize,
    diagnostics: Vec<String>,
    ops_executed: usize,
    clip_seq: usize,
    shade_seq: usize,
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

impl<'a, 'c> PageRenderer<'a, 'c> {
    fn new(
        doc: &'a Document,
        cff_fonts: &'c BTreeMap<ObjectId, CffFont<'c>>,
        box_x0: f64,
        box_y0: f64,
        width_pt: f64,
        height_pt: f64,
    ) -> Self {
        Self {
            doc,
            cff_fonts,
            width_pt,
            height_pt,
            box_x0,
            box_y0,
            body: String::with_capacity(4096),
            defs: String::new(),
            glyph_defs: BTreeMap::new(),
            glyph_seq: 0,
            diagnostics: Vec::new(),
            ops_executed: 0,
            clip_seq: 0,
            shade_seq: 0,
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
                    if let Some(name) = args.first().and_then(|o| o.as_name().ok()) {
                        self.draw_shading(resources, name);
                    } else {
                        self.note("グラデーション塗潰し (/Shading) は簡略表示されています");
                    }
                }
                _ => {}
            }
        }
    }

    fn draw_shading(&mut self, resources: Option<&Dictionary>, name: &[u8]) {
        let Some(res) = resources else {
            self.note("グラデーション塗潰し (/Shading) は簡略表示されています");
            return;
        };
        let Ok(shading_map) = res
            .get_deref(b"Shading", self.doc)
            .and_then(Object::as_dict)
        else {
            self.note("グラデーション塗潰し (/Shading) は簡略表示されています");
            return;
        };
        let Ok(shading_obj) = shading_map.get_deref(name, self.doc) else {
            self.note("グラデーション塗潰し (/Shading) は簡略表示されています");
            return;
        };
        let shading_dict = match shading_obj {
            Object::Dictionary(d) => d,
            Object::Stream(s) => &s.dict,
            _ => {
                self.note("グラデーション塗潰し (/Shading) は簡略表示されています");
                return;
            }
        };

        let shading_type = shading_dict
            .get_deref(b"ShadingType", self.doc)
            .and_then(Object::as_i64)
            .unwrap_or(0);
        if shading_type != 2 && shading_type != 3 {
            self.note("グラデーション塗潰し (/Shading) は簡略表示されています");
            return;
        }

        let Some(cs) = resolve_shading_color_space(self.doc, shading_dict) else {
            self.note("グラデーション塗潰し (/Shading) は簡略表示されています");
            return;
        };
        let Ok(coords_arr) = shading_dict
            .get_deref(b"Coords", self.doc)
            .and_then(Object::as_array)
        else {
            self.note("グラデーション塗潰し (/Shading) は簡略表示されています");
            return;
        };
        let Ok(func_obj) = shading_dict.get_deref(b"Function", self.doc) else {
            self.note("グラデーション塗潰し (/Shading) は簡略表示されています");
            return;
        };

        let (t0, t1) = shading_dict
            .get_deref(b"Domain", self.doc)
            .and_then(Object::as_array)
            .ok()
            .and_then(|arr| Some((obj_f64(arr.first()?)?, obj_f64(arr.get(1)?)?)))
            .filter(|(a, b)| (b - a).abs() > f64::EPSILON)
            .unwrap_or((0.0, 1.0));

        let Some(stops) = sample_shading_stops(self.doc, func_obj, &cs, t0, t1) else {
            self.note("グラデーション塗潰し (/Shading) は簡略表示されています");
            return;
        };
        if stops.is_empty() {
            self.note("グラデーション塗潰し (/Shading) は簡略表示されています");
            return;
        }

        self.shade_seq += 1;
        let gid = format!("sh{}", self.shade_seq);

        if shading_type == 2 {
            let (Some(x0), Some(y0), Some(x1), Some(y1)) = (
                coords_arr.first().and_then(obj_f64),
                coords_arr.get(1).and_then(obj_f64),
                coords_arr.get(2).and_then(obj_f64),
                coords_arr.get(3).and_then(obj_f64),
            ) else {
                self.note("グラデーション塗潰し (/Shading) は簡略表示されています");
                return;
            };
            let (sx0, sy0) = self.to_svg(x0, y0);
            let (sx1, sy1) = self.to_svg(x1, y1);
            let _ = write!(
                self.defs,
                r#"<linearGradient id="{gid}" gradientUnits="userSpaceOnUse" x1="{sx0:.2}" y1="{sy0:.2}" x2="{sx1:.2}" y2="{sy1:.2}">"#
            );
            for (offset, [r, g, b]) in &stops {
                let pct = (offset.clamp(0.0, 1.0) * 100.0 * 100.0).round() / 100.0;
                let _ = write!(
                    self.defs,
                    r#"<stop offset="{pct}%" stop-color="rgb({r},{g},{b})"/>"#
                );
            }
            let _ = writeln!(self.defs, "</linearGradient>");
        } else {
            let (Some(x0), Some(y0), Some(r0), Some(x1), Some(y1), Some(r1)) = (
                coords_arr.first().and_then(obj_f64),
                coords_arr.get(1).and_then(obj_f64),
                coords_arr.get(2).and_then(obj_f64),
                coords_arr.get(3).and_then(obj_f64),
                coords_arr.get(4).and_then(obj_f64),
                coords_arr.get(5).and_then(obj_f64),
            ) else {
                self.note("グラデーション塗潰し (/Shading) は簡略表示されています");
                return;
            };
            let scale = self.state.ctm.scale_mag();
            let (fx, fy) = self.to_svg(x0, y0);
            let (cx, cy) = self.to_svg(x1, y1);
            let fr = (r0.abs() * scale).max(0.0);
            let r = (r1.abs() * scale).max(0.01);
            let _ = write!(
                self.defs,
                r#"<radialGradient id="{gid}" gradientUnits="userSpaceOnUse" cx="{cx:.2}" cy="{cy:.2}" r="{r:.2}" fx="{fx:.2}" fy="{fy:.2}""#
            );
            if fr > 0.001 {
                let _ = write!(self.defs, r#" fr="{fr:.2}""#);
            }
            self.defs.push('>');
            for (offset, [r, g, b]) in &stops {
                let pct = (offset.clamp(0.0, 1.0) * 100.0 * 100.0).round() / 100.0;
                let _ = write!(
                    self.defs,
                    r#"<stop offset="{pct}%" stop-color="rgb({r},{g},{b})"/>"#
                );
            }
            let _ = writeln!(self.defs, "</radialGradient>");
        }

        let clip_attr = self
            .state
            .clip_id
            .as_deref()
            .map(|cid| format!(r#" clip-path="url(#{cid})""#))
            .unwrap_or_default();
        let opacity_attr = if (self.state.fill_alpha - 1.0).abs() > 0.005 {
            format!(r#" fill-opacity="{:.3}""#, self.state.fill_alpha)
        } else {
            String::new()
        };

        // Optional /Background fill behind the shading region (ISO 32000-1 §8.7.4.5.2)
        let bg_rgb = shading_dict
            .get_deref(b"Background", self.doc)
            .and_then(Object::as_array)
            .ok()
            .and_then(|arr| {
                let comps: Vec<f64> = arr.iter().filter_map(obj_f64).collect();
                cs.to_rgb(&comps)
            });

        // Paint either the transformed /BBox polygon or the full page rect (clipped by active clip_id)
        if let Ok(bbox_arr) = shading_dict
            .get_deref(b"BBox", self.doc)
            .and_then(Object::as_array)
            && let (Some(bx0), Some(by0), Some(bx1), Some(by1)) = (
                bbox_arr.first().and_then(obj_f64),
                bbox_arr.get(1).and_then(obj_f64),
                bbox_arr.get(2).and_then(obj_f64),
                bbox_arr.get(3).and_then(obj_f64),
            )
        {
            let (p0x, p0y) = self.to_svg(bx0, by0);
            let (p1x, p1y) = self.to_svg(bx1, by0);
            let (p2x, p2y) = self.to_svg(bx1, by1);
            let (p3x, p3y) = self.to_svg(bx0, by1);
            let d = format!(
                "M{p0x:.2},{p0y:.2} L{p1x:.2},{p1y:.2} L{p2x:.2},{p2y:.2} L{p3x:.2},{p3y:.2} Z"
            );
            if let Some([br, bg, bb]) = bg_rgb {
                let _ = writeln!(
                    self.body,
                    r#"<path d="{d}" fill="rgb({br},{bg},{bb})"{opacity_attr}{clip_attr}/>"#
                );
            }
            let _ = writeln!(
                self.body,
                r#"<path d="{d}" fill="url(#{gid})"{opacity_attr}{clip_attr}/>"#
            );
        } else {
            if let Some([br, bg, bb]) = bg_rgb {
                let _ = writeln!(
                    self.body,
                    r#"<rect x="0" y="0" width="{:.2}" height="{:.2}" fill="rgb({br},{bg},{bb})"{opacity_attr}{clip_attr}/>"#,
                    self.width_pt, self.height_pt
                );
            }
            let _ = writeln!(
                self.body,
                r#"<rect x="0" y="0" width="{:.2}" height="{:.2}" fill="url(#{gid})"{opacity_attr}{clip_attr}/>"#,
                self.width_pt, self.height_pt
            );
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
        let font = fonts.get(&self.state.font_key);
        if let Some(f) = font
            && let Some(cff_id) = f.cff_obj_id
            && self.cff_fonts.contains_key(&cff_id)
        {
            let h_scale = self.state.horiz_scale / 100.0;
            let font_sz = self.state.font_size;
            for item in items {
                match item {
                    Object::String(bytes, _) => {
                        self.draw_cff_text_run(bytes, f, cff_id);
                    }
                    Object::Integer(n) => {
                        let shift = -(*n as f64) / 1000.0 * font_sz;
                        if f.is_vertical {
                            self.text_mat =
                                self.text_mat.mul(Mat([1.0, 0.0, 0.0, 1.0, 0.0, shift]));
                        } else {
                            self.text_mat =
                                self.text_mat
                                    .mul(Mat([1.0, 0.0, 0.0, 1.0, shift * h_scale, 0.0]));
                        }
                    }
                    Object::Real(n) => {
                        let shift = -(*n) / 1000.0 * font_sz;
                        if f.is_vertical {
                            self.text_mat =
                                self.text_mat.mul(Mat([1.0, 0.0, 0.0, 1.0, 0.0, shift]));
                        } else {
                            self.text_mat =
                                self.text_mat
                                    .mul(Mat([1.0, 0.0, 0.0, 1.0, shift * h_scale, 0.0]));
                        }
                    }
                    _ => {}
                }
            }
            return;
        }

        let mut combined = String::new();
        let mut start_tm = self.text_mat;
        let h_scale = self.state.horiz_scale / 100.0;
        let font_sz = self.state.font_size.abs().max(1e-3);
        let is_vert = font.is_some_and(|f| f.is_vertical);

        for item in items {
            match item {
                Object::String(bytes, _) => {
                    let text = decode_pdf_run(bytes, font);
                    let adv =
                        estimate_text_advance(&text, font_sz, h_scale, self.state.char_spacing);
                    combined.push_str(&text);
                    if is_vert {
                        self.text_mat = self.text_mat.mul(Mat([1.0, 0.0, 0.0, 1.0, 0.0, -adv]));
                    } else {
                        self.text_mat = self.text_mat.mul(Mat([1.0, 0.0, 0.0, 1.0, adv, 0.0]));
                    }
                }
                Object::Integer(n) => {
                    let shift = -(*n as f64) / 1000.0 * font_sz;
                    if *n < -220 {
                        if !combined.is_empty() {
                            self.emit_svg_text(&combined, start_tm, font);
                            combined.clear();
                        }
                        self.text_mat = if is_vert {
                            self.text_mat.mul(Mat([1.0, 0.0, 0.0, 1.0, 0.0, shift]))
                        } else {
                            self.text_mat
                                .mul(Mat([1.0, 0.0, 0.0, 1.0, shift * h_scale, 0.0]))
                        };
                        start_tm = self.text_mat;
                    } else {
                        self.text_mat = if is_vert {
                            self.text_mat.mul(Mat([1.0, 0.0, 0.0, 1.0, 0.0, shift]))
                        } else {
                            self.text_mat
                                .mul(Mat([1.0, 0.0, 0.0, 1.0, shift * h_scale, 0.0]))
                        };
                    }
                }
                Object::Real(n) => {
                    let shift = -(*n) / 1000.0 * font_sz;
                    if *n < -220.0 {
                        if !combined.is_empty() {
                            self.emit_svg_text(&combined, start_tm, font);
                            combined.clear();
                        }
                        self.text_mat = if is_vert {
                            self.text_mat.mul(Mat([1.0, 0.0, 0.0, 1.0, 0.0, shift]))
                        } else {
                            self.text_mat
                                .mul(Mat([1.0, 0.0, 0.0, 1.0, shift * h_scale, 0.0]))
                        };
                        start_tm = self.text_mat;
                    } else {
                        self.text_mat = if is_vert {
                            self.text_mat.mul(Mat([1.0, 0.0, 0.0, 1.0, 0.0, shift]))
                        } else {
                            self.text_mat
                                .mul(Mat([1.0, 0.0, 0.0, 1.0, shift * h_scale, 0.0]))
                        };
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
        if let Some(f) = font
            && let Some(cff_id) = f.cff_obj_id
            && self.cff_fonts.contains_key(&cff_id)
        {
            self.draw_cff_text_run(bytes, f, cff_id);
            return;
        }
        let text = decode_pdf_run(bytes, font);
        if text.is_empty() {
            return;
        }
        let start_tm = self.text_mat;
        let h_scale = self.state.horiz_scale / 100.0;
        let adv = estimate_text_advance(
            &text,
            self.state.font_size.abs().max(1e-3),
            h_scale,
            self.state.char_spacing,
        );
        self.emit_svg_text(&text, start_tm, font);
        if font.is_some_and(|f| f.is_vertical) {
            self.text_mat = self.text_mat.mul(Mat([1.0, 0.0, 0.0, 1.0, 0.0, -adv]));
        } else {
            self.text_mat = self.text_mat.mul(Mat([1.0, 0.0, 0.0, 1.0, adv, 0.0]));
        }
    }

    fn draw_cff_text_run(&mut self, bytes: &[u8], font: &FontInfo<'a>, cff_id: ObjectId) {
        let Some(cff) = self.cff_fonts.get(&cff_id) else {
            return;
        };
        let h_scale = self.state.horiz_scale / 100.0;
        let font_sz = self.state.font_size;
        let use_two_byte = font.is_cid || cff.is_cid();
        let codes: Vec<u16> = if use_two_byte && bytes.len() >= 2 && bytes.len().is_multiple_of(2) {
            bytes
                .as_chunks::<2>()
                .0
                .iter()
                .map(|&c| u16::from_be_bytes(c))
                .collect()
        } else {
            bytes.iter().map(|&b| u16::from(b)).collect()
        };

        let [r, g, b] = self.state.fill_rgb;
        let opacity_attr = if self.state.fill_alpha < 0.999 {
            format!(r#" fill-opacity="{:.3}""#, self.state.fill_alpha)
        } else {
            String::new()
        };
        let clip_attr = match &self.state.clip_id {
            Some(cid) => format!(r#" clip-path="url(#{cid})""#),
            None => String::new(),
        };

        for code in codes {
            if self.body.len() >= MAX_SVG_BYTES {
                break;
            }
            let gid = cff.resolve_gid(code, font.is_identity_cid);
            let mut cff_width: Option<f64> = None;
            let glyph_ref = if let Some(gid) = gid {
                if let Some(existing_id) = self.glyph_defs.get(&(cff_id, gid)) {
                    Some(existing_id.clone())
                } else if let Some(glyph) = cff.render_gid(gid) {
                    cff_width = glyph.width;
                    if glyph.path_d.is_empty() {
                        self.glyph_defs.insert((cff_id, gid), String::new());
                        Some(String::new())
                    } else {
                        let id = format!("g{}", self.glyph_seq);
                        self.glyph_seq += 1;
                        let _ = writeln!(
                            self.defs,
                            r#"<path id="{id}" d="{}"/>"#,
                            glyph.path_d.trim()
                        );
                        self.glyph_defs.insert((cff_id, gid), id.clone());
                        Some(id)
                    }
                } else {
                    None
                }
            } else {
                None
            };

            let (ox, oy, dx, dy) = if font.is_vertical {
                let (w1, vx, vy) = font.vert_metrics(code, cff_width);
                let adv_y = w1 * 0.001 * font_sz
                    + self.state.char_spacing
                    + if code == 32 {
                        self.state.word_spacing
                    } else {
                        0.0
                    };
                (-vx, -vy, 0.0, adv_y)
            } else {
                let w0 = font.horiz_width(code, cff_width);
                let adv_x = (w0 * 0.001 * font_sz
                    + self.state.char_spacing
                    + if code == 32 {
                        self.state.word_spacing
                    } else {
                        0.0
                    })
                    * h_scale;
                (0.0, 0.0, adv_x, 0.0)
            };

            if self.state.render_mode != 3
                && let Some(ref gid_name) = glyph_ref
                && !gid_name.is_empty()
            {
                let trm = self.state.ctm.mul(self.text_mat);
                let [a, b_m, c, d, e, f] = trm.0;
                let sx_s = 0.001 * font_sz * h_scale;
                let sy_s = 0.001 * font_sz;
                let ox_s = ox * sx_s;
                let oy_s = oy * sy_s + self.state.text_rise;
                let px0 = a * ox_s + c * oy_s + e;
                let py0 = b_m * ox_s + d * oy_s + f;

                let ma = a * sx_s;
                let mb = -b_m * sx_s;
                let mc = c * sy_s;
                let md = -d * sy_s;
                let me = px0 - self.box_x0;
                let mf = self.height_pt - (py0 - self.box_y0);

                let _ = writeln!(
                    self.body,
                    r##"<use href="#{gid_name}" transform="matrix({ma:.5} {mb:.5} {mc:.5} {md:.5} {me:.2} {mf:.2})" fill="rgb({r},{g},{b})"{opacity_attr}{clip_attr}/>"##
                );
            }

            self.text_mat = self.text_mat.mul(Mat([1.0, 0.0, 0.0, 1.0, dx, dy]));
        }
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

        let clip_attr = match &self.state.clip_id {
            Some(cid) => format!(r#" clip-path="url(#{cid})""#),
            None => String::new(),
        };

        let filters = stream.filters().unwrap_or_default();
        if filters.iter().any(|f| f == b"DCTDecode") {
            if stream.content.len() <= MAX_IMAGE_BYTES {
                let href = format!("data:image/jpeg;base64,{}", encode_base64(&stream.content));
                let _ = writeln!(
                    self.body,
                    r#"<image x="{rx:.2}" y="{ry:.2}" width="{rw:.2}" height="{rh:.2}" preserveAspectRatio="none" href="{href}"{clip_attr}/>"#
                );
                return;
            }
        } else if let Some(rendered) =
            raster_stream_to_image(self.doc, stream, &filters, self.state.fill_rgb)
        {
            match rendered {
                ImageRender::SolidRgb([r, g, b]) => {
                    let _ = writeln!(
                        self.body,
                        r#"<rect x="{rx:.2}" y="{ry:.2}" width="{rw:.2}" height="{rh:.2}" fill="rgb({r},{g},{b})"{clip_attr}/>"#
                    );
                }
                ImageRender::DataUri(href) => {
                    let _ = writeln!(
                        self.body,
                        r#"<image x="{rx:.2}" y="{ry:.2}" width="{rw:.2}" height="{rh:.2}" preserveAspectRatio="none" href="{href}"{clip_attr}/>"#
                    );
                }
            }
            return;
        }

        self.note("一部画像形式（JPX/JBIG2/特殊色空間等）はプレースホルダ表示となります");
        let _ = writeln!(
            self.body,
            r##"<rect x="{rx:.2}" y="{ry:.2}" width="{rw:.2}" height="{rh:.2}" fill="#f1f5f9" stroke="#cbd5e1" stroke-width="0.75"/>"##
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

/// Render up to `max_pages` (capped at 64) of a loaded `lopdf::Document` to standalone SVGs.
pub(crate) fn render_document_pages_svg(doc: &Document, max_pages: usize) -> Vec<PdfRenderedPage> {
    let cap = max_pages.clamp(1, MAX_RENDER_PAGES);
    let pages: Vec<(u32, ObjectId)> = doc.get_pages().into_iter().take(cap).collect();
    let page_fonts: Vec<BTreeMap<Vec<u8>, FontInfo<'_>>> = pages
        .iter()
        .map(|&(_, page_id)| build_font_map_for_page(doc, page_id))
        .collect();
    let cff_buffers = load_cff_buffers(doc, &page_fonts);
    let cff_fonts = parse_cff_fonts(&cff_buffers);

    let mut out = Vec::with_capacity(pages.len());
    for ((page_num, page_id), fonts) in pages.into_iter().zip(page_fonts.iter()) {
        if let Some(rendered) = render_page_with_cache(doc, page_num, page_id, fonts, &cff_fonts) {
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
    let fonts = build_font_map_for_page(doc, page_id);
    let font_list = [fonts];
    let cff_buffers = load_cff_buffers(doc, &font_list);
    let cff_fonts = parse_cff_fonts(&cff_buffers);
    render_page_with_cache(doc, page_num, page_id, &font_list[0], &cff_fonts)
}

fn render_page_with_cache<'a, 'c>(
    doc: &'a Document,
    page_num: u32,
    page_id: ObjectId,
    fonts: &BTreeMap<Vec<u8>, FontInfo<'a>>,
    cff_fonts: &'c BTreeMap<ObjectId, CffFont<'c>>,
) -> Option<PdfRenderedPage> {
    let (x0, y0, x1, y1) = page_media_box(doc, page_id).unwrap_or((0.0, 0.0, 595.28, 841.89));
    let w = (x1 - x0).abs().clamp(36.0, 4096.0);
    let h = (y1 - y0).abs().clamp(36.0, 4096.0);
    let content_bytes = doc
        .get_page_content_with_limit(page_id, MAX_PAGE_CONTENT_BYTES)
        .unwrap_or_default();
    let (res_dict, res_ids) = doc
        .get_page_resources(page_id)
        .unwrap_or((None, Vec::new()));
    let res_dict = res_dict.or_else(|| {
        res_ids
            .into_iter()
            .find_map(|id| doc.get_dictionary(id).ok())
    });

    let mut renderer = PageRenderer::new(doc, cff_fonts, x0.min(x1), y0.min(y1), w, h);
    renderer.run_stream(&content_bytes, res_dict, fonts, 0);
    renderer.render_page_annotations(page_id);
    Some(renderer.finish(page_num))
}

impl<'a> PageRenderer<'a, '_> {
    fn render_page_annotations(&mut self, page_id: ObjectId) {
        let Ok(page_dict) = self.doc.get_dictionary(page_id) else {
            return;
        };
        let Ok(annots) = page_dict
            .get_deref(b"Annots", self.doc)
            .and_then(Object::as_array)
        else {
            return;
        };
        for annot_ref in annots.iter().take(64) {
            let Ok(annot_dict) = self
                .doc
                .dereference(annot_ref)
                .and_then(|(_, o)| o.as_dict())
            else {
                continue;
            };
            // Skip Hidden (bit 2) or NoView (bit 6) annotations.
            let flags = annot_dict.get(b"F").and_then(Object::as_i64).unwrap_or(0);
            if (flags & 0x02) != 0 || (flags & 0x20) != 0 {
                continue;
            }
            let Ok(rect_arr) = annot_dict
                .get_deref(b"Rect", self.doc)
                .and_then(Object::as_array)
            else {
                continue;
            };
            if rect_arr.len() != 4 {
                continue;
            }
            let (Some(rx0), Some(ry0), Some(rx1), Some(ry1)) = (
                obj_f64(&rect_arr[0]),
                obj_f64(&rect_arr[1]),
                obj_f64(&rect_arr[2]),
                obj_f64(&rect_arr[3]),
            ) else {
                continue;
            };
            let rect_w = (rx1 - rx0).abs();
            let rect_h = (ry1 - ry0).abs();
            if rect_w < 1.0 || rect_h < 1.0 {
                continue;
            }

            let Ok(ap_dict) = annot_dict
                .get_deref(b"AP", self.doc)
                .and_then(Object::as_dict)
            else {
                continue;
            };
            let Ok(normal_ap) = ap_dict.get_deref(b"N", self.doc) else {
                continue;
            };
            let ap_stream = match normal_ap {
                Object::Stream(s) => s,
                Object::Dictionary(sub) => {
                    let state_name = annot_dict
                        .get_deref(b"AS", self.doc)
                        .and_then(Object::as_name)
                        .ok();
                    let Some(name) = state_name else {
                        continue;
                    };
                    let Ok(s) = sub.get_deref(name, self.doc).and_then(Object::as_stream) else {
                        continue;
                    };
                    s
                }
                _ => continue,
            };

            let (bx0, by0, bx1, by1) = ap_stream
                .dict
                .get_deref(b"BBox", self.doc)
                .and_then(Object::as_array)
                .ok()
                .filter(|a| a.len() == 4)
                .and_then(|a| {
                    Some((
                        obj_f64(&a[0])?,
                        obj_f64(&a[1])?,
                        obj_f64(&a[2])?,
                        obj_f64(&a[3])?,
                    ))
                })
                .unwrap_or((0.0, 0.0, rect_w, rect_h));
            let bw = (bx1 - bx0).abs().max(1e-4);
            let bh = (by1 - by0).abs().max(1e-4);
            let sx = rect_w / bw;
            let sy = rect_h / bh;
            let x_min = rx0.min(rx1);
            let y_min = ry0.min(ry1);

            let saved = self.state.clone();
            self.state = GraphicsState::default();
            self.state.ctm = Mat([
                sx,
                0.0,
                0.0,
                sy,
                x_min - bx0.min(bx1) * sx,
                y_min - by0.min(by1) * sy,
            ]);
            if let Ok(mat_arr) = ap_stream
                .dict
                .get_deref(b"Matrix", self.doc)
                .and_then(Object::as_array)
                && let Some(m) = operands_mat(mat_arr)
            {
                self.state.ctm = self.state.ctm.mul(m);
            }
            let ap_res = ap_stream
                .dict
                .get_deref(b"Resources", self.doc)
                .and_then(Object::as_dict)
                .ok();
            let ap_fonts = build_font_map(self.doc, ap_res);
            if let Ok(bytes) = ap_stream.decompressed_content_with_limit(MAX_PAGE_CONTENT_BYTES) {
                self.run_stream(&bytes, ap_res, &ap_fonts, 1);
            }
            self.state = saved;
        }
    }
}

fn load_cff_buffers(
    doc: &Document,
    page_fonts: &[BTreeMap<Vec<u8>, FontInfo<'_>>],
) -> BTreeMap<ObjectId, Vec<u8>> {
    let mut buffers = BTreeMap::new();
    for map in page_fonts {
        for fi in map.values() {
            if let Some(id) = fi.cff_obj_id
                && !buffers.contains_key(&id)
                && let Ok(Object::Stream(s)) = doc.get_object(id)
                && let Ok(bytes) = s.decompressed_content_with_limit(MAX_CFF_BYTES)
            {
                buffers.insert(id, bytes);
            }
        }
    }
    buffers
}

fn parse_cff_fonts<'c>(
    buffers: &'c BTreeMap<ObjectId, Vec<u8>>,
) -> BTreeMap<ObjectId, CffFont<'c>> {
    let mut fonts = BTreeMap::new();
    for (&id, bytes) in buffers {
        if let Some(cff) = CffFont::parse(bytes) {
            fonts.insert(id, cff);
        }
    }
    fonts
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
    let enc_name = dict
        .get_deref(b"Encoding", doc)
        .and_then(Object::as_name)
        .map(|b| String::from_utf8_lossy(b).into_owned())
        .unwrap_or_default();
    let is_vertical =
        enc_name.ends_with("-V") || base.ends_with("-v") || base.ends_with("-identity-v");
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
    let decoder = FontTextDecoder::from_font_dict(doc, dict, MAX_PAGE_CONTENT_BYTES);

    let mut is_identity_cid = false;
    let mut default_w0 = 1000.0;
    let mut w0 = BTreeMap::new();
    let mut default_vy = 880.0;
    let mut default_w1 = -1000.0;
    let mut w2 = BTreeMap::new();

    let cff_obj_id = if is_cid
        && let Ok(Object::Array(desc_arr)) = dict.get_deref(b"DescendantFonts", doc)
        && let Some(first) = desc_arr.first()
        && let Ok(desc_id) = first.as_reference()
        && let Ok(desc_dict) = doc.get_dictionary(desc_id)
    {
        if let Ok(csi) = desc_dict
            .get_deref(b"CIDSystemInfo", doc)
            .and_then(Object::as_dict)
            && let Ok(ord) = csi.get_deref(b"Ordering", doc).and_then(Object::as_str)
            && ord.eq_ignore_ascii_case(b"Identity")
        {
            is_identity_cid = true;
        }
        if let Ok(dw) = desc_dict.get_deref(b"DW", doc)
            && let Some(v) = obj_f64(dw)
        {
            default_w0 = v;
        }
        if let Ok(Object::Array(w_arr)) = desc_dict.get_deref(b"W", doc) {
            parse_cid_widths(doc, w_arr, &mut w0);
        }
        if let Ok(Object::Array(dw2_arr)) = desc_dict.get_deref(b"DW2", doc)
            && dw2_arr.len() >= 2
            && let (Some(vy), Some(w1)) = (obj_f64(&dw2_arr[0]), obj_f64(&dw2_arr[1]))
        {
            default_vy = vy;
            default_w1 = w1;
        }
        if let Ok(Object::Array(w2_arr)) = desc_dict.get_deref(b"W2", doc) {
            parse_cid_widths_v(doc, w2_arr, &mut w2);
        }
        resolve_font_file3_cff(doc, desc_dict)
    } else {
        resolve_font_file3_cff(doc, dict)
    };

    FontInfo {
        decoder,
        css_family,
        bold,
        italic,
        is_cid,
        is_vertical,
        is_identity_cid,
        cff_obj_id,
        default_w0,
        w0,
        default_vy,
        default_w1,
        w2,
    }
}

fn resolve_font_file3_cff(doc: &Document, font_dict: &Dictionary) -> Option<ObjectId> {
    let fd = font_dict
        .get_deref(b"FontDescriptor", doc)
        .and_then(Object::as_dict)
        .ok()?;
    let ff3_id = fd.get(b"FontFile3").and_then(Object::as_reference).ok()?;
    let stream = doc.get_object(ff3_id).and_then(Object::as_stream).ok()?;
    let sub = stream
        .dict
        .get_deref(b"Subtype", doc)
        .and_then(Object::as_name)
        .ok()?;
    if sub == b"CIDFontType0C" || sub == b"Type1C" {
        Some(ff3_id)
    } else {
        None
    }
}

fn parse_cid_widths(doc: &Document, arr: &[Object], out: &mut BTreeMap<u16, f64>) {
    let mut i = 0usize;
    while i + 1 < arr.len() && out.len() < 16_384 {
        let Some(first) = obj_f64(&arr[i]).map(|v| v as i64) else {
            i += 1;
            continue;
        };
        let second = match &arr[i + 1] {
            Object::Reference(id) => doc.get_object(*id).ok(),
            other => Some(other),
        };
        match second {
            Some(Object::Array(widths)) => {
                for (offset, w_obj) in widths.iter().enumerate() {
                    if let Some(w) = obj_f64(w_obj)
                        && let Ok(cid) = u16::try_from(first + offset as i64)
                    {
                        out.insert(cid, w);
                    }
                }
                i += 2;
            }
            Some(last_obj) => {
                if let (Some(last), Some(w)) = (
                    obj_f64(last_obj).map(|v| v as i64),
                    arr.get(i + 2).and_then(obj_f64),
                ) {
                    let count = (last - first + 1).clamp(0, 4096);
                    for offset in 0..count {
                        if let Ok(cid) = u16::try_from(first + offset) {
                            out.insert(cid, w);
                        }
                    }
                }
                i += 3;
            }
            None => {
                i += 2;
            }
        }
    }
}

fn parse_cid_widths_v(doc: &Document, arr: &[Object], out: &mut BTreeMap<u16, (f64, f64, f64)>) {
    let mut i = 0usize;
    while i + 1 < arr.len() && out.len() < 16_384 {
        let Some(first) = obj_f64(&arr[i]).map(|v| v as i64) else {
            i += 1;
            continue;
        };
        let second = match &arr[i + 1] {
            Object::Reference(id) => doc.get_object(*id).ok(),
            other => Some(other),
        };
        match second {
            Some(Object::Array(vals)) => {
                for (idx, chunk) in vals.as_chunks::<3>().0.iter().enumerate() {
                    if let (Some(w1), Some(vx), Some(vy)) =
                        (obj_f64(&chunk[0]), obj_f64(&chunk[1]), obj_f64(&chunk[2]))
                        && let Ok(cid) = u16::try_from(first + idx as i64)
                    {
                        out.insert(cid, (w1, vx, vy));
                    }
                }
                i += 2;
            }
            Some(last_obj) => {
                if let (Some(last), Some(w1), Some(vx), Some(vy)) = (
                    obj_f64(last_obj).map(|v| v as i64),
                    arr.get(i + 2).and_then(obj_f64),
                    arr.get(i + 3).and_then(obj_f64),
                    arr.get(i + 4).and_then(obj_f64),
                ) {
                    let count = (last - first + 1).clamp(0, 4096);
                    for offset in 0..count {
                        if let Ok(cid) = u16::try_from(first + offset) {
                            out.insert(cid, (w1, vx, vy));
                        }
                    }
                }
                i += 5;
            }
            None => {
                i += 2;
            }
        }
    }
}

fn decode_pdf_run(bytes: &[u8], font: Option<&FontInfo<'_>>) -> String {
    if let Some(f) = font {
        let decoded = f.decoder.decode_to_string(bytes);
        if !decoded.is_empty() {
            return strip_control_chars(&decoded);
        }
        if f.is_cid {
            return String::new();
        }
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
// PDF Shading ColorSpace & Function evaluator (ISO 32000-1 §7.10, §8.7.4)
// ---------------------------------------------------------------------------

const MAX_SHADING_FUNC_DEPTH: usize = 4;
const MAX_SAMPLED_FUNC_BYTES: usize = 256 * 1024;
const MAX_SHADING_STOPS: usize = 64;

enum ShadingColorSpace {
    Gray,
    Rgb,
    Cmyk,
}

impl ShadingColorSpace {
    fn to_rgb(&self, comps: &[f64]) -> Option<[u8; 3]> {
        match self {
            Self::Gray => {
                let g = unit_to_u8(*comps.first()?);
                Some([g, g, g])
            }
            Self::Rgb => Some([
                unit_to_u8(*comps.first()?),
                unit_to_u8(*comps.get(1)?),
                unit_to_u8(*comps.get(2)?),
            ]),
            Self::Cmyk => {
                let c = comps.first()?.clamp(0.0, 1.0);
                let m = comps.get(1)?.clamp(0.0, 1.0);
                let y = comps.get(2)?.clamp(0.0, 1.0);
                let k = comps.get(3)?.clamp(0.0, 1.0);
                Some([
                    unit_to_u8((1.0 - c) * (1.0 - k)),
                    unit_to_u8((1.0 - m) * (1.0 - k)),
                    unit_to_u8((1.0 - y) * (1.0 - k)),
                ])
            }
        }
    }
}

fn resolve_base_color_space(doc: &Document, cs_obj: &Object) -> Option<ShadingColorSpace> {
    let cs_obj = match cs_obj {
        Object::Reference(id) => doc.get_object(*id).ok()?,
        other => other,
    };
    match cs_obj {
        Object::Name(n) => match n.as_slice() {
            b"DeviceGray" | b"G" => Some(ShadingColorSpace::Gray),
            b"DeviceRGB" | b"RGB" => Some(ShadingColorSpace::Rgb),
            b"DeviceCMYK" | b"CMYK" => Some(ShadingColorSpace::Cmyk),
            _ => None,
        },
        Object::Array(arr) => {
            let tag = arr.first().and_then(|o| o.as_name().ok())?;
            match tag {
                b"ICCBased" => {
                    let prof = arr
                        .get(1)
                        .and_then(|o| match o {
                            Object::Reference(id) => doc.get_object(*id).ok(),
                            other => Some(other),
                        })
                        .and_then(|o| o.as_stream().ok())?;
                    match prof.dict.get(b"N").and_then(Object::as_i64).ok()? {
                        1 => Some(ShadingColorSpace::Gray),
                        3 => Some(ShadingColorSpace::Rgb),
                        4 => Some(ShadingColorSpace::Cmyk),
                        _ => None,
                    }
                }
                b"CalGray" | b"Separation" => Some(ShadingColorSpace::Gray),
                b"CalRGB" => Some(ShadingColorSpace::Rgb),
                _ => None,
            }
        }
        _ => None,
    }
}

fn resolve_shading_color_space(doc: &Document, dict: &Dictionary) -> Option<ShadingColorSpace> {
    let cs_obj = dict.get_deref(b"ColorSpace", doc).ok()?;
    resolve_base_color_space(doc, cs_obj)
}

fn sample_shading_stops(
    doc: &Document,
    func_obj: &Object,
    cs: &ShadingColorSpace,
    t0: f64,
    t1: f64,
) -> Option<Vec<(f64, [u8; 3])>> {
    // Collect candidate parameter values in [0.0, 1.0] (mapped to [t0, t1]).
    let mut u_points: Vec<f64> = Vec::new();
    let is_simple_linear = is_linear_type2_function(doc, func_obj);
    if is_simple_linear {
        u_points.push(0.0);
        u_points.push(1.0);
    } else {
        let steps = 16usize;
        for i in 0..=steps {
            u_points.push(i as f64 / steps as f64);
        }
        // Include exact stitching boundaries from FunctionType 3 if present
        collect_stitching_bounds(doc, func_obj, t0, t1, &mut u_points);
    }

    u_points.sort_by(|a, b| a.total_cmp(b));
    let mut deduped: Vec<f64> = Vec::with_capacity(u_points.len());
    for u in u_points {
        let clamped = u.clamp(0.0, 1.0);
        if deduped
            .last()
            .is_none_or(|&prev| (clamped - prev).abs() > 1e-4)
        {
            deduped.push(clamped);
            if deduped.len() >= MAX_SHADING_STOPS {
                break;
            }
        }
    }
    if deduped.last().is_none_or(|&v| v < 0.9999) {
        deduped.push(1.0);
    }

    let mut stops = Vec::with_capacity(deduped.len());
    for u in deduped {
        let t = t0 + u * (t1 - t0);
        let comps = eval_shading_function_obj(doc, func_obj, t, 0)?;
        let rgb = cs.to_rgb(&comps)?;
        stops.push((u, rgb));
    }
    Some(stops)
}

fn is_linear_type2_function(doc: &Document, func_obj: &Object) -> bool {
    let resolved = match func_obj {
        Object::Reference(id) => match doc.get_object(*id) {
            Ok(o) => o,
            Err(_) => return false,
        },
        other => other,
    };
    let dict = match resolved {
        Object::Dictionary(d) => d,
        Object::Stream(s) => &s.dict,
        _ => return false,
    };
    let ftype = dict
        .get_deref(b"FunctionType", doc)
        .and_then(Object::as_i64)
        .unwrap_or(-1);
    let n = dict.get_deref(b"N", doc).ok().and_then(obj_f64);
    ftype == 2 && n.is_some_and(|exp| (exp - 1.0).abs() < 1e-6)
}

fn collect_stitching_bounds(
    doc: &Document,
    func_obj: &Object,
    t0: f64,
    t1: f64,
    out: &mut Vec<f64>,
) {
    let resolved = match func_obj {
        Object::Reference(id) => match doc.get_object(*id) {
            Ok(o) => o,
            Err(_) => return,
        },
        other => other,
    };
    let dict = match resolved {
        Object::Dictionary(d) => d,
        Object::Stream(s) => &s.dict,
        _ => return,
    };
    if dict
        .get_deref(b"FunctionType", doc)
        .and_then(Object::as_i64)
        .unwrap_or(-1)
        != 3
    {
        return;
    }
    let Ok(bounds) = dict.get_deref(b"Bounds", doc).and_then(Object::as_array) else {
        return;
    };
    let span = t1 - t0;
    if span.abs() <= f64::EPSILON {
        return;
    }
    for b in bounds.iter().take(32) {
        if let Some(bv) = obj_f64(b) {
            let u = (bv - t0) / span;
            if (0.0..=1.0).contains(&u) {
                out.push(u);
            }
        }
    }
}

fn eval_shading_function_obj(
    doc: &Document,
    func_obj: &Object,
    x: f64,
    depth: usize,
) -> Option<Vec<f64>> {
    if depth > MAX_SHADING_FUNC_DEPTH || !x.is_finite() {
        return None;
    }
    let resolved = match func_obj {
        Object::Reference(id) => doc.get_object(*id).ok()?,
        other => other,
    };
    match resolved {
        Object::Array(funcs) => {
            if funcs.is_empty() || funcs.len() > 8 {
                return None;
            }
            let mut out = Vec::with_capacity(funcs.len());
            for f in funcs {
                let vals = eval_shading_function_obj(doc, f, x, depth + 1)?;
                out.extend_from_slice(&vals);
            }
            Some(out)
        }
        Object::Dictionary(dict) => eval_pdf_function_dict(doc, dict, None, x, depth),
        Object::Stream(stream) => eval_pdf_function_dict(doc, &stream.dict, Some(stream), x, depth),
        _ => None,
    }
}

fn eval_pdf_function_dict(
    doc: &Document,
    dict: &Dictionary,
    stream: Option<&Stream>,
    x: f64,
    depth: usize,
) -> Option<Vec<f64>> {
    let ftype = dict
        .get_deref(b"FunctionType", doc)
        .and_then(Object::as_i64)
        .ok()?;
    let (dom0, dom1) = dict
        .get_deref(b"Domain", doc)
        .and_then(Object::as_array)
        .ok()
        .and_then(|arr| Some((obj_f64(arr.first()?)?, obj_f64(arr.get(1)?)?)))
        .unwrap_or((0.0, 1.0));
    let x_clamped = x.clamp(dom0.min(dom1), dom0.max(dom1));

    let raw_out = match ftype {
        // FunctionType 0: Sampled 1D function (ISO 32000-1 §7.10.2)
        0 => {
            let s = stream?;
            let size = dict
                .get_deref(b"Size", doc)
                .and_then(Object::as_array)
                .ok()
                .and_then(|arr| arr.first().and_then(|o| o.as_i64().ok()))
                .filter(|&n| (2..=4096).contains(&n))? as usize;
            let bps = dict
                .get_deref(b"BitsPerSample", doc)
                .and_then(Object::as_i64)
                .ok()?;
            if bps != 8 && bps != 16 {
                return None;
            }
            let range_arr = dict
                .get_deref(b"Range", doc)
                .and_then(Object::as_array)
                .ok()?;
            let range_vals: Vec<f64> = range_arr.iter().filter_map(obj_f64).collect();
            if range_vals.len() < 2 || !range_vals.len().is_multiple_of(2) {
                return None;
            }
            let channels = range_vals.len() / 2;
            let (enc0, enc1) = dict
                .get_deref(b"Encode", doc)
                .and_then(Object::as_array)
                .ok()
                .and_then(|arr| Some((obj_f64(arr.first()?)?, obj_f64(arr.get(1)?)?)))
                .unwrap_or((0.0, (size - 1) as f64));
            let decode_vals: Vec<f64> = dict
                .get_deref(b"Decode", doc)
                .and_then(Object::as_array)
                .ok()
                .map(|arr| arr.iter().filter_map(obj_f64).collect())
                .filter(|v: &Vec<f64>| v.len() == range_vals.len())
                .unwrap_or_else(|| range_vals.clone());

            let data = s
                .decompressed_content_with_limit(MAX_SAMPLED_FUNC_BYTES)
                .ok()?;
            let bytes_per_sample = (bps / 8) as usize;
            let needed = size.checked_mul(channels)?.checked_mul(bytes_per_sample)?;
            if data.len() < needed {
                return None;
            }
            let denom = if (dom1 - dom0).abs() > f64::EPSILON {
                dom1 - dom0
            } else {
                1.0
            };
            let e =
                (enc0 + ((x_clamped - dom0) / denom) * (enc1 - enc0)).clamp(0.0, (size - 1) as f64);
            let idx0 = (e.floor() as usize).min(size - 1);
            let idx1 = (e.ceil() as usize).min(size - 1);
            let frac = e - idx0 as f64;
            let max_sample = if bps == 8 { 255.0 } else { 65_535.0 };

            let read_sample = |idx: usize, ch: usize| -> f64 {
                let offset = (idx * channels + ch) * bytes_per_sample;
                let raw_val = if bps == 8 {
                    f64::from(data[offset])
                } else {
                    f64::from(u16::from_be_bytes([data[offset], data[offset + 1]]))
                };
                let d0 = decode_vals[ch * 2];
                let d1 = decode_vals[ch * 2 + 1];
                d0 + (raw_val / max_sample) * (d1 - d0)
            };

            let mut out = Vec::with_capacity(channels);
            for ch in 0..channels {
                let v0 = read_sample(idx0, ch);
                let v1 = read_sample(idx1, ch);
                out.push(v0 + frac * (v1 - v0));
            }
            out
        }
        // FunctionType 2: Exponential Interpolation (ISO 32000-1 §7.10.3)
        2 => {
            let n = dict.get_deref(b"N", doc).ok().and_then(obj_f64)?;
            let c0: Vec<f64> = dict
                .get_deref(b"C0", doc)
                .and_then(Object::as_array)
                .ok()
                .map(|arr| arr.iter().filter_map(obj_f64).collect())
                .filter(|v: &Vec<f64>| !v.is_empty())
                .unwrap_or_else(|| vec![0.0]);
            let c1: Vec<f64> = dict
                .get_deref(b"C1", doc)
                .and_then(Object::as_array)
                .ok()
                .map(|arr| arr.iter().filter_map(obj_f64).collect())
                .filter(|v: &Vec<f64>| v.len() == c0.len())
                .unwrap_or_else(|| vec![1.0; c0.len()]);
            let t = x_clamped.clamp(0.0, 1.0).powf(n);
            c0.iter()
                .zip(c1.iter())
                .map(|(&a, &b)| a + t * (b - a))
                .collect()
        }
        // FunctionType 3: Stitching Function (ISO 32000-1 §7.10.4)
        3 => {
            let sub_funcs = dict
                .get_deref(b"Functions", doc)
                .and_then(Object::as_array)
                .ok()?;
            let k = sub_funcs.len();
            if k == 0 || k > 64 {
                return None;
            }
            let bounds: Vec<f64> = dict
                .get_deref(b"Bounds", doc)
                .and_then(Object::as_array)
                .ok()?
                .iter()
                .filter_map(obj_f64)
                .collect();
            let encode: Vec<f64> = dict
                .get_deref(b"Encode", doc)
                .and_then(Object::as_array)
                .ok()?
                .iter()
                .filter_map(obj_f64)
                .collect();
            if bounds.len() + 1 != k || encode.len() < k * 2 {
                return None;
            }
            let mut seg = k - 1;
            for (i, &b) in bounds.iter().enumerate() {
                if x_clamped < b {
                    seg = i;
                    break;
                }
            }
            let seg_lo = if seg == 0 { dom0 } else { bounds[seg - 1] };
            let seg_hi = if seg + 1 == k { dom1 } else { bounds[seg] };
            let enc_lo = encode[seg * 2];
            let enc_hi = encode[seg * 2 + 1];
            let sub_x = if (seg_hi - seg_lo).abs() > f64::EPSILON {
                enc_lo + ((x_clamped - seg_lo) / (seg_hi - seg_lo)) * (enc_hi - enc_lo)
            } else {
                enc_lo
            };
            eval_shading_function_obj(doc, &sub_funcs[seg], sub_x, depth + 1)?
        }
        _ => return None,
    };

    // Clamp outputs by optional /Range
    if let Ok(range_arr) = dict.get_deref(b"Range", doc).and_then(Object::as_array) {
        let range_vals: Vec<f64> = range_arr.iter().filter_map(obj_f64).collect();
        if range_vals.len() == raw_out.len() * 2 {
            return Some(
                raw_out
                    .into_iter()
                    .enumerate()
                    .map(|(i, v)| v.clamp(range_vals[i * 2], range_vals[i * 2 + 1]))
                    .collect(),
            );
        }
    }
    Some(raw_out)
}

// ---------------------------------------------------------------------------
// Zero-dependency pure-Rust PNG encoder & CCITT / Flate / CMYK / Grayscale /
// Indexed Image XObject renderer
// ---------------------------------------------------------------------------

enum ImageRender {
    SolidRgb([u8; 3]),
    DataUri(String),
}

enum ColorMode {
    Gray,
    Rgb,
    Cmyk,
    Indexed { palette_rgb: Vec<[u8; 3]> },
}

fn resolve_image_color_mode(doc: &Document, stream: &Stream) -> Option<ColorMode> {
    let cs_obj = stream.dict.get_deref(b"ColorSpace", doc).ok()?;
    if let Object::Array(arr) = cs_obj
        && let Some(tag) = arr.first().and_then(|o| o.as_name().ok())
        && (tag == b"Indexed" || tag == b"I")
    {
        return resolve_indexed_color_mode(doc, arr);
    }
    match resolve_base_color_space(doc, cs_obj)? {
        ShadingColorSpace::Gray => Some(ColorMode::Gray),
        ShadingColorSpace::Rgb => Some(ColorMode::Rgb),
        ShadingColorSpace::Cmyk => Some(ColorMode::Cmyk),
    }
}

fn resolve_indexed_color_mode(doc: &Document, arr: &[Object]) -> Option<ColorMode> {
    let base_cs = resolve_base_color_space(doc, arr.get(1)?)?;
    let hival = arr
        .get(2)
        .and_then(|o| o.as_i64().ok())
        .filter(|&v| (0..=255).contains(&v))? as usize;
    let lookup_obj = match arr.get(3)? {
        Object::Reference(id) => doc.get_object(*id).ok()?,
        other => other,
    };
    let lookup_bytes = match lookup_obj {
        Object::String(bytes, _) => bytes.clone(),
        Object::Stream(s) => s.decompressed_content_with_limit(4096).ok()?,
        _ => return None,
    };
    let count = hival + 1;
    let bpe = match base_cs {
        ShadingColorSpace::Gray => 1,
        ShadingColorSpace::Rgb => 3,
        ShadingColorSpace::Cmyk => 4,
    };
    if lookup_bytes.len() < count * bpe {
        return None;
    }
    let mut palette_rgb = Vec::with_capacity(count);
    for i in 0..count {
        let base = i * bpe;
        let rgb = match base_cs {
            ShadingColorSpace::Gray => {
                let g = lookup_bytes[base];
                [g, g, g]
            }
            ShadingColorSpace::Rgb => [
                lookup_bytes[base],
                lookup_bytes[base + 1],
                lookup_bytes[base + 2],
            ],
            ShadingColorSpace::Cmyk => {
                let c = f64::from(lookup_bytes[base]) / 255.0;
                let m = f64::from(lookup_bytes[base + 1]) / 255.0;
                let y = f64::from(lookup_bytes[base + 2]) / 255.0;
                let k = f64::from(lookup_bytes[base + 3]) / 255.0;
                [
                    unit_to_u8((1.0 - c) * (1.0 - k)),
                    unit_to_u8((1.0 - m) * (1.0 - k)),
                    unit_to_u8((1.0 - y) * (1.0 - k)),
                ]
            }
        };
        palette_rgb.push(rgb);
    }
    Some(ColorMode::Indexed { palette_rgb })
}

fn is_decode_inverted(doc: &Document, stream: &Stream) -> bool {
    stream
        .dict
        .get_deref(b"Decode", doc)
        .and_then(Object::as_array)
        .ok()
        .and_then(|arr| {
            let d0 = arr.first().and_then(obj_f64)?;
            let d1 = arr.get(1).and_then(obj_f64)?;
            Some(d0 > d1)
        })
        .unwrap_or(false)
}

fn raster_stream_to_image(
    doc: &Document,
    stream: &Stream,
    filters: &[&[u8]],
    fill_rgb: [u8; 3],
) -> Option<ImageRender> {
    let width = stream
        .dict
        .get_deref(b"Width", doc)
        .and_then(Object::as_i64)
        .ok()
        .filter(|&v| v > 0 && v <= 8192)? as u32;
    let height = stream
        .dict
        .get_deref(b"Height", doc)
        .and_then(Object::as_i64)
        .ok()
        .filter(|&v| v > 0 && v <= 8192)? as u32;
    let bpc = stream
        .dict
        .get_deref(b"BitsPerComponent", doc)
        .and_then(Object::as_i64)
        .unwrap_or(8);
    let is_image_mask = stream
        .dict
        .get_deref(b"ImageMask", doc)
        .and_then(Object::as_bool)
        .unwrap_or(false);
    let inverted = is_decode_inverted(doc, stream);

    // 1. CCITT Fax Decode (Group 4 K<0 or Group 3 K>=0)
    if filters.iter().any(|f| f == b"CCITTFaxDecode") {
        let dp = extract_decode_parms(doc, stream);
        let k = dp
            .and_then(|d| d.get_deref(b"K", doc).and_then(Object::as_i64).ok())
            .unwrap_or(0);
        let columns = dp
            .and_then(|d| d.get_deref(b"Columns", doc).and_then(Object::as_i64).ok())
            .filter(|&v| v > 0)
            .map_or(width as usize, |v| v as usize);
        let rows = dp
            .and_then(|d| d.get_deref(b"Rows", doc).and_then(Object::as_i64).ok())
            .filter(|&v| v > 0)
            .map_or(height as usize, |v| v as usize);
        let encoded_byte_align = dp
            .and_then(|d| {
                d.get_deref(b"EncodedByteAlign", doc)
                    .and_then(Object::as_bool)
                    .ok()
            })
            .unwrap_or(false);
        let black_is_1 = dp
            .and_then(|d| d.get_deref(b"BlackIs1", doc).and_then(Object::as_bool).ok())
            .unwrap_or(false)
            ^ inverted;

        let mut packed = decode_ccitt_to_1bit(
            &stream.content,
            CcittParams {
                k,
                columns,
                rows,
                encoded_byte_align,
                black_is_1,
            },
        )?;
        let row_bytes = columns.div_ceil(8);
        if is_image_mask {
            let rgba = expand_1bit_mask_to_rgba(columns as u32, rows as u32, &packed, fill_rgb);
            let png = encode_minimal_png(columns as u32, rows as u32, 8, 6, columns * 4, &rgba);
            return Some(ImageRender::DataUri(format!(
                "data:image/png;base64,{}",
                encode_base64(&png)
            )));
        }
        if packed.len() < row_bytes * rows {
            packed.resize(row_bytes * rows, 0xFF);
        }
        let png = encode_minimal_png(
            columns as u32,
            rows as u32,
            1,
            0,
            row_bytes,
            &packed[..row_bytes * rows],
        );
        return Some(ImageRender::DataUri(format!(
            "data:image/png;base64,{}",
            encode_base64(&png)
        )));
    }

    // 2. FlateDecode / uncompressed raster images
    let raw = stream
        .decompressed_content_with_limit(MAX_IMAGE_BYTES)
        .ok()?;

    // Handle /Indexed palette images (1, 2, 4, or 8 bpc) before 1-bit grayscale fallback.
    if !is_image_mask
        && let Some(ColorMode::Indexed { palette_rgb }) = resolve_image_color_mode(doc, stream)
    {
        return decode_indexed_raster(width, height, bpc, &raw, &palette_rgb);
    }

    if bpc == 1 {
        let row_bytes = (width as usize).div_ceil(8);
        let expected = row_bytes.checked_mul(height as usize)?;
        if raw.len() < expected {
            return None;
        }
        let mut packed = raw[..expected].to_vec();
        if inverted {
            for b in &mut packed {
                *b = !*b;
            }
        }
        if is_image_mask {
            let rgba = expand_1bit_mask_to_rgba(width, height, &packed, fill_rgb);
            let png = encode_minimal_png(width, height, 8, 6, width as usize * 4, &rgba);
            return Some(ImageRender::DataUri(format!(
                "data:image/png;base64,{}",
                encode_base64(&png)
            )));
        }
        let png = encode_minimal_png(width, height, 1, 0, row_bytes, &packed);
        return Some(ImageRender::DataUri(format!(
            "data:image/png;base64,{}",
            encode_base64(&png)
        )));
    }

    if bpc != 8 {
        return None;
    }

    let color_mode = resolve_image_color_mode(doc, stream)?;
    match color_mode {
        ColorMode::Gray => {
            let expected = (width as usize).checked_mul(height as usize)?;
            if raw.len() < expected {
                return None;
            }
            let pixels = &raw[..expected];
            // Fast-path: uniform solid grayscale (e.g. Kanpo's 2480x3509 all-white page backdrop)
            let first = pixels[0];
            if pixels.iter().all(|&p| p == first) {
                let v = if inverted { 255 - first } else { first };
                return Some(ImageRender::SolidRgb([v, v, v]));
            }
            let (out_w, out_h, out_pixels) =
                downsample_if_large(width, height, 1, pixels, inverted);
            let png = encode_minimal_png(out_w, out_h, 8, 0, out_w as usize, &out_pixels);
            Some(ImageRender::DataUri(format!(
                "data:image/png;base64,{}",
                encode_base64(&png)
            )))
        }
        ColorMode::Rgb => {
            let expected = (width as usize)
                .checked_mul(height as usize)?
                .checked_mul(3)?;
            if raw.len() < expected {
                return None;
            }
            let pixels = &raw[..expected];
            let first = [pixels[0], pixels[1], pixels[2]];
            if pixels.as_chunks::<3>().0.iter().all(|&p| p == first) {
                let rgb = if inverted {
                    [255 - first[0], 255 - first[1], 255 - first[2]]
                } else {
                    first
                };
                return Some(ImageRender::SolidRgb(rgb));
            }
            let (out_w, out_h, out_pixels) =
                downsample_if_large(width, height, 3, pixels, inverted);
            let png = encode_minimal_png(out_w, out_h, 8, 2, out_w as usize * 3, &out_pixels);
            Some(ImageRender::DataUri(format!(
                "data:image/png;base64,{}",
                encode_base64(&png)
            )))
        }
        ColorMode::Cmyk => {
            let expected = (width as usize)
                .checked_mul(height as usize)?
                .checked_mul(4)?;
            if raw.len() < expected {
                return None;
            }
            let mut rgb = Vec::with_capacity((width as usize) * (height as usize) * 3);
            for p in raw[..expected].as_chunks::<4>().0 {
                let (c, m, y, k) = if inverted {
                    (
                        1.0 - f64::from(p[0]) / 255.0,
                        1.0 - f64::from(p[1]) / 255.0,
                        1.0 - f64::from(p[2]) / 255.0,
                        1.0 - f64::from(p[3]) / 255.0,
                    )
                } else {
                    (
                        f64::from(p[0]) / 255.0,
                        f64::from(p[1]) / 255.0,
                        f64::from(p[2]) / 255.0,
                        f64::from(p[3]) / 255.0,
                    )
                };
                rgb.push(unit_to_u8((1.0 - c) * (1.0 - k)));
                rgb.push(unit_to_u8((1.0 - m) * (1.0 - k)));
                rgb.push(unit_to_u8((1.0 - y) * (1.0 - k)));
            }
            let (out_w, out_h, out_pixels) = downsample_if_large(width, height, 3, &rgb, false);
            let png = encode_minimal_png(out_w, out_h, 8, 2, out_w as usize * 3, &out_pixels);
            Some(ImageRender::DataUri(format!(
                "data:image/png;base64,{}",
                encode_base64(&png)
            )))
        }
        ColorMode::Indexed { palette_rgb } => {
            decode_indexed_raster(width, height, bpc, &raw, &palette_rgb)
        }
    }
}

fn decode_indexed_raster(
    width: u32,
    height: u32,
    bpc: i64,
    raw: &[u8],
    palette_rgb: &[[u8; 3]],
) -> Option<ImageRender> {
    if palette_rgb.is_empty() || !matches!(bpc, 1 | 2 | 4 | 8) {
        return None;
    }
    let w = width as usize;
    let h = height as usize;
    let bpc_usize = bpc as usize;
    let row_bits = w.checked_mul(bpc_usize)?;
    let row_bytes = row_bits.div_ceil(8);
    let expected = row_bytes.checked_mul(h)?;
    if raw.len() < expected {
        return None;
    }
    let mask = ((1u16 << bpc_usize) - 1) as u8;
    let max_idx = palette_rgb.len() - 1;
    let mut rgb = Vec::with_capacity(w.checked_mul(h)?.checked_mul(3)?);
    let mut uniform: Option<[u8; 3]> = None;
    let mut all_same = true;

    for y in 0..h {
        let row = &raw[y * row_bytes..(y + 1) * row_bytes];
        for x in 0..w {
            let bit_pos = x * bpc_usize;
            let byte = row[bit_pos >> 3];
            let shift = 8 - bpc_usize - (bit_pos & 7);
            let idx = ((byte >> shift) & mask) as usize;
            let color = palette_rgb[idx.min(max_idx)];
            match uniform {
                None => uniform = Some(color),
                Some(first) if first != color => all_same = false,
                _ => {}
            }
            rgb.extend_from_slice(&color);
        }
    }

    if all_same && let Some(solid) = uniform {
        return Some(ImageRender::SolidRgb(solid));
    }

    let (out_w, out_h, out_pixels) = downsample_if_large(width, height, 3, &rgb, false);
    let png = encode_minimal_png(out_w, out_h, 8, 2, out_w as usize * 3, &out_pixels);
    Some(ImageRender::DataUri(format!(
        "data:image/png;base64,{}",
        encode_base64(&png)
    )))
}

fn extract_decode_parms<'a>(doc: &'a Document, stream: &'a Stream) -> Option<&'a Dictionary> {
    let obj = stream.dict.get_deref(b"DecodeParms", doc).ok()?;
    match obj {
        Object::Dictionary(d) => Some(d),
        Object::Array(arr) => arr.first().and_then(|o| match o {
            Object::Dictionary(d) => Some(d),
            Object::Reference(id) => doc.get_dictionary(*id).ok(),
            _ => None,
        }),
        _ => None,
    }
}

fn expand_1bit_mask_to_rgba(width: u32, height: u32, packed: &[u8], fill_rgb: [u8; 3]) -> Vec<u8> {
    let w = width as usize;
    let h = height as usize;
    let row_bytes = w.div_ceil(8);
    let mut rgba = Vec::with_capacity(w * h * 4);
    for y in 0..h {
        let row = &packed[y * row_bytes..(y + 1) * row_bytes];
        for x in 0..w {
            let bit = (row[x >> 3] >> (7 - (x & 7))) & 1;
            if bit == 0 {
                rgba.extend_from_slice(&[fill_rgb[0], fill_rgb[1], fill_rgb[2], 255]);
            } else {
                rgba.extend_from_slice(&[0, 0, 0, 0]);
            }
        }
    }
    rgba
}

/// 2x box downsample large images (>1600px) so 300dpi scanned pages stay crisp and compact.
fn downsample_if_large(
    width: u32,
    height: u32,
    channels: usize,
    pixels: &[u8],
    inverted: bool,
) -> (u32, u32, Vec<u8>) {
    if width <= MAX_IMAGE_DIM_BEFORE_DOWNSAMPLE && height <= MAX_IMAGE_DIM_BEFORE_DOWNSAMPLE {
        let out = if inverted {
            pixels.iter().map(|&b| 255 - b).collect()
        } else {
            pixels.to_vec()
        };
        return (width, height, out);
    }
    let scale = (width.max(height) / MAX_IMAGE_DIM_BEFORE_DOWNSAMPLE).clamp(2, 4) as usize;
    let src_w = width as usize;
    let src_h = height as usize;
    let dst_w = src_w.div_ceil(scale);
    let dst_h = src_h.div_ceil(scale);
    let mut out = vec![0u8; dst_w * dst_h * channels];

    for dy in 0..dst_h {
        let y0 = dy * scale;
        let y1 = (y0 + scale).min(src_h);
        for dx in 0..dst_w {
            let x0 = dx * scale;
            let x1 = (x0 + scale).min(src_w);
            let count = ((y1 - y0) * (x1 - x0)) as u32;
            let mut sums = [0u32; 4];
            for sy in y0..y1 {
                let row_base = sy * src_w * channels;
                for sx in x0..x1 {
                    let off = row_base + sx * channels;
                    for (c, sum) in sums.iter_mut().enumerate().take(channels) {
                        let v = pixels[off + c];
                        *sum += u32::from(if inverted { 255 - v } else { v });
                    }
                }
            }
            let dst_off = (dy * dst_w + dx) * channels;
            for (c, &sum) in sums.iter().enumerate().take(channels) {
                out[dst_off + c] = (sum / count) as u8;
            }
        }
    }
    (dst_w as u32, dst_h as u32, out)
}

fn encode_minimal_png(
    width: u32,
    height: u32,
    bit_depth: u8,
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
    ihdr[8] = bit_depth;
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

fn zlib_compress(data: &[u8]) -> Vec<u8> {
    miniz_oxide::deflate::compress_to_vec_zlib(data, 6)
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
