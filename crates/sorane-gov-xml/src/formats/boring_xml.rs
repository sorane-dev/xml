// SPDX-License-Identifier: MIT OR Apache-2.0

//! Reader for MLIT geotechnical borehole columnar log XML (`ボーリング柱状図 XML`, KuniJiban).

use std::fmt::Write as _;

use roxmltree::Node;

use crate::{
    error::GovXmlError,
    ir::{DocKind, FieldEntry, GovDocument, KeyValue, TableSection},
    xml_util::{
        DEFAULT_MAX_FIELDS, ParsedXml, PreparedXml, escape_xml, looks_like_xml, sniff_head,
        truncate_chars,
    },
};

struct Stratum {
    top_m: f64,
    bottom_m: f64,
    soil_name: String,
    note: String,
}

struct SptSample {
    depth_m: f64,
    n_value: f64,
    penetration_cm: String,
}

/// Return true if raw bytes appear to be an MLIT borehole log XML document.
pub fn is_boring_log_xml(data: &[u8]) -> bool {
    if !looks_like_xml(data) {
        return false;
    }
    let head = sniff_head(data, 4096);
    if head.contains("<ボーリング情報") {
        return true;
    }
    (head.contains("<基礎情報") || head.contains("<標題情報"))
        && (head.contains("<工学的地質区分名")
            || head.contains("<標準貫入試験")
            || head.contains("<ボーリング柱状図")
            || (head.contains("BED") && head.contains("<孔口標高")))
}

/// Inspect a standalone MLIT borehole log XML document.
pub fn inspect(data: &[u8]) -> Result<GovDocument, GovXmlError> {
    let prepared = PreparedXml::from_bytes(data)?;
    let parsed = prepared.parse(data)?;
    inspect_parsed(&parsed)
}

/// Inspect a pre-parsed MLIT borehole log XML document.
pub(crate) fn inspect_parsed(parsed: &ParsedXml<'_>) -> Result<GovDocument, GovXmlError> {
    let root = parsed.root();

    let project_name = first_desc_text(root, &["調査名", "件名", "業務名"]);
    let hole_name = first_desc_text(root, &["ボーリング名", "孔名", "調査地点名"]);
    let lat = first_desc_text(root, &["緯度", "北緯"]);
    let lon = first_desc_text(root, &["経度", "東経"]);
    let elev = first_desc_text(root, &["孔口標高"]);
    let total_depth_str = first_desc_text(root, &["総掘進長", "掘削深度"]);
    let water_level_str = first_desc_text(root, &["孔内水位", "地下水位"]);
    let period = first_desc_text(root, &["調査期間", "調査開始日"]);
    let org = first_desc_text(root, &["調査機関", "発注機関名", "実施機関名"]);

    let mut metadata = Vec::new();
    if let Some(v) = &project_name {
        metadata.push(KeyValue {
            label: "調査名".into(),
            value: v.clone(),
        });
    }
    if let Some(v) = &hole_name {
        metadata.push(KeyValue {
            label: "ボーリング名 / 孔名".into(),
            value: v.clone(),
        });
    }
    if let (Some(la), Some(lo)) = (&lat, &lon) {
        metadata.push(KeyValue {
            label: "緯度・経度".into(),
            value: format!("{la}, {lo}"),
        });
    }
    if let Some(v) = &elev {
        metadata.push(KeyValue {
            label: "孔口標高 (m)".into(),
            value: v.clone(),
        });
    }
    if let Some(v) = &total_depth_str {
        metadata.push(KeyValue {
            label: "総掘進長 (m)".into(),
            value: v.clone(),
        });
    }
    if let Some(v) = &water_level_str {
        metadata.push(KeyValue {
            label: "孔内水位 (m)".into(),
            value: v.clone(),
        });
    }
    if let Some(v) = &period {
        metadata.push(KeyValue {
            label: "調査期間".into(),
            value: v.clone(),
        });
    }
    if let Some(v) = &org {
        metadata.push(KeyValue {
            label: "調査機関".into(),
            value: v.clone(),
        });
    }

    let mut strata: Vec<Stratum> = Vec::new();
    for node in root.descendants().filter(|n| {
        n.is_element()
            && matches!(
                n.tag_name().name(),
                "工学的地質区分名" | "岩盤分類" | "地層区分"
            )
    }) {
        let top_m = first_desc_f64(node, &["上端深度"]);
        let bottom_m = first_desc_f64(node, &["下端深度"]);
        let soil_name = first_desc_text(
            node,
            &["工学的地質区分名_地質名", "地質名", "土質名", "名称"],
        )
        .unwrap_or_else(|| "-".into());
        let color = first_desc_text(node, &["色調"]);
        let remark = first_desc_text(node, &["観察記事", "記事"]);
        let note = match (color, remark) {
            (Some(c), Some(r)) => format!("{c} / {r}"),
            (Some(c), None) => c,
            (None, Some(r)) => r,
            (None, None) => String::new(),
        };
        if let (Some(t), Some(b)) = (top_m, bottom_m)
            && b > t
            && strata.len() < 120
        {
            strata.push(Stratum {
                top_m: t,
                bottom_m: b,
                soil_name,
                note,
            });
        }
    }

    let mut spt_samples: Vec<SptSample> = Vec::new();
    for node in root
        .descendants()
        .filter(|n| n.is_element() && n.tag_name().name() == "標準貫入試験")
    {
        let depth_m = first_desc_f64(node, &["開始深度", "深度", "試験深度"]);
        let n_value = first_desc_f64(node, &["合計打撃回数", "N値"]);
        let pen = first_desc_text(node, &["合計貫入量", "貫入量"]).unwrap_or_else(|| "30".into());
        if let (Some(d), Some(n)) = (depth_m, n_value)
            && n >= 0.0
            && spt_samples.len() < 200
        {
            spt_samples.push(SptSample {
                depth_m: d,
                n_value: n,
                penetration_cm: pen,
            });
        }
    }
    spt_samples.sort_by(|a, b| a.depth_m.total_cmp(&b.depth_m));

    let max_depth = total_depth_str
        .as_deref()
        .and_then(|s| s.parse::<f64>().ok())
        .filter(|v| v.is_finite() && *v > 0.0)
        .unwrap_or_else(|| {
            let s_max = strata.iter().map(|s| s.bottom_m).fold(0.0_f64, f64::max);
            let n_max = spt_samples
                .iter()
                .map(|s| s.depth_m)
                .fold(0.0_f64, f64::max);
            s_max.max(n_max).max(10.0)
        });
    let water_level = water_level_str
        .as_deref()
        .and_then(|s| s.parse::<f64>().ok())
        .filter(|v| v.is_finite() && *v >= 0.0);

    let title = match (&project_name, &hole_name) {
        (Some(p), Some(h)) => format!("{p} — {h}（ボーリング柱状図）"),
        (Some(p), None) => format!("{p}（ボーリング柱状図）"),
        (None, Some(h)) => format!("{h}（ボーリング柱状図）"),
        (None, None) => "国交省 ボーリング柱状図 XML (KuniJiban)".into(),
    };

    let mut sections = Vec::new();
    if !strata.is_empty() {
        sections.push(TableSection {
            title: "土質・地層区分".into(),
            headers: vec![
                "上端深度 (m)".into(),
                "下端深度 (m)".into(),
                "土質区分名".into(),
                "色調 / 記事".into(),
            ],
            rows: strata
                .iter()
                .map(|s| {
                    vec![
                        format!("{:.2}", s.top_m),
                        format!("{:.2}", s.bottom_m),
                        s.soil_name.clone(),
                        truncate_chars(&s.note, 80),
                    ]
                })
                .collect(),
        });
    }
    if !spt_samples.is_empty() {
        sections.push(TableSection {
            title: "標準貫入試験 (N値)".into(),
            headers: vec!["深度 (m)".into(), "N値 (回)".into(), "貫入量 (cm)".into()],
            rows: spt_samples
                .iter()
                .map(|s| {
                    vec![
                        format!("{:.2}", s.depth_m),
                        format!("{:.0}", s.n_value),
                        s.penetration_cm.clone(),
                    ]
                })
                .collect(),
        });
    }

    let preview_svg = if !strata.is_empty() || !spt_samples.is_empty() {
        Some(render_borehole_svg(
            &title,
            max_depth,
            water_level,
            &strata,
            &spt_samples,
        ))
    } else {
        None
    };

    let mut fields = Vec::new();
    collect_fields(root, "", &mut fields);

    Ok(GovDocument {
        kind: DocKind::BoringLog,
        format_id: Some("boring-log".into()),
        title,
        root_element: root.tag_name().name().to_owned(),
        namespace: root.tag_name().namespace().map(str::to_owned),
        stylesheet_href: parsed.stylesheet_href.map(str::to_owned),
        metadata,
        sections,
        fields,
        signatures: parsed.signatures(),
        package_entries: Vec::new(),
        preview_svg,
        diagnostics: Vec::new(),
    })
}

fn soil_fill_color(name: &str) -> &'static str {
    if name.contains("盛土") || name.contains("表土") || name.contains("埋土") {
        "#e7e5e4"
    } else if name.contains("礫") {
        "#d6d3d1"
    } else if name.contains("砂") {
        "#fde68a"
    } else if name.contains("シルト") {
        "#bae6fd"
    } else if name.contains("粘土") || name.contains("ローム") {
        "#fdba74"
    } else if name.contains("岩") || name.contains("頁岩") || name.contains("花崗") {
        "#94a3b8"
    } else {
        "#e2e8f0"
    }
}

fn render_borehole_svg(
    title: &str,
    max_depth: f64,
    water_level: Option<f64>,
    strata: &[Stratum],
    spt: &[SptSample],
) -> String {
    let width = 800.0_f64;
    let height = 520.0_f64;
    let top_y = 74.0_f64;
    let plot_h = 408.0_f64;
    let col_x = 92.0_f64;
    let col_w = 180.0_f64;
    let spt_x = 340.0_f64;
    let spt_w = 420.0_f64;
    let max_n = spt
        .iter()
        .map(|s| s.n_value)
        .fold(50.0_f64, f64::max)
        .max(50.0);

    let y_of = |depth: f64| -> f64 { top_y + (depth / max_depth).clamp(0.0, 1.0) * plot_h };
    let x_of_n = |n: f64| -> f64 { spt_x + (n / max_n).clamp(0.0, 1.0) * spt_w };

    let mut svg = String::new();
    let _ = writeln!(
        svg,
        r#"<svg xmlns="http://www.w3.org/2000/svg" width="{width:.0}" height="{height:.0}" viewBox="0 0 {width:.0} {height:.0}" role="img">"#
    );
    let _ = writeln!(svg, "<title>{}</title>", escape_xml(title));
    let _ = writeln!(
        svg,
        r##"<rect width="{width:.0}" height="{height:.0}" fill="#f8fafc"/>"##
    );
    let _ = writeln!(
        svg,
        r##"<rect width="{width:.0}" height="44" fill="#0f172a"/>"##
    );
    let _ = writeln!(
        svg,
        r##"<text x="20" y="27" fill="#f8fafc" font-family="sans-serif" font-size="14" font-weight="bold">{}</text>"##,
        escape_xml(&truncate_chars(title, 38))
    );
    let _ = writeln!(
        svg,
        r##"<rect x="590" y="10" width="190" height="24" rx="12" fill="#92400e"/>"##
    );
    let _ = writeln!(
        svg,
        r##"<text x="685" y="26" text-anchor="middle" fill="#ffffff" font-family="sans-serif" font-size="11" font-weight="bold">最大深度 {max_depth:.1} m</text>"##
    );

    // Column headings
    let _ = writeln!(
        svg,
        r##"<text x="58" y="64" text-anchor="end" fill="#334155" font-family="sans-serif" font-size="11" font-weight="bold">深度(m)</text>"##
    );
    let _ = writeln!(
        svg,
        r##"<text x="{:.1}" y="64" text-anchor="middle" fill="#334155" font-family="sans-serif" font-size="11" font-weight="bold">土質・地層区分</text>"##,
        col_x + col_w * 0.5
    );
    let _ = writeln!(
        svg,
        r##"<text x="{:.1}" y="64" text-anchor="middle" fill="#334155" font-family="sans-serif" font-size="11" font-weight="bold">標準貫入試験 N値 (0〜{max_n:.0})</text>"##,
        spt_x + spt_w * 0.5
    );

    // Panel backgrounds
    let _ = writeln!(
        svg,
        r##"<rect x="{col_x:.0}" y="{top_y:.0}" width="{col_w:.0}" height="{plot_h:.0}" fill="#ffffff" stroke="#94a3b8" stroke-width="1"/>"##
    );
    let _ = writeln!(
        svg,
        r##"<rect x="{spt_x:.0}" y="{top_y:.0}" width="{spt_w:.0}" height="{plot_h:.0}" fill="#ffffff" stroke="#94a3b8" stroke-width="1"/>"##
    );

    // Depth grid lines (5 ticks)
    for step in 0..=5 {
        let d = max_depth * (step as f64 / 5.0);
        let y = y_of(d);
        let _ = writeln!(
            svg,
            r##"<line x1="{col_x:.0}" y1="{y:.1}" x2="{:.1}" y2="{y:.1}" stroke="#e2e8f0" stroke-width="0.8"/>"##,
            spt_x + spt_w
        );
        let _ = writeln!(
            svg,
            r##"<text x="{:.1}" y="{:.1}" text-anchor="end" fill="#475569" font-family="sans-serif" font-size="10">{d:.1}</text>"##,
            col_x - 8.0,
            y + 3.5
        );
    }

    // N-value vertical grid lines
    for n_tick in (0..=50).step_by(10) {
        let x = x_of_n(n_tick as f64);
        let _ = writeln!(
            svg,
            r##"<line x1="{x:.1}" y1="{top_y:.0}" x2="{x:.1}" y2="{:.1}" stroke="#e2e8f0" stroke-width="0.8" stroke-dasharray="3,3"/>"##,
            top_y + plot_h
        );
        let _ = writeln!(
            svg,
            r##"<text x="{x:.1}" y="{:.1}" text-anchor="middle" fill="#64748b" font-family="sans-serif" font-size="9">{n_tick}</text>"##,
            top_y + plot_h + 14.0
        );
    }

    // Strata column
    for s in strata {
        let y1 = y_of(s.top_m);
        let y2 = y_of(s.bottom_m);
        let h = (y2 - y1).max(1.0);
        let fill = soil_fill_color(&s.soil_name);
        let _ = writeln!(
            svg,
            r##"<rect x="{col_x:.1}" y="{y1:.1}" width="{col_w:.1}" height="{h:.1}" fill="{fill}" stroke="#334155" stroke-width="0.9"/>"##
        );
        if h >= 14.0 {
            let _ = writeln!(
                svg,
                r##"<text x="{:.1}" y="{:.1}" text-anchor="middle" dominant-baseline="central" fill="#0f172a" font-family="sans-serif" font-size="10">{}</text>"##,
                col_x + col_w * 0.5,
                y1 + h * 0.5,
                escape_xml(&truncate_chars(&s.soil_name, 14))
            );
        }
    }

    // Groundwater marker
    if let Some(wl) = water_level {
        let wy = y_of(wl);
        let _ = writeln!(
            svg,
            r##"<line x1="{col_x:.1}" y1="{wy:.1}" x2="{:.1}" y2="{wy:.1}" stroke="#0284c7" stroke-width="1.6" stroke-dasharray="4,2"/>"##,
            col_x + col_w
        );
        let _ = writeln!(
            svg,
            r##"<polygon points="{:.1},{wy:.1} {:.1},{:.1} {:.1},{:.1}" fill="#0284c7"/>"##,
            col_x - 2.0,
            col_x - 10.0,
            wy - 5.0,
            col_x - 10.0,
            wy + 5.0
        );
    }

    // SPT N-value polyline & dots
    if !spt.is_empty() {
        let mut pts = String::new();
        for (i, sample) in spt.iter().enumerate() {
            let px = x_of_n(sample.n_value);
            let py = y_of(sample.depth_m);
            if i > 0 {
                pts.push(' ');
            }
            let _ = write!(pts, "{px:.1},{py:.1}");
        }
        let _ = writeln!(
            svg,
            r##"<polyline points="{pts}" fill="none" stroke="#1d4ed8" stroke-width="2"/>"##
        );
        for sample in spt {
            let px = x_of_n(sample.n_value);
            let py = y_of(sample.depth_m);
            let _ = writeln!(
                svg,
                r##"<circle cx="{px:.1}" cy="{py:.1}" r="3.5" fill="#1d4ed8" stroke="#ffffff" stroke-width="0.9"/>"##
            );
        }
    }

    let _ = writeln!(
        svg,
        r##"<text x="776" y="508" text-anchor="end" fill="#64748b" font-family="sans-serif" font-size="10">国交省 ボーリング柱状図 XML (KuniJiban) ビュー</text>"##
    );
    svg.push_str("</svg>\n");
    svg
}

fn first_desc_text(root: Node<'_, '_>, tags: &[&str]) -> Option<String> {
    for node in root.descendants().filter(Node::is_element) {
        if tags.contains(&node.tag_name().name())
            && let Some(t) = node.text().map(str::trim).filter(|s| !s.is_empty())
        {
            return Some(t.to_owned());
        }
    }
    None
}

fn first_desc_f64(root: Node<'_, '_>, tags: &[&str]) -> Option<f64> {
    first_desc_text(root, tags)
        .and_then(|s| s.parse::<f64>().ok())
        .filter(|v| v.is_finite())
}

fn collect_fields(node: Node<'_, '_>, prefix: &str, out: &mut Vec<FieldEntry>) {
    if out.len() >= DEFAULT_MAX_FIELDS {
        return;
    }
    let name = node.tag_name().name();
    if matches!(name, "Signature" | "QualifyingProperties") {
        return;
    }
    let path = if prefix.is_empty() {
        name.to_owned()
    } else {
        format!("{prefix}/{name}")
    };
    let mut has_child_elem = false;
    for child in node.children().filter(Node::is_element) {
        has_child_elem = true;
        collect_fields(child, &path, out);
    }
    if !has_child_elem && let Some(val) = node.text().map(str::trim).filter(|s| !s.is_empty()) {
        out.push(FieldEntry::new(path, truncate_chars(val, 160)));
    }
}
