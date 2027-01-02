// SPDX-License-Identifier: MIT OR Apache-2.0

#![no_main]

use libfuzzer_sys::fuzz_target;
use sorane_ooxml::{
    OoxmlRenderOptions, PptxSvgOptions, audit_ooxml, inspect_ooxml, parse_drawingml_chart,
    render_chart_standalone_svg, render_omml_html, render_omml_mathml, render_ooxml_html,
    render_ooxml_ir_json, render_pptx_slides_svg, verify_ooxml_html_envelope,
};

fuzz_target!(|data: &[u8]| {
    if data.len() > 256 * 1024 {
        return;
    }

    // 1. OPC / OOXML package audit, inspect, HTML/IR/PPTX rendering, and Mode A verification.
    let _ = audit_ooxml(data);
    let _ = inspect_ooxml(data);
    if let Ok(rendered) = render_ooxml_html(data) {
        let _ = verify_ooxml_html_envelope(
            data,
            &rendered.envelope,
            rendered.document_html.as_bytes(),
            &OoxmlRenderOptions::default(),
        );
    }
    let _ = render_ooxml_ir_json(data);
    let _ = render_pptx_slides_svg(data);
    let _ = sorane_ooxml::render_pptx_slides_svg_with_options(data, &PptxSvgOptions::default());

    // 2. Standalone ChartML and OMML XML parsers.
    if let Ok(xml) = std::str::from_utf8(data) {
        if let Ok(chart) = parse_drawingml_chart(xml) {
            let _ = render_chart_standalone_svg(&chart);
        }
        let _ = render_omml_html(xml);
        let _ = render_omml_mathml(xml);
    }
});
