// SPDX-License-Identifier: MIT OR Apache-2.0

//! Integration tests for Strict-CSP-safe SVG Shading rendering (ShadingType 2 Axial and
//! ShadingType 3 Radial with PDF Function Types 0, 2, 3) and `/Indexed` palette raster images.

use lopdf::{
    Dictionary, Document, Object, Stream, StringFormat, content::Content, content::Operation,
};
use sorane_pdf::render_pdf_page_svg;

fn build_pdf_with_page(resources: Dictionary, ops: Vec<Operation>) -> Vec<u8> {
    let mut doc = Document::with_version("1.7");
    let pages_id = doc.new_object_id();
    let resources_id = doc.add_object(resources);
    let content = Content { operations: ops };
    let content_id = doc.add_object(Stream::new(Dictionary::new(), content.encode().unwrap()));
    let page_id = doc.add_object(Dictionary::from_iter([
        ("Type", Object::Name(b"Page".to_vec())),
        ("Parent", Object::Reference(pages_id)),
        ("Resources", Object::Reference(resources_id)),
        (
            "MediaBox",
            Object::Array(vec![0.into(), 0.into(), 200.into(), 100.into()]),
        ),
        ("Contents", Object::Reference(content_id)),
    ]));
    doc.objects.insert(
        pages_id,
        Object::Dictionary(Dictionary::from_iter([
            ("Type", Object::Name(b"Pages".to_vec())),
            ("Kids", Object::Array(vec![Object::Reference(page_id)])),
            ("Count", Object::Integer(1)),
        ])),
    );
    let catalog_id = doc.add_object(Dictionary::from_iter([
        ("Type", Object::Name(b"Catalog".to_vec())),
        ("Pages", Object::Reference(pages_id)),
    ]));
    doc.trailer.set("Root", Object::Reference(catalog_id));
    let mut out = Vec::new();
    doc.save_to(&mut out).expect("save PDF");
    out
}

#[test]
fn axial_shading_type2_function2_renders_linear_gradient_without_inline_style() {
    let func = Dictionary::from_iter([
        ("FunctionType", Object::Integer(2)),
        ("Domain", Object::Array(vec![0.0.into(), 1.0.into()])),
        (
            "C0",
            Object::Array(vec![1.0.into(), 0.0.into(), 0.0.into()]),
        ),
        (
            "C1",
            Object::Array(vec![0.0.into(), 0.0.into(), 1.0.into()]),
        ),
        ("N", Object::Real(1.0)),
    ]);
    let shading = Dictionary::from_iter([
        ("ShadingType", Object::Integer(2)),
        ("ColorSpace", Object::Name(b"DeviceRGB".to_vec())),
        (
            "Coords",
            Object::Array(vec![10.0.into(), 10.0.into(), 190.0.into(), 90.0.into()]),
        ),
        ("Function", Object::Dictionary(func)),
        (
            "Extend",
            Object::Array(vec![Object::Boolean(true), Object::Boolean(true)]),
        ),
    ]);
    let resources = Dictionary::from_iter([(
        "Shading",
        Object::Dictionary(Dictionary::from_iter([(
            "Sh1",
            Object::Dictionary(shading),
        )])),
    )]);
    let ops = vec![
        Operation::new("q", vec![]),
        Operation::new("re", vec![10.into(), 10.into(), 180.into(), 80.into()]),
        Operation::new("W", vec![]),
        Operation::new("n", vec![]),
        Operation::new("sh", vec![Object::Name(b"Sh1".to_vec())]),
        Operation::new("Q", vec![]),
    ];

    let pdf = build_pdf_with_page(resources, ops);
    let page = render_pdf_page_svg(&pdf, 1).expect("render axial shading page");

    assert!(
        page.svg
            .contains("<linearGradient id=\"sh1\" gradientUnits=\"userSpaceOnUse\"")
    );
    assert!(
        page.svg
            .contains(r#"<stop offset="0%" stop-color="rgb(255,0,0)"/>"#)
    );
    assert!(
        page.svg
            .contains(r#"<stop offset="100%" stop-color="rgb(0,0,255)"/>"#)
    );
    assert!(page.svg.contains(r#"fill="url(#sh1)""#));
    assert!(page.svg.contains(r#"clip-path="url(#cp1)""#));
    assert!(
        !page.svg.contains("style="),
        "SVG must remain Strict-CSP safe"
    );
    assert!(
        page.diagnostics.is_empty(),
        "supported Type 2 shading must not emit fallback diagnostic: {:?}",
        page.diagnostics
    );
}

#[test]
fn axial_shading_type3_stitching_function_preserves_mid_stop() {
    let f1 = Dictionary::from_iter([
        ("FunctionType", Object::Integer(2)),
        ("Domain", Object::Array(vec![0.0.into(), 1.0.into()])),
        (
            "C0",
            Object::Array(vec![1.0.into(), 0.0.into(), 0.0.into()]),
        ),
        (
            "C1",
            Object::Array(vec![0.0.into(), 1.0.into(), 0.0.into()]),
        ),
        ("N", Object::Real(1.0)),
    ]);
    let f2 = Dictionary::from_iter([
        ("FunctionType", Object::Integer(2)),
        ("Domain", Object::Array(vec![0.0.into(), 1.0.into()])),
        (
            "C0",
            Object::Array(vec![0.0.into(), 1.0.into(), 0.0.into()]),
        ),
        (
            "C1",
            Object::Array(vec![0.0.into(), 0.0.into(), 1.0.into()]),
        ),
        ("N", Object::Real(1.0)),
    ]);
    let stitch = Dictionary::from_iter([
        ("FunctionType", Object::Integer(3)),
        ("Domain", Object::Array(vec![0.0.into(), 1.0.into()])),
        (
            "Functions",
            Object::Array(vec![Object::Dictionary(f1), Object::Dictionary(f2)]),
        ),
        ("Bounds", Object::Array(vec![0.5.into()])),
        (
            "Encode",
            Object::Array(vec![0.0.into(), 1.0.into(), 0.0.into(), 1.0.into()]),
        ),
    ]);
    let shading = Dictionary::from_iter([
        ("ShadingType", Object::Integer(2)),
        ("ColorSpace", Object::Name(b"DeviceRGB".to_vec())),
        (
            "Coords",
            Object::Array(vec![0.0.into(), 50.0.into(), 200.0.into(), 50.0.into()]),
        ),
        ("Function", Object::Dictionary(stitch)),
    ]);
    let resources = Dictionary::from_iter([(
        "Shading",
        Object::Dictionary(Dictionary::from_iter([(
            "ShStitch",
            Object::Dictionary(shading),
        )])),
    )]);
    let pdf = build_pdf_with_page(
        resources,
        vec![Operation::new(
            "sh",
            vec![Object::Name(b"ShStitch".to_vec())],
        )],
    );
    let page = render_pdf_page_svg(&pdf, 1).expect("render stitching shading page");

    assert!(page.svg.contains("<linearGradient id=\"sh1\""));
    assert!(
        page.svg
            .contains(r#"<stop offset="0%" stop-color="rgb(255,0,0)"/>"#)
    );
    assert!(
        page.svg
            .contains(r#"<stop offset="50%" stop-color="rgb(0,255,0)"/>"#)
    );
    assert!(
        page.svg
            .contains(r#"<stop offset="100%" stop-color="rgb(0,0,255)"/>"#)
    );
    assert!(!page.svg.contains("style="));
    assert!(page.diagnostics.is_empty());
}

#[test]
fn radial_shading_type3_with_sampled_function0_and_bbox_renders_radial_gradient() {
    let mut doc = Document::with_version("1.7");
    let pages_id = doc.new_object_id();
    // 2-sample 8-bit RGB sampled function: white (255,255,255) -> dark blue (0,64,192)
    let sampled_stream = Stream::new(
        Dictionary::from_iter([
            ("FunctionType", Object::Integer(0)),
            ("Domain", Object::Array(vec![0.0.into(), 1.0.into()])),
            (
                "Range",
                Object::Array(vec![
                    0.0.into(),
                    1.0.into(),
                    0.0.into(),
                    1.0.into(),
                    0.0.into(),
                    1.0.into(),
                ]),
            ),
            ("Size", Object::Array(vec![2.into()])),
            ("BitsPerSample", Object::Integer(8)),
        ]),
        vec![255, 255, 255, 0, 64, 192],
    );
    let func_id = doc.add_object(sampled_stream);
    let shading_id = doc.add_object(Dictionary::from_iter([
        ("ShadingType", Object::Integer(3)),
        ("ColorSpace", Object::Name(b"DeviceRGB".to_vec())),
        (
            "Coords",
            Object::Array(vec![
                100.0.into(),
                50.0.into(),
                5.0.into(),
                100.0.into(),
                50.0.into(),
                45.0.into(),
            ]),
        ),
        (
            "BBox",
            Object::Array(vec![50.0.into(), 5.0.into(), 150.0.into(), 95.0.into()]),
        ),
        ("Function", Object::Reference(func_id)),
    ]));
    let resources_id = doc.add_object(Dictionary::from_iter([(
        "Shading",
        Object::Dictionary(Dictionary::from_iter([(
            "ShRad",
            Object::Reference(shading_id),
        )])),
    )]));
    let content = Content {
        operations: vec![Operation::new("sh", vec![Object::Name(b"ShRad".to_vec())])],
    };
    let content_id = doc.add_object(Stream::new(Dictionary::new(), content.encode().unwrap()));
    let page_id = doc.add_object(Dictionary::from_iter([
        ("Type", Object::Name(b"Page".to_vec())),
        ("Parent", Object::Reference(pages_id)),
        ("Resources", Object::Reference(resources_id)),
        (
            "MediaBox",
            Object::Array(vec![0.into(), 0.into(), 200.into(), 100.into()]),
        ),
        ("Contents", Object::Reference(content_id)),
    ]));
    doc.objects.insert(
        pages_id,
        Object::Dictionary(Dictionary::from_iter([
            ("Type", Object::Name(b"Pages".to_vec())),
            ("Kids", Object::Array(vec![Object::Reference(page_id)])),
            ("Count", Object::Integer(1)),
        ])),
    );
    let catalog_id = doc.add_object(Dictionary::from_iter([
        ("Type", Object::Name(b"Catalog".to_vec())),
        ("Pages", Object::Reference(pages_id)),
    ]));
    doc.trailer.set("Root", Object::Reference(catalog_id));
    let mut pdf = Vec::new();
    doc.save_to(&mut pdf).expect("save PDF");

    let page = render_pdf_page_svg(&pdf, 1).expect("render radial shading page");
    assert!(
        page.svg
            .contains("<radialGradient id=\"sh1\" gradientUnits=\"userSpaceOnUse\"")
    );
    assert!(page.svg.contains(r#"fr="5.00""#));
    assert!(page.svg.contains(r#"stop-color="rgb(255,255,255)""#));
    assert!(page.svg.contains(r#"stop-color="rgb(0,64,192)""#));
    assert!(page.svg.contains(r#"<path d="M50.00,95.00"#));
    assert!(page.svg.contains(r#"fill="url(#sh1)""#));
    assert!(!page.svg.contains("style="));
    assert!(page.diagnostics.is_empty());
}

#[test]
fn unsupported_shading_type4_falls_back_gracefully_with_diagnostic() {
    let shading = Dictionary::from_iter([
        ("ShadingType", Object::Integer(4)),
        ("ColorSpace", Object::Name(b"DeviceRGB".to_vec())),
    ]);
    let resources = Dictionary::from_iter([(
        "Shading",
        Object::Dictionary(Dictionary::from_iter([(
            "ShMesh",
            Object::Dictionary(shading),
        )])),
    )]);
    let pdf = build_pdf_with_page(
        resources,
        vec![Operation::new("sh", vec![Object::Name(b"ShMesh".to_vec())])],
    );
    let page = render_pdf_page_svg(&pdf, 1).expect("render fallback shading page");
    assert!(page.svg.starts_with("<svg"));
    assert!(!page.diagnostics.is_empty());
}

#[test]
fn indexed_palette_raster_images_render_png_and_1bit_stamp_colors() {
    let mut doc = Document::with_version("1.7");
    let pages_id = doc.new_object_id();

    // 1) 2x2 8-bit Indexed RGB image (4 distinct palette entries)
    let palette_rgb = vec![
        220, 38, 38, // 0: red
        22, 163, 74, // 1: green
        37, 99, 235, // 2: blue
        255, 255, 255, // 3: white
    ];
    let img_8bit = Stream::new(
        Dictionary::from_iter([
            ("Type", Object::Name(b"XObject".to_vec())),
            ("Subtype", Object::Name(b"Image".to_vec())),
            ("Width", Object::Integer(2)),
            ("Height", Object::Integer(2)),
            ("BitsPerComponent", Object::Integer(8)),
            (
                "ColorSpace",
                Object::Array(vec![
                    Object::Name(b"Indexed".to_vec()),
                    Object::Name(b"DeviceRGB".to_vec()),
                    Object::Integer(3),
                    Object::String(palette_rgb, StringFormat::Literal),
                ]),
            ),
        ]),
        vec![0, 1, 2, 3],
    );
    let img8_id = doc.add_object(img_8bit);

    // 2) 4x1 1-bit Indexed RGB seal image (all index 1 -> solid crimson fast-path!)
    let seal_palette = vec![
        255, 255, 255, // 0: white
        204, 34, 34, // 1: vermilion hanko red
    ];
    let img_1bit_solid = Stream::new(
        Dictionary::from_iter([
            ("Type", Object::Name(b"XObject".to_vec())),
            ("Subtype", Object::Name(b"Image".to_vec())),
            ("Width", Object::Integer(4)),
            ("Height", Object::Integer(1)),
            ("BitsPerComponent", Object::Integer(1)),
            (
                "ColorSpace",
                Object::Array(vec![
                    Object::Name(b"Indexed".to_vec()),
                    Object::Name(b"DeviceRGB".to_vec()),
                    Object::Integer(1),
                    Object::String(seal_palette, StringFormat::Literal),
                ]),
            ),
        ]),
        vec![0b1111_0000],
    );
    let img1_id = doc.add_object(img_1bit_solid);

    let resources_id = doc.add_object(Dictionary::from_iter([(
        "XObject",
        Object::Dictionary(Dictionary::from_iter([
            ("Im8", Object::Reference(img8_id)),
            ("Im1", Object::Reference(img1_id)),
        ])),
    )]));
    let content = Content {
        operations: vec![
            Operation::new("q", vec![]),
            Operation::new(
                "cm",
                vec![
                    40.into(),
                    0.into(),
                    0.into(),
                    40.into(),
                    10.into(),
                    10.into(),
                ],
            ),
            Operation::new("Do", vec![Object::Name(b"Im8".to_vec())]),
            Operation::new("Q", vec![]),
            Operation::new("q", vec![]),
            Operation::new(
                "cm",
                vec![
                    40.into(),
                    0.into(),
                    0.into(),
                    40.into(),
                    70.into(),
                    10.into(),
                ],
            ),
            Operation::new("Do", vec![Object::Name(b"Im1".to_vec())]),
            Operation::new("Q", vec![]),
        ],
    };
    let content_id = doc.add_object(Stream::new(Dictionary::new(), content.encode().unwrap()));
    let page_id = doc.add_object(Dictionary::from_iter([
        ("Type", Object::Name(b"Page".to_vec())),
        ("Parent", Object::Reference(pages_id)),
        ("Resources", Object::Reference(resources_id)),
        (
            "MediaBox",
            Object::Array(vec![0.into(), 0.into(), 200.into(), 100.into()]),
        ),
        ("Contents", Object::Reference(content_id)),
    ]));
    doc.objects.insert(
        pages_id,
        Object::Dictionary(Dictionary::from_iter([
            ("Type", Object::Name(b"Pages".to_vec())),
            ("Kids", Object::Array(vec![Object::Reference(page_id)])),
            ("Count", Object::Integer(1)),
        ])),
    );
    let catalog_id = doc.add_object(Dictionary::from_iter([
        ("Type", Object::Name(b"Catalog".to_vec())),
        ("Pages", Object::Reference(pages_id)),
    ]));
    doc.trailer.set("Root", Object::Reference(catalog_id));
    let mut pdf = Vec::new();
    doc.save_to(&mut pdf).expect("save PDF");

    let page = render_pdf_page_svg(&pdf, 1).expect("render indexed image page");
    assert!(
        page.svg.contains("data:image/png;base64,"),
        "multi-color 8-bit indexed image must render as embedded PNG"
    );
    assert!(
        page.svg.contains("rgb(204,34,34)"),
        "uniform 1-bit indexed image must resolve palette color instead of grayscale"
    );
    assert!(!page.svg.contains("style="));
    assert!(
        page.diagnostics.is_empty(),
        "indexed images must not emit unsupported image diagnostics: {:?}",
        page.diagnostics
    );
}
