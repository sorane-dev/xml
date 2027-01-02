// SPDX-License-Identifier: MIT OR Apache-2.0

//! Clean-room pure-Rust XSLT 1.0 compiler and evaluator tailored for Japanese official XML forms.

mod compile;
mod number;
mod runtime;

use std::collections::{BTreeMap, BTreeSet};

use crate::{
    error::GovXmlError,
    xml_util::{DEFAULT_MAX_XML_NODES, parse_xml_stripped, strip_external_doctype},
    xslt::{
        OutputMethod, ResourceResolver, XsltEngine, XsltOptions, XsltOutput,
        serialize::{detect_output_method, serialize_nodes_with_doctype},
        xpath::{DecimalFormat, Expr, PatternBranch, SpaceRule, XNode},
    },
};

use self::compile::compile_stylesheet_doc;
use self::runtime::{Runtime, build_keys};

const XSLT_NS: &str = "http://www.w3.org/1999/XSL/Transform";
const XMLNS_PREFIX: &str = "http://www.w3.org/2000/xmlns/";

/// Pure-Rust XSLT 1.0 engine supporting real-world e-Gov / Pension Service stylesheet features.
#[derive(Debug, Default, Clone, Copy)]
pub struct PureRustXslt1Engine;

impl PureRustXslt1Engine {
    /// Create a new [`PureRustXslt1Engine`].
    pub const fn new() -> Self {
        Self
    }
}

impl XsltEngine for PureRustXslt1Engine {
    fn transform(
        &self,
        xml: &str,
        xsl: &str,
        resolver: Option<&dyn ResourceResolver>,
        options: &XsltOptions,
    ) -> Result<XsltOutput, GovXmlError> {
        let xml_clean = strip_external_doctype(xml);
        let xml_doc = parse_xml_stripped(&xml_clean, DEFAULT_MAX_XML_NODES)?;
        let xsl_clean = strip_external_doctype(xsl);
        let xsl_doc = parse_xml_stripped(&xsl_clean, DEFAULT_MAX_XML_NODES)?;

        let mut sheet = CompiledStylesheet::default();
        let mut visited = BTreeSet::new();
        visited.insert("<root>".to_owned());
        compile_stylesheet_doc(
            &xsl_doc,
            "",
            1,
            resolver,
            options,
            &mut sheet,
            &mut visited,
            0,
        )?;

        let max_work_bytes = options.max_output_bytes.saturating_mul(4);
        let (keys, init_steps, init_work_bytes) =
            build_keys(&xml_doc, &sheet, options, max_work_bytes)?;
        let mut rt = Runtime {
            xml_doc: &xml_doc,
            stylesheet_doc: &xsl_doc,
            resolver,
            sheet: &sheet,
            options,
            steps: init_steps,
            work_bytes: init_work_bytes,
            max_work_bytes,
            next_owned_doc_id: 1,
            loaded_docs: BTreeMap::new(),
            keys,
            active_templates: Vec::new(),
            warnings: Vec::new(),
        };

        let mut global_vars = BTreeMap::new();
        for binding in &sheet.top_level_vars {
            let val = rt.eval_binding(
                binding,
                XNode::Node(xml_doc.root()),
                XNode::Node(xml_doc.root()),
                1,
                1,
                &global_vars,
                None,
                0,
            )?;
            global_vars.insert(binding.name.clone(), val);
        }

        let mut output_nodes = Vec::new();
        let mut root_attrs = Vec::new();
        rt.apply_templates_to_node(
            XNode::Node(xml_doc.root()),
            1,
            1,
            None,
            None,
            &global_vars,
            &BTreeMap::new(),
            &mut output_nodes,
            &mut root_attrs,
            0,
        )?;

        let method = detect_output_method(sheet.output_method, &output_nodes);
        let content = serialize_nodes_with_doctype(
            &output_nodes,
            method,
            sheet.doctype_public.as_deref(),
            sheet.doctype_system.as_deref(),
            options.max_output_bytes,
        )?;
        let runtime_warnings = rt.warnings;
        let mut warnings = sheet.warnings;
        warnings.extend(runtime_warnings);
        Ok(XsltOutput {
            content,
            method,
            warnings,
        })
    }
}

// ---------------------------------------------------------------------------
// Compiled AST

#[derive(Default)]
pub(super) struct CompiledStylesheet {
    templates: Vec<Template>,
    named_templates: BTreeMap<String, usize>,
    top_level_vars: Vec<VarBinding>,
    decimal_formats: BTreeMap<String, DecimalFormat>,
    keys: Vec<KeyDef>,
    space_rules: Vec<SpaceRule>,
    attribute_sets: BTreeMap<String, Vec<AttributeSetDef>>,
    output_method: Option<OutputMethod>,
    doctype_public: Option<String>,
    doctype_system: Option<String>,
    warnings: Vec<String>,
    next_order: usize,
    next_space_order: usize,
}

pub(super) struct AttributeSetDef {
    use_attribute_sets: Vec<String>,
    attrs: Vec<Instr>,
}

pub(super) struct Template {
    match_branches: Vec<PatternBranch>,
    mode: Option<String>,
    explicit_priority: Option<f64>,
    import_precedence: usize,
    order: usize,
    namespaces: BTreeMap<String, String>,
    params: Vec<VarBinding>,
    body: Vec<Instr>,
}

pub(super) struct KeyDef {
    name: String,
    match_branches: Vec<PatternBranch>,
    use_expr: Expr,
    namespaces: BTreeMap<String, String>,
}

pub(super) struct VarBinding {
    name: String,
    select: Option<Expr>,
    body: Vec<Instr>,
    namespaces: BTreeMap<String, String>,
}

pub(super) struct SortSpec {
    select: Expr,
    order: Option<Avt>,
    data_type: Option<Avt>,
    case_order: Option<Avt>,
    namespaces: BTreeMap<String, String>,
}

pub(super) struct WithParam {
    name: String,
    select: Option<Expr>,
    body: Vec<Instr>,
    namespaces: BTreeMap<String, String>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum NumberLevel {
    Single,
    Any,
    Multiple,
}

pub(super) enum Instr {
    LiteralElem {
        tag: String,
        use_attribute_sets: Vec<String>,
        attrs: Vec<(String, Avt)>,
        children: Vec<Instr>,
    },
    Text {
        text: String,
        disable_escaping: bool,
    },
    ValueOf {
        select: Expr,
        disable_escaping: bool,
        namespaces: BTreeMap<String, String>,
    },
    ApplyTemplates {
        select: Option<Expr>,
        mode: Option<String>,
        sorts: Vec<SortSpec>,
        with_params: Vec<WithParam>,
        namespaces: BTreeMap<String, String>,
    },
    ApplyImports,
    CallTemplate {
        name: String,
        with_params: Vec<WithParam>,
    },
    ForEach {
        select: Expr,
        sorts: Vec<SortSpec>,
        body: Vec<Instr>,
        namespaces: BTreeMap<String, String>,
    },
    If {
        test: Expr,
        body: Vec<Instr>,
        namespaces: BTreeMap<String, String>,
    },
    Choose {
        whens: Vec<(Expr, BTreeMap<String, String>, Vec<Instr>)>,
        otherwise: Vec<Instr>,
    },
    Variable(VarBinding),
    Copy {
        use_attribute_sets: Vec<String>,
        body: Vec<Instr>,
    },
    CopyOf {
        select: Expr,
        namespaces: BTreeMap<String, String>,
    },
    Element {
        name: Avt,
        use_attribute_sets: Vec<String>,
        children: Vec<Instr>,
    },
    Attribute {
        name: Avt,
        body: Vec<Instr>,
    },
    Comment {
        body: Vec<Instr>,
    },
    ProcessingInstruction {
        name: Avt,
        body: Vec<Instr>,
    },
    Message {
        terminate: bool,
        body: Vec<Instr>,
    },
    Number {
        value: Option<Expr>,
        count: Option<Vec<PatternBranch>>,
        from: Option<Vec<PatternBranch>>,
        level: NumberLevel,
        format: Avt,
        namespaces: BTreeMap<String, String>,
    },
}

pub(super) enum AvtPart {
    Lit(String),
    Expr(Expr),
}

pub(super) struct Avt {
    parts: Vec<AvtPart>,
    namespaces: BTreeMap<String, String>,
}
