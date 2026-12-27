// SPDX-License-Identifier: MIT OR Apache-2.0

use super::lexer::{Tok, tokenize};
use super::{Axis, BinOp, Expr, NodeTest, PatternBranch, Step};
use crate::error::GovXmlError;

const MAX_XPATH_DEPTH: usize = 64;
const MAX_XPATH_CHAIN: usize = 128;
const MAX_XPATH_AST_DEPTH: usize = 192;
const MAX_XPATH_NODES: usize = 1024;

struct Parser {
    toks: Vec<Tok>,
    pos: usize,
    depth: usize,
    nodes: usize,
}

impl Parser {
    fn enter(&mut self) -> Result<(), GovXmlError> {
        self.depth += 1;
        if self.depth > MAX_XPATH_DEPTH {
            return Err(GovXmlError::Xslt(format!(
                "XPath nesting depth exceeded ({MAX_XPATH_DEPTH})"
            )));
        }
        Ok(())
    }

    fn leave(&mut self) {
        self.depth = self.depth.saturating_sub(1);
    }

    fn bump_node(&mut self) -> Result<(), GovXmlError> {
        self.nodes += 1;
        if self.nodes > MAX_XPATH_NODES {
            return Err(GovXmlError::Xslt(format!(
                "XPath AST node limit exceeded ({MAX_XPATH_NODES})"
            )));
        }
        Ok(())
    }

    fn bump_chain(&mut self, chain_len: &mut usize) -> Result<(), GovXmlError> {
        *chain_len += 1;
        if *chain_len > MAX_XPATH_CHAIN || self.depth + *chain_len > MAX_XPATH_AST_DEPTH {
            return Err(GovXmlError::Xslt(format!(
                "XPath operator chain depth exceeded ({MAX_XPATH_CHAIN})"
            )));
        }
        self.bump_node()
    }

    fn peek(&self) -> Option<&Tok> {
        self.toks.get(self.pos)
    }

    fn peek_at(&self, offset: usize) -> Option<&Tok> {
        self.toks.get(self.pos + offset)
    }

    fn next(&mut self) -> Option<Tok> {
        let tok = self.toks.get(self.pos).cloned();
        if tok.is_some() {
            self.pos += 1;
        }
        tok
    }

    fn eat(&mut self, expected: &Tok) -> bool {
        if self.peek() == Some(expected) {
            self.pos += 1;
            true
        } else {
            false
        }
    }

    fn expect(&mut self, expected: &Tok) -> Result<(), GovXmlError> {
        if self.eat(expected) {
            Ok(())
        } else {
            Err(GovXmlError::Xslt(format!(
                "expected {expected:?} in XPath, got {:?}",
                self.peek()
            )))
        }
    }

    fn parse_or(&mut self) -> Result<Expr, GovXmlError> {
        self.enter()?;
        let res = (|| {
            let mut left = self.parse_and()?;
            let mut chain_len = 0usize;
            while matches!(self.peek(), Some(Tok::Name(n)) if n == "or") {
                self.pos += 1;
                self.bump_chain(&mut chain_len)?;
                let right = self.parse_and()?;
                left = Expr::Binary {
                    op: BinOp::Or,
                    left: Box::new(left),
                    right: Box::new(right),
                };
            }
            Ok(left)
        })();
        self.leave();
        res
    }

    fn parse_and(&mut self) -> Result<Expr, GovXmlError> {
        let mut left = self.parse_eq()?;
        let mut chain_len = 0usize;
        while matches!(self.peek(), Some(Tok::Name(n)) if n == "and") {
            self.pos += 1;
            self.bump_chain(&mut chain_len)?;
            let right = self.parse_eq()?;
            left = Expr::Binary {
                op: BinOp::And,
                left: Box::new(left),
                right: Box::new(right),
            };
        }
        Ok(left)
    }

    fn parse_eq(&mut self) -> Result<Expr, GovXmlError> {
        let mut left = self.parse_rel()?;
        let mut chain_len = 0usize;
        loop {
            let op = match self.peek() {
                Some(Tok::Eq) => BinOp::Eq,
                Some(Tok::Neq) => BinOp::Neq,
                _ => break,
            };
            self.pos += 1;
            self.bump_chain(&mut chain_len)?;
            let right = self.parse_rel()?;
            left = Expr::Binary {
                op,
                left: Box::new(left),
                right: Box::new(right),
            };
        }
        Ok(left)
    }

    fn parse_rel(&mut self) -> Result<Expr, GovXmlError> {
        let mut left = self.parse_add()?;
        let mut chain_len = 0usize;
        loop {
            let op = match self.peek() {
                Some(Tok::Lt) => BinOp::Lt,
                Some(Tok::Le) => BinOp::Le,
                Some(Tok::Gt) => BinOp::Gt,
                Some(Tok::Ge) => BinOp::Ge,
                _ => break,
            };
            self.pos += 1;
            self.bump_chain(&mut chain_len)?;
            let right = self.parse_add()?;
            left = Expr::Binary {
                op,
                left: Box::new(left),
                right: Box::new(right),
            };
        }
        Ok(left)
    }

    fn parse_add(&mut self) -> Result<Expr, GovXmlError> {
        let mut left = self.parse_mul()?;
        let mut chain_len = 0usize;
        loop {
            let op = match self.peek() {
                Some(Tok::Plus) => BinOp::Add,
                Some(Tok::Minus) => BinOp::Sub,
                _ => break,
            };
            self.pos += 1;
            self.bump_chain(&mut chain_len)?;
            let right = self.parse_mul()?;
            left = Expr::Binary {
                op,
                left: Box::new(left),
                right: Box::new(right),
            };
        }
        Ok(left)
    }

    fn parse_mul(&mut self) -> Result<Expr, GovXmlError> {
        let mut left = self.parse_unary()?;
        let mut chain_len = 0usize;
        loop {
            let op = match self.peek() {
                Some(Tok::Star) => BinOp::Mul,
                Some(Tok::Name(n)) if n == "div" => BinOp::Div,
                Some(Tok::Name(n)) if n == "mod" => BinOp::Mod,
                _ => break,
            };
            self.pos += 1;
            self.bump_chain(&mut chain_len)?;
            let right = self.parse_unary()?;
            left = Expr::Binary {
                op,
                left: Box::new(left),
                right: Box::new(right),
            };
        }
        Ok(left)
    }

    fn parse_unary(&mut self) -> Result<Expr, GovXmlError> {
        if self.eat(&Tok::Minus) {
            self.enter()?;
            self.bump_node()?;
            let inner = self.parse_unary();
            self.leave();
            return Ok(Expr::Neg(Box::new(inner?)));
        }
        self.parse_union()
    }

    fn parse_union(&mut self) -> Result<Expr, GovXmlError> {
        let mut left = self.parse_path_expr()?;
        let mut chain_len = 0usize;
        while self.eat(&Tok::Pipe) {
            self.bump_chain(&mut chain_len)?;
            let right = self.parse_path_expr()?;
            left = Expr::Union(Box::new(left), Box::new(right));
        }
        Ok(left)
    }

    fn parse_path_expr(&mut self) -> Result<Expr, GovXmlError> {
        match self.peek() {
            Some(Tok::Slash) => {
                self.pos += 1;
                let mut steps = Vec::new();
                if self.starts_step() {
                    self.parse_relative_steps(&mut steps)?;
                }
                return Ok(Expr::Path {
                    absolute: true,
                    steps,
                });
            }
            Some(Tok::DoubleSlash) => {
                self.pos += 1;
                let mut steps = vec![Step {
                    axis: Axis::DescendantOrSelf,
                    test: NodeTest::Node,
                    predicates: Vec::new(),
                }];
                self.parse_relative_steps(&mut steps)?;
                return Ok(Expr::Path {
                    absolute: true,
                    steps,
                });
            }
            _ => {}
        }

        // Check if this is a FilterExpr (literal, number, $var, parenthesized expr, or function call
        // that is NOT a node-type test like text(), node(), comment(), processing-instruction()).
        let is_primary = match self.peek() {
            Some(Tok::Literal(_) | Tok::Number(_) | Tok::Dollar | Tok::LParen) => true,
            Some(Tok::Name(n)) => self.peek_at(1) == Some(&Tok::LParen) && !is_node_type_test(n),
            _ => false,
        };

        if is_primary {
            let expr = self.parse_primary()?;
            let mut predicates = Vec::new();
            while self.eat(&Tok::LBracket) {
                predicates.push(self.parse_or()?);
                self.expect(&Tok::RBracket)?;
            }
            let mut steps = Vec::new();
            if self.eat(&Tok::Slash) {
                self.parse_relative_steps(&mut steps)?;
            } else if self.eat(&Tok::DoubleSlash) {
                steps.push(Step {
                    axis: Axis::DescendantOrSelf,
                    test: NodeTest::Node,
                    predicates: Vec::new(),
                });
                self.parse_relative_steps(&mut steps)?;
            }
            if predicates.is_empty() && steps.is_empty() {
                return Ok(expr);
            }
            return Ok(Expr::Filter {
                expr: Box::new(expr),
                predicates,
                steps,
            });
        }

        let mut steps = Vec::new();
        self.parse_relative_steps(&mut steps)?;
        Ok(Expr::Path {
            absolute: false,
            steps,
        })
    }

    fn parse_primary(&mut self) -> Result<Expr, GovXmlError> {
        self.bump_node()?;
        match self.next() {
            Some(Tok::Literal(s)) => Ok(Expr::Literal(s)),
            Some(Tok::Number(n)) => Ok(Expr::Number(n)),
            Some(Tok::Dollar) => match self.next() {
                Some(Tok::Name(name)) => Ok(Expr::VarRef(name)),
                other => Err(GovXmlError::Xslt(format!(
                    "expected variable name after '$', got {other:?}"
                ))),
            },
            Some(Tok::LParen) => {
                let inner = self.parse_or()?;
                self.expect(&Tok::RParen)?;
                Ok(inner)
            }
            Some(Tok::Name(name)) => {
                self.expect(&Tok::LParen)?;
                let mut args = Vec::new();
                if !self.eat(&Tok::RParen) {
                    loop {
                        args.push(self.parse_or()?);
                        if !self.eat(&Tok::Comma) {
                            break;
                        }
                    }
                    self.expect(&Tok::RParen)?;
                }
                Ok(Expr::FuncCall { name, args })
            }
            other => Err(GovXmlError::Xslt(format!(
                "unexpected token in XPath primary expression: {other:?}"
            ))),
        }
    }

    fn starts_step(&self) -> bool {
        matches!(
            self.peek(),
            Some(Tok::Name(_) | Tok::Star | Tok::At | Tok::Dot | Tok::DoubleDot)
        )
    }

    fn parse_relative_steps(&mut self, steps: &mut Vec<Step>) -> Result<(), GovXmlError> {
        loop {
            steps.push(self.parse_step()?);
            if self.eat(&Tok::Slash) {
                continue;
            }
            if self.eat(&Tok::DoubleSlash) {
                self.bump_node()?;
                steps.push(Step {
                    axis: Axis::DescendantOrSelf,
                    test: NodeTest::Node,
                    predicates: Vec::new(),
                });
                continue;
            }
            break;
        }
        Ok(())
    }

    fn parse_step(&mut self) -> Result<Step, GovXmlError> {
        self.bump_node()?;
        match self.peek() {
            Some(Tok::Dot) => {
                self.pos += 1;
                return Ok(Step {
                    axis: Axis::SelfAxis,
                    test: NodeTest::Node,
                    predicates: Vec::new(),
                });
            }
            Some(Tok::DoubleDot) => {
                self.pos += 1;
                return Ok(Step {
                    axis: Axis::Parent,
                    test: NodeTest::Node,
                    predicates: Vec::new(),
                });
            }
            _ => {}
        }

        let axis = if self.eat(&Tok::At) {
            Axis::Attribute
        } else if let Some(Tok::Name(axis_name)) = self.peek()
            && self.peek_at(1) == Some(&Tok::ColonColon)
        {
            let axis = match axis_name.as_str() {
                "child" => Axis::Child,
                "attribute" => Axis::Attribute,
                "self" => Axis::SelfAxis,
                "parent" => Axis::Parent,
                "descendant" => Axis::Descendant,
                "descendant-or-self" => Axis::DescendantOrSelf,
                "ancestor" => Axis::Ancestor,
                "ancestor-or-self" => Axis::AncestorOrSelf,
                "following-sibling" => Axis::FollowingSibling,
                "preceding-sibling" => Axis::PrecedingSibling,
                "following" => Axis::Following,
                "preceding" => Axis::Preceding,
                other => {
                    return Err(GovXmlError::Xslt(format!(
                        "unsupported XPath axis '{other}::'"
                    )));
                }
            };
            self.pos += 2;
            axis
        } else {
            Axis::Child
        };

        let test = self.parse_node_test()?;
        let mut predicates = Vec::new();
        while self.eat(&Tok::LBracket) {
            predicates.push(self.parse_or()?);
            self.expect(&Tok::RBracket)?;
        }
        Ok(Step {
            axis,
            test,
            predicates,
        })
    }

    fn parse_node_test(&mut self) -> Result<NodeTest, GovXmlError> {
        match self.next() {
            Some(Tok::Star) => Ok(NodeTest::Any),
            Some(Tok::Name(name)) => {
                if self.peek() == Some(&Tok::LParen) && is_node_type_test(&name) {
                    self.pos += 1;
                    let arg = if name == "processing-instruction" {
                        match self.peek() {
                            Some(Tok::Literal(s)) => {
                                let s = s.clone();
                                self.pos += 1;
                                Some(s)
                            }
                            _ => None,
                        }
                    } else {
                        None
                    };
                    self.expect(&Tok::RParen)?;
                    return Ok(match name.as_str() {
                        "text" => NodeTest::Text,
                        "node" => NodeTest::Node,
                        "comment" => NodeTest::Comment,
                        _ => NodeTest::ProcessingInstruction(arg),
                    });
                }
                if name.ends_with(":*") {
                    return Ok(NodeTest::PrefixWildcard(
                        name.trim_end_matches(":*").to_owned(),
                    ));
                }
                if let Some((prefix, local)) = name.split_once(':') {
                    Ok(NodeTest::Name {
                        prefix: Some(prefix.to_owned()),
                        local: local.to_owned(),
                    })
                } else {
                    Ok(NodeTest::Name {
                        prefix: None,
                        local: name,
                    })
                }
            }
            other => Err(GovXmlError::Xslt(format!(
                "expected XPath node test, got {other:?}"
            ))),
        }
    }
}

fn is_node_type_test(name: &str) -> bool {
    matches!(name, "text" | "node" | "comment" | "processing-instruction")
}

/// Parse an XPath 1.0 expression string.
pub fn parse_expr(input: &str) -> Result<Expr, GovXmlError> {
    let toks = tokenize(input)?;
    if toks.is_empty() {
        return Err(GovXmlError::Xslt("empty XPath expression".into()));
    }
    let mut parser = Parser {
        toks,
        pos: 0,
        depth: 0,
        nodes: 0,
    };
    let expr = parser.parse_or()?;
    if parser.pos < parser.toks.len() {
        return Err(GovXmlError::Xslt(format!(
            "unexpected trailing token in XPath '{input}': {:?}",
            parser.peek()
        )));
    }
    Ok(expr)
}

/// Parse an XSLT `match` pattern into priority-annotated branches.
pub fn parse_pattern(input: &str) -> Result<Vec<PatternBranch>, GovXmlError> {
    let expr = parse_expr(input)?;
    let mut branches = Vec::new();
    flatten_pattern(expr, &mut branches)?;
    Ok(branches)
}

fn flatten_pattern(expr: Expr, out: &mut Vec<PatternBranch>) -> Result<(), GovXmlError> {
    let mut stack = vec![expr];
    while let Some(cur) = stack.pop() {
        match cur {
            Expr::Union(l, r) => {
                stack.push(*r);
                stack.push(*l);
            }
            Expr::Path { absolute, steps } => {
                let priority = default_pattern_priority(absolute, &steps);
                out.push(PatternBranch {
                    absolute,
                    steps,
                    priority,
                });
            }
            _ => return Err(GovXmlError::Xslt("unsupported XSLT match pattern".into())),
        }
    }
    Ok(())
}

fn default_pattern_priority(absolute: bool, steps: &[Step]) -> f64 {
    if absolute && steps.is_empty() {
        return 0.5;
    }
    if steps.len() == 1 && !absolute {
        let s = &steps[0];
        if !s.predicates.is_empty() {
            return 0.5;
        }
        return match &s.test {
            NodeTest::Name { .. } => 0.0,
            NodeTest::PrefixWildcard(_) => -0.25,
            NodeTest::Any
            | NodeTest::Text
            | NodeTest::Node
            | NodeTest::Comment
            | NodeTest::ProcessingInstruction(_) => -0.5,
        };
    }
    0.5
}
