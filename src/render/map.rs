//! Source Map v3 encoding for minified-input to restored-output navigation.

use std::collections::HashMap;

use anyhow::{bail, Result};
use serde_json::{json, Value};
use tree_sitter::Node;

use crate::analysis::Analysis;
use crate::naming::{NameState, SemanticNameDocument};
use crate::parser::JsParser;

#[derive(Clone, Copy)]
struct Leaf<'a> {
    kind: &'a str,
    start: usize,
    end: usize,
}

fn leaves<'a>(node: Node<'a>, output: &mut Vec<Leaf<'a>>) {
    if node.child_count() == 0 {
        if node.start_byte() < node.end_byte() {
            output.push(Leaf {
                kind: node.kind(),
                start: node.start_byte(),
                end: node.end_byte(),
            });
        }
        return;
    }
    let mut cursor = node.walk();
    if cursor.goto_first_child() {
        loop {
            leaves(cursor.node(), output);
            if !cursor.goto_next_sibling() {
                break;
            }
        }
    }
}

struct PositionCursor<'a> {
    text: &'a str,
    byte: usize,
    line: u32,
    column: u32,
    after_cr: bool,
}

impl<'a> PositionCursor<'a> {
    fn new(text: &'a str) -> Self {
        Self {
            text,
            byte: 0,
            line: 0,
            column: 0,
            after_cr: false,
        }
    }

    fn at(&mut self, byte: usize) -> Result<(u32, u32)> {
        if byte < self.byte || !self.text.is_char_boundary(byte) {
            bail!("source-map token offsets are not ordered UTF-8 boundaries");
        }
        for ch in self.text[self.byte..byte].chars() {
            match ch {
                '\r' => {
                    self.line += 1;
                    self.column = 0;
                    self.after_cr = true;
                }
                '\n' => {
                    if !self.after_cr {
                        self.line += 1;
                    }
                    self.column = 0;
                    self.after_cr = false;
                }
                '\u{2028}' | '\u{2029}' => {
                    self.line += 1;
                    self.column = 0;
                    self.after_cr = false;
                }
                _ => {
                    self.column += ch.len_utf16() as u32;
                    self.after_cr = false;
                }
            }
        }
        self.byte = byte;
        Ok((self.line, self.column))
    }
}

const BASE64: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

fn vlq(value: i64, output: &mut String) {
    let mut bits = if value < 0 {
        ((-value) as u64) * 2 + 1
    } else {
        (value as u64) * 2
    };
    loop {
        let mut digit = (bits & 31) as u8;
        bits >>= 5;
        if bits != 0 {
            digit |= 32;
        }
        output.push(BASE64[digit as usize] as char);
        if bits == 0 {
            break;
        }
    }
}

fn labels(document: &SemanticNameDocument, analysis: &Analysis) -> HashMap<(usize, usize), String> {
    let approved = document
        .symbols
        .iter()
        .filter(|entry| entry.state == NameState::Approved)
        .filter_map(|entry| Some((entry.symbol_id.as_str(), entry.semantic_name.as_deref()?)))
        .collect::<HashMap<_, _>>();
    let mut output = HashMap::new();
    for symbol in &analysis.symbols {
        let id = symbol.id.to_hex();
        let name = approved
            .get(id.as_str())
            .copied()
            .unwrap_or(&analysis.strings[symbol.name as usize]);
        let declaration = &analysis.nodes[symbol.declaration_node as usize];
        output.insert(
            (
                declaration.start_byte as usize,
                declaration.end_byte as usize,
            ),
            name.to_string(),
        );
        let first = symbol.reference_first as usize;
        let end = first + symbol.reference_count as usize;
        for reference in &analysis.references[first..end] {
            let node = &analysis.nodes[reference.node as usize];
            output.insert(
                (node.start_byte as usize, node.end_byte as usize),
                name.to_string(),
            );
        }
    }
    output
}

pub(super) fn build_source_map(
    document: &SemanticNameDocument,
    analysis: &Analysis,
    source: &str,
    code: &str,
    generated_file: &str,
    restored_file: &str,
) -> Result<Value> {
    let mut parser = JsParser::new()?;
    let input_tree = parser.parse(source)?;
    let output_tree = parser.parse(code)?;
    let mut input = Vec::new();
    let mut restored = Vec::new();
    leaves(input_tree.root_node(), &mut input);
    leaves(output_tree.root_node(), &mut restored);
    if input.len() != restored.len()
        || input
            .iter()
            .zip(&restored)
            .any(|(left, right)| left.kind != right.kind)
    {
        bail!("rendered syntax leaf layout changed; source map cannot align tokens");
    }

    let labels = labels(document, analysis);
    let mut names = Vec::<String>::new();
    let mut name_indices = HashMap::<String, usize>::new();
    let mut mappings = String::new();
    let mut input_cursor = PositionCursor::new(source);
    let mut output_cursor = PositionCursor::new(code);
    let mut previous_generated_line = 0;
    let mut previous_generated_column = 0;
    let mut previous_original_line = 0;
    let mut previous_original_column = 0;
    let mut previous_name = 0;
    let mut first_on_line = true;

    for (old, new) in input.iter().zip(&restored) {
        let (generated_line, generated_column) = input_cursor.at(old.start)?;
        let (original_line, original_column) = output_cursor.at(new.start)?;
        while previous_generated_line < generated_line {
            mappings.push(';');
            previous_generated_line += 1;
            previous_generated_column = 0;
            first_on_line = true;
        }
        if !first_on_line {
            mappings.push(',');
        }
        first_on_line = false;
        vlq(
            i64::from(generated_column) - i64::from(previous_generated_column),
            &mut mappings,
        );
        vlq(0, &mut mappings); // the sole source index
        vlq(
            i64::from(original_line) - i64::from(previous_original_line),
            &mut mappings,
        );
        vlq(
            i64::from(original_column) - i64::from(previous_original_column),
            &mut mappings,
        );
        if let Some(name) = labels.get(&(old.start, old.end)) {
            let index = *name_indices.entry(name.clone()).or_insert_with(|| {
                let index = names.len();
                names.push(name.clone());
                index
            });
            vlq(index as i64 - previous_name, &mut mappings);
            previous_name = index as i64;
        }
        previous_generated_column = generated_column;
        previous_original_line = original_line;
        previous_original_column = original_column;
    }

    Ok(json!({
        "version": 3,
        "file": generated_file,
        "sources": [restored_file],
        "sourcesContent": [code],
        "names": names,
        "mappings": mappings,
    }))
}
