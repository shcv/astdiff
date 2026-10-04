//! Source-bound, bounded semantic witnesses for repeated artifact queries.
//!
//! Rows in this index are local to one source digest. They are never evidence
//! that corresponding rows in another artifact denote the same declaration.

use std::collections::HashMap;

use anyhow::{bail, Result};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::analysis::{
    Analysis, AnalysisReferenceRole, AnalysisScopeKind, AnalysisSymbolKind, JAVASCRIPT_FRONTEND,
    JAVASCRIPT_FRONTEND_VERSION,
};
use crate::parser::JsParser;

pub const EVIDENCE_INDEX_VERSION: u32 = 3;
pub const EVIDENCE_INDEX_PROFILE: &str = "astdiff.evidence-index.v3";
pub const MAX_SYMBOL_USES: usize = 128;
pub const MAX_OWNER_DEPENDENCIES: usize = 256;
pub const MAX_OWNER_ANCHORS: usize = 64;
pub const MAX_SCOPE_PATH: usize = 32;
pub const MAX_USE_GUARDS: usize = 4;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Span {
    pub start: usize,
    pub end: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Guard {
    pub span: Span,
    /// Whether the use occurs in the consequent or alternative branch.
    pub branch: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IndexedUse {
    pub span: Span,
    pub role: String,
    pub spelling: String,
    /// Exact local Analysis def-use target; never inferred from source position.
    pub target: Option<u32>,
    pub relation: String,
    pub context: Span,
    pub guards: Vec<Guard>,
    pub guards_truncated: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IndexedSymbol {
    pub id: String,
    pub name: String,
    pub kind: String,
    pub declaration: Span,
    pub scope: u32,
    pub lexical_scope_path: Vec<String>,
    pub lexical_scope_path_truncated: bool,
    pub owner: u32,
    pub import_identity: Option<String>,
    pub reference_count: usize,
    pub uses: Vec<IndexedUse>,
    pub uses_truncated: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IndexedOwner {
    pub kind: String,
    pub span: Span,
    pub parent: Option<u32>,
    pub dependencies: Vec<IndexedUse>,
    pub dependencies_truncated: bool,
    pub anchors: Vec<String>,
    pub anchors_truncated: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EvidenceIndex {
    pub format: String,
    pub version: u32,
    pub frontend: String,
    pub profile: String,
    pub source_sha256: String,
    pub source_bytes: usize,
    pub symbols: Vec<IndexedSymbol>,
    pub owners: Vec<IndexedOwner>,
}

impl EvidenceIndex {
    pub fn build(source: &str) -> Result<Self> {
        let mut parser = JsParser::new()?;
        let tree = parser.parse(source)?;
        let analysis = Analysis::from_javascript(source, &tree)?;
        Self::build_analysis(source, &analysis)
    }

    /// Build from an already parsed Analysis, provided its source is exact.
    pub fn build_analysis(source: &str, analysis: &Analysis) -> Result<Self> {
        if analysis.source_length != source.len() as u64
            || analysis.source_digest != Sha256::digest(source.as_bytes()).as_slice()
        {
            bail!("Analysis source digest does not match source");
        }
        let nodes = &analysis.nodes;
        let kinds: Vec<&str> = nodes
            .iter()
            .map(|node| analysis.strings[node.kind as usize].as_str())
            .collect();
        let spans: Vec<Span> = nodes
            .iter()
            .map(|node| Span {
                start: node.start_byte as usize,
                end: node.end_byte as usize,
            })
            .collect();
        let mut next_sibling = vec![u32::MAX; nodes.len()];
        let mut last_child = vec![u32::MAX; nodes.len()];
        for (row, node) in nodes.iter().enumerate().skip(1) {
            if let Some(parent) = node.parent {
                let parent = parent as usize;
                if last_child[parent] != u32::MAX {
                    next_sibling[last_child[parent] as usize] = row as u32;
                }
                last_child[parent] = row as u32;
            }
        }
        drop(last_child);

        // One small owner per declaration syntax construct. Building this map
        // from declaration ancestors avoids a per-symbol scan of the AST.
        let mut owner_nodes = Vec::new();
        let mut symbol_owner_nodes = Vec::with_capacity(analysis.symbols.len());
        for symbol in &analysis.symbols {
            let mut current = Some(symbol.declaration_node);
            let mut selected = None;
            while let Some(row) = current {
                let kind = kinds[row as usize];
                if matches!(
                    kind,
                    "import_statement"
                        | "variable_declarator"
                        | "function_declaration"
                        | "generator_function_declaration"
                        | "class_declaration"
                        | "function"
                        | "function_expression"
                        | "generator_function"
                        | "arrow_function"
                        | "method_definition"
                ) {
                    selected = Some(row);
                    break;
                }
                current = nodes[row as usize].parent;
            }
            let selected = selected.unwrap_or(symbol.declaration_node);
            owner_nodes.push(selected);
            symbol_owner_nodes.push(selected);
        }
        owner_nodes.sort_unstable();
        owner_nodes.dedup();
        let owner_by_node: HashMap<u32, u32> = owner_nodes
            .iter()
            .enumerate()
            .map(|(i, &row)| (row, i as u32))
            .collect();
        let mut owners = Vec::with_capacity(owner_nodes.len());
        for &node in &owner_nodes {
            let mut ancestor = nodes[node as usize].parent;
            let mut parent = None;
            while let Some(row) = ancestor {
                if let Some(&owner) = owner_by_node.get(&row) {
                    parent = Some(owner);
                    break;
                }
                ancestor = nodes[row as usize].parent;
            }
            owners.push(IndexedOwner {
                kind: kinds[node as usize].to_owned(),
                span: spans[node as usize],
                parent,
                dependencies: Vec::new(),
                dependencies_truncated: false,
                anchors: Vec::new(),
                anchors_truncated: false,
            });
        }
        let mut symbols = Vec::with_capacity(analysis.symbols.len());
        for (row, symbol) in analysis.symbols.iter().enumerate() {
            let (lexical_scope_path, lexical_scope_path_truncated) =
                scope_path(symbol.scope, analysis);
            symbols.push(IndexedSymbol {
                id: symbol.id.to_hex(),
                name: analysis.strings[symbol.name as usize].clone(),
                kind: symbol_kind(symbol.kind).to_owned(),
                declaration: spans[symbol.declaration_node as usize],
                scope: symbol.scope,
                lexical_scope_path,
                lexical_scope_path_truncated,
                owner: owner_by_node[&symbol_owner_nodes[row]],
                import_identity: if symbol.kind == AnalysisSymbolKind::Import {
                    import_identity(symbol.declaration_node, &kinds, &spans, nodes, source)
                } else {
                    None
                },
                reference_count: symbol.reference_count as usize,
                uses: Vec::new(),
                uses_truncated: false,
            });
        }

        // The Analysis reference array is grouped by symbol, so each lookup is
        // O(1). Owner attribution follows the AST parent chain of each use.
        for def_use in &analysis.def_uses {
            let reference = &analysis.references[def_use.reference as usize];
            let node = reference.node as usize;
            let span = spans[node];
            let (relation, context, anchor) =
                relation_for(node as u32, &kinds, &spans, nodes, &next_sibling, source);
            let (guards, guards_truncated) =
                guards_for(node as u32, &kinds, &spans, nodes, &next_sibling);
            let use_row = IndexedUse {
                span,
                role: role(reference.role).to_owned(),
                spelling: analysis.strings[reference.name as usize].clone(),
                target: def_use.symbol,
                relation,
                context,
                guards,
                guards_truncated,
            };
            if let Some(target) = def_use.symbol {
                let symbol = &mut symbols[target as usize];
                if symbol.uses.len() < MAX_SYMBOL_USES {
                    symbol.uses.push(use_row.clone());
                } else {
                    symbol.uses_truncated = true;
                }
            }
            let mut ancestor = Some(reference.node);
            while let Some(row) = ancestor {
                if let Some(&owner_row) = owner_by_node.get(&row) {
                    let owner = &mut owners[owner_row as usize];
                    let local_target = def_use.symbol.is_some_and(|target| {
                        let declaration = symbols[target as usize].declaration;
                        owner.span.start <= declaration.start && declaration.end <= owner.span.end
                    });
                    if !local_target {
                        if owner.dependencies.len() < MAX_OWNER_DEPENDENCIES {
                            owner.dependencies.push(use_row.clone());
                        } else {
                            owner.dependencies_truncated = true;
                        }
                    }
                    if let Some(anchor) = &anchor {
                        if !owner.anchors.contains(anchor) {
                            if owner.anchors.len() < MAX_OWNER_ANCHORS {
                                owner.anchors.push(anchor.clone());
                            } else {
                                owner.anchors_truncated = true;
                            }
                        }
                    }
                }
                ancestor = nodes[row as usize].parent;
            }
        }
        // Literal and property anchors survive even when no lexical reference
        // occurs in the containing expression.
        for (row, &kind) in kinds.iter().enumerate() {
            if !matches!(kind, "string" | "property_identifier") {
                continue;
            }
            let text = source.get(spans[row].start..spans[row].end).unwrap_or("");
            if text.is_empty() || text.len() > 80 {
                continue;
            }
            let label = if kind == "string" {
                format!("string:{}", text.trim_matches(['\'', '"']))
            } else {
                format!("property:{text}")
            };
            let mut ancestor = Some(row as u32);
            while let Some(parent) = ancestor {
                if let Some(&owner_row) = owner_by_node.get(&parent) {
                    let owner = &mut owners[owner_row as usize];
                    if !owner.anchors.contains(&label) {
                        if owner.anchors.len() < MAX_OWNER_ANCHORS {
                            owner.anchors.push(label.clone());
                        } else {
                            owner.anchors_truncated = true;
                        }
                    }
                }
                ancestor = nodes[parent as usize].parent;
            }
        }
        for symbol in &mut symbols {
            symbol
                .uses
                .sort_by_key(|use_row| (use_row.span.start, use_row.span.end));
        }
        for owner in &mut owners {
            owner
                .dependencies
                .sort_by_key(|use_row| (use_row.span.start, use_row.span.end));
            owner.anchors.sort();
        }
        let index = Self {
            format: "astdiff-evidence-index".into(),
            version: EVIDENCE_INDEX_VERSION,
            frontend: format!("{JAVASCRIPT_FRONTEND}@{JAVASCRIPT_FRONTEND_VERSION}"),
            profile: EVIDENCE_INDEX_PROFILE.into(),
            source_sha256: hex_digest(source),
            source_bytes: source.len(),
            symbols,
            owners,
        };
        index.validate_source(source)?;
        Ok(index)
    }

    pub fn validate_source(&self, source: &str) -> Result<()> {
        if self.format != "astdiff-evidence-index"
            || self.version != EVIDENCE_INDEX_VERSION
            || self.profile != EVIDENCE_INDEX_PROFILE
            || self.frontend != format!("{JAVASCRIPT_FRONTEND}@{JAVASCRIPT_FRONTEND_VERSION}")
        {
            bail!("unsupported evidence index schema or frontend");
        }
        if self.source_bytes != source.len() || self.source_sha256 != hex_digest(source) {
            bail!("evidence index source digest mismatch");
        }
        for (row, owner) in self.owners.iter().enumerate() {
            validate_span(owner.span, source)?;
            if owner.parent.is_some_and(|parent| parent as usize >= row) {
                bail!("owner {row} has invalid parent");
            }
            if let Some(parent) = owner.parent {
                let container = self.owners[parent as usize].span;
                if container.start > owner.span.start || container.end < owner.span.end {
                    bail!("owner {row} lies outside parent");
                }
            }
            if owner.dependencies.len() > MAX_OWNER_DEPENDENCIES
                || owner.anchors.len() > MAX_OWNER_ANCHORS
            {
                bail!("owner {row} exceeds witness limits");
            }
            for use_row in &owner.dependencies {
                validate_use(use_row, source, self.symbols.len())?;
                if use_row.span.start < owner.span.start || use_row.span.end > owner.span.end {
                    bail!("owner {row} has a dependency outside its span");
                }
            }
        }
        for (row, symbol) in self.symbols.iter().enumerate() {
            validate_span(symbol.declaration, source)?;
            if source.get(symbol.declaration.start..symbol.declaration.end)
                != Some(symbol.name.as_str())
            {
                bail!("symbol {row} name does not match source declaration");
            }
            if symbol.owner as usize >= self.owners.len()
                || symbol.uses.len() > MAX_SYMBOL_USES
                || symbol.lexical_scope_path.len() > MAX_SCOPE_PATH
                || symbol.uses.len() > symbol.reference_count
                || (symbol.uses_truncated != (symbol.uses.len() < symbol.reference_count))
            {
                bail!("symbol {row} has invalid owner or use count");
            }
            let owner = self.owners[symbol.owner as usize].span;
            if symbol.declaration.start < owner.start || symbol.declaration.end > owner.end {
                bail!("symbol {row} has declaration outside owner");
            }
            for use_row in &symbol.uses {
                validate_use(use_row, source, self.symbols.len())?;
                if use_row.target != Some(row as u32) {
                    bail!("symbol {row} contains unrelated use");
                }
            }
        }
        Ok(())
    }

    pub fn symbol_row_by_name(&self, name: &str) -> Result<u32> {
        let mut rows = self
            .symbols
            .iter()
            .enumerate()
            .filter(|(_, symbol)| symbol.name == name);
        let first = rows
            .next()
            .ok_or_else(|| anyhow::anyhow!("no symbol named {name}"))?
            .0;
        if rows.next().is_some() {
            bail!("ambiguous symbol name {name}");
        }
        Ok(first as u32)
    }
}

fn validate_span(span: Span, source: &str) -> Result<()> {
    if span.start > span.end
        || span.end > source.len()
        || !source.is_char_boundary(span.start)
        || !source.is_char_boundary(span.end)
    {
        bail!("invalid evidence source span");
    }
    Ok(())
}
fn validate_use(use_row: &IndexedUse, source: &str, symbols: usize) -> Result<()> {
    validate_span(use_row.span, source)?;
    validate_span(use_row.context, source)?;
    if use_row.guards.len() > MAX_USE_GUARDS {
        bail!("use exceeds guard limit");
    }
    for guard in &use_row.guards {
        validate_span(guard.span, source)?;
        if !matches!(guard.branch.as_str(), "then" | "else" | "unknown") {
            bail!("invalid guard branch");
        }
    }
    if use_row.context.start > use_row.span.start
        || use_row.context.end < use_row.span.end
        || source.get(use_row.span.start..use_row.span.end) != Some(use_row.spelling.as_str())
        || use_row.target.is_some_and(|row| row as usize >= symbols)
    {
        bail!("invalid evidence use context or target");
    }
    Ok(())
}
fn hex_digest(source: &str) -> String {
    Sha256::digest(source.as_bytes())
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}
fn symbol_kind(kind: AnalysisSymbolKind) -> &'static str {
    match kind {
        AnalysisSymbolKind::Function => "function",
        AnalysisSymbolKind::Var => "var",
        AnalysisSymbolKind::Let => "let",
        AnalysisSymbolKind::Const => "const",
        AnalysisSymbolKind::Parameter => "parameter",
        AnalysisSymbolKind::Class => "class",
        AnalysisSymbolKind::Import => "import",
        AnalysisSymbolKind::Catch => "catch",
    }
}
fn scope_path(mut scope: u32, analysis: &Analysis) -> (Vec<String>, bool) {
    let mut path = Vec::new();
    let mut truncated = false;
    loop {
        if path.len() == MAX_SCOPE_PATH {
            truncated = true;
            break;
        }
        let item = &analysis.scopes[scope as usize];
        path.push(
            match item.kind {
                AnalysisScopeKind::Global => "global",
                AnalysisScopeKind::Function => "function",
                AnalysisScopeKind::Block => "block",
                AnalysisScopeKind::Class => "class",
                AnalysisScopeKind::Module => "module",
            }
            .to_owned(),
        );
        if let Some(parent) = item.parent {
            scope = parent;
        } else {
            break;
        }
    }
    path.reverse();
    (path, truncated)
}

fn import_identity(
    declaration_node: u32,
    kinds: &[&str],
    spans: &[Span],
    nodes: &[crate::analysis::AnalysisNode],
    source: &str,
) -> Option<String> {
    let mut row = declaration_node;
    let mut specifier = None;
    let mut namespace = false;
    loop {
        match kinds[row as usize] {
            "import_specifier" => specifier = Some(row),
            "namespace_import" => namespace = true,
            "import_statement" => break,
            _ => {}
        }
        row = nodes[row as usize].parent?;
    }
    let import_span = spans[row as usize];
    let module = nodes
        .iter()
        .enumerate()
        .skip(row as usize + 1)
        .take_while(|(_, node)| node.start_byte < import_span.end as u64)
        .find(|(child, node)| kinds[*child] == "string" && node.parent == Some(row))
        .and_then(|(child, _)| source.get(spans[child].start..spans[child].end))
        .and_then(static_string)?;
    let imported = if namespace {
        "*".to_owned()
    } else if let Some(specifier) = specifier {
        let first = specifier as usize + 1;
        if first >= nodes.len() || nodes[first].parent != Some(specifier) {
            return None;
        }
        let text = source.get(spans[first].start..spans[first].end)?;
        match kinds[first] {
            "identifier" | "property_identifier" => text.to_owned(),
            "string" => static_string(text)?.to_owned(),
            _ => return None,
        }
    } else {
        "default".to_owned()
    };
    Some(format!("{module}::{imported}"))
}

/// Normalize only unescaped, single-token JS strings. Escaped spellings need
/// JavaScript string decoding before they can be compared as exact imports.
fn static_string(text: &str) -> Option<&str> {
    let quote = text.as_bytes().first().copied()?;
    if !matches!(quote, b'\'' | b'"') || text.as_bytes().last().copied()? != quote {
        return None;
    }
    let body = text.get(1..text.len().checked_sub(1)?)?;
    (!body.contains('\\')).then_some(body)
}

fn role(role: AnalysisReferenceRole) -> &'static str {
    match role {
        AnalysisReferenceRole::Read => "read",
        AnalysisReferenceRole::Write => "write",
        AnalysisReferenceRole::ReadWrite => "read_write",
        AnalysisReferenceRole::Call => "call",
        AnalysisReferenceRole::Construct => "construct",
        AnalysisReferenceRole::Export => "export",
    }
}

fn guards_for(
    node: u32,
    kinds: &[&str],
    spans: &[Span],
    nodes: &[crate::analysis::AnalysisNode],
    next_sibling: &[u32],
) -> (Vec<Guard>, bool) {
    let mut guards = Vec::new();
    let mut truncated = false;
    let mut current = node;
    while let Some(parent) = nodes[current as usize].parent {
        let kind = kinds[parent as usize];
        if matches!(
            kind,
            "function_declaration"
                | "generator_function_declaration"
                | "function"
                | "function_expression"
                | "generator_function"
                | "arrow_function"
                | "method_definition"
        ) {
            break;
        }
        if matches!(kind, "if_statement" | "ternary_expression") {
            let mut child = parent as usize + 1;
            let mut condition = None;
            let mut branch = "unknown";
            let mut named = 0usize;
            while child < nodes.len() && nodes[child].parent == Some(parent) {
                if nodes[child].flags & 1 != 0 && nodes[child].flags & 2 == 0 {
                    if named == 0 {
                        condition = Some(spans[child]);
                    } else if child == current as usize {
                        branch = if named == 1 { "then" } else { "else" };
                    }
                    named += 1;
                }
                child = next_sibling[child] as usize;
            }
            if let Some(span) = condition.filter(|_| branch != "unknown") {
                if guards.len() < MAX_USE_GUARDS {
                    guards.push(Guard {
                        span,
                        branch: branch.to_owned(),
                    });
                } else {
                    truncated = true;
                }
            }
        }
        current = parent;
    }
    guards.reverse();
    (guards, truncated)
}

fn relation_for(
    node: u32,
    kinds: &[&str],
    spans: &[Span],
    nodes: &[crate::analysis::AnalysisNode],
    next_sibling: &[u32],
    source: &str,
) -> (String, Span, Option<String>) {
    let mut current = node;
    let mut context = spans[node as usize];
    while let Some(parent) = nodes[current as usize].parent {
        let kind = kinds[parent as usize];
        context = spans[parent as usize];
        if kind == "pair" {
            let key = ((parent as usize + 1) < nodes.len()
                && nodes[parent as usize + 1].parent == Some(parent))
            .then_some(parent as usize + 1);
            if let Some(key) = key {
                let raw = source.get(spans[key].start..spans[key].end).unwrap_or("");
                let property = match kinds[key] {
                    "property_identifier" | "identifier" => Some(raw),
                    "string" => static_string(raw),
                    "computed_property_name" => {
                        let first = key + 1;
                        let child = next_sibling.get(first).copied().unwrap_or(u32::MAX) as usize;
                        if child < nodes.len()
                            && nodes[child].parent == Some(key as u32)
                            && kinds[child] == "string"
                        {
                            source
                                .get(spans[child].start..spans[child].end)
                                .and_then(static_string)
                        } else {
                            None
                        }
                    }
                    _ => None,
                };
                if let Some(property) =
                    property.filter(|property| !property.is_empty() && property.len() <= 80)
                {
                    let returned = ancestors_include(parent, "return_statement", kinds, nodes);
                    let label = if returned {
                        "returned_property"
                    } else {
                        "object_property"
                    };
                    let relation = format!("{label}:{property}");
                    return (relation, context, Some(property.to_owned()));
                }
                if kinds[key] == "computed_property_name" {
                    return ("computed_property_dynamic".to_owned(), context, None);
                }
            }
        }
        if kind == "arguments" {
            let mut slot = 0usize;
            let mut sibling = parent as usize + 1;
            while sibling < nodes.len() && nodes[sibling].parent == Some(parent) {
                let row = sibling;
                if nodes[row].flags & 1 != 0 {
                    if spans[row].start <= spans[node as usize].start
                        && spans[row].end >= spans[node as usize].end
                    {
                        break;
                    }
                    slot += 1;
                }
                sibling = next_sibling[row] as usize;
            }
            let call = nodes[parent as usize]
                .parent
                .filter(|&row| matches!(kinds[row as usize], "call_expression" | "new_expression"))
                .map(|row| spans[row as usize])
                .unwrap_or(context);
            return (format!("call_argument:{slot}"), call, None);
        }
        if matches!(
            kind,
            "if_statement"
                | "while_statement"
                | "for_statement"
                | "for_in_statement"
                | "for_of_statement"
        ) {
            return ("local_use".to_owned(), spans[current as usize], None);
        }
        if matches!(
            kind,
            "function_declaration"
                | "generator_function_declaration"
                | "function"
                | "function_expression"
                | "generator_function"
                | "arrow_function"
                | "method_definition"
                | "class_declaration"
        ) {
            return ("local_use".to_owned(), spans[current as usize], None);
        }
        if matches!(
            kind,
            "return_statement"
                | "export_statement"
                | "assignment_expression"
                | "call_expression"
                | "new_expression"
                | "variable_declarator"
                | "expression_statement"
        ) {
            return (kind.to_owned(), context, None);
        }
        current = parent;
    }
    ("local_use".to_owned(), context, None)
}
fn ancestors_include(
    mut node: u32,
    kind: &str,
    kinds: &[&str],
    nodes: &[crate::analysis::AnalysisNode],
) -> bool {
    while let Some(parent) = nodes[node as usize].parent {
        if kinds[parent as usize] == kind {
            return true;
        }
        if matches!(
            kinds[parent as usize],
            "function_declaration" | "arrow_function" | "function"
        ) {
            break;
        }
        node = parent;
    }
    false
}
